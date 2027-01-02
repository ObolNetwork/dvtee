//! Opt-in Prometheus metrics (`serve --metrics-listen`), on a listener of
//! their own, never the signing or the public one.
//!
//! Hand-rolled text exposition: a few counters, gauges and one histogram,
//! with no key material, pubkeys or tokens in any label. Label values are
//! either fixed strings or come from the signer's own configuration
//! (request types it knows, Roughtime server addresses it was given).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::get;

use crate::anti_rollback::{Measurement, TrustedClock};

/// Upper bounds of the sign latency histogram, seconds.
pub const BUCKETS: [f64; 12] = [
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];

#[derive(Default)]
struct Histogram {
    /// Per bucket, not cumulative; the exposition sums them.
    buckets: [u64; BUCKETS.len()],
    count: u64,
    sum: f64,
}

#[derive(Default)]
struct ServerStat {
    kind: &'static str,
    up: bool,
    rtt: Option<f64>,
}

#[derive(Default)]
struct Roughtime {
    quorum: Option<usize>,
    agreeing: Option<usize>,
    ok: u64,
    failed: u64,
    servers: BTreeMap<String, ServerStat>,
}

/// The signer's metrics. Recording is cheap and always on; only serving
/// them needs `--metrics-listen`.
#[derive(Default)]
pub struct Metrics {
    info: Mutex<Option<(String, String)>>,
    keys: AtomicU64,
    proposer_config_revision: AtomicU64,
    requests: Mutex<BTreeMap<(&'static str, &'static str), u64>>,
    latency: Mutex<BTreeMap<&'static str, Histogram>>,
    roughtime: Mutex<Roughtime>,
    clock: Mutex<Option<Arc<TrustedClock>>>,
}

impl Metrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Network and platform names for `dvtee_build_info`.
    pub fn set_info(&self, network: &str, platform: &str) {
        *self.info.lock().expect("lock poisoned") = Some((network.into(), platform.into()));
    }

    pub fn set_keys(&self, n: usize) {
        self.keys.store(n as u64, Ordering::Relaxed);
    }

    /// The pinned operator-signed proposer config's revision (0: none).
    pub fn set_proposer_config_revision(&self, revision: u64) {
        self.proposer_config_revision
            .store(revision, Ordering::Relaxed);
    }

    /// The clock whose floor, horizon and reading age are exported.
    pub fn set_clock(&self, clock: Arc<TrustedClock>, quorum: usize) {
        *self.clock.lock().expect("lock poisoned") = Some(clock);
        self.roughtime.lock().expect("lock poisoned").quorum = Some(quorum);
    }

    /// One sign request's outcome. `kind` is the request type ("unknown"
    /// before the body parsed); `result` one of the fixed result names.
    pub fn request(&self, kind: &'static str, result: &'static str) {
        *self
            .requests
            .lock()
            .expect("lock poisoned")
            .entry((kind, result))
            .or_default() += 1;
    }

    /// A signed request and how long it took.
    pub fn signed(&self, kind: &'static str, took: Duration) {
        self.request(kind, "signed");
        let secs = took.as_secs_f64();
        let mut l = self.latency.lock().expect("lock poisoned");
        let h = l.entry(kind).or_default();
        if let Some(i) = BUCKETS.iter().position(|b| secs <= *b) {
            h.buckets[i] += 1;
        }
        h.count += 1;
        h.sum += secs;
    }

    /// A Roughtime measurement, from the trusted-time thread.
    pub fn roughtime(&self, m: &Measurement) {
        let mut r = self.roughtime.lock().expect("lock poisoned");
        match &m.bounds {
            Ok(b) => {
                r.ok += 1;
                r.agreeing = Some(b.agreeing);
            }
            Err(_) => {
                r.failed += 1;
                r.agreeing = Some(0);
            }
        }
        for s in &m.servers {
            let stat = r.servers.entry(s.address.clone()).or_default();
            stat.kind = s.kind;
            stat.up = s.result.is_ok();
            if let Ok(rtt) = s.result {
                stat.rtt = Some(rtt.as_secs_f64());
            }
        }
    }

    /// Prometheus text exposition format 0.0.4.
    pub fn render(&self) -> String {
        let mut o = String::new();
        let info = self.info.lock().expect("lock poisoned").clone();
        let (network, platform) = info.unwrap_or_default();
        head(
            &mut o,
            "dvtee_build_info",
            "gauge",
            "Build and configuration of this signer.",
        );
        let _ = writeln!(
            o,
            "dvtee_build_info{{version=\"{}\",network=\"{}\",platform=\"{}\"}} 1",
            esc(env!("CARGO_PKG_VERSION")),
            esc(&network),
            esc(&platform)
        );
        head(
            &mut o,
            "dvtee_boot_info",
            "gauge",
            "This start's random boot id. Two series with different boot ids for one signer at once mean a cloned guest.",
        );
        let _ = writeln!(
            o,
            "dvtee_boot_info{{boot_id=\"{}\"}} 1",
            hex::encode(crate::tee::boot_id())
        );
        head(&mut o, "dvtee_keys", "gauge", "Keys loaded.");
        let _ = writeln!(o, "dvtee_keys {}", self.keys.load(Ordering::Relaxed));
        head(
            &mut o,
            "dvtee_proposer_config_revision",
            "gauge",
            "Revision of the pinned operator-signed proposer config, 0 for none.",
        );
        let _ = writeln!(
            o,
            "dvtee_proposer_config_revision {}",
            self.proposer_config_revision.load(Ordering::Relaxed)
        );

        head(
            &mut o,
            "dvtee_sign_requests_total",
            "counter",
            "Sign requests by type and result.",
        );
        for ((kind, result), n) in self.requests.lock().expect("lock poisoned").iter() {
            let _ = writeln!(
                o,
                "dvtee_sign_requests_total{{type=\"{kind}\",result=\"{result}\"}} {n}"
            );
        }

        head(
            &mut o,
            "dvtee_sign_duration_seconds",
            "histogram",
            "Time to sign, from request to signature, for signed requests.",
        );
        for (kind, h) in self.latency.lock().expect("lock poisoned").iter() {
            let mut cum = 0;
            for (b, n) in BUCKETS.iter().zip(h.buckets) {
                cum += n;
                let _ = writeln!(
                    o,
                    "dvtee_sign_duration_seconds_bucket{{type=\"{kind}\",le=\"{b}\"}} {cum}"
                );
            }
            let _ = writeln!(
                o,
                "dvtee_sign_duration_seconds_bucket{{type=\"{kind}\",le=\"+Inf\"}} {}",
                h.count
            );
            let _ = writeln!(
                o,
                "dvtee_sign_duration_seconds_sum{{type=\"{kind}\"}} {}",
                h.sum
            );
            let _ = writeln!(
                o,
                "dvtee_sign_duration_seconds_count{{type=\"{kind}\"}} {}",
                h.count
            );
        }

        let clock = self.clock.lock().expect("lock poisoned").clone();
        if let Some(c) = clock {
            if let Some(floor) = c.floor_epoch() {
                head(
                    &mut o,
                    "dvtee_start_floor_epoch",
                    "gauge",
                    "Anti-rollback start floor: blocks and attestations up to this epoch are refused.",
                );
                let _ = writeln!(o, "dvtee_start_floor_epoch {floor}");
            }
            if let Some(g) = c.genesis_exception() {
                head(
                    &mut o,
                    "dvtee_anti_rollback_genesis_exception",
                    "gauge",
                    "1 if this run started by epoch 1 and so waives the attestation source rule.",
                );
                let _ = writeln!(o, "dvtee_anti_rollback_genesis_exception {}", u8::from(g));
            }
            if let Some(h) = c.horizon_epoch() {
                head(
                    &mut o,
                    "dvtee_horizon_epoch",
                    "gauge",
                    "Anti-rollback horizon: the highest epoch signable on the last trusted reading.",
                );
                let _ = writeln!(o, "dvtee_horizon_epoch {h}");
            }
            if let Some(age) = c.reading_age() {
                head(
                    &mut o,
                    "dvtee_trusted_time_age_seconds",
                    "gauge",
                    "Guest time since the last trusted-time quorum reading.",
                );
                let _ = writeln!(o, "dvtee_trusted_time_age_seconds {}", age.as_secs_f64());
            }
            head(
                &mut o,
                "dvtee_trusted_time_ok",
                "gauge",
                "1 if the last trusted reading is set and not expired.",
            );
            let _ = writeln!(o, "dvtee_trusted_time_ok {}", u8::from(c.is_fresh()));

            let r = self.roughtime.lock().expect("lock poisoned");
            if let Some(q) = r.quorum {
                head(
                    &mut o,
                    "dvtee_roughtime_quorum",
                    "gauge",
                    "Time servers, Roughtime and NTS, that must agree.",
                );
                let _ = writeln!(o, "dvtee_roughtime_quorum {q}");
            }
            if let Some(a) = r.agreeing {
                head(
                    &mut o,
                    "dvtee_roughtime_agreeing",
                    "gauge",
                    "Servers in the agreeing set of the last measurement (0 if no quorum).",
                );
                let _ = writeln!(o, "dvtee_roughtime_agreeing {a}");
            }
            head(
                &mut o,
                "dvtee_roughtime_measurements_total",
                "counter",
                "Trusted-time measurements (Roughtime and NTS together) by result.",
            );
            let _ = writeln!(
                o,
                "dvtee_roughtime_measurements_total{{result=\"ok\"}} {}",
                r.ok
            );
            let _ = writeln!(
                o,
                "dvtee_roughtime_measurements_total{{result=\"failed\"}} {}",
                r.failed
            );
            head(
                &mut o,
                "dvtee_roughtime_server_up",
                "gauge",
                "1 if the server's last answer verified; kind is roughtime or nts.",
            );
            for (addr, s) in &r.servers {
                let _ = writeln!(
                    o,
                    "dvtee_roughtime_server_up{{server=\"{}\",kind=\"{}\"}} {}",
                    esc(addr),
                    s.kind,
                    u8::from(s.up)
                );
            }
            head(
                &mut o,
                "dvtee_roughtime_server_rtt_seconds",
                "gauge",
                "Round trip of the server's last verified answer.",
            );
            for (addr, s) in &r.servers {
                if let Some(rtt) = s.rtt {
                    let _ = writeln!(
                        o,
                        "dvtee_roughtime_server_rtt_seconds{{server=\"{}\",kind=\"{}\"}} {rtt}",
                        esc(addr),
                        s.kind
                    );
                }
            }
        }
        o
    }
}

fn head(o: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(o, "# HELP {name} {help}");
    let _ = writeln!(o, "# TYPE {name} {kind}");
}

/// Escapes a label value.
fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// `GET /metrics` only.
pub fn router(metrics: Arc<Metrics>) -> Router {
    Router::new().route(
        "/metrics",
        get(move || {
            let m = metrics.clone();
            async move {
                (
                    [(
                        header::CONTENT_TYPE,
                        "text/plain; version=0.0.4; charset=utf-8",
                    )],
                    m.render(),
                )
                    .into_response()
            }
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anti_rollback::{Bounds, ServerOutcome};

    #[test]
    fn renders_counters_histogram_and_roughtime() {
        let m = Metrics::new();
        m.set_info("hoodi", "sev-snp");
        m.set_keys(3);
        m.request("unknown", "bad_request");
        m.signed("attestation", Duration::from_millis(3));
        m.signed("attestation", Duration::from_millis(30));
        m.request("attestation", "refused_floor");
        let clock = Arc::new(
            TrustedClock::new(
                &"hoodi".parse().unwrap(),
                1,
                Duration::from_secs(768),
                || Duration::ZERO,
            )
            .unwrap(),
        );
        m.set_clock(clock.clone(), 3);
        let t = 1742213400 + 1000 * 384;
        clock.update(Bounds {
            earliest: t,
            latest: t + 6,
            agreeing: 4,
        });
        m.roughtime(&Measurement {
            bounds: Ok(Bounds {
                earliest: t,
                latest: t + 6,
                agreeing: 4,
            }),
            servers: vec![
                ServerOutcome {
                    address: "a.example:2002".into(),
                    kind: "roughtime",
                    result: Ok(Duration::from_millis(20)),
                },
                ServerOutcome {
                    address: "b.example:4460".into(),
                    kind: "nts",
                    result: Err("timeout".into()),
                },
            ],
        });
        let out = m.render();
        for want in [
            "dvtee_build_info{version=\"",
            "network=\"hoodi\",platform=\"sev-snp\"} 1",
            "dvtee_keys 3",
            "dvtee_proposer_config_revision 0",
            "dvtee_sign_requests_total{type=\"attestation\",result=\"refused_floor\"} 1",
            "dvtee_sign_requests_total{type=\"attestation\",result=\"signed\"} 2",
            "dvtee_sign_requests_total{type=\"unknown\",result=\"bad_request\"} 1",
            "dvtee_sign_duration_seconds_bucket{type=\"attestation\",le=\"0.005\"} 1",
            "dvtee_sign_duration_seconds_bucket{type=\"attestation\",le=\"0.05\"} 2",
            "dvtee_sign_duration_seconds_bucket{type=\"attestation\",le=\"+Inf\"} 2",
            "dvtee_sign_duration_seconds_count{type=\"attestation\"} 2",
            "dvtee_start_floor_epoch 1002",
            "dvtee_anti_rollback_genesis_exception 0",
            "dvtee_horizon_epoch 1001",
            "dvtee_trusted_time_age_seconds 0",
            "dvtee_trusted_time_ok 1",
            "dvtee_roughtime_quorum 3",
            "dvtee_roughtime_agreeing 4",
            "dvtee_roughtime_measurements_total{result=\"ok\"} 1",
            "dvtee_roughtime_server_up{server=\"a.example:2002\",kind=\"roughtime\"} 1",
            "dvtee_roughtime_server_up{server=\"b.example:4460\",kind=\"nts\"} 0",
            "dvtee_roughtime_server_rtt_seconds{server=\"a.example:2002\",kind=\"roughtime\"} 0.02",
        ] {
            assert!(out.contains(want), "missing {want:?} in\n{out}");
        }
        assert!(!out.contains("rtt_seconds{server=\"b.example"));
    }

    #[test]
    fn escapes_label_values() {
        assert_eq!(esc("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}
