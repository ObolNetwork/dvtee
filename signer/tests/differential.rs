//! Differential test against Web3Signer (docs/fuzzing.md). Ignored by
//! default: it needs a Web3Signer on Hoodi with the vectors' test key and
//! slashing protection off, which `e2e/differential/run.sh` starts in Docker.
//!
//! Random but valid sign requests of every type DVTEE supports are built from
//! the cross-implementation vectors (tests/vectors/signing_vectors.json): the
//! roots, slots, epochs, indices, gas limits and timestamps are randomised,
//! and the Gloas templates are moved to Hoodi's real Gloas epoch (143616).
//! Each request is prepared and signed in-process by dvtee (its signing-root
//! path, without slashing protection) and sent to Web3Signer; equal
//! signatures mean equal signing roots. Requests one side refuses and the
//! other signs are reported too.
//!
//!   DIFF_N=200 DIFF_SEED=1 WEB3SIGNER_URL=http://127.0.0.1:9000 \
//!     cargo test --release --test differential -- --ignored --nocapture
//!
//! Without WEB3SIGNER_URL it runs dvtee only and reports how many generated
//! requests dvtee accepts per type (a check of the generator itself).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use dvtee::keystore::SecretKey;
use dvtee::network::Network;
use dvtee::signing::{self, Policy, SignRequest};
use serde_json::Value;

/// Hoodi's Gloas epoch and the vectors' (tests/vectors/gloas-config.yaml).
const GLOAS_EPOCH: u64 = 143_616;
const VECTOR_GLOAS_EPOCH: u64 = 60_000;
const SLOTS_PER_EPOCH: u64 = 32;
const GLOAS_VERSION: &str = "0x80000910";

/// splitmix64: small, seedable, no extra crate.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn hex32(&mut self) -> String {
        let mut b = [0u8; 32];
        for chunk in b.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes());
        }
        format!("0x{}", hex::encode(b))
    }
}

fn vectors() -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/signing_vectors.json");
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

/// Hoodi's fork epochs after genesis: Electra, Fulu, Gloas.
const HOODI_FORKS: [u64; 3] = [2048, 50_688, GLOAS_EPOCH];

/// How many epochs past `epoch` stay in the same fork (at most 100), so
/// randomising never moves a message into the next fork.
fn room(epoch: u64) -> u64 {
    HOODI_FORKS
        .iter()
        .find(|&&f| f > epoch)
        .map_or(100, |&f| (f - epoch).min(100))
}

/// Moves a vector's slot or epoch from the vectors' Gloas fork (60000) to
/// Hoodi's: everything at or after it is Gloas-era.
fn shift_epoch(e: u64) -> u64 {
    if e >= VECTOR_GLOAS_EPOCH {
        e + (GLOAS_EPOCH - VECTOR_GLOAS_EPOCH)
    } else {
        e
    }
}

fn is_root(s: &str) -> bool {
    s.len() == 66 && s.starts_with("0x") && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn num(v: &Value) -> Option<u64> {
    v.as_str()?.parse().ok()
}

/// Randomises one request in place: roots, and every `*slot` and `*epoch`
/// moved to Hoodi's Gloas era (if Gloas-era) then forward within its fork.
/// `delta` is the one forward step (in epochs) shared by the whole request,
/// so its slots and epochs stay consistent with each other.
fn randomise(v: &mut Value, rng: &mut Rng, key: &str, delta: u64) {
    match v {
        Value::Object(m) => {
            for (k, child) in m.iter_mut() {
                if k == "fork_info" || k == "genesis_validators_root" || k == "pubkey" {
                    continue;
                }
                randomise(child, rng, k, delta);
            }
            // Keep attestation votes well-formed: target after source.
            if let (Some(s), Some(_)) = (m.get("source").cloned(), m.get("target"))
                && let Some(se) = num(&s["epoch"])
            {
                m.get_mut("target").unwrap()["epoch"] =
                    Value::String((se + 1 + rng.below(2)).to_string());
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|c| randomise(c, rng, key, delta)),
        Value::String(s) => {
            let Some(n) = s.parse::<u64>().ok() else {
                if is_root(s) {
                    *s = rng.hex32();
                }
                return;
            };
            let new = if key.ends_with("slot") || key == "slot_number" {
                let epoch = shift_epoch(n / SLOTS_PER_EPOCH);
                let d = delta.min(room(epoch).saturating_sub(1));
                (epoch + d) * SLOTS_PER_EPOCH + n % SLOTS_PER_EPOCH
            } else if key.ends_with("epoch") {
                let e = shift_epoch(n);
                e + delta.min(room(e).saturating_sub(1))
            } else {
                match key {
                    "validator_index" | "proposer_index" | "aggregator_index" => rng.below(1 << 21),
                    "gas_limit" => 30_000_000 + rng.below(30_000_000),
                    "timestamp" => 1_742_213_400 + rng.below(1 << 26),
                    _ => return,
                }
            };
            *s = new.to_string();
        }
        _ => {}
    }
}

/// One random request from a random template, and its template's name.
fn generate(templates: &[(String, Value)], rng: &mut Rng) -> (String, Value) {
    let (name, t) = &templates[rng.below(templates.len() as u64) as usize];
    let mut req = t.clone();
    req.as_object_mut().unwrap().remove("signingRoot");
    if let Some(e) = num(&req["fork_info"]["fork"]["epoch"]) {
        req["fork_info"]["fork"]["epoch"] = Value::String(shift_epoch(e).to_string());
    }
    if t["fork_info"]["fork"]["current_version"] == GLOAS_VERSION {
        req["fork_info"]["fork"]["epoch"] = Value::String(GLOAS_EPOCH.to_string());
    }
    let delta = rng.below(100);
    randomise(&mut req, rng, "", delta);
    (name.clone(), req)
}

enum Outcome {
    Signed(String),
    Refused(String),
}

fn dvtee_sign(req: &Value, net: &Network, sk: &SecretKey) -> Outcome {
    let policy = Policy {
        allow_voluntary_exits: true,
        allow_deposits: true,
    };
    let parsed: SignRequest = match serde_json::from_value(req.clone()) {
        Ok(r) => r,
        Err(e) => return Outcome::Refused(format!("parse: {e}")),
    };
    match signing::prepare(&parsed, net, &policy) {
        Ok(p) => Outcome::Signed(format!("0x{}", hex::encode(sk.sign(&p.signing_root)))),
        Err(e) => Outcome::Refused(e.to_string()),
    }
}

fn web3signer_sign(url: &str, pubkey: &str, req: &Value) -> Outcome {
    let out = Command::new("curl")
        .args([
            "-s",
            "-w",
            "\n%{http_code}",
            "-H",
            "content-type: application/json",
        ])
        .args(["-H", "accept: application/json", "--data-binary", "@-"])
        .arg(format!("{url}/api/v1/eth2/sign/{pubkey}"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin
                .take()
                .unwrap()
                .write_all(req.to_string().as_bytes())?;
            c.wait_with_output()
        })
        .expect("curl");
    let text = String::from_utf8_lossy(&out.stdout);
    let (body, code) = text.rsplit_once('\n').unwrap_or((&text, ""));
    if code == "200" {
        let sig = serde_json::from_str::<Value>(body)
            .ok()
            .and_then(|v| v["signature"].as_str().map(str::to_string))
            .unwrap_or_else(|| body.trim().to_string());
        Outcome::Signed(sig.to_lowercase())
    } else {
        Outcome::Refused(format!(
            "HTTP {code}: {}",
            body.chars().take(200).collect::<String>()
        ))
    }
}

/// Templates where the two signers take the fork version from different
/// places, and the `fork_info` under which they agree. PROPOSER_PREFERENCES:
/// dvtee uses `compute_fork_version(proposal_epoch)` from its fork schedule
/// (validator.md get_signed_proposer_preferences); Web3Signer uses the
/// request's `fork_info`. The results differ only when `fork_info` is an
/// earlier fork than the proposal slot. A difference counts as known only if
/// Web3Signer, given the proposal epoch's fork, returns dvtee's exact
/// signature.
fn known_difference(name: &str) -> Option<Value> {
    (name == "proposer_preferences_fork_boundary").then(|| {
        serde_json::json!({
            "previous_version": "0x70000910",
            "current_version": "0x80000910",
            "epoch": "143616"
        })
    })
}

#[test]
#[ignore = "needs Web3Signer, see e2e/differential/run.sh"]
fn differential_against_web3signer() {
    let n: usize = std::env::var("DIFF_N")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(200);
    let seed: u64 = std::env::var("DIFF_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let url = std::env::var("WEB3SIGNER_URL").ok();

    let v = vectors();
    let sk = SecretKey::from_bytes(
        &hex::decode(v["secret_key"].as_str().unwrap().trim_start_matches("0x")).unwrap(),
    )
    .unwrap();
    let pubkey = format!("0x{}", hex::encode(sk.public_key()));
    let net: Network = "hoodi".parse().unwrap();
    let templates: Vec<(String, Value)> = v["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["name"].as_str().unwrap().to_string(),
                t["request"].clone(),
            )
        })
        .collect();

    let mut rng = Rng(seed);
    // per template: [both signed equal, dvtee signed only, web3signer signed only, both refused,
    // known difference confirmed]
    let mut tally: BTreeMap<String, [usize; 5]> = BTreeMap::new();
    let mut mismatches = Vec::new();
    // First dvtee refusal per template, in dvtee-only mode.
    let mut reasons: BTreeMap<String, String> = BTreeMap::new();
    for i in 0..n {
        let (name, req) = generate(&templates, &mut rng);
        let ours = dvtee_sign(&req, &net, &sk);
        let Some(url) = &url else {
            let t = tally.entry(name.clone()).or_default();
            match ours {
                Outcome::Signed(_) => t[1] += 1,
                Outcome::Refused(e) => {
                    t[3] += 1;
                    reasons.entry(name).or_insert(e);
                }
            }
            continue;
        };
        let theirs = web3signer_sign(url, &pubkey, &req);
        let t = tally.entry(name.clone()).or_default();
        let problem = match (&ours, &theirs) {
            (Outcome::Signed(a), Outcome::Signed(b)) if a == b => {
                t[0] += 1;
                None
            }
            (Outcome::Signed(a), Outcome::Signed(b)) => {
                let explained = known_difference(&name).is_some_and(|fork| {
                    let mut req2 = req.clone();
                    req2["fork_info"]["fork"] = fork;
                    matches!(web3signer_sign(url, &pubkey, &req2), Outcome::Signed(c) if &c == a)
                });
                if explained {
                    t[4] += 1;
                    None
                } else {
                    Some(format!(
                        "DIFFERENT SIGNATURES\n  dvtee      {a}\n  web3signer {b}"
                    ))
                }
            }
            (Outcome::Signed(_), Outcome::Refused(e)) => {
                t[1] += 1;
                Some(format!("only dvtee signed; web3signer: {e}"))
            }
            (Outcome::Refused(e), Outcome::Signed(_)) => {
                t[2] += 1;
                Some(format!("only web3signer signed; dvtee: {e}"))
            }
            (Outcome::Refused(_), Outcome::Refused(_)) => {
                t[3] += 1;
                None
            }
        };
        if let Some(p) = problem {
            mismatches.push(format!("#{i} {name} (seed {seed}): {p}\n  request {req}"));
        }
    }

    println!("template: [equal, dvtee only, web3signer only, both refused, known difference]");
    for (name, t) in &tally {
        println!("  {name:40} {t:?}");
    }
    if url.is_none() {
        println!("(no WEB3SIGNER_URL: dvtee side only; column 2 = dvtee signed)");
        for (name, e) in &reasons {
            println!("  first dvtee refusal, {name}: {e}");
        }
        return;
    }
    for m in &mismatches {
        println!("{m}");
    }
    let wrong = mismatches
        .iter()
        .filter(|m| m.contains("DIFFERENT SIGNATURES"))
        .count();
    let known: usize = tally.values().map(|t| t[4]).sum();
    println!(
        "{n} requests, {wrong} signature mismatches, {} acceptance mismatches, {known} known differences (see known_difference)",
        mismatches.len() - wrong
    );
    assert_eq!(wrong, 0, "dvtee and Web3Signer signed different roots");
}
