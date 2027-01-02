//! A keyless validator client's view of threshold leanXMSS signing: four
//! DVTEE signers, each holding one share of a dealt 3-of-4 key, driven over
//! the HTTP API. The test plays the VC and the middleware: it reserves at
//! every signer, combines ρ from the round-1 shares with the public cache,
//! signs with the commitment proof, combines the round-2 blocks and checks
//! the result with the leanXMSS verifier. Then restarts and rollbacks.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use dvtee::anti_rollback::{Bounds, TrustedClock};
use dvtee::api::{AppState, router};
use dvtee::leanxmss::{self, ThresholdKeys};
use dvtee::network::Network;
use dvtee::signing::{Policy, SignRequest};
use dvtee::slashing::SlashingDb;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tlxmss::dealer::{CACHE_FILE, DealSpec, KEYSTORE_FILE, deal_key};
use tlxmss::guard::Mode;
use tlxmss::keystore::{Kdf, Keystore};
use tlxmss::layout::{ATTESTATION_BASE, Layout, ORBIT_V0, RARE_BASE, RareClass, Role};
use tlxmss::steps::{Combiner, Pin, Signer};
use tower::ServiceExt;

const IZAR_EPOCH: u64 = 2;
const CHAIN_ID: u32 = 3151908;
const GENESIS_TIME: u64 = 1_700_000_000;
const GVR: [u8; 32] = [0x42; 32];
const N: usize = 4;
const T: usize = 3;

const CONFIG: &str = "\
PRESET_BASE: 'mainnet'
CONFIG_NAME: 'izar-test'
GENESIS_FORK_VERSION: 0x10000038
ALTAIR_FORK_VERSION: 0x20000038
ALTAIR_FORK_EPOCH: 0
BELLATRIX_FORK_VERSION: 0x30000038
BELLATRIX_FORK_EPOCH: 0
CAPELLA_FORK_VERSION: 0x40000038
CAPELLA_FORK_EPOCH: 0
DENEB_FORK_VERSION: 0x50000038
DENEB_FORK_EPOCH: 0
ELECTRA_FORK_VERSION: 0x60000038
ELECTRA_FORK_EPOCH: 0
FULU_FORK_VERSION: 0x70000038
FULU_FORK_EPOCH: 0
GLOAS_FORK_VERSION: 0x80000038
GLOAS_FORK_EPOCH: 0
HEZE_FORK_VERSION: 0x90000038
HEZE_FORK_EPOCH: 0
IZAR_FORK_VERSION: 0xa0000038
IZAR_FORK_EPOCH: 2
DEPOSIT_CHAIN_ID: 3151908
";

fn network() -> Network {
    let mut n = Network::from_config_yaml(CONFIG, GVR).unwrap();
    n.genesis_time = Some(GENESIS_TIME);
    n
}

/// A trusted-time reading inside `epoch`.
fn reading(epoch: u64) -> Bounds {
    let t = GENESIS_TIME + epoch * 32 * 12 + 10;
    Bounds {
        earliest: t - 1,
        latest: t + 1,
        agreeing: 3,
    }
}

fn clock(epoch: u64) -> Arc<TrustedClock> {
    let c = TrustedClock::new(&network(), 1, Duration::from_secs(1 << 30), || {
        Duration::ZERO
    })
    .unwrap();
    c.update(reading(epoch));
    Arc::new(c)
}

/// A password made at run time: no secret in the source.
fn password(dir: &Path, i: usize) -> String {
    hex::encode(Sha256::digest(format!("{}/{i}", dir.display())))
}

struct Dealt {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    pubkey: String,
    combiner: Combiner,
}

/// Deals a 3-of-4 orbit-v0 key covering epochs IZAR_EPOCH..IZAR_EPOCH+32 and
/// puts share i in `root/op{i}/keys` as `keystore-0.json` + `.txt`, the
/// layout charon writes to `validator_keys/`.
fn deal() -> Dealt {
    deal_for(32)
}

/// [`deal`] for a key of `lifetime` epochs, with every range of the
/// orbit-v0 layout: the one-offs, the attestation window, and the
/// proposer, preferences and PTC classes at their sizes for `lifetime`.
fn deal_for(lifetime: u64) -> Dealt {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let layout = Layout::orbit_v0(IZAR_EPOCH, Role::Core, lifetime);
    let spec = DealSpec {
        threshold: T,
        operators: N,
        ranges: layout.key_ranges(IZAR_EPOCH, lifetime).unwrap(),
        layout: Some(ORBIT_V0.into()),
        layout_params: None,
        vrf_slots: None,
        kdf: Kdf::Scrypt {
            log_n: 4,
            r: 8,
            p: 1,
        },
        chain_id: CHAIN_ID,
    };
    let out: Vec<PathBuf> = (0..N).map(|i| root.join(format!("deal{i}"))).collect();
    let passwords: Vec<String> = (0..N).map(|i| password(&root, i)).collect();
    let refs: Vec<&str> = passwords.iter().map(String::as_str).collect();
    deal_key(&spec, &out, &refs).unwrap();
    for (i, dir) in out.iter().enumerate() {
        let keys = root.join(format!("op{i}/keys"));
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::copy(dir.join(KEYSTORE_FILE), keys.join("keystore-0.json")).unwrap();
        std::fs::write(keys.join("keystore-0.txt"), &passwords[i]).unwrap();
    }
    let keystore = out[0].join(KEYSTORE_FILE);
    let pin = Pin::from_keystore(&Keystore::read(&keystore).unwrap()).unwrap();
    let combiner = Combiner::open_pinned(&keystore, &out[0].join(CACHE_FILE), &pin).unwrap();
    let pubkey = format!("0x{}", Keystore::read(&keystore).unwrap().pubkey);
    Dealt {
        _tmp: tmp,
        root,
        pubkey,
        combiner,
    }
}

/// Signer `i`, started (or restarted) from its keystores and data directory.
fn signer(d: &Dealt, i: usize, clock: Arc<TrustedClock>) -> axum::Router {
    signer_importing(d, i, clock, None)
}

/// Signer `i`, importing an EIP-8559 file before it serves.
fn signer_importing(
    d: &Dealt,
    i: usize,
    clock: Arc<TrustedClock>,
    interchange: Option<&str>,
) -> axum::Router {
    let net = network();
    let data = d.root.join(format!("op{i}/data"));
    let threshold = ThresholdKeys::load(&d.root.join(format!("op{i}/keys")), &data, &net)
        .unwrap()
        .unwrap();
    if let Some(json) = interchange {
        assert_eq!(threshold.import_interchange(json).unwrap(), 1);
    }
    let state = AppState {
        keys: BTreeMap::new(),
        db: Arc::new(SlashingDb::open(&data.join("slashing"), GVR).unwrap()),
        network: net,
        policy: Policy {
            allow_voluntary_exits: false,
            allow_deposits: false,
        },
        tls_cert: None,
        platform: dvtee::platform::Platform::Tee,
        pins: None,
        roles: None,
        tokens: None,
        clock: Some(clock),
        metrics: Default::default(),
        threshold: Some(Arc::new(threshold)),
    };
    router(Arc::new(state))
}

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, body)
}

async fn post(app: &axum::Router, pubkey: &str, body: &Value) -> (StatusCode, Value) {
    let req = Request::post(format!("/api/v1/eth2/sign/{pubkey}"))
        .header("content-type", "application/json")
        .header("accept", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    call(app, req).await
}

fn reserve_body(slot: u64, attempts: &[u32]) -> Value {
    json!({
        "type": "PQ_THRESHOLD_RESERVE",
        "reserve": {"instance_type": "ATTESTATION", "slot": slot.to_string(), "attempts": attempts},
    })
}

fn attestation(slot: u64, source: u64, block_root: u8) -> Value {
    json!({
        "type": "ATTESTATION",
        "fork_info": {
            "fork": {
                "previous_version": "0x90000038",
                "current_version": "0xa0000038",
                "epoch": IZAR_EPOCH.to_string(),
            },
            "genesis_validators_root": format!("0x{}", hex::encode(GVR)),
        },
        "attestation": {
            "slot": slot.to_string(),
            "index": "0",
            "beacon_block_root": format!("0x{}", hex::encode([block_root; 32])),
            "source": {"epoch": source.to_string(), "root": format!("0x{}", hex::encode([1u8; 32]))},
            "target": {"epoch": (slot / 32).to_string(), "root": format!("0x{}", hex::encode([2u8; 32]))},
        },
    })
}

fn sign_body(att: &Value, rho: &str, proof: Option<&str>, quorums: &[u16]) -> Value {
    let mut ts = json!({
        "request": att,
        "rho": rho,
        "quorums": quorums.iter().map(u16::to_string).collect::<Vec<_>>(),
    });
    if let Some(p) = proof {
        ts["commitment_proof"] = json!(p);
    }
    json!({"type": "PQ_THRESHOLD_SIGN", "threshold_sign": ts})
}

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}

/// The signing root DVTEE computes for an attestation request, as a
/// leanXMSS message.
fn message_of(att: &Value) -> [u8; 40] {
    let req: SignRequest = serde_json::from_value(att.clone()).unwrap();
    let prepared = dvtee::signing::prepare(
        &req,
        &network(),
        &Policy {
            allow_voluntary_exits: false,
            allow_deposits: false,
        },
    )
    .unwrap();
    leanxmss::message(&prepared.signing_root)
}

/// What a keyless VC and its middleware do for one attestation with
/// `quorum`, against `signers` (one app per share): reserve, combine ρ for
/// attempt 1, sign with the proof, combine and verify. Returns the leaf and
/// the 2,264-byte signature.
async fn attest(
    d: &Dealt,
    signers: &[axum::Router],
    slot: u64,
    source: u64,
    quorum: u16,
) -> (u32, Vec<u8>) {
    let members = leanxmss::members(quorum);
    // Phase 1 at every member, an epoch ahead in practice.
    let mut round1 = Vec::new();
    let mut leaf = None;
    for &j in &members {
        let (status, body) = post(&signers[j], &d.pubkey, &reserve_body(slot, &[1, 2])).await;
        assert_eq!(status, StatusCode::OK, "reserve at {j}: {body}");
        let l: u32 = body["leaf"].as_str().unwrap().parse().unwrap();
        assert!(leaf.is_none_or(|x| x == l));
        leaf = Some(l);
        assert_eq!(body["shares"].as_array().unwrap().len(), 2);
        // Attempt 1: this member's share for `quorum`, among its quorums in
        // ascending bitmask order.
        let all = unhex(&body["shares"][0]);
        let pos = leanxmss::quorums(N, T, j)
            .iter()
            .position(|&q| q == quorum)
            .unwrap();
        round1.push(<[u8; 20]>::try_from(&all[pos * 20..pos * 20 + 20]).unwrap());
    }
    let leaf = leaf.unwrap();
    let rho = d.combiner.combine_round1(leaf, &members, &round1).unwrap();
    let proof = d.combiner.commitment_proof(leaf).unwrap();
    let att = attestation(slot, source, 0xbb);
    let body = sign_body(
        &att,
        &format!("0x{}", hex::encode(rho)),
        Some(&format!("0x{}", hex::encode(&proof))),
        &[quorum],
    );
    let mut parts = Vec::new();
    for &j in &members {
        let (status, out) = post(&signers[j], &d.pubkey, &body).await;
        assert_eq!(status, StatusCode::OK, "sign at {j}: {out}");
        assert_eq!(out["leaf"], leaf.to_string());
        assert_eq!(out["blocks"][0]["quorum"], quorum.to_string());
        parts.push(unhex(&out["blocks"][0]["round2"]));
        // An identical request returns the same block.
        let (status, again) = post(&signers[j], &d.pubkey, &body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(again, out);
    }
    let message = message_of(&att);
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let sig = d
        .combiner
        .combine_round2(leaf, &message, &members, &rho, &refs)
        .unwrap();
    let pk = lean_xmss::LeanXmssPublicKey::from_bytes(&d.combiner.public_key());
    assert!(lean_xmss::verify(
        &pk,
        &message,
        &lean_xmss::LeanXmssSignature::from_bytes(&sig)
    ));
    (leaf, sig.to_vec())
}

#[tokio::test(flavor = "multi_thread")]
async fn keyless_vc_attests_with_four_signers() {
    let d = deal();
    // Fresh start at epoch 10: the leaf records open from epoch 13.
    let clocks: Vec<_> = (0..N).map(|_| clock(10)).collect();
    let signers: Vec<_> = (0..N).map(|i| signer(&d, i, clocks[i].clone())).collect();

    // Discovery.
    let (status, keys) = call(
        &signers[0],
        Request::get(format!(
            "/api/v1/eth2/publicKeys?scheme={}",
            leanxmss::SCHEME
        ))
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(keys, json!([d.pubkey]));
    let (status, bls) = call(
        &signers[0],
        Request::get("/api/v1/eth2/publicKeys")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!((status, bls), (StatusCode::OK, json!([])));

    // Whole leanXMSS keys: none. An unknown scheme is refused.
    for (scheme, want) in [
        ("leanxmss", StatusCode::OK),
        ("bls12", StatusCode::BAD_REQUEST),
    ] {
        let (status, _) = call(
            &signers[0],
            Request::get(format!("/api/v1/eth2/publicKeys?scheme={scheme}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, want, "{scheme}");
    }

    // Requests no retry can fix: before Izar, past the key's epochs, bad
    // attempts.
    for (slot, attempts, code) in [
        (32, vec![1], "before_izar"),
        (40 * 32, vec![1], "not_covered"),
        (13 * 32, vec![], "attempts"),
        (13 * 32, vec![0, 1], "attempts"),
        (13 * 32, vec![2, 1], "attempts"),
        (13 * 32, (1..=17).collect(), "attempts"),
    ] {
        let (status, body) = post(&signers[0], &d.pubkey, &reserve_body(slot, &attempts)).await;
        assert_eq!(
            (status, body["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some(code)),
            "{body}"
        );
    }

    // Epoch 13 is past the horizon (epoch 11) until time moves on: 503 with
    // Retry-After.
    let resp = signers[0]
        .clone()
        .oneshot(
            Request::post(format!("/api/v1/eth2/sign/{}", d.pubkey))
                .header("content-type", "application/json")
                .body(Body::from(reserve_body(13 * 32 + 5, &[1]).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(resp.headers().contains_key("retry-after"));

    // Epoch 13 is past the horizon (epoch 11) until time moves on.
    let slot = 13 * 32 + 5;
    let (status, body) = post(&signers[0], &d.pubkey, &reserve_body(slot, &[1])).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("refused_horizon"))
    );
    for c in &clocks {
        c.update(reading(12));
    }
    // A single-call attestation is refused for a share.
    let (status, _) = post(&signers[0], &d.pubkey, &attestation(slot, 12, 0xbb)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // An oversized body is refused before it is parsed.
    let mut big = reserve_body(slot, &[1]);
    big["padding"] = Value::String("0".repeat(300 * 1024));
    let (status, _) = post(&signers[0], &d.pubkey, &big).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    // Phase 2 without phase 1 is refused.
    let (status, body) = post(
        &signers[3],
        &d.pubkey,
        &sign_body(
            &attestation(slot, 12, 0xbb),
            &format!("0x{}", "00".repeat(20)),
            None,
            &[14],
        ),
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::PRECONDITION_FAILED, Some("not_reserved"))
    );

    let (leaf, _) = attest(&d, &signers, slot, 12, 7).await;
    assert_eq!(leaf, (1 << 24) + 13 - IZAR_EPOCH as u32);

    // Another quorum for the same message: share 3 joins, each gets its own
    // block, and the signature verifies again.
    attest(&d, &signers, slot, 12, 11).await;

    // Another slot in the same epoch can't take the leaf.
    let (status, body) = post(&signers[0], &d.pubkey, &reserve_body(slot + 1, &[1])).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::PRECONDITION_FAILED, Some("reserved"))
    );
    // A different message at the used leaf is refused.
    let rho = format!("0x{}", "00".repeat(20));
    let (status, body) = post(
        &signers[0],
        &d.pubkey,
        &sign_body(&attestation(slot, 12, 0xcc), &rho, None, &[7]),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a wrong rho fails before any write: {body}"
    );

    // Bad quorums: without this share, the wrong size, a repeat.
    for q in [&[14u16][..], &[3], &[7, 7], &[]] {
        let (status, body) = post(
            &signers[0],
            &d.pubkey,
            &sign_body(&attestation(slot, 12, 0xbb), &rho, None, q),
        )
        .await;
        assert_eq!(
            (status, body["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("quorums")),
            "{q:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn proofs_rho_and_slashing_are_checked_in_order() {
    let d = deal();
    let clocks: Vec<_> = (0..N).map(|_| clock(10)).collect();
    for c in &clocks {
        c.update(reading(12));
    }
    let signers: Vec<_> = (0..N).map(|i| signer(&d, i, clocks[i].clone())).collect();
    let slot = 13 * 32;
    let members = [0usize, 1, 2];
    let mut round1 = Vec::new();
    let mut leaf = 0;
    for &j in &members {
        let (status, body) = post(&signers[j], &d.pubkey, &reserve_body(slot, &[1])).await;
        assert_eq!(status, StatusCode::OK);
        leaf = body["leaf"].as_str().unwrap().parse().unwrap();
        let all = unhex(&body["shares"][0]);
        let pos = leanxmss::quorums(N, T, j)
            .iter()
            .position(|&q| q == 7)
            .unwrap();
        round1.push(<[u8; 20]>::try_from(&all[pos * 20..pos * 20 + 20]).unwrap());
    }
    let rho = format!(
        "0x{}",
        hex::encode(d.combiner.combine_round1(leaf, &members, &round1).unwrap())
    );
    let proof = d.combiner.commitment_proof(leaf).unwrap();
    let good = format!("0x{}", hex::encode(&proof));
    let att = attestation(slot, 12, 0xbb);

    // No proof yet: nothing to check ρ against.
    let (status, body) = post(&signers[0], &d.pubkey, &sign_body(&att, &rho, None, &[7])).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("commitment_proof_required"))
    );
    // A damaged proof, or another leaf's, fails.
    let mut bad = proof.clone();
    bad[3] ^= 1;
    for p in [bad, d.combiner.commitment_proof(leaf + 1).unwrap()] {
        let (status, body) = post(
            &signers[0],
            &d.pubkey,
            &sign_body(&att, &rho, Some(&format!("0x{}", hex::encode(p))), &[7]),
        )
        .await;
        assert_eq!(
            (status, body["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("commitment_proof"))
        );
    }
    // The right proof with a wrong ρ fails, and records nothing: the right
    // ρ then signs this message, and a different message is refused.
    let wrong_rho = format!("0x{}", "11".repeat(20));
    let (status, body) = post(
        &signers[0],
        &d.pubkey,
        &sign_body(&att, &wrong_rho, Some(&good), &[7]),
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("rho"))
    );
    let (status, body) = post(
        &signers[0],
        &d.pubkey,
        &sign_body(&att, &rho, Some(&good), &[7]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let other = attestation(slot, 12, 0xcc);
    let (status, body) = post(
        &signers[0],
        &d.pubkey,
        &sign_body(&other, &rho, Some(&good), &[7]),
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::PRECONDITION_FAILED, Some("slashing"))
    );
    // A source below the clock's fence (C + k = 11) is refused by trusted time.
    let (status, _) = post(
        &signers[1],
        &d.pubkey,
        &sign_body(&attestation(slot, 10, 0xbb), &rho, Some(&good), &[7]),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    // Fork info that doesn't name Izar.
    let mut heze = att.clone();
    heze["fork_info"]["fork"]["current_version"] = json!("0x90000038");
    let (status, body) = post(
        &signers[1],
        &d.pubkey,
        &sign_body(&heze, &rho, Some(&good), &[7]),
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("fork_info"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn restarts_and_rollbacks_never_reopen_a_leaf() {
    let d = deal();
    let clocks: Vec<_> = (0..N).map(|_| clock(10)).collect();
    for c in &clocks {
        c.update(reading(12));
    }
    let signers: Vec<_> = (0..N).map(|i| signer(&d, i, clocks[i].clone())).collect();
    attest(&d, &signers, 13 * 32 + 1, 12, 7).await;
    drop(signers);

    // A routine restart in epoch 13: the fence is C + 3 = 16. Epochs 13 to
    // 15 are refused, 16 signs once time allows it.
    let clocks: Vec<_> = (0..N).map(|_| clock(13)).collect();
    let signers: Vec<_> = (0..N).map(|i| signer(&d, i, clocks[i].clone())).collect();
    for c in &clocks {
        c.update(reading(15));
    }
    for epoch in 13..=15 {
        let (status, body) =
            post(&signers[0], &d.pubkey, &reserve_body(epoch * 32 + 2, &[1])).await;
        assert_eq!(
            status,
            StatusCode::PRECONDITION_FAILED,
            "epoch {epoch}: {body}"
        );
    }
    attest(&d, &signers, 16 * 32 + 3, 15, 13).await;
    drop(signers);

    // A rollback: the data directories of every signer are lost (records,
    // reservations, slashing protection) and they restart in epoch 16. The
    // leaves of epochs 13 and 16 were used, but nothing below C + 3 = 19
    // opens, and the previous runs released nothing past their horizons.
    for i in 0..N {
        std::fs::remove_dir_all(d.root.join(format!("op{i}/data"))).unwrap();
    }
    let clocks: Vec<_> = (0..N).map(|_| clock(16)).collect();
    let signers: Vec<_> = (0..N).map(|i| signer(&d, i, clocks[i].clone())).collect();
    for c in &clocks {
        c.update(reading(18));
    }
    for epoch in [16, 17, 18] {
        let (status, body) = post(&signers[1], &d.pubkey, &reserve_body(epoch * 32, &[1])).await;
        assert_eq!(
            status,
            StatusCode::PRECONDITION_FAILED,
            "epoch {epoch}: {body}"
        );
    }
    attest(&d, &signers, 19 * 32, 18, 14).await;
}

/// A trusted-time reading before genesis.
fn reading_before_genesis() -> Bounds {
    Bounds {
        earliest: GENESIS_TIME - 601,
        latest: GENESIS_TIME - 599,
        agreeing: 3,
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &dest);
        } else {
            std::fs::copy(entry.path(), dest).unwrap();
        }
    }
}

/// One member's phase 2 for an attestation at `slot` with `source`, after
/// phase 1 at every member of `quorum`: the status and body of the sign
/// request at the quorum's first member. Phase 1 runs with source = target,
/// so only phase 2 sees the real source.
async fn sign_status(
    d: &Dealt,
    signers: &[axum::Router],
    slot: u64,
    source: u64,
    quorum: u16,
) -> (StatusCode, Value) {
    let members = leanxmss::members(quorum);
    let mut round1 = Vec::new();
    let mut leaf = 0;
    for &j in &members {
        let (status, body) = post(&signers[j], &d.pubkey, &reserve_body(slot, &[1])).await;
        assert_eq!(status, StatusCode::OK, "reserve at {j}: {body}");
        leaf = body["leaf"].as_str().unwrap().parse().unwrap();
        let all = unhex(&body["shares"][0]);
        let pos = leanxmss::quorums(N, T, j)
            .iter()
            .position(|&q| q == quorum)
            .unwrap();
        round1.push(<[u8; 20]>::try_from(&all[pos * 20..pos * 20 + 20]).unwrap());
    }
    let rho = d.combiner.combine_round1(leaf, &members, &round1).unwrap();
    let proof = d.combiner.commitment_proof(leaf).unwrap();
    let body = sign_body(
        &attestation(slot, source, 0xcc),
        &format!("0x{}", hex::encode(rho)),
        Some(&format!("0x{}", hex::encode(&proof))),
        &[quorum],
    );
    post(&signers[members[0]], &d.pubkey, &body).await
}

/// The genesis exception: signers that start before genesis (host C2,
/// job-0010) sign epoch 3 with source 0, the chain's justified checkpoint
/// until it first justifies, so a chain that needs their stake can justify.
/// The exception belongs to that run: a later restart, or a data directory
/// restored from genesis time, gets the source rule back.
#[tokio::test(flavor = "multi_thread")]
async fn signers_started_before_genesis_sign_with_source_0() {
    let d = deal();
    let clocks: Vec<_> = (0..N)
        .map(|_| {
            let c = TrustedClock::new(&network(), 1, Duration::from_secs(1 << 30), || {
                Duration::ZERO
            })
            .unwrap();
            c.update(reading_before_genesis());
            Arc::new(c)
        })
        .collect();
    for c in &clocks {
        assert_eq!(c.floor_epoch(), Some(2));
        assert_eq!(c.genesis_exception(), Some(true));
    }
    let signers: Vec<_> = (0..N).map(|i| signer(&d, i, clocks[i].clone())).collect();
    // The data directories as they are at genesis, before anything signed.
    let snapshot = d.root.join("snapshot");
    for i in 0..N {
        copy_dir(
            &d.root.join(format!("op{i}/data")),
            &snapshot.join(format!("op{i}")),
        );
    }
    for c in &clocks {
        c.update(reading(2));
    }
    // Epoch 2 is still under the floor; epoch 3 signs with source 0.
    let (status, body) = post(&signers[0], &d.pubkey, &reserve_body(2 * 32 + 1, &[1])).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{body}");
    attest(&d, &signers, 3 * 32 + 1, 0, 7).await;
    drop(signers);

    // A restart in epoch 5 doesn't inherit the exception: floor 7, so
    // sources below 6 are refused, even with the records intact.
    let restart = |i: usize| {
        let c = clock(5);
        assert_eq!(c.genesis_exception(), Some(false));
        c.update(reading(8));
        signer(&d, i, c)
    };
    let signers: Vec<_> = (0..N).map(restart).collect();
    let (status, body) = sign_status(&d, &signers, 8 * 32 + 1, 0, 11).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::PRECONDITION_FAILED, Some("refused_source")),
        "{body}"
    );
    attest(&d, &signers, 9 * 32 + 1, 6, 13).await;
    drop(signers);

    // Nor does a data directory restored from genesis time: the decision
    // comes from trusted time only.
    for i in 0..N {
        let data = d.root.join(format!("op{i}/data"));
        std::fs::remove_dir_all(&data).unwrap();
        copy_dir(&snapshot.join(format!("op{i}")), &data);
    }
    let signers: Vec<_> = (0..N).map(restart).collect();
    let (status, body) = sign_status(&d, &signers, 8 * 32 + 2, 0, 14).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::PRECONDITION_FAILED, Some("refused_source")),
        "{body}"
    );
}

/// A key dealt as charon deals a 2,048-epoch devnet key carries, beside its
/// attestation window, the proposer, preferences and PTC ranges of
/// orbit-v0 (tlxmss 456c564: a paced proposer class, a preferences class
/// and a PTC window of one leaf per epoch). DVTEE loads it, finds exactly
/// one attestation range, signs attestations, and leaves the rare
/// partitions pending: nothing fences them, so they refuse both rounds.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_with_the_rare_duty_ranges_loads_and_attests() {
    const LIFETIME: u64 = 2_048;
    let d = deal_for(LIFETIME);
    let layout = Layout::orbit_v0(IZAR_EPOCH, Role::Core, LIFETIME);
    let keystore = Keystore::read(&d.root.join("op0/keys/keystore-0.json")).unwrap();
    let ranges = Pin::from_keystore(&keystore).unwrap().ranges;
    assert_eq!(
        ranges.as_slice(),
        layout.key_ranges(IZAR_EPOCH, LIFETIME).unwrap().as_slice()
    );

    // The rare classes at their orbit-v0 sizes for 2,048 epochs: the
    // 8-week paces (4,096 and 2,048 leaves over 12,600 epochs) scaled to
    // the next power of two, and one PTC leaf per epoch of the key.
    let sizes = [
        (RareClass::Proposer, 1_024),
        (RareClass::Preferences, 512),
        (RareClass::Ptc, 2_048),
    ];
    for (class, leaves) in sizes {
        assert_eq!(layout.limit(class), leaves, "{class:?}");
        let (first, last) = (class.base(), class.base() + leaves - 1);
        assert!(
            ranges.as_slice().contains(&(first, last)),
            "{class:?} [{first}, {last}] in {:?}",
            ranges.as_slice()
        );
    }
    for epoch in [IZAR_EPOCH, IZAR_EPOCH + 13, IZAR_EPOCH + LIFETIME - 1] {
        assert!(ranges.contains(layout.ptc_leaf(epoch, IZAR_EPOCH).unwrap()));
    }
    let attestation: Vec<_> = ranges
        .as_slice()
        .iter()
        .filter(|&&(first, last)| first >= ATTESTATION_BASE && last < RARE_BASE)
        .collect();
    assert_eq!(
        attestation,
        [&(ATTESTATION_BASE, ATTESTATION_BASE + LIFETIME as u32 - 1)]
    );

    // A fresh start at epoch 10 opens attestations from epoch 13.
    let clocks: Vec<_> = (0..N).map(|_| clock(10)).collect();
    for c in &clocks {
        c.update(reading(12));
    }
    let signers: Vec<_> = (0..N).map(|i| signer(&d, i, clocks[i].clone())).collect();
    let (leaf, _) = attest(&d, &signers, 13 * 32 + 5, 12, 7).await;
    assert_eq!(leaf, layout.attestation_leaf(13).unwrap());
    drop(signers);

    // The records DVTEE left: the attestation partition is fenced and open
    // above the signed leaf; every rare partition is still pending.
    for i in leanxmss::members(7) {
        let dir = d.root.join(format!(
            "op{i}/data/leanxmss/{}/records",
            d.pubkey.trim_start_matches("0x")
        ));
        let path = d.root.join(format!("op{i}/keys/keystore-0.json"));
        let keystore = Keystore::read(&path).unwrap();
        let pin = Pin::from_keystore(&keystore).unwrap();
        let signer =
            Signer::open_proved(&path, &password(&d.root, i), &dir, &pin, Mode::Resume).unwrap();
        let guard = signer.guard();
        guard
            .check_open(layout.attestation_leaf(14).unwrap())
            .unwrap();
        for (class, _) in sizes {
            let error = guard.check_open(class.base()).unwrap_err();
            assert!(
                error.contains("recovery fence"),
                "{class:?} at {i}: {error}"
            );
        }
        assert!(
            guard
                .check_open(layout.ptc_leaf(14, IZAR_EPOCH).unwrap())
                .is_err()
        );
    }
}

#[test]
fn loading_refuses_other_chains_and_second_shares() {
    let d = deal();
    let net = network();
    let keys = d.root.join("op0/keys");
    // A keystore for another chain.
    let mut other = network();
    other.izar.as_mut().unwrap().chain_id = 1;
    let error = ThresholdKeys::load(&keys, &d.root.join("x"), &other)
        .err()
        .unwrap();
    assert!(format!("{error:#}").contains("chain"), "{error:#}");
    // No Izar.
    let mut none = network();
    none.izar = None;
    assert!(ThresholdKeys::load(&keys, &d.root.join("x"), &none).is_err());
    // Two shares of one key.
    std::fs::copy(
        d.root.join("op1/keys/keystore-0.json"),
        keys.join("keystore-1.json"),
    )
    .unwrap();
    std::fs::copy(
        d.root.join("op1/keys/keystore-0.txt"),
        keys.join("keystore-1.txt"),
    )
    .unwrap();
    let error = ThresholdKeys::load(&keys, &d.root.join("x"), &net)
        .err()
        .unwrap();
    assert!(format!("{error:#}").contains("second share"), "{error:#}");
    // The BLS loader skips threshold keystores.
    assert!(dvtee::keystore::load_dir(&keys).unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_opens_before_trusted_time() {
    let d = deal();
    let unread = Arc::new(
        TrustedClock::new(&network(), 1, Duration::from_secs(1 << 30), || {
            Duration::ZERO
        })
        .unwrap(),
    );
    let app = signer(&d, 0, unread);
    let (status, body) = post(&app, &d.pubkey, &reserve_body(13 * 32, &[1])).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("not_ready"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_eip8559_import_closes_used_leaves_and_raises_watermarks() {
    let d = deal();
    let leaf = |epoch: u64| ((1u64 << 24) + epoch - IZAR_EPOCH).to_string();
    // Another signer used the leaves up to epoch 14 and signed target 14
    // from source 13. A BLS key in the same file is skipped.
    let file = json!({
        "metadata": {"interchange_format_version": "6", "genesis_validators_root": format!("0x{}", hex::encode(GVR))},
        "data": [
            {
                "pubkey": d.pubkey,
                "used_leaf_ranges": [{"first": leaf(IZAR_EPOCH), "last": leaf(14)}],
                "signed_blocks": [],
                "signed_attestations": [{"source_epoch": "13", "target_epoch": "14"}],
            },
            {
                "pubkey": format!("0x{}", "ab".repeat(48)),
                "used_leaf_ranges": [],
                "signed_blocks": [],
                "signed_attestations": [{"source_epoch": "30", "target_epoch": "31"}],
            },
        ],
    })
    .to_string();
    let clocks: Vec<_> = (0..N).map(|_| clock(10)).collect();
    let signers: Vec<_> = (0..N)
        .map(|i| signer_importing(&d, i, clocks[i].clone(), Some(&file)))
        .collect();
    for c in &clocks {
        c.update(reading(14));
    }
    // Epochs 13 and 14 are open by the clock, closed by the import.
    for epoch in [13, 14] {
        let (status, body) = post(&signers[0], &d.pubkey, &reserve_body(epoch * 32, &[1])).await;
        assert_eq!(
            (status, body["code"].as_str()),
            (StatusCode::PRECONDITION_FAILED, Some("leaf")),
            "epoch {epoch}: {body}"
        );
    }
    // Epoch 15 signs, from source 13, the imported watermark.
    attest(&d, &signers, 15 * 32, 13, 7).await;
}

#[tokio::test]
async fn bls_keys_sign_nothing_from_izar_on() {
    let tmp = tempfile::tempdir().unwrap();
    let keys = dvtee::keystore::load_dir(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/keystores"),
    )
    .unwrap();
    let pubkey = format!("0x{}", hex::encode(keys.keys().next().unwrap()));
    let state = AppState {
        keys,
        db: Arc::new(SlashingDb::open(&tmp.path().join("slashing"), GVR).unwrap()),
        network: network(),
        policy: Policy {
            allow_voluntary_exits: false,
            allow_deposits: false,
        },
        tls_cert: None,
        platform: dvtee::platform::Platform::Tee,
        pins: None,
        roles: None,
        tokens: None,
        clock: None,
        metrics: Default::default(),
        threshold: None,
    };
    let app = router(Arc::new(state));
    let izar = attestation(3 * 32, 2, 0xbb);
    let (status, body) = post(&app, &pubkey, &izar).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    // The same attestation under Heze's fork info signs as before.
    let mut heze = izar;
    heze["fork_info"]["fork"] =
        json!({"previous_version": "0x80000038", "current_version": "0x90000038", "epoch": "0"});
    let (status, body) = post(&app, &pubkey, &heze).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // No threshold shares: the scheme lists none.
    let (status, keys) = call(
        &app,
        Request::get(format!(
            "/api/v1/eth2/publicKeys?scheme={}",
            leanxmss::SCHEME
        ))
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert_eq!((status, keys), (StatusCode::OK, json!([])));
}

/// The Izar attestation signing root, against the consensus-specs pyspec
/// (EIP-8530's `compute_signing_root`: the 32-byte root and 8 zero bytes):
///
/// ```python
/// from eth_consensus_specs.izar import mainnet as spec
/// d = spec.AttestationData(slot=421, index=0, beacon_block_root=b'\xbb'*32,
///     source=spec.Checkpoint(epoch=12, root=b'\x01'*32),
///     target=spec.Checkpoint(epoch=13, root=b'\x02'*32))
/// dom = spec.compute_domain(spec.DOMAIN_BEACON_ATTESTER,
///     spec.Version(bytes.fromhex('a0000038')), spec.Root(b'\x42'*32))
/// bytes(spec.compute_signing_root(d, dom)).hex()
/// ```
#[test]
fn izar_signing_root_matches_the_pyspec() {
    assert_eq!(
        hex::encode(message_of(&attestation(421, 12, 0xbb))),
        "e2f6779e06aa46c4b38f75bc4b1edd92037abb21fba616b3a669ae8402ca93df0000000000000000"
    );
}
