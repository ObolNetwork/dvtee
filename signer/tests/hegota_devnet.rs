//! Heze signing roots checked against signatures from hegota-devnet-0, which
//! forked from Gloas to Heze at epoch 20 (slot 640).
//!
//! `tests/vectors/hegota-devnet-0/` holds the devnet's `config.yaml` and
//! genesis validators root (ethpandaops/hegota-devnets,
//! network-configs/devnet-0/metadata) and, in `blocks-639-641.json`, three
//! finalized blocks as the public beacon API served them: the block header
//! and signature (`/eth/v1/beacon/headers/{slot}`), the signed execution
//! payload envelope (`/eth/v1/beacon/execution_payload_envelopes/{slot}`)
//! and the proposer's public key.
//!
//! - 639: the last Gloas block; Gloas envelope with empty requests.
//! - 640: the first Heze block; Heze envelope with 19 validator
//!   registration requests.
//! - 641: Heze envelope with empty requests (all seven lists).
//!
//! All three are self-built, so the proposer signed both the block and the
//! envelope. For each, the signing root DVTEE computes from the request must
//! verify against the devnet's signature: a wrong domain, fork version or
//! container shape would not.

use std::path::PathBuf;

use dvtee::network::{ForkName, Network};
use dvtee::signing::{self, ExecutionPayloadEnvelope, Policy, PrepareError, SignRequest};
use serde_json::{Value, json};

const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const GLOAS_VERSION: &str = "0x80389525";
const HEZE_VERSION: &str = "0x90389525";
const FULU_VERSION: &str = "0x70389525";
const HEZE_EPOCH: u64 = 20;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/hegota-devnet-0")
}

fn network() -> Network {
    let cfg = std::fs::read_to_string(dir().join("config.yaml")).unwrap();
    let gvr = std::fs::read_to_string(dir().join("genesis_validators_root.txt")).unwrap();
    Network::from_config_yaml(&cfg, dvtee::network::parse_root(gvr.trim()).unwrap()).unwrap()
}

fn blocks() -> Value {
    serde_json::from_slice(&std::fs::read(dir().join("blocks-639-641.json")).unwrap()).unwrap()
}

fn slot(b: &Value, s: u64) -> &Value {
    &b["slots"][s.to_string()]
}

/// The state's fork as a beacon node reports it at `slot`.
fn fork_info(b: &Value, slot: u64) -> Value {
    let fork = if slot / 32 >= HEZE_EPOCH {
        json!({"previous_version": GLOAS_VERSION, "current_version": HEZE_VERSION, "epoch": HEZE_EPOCH.to_string()})
    } else {
        json!({"previous_version": FULU_VERSION, "current_version": GLOAS_VERSION, "epoch": "0"})
    };
    json!({"fork": fork, "genesis_validators_root": b["genesis_validators_root"]})
}

fn block_request(b: &Value, s: u64, version: &str, fork_info: Value) -> SignRequest {
    serde_json::from_value(json!({
        "type": "BLOCK_V2",
        "fork_info": fork_info,
        "beacon_block": {"version": version, "block_header": slot(b, s)["block_header"]},
    }))
    .unwrap()
}

fn envelope_request(b: &Value, s: u64, version: &str, envelope: &Value) -> SignRequest {
    serde_json::from_value(json!({
        "type": "EXECUTION_PAYLOAD_ENVELOPE",
        "fork_info": fork_info(b, s),
        "execution_payload_envelope": {"version": version, "data": envelope},
    }))
    .unwrap()
}

fn hex_bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}

/// Verifies the devnet's signature over `root` with the proposer's key.
fn verify(b: &Value, s: u64, signature: &str, root: &[u8; 32]) -> bool {
    let pk =
        blst::min_pk::PublicKey::from_bytes(&hex_bytes(&slot(b, s)["proposer_pubkey"])).unwrap();
    let sig = blst::min_pk::Signature::from_bytes(&hex_bytes(&slot(b, s)[signature])).unwrap();
    sig.verify(true, root, DST, &[], &pk, true) == blst::BLST_ERROR::BLST_SUCCESS
}

fn prepare(req: &SignRequest) -> Result<signing::Prepared, PrepareError> {
    signing::prepare(req, &network(), &Policy::default())
}

#[test]
fn devnet_config() {
    let n = network();
    let gloas = n.fork_at_epoch(0).unwrap();
    assert_eq!(
        (gloas.name, hex::encode(gloas.version)),
        (ForkName::Gloas, "80389525".into())
    );
    assert_eq!(
        n.fork_at_epoch(HEZE_EPOCH - 1).unwrap().name,
        ForkName::Gloas
    );
    let heze = n.fork_at_epoch(HEZE_EPOCH).unwrap();
    assert_eq!(
        (heze.name, hex::encode(heze.version)),
        (ForkName::Heze, "90389525".into())
    );
    assert_eq!(n.fork_at_slot(639).unwrap().name, ForkName::Gloas);
    assert_eq!(n.fork_at_slot(640).unwrap().name, ForkName::Heze);
    assert_eq!(n.slot_duration_ms, 12_000);
    assert!(!n.is_public());
}

#[test]
fn block_headers_verify() {
    let b = blocks();
    for (s, version) in [(639, "GLOAS"), (640, "HEZE"), (641, "HEZE")] {
        let p = prepare(&block_request(&b, s, version, fork_info(&b, s))).unwrap();
        assert!(
            verify(&b, s, "block_signature", &p.signing_root),
            "block {s}"
        );
        let Some(signing::SlashingCheck::Block { block_root, .. }) = p.slashing else {
            panic!("block {s}: no block slashing check");
        };
        assert_eq!(
            format!("0x{}", hex::encode(block_root)),
            slot(&b, s)["block_root"]
        );
    }
    // The last Gloas block signed with the post-fork fork_info a node has
    // once it has crossed the fork: slot 639 is before fork.epoch, so the
    // previous (Gloas) version is used and the root is unchanged.
    let after = fork_info(&b, 640);
    let p = prepare(&block_request(&b, 639, "GLOAS", after)).unwrap();
    assert!(verify(&b, 639, "block_signature", &p.signing_root));
}

#[test]
fn envelopes_verify() {
    let b = blocks();
    for (s, version, registrations) in [
        (639, "GLOAS", None),
        (640, "HEZE", Some(19)),
        (641, "HEZE", Some(0)),
    ] {
        let env = &slot(&b, s)["envelope"];
        assert_eq!(slot(&b, s)["envelope_version"], version.to_lowercase());
        assert_eq!(
            env["execution_requests"]["validator_pq_registrations"]
                .as_array()
                .map(Vec::len),
            registrations,
            "slot {s}"
        );
        let p = prepare(&envelope_request(&b, s, version, env)).unwrap();
        assert!(
            verify(&b, s, "envelope_signature", &p.signing_root),
            "envelope {s}"
        );
        // The check can fail: the block's signature is over another root.
        assert!(
            !verify(&b, s, "block_signature", &p.signing_root),
            "envelope {s}"
        );
        assert_eq!(
            p.slashing,
            Some(signing::SlashingCheck::OwnBlockPayload {
                slot: s,
                block_root: hex_bytes(&slot(&b, s)["block_root"]).try_into().unwrap(),
            })
        );
    }
}

/// The same requests hashed as the other fork's type give another root, so
/// a signer that hashed Heze requests as Gloas (or the reverse) would sign
/// something no node accepts. Empty lists included.
#[test]
fn request_shape_changes_root() {
    let b = blocks();
    let mut gloas_as_heze = slot(&b, 639)["envelope"].clone();
    gloas_as_heze["execution_requests"]["validator_pq_registrations"] = json!([]);
    gloas_as_heze["execution_requests"]["builder_pq_registrations"] = json!([]);
    let gloas: ExecutionPayloadEnvelope =
        serde_json::from_value(slot(&b, 639)["envelope"].clone()).unwrap();
    let heze: ExecutionPayloadEnvelope = serde_json::from_value(gloas_as_heze).unwrap();
    assert_ne!(
        gloas.execution_requests.root(ForkName::Gloas).unwrap(),
        heze.execution_requests.root(ForkName::Heze).unwrap()
    );
    assert_ne!(
        gloas.root(ForkName::Gloas).unwrap(),
        heze.root(ForkName::Heze).unwrap()
    );
    // Each type refuses the other's shape.
    assert!(gloas.root(ForkName::Heze).is_err());
    assert!(heze.root(ForkName::Gloas).is_err());
    assert!(gloas.root(ForkName::Fulu).is_err());
}

#[test]
fn wrong_fork_refused() {
    let b = blocks();
    let invalid = |r: Result<signing::Prepared, PrepareError>, what: &str| match r {
        Err(PrepareError::Invalid(_)) => {}
        other => panic!("{what}: expected Invalid, got {other:?}"),
    };
    let env = |s: u64| slot(&b, s)["envelope"].clone();

    // Version that disagrees with the schedule.
    invalid(
        prepare(&envelope_request(&b, 639, "HEZE", &env(639))),
        "Gloas envelope as HEZE",
    );
    invalid(
        prepare(&envelope_request(&b, 640, "GLOAS", &env(640))),
        "Heze envelope as GLOAS",
    );
    invalid(
        prepare(&envelope_request(&b, 641, "GLOAS", &env(641))),
        "empty Heze envelope as GLOAS",
    );
    invalid(
        prepare(&block_request(&b, 640, "GLOAS", fork_info(&b, 640))),
        "Heze block as GLOAS",
    );
    invalid(
        prepare(&block_request(&b, 639, "HEZE", fork_info(&b, 639))),
        "Gloas block as HEZE",
    );

    // Right version, wrong shape: Heze lists in a Gloas envelope, or a Heze
    // envelope without them.
    let mut e = env(639);
    e["execution_requests"]["validator_pq_registrations"] = json!([]);
    e["execution_requests"]["builder_pq_registrations"] = json!([]);
    invalid(
        prepare(&envelope_request(&b, 639, "GLOAS", &e)),
        "Gloas envelope with Heze lists",
    );
    let mut e = env(641);
    let reqs = e["execution_requests"].as_object_mut().unwrap();
    reqs.remove("validator_pq_registrations");
    reqs.remove("builder_pq_registrations");
    invalid(
        prepare(&envelope_request(&b, 641, "HEZE", &e)),
        "Heze envelope without Heze lists",
    );
    let mut e = env(640);
    e["execution_requests"]
        .as_object_mut()
        .unwrap()
        .remove("builder_pq_registrations");
    invalid(
        prepare(&envelope_request(&b, 640, "HEZE", &e)),
        "Heze envelope missing one list",
    );

    // A Heze envelope moved to a Gloas slot (its slot_number is what the
    // schedule is read at) is a Gloas request with Heze lists.
    let mut e = env(640);
    e["payload"]["slot_number"] = json!("639");
    invalid(
        prepare(&envelope_request(&b, 639, "GLOAS", &e)),
        "Heze lists at a Gloas slot",
    );

    // Other request types new in Gloas follow the schedule into Heze.
    let pref = |s: u64, version: &str| -> SignRequest {
        serde_json::from_value(json!({
            "type": "PROPOSER_PREFERENCES",
            "fork_info": fork_info(&b, s),
            "proposer_preferences": {"version": version, "data": {
                "dependent_root": format!("0x{}", "11".repeat(32)),
                "proposal_slot": s.to_string(),
                "validator_index": "7",
                "fee_recipient": format!("0x{}", "22".repeat(20)),
                "target_gas_limit": "60000000",
            }},
        }))
        .unwrap()
    };
    let ptc = |s: u64, version: &str| -> SignRequest {
        serde_json::from_value(json!({
            "type": "PAYLOAD_ATTESTATION_MESSAGE",
            "fork_info": fork_info(&b, s),
            "payload_attestation_message": {"version": version, "data": {
                "beacon_block_root": format!("0x{}", "33".repeat(32)),
                "slot": s.to_string(),
                "payload_present": true,
                "blob_data_available": true,
            }},
        }))
        .unwrap()
    };
    prepare(&pref(640, "HEZE")).unwrap();
    prepare(&ptc(640, "HEZE")).unwrap();
    prepare(&pref(639, "GLOAS")).unwrap();
    prepare(&ptc(639, "GLOAS")).unwrap();
    invalid(
        prepare(&pref(640, "GLOAS")),
        "preferences for a Heze slot as GLOAS",
    );
    invalid(
        prepare(&ptc(640, "GLOAS")),
        "payload attestation for a Heze slot as GLOAS",
    );
    invalid(
        prepare(&ptc(639, "HEZE")),
        "payload attestation for a Gloas slot as HEZE",
    );

    // Proposer preferences for the first Heze slot, signed in the last Gloas
    // epoch, use the Heze version (from the schedule, not fork_info).
    let mut early = pref(640, "HEZE");
    let early_root = prepare(&early).unwrap().signing_root;
    if let signing::SignBody::ProposerPreferences { fork_info, .. } = &mut early.body {
        *fork_info = serde_json::from_value(self::fork_info(&b, 639)).unwrap();
    }
    assert_eq!(prepare(&early).unwrap().signing_root, early_root);
}
