//! A Web3Signer sign request body, parsed and prepared on every network the
//! signer knows, plus Hoodi with Gloas at epoch 60000 (the vectors' fork
//! boundary). `prepare` must never panic and must be deterministic.
#![no_main]

use std::sync::LazyLock;

use dvtee::network::Network;
use dvtee::signing::{self, Policy, SignRequest};
use libfuzzer_sys::fuzz_target;

static NETWORKS: LazyLock<Vec<Network>> = LazyLock::new(|| {
    let mut nets = Network::presets();
    let hoodi: Network = "hoodi".parse().expect("hoodi");
    let cfg = include_str!("../../tests/vectors/gloas-config.yaml");
    nets.push(Network::from_config_yaml(cfg, hoodi.genesis_validators_root).expect("gloas config"));
    nets
});

const POLICY: Policy = Policy {
    allow_voluntary_exits: true,
    allow_deposits: true,
};

fuzz_target!(|data: &[u8]| {
    let Ok(req) = serde_json::from_slice::<SignRequest>(data) else {
        return;
    };
    let _ = req.body.type_name();
    for net in NETWORKS.iter() {
        let a = signing::prepare(&req, net, &POLICY);
        let b = signing::prepare(&req, net, &POLICY);
        match (&a, &b) {
            (Ok(x), Ok(y)) => {
                assert_eq!(x.signing_root, y.signing_root, "non-deterministic root");
                assert_eq!(x.kind, y.kind);
                assert_eq!(format!("{:?}", x.slashing), format!("{:?}", y.slashing));
            }
            (Err(x), Err(y)) => assert_eq!(x.to_string(), y.to_string()),
            _ => panic!("prepare is not deterministic: {a:?} vs {b:?}"),
        }
    }
});
