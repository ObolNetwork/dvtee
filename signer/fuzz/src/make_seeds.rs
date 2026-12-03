//! Writes the seed corpora into `corpus/<target>/` from the repo's test
//! vectors and in-tree test helpers. Run from `signer/fuzz`:
//! `cargo run --bin make-seeds`. Deterministic: rerunning rewrites the same
//! files.

use std::fs;
use std::path::{Path, PathBuf};

use dvtee::keystore::SecretKey;
use dvtee::roughtime;

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/vectors")
}

fn write(target: &str, name: &str, bytes: &[u8]) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("corpus")
        .join(target);
    fs::create_dir_all(&dir).expect("corpus dir");
    fs::write(dir.join(name), bytes).expect("write seed");
}

fn sign_requests() {
    let v: serde_json::Value =
        serde_json::from_slice(&fs::read(vectors().join("signing_vectors.json")).unwrap()).unwrap();
    for vec in v["vectors"].as_array().unwrap() {
        let name = vec["name"].as_str().unwrap();
        write(
            "sign_request",
            &format!("vector-{name}.json"),
            vec["request"].to_string().as_bytes(),
        );
    }
    let ex: serde_json::Value = serde_json::from_slice(
        &fs::read(vectors().join("web3signer-gloas-examples.json")).unwrap(),
    )
    .unwrap();
    for (name, req) in ex["examples"].as_object().unwrap() {
        let file: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        write(
            "sign_request",
            &format!("web3signer-{file}.json"),
            req.to_string().as_bytes(),
        );
    }
}

fn cluster_locks() {
    for e in fs::read_dir(vectors().join("cluster-lock")).unwrap() {
        let p = e.unwrap().path();
        write(
            "cluster_lock",
            p.file_name().unwrap().to_str().unwrap(),
            &fs::read(&p).unwrap(),
        );
    }
}

fn interchanges() {
    let hoodi = "0x212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f";
    let pk = format!(
        "0x{}",
        hex::encode(SecretKey::from_bytes(&[1; 32]).unwrap().public_key())
    );
    let root = format!("0x{}", "11".repeat(32));
    let seeds = [
        serde_json::json!({"metadata": {"interchange_format_version": "5", "genesis_validators_root": hoodi},
            "data": []}),
        serde_json::json!({"metadata": {"interchange_format_version": "5", "genesis_validators_root": hoodi},
            "data": [{"pubkey": pk, "signed_blocks": [{"slot": "1000", "signing_root": root}],
                "signed_attestations": [{"source_epoch": "30", "target_epoch": "31", "signing_root": root}]}]}),
        serde_json::json!({"metadata": {"interchange_format_version": "5", "genesis_validators_root": hoodi},
            "data": [{"pubkey": pk, "signed_blocks": [{"slot": "5"}, {"slot": "3"}],
                "signed_attestations": [{"source_epoch": "1", "target_epoch": "2"}, {"source_epoch": "0", "target_epoch": "9"}]}]}),
    ];
    for (i, s) in seeds.iter().enumerate() {
        write(
            "interchange",
            &format!("seed-{i}.json"),
            s.to_string().as_bytes(),
        );
    }
}

fn keystores() {
    for i in 1..=3u8 {
        let sk = SecretKey::from_bytes(&[i; 32]).unwrap();
        let mut seed = b"pw\0".to_vec();
        seed.extend(dvtee::fuzz::cheap_keystore(&sk, "pw").as_bytes());
        write("keystore", &format!("cheap-{i}"), &seed);
    }
    // The repo's real keystores use the EIP-2335 default cost; the target
    // skips them, but they seed the JSON shape.
    for e in fs::read_dir(vectors().join("keystores")).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "json") {
            write(
                "keystore",
                p.file_name().unwrap().to_str().unwrap(),
                &fs::read(&p).unwrap(),
            );
        }
    }
}

fn roughtime_responses() {
    // Must match fuzz_targets/roughtime.rs.
    let nonce = [3u8; 32];
    for (i, version) in [roughtime::VERSION_DRAFT_12, roughtime::VERSION_DRAFT_11]
        .into_iter()
        .enumerate()
    {
        let server = roughtime::testing::Server::from_seeds([1; 32], [2; 32], version);
        let request = roughtime::request(&nonce, &server.public_key());
        for index in 0..2 {
            let resp = server.respond(&request, 1_800_000_000, 5, index);
            write("roughtime", &format!("v{i}-index{index}"), &resp);
        }
    }
}

fn ssz() {
    for (i, s) in [
        &b""[..],
        &[0],
        &[1],
        &[0xff; 33],
        &[0x80; 65],
        &[7, 1, 2, 3, 4],
    ]
    .iter()
    .enumerate()
    {
        write("ssz", &format!("seed-{i}"), s);
    }
}

fn auth_files() {
    let token = "a".repeat(40);
    let fp = "AB:".repeat(31) + "AB";
    let seeds = [
        format!(
            "# tokens\nvc {token}\nops {}b exit,deposit\n",
            "b".repeat(40)
        ),
        format!("charon {token} import\n"),
        format!("vc-node0 {fp} duties\nops {} exit\n", "cd".repeat(32)),
        format!("{fp}\n"),
    ];
    for (i, s) in seeds.iter().enumerate() {
        write("auth_files", &format!("seed-{i}"), s.as_bytes());
    }
}

fn main() {
    sign_requests();
    cluster_locks();
    interchanges();
    keystores();
    roughtime_responses();
    ssz();
    auth_files();
    eprintln!(
        "seed corpora written to {}/corpus",
        env!("CARGO_MANIFEST_DIR")
    );
}
