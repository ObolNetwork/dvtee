//! An EIP-2335 keystore: `password \0 json`. Decryption must not panic or
//! abort. KDF costs above a small bound are skipped so the fuzzer keeps its
//! speed; the signer's own caps are tested in keystore.rs.
#![no_main]

use libfuzzer_sys::fuzz_target;

/// Small enough for thousands of runs a second.
fn cheap(json: &str) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
        return true; // fails to parse in decrypt anyway
    };
    let p = &v["crypto"]["kdf"]["params"];
    let num = |k: &str| p[k].as_u64().unwrap_or(0);
    num("n") <= 16 && num("r") <= 8 && num("p") <= 2 && num("c") <= 16
}

fuzz_target!(|data: &[u8]| {
    let (password, json) = match data.iter().position(|&b| b == 0) {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (&b"pw"[..], data),
    };
    let (Ok(password), Ok(json)) = (std::str::from_utf8(password), std::str::from_utf8(json))
    else {
        return;
    };
    if !cheap(json) {
        return;
    }
    if let Ok(sk) = dvtee::keystore::decrypt(json, password) {
        // A decrypted key must sign.
        let _ = sk.sign(&[0u8; 32]);
    }
});
