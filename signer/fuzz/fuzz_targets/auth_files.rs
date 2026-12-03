//! `--auth-token-file` and `knownClients` contents. Parsing must not panic,
//! and a file that parses must list at least one entry.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(n) = dvtee::fuzz::tokens(text) {
        assert!(n > 0);
    }
    if let Ok(n) = dvtee::fuzz::known_clients(text) {
        assert!(n > 0);
    }
});
