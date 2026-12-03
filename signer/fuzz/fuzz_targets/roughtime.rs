//! A Roughtime response, verified against a fixed request and server key
//! (the seeds are real responses from the in-tree test server with the same
//! keys). Decoding and verification must not panic.
#![no_main]

use std::sync::LazyLock;

use dvtee::roughtime;
use libfuzzer_sys::fuzz_target;

/// Must match `make-seeds`.
const ROOT_SEED: [u8; 32] = [1; 32];
const ONLINE_SEED: [u8; 32] = [2; 32];
const NONCE: [u8; 32] = [3; 32];

static KEY_AND_REQUEST: LazyLock<([u8; 32], Vec<u8>)> = LazyLock::new(|| {
    let server =
        roughtime::testing::Server::from_seeds(ROOT_SEED, ONLINE_SEED, roughtime::VERSION_DRAFT_12);
    let key = server.public_key();
    (key, roughtime::request(&NONCE, &key))
});

fuzz_target!(|data: &[u8]| {
    let (key, request) = &*KEY_AND_REQUEST;
    let _ = roughtime::decode(data);
    if let Ok(reading) = roughtime::verify(request, &NONCE, data, key) {
        // A verified reading has a sane radius ordering.
        let _ = reading.midpoint.checked_sub(u64::from(reading.radius));
    }
});
