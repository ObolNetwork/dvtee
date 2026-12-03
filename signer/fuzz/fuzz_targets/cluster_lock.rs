//! A cluster lock from bytes: parse (hashes and shape), the aggregate
//! signature check, and locating shares. None of it may panic, and a parsed
//! lock must locate each validator's shares at the right operator index.
#![no_main]

use dvtee::lock::ClusterLock;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(lock) = ClusterLock::parse(data) else {
        return;
    };
    let _ = lock.verify_aggregate();
    let _ = lock.locate(&[]);
    let operators = lock.validators.first().map_or(0, |v| v.public_shares.len());
    for i in 0..operators {
        let keys: Vec<[u8; 48]> = lock
            .validators
            .iter()
            .filter_map(|v| v.public_shares.get(i).copied())
            .collect();
        if let Ok(located) = lock.locate(&keys) {
            // A share can repeat across operators in a malformed lock; the
            // index found must at least hold that share for every key.
            for k in &keys {
                let v = &located.by_share[k];
                assert_eq!(v.public_shares.get(located.operator_index), Some(k));
            }
        }
    }
});
