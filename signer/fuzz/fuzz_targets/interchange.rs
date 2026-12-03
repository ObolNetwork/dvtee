//! An EIP-3076 interchange imported into a fresh slashing database (on
//! tmpfs when available). Import must not panic; an accepted import must
//! export, and the export must import again and export identically.
#![no_main]

use dvtee::slashing::SlashingDb;
use libfuzzer_sys::fuzz_target;

/// The interchange's own genesis validators root, so inputs can get past
/// the root check; zeros if it has none.
fn gvr(data: &[u8]) -> [u8; 32] {
    serde_json::from_slice::<serde_json::Value>(data)
        .ok()
        .and_then(|v| {
            let s = v["metadata"]["genesis_validators_root"]
                .as_str()?
                .to_string();
            hex::decode(s.trim_start_matches("0x"))
                .ok()?
                .try_into()
                .ok()
        })
        .unwrap_or([0; 32])
}

fn tempdir() -> tempfile::TempDir {
    let shm = std::path::Path::new("/dev/shm");
    if shm.is_dir() {
        tempfile::tempdir_in(shm).expect("tempdir")
    } else {
        tempfile::tempdir().expect("tempdir")
    }
}

fuzz_target!(|data: &[u8]| {
    let root = gvr(data);
    let dir = tempdir();
    let db = SlashingDb::open(dir.path(), root).expect("open");
    if db.import(data).is_err() {
        return;
    }
    let first = db.export().expect("export after an accepted import");
    let first_bytes = serde_json::to_vec(&first).expect("json");

    let dir2 = tempdir();
    let db2 = SlashingDb::open(dir2.path(), root).expect("open");
    db2.import(&first_bytes)
        .expect("an export must import again");
    let second = db2.export().expect("export");
    assert_eq!(first, second, "export -> import -> export changed the data");
});
