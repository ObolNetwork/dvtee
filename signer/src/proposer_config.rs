//! Charon v2's operator-signed proposer config
//! (`.charon/vc-config/proposer-config.json`), verified exactly as charon
//! verifies it (`cluster/proposerconfig` in charon v2.0.0-rc5).
//!
//! The document carries the cluster's proposer settings: a default fee
//! recipient, gas limit and direct builders, plus per-validator fee
//! recipients. Revision 0 is unsigned: each charon derives it from the lock and
//! its own flags, so the host controls it and the signer ignores it. A later
//! revision is valid only with signatures from at least the lock's threshold
//! of distinct operators, each a recoverable secp256k1 signature
//! (`[R || S || V]`, 65 bytes) of the revision hash by the key in that
//! operator's ENR. The revision hash is the SSZ hash tree root of
//!
//! ```text
//! Document { version: ByteList[16], lock_hash: Bytes32, revision: uint64,
//!            default_config: Settings,
//!            proposer_config: List[Entry, 65536] sorted by DV pubkey }
//! Settings { fee_recipient: ByteList[20], gas_limit: uint64, builder: List[Builder, 1] }
//! Builder  { min_bid: uint64, builder_boost_factor: uint64,
//!            max_execution_payment: uint64, builders: List[ByteList[2048], 32] (URLs) }
//! Entry    { pubkey: Bytes48 (DV pubkey), fee_recipient: Bytes20 }
//! ```
//!
//! On disk charon keys `proposer_config` by the node's own pubshares; between
//! operators it is keyed by DV pubkeys. Both forms are accepted here.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use serde::Deserialize;

use crate::lock::ClusterLock;
use crate::ssz::{self, Root};

/// The schema version charon writes; any `v1.x.y` is accepted, as charon does.
const VERSION_MAJOR: &str = "v1";
const MAX_VERSION: usize = 16;
const MAX_ENTRIES: usize = 65536;
const MAX_BUILDERS: usize = 32;
/// charon `core.MaxBuilderURLSize`.
const MAX_BUILDER_URL: usize = 2048;
/// Upper bound on the JSON size accepted from a file or the API.
pub const MAX_JSON_BYTES: usize = 16 * 1024 * 1024;

#[derive(Deserialize)]
struct DocumentJson {
    version: String,
    lock_hash: String,
    revision: u64,
    #[serde(default)]
    revision_hash: String,
    #[serde(default)]
    proposer_config: Option<BTreeMap<String, SettingsJson>>,
    default_config: SettingsJson,
    #[serde(default)]
    signatures: Option<Vec<SignatureJson>>,
}

#[derive(Deserialize, Default, Clone)]
struct SettingsJson {
    #[serde(default)]
    fee_recipient: String,
    #[serde(default)]
    gas_limit: String,
    #[serde(default)]
    builder: Option<BuilderJson>,
}

#[derive(Deserialize, Clone)]
struct BuilderJson {
    #[serde(default)]
    min_bid: String,
    #[serde(default)]
    builder_boost_factor: String,
    #[serde(default)]
    max_execution_payment: String,
    #[serde(default)]
    builders: Option<Vec<BuilderEntryJson>>,
}

#[derive(Deserialize, Clone)]
struct BuilderEntryJson {
    url: String,
    #[serde(default)]
    min_bid: String,
    #[serde(default)]
    builder_boost_factor: String,
    #[serde(default)]
    max_execution_payment: String,
}

#[derive(Deserialize)]
struct SignatureJson {
    operator: i64,
    signature: String,
}

/// The direct builder settings of a signed revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Builders {
    pub min_bid: u64,
    pub builder_boost_factor: u64,
    pub max_execution_payment: u64,
    pub urls: Vec<String>,
}

/// A proposer config revision signed by a threshold of the lock's operators.
#[derive(Clone, Debug)]
pub struct ProposerConfig {
    pub revision: u64,
    pub hash: Root,
    /// Operator indexes that signed, ascending.
    pub signers: Vec<usize>,
    pub gas_limit: u64,
    pub builders: Option<Builders>,
    default_fee_recipient: Option<[u8; 20]>,
    fee_recipients: BTreeMap<[u8; 48], [u8; 20]>,
}

/// A parsed and verified document.
#[derive(Clone, Debug)]
pub enum Verified {
    /// Revision 0: unsigned, controlled by the host, never pinned.
    Unsigned {
        hash: Root,
    },
    Signed(ProposerConfig),
}

impl ProposerConfig {
    /// The fee recipient the operators set for a validator (by DV pubkey), if
    /// any: its own entry, else the default. `None` means the document sets
    /// none (v1.0/v1.1 locks), and the lock's applies.
    pub fn fee_recipient(&self, validator: &[u8; 48]) -> Option<[u8; 20]> {
        self.fee_recipients
            .get(validator)
            .copied()
            .or(self.default_fee_recipient)
    }

    /// `revision:0x<hash>`, as logged.
    pub fn name(&self) -> String {
        format!("{}:0x{}", self.revision, hex::encode(self.hash))
    }
}

fn invalid(msg: impl Into<String>) -> String {
    format!("proposer config invalid: {}", msg.into())
}

/// 0x hex of exactly `N` bytes, in either case (charon `from0xHex`).
fn hex_exact<const N: usize>(s: &str, field: &str) -> Result<[u8; N], String> {
    let h = s
        .strip_prefix("0x")
        .ok_or_else(|| invalid(format!("{field}: missing 0x")))?;
    hex::decode(h)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| invalid(format!("{field}: not {N} bytes of hex")))
}

fn hex_any(s: &str, field: &str) -> Result<Vec<u8>, String> {
    hex::decode(s.strip_prefix("0x").unwrap_or(s)).map_err(|_| invalid(format!("{field}: not hex")))
}

/// A uint64 carried as a canonical decimal string (charon `putUint64String`).
fn canonical_u64(s: &str, field: &str) -> Result<u64, String> {
    let v: u64 = s
        .parse()
        .map_err(|_| invalid(format!("{field}: not a decimal number")))?;
    if v.to_string() != s {
        return Err(invalid(format!("{field}: not a canonical decimal number")));
    }
    Ok(v)
}

fn settings_root(
    fee: &Option<[u8; 20]>,
    gas: u64,
    builder: &Option<Builders>,
) -> Result<Root, String> {
    let fee_root = ssz::byte_list(fee.as_ref().map_or(&[][..], |f| &f[..]), 20)?;
    let builder_root = match builder {
        None => ssz::mix_in_length(&ssz::merkleize(&[], Some(1)), 0),
        Some(b) => {
            let urls = b
                .urls
                .iter()
                .map(|u| ssz::byte_list(u.as_bytes(), MAX_BUILDER_URL))
                .collect::<Result<Vec<_>, _>>()?;
            let urls_root =
                ssz::mix_in_length(&ssz::merkleize(&urls, Some(MAX_BUILDERS)), urls.len());
            let root = ssz::container(&[
                ssz::uint64(b.min_bid),
                ssz::uint64(b.builder_boost_factor),
                ssz::uint64(b.max_execution_payment),
                urls_root,
            ]);
            ssz::mix_in_length(&ssz::merkleize(&[root], Some(1)), 1)
        }
    };
    Ok(ssz::container(&[fee_root, ssz::uint64(gas), builder_root]))
}

/// The revision hash (charon `hashDocument`).
fn revision_hash(
    version: &str,
    lock_hash: &Root,
    revision: u64,
    default_fee: &Option<[u8; 20]>,
    gas: u64,
    builder: &Option<Builders>,
    entries: &BTreeMap<[u8; 48], [u8; 20]>,
) -> Result<Root, String> {
    let entry_roots: Vec<Root> = entries
        .iter()
        .map(|(pk, fee)| ssz::container(&[ssz::bytes_vector(pk), ssz::bytes_vector(fee)]))
        .collect();
    Ok(ssz::container(&[
        ssz::byte_list(version.as_bytes(), MAX_VERSION)?,
        *lock_hash,
        ssz::uint64(revision),
        settings_root(default_fee, gas, builder)?,
        ssz::mix_in_length(
            &ssz::merkleize(&entry_roots, Some(MAX_ENTRIES)),
            entries.len(),
        ),
    ]))
}

/// Parses `json` and verifies it against the pinned lock as charon's
/// `Verify` does. `operator_index` is this signer's operator, whose pubshares
/// key the on-disk form.
pub fn verify(json: &[u8], lock: &ClusterLock, operator_index: usize) -> Result<Verified, String> {
    if json.len() > MAX_JSON_BYTES {
        return Err(invalid(format!("larger than {MAX_JSON_BYTES} bytes")));
    }
    let d: DocumentJson =
        serde_json::from_slice(json).map_err(|e| invalid(format!("not a proposer config: {e}")))?;

    let lock_hash = hex_any(&d.lock_hash, "lock_hash")?;
    if lock_hash.len() != 32 {
        return Err(invalid("malformed lock hash"));
    }
    if lock_hash != lock.lock_hash {
        return Err(format!(
            "proposer config is for lock 0x{}, not the pinned lock 0x{}",
            hex::encode(&lock_hash),
            hex::encode(lock.lock_hash)
        ));
    }
    if d.version.split('.').next() != Some(VERSION_MAJOR) {
        return Err(invalid(format!("unsupported version {:?}", d.version)));
    }

    // Keys: this node's pubshares (on disk) or DV pubkeys (exchanged form).
    let mut by_key: BTreeMap<String, [u8; 48]> = BTreeMap::new();
    for v in &lock.validators {
        by_key.insert(format!("0x{}", hex::encode(v.pubkey)), v.pubkey);
        if let Some(share) = v.public_shares.get(operator_index) {
            by_key.insert(format!("0x{}", hex::encode(share)), v.pubkey);
        }
    }

    let default_fee = if d.default_config.fee_recipient.is_empty() {
        None
    } else {
        if d.default_config.fee_recipient != d.default_config.fee_recipient.to_lowercase() {
            return Err(invalid("default_config fee_recipient is not lowercase"));
        }
        Some(hex_exact::<20>(
            &d.default_config.fee_recipient,
            "fee_recipient",
        )?)
    };
    let gas_limit = canonical_u64(&d.default_config.gas_limit, "gas_limit")?;
    let builders = match &d.default_config.builder {
        None => None,
        Some(b) => {
            let list = b.builders.clone().unwrap_or_default();
            if list.len() > MAX_BUILDERS {
                return Err(invalid("too many builders"));
            }
            let mut urls = Vec::with_capacity(list.len());
            for e in list {
                if !e.min_bid.is_empty()
                    || !e.builder_boost_factor.is_empty()
                    || !e.max_execution_payment.is_empty()
                {
                    return Err(invalid("builder entry sets more than url"));
                }
                if e.url.len() > MAX_BUILDER_URL {
                    return Err(invalid("builder url too long"));
                }
                urls.push(e.url);
            }
            Some(Builders {
                min_bid: canonical_u64(&b.min_bid, "min_bid")?,
                builder_boost_factor: canonical_u64(
                    &b.builder_boost_factor,
                    "builder_boost_factor",
                )?,
                max_execution_payment: canonical_u64(
                    &b.max_execution_payment,
                    "max_execution_payment",
                )?,
                urls,
            })
        }
    };

    let entries_json = d.proposer_config.unwrap_or_default();
    if entries_json.len() > MAX_ENTRIES {
        return Err(invalid("too many proposer_config entries"));
    }
    let mut fee_recipients = BTreeMap::new();
    for (key, s) in &entries_json {
        let pubkey = by_key.get(&key.to_lowercase()).ok_or_else(|| {
            invalid(format!(
                "proposer_config key {key} is not a validator of the lock"
            ))
        })?;
        if !s.gas_limit.is_empty() || s.builder.is_some() {
            return Err(invalid(format!(
                "proposer_config entry {key} sets more than fee_recipient"
            )));
        }
        if s.fee_recipient != s.fee_recipient.to_lowercase() {
            return Err(invalid(format!(
                "proposer_config entry {key} fee_recipient is not lowercase"
            )));
        }
        if s.fee_recipient == d.default_config.fee_recipient {
            return Err(invalid(format!(
                "proposer_config entry {key} repeats the default fee_recipient"
            )));
        }
        let fee = hex_exact::<20>(&s.fee_recipient, "fee_recipient")?;
        if fee_recipients.insert(*pubkey, fee).is_some() {
            return Err(invalid(format!(
                "proposer_config lists validator 0x{} twice",
                hex::encode(pubkey)
            )));
        }
    }

    let hash = revision_hash(
        &d.version,
        &lock.lock_hash,
        d.revision,
        &default_fee,
        gas_limit,
        &builders,
        &fee_recipients,
    )?;
    if !d.revision_hash.is_empty() && hex_any(&d.revision_hash, "revision_hash")? != hash {
        return Err(invalid("content was modified, revision hash mismatch"));
    }

    let sigs = d.signatures.unwrap_or_default();
    if d.revision == 0 {
        if !sigs.is_empty() {
            return Err(invalid("revision 0 must have no signatures"));
        }
        return Ok(Verified::Unsigned { hash });
    }
    if (sigs.len() as u64) < lock.threshold {
        return Err(invalid(format!(
            "{} signatures, the lock's threshold is {}",
            sigs.len(),
            lock.threshold
        )));
    }
    let mut signers = BTreeSet::new();
    for s in &sigs {
        let op = usize::try_from(s.operator)
            .ok()
            .filter(|o| *o < lock.operator_enrs.len())
            .ok_or_else(|| invalid(format!("operator index {} out of range", s.operator)))?;
        if !signers.insert(op) {
            return Err(invalid(format!("duplicate signature of operator {op}")));
        }
        let key = enr_pubkey(&lock.operator_enrs[op])
            .map_err(|e| invalid(format!("operator {op} ENR: {e}")))?;
        let sig = hex_any(&s.signature, "signature")?;
        verify_65(&key, &hash, &sig)
            .map_err(|e| invalid(format!("signature of operator {op}: {e}")))?;
    }

    Ok(Verified::Signed(ProposerConfig {
        revision: d.revision,
        hash,
        signers: signers.into_iter().collect(),
        gas_limit,
        builders,
        default_fee_recipient: default_fee,
        fee_recipients,
    }))
}

/// charon `k1util.Verify65`: recovers the key from a `[R || S || V]`
/// signature of `hash` (V in 0, 1, 27 or 28) and compares it.
fn verify_65(key: &VerifyingKey, hash: &Root, sig: &[u8]) -> Result<(), String> {
    if sig.len() != 65 {
        return Err("not 65 bytes".into());
    }
    let v = match sig[64] {
        0 | 27 => 0,
        1 | 28 => 1,
        _ => return Err("invalid recovery id".into()),
    };
    let s = Signature::from_slice(&sig[..64]).map_err(|_| "malformed signature".to_string())?;
    let id = RecoveryId::from_byte(v).ok_or("invalid recovery id")?;
    let recovered = VerifyingKey::recover_from_prehash(hash, &s, id)
        .map_err(|_| "does not recover".to_string())?;
    if &recovered == key {
        Ok(())
    } else {
        Err("does not verify".into())
    }
}

/// The secp256k1 public key of an ENR (`enr:` + base64url RLP). The record's
/// own signature is not checked: the lock hash already covers the ENR.
pub fn enr_pubkey(enr: &str) -> Result<VerifyingKey, String> {
    let b64 = enr.strip_prefix("enr:").ok_or("missing enr: prefix")?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(b64.trim_end_matches('='))
        .map_err(|_| "invalid base64")?;
    let items = rlp_bytes_list(&raw)?;
    if items.len() < 4 || items.len() % 2 != 0 {
        return Err("invalid record".into());
    }
    let mut key = None;
    for kv in items[2..].chunks(2) {
        if kv[0] == b"secp256k1" {
            if key.is_some() {
                return Err("duplicate secp256k1 key".into());
            }
            key = Some(
                VerifyingKey::from_sec1_bytes(kv[1]).map_err(|_| "invalid secp256k1 public key")?,
            );
        }
    }
    key.ok_or_else(|| "missing secp256k1 public key".into())
}

/// Decodes an RLP list whose items are all byte strings.
fn rlp_bytes_list(b: &[u8]) -> Result<Vec<&[u8]>, String> {
    let (body, rest) = rlp_item(b, true)?;
    if !rest.is_empty() {
        return Err("trailing bytes after rlp list".into());
    }
    let mut out = Vec::new();
    let mut cur = body;
    while !cur.is_empty() {
        let (item, rest) = rlp_item(cur, false)?;
        out.push(item);
        cur = rest;
    }
    Ok(out)
}

/// One RLP item: its payload and the bytes after it. `list` says which kind
/// is expected.
fn rlp_item(b: &[u8], list: bool) -> Result<(&[u8], &[u8]), String> {
    let first = *b.first().ok_or("empty rlp")?;
    let (offset, len) = match (first, list) {
        (0x00..=0x7f, false) => return Ok((&b[..1], &b[1..])),
        (0x80..=0xb7, false) => (1, (first - 0x80) as usize),
        (0xb8..=0xbf, false) => long_len(b, (first - 0xb7) as usize)?,
        (0xc0..=0xf7, true) => (1, (first - 0xc0) as usize),
        (0xf8..=0xff, true) => long_len(b, (first - 0xf7) as usize)?,
        _ => return Err("unexpected rlp item kind".into()),
    };
    let end = offset.checked_add(len).ok_or("rlp length overflow")?;
    if end > b.len() {
        return Err("rlp item exceeds input".into());
    }
    Ok((&b[offset..end], &b[end..]))
}

fn long_len(b: &[u8], n: usize) -> Result<(usize, usize), String> {
    if n > 4 || b.len() < 1 + n {
        return Err("bad rlp length".into());
    }
    let mut len = 0usize;
    for &x in &b[1..1 + n] {
        len = len << 8 | x as usize;
    }
    Ok((1 + n, len))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::path::PathBuf;

    fn dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/proposer-config")
    }

    pub(crate) fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(dir().join(name)).unwrap()
    }

    pub(crate) fn lock() -> ClusterLock {
        let l = ClusterLock::parse(&fixture("cluster-lock.json")).unwrap();
        l.verify_aggregate().unwrap();
        l
    }

    fn signed(name: &str) -> ProposerConfig {
        match verify(&fixture(name), &lock(), 0).unwrap() {
            Verified::Signed(c) => c,
            Verified::Unsigned { .. } => panic!("{name} is unsigned"),
        }
    }

    /// Revision hashes as charon v2.0.0-rc5 computes them
    /// (charon-golden.go.txt).
    #[test]
    fn hashes_match_charon() {
        let want = |s: &str| -> Root { hex::decode(s).unwrap().try_into().unwrap() };
        match verify(&fixture("rev0.node0.json"), &lock(), 0).unwrap() {
            Verified::Unsigned { hash } => assert_eq!(
                hash,
                want("63ede0a1a53e2711b717e479d54089319b68910c53f6ac228e6aef35b816d753")
            ),
            Verified::Signed(_) => panic!("rev0 is unsigned"),
        }
        assert_eq!(
            signed("rev1.node0.json").hash,
            want("01902080554e4ebd031564330eedf4278c1774e4206f3a5efe031ef9ebce15ff")
        );
        let r2 = signed("rev2.node0.json");
        assert_eq!(
            r2.hash,
            want("a5674bfbea5faeaac5bb7e91a39b3e2d432d60ce1dc75e383d64c3c1c6fa8daf")
        );
        // The exchanged form, keyed by DV pubkeys, is the same document.
        assert_eq!(signed("rev2.pubkeys.json").hash, r2.hash);
    }

    #[test]
    fn signed_revisions_verify_and_carry_their_settings() {
        let l = lock();
        let c = signed("rev1-create.node0.json");
        assert_eq!(
            (c.revision, c.signers.clone(), c.gas_limit),
            (1, vec![0, 1, 2, 3], 200_000_000)
        );
        assert!(c.builders.is_none());

        let r2 = signed("rev2.node0.json");
        assert_eq!(
            (r2.revision, r2.signers.clone(), r2.gas_limit),
            (2, vec![0, 1, 3], 200_000_000)
        );
        let b = r2.builders.clone().unwrap();
        assert_eq!(
            b.urls,
            vec![
                "https://builder-a.example.org",
                "https://builder-b.example.org/v1"
            ]
        );
        assert_eq!(
            (b.min_bid, b.builder_boost_factor, b.max_execution_payment),
            (1000, 90, 5_000_000)
        );
        let dead = hex_exact::<20>("0x000000000000000000000000000000000000dead", "x").unwrap();
        let ones = [0x11u8; 20];
        assert_eq!(r2.fee_recipient(&l.validators[0].pubkey), Some(dead));
        assert_eq!(r2.fee_recipient(&l.validators[1].pubkey), Some(ones));
        assert_eq!(r2.fee_recipient(&l.validators[2].pubkey), Some(dead));
    }

    #[test]
    fn invalid_documents_are_refused() {
        let l = lock();
        let refused = |json: &[u8], want: &str| {
            let e = verify(json, &l, 0).unwrap_err();
            assert!(e.contains(want), "{e} should mention {want}");
        };
        refused(&fixture("rev3-two-sigs.pubkeys.json"), "threshold is 3");

        let edit = |name: &str, f: &dyn Fn(&mut serde_json::Value)| {
            let mut v: serde_json::Value = serde_json::from_slice(&fixture(name)).unwrap();
            f(&mut v);
            serde_json::to_vec(&v).unwrap()
        };
        // A tampered gas limit no longer hashes to the signed revision hash.
        refused(
            &edit("rev2.node0.json", &|v| {
                v["default_config"]["gas_limit"] = "30000000".into()
            }),
            "revision hash mismatch",
        );
        // Without the stored hash, the signatures don't verify instead.
        refused(
            &edit("rev2.node0.json", &|v| {
                v["default_config"]["gas_limit"] = "30000000".into();
                v["revision_hash"] = "".into();
            }),
            "does not verify",
        );
        refused(
            &edit("rev2.node0.json", &|v| {
                v["lock_hash"] = format!("0x{}", "11".repeat(32)).into()
            }),
            "not the pinned lock",
        );
        refused(
            &edit("rev2.node0.json", &|v| {
                let s = v["signatures"][1].clone();
                v["signatures"][2] = s;
            }),
            "duplicate signature",
        );
        refused(
            &edit("rev0.node0.json", &|v| {
                v["signatures"] = serde_json::json!([{"operator": 0, "signature": "0x00"}])
            }),
            "revision 0 must have no signatures",
        );
        refused(
            &edit("rev1.node0.json", &|v| v["version"] = "v2.0.0".into()),
            "unsupported version",
        );
        refused(
            &edit("rev2.node0.json", &|v| {
                v["default_config"]["builder"]["builders"][0]["min_bid"] = "5".into()
            }),
            "builder entry sets more than url",
        );
        refused(
            &edit("rev1.node0.json", &|v| {
                v["default_config"]["gas_limit"] = "060000000".into()
            }),
            "canonical",
        );
        // Another operator's pubshares don't key this node's file.
        let e = verify(&fixture("rev2.node0.json"), &l, 1).unwrap_err();
        assert!(e.contains("not a validator of the lock"), "{e}");
    }

    #[test]
    fn rlp_and_enr() {
        let l = lock();
        for enr in &l.operator_enrs {
            enr_pubkey(enr).unwrap();
        }
        assert!(enr_pubkey("enr:-test-0").is_err());
        assert!(rlp_bytes_list(&[0xc3, 0x82, 0x01]).is_err());
        assert_eq!(
            rlp_bytes_list(&[0xc3, 0x01, 0x81, 0x80]).unwrap(),
            vec![&[1u8][..], &[0x80u8][..]]
        );
    }
}
