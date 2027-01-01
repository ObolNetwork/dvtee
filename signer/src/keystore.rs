//! EIP-2335 keystore decryption and BLS key handling.

use std::collections::BTreeMap;
use std::path::Path;

use aes::cipher::{KeyIvInit, StreamCipher};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;

/// Proof-of-possession ciphersuite used by Ethereum consensus.
const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

#[derive(Debug, thiserror::Error)]
pub enum KeystoreError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed keystore: {0}")]
    Malformed(String),
    #[error("wrong password (checksum mismatch)")]
    BadPassword,
    #[error("unsupported {0}")]
    Unsupported(String),
    #[error("invalid secret key")]
    BadKey,
    #[error("decrypted key does not match keystore pubkey")]
    PubkeyMismatch,
}

#[derive(Deserialize)]
struct Keystore {
    crypto: Crypto,
    #[serde(default)]
    pubkey: Option<String>,
    version: u32,
}

#[derive(Deserialize)]
struct Module<P> {
    function: String,
    params: P,
    message: String,
}

#[derive(Deserialize)]
struct Crypto {
    kdf: Module<serde_json::Value>,
    checksum: Module<serde_json::Value>,
    cipher: Module<CipherParams>,
}

#[derive(Deserialize)]
struct CipherParams {
    iv: String,
}

#[derive(Deserialize)]
struct ScryptParams {
    dklen: usize,
    n: u64,
    r: u32,
    p: u32,
    salt: String,
}

#[derive(Deserialize)]
struct Pbkdf2Params {
    dklen: usize,
    c: u32,
    prf: String,
    salt: String,
}

fn unhex(s: &str) -> Result<Vec<u8>, KeystoreError> {
    hex::decode(s.trim_start_matches("0x")).map_err(|e| KeystoreError::Malformed(e.to_string()))
}

/// EIP-2335 password processing: NFKD, then strip C0, C1 and DEL control codes.
fn normalize_password(password: &str) -> Zeroizing<Vec<u8>> {
    let s: String = password
        .nfkd()
        .filter(|c| !matches!(*c as u32, 0x00..=0x1f | 0x7f..=0x9f))
        .collect();
    Zeroizing::new(s.into_bytes())
}

/// Largest derived key accepted. EIP-2335 uses 32 bytes; the cipher and
/// checksum need 32. Without a bound, `dklen` alone could make the signer
/// allocate any amount of memory and abort.
const MAX_DKLEN: usize = 64;
/// Largest scrypt memory, 128 * r * n bytes: 256 MiB, the cost of the
/// EIP-2335 default (n = 2^18, r = 8).
const MAX_SCRYPT_MEMORY: u64 = 256 * 1024 * 1024;
/// Largest scrypt parallelisation; each unit repeats the whole cost.
const MAX_SCRYPT_P: u32 = 16;
/// Largest PBKDF2 iteration count: 16 times the EIP-2335 default (2^18).
const MAX_PBKDF2_C: u32 = 1 << 22;

fn check_dklen(dklen: usize) -> Result<(), KeystoreError> {
    if (32..=MAX_DKLEN).contains(&dklen) {
        Ok(())
    } else {
        Err(KeystoreError::Malformed(format!(
            "dklen must be between 32 and {MAX_DKLEN}"
        )))
    }
}

fn derive_key(
    kdf: &Module<serde_json::Value>,
    password: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    let malformed = |e: serde_json::Error| KeystoreError::Malformed(format!("kdf params: {e}"));
    match kdf.function.as_str() {
        "scrypt" => {
            let p: ScryptParams = serde_json::from_value(kdf.params.clone()).map_err(malformed)?;
            if !p.n.is_power_of_two() || p.n < 2 {
                return Err(KeystoreError::Malformed(
                    "scrypt n must be a power of two".into(),
                ));
            }
            check_dklen(p.dklen)?;
            let memory = 128u64
                .checked_mul(u64::from(p.r))
                .and_then(|m| m.checked_mul(p.n));
            if !memory.is_some_and(|m| m <= MAX_SCRYPT_MEMORY) || p.p > MAX_SCRYPT_P {
                return Err(KeystoreError::Unsupported(format!(
                    "scrypt cost above n * r = 2^21 or p = {MAX_SCRYPT_P}"
                )));
            }
            // scrypt 0.12 takes the output length from the buffer.
            let params = scrypt::Params::new(p.n.trailing_zeros() as u8, p.r, p.p)
                .map_err(|e| KeystoreError::Malformed(format!("scrypt params: {e}")))?;
            let mut dk = Zeroizing::new(vec![0u8; p.dklen]);
            scrypt::scrypt(password, &unhex(&p.salt)?, &params, &mut dk)
                .map_err(|e| KeystoreError::Malformed(format!("scrypt: {e}")))?;
            Ok(dk)
        }
        "pbkdf2" => {
            let p: Pbkdf2Params = serde_json::from_value(kdf.params.clone()).map_err(malformed)?;
            if p.prf != "hmac-sha256" {
                return Err(KeystoreError::Unsupported(format!("pbkdf2 prf {}", p.prf)));
            }
            check_dklen(p.dklen)?;
            if p.c > MAX_PBKDF2_C {
                return Err(KeystoreError::Unsupported(format!(
                    "pbkdf2 iteration count above {MAX_PBKDF2_C}"
                )));
            }
            let mut dk = Zeroizing::new(vec![0u8; p.dklen]);
            pbkdf2::pbkdf2_hmac::<Sha256>(password, &unhex(&p.salt)?, p.c, &mut dk);
            Ok(dk)
        }
        other => Err(KeystoreError::Unsupported(format!("kdf {other}"))),
    }
}

/// Decrypts an EIP-2335 keystore and returns the BLS secret key.
pub fn decrypt(json: &str, password: &str) -> Result<SecretKey, KeystoreError> {
    let ks: Keystore =
        serde_json::from_str(json).map_err(|e| KeystoreError::Malformed(e.to_string()))?;
    if ks.version != 4 {
        return Err(KeystoreError::Unsupported(format!(
            "keystore version {}",
            ks.version
        )));
    }
    let c = &ks.crypto;
    if c.checksum.function != "sha256" {
        return Err(KeystoreError::Unsupported(format!(
            "checksum {}",
            c.checksum.function
        )));
    }
    if c.cipher.function != "aes-128-ctr" {
        return Err(KeystoreError::Unsupported(format!(
            "cipher {}",
            c.cipher.function
        )));
    }

    let dk = derive_key(&c.kdf, &normalize_password(password))?;
    if dk.len() < 32 {
        return Err(KeystoreError::Malformed("dklen must be at least 32".into()));
    }
    let ciphertext = unhex(&c.cipher.message)?;

    let mut h = Sha256::new();
    h.update(&dk[16..32]);
    h.update(&ciphertext);
    let checksum: [u8; 32] = h.finalize().into();
    if checksum.as_slice() != unhex(&c.checksum.message)?.as_slice() {
        return Err(KeystoreError::BadPassword);
    }

    let iv = unhex(&c.cipher.params.iv)?;
    let mut cipher = Aes128Ctr::new_from_slices(&dk[..16], &iv)
        .map_err(|e| KeystoreError::Malformed(format!("cipher params: {e}")))?;
    let mut secret = Zeroizing::new(ciphertext);
    cipher.apply_keystream(&mut secret);

    let sk = SecretKey::from_bytes(&secret)?;
    if let Some(pk) = &ks.pubkey
        && unhex(pk)? != sk.public_key()
    {
        return Err(KeystoreError::PubkeyMismatch);
    }
    Ok(sk)
}

/// BLS secret key. Deliberately not `Debug`; blst zeroizes it on drop.
pub struct SecretKey {
    inner: blst::min_pk::SecretKey,
    public: [u8; 48],
}

impl SecretKey {
    pub fn from_bytes(b: &[u8]) -> Result<Self, KeystoreError> {
        let inner = blst::min_pk::SecretKey::from_bytes(b).map_err(|_| KeystoreError::BadKey)?;
        let public = inner.sk_to_pk().to_bytes();
        Ok(Self { inner, public })
    }

    pub fn public_key(&self) -> [u8; 48] {
        self.public
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub(crate) fn to_bytes(&self) -> [u8; 32] {
        self.inner.to_bytes()
    }

    pub fn sign(&self, root: &[u8; 32]) -> [u8; 96] {
        self.inner.sign(root, DST, &[]).to_bytes()
    }
}

/// Loads every `*.json` keystore in `dir` using the password in the sibling
/// `*.txt` file (the layout `charon dkg` writes to `validator_keys/`),
/// skipping threshold leanXMSS keystores.
pub fn load_dir(dir: &Path) -> anyhow::Result<BTreeMap<[u8; 48], SecretKey>> {
    let mut keys = BTreeMap::new();
    let mut entries: Vec<_> = std::fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    entries.sort();

    for path in entries {
        let json = std::fs::read_to_string(&path)?;
        // Threshold leanXMSS shares share the directory; `leanxmss` loads them.
        if crate::leanxmss::is_threshold_keystore(&json) {
            continue;
        }
        let pw_path = path.with_extension("txt");
        let password = Zeroizing::new(
            std::fs::read_to_string(&pw_path)
                .map_err(|e| anyhow::anyhow!("reading password {}: {e}", pw_path.display()))?,
        );
        let sk = decrypt(&json, password.trim_end_matches(['\n', '\r']))
            .map_err(|e| anyhow::anyhow!("keystore {}: {e}", path.display()))?;
        tracing::info!(pubkey = %format!("0x{}", hex::encode(sk.public_key())), path = %path.display(), "loaded key");
        keys.insert(sk.public_key(), sk);
    }
    Ok(keys)
}

/// An EIP-2335 keystore for `sk` with a one-round pbkdf2 KDF (tests only).
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn tests_encrypt(sk: &SecretKey, password: &str) -> String {
    let salt = [7u8; 32];
    let iv = [9u8; 16];
    let mut dk = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(&normalize_password(password), &salt, 1, &mut dk);
    let mut ct = sk.to_bytes().to_vec();
    Aes128Ctr::new_from_slices(&dk[..16], &iv)
        .unwrap()
        .apply_keystream(&mut ct);
    let mut h = Sha256::new();
    h.update(&dk[16..32]);
    h.update(&ct);
    let checksum: [u8; 32] = h.finalize().into();
    serde_json::json!({
        "crypto": {
            "kdf": {"function": "pbkdf2", "params": {"dklen": 32, "c": 1, "prf": "hmac-sha256", "salt": hex::encode(salt)}, "message": ""},
            "checksum": {"function": "sha256", "params": {}, "message": hex::encode(checksum)},
            "cipher": {"function": "aes-128-ctr", "params": {"iv": hex::encode(iv)}, "message": hex::encode(&ct)},
        },
        "pubkey": hex::encode(sk.public_key()),
        "path": "", "uuid": "00000000-0000-4000-8000-000000000001", "version": 4,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_normalization_strips_control_codes() {
        assert_eq!(
            normalize_password("a\u{7f}b\u{1}c\u{85}").as_slice(),
            b"abc"
        );
        // Fraktur letters NFKD-normalize to ASCII.
        assert_eq!(normalize_password("𝔱𝔢𝔰𝔱").as_slice(), b"test");
    }

    /// The two test vectors of EIP-2335 itself (scrypt and PBKDF2, both
    /// with AES-128-CTR and the SHA-256 checksum), independent of charon.
    #[test]
    fn eip2335_test_vectors_decrypt() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/eip2335");
        let secret = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
        let pubkey = "9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07";
        // "𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑", which normalizes to "testpassword🔑".
        let password = "\u{1d531}\u{1d522}\u{1d530}\u{1d531}\u{1d52d}\u{1d51e}\u{1d530}\u{1d530}\u{1d534}\u{1d52c}\u{1d52f}\u{1d521}\u{1f511}";
        for kdf in ["scrypt", "pbkdf2"] {
            let json = std::fs::read_to_string(dir.join(format!("{kdf}.json"))).unwrap();
            let sk = decrypt(&json, password).unwrap_or_else(|e| panic!("{kdf}: {e}"));
            assert_eq!(hex::encode(sk.to_bytes()), secret, "{kdf}");
            assert_eq!(hex::encode(sk.public_key()), pubkey, "{kdf}");
        }
    }

    /// A dklen outside 32..=64 is refused before the KDF runs, for both KDFs:
    /// too short would leave no checksum key, too long an unbounded buffer.
    #[test]
    fn dklen_out_of_range_is_refused() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/eip2335");
        for kdf in ["scrypt", "pbkdf2"] {
            let json = std::fs::read_to_string(dir.join(format!("{kdf}.json"))).unwrap();
            for dklen in [0u64, 16, 31, 65, 1 << 40] {
                let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
                v["crypto"]["kdf"]["params"]["dklen"] = dklen.into();
                assert!(
                    matches!(
                        decrypt(&v.to_string(), "x"),
                        Err(KeystoreError::Malformed(_))
                    ),
                    "{kdf} dklen {dklen}"
                );
            }
        }
    }

    /// PBKDF2-HMAC-SHA256 from the RustCrypto crates against ring's.
    #[test]
    fn pbkdf2_matches_ring() {
        for (c, pw, salt) in [
            (1u32, &b"x"[..], &b"salt"[..]),
            (2, b"password", b"NaCl"),
            (4096, b"testpassword", &[0u8; 32][..]),
        ] {
            let mut ours = [0u8; 32];
            pbkdf2::pbkdf2_hmac::<Sha256>(pw, salt, c, &mut ours);
            let mut theirs = [0u8; 32];
            ring::pbkdf2::derive(
                ring::pbkdf2::PBKDF2_HMAC_SHA256,
                std::num::NonZeroU32::new(c).unwrap(),
                salt,
                pw,
                &mut theirs,
            );
            assert_eq!(ours, theirs, "c = {c}");
        }
    }

    #[test]
    fn wrong_password_is_rejected() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/keystores");
        let json = std::fs::read_to_string(dir.join("keystore-0.json")).unwrap();
        assert!(matches!(
            decrypt(&json, "nope"),
            Err(KeystoreError::BadPassword)
        ));
    }

    /// A keystore whose KDF params ask for unbounded work or memory is
    /// refused before any is done (found while writing the keystore fuzz
    /// target: a huge `dklen` aborted the process on allocation, and an
    /// unbounded iteration count stalled it).
    #[test]
    fn kdf_cost_is_bounded() {
        let sk = SecretKey::from_bytes(&[1u8; 32]).unwrap();
        let ok = tests_encrypt(&sk, "pw");
        assert!(decrypt(&ok, "pw").is_ok());

        let with = |kdf: serde_json::Value| {
            let mut v: serde_json::Value = serde_json::from_str(&ok).unwrap();
            v["crypto"]["kdf"] = kdf;
            v.to_string()
        };
        let salt = hex::encode([7u8; 32]);
        let refused = [
            serde_json::json!({"function": "pbkdf2", "message": "",
                "params": {"dklen": 1usize << 40, "c": 1, "prf": "hmac-sha256", "salt": salt}}),
            serde_json::json!({"function": "pbkdf2", "message": "",
                "params": {"dklen": 16, "c": 1, "prf": "hmac-sha256", "salt": salt}}),
            serde_json::json!({"function": "pbkdf2", "message": "",
                "params": {"dklen": 32, "c": u32::MAX, "prf": "hmac-sha256", "salt": salt}}),
            serde_json::json!({"function": "scrypt", "message": "",
                "params": {"dklen": 1usize << 40, "n": 2, "r": 1, "p": 1, "salt": salt}}),
            serde_json::json!({"function": "scrypt", "message": "",
                "params": {"dklen": 32, "n": 1u64 << 40, "r": 8, "p": 1, "salt": salt}}),
            serde_json::json!({"function": "scrypt", "message": "",
                "params": {"dklen": 32, "n": 1u64 << 18, "r": 16, "p": 1, "salt": salt}}),
            serde_json::json!({"function": "scrypt", "message": "",
                "params": {"dklen": 32, "n": 2, "r": 1, "p": 1000, "salt": salt}}),
        ];
        for kdf in refused {
            let json = with(kdf.clone());
            let err = decrypt(&json, "pw").err();
            assert!(
                matches!(
                    err,
                    Some(KeystoreError::Malformed(_) | KeystoreError::Unsupported(_))
                ),
                "{kdf}: {err:?}"
            );
        }
    }
}
