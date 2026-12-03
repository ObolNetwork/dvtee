//! Entry points for the fuzz targets in `fuzz/` (feature `fuzzing`). They
//! reach parsers that are otherwise private, without widening the public
//! API of normal builds. Never enabled in release images.

use crate::keystore::SecretKey;

/// Parses an `--auth-token-file`'s contents.
pub fn tokens(text: &str) -> anyhow::Result<usize> {
    crate::auth::Tokens::parse(text, "fuzz").map(|t| t.len())
}

/// Parses a `knownClients` file's contents; returns the number of clients.
pub fn known_clients(text: &str) -> anyhow::Result<usize> {
    crate::tls::known_roles_from_str(text, "fuzz").map(|r| r.len())
}

/// An EIP-2335 keystore for `sk` with a one-round PBKDF2, for seed corpora.
pub fn cheap_keystore(sk: &SecretKey, password: &str) -> String {
    crate::keystore::tests_encrypt(sk, password)
}
