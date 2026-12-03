# Fuzzing findings

Known findings from fuzzing and differential testing, newest first, so runs can dedupe against them
([fuzzing.md](fuzzing.md)). Security-relevant findings are added here only once fixed.

| Date | Target | Finding | Status |
| --- | --- | --- | --- |
| 2026-12-03 | `keystore` | `keystore::decrypt` took `dklen`, the PBKDF2 iteration count and the scrypt costs from the JSON without bounds. A huge `dklen` aborted the process on allocation, and a huge count stalled it. Only an authenticated caller can supply a keystore (import token or provisioning disk). Found while writing the target. | Fixed: `dklen` 32–64, scrypt memory ≤ 256 MiB and p ≤ 16, PBKDF2 c ≤ 2^22; regression test `kdf_cost_is_bounded` |
