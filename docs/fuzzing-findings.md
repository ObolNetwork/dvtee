# Fuzzing findings

Known findings from fuzzing and differential testing, newest first, so runs can dedupe against them
([fuzzing.md](fuzzing.md)). Security-relevant findings are added here only once fixed.

| Date | Target | Finding | Status |
| --- | --- | --- | --- |
| 2026-12-03 | differential (Web3Signer 26.12.0) | `PROPOSER_PREFERENCES` when `fork_info` is an earlier fork than the proposal slot (preferences for the first Gloas epochs, signed before the fork): dvtee takes the fork version from its schedule for the proposal epoch (`compute_fork_version(proposal_epoch)`, as in validator.md), Web3Signer from `fork_info`. 22 of 500 requests, all in `proposer_preferences_fork_boundary`; the other 478 across 20 templates matched. | Known difference. The harness checks each case (given the proposal epoch's fork, both produce the same signature) and counts it separately |
| 2026-12-03 | `keystore` | `keystore::decrypt` took `dklen`, the PBKDF2 iteration count and the scrypt costs from the JSON without bounds. A huge `dklen` aborted the process on allocation, and a huge count stalled it. Only an authenticated caller can supply a keystore (import token or provisioning disk). Found while writing the target. | Fixed: `dklen` 32–64, scrypt memory ≤ 256 MiB and p ≤ 16, PBKDF2 c ≤ 2^22; regression test `kdf_cost_is_bounded` |

## Runs

| Date | Commit | Budget | Result |
| --- | --- | --- | --- |
| 2026-12-07/08 | 2f91ffb | 4100 s per target, 3 jobs, all 7 targets (about 2.1 billion executions) | No failures. Found that `run.sh` stopped after its first target in fork mode, couldn't be stopped with SIGINT, and truncated its summary; all fixed |
