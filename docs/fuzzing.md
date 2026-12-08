# Fuzzing and differential testing

Two kinds of tests run for hours or days rather than seconds:

* **Fuzzing** (`signer/fuzz/`): coverage-guided libFuzzer targets on every parser that takes outside input.
  It looks for panics, aborts, hangs and broken invariants.
* **Differential testing** (`signer/tests/differential.rs`): random valid sign requests of every type, signed by
  dvtee and by Web3Signer with the same key. Equal signatures mean equal signing roots.

Neither runs on pull requests. Run them on a dedicated machine. Never run them on a host with live validators,
such as the SEV-SNP box: fuzzing uses every core and a lot of memory.

## Fuzzing

### Targets

| Target | Input | Checks |
| --- | --- | --- |
| `sign_request` | Web3Signer sign request JSON | parse and `signing::prepare` on mainnet, Hoodi, Sepolia and Hoodi with Gloas at 60000: no panic, and the same result twice |
| `cluster_lock` | cluster lock JSON | parse (hashes and shape), aggregate signature check, `locate` for every operator: no panic, and located shares sit at the reported index |
| `interchange` | EIP-3076 interchange JSON | import into a fresh slashing database; an accepted import must export, and import(export) must export identically |
| `keystore` | `password \0 keystore JSON` | EIP-2335 decryption: no panic or abort (KDF costs above n 16, r 8, p 2, c 16 are skipped for speed) |
| `roughtime` | Roughtime response bytes | decode, and verify against a fixed request and server key: no panic |
| `ssz` | bytes | the merkleization helpers (bitlists, bitvectors, byte lists, progressive types): no panic, default limit equals the next power of two |
| `auth_files` | text | `--auth-token-file` and `knownClients` parsing: no panic, and an accepted file lists at least one entry |

The targets call the library through the `fuzzing` feature (`signer/src/fuzz.rs`), which release builds never
enable.

### Running

You need a nightly toolchain and cargo-fuzz 0.13.2:

```sh
rustup toolchain install nightly --profile minimal
cargo install --locked cargo-fuzz --version 0.13.2

signer/fuzz/run.sh --smoke                    # 30 s per target, one job: a quick check
signer/fuzz/run.sh --time 3600                # an hour per target, half the CPUs per target
signer/fuzz/run.sh --time 86400 --jobs 16 sign_request
```

* **Seeds.** `signer/fuzz/corpus/<target>/` holds the tracked seed corpora. They are built from the test vectors by
  `cargo run --bin make-seeds` (in `signer/fuzz`), and a run never changes them.
* **Output.** Everything a run produces goes under `signer/fuzz/out/`, which git ignores:
  * `corpus/<target>/`: the corpus as it grows. Keep it between runs.
  * `artifacts/<target>/`: failing inputs (`crash-*`, `oom-*`, `timeout-*`, `leak-*`), each minimized next to it
    as `minimized-<name>`.
  * `logs/<target>.log`: libFuzzer's output.
  * `summary.txt`: a header line per run (time, commit, budget, jobs), then one line per target, with
    executions, executions per second, coverage and new failures. It is appended to, never truncated.
* **Exit status.** `run.sh` exits 1 if any target produced a failure, and 130 when stopped.
* **Jobs.** `--jobs` defaults to a quarter of the CPUs. On a machine that also does other work, keep it there:
  half the cores saturated a 12-core host shared with builds.
* **Stopping and restarting.** Stop a run with Ctrl-C, or `kill -TERM` the `run.sh` process. It stops the
  running target's whole process group. Don't signal `cargo-fuzz` or libFuzzer directly: with more than one job,
  libFuzzer runs in fork mode and ignores SIGINT. To resume, run `run.sh` again with the targets that hadn't
  finished and the same `--out`. The corpus carries over, earlier summary lines are kept, and existing failures
  aren't counted again.
* **Budgets.** 60 s per target shows the setup works. An hour per target is a daily run. Give each target at least
  24 hours before calling it clean, and repeat after any change to the code it covers.
* **CI.** `.github/workflows/fuzz.yml` runs 300 s per target weekly or on demand. It is never required to pass a
  pull request.

### Triage

1. Reproduce: `cd signer && cargo +nightly fuzz run <target> fuzz/out/artifacts/<target>/minimized-<name>`.
2. Read the panic or the assertion. Decide whether it is in dvtee, or only in the target (a harness bug).
3. **A dvtee bug:** add the minimized input as a regression test next to the code, fix it, and add the input to
   `signer/fuzz/corpus/<target>/`. If it touches signing, keys or slashing protection, treat it as a security
   issue: no public issue before a fix.
4. **A harness bug:** fix the target and note it in the commit.
5. `oom-*` and `timeout-*` on purpose-built inputs (huge KDF costs, deep JSON) are bugs if the signer would accept
   that input from a client. Bound them in dvtee, as `keystore.rs` does for KDF costs.

## Differential testing against Web3Signer

`e2e/differential/run.sh [N] [SEED]` does the whole run. It:

1. starts `consensys/web3signer:26.12.0` in Docker (override with `WEB3SIGNER_IMAGE`) on `127.0.0.1:9100`, with
   `eth2 --network=hoodi --slashing-protection-enabled=false`;
2. loads the vectors' test key as a `file-raw` key, never a real key;
3. runs `signer/tests/differential.rs`;
4. removes the container.

* **How requests are generated.** Requests come from the 21 cross-implementation templates in
  `signer/tests/vectors/signing_vectors.json`:
  * roots are randomised;
  * indices, gas limits and timestamps are randomised;
  * slots and epochs move forward without crossing into the next fork;
  * the Gloas templates move to Hoodi's Gloas epoch, 143616.

  The same seed gives the same requests.
* **What dvtee runs.** dvtee prepares and signs each request in process. That is its signing-root path, without
  slashing protection or the HTTP layer.
* **Report.**
  * A table per template: both signed and equal; dvtee only; Web3Signer only; both refused.
  * Each mismatch is listed with its request JSON.
  * The test fails if any signatures differ.
* **What a mismatch means.** A request one side signs and the other refuses isn't a failure in itself: dvtee is
  stricter by design, for example about fork and type combinations. Review each one. Different signatures for the
  same request are always a bug in one of the two.
* **Without Docker.** `cd signer && DIFF_N=1000 cargo test --release --test differential -- --ignored --nocapture`
  runs dvtee only. It shows how many generated requests dvtee accepts per template, which checks the generator
  itself. Today all 21 templates sign 100%.
* **Web3Signer version.** 26.12.0 (2 December 2026) is the first release with Gloas scheduled on Hoodi. It is newer
  than the 7-day rule, under the exception for Gloas-on-Hoodi releases. 26.11.0 meets the rule as written, but it
  doesn't schedule Gloas on Hoodi, so expect its Gloas requests to be refused.

## Oversight runbook for an automated agent

A Sonnet-class agent can run this on a schedule (daily, for example) with little context. Give it this section as
its prompt, with a clone of the repo on a fuzzing machine. Its only output is a findings file for a human.

**Machine.**
* A dedicated Linux machine or VM with 8 or more cores, 16 GB of RAM, Docker, Rust stable and nightly, cargo-fuzz
  0.13.2, jq and curl.
* **Not** the SEV-SNP host, and no machine that runs validators or holds keys.

**Each run:**

1. **Update.** `git fetch origin && git checkout --detach origin/main`. Note the commit.
2. **Fuzz.**
   * Run `signer/fuzz/run.sh --time 3600`, keeping `signer/fuzz/out/` from the previous run so the corpus keeps
     growing. The default jobs (a quarter of the cores) leave room for other work; if the machine's load stays
     above its core count for 10 minutes, stop the run, then resume it with half the jobs (see "Stopping and
     restarting" above).
   * Record each target's line from `summary.txt`.
   * If a target's coverage hasn't grown in a week, say so: it may need new seeds.
3. **Differential.** Run `e2e/differential/run.sh 2000 <the day number as the seed>`. Record the per-template
   table and every mismatch.
4. **Collect failures.**
   * For every new `artifacts/<target>/minimized-*`, reproduce it once with
     `cargo +nightly fuzz run <target> <file>`, and save the first 40 lines of the panic.
   * Dedupe by target plus the panic's top frame or message, against `docs/fuzzing-findings.md` and the open
     issues.
5. **Write the findings.** Write `fuzz-findings-<date>.md` in the working directory, not in the repo. For each
   finding, give:
   * the target;
   * the commit;
   * the input, as base64 if under 4 KB, otherwise its path;
   * the panic excerpt;
   * whether it reproduces;
   * a one-line guess at the cause;
   * a draft issue title and body.

   Also include the summary lines and the differential table. When nothing is new, the file says "no new
   findings" and still has the numbers.
6. **Stop.** Do not push, open pull requests, open issues or comment anywhere. A human reviews the findings file.
   Anything that touches signing, keys or slashing protection may be a security issue and must not be made public.

**Escalate at once to the human** for:
* any differential signature mismatch;
* any crash in `sign_request`, `interchange` or `keystore`;
* any target that stops building on main.
