# dvtee

A Web3Signer-compatible eth2 BLS remote signer, built to run inside a confidential VM. It targets
AMD SEV-SNP today, and Intel TDX and Arm CCA through Linux configfs-tsm. See `../ROADMAP.md` for
status and the remaining work.

## Run

```sh
cargo build --release
./target/release/dvtee serve \
  --network hoodi \
  --keystores-dir /path/to/.charon/validator_keys \
  --data-dir /var/lib/dvtee \
  --listen 0.0.0.0:9000 \
  --tls-san signer.internal \
  --tls-known-clients knownClients.txt \ # optional mTLS, with roles
  --cluster-lock /path/to/.charon/cluster-lock.json   # pins fee recipients
```

* **TLS.** On first start the signer generates a TLS key and a self-signed certificate in
  `<data-dir>/tls/`. Configure the validator client to trust `cert.pem`. In a TEE deployment, obtain
  the certificate from attestation evidence rather than from the disk.
* **Public listener.** `--public-listen <addr>` adds a second TLS port with the same certificate and
  no client authentication. It serves only `/upcheck`, `/healthcheck` and `/api/v1/tee/attestation`,
  so peers and monitoring can fetch evidence while signing stays behind mTLS.
* **Client roles.** `knownClients.txt` takes an optional third column with each certificate's roles,
  comma-separated: `duties` (every validator duty, registrations and Gloas duties included), `exit`
  (`VOLUNTARY_EXIT`) and `deposit` (`DEPOSIT`, which `--allow-deposits` must also enable). Anything
  not granted gets 403. Give the validator client `duties`, and give `exit` to a separate certificate
  held by whoever signs exits:
  ```
  vc-node0 59:E9:72:...:2F:DA duties
  ops      0B:41:84:...:25:A8 exit
  ```
  A line without a third column (Web3Signer's format) gets `duties,exit`, as every client did before
  roles; the signer logs a warning.
* **Tokens.** `--auth-token-file tokens.txt` requires a token on `/api/v1/eth2/*`, one per line as
  `<name> <token> [roles]` (roles as above, default `duties`; tokens of at least 32 printable
  characters, e.g. `openssl rand -hex 32`). Validator clients send it as the password in the signer URL,
  `https://vc:<token>@signer:9000`; `Authorization: Bearer <token>` works too. A missing or wrong token
  gets `401` with `WWW-Authenticate: Basic`, which Teku waits for before sending credentials. With both
  mTLS and tokens, a request needs the role from both. Tokens are never logged; health and attestation
  stay open.
* **Cluster lock.** `--cluster-lock` pins the signer to a charon cluster lock on first start. The
  signer checks the lock's hashes and aggregate signature, requires every loaded key to be one of its
  public shares at a single operator index, and stores the lock in `<data-dir>/cluster-lock.json`.
  After that it refuses to start with any other lock. A new lock means new shares, so it needs a new
  signer (a reshare or recover into a fresh guest), not a restart. While pinned:
  * `VALIDATOR_REGISTRATION` must carry the lock's fee recipient, and as `pubkey` either the validator's
    key or this signer's own share (what a DV's validator client sends);
  * Gloas `PROPOSER_PREFERENCES` and self-built `EXECUTION_PAYLOAD_ENVELOPE`s must carry the lock's
    fee recipient;
  * pre-Gloas blocks are signed as headers, so their fee recipient can't be checked;
  * without a pinned proposer config (next item), gas limits and builders are not checked.
* **Proposer config.** charon v2 keeps the cluster's proposer settings in
  `.charon/vc-config/proposer-config.json`: a default fee recipient, gas limit and direct builders,
  and per-validator fee recipients. `--proposer-config` (or `config/proposer-config.json` on the
  guest's provisioning disk, or `POST /dvtee/v1/proposer-config` with a credential holding the
  `config` role) pins one, but only if it verifies against the pinned lock exactly as charon verifies
  it: the same lock hash, an unmodified revision hash, and recoverable secp256k1 signatures of that
  hash from at least the lock's threshold of distinct operators, by the keys in their ENRs. Revision 0
  is unsigned (each charon derives it from the lock and its own flags), so it is never pinned. Once
  pinned, and stored in `<data-dir>/proposer-config.json`:
  * with `--proposer-config-fee-recipients` (`config/proposer-config-fee-recipients` containing `on`
    on the guest, `make-provision-disk.sh -F`) only, its fee recipients replace the lock's in the
    checks above, so a threshold of operators can change them with `charon alpha proposer edit`.
    Off by default: fee recipients then stay the lock's, which only every operator can change, and a
    pinned config naming others is logged as ignored;
  * `VALIDATOR_REGISTRATION` `gas_limit` and Gloas `PROPOSER_PREFERENCES` `target_gas_limit` must be
    its gas limit;
  * `BUILDER_REQUEST_AUTH` must name one of its builders' URLs; with none listed, it is refused;
  * only a higher signed revision replaces it. An older one, or another document with the same
    revision number, is refused, and a stale file at start is logged and ignored.

  `GET /dvtee/v1/proposer-config` shows the pinned revision, and `dvtee_proposer_config_revision`
  exports it (0 for none).

  The lock hash is bound into attestation evidence (see below). Lock versions v1.7.0 to v1.11.0 are
  supported.
* **Development without TLS.** `--insecure-http` serves plain HTTP. It disables attestation.
* **Configuration from the environment.** Every flag also reads a `DVTEE_*` environment variable
  (see `--help`).

### Networks

The signer needs each network's genesis validators root and fork schedule. It cannot take them from
the request.

* **`--network mainnet|hoodi|sepolia`.** These presets carry every fork version and epoch up to Heze.
  Gloas is not scheduled on mainnet. It is scheduled on Hoodi at epoch 143616 and on Sepolia at
  epoch 353024. Heze is scheduled on none of them.
* **`--network <path/to/config.yaml> --genesis-validators-root <hex>`.** As with Web3Signer's and
  Teku's `--network`, a value that is a path (it contains `/` or ends in `.yaml`) is read as a standard
  consensus `config.yaml`, such as a Kurtosis devnet's `network-configs/config.yaml`. The config file
  has no genesis validators root, so it is passed separately (Web3Signer learns it from the first
  request instead; dvtee pins it). URLs are not fetched. Use it
  for devnets, and for a public network whose schedule changed after this build. Only flat
  `KEY: value` lines are read. The config is refused if `PRESET_BASE` is not `mainnet`, if the
  schedule is inconsistent, or if it schedules a fork after Heze. For example, hegota-devnet-0 (Heze at
  epoch 20; its config is vendored in `tests/vectors/hegota-devnet-0/`):

  ```sh
  dvtee serve --network tests/vectors/hegota-devnet-0/config.yaml \
    --genesis-validators-root 0x6f6eb007bdee560cf5b6e71cc10e6f82a5609de5d86f00289eb095878a8807c1 \
    --genesis-time 1797247200 ...
  ```
* **`--network custom:<gvr>:<genesis_fork_version>:<capella_fork_version>`.** This still works but has
  no fork schedule. Versions are taken from the request, and the request types new in Gloas are refused.

## Keymanager import: shares straight from `charon dkg`

`serve --keymanager-import` starts a signer with no keys. `charon dkg` then delivers this operator's shares to
it with `--keymanager-address`, and charon keeps no copy of them.

1. **Start in import mode.**
   - Only the public listener is bound: health, attestation, and two import routes. Nothing is signed.
   - It needs TLS, `--public-listen`, and a token with the **`import`** role in `--auth-token-file`. That role
     grants no signing.
2. **Run the DKG.**
   - Flags: `charon dkg --keymanager-address https://<public listener> --keymanager-auth-token <import token>`.
   - charon verifies TLS against the system CA file and has no CA option, so point `SSL_CERT_FILE` at a bundle:
     the system CAs plus this signer's certificate. Take that certificate from verified attestation evidence.
     The same charon process also reaches the Obol API and relays over HTTPS, so the system CAs must stay in.
3. **What the signer does:**
   - `POST /eth/v1/keystores` is the keymanager API's import, allowed **once**.
   - Every keystore is decrypted and checked, then written with fsync, before the 200.
   - Any error returns non-2xx and leaves nothing behind. charon checks only the status code.
4. **Upload the lock.** Send the lock charon wrote:
   `curl --cacert cert.pem -H "Authorization: Bearer <import token>" --data-binary @cluster-lock.json https://<public listener>/dvtee/v1/cluster-lock`.
   - It is checked and pinned exactly like `--cluster-lock`.
   - The signer then exits with status **75**. Restart it in signing mode; the image's unit does this
     (`RestartForceExitStatus=75`).
5. **If it crashes midway:** an `import-pending` marker is written before any key and removed only after the
   lock is pinned. Until then the signer stays in import mode and never signs, so a crash between the keys and the
   lock can't leave an unpinned signer serving.

[`e2e/keymanager-import.sh`](../e2e/keymanager-import.sh) runs it end to end with charon's own client:
`charon create cluster --keymanager-addresses` against four insecure-dev signers. In the guest image, provision
with `scripts/make-provision-disk.sh -I` (no keys on the disk; `-T` must list an `import` token).

## API

| Method | Path | Notes |
|--------|------|-------|
| `POST` | `/api/v1/eth2/sign/{pubkey}` | Web3Signer request body. Returns `0x…` as text, or `{"signature"}` with `Accept: application/json`. Status codes: 400 invalid request, 403 blocked by policy, 404 unknown key, 412 slashing protection or start floor, 503 waiting for trusted time. |
| `GET` | `/api/v1/eth2/publicKeys` | |
| `GET` | `/upcheck`, `/healthcheck` | |
| `GET` | `/api/v1/tee/attestation?nonce=<32-byte hex>` | Raw configfs-tsm evidence, plus the TLS certificate, pubkeys and pinned cluster lock hash bound into REPORT_DATA. |

Supported request types:
* `ATTESTATION`, `BLOCK_V2` (`block_header` only)
* `RANDAO_REVEAL`, `AGGREGATION_SLOT`
* `AGGREGATE_AND_PROOF` and `AGGREGATE_AND_PROOF_V2`
* `SYNC_COMMITTEE_MESSAGE`, `SYNC_COMMITTEE_SELECTION_PROOF`, `SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF`
* `VOLUNTARY_EXIT` (EIP-7044), `VALIDATOR_REGISTRATION`, `DEPOSIT` (off by default)
* Gloas, as in remote-signing-api v1.4.0:
  * `PAYLOAD_ATTESTATION_MESSAGE`, `PROPOSER_PREFERENCES` and `BUILDER_REQUEST_AUTH`;
  * `EXECUTION_PAYLOAD_ENVELOPE`, for self-built payloads only (see below);
  * the `GLOAS` versions of `BLOCK_V2` and `AGGREGATE_AND_PROOF_V2`.
* Heze (consensus-specs v1.7.0-beta.6). remote-signing-api has no Heze version yet; the same request
  types are taken with `version` `HEZE`. The only signed container Heze changes is
  `ExecutionRequests` inside `EXECUTION_PAYLOAD_ENVELOPE`, which gains `validator_pq_registrations`
  and `builder_pq_registrations` (EIP-8483). Its removal of `eth1_data` and `deposits` (EIP-8015)
  changes only the block body, and blocks are signed as headers.
* `EXECUTION_PAYLOAD_BID` is always refused with 403. Builders sign bids, validators do not.

The signer always recomputes the signing root itself. A `signingRoot` sent by the client is only
compared against the computed one.

The network's fork schedule decides what a request may claim:
* **V2 requests.** The `version` of a V2 request must name the fork at its slot. This applies to
  `BLOCK_V2`, `AGGREGATE_AND_PROOF_V2` and the types new in Gloas.
* **Types new in Gloas.** These also need Gloas or a later fork to be active at their slot.
* **`EXECUTION_PAYLOAD_ENVELOPE` requests.** The fork at `payload.slot_number` picks the
  `ExecutionRequests` type: five lists in Gloas, seven in Heze. A Gloas envelope that carries the Heze
  lists, or a Heze envelope without them, is refused, as an absent list and an empty one hash
  differently.
* **v1 `AGGREGATE_AND_PROOF`.** Lighthouse and Teku still send the v1 type after Electra. It carries no
  version, so the fork at the aggregate's slot picks the attestation schema: phase0, Electra, or the
  Gloas progressive container. `committee_bits` must be present from Electra on and absent before.
* **`PROPOSER_PREFERENCES`.** The domain uses the fork version of the proposal epoch from the schedule,
  not `fork_info`, because preferences for the first Gloas slots are signed before the fork.
  `BUILDER_REQUEST_AUTH` has no `fork_info`. Its domain uses the genesis fork version and a zero
  genesis validators root.
* **`EXECUTION_PAYLOAD_ENVELOPE`.** The signer only signs an envelope with `builder_index` equal to
  `BUILDER_INDEX_SELF_BUILD` whose `beacon_block_root` and `payload.slot_number` match the last block
  this key signed. Other builders' envelopes get 403. An envelope for a block the key did not sign gets
  412. The block's root is recorded with its slashing watermark.
* **Body size.** Sign requests may be up to 32 MiB, enough for a full execution payload in JSON.

Rejected requests (4xx) are logged at `warn` with the reason. Request bodies are not logged.

### Threshold leanXMSS shares (experimental)

Shares of threshold leanXMSS keys (`leanxmss-threshold-prawns-v0`) sign Izar attestations in two phases,
`PQ_THRESHOLD_RESERVE` and `PQ_THRESHOLD_SIGN`, the optional threshold extension of the remote signing API.
`publicKeys?scheme=leanxmss-threshold-prawns-v0` lists their group keys. They need a `config.yaml` network that
schedules Izar and trusted time (`--anti-rollback=true`). See
[`docs/leanxmss-threshold.md`](../docs/leanxmss-threshold.md).

## Validator clients

Tested on a Kurtosis devnet (Electra and Fulu at genesis, 32-slot epochs) with each client signing
through its own dvtee as one operator of a 3-of-4 charon cluster. The harness is
[`e2e/devnet/`](../e2e/devnet/README.md).

| Client | Version | Works | Pinned server cert | mTLS client cert | Credentials in URL (`https://x:token@…`) |
|---|---|---|---|---|---|
| Lighthouse | v8.3.3 | yes | `root_certificate_path` | `client_identity_path` + `_password` (PKCS#12) | Basic, sent on every request |
| Teku | 26.10.3 | yes | `--validators-external-signer-truststore` (PKCS#12) | `--validators-external-signer-keystore` | Basic, HTTPS only, sent after a `401` with `WWW-Authenticate: Basic` |
| Lodestar | v1.50.1 | yes | `NODE_EXTRA_CA_CERTS` | none | rejected at startup |
| Prysm | v7.3.1 | yes | `SSL_CERT_FILE` | none | Basic, sent on every request |
| Nimbus | v26.10.2 | no | none: ignores IP SANs, and has no CA option | none | Basic, sent on every request |

Each client signed attestations, blocks, RANDAO reveals, aggregation selection proofs, aggregates
and all sync committee kinds; Lighthouse also signed builder registrations. Lighthouse and Teku send
aggregates as the v1 `AGGREGATE_AND_PROOF` type, Lodestar and Prysm as `AGGREGATE_AND_PROOF_V2`.
Charon verified every partial signature it received, and threshold aggregates combining v1 and v2
partials were accepted on chain.

## Verifying a signer

```sh
NONCE=$(openssl rand -hex 32)
curl --cacert cert.pem "https://signer:9000/api/v1/tee/attestation?nonce=$NONCE" > evidence.json
dvtee verify-evidence --evidence evidence.json --nonce $NONCE \
  --expected-measurement <hex> --min-tcb <same value as sealing-key --snp-min-tcb> \
  --expected-cluster-lock-hash $(jq -r .lock_hash cluster-lock.json) \
  --vcek vcek.der          # or --fetch-vcek, or neither if the evidence carries it
```

**In a browser.** A request with `Accept: text/html` (and no nonce needed) gets a minimal status page
built from a fresh report:
- the platform, measurement, guest policy, reported TCB and firmware;
- the network, pinned lock, key shares and TLS certificate fingerprint;
- trusted time and the start floor;
- the command above, filled in.

It is a convenience, not a check: a compromised signer could serve the same page, and the page says so.
It has no scripts, loads nothing external and sends a strict CSP. API clients get JSON as before.

For SEV-SNP, `verify-evidence` checks offline:
* **AMD chain.** The ARKs for Milan, Genoa and Turin are built in (`certs/amd/`) and pinned by SHA-256
  (fingerprints in [`tests/fixtures/snp/README.md`](tests/fixtures/snp/README.md)). It verifies
  ARK → ASK → VCEK, or ARK → ASVK → VLEK.
* **Report signature.** The report is signed by that VCEK or VLEK. Report versions 2 to 5 are accepted.
* **VCEK binding.** The VCEK was issued for the report's chip id and reported TCB.
* **Guest policy.** Debug is off, there is no migration agent, and the VMPL is `--expected-vmpl` (default 0).
  `--deny-smt` fails if the host has SMT on.
* **Minimum TCB.** `--min-tcb` takes the raw value that `sealing-key --snp-min-tcb` takes. The reported
  and committed TCB must each meet it, component by component.
* **Binding and measurement.** It checks the REPORT_DATA binding (nonce, TLS certificate, BLS keys and,
  when pinned, the cluster lock hash) and the launch measurement. With `--expected-cluster-lock-hash`
  it also checks that the signer is pinned to your lock.
* **Report fields.** It also prints the guest SVN, family and image id, host data and the four TCBs.

The VCEK comes from `--vcek`, or from the certificate table in the evidence's `auxblob` if the host
provisioned one. With `--fetch-vcek` it comes from AMD's KDS; that is the only network access, and the
fetched certificate is checked against the pinned roots like any other. Without a VCEK the check fails.
For report version 3 and later, it also prints the KDS URL to download it from.

**Not verified:**
* revocation (AMD's CRL);
* the TDX quote signature. For TDX it checks only the binding, debug bit and measurement, and it
  fails unless you pass `--allow-unverified-tdx`. The provider label comes from the evidence, so
  without that flag a relabelled SNP report can't skip the AMD checks.

The parser and chain checks are tested against a real Milan report and VCEK, and a real Turin VCEK.
They have not been run on a live report from our own guest yet.

## Sealing key

`dvtee sealing-key` writes a 32-byte key to stdout, for example to unlock the data disk with
`cryptsetup open --key-file=-`. On SEV-SNP it asks the firmware for a key derived from the chip's
VCEK, the launch measurement, the guest policy and a pinned minimum TCB
(`--snp-min-tcb <raw TCB_VERSION hex>`), then derives a per-purpose key from it (`--purpose`,
default `data-disk`). Only the same measured image on the same chip can derive it. A host move
changes the chip, so the key is lost. That is why the design relies on charon `replace-operator` or a
reshare for recovery.

This path has not yet been run on an SNP guest. The kernel struct layouts are pinned by unit tests.

## Development without SEV-SNP (`insecure-dev`)

A build with `--features insecure-dev` adds `--platform insecure-dev`, a software stand-in for the
TEE. It lets the rest of the system be built and tested on any Linux machine: e2e with a validator
client and charon, the disk-unlock flow, and the verifier.

```sh
cargo build --features insecure-dev
./target/debug/dvtee serve --platform insecure-dev \
  --insecure-dev-root-key ./dev-root.key \
  --network hoodi --keystores-dir … --data-dir ./data
```

* **No security.** Keys are readable by the host and evidence is unsigned.
* **Mainnet is refused.** The check uses the genesis validators root and fork version, so `custom:`
  doesn't get around it.
* **Evidence.** The provider is `insecure_dev`, in the SNP report layout. The measurement is the
  SHA-384 of the running binary, and the debug policy bit is set. `verify-evidence` rejects it
  unless you pass `--allow-insecure-dev`.
* **Sealing key.** It is derived from the root key file, which is created if missing. Keep the file
  outside the data dir. Delete it to simulate a host move.
* **Not in release images.** Release builds (the `Dockerfile`) never enable the feature. A default
  build rejects `--platform insecure-dev`.

## Slashing protection

* **Storage.** One JSON watermark file per key in `<data-dir>/slashing/`, pinned to the network's
  genesis validators root.
* **Block roots.** The block watermark also records the signed block's root (`block_root`). Records
  written before this field existed still load. An identical re-sign of the same block fills the field
  in. Until then, and after an interchange import, the key has no block root on record, so no
  execution payload envelope is signed for that block.
* **Import.** Import EIP-3076 history with `--slashing-protection-import file.json` at startup.
* **Export.** Export it with `dvtee slashing-export --data-dir … --network …`.

### Anti-rollback: start floor and horizon

The host can restore an old snapshot of the data disk, and with it old watermarks. The start floor
makes that harmless using time instead of the disk (ROADMAP design choice 5). With `k` =
`--anti-rollback-epochs` (default 1):

* **Horizon.** Never sign a block or attestation more than `k` epochs ahead of trusted time.
* **Floor.** After every start, refuse blocks up to the last slot of epoch `clock + k + 1`,
  attestations with a target up to it, and attestations with a source before `clock + k`. Anything an
  earlier run signed is below the floor, whatever the disk says. Nothing about the floor is stored.
* **Cost.** About three epochs of missed blocks and attestations per restart, for this signer only.
  Other request types are not affected. `k = 1` is the smallest value that keeps the current epoch
  signable between readings; each extra epoch of `k` adds an epoch to the cost.
* **Trusted time.** Two protocol families in one quorum:
  * **Roughtime:** signed, nonce-bound timestamps from servers with pinned keys.
  * **NTS** (Network Time Security, RFC 8915): NTPv4 answers authenticated with keys from a TLS 1.3
    handshake (NTS-KE), so the server is authenticated by its WebPKI certificate. The guest image carries
    its own CA roots (`webpki-roots`). Cookies from the handshake are reused, so a handshake is only needed
    when they run out. Each answer becomes a reading of `T3 ± (λ + rtt/2 + 1.5 s)`, where `T3` is the
    server's transmit time and `λ = root_delay / 2 + root_dispersion` its reported synchronisation
    distance; see `src/nts.rs` for why that bounds the true time like a Roughtime reading.

  Every server is queried every quarter epoch, and `--roughtime-quorum` (alias `--time-quorum`,
  default 3) of them, of either family, must agree within `--roughtime-tolerance` seconds (default
  10). Neither family has to be in the agreeing set: the point of the second family is that an
  outage of one leaves enough servers of the other. Safety still needs fewer than `quorum` liars
  among all listed servers. Until the first quorum answers, blocks and
  attestations get 503. The guest's own clock never moves the horizon forward; it only expires a
  reading after `k + 1` epochs, by which time its horizon has passed anyway.
* **What a time-server outage costs.** An outage of one family's servers (all five default
  Roughtime servers, say) costs nothing while three of the other family's answer. If the quorum
  becomes unreachable, signing goes on up to the
  horizon of the last reading: to the end of epoch `epoch(last reading) + k`, so between `k` and `k + 1`
  epochs (6.4 to 12.8 minutes on mainnet with `k = 1`). After that, blocks and attestations are
  refused (412 past the horizon, then 503 once the reading expires) until the quorum answers again.
  The floor doesn't move, so signing resumes from the next reading without a new start-floor wait.
  Safety doesn't depend on how old a reading is: an old reading only allows epochs that are already
  in the past, and every later start's floor is above them.
* **Servers.** By default ten, five of each family:
  * **Roughtime**, five independent operators: Cloudflare, int08h, roughtime.se, txryan.com and
    Sturdy Statistics. Replace them with `--roughtime-server BASE64KEY@host:port` (repeat or
    comma-separate). Draft-11 servers (Cloudflare) and draft-12-to-19 servers are supported.
  * **NTS**, five more operators: Cloudflare (`time.cloudflare.com`), Netnod (`nts.netnod.se`), PTB
    (`ptbtime1.ptb.de`), SIDN Labs (`nts.time.nl`) and NIC.br (`a.st1.ntp.br`). Replace them with
    `--nts-server host[:port]` (repeat or comma-separate; default port 4460), or turn NTS off with
    `--nts-server none`.

  The guest needs outbound UDP to the Roughtime servers, and outbound TCP 4460 and UDP 123 for NTS
  (an NTS-KE server may name another NTP host or port; the guest then needs UDP to that).
* **Defaults.** On for mainnet, hoodi and sepolia (recognised by genesis validators root, which every
  request is pinned to), off for devnets. A config.yaml with a public network's root keeps that
  network's genesis time and slot length. `--anti-rollback false` is refused on a public network unless the
  build has the `insecure-dev` feature. On a devnet, `--anti-rollback true` needs `--genesis-time`
  (the beacon API's `/eth/v1/beacon/genesis`); the slot length comes from the config's
  `SLOT_DURATION_MS` or `SECONDS_PER_SLOT`.
* **Live check.** `cargo test --lib live_roughtime -- --ignored --nocapture` queries the default
  Roughtime servers and verifies every response, `live_nts` the NTS ones, and `live_trusted_time`
  both together as the signer uses them.

### Spreading trusted time across a cluster

Every signer that keeps the default lists reads time from the same ten servers. If eight of them are
unreachable for longer than the horizon allows, every such signer stops signing blocks and attestations
at the same moment. Two protocol families with separate operators make that much less likely than with
Roughtime alone, but it is still a shared dependency. In a cluster where DVTEE holds enough shares that the threshold needs it, the
validators go offline together.

* **Use different lists.** The operators in one cluster shouldn't all use the default list. Each
  should configure their own `--roughtime-server` and `--nts-server` lists and `--roughtime-quorum`
  (in a guest: `scripts/make-provision-disk.sh -R roughtime.txt -N nts.txt -Q n`), so that no set of `quorum` servers is shared
  by everyone. A longer list with the same quorum also helps: safety needs fewer than `quorum` liars,
  whatever the length, while liveness needs only `quorum` answers.
* **Use different network paths.** Different servers behind one provider, region or upstream can
  still fail together.
* **Watch it.** `dvtee_roughtime_server_up` and `dvtee_roughtime_agreeing` (see Metrics) show a
  quorum thinning out before signing stops.
* **The structural fix** is a time source that doesn't depend on public servers at all: timestamps
  from the cluster's other signers (peer-witness time, planned, see
  [docs/cluster-edits.md](../docs/cluster-edits.md)).

Restarting or upgrading DVTEE guests safely, one per cluster at a time and not during non-finality, is in
[docs/operations.md](../docs/operations.md).

## Metrics

`--metrics-listen ADDR` (env `DVTEE_METRICS_LISTEN`) serves Prometheus metrics at `GET /metrics`, over
plain HTTP, on a listener of its own. It is off by default and must be a different address from the
signing and public listeners. Labels carry request types, results and Roughtime server addresses,
never keys, pubkeys or tokens. It is not served in keymanager import mode. In a guest, provision with
`make-provision-disk.sh -M` (the guest listens on port 9002) and forward it with
`launch-snp-guest.sh --metrics-addr 127.0.0.1:PORT`.

| Metric | Type | Meaning |
|---|---|---|
| `dvtee_build_info{version,network,platform}` | gauge | Always 1 |
| `dvtee_boot_info{boot_id}` | gauge | Always 1. The boot id is random per start and bound into the attestation evidence; two at once for one signer (same TLS certificate) mean a cloned guest |
| `dvtee_keys` | gauge | Keys loaded |
| `dvtee_sign_requests_total{type,result}` | counter | Sign requests. `type` is the request type in lower case (`unknown` before the body parses); `result` is `signed`, `bad_request`, `not_found`, `forbidden`, `refused_slashing`, `refused_floor`, `refused_horizon`, `refused_source`, `not_ready`, `stale` or `error`. Requests refused by the token check before the handler aren't counted |
| `dvtee_sign_duration_seconds{type}` | histogram | Request to signature, for signed requests (buckets 1 ms to 5 s) |
| `dvtee_start_floor_epoch` | gauge | Blocks and attestations up to this epoch are refused |
| `dvtee_horizon_epoch` | gauge | Highest epoch signable on the last trusted reading |
| `dvtee_trusted_time_age_seconds` | gauge | Guest time since the last quorum reading |
| `dvtee_trusted_time_ok` | gauge | 1 while the last reading is set and not expired |
| `dvtee_roughtime_quorum` | gauge | Time servers, Roughtime and NTS, that must agree |
| `dvtee_roughtime_agreeing` | gauge | Servers in the last measurement's agreeing set (0 without a quorum) |
| `dvtee_roughtime_measurements_total{result}` | counter | Measurements of both families together, `ok` or `failed` |
| `dvtee_roughtime_server_up{server,kind}` | gauge | 1 if the server's last answer verified; `kind` is `roughtime` or `nts` |
| `dvtee_roughtime_server_rtt_seconds{server,kind}` | gauge | Round trip of its last verified answer |

The anti-rollback metrics appear only when anti-rollback is on. For a restart or an image upgrade,
the signer is back once `dvtee_sign_requests_total{result="signed"}` rises for blocks or attestations,
which needs the current epoch to be past `dvtee_start_floor_epoch`.

## Tests

```sh
cargo test
cargo test --features insecure-dev
```

* **Test vectors.** `tests/vectors/` holds request bodies, signing roots and signatures, plus EIP-2335
  keystores. They were generated by `tests/vecgen` with upstream go-eth2-client v0.30.3, herumi BLS and
  the wealdtech keystore encryptor. This is the stack charon uses, without charon's go-eth2-client
  fork.
* **Regenerating them.** Run `cd tests/vecgen && go run . ../vectors`.
* **Gloas vectors.** The Gloas vectors use go-eth2-client's `spec/gloas`. They run on Hoodi with Gloas
  scheduled at epoch 60000 (`tests/vectors/gloas-config.yaml`).
* **Web3Signer examples.** `tests/web3signer_examples.rs` checks Web3Signer 26.9.0's OpenAPI Gloas
  request examples (Apache-2.0, vendored in `tests/vectors/`).
* **hegota-devnet-0.** `tests/hegota_devnet.rs` checks the signing roots of the last Gloas block and
  the first two Heze blocks and their envelopes (one with 19 registration requests, one with none)
  against the signatures the devnet's proposers made, and that requests claiming the wrong fork or
  carrying the wrong request lists are refused.
* **Spec tests.** The consensus spec tests (v1.7.0-beta.6 `ssz_static`, Gloas and Heze) and the
  ssz-specs progressive vectors are not vendored. Fetch and run them with:

  ```sh
  scripts/fetch-spec-tests.sh            # streams ~1 GB, extracts ~1 MB into spec-tests/
  SPEC_TESTS_DIR=$PWD/spec-tests cargo test --test spec_tests -- --nocapture
  ```
* **Interchange tests.** The EIP-3076 slashing protection interchange tests (v5.3.0) run against the
  database. Results are compared with `should_succeed`, the field for minimal implementations:

  ```sh
  scripts/fetch-interchange-tests.sh     # ~8 KB download into interchange-tests/
  INTERCHANGE_TESTS_DIR=$PWD/interchange-tests cargo test --test interchange_tests -- --nocapture
  ```

## Load test

`scripts/load-test.sh` measures signatures per slot within a latency budget, with a charon DV's full
duty mix, against the real binary over TLS with an fsynced slashing database. The tool is
`dvtee-load` (`--features load-test`, not built by default). Method and results are in
[`docs/load-test.md`](../docs/load-test.md).
