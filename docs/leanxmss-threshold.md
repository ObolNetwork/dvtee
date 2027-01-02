# Threshold leanXMSS shares (attestations)

*Experimental. Formats are v0 and change freely until something runs on a public devnet.*

DVTEE can hold shares of threshold leanXMSS keys (`leanxmss-threshold-prawns-v0`, the threshold keystore ERC draft)
next to its BLS keys and sign Izar attestations with them. It implements the optional threshold extension of the
remote signing API: a validator client that leaves its keys to a remote signer needs no leanXMSS code beyond two
request types and the combination, which its middleware does from public data.

Only attestations are supported. Proposals, PTC duties, VRF reveals and one-off messages (proof of possession,
deposits, exits) are not.

## Setup

- **Keystores.** Threshold keystores live in `--keystores-dir` with BLS ones, each with its password in the sibling
  `*.txt` (the `validator_keys/` layout charon writes). The BLS loader skips them by `scheme`. Each must:
  - name this chain's `chain_id`;
  - have role 0 (validator) and layout `orbit-v0`;
  - carry `cache.hash_tree_root`.

  A signer holds at most one share per group key. The signer pins each key from its own keystore (pubkey, shape,
  leaf ranges, cache root and origin) and holds no cache: every commitment arrives with an SSZ proof against the
  pinned cache root.
- **Network.** `--network` must be a `config.yaml` that schedules Izar: `IZAR_FORK_VERSION`, `IZAR_FORK_EPOCH` (the
  anchor of the keys' leaf layout) and `DEPOSIT_CHAIN_ID`. Izar is not added to the BLS fork schedule. A BLS request
  whose `fork_info` names Izar's version is refused with 403, as this signer doesn't know Izar's BLS rules.
- **Trusted time.** Required: start with `--anti-rollback=true` (and `--genesis-time` for a `config.yaml`). The signer
  refuses to start threshold shares without it. The genesis time must be pinned, not left to the host: it feeds the
  floor and the genesis exception below. In the guest image it is provisioned onto the sealed disk
  (`config/genesis-time`) with the rest of the settings.
- **State.** Leaf records, reservations and slashing protection go in `--data-dir/leanxmss/`.
  - `<group key>/records/` holds the tlxmss leaf records.
  - `<group key>/reservations.json` holds the leaf-to-slot bindings.
  - `slashing/` holds EIP-3076-style watermarks under 40-byte keys.
- **Migration.** `--leanxmss-interchange-import <file>` merges an EIP-8559 file before serving:
  - the file's used leaves of each held key go into its records, as a union: nothing reopens;
  - its attestation watermarks go into slashing protection;
  - items of other keys are skipped.

## API

`GET /api/v1/eth2/publicKeys?scheme=leanxmss-threshold-prawns-v0` lists the group keys (40 bytes, `0x` hex). Without
`scheme` the endpoint lists BLS keys exactly as before. `scheme=leanxmss` (whole keys) lists none, and any other scheme
is 400.

`POST /api/v1/eth2/sign/{group key}` takes two request types. Anything else for a share, a single-call `ATTESTATION`
included, is 400.

### Phase 1: `PQ_THRESHOLD_RESERVE`

```json
{"type": "PQ_THRESHOLD_RESERVE",
 "reserve": {"instance_type": "ATTESTATION", "slot": "421", "attempts": [1, 2, 3]}}
```

The signer:
1. derives the leaf: `2^24 + (epoch(slot) − IZAR_FORK_EPOCH)`;
2. checks that the key covers it and that trusted time allows the epoch;
3. binds the leaf to `(ATTESTATION, slot)` durably, so another slot of the epoch then gets 412;
4. returns, for each attempt, the 20-byte round-1 shares of every quorum holding this share, concatenated in
   ascending bitmask order.

Each attempt's mask context is `SHA-256("threshold-leanxmss/v1" || group key || 0x01 || u64le(slot) || u32le(attempt))`.

```json
{"leaf": "16777227", "shares": ["0x…(60 bytes at 3-of-4)", "0x…", "0x…"]}
```

### Phase 2: `PQ_THRESHOLD_SIGN`

```json
{"type": "PQ_THRESHOLD_SIGN",
 "threshold_sign": {
   "request": {"type": "ATTESTATION", "fork_info": {…Izar…}, "attestation": {…}},
   "rho": "0x…(20 bytes)",
   "commitment_proof": "0x…(c_e, rows root, SSZ branch)",
   "quorums": ["7"]}}
```

The signer checks these first, and writes nothing until they pass:
- `fork_info` names Izar;
- the target epoch is the slot's epoch;
- the slot matches the reservation;
- each quorum has exactly `t` members, below `n`, this share among them, with no repeats;
- the proof verifies against the pinned cache root;
- ρ matches the commitment.

Then, in order:
1. trusted time (floor, source fence, horizon);
2. slashing protection, recorded;
3. the leaf record, written by tlxmss before it computes anything.

Only then does it return one block per quorum:

```json
{"leaf": "16777227", "blocks": [{"quorum": "7", "round2": "0x…"}]}
```

An identical request returns the same blocks, and another quorum for the same message gets its own block. A different
message at a used leaf is refused. `commitment_proof` may be omitted once the signer holds the leaf's commitment.

### Errors

Errors follow the remote signing API's status split. The body is `{"message": "…", "code": "…"}`, and `code` is
optional. Clients act on the status.

| Status | When | Codes |
|---|---|---|
| 400 | a request no retry fixes: malformed, attempts out of range, a quorum, proof or ρ that doesn't check, a missing proof, an epoch before Izar or outside the key | `attempts`, `quorums`, `commitment_proof`, `rho`, `commitment_proof_required`, `fork_info`, `target`, `before_izar`, `not_covered` |
| 403 | a credential lacks the `duties` role | |
| 412 | never signed: the leaf is reserved for another slot or was never reserved, slashing protection, the leaf record, the trusted-time floor or source fence | `reserved`, `not_reserved`, `slashing`, `leaf`, `refused_floor`, `refused_source` |
| 503 | not yet (with `Retry-After`): waiting for the first trusted-time reading, a stale reading, a target past the horizon | `not_ready`, `stale`, `refused_horizon` |

A target past the trusted-time horizon is 503 here, since it becomes signable as time moves on; BLS requests still
get 412 for it.

## Restarts

Every start recovers:
- **Leaf records** open in tlxmss's recover mode, the first start included, so a wiped or rolled-back record looks no
  different from a first start.
- **The attestation range** stays closed until the first trusted-time reading. It then opens from the first epoch
  the clock allows: with the clock's upper bound at boot in epoch C and the default `k = 1`, targets from C + 3 and
  sources from C + 1. The clock's horizon keeps every release within one epoch of trusted time, so no earlier run
  released anything at or past the fence.
- **The one-off leaves** stay closed.

A routine restart costs the epochs up to C + 2.

**The source rule.** After a start in epoch C the signer refuses attestations whose source is below C + 1 (the floor
minus one), until the chain justifies that epoch. An earlier run signed nothing at or above the floor, so this rules
out a new vote surrounding an old one after a rollback. On a finalizing chain it costs nothing extra.

**The genesis exception.** If the run's first trusted-time reading is in epoch 0 or 1 (the signer started before
genesis or in its first two epochs), the source rule is waived for that whole run. An earlier run could only have
signed targets above its own floor, at least epoch 3, and at most the horizon of a reading before this one, at most
epoch 2, so no earlier run signed anything on this network. There is no old vote to surround. The target floor and
the horizon still apply, and the decision comes from that first reading only: a later restart, or a data directory
restored from genesis time, gets the rule back. Without it, a signer that starts before genesis refuses source epoch
0 until the chain first justifies, and a devnet that needs the signer's stake to justify never does. The metric
`dvtee_anti_rollback_genesis_exception` shows the decision.

**Never restart signers during prolonged non-finality.** The justified checkpoint then lags, and a restarted signer
sits out until justification catches up past its floor. If restarted signers hold more than a third of the core's
stake, that wait doesn't end until the inactivity leak resolves it.

## A keyless validator client

A VC (or its middleware) holding no key and no cache does this per attestation:

1. **Before the epoch:** `PQ_THRESHOLD_RESERVE` at each of its share's signers, for the duty's slot and the attempts
   it may need. In a DV the middleware pools the round-1 shares and combines ρ for a quorum with the public cache
   (`Combiner::combine_round1`), checked against the leaf's commitment.
2. **Once the attestation is agreed:** `PQ_THRESHOLD_SIGN` with the typed attestation, ρ, the leaf's commitment proof
   (`Combiner::commitment_proof`) and the quorum.
3. **Combine** the quorum's blocks with the public cache (`Combiner::combine_round2`) into a standard 2,264-byte
   leanXMSS signature, and verify it.

`signer/tests/leanxmss_threshold.rs` runs this against four DVTEE signers holding a dealt 3-of-4 key, and verifies
each signature with leanVM's `lean_xmss::verify`. It also covers:
- the Izar signing root, against a consensus-specs pyspec vector;
- restarts, and a full rollback of every signer's data;
- an EIP-8559 import;
- the 400, 412 and 503 refusals in the table.
