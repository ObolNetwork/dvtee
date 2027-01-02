# Operating DVTEE: restarts, upgrades and trusted time

A DVTEE restart is not free. A restart in the wrong conditions, or two at once in one cluster, can take a
validator offline. This page says when a restart is safe and in what order to do it. The rules behind it are
in [`signer/README.md`](../signer/README.md#anti-rollback-start-floor-and-horizon).

## What a restart costs

Every start of the signer sets a **start floor** from trusted time. With `k = 1` (the default) it then
refuses blocks and attestations for about three epochs (about 20 minutes on mainnet and Hoodi). Other request
types are not affected. The floor makes a rolled-back data disk harmless, and it is recomputed on every start,
so the cost is paid on every restart: guest reboot, image upgrade, host reboot, power cut.

Two conditions make it worse:

* **Non-finality.** After a restart the signer also refuses attestations whose source epoch is before
  `floor - 1`. On a finalizing chain the source is the previous epoch or the one before it, so this costs
  nothing extra. While the chain is not finalizing, the justified checkpoint lags. The guest then sits out
  until justification catches up past its floor, which is exactly when its votes are most needed. **Never
  restart signers during prolonged non-finality.** (A signer whose first trusted reading is in epoch 0 or 1
  waives this rule: nothing can have been signed before genesis, see `docs/leanxmss-threshold.md`.)
* **No trusted time.** The floor needs a quorum of time servers (Roughtime and NTS). A guest that
  starts without one refuses blocks and attestations (503) until the quorum answers.

## One DVTEE at a time

In a cluster where DVTEE holds more than `n - t` shares, a validator needs at least one DVTEE signature. For
example, 2 of 4 shares at threshold 3. Restarting two of those guests together takes the validator offline for
the whole floor wait, or longer during non-finality. So:

**Never restart, upgrade or move more than one DVTEE guest of a cluster at a time. Wait until the first one
signs again before you touch the next.**

Operators in a cluster coordinate this like any other planned downtime, in the cluster's own channel.

## Before a restart or upgrade

1. **The chain is finalizing.** On the beacon node:

   ```sh
   curl -s $BN/eth/v1/beacon/states/head/finality_checkpoints | jq '.data.current_justified.epoch'
   curl -s $BN/eth/v1/beacon/headers/head | jq '.data.header.message.slot | tonumber / 32 | floor'
   ```

   The justified epoch should be the current epoch minus 1 or 2. If it lags further, don't restart unless you
   must, and never restart a second guest.
2. **Trusted time is healthy, here and on the other DVTEE guests of the cluster.** With metrics on
   (`--metrics-listen`, or `make-provision-disk.sh -M` and `launch-snp-guest.sh --metrics-addr`), `dvtee_roughtime_agreeing` is at least `dvtee_roughtime_quorum`, and
   `dvtee_roughtime_server_up` shows which servers answer. A quorum with no spare servers means that one more
   server going down stops every guest that uses the same list.
3. **The other DVTEE guests of the cluster are signing,** past their own floors (see the next section).

## After a restart: when is a guest signing again?

A guest has finished its restart when all of these hold:

* the attestation evidence verifies as before (measurement, minimum TCB, cluster lock);
* `dvtee_start_floor_epoch` is below the current epoch;
* `dvtee_sign_requests_total{type="attestation",result="signed"}` is rising;
* charon's `/readyz` is ok, and the cluster's other nodes count this node as participating
  (`core_tracker_participation` in charon's metrics).

Only then move on to the next guest.

## Upgrading the image

The guest image is measured, so a new image is a new guest. Its data disk is sealed to a different
measurement, and it starts empty. Until threshold recovery (`charon edit recover`, designed in
[cluster-edits.md](cluster-edits.md)) is built, an upgrade re-imports the share from the operator's backup
outside the TEE:

1. Check the conditions under [Before a restart or upgrade](#before-a-restart-or-upgrade).
2. Stop the validator client, then the old guest. **Never run the old and the new guest with the same share
   at once.**
3. Boot the new image in keymanager import mode, attest it (new measurement, same minimum TCB), import the
   keystores and pin the same cluster lock.
4. Point the validator client at the new guest's attested certificate and start it.
5. Wait until the guest signs again (previous section) before upgrading the next guest of the cluster.

Keep the old guest's sealed data disk until the new guest has signed for a while. The old image can still open
it, so it is the fallback.

## Spreading trusted time across operators

Every guest on the default lists depends on the same ten servers: five Roughtime and five NTS, run by
different operators over different protocols, so an outage of one family alone is covered by the other.
If all but two of them become unreachable for longer than the last reading's horizon (one to two epochs with `k = 1`), every such guest stops signing blocks and attestations
at the same time. In a cluster where DVTEE holds more than `n - t` shares, that is a validator outage. To avoid
a shared failure:

* **Use different lists in one cluster.** Each operator sets their own servers and quorum. On the command
  line that is `--roughtime-server`, `--nts-server` and `--roughtime-quorum`; on the guest image it is
  `config/roughtime-servers`, `config/nts-servers` and `config/roughtime-quorum` on the provisioning disk
  (`make-provision-disk.sh -R roughtime.txt -N nts.txt -Q 3`). Keep the quorum at 3 or
  more on public networks. Fewer than the quorum may lie, so the quorum, not the list length, sets the safety
  margin, and a longer list only adds spare servers.
* **Use independent network paths.** Guests behind the same provider or the same egress share its
  outages. A different server list doesn't help if the path to every server fails together.
* **Watch it.** `dvtee_roughtime_server_up` per server (its `kind` label says Roughtime or NTS) and
  `dvtee_roughtime_agreeing` against the quorum show
  a shrinking quorum before it fails.

The structural fix is a time source that doesn't depend on public servers at all: timestamps witnessed by
the cluster's other operators, as designed in [cluster-edits.md](cluster-edits.md). That only removes the
shared failure if those operators also sit on independent networks.
