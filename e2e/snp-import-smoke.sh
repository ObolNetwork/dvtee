#!/bin/bash
# Hardware smoke test of keymanager import: a throwaway SEV-SNP guest in import mode,
# fed a test cluster (charon create cluster, never deposited) with curl:
# attest -> POST keystores (+ EIP-3076) -> POST lock -> exit 75 -> restart ->
# attest with lock hash -> sign a registration with cert+token / cert only.
# Run on the SNP host, from a clone of this repo, with a CI image directory:
#   e2e/snp-import-smoke.sh <image dir> <min tcb, e.g. 0xd517000000000004>
# Ports 127.0.0.1:19100 (signing) and :19101 (public); work dir $HOME/guests/t-import.
# Needs docker, jq, curl, openssl, socat and sudo for qemu.
set -euo pipefail
R=$(cd "$(dirname "$0")/.." && pwd)
IMG=$(readlink -f "${1:?image dir}") MIN_TCB=${2:?min tcb}
S=$IMG/dvtee
G=${DVTEE_SMOKE_DIR:-$HOME/guests/t-import}
FEE=0x000000000000000000000000000000000000dEaD
SP=127.0.0.1:19100 PP=127.0.0.1:19101

[[ $(git -C "$R" rev-parse HEAD) == "$(sed -n 's/^git_commit=//p' "$IMG/BUILDINFO")" ]] \
	|| echo "warning: this checkout is not the image's commit; the expected measurement may differ" >&2
M=$("$R/scripts/expected-measurement.sh" --uki "$IMG/dvtee.efi" --json | jq -r .measurement)
echo "expected measurement $M"

stop() { [[ -S $G/qmp.sock ]] && printf '%s' '{"execute":"qmp_capabilities"}{"execute":"quit"}' | sudo socat - "UNIX-CONNECT:$G/qmp.sock" >/dev/null 2>&1 || true; }
stop; sleep 1
sudo rm -rf "$G"; mkdir -p "$G"; chmod 700 "$G"; cd "$G"

# A test cluster on disk; node0's share goes to the guest. Every node's lock
# file is the same, so there is no "wrong lock" case here.
docker run --rm -u "$(id -u):$(id -g)" -v "$G:/w" obolnetwork/charon:v1.11.3 create cluster \
	--nodes 4 --num-validators 2 --network hoodi --fee-recipient-addresses $FEE \
	--withdrawal-addresses $FEE --cluster-dir /w/cluster >create.log 2>&1 || { tail create.log; exit 1; }
N0=$G/cluster/node0
LOCK_HASH=$(jq -r .lock_hash "$N0/cluster-lock.json")

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
	-subj "/CN=vc-t" -keyout vc.key -out vc.crt 2>/dev/null
echo "vc-t $(openssl x509 -in vc.crt -noout -fingerprint -sha256 | cut -d= -f2) duties" >knownClients.txt
IT=$(openssl rand -hex 32) VT=$(openssl rand -hex 32)
printf 'charon %s import\nvc-t %s duties\n' "$IT" "$VT" >tokens.txt
chmod 600 vc.key tokens.txt
"$R/scripts/make-provision-disk.sh" -o prov.img -I -n hoodi -T tokens.txt -K knownClients.txt \
	-s localhost,127.0.0.1 >prov.log 2>&1 || { cat prov.log; exit 1; }
truncate -s 1G data.img

boot() {
	local prov=(); [[ -f prov.img ]] && prov=(--provision prov.img)
	sudo setsid nohup "$R/scripts/launch-snp-guest.sh" --uki "$IMG/dvtee.efi" --image "$IMG/dvtee.raw" \
		--data data.img "${prov[@]}" --serial-log serial.log --qmp qmp.sock \
		--signer-addr "$SP" --public-addr "$PP" >>qemu.out 2>&1 </dev/null &
}
waitfor() { # pattern
	for _ in $(seq 90); do sleep 2; sudo grep -aq "$1" serial.log 2>/dev/null && return 0; done
	echo "timeout waiting for: $1"; sudo sed 's/\x1b\[[0-9;]*[a-zA-Z]//g' serial.log | tail -40; exit 1
}
attest() { # extra verify-evidence args...
	local nonce; nonce=$(openssl rand -hex 32)
	curl -sk "https://$PP/api/v1/tee/attestation?nonce=$nonce" >evidence.json
	"$S" verify-evidence --evidence evidence.json --nonce "$nonce" --expected-measurement "$M" \
		--fetch-vcek --min-tcb "$MIN_TCB" "$@" | grep -E ": +(OK|FAIL|MISMATCH)|cluster lock|tcb|measurement|error" || true
	jq -r .tls_certificate evidence.json >signer-cert.pem
}

echo "== boot 1 (import mode)"
boot
waitfor "import mode"
for _ in $(seq 30); do curl -sk -o /dev/null "https://$PP/upcheck" && break; sleep 1; done
sudo sed 's/\x1b\[[0-9;]*[a-zA-Z]//g' serial.log | grep -a -E "unlock: |provision|import mode|trusted time" | cut -c1-200
shred -u prov.img && echo "provisioning disk shredded (it held no secrets)"
attest
echo "status page: $(curl -s --cacert signer-cert.pem -H 'accept: text/html' -o /dev/null -w '%{http_code} %{content_type}' "https://$PP/api/v1/tee/attestation")"

echo "== import"
SHARE=$(jq -r .pubkey "$N0/validator_keys/keystore-0.json")
GVR=0x212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f
jq -n --arg pk "0x${SHARE#0x}" --arg gvr $GVR '{metadata:{interchange_format_version:"5",genesis_validators_root:$gvr},
	data:[{pubkey:$pk,signed_blocks:[{slot:"1000"}],signed_attestations:[{source_epoch:"30",target_epoch:"31"}]}]} | tostring' >sp.json
jq -n --slurpfile sp sp.json \
	--rawfile k0 "$N0/validator_keys/keystore-0.json" --rawfile k1 "$N0/validator_keys/keystore-1.json" \
	--rawfile p0 "$N0/validator_keys/keystore-0.txt" --rawfile p1 "$N0/validator_keys/keystore-1.txt" \
	'{keystores:[$k0,$k1],passwords:[($p0|rtrimstr("\n")),($p1|rtrimstr("\n"))],slashing_protection:$sp[0]}' >import.json
chmod 600 import.json
echo "no token:    $(curl -s -o /dev/null -w %{http_code} --cacert signer-cert.pem -H content-type:application/json --data-binary @import.json "https://$PP/eth/v1/keystores")"
echo "vc token:    $(curl -s -o /dev/null -w %{http_code} --cacert signer-cert.pem -H "Authorization: Bearer $VT" -H content-type:application/json --data-binary @import.json "https://$PP/eth/v1/keystores")"
echo "import:      $(curl -s -w ' %{http_code}' --cacert signer-cert.pem -H "Authorization: Bearer $IT" -H content-type:application/json --data-binary @import.json "https://$PP/eth/v1/keystores" | cut -c1-300)"
echo "again:       $(curl -s -o /dev/null -w %{http_code} --cacert signer-cert.pem -H "Authorization: Bearer $IT" -H content-type:application/json --data-binary @import.json "https://$PP/eth/v1/keystores")"
shred -u import.json
echo "lock:        $(curl -s -w ' %{http_code}' --cacert signer-cert.pem -H "Authorization: Bearer $IT" -H content-type:application/json --data-binary @"$N0/cluster-lock.json" "https://$PP/dvtee/v1/cluster-lock" | cut -c1-200)"

echo "== restart after exit 75"
waitfor "dvtee serving"
sudo sed 's/\x1b\[[0-9;]*[a-zA-Z]//g' serial.log | grep -a -E "import|pinned|75|serving|floor" | tail -8 | cut -c1-200
attest --expected-cluster-lock-hash "$LOCK_HASH"

echo "== signing"
DV=$(jq -r '.distributed_validators[0].distributed_public_key' "$N0/cluster-lock.json")
body=$(jq -n --arg pk "$DV" --arg fee "$FEE" --arg ts "$(date +%s)" \
	'{type:"VALIDATOR_REGISTRATION",validator_registration:{fee_recipient:$fee,gas_limit:"60000000",timestamp:$ts,pubkey:$pk}}')
SURL="https://$SP/api/v1/eth2/sign/0x${SHARE#0x}"
echo "cert+token:  $(curl -s -o /dev/null -w %{http_code} --cacert signer-cert.pem --cert vc.crt --key vc.key -H "Authorization: Bearer $VT" -H content-type:application/json -d "$body" "$SURL")"
echo "cert only:   $(curl -s -o /dev/null -w %{http_code} --cacert signer-cert.pem --cert vc.crt --key vc.key -H content-type:application/json -d "$body" "$SURL")"
echo "import tok:  $(curl -s -o /dev/null -w %{http_code} --cacert signer-cert.pem --cert vc.crt --key vc.key -H "Authorization: Bearer $IT" -H content-type:application/json -d "$body" "$SURL")"
echo "keys listed: $(curl -s --cacert signer-cert.pem --cert vc.crt --key vc.key -H "Authorization: Bearer $VT" "https://$SP/api/v1/eth2/publicKeys" | jq -c 'length')"

echo "== power cut and reboot (sealed disk, no provisioning disk)"
stop; sleep 2; boot
waitfor "dvtee serving"
attest --expected-cluster-lock-hash "$LOCK_HASH" | grep -E "cluster lock|measurement"
echo "after reboot cert+token: $(curl -s -o /dev/null -w %{http_code} --cacert signer-cert.pem --cert vc.crt --key vc.key -H "Authorization: Bearer $VT" -H content-type:application/json -d "$body" "$SURL")"
echo "guest left running on $SP / $PP; stop with: printf '{\"execute\":\"qmp_capabilities\"}{\"execute\":\"quit\"}' | sudo socat - UNIX-CONNECT:$G/qmp.sock"
