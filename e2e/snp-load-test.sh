#!/bin/bash
# Load test of dvtee inside a throwaway SEV-SNP guest (test keys only; the load
# tool's own devnet config, so no live network or keys). See docs/load-test.md.
#   LOAD=path/to/dvtee-load e2e/snp-load-test.sh <image dir> <min tcb> [keys]
# Build the tool with `cargo build --release --features load-test` in signer/.
# Ports 127.0.0.1:19050 (signing) and :19051; work dir $HOME/guests/load.
set -euo pipefail
R=$(cd "$(dirname "$0")/.." && pwd)
IMG=$(readlink -f "${1:?image dir}") MIN_TCB=${2:?min tcb} KEYS=${3:-10016}
LOAD=$(readlink -f "${LOAD:?path to dvtee-load}")
S=$IMG/dvtee G=${DVTEE_LOAD_DIR:-$HOME/guests/load} W=$G/work
SP=127.0.0.1:19050 PP=127.0.0.1:19051
log() { echo "== $(date -u +%T) $*"; }
stop() { [[ -S $G/qmp.sock ]] && printf '%s' '{"execute":"qmp_capabilities"}{"execute":"quit"}' | sudo socat - "UNIX-CONNECT:$G/qmp.sock" >/dev/null 2>&1 || true; }
trap stop EXIT

stop; sleep 1; sudo rm -rf "$G"; mkdir -p "$W"; chmod 700 "$G"; cd "$G"
M=$("$R/scripts/expected-measurement.sh" --uki "$IMG/dvtee.efi" --json | jq -r .measurement)
"$LOAD" devnet-config --network hoodi --out "$W/cfg" >/dev/null
"$LOAD" keygen --keys "$KEYS" --work-dir "$W" >/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 \
	-subj "/CN=load" -keyout vc.key -out vc.crt 2>/dev/null
echo "load $(openssl x509 -in vc.crt -noout -fingerprint -sha256 | cut -d= -f2) duties" >knownClients.txt
"$R/scripts/make-provision-disk.sh" -o prov.img -k "$W/keys-$KEYS" -c "$W/cfg/config.yaml" \
	-g "$(cat "$W/cfg/genesis-validators-root")" -K knownClients.txt -s localhost,127.0.0.1 >/dev/null
truncate -s 2G data.img
sudo setsid nohup "$R/scripts/launch-snp-guest.sh" --uki "$IMG/dvtee.efi" --image "$IMG/dvtee.raw" \
	--data data.img --provision prov.img --serial-log serial.log --qmp qmp.sock \
	--signer-addr "$SP" --public-addr "$PP" >>qemu.out 2>&1 </dev/null &
for _ in $(seq 300); do sleep 2; sudo grep -aq "dvtee serving" serial.log 2>/dev/null && break; done
sudo grep -aq "dvtee serving" serial.log || { sudo tail -c 3000 serial.log; exit 1; }
log "guest serving with $KEYS keys"
nonce=$(openssl rand -hex 32)
curl -sk "https://$PP/api/v1/tee/attestation?nonce=$nonce" >evidence.json
"$S" verify-evidence --evidence evidence.json --nonce "$nonce" --expected-measurement "$M" --fetch-vcek \
	--min-tcb "$MIN_TCB" | grep -E "measurement|min tcb|amd chain"
jq -r .tls_certificate evidence.json >cert.pem

run() { # start_epoch args...
	local s=$1; shift
	log "run $*"
	"$LOAD" run --url "https://$SP" --ca cert.pem --client-cert vc.crt --client-key vc.key \
		--keys "$KEYS" --start-epoch "$s" --work-dir "$W" "$@" 2>&1 | grep -v -E "^(warning|warm-up)"
}
run 60000 --attesters-per-slot 10 --slot-ms 3000 --warmup-slots 2 --epochs 1
run 61000 --attesters-per-slot 100 --slot-ms 3000 --warmup-slots 2 --epochs 1
run 62000 --attesters-per-slot 1000 --slot-ms 3000 --warmup-slots 2 --epochs 1
run 63000 --slot-ms 12000 --epochs 1
