#!/bin/bash
# Differential test: dvtee and Web3Signer sign the same random requests with
# the same test key and must produce the same signatures (docs/fuzzing.md).
#
#   e2e/differential/run.sh [N] [SEED]          default N=500, SEED=1
#
# Env: WEB3SIGNER_IMAGE (default consensys/web3signer:26.12.0, the first
# release with Gloas on Hoodi), PORT (default 9100, bound to 127.0.0.1).
# Needs docker, curl, jq and cargo. Starts Web3Signer on Hoodi with slashing
# protection off and the vectors' test key (never a real key), runs
# signer/tests/differential.rs, and removes the container. Exit status is the
# test's: non-zero on any signature mismatch.
set -euo pipefail

R=$(cd "$(dirname "$0")/../.." && pwd)
N=${1:-500}
SEED=${2:-1}
IMAGE=${WEB3SIGNER_IMAGE:-consensys/web3signer:26.12.0}
PORT=${PORT:-9100}
NAME=dvtee-diff-web3signer

keys=$(mktemp -d)
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; rm -rf "$keys"; }
trap cleanup EXIT

sk=$(jq -r .secret_key "$R/signer/tests/vectors/signing_vectors.json")
cat >"$keys/test-key.yaml" <<EOF
type: "file-raw"
keyType: "BLS"
privateKey: "$sk"
EOF
chmod 755 "$keys"
chmod 644 "$keys/test-key.yaml"

docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" -p "127.0.0.1:$PORT:9000" -v "$keys:/keys:ro" "$IMAGE" \
	--key-store-path=/keys --http-listen-host=0.0.0.0 --http-listen-port=9000 \
	--http-host-allowlist='*' eth2 --network=hoodi --slashing-protection-enabled=false >/dev/null

echo "waiting for $IMAGE on 127.0.0.1:$PORT" >&2
for _ in $(seq 120); do
	curl -sf "http://127.0.0.1:$PORT/upcheck" >/dev/null && break
	sleep 1
done
curl -sf "http://127.0.0.1:$PORT/upcheck" >/dev/null || { docker logs "$NAME" | tail -30; exit 2; }
pk=$(jq -r .public_key "$R/signer/tests/vectors/signing_vectors.json")
curl -sf "http://127.0.0.1:$PORT/api/v1/eth2/publicKeys" | grep -qi "${pk#0x}" \
	|| { echo "Web3Signer did not load the test key" >&2; docker logs "$NAME" | tail -30; exit 2; }

cd "$R/signer"
DIFF_N=$N DIFF_SEED=$SEED WEB3SIGNER_URL="http://127.0.0.1:$PORT" \
	cargo test --release --test differential -- --ignored --nocapture
