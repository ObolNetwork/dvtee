#!/bin/bash
# Builds the TEMPORARY provisioning disk the guest reads once, on first boot
# (image/mkosi.extra/usr/lib/dvtee/provision): a plain tar archive used
# as a raw virtio disk with serial=dvtee-prov.
#
# WARNING: the host can read this disk, keystores and passwords included.
# Use it for devnet and test keys only.
#
#   scripts/make-provision-disk.sh -o prov.img -k validator_keys/ -n hoodi
#   scripts/make-provision-disk.sh -o prov.img -k validator_keys/ \
#       -c config.yaml -g 0x<genesis validators root> [-G genesis-time] [-s localhost,127.0.0.1] \
#       [-K knownClients.txt] [-L cluster-lock.json] [-T tokens.txt] [-l debug]
#       [-R roughtime-servers.txt] [-N nts-servers.txt] [-Q quorum] [-M] [-P proposer-config.json] [-F]
#   scripts/make-provision-disk.sh -o prov.img -I -n hoodi -T tokens.txt [-s ...] [-K ...]
#
# -R: this operator's own Roughtime servers, one BASE64KEY@host:port per line
# (1 to 16), instead of the defaults; -N: its own NTS servers, one host or
# host:port per line (1 to 16), or `none`; -Q: how many time servers,
# Roughtime and NTS together, must agree. Operators in one cluster should not
# all use the same lists (see signer/README.md).
# -G: with -c, the devnet's genesis time (Unix seconds). It is pinned on the
# sealed disk and turns anti-rollback on, which threshold leanXMSS shares need.
# -M: serve metrics on the guest's port 9002 (launch-snp-guest.sh --metrics-addr).
# -F: let a pinned proposer config's fee recipients replace the lock's (off by
# default: then a threshold-signed config pins gas limit and builders only).
# -P: charon's vc-config/proposer-config.json. Pinned only if a threshold of the
# lock's operators signed it (revision 1 or later); revision 0 is ignored.
#
# -I (keymanager import): no keys on this disk. The guest starts with none and
# takes them from `charon dkg --keymanager-address`, then the cluster lock;
# -T must list a token with the `import` role. Nothing secret is on the disk.
#
# -k takes charon's validator_keys/ layout: keystore-N.json with keystore-N.txt.
set -euo pipefail

usage() { awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0" >&2; exit 2; }

out='' keys='' import='' net='' cfg='' gvr='' gtime='' sans='' known='' lock='' tokens='' level=''
rservers='' nservers='' rquorum='' metrics='' pconfig='' pfees=''
while getopts o:k:In:c:g:G:s:K:L:T:l:R:N:Q:MP:Fh opt; do
	case $opt in
	o) out=$OPTARG ;;
	k) keys=$OPTARG ;;
	I) import=on ;;
	n) net=$OPTARG ;;
	c) cfg=$OPTARG ;;
	g) gvr=$OPTARG ;;
	G) gtime=$OPTARG ;;
	s) sans=$OPTARG ;;
	K) known=$OPTARG ;;
	L) lock=$OPTARG ;;
	T) tokens=$OPTARG ;;
	l) level=$OPTARG ;;
	R) rservers=$OPTARG ;;
	N) nservers=$OPTARG ;;
	Q) rquorum=$OPTARG ;;
	M) metrics=on ;;
	F) pfees=on ;;
	P) pconfig=$OPTARG ;;
	*) usage ;;
	esac
done
if [[ -n $import ]]; then
	[[ -n $out && -z $keys ]] || { echo "-I takes no -k: keys arrive over the keymanager API" >&2; exit 2; }
else
	[[ -n $out && -d $keys ]] || usage
fi
if [[ -n $cfg ]]; then
	[[ -z $net && -f $cfg && $gvr =~ ^0x[0-9a-fA-F]{64}$ ]] || { echo "-c needs -g 0x<64 hex> and no -n" >&2; exit 2; }
	net=config.yaml
else
	[[ $net =~ ^(mainnet|hoodi|sepolia)$ && -z $gvr && -z $gtime ]] || { echo "-n must be mainnet, hoodi or sepolia (or use -c and -g)" >&2; exit 2; }
fi
[[ -z $gtime || $gtime =~ ^[1-9][0-9]{0,11}$ ]] || { echo "-G must be Unix seconds" >&2; exit 2; }

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/validator_keys" "$stage/config"
n=0
for ks in ${keys:+"$keys"/keystore-*.json}; do
	[[ -f $ks ]] || continue
	base=$(basename "$ks" .json)
	[[ $base =~ ^keystore-[0-9]{1,5}$ ]] || { echo "unexpected keystore name $ks" >&2; exit 1; }
	[[ -f $keys/$base.txt ]] || { echo "$ks has no $base.txt" >&2; exit 1; }
	cp "$ks" "$keys/$base.txt" "$stage/validator_keys/"
	n=$((n + 1))
done
[[ -n $import ]] || ((n > 0)) || { echo "no keystore-*.json in $keys" >&2; exit 1; }

printf '%s\n' "$net" >"$stage/config/network"
if [[ $net == config.yaml ]]; then
	cp "$cfg" "$stage/config/config.yaml"
	printf '%s\n' "$gvr" >"$stage/config/genesis-validators-root"
	[[ -z $gtime ]] || printf '%s\n' "$gtime" >"$stage/config/genesis-time"
fi
[[ -z $sans ]] || printf '%s\n' "$sans" >"$stage/config/tls-sans"
[[ -z $known ]] || cp "$known" "$stage/config/knownClients.txt"
[[ -z $lock ]] || cp "$lock" "$stage/config/cluster-lock.json"
[[ -z $tokens ]] || cp "$tokens" "$stage/config/tokens.txt"
[[ -z $level ]] || printf '%s\n' "$level" >"$stage/config/log-level"
[[ -z $import ]] || printf 'on\n' >"$stage/config/keymanager-import"
[[ -z $rservers ]] || cp "$rservers" "$stage/config/roughtime-servers"
[[ -z $nservers ]] || cp "$nservers" "$stage/config/nts-servers"
[[ -z $rquorum ]] || printf '%s\n' "$rquorum" >"$stage/config/roughtime-quorum"
[[ -z $metrics ]] || printf 'on\n' >"$stage/config/metrics"
[[ -z $pconfig ]] || cp "$pconfig" "$stage/config/proposer-config.json"
[[ -z $pfees ]] || printf 'on\n' >"$stage/config/proposer-config-fee-recipients"
chmod -R u=rwX,go= "$stage"
# The same checks the guest runs, so a bad disk fails here rather than at boot.
# shellcheck source-path=SCRIPTDIR source=../image/mkosi.extra/usr/lib/dvtee/lib.sh
. "$(dirname "$0")/../image/mkosi.extra/usr/lib/dvtee/lib.sh"
dvtee_check_config "$stage" || exit 1

tar --create --format=gnu --owner=0 --group=0 --numeric-owner --mtime=@0 --sort=name \
	--directory "$stage" --file "$out" validator_keys config
if [[ -n $import ]]; then
	echo "wrote $out: keymanager import (no keys), network $net." >&2
else
	echo "wrote $out: $n keystore(s), network $net. The host can read it: test keys only." >&2
fi
