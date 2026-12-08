#!/bin/bash
# Runs dvtee's fuzz targets for a time budget and collects any failures.
#
#   signer/fuzz/run.sh [--smoke] [--time SECS] [--jobs N] [--out DIR] [target ...]
#
#   --smoke     30 s per target, one job (CI and quick checks)
#   --time      seconds per target (default 3600)
#   --jobs      parallel libFuzzer processes per target (default: a quarter of the
#               CPUs, so a shared host keeps working)
#   --out       work directory (default signer/fuzz/out, git-ignored)
#   target      any of: sign_request cluster_lock interchange keystore roughtime ssz auth_files
#               (default: all)
#
# Needs a nightly toolchain and cargo-fuzz (docs/fuzzing.md). The tracked
# seeds in corpus/<target> are never modified; the growing corpus lives in
# OUT/corpus/<target>. Failures (crash-*, oom-*, timeout-*, leak-*) land in
# OUT/artifacts/<target>/, each minimized next to it as minimized-<name>.
# OUT/summary.txt gets a header per run and one line per target, appended, so
# a restart keeps earlier lines. A re-run reuses OUT/corpus (it resumes).
# Stop it with Ctrl-C or TERM to this script: each target runs in its own
# process group, which is stopped as a whole (libFuzzer's fork mode ignores
# SIGINT, so signalling cargo-fuzz alone does not work).
# Exits 1 if any target produced a failure, 2 on a usage or build error.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ALL=(sign_request cluster_lock interchange keystore roughtime ssz auth_files)
TIME=3600
JOBS=$(( $(nproc) / 4 > 0 ? $(nproc) / 4 : 1 ))
OUT=$HERE/out
TARGETS=()

while (($#)); do
	case $1 in
	--smoke) TIME=30 JOBS=1; shift ;;
	--time) TIME=${2:?}; shift 2 ;;
	--jobs) JOBS=${2:?}; shift 2 ;;
	--out) OUT=${2:?}; shift 2 ;;
	-h | --help) sed -n '2,24p' "$0"; exit 0 ;;
	-*) echo "unknown option $1" >&2; exit 2 ;;
	*) TARGETS+=("$1"); shift ;;
	esac
done
((${#TARGETS[@]})) || TARGETS=("${ALL[@]}")
for t in "${TARGETS[@]}"; do
	[[ " ${ALL[*]} " == *" $t "* ]] || { echo "unknown target $t" >&2; exit 2; }
done

cd "$HERE/.."
cargo +nightly fuzz build -O >&2 || exit 2

mkdir -p "$OUT"
echo "# $(date -u +%FT%TZ) commit $(git rev-parse --short HEAD 2>/dev/null || echo ?) time=$TIME jobs=$JOBS targets=${TARGETS[*]}" \
	>>"$OUT/summary.txt"
child=''
stop() {
	[[ -n $child ]] && kill -TERM -- "-$child" 2>/dev/null
	echo "stopped; summary so far: $OUT/summary.txt" >&2
	exit 130
}
trap stop INT TERM
failed=0
for t in "${TARGETS[@]}"; do
	work=$OUT/corpus/$t art=$OUT/artifacts/$t log=$OUT/logs/$t.log
	mkdir -p "$work" "$art" "$(dirname "$log")"
	before=$(find "$art" -maxdepth 1 -type f ! -name 'minimized-*' | wc -l)
	echo "== $t: ${TIME}s, $JOBS job(s)" >&2
	args=(-max_total_time="$TIME" -rss_limit_mb=2048 -timeout=10 -artifact_prefix="$art/" -print_final_stats=1)
	if ((JOBS > 1)); then
		args+=(-fork="$JOBS" -ignore_crashes=1 -ignore_ooms=1 -ignore_timeouts=1)
	fi
	# Its own process group, so stop() can end cargo-fuzz, the fork master and
	# its workers together.
	setsid cargo +nightly fuzz run -O "$t" "$work" "fuzz/corpus/$t" -- "${args[@]}" >"$log" 2>&1 &
	child=$!
	set +e
	wait "$child"
	rc=$?
	set -e
	child=
	new=$(( $(find "$art" -maxdepth 1 -type f ! -name 'minimized-*' | wc -l) - before ))
	# One job prints final stats; fork mode prints none on a normal exit, so
	# fall back to the master's last progress line (#N).
	execs=$( { grep -o -E 'stat::number_of_executed_units: *[0-9]+' "$log" || true; } | awk '{s += $NF} END {print s + 0}')
	if ((execs == 0)); then
		execs=$( { grep -o -E '^#[0-9]+' "$log" || true; } | tail -1 | tr -d '#')
		execs=${execs:-0}
	fi
	rate=$(grep -o -E 'exec/s: [0-9]+' "$log" | tail -1 | grep -o -E '[0-9]+' || echo "?")
	cov=$(grep -o -E 'cov: [0-9]+' "$log" | tail -1 | grep -o -E '[0-9]+' || echo "?")
	echo "$t execs=$execs exec_per_s=$rate cov=$cov new_failures=$new rc=$rc" | tee -a "$OUT/summary.txt" >&2
	if ((new > 0 || (rc != 0 && JOBS == 1))); then
		failed=1
		for f in "$art"/*; do
			b=$(basename "$f")
			[[ $b == minimized-* || -e $art/minimized-$b ]] && continue
			cargo +nightly fuzz tmin -O "$t" "$f" -- -exact_artifact_path="$art/minimized-$b" -runs=2000 \
				>>"$OUT/logs/$t.tmin.log" 2>&1 || true
		done
	fi
done
echo "summary: $OUT/summary.txt" >&2
exit "$failed"
