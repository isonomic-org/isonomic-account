#!/bin/sh
# Copyright 2026 Anud Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Runs every fuzz target for a few seconds: a check that each one builds and
# that nothing fails at once. It is no replacement for a long run.
#
#   fuzz/smoke.sh [seconds per target, 5 by default]
#
# Needs cargo-fuzz. On a toolchain that is not nightly it sets
# RUSTC_BOOTSTRAP=1. The frozen vectors are written into the corpora first,
# so the targets that read encoded bytes start from valid ones.
set -eu

cd "$(dirname "$0")"
seconds="${1:-5}"
vectors=../vectors/v1/vectors.txt

case "$(rustc --version)" in
*nightly*) ;;
*) export RUSTC_BOOTSTRAP=1 ;;
esac

# seed <target> <file name> <hex>...: the hex, as bytes, in the target's corpus.
seed() {
    target="$1"
    file="$2"
    shift 2
    mkdir -p "corpus/$target"
    perl -e 'print pack("H*", join("", @ARGV))' "$@" >"corpus/$target/vector-$file"
}

# framed <hex>: the hex with its length in bytes before it, as two bytes.
framed() {
    printf '%04x%s' "$((${#1} / 2))" "$1"
}

log=""
chain=""
while read -r name hex; do
    case "$name" in
    *.id | *.eth) continue ;;
    esac
    for target in envelope signed_formats records; do
        seed "$target" "$name" "$hex"
    done
    case "$name" in
    person.*) log="$log$(framed "$hex")" ;;
    grant.*) chain="$chain$(framed "$hex")" ;;
    esac
done <"$vectors"
seed key_log person "$log"
seed grant_chain grants "$chain"

cargo fuzz build -O -s none
out="$(mktemp)"
for target in $(cargo fuzz list); do
    if ! cargo fuzz run -O -s none "$target" -- \
        -max_total_time="$seconds" -max_len=16384 -print_final_stats=1 >"$out" 2>&1; then
        cat "$out"
        echo "$target failed; the input is in fuzz/artifacts/$target"
        exit 1
    fi
    echo "$target: $(sed -n 's/^stat::number_of_executed_units: *//p' "$out") runs"
done
rm -f "$out"
echo "every target ran for $seconds seconds with no failure"
