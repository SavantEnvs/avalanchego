#!/usr/bin/env bash
#
# mayhem/build.sh — build avalanchego's fuzz targets (go-118-fuzz-build -> libFuzzer + ASan) and the
# pre-built `go test` binaries that mayhem/test.sh runs.
#
# AIR-GAPPED CONTRACT (SPEC §6.5): the PATCH tier re-runs this OFFLINE. The first (online) build fills
# $GOMODCACHE (pinned under /opt/toolchains); GOPROXY lists that cache as a file proxy first.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SRC:=/mayhem}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
# OSS-Fuzz Go path is ASan-only for the libFuzzer link.
: "${SANITIZER_FLAGS=-fsanitize=address}"
: "${MAYHEM_JOBS:=$(nproc)}"
export CC CXX LIB_FUZZING_ENGINE SANITIZER_FLAGS MAYHEM_JOBS
# DWARF < 4 (SPEC §6.2 item 10).
: "${GO_DEBUG_FLAGS:=-g -gdwarf-3}"

# upstream's go.work lists the graft modules; the root module reaches them by `replace`, so build
# the root module alone (workspace mode forbids -mod=mod).
export GOWORK=off
export GOFLAGS="${GOFLAGS:--mod=mod}"
export GOPROXY="${GOPROXY:-file://$(go env GOMODCACHE)/cache/download,https://proxy.golang.org,direct}"

cd "$SRC"
go version

# go-118-fuzz-build's testing shim must be on the module graph (no-op when already there).
go get github.com/AdamKorcz/go-118-fuzz-build/testing@v0.0.0-20250520111509-a70c2aa677fa

PKG=github.com/ava-labs/avalanchego/mayhem/fuzz
# target-name:Fuzz function (in $PKG unless a `:pkg` third field is given)
TARGETS="
fuzz_p2p_message:FuzzP2PMessage
fuzz_staking_certificate:FuzzStakingCertificate
fuzz_warp_message:FuzzWarpMessage
fuzz_avm:FuzzAVM
fuzz_platformvm:FuzzPlatformVM
fuzz_proposervm_block:FuzzProposerVMBlock
fuzz_string_decoders:FuzzStringDecoders
fuzz_bls_decode:FuzzBLSDecode
fuzz_merkledb_proofs:FuzzMerkleDBProofs
fuzz_bloom_parse:FuzzBloomParse
"

mkdir -p "$SRC/mayhem-build"
SHIM_O="$SRC/mayhem-build/go_runtime_ready.o"
LSAN_O="$SRC/mayhem-build/lsan_off.o"
$CC $GO_DEBUG_FLAGS -c "$SRC/mayhem/go_runtime_ready.c" -o "$SHIM_O"
$CXX $SANITIZER_FLAGS $GO_DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$LSAN_O"

for entry in $TARGETS; do
  name="${entry%%:*}"; rest="${entry#*:}"; fn="${rest%%:*}"
  pkg="$PKG"; [ "$rest" = "$fn" ] || pkg="${rest#*:}"
  echo "=== building $name ($fn in $pkg) ==="
  go-118-fuzz-build -o "$SRC/mayhem-build/$name.a" -func "$fn" "$pkg"
  $CXX $SANITIZER_FLAGS $LIB_FUZZING_ENGINE $GO_DEBUG_FLAGS "$SHIM_O" "$LSAN_O" \
      "$SRC/mayhem-build/$name.a" -o "$SRC/$name"
  nm "$SRC/$name" | grep ' T LLVMFuzzerInitialize$' >/dev/null \
    || { echo "build.sh: LLVMFuzzerInitialize shim missing from $SRC/$name" >&2; exit 1; }
  echo "built $SRC/$name"
done

# Upstream's own unit tests, pre-built with NORMAL flags; mayhem/test.sh only runs them.
TESTPKGS="./staking ./codec/linearcodec ./codec/hierarchycodec ./utils/formatting ./utils/cb58 ./utils/compression ./utils/bloom ./vms/platformvm/warp/payload ./vms/platformvm/warp/message ./vms/avm/txs ./message"
mkdir -p "$SRC/mayhem-build/tests"
for p in $TESTPKGS; do
  out="$SRC/mayhem-build/tests/$(echo "${p#./}" | tr / _).test"
  go test -c -o "$out" "$p" || [ -z "$(go list -f '{{.TestGoFiles}}' "$p")" ]
done

echo "build.sh complete"
