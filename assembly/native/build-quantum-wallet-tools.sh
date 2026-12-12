#!/usr/bin/env bash
# Extend a clean release build with separate, opt-in wallet client binaries.
set -euo pipefail
export LC_ALL=C

die() { echo "build-quantum-wallet-tools: $*" >&2; exit 1; }

[ "$#" -eq 3 ] || die "usage: $0 <native build dir> <default package dir> <wallet output dir>"
BUILD=$1
DEFAULT_PACKAGE=$2
OUT=$3
PYTHON=$(command -v python3)
[ ! -e "$OUT" ] || die "$OUT already exists"
[ -z "$(git status --porcelain --untracked-files=no)" ] || die "the checkout has local changes"
REV=$(git rev-parse HEAD)
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD)
grep -qxF "tos_revision $REV" "$DEFAULT_PACKAGE/BUILD-INFO" || die "default build is from another commit"
grep -qxF "CMAKE_HOME_DIRECTORY:INTERNAL=$PWD" "$BUILD/CMakeCache.txt" || die "native build uses another source tree"
grep -qxF 'CMAKE_BUILD_TYPE:STRING=Release' "$BUILD/CMakeCache.txt" || die "native build does not use Release"

case "$(uname -s):$(uname -m)" in
  Linux:x86_64) PLATFORM=linux-x86_64; RUST_CPU=x86-64-v2 ;;
  Linux:aarch64|Linux:arm64) PLATFORM=linux-arm64; RUST_CPU=generic ;;
  Darwin:arm64) PLATFORM=macos-arm64; RUST_CPU=apple-m1 ;;
  *) die "unsupported client platform" ;;
esac
case "$PLATFORM" in
  linux-*)
    grep -qxF 'VERSION_ID="24.04"' /etc/os-release || die "Ubuntu 24.04 is required for the Linux release"
    grep -qxF 'ID=ubuntu' /etc/os-release || die "Ubuntu 24.04 is required for the Linux release"
    CC=clang-21
    CXX=clang++-21
    unset OPENSSL_DIR OPENSSL_STATIC OPENSSL_INCLUDE_DIR OPENSSL_LIB_DIR
    ;;
  macos-arm64)
    PATH="$(echo "$PATH" | tr ':' '\n' | grep -v -E 'binutils|llvm|coreutils' | paste -sd: -)"
    export PATH="/usr/bin:$PATH"
    CC=/usr/bin/clang
    CXX=/usr/bin/clang++
    export SDKROOT MACOSX_DEPLOYMENT_TARGET=15.0 OPENSSL_STATIC=1 OPENSSL_DIR="$PWD/$BUILD/third-party/openssl"
    SDKROOT=$(xcrun --show-sdk-path)
    ;;
esac
export CC CXX CCACHE_DISABLE=1 CARGO_INCREMENTAL=0 RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER=""
unset RUSTC CARGO_BUILD_RUSTC RUSTC_WORKSPACE_WRAPPER CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER
unset CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_TARGET GIT_COMMIT GIT_COMMIT_DATE
unset CFLAGS CXXFLAGS TARGET_CFLAGS TARGET_CXXFLAGS
unset TOS_SLHDSA_SHA_NI TOS_SLHDSA_ARMV8_SHA2
export GIT_BRANCH=HEAD RUSTFLAGS="-C target-cpu=$RUST_CPU"
# Reuse dependencies compiled by this job's fresh default build. The default
# CLI is already copied into its package before Cargo enables the wallet feature.
export CARGO_TARGET_DIR="$PWD/$BUILD/tosctl-target"
RUST_CHANNEL=$(sed -nE 's/^channel[[:space:]]*=[[:space:]]*"([^"]+)"[[:space:]]*$/\1/p' rust-toolchain.toml)
[[ "$(rustc --version)" == "rustc $RUST_CHANNEL "* ]] || die "wrong Rust toolchain"
[[ "$(cargo --version)" == "cargo $RUST_CHANNEL "* ]] || die "wrong Cargo toolchain"
[ -x "$CARGO_TARGET_DIR/release/tosctl" ] || die "the fresh default Cargo build is missing"

cmake --build "$BUILD" --parallel 4 --target tos-proof-verify
cargo build --manifest-path tosctl/src/Cargo.toml --release --locked -p tosctl --features pq-wallet -j 4
[ -z "$(git status --porcelain --untracked-files=no)" ] || die "the build changed the checkout"

mkdir -p "$OUT"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch/bin" "$scratch/licenses"
install -m 0755 "$CARGO_TARGET_DIR/release/tosctl" "$scratch/bin/tosctl"
install -m 0755 "$BUILD/lite-client/proof-verify/tos-proof-verify" "$scratch/bin/tos-proof-verify"
if [[ "$PLATFORM" == linux-* ]]; then
  nm --defined-only "$scratch/bin/tos-proof-verify" > "$scratch/proof-symbols"
  if grep -E ' [Tt] gsl_' "$scratch/proof-symbols" >/dev/null; then
    die "wallet proof verifier unexpectedly links system GSL source"
  fi
fi
install -m 0644 LICENSE THIRD_PARTY_NOTICES.md "$scratch/"
install -m 0644 third-party/mldsa-native/LICENSE "$scratch/licenses/mldsa-native.txt"
install -m 0644 third-party/slhdsa-c/LICENSE "$scratch/licenses/slhdsa-c.txt"
install -m 0644 third-party/lms-reference/license.txt "$scratch/licenses/lms-reference.txt"
install -m 0644 third-party/openssl/LICENSE.txt "$scratch/licenses/openssl.txt"

case "$PLATFORM" in
  macos-arm64)
    for binary in "$scratch"/bin/*; do
      codesign --sign - --force --timestamp=none --identifier "${binary##*/}" "$binary"
    done
    ;;
esac
{
  echo "tos_revision $REV"
  echo "source_date_epoch $SOURCE_DATE_EPOCH"
  echo "profile quantum-wallet-tools"
  echo "platform $PLATFORM"
  echo "rust_flags $RUSTFLAGS"
  echo "cargo_features pq-wallet"
  echo "cargo_profile release"
  echo "proof_interface tos-proof-verify/1"
  rustc --version
  cargo --version
  "$CC" --version | head -n 1
} > "$scratch/BUILD-INFO"
chmod 0644 "$scratch/BUILD-INFO"

"$PYTHON" scripts/quantum-wallet-tools-package.py build \
  --staging "$scratch" --out "$OUT" --platform "$PLATFORM" --commit "$REV" \
  --default-cli "$DEFAULT_PACKAGE/tosctl"
