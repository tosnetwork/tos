# Build

This repository has two build surfaces:

- C++/CMake/Ninja for the node, networking, native execution, and tooling
- Rust/Cargo under `tosctl/src` for operator tooling and Rust-side libraries

The current build focuses on the native TVM execution surface for actor-based applications.

## Supported Platforms

The node and its tools are built, tested in CI and released for Linux on
x86-64 and arm64. There are no Windows or Android release artifacts.

Windows x86-64 builds the client tools from source, not the node: see
[Windows Build](#windows-build).

Android covers toslib only, not the node: see
[Android toslib Build](#android-toslib-build).

WebAssembly covers the contract tools only, not the node: the FunC compiler
and Fift assembler library (`funcfiftlib`), `fift`, `func`, `tlbc` and the
transaction emulator. `assembly/wasm/build-wasm.sh` builds them with
Emscripten from `third-party/`, and `.github/workflows/build-tos-wasm-emscripten.yml`
builds them with emsdk 4.0.17 on every pull request and push to `main` and runs
`test/wasm/smoke-test.js` under Node.js: the library reports the commit,
compiles a contract and rejects one with a syntax error, and the emulator loads.
They are workflow artifacts, not release assets. An instance of the `funcfiftlib`
module compiles once: the compiler keeps its state in globals, so create a new
instance for each compilation.

Supported validator hosts run Ubuntu 24.04 or 26.04 LTS on x86-64 or arm64.
On macOS, use the wallet, CLI, SDK and developer tools to work with TOS, or
build a local development network from source.
[macOS Development Build](#macos-development-build) covers Apple silicon and Intel.

Apple silicon CI exercises the client and SDK targets on every pull request and
push to `main` using `.github/workflows/build-tos-macos-15-arm64-shared.yml`.
The tag and dispatch packaging workflow
`.github/workflows/build-tos-macos-15-arm64-release.yml` uploads a separate
`tos-arm64-macos` tools artifact. The formal release sets contain Linux
binaries. See the [release policy](doc/tos-release-policy.md).
Intel builds are available from source.

The [mobile wallet CI](.github/workflows/quantum-mobile-native.yml) also
exercises the post-quantum native C API and fee-state library used by iOS
wallets with Apple's toolchain.

## Linux Prerequisites

The shared Linux workflows build and test the validator in parallel on
Ubuntu 24.04 and 26.04 LTS for both x86-64 and arm64. The release workflow
checks each packaged node on both operating systems. The builder image,
node container and release binaries retain the Ubuntu 24.04 baseline.
Released binaries require glibc 2.39 or newer and do not run on Ubuntu 22.04.

```bash
sudo apt update
sudo apt install -y \
  build-essential \
  git \
  cmake \
  ninja-build \
  ccache \
  autoconf \
  automake \
  libtool \
  texinfo \
  pkg-config \
  python3 \
  python3-dev \
  libgflags-dev \
  libreadline-dev \
  libgsl-dev \
  libblas-dev \
  libgslcblas0 \
  libjemalloc-dev \
  gawk \
  wget \
  curl \
  lsb-release \
  gnupg
```

On 26.04, install Clang with `sudo apt install clang-21 lld-21`. On 24.04,
use the repository installer below. It verifies the committed apt.llvm.org
signing key.

```bash
sudo scripts/install-llvm-toolchain.sh 21
```

## C++ Configure

Always use an out-of-source build:

```bash
cmake -S . -B build-clang21 \
  -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_COMPILER=clang-21 \
  -DCMAKE_CXX_COMPILER=clang++-21
```

This is a development configuration. Node binaries for a running network are
built on Ubuntu 24.04 with `assembly/native/build-node-binaries.sh`, which adds
`-DTOS_USE_JEMALLOC=ON` and a fixed CPU level; add `-DTOS_USE_JEMALLOC=ON` here
too when the build is used to measure performance.

## C++ Build

```bash
cmake --build build-clang21 --target validator-engine create-state -j"$(nproc)"
```

Common targets:

- `validator-engine`
- `create-state`
- `fift`
- `func`
- `lite-client`
- `validator-engine-console`

FunC and Fift intermediates are generated only under the CMake build tree:

```text
build-clang21/crypto/smartcont/auto/
```

The source tree must remain unchanged after a build. Files below
`crypto/smartcont/auto/` are not source or release artifacts and must never be
committed. Canonical contract releases consist of the `.fc` source, a frozen
BOC, its hashes, and a release manifest.

## macOS Development Build

For Apple silicon and Intel. Use `assembly/native/build-macos-shared.sh -t`
for the full local development and test build. Apple silicon CI uses
`assembly/native/build-macos-shared.sh -s` to build a focused set of client,
SDK and development targets. Third-party libraries are built from
`third-party/`, so Homebrew provides the build tools:

```bash
xcode-select --install   # or a full Xcode
brew install cmake ninja pkg-config autoconf automake libtool
brew install ripgrep     # for the tests: the source-guard checks search with it
```

Build with Apple clang and the macOS SDK. Homebrew's GNU `ar` (binutils) writes
archives Apple's linker rejects, and Homebrew LLVM fails the QUIC library's
OpenSSL probe, so keep both off `PATH` for configure and build:

```bash
export PATH="$(echo "$PATH" | tr ':' '\n' | grep -v -E 'binutils|llvm|coreutils' | paste -sd: -)"
export PATH="/usr/bin:$PATH"
cmake -S . -B build-macos -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_COMPILER=/usr/bin/clang \
  -DCMAKE_CXX_COMPILER=/usr/bin/clang++ \
  -DCMAKE_SYSROOT="$(xcrun --show-sdk-path)"
cmake --build build-macos -j"$(sysctl -n hw.ncpu)"
```

`CMAKE_SYSROOT` is stored in the cache; after an Xcode upgrade that removes the
SDK it names, configure again with the new path. A local network runs from this
build with `TOS_BUILD_DIR=$PWD/build-macos` and `scripts/localnet-jsonrpc.py`.

Build the `tosctl` quantum wallet commands with the same OpenSSL.

```bash
OPENSSL_DIR="$PWD/build-macos/third-party/openssl" OPENSSL_STATIC=1 \
  cargo build --manifest-path tosctl/src/Cargo.toml --locked -p tosctl --features pq-wallet
```

Differences from Linux, by design:

- The SLH-DSA verifier uses the hardware SHA-256 backend of the architecture,
  as on Linux: the configure output prints `TOS_SLHDSA_ARMV8_SHA2=ON` on Apple
  silicon and `TOS_SLHDSA_SHA_NI=ON` on Intel. Either falls back to the
  portable backend at run time on a CPU without the extension. A build directory
  configured before this backend was available keeps `OFF` in its cache;
  configure it again with `-DTOS_SLHDSA_ARMV8_SHA2=ON`.
- The conformance reference library needs GNU ld's `--wrap` and is not built.
- File durability uses `F_FULLFSYNC`, birth time comes from `stat`, and the
  node data tools read process descriptors through libproc instead of `/proc`.
- The `native` feature of `node-data-sync` runs the database engine in a
  Linux sandbox (network namespace, bind mounts, parent-death signal) and is
  built on Linux only; its default features build and pass on macOS.
- Run Rust tests with `TMPDIR=/private/tmp`: the default macOS temporary
  directory is reached through the `/var` symlink and is not root-owned, and
  the node data tools refuse such a path.

Run the C++ tests without the ones macOS cannot host:

```bash
cd build-macos
TMPDIR=/private/tmp ctest -j"$(sysctl -n hw.ncpu)" -LE 'linux-only|loopback-aliases|gnu-tools|macos-known-failure'
```

The Apple silicon workflow runs selected Fift, FunC, Tol, toslib, emulator
and signing-tool tests, plus the Rust wallet CLI and node data tests.
For a full local development run, use the test labels to account for host
requirements:

- `linux-only`: the harness reads `/proc`, uses `LD_PRELOAD`, or drives a Linux
  container entrypoint.
- `loopback-aliases`: the test binds sources such as `127.0.0.2`. Linux routes
  all of `127.0.0.0/8`; macOS needs an alias for each, which lasts until
  reboot. QUIC admission uses `127.0.0.2` to `127.0.0.39`:
  `for i in $(seq 2 39); do sudo ifconfig lo0 alias 127.0.0.$i up; done`.
- `gnu-tools`: the test needs GNU grep (`grep -P`) or `flock(1)`.
- `macos-known-failure` (set on macOS only): the test's preconditions do not
  hold there. `test-http-server-limits` cannot pin loopback socket buffers as
  small as its slow-reader case requires, and `test-rldp2-decoder-heap` is
  calibrated against glibc's allocator, which rounds less than the macOS one.

## Windows Build

`assembly/native/build-windows-2022.bat` builds the client tools on Windows
x86-64 with clang-cl and lld-link from Visual Studio 2022: `lite-client`,
`validator-engine-console`, `storage-daemon-cli`, `blockchain-explorer`, `fift`,
`func`, `tol`, `toslib`, `toslibjson`, `toslib-cli`, `emulator`, `create-state`
and `json2tlo`. Every third-party library is built from `third-party\`.

Run it from the repository root in an "x64 Native Tools Command Prompt for VS
2022" with the Visual Studio "C++ Clang tools for Windows" component, ninja,
NASM and Perl on `PATH` (for example `choco install ninja nasm strawberryperl`).
The configuration also needs Python 3 and Git for Windows, whose bash runs the
script that verifies the native registry contract:

```bat
assembly\native\build-windows-2022.bat
```

The output is in `build-windows\`. Nothing that links the node's own code is
built: not `validator-engine`, and not the programs that use its key store,
metrics or RLDP (`storage-daemon`, `dht-server`, `http-proxy`,
`rldp-http-proxy`, `proxy-liteserver`, `generate-random-id`, `tos-rpc`,
`tos-wallet-index`). That code relies on POSIX file semantics and is neither
ported nor compiled on Windows
([Windows](doc/Validator.md#windows)). CI builds the tools on every pull
request, every push to `main` and every version tag
(`.github/workflows/build-tos-windows-2022-x86-64.yml`), and
`assembly/native/package-windows.ps1` packages them into the artifact
`tos-x86-64-windows`: the tools, `smartcont\`, `lib\` and `BUILD-INFO`. The
package refuses a missing file, a tool whose `-V` does not report the commit,
and any DLL other than Windows' own, the Microsoft C/C++ runtime (the Visual
C++ 2015-2022 Redistributable, which a target machine needs) and the DLLs it
ships. The artifact joins the release once the workflow has succeeded on a tag
([release policy](doc/tos-release-policy.md)).

`assembly\native\build-windows-wallet-tools.bat build` builds the two programs
of an offline signing machine, `tosctl.exe` with the Quantum wallet commands
and `tos-proof-verify.exe`, into `build-windows-wallet\`; with `test` it runs
the wallet tests. It also needs the pinned Rust toolchain. `tosctl` is not
supported on Windows for anything else
([release policy](doc/tos-release-policy.md#windows-wallet-tools)).

## Android toslib Build

`example/android/build.sh` builds toslib for Android as a JNI library,
`libnative-lib.so`, for `arm64-v8a`, `armeabi-v7a`, `x86_64` and `x86` (or the
ABIs named on its command line), at API level 24, with the NDK that
`ANDROID_NDK_ROOT` names. It needs the [Linux prerequisites](#linux-prerequisites)
or a macOS development host, a JDK and Ninja:

```bash
ANDROID_NDK_ROOT=/path/to/android-ndk example/android/build.sh
test/android/run-jvm-smoke.sh
```

A cross build cannot run the generators, so the script first builds
`example/android` for the host. That build generates the TL, TL-B and contract
sources and the Java API, `src/org/tos/toslib/TosApi.java`, and its own
`libnative-lib` is what `test/android/run-jvm-smoke.sh` loads in a desktop JVM
to check the binding: synchronous and asynchronous requests, object
conversion in both directions, and `Client.close()`. The result is
`example/android/toslib-android/`: `libs/<ABI>/libnative-lib.so`, stripped;
`src/` with `org/tos/toslib/Client.java` and `TosApi.java`, which an app
compiles with its own sources; and `BUILD-INFO` with the commit, the NDK
version and each file's SHA-256. The Java package is `org.tos.toslib`.

`.github/workflows/build-toslib-android.yml` runs both on every pull request
and push to `main` with NDK r27d (27.3.13750724), checks each library's ELF
machine and its exported `JNI_OnLoad`, and keeps the result as the
`toslib-android` workflow artifact. It is not a release asset.

## Rust Workspace

The Rust workspace root is:

```bash
tosctl/src/Cargo.toml
```

The repository-wide pinned toolchain is declared in:

```bash
rust-toolchain.toml
```

Build from the workspace root:

```bash
cd tosctl/src
cargo build
```

The repository pins Rust 1.100.0, including rustfmt and Clippy. The root-level
file applies even when Cargo is invoked with `--manifest-path`. Do not override
it with `+stable`, `+nightly`, or an IDE-specific toolchain. Use the canonical
formatting targets:

```bash
make fmt
make fmt-check
```

`fmt-check` is non-mutating and is enforced in CI. The root-level
`rustfmt.toml` applies one stable-only policy to the main workspace and every
standalone repository-owned Cargo project. Vendored and generated sources are
not reformatted as if they were hand-maintained source.
