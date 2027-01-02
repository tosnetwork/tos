@echo off
REM Windows x86-64: the tools of an offline signing machine, tosctl.exe with the
REM Quantum wallet commands and the tos-proof-verify.exe it starts. Run it from the
REM repository root in an "x64 Native Tools Command Prompt for VS 2022", with ninja,
REM NASM, Perl, Python 3, the pinned Rust toolchain and the Visual Studio LLVM
REM toolset (clang-cl) on PATH. Every third-party C library is built from third-party\.
REM
REM   assembly\native\build-windows-wallet-tools.bat build or test
REM
REM build makes both programs; test runs the wallet tests of the Rust crates.
REM The native configuration is the one of build-windows-2022.bat, in another
REM directory; it builds the OpenSSL both programs link.

setlocal
if not "%~1"=="build" if not "%~1"=="test" (
  echo usage: build-windows-wallet-tools.bat build ^| test
  exit /b 1
)
if not exist third-party (
  echo run this script from the repository root
  exit /b 1
)
for %%T in (clang-cl lld-link ninja nasm perl python cargo) do (
  where %%T >nul 2>nul
  if errorlevel 1 (
    echo %%T was not found on PATH
    exit /b 1
  )
)

if not exist build-windows-wallet mkdir build-windows-wallet
cmake -S . -B build-windows-wallet -GNinja -DCMAKE_BUILD_TYPE=Release ^
  -DCMAKE_C_COMPILER=clang-cl ^
  -DCMAKE_CXX_COMPILER=clang-cl ^
  -DCMAKE_LINKER=lld-link ^
  -DCMAKE_CXX_COMPILER_LAUNCHER= ^
  -DPORTABLE=1 ^
  -DCMAKE_CXX_FLAGS="/DTD_WINDOWS=1 /EHsc /bigobj"
if errorlevel 1 (
  echo Can't configure tos
  exit /b 1
)

set "OPENSSL_DIR=%CD%\build-windows-wallet\third-party\openssl"
set "OPENSSL_STATIC=1"
set "CC=clang-cl"
set "CXX=clang-cl"
REM cl and clang-cl leave C++ exceptions off unless they are asked for.
set "CXXFLAGS=/EHsc"
set "CARGO_TARGET_DIR=%CD%\build-windows-wallet\tosctl-target"
set "CARGO_INCREMENTAL=0"
if "%~1"=="test" goto :test
REM A relative path cannot lead to another drive, and the tests use such paths to
REM their temporary files.
set "TEMP=%CD%\build-windows-wallet\tmp"
set "TMP=%TEMP%"
if not exist "%TEMP%" mkdir "%TEMP%"

ninja -C build-windows-wallet tos-proof-verify
if errorlevel 1 (
  echo Can't compile tos-proof-verify
  exit /b 1
)
cargo build --manifest-path tosctl\src\Cargo.toml --release --locked -p tosctl --features pq-wallet
if errorlevel 1 (
  echo Can't compile tosctl
  exit /b 1
)
REM The verifier as tosctl starts it, with paths that no code page holds.
set "TOS_PROOF_VERIFY=%CD%\build-windows-wallet\lite-client\proof-verify\tos-proof-verify.exe"
cargo test --manifest-path tosctl\src\Cargo.toml --locked -p contracts ^
  --test proof_verifier_process -- --ignored
if errorlevel 1 exit /b 1
REM The golden vectors against the OpenSSL that was just built.
set "OPENSSL=%CD%\build-windows-wallet\third-party\openssl\bin\openssl.exe"
python scripts\offline-wallet-golden.py check
if errorlevel 1 exit /b 1
exit /b 0

:test
REM A relative path cannot lead to another drive, and the tests use such paths to
REM their temporary files.
set "TEMP=%CD%\build-windows-wallet\tmp"
set "TMP=%TEMP%"
if not exist "%TEMP%" mkdir "%TEMP%"
REM Every suite runs, so that one run shows every failure.
set "FAILED=0"
REM The storage tests of secrets-vault need a server; the ones named here do not.
cargo test --manifest-path tosctl\src\Cargo.toml --locked -p secrets-vault --lib ^
  -- windows_tests vault_builder memory
if errorlevel 1 set "FAILED=1"
cargo test --manifest-path tosctl\src\Cargo.toml --locked -p wallet-pq-signer
if errorlevel 1 set "FAILED=1"
cargo test --manifest-path tosctl\src\Cargo.toml --locked -p contracts ^
  --features native-wallet-vault --test signing_ledger
if errorlevel 1 set "FAILED=1"
cargo test --manifest-path tosctl\src\Cargo.toml --locked -p contracts ^
  --features native-wallet-vault --lib owner_order
if errorlevel 1 set "FAILED=1"
cargo test --manifest-path tosctl\src\Cargo.toml --locked -p commands ^
  --features owner-order-tests --lib -- wallet_self_pay_cmd::tests wallet_owner_cmd::tests
if errorlevel 1 set "FAILED=1"
exit /b %FAILED%
