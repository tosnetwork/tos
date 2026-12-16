#!/usr/bin/env bash
# Pin both standalone CMake projects and the root project's find_program(clang).
set -euo pipefail
bin=/usr/lib/llvm-21/bin
if [[ ! -x "$bin/clang" || ! -x "$bin/clang++" || ! -x "$bin/ld.lld" ]] ||
   [[ ! -f "$("$bin/clang" -print-file-name=libclang_rt.asan-$(uname -m).a)" ]]; then
  sudo scripts/install-llvm-toolchain.sh 21
fi
for tool in clang clang++ ld.lld; do
  "$bin/$tool" --version | grep -E '(version |LLD )21\.'
done
echo "$bin" >> "$GITHUB_PATH"
printf 'CC=%s/clang\nCXX=%s/clang++\n' "$bin" "$bin" >> "$GITHUB_ENV"
