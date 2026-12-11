// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later
//
// Loads the WebAssembly builds under Node.js and checks that they work:
//
//   node test/wasm/smoke-test.js <output dir> <commit>
//
// - funcfiftlib reports the commit it was built from, compiles a contract to a
//   code cell, and rejects a source with a syntax error (the negative control:
//   a compiler that answered "ok" to everything would pass the first check);
// - the emulator reports the same commit. The emulator and the standalone
//   Fift executable reject suite 5 under v16 and verify its signature under v17.
'use strict';

const path = require('path');
const { execFileSync, spawnSync } = require('child_process');

function fail(message) {
  console.error(`wasm smoke test: ${message}`);
  process.exit(1);
}

async function main() {
  const [dir, commit] = process.argv.slice(2);
  if (!dir || !/^[0-9a-f]{40}$/.test(commit || '')) {
    fail('usage: smoke-test.js <output dir> <40-character commit>');
  }

  const CompilerModule = require(path.resolve(dir, 'funcfiftlib.js'));
  const compiler = await CompilerModule();
  const version = JSON.parse(compiler.UTF8ToString(compiler._version()));
  if (version.funcFiftLibCommitHash !== commit) {
    fail(`funcfiftlib reports commit ${version.funcFiftLibCommitHash}, not ${commit}`);
  }

  // The compiler keeps its state in globals and is not reset between runs, so
  // each compilation gets its own instance of the module.
  async function compile(source) {
    const compiler = await CompilerModule();
    compiler.FS.writeFile('/main.fc', source);
    const config = JSON.stringify({ optLevel: 2, sources: ['/main.fc'] });
    const configPtr = compiler._malloc(compiler.lengthBytesUTF8(config) + 1);
    compiler.stringToUTF8(config, configPtr, compiler.lengthBytesUTF8(config) + 1);
    const resultPtr = compiler._func_compile(configPtr, 0);
    compiler._free(configPtr);
    const result = JSON.parse(compiler.UTF8ToString(resultPtr));
    compiler._free(resultPtr);
    return result;
  }

  const good = await compile('() recv_internal() impure {\n}\n');
  if (good.status !== 'ok' || typeof good.codeBoc !== 'string' || good.codeBoc.length === 0) {
    fail(`a valid contract did not compile: ${JSON.stringify(good)}`);
  }
  if (!/^[0-9A-Fa-f]{64}$/.test(good.codeHashHex || '')) {
    fail(`the compiled code has no 256-bit hash: ${good.codeHashHex}`);
  }
  const bad = await compile('() recv_internal() impure {\n');
  if (bad.status !== 'error') {
    fail(`a contract with a syntax error was accepted: ${JSON.stringify(bad)}`);
  }

  const EmulatorModule = require(path.resolve(dir, 'emulator-emscripten.js'));
  const emulator = await EmulatorModule();
  const emulatorVersion = JSON.parse(emulator.UTF8ToString(emulator._version()));
  if (emulatorVersion.emulatorLibCommitHash !== commit) {
    fail(`the emulator reports ${JSON.stringify(emulatorVersion)}, not commit ${commit}`);
  }

  const fift = path.resolve(dir, 'fift.js');
  const fiftVersion = execFileSync(process.execPath, [fift, '-V'], { encoding: 'utf8' });
  if (!fiftVersion.includes(`Commit: ${commit},`)) {
    fail(`Fift reports ${JSON.stringify(fiftVersion.trim())}, not commit ${commit}`);
  }
  for (const suite of [5, 6]) {
    const vector = JSON.parse(execFileSync('python3', [path.join(__dirname, 'mldsa87-smoke-input.py'), String(suite)], {
      encoding: 'utf8',
    }));
    // A FunC assembly directive runs inside the compiler's embedded Fift.
    const assembly = `0 B{${Buffer.from(vector.params.code, 'base64').toString('hex')}} B>boc <s 17 1024 runvmx { 0 0 / drop } if NOP`;
    const compiledWithVerification = await compile(`() verify_at_compile_time() impure asm ${JSON.stringify(assembly)};\n() recv_internal() impure { verify_at_compile_time(); }`);
    if (compiledWithVerification.status !== 'ok') {
      fail(`embedded Fift failed to verify suite ${suite}: ${compiledWithVerification.message}`);
    }
    for (const [version, exitCode] of [[17, '0'], [16, '5']]) {
      const input = `0 "${vector.params.code}" base64>B B>boc <s ${version} 1024 runvmx . cr\n`;
      const result = spawnSync(process.execPath, [fift, '-v', '0', '-n', '-'], {
        input,
        encoding: 'utf8',
        timeout: 20000,
      });
      const actual = result.stdout?.trim();
      if (result.error || result.status !== 0 || actual !== exitCode) {
        const detail = result.error?.message || result.stderr?.split('\n')
          .filter((line) => line.length < 500).slice(0, 8).join('\n');
        fail(`Fift suite ${suite} under v${version}: expected ${exitCode}, got ${JSON.stringify(actual)} (process status ${result.status})\n${detail}`);
      }
    }

    function getMethod(version, exitCode) {
      const inputs = [JSON.stringify(vector.params), vector.stack, vector.versions[version]].map((input) => {
        const size = emulator.lengthBytesUTF8(input) + 1;
        const pointer = emulator._malloc(size);
        emulator.stringToUTF8(input, pointer, size);
        return pointer;
      });
      let resultPtr = 0;
      try {
        resultPtr = emulator._run_get_method(...inputs);
        const reply = JSON.parse(emulator.UTF8ToString(resultPtr));
        if (!reply.output?.success || reply.output.vm_exit_code !== exitCode) {
          fail(`suite ${suite} under v${version} returned ${JSON.stringify(reply.output ?? reply)}`);
        }
      } finally {
        for (const input of inputs) emulator._free(input);
        if (resultPtr) emulator._free(resultPtr);
      }
    }
    getMethod(16, 5);
    getMethod(17, 0);
  }

  console.log(`wasm smoke test: passed (code hash ${good.codeHashHex}, commit ${commit})`);
}

main().catch((error) => fail(error && error.stack ? error.stack : String(error)));
