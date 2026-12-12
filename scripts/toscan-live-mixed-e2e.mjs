// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later
// Invoke with Toscan's pnpm exec tsx and a disposable PostgreSQL database.
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [source, endpoint, directory] = process.argv.slice(2);
const database = process.env.TOSCAN_LIVE_DATABASE_URL;
assert(source && endpoint && directory && database, "Toscan source, observer URL, evidence directory and database are required");
const root = resolve(source);
const observer = new URL(endpoint);
assert.equal(observer.protocol, "http:");
assert.equal(observer.hostname, "127.0.0.1");
assert(observer.port && observer.pathname === "/" && !observer.search && !observer.hash);
const runtime = (path) => import(pathToFileURL(join(root, path)).href);
const { TosRpc } = await runtime("services/query/src/rpc.ts");
const { Projector } = await runtime("services/query/src/projector.ts");
const { ProjectionDb } = await runtime("services/query/src/db.ts");
const { buildServer } = await runtime("services/query/src/server.ts");
const { Metrics } = await runtime("services/query/src/metrics.ts");
const { masterBlock, pqSignatures, sameBlock } = await runtime("services/query/src/pq.ts");
const { readConsensusCommittee, requireConsensusSuites } = await runtime("scripts/pq-localnet-committee.ts");
const require = createRequire(join(root, "package.json"));
const { chromium } = require("@playwright/test");
const { createServer: createVite } = await import(pathToFileURL(require.resolve("vite")).href);

const native = JSON.parse(await readFile(join(directory, "mixed-explorer-rpc-evidence.json"), "utf8"));
const finality = native.find((entry) => entry.method === "getMasterchainBlockSignatures").response.result;
const config = native.find((entry) => entry.method === "getConfigParam").response.result;
const target = masterBlock(finality.id);
sameBlock(config.block_id, target);
const suiteLabels = new Map([[1, "ML-DSA-44"], [5, "ML-DSA-65"], [6, "ML-DSA-87"]]);
const rowsFor = (entries) => entries.map((entry) => suiteLabels.get(entry.algorithm_id)).sort();
const expectedMembers = ["ML-DSA-44", "ML-DSA-44", "ML-DSA-44", "ML-DSA-65", "ML-DSA-65", "ML-DSA-87", "ML-DSA-87"];
const expectedSigners = ["ML-DSA-44", "ML-DSA-44", "ML-DSA-65", "ML-DSA-65", "ML-DSA-87"];
const rpc = new TosRpc({ baseUrl: observer.origin, requestsPerSecond: 10 });
const db = new ProjectionDb(database);
const metrics = new Metrics();
let release, query, vite, browser;

try {
  await db.migrate();
  release = await db.acquireProjectionLease();
  assert(release);
  const set = await readConsensusCommittee(rpc, target);
  assert.deepEqual(requireConsensusSuites(set.validators, "mldsa44,mldsa65,mldsa87"), [1, 5, 6]);
  assert.deepEqual(set, config.validator_set);
  assert.deepEqual(rowsFor(set.validators), expectedMembers);
  const live = await rpc.call("getMasterchainBlockSignatures", { block_id: target, with_proof: true });
  const proof = pqSignatures(live, target, true);
  assert.deepEqual(rowsFor(proof.signatures), expectedSigners);
  assert.deepEqual(live.signatures, finality.signatures);
  sameBlock(live.proof.to, target);

  const projector = new Projector(db, rpc, metrics, { sourceUrl: observer.origin, batchSize: 1, pollMs: 1, contractSyncMs: 1 });
  await projector.syncValidators(target);
  const projection = await db.pool.query("SELECT data FROM explorer_validator_sets WHERE observed_mc_seqno = $1", [target.seqno]);
  assert.equal(projection.rowCount, 1);
  const projected = projection.rows[0].data;
  assert.deepEqual(projected.validator_set, set);
  sameBlock(projected.signature_evidence.id, target);
  assert.deepEqual(projected.signature_evidence.signer_ids, proof.signatures.map((item) => item.validator_id));
  assert.equal(projected.signature_payloads_retained, false);
  assert.deepEqual(projected.signatures, []);

  query = buildServer(db, metrics);
  const api = await query.listen({ host: "127.0.0.1", port: 0 });
  process.env.VITE_ENABLE_PREVIEW = "false";
  vite = await createVite({
    root,
    server: { host: "127.0.0.1", port: 0, proxy: {
      "/jsonRPC": { target: observer.origin },
      "/tos-service-api": { target: api, rewrite: (path) => path.replace(/^\/tos-service-api/, "") },
    } },
  });
  await vite.listen();
  const address = vite.httpServer.address();
  assert(address && typeof address !== "string");
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({ acceptDownloads: true });
  const requests = [];
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("request", (request) => {
    if (new URL(request.url()).pathname !== "/jsonRPC" || request.method() !== "POST") return;
    const payload = request.postDataJSON();
    if (payload.method === "getMasterchainBlockSignatures") requests.push(payload.params);
  });
  await page.goto(`http://127.0.0.1:${address.port}/validators/sets`);
  await page.getByText("PQ finality verified by node").waitFor();
  const members = await page.locator("tbody tr td:nth-child(5)").allTextContents();
  assert.deepEqual(members.sort(), expectedMembers);

  await page.getByRole("link", { name: "View finality evidence and proof" }).click();
  const section = page.getByRole("region", { name: "Block finality evidence" });
  await section.getByText("Node verified · anchored finality", { exact: true }).waitFor();
  const signers = await section.locator("tbody tr td:nth-child(2)").allTextContents();
  assert.deepEqual(signers.sort(), expectedSigners);
  const pending = page.waitForEvent("download");
  await section.getByRole("button", { name: "Download finality proof" }).click();
  const download = await pending;
  assert.equal(download.suggestedFilename(), `tos-finality-${target.seqno}.json`);
  const proofPath = join(directory, "browser-proof.json");
  await download.saveAs(proofPath);
  const browserProof = JSON.parse(await readFile(proofPath, "utf8"));
  sameBlock(browserProof.id, target);
  sameBlock(browserProof.proof.to, target);
  assert.deepEqual(browserProof.signatures, finality.signatures);
  assert.deepEqual(requests.map((request) => request.with_proof), [false, true]);
  for (const request of requests) sameBlock(request.block_id, target);
  assert.deepEqual(errors, []);
  await section.screenshot({ path: join(directory, "browser-finality.png") });
  await writeFile(join(directory, "browser-receipt.json"), JSON.stringify({
    target, members, signers, browser_requests: requests, signature_payloads_retained: false,
  }, null, 2) + "\n");
  console.log("LIVE_MIXED_FINALITY_BROWSER_OK", target.seqno);
} finally {
  await browser?.close();
  await vite?.close();
  await query?.close();
  if (release) await release();
  await db.close();
}
