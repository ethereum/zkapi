import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { copyFile, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { CIRCUITS, PUBLIC_PTAU, R1CS_SHA256, hashFile, sha256Hex } from "../lib/common.mjs";
import { client } from "../lib/client.mjs";
import * as snark from "../lib/snark.mjs";
import { finalize, init, sync } from "../coordinator.mjs";
import { startServer } from "../server.mjs";
import { toyCeremonyInputs } from "./helpers.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const run = promisify(execFile);
const PASSWORD = "correct horse";
// CEREMONY_SCRIPT=dist/contribute.mjs runs the tests against the bundle.
const SCRIPT = join(HERE, "..", process.env.CEREMONY_SCRIPT ?? "contribute.mjs");

let root;
let inputs;
before(async () => {
  root = await mkdtemp(join(tmpdir(), "zkapi-ceremony-test-"));
  inputs = join(root, "inputs");
  await toyCeremonyInputs(inputs);
});
after(async () => {
  await snark.shutdown();
  await rm(root, { recursive: true, force: true });
});

async function ceremony(name, serverOptions = {}) {
  const dir = join(root, name);
  await init({ dir, "r1cs-dir": inputs, ptau: join(inputs, "pot.ptau"), "beacon-block": "30000000", "setup-id": "rehearsal" });
  const server = await startServer({ dir, passwordSha256: sha256Hex(PASSWORD), port: 0, host: "127.0.0.1", ...serverOptions });
  return { dir, server, api: client(server.url, PASSWORD) };
}

function contributor(url, name, cwd, env = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [SCRIPT, url, "--rehearsal"], {
      cwd,
      env: {
        ...process.env,
        CEREMONY_PASSWORD: PASSWORD,
        CEREMONY_NAME: name,
        CEREMONY_EMAIL: `${name.toLowerCase().replace(/\s+/g, ".")}@example.org`,
        CEREMONY_ENTROPY: "typed",
        ...env,
      },
    });
    let output = "";
    child.stdout.on("data", (chunk) => (output += chunk));
    child.stderr.on("data", (chunk) => (output += chunk));
    child.on("close", (code) => resolve({ code, output }));
  });
}

/// Contribute in-process on a granted lease; returns what to commit.
async function contributeOn(api, dir, lease, name) {
  const hashes = {};
  const files = {};
  for (const circuit of CIRCUITS) {
    const base = join(dir, `${lease.lease}-${circuit}-base.zkey`);
    files[circuit] = join(dir, `${lease.lease}-${circuit}.zkey`);
    await api.download(`/zkey/${lease.base}/${circuit}`, base);
    hashes[circuit] = await snark.contribute(base, files[circuit], name, "entropy");
  }
  return { hashes, files };
}

test("three people contribute at once; sync records one commit each; finalize packs the transcript", async () => {
  const { dir, server, api } = await ceremony("main");
  try {
    const cwd = join(root, "receipts");
    await run("mkdir", ["-p", cwd]);
    const names = ["Alice Example", "Bob Example", "Carol Example"];
    const results = await Promise.all(names.map((name) => contributor(server.url, name, cwd)));
    for (const result of results) assert.equal(result.code, 0, result.output);

    const status = await api.status();
    assert.equal(status.tip, 3);
    assert.deepEqual(status.contributors.map((c) => c.name).sort(), names);
    for (const circuit of CIRCUITS) {
      await snark.verify(join(inputs, `${circuit}.r1cs`), join(inputs, "pot.ptau"), join(dir, "chain", "0003", `${circuit}.zkey`));
    }
    const receipt = JSON.parse(await readFile(join(cwd, "zkapi-ceremony-receipt-alice-example.json"), "utf8"));
    assert.deepEqual(receipt, await api.attestation(receipt.index));

    // A second run under the same email is refused.
    const again = await contributor(server.url, "Alice Example", cwd);
    assert.equal(again.code, 1);
    assert.match(again.output, /already contributed/);
    // So is a wrong password.
    const wrong = await contributor(server.url, "Dave Example", cwd, { CEREMONY_PASSWORD: "guess" });
    assert.equal(wrong.code, 1);
    assert.match(wrong.output, /wrong password/);

    const repo = join(root, "repo");
    const setupDir = join(repo, "protocol", "setup", "v2-concession");
    await run("mkdir", ["-p", setupDir]);
    await run("git", ["-C", repo, "init", "--quiet"]);
    await run("git", ["-C", repo, "config", "user.name", "Coordinator"]);
    await run("git", ["-C", repo, "config", "user.email", "coordinator@example.org"]);
    const options = { "r1cs-dir": inputs, ptau: join(inputs, "pot.ptau"), work: join(root, "work"), "setup-dir": setupDir };
    await sync(options, api);
    const log = async () =>
      (await run("git", ["-C", repo, "log", "--reverse", "--format=%an <%ae>|%cn|%s"])).stdout.trim().split("\n");
    const first = await log();
    assert.equal(first.length, 4);
    assert.equal(first[0], "Coordinator <coordinator@example.org>|Coordinator|ceremony: open the rehearsal phase-2 ceremony");
    for (const [i, attestation] of (await Promise.all([1, 2, 3].map((n) => api.attestation(n)))).entries()) {
      assert.equal(
        first[i + 1],
        `${attestation.name} <${attestation.email}>|Coordinator|ceremony: phase-2 contribution 000${i + 1} by ${attestation.name}`,
      );
    }
    assert.equal((await readdir(join(setupDir, "contributions"))).length, 3);
    await sync(options, api);
    assert.deepEqual(await log(), first, "sync is idempotent");
    assert.equal((await run("git", ["-C", repo, "status", "--porcelain"])).stdout, "");

    await assert.rejects(finalize({ ...options, beacon: "ab".repeat(32) }, api), /close the ceremony first/);
    await writeFile(join(dir, "closed"), "");
    const late = await contributor(server.url, "Eve Example", cwd);
    assert.match(late.output, /closed/);
    const done = await finalize({ ...options, beacon: `0x${"ab".repeat(32)}` }, api);
    assert.equal(done.record.contributions, 3);
    assert.equal(done.record.transcript_sha256, await hashFile(done.transcript));
    assert.equal((await log()).at(-1), "Coordinator <coordinator@example.org>|Coordinator|ceremony: apply the beacon after 3 contributions");
    // The beacon and the archive are deterministic: a second run agrees.
    const repeat = await finalize({ ...options, beacon: "ab".repeat(32) }, api);
    assert.deepEqual(repeat.record, done.record);
    await assert.rejects(finalize({ ...options, beacon: "cd".repeat(32) }, api), /another finalization/);
    const listing = (await run("tar", ["-tf", done.transcript])).stdout.trim().split("\n");
    assert.ok(listing.includes("0003/attestation.json") && listing.includes("final/request_final.zkey"), listing.join());
  } finally {
    await server.close();
  }
});

test("bad uploads are refused and leave the chain where it was", async () => {
  const { dir, server, api } = await ceremony("bad");
  const scratch = join(root, "bad-scratch");
  await run("mkdir", ["-p", scratch]);
  try {
    const attempt = async (name, tamper, report = (h) => h) => {
      const lease = await api.lease(name, `${name}@example.org`);
      assert.equal(lease.granted, true);
      const { hashes, files } = await contributeOn(api, scratch, lease, name);
      await tamper(files, lease);
      for (const circuit of CIRCUITS) await api.upload(lease.lease, circuit, files[circuit]);
      return api.commit(lease.lease, report(hashes));
    };
    const rejected = (pattern) => (error) => error.code === "rejected" && pattern.test(error.message);

    // A point of the H query changed: the record checks pass, snarkjs refuses.
    await assert.rejects(
      attempt("mallory", async (files) => {
        const bytes = await readFile(files.request);
        const { sections } = await import("../lib/zkey.mjs");
        const h = sections(bytes).get(9)[0];
        bytes.copyWithin(h.offset, h.offset + 64, h.offset + 128);
        await writeFile(files.request, bytes);
      }),
      rejected(/zkey verify refused/),
    );
    // The unchanged tip sent back.
    await assert.rejects(
      attempt("replay", async (files) => {
        for (const circuit of CIRCUITS) await copyFile(join(dir, "chain", "0000", `${circuit}.zkey`), files[circuit]);
      }),
      rejected(/records 0 contributions, expected 1/),
    );
    // A contribution under another name, and one reported with another hash.
    await assert.rejects(
      attempt("impostor", async (files, lease) => {
        const base = join(scratch, "impostor-base.zkey");
        await api.download(`/zkey/${lease.base}/request`, base);
        await snark.contribute(base, files.request, "someone else", "e");
      }),
      rejected(/hash differs|not recorded under your name/),
    );
    await assert.rejects(
      attempt("liar", async () => {}, (h) => ({ ...h, withdrawal: h.request })),
      rejected(/hash differs/),
    );
    // An oversized upload.
    const big = await api.lease("big", "big@example.org");
    await writeFile(join(scratch, "big.zkey"), Buffer.alloc(4 << 20));
    await assert.rejects(api.upload(big.lease, "request", join(scratch, "big.zkey")), (e) =>
      // The server answers before it reads the body; a client still writing
      // may see the closed connection instead of the answer.
      ["too_large", "unreachable"].includes(e.code));

    assert.equal((await api.status()).tip, 0);
    assert.equal((await api.status()).lease_active, true);
    // An honest contribution still goes through afterwards.
    const { hashes, files } = await contributeOn(api, scratch, big, "big");
    for (const circuit of CIRCUITS) await api.upload(big.lease, circuit, files[circuit]);
    const attestation = await api.commit(big.lease, hashes);
    assert.equal(attestation.index, 1);
    assert.equal(attestation.circuits.request.contribution_hash, hashes.request);
    assert.ok(existsSync(join(dir, "chain", "0001", "attestation.json")));
  } finally {
    await server.close();
  }
});

test("an abandoned turn expires and a stale commit is refused", async () => {
  let clock = 1_000_000;
  const { server, api } = await ceremony("lease", { leaseMs: 60_000, now: () => clock });
  const scratch = join(root, "lease-scratch");
  await run("mkdir", ["-p", scratch]);
  try {
    const slow = await api.lease("slow", "slow@example.org");
    assert.equal(slow.granted, true);
    const waiting = await api.lease("fast", "fast@example.org");
    assert.deepEqual([waiting.granted, waiting.position], [false, 1]);
    const prepared = await contributeOn(api, scratch, slow, "slow");
    clock += 61_000;
    const fast = await api.lease("fast", "fast@example.org");
    assert.equal(fast.granted, true);
    await assert.rejects(api.upload(slow.lease, "request", prepared.files.request), (e) => e.code === "lease_expired");
    await assert.rejects(api.commit(slow.lease, prepared.hashes), (e) => e.code === "lease_expired");
    const { hashes, files } = await contributeOn(api, scratch, fast, "fast");
    for (const circuit of CIRCUITS) await api.upload(fast.lease, circuit, files[circuit]);
    assert.equal((await api.commit(fast.lease, hashes)).index, 1);
    // The slow contributor queues again and builds on the new tip.
    const retry = await api.lease("slow", "slow@example.org");
    assert.deepEqual([retry.granted, retry.base], [true, 1]);
  } finally {
    await server.close();
  }
});

test("wrong passwords are rate limited", async () => {
  const { server } = await ceremony("auth");
  try {
    const guess = client(server.url, "nope");
    for (let i = 0; i < 10; i++) await assert.rejects(guess.status(), (e) => e.status === 401);
    await assert.rejects(guess.status(), (e) => e.status === 429);
    assert.equal((await fetch(`${server.url}/zkey/0/request`)).status, 429);
  } finally {
    await server.close();
  }
});

test("the front page gives the instructions without a password", async () => {
  const { dir, server } = await ceremony("page", { publicUrl: "https://ceremony.example", deadline: "Please contribute by Friday." });
  try {
    const response = await fetch(`${server.url}/`);
    assert.equal(response.status, 200);
    assert.match(response.headers.get("content-type"), /^text\/plain/);
    const page = await response.text();
    const script = await (await fetch(`${server.url}/contribute.mjs`)).arrayBuffer();
    assert.ok(page.includes(sha256Hex(Buffer.from(script))), "shows the hash of the script it serves");
    assert.ok(page.includes("node contribute.mjs https://ceremony.example --rehearsal"));
    assert.ok(page.includes("0 contributions so far. Please contribute by Friday."));
    assert.ok(page.includes("mainnet block 30000000,"));
    assert.ok(!page.includes(PASSWORD));
    await writeFile(join(dir, "closed"), "");
    assert.match(await (await fetch(`${server.url}/`)).text(), /closed to new contributions/);
  } finally {
    await server.close();
  }
});

test("a server restart resumes the chain", async () => {
  const { dir, server, api } = await ceremony("restart");
  const scratch = join(root, "restart-scratch");
  await run("mkdir", ["-p", scratch]);
  const lease = await api.lease("one", "one@example.org");
  const { hashes, files } = await contributeOn(api, scratch, lease, "one");
  for (const circuit of CIRCUITS) await api.upload(lease.lease, circuit, files[circuit]);
  await api.commit(lease.lease, hashes);
  await server.close();
  const again = await startServer({ dir, passwordSha256: sha256Hex(PASSWORD), port: 0, host: "127.0.0.1" });
  try {
    const status = await client(again.url, PASSWORD).status();
    assert.deepEqual([status.tip, status.contributors[0].name], [1, "one"]);
  } finally {
    await again.close();
  }
});

test("an mpc-1 ceremony needs the frozen circuits, a public powers of tau and three contributions", async () => {
  const options = { dir: join(root, "real"), "r1cs-dir": inputs, ptau: join(inputs, "pot.ptau"), "beacon-block": "30000000" };
  await assert.rejects(init(options), /not the frozen circuit/);

  // A rehearsal relabelled by hand, to reach finalize's own check.
  const { dir, server, api } = await ceremony("few");
  await server.close();
  const file = join(dir, "ceremony.json");
  await writeFile(file, JSON.stringify({ ...JSON.parse(await readFile(file, "utf8")), setup_id: "mpc-1" }));
  await writeFile(join(dir, "closed"), "");
  const relabelled = await startServer({ dir, passwordSha256: sha256Hex(PASSWORD), port: 0, host: "127.0.0.1" });
  try {
    const repo = join(root, "few-repo");
    await run("mkdir", ["-p", repo]);
    await run("git", ["-C", repo, "init", "--quiet"]);
    await run("git", ["-C", repo, "config", "user.name", "Coordinator"]);
    await run("git", ["-C", repo, "config", "user.email", "coordinator@example.org"]);
    await assert.rejects(
      finalize(
        { "r1cs-dir": inputs, ptau: join(inputs, "pot.ptau"), work: join(root, "few-work"), "setup-dir": repo, beacon: "ab".repeat(32) },
        client(relabelled.url, PASSWORD),
      ),
      /at least 3 contributions/,
    );
  } finally {
    await relabelled.close();
  }
});

test("the pins agree with the rest of the repository", async () => {
  const manifest = JSON.parse(await readFile(join(HERE, "..", "..", "setup", "v2-concession-dev", "manifest.json"), "utf8"));
  assert.deepEqual(R1CS_SHA256, manifest.r1cs_sha256);
  const rust = await readFile(join(HERE, "..", "..", "rust", "crates", "zkapi-proof", "src", "ceremony.rs"), "utf8");
  for (const [blake, name] of Object.entries(PUBLIC_PTAU)) {
    assert.ok(rust.includes(`name: "${name}"`) && rust.includes(`blake2b512: "${blake}"`), name);
  }
  const lock = JSON.parse(await readFile(join(HERE, "..", "package-lock.json"), "utf8"));
  const { SNARKJS_VERSION } = await import("../lib/common.mjs");
  assert.equal(lock.packages["node_modules/snarkjs"].version, SNARKJS_VERSION);
});
