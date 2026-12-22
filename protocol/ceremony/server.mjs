// Coordination server of the phase-2 ceremony.
//
// It keeps the chain of zkeys, hands the tip to one contributor at a time
// (a short lease; everyone else queues), and accepts an upload only after
// `snarkjs zkey verify` and the contribution-record checks pass. The
// pre-shared password only keeps strangers off the queue: nothing the server
// stores is secret, and no upload is trusted because its sender knew it.
//
//   CEREMONY_DIR=/data CEREMONY_PASSWORD_SHA256=<hex> node server.mjs
import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createReadStream, createWriteStream, existsSync } from "node:fs";
import { mkdir, readFile, readdir, rename, rm, stat, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { dirname, join } from "node:path";
import { pipeline } from "node:stream/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  CIRCUITS,
  SNARKJS_VERSION,
  checkIdentity,
  constantTimeEqualHex,
  hashFile,
  indexName,
  sha256Hex,
} from "./lib/common.mjs";
import { instructionsPage } from "./lib/page.mjs";
import { checkExtends, mpcParamsOfFile } from "./lib/zkey.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const FILES = ["request.r1cs", "withdrawal.r1cs", "pot.ptau"];
const QUEUE_TIMEOUT_MS = 30_000;
const POLL_SECONDS = 5;
const MAX_AUTH_FAILURES = 10;
const AUTH_WINDOW_MS = 10 * 60_000;

class HttpError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function runVerify(r1cs, ptau, zkey) {
  return new Promise((resolve, reject) => {
    execFile(
      process.execPath,
      [join(HERE, "lib", "verify-cli.mjs"), r1cs, ptau, zkey],
      { maxBuffer: 1 << 20 },
      (error, _stdout, stderr) => (error ? reject(new Error(stderr.trim() || error.message)) : resolve()),
    );
  });
}

/// Start the server on the state directory `dir` (made by
/// `coordinator.mjs init`). Returns `{ url, close }`.
export async function startServer({
  dir,
  passwordSha256,
  port = 8787,
  host = "0.0.0.0",
  leaseMs = 10 * 60_000,
  trustProxy = false,
  script = join(HERE, "dist", "contribute.mjs"),
  publicUrl = null,
  deadline = null,
  verify = runVerify,
  now = Date.now,
}) {
  if (!/^[0-9a-f]{64}$/.test(passwordSha256 ?? "")) {
    throw new Error("CEREMONY_PASSWORD_SHA256 must be the SHA-256 (hex) of the pre-shared password");
  }
  const ceremony = JSON.parse(await readFile(join(dir, "ceremony.json"), "utf8"));
  const chainDir = join(dir, "chain");
  const uploadDir = join(dir, "uploads");
  await rm(uploadDir, { recursive: true, force: true });
  await mkdir(uploadDir, { recursive: true });
  const zkeyPath = (index, circuit) => join(chainDir, indexName(index), `${circuit}.zkey`);

  // The accepted contributions, in order (index 1 is the first).
  const attestations = [];
  for (const entry of (await readdir(chainDir)).sort()) {
    if (!/^\d{4}$/.test(entry) || entry === indexName(0)) continue;
    const attestation = JSON.parse(await readFile(join(chainDir, entry, "attestation.json"), "utf8"));
    if (attestation.index !== attestations.length + 1) throw new Error(`chain entry ${entry} is out of order`);
    attestations.push(attestation);
  }
  const maxUpload = {};
  for (const circuit of CIRCUITS) maxUpload[circuit] = (await stat(zkeyPath(0, circuit))).size + (1 << 20);

  let lease = null;
  let queue = [];
  const failures = new Map();

  const tip = () => attestations.length;
  const closed = () => existsSync(join(dir, "closed"));
  const tipSha256 = () =>
    tip() === 0
      ? ceremony.initial_zkey_sha256
      : Object.fromEntries(CIRCUITS.map((c) => [c, attestations.at(-1).circuits[c].zkey_sha256]));

  function expire() {
    if (lease && !lease.committing && now() > lease.expires) {
      rm(join(uploadDir, lease.id), { recursive: true, force: true }).catch(() => {});
      lease = null;
    }
    queue = queue.filter((q) => now() - q.seen < QUEUE_TIMEOUT_MS);
  }

  function clientIp(req) {
    const forwarded = trustProxy && req.headers["x-forwarded-for"];
    return forwarded ? String(forwarded).split(",")[0].trim() : req.socket.remoteAddress;
  }

  function authenticate(req) {
    const ip = clientIp(req);
    const failed = failures.get(ip);
    if (failed && now() - failed.since > AUTH_WINDOW_MS) failures.delete(ip);
    if ((failures.get(ip)?.count ?? 0) >= MAX_AUTH_FAILURES) {
      throw new HttpError(429, "too_many_attempts", "too many wrong passwords; try again later");
    }
    const match = /^Bearer (.+)$/.exec(req.headers.authorization ?? "");
    if (!match || !constantTimeEqualHex(sha256Hex(match[1]), passwordSha256)) {
      const entry = failures.get(ip) ?? { count: 0, since: now() };
      entry.count += 1;
      failures.set(ip, entry);
      throw new HttpError(401, "wrong_password", "wrong password");
    }
  }

  async function readJson(req) {
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > 16_384) throw new HttpError(413, "too_large", "request body too large");
      chunks.push(chunk);
    }
    try {
      return JSON.parse(Buffer.concat(chunks).toString("utf8"));
    } catch {
      throw new HttpError(400, "bad_json", "the request body is not JSON");
    }
  }

  async function sendFile(res, path, type = "application/octet-stream") {
    let info;
    try {
      info = await stat(path);
    } catch {
      throw new HttpError(404, "not_found", "not found");
    }
    res.writeHead(200, { "content-type": type, "content-length": info.size });
    await pipeline(createReadStream(path), res);
  }

  function status() {
    return {
      circuit_id: ceremony.circuit_id,
      setup_id: ceremony.setup_id,
      snarkjs_version: SNARKJS_VERSION,
      r1cs_sha256: ceremony.r1cs_sha256,
      ptau_sha256: ceremony.ptau_sha256,
      ptau_blake2b512: ceremony.ptau_blake2b512,
      beacon: ceremony.beacon,
      tip: tip(),
      tip_zkey_sha256: tipSha256(),
      contributors: attestations.map((a) => ({ index: a.index, name: a.name })),
      queue: queue.length,
      lease_active: lease !== null,
      closed: closed(),
    };
  }

  async function requestLease(body) {
    if (closed()) throw new HttpError(410, "closed", "the ceremony is closed to new contributions");
    let identity;
    try {
      identity = checkIdentity(body.name, body.email);
    } catch (error) {
      throw new HttpError(400, "bad_identity", error.message);
    }
    const key = identity.email.toLowerCase();
    if (attestations.some((a) => a.email.toLowerCase() === key)) {
      throw new HttpError(409, "already_contributed", "this email address has already contributed");
    }
    if (lease && lease.email.toLowerCase() === key && !lease.committing) {
      // The same person started again (for example after a crash).
      await rm(join(uploadDir, lease.id), { recursive: true, force: true });
      lease = null;
    }
    let position = queue.findIndex((q) => q.key === key);
    if (position < 0) position = queue.push({ key, seen: now() }) - 1;
    queue[position].seen = now();
    if (lease || position > 0) {
      return { granted: false, position: position + (lease ? 1 : 0), retry_after: POLL_SECONDS };
    }
    queue.shift();
    lease = { id: randomBytes(16).toString("hex"), ...identity, base: tip(), expires: now() + leaseMs };
    await mkdir(join(uploadDir, lease.id), { recursive: true });
    return {
      granted: true,
      lease: lease.id,
      index: lease.base + 1,
      base: lease.base,
      base_zkey_sha256: tipSha256(),
      expires_in: Math.floor(leaseMs / 1000),
    };
  }

  function leaseOf(id) {
    if (!lease || lease.id !== id) throw new HttpError(409, "lease_expired", "the lease expired or is not yours");
    return lease;
  }

  async function upload(req, id, circuit) {
    const held = leaseOf(id);
    if (held.committing) throw new HttpError(409, "committing", "the contribution is being verified");
    const declared = Number(req.headers["content-length"]);
    if (!(declared > 0) || declared > maxUpload[circuit]) {
      throw new HttpError(413, "too_large", "the zkey is larger than this circuit's keys");
    }
    const path = join(uploadDir, id, `${circuit}.zkey`);
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > maxUpload[circuit]) req.destroy(new Error("upload too large"));
    });
    await pipeline(req, createWriteStream(path));
    return { sha256: await hashFile(path) };
  }

  async function commit(id, body) {
    const held = leaseOf(id);
    if (held.committing) throw new HttpError(409, "committing", "the contribution is being verified");
    if (held.base !== tip()) throw new HttpError(409, "stale", "the chain moved on; start again");
    held.committing = true;
    const staging = join(uploadDir, id);
    try {
      const circuits = {};
      for (const circuit of CIRCUITS) {
        const path = join(staging, `${circuit}.zkey`);
        if (!existsSync(path)) throw new HttpError(400, "missing_upload", `no ${circuit} zkey was uploaded`);
        let added;
        try {
          added = checkExtends(
            await mpcParamsOfFile(zkeyPath(held.base, circuit)),
            await mpcParamsOfFile(path),
          );
        } catch (error) {
          throw new HttpError(422, "rejected", `${circuit}: ${error.message}`);
        }
        if (added.hash !== body.contribution_hashes?.[circuit]) {
          throw new HttpError(422, "rejected", `${circuit}: the contribution hash differs from the one you reported`);
        }
        if (added.name !== held.name) {
          throw new HttpError(422, "rejected", `${circuit}: the contribution is not recorded under your name`);
        }
        circuits[circuit] = {
          contribution_hash: added.hash,
          zkey_sha256: await hashFile(path),
          previous_zkey_sha256: tipSha256()[circuit],
        };
      }
      try {
        await Promise.all(
          CIRCUITS.map((circuit) =>
            verify(join(dir, `${circuit}.r1cs`), join(dir, "pot.ptau"), join(staging, `${circuit}.zkey`)),
          ),
        );
      } catch (error) {
        throw new HttpError(422, "rejected", `snarkjs zkey verify refused the contribution: ${error.message}`);
      }
      const attestation = {
        circuit_id: ceremony.circuit_id,
        setup_id: ceremony.setup_id,
        index: held.base + 1,
        name: held.name,
        email: held.email,
        accepted_at: new Date(now()).toISOString(),
        snarkjs_version: SNARKJS_VERSION,
        circuits,
      };
      // The attestation is written before the rename, and the directory
      // appears under its final name only when complete.
      await writeFile(join(staging, "attestation.json"), `${JSON.stringify(attestation, null, 2)}\n`);
      await rename(staging, join(chainDir, indexName(attestation.index)));
      attestations.push(attestation);
      lease = null;
      return attestation;
    } catch (error) {
      // A refused contribution costs its sender the lease, not the chain.
      await rm(staging, { recursive: true, force: true });
      lease = null;
      throw error;
    }
  }

  async function route(req, res) {
    const url = new URL(req.url, "http://ceremony");
    const parts = url.pathname.split("/").filter(Boolean);
    const json = (body, code = 200) => {
      res.writeHead(code, { "content-type": "application/json" });
      res.end(`${JSON.stringify(body)}\n`);
    };
    if (req.method === "GET" && url.pathname === "/") {
      // The instructions for contributors. The address in its commands is
      // the configured one, or the one this request came to.
      const host = /^[A-Za-z0-9.-]+(:\d+)?$/.test(req.headers.host ?? "") ? req.headers.host : "localhost";
      const page = instructionsPage({
        url: publicUrl ?? `${trustProxy ? "https" : "http"}://${host}`,
        sha256: await hashFile(script),
        ceremony,
        contributions: tip(),
        closed: closed(),
        deadline,
      });
      res.writeHead(200, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" });
      return res.end(page);
    }
    if (req.method === "GET" && url.pathname === "/contribute.mjs") {
      return sendFile(res, script, "text/javascript");
    }
    authenticate(req);
    expire();
    const [head, a, b] = parts;
    if (req.method === "GET" && head === "status" && parts.length === 1) return json(status());
    if (req.method === "GET" && head === "ceremony" && parts.length === 1) return json(ceremony);
    if (req.method === "GET" && head === "files" && parts.length === 2 && FILES.includes(a)) {
      return sendFile(res, join(dir, a));
    }
    if (req.method === "GET" && head === "zkey" && parts.length === 3 && /^\d{1,4}$/.test(a) && CIRCUITS.includes(b)) {
      if (Number(a) > tip()) throw new HttpError(404, "not_found", "not found");
      return sendFile(res, zkeyPath(Number(a), b));
    }
    if (req.method === "GET" && head === "attestation" && parts.length === 2 && /^\d{1,4}$/.test(a)) {
      const attestation = attestations[Number(a) - 1];
      if (!attestation) throw new HttpError(404, "not_found", "not found");
      return json(attestation);
    }
    if (req.method === "POST" && head === "lease" && parts.length === 1) {
      return json(await requestLease(await readJson(req)));
    }
    if (req.method === "PUT" && head === "upload" && parts.length === 3 && CIRCUITS.includes(b)) {
      return json(await upload(req, a, b));
    }
    if (req.method === "POST" && head === "commit" && parts.length === 2) {
      return json(await commit(a, await readJson(req)));
    }
    throw new HttpError(404, "not_found", "not found");
  }

  const server = createServer((req, res) => {
    route(req, res).catch((error) => {
      const known = error instanceof HttpError;
      if (!known) console.error(error);
      if (res.headersSent) return res.destroy();
      res.writeHead(known ? error.status : 500, { "content-type": "application/json", connection: "close" });
      res.end(`${JSON.stringify({ error: known ? error.code : "internal", message: known ? error.message : "internal error" })}\n`);
    });
  });
  await new Promise((resolve, reject) => server.once("error", reject).listen(port, host, resolve));
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    close: () => new Promise((resolve) => (server.closeAllConnections(), server.close(resolve))),
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { url } = await startServer({
    dir: process.env.CEREMONY_DIR ?? "/data",
    passwordSha256: process.env.CEREMONY_PASSWORD_SHA256,
    port: Number(process.env.PORT ?? 8787),
    host: process.env.HOST ?? "0.0.0.0",
    leaseMs: Number(process.env.CEREMONY_LEASE_SECONDS ?? 600) * 1000,
    trustProxy: process.env.CEREMONY_TRUST_PROXY === "1",
    publicUrl: process.env.CEREMONY_PUBLIC_URL?.replace(/\/+$/, "") || null,
    deadline: process.env.CEREMONY_DEADLINE || null,
  });
  console.log(`ceremony server listening (${url})`);
}
