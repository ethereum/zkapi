// Reader of a snarkjs zkey's section 10 (the phase-2 contributions), without
// snarkjs: the server and the coordinator use it to check what an upload
// claims before and after `snarkjs zkey verify` runs.
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";

const Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
// Points are stored in Montgomery form with R = 2^256.
const R_INV = modInverse((1n << 256n) % Q, Q);
const N8 = 32;
const CONTRIBUTION_POINTS = 3 * 2 * N8 + 4 * N8; // three G1, one G2

function modInverse(a, m) {
  let [r0, r1, s0, s1] = [m, a % m, 0n, 1n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1, s0, s1] = [r1, r0 - q * r1, s1, s0 - q * s1];
  }
  return ((s0 % m) + m) % m;
}

/// One little-endian Montgomery field element as 32 big-endian bytes.
function fieldBE(bytes) {
  let v = 0n;
  for (let i = N8 - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]);
  if (v >= Q) throw new Error("non-canonical field element in the contributions section");
  return Buffer.from(((v * R_INV) % Q).toString(16).padStart(64, "0"), "hex");
}

const g1BE = (b) => Buffer.concat([fieldBE(b.subarray(0, 32)), fieldBE(b.subarray(32, 64))]);
// snarkjs hashes G2 as x.c1 ‖ x.c0 ‖ y.c1 ‖ y.c0 (big-endian); the file holds
// x.c0 ‖ x.c1 ‖ y.c0 ‖ y.c1.
const g2BE = (b) =>
  Buffer.concat([
    fieldBE(b.subarray(32, 64)),
    fieldBE(b.subarray(0, 32)),
    fieldBE(b.subarray(96, 128)),
    fieldBE(b.subarray(64, 96)),
  ]);

/// The sections of an iden3 binary file: type -> [{ offset, size }].
export function sections(buf, magic = "zkey") {
  if (buf.length < 12 || buf.subarray(0, 4).toString("latin1") !== magic) {
    throw new Error(`not a ${magic} file`);
  }
  const count = buf.readUInt32LE(8);
  const out = new Map();
  let at = 12;
  for (let i = 0; i < count; i++) {
    if (at + 12 > buf.length) throw new Error("truncated section table");
    const type = buf.readUInt32LE(at);
    const size = Number(buf.readBigUInt64LE(at + 4));
    at += 12;
    if (at + size > buf.length) throw new Error("truncated section");
    if (!out.has(type)) out.set(type, []);
    out.get(type).push({ offset: at, size });
    at += size;
  }
  if (at !== buf.length) throw new Error("trailing bytes after the last section");
  return out;
}

/// `{ csHash, contributions }` of zkey bytes. Each contribution has its
/// `type` (0 contribution, 1 beacon), `name`, the `hash` snarkjs prints for
/// it (Blake2b-512, hex) and its `raw` bytes.
export function mpcParams(buf) {
  const found = sections(buf).get(10);
  if (!found || found.length !== 1) throw new Error("the zkey has no single contributions section");
  const section = buf.subarray(found[0].offset, found[0].offset + found[0].size);
  if (section.length < 68) throw new Error("truncated contributions section");
  const csHash = section.subarray(0, 64).toString("hex");
  const count = section.readUInt32LE(64);
  const contributions = [];
  let at = 68;
  for (let i = 0; i < count; i++) {
    const start = at;
    if (at + CONTRIBUTION_POINTS + 64 + 8 > section.length) throw new Error("truncated contribution");
    const points = section.subarray(at, at + CONTRIBUTION_POINTS);
    at += CONTRIBUTION_POINTS;
    const transcript = section.subarray(at, at + 64);
    at += 64;
    const type = section.readUInt32LE(at);
    const paramsLength = section.readUInt32LE(at + 4);
    at += 8;
    if (at + paramsLength > section.length) throw new Error("truncated contribution parameters");
    const params = section.subarray(at, at + paramsLength);
    at += paramsLength;
    if (type !== 0 && type !== 1) throw new Error(`unknown contribution type ${type}`);

    let name = null;
    for (let p = 0; p < params.length; ) {
      const tag = params[p++];
      if (tag === 1 || tag === 3) {
        const length = params[p++];
        if (tag === 1) name = params.subarray(p, p + length).toString("utf8");
        p += length;
      } else if (tag === 2) {
        p += 1;
      } else {
        throw new Error(`unknown contribution parameter ${tag}`);
      }
    }
    const hash = createHash("blake2b512")
      .update(g1BE(points.subarray(0, 64)))
      .update(g1BE(points.subarray(64, 128)))
      .update(g1BE(points.subarray(128, 192)))
      .update(g2BE(points.subarray(192, 320)))
      .update(transcript)
      .digest("hex");
    contributions.push({ type, name, hash, raw: Buffer.from(section.subarray(start, at)) });
  }
  if (at !== section.length) throw new Error("trailing bytes in the contributions section");
  return { csHash, contributions };
}

export async function mpcParamsOfFile(path) {
  return mpcParams(await readFile(path));
}

/// Check that `next` extends `previous` by exactly one contribution of
/// `type` and return that contribution. The earlier records must be byte for
/// byte the same: a contributor may not rewrite history.
export function checkExtends(previous, next, type = 0) {
  if (next.csHash !== previous.csHash) throw new Error("the zkey is for another circuit");
  if (next.contributions.length !== previous.contributions.length + 1) {
    throw new Error(
      `the zkey records ${next.contributions.length} contributions, expected ${previous.contributions.length + 1}`,
    );
  }
  previous.contributions.forEach((c, i) => {
    if (!c.raw.equals(next.contributions[i].raw)) throw new Error(`contribution ${i + 1} was rewritten`);
  });
  const added = next.contributions.at(-1);
  if (added.type !== type) throw new Error(`the new contribution has type ${added.type}, expected ${type}`);
  return added;
}
