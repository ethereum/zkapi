// A toy ceremony for the tests: a tiny R1CS and a throwaway powers of tau.
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import * as snarkjs from "snarkjs";
import { hashFile, sha256Hex } from "../lib/common.mjs";

const PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

function le(value, bytes) {
  const out = Buffer.alloc(bytes);
  let v = BigInt(value);
  for (let i = 0; i < bytes; i++, v >>= 8n) out[i] = Number(v & 0xffn);
  return out;
}

function section(type, body) {
  return Buffer.concat([le(type, 4), le(body.length, 8), body]);
}

/// A circom `.r1cs` of `constraints` rows `w[i+2] * w[i+3] = w[i+4]`, with
/// wire 1 public. `salt` changes a coefficient, giving another circuit.
export function toyR1cs(constraints = 5, salt = 1n) {
  const wires = constraints + 4;
  const header = Buffer.concat([
    le(32, 4), le(PRIME, 32), le(wires, 4), le(0, 4), le(1, 4), le(wires - 2, 4), le(wires, 8), le(constraints, 4),
  ]);
  const term = (wire, coeff) => Buffer.concat([le(wire, 4), le(coeff, 32)]);
  const rows = [];
  for (let i = 0; i < constraints; i++) {
    rows.push(le(1, 4), term(i + 1, salt), le(1, 4), term(i + 2, 1n), le(1, 4), term(i + 3, 1n));
  }
  const map = Buffer.concat(Array.from({ length: wires }, (_, i) => le(i, 8)));
  return Buffer.concat([
    Buffer.from("r1cs"), le(1, 4), le(3, 4),
    section(1, header), section(2, Buffer.concat(rows)), section(3, map),
  ]);
}

/// Write `request.r1cs`, `withdrawal.r1cs`, `r1cs-manifest.json` and a
/// prepared throwaway `pot.ptau` into `directory`.
export async function toyCeremonyInputs(directory) {
  await mkdir(directory, { recursive: true });
  const files = {};
  for (const [name, rows] of [["request", 5], ["withdrawal", 7]]) {
    const bytes = toyR1cs(rows);
    await writeFile(join(directory, `${name}.r1cs`), bytes);
    files[`${name}.r1cs`] = sha256Hex(bytes);
  }
  await writeFile(
    join(directory, "r1cs-manifest.json"),
    JSON.stringify({ circuit_id: "zkapi-v2-concession-v2", files }, null, 2),
  );
  const curve = await snarkjs.curves.getCurveFromName("bn128");
  const raw = join(directory, "pot_0.ptau");
  const contributed = join(directory, "pot_1.ptau");
  const ptau = join(directory, "pot.ptau");
  await snarkjs.powersOfTau.newAccumulator(curve, 4, raw);
  await snarkjs.powersOfTau.contribute(raw, contributed, "test", "test entropy");
  await snarkjs.powersOfTau.preparePhase2(contributed, ptau);
  return { ptau, ptauSha256: await hashFile(ptau) };
}
