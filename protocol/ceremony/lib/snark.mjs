// The four snarkjs calls of a phase-2 ceremony.
import { readFile } from "node:fs/promises";
import * as snarkjs from "snarkjs";
import { BEACON_ITERATIONS_EXP } from "./common.mjs";

const quiet = { debug() {}, info() {}, warn() {}, error() {} };
const hex = (bytes) => Buffer.from(bytes).toString("hex");

/// `snarkjs groth16 setup`; returns the circuit hash (hex).
export async function setup(r1cs, ptau, zkey) {
  return hex(await snarkjs.zKey.newZKey(r1cs, ptau, zkey, quiet));
}

/// `snarkjs zkey contribute`; returns the contribution hash (hex).
export async function contribute(oldZkey, newZkey, name, entropy) {
  return hex(await snarkjs.zKey.contribute(oldZkey, newZkey, name, entropy, quiet));
}

/// `snarkjs zkey beacon`; returns the contribution hash (hex).
export async function beacon(oldZkey, newZkey, beaconHex) {
  return hex(await snarkjs.zKey.beacon(oldZkey, newZkey, "beacon", beaconHex, BEACON_ITERATIONS_EXP, quiet));
}

/// `snarkjs zkey verify`: the zkey is a key of `r1cs` over `ptau` and its
/// contribution chain is valid.
export async function verify(r1cs, ptau, zkey) {
  const errors = [];
  const logger = { ...quiet, error: (m) => errors.push(String(m)), warn: (m) => errors.push(String(m)) };
  // snarkjs opens the powers of tau once more inside the check of the H
  // query and never closes it. Node 24 only warns when the garbage collector
  // closes such a handle; Node 26 aborts the process. Given the bytes, snarkjs
  // opens no file for it.
  const ok = await snarkjs.zKey.verifyFromR1cs(r1cs, new Uint8Array(await readFile(ptau)), zkey, logger);
  if (ok !== true) throw new Error(`snarkjs zkey verify failed${errors.length ? `: ${errors.join("; ")}` : ""}`);
}

/// snarkjs keeps worker threads alive; call this before a script returns.
export async function shutdown() {
  if (globalThis.curve_bn128) await globalThis.curve_bn128.terminate();
}
