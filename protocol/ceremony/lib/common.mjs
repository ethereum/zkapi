// Shared constants and helpers of the phase-2 ceremony tooling.
import { createHash, timingSafeEqual } from "node:crypto";
import { createReadStream } from "node:fs";

export const CIRCUIT_ID = "zkapi-v2-concession-v2";
export const CIRCUITS = ["request", "withdrawal"];
export const SNARKJS_VERSION = "0.7.5";
/// Contributions a zkey must record before its beacon (`import_zkey`'s
/// `CEREMONY_MIN_CONTRIBUTIONS`).
export const MIN_CONTRIBUTIONS = 3;
/// `snarkjs zkey beacon` iterations exponent (setup README, step 4).
export const BEACON_ITERATIONS_EXP = 10;
export const CEREMONY_SETUP_ID = "mpc-1";
export const SETUP_IDS = [CEREMONY_SETUP_ID, "rehearsal"];

/// SHA-256 of the frozen circuits' `.r1cs` exports (`export_r1cs`; the same
/// values as `r1cs_sha256` in `../setup/v2-concession-dev/manifest.json`).
/// The contributor script refuses a real ceremony on any other circuit.
export const R1CS_SHA256 = {
  request: "28067d5f6f8b222a5af37cf53239f04a972f6fc0d0c031ed0ad99bc1d4820cfd",
  withdrawal: "cd332f7b3876a9a7f883bf8d3f7baa8c090ce8a301c7495ee4ccedfc4f485401",
};

/// Published Blake2b-512 of the Hermez phase-1 transcripts prepared for
/// phase 2. Mirrors `zkapi_proof::ceremony::PUBLIC_PTAU` (the import is the
/// authority; this copy lets a contributor refuse another file early).
export const PUBLIC_PTAU = {
  "6a6277a2f74e1073601b4f9fed6e1e55226917efb0f0db8a07d98ab01df1ccf43eb0e8c3159432acd4960e2f29fe84a4198501fa54c8dad9e43297453efec125":
    "powersOfTau28_hez_final_16.ptau",
  "6247a3433948b35fbfae414fa5a9355bfb45f56efa7ab4929e669264a0258976741dfbe3288bfb49828e5df02c2e633df38d2245e30162ae7e3bcca5b8b49345":
    "powersOfTau28_hez_final_17.ptau",
  "7e6a9c2e5f05179ddfc923f38f917c9e6831d16922a902b0b4758b8e79c2ab8a81bb5f29952e16ee6c5067ed044d7857b5de120a90704c1d3b637fd94b95b13e":
    "powersOfTau28_hez_final_18.ptau",
};

export function hashFile(path, algorithm = "sha256") {
  return new Promise((resolve, reject) => {
    const hash = createHash(algorithm);
    createReadStream(path)
      .on("error", reject)
      .on("data", (chunk) => hash.update(chunk))
      .on("end", () => resolve(hash.digest("hex")));
  });
}

export const sha256Hex = (data) => createHash("sha256").update(data).digest("hex");

export function constantTimeEqualHex(a, b) {
  const x = Buffer.from(String(a), "hex");
  const y = Buffer.from(String(b), "hex");
  return x.length === y.length && x.length > 0 && timingSafeEqual(x, y);
}

export const indexName = (index) => String(index).padStart(4, "0");

/// A file-name-safe form of a contributor's name.
export function slug(name) {
  const s = name
    .normalize("NFKD")
    .replace(/[^A-Za-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .toLowerCase();
  return s || "contributor";
}

/// Names and emails end up in a zkey, a JSON file and a git author field:
/// keep them to one printable line without the characters git reserves.
export function checkIdentity(name, email) {
  if (typeof name !== "string" || typeof email !== "string") throw new Error("name and email are required");
  name = name.trim();
  email = email.trim();
  if (name.length < 1 || name.length > 64 || /[\p{Cc}<>]/u.test(name)) {
    throw new Error("name must be 1 to 64 characters without control characters, '<' or '>'");
  }
  if (email.length > 254 || !/^[^\s<>@\p{Cc}]+@[^\s<>@\p{Cc}]+\.[^\s<>@\p{Cc}]+$/u.test(email)) {
    throw new Error("email does not look like an email address");
  }
  return { name, email };
}

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
