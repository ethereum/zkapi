// Contribute to the zkAPI phase-2 ceremony:
//
//   node contribute.mjs https://<ceremony server>
//
// It asks for the pre-shared password, your name and your email address,
// waits for its turn, adds your randomness to both circuits' keys, uploads
// the result and writes a receipt. Your randomness exists only in this
// process's memory and is gone when it exits.
import { randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { Writable } from "node:stream";
import {
  CEREMONY_SETUP_ID,
  CIRCUITS,
  CIRCUIT_ID,
  PUBLIC_PTAU,
  R1CS_SHA256,
  checkIdentity,
  hashFile,
  sleep,
  slug,
} from "./lib/common.mjs";
import { ServerError, client } from "./lib/client.mjs";
import * as snark from "./lib/snark.mjs";
import { mpcParamsOfFile } from "./lib/zkey.mjs";

// snarkjs leaves closing some of its files to the garbage collector; Node's
// warnings about that would only alarm a contributor.
process.emitWarning = () => {};

const say = (line = "") => process.stdout.write(`${line}\n`);

async function prompt(question, { hidden = false } = {}) {
  let muted = false;
  const output = new Writable({
    write(chunk, _encoding, done) {
      if (!muted) process.stdout.write(chunk);
      done();
    },
  });
  const readline = createInterface({ input: process.stdin, output, terminal: process.stdin.isTTY === true });
  try {
    return await new Promise((resolve, reject) => {
      readline.question(question, resolve);
      readline.once("close", () => reject(new Error("input closed")));
      muted = hidden;
    });
  } finally {
    if (hidden) process.stdout.write("\n");
    readline.close();
  }
}

async function main() {
  const args = process.argv.slice(2);
  const flags = new Set(args.filter((a) => a.startsWith("--")));
  const url = args.find((a) => !a.startsWith("--")) ?? process.env.CEREMONY_URL;
  const rehearsal = flags.has("--rehearsal");
  if (!url || flags.has("--help")) {
    say("usage: node contribute.mjs <ceremony server URL> [--skip-verify] [--rehearsal]");
    process.exit(url ? 0 : 2);
  }

  say(`zkAPI phase-2 ceremony for ${CIRCUIT_ID}${rehearsal ? "  ** REHEARSAL: these keys will never be used **" : ""}`);
  say("Your name and email address will be published in the project's git history");
  say("as the author of your contribution's commit.");
  say();
  const password = process.env.CEREMONY_PASSWORD ?? (await prompt("Pre-shared password: ", { hidden: true }));
  const { name, email } = checkIdentity(
    process.env.CEREMONY_NAME ?? (await prompt("Your name: ")),
    process.env.CEREMONY_EMAIL ?? (await prompt("Your email address: ")),
  );
  const typed =
    process.env.CEREMONY_ENTROPY ??
    (await prompt("Optional: type some random characters for extra entropy, then Enter: ", { hidden: true }));

  const server = client(url, password);
  const status = await server.status();
  if (status.circuit_id !== CIRCUIT_ID) throw new Error(`the server runs a ceremony for ${status.circuit_id}`);
  if ((status.setup_id !== CEREMONY_SETUP_ID) !== rehearsal) {
    throw new Error(
      rehearsal
        ? "the server runs the real ceremony; run without --rehearsal"
        : "the server runs a rehearsal, not the real ceremony (rehearsals need --rehearsal)",
    );
  }
  if (status.closed) throw new Error("the ceremony is closed to new contributions");
  say();
  say(`Ceremony: ${status.setup_id}, ${status.tip} contribution(s) so far`);
  for (const circuit of CIRCUITS) say(`  ${circuit}.r1cs sha256 ${status.r1cs_sha256[circuit]}`);
  say(`  powers of tau sha256 ${status.ptau_sha256}`);

  const work = await mkdtemp(join(tmpdir(), "zkapi-ceremony-"));
  try {
    // The fixed inputs: this script, not the server, says what they must be.
    say("Downloading the circuits and the powers of tau...");
    const r1cs = {};
    for (const circuit of CIRCUITS) {
      r1cs[circuit] = join(work, `${circuit}.r1cs`);
      await server.download(`/files/${circuit}.r1cs`, r1cs[circuit]);
      const digest = await hashFile(r1cs[circuit]);
      const expected = rehearsal ? status.r1cs_sha256[circuit] : R1CS_SHA256[circuit];
      if (digest !== expected) throw new Error(`${circuit}.r1cs is not the frozen circuit (sha256 ${digest})`);
    }
    const ptau = join(work, "pot.ptau");
    await server.download("/files/pot.ptau", ptau);
    const blake = await hashFile(ptau, "blake2b512");
    if (!rehearsal && !PUBLIC_PTAU[blake]) {
      throw new Error("the powers of tau is not one of the public Hermez transcripts");
    }
    say(`  powers of tau: ${PUBLIC_PTAU[blake] ?? "throwaway (rehearsal)"}`);

    for (;;) {
      let lease;
      for (let shown = null; ; ) {
        lease = await server.lease(name, email);
        if (lease.granted) break;
        if (shown !== lease.position) say(`Waiting for your turn: ${lease.position} ahead of you...`);
        shown = lease.position;
        await sleep(lease.retry_after * 1000);
      }
      try {
        say(`Your turn: contribution ${lease.index}.`);
        const hashes = {};
        const next = {};
        for (const circuit of CIRCUITS) {
          const base = join(work, `${circuit}_base.zkey`);
          next[circuit] = join(work, `${circuit}_next.zkey`);
          await server.download(`/zkey/${lease.base}/${circuit}`, base);
          if ((await hashFile(base)) !== lease.base_zkey_sha256[circuit]) {
            throw new Error(`the ${circuit} zkey was damaged in transit`);
          }
          if (!flags.has("--skip-verify")) {
            say(`  ${circuit}: verifying the ${lease.base} earlier contribution(s)...`);
            await snark.verify(r1cs[circuit], ptau, base);
          }
          say(`  ${circuit}: contributing...`);
          const entropy = randomBytes(64).toString("hex") + typed;
          hashes[circuit] = await snark.contribute(base, next[circuit], name, entropy);
          const recorded = (await mpcParamsOfFile(next[circuit])).contributions.at(-1);
          if (recorded.hash !== hashes[circuit]) throw new Error("internal error: contribution hash mismatch");
        }
        say("Uploading (the server verifies it before accepting)...");
        for (const circuit of CIRCUITS) await server.upload(lease.lease, circuit, next[circuit]);
        const attestation = await server.commit(lease.lease, hashes);

        const receipt = `zkapi-ceremony-receipt-${slug(name)}.json`;
        await writeFile(receipt, `${JSON.stringify(attestation, null, 2)}\n`);
        say();
        say(`Done. You are contributor ${attestation.index}. Thank you, ${name}!`);
        for (const circuit of CIRCUITS) {
          say(`  ${circuit} contribution hash:`);
          say(`    ${attestation.circuits[circuit].contribution_hash}`);
        }
        say(`Receipt written to ${receipt}. Keep it: the same hashes will appear in`);
        say("your commit in the repository, and anyone can check them in the final keys.");
        return;
      } catch (error) {
        const retry = error instanceof ServerError && ["stale", "lease_expired"].includes(error.code);
        if (!retry) throw error;
        say("Your turn timed out before the upload finished; queueing again...");
      }
    }
  } finally {
    await rm(work, { recursive: true, force: true });
  }
}

try {
  await main();
  await snark.shutdown();
  process.exit(0);
} catch (error) {
  process.stderr.write(`\nContribution failed: ${error.message}\n`);
  process.exit(1);
}
