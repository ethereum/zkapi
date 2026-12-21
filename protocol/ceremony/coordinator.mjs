// Coordinator's side of the phase-2 ceremony:
//
//   node coordinator.mjs init     --dir STATE --r1cs-dir EXPORT --ptau FILE --ptau-sha256 HEX
//                                 --beacon-block HEIGHT [--setup-id mpc-1|rehearsal]
//   node coordinator.mjs status   --url URL
//   node coordinator.mjs sync     --url URL --r1cs-dir EXPORT --ptau FILE
//   node coordinator.mjs finalize --url URL --r1cs-dir EXPORT --ptau FILE --beacon HEX
//
// `status`, `sync` and `finalize` read the password from CEREMONY_PASSWORD.
// `sync` re-verifies every accepted contribution against the coordinator's
// own R1CS export and powers of tau, and records each one as a git commit
// authored by its contributor. It never pushes.
import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { copyFile, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { isDeepStrictEqual, parseArgs, promisify } from "node:util";
import {
  CEREMONY_SETUP_ID,
  CIRCUITS,
  CIRCUIT_ID,
  MIN_CONTRIBUTIONS,
  BEACON_ITERATIONS_EXP,
  PUBLIC_PTAU,
  R1CS_SHA256,
  SETUP_IDS,
  SNARKJS_VERSION,
  hashFile,
  indexName,
  slug,
} from "./lib/common.mjs";
import { client } from "./lib/client.mjs";
import * as snark from "./lib/snark.mjs";
import { writeTar } from "./lib/tar.mjs";
import { checkExtends, mpcParamsOfFile } from "./lib/zkey.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const run = promisify(execFile);
const pretty = (value) => `${JSON.stringify(value, null, 2)}\n`;
const say = (line) => console.log(line);

function need(options, ...names) {
  for (const name of names) if (!options[name]) throw new Error(`--${name} is required`);
}

async function checkInputs(r1csDir, ptau, expected) {
  for (const circuit of CIRCUITS) {
    const digest = await hashFile(join(r1csDir, `${circuit}.r1cs`));
    if (digest !== expected.r1cs_sha256[circuit]) {
      throw new Error(`${circuit}.r1cs (sha256 ${digest}) is not the ceremony's (${expected.r1cs_sha256[circuit]})`);
    }
  }
  const digest = await hashFile(ptau);
  if (digest !== expected.ptau_sha256) {
    throw new Error(`the powers of tau (sha256 ${digest}) is not the ceremony's (${expected.ptau_sha256})`);
  }
}

/// Create the server's state directory: the fixed inputs, the initial zkeys
/// (`snarkjs groth16 setup`, which is deterministic) and `ceremony.json`.
export async function init(options) {
  need(options, "dir", "r1cs-dir", "ptau", "beacon-block");
  const setupId = options["setup-id"] ?? CEREMONY_SETUP_ID;
  if (!SETUP_IDS.includes(setupId)) throw new Error(`--setup-id must be one of ${SETUP_IDS.join(", ")}`);
  const real = setupId === CEREMONY_SETUP_ID;
  const beaconBlock = Number(options["beacon-block"]);
  if (!Number.isSafeInteger(beaconBlock) || beaconBlock <= 0) throw new Error("--beacon-block must be a block height");
  const dir = resolve(options.dir);
  if (existsSync(join(dir, "ceremony.json"))) throw new Error(`${dir} already holds a ceremony`);

  const manifest = JSON.parse(await readFile(join(options["r1cs-dir"], "r1cs-manifest.json"), "utf8"));
  if (manifest.circuit_id !== CIRCUIT_ID) throw new Error(`the export is of circuit ${manifest.circuit_id}`);
  const r1csSha256 = {};
  for (const circuit of CIRCUITS) {
    r1csSha256[circuit] = await hashFile(join(options["r1cs-dir"], `${circuit}.r1cs`));
    if (r1csSha256[circuit] !== manifest.files[`${circuit}.r1cs`]) {
      throw new Error(`${circuit}.r1cs does not match r1cs-manifest.json`);
    }
    if (real && r1csSha256[circuit] !== R1CS_SHA256[circuit]) {
      throw new Error(`${circuit}.r1cs is not the frozen circuit pinned in lib/common.mjs`);
    }
  }
  const ptauSha256 = await hashFile(options.ptau);
  const ptauBlake = await hashFile(options.ptau, "blake2b512");
  if (real && !options["ptau-sha256"]) throw new Error("--ptau-sha256 (the pinned hash) is required for mpc-1");
  if (options["ptau-sha256"] && options["ptau-sha256"].toLowerCase() !== ptauSha256) {
    throw new Error(`the powers of tau has sha256 ${ptauSha256}, not the pinned ${options["ptau-sha256"]}`);
  }
  if (real && !PUBLIC_PTAU[ptauBlake]) {
    throw new Error("an mpc-1 ceremony needs one of the public Hermez powers of tau (lib/common.mjs PUBLIC_PTAU)");
  }

  const first = join(dir, "chain", indexName(0));
  await mkdir(first, { recursive: true });
  await copyFile(options.ptau, join(dir, "pot.ptau"));
  const circuitHash = {};
  const initial = {};
  for (const circuit of CIRCUITS) {
    const r1cs = join(dir, `${circuit}.r1cs`);
    await copyFile(join(options["r1cs-dir"], `${circuit}.r1cs`), r1cs);
    say(`groth16 setup: ${circuit}`);
    circuitHash[circuit] = await snark.setup(r1cs, join(dir, "pot.ptau"), join(first, `${circuit}.zkey`));
    initial[circuit] = await hashFile(join(first, `${circuit}.zkey`));
  }
  const ceremony = {
    circuit_id: CIRCUIT_ID,
    setup_id: setupId,
    snarkjs_version: SNARKJS_VERSION,
    r1cs_sha256: r1csSha256,
    ptau: PUBLIC_PTAU[ptauBlake] ?? "throwaway (rehearsal)",
    ptau_sha256: ptauSha256,
    ptau_blake2b512: ptauBlake,
    circuit_hash: circuitHash,
    initial_zkey_sha256: initial,
    beacon: {
      source: "hash of the Ethereum mainnet block at block_number",
      block_number: beaconBlock,
      iterations_exp: BEACON_ITERATIONS_EXP,
    },
  };
  await writeFile(join(dir, "ceremony.json"), pretty(ceremony));
  say(`wrote ${join(dir, "ceremony.json")}`);
  return ceremony;
}

async function git(repo, ...args) {
  return (await run("git", ["-C", repo, ...args])).stdout.trim();
}

async function commitFile(repo, path, message, author) {
  await git(repo, "add", "--", path);
  const authorArgs = author ? [`--author=${author.name} <${author.email}>`, `--date=${author.date}`] : [];
  await git(repo, "commit", "--quiet", ...authorArgs, "-m", message, "--", path);
}

/// Mirror and verify the chain, then record what is new in git. Returns
/// `{ ceremony, status, work, attestations }`.
export async function sync(options, server = connect(options)) {
  need(options, "r1cs-dir", "ptau");
  const work = resolve(options.work ?? join(HERE, "work"));
  const setupDir = resolve(options["setup-dir"] ?? join(HERE, "..", "setup", "v2-concession"));
  const contributionsDir = join(setupDir, "contributions");
  const ceremony = await server.ceremony();
  const status = await server.status();
  await checkInputs(options["r1cs-dir"], options.ptau, ceremony);
  const r1cs = (circuit) => join(options["r1cs-dir"], `${circuit}.r1cs`);
  const zkey = (index, circuit) => join(work, indexName(index), `${circuit}.zkey`);
  await mkdir(contributionsDir, { recursive: true });
  const repo = await git(setupDir, "rev-parse", "--show-toplevel");

  // The ceremony's parameters (among them the beacon's block height) go
  // into the repository before any contribution does.
  const published = join(setupDir, "ceremony.json");
  if (!existsSync(published)) {
    await writeFile(published, pretty(ceremony));
    await commitFile(repo, published, `ceremony: open the ${ceremony.setup_id} phase-2 ceremony`);
    say("committed ceremony.json");
  } else if (!isDeepStrictEqual(JSON.parse(await readFile(published, "utf8")), ceremony)) {
    throw new Error(`${relative(repo, published)} differs from the server's ceremony`);
  }

  // Our own `groth16 setup` must give the server's initial zkeys.
  await mkdir(join(work, indexName(0)), { recursive: true });
  for (const circuit of CIRCUITS) {
    if (existsSync(zkey(0, circuit)) && (await hashFile(zkey(0, circuit))) === ceremony.initial_zkey_sha256[circuit]) continue;
    await snark.setup(r1cs(circuit), options.ptau, zkey(0, circuit));
    if ((await hashFile(zkey(0, circuit))) !== ceremony.initial_zkey_sha256[circuit]) {
      throw new Error(`our own groth16 setup of ${circuit} differs from the server's initial zkey`);
    }
  }

  const attestations = [];
  for (let index = 1; index <= status.tip; index++) {
    const attestation = await server.attestation(index);
    attestations.push(attestation);
    const file = join(contributionsDir, `${indexName(index)}-${slug(attestation.name)}.json`);
    const recorded = existsSync(file);
    if (recorded && !isDeepStrictEqual(JSON.parse(await readFile(file, "utf8")), attestation)) {
      throw new Error(`${relative(repo, file)} differs from the server's attestation ${index}`);
    }
    if (attestation.index !== index) throw new Error(`attestation ${index} is out of order`);
    await mkdir(join(work, indexName(index)), { recursive: true });
    for (const circuit of CIRCUITS) {
      const claimed = attestation.circuits[circuit];
      const path = zkey(index, circuit);
      const fresh = !existsSync(path) || (await hashFile(path)) !== claimed.zkey_sha256;
      if (fresh) {
        await server.download(`/zkey/${index}/${circuit}`, path);
        if ((await hashFile(path)) !== claimed.zkey_sha256) throw new Error(`zkey ${index}/${circuit} does not match its attestation`);
      }
      if (claimed.previous_zkey_sha256 !== (await hashFile(zkey(index - 1, circuit)))) {
        throw new Error(`contribution ${index} (${circuit}) is not built on contribution ${index - 1}`);
      }
      const added = checkExtends(await mpcParamsOfFile(zkey(index - 1, circuit)), await mpcParamsOfFile(path));
      if (added.hash !== claimed.contribution_hash || added.name !== attestation.name) {
        throw new Error(`contribution ${index} (${circuit}) does not match its attestation`);
      }
      if (fresh || !recorded) {
        say(`verifying contribution ${index} by ${attestation.name}: ${circuit}`);
        await snark.verify(r1cs(circuit), options.ptau, path);
      }
    }
    if (!recorded) {
      await writeFile(file, pretty(attestation));
      await commitFile(repo, file, `ceremony: phase-2 contribution ${indexName(index)} by ${attestation.name}`, {
        name: attestation.name,
        email: attestation.email,
        date: attestation.accepted_at,
      });
      say(`committed contribution ${index} by ${attestation.name}`);
    }
  }
  say(`${status.tip} contribution(s) verified and recorded; nothing was pushed`);
  return { ceremony, status, work, setupDir, repo, attestations };
}

/// Apply the beacon, verify the final zkeys and pack the transcript.
export async function finalize(options, server = connect(options)) {
  need(options, "beacon");
  const beacon = options.beacon.replace(/^0x/, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(beacon)) throw new Error("--beacon must be a 32-byte hash in hex");
  const { ceremony, status, work, setupDir, repo, attestations } = await sync(options, server);
  if (!status.closed) {
    throw new Error("close the ceremony first (create the file `closed` in the server's state directory)");
  }
  const real = ceremony.setup_id === CEREMONY_SETUP_ID;
  if (real && status.tip < MIN_CONTRIBUTIONS) {
    throw new Error(`an mpc-1 setup needs at least ${MIN_CONTRIBUTIONS} contributions; the chain has ${status.tip}`);
  }
  if (status.tip < 1) throw new Error("the chain has no contributions");

  const finalDir = join(work, "final");
  await rm(finalDir, { recursive: true, force: true });
  await mkdir(finalDir, { recursive: true });
  const record = {
    circuit_id: ceremony.circuit_id,
    setup_id: ceremony.setup_id,
    contributions: status.tip,
    beacon: { ...ceremony.beacon, hash: `0x${beacon}` },
    circuits: {},
  };
  const entries = [{ name: "ceremony.json", path: join(setupDir, "ceremony.json") }];
  for (const circuit of CIRCUITS) {
    entries.push({ name: `${circuit}.r1cs`, path: join(options["r1cs-dir"], `${circuit}.r1cs`) });
  }
  for (let index = 0; index <= status.tip; index++) {
    for (const circuit of CIRCUITS) {
      entries.push({ name: `${indexName(index)}/${circuit}.zkey`, path: join(work, indexName(index), `${circuit}.zkey`) });
    }
    if (index > 0) {
      const attestation = attestations[index - 1];
      entries.push({
        name: `${indexName(index)}/attestation.json`,
        path: join(setupDir, "contributions", `${indexName(index)}-${slug(attestation.name)}.json`),
      });
    }
  }
  for (const circuit of CIRCUITS) {
    const last = join(work, indexName(status.tip), `${circuit}.zkey`);
    const final = join(finalDir, `${circuit}_final.zkey`);
    say(`beacon: ${circuit}`);
    const hash = await snark.beacon(last, final, beacon);
    checkExtends(await mpcParamsOfFile(last), await mpcParamsOfFile(final), 1);
    await snark.verify(join(options["r1cs-dir"], `${circuit}.r1cs`), options.ptau, final);
    record.circuits[circuit] = { beacon_contribution_hash: hash, final_zkey_sha256: await hashFile(final) };
    entries.push({ name: `final/${circuit}_final.zkey`, path: final });
  }
  const transcript = join(work, `zkapi-ceremony-${ceremony.setup_id}-transcript.tar`);
  await writeTar(transcript, entries);
  record.transcript_sha256 = await hashFile(transcript);

  const beaconFile = join(setupDir, "contributions", "beacon.json");
  if (existsSync(beaconFile)) {
    if (!isDeepStrictEqual(JSON.parse(await readFile(beaconFile, "utf8")), record)) {
      throw new Error("contributions/beacon.json records another finalization");
    }
  } else {
    await writeFile(beaconFile, pretty(record));
    await commitFile(repo, beaconFile, `ceremony: apply the beacon after ${status.tip} contributions`);
  }

  const rust = relative(process.cwd(), join(HERE, "..", "rust")) || ".";
  const from = (path) => relative(join(HERE, "..", "rust"), resolve(path));
  say("");
  say(`transcript: ${transcript}`);
  say(`transcript_sha256: ${record.transcript_sha256}`);
  say("");
  say(`Publish the transcript, have the reviewers verify it (setup README, step 5), then in ${rust}:`);
  say("");
  say(
    [
      "cargo run --release -p zkapi-proof --example import_zkey -- \\",
      `  --setup-id ${ceremony.setup_id} \\`,
      `  --ptau ${from(options.ptau)} --ptau-sha256 ${ceremony.ptau_sha256} \\`,
      `  --request-r1cs ${from(join(options["r1cs-dir"], "request.r1cs"))} --withdrawal-r1cs ${from(join(options["r1cs-dir"], "withdrawal.r1cs"))} \\`,
      `  --request ${from(join(finalDir, "request_final.zkey"))} --withdrawal ${from(join(finalDir, "withdrawal_final.zkey"))} \\`,
      `  --transcript-sha256 ${record.transcript_sha256} \\`,
      `  ${real ? "../setup/v2-concession" : "<NEW REHEARSAL DIRECTORY>"}`,
    ].join("\n"),
  );
  return { record, transcript, finalDir };
}

function connect(options) {
  need(options, "url");
  if (!process.env.CEREMONY_PASSWORD) throw new Error("set CEREMONY_PASSWORD to the pre-shared password");
  return client(options.url, process.env.CEREMONY_PASSWORD);
}

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: Object.fromEntries(
      ["dir", "r1cs-dir", "ptau", "ptau-sha256", "beacon-block", "setup-id", "url", "work", "setup-dir", "beacon"].map(
        (name) => [name, { type: "string" }],
      ),
    ),
  });
  const command = positionals[0];
  if (command === "init") await init(values);
  else if (command === "status") say(pretty(await connect(values).status()).trimEnd());
  else if (command === "sync") await sync(values);
  else if (command === "finalize") await finalize(values);
  else throw new Error("usage: node coordinator.mjs <init|status|sync|finalize> [options] (see the header of this file)");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    await main();
    await snark.shutdown();
    process.exit(0);
  } catch (error) {
    console.error(`error: ${error.message}`);
    process.exit(1);
  }
}
