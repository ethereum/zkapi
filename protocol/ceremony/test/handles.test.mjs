// snarkjs must not leave file handles for the garbage collector to close:
// Node 24 warns about that (DEP0137), Node 26 aborts the process.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";

const HERE = dirname(fileURLToPath(import.meta.url));
const url = (path) => pathToFileURL(join(HERE, "..", path)).href;

test("setup, verify, contribute and beacon close every file they open", async () => {
  const dir = await mkdtemp(join(tmpdir(), "zkapi-ceremony-handles-"));
  try {
    const script = join(dir, "run.mjs");
    await writeFile(
      script,
      `
      import { join } from "node:path";
      import { toyCeremonyInputs } from ${JSON.stringify(url("test/helpers.mjs"))};
      import * as snark from ${JSON.stringify(url("lib/snark.mjs"))};
      const warnings = [];
      process.on("warning", (warning) => warnings.push(String(warning.message)));
      const dir = process.argv[2];
      const { ptau } = await toyCeremonyInputs(dir);
      const r1cs = join(dir, "request.r1cs");
      const z = (n) => join(dir, n + ".zkey");
      await snark.setup(r1cs, ptau, z(0));
      await snark.verify(r1cs, ptau, z(0));
      await snark.contribute(z(0), z(1), "a", "e");
      await snark.verify(r1cs, ptau, z(1));
      await snark.beacon(z(1), z(2), "ab".repeat(32));
      await snark.verify(r1cs, ptau, z(2));
      await snark.shutdown();
      for (let i = 0; i < 5; i++) { globalThis.gc(); await new Promise((r) => setTimeout(r, 50)); }
      const leaked = warnings.filter((w) => /garbage collection/.test(w));
      if (leaked.length) { console.error(leaked.join("\\n")); process.exit(1); }
      `,
    );
    await promisify(execFile)(process.execPath, ["--expose-gc", script, dir]);
    assert.ok(true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
