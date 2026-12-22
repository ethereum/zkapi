// `node verify-cli.mjs R1CS PTAU ZKEY`: exit 0 if `snarkjs zkey verify`
// accepts. The server runs it as a child process, so a verification neither
// blocks its event loop nor shares its memory.
import { shutdown, verify } from "./snark.mjs";

const [r1cs, ptau, zkey] = process.argv.slice(2);
try {
  await verify(r1cs, ptau, zkey);
  await shutdown();
  process.exit(0);
} catch (error) {
  console.error(error.message);
  process.exit(1);
}
