// The plain-text page the server shows at `/`: what a contributor needs to
// know and run. It holds nothing secret (the password travels separately).
const REPOSITORY = "https://github.com/ethereum/zkapi";

/// `url` is the server's public address, `sha256` the hash of the
/// `contribute.mjs` it serves, `deadline` an optional sentence.
export function instructionsPage({ url, sha256, ceremony, contributions, closed, deadline }) {
  const rehearsal = ceremony.setup_id !== "mpc-1";
  const state = closed
    ? "This ceremony is closed to new contributions. Thank you to everyone who took part."
    : `${contributions} contribution${contributions === 1 ? "" : "s"} so far.${deadline ? ` ${deadline}` : ""}`;
  return `zkAPI trusted setup ceremony
Circuit ${ceremony.circuit_id}${rehearsal ? "  ** REHEARSAL: these keys will never be used **" : ""}

${state}

Thank you for helping. Contributing takes about five minutes and one command.


WHY IT MATTERS

The proof system zkAPI uses (Groth16) needs a one-time setup. Each
contributor mixes in their own randomness, and the result is secure as long
as at least one contributor was honest and their randomness is gone. The more
independent people take part, the stronger that guarantee.


WHAT YOU NEED

  - Node.js 20 or later (https://nodejs.org/)
  - The password you were sent with the link to this page


WHAT TO RUN

In a terminal, in any empty folder:

  curl -fsSO ${url}/contribute.mjs
  shasum -a 256 contribute.mjs
  node contribute.mjs ${url}${rehearsal ? " --rehearsal" : ""}

The second line should print:

  ${sha256}

If it prints anything else, stop and tell whoever invited you. On Windows,
use "certutil -hashfile contribute.mjs SHA256" instead of shasum.

The same file is in the public repository, if you want to read it or compare
its hash independently of this server:

  ${REPOSITORY}/blob/main/protocol/ceremony/dist/contribute.mjs


WHAT THE SCRIPT DOES

It asks for the password, your name and your email address, and optionally
lets you type some random characters. Then it does the rest by itself: it
checks the circuits and the earlier contributions, waits for its turn if
someone else is contributing, adds your randomness, and uploads the result.
Your randomness only ever exists in that process's memory and is gone when it
exits. You can run it at any time; there are no slots to book.


TWO THINGS TO KNOW BEFORE YOU START

1. Your name and email address will be public. Each contribution is recorded
   in the repository as a git commit with you as its author, and your name is
   stored in the keys. Use the name and address you are happy to have there.

     ${REPOSITORY}/tree/main/protocol/setup/v2-concession/contributions

2. Keep your receipt. At the end the script writes
   zkapi-ceremony-receipt-<your name>.json with two contribution hashes. The
   same hashes will appear in your commit, and anyone can check them in the
   final keys. If you would like to vouch for your contribution publicly,
   posting those hashes yourself is the way to do it.


HOW THE CEREMONY ENDS

After the last contribution, the keys are sealed with the hash of Ethereum
mainnet block ${ceremony.beacon.block_number}, a value nobody can know in advance.
Contributions close before that block is mined.

If anything fails, send the last few lines the script printed to whoever
invited you.
`;
}
