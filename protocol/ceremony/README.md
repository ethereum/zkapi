# Phase-2 ceremony tooling

Tooling for step 4 of the setup ceremony of `zkapi-v2-concession-v2`
([`../setup/v2-concession/README.md`](../setup/v2-concession/README.md), gate
G-SETUP). A contributor runs one script and answers three questions. The
coordinator runs a small server, and later turns each accepted contribution
into a git commit authored by its contributor.

| File | Who runs it | What it does |
| --- | --- | --- |
| `dist/contribute.mjs` | each contributor | asks for password, name and email; waits for its turn; contributes to both circuits; uploads |
| `server.mjs` | coordinator, in Docker | keeps the chain of zkeys, queues contributors, verifies every upload |
| `coordinator.mjs` | coordinator, locally | `init`, `status`, `sync` (one commit per person), `finalize` (beacon and transcript) |

Contributors may start at any time, in any order. Phase-2 contributions
cannot be computed in parallel (each one re-randomizes δ on top of the one
before), so the server gives the chain's tip to one script at a time and the
others wait in a queue. A turn takes about a minute, and a turn that is
abandoned expires after 10 minutes.

## What the password is and is not

The pre-shared password keeps strangers off the queue. It protects nothing
else: every file the server holds is public in the end, and no upload is
accepted because its sender knew the password. The server accepts an upload
only if it extends the current tip by exactly one contribution, under the
name of whoever holds the turn, and `snarkjs zkey verify` accepts it against
the circuits and the powers of tau. A refused upload never changes the chain.

## For contributors

You need Node.js 20 or later. Nothing else is installed.

```text
curl -fsSO https://<ceremony host>/contribute.mjs
shasum -a 256 contribute.mjs     # compare with the hash in your invitation
node contribute.mjs https://<ceremony host>
```

The script asks for the pre-shared password, your name and your email
address, and optionally for some typed characters as extra entropy. Then it:

1. downloads the two circuits and the powers of tau, and refuses them unless
   they are the frozen circuits (their SHA-256 is compiled into the script)
   and a public Hermez powers of tau (by its published Blake2b-512);
2. waits for its turn;
3. verifies the earlier contributions (`--skip-verify` skips this on a slow
   machine);
4. adds your randomness to both keys. It comes from your operating system's
   generator, mixed with what you typed. It exists only in the script's
   memory and is gone when the script exits;
5. uploads the result and writes `zkapi-ceremony-receipt-<name>.json` with
   your two contribution hashes.

Your name and email address become public: they are the author of your
contribution's commit in the repository. Your name is also recorded inside
the keys. Keep the receipt. Its hashes appear in your commit and can be
checked in the final keys by anyone, with `snarkjs zkey verify`. Publishing
them yourself (for example in a signed message) is the strongest statement
that the commit is yours: the commit's author field is written by the
coordinator and is not a signature.

`dist/contribute.mjs` is `contribute.mjs` bundled with snarkjs 0.7.5 by
`npm run build`. CI rebuilds it and fails if the committed file differs.

## For the coordinator

Run everything from `protocol/ceremony` after `npm ci`.

1. **Inputs.** Export the R1CS at the frozen revision and fetch the powers
   of tau (setup README, steps 1 and 3):

   ```text
   (cd ../rust && cargo run --release -p zkapi-proof --example export_r1cs -- ../ceremony/work/r1cs)
   ```

2. **Initialize** the server's state directory. Choose the beacon now: a
   future Ethereum mainnet block, far enough ahead that the ceremony closes
   before it is mined.

   ```text
   node coordinator.mjs init --dir state --r1cs-dir work/r1cs \
     --ptau work/powersOfTau28_hez_final_16.ptau --ptau-sha256 <pinned hex> \
     --beacon-block <height>
   ```

   For `mpc-1` (the default) this refuses any circuit but the frozen one and
   any powers of tau that is not a public Hermez transcript. It runs
   `snarkjs groth16 setup`, which is deterministic, so anyone can recompute
   the initial zkeys.

3. **Serve.** Copy `state/` into the server's volume, put
   `CEREMONY_PASSWORD_SHA256=<hex>` in `ceremony.env`
   (`printf %s 'the password' | shasum -a 256`), and start it behind the
   host's TLS proxy:

   ```text
   docker compose up -d --build
   ```

4. **Open.** Run `sync` once before inviting anyone. Its first commit adds
   `../setup/v2-concession/ceremony.json`: the circuit and powers-of-tau
   hashes, the initial zkey hashes and the beacon's block height. Push it, so
   the beacon is public before the first contribution.

   ```text
   export CEREMONY_PASSWORD='the password'
   node coordinator.mjs sync --url https://<host> --r1cs-dir work/r1cs --ptau work/<ptau>
   ```

5. **Invite.** Send each contributor the server's address and the
   password. The page at `/` gives the instructions, the three commands and
   the SHA-256 of the script the server serves (it needs no password). The
   setup README requires at least three contributions, at least two of them
   by people the operator did not select. Whom you invite decides that; the
   tooling cannot.

6. **Record.** Run `sync` again whenever you like. For each new contribution
   it downloads the zkeys, checks them against your own R1CS export and
   powers of tau (`snarkjs zkey verify`), writes
   `../setup/v2-concession/contributions/NNNN-<name>.json` and commits it
   with the contributor as author and the time of the contribution as author
   date. It never pushes. `node coordinator.mjs status --url ...` shows the
   chain without changing anything.

7. **Close and finalize.** When the beacon block is near, close the queue,
   wait for the block, and apply its hash:

   ```text
   docker compose exec ceremony touch /data/closed
   node coordinator.mjs finalize --url https://<host> --r1cs-dir work/r1cs --ptau work/<ptau> \
     --beacon <hash of the block at the committed height>
   ```

   This syncs once more, refuses an `mpc-1` chain of fewer than three
   contributions, applies `snarkjs zkey beacon` (2^10 iterations), verifies
   the final zkeys, commits `contributions/beacon.json`, and writes
   `work/zkapi-ceremony-mpc-1-transcript.tar`: every zkey, attestation and
   input except the powers of tau, in a deterministic archive. It prints the
   archive's SHA-256 (`transcript_sha256`) and the `import_zkey` command.

8. Publish the archive as a release asset and continue with steps 5 to 7 of
   the setup README (independent verification, import, proving gate, pins).

### Rehearsal

`init --setup-id rehearsal` accepts any circuit and a throwaway powers of
tau, and contributors run `node contribute.mjs <url> --rehearsal`. The script
refuses to treat a rehearsal as the real ceremony and the reverse. Rehearse
with `--setup-dir` pointing outside `../setup/v2-concession`, so no rehearsal
file is committed there.

### Server settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `CEREMONY_DIR` | `/data` | state directory made by `init` |
| `CEREMONY_PASSWORD_SHA256` | required | SHA-256 (hex) of the pre-shared password |
| `PORT`, `HOST` | `8787`, `0.0.0.0` | listen address |
| `CEREMONY_LEASE_SECONDS` | `600` | length of one contributor's turn |
| `CEREMONY_TRUST_PROXY` | unset | `1`: rate-limit wrong passwords by `X-Forwarded-For` |
| `CEREMONY_PUBLIC_URL` | the request's host | the address shown in the instructions page |
| `CEREMONY_DEADLINE` | unset | a sentence shown on the instructions page, for example "Please contribute by 27 December." |

Ten wrong passwords from one address block it for ten minutes. A file named
`closed` in the state directory closes the queue.

## Tests

```text
npm ci
npm test                                      # toy circuits, throwaway powers of tau
CEREMONY_SCRIPT=dist/contribute.mjs npm test  # the same, through the bundle
npm run check                                 # dist/contribute.mjs is the build of the source
```
