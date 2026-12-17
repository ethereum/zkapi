# Changelog

All notable changes are recorded here. The project follows
[Semantic Versioning](https://semver.org/) on major version 0, so any release
may change an interface; see [docs/versioning.md](docs/versioning.md) for what
each bump means. **Breaking** lists what an operator, a host or a user has to
act on.

## [Unreleased]

Folded into 0.2.0's notes at release.

### Fixed

- **A dropped tunnel or a rate-limited RPC no longer kills a healthy
  serve.** Through a ShadeNet or Tor relay, a fresh circuit sometimes fails
  (`the RPC ... is unavailable`, `payment RPC unavailable`), and both the
  deployment checks and the wallet's payment reads answered a single lost
  call with a fatal exit — turning one momentary blip into a crash loop.
  Both now retry a call that did not answer (transport failure or non-200)
  after 1s, 5s, 15s and 30s against the same RPC, matching the exit-RPC
  behavior; refused or malformed answers stay final, and a signed send is
  never retried in-process (its recovery replays the journaled bytes
  instead).

- **`config --shadenet-token` was rejected by the settings-only editor.**
  With saved-settings flags such as `--relay-url` (and no `--setup`), the
  `config` subcommand dispatched to its settings editor before the
  configure path, which did not define the flag: `zkapi-clientd config
  --relay-url shadenet://127.0.0.1:8118 --shadenet-token TOKEN` failed with
  "flag provided but not defined". The editor now accepts it with the same
  rules as the configure path (validated token; `none` clears it only when
  `--relay-url` leaves the shadenet transport).

### Added

- **ShadeNet transport.** `relay_url` `shadenet://IP:PORT` with the new
  `--shadenet-token TOKEN` routes destination HTTPS through a local ShadeNet
  CONNECT proxy (`github.com/dmarzzz/shade-tree-node`, `shadenet proxy`)
  instead of Tor: one shared Basic credential (`shadenet:<token>`) on every
  CONNECT request, numeric loopback address only, remote DNS, verified
  destination TLS, and fail-closed behavior with no direct fallback. The
  managed companion keeps its local CONNECT bridge for payment traffic;
  external companions, conversation isolation and cover traffic remain
  Tor-only. `config` and `config --status` print the token redacted. See
  [ShadeNet](zkapi-clientd/docs/CLI_ZKAPI.md#shadenet).

- **Fixed-price tickets.** An optional billing mode beside metered leases:
  `zkapi serverd --ticket-catalog FILE` sells OA-mirroring tiers at a fixed
  USD price, settled in gwei at the purchase's frozen quote when the ticket is
  bought; the purchase returns the key with its signed successor. The
  companion keeps paid tickets in a private inventory
  (`/oa/v1/ticket`), and `zkapi-clientd config --billing-mode ticket` runs
  requests concurrently, one ticket each. See [docs/tickets.md](docs/tickets.md).
- **Gasless withdrawals (ERC-4337, EntryPoint v0.7.0).** `fees: 'payout'` in
  the SDK (`client.withdraw`, `finalizeEscape`) and `--fees payout` in
  zkapi-clientd pay the network fee from the payout through an
  operator-funded paymaster; the payout address needs no ETH. New contracts
  `ZkApiWithdrawalPaymaster`, `ZkApiWithdrawalAccountFactory` and
  `ZkApiWithdrawalAccount`, deployed with the vault by `Deploy.s.sol`; new
  deploy variables `GASLESS` and `PAYMASTER_*`; a new profile object
  `gasless` (with the operator's `bundler_url`); `scripts/paymaster-status.mjs`
  for the operator. The wallet-pays path is unchanged and remains the
  default. The local acceptance runs the gasless scenarios through a mini
  bundler ([v2 acceptance](docs/v2-acceptance.md), rows 24 to 31).
- **Single-party vaults on any chain.** `Deploy.s.sol` no longer refuses a
  `dev` or `rehearsal` setup on Mainnet: off local chains, Mainnet included,
  it needs `ALLOW_DEV_SETUP=1` as before. The operator images
  (`docker/Dockerfile`, `Dockerfile.gateway`, through `compose.yml`) and
  zkapi-clientd's `build-native.sh` take `ALLOW_DEV_SETUP=1` to build with
  `zkapi-proof/dev-setup` and ship the development setup, and the SDK build no
  longer refuses a mainnet profile on `dev` (`development_setup_on_mainnet` is
  gone). Default builds still accept only the pinned `mpc-1` keys, and
  `release_policy_check` still fails if a production build gets `dev-setup`
  without asking. A single-party vault trusts its setup's generator, who can
  forge every proof ([Single-party setup](docs/deployment.md#single-party-setup)).

### Changed

- **Leaf-bound exits (circuit `zkapi-v2-concession-v2`, vault revision 4).**
  An exit proves no Merkle path: the withdrawal statement publishes the
  note's leaf (input 3, was `activeRoot`) and its packed fields
  `noteId·2^192 + depositAmount·2^64 + expiryTs` (input 8, was `noteId`), and
  the vault compares the leaf with the one word it stores per note
  (`leaf | status << 254`). The leaf is one Poseidon permutation with the
  capacity domain `zkapi.v2c.leaf`; the withdrawal circuit drops from 28,772
  to 20,545 constraints (request 23,990 → 23,507), its proving key from 5.58
  to 4.26 MB. The vault keeps only the request tree's frontier
  (`currentRoot()` is now computed; `noteLeaves` and `frontier` expose the
  state for rebuilds), retires a closed leaf over the sub-path below its
  level, and replaces the per-note active expiry with pause epochs and
  `graceUntil`. Measured in separate cold transactions against the previous
  revision (`test/GasBaseline.t.sol`): a deposit 573,516 → 68,327 gas
  (average of the first 64: 579,889 → 87,633), retiring the same closed note
  939,846 → 71,960; an escape, a close and a defeat stay within ±5,000 for
  the fixture's notes 0 and 1 (whose old statements skipped a scalar
  multiplication that `noteFields` always takes) and are cheaper for any
  other note; `claimExpired` 50,503 → 62,361 (it recomputes the leaf). The
  server admits request proofs at any root it read from the vault within
  `request_root_grace_seconds` (default 60) and treats the indexer as a health
  signal only; clearance reads `noteRecord` fresh. A new `minDeposit` (default
  0.001 ETH) makes every leaf lock capital, and `recordRoot()` is an optional
  audit trail nothing depends on. See
  [Amendment A3](docs/design/concession-exit.md#amendment-a3-leaf-bound-exits),
  including its statement that a broken verifier or setup can now drain the
  vault in one transaction.
- **Network fees cut across the board (vault revision 3, circuit setup
  regenerated).** Measured with CI's pinned Forge against the previous
  revision: `deposit` ~6,000,000 gas → ~1,000,000; `mutualClose` 427,837 →
  387,321; `initiateEscapeWithdrawal` 574,544 → 495,463;
  `challengeEscapeWithdrawal` 374,881 → 359,450; `raiseEscapeConcession`
  335,128 → 319,815; `finalizeEscapeWithdrawal` 91,898 → 82,580;
  `claimExpired` 77,509 → 72,703; a Groth16 verification about 282,000
  instead of 316,000 (the next item lowers every exit's figure further). What
  changed:
  - The note tree's node hash is one Poseidon permutation of
    `(domain "zkapi.v2.node", left, right)` with the domain in the capacity
    lane (`zkapi_core::v2::compress_fields`, `Bn254Poseidon.compress`),
    instead of the sponge's two. Every root changes, the circuits lose about
    7,700 constraints each (request 23,990, withdrawal 28,772 rows; both fit
    a 2^15 QAP domain, so a 2^15 powers of tau now suffices) and proving is
    correspondingly faster; the development setup, every fixture and vector,
    the clientd Poseidon vectors and the sealed exit-kit fixture are
    regenerated.
  - `Bn254Poseidon.sol` is generated in the optimized form of the Poseidon
    reference implementation (equivalent round constants, sparse partial
    rounds), 2.6 times cheaper per permutation; `zkapi-proof`'s
    `refresh_setup_sources` example rewrites a setup's Solidity sources and
    its Poseidon manifest from its keys.
  - The vault keeps the tree's frontier (`MerkleUpdateLib.insert`) and
    appends a deposit's leaf itself: 32 compressions, no Merkle proof, and
    deposits no longer race each other (`StaleRoot` is a `retireClosedLeaf`
    revert only). `retireClosedLeaf` refreshes the one frontier entry a
    retirement can reach.
  - `Groth16ProofAdapter` skips the scalar multiplication for public inputs
    of 0, 1 and 2 (the protocol version, an exit's kind, a close's zero
    `nextNullifier` and `conceded`).
  - A pending escape is 5 storage slots instead of 7 (`Types.Escape`); the
    `pendingWithdrawals` and `pendingConcessions` getters keep their shapes.
  - The vault and the paymaster use a transient reentrancy guard
    (`ReentrancyGuardTransient`, EIP-1153), same error selector.
- **One cheaper Groth16 verification per exit, sponsored ones included.**
  Measured with CI's pinned Forge against the item above: `mutualClose`
  387,321 → 327,385; `initiateEscapeWithdrawal` 495,463 → 435,209;
  `challengeEscapeWithdrawal` 359,450 → 313,190; `raiseEscapeConcession`
  319,815 → 273,555; a withdrawal verification 281,851 → 221,461 gas. A
  sponsored close with the real adapter costs the float 905,292 → 530,598 gas
  (`actualGasUsed`), an escape initiation 1,080,542 → 712,858 (643,294 with
  the next item). What changed:
  - `Groth16ProofAdapter` (still generated by `zkapi-proof`) verifies in one
    assembly block, with the pairing input built in place.
  - The adapter is deployed for one vault: its constructor takes the vault's
    address (predicted before it exists) and signing keys and folds the
    inputs every proof of that vault shares (protocol version, chain ID,
    vault, keys) into its first IC point, so those proofs skip their scalar
    multiplications; any other statement is verified over every input.
  - `verifyWithdrawalOnce` records a verified exit for the transaction
    (EIP-1153, at a slot ERC-7562 associates with its destination), and
    `assertValidWithdrawal` of the same bytes then returns after a lookup.
    The paymaster's validation verifies through it, so the vault's
    verification of a sponsored exit in the execution phase costs about
    2,800 gas.
  - What S forwards to the paymaster during an operation (`received`,
    `receivedGas`) is transient: no storage write per sponsored operation.
  - The paymaster's figures follow the measurements, with the next item:
    `callFloor` 210,000 / 160,000 / 200,000 / 30,000 (close, escape,
    finalize, forward; the hard caps stay, and still cover a full
    verification), `pmVerificationFloor` 350,000 (measured on the dearest
    inputs: an escape from an `S` with a settled sponsored-escape record,
    with the scalar multiplication a `noteId` of 3 or more adds),
    `accountCallOverheadGas` 11,500 and `accountCallOverheadEscapeGas` 4,800;
    `finalizeReserveGas` 890,000 and the profile defaults follow (a
    `paymasterVerificationGasLimit` of 380,000).
- **Fewer storage writes per escape.** An escape initiation writes four fresh
  storage slots instead of seven, and a defeat none instead of one.
  Measured with CI's pinned Forge against the item above:
  `initiateEscapeWithdrawal` 435,209 → 364,202; `challengeEscapeWithdrawal`
  313,190 → 284,281; `raiseEscapeConcession` 273,555 → 271,591;
  `finalizeEscapeWithdrawal` 82,580 → 80,291; `mutualClose` 327,385 →
  327,247. A sponsored escape initiation costs the float 712,858 → 643,294 gas
  (`actualGasUsed`). On a chain that prices a fresh slot at about 110,000 gas
  (Sepolia), each slot saved is worth that much again. What changed:
  - `usedNullifiers` and `challengedNullifiers` (same selectors and values)
    read one word per nullifier: bit 0 used, bit 1 challenged.
  - A pending escape keeps its successor nullifier and destination in the
    words of the two nullifiers it consumes, and only its nullifier,
    deadline and amounts in its record by note. Every check, its order and
    every revert are unchanged.
- **Deposits about 40% cheaper, retirements 45% cheaper: a formally verified
  Poseidon contract replaces the Poseidon library.** Measured with CI's
  pinned Forge (`GasBaseline.t.sol`, the frame of a cold call): `deposit` at
  index 0 981,126 → 583,858 (transaction 1,002,866 → 605,598), at index 2
  949,049 → 551,776, the average of the first 64 deposits 977,172 → 579,889
  (transaction); `retireClosedLeaf` 1,643,683 → 902,318; one permutation
  23,432 → 12,728 gas. The exits do not hash; `challengeEscapeWithdrawal`,
  `raiseEscapeConcession` and `finalizeEscapeWithdrawal` cost 22 gas more
  (the vault's dispatcher gained the `poseidon()` getter). Every result, root
  and revert is unchanged. What changed:
  - The vault's Poseidon is a separate contract,
    `src/poseidon/Bn254PoseidonRuntime.sol`, generated by `zkapi-proof`
    (`poseidon_runtime.rs`; `refresh_setup_sources` writes it with the
    setup) and compiled with solc's legacy pipeline: one inline-assembly
    block, the permutation fully unrolled in the scaled sparse form (lane 0
    divided by a per-round factor, seven `MULMOD`s per partial round) with
    lazy reduction (`ADD` wherever the sum provably stays below 2^256). It
    keeps the library's four functions, selectors and ABI checks, with the
    same results for every input.
  - The vault takes its address as its last constructor argument (the
    immutable `poseidon()`), refuses an address that does not answer
    `compress(DOMAIN_NODE, 0, 0)` with the tree's first zero hash
    (`InvalidDeploymentBinding`), and calls it with `STATICCALL`
    (`IBn254Poseidon`): it links no library, and the hasher cannot touch
    the vault's state. A failed call reverts the vault's.
  - `protocol/formal` (Lean 4 and Mathlib) proves that the body of the
    runtime's `permute`, parsed from the contract's source, computes zkAPI's
    Poseidon for all inputs: no `ADD` overflows and the outputs are the
    canonical reference permutation of the inputs reduced mod p. Its
    generator pins the rest of the file (the dispatcher and ABI checks); a
    new CI job runs the generator check, the source audit and `lake build`.
  - The setup carries `poseidon-runtime.json` (compiler settings, source
    SHA-256, runtime codehash, selectors, scaled constants, lane bounds).
    `Deploy.s.sol` requires the compiled and the deployed runtime to hash to
    its `runtime_codehash` before it writes the manifest.
  - The former library is kept, renamed, as the tests' reference
    implementation (`test/reference/Bn254PoseidonReference.sol`): the
    runtime is tested against it call for call, any calldata included.
  - Cheaper deposits make griefing sponsored escapes cheaper: a defeated
    sponsored escape costs the float about 0.93M gas (initiation plus
    challenge) against the attacker's deposit of about 0.58M, roughly 1.6:1
    against the operator where it was about 1:1. Escapes stay unsponsored in
    every published profile; review `minEscapeNetWei` and the deposit floor
    before enabling `PAYMASTER_ESCAPES` (see
    [Operating gasless withdrawals](docs/deployment.md#operating-gasless-withdrawals)).
  - The cost of verifiable source: a permutation of solc's legacy output
    costs about 1,260 gas more than the hand-scheduled bytecode prototype
    (12,728 against 11,468; about 46k per deposit and 89k per retirement),
    the price of a contract whose source `protocol/formal` checks.
- **The gasless paymaster refuses a gas schedule it was not measured
  under.** Every gas constant of `ZkApiWithdrawalPaymaster` holds under
  EIP-2929 storage pricing only. Under EIP-8037, which Sepolia runs, a fresh
  slot costs about 110,000 gas and a new account 183,600, and sponsored
  escapes, credit-path postOps and first uses would fail at the float's
  expense. The constructor measures one fresh `SSTORE` and reverts
  `UnsupportedGasSchedule` above `FRESH_SLOT_GAS_BOUND` (25,000).
  `Deploy.s.sol` runs the same probe through the RPC and refuses `GASLESS=1`
  before broadcasting anything. `checkGasSchedule()` lets anyone pause a
  deployed paymaster's sponsorship for good once a fork reprices state
  creation (`scheduleRepriced`, `ScheduleRepriced`; `setPolicy` then reverts
  `SponsorshipRetired` unless paused). See
  [Gas schedule](docs/deployment.md#gas-schedule).

### Fixed

- **Two sponsored escapes from one transit account in one bundle** were both
  sponsored, and the second overwrote the first escape's FORWARD evidence
  (`escapeNotePlusOne` is written in postOp, after the whole bundle is
  validated; ERC-7562 lets a bundler include several operations of one
  sender). The paymaster now takes a transient per-transit-account escape lock
  in validation and refuses the second with `SponsorshipInFlight`.
  `docs/deployment.md` no longer claims a compliant bundler never bundles two
  operations of one sender, and states that verify-once's record on a
  first-use operation relies on STO-022, which makes the factory's stake
  load-bearing.
- **A deposit activated on one RPC's word.** zkapi-clientd activated a
  deposit from the payment RPC's receipt and `noteRecord` whenever the
  indexer had no view of the receipt block. It now needs a second source: the
  indexer's view once it has applied that block, or else the owner's exit
  RPC serving the receipt's block hash as canonical (EIP-1898
  `requireCanonical`) and the same `Active` leaf at it (the binding records
  `exit_rpc_confirmed`). Without either the deposit stays pending and is
  checked again on every poll; another leaf on the exit RPC is a
  verification conflict.
- **The companion confirmed a deposit it could not see.** `/deposit/confirm`
  installed the note when `noteRecord` was empty (an RPC lagging the
  deposit) or unreadable. Both now answer `deposit_pending` (HTTP 503,
  retry) and install nothing, and a deployment without an RPC is refused.

### Fixed

- **The browser SDK's wallet status no longer exposes the note's anchor and
  commitment.** `walletStatus()` passed the WebAssembly status through
  unchanged, so `current_anchor`, `current_commitment_x/y` and
  `bound_at_state` reached `client.snapshot().wallet`, every `subscribe()`
  listener and the window-wide `zkapi-state-changed` event. The server issued
  that anchor, so a host that logged or reported its state could link the
  account to the note's private request chain. The status now carries an
  explicit allowlist: `has_note`, `pending_request` and the note's `note_id`,
  `deposit_amount`, `current_balance`, `expiry_ts` and `is_genesis`.

### Breaking
- **`deposit(bytes32 commitment, uint128 amount)`** (selector `0x56d2e1ea`)
  replaces `deposit(bytes32,uint128,uint256[32])`: the siblings argument is
  gone. The SDK (`encodeDeposit`) and zkapi-clientd send the new calldata
  (revision 4's exits, below, need no path at all); clientd ties a prepared
  deposit slot to its signed transaction by nonce (`signed_nonce`) rather
  than by the calldata's sibling words.
- **The note tree's roots change** (see Changed): proofs, paths and roots
  from any earlier deployment or fixture do not carry over, and the browser
  bundle (`sdk/wasm`) must be rebuilt with `scripts/build-browser-client.sh
  --setup dev` for the new node hash before it computes correct roots.
- **`rootRetiredAt(uint256)` is removed** from the vault (informational, never
  read on chain; `NoteDeposited` and `ClosedLeafRetired` carry every root
  change).
- **`snapshot().wallet.note` drops `current_anchor`,
  `current_commitment_x/y` and `bound_at_state`** (see Fixed). A host that
  read them gets `undefined`; the exit view keeps its bound under
  `snapshot().config.exit`.
- **The adapter takes constructor arguments**
  `(vault, stateSigningKeyX, stateSigningKeyY, clearanceSigningKeyX,
  clearanceSigningKeyY)` and has immutables (`folded*` getters).
  `Deploy.s.sol` predicts the vault's address and checks the fold before it
  writes the manifest; `expected-codehashes.mjs` derives the adapter's
  codehash from the manifest's `vault` and `chainId` (`--vault`,
  `--chain-id`). `IZkApiProofAdapter` gains `verifyWithdrawalOnce` and
  `supportsInterface` (ERC-165), and the paymaster refuses a vault whose
  adapter lacks them (`BadVault`).
- **`pendingWithdrawals` word 1 (`activeRoot`) is always zero.** The vault
  never read the escape proof's root and no longer stores it (revision 4's
  escape statement carries no root at all). The getter keeps its 6 words and
  selector. The SDK's `readBrowserWithdrawalStatus` no longer returns
  `active_root`.
- **Gasless withdrawals are not deployed on Sepolia** for now: it prices state
  creation under EIP-8037, and the paymaster refuses that schedule (see
  Changed). Deploy Sepolia vaults with `GASLESS=0`, and run the gasless drills
  on Anvil or a testnet without state-gas pricing.
- **The transit-account factory refuses a payee up to `0xffff`**, the
  precompiles' range, with `InvalidPayee` (a push to a precompile was charged
  as an EOA's, and a credit to one could never be claimed); zkapi-clientd
  refuses such a payout address before reserving anything.
- **The vault takes a 12th constructor argument, `address poseidon_`**, the
  deployed `Bn254PoseidonRuntime` (`Deploy.s.sol` deploys it, or reuses
  `POSEIDON_ADDRESS` when that holds the pinned runtime), and no longer
  links `Bn254Poseidon`, which is gone from `src/` and from the setup
  directories (`Bn254PoseidonRuntime.sol` and `poseidon-runtime.json`
  replace it). The vault's codehash now includes the runtime's address as
  an immutable: `expected-codehashes.mjs` fills it from the manifest's
  `poseidonLibrary`. The manifest and profile fields keep their names
  (`poseidonLibrary`, `poseidonLibraryReused`, `poseidonRuntimeCodehash`,
  `poseidon_library_address`, `poseidon_runtime_codehash`) and now name the
  runtime contract, so profile consumers are unchanged; an existing
  deployment keeps its library.
- **Storage reads.** The paymaster's `received(S)` and `receivedGas(S)` read
  transient storage, so they are 0 outside an operation, and the vault's
  storage layout changed (the merged nullifier words). No client reads either
  through `eth_getStorageAt`.

- **Vault revision 4 and circuit `zkapi-v2-concession-v2` replace revision 3
  and `zkapi-v2-concession-v1`.** Keys, statements, fixtures and profiles of
  the previous circuit are refused (key headers, `CIRCUIT_ID_HASH`, adapter
  selectors `assertValidWithdrawal` `0xa730baaa` and `verifyWithdrawalOnce`
  `0x04f7ff68`, interface ID `0x90c99ce1`); a revision-3 deposit exits from
  its own vault. Withdrawal statements (`WithdrawalPublicInputsV2C` JSON)
  carry `note_leaf`, `deposit_amount` and `expiry_ts` instead of
  `active_root`, and exits take no Merkle path (`deposit_path` /
  `merkle_path` are read and ignored where old data has them).
- **Vault interface.** `mutualClose` is `0xbce12a6c`, `initiateEscapeWithdrawal`
  `0x8cd67c60`, `claimExpired(uint32,bytes32,uint128,uint64)` `0xad610550` and
  `effectiveExpiry(uint32,bytes32,uint128,uint64)` `0x5a747a98` (both take the
  note's commitment, amount and expiry, and `effectiveExpiry` returns 0 for a
  retired or mismatched note). `notes()`, `knownRoots`, `isKnownRoot`,
  `ROOT_HISTORY_WINDOW` and `UnknownRoot` are gone; use `noteRecord(uint32)`
  (`0xd154f5bf`, leaf and status), `noteLeaves`, `pausedBefore`, `graceUntil`,
  `pauseEpochCount`, `minDeposit` and `LEAF_BOUND_EXIT_VERSION()` (`1`). The
  constructor takes a 13th argument, `uint128 minDeposit_` (`MIN_DEPOSIT` in
  `Deploy.s.sol`, default 1,000,000 gwei); `deposit` reverts `DepositTooSmall`
  below it and `TreeFull` at note ID 2^32 − 1. `retireClosedLeaf` reads only
  the siblings below the leaf's level (callers zero-fill the rest).
- **Events carry no root.** `NoteDeposited` has 2 data words (amount,
  expiry); `EscapeWithdrawalInitiated`, `EscapeWithdrawalChallenged`,
  `ExpiredClaimed` and `ClosedLeafRetired` lose their root word (new topics
  in `vault_calldata_golden.json`); `RootRecorded` is new.
- **Manifests and profiles.** The deployment manifest drops
  `rootHistoryWindow` and adds `minDeposit`, `leafBoundExitVersion` and
  `vaultRevision: 4`; profiles carry `vault_revision: 4`, `leaf_bound_exit: 1`,
  `min_deposit_units` and `fresh_slot_gas` (`deployment-profile.mjs
  --fresh-slot-gas` on chains other than mainnet, Sepolia and local).
- **Server configuration.** `--clearance-root-window-seconds` /
  `ZKAPI_CLEARANCE_ROOT_WINDOW_SECONDS` are removed and fail startup with a
  migration message; `--request-root-grace-seconds` /
  `ZKAPI_REQUEST_ROOT_GRACE_SECONDS` (default 60, 0 to 600) is new. Clearance
  answers 409 `note_leaf_mismatch` or `note_not_active` from a fresh
  `noteRecord` read.
- **Indexer.** Checkpoints are format v4 (v3 is refused: rebuild);
  `/v1/tree/roots/{root}` and `/v1/tree/notes/{id}/zero-path` are gone;
  `/v1/tree/root` adds `block_hash`, health reports `state_note_count`
  instead of `known_root_count`, and `--bootstrap-from-state` rebuilds the
  tree from `noteLeaves` pages pinned to one block hash. serverd serves
  `GET /metrics` and reports a `degraded` `/health` (still HTTP 200) when the
  indexer's root disagrees with the vault's.
- **SDK.** The package export `./withdrawal-root` is replaced by
  `./tree-rebuild`; `prepareWithdrawal` no longer takes `expectedActiveRoot`
  or `refusedRoot`, and deposits below `min_deposit_units` are refused with
  `deposit_too_small`. The companion drops `GET /oa/v1/deposit/path` and the
  deposit-prepare reply's `active_root` and `zero_path`.
- **Gasless paymaster.** `PM_VERIFICATION_FLOOR` is 340,000 (was 350,000);
  `NoteLeafMismatch` and `InvalidNoteFields` replace `UnknownRoot`.
- **Challenge signer.** `ZKAPI_CHALLENGE_MAX_RETIREMENTS_PER_DAY` defaults to
  4 (was 2).
- None: the change is additive. Profiles without `gasless` (or with
  `gasless: null`) keep working with the wallet-pays path.

## [0.2.0] - not yet released

The concession-exit line: circuit `zkapi-v2-concession-v1`, vault revision 3,
capability `exit_concession: 1`. The release needs a new vault, adapter and
trusted setup, and none is deployed yet; the gates are in
[the migration runbook](docs/migration-concession-vault.md).

### Breaking

- **New vault, circuit and keys.** An owner's exit no longer needs the
  operator: an escape names the state it leaves and its successor, concedes an
  amount `c` of at most the state's request budget, and pays `B - c`. Only a
  request proof at the successor defeats it. Notes cannot move between
  vaults; each owner withdraws from the legacy vault and deposits into the new
  one. Design: [concession-exit](docs/design/concession-exit.md).
- **Wire formats.** `WithdrawalPublicInputsV2C` has 16 fields
  (`next_nullifier`, `conceded`, `valid_until`, withdrawal `kind`), challenge
  calldata is `0xda0ce43d` (defeat) and `0xdd0064ba` (raise), and a request
  carries the anchor chain. Request JSON keeps its schema and its keys change.
- **Services refuse the legacy vault.** serverd, indexerd and the challenger
  read the deployment manifest and refuse another circuit, setup or vault
  (`deployment_binding`). Use a new database, indexer checkpoint, challenge
  checkpoint, signer key, sender, hostname and image tag for the new stack.
- **Clearance needs an ownership proof**; serverd refuses
  `ZKAPI_ALLOW_LEGACY_CLEARANCE` on this deployment.
- **Browser SDK.** Served at `/zkapi/v2c/` next to the legacy build; refuses a
  profile of another circuit (`incompatible_proof_circuit`) or setup
  (`setup_mismatch`). Profiles are `not_deployed` placeholders until a vault
  exists.
- **zkapi-clientd** reports `bridge_version` 5. It warns about an open legacy
  wallet and names the legacy release, `0.1.7`; it never opens that wallet.
- **Version numbers.** Every shipped component now carries one version,
  `0.2.0` (the crates were `0.1.0`, the SDK and signer sidecar `0.2.0`,
  OpenAPI `2.2.0-concession`). The browser WebAssembly embeds crate versions,
  so its bytes and manifest hashes changed.

### Added

- Escape payout credits (`escapePayoutCredits`, `claimEscapePayout`),
  `raiseEscapeConcession`, an append-only tree with `retireClosedLeaf`, exits
  against any root the vault ever held (Amendment A1), a bounded pause
  (`maxPauseDuration`, a one-day cooldown), and codehash and verifying-key
  pins checked by every service and client.
- An exit kit (`zkapi-exit-kit-v1`) for the browser SDK, `--exit-rpc-url` for
  clientd, the escape routes of the companion, and `CircomReduction` proving
  with a multi-party phase-2 ceremony readiness check (`dev`, `mpc-1`).
- `VERSION`, `scripts/version.mjs` and [docs/versioning.md](docs/versioning.md).

### Fixed

The nine findings of the security review. The first two are contract defects:
the new vault fixes them, the legacy vault keeps them until it drains, and the
`0.1.x` services only mitigate them.

- A challenge to an escape burned the withdrawal nullifier.
- A pause blocked exits.
- Challenge and finalization transactions had no gas-price cap.
- The indexer could diverge from the chain.
- The signer and server accepted default signing seeds.
- Clearance did not need proof of ownership.
- Clients relied on an unpinned third-party RPC.
- A lease could be left that nothing settled.
- The wallet discarded its write-ahead journal.

## [0.1.7] - not yet released

The legacy line (`release/v2-note-bound`, circuit `zkapi-v2-note-bound-v1`),
cut from the `0.1.x` code of the deployed vaults. Maintenance only.

### Fixed

- The nine findings above, in serverd, indexerd, the challenger, the signer
  sidecar, the browser SDK and `zkapi-clientd` (commit `ac9be63`).

### Changed

- `zkapi-clientd` `0.1.7` closes deposits (`deposits_closed`), adds
  `withdraw --escape` from a fresh, settled state with its finalization and
  payout check, and ships the runbook `zkapi-clientd/docs/LEGACY_ESCAPE.md`.
- The SDK re-cut that closes deposits is the next `0.1.x` patch, a
  configuration-only change that keeps the WebAssembly bytes.

## [0.1.6] and earlier

`zkapi-clientd` `0.1.0` to `0.1.6` (tags `clientd-v0.1.0` to `clientd-v0.1.6`).
