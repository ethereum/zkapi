# Your first private chat on Sepolia

One command takes you from nothing to a model replying, paid from a private
balance funded with Sepolia test ETH. It takes about five minutes, plus about
15 minutes at the end if you withdraw.

Everything happens in **one terminal**. Each step below says what you'll see
and what to do.

---

## Before you start

You need:

- **The client.** In this repository it is `bin/zkapi-clientd-concession-tor`
  in `zkapi-clientd/` (build it with [development builds](DEVELOPMENT.md) if
  `bin/` is empty). The examples call it `zkapi-clientd`.
- **The Sepolia access password.** Sepolia is shared with other testers. Ask
  the OA team for the password.
- **A wallet with about 0.015 Sepolia ETH** (for example MetaMask). About
  0.013 ETH goes into the deposit; the rest pays your wallet's own sending fee.
  Most wallets hide test networks until you turn them on. In MetaMask, open
  the menu at the top right, choose **Networks**, turn on **Show test
  networks**, then select **Sepolia**. Free Sepolia ETH comes from a Sepolia
  faucet.

Sepolia ETH has no real value. Never send mainnet ETH to a Sepolia address.

---

## Step 1: Start chat

```sh
zkapi-clientd --config-dir "$HOME/Library/Application Support/zkapi-sepolia" chat --network sepolia
```

`--config-dir` names the folder that holds this wallet. Use the same one every
time. Later you can leave out `--network sepolia`.

**You'll see** the three steps ahead, then step 1:

```
━━ Step 1 of 3   ● Unlock Sepolia  ·  ○ Fund your balance  ·  ○ Chat
Sepolia password (hidden):
```

Paste the password and press Enter. Nothing appears as you type, which is
normal. It is saved in the wallet folder, so you only enter it once.

---

## Step 2: Fund your private balance

```
━━ Step 2 of 3   ✓ Unlock Sepolia  ·  ● Fund your balance  ·  ○ Chat
Sepolia ETH is free test money; the dollar amount only sets how much to send.
Deposit size in USD, converted once to ETH (network fees are extra) [20]:
```

Press Enter for $20, which is about 0.013 Sepolia ETH and plenty for testing.

A payment card appears:

```
Phone: scan this code with your wallet app.
[QR code]
Computer: in your wallet, choose Send, then paste this address and amount:
Send at least: 0.013 ETH
Send to:
0x7D90Fb0e6D380281Ebb70D9513E80e3654EA4EEd
Network: Ethereum Sepolia (test network)
```

The address belongs to your new wallet. Send the amount to it:

- **Phone:** scan the code with your wallet app; it fills in everything.
- **Computer:** in your wallet, make sure the network is **Sepolia**, choose
  **Send**, paste the address and enter the amount.

**Don't press anything yet.** The client checks every five seconds. Once the
ETH arrives, usually within a minute, it asks:

```
Press Enter to continue with this deposit, or type cancel:
```

Press Enter. About 30 seconds later:

```
Deposit confirmed. Private inference balance activated.
Private balance: 0.0121 ETH.
```

If you sent more than needed, the extra stays at the deposit address and comes
back to you when you withdraw.

---

## Step 3: Chat

```
━━ Step 3 of 3   ✓ Unlock Sepolia  ·  ✓ Fund your balance  ·  ● Chat
Ready on Sepolia (test network). Type a message and press Enter.
gpt-4.1-mini ›
```

Type a message and press Enter. The first reply takes about 20 seconds while
the client pays privately; later ones are faster. Under each reply you'll see
the model, the time, and that the cost settles in about a minute.

| Type | To |
| --- | --- |
| `/model` | list every model |
| `/model claude` | find models by name; switches if only one matches |
| `/default <id>` | save a default model (saved when you quit) |
| `/new` | start a new conversation |
| `/balance` | show your private balance |
| `/api` | connect another app (base URL `http://127.0.0.1:8787/v1`, no key) |
| `/withdraw` | send everything back to your wallet |
| `/quit` or Ctrl+C | stop |

Next time, the same command opens straight to the prompt.

---

## Getting your ETH back

Type `/withdraw` in chat, or run `zkapi-clientd withdraw` with the same
`--config-dir`.

1. Paste your wallet address (it starts with `0x`).
2. Check the card (amount, address, what you receive, the fee range) and press
   Enter.
3. A checklist shows progress. Ethereum takes about 15 minutes to finalize.
   You can leave it running; Ctrl+C keeps your progress.
4. If ETH is left at your deposit address, a short receipt shows it. Press
   Enter to send that back too.

The ETH shows in your wallet's **balance** on Sepolia. Many wallets don't list
it under Activity, because the withdrawal arrives as an internal transaction.
To see every transfer, open your address on
[Sepolia Etherscan](https://sepolia.etherscan.io) and check both
**Transactions** and **Internal Transactions**.

To return only ETH left at the deposit address, run
`zkapi-clientd withdraw --public`.

---

## If something goes wrong

| You see | Meaning |
| --- | --- |
| The payment card keeps waiting after you sent ETH | Check that your wallet was on **Sepolia** and the address matches **Send to**. |
| `zkapi-walletd companion is not installed` | Development build only: keep `zkapi-walletd-sepolia-dev` next to the client, or pass `--zkapi-binary` and `--proof-setup-dir` to `chat`. |
| `Couldn't read Ethereum fees just now` | The public Sepolia server hiccupped; nothing was sent, and the client retries on its own. |
| `Model not found` | Type `/model` and copy an ID from the list, or search with `/model <word>`. |
| `Sepolia requires a shared password` | Run `chat` again and enter the password. |

## Where your wallet lives

Everything is in the `--config-dir` folder: settings, the Sepolia password,
the deposit address key (`funding/`) and the private-balance wallet (`zkapi/`).
Deleting a funded folder loses its ETH, so withdraw first.
