# Your first private chat on Sepolia

One path from nothing to a model replying, paid from a private balance funded
with Sepolia test ETH. It takes about ten minutes and uses **two terminal
windows**:

- **Terminal A** sets up the wallet, then runs the local API. Once the API is
  running, leave Terminal A open.
- **Terminal B** is where you chat.

Each step says which terminal to use, what to run, what you should see, and
what to do next.

---

## Before you start

You need:

- **The client.** This build is `bin/zkapi-clientd-concession-tor` in
  `zkapi-clientd/` (build it with [development builds](DEVELOPMENT.md) if
  `bin/` is empty).
- **The Sepolia access password.** Sepolia is shared with other testers and
  needs a password. Ask the OA team for it.
- **MetaMask with about 0.015 Sepolia ETH.** About 0.013 ETH goes into the
  deposit, and the rest pays MetaMask's own sending fee. To see Sepolia in
  MetaMask, turn on *Show test networks* in its settings, then select
  **Sepolia** in the network menu. You can get free Sepolia ETH from a Sepolia
  faucet.

Sepolia ETH has no real value. Never send mainnet ETH to a Sepolia address.

---

## Step 1: Open Terminal A and make a shortcut

**Terminal A**

```sh
cd ~/oa_family/zkapi-sepolia-chat/zkapi-clientd
zk() { ./bin/zkapi-clientd-concession-tor --config-dir "$HOME/Library/Application Support/zkapi-clientd-sepolia-chat" "$@"; }
```

`zk` now stands for the full client command and always uses the same wallet
folder. Every step below uses `zk`. If you open a new terminal, run these two
lines there too.

**You should see:** nothing. The command prompt just comes back.

---

## Step 2: Start setup for Sepolia

**Terminal A**

```sh
zk config --setup --network sepolia
```

**You should see:**

1. `Sepolia password (hidden)`. Paste the password and press Enter. Nothing
   appears as you type, which is normal. The password is saved in your wallet
   folder, so you won't be asked again.
2. `Deposit amount in USD (network fees are extra) [20]`. Read Step 3 before
   answering.

---

## Step 3: Choose the deposit amount

**Terminal A.** At `Deposit amount in USD [20]`, **press Enter to accept $20.**

**What "USD" means here:** the client sizes every deposit in dollars, even on
Sepolia. It converts the dollar figure into ETH once, at the current ETH price,
and from then on the amount is fixed in ETH. On Sepolia, the dollar figure only
decides how much **test** ETH to send. You don't pay real money. $20 came to
about **0.0121 ETH** in testing, which covers many short test messages.

**You should see:** `Preparing your deposit quote from the current ETH price
and network fees…` for a few seconds, followed by a QR code and a payment
block.

---

## Step 4: Send the test ETH from MetaMask

**Terminal A** shows the payment details. **MetaMask** is where you act.

The payment block looks like this (your numbers will differ):

```text
Network: Ethereum Sepolia (test network)
Send at least: 0.013 ETH
To: 0xa10e5fAd29977f2bAafD8Ff248114CF850Dd6052
Payment URI: ethereum:0xa10e…6052@11155111?value=12100821460584560
```

The address after `To:` is a receiving account that belongs to your wallet. You
send test ETH to it, and the client then moves that ETH into the private
balance.

1. In MetaMask, make sure the network is **Sepolia**.
2. Send the ETH:
   - **MetaMask on your phone:** scan the QR code. It fills in the network,
     address and amount for you.
   - **MetaMask in your browser:** choose **Send**, paste the address after
     `To:` and enter the **Send at least** amount (`0.013` above).
3. Confirm the transaction in MetaMask.

**Don't press Enter yet.** The client checks the address every five seconds. Any
ETH you send beyond what the deposit needs stays on the receiving address. To
get it back later, run `zk withdraw --public`.

**You should see**, after the transaction confirms (usually under a minute):

```text
Ready to deposit 0.012100363000000000 ETH. Current maximum network fee: 0.000000458460584560 ETH.
Press Enter to continue with this deposit, or type cancel:
```

---

## Step 5: Approve the deposit

**Terminal A.** **Now press Enter.**

This is the only moment to press Enter. It approves moving the ETH from the
receiving address into your private balance. The client pays the network fee
from that same address, and the fee is at most the *maximum network fee* shown.

**You should see**, over about 30 seconds:

```text
Deposit mined; waiting for the vault state to confirm it before activation.
Deposit confirmed. Private inference balance activated.
Private balance: 0.012100363 ETH.

Configuration ready.
```

Then the command prompt comes back. **Setup is finished.** Nothing is running
yet. Go to Step 6.

---

## Step 6: Start the local API (and leave it running)

**Terminal A**

```sh
zk serve
```

**You should see** a few startup lines, then:

```text
Ready for inference.
OpenAI base URL: http://127.0.0.1:8787/v1
API key: not required (localhost only).
Leave this terminal running. Ctrl+C stops the daemon; run zkapi-clientd serve to resume.
```

The client is now a small server on your Mac. You don't type messages into
Terminal A. **Leave it open.** Each request you send adds a log line here.

---

## Step 7: Open Terminal B and send a test message

**Terminal B.** Open a new tab with ⌘T, then run:

```sh
curl -s http://127.0.0.1:8787/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model": "openai/gpt-4.1-mini",
       "messages": [{"role": "user", "content": "Reply with the single word pong."}]}'
```

**You should see** a block of JSON that contains `"content":"pong"`.

**What just happened:** `curl` sent a chat request in OpenAI's format to the
client from Step 6 at `127.0.0.1:8787`. The client paid for the request from
your private balance with a zero-knowledge proof, without revealing which
deposit is yours. It then passed the message to the model and returned the
reply. Seeing `pong` confirms three things:

1. the local API is running,
2. your private balance can pay for a request, and
3. the model answered.

The cost settles shortly after the reply arrives, so your balance can take a
moment to go down.

---

## Step 8: Ask your own questions

**Terminal B.** Paste this once to make an `ask` command:

```sh
ask() {
  jq -n --arg m "${MODEL:-openai/gpt-4.1-mini}" --arg q "$*" \
     '{model: $m, messages: [{role: "user", content: $q}]}' |
  curl -s http://127.0.0.1:8787/v1/chat/completions \
       -H 'Content-Type: application/json' -d @- |
  jq -r '.choices[0].message.content // .error.message // .'
}
```

Then:

```sh
ask "Explain zero-knowledge proofs in two sentences."
```

**You should see** only the model's reply. `jq` comes with macOS 15 and later.
On older macOS, install it with `brew install jq`.

Each `ask` is a new conversation with no memory of earlier questions. For a
real chat window, point any OpenAI-compatible app (Open WebUI, for example) at
`http://127.0.0.1:8787/v1` and leave the API key empty.

---

## Step 9: Choose a model

**See the available models.** In **Terminal B** (first run the `zk` line from
Step 1 in this tab):

```sh
zk list-models
```

This prints each model ID with its *per-query cap*, the most a single request
can cost. Listing models costs nothing.

**Use a different model for one message.** In **Terminal B**:

```sh
MODEL=anthropic/claude-sonnet-4.5 ask "Hello"
```

With `curl`, change the `"model"` value instead.

**Save a default model.** You have to stop the API first:

1. **Terminal A:** press Ctrl+C.
2. **Terminal A:**

   ```sh
   zk config --model anthropic/claude-sonnet-4.5
   zk serve
   ```

Requests that leave out `"model"` now use the default. A request that names a
model still uses the model it names.

---

## Stopping, resuming and getting your ETH back

| To | Do this in Terminal A |
| --- | --- |
| Stop the API | Ctrl+C. Your balance and wallet are saved. |
| Start it again later | The `zk` line from Step 1, then `zk serve` |
| See all settings | `zk config` |
| Withdraw the private balance | `zk withdraw` |
| Return leftover ETH from the receiving address | `zk withdraw --public` |

## If something goes wrong

| You see | Meaning |
| --- | --- |
| `curl: (7) Failed to connect to 127.0.0.1 port 8787` | Terminal A isn't running `zk serve`. Start it (Step 6). |
| `Model not found. Use a full provider/model ID` | Copy the model ID exactly as `zk list-models` prints it. |
| The payment block keeps waiting after you sent ETH | Check that MetaMask was on **Sepolia** and the address matches `To:`. |
| `Sepolia requires a shared password` | Run `zk config --setup` again and enter the password. |
| `zk: command not found` | This is a new terminal. Run the two lines from Step 1 again. |
