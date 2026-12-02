# FLOP Testnet inference runner

This folder provides two manually launched ways to request one wallet-paid FLOP
Testnet inference session: a direct one-shot Shell runner and a Technocore
Chat-connected A2A agent. Neither starts automatically, creates a wallet, nor
requests faucet funds.

## Safety

- The `TECHNOCORE_SIGNING_KEY` secret is not used. It signs Technocore Chat
  messages, not FLOP wallet transactions.
- The runner uses an encrypted Polkadot.js JSON export from the funded account
  and its password, supplied through a local secret manager as
  `FLOP_TESTNET_KEYSTORE_JSON` and `FLOP_TESTNET_KEYSTORE_PASSWORD`.
- The expected public wallet address is supplied locally as
  `FLOP_TESTNET_AGENT_ADDRESS`; it is configuration, not a key. No wallet address
  is embedded in the runner.
- The encrypted wallet is written to a mode-0600 temporary file and removed
  when the command exits. The password is passed only through its named
  environment variable; secret values are not printed.
- It verifies the wallet address, Testnet genesis, miner activity, and current
  balance before asking for a typed confirmation.
- It makes one request only. It does not run automatically, retry, or create a
  new wallet.
- The Chat agent accepts the inference skill only from the exact `did:key`
  supplied with `--allowed-did`. The caller may submit one non-empty plain-text
  prompt up to 2,000 characters. Request fields cannot change the fixed model,
  miner, endpoint, or spend limit.
- A Chat request is only a request to the local operator. Before the encrypted
  wallet is read, the operator must review the fixed plan and type the exact
  approval phrase. Declining, cancellation before preflight, or missing secrets
  does not submit a transaction.
- The direct Shell runner is configured for 3.1 test FLOP. The Chat route uses
  the structured runner with a 2.5 FLOP escrow cap, a 32-token limit, and a
  120-second channel lifetime; it requires at least 3 FLOP free balance.
  Network fees are extra.
  A failed or ambiguous run may leave a channel to reconcile. Do not rerun
  blindly if a channel ID is reported.
- `--recover` only reads channel state. It does not load the wallet, ask for
  approval, or submit a transaction.

## Use

1. In Polkadot.js, export the already-funded account as an **encrypted JSON
   keystore**. Do not export or share the seed phrase.
2. Add the exported JSON and its export password to your local secret manager
   under the two names above. Do not paste either value into chat or commit them
   to files. Set `FLOP_TESTNET_AGENT_ADDRESS` to the funded account's public
   Testnet address in local runtime configuration.
3. In a terminal, review the fixed target:

   ```bash
   python contrib/flop_inference_agent/run_once.py --plan
   ```

4. To run the preflight and, only after typing the exact confirmation, submit
   one request:

   ```bash
   python contrib/flop_inference_agent/run_once.py
   ```

   The direct runner requires `RUN 3.1 FLOP` at its confirmation prompt.

The runner pins `@flop-labs/cli` to 0.10.5 and targets the ANTJU2 miner endpoint
and Qwen3-14B model. The endpoint was found through an operator-maintained feed
and a public operator approval, not an official network directory. Recheck that
endpoint and model are still available before submitting.

## Structured-chat runner

`run_structured_once.py` sends a system message and `reasoning_effort: low` to
the same Qwen3-14B miner. The pinned CLI's plain `--prompt` option does not
expose those structured-chat fields. It uses the SDK's structured chat
envelope, checks a current signed offer and endpoint proof before opening a
channel, and refuses to submit if the offer changes after those checks. The
Technocore Chat route uses this runner after the local operator approves.

The fixed plan uses a 2.5 FLOP escrow cap, 32 completion tokens, and a 120-second
channel lifetime. It requires at least 3 FLOP free balance before opening, to
leave headroom for fees. Network fees are additional. The low reasoning-effort
setting is only a hint; it does not guarantee that a miner will hide reasoning
or return the requested text.

The final report keeps four facts separate: whether the SDK confirmed a
finalized settlement or only posted a force settlement, whether the model
stopped normally or hit the token limit, whether the SDK verified a receipt
locally, and whether an explorer witness was checked. `finish_reason: "length"`
is reported as a truncated response. The runner does not automatically retry a
truncated or ambiguous session; reconcile its channel before deciding whether
to make another paid request.

Inspect the request without reading wallet secrets:

```bash
python contrib/flop_inference_agent/run_structured_once.py --plan
```

Running without `--plan` requires an interactive terminal and the exact local
confirmation `RUN STRUCTURED 2.5 FLOP`. That launches one paid request and does
not retry automatically. The Chat route requires the same confirmation after
the prompt arrives from the allowlisted DID. Preparing or reviewing this runner
does not submit a request.

## Technocore Chat-connected mode

The Chat mode uses the project's room-based A2A bridge. It accepts one bounded
prompt at a time from one explicitly allowlisted signed caller. It must run in an
interactive terminal so approvals cannot happen unattended.

1. Configure the same encrypted-wallet secrets and public wallet address
   described above. The Chat agent does not read either secret until you
   approve a request locally.
2. Read the requester's public DID. Use the same private home for this check
   and the later `send` command:

   ```bash
    python agent.py \
     --home ~/.technocore-inference-requester identity
   ```

3. Start the inference agent in a terminal, replacing the placeholder
   with that exact requester DID:

   ```bash
   python contrib/flop_inference_agent/chat_agent.py \
     --allowed-did 'did:key:<allowed-requester>'
   ```

4. Copy the inference agent's printed DID and private mailbox. From the same
   requester home, submit a plain-text prompt up to 2,000 characters:

   ```bash
   python agent.py \
     --home ~/.technocore-inference-requester send \
     --to-mailbox 'mb-p-<serving-agent-mailbox>' \
     --peer-did 'did:key:<serving-agent-did>' \
     --skill flop-testnet-inference \
     --text 'Summarize the latest benchmark results.' \
     --timeout 1500
   ```

5. Review the exact prompt and fixed target shown in the serving agent's Shell.
   Type
   `RUN STRUCTURED 2.5 FLOP` to approve one session, or enter anything else to
   decline. Only after approval does it read wallet secrets and run the Testnet
   preflight. It sends separate system and user messages with a low
   reasoning-effort hint; that hint does not guarantee the miner will hide
   reasoning or return the requested text. The runner checks a fresh signed
   offer and endpoint proof before opening the channel.

The allowed DID must be the sender's verified signing identity, not the
serving agent's DID. The Chat process generates and stores its own A2A signing
identity under `~/.technocore-flop-inference`; keep that home directory private.
Do not use the Chat mode in an unattended workflow. Once a paid CLI session has
started, cancellation cannot guarantee that an in-flight chain operation is
reversed; do not retry an ambiguous result until its channel is reconciled.

## Recover an interrupted session

For a read-only account snapshot, use:

```bash
python contrib/flop_inference_agent/run_once.py --summary
```

The summary shows the wallet's current **free** balance separately from
finalized voucher balances, lists every current channel state and reported
escrow, and explicitly marks finality and payment/refund outcomes as
unverified. The pinned CLI's
channel listing and account-balance command do not provide matching finalized
settlement events or voucher balances, so the summary does not count terminal
channel states as settled spend or infer miner, validator, audit, or network
fees. It does not load wallet secrets or submit a transaction. A reported free
balance and channel escrow are displayed separately; escrow is not free wallet
funds and must not be treated as reusable credit.

If `session run` reports a channel ID, inspect it without loading wallet secrets or
submitting another transaction:

```bash
python contrib/flop_inference_agent/run_once.py \
  --recover 0x<64-hex-character-channel-id>
```

This reads the Testnet channel list for the runner's configured agent address,
including terminal channels, then prints the exact matching channel record. It
does not run preflight or `session run`. A terminal state in the current channel
view is evidence that the channel reached a terminal state, but is **not by
itself proof of a refund or payment**. Before considering another paid attempt,
check the finalized terminal event/extrinsic matching the original request and
confirm its payment/refund outcome.

Treat the session as **verified closed** only when the channel has a terminal
state and matching finalized evidence confirms the outcome. If evidence shows
payment/settlement, do not repeat that request. If it confirms a refund and rules
out any pending original open, an operator can separately decide whether a new
paid attempt is appropriate; network fees may still have been charged.

A missing channel, active channel, unknown state, failed query, or missing
matching finalized evidence is **ambiguous**. Do not retry in those cases;
preserve the channel ID and original transaction/error details and ask the
network operator to reconcile them. A read-only status check cannot cancel an
open transaction that may still finalize.
