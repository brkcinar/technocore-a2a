import { readFile } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";

const fail = (message) => {
  console.error(message);
  process.exitCode = 1;
};

async function main() {
  const modulesDir = process.env.FLOP_NODE_MODULES_DIR;
  if (!modulesDir) throw new Error("FLOP_NODE_MODULES_DIR is required.");

  const sdkPath = path.join(modulesDir, "@flop-labs", "sdk", "dist", "index.js");
  const sdkDir = path.dirname(sdkPath);
  const sdk = await import(pathToFileURL(sdkPath));
  const protocol = await import(pathToFileURL(path.join(sdkDir, "compute-channel", "protocol.js")));
  const peerInfo = await import(pathToFileURL(path.join(sdkDir, "compute-channel", "peer-info.js")));
  const { Keyring } = await import(
    pathToFileURL(path.join(modulesDir, "@polkadot", "keyring", "index.js"))
  );
  const { decodeAddress, cryptoWaitReady } = await import(
    pathToFileURL(path.join(modulesDir, "@polkadot", "util-crypto", "index.js"))
  );
  const { hexToU8a } = await import(
    pathToFileURL(path.join(modulesDir, "@polkadot", "util", "index.js"))
  );

  const turn = JSON.parse(process.env.FLOP_CHAT_TURN_JSON ?? "null");
  if (!turn || typeof turn !== "object") throw new Error("FLOP_CHAT_TURN_JSON is missing.");
  const encodedTurn = protocol.encodeChatTurnEnvelope(turn);
  if (process.argv.includes("--validate-only")) {
    console.log(
      JSON.stringify({
        valid: true,
        version: turn.version,
        model: turn.model,
        roles: turn.messages.map((message) => message.role),
        maxTokens: turn.max_tokens,
        reasoningEffort: turn.reasoning_effort,
        encodedBytes: encodedTurn.length,
      }),
    );
    return;
  }

  const keystorePath = process.env.FLOP_TESTNET_KEYSTORE_PATH;
  const password = process.env.FLOP_TESTNET_KEYSTORE_PASSWORD;
  if (!keystorePath || !password) throw new Error("The encrypted Testnet keystore is unavailable.");
  const expectedAgent = process.env.FLOP_TESTNET_AGENT_ADDRESS;
  const miner = process.env.FLOP_MINER_ADDRESS;
  const endpoint = process.env.FLOP_ENDPOINT;
  const modelHashHex = process.env.FLOP_MODEL_HASH;
  const decodePolicyHashHex = process.env.FLOP_DECODE_POLICY_HASH;
  const maxFlop = BigInt(process.env.FLOP_ESCROW_RAW ?? "0");
  const maxDurationSeconds = Number(process.env.FLOP_MAX_DURATION_SECONDS);
  const indexerUrl = process.env.FLOP_INDEXER_URL;
  if (!expectedAgent || !miner || !endpoint || !modelHashHex || !decodePolicyHashHex || !indexerUrl) {
    throw new Error("Structured session configuration is incomplete.");
  }
  if (!Number.isSafeInteger(maxDurationSeconds) || maxDurationSeconds <= 0 || maxFlop <= 0n) {
    throw new Error("Structured session limits are invalid.");
  }

  await cryptoWaitReady();
  const walletJson = JSON.parse(await readFile(keystorePath, "utf8"));
  const keyring = new Keyring({
    type: walletJson.encoding?.content?.[1] ?? "sr25519",
    ss58Format: 42,
  });
  const pair = keyring.addFromJson(walletJson);
  pair.decodePkcs8(password);
  if (pair.address !== expectedAgent) throw new Error("The encrypted keystore has the wrong Testnet address.");

  const profile = sdk.getFlopNetworkProfile("testnet");
  const client = await sdk.FlopClient.createWithKeypair(profile.rpc, pair, {
    expectedGenesisHash: profile.expectedGenesisHash,
  });

  try {
    const api = client.api;
    const modelHash = hexToU8a(modelHashHex);
    const decodePolicyHash = hexToU8a(decodePolicyHashHex);
    const head = await api.rpc.chain.getFinalizedHead();
    const block = BigInt((await api.rpc.chain.getHeader(head)).number.toString());
    const at = await api.at(head);
    const account = await at.query.system.account(expectedAgent);
    if (BigInt(account.data.free.toString()) < 3_000_000_000_000_000_000n) {
      throw new Error("Wallet free balance is below 3.0 FLOP; no channel was opened.");
    }

    const root = await at.query.modelRegistry.measuredRoots(modelHash, "BF16");
    if (!root.isSome) throw new Error("The selected model has no current measured root.");
    const measuredRoot = root.unwrap().toU8a(true);
    const listed = await sdk.listDirectSessionOffers({
      api,
      indexerUrl,
      miner,
      modelHash,
      precision: 2,
      maxFlop,
    });
    const selected = listed.offers.find(
      ({ offer }) =>
        offer.minEscrow <= maxFlop &&
        offer.maxDuration >= BigInt(maxDurationSeconds) &&
        offer.expiry > block + 3n,
    );
    if (!selected) throw new Error("No current signed offer fits this miner and spend cap; no channel was opened.");

    await peerInfo.fetchSessionInfoEvidence(
      endpoint,
      {
        genesisHash: hexToU8a(profile.expectedGenesisHash),
        account: decodeAddress(miner),
        enclaveKey: selected.offer.enclaveKey,
        modelIdentity: {
          requestedSlug: turn.model,
          registryModel: "Qwen/Qwen3-14B",
          registryVersion: "1",
          modelHash,
          precision: 2,
          decodePolicyHash,
          measuredRoot,
          backendModelName: "Qwen/Qwen3-14B",
        },
      },
      fetch,
      AbortSignal.timeout(10_000),
    );

    const bytes = (value) => {
      if (typeof value === "string") {
        return value.startsWith("0x") ? hexToU8a(value) : decodeAddress(value);
      }
      return Uint8Array.from(value);
    };
    const sameBytes = (left, right) => Buffer.from(bytes(left)).equals(Buffer.from(bytes(right)));
    const selectedNonce = selected.offer.nonce.toString();
    const selectedEnclave = selected.offer.enclaveKey;
    const selectedModelHash = selected.offer.modelHash;
    const selectedMiner = decodeAddress(miner);

    console.log(
      JSON.stringify({
        preflight: "passed",
        finalizedBlock: block.toString(),
        freeFlop: (Number(account.data.free.toString()) / 1e18).toFixed(6),
        miner,
        endpointProof: "valid",
        offerExpiryBlock: selected.offer.expiry.toString(),
        reasoningEffort: turn.reasoning_effort,
        maxTokens: turn.max_tokens,
      }),
    );

    const result = await sdk.runDirectSession({
      api,
      signer: client.signer,
      miner,
      model: turn.model,
      chat: turn,
      maxTokens: turn.max_tokens,
      maxDurationSeconds,
      maxFlop,
      via: "offer",
      endpoint,
      indexerUrl,
      beforeOpen: async (method, args) => {
        if (!["openChannelWithOffer", "openChannelWithProfiledOffer"].includes(method)) {
          throw new Error("Unexpected channel opening method; no request was submitted.");
        }
        const offer = args[0];
        if (
          !offer ||
          offer.nonce.toString() !== selectedNonce ||
          !sameBytes(offer.enclave_key, selectedEnclave) ||
          !sameBytes(offer.model_hash, selectedModelHash) ||
          !sameBytes(offer.miner, selectedMiner) ||
          BigInt(args[5]) !== maxFlop
        ) {
          throw new Error("The signed offer changed after preflight; no channel was opened.");
        }
      },
    });

    const finishReason = result.receipts[0]?.finishReason ?? "unknown";
    const responseStatus =
      finishReason === "stop" ? "complete" : finishReason === "length" ? "truncated" : "unknown";
    const settlementStatus =
      result.settlement.cooperative === true
        ? "finalized"
        : result.settlement.cooperative === false
          ? "force_settlement_pending"
          : "unknown";

    console.log(
      JSON.stringify({
        reply: result.reply,
        miner: result.miner,
        channel: `0x${Buffer.from(result.channelId).toString("hex")}`,
        settlement_tx: result.settleTx,
        settlement_status: settlementStatus,
        cooperative: result.settlement.cooperative,
        response_status: responseStatus,
        finish_reason: finishReason,
        receipt_verification: result.receipts.length > 0 ? "client_verified" : "not_verified",
        locally_verified_turns: result.receipts.length,
        explorer_witness_status: "not_checked",
      }),
    );
  } finally {
    await client.disconnect();
  }
}

main().catch((error) => fail(error instanceof Error ? error.message : String(error)));
