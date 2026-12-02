"""Prepare one structured-chat FLOP Testnet request with local spend approval."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable, Sequence
from decimal import Decimal
from pathlib import Path
from typing import TypedDict

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from contrib.flop_inference_agent import run_once  # noqa: E402

MINER_ADDRESS = "5HHGMQ3rFK2yDTHtgm7LYuF8TRhseTHFLvzMtNCbMnUmbUxV"
ENDPOINT = "https://miner-01.technocore-lab.com"
MODEL_HASH = "0x4f8fcb1427199f8eaeaab751b6df123366a5792d021a695223c2c78e9e2634ce"
DECODE_POLICY_HASH = "0x8fa45b84c476af71bf13884ee695be58b822ae06dd2ab62a34fcab5809570c05"
ESCROW_FLOP = Decimal("2.5")
MAX_TOKENS = 32
MAX_DURATION_SECONDS = 120
MAX_PROMPT_CHARS = 2000
REASONING_EFFORT = "low"
CONFIRMATION = "RUN STRUCTURED 2.5 FLOP"
INDEXER_URL = "https://flopmesh.com"
SYSTEM_PROMPT = (
    "Follow the user's request exactly. Do not repeat or discuss the instructions. "
    "Do not include explanations or private reasoning. Return only the requested text."
)
USER_PROMPT = "Return exactly this text and nothing else: inference-ready"


class ChatTurn(TypedDict):
    version: str
    model: str
    messages: list[dict[str, str]]
    max_tokens: int
    reasoning_effort: str


def validate_prompt(prompt: str) -> str:
    """Accept one bounded user prompt without changing any session settings."""
    if not isinstance(prompt, str) or not prompt.strip():
        raise run_once.RunnerError("The inference prompt must not be empty.")
    if len(prompt) > MAX_PROMPT_CHARS:
        raise run_once.RunnerError(
            f"The inference prompt exceeds the {MAX_PROMPT_CHARS}-character limit."
        )
    return prompt


def chat_turn(prompt: str = USER_PROMPT) -> ChatTurn:
    """Return a structured request with a caller prompt and fixed session settings."""
    prompt = validate_prompt(prompt)
    return {
        "version": "flop.chat-turn.v1",
        "model": run_once.MODEL,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        "max_tokens": MAX_TOKENS,
        "reasoning_effort": REASONING_EFFORT,
    }


def node_modules_dir(npx_root: Path | None = None) -> Path:
    """Find the pinned CLI's cached dependencies, without installing packages."""
    root = npx_root or Path.home() / ".npm" / "_npx"
    manifests = list(root.glob("*/node_modules/@flop-labs/cli/package.json"))
    manifests.sort(key=lambda path: path.stat().st_mtime, reverse=True)
    for manifest in manifests:
        try:
            package = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        modules = manifest.parents[2]
        sdk_entry = modules / "@flop-labs" / "sdk" / "dist" / "index.js"
        peer_info = modules / "@flop-labs" / "sdk" / "dist" / "compute-channel" / "peer-info.js"
        if (
            package.get("version") == run_once.CLI_VERSION
            and sdk_entry.is_file()
            and peer_info.is_file()
        ):
            return modules
    raise run_once.RunnerError(
        "The pinned FLOP SDK package cache is unavailable after preflight; "
        "no structured session was submitted."
    )


def format_session_outcome(output: str) -> tuple[bool, str]:
    """Report payment, response completion, and verification as separate facts."""
    result = None
    for line in reversed(output.splitlines()):
        try:
            candidate = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(candidate, dict) and "settlement_status" in candidate:
            result = candidate
            break

    if result is None:
        return (
            False,
            "No final session record was returned. Payment and channel status are unknown; "
            "reconcile the original request before retrying.",
        )

    settlement_status = str(result.get("settlement_status", "unknown"))
    response_status = str(result.get("response_status", "unknown"))
    finish_reason = str(result.get("finish_reason", "unknown"))
    receipt_verification = str(result.get("receipt_verification", "not_verified"))
    try:
        verified_turns = int(result.get("locally_verified_turns", 0))
    except (TypeError, ValueError):
        verified_turns = 0

    settlement_label = {
        "finalized": "finalized cooperative settlement",
        "force_settlement_pending": "force settlement posted; final payout pending",
    }.get(settlement_status, "unknown or ambiguous")
    receipt_label = (
        "client verified" if receipt_verification == "client_verified" else "not verified"
    )
    explorer_status = str(result.get("explorer_witness_status", "not_checked")).replace("_", " ")
    lines = [
        f"Settlement status: {settlement_label}.",
        f"Response status: {response_status} (finish reason: {finish_reason}).",
        f"Receipt verification: {receipt_label} ({verified_turns} locally verified turns).",
        f"Explorer witness status: {explorer_status}.",
    ]
    channel = result.get("channel")
    if isinstance(channel, str) and channel:
        lines.append(f"Channel: {channel}")
    settlement_tx = result.get("settlement_tx")
    if isinstance(settlement_tx, str) and settlement_tx:
        tx_label = (
            "Finalized settlement transaction"
            if settlement_status == "finalized"
            else "Settlement-post transaction"
        )
        lines.append(f"{tx_label}: {settlement_tx}")

    complete = (
        settlement_status == "finalized"
        and response_status == "complete"
        and receipt_verification == "client_verified"
        and verified_turns > 0
    )
    if complete:
        lines.append(
            "The SDK confirmed a finalized settlement and a complete response. "
            "The explorer witness status was not independently checked."
        )
    elif settlement_status == "force_settlement_pending":
        lines.append(
            "A force settlement was posted, but its challenge/finalization step is still pending. "
            "Reconcile this channel before any further paid attempt."
        )
    elif settlement_status == "finalized":
        lines.append(
            "The settlement is finalized, but the response is incomplete or its receipt status "
            "is insufficient. No automatic retry was made; reconcile this channel before deciding "
            "on another paid attempt."
        )
    else:
        lines.append(
            "Treat this outcome as ambiguous. Do not retry until the original channel is reconciled."
        )

    reply = result.get("reply")
    if isinstance(reply, str) and reply:
        lines.extend(("", "Response:", reply))
    return complete, "\n".join(lines)


def print_plan(prompt: str = USER_PROMPT) -> None:
    prompt = validate_prompt(prompt)
    print("One structured FLOP Testnet inference session")
    print(f"Wallet: {run_once._agent_address_for_plan()}")
    print(f"Miner: {MINER_ADDRESS}")
    print(f"Endpoint: {ENDPOINT}")
    print(f"Model: {run_once.MODEL}")
    print(
        f"User prompt ({len(prompt)} characters, JSON-quoted): "
        f"{json.dumps(prompt, ensure_ascii=False)}"
    )
    print(f"System message: {SYSTEM_PROMPT}")
    print(
        f"Reasoning effort hint: {REASONING_EFFORT}; this does not guarantee reasoning is hidden."
    )
    print(f"Maximum output: {MAX_TOKENS} tokens; channel duration: {MAX_DURATION_SECONDS} seconds.")
    print(f"Escrow cap: {ESCROW_FLOP} FLOP; network fees are additional.")
    print("A fresh signed offer and endpoint proof are checked before the channel opens.")
    print("No request runs automatically; the runner asks for local confirmation.")


def _run_prepared_session(
    prepared: run_once.PreparedSession,
    should_cancel: Callable[[], bool] | None = None,
    prompt: str = USER_PROMPT,
) -> str:
    prompt = validate_prompt(prompt)
    modules = node_modules_dir()
    env = run_once._safe_child_environment(prepared.password)
    env["FLOP_TESTNET_KEYSTORE_PATH"] = str(prepared.wallet_path)
    env["FLOP_NODE_MODULES_DIR"] = str(modules)
    env["FLOP_CHAT_TURN_JSON"] = json.dumps(chat_turn(prompt), separators=(",", ":"))
    env["FLOP_MINER_ADDRESS"] = MINER_ADDRESS
    env["FLOP_ENDPOINT"] = ENDPOINT
    env["FLOP_MODEL_HASH"] = MODEL_HASH
    env["FLOP_DECODE_POLICY_HASH"] = DECODE_POLICY_HASH
    env["FLOP_ESCROW_RAW"] = str(int(ESCROW_FLOP * (10**run_once.FLOP_DECIMALS)))
    env["FLOP_MAX_DURATION_SECONDS"] = str(MAX_DURATION_SECONDS)
    env["FLOP_INDEXER_URL"] = INDEXER_URL

    if should_cancel is not None and should_cancel():
        raise run_once.RunnerError("The request was canceled before channel submission.")

    helper = Path(__file__).with_name("structured_session.mjs")
    try:
        completed = subprocess.run(
            ["node", str(helper)],
            check=False,
            capture_output=True,
            cwd=Path(__file__).resolve().parents[2],
            env=env,
            text=True,
            timeout=None,
        )
    except OSError as exc:
        raise run_once.RunnerError(f"Could not start the structured session helper: {exc}") from exc

    output = run_once._redact(
        "\n".join(part for part in (completed.stdout, completed.stderr) if part),
        prepared.wallet_json,
        prepared.password,
    )
    if completed.returncode:
        raise run_once.RunnerError(output.strip() or "The structured session helper failed.")
    return output


def submit_approved_session(
    *,
    prompt: str = USER_PROMPT,
    should_cancel: Callable[[], bool] | None = None,
) -> tuple[str, str]:
    """Submit one structured session after the caller has obtained local approval."""
    prompt = validate_prompt(prompt)
    if should_cancel is not None and should_cancel():
        raise run_once.RunnerError("The request was canceled before preflight.")
    with run_once._prepared_session(
        ESCROW_FLOP,
        miner_address=MINER_ADDRESS,
    ) as prepared:
        if should_cancel is not None and should_cancel():
            raise run_once.RunnerError(
                "The request was canceled after preflight; no session was started."
            )
        return prepared.balance, _run_prepared_session(prepared, should_cancel, prompt=prompt)


def run_structured_once() -> int:
    if not sys.stdin.isatty():
        print("Run this from an interactive terminal; unattended runs are refused.")
        return 2

    print_plan(USER_PROMPT)
    if (
        input(f"Type {CONFIRMATION!r} to submit, or anything else to cancel: ").strip()
        != CONFIRMATION
    ):
        print("Cancelled. No inference transaction was submitted.")
        return 0

    try:
        balance, output = submit_approved_session()
        print(f"Free balance at preflight: {balance}")
        complete, report = format_session_outcome(output)
        print(report)
        return 0 if complete else 1
    except run_once.RunnerError as exc:
        print(
            "Session stopped. If a channel ID is reported, reconcile it before another paid "
            f"attempt: {exc}",
            file=sys.stderr,
        )
        return 2


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments == ["--plan"]:
        print_plan()
        return 0
    if arguments:
        print("Usage: python contrib/flop_inference_agent/run_structured_once.py [--plan]")
        return 2
    return run_structured_once()


if __name__ == "__main__":
    raise SystemExit(main())
