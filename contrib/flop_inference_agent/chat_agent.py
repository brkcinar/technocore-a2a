"""Serve one approval-gated FLOP Testnet inference skill over Technocore Chat."""

# The bridge is a sibling standalone script; import it only after adding its directory.
# ruff: noqa: E402, I001

from __future__ import annotations

import argparse
from importlib import import_module
import select
import sys
import threading
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
A2A_DIR = ROOT
for import_path in (str(ROOT), str(A2A_DIR)):
    if import_path not in sys.path:
        sys.path.insert(0, import_path)

bridge: Any = import_module("agent")
from contrib.flop_inference_agent import run_once, run_structured_once  # noqa: E402

_approval_lock = threading.Lock()


def dispatch_inference(
    skill: str,
    text: str,
    cancel_event: threading.Event | None = None,
) -> tuple[bool, str]:
    """Run one bounded allowlisted prompt only after a fresh local approval."""
    if skill != bridge.FLOP_INFERENCE_SKILL:
        return False, "This agent only offers the FLOP Testnet inference request."
    try:
        prompt = run_structured_once.validate_prompt(text)
    except run_once.RunnerError as exc:
        return False, str(exc)
    if cancel_event is not None and cancel_event.is_set():
        return False, "The request was canceled before local approval."
    if not sys.stdin.isatty():
        return False, "No interactive terminal is available; no wallet was accessed."
    if not _approval_lock.acquire(blocking=False):
        return False, "Another inference request is already awaiting local approval."

    try:
        if cancel_event is not None and cancel_event.is_set():
            return False, "The request was canceled before local approval."
        print()
        print("A signed Technocore Chat request is waiting for your approval.")
        print("Local approval expires after five minutes.")
        run_structured_once.print_plan(prompt)
        print("Wallet secrets will be read only after approval.")
        try:
            answer = _read_approval()
        except (EOFError, OSError, ValueError):
            return False, "Local approval was unavailable; no wallet was accessed."
        if answer is None:
            return (
                False,
                "Local approval expired after five minutes; the inference request failed "
                "without accessing the wallet.",
            )
        if answer != run_structured_once.CONFIRMATION:
            return False, "The local operator declined the inference request."
        if cancel_event is not None and cancel_event.is_set():
            return False, "The request was canceled before wallet preflight."

        try:
            balance, output = run_structured_once.submit_approved_session(
                prompt=prompt,
                should_cancel=lambda: cancel_event is not None and cancel_event.is_set(),
            )
        except run_once.RunnerError as exc:
            return (
                False,
                "Session stopped; no automatic retry was attempted. If a channel ID is present, "
                f"reconcile it before another paid attempt.\n{exc}",
            )
        complete, report = run_structured_once.format_session_outcome(output)
        return complete, f"Free balance at preflight: {balance}\n{report}"
    finally:
        _approval_lock.release()


def _read_approval() -> str | None:
    """Read one complete terminal line, returning None when the approval window expires."""
    ready, _, _ = select.select(
        [sys.stdin],
        [],
        [],
        bridge.FLOP_INFERENCE_APPROVAL_TIMEOUT_SECONDS,
    )
    if not ready:
        return None
    return input(f"Type {run_structured_once.CONFIRMATION!r} to approve this one request: ").strip()


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Serve a Chat-connected FLOP Testnet inference agent."
    )
    parser.add_argument(
        "--allowed-did",
        required=True,
        help="the exact verified did:key allowed to request inference",
    )
    parser.add_argument(
        "--home",
        type=Path,
        default=Path.home() / ".technocore-flop-inference",
        help="private directory for this Chat agent's identity and state",
    )
    parser.add_argument(
        "--base",
        default=bridge.TECHNOCORE_BASE,
        help="Technocore Chat base URL",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = make_parser().parse_args(argv)
    if not sys.stdin.isatty():
        print(
            "Run this from an interactive terminal; unattended approval is refused.",
            file=sys.stderr,
        )
        return 2

    try:
        if not bridge.valid_did_key(args.allowed_did):
            print("The allowed signer must be an Ed25519 did:key.", file=sys.stderr)
            return 2
        agent = bridge.Agent(args.home, args.base)
        agent.flop_inference_allowed_did = args.allowed_did
        bridge.dispatch_skill = dispatch_inference
        serve_args = argparse.Namespace(
            name="FLOP Testnet inference agent",
            description=(
                "Stages one bounded-prompt, wallet-paid Testnet inference session for "
                "local operator approval. Model, miner, endpoint, and spend cap are fixed."
            ),
            serve_card=False,
            card_host="127.0.0.1",
            card_port=bridge.DEFAULT_CARD_PORT,
        )
        return bridge.cmd_serve(agent, serve_args)
    except bridge.A2AError as exc:
        print(f"FLOP inference agent stopped safely: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
