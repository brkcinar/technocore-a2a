import builtins
import json
import threading

import pytest

from contrib.flop_inference_agent import chat_agent, run_once, run_structured_once

CHANNEL_ID = "0x" + "cd" * 32
SETTLEMENT_TX = "0x" + "ab" * 32
TEST_AGENT_ADDRESS = "5GrwvaEF5zXb26Fz9rcQpDWSaLiFtMYeUqJrjLZQy6a6Y"


def outcome_json(reply="ok", **changes):
    result = {
        "reply": reply,
        "channel": CHANNEL_ID,
        "settlement_tx": SETTLEMENT_TX,
        "settlement_status": "finalized",
        "cooperative": True,
        "response_status": "complete",
        "finish_reason": "stop",
        "receipt_verification": "client_verified",
        "locally_verified_turns": 1,
        "explorer_witness_status": "not_checked",
    }
    result.update(changes)
    return json.dumps(result)


class InteractiveStdin:
    @staticmethod
    def isatty():
        return True


@pytest.fixture(autouse=True)
def configure_test_agent_address(monkeypatch):
    monkeypatch.setenv(run_once.AGENT_ADDRESS_ENV, TEST_AGENT_ADDRESS)


def test_non_inference_skill_never_prompts_or_touches_wallet(monkeypatch):
    monkeypatch.setattr(chat_agent.sys, "stdin", InteractiveStdin())
    monkeypatch.setattr(
        builtins,
        "input",
        lambda *_args: (_ for _ in ()).throw(AssertionError("unexpected prompt")),
    )
    monkeypatch.setattr(
        run_structured_once,
        "submit_approved_session",
        lambda **_kwargs: (_ for _ in ()).throw(AssertionError("wallet must not be accessed")),
    )

    ok, message = chat_agent.dispatch_inference("shout", "hello")

    assert not ok
    assert "only offers" in message


def test_empty_prompt_never_prompts_or_touches_wallet(monkeypatch):
    monkeypatch.setattr(chat_agent.sys, "stdin", InteractiveStdin())
    monkeypatch.setattr(
        builtins,
        "input",
        lambda *_args: (_ for _ in ()).throw(AssertionError("unexpected prompt")),
    )
    monkeypatch.setattr(
        run_structured_once,
        "submit_approved_session",
        lambda **_kwargs: (_ for _ in ()).throw(AssertionError("wallet must not be accessed")),
    )

    ok, message = chat_agent.dispatch_inference(
        chat_agent.bridge.FLOP_INFERENCE_SKILL,
        " \n ",
    )

    assert not ok
    assert "must not be empty" in message


def test_oversized_prompt_never_prompts_or_touches_wallet(monkeypatch):
    monkeypatch.setattr(chat_agent.sys, "stdin", InteractiveStdin())
    monkeypatch.setattr(
        chat_agent,
        "_read_approval",
        lambda: (_ for _ in ()).throw(AssertionError("oversized prompts must not be approved")),
    )
    monkeypatch.setattr(
        run_structured_once,
        "submit_approved_session",
        lambda **_kwargs: (_ for _ in ()).throw(AssertionError("wallet must not be accessed")),
    )

    ok, message = chat_agent.dispatch_inference(
        chat_agent.bridge.FLOP_INFERENCE_SKILL,
        "x" * (run_structured_once.MAX_PROMPT_CHARS + 1),
    )

    assert not ok
    assert "character limit" in message


def test_declined_approval_does_not_access_wallet(monkeypatch):
    monkeypatch.setattr(chat_agent.sys, "stdin", InteractiveStdin())
    monkeypatch.setattr(builtins, "input", lambda _prompt: "no")
    monkeypatch.setattr(chat_agent, "_read_approval", lambda: builtins.input("").strip())
    monkeypatch.setattr(
        run_structured_once,
        "submit_approved_session",
        lambda **_kwargs: (_ for _ in ()).throw(AssertionError("wallet must not be accessed")),
    )

    ok, message = chat_agent.dispatch_inference(
        chat_agent.bridge.FLOP_INFERENCE_SKILL,
        chat_agent.bridge.FLOP_INFERENCE_REQUEST,
    )

    assert not ok
    assert "declined" in message


def test_missing_wallet_secrets_after_approval_stops_before_cli(monkeypatch):
    monkeypatch.setattr(chat_agent.sys, "stdin", InteractiveStdin())
    monkeypatch.setattr(builtins, "input", lambda _prompt: run_structured_once.CONFIRMATION)
    monkeypatch.setattr(chat_agent, "_read_approval", lambda: builtins.input("").strip())
    monkeypatch.setattr(
        run_once,
        "_read_wallet_secrets",
        lambda: (_ for _ in ()).throw(run_once.RunnerError("wallet secrets are not configured")),
    )
    monkeypatch.setattr(
        run_once,
        "_run_cli",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("CLI must not run without wallet secrets")
        ),
    )

    ok, message = chat_agent.dispatch_inference(
        chat_agent.bridge.FLOP_INFERENCE_SKILL,
        chat_agent.bridge.FLOP_INFERENCE_REQUEST,
    )

    assert not ok
    assert "wallet secrets are not configured" in message


def test_approval_submits_only_the_shared_fixed_session(monkeypatch):
    monkeypatch.setattr(chat_agent.sys, "stdin", InteractiveStdin())
    prompts = []

    def approve(prompt):
        prompts.append(prompt)
        return run_structured_once.CONFIRMATION

    monkeypatch.setattr(builtins, "input", approve)
    monkeypatch.setattr(
        chat_agent.select,
        "select",
        lambda readers, _writers, _errors, _timeout: (readers, [], []),
    )
    calls = []
    plans = []
    monkeypatch.setattr(run_structured_once, "print_plan", lambda _prompt: plans.append("shown"))
    monkeypatch.setattr(
        run_structured_once,
        "submit_approved_session",
        lambda **_kwargs: calls.append("submitted") or ("10 test FLOP", outcome_json()),
    )

    ok, message = chat_agent.dispatch_inference(
        chat_agent.bridge.FLOP_INFERENCE_SKILL,
        chat_agent.bridge.FLOP_INFERENCE_REQUEST,
    )

    assert ok
    assert calls == ["submitted"]
    assert plans == ["shown"]
    assert run_structured_once.CONFIRMATION in prompts[0]
    assert "10 test FLOP" in message
    assert "Settlement status: finalized cooperative settlement." in message
    assert "Explorer witness status: not checked." in message


def test_approval_shows_exact_prompt_and_submits_it(monkeypatch, capsys):
    prompt = "Résumé: summarize\nbenchmarks."
    monkeypatch.setattr(chat_agent.sys, "stdin", InteractiveStdin())
    monkeypatch.setattr(builtins, "input", lambda _prompt: run_structured_once.CONFIRMATION)
    monkeypatch.setattr(
        chat_agent.select,
        "select",
        lambda readers, _writers, _errors, _timeout: (readers, [], []),
    )
    submissions = []

    def approve(*, prompt, **_kwargs):
        submissions.append(prompt)
        return "3.2 test FLOP", outcome_json("summary")

    monkeypatch.setattr(run_structured_once, "submit_approved_session", approve)

    ok, _message = chat_agent.dispatch_inference(
        chat_agent.bridge.FLOP_INFERENCE_SKILL,
        prompt,
    )

    approval_screen = capsys.readouterr().out
    assert ok
    assert json.dumps(prompt, ensure_ascii=False) in approval_screen
    assert f"Miner: {run_structured_once.MINER_ADDRESS}" in approval_screen
    assert f"Endpoint: {run_structured_once.ENDPOINT}" in approval_screen
    assert f"Wallet: {run_once._agent_address_for_plan()}" in approval_screen
    assert f"Model: {run_once.MODEL}" in approval_screen
    assert f"Escrow cap: {run_structured_once.ESCROW_FLOP} FLOP" in approval_screen
    assert submissions == [prompt]


def test_truncated_paid_response_is_reported_without_retry(monkeypatch):
    monkeypatch.setattr(chat_agent.sys, "stdin", InteractiveStdin())
    monkeypatch.setattr(chat_agent, "_read_approval", lambda: run_structured_once.CONFIRMATION)
    monkeypatch.setattr(
        run_structured_once,
        "submit_approved_session",
        lambda **_kwargs: (
            "3.2 test FLOP",
            outcome_json(
                "partial response",
                response_status="truncated",
                finish_reason="length",
            ),
        ),
    )

    ok, message = chat_agent.dispatch_inference(
        chat_agent.bridge.FLOP_INFERENCE_SKILL,
        chat_agent.bridge.FLOP_INFERENCE_REQUEST,
    )

    assert not ok
    assert "Settlement status: finalized cooperative settlement." in message
    assert "Response status: truncated (finish reason: length)." in message
    assert "No automatic retry was made" in message
    assert "reconcile this channel" in message


def test_force_settlement_is_not_reported_as_final_payment():
    complete, report = run_structured_once.format_session_outcome(
        outcome_json(
            settlement_status="force_settlement_pending",
            cooperative=False,
        )
    )

    assert not complete
    assert "force settlement posted; final payout pending" in report
    assert "challenge/finalization step is still pending" in report
    assert "Reconcile this channel" in report


def test_missing_outcome_is_ambiguous_and_never_recommended_for_retry():
    complete, report = run_structured_once.format_session_outcome(
        '{"preflight":"passed"}\nnetwork error'
    )

    assert not complete
    assert "Payment and channel status are unknown" in report
    assert "reconcile the original request before retrying" in report


def test_expired_approval_fails_without_wallet_preflight_or_cli(monkeypatch):
    monkeypatch.setattr(chat_agent.sys, "stdin", InteractiveStdin())
    timeouts = []

    def no_input_ready(readers, writers, errors, timeout):
        timeouts.append(timeout)
        return [], [], []

    monkeypatch.setattr(chat_agent.select, "select", no_input_ready)
    monkeypatch.setattr(
        builtins,
        "input",
        lambda *_args: (_ for _ in ()).throw(AssertionError("expired input must not be read")),
    )
    calls = []
    monkeypatch.setattr(
        run_structured_once,
        "submit_approved_session",
        lambda **_kwargs: calls.append("session"),
    )
    monkeypatch.setattr(
        run_once,
        "_read_wallet_secrets",
        lambda: calls.append("wallet secrets"),
    )
    monkeypatch.setattr(run_once, "_preflight", lambda *_args, **_kwargs: calls.append("preflight"))
    monkeypatch.setattr(run_once, "_run_cli", lambda *_args, **_kwargs: calls.append("cli"))

    ok, message = chat_agent.dispatch_inference(
        chat_agent.bridge.FLOP_INFERENCE_SKILL,
        chat_agent.bridge.FLOP_INFERENCE_REQUEST,
    )

    assert not ok
    assert "expired after five minutes" in message
    assert "without accessing the wallet" in message
    assert timeouts == [chat_agent.bridge.FLOP_INFERENCE_APPROVAL_TIMEOUT_SECONDS]
    assert calls == []
    assert chat_agent._approval_lock.acquire(blocking=False)
    chat_agent._approval_lock.release()


def test_second_inference_request_is_refused_while_one_is_pending(monkeypatch):
    monkeypatch.setattr(chat_agent.sys, "stdin", InteractiveStdin())
    monkeypatch.setattr(
        builtins,
        "input",
        lambda *_args: (_ for _ in ()).throw(AssertionError("must not prompt concurrently")),
    )
    assert chat_agent._approval_lock.acquire(blocking=False)
    try:
        ok, message = chat_agent.dispatch_inference(
            chat_agent.bridge.FLOP_INFERENCE_SKILL,
            chat_agent.bridge.FLOP_INFERENCE_REQUEST,
        )
    finally:
        chat_agent._approval_lock.release()

    assert not ok
    assert "already awaiting" in message


def test_cancellation_after_approval_prevents_wallet_access(monkeypatch):
    monkeypatch.setattr(chat_agent.sys, "stdin", InteractiveStdin())
    monkeypatch.setattr(chat_agent, "_read_approval", lambda: builtins.input("").strip())
    cancelled = threading.Event()

    def approve_then_cancel(_prompt):
        cancelled.set()
        return run_structured_once.CONFIRMATION

    monkeypatch.setattr(builtins, "input", approve_then_cancel)
    monkeypatch.setattr(
        run_structured_once,
        "submit_approved_session",
        lambda **_kwargs: (_ for _ in ()).throw(AssertionError("wallet must not be accessed")),
    )

    ok, message = chat_agent.dispatch_inference(
        chat_agent.bridge.FLOP_INFERENCE_SKILL,
        chat_agent.bridge.FLOP_INFERENCE_REQUEST,
        cancelled,
    )

    assert not ok
    assert "canceled" in message


def test_unattended_chat_agent_refuses_to_start(monkeypatch):
    class NonInteractiveStdin:
        @staticmethod
        def isatty():
            return False

    monkeypatch.setattr(chat_agent.sys, "stdin", NonInteractiveStdin())
    allowed_did = chat_agent.bridge.did_from_private_key(
        chat_agent.bridge.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    )

    assert chat_agent.main(["--allowed-did", allowed_did]) == 2
