import json
from contextlib import nullcontext
from decimal import Decimal
from types import SimpleNamespace

import pytest

from contrib.flop_inference_agent import run_once, run_structured_once


def test_structured_turn_uses_custom_prompt_and_fixed_settings():
    prompt = "Explain a test result."
    turn = run_structured_once.chat_turn(prompt)

    assert turn["version"] == "flop.chat-turn.v1"
    assert turn["model"] == run_once.MODEL
    assert [message["role"] for message in turn["messages"]] == ["system", "user"]
    assert turn["messages"][1]["content"] == prompt
    assert turn["max_tokens"] == 32
    assert turn["reasoning_effort"] == "low"


@pytest.mark.parametrize(
    "prompt",
    ["", " \n ", "x" * (run_structured_once.MAX_PROMPT_CHARS + 1)],
)
def test_chat_turn_rejects_empty_or_oversized_prompts(prompt):
    with pytest.raises(run_once.RunnerError):
        run_structured_once.chat_turn(prompt)


def test_chat_turn_accepts_prompt_at_character_limit():
    prompt = "x" * run_structured_once.MAX_PROMPT_CHARS

    assert run_structured_once.chat_turn(prompt)["messages"][1]["content"] == prompt


def test_node_modules_resolver_uses_the_pinned_cached_cli(tmp_path):
    modules = tmp_path / "npx" / "hash" / "node_modules"
    cli = modules / "@flop-labs" / "cli"
    sdk = modules / "@flop-labs" / "sdk"
    cli.mkdir(parents=True)
    (sdk / "dist" / "compute-channel").mkdir(parents=True)
    (cli / "package.json").write_text(json.dumps({"version": run_once.CLI_VERSION}))
    (sdk / "dist" / "index.js").write_text("")
    (sdk / "dist" / "compute-channel" / "peer-info.js").write_text("")

    assert run_structured_once.node_modules_dir(tmp_path / "npx") == modules


def test_plan_needs_no_wallet_secrets(capsys, monkeypatch):
    monkeypatch.setattr(
        run_once,
        "_read_wallet_secrets",
        lambda: (_ for _ in ()).throw(AssertionError("wallet secrets must not be read")),
    )

    assert run_structured_once.main(["--plan"]) == 0
    output = capsys.readouterr().out
    assert "2.5 FLOP" in output
    assert "32 tokens" in output
    assert "Reasoning effort hint: low" in output
    assert run_structured_once.CONFIRMATION not in output


def test_non_interactive_run_refuses_before_wallet_preflight(monkeypatch, capsys):
    class NonInteractiveInput:
        @staticmethod
        def isatty():
            return False

    monkeypatch.setattr(run_structured_once.sys, "stdin", NonInteractiveInput())
    monkeypatch.setattr(
        run_once,
        "_read_wallet_secrets",
        lambda: (_ for _ in ()).throw(AssertionError("wallet secrets must not be read")),
    )

    assert run_structured_once.main([]) == 2
    assert "interactive terminal" in capsys.readouterr().out


def test_declined_run_never_reads_wallet_secrets(monkeypatch, capsys):
    class InteractiveInput:
        @staticmethod
        def isatty():
            return True

    monkeypatch.setattr(run_structured_once.sys, "stdin", InteractiveInput())
    monkeypatch.setattr("builtins.input", lambda _prompt: "no")
    monkeypatch.setattr(
        run_once,
        "_prepared_session",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("preflight must not run")),
    )

    assert run_structured_once.main([]) == 0
    assert "Cancelled" in capsys.readouterr().out


def test_approved_session_passes_cap_and_selected_miner(monkeypatch):
    prepared = SimpleNamespace(balance="3.2 test FLOP")
    escrow_values = []
    monkeypatch.setattr(
        run_once,
        "_prepared_session",
        lambda escrow, *, miner_address: (
            escrow_values.append((escrow, miner_address)) or nullcontext(prepared)
        ),
    )
    monkeypatch.setattr(
        run_structured_once,
        "_run_prepared_session",
        lambda _prepared, _should_cancel, **_kwargs: '{"reply":"custom"}',
    )
    result = run_structured_once.submit_approved_session(prompt="custom prompt")

    assert result == ("3.2 test FLOP", '{"reply":"custom"}')
    assert escrow_values == [(Decimal("2.5"), run_structured_once.MINER_ADDRESS)]


def test_approved_session_cancellation_stops_before_node_helper(monkeypatch):
    prepared = SimpleNamespace(balance="3.2 test FLOP")
    preflight_calls = []
    monkeypatch.setattr(
        run_once,
        "_prepared_session",
        lambda _escrow, **_kwargs: preflight_calls.append("preflight") or nullcontext(prepared),
    )
    monkeypatch.setattr(
        run_structured_once,
        "_run_prepared_session",
        lambda *_args: (_ for _ in ()).throw(AssertionError("node helper must not run")),
    )

    with pytest.raises(run_once.RunnerError, match="canceled"):
        run_structured_once.submit_approved_session(should_cancel=lambda: True)
    assert preflight_calls == []
