import builtins
import json
from contextlib import nullcontext
from pathlib import Path

import pytest

from contrib.flop_inference_agent import run_once, run_structured_once

TEST_AGENT_ADDRESS = "5GrwvaEF5zXb26Fz9rcQpDWSaLiFtMYeUqJrjLZQy6a6Y"


@pytest.fixture(autouse=True)
def configure_test_agent_address(monkeypatch):
    monkeypatch.setenv(run_once.AGENT_ADDRESS_ENV, TEST_AGENT_ADDRESS)


def test_cli_is_pinned_to_latest_verified_version():
    assert run_once.cli_prefix() == [
        "npx",
        "--yes",
        "--package",
        "@flop-labs/cli@0.10.5",
        "flop",
        "--offline",
    ]


def test_session_command_is_bounded_and_uses_the_existing_wallet():
    args = run_once.session_arguments(Path("/tmp/wallet.json"), run_once.DIRECT_ESCROW_FLOP)

    assert args[args.index("--network") + 1] == "testnet"
    assert "--rpc" not in args
    assert args[args.index("--keystore") + 1] == "/tmp/wallet.json"
    assert args[args.index("--password-env") + 1] == run_once.PASSWORD_ENV
    assert args[args.index("--miner") + 1] == run_once.MINER_ADDRESS
    assert args[args.index("--endpoint") + 1] == run_once.ENDPOINT
    assert args[args.index("--model") + 1] == run_once.MODEL
    assert args[args.index("--max-flop") + 1] == "3.1"
    assert args[args.index("--max-tokens") + 1] == "8"
    assert args[args.index("--max-duration") + 1] == "1200"
    assert "--new-wallet" not in args


def test_chat_session_escrow_and_confirmation_remain_at_three_flop():
    args = run_once.session_arguments(Path("/tmp/wallet.json"))

    assert args[args.index("--max-flop") + 1] == "3"
    assert run_once.CONFIRMATION == "RUN 3 FLOP"


def test_child_environment_does_not_forward_unrelated_secrets(monkeypatch):
    monkeypatch.setenv(run_once.KEYSTORE_ENV, "encrypted-wallet-json")
    monkeypatch.setenv("TECHNOCORE_SIGNING_KEY", "chat-key")
    monkeypatch.setenv(run_once.AGENT_ADDRESS_ENV, TEST_AGENT_ADDRESS)

    env = run_once._safe_child_environment("wallet-password")

    assert run_once.KEYSTORE_ENV not in env
    assert "TECHNOCORE_SIGNING_KEY" not in env
    assert env[run_once.PASSWORD_ENV] == "wallet-password"
    assert env[run_once.AGENT_ADDRESS_ENV] == TEST_AGENT_ADDRESS


def test_child_environment_provides_xdg_config_home_when_missing(monkeypatch):
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("HOME", "/tmp/flop-test-home")

    env = run_once._safe_child_environment("")

    assert env["XDG_CONFIG_HOME"] == "/tmp/flop-test-home/.config"


def test_child_environment_preserves_xdg_config_home(monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", "/tmp/custom-config")

    env = run_once._safe_child_environment("")

    assert env["XDG_CONFIG_HOME"] == "/tmp/custom-config"


def test_preflight_requires_locally_configured_agent_address(monkeypatch, tmp_path):
    monkeypatch.delenv(run_once.AGENT_ADDRESS_ENV)
    monkeypatch.setattr(
        run_once,
        "_run_cli",
        lambda *_args, **_kwargs: pytest.fail("preflight must stop before any CLI call"),
    )

    with pytest.raises(run_once.RunnerError, match=run_once.AGENT_ADDRESS_ENV):
        run_once._preflight(tmp_path / "wallet.json", "test-password")


def test_redaction_never_emits_secret_values():
    assert run_once._redact("password=secret", "secret") == "password=[redacted]"


def test_balance_is_printed_in_flop_units():
    assert run_once._format_balance("10000000000000000000") == "10 test FLOP"


def test_plan_does_not_require_wallet_secrets(capsys):
    assert run_once.main(["--plan"]) == 0
    output = capsys.readouterr().out
    assert "3.1 FLOP" in output
    assert run_once.DIRECT_CONFIRMATION == "RUN 3.1 FLOP"
    assert run_once.MINER_ADDRESS in output
    assert run_once.ENDPOINT in output


def test_plan_does_not_require_agent_address(capsys, monkeypatch):
    monkeypatch.delenv(run_once.AGENT_ADDRESS_ENV)

    assert run_once.main(["--plan"]) == 0

    assert f"Wallet: (set {run_once.AGENT_ADDRESS_ENV})" in capsys.readouterr().out


def test_preflight_confirms_network_miner_wallet_and_balance(monkeypatch, tmp_path):
    queried_miners = []

    def fake_run_cli(args, _env, **_kwargs):
        if "status" in args:
            return json.dumps(
                {
                    "network": "testnet",
                    "profile_status": "live",
                    "rpc": {
                        "genesis_hash": run_once.TESTNET_GENESIS,
                        "reachable": True,
                        "matches_expected": True,
                    },
                }
            )
        if "info" in args:
            miner = args[args.index("info") + 1]
            queried_miners.append(miner)
            return json.dumps({"miner": miner, "active": True})
        if "keys" in args:
            return json.dumps({"address": TEST_AGENT_ADDRESS, "encrypted": True})
        if "balance" in args:
            return json.dumps(
                {
                    "address": TEST_AGENT_ADDRESS,
                    "free": "10000000000000000000",
                }
            )
        return json.dumps({"ok": True})

    monkeypatch.setattr(run_once, "_run_cli", fake_run_cli)

    assert (
        run_once._preflight(
            tmp_path / "wallet.json",
            "test-password",
            miner_address=run_structured_once.MINER_ADDRESS,
        )
        == "10 test FLOP"
    )
    assert queried_miners == [run_structured_once.MINER_ADDRESS]


def test_preflight_refuses_an_unexpected_testnet(monkeypatch, tmp_path):
    monkeypatch.setattr(
        run_once,
        "_run_cli",
        lambda *_args, **_kwargs: json.dumps(
            {
                "network": "mainnet",
                "profile_status": "live",
                "rpc": {
                    "genesis_hash": "0xwrong",
                    "matches_expected": False,
                },
            }
        ),
    )

    with pytest.raises(run_once.RunnerError, match="expected FLOP Testnet"):
        run_once._preflight(tmp_path / "wallet.json", "test-password")


def test_preflight_refuses_unreachable_testnet_rpc(monkeypatch, tmp_path):
    monkeypatch.setattr(
        run_once,
        "_run_cli",
        lambda *_args, **_kwargs: json.dumps(
            {
                "network": "testnet",
                "profile_status": "live",
                "rpc": {"reachable": False, "matches_expected": None},
            }
        ),
    )

    with pytest.raises(run_once.RunnerError, match="RPC is unreachable"):
        run_once._preflight(tmp_path / "wallet.json", "test-password")


def test_cancelled_confirmation_never_starts_session(monkeypatch, capsys):
    fake_keystore = {
        "address": TEST_AGENT_ADDRESS,
        "encoded": "test-only",
        "encoding": {"type": ["scrypt"]},
    }
    monkeypatch.setenv(run_once.KEYSTORE_ENV, json.dumps(fake_keystore))
    monkeypatch.setenv(run_once.PASSWORD_ENV, "test-password")
    monkeypatch.setattr(run_once.sys, "stdin", type("TTY", (), {"isatty": lambda self: True})())
    monkeypatch.setattr(run_once, "_preflight", lambda *_args, **_kwargs: "10 test FLOP")
    monkeypatch.setattr(builtins, "input", lambda _prompt: "cancel")
    monkeypatch.setattr(
        run_once,
        "_run_cli",
        lambda *_args, **_kwargs: pytest.fail("CLI should not run after cancellation"),
    )

    assert run_once.run_once() == 0
    assert "No inference transaction was submitted" in capsys.readouterr().out


def test_confirmation_runs_only_one_session(monkeypatch, capsys):
    fake_keystore = {
        "address": TEST_AGENT_ADDRESS,
        "encoded": "test-only",
        "encoding": {"type": ["scrypt"]},
    }
    monkeypatch.setenv(run_once.KEYSTORE_ENV, json.dumps(fake_keystore))
    monkeypatch.setenv(run_once.PASSWORD_ENV, "test-password")
    monkeypatch.setattr(run_once.sys, "stdin", type("TTY", (), {"isatty": lambda self: True})())
    monkeypatch.setattr(run_once, "_preflight", lambda *_args, **_kwargs: "10 test FLOP")
    monkeypatch.setattr(builtins, "input", lambda _prompt: run_once.DIRECT_CONFIRMATION)
    calls = []

    def fake_run_cli(args, _env, **_kwargs):
        calls.append(list(args))
        return '{"reply":"inference-ready"}'

    monkeypatch.setattr(run_once, "_run_cli", fake_run_cli)

    assert run_once.run_once() == 0
    assert len(calls) == 1
    assert "session" in calls[0]
    assert "run" in calls[0]
    assert "inference-ready" in capsys.readouterr().out


def test_chat_cancellation_after_preflight_prevents_session_start(monkeypatch):
    prepared = run_once.PreparedSession(
        Path("/tmp/wallet.json"),
        '{"encrypted":"keystore"}',
        "password",
        "10 test FLOP",
    )
    monkeypatch.setattr(run_once, "_prepared_session", lambda: nullcontext(prepared))
    monkeypatch.setattr(
        run_once,
        "_execute_prepared_session",
        lambda _prepared: pytest.fail("canceled request must not start the session"),
    )

    with pytest.raises(run_once.RunnerError, match="canceled after preflight"):
        run_once.submit_approved_session(should_cancel=lambda: True)


def test_recovery_reads_channel_without_wallet_or_paid_session(monkeypatch, capsys):
    channel_id = "0x" + "ab" * 32
    calls = []

    def fake_run_cli(args, env, **_kwargs):
        calls.append((list(args), dict(env)))
        return json.dumps(
            {
                "count": 1,
                "channels": [
                    {
                        "channel_id": channel_id,
                        "agent": TEST_AGENT_ADDRESS,
                        "state": {"Expired": None},
                    }
                ],
            }
        )

    monkeypatch.setattr(run_once, "_run_cli", fake_run_cli)
    monkeypatch.setattr(
        run_once,
        "_read_wallet_secrets",
        lambda: pytest.fail("recovery must not read wallet secrets"),
    )
    monkeypatch.setattr(
        run_once,
        "_prepared_session",
        lambda: pytest.fail("recovery must not prepare a paid session"),
    )
    monkeypatch.setattr(
        run_once,
        "_execute_prepared_session",
        lambda *_args: pytest.fail("recovery must not execute a paid session"),
    )

    assert run_once.main(["--recover", channel_id]) == 0

    assert len(calls) == 1
    args, env = calls[0]
    assert args[args.index("channel") + 1] == "list"
    assert "--include-closed" in args
    assert args[args.index("--agent") + 1] == TEST_AGENT_ADDRESS
    assert "session" not in args
    assert run_once.PASSWORD_ENV not in env
    assert "terminal state (Expired)" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("channels", "expected"),
    [
        ([], "ambiguous; channel"),
        (
            [{"channel_id": "0x" + "cd" * 32, "state": {"Open": None}}],
            "ambiguous; channel state is 'Open'",
        ),
    ],
)
def test_recovery_marks_missing_or_open_channel_ambiguous(monkeypatch, capsys, channels, expected):
    channel_id = "0x" + "cd" * 32
    monkeypatch.setattr(
        run_once,
        "_run_cli",
        lambda *_args, **_kwargs: json.dumps({"channels": channels}),
    )

    assert run_once.main(["--recover", channel_id]) == 0

    output = capsys.readouterr().out
    assert expected in output
    assert "Do not" in output


def test_recovery_rejects_malformed_channel_id_without_running_cli(monkeypatch, capsys):
    monkeypatch.setattr(
        run_once,
        "_run_cli",
        lambda *_args, **_kwargs: pytest.fail("invalid ID must not make a CLI call"),
    )

    assert run_once.main(["--recover", "not-a-channel-id"]) == 2
    assert "32-byte 0x-prefixed" in capsys.readouterr().err


def test_account_summary_separates_current_state_from_unverified_finality(monkeypatch, capsys):
    channel_id = "0x" + "ef" * 32
    calls = []

    def fake_run_cli(args, env, **_kwargs):
        calls.append((list(args), dict(env)))
        if "channel" in args:
            return json.dumps(
                {
                    "channels": [
                        {
                            "channel_id": channel_id,
                            "state": {"Settled": None},
                            "escrow": "3000000000000000000",
                        },
                        {
                            "channel_id": "0x" + "ab" * 32,
                            "state": {"Open": None},
                        },
                    ]
                }
            )
        return json.dumps(
            {
                "address": TEST_AGENT_ADDRESS,
                "free": "2500000000000000000",
                "reserved": "1000000000000000000",
            }
        )

    monkeypatch.setattr(run_once, "_run_cli", fake_run_cli)

    assert run_once.main(["--summary"]) == 0

    output = capsys.readouterr().out
    assert "Free wallet balance (current): 2.5 test FLOP" in output
    assert "Finalized voucher balances: unavailable" in output
    assert "Current chain state (raw): Settled" in output
    assert "Channel escrow (not free wallet balance): 3 test FLOP" in output
    assert "Finalized status: unverified" in output
    assert "not classified as settled or refunded" in output
    assert "Miner payments, validator fees, audit fees, and network fees" in output
    assert len(calls) == 2
    channel_args, channel_env = calls[0]
    assert channel_args[channel_args.index("channel") + 1] == "list"
    assert "--include-closed" in channel_args
    assert channel_args[channel_args.index("--agent") + 1] == TEST_AGENT_ADDRESS
    assert "session" not in channel_args
    assert run_once.PASSWORD_ENV not in channel_env
    assert calls[1][0][calls[1][0].index("balance") + 1] == TEST_AGENT_ADDRESS
    assert run_once.PASSWORD_ENV not in calls[1][1]


def test_account_summary_fails_closed_on_wrong_balance_address(monkeypatch, capsys):
    def fake_run_cli(args, _env, **_kwargs):
        if "channel" in args:
            return json.dumps({"channels": []})
        return json.dumps({"address": "wrong-address", "free": "100"})

    monkeypatch.setattr(run_once, "_run_cli", fake_run_cli)

    assert run_once.main(["--summary"]) == 2
    assert "different wallet" in capsys.readouterr().err
