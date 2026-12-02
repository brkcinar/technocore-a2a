"""Run one explicitly confirmed, wallet-paid FLOP Testnet inference session."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path

CLI_VERSION = "0.10.5"
TESTNET_GENESIS = "0x918abd58fb16306b30ef3886514cfaebffecb4de43e82b6f8ec4795c43cfd800"
KEYSTORE_ENV = "FLOP_TESTNET_KEYSTORE_JSON"
PASSWORD_ENV = "FLOP_TESTNET_KEYSTORE_PASSWORD"
AGENT_ADDRESS_ENV = "FLOP_TESTNET_AGENT_ADDRESS"
MINER_ADDRESS = "5E7UL5m78rSv2wkbijywrbCL94sE1NswpVCTtYT4dRZZtEA5"
ENDPOINT = "https://antju2.5-am.fr"
MODEL = "qwen/qwen3-14b"
ESCROW_FLOP = Decimal("3")
FLOP_DECIMALS = 18
CONFIRMATION = f"RUN {ESCROW_FLOP} FLOP"
DIRECT_ESCROW_FLOP = Decimal("3.1")
DIRECT_CONFIRMATION = f"RUN {DIRECT_ESCROW_FLOP} FLOP"
PROMPT = "Reply with exactly: inference-ready."


class RunnerError(Exception):
    """A safe preflight or invocation failure."""


def expected_agent_address() -> str:
    """Read the public wallet address from local configuration, never source code."""
    address = os.environ.get(AGENT_ADDRESS_ENV, "").strip()
    if not address:
        raise RunnerError(f"Set {AGENT_ADDRESS_ENV} to the funded Testnet wallet address.")
    return address


def _agent_address_for_plan() -> str:
    return os.environ.get(AGENT_ADDRESS_ENV, "").strip() or f"(set {AGENT_ADDRESS_ENV})"


def cli_prefix() -> list[str]:
    return [
        "npx",
        "--yes",
        "--package",
        f"@flop-labs/cli@{CLI_VERSION}",
        "flop",
        "--offline",
    ]


def session_arguments(
    keystore_path: Path,
    escrow_flop: Decimal = ESCROW_FLOP,
) -> list[str]:
    return [
        "--network",
        "testnet",
        "--keystore",
        str(keystore_path),
        "--password-env",
        PASSWORD_ENV,
        "session",
        "run",
        "--miner",
        MINER_ADDRESS,
        "--model",
        MODEL,
        "--prompt",
        PROMPT,
        "--max-flop",
        str(escrow_flop),
        "--max-tokens",
        "8",
        "--max-duration",
        "1200",
        "--via",
        "force",
        "--endpoint",
        ENDPOINT,
        "--json",
    ]


def _safe_child_environment(password: str) -> dict[str, str]:
    env = {
        name: os.environ[name]
        for name in (
            "PATH",
            "HOME",
            "TMPDIR",
            "TEMP",
            "TMP",
            "XDG_CACHE_HOME",
            "XDG_CONFIG_HOME",
            AGENT_ADDRESS_ENV,
        )
        if name in os.environ
    }
    home = Path(env.get("HOME", str(Path.home())))
    env.setdefault("XDG_CONFIG_HOME", str(home / ".config"))
    if password:
        env[PASSWORD_ENV] = password
    return env


def _redact(text: str, *secret_values: str) -> str:
    for secret in secret_values:
        if secret:
            text = text.replace(secret, "[redacted]")
    return text


def _run_cli(
    args: Sequence[str],
    env: dict[str, str],
    *,
    timeout: int | None = 90,
    secret_values: tuple[str, ...] = (),
) -> str:
    try:
        result = subprocess.run(
            [*cli_prefix(), *args],
            check=False,
            capture_output=True,
            cwd=Path(__file__).resolve().parents[2],
            env=env,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RunnerError(f"Could not complete the CLI check: {exc}") from exc

    output = _redact(
        "\n".join(part for part in (result.stdout, result.stderr) if part),
        *secret_values,
    )
    if result.returncode:
        raise RunnerError(output.strip() or f"FLOP CLI exited with {result.returncode}.")
    return result.stdout.strip()


def _read_wallet_secrets() -> tuple[str, str]:
    wallet_json = os.environ.get(KEYSTORE_ENV, "")
    password = os.environ.get(PASSWORD_ENV, "")
    missing = [
        name for name, value in ((KEYSTORE_ENV, wallet_json), (PASSWORD_ENV, password)) if not value
    ]
    if missing:
        raise RunnerError("Configure these wallet secrets before running: " + ", ".join(missing))
    try:
        keystore = json.loads(wallet_json)
    except json.JSONDecodeError as exc:
        raise RunnerError(f"{KEYSTORE_ENV} must contain the encrypted JSON export.") from exc
    if not isinstance(keystore, dict) or not {
        "address",
        "encoded",
        "encoding",
    }.issubset(keystore):
        raise RunnerError(f"{KEYSTORE_ENV} is not a Polkadot.js JSON keystore export.")
    return wallet_json, password


def _decode_object(output: str, label: str) -> dict[str, object]:
    try:
        value = json.loads(output)
    except json.JSONDecodeError as exc:
        raise RunnerError(f"The CLI returned invalid JSON while checking {label}.") from exc
    if not isinstance(value, dict):
        raise RunnerError(f"The CLI returned an unexpected result while checking {label}.")
    return value


def _write_private_keystore(wallet_json: str, directory: Path) -> Path:
    path = directory / "wallet.json"
    path.write_text(wallet_json, encoding="utf-8")
    path.chmod(0o600)
    return path


@dataclass(frozen=True)
class PreparedSession:
    wallet_path: Path
    wallet_json: str
    password: str
    balance: str


@contextmanager
def _prepared_session(
    escrow_flop: Decimal = ESCROW_FLOP,
    *,
    miner_address: str = MINER_ADDRESS,
) -> Iterator[PreparedSession]:
    expected_agent_address()
    wallet_json, password = _read_wallet_secrets()
    with tempfile.TemporaryDirectory(prefix="flop-testnet-agent-") as temp_dir:
        directory = Path(temp_dir)
        directory.chmod(0o700)
        wallet_path = _write_private_keystore(wallet_json, directory)
        balance = _preflight(
            wallet_path,
            password,
            wallet_json,
            escrow_flop,
            miner_address=miner_address,
        )
        yield PreparedSession(wallet_path, wallet_json, password, balance)


def _execute_prepared_session(
    prepared: PreparedSession,
    escrow_flop: Decimal = ESCROW_FLOP,
) -> str:
    return _run_cli(
        session_arguments(prepared.wallet_path, escrow_flop),
        _safe_child_environment(prepared.password),
        timeout=None,
        secret_values=(prepared.wallet_json, prepared.password),
    )


def submit_approved_session(
    *,
    should_cancel: Callable[[], bool] | None = None,
) -> tuple[str, str]:
    """Preflight and submit exactly one fixed session after the caller approves it."""
    with _prepared_session() as prepared:
        if should_cancel is not None and should_cancel():
            raise RunnerError("The request was canceled after preflight; no session was started.")
        return prepared.balance, _execute_prepared_session(prepared)


def _format_balance(raw: str) -> str:
    amount = Decimal(raw) / (Decimal(10) ** FLOP_DECIMALS)
    return f"{amount.normalize():f} test FLOP"


def _preflight(
    wallet_path: Path,
    password: str,
    wallet_json: str = "",
    escrow_flop: Decimal = ESCROW_FLOP,
    *,
    miner_address: str = MINER_ADDRESS,
) -> str:
    env = _safe_child_environment(password)
    secret_values = (password, wallet_json)
    expected_address = expected_agent_address()
    network_status = _decode_object(
        _run_cli(
            [
                "--network",
                "testnet",
                "network",
                "status",
                "--json",
            ],
            env,
            secret_values=secret_values,
        ),
        "the Testnet identity",
    )
    rpc_status = network_status.get("rpc")
    if network_status.get("network") != "testnet" or network_status.get("profile_status") != "live":
        raise RunnerError("The CLI could not verify the expected FLOP Testnet.")
    if not isinstance(rpc_status, dict) or rpc_status.get("reachable") is not True:
        raise RunnerError("The FLOP Testnet RPC is unreachable; no session was submitted.")
    if (
        rpc_status.get("matches_expected") is not True
        or rpc_status.get("genesis_hash") != TESTNET_GENESIS
    ):
        raise RunnerError("The CLI could not verify the expected FLOP Testnet.")

    miner_info = _decode_object(
        _run_cli(
            [
                "--network",
                "testnet",
                "info",
                miner_address,
                "--json",
            ],
            env,
            secret_values=secret_values,
        ),
        "the miner",
    )
    if miner_info.get("miner") != miner_address or miner_info.get("active") is not True:
        raise RunnerError("The selected miner is not active on Testnet.")

    if not _run_cli(
        ["--network", "testnet", "health", "--json"],
        env,
        secret_values=secret_values,
    ):
        raise RunnerError("The Testnet health check returned no result.")

    inspected = _decode_object(
        _run_cli(
            ["keys", "inspect", "--json", str(wallet_path)],
            env,
            secret_values=secret_values,
        ),
        "the wallet",
    )
    if inspected.get("encrypted") is not True:
        raise RunnerError("The exported wallet must be encrypted.")
    address = inspected.get("address")
    if address != expected_address:
        raise RunnerError(
            f"The exported wallet does not match {AGENT_ADDRESS_ENV} "
            f"({address!r}). No transaction was submitted."
        )

    balance = _decode_object(
        _run_cli(
            [
                "--network",
                "testnet",
                "balance",
                expected_address,
                "--json",
            ],
            env,
            secret_values=secret_values,
        ),
        "the wallet balance",
    )
    if balance.get("address") != expected_address:
        raise RunnerError("The balance response was for a different wallet.")
    try:
        free_raw = int(str(balance["free"]))
    except (KeyError, ValueError) as exc:
        raise RunnerError("The balance response did not include a valid free balance.") from exc
    if free_raw < int(escrow_flop * (10**FLOP_DECIMALS)):
        raise RunnerError(
            f"The wallet balance is below the {escrow_flop} FLOP escrow, before network fees."
        )
    return _format_balance(str(free_raw))


def _print_plan(escrow_flop: Decimal = ESCROW_FLOP) -> None:
    print("One FLOP Testnet inference session")
    print(f"Wallet: {_agent_address_for_plan()}")
    print(f"Miner: {MINER_ADDRESS}")
    print(f"Endpoint: {ENDPOINT}")
    print(f"Model: {MODEL}")
    print(f"Prompt: {PROMPT}")
    print("Maximum output: 8 tokens; session duration: 20 minutes.")
    print(f"Escrow: {escrow_flop} FLOP; cooperative close can pay the miner all of it.")
    print("Network fees are additional. No background or automatic runs are configured.")


def _channel_state(channel: dict[str, object]) -> str:
    raw_state = channel.get("state")
    if isinstance(raw_state, str):
        return raw_state
    if isinstance(raw_state, dict) and len(raw_state) == 1:
        return str(next(iter(raw_state)))
    return "unknown"


def _format_optional_flop(raw: object) -> str | None:
    try:
        return _format_balance(str(int(str(raw))))
    except (TypeError, ValueError):
        return None


def account_summary() -> int:
    """Print current channel states and free balance without claiming finality."""
    expected_address = expected_agent_address()
    env = _safe_child_environment("")
    channels_result = _decode_object(
        _run_cli(
            [
                "--network",
                "testnet",
                "channel",
                "list",
                "--agent",
                expected_address,
                "--include-closed",
                "--json",
            ],
            env,
        ),
        "the channel summary",
    )
    channels = channels_result.get("channels")
    if not isinstance(channels, list) or any(not isinstance(item, dict) for item in channels):
        raise RunnerError("The CLI returned an unexpected channel list.")

    balance = _decode_object(
        _run_cli(
            [
                "--network",
                "testnet",
                "balance",
                expected_address,
                "--json",
            ],
            env,
        ),
        "the wallet balance",
    )
    if balance.get("address") != expected_address:
        raise RunnerError("The balance response was for a different wallet.")
    try:
        free_raw = str(int(str(balance["free"])))
    except (KeyError, ValueError) as exc:
        raise RunnerError("The balance response did not include a valid free balance.") from exc

    print("FLOP Testnet account summary")
    print(f"Wallet: {expected_address}")
    print(f"Free wallet balance (current): {_format_balance(free_raw)}")
    print("Finalized voucher balances: unavailable from the account/channel listing.")
    print("Finalized inference spend: not calculated without matching finalized evidence.")
    print(
        "Miner payments, validator fees, audit fees, and network fees: "
        "unavailable without matching finalized settlement evidence."
    )

    if not channels:
        print("\nNo channels were returned for this wallet.")
        return 0

    print("\nChannels")
    for channel in sorted(channels, key=lambda item: str(item.get("channel_id", ""))):
        channel_id = channel.get("channel_id", "unknown")
        state = _channel_state(channel)
        print(f"- {channel_id}")
        print(f"  Current chain state (raw): {state}")
        escrow = _format_optional_flop(channel.get("escrow"))
        if escrow is not None:
            print(f"  Channel escrow (not free wallet balance): {escrow}")
        print("  Finalized status: unverified; this listing is not a finalized event proof.")
        print("  Settlement/refund outcome: unverified; not classified as settled or refunded.")
    print(
        "\nA terminal state in this current view does not prove a finalized payment "
        "or refund. Use --recover <channel-id> and reconcile matching finalized "
        "events before treating a channel as settled."
    )
    return 0


def recover_session(channel_id: str) -> int:
    """Inspect a reported channel using chain reads only; never submit a transaction."""
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", channel_id):
        raise RunnerError("A channel ID must be a 32-byte 0x-prefixed hexadecimal value.")
    expected_address = expected_agent_address()

    output = _run_cli(
        [
            "--network",
            "testnet",
            "channel",
            "list",
            "--agent",
            expected_address,
            "--include-closed",
            "--json",
        ],
        _safe_child_environment(""),
    )
    result = _decode_object(output, "the channel status")
    channels = result.get("channels")
    if not isinstance(channels, list):
        raise RunnerError("The CLI returned an unexpected channel list.")

    matches = [
        channel
        for channel in channels
        if isinstance(channel, dict)
        and isinstance(channel.get("channel_id"), str)
        and channel["channel_id"].casefold() == channel_id.casefold()
    ]
    if len(matches) != 1:
        if not matches:
            print(f"Recovery status: ambiguous; channel {channel_id} was not found.")
            print(
                "A missing channel does not prove the original open failed or cannot still "
                "finalize. Do not start another paid session."
            )
            return 0
        raise RunnerError("The CLI returned duplicate entries for the requested channel ID.")

    channel = matches[0]
    state = _channel_state(channel)

    print(f"Channel record from the current Testnet view ({channel_id}):")
    print(json.dumps(channel, indent=2, sort_keys=True))
    print(f"Current on-chain state: {state}")
    print("Finalized status: unverified by this current-state query.")
    if state.casefold() in {"closed", "settled", "expired", "fraud", "refunded"}:
        print(
            f"Current chain view reports terminal state ({state}); "
            "finalized payment/refund outcome is not verified."
        )
        print(
            "This read does not verify the finalized terminal event or whether payment was "
            "made. Check the matching finalized event/extrinsic for the original request "
            "before considering another paid attempt."
        )
    else:
        print(f"Recovery status: ambiguous; channel state is {state!r}.")
        print("Do not retry while the channel is active, unknown, or not fully reconciled.")
    print("This recovery check submitted no transaction.")
    return 0


def run_once() -> int:
    if not sys.stdin.isatty():
        print("Run this from an interactive terminal; unattended runs are refused.")
        return 2
    try:
        with _prepared_session(DIRECT_ESCROW_FLOP) as prepared:
            _print_plan(DIRECT_ESCROW_FLOP)
            print(f"Current free balance: {prepared.balance}")
            print("The session is one-shot. Do not retry blindly if it reports a channel ID.")
            if (
                input(
                    f"Type {DIRECT_CONFIRMATION!r} to submit, or anything else to cancel: "
                ).strip()
                != DIRECT_CONFIRMATION
            ):
                print("Cancelled. No inference transaction was submitted.")
                return 0

            output = _execute_prepared_session(prepared, DIRECT_ESCROW_FLOP)
            print(output)
            return 0
    except RunnerError as exc:
        print(
            "Session stopped. If a channel ID is reported, reconcile it before another paid "
            f"attempt: {exc}",
            file=sys.stderr,
        )
        return 2


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments == ["--plan"]:
        _print_plan(DIRECT_ESCROW_FLOP)
        return 0
    if arguments == ["--summary"]:
        try:
            return account_summary()
        except RunnerError as exc:
            print(f"Account summary stopped safely: {exc}", file=sys.stderr)
            return 2
    if len(arguments) == 2 and arguments[0] == "--recover":
        try:
            return recover_session(arguments[1])
        except RunnerError as exc:
            print(f"Recovery check stopped safely: {exc}", file=sys.stderr)
            return 2
    if arguments:
        print(
            "Usage: python contrib/flop_inference_agent/run_once.py "
            "[--plan | --summary | --recover <channel-id>]"
        )
        return 2
    return run_once()


if __name__ == "__main__":
    raise SystemExit(main())
