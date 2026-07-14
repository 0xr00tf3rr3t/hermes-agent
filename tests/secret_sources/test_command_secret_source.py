"""Tests for the ``command`` secret source.

These exercise the REAL resolution path: real helper scripts / python
one-liners run through the shared ``run_secret_cli`` (argv list, no
shell), a real ``CommandSource.fetch()`` returning a ``FetchResult``, and
full ``apply_all`` orchestration alongside the other bundled sources.

Security invariants under test (the review objection this rework fixes):

* the helper is exec'd from an argv LIST — never ``shell=True`` / ``/bin/sh
  -c`` — so shell metacharacters in argv are inert data;
* the helper does NOT receive the full environment: a sentinel secret in
  the parent env is invisible unless explicitly allowlisted via
  ``allow_env``  — THIS is the argv-only / minimal-env proof;
* cross-key misroute guard: a mapped helper emitting a DIFFERENT key's
  dotenv line never leaks as the wanted key's value;
* base64 '=' padding is not misclassified as a dotenv line;
* every failure mode (timeout, non-zero exit, spawn failure, string argv)
  degrades to a ``FetchResult`` with the right ``ErrorKind``, never raises.

NOTE: tests assert on key NAMES and presence — never log secret values.
"""

from __future__ import annotations

import os
import stat
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent.secret_sources.base import ErrorKind, FetchResult  # noqa: E402
from agent.secret_sources.command import (  # noqa: E402
    CommandSource,
    parse_secret_output,
    unquote_dotenv_value,
)
from agent.secret_sources import registry as reg  # noqa: E402
from tests.secret_sources.conformance import SecretSourceConformance  # noqa: E402


pytestmark = pytest.mark.skipif(
    os.name == "nt", reason="helper scripts in these tests assume a POSIX shell shebang"
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write_helper(tmp_path: Path, body: str, name: str = "helper.sh") -> Path:
    """Write a real executable helper script and return its path."""
    script = tmp_path / name
    script.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return script


# A python one-liner argv that dumps the child's whole environment as a
# KEY=VALUE dotenv blob — used to prove the minimal-env posture.
_ENV_DUMP_ARGV = [
    sys.executable,
    "-c",
    "import os;print('\\n'.join(f'{k}={v}' for k, v in os.environ.items()))",
]


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    """Start each test with a clean registry and no leftover test keys."""
    reg._reset_registry_for_tests()
    for key in ("CMDTEST_API_KEY", "CMDTEST_TOKEN", "CMDTEST_OTHER_KEY",
                "CMDTEST_SENTINEL"):
        monkeypatch.delenv(key, raising=False)
    yield
    reg._reset_registry_for_tests()


# ---------------------------------------------------------------------------
# Parsing semantics (pure functions, ported from the desktop TS provider)
# ---------------------------------------------------------------------------


def test_unquote_strips_one_layer_of_matching_quotes():
    assert unquote_dotenv_value('"abc"') == "abc"
    assert unquote_dotenv_value("'abc'") == "abc"
    assert unquote_dotenv_value('""') == ""
    assert unquote_dotenv_value('"') == '"'  # lone quote left intact
    assert unquote_dotenv_value("  plain  ") == "plain"


def test_parse_base64_padding_not_misclassified_as_dotenv():
    # "dGVzdA==" looks env-shaped (key `dGVzdA`, value `=`) but is a bare
    # base64 secret and must round-trip unchanged.
    assert parse_secret_output("dGVzdA==\n", "CMDTEST_API_KEY") == "dGVzdA=="


def test_parse_cross_key_misroute_resolves_none():
    # A single env-shaped line for a NON-matching key with a non-trivial value
    # part is a misrouted dotenv entry → None, never another key's value.
    assert parse_secret_output(
        "CMDTEST_OTHER_KEY=realvalue\n", "CMDTEST_API_KEY"
    ) is None


def test_parse_whitespace_only_resolves_none():
    assert parse_secret_output("   \n\t\n", "CMDTEST_API_KEY") is None
    assert parse_secret_output('CMDTEST_API_KEY="  "\n', "CMDTEST_API_KEY") is None


def test_parse_multikey_dump_without_wanted_key_resolves_none():
    out = "A_KEY=1\nB_KEY=2\n"
    assert parse_secret_output(out, "CMDTEST_API_KEY") is None


# ---------------------------------------------------------------------------
# Identity / schema
# ---------------------------------------------------------------------------


def test_identity():
    src = CommandSource()
    assert src.name == "command"
    assert src.shape == "bulk"
    assert src.scheme is None


def test_override_existing_defaults_true():
    src = CommandSource()
    assert src.override_existing({}) is True
    assert src.override_existing({"override_existing": False}) is False


def test_fetch_timeout_budget_scales_with_calls():
    src = CommandSource()
    # bulk-only: one call, ~timeout + buffer.
    assert src.fetch_timeout_seconds({"argv": ["x"], "timeout_seconds": 4}) == 9.0
    # three mapped entries + bulk = 4 calls.
    cfg = {
        "argv": ["x"],
        "env": {"A": ["a"], "B": ["b"], "C": ["c"]},
        "timeout_seconds": 4,
    }
    assert src.fetch_timeout_seconds(cfg) == 4 * 4 + 5.0


# ---------------------------------------------------------------------------
# Bulk mode
# ---------------------------------------------------------------------------


def test_bulk_multikey_dotenv_all_keys_contributed(tmp_path):
    helper = _write_helper(
        tmp_path,
        "cat <<'EOF'\n"
        "# tmpfs vault dump\n"
        "CMDTEST_API_KEY=sk-from-blob\n"
        "CMDTEST_TOKEN='tok-quoted'\n"
        "EOF",
    )
    result = CommandSource().fetch(
        {"enabled": True, "argv": [str(helper)]}, tmp_path
    )
    assert result.ok
    assert result.secrets == {
        "CMDTEST_API_KEY": "sk-from-blob",
        "CMDTEST_TOKEN": "tok-quoted",
    }


def test_bulk_string_argv_is_misconfig_not_shelled(tmp_path):
    # A string argv must be treated as misconfiguration — never shlex-split
    # and shelled.  If it WERE shelled, `touch` would create the canary.
    canary = tmp_path / "pwned.canary"
    result = CommandSource().fetch(
        {"enabled": True, "argv": f"touch {canary}"}, tmp_path
    )
    assert not canary.exists(), "string argv was shelled — must be inert"
    assert result.error_kind is ErrorKind.NOT_CONFIGURED
    assert not result.secrets


# ---------------------------------------------------------------------------
# Mapped mode
# ---------------------------------------------------------------------------


def test_mapped_per_var_argv_correct_values(tmp_path):
    result = CommandSource().fetch(
        {
            "enabled": True,
            "env": {
                "CMDTEST_API_KEY": ["printf", "sk-mapped-1"],
                "CMDTEST_TOKEN": ["printf", "tok-mapped-2"],
            },
        },
        tmp_path,
    )
    assert result.ok
    assert result.secrets == {
        "CMDTEST_API_KEY": "sk-mapped-1",
        "CMDTEST_TOKEN": "tok-mapped-2",
    }


def test_mapped_cross_key_misroute_guard(tmp_path):
    # A sloppy helper for CMDTEST_API_KEY prints a DIFFERENT key's line: the
    # value must NOT leak into CMDTEST_API_KEY.
    result = CommandSource().fetch(
        {
            "enabled": True,
            "env": {"CMDTEST_API_KEY": ["printf", "CMDTEST_OTHER_KEY=realvalue"]},
        },
        tmp_path,
    )
    assert "CMDTEST_API_KEY" not in result.secrets
    assert any("no usable value" in w for w in result.warnings)


def test_mapped_hostile_key_output_is_inert(tmp_path):
    # A hostile-looking bare value round-trips as inert DATA — parse never
    # executes it, and the argv list never reaches a shell.
    hostile = '"; rm -rf ~; echo "'
    result = CommandSource().fetch(
        {"enabled": True, "env": {"CMDTEST_API_KEY": ["printf", "%s", hostile]}},
        tmp_path,
    )
    assert result.secrets["CMDTEST_API_KEY"] == hostile


def test_mapped_string_value_is_misconfig_not_shelled(tmp_path):
    canary = tmp_path / "pwned.canary"
    result = CommandSource().fetch(
        {"enabled": True, "env": {"CMDTEST_API_KEY": f"touch {canary}"}},
        tmp_path,
    )
    assert not canary.exists()
    assert "CMDTEST_API_KEY" not in result.secrets
    assert any("argv list" in w for w in result.warnings)


# ---------------------------------------------------------------------------
# Both shapes present — mapped beats bulk
# ---------------------------------------------------------------------------


def test_mapped_beats_bulk_within_source(tmp_path):
    bulk = _write_helper(
        tmp_path,
        "printf 'CMDTEST_API_KEY=from-bulk\\nCMDTEST_TOKEN=tok-bulk\\n'",
    )
    result = CommandSource().fetch(
        {
            "enabled": True,
            "argv": [str(bulk)],
            "env": {"CMDTEST_API_KEY": ["printf", "from-mapped"]},
        },
        tmp_path,
    )
    assert result.ok
    # mapped entry wins the contested var; bulk-only var still contributed.
    assert result.secrets["CMDTEST_API_KEY"] == "from-mapped"
    assert result.secrets["CMDTEST_TOKEN"] == "tok-bulk"


# ---------------------------------------------------------------------------
# THE POINT: argv-only / minimal-env proof
# ---------------------------------------------------------------------------


def test_helper_never_sees_full_env_unless_allowlisted(tmp_path, monkeypatch):
    # A sentinel secret exists in the PARENT env but is not in allow_env: the
    # child (which dumps its whole environment) must NOT see it.
    monkeypatch.setenv("CMDTEST_SENTINEL", "leaked-secret-value")

    result = CommandSource().fetch(
        {"enabled": True, "argv": _ENV_DUMP_ARGV}, tmp_path
    )
    assert "CMDTEST_SENTINEL" not in result.secrets, (
        "parent-env secret leaked into the helper — full env was exported"
    )

    # And the allowlist is the ONLY way in — proving the test is meaningful
    # (not a false pass from the var simply being absent).
    allowed = CommandSource().fetch(
        {
            "enabled": True,
            "argv": _ENV_DUMP_ARGV,
            "allow_env": ["CMDTEST_SENTINEL"],
        },
        tmp_path,
    )
    assert allowed.secrets.get("CMDTEST_SENTINEL") == "leaked-secret-value"


def test_argv_metacharacters_are_inert_no_shell(tmp_path):
    # If argv went through a shell, `$(...)`/`;`/`&&` would execute.  As an
    # argv list they are literal arguments printed verbatim.
    canary = tmp_path / "pwned.canary"
    payload = f"$(touch {canary}); literal"
    result = CommandSource().fetch(
        {"enabled": True, "env": {"CMDTEST_API_KEY": ["printf", "%s", payload]}},
        tmp_path,
    )
    assert not canary.exists(), "argv was interpreted by a shell"
    assert result.secrets["CMDTEST_API_KEY"] == payload


# ---------------------------------------------------------------------------
# Failure modes → FetchResult with correct ErrorKind, never raises
# ---------------------------------------------------------------------------


def test_timeout_degrades_to_timeout_kind(tmp_path):
    helper = _write_helper(tmp_path, "sleep 30")
    start = time.monotonic()
    result = CommandSource().fetch(
        {"enabled": True, "argv": [str(helper)], "timeout_seconds": 1}, tmp_path
    )
    elapsed = time.monotonic() - start
    assert elapsed < 6.0, f"helper not killed in time (took {elapsed:.1f}s)"
    assert not result.ok
    assert result.error_kind is ErrorKind.TIMEOUT
    assert not result.secrets


def test_nonzero_exit_degrades_no_raise(tmp_path):
    helper = _write_helper(tmp_path, "echo 'oops secret-ish stderr' >&2\nexit 3")
    result = CommandSource().fetch(
        {"enabled": True, "argv": [str(helper)]}, tmp_path
    )
    assert not result.ok
    assert not result.secrets
    # Structured message only — the helper's stderr is not the whole story,
    # and exit code is surfaced.
    assert "exited 3" in (result.error or "")


def test_spawn_failure_is_binary_missing(tmp_path):
    missing = str(tmp_path / "no-such-helper-xyz")
    result = CommandSource().fetch(
        {"enabled": True, "argv": [missing]}, tmp_path
    )
    assert not result.ok
    assert result.error_kind is ErrorKind.BINARY_MISSING


def test_mapped_one_bad_entry_does_not_sink_the_rest(tmp_path):
    result = CommandSource().fetch(
        {
            "enabled": True,
            "env": {
                "CMDTEST_API_KEY": ["printf", "sk-good"],
                "CMDTEST_TOKEN": [str(tmp_path / "missing-helper")],
            },
        },
        tmp_path,
    )
    assert result.secrets == {"CMDTEST_API_KEY": "sk-good"}
    assert result.ok  # partial success is not a hard error
    assert any("CMDTEST_TOKEN" in w for w in result.warnings)


def test_enabled_but_unconfigured_is_not_configured(tmp_path):
    result = CommandSource().fetch({"enabled": True}, tmp_path)
    assert result.error_kind is ErrorKind.NOT_CONFIGURED
    assert not result.secrets


def test_fetch_never_raises_on_malformed_config(tmp_path):
    for cfg in ({}, {"enabled": True}, {"enabled": True, "env": "not-a-dict"},
                {"enabled": True, "argv": 123},
                {"enabled": True, "timeout_seconds": "bogus", "argv": ["x"]},
                None):
        result = CommandSource().fetch(
            cfg if isinstance(cfg, dict) else {}, tmp_path
        )
        assert isinstance(result, FetchResult)


# ---------------------------------------------------------------------------
# Registration + orchestrated coexistence
# ---------------------------------------------------------------------------


def test_command_registered_after_ensure_builtins():
    reg._ensure_builtin_sources()
    names = [s.name for s in reg.list_sources()]
    assert "command" in names


def test_coexistence_mapped_beats_bulk_beats_env(tmp_path, monkeypatch):
    """command (bulk-tier) + onepassword (mapped) + .env, composed by apply_all.

    onepassword is a real mapped source; command contributes a bulk blob.
    Expected: mapped (onepassword) beats bulk (command) beats .env.
    """
    import agent.secret_sources.onepassword as op

    monkeypatch.setattr(op, "find_op", lambda *_a, **_kw: Path("/fake/op"))
    monkeypatch.setattr(
        op, "fetch_onepassword_secrets",
        lambda **kw: ({"SHARED_KEY": "from-1password"}, []),
    )

    bulk = _write_helper(
        tmp_path,
        "printf 'SHARED_KEY=from-command\\nCMD_ONLY=cmd-val\\n'",
    )

    reg.register_source(op.OnePasswordSource())
    reg.register_source(CommandSource())

    env = {"DOTENV_ONLY": "from-dotenv", "SHARED_KEY": "stale-dotenv"}
    report = reg.apply_all(
        {
            "sources": ["command", "onepassword"],  # command listed first…
            "command": {"enabled": True, "argv": [str(bulk)]},
            "onepassword": {"enabled": True,
                            "env": {"SHARED_KEY": "op://V/I/F"}},
        },
        tmp_path, environ=env,
    )
    # mapped onepassword wins the contested var over bulk command…
    assert env["SHARED_KEY"] == "from-1password"
    assert report.provenance["SHARED_KEY"].source == "onepassword"
    # …command's bulk-only var still lands (overrides stale? no — new var).
    assert env["CMD_ONLY"] == "cmd-val"
    assert report.provenance["CMD_ONLY"].source == "command"
    assert report.conflicts  # the shadowed command claim is surfaced


def test_coexistence_command_overrides_stale_env(tmp_path):
    """command's override_existing default (True) beats a stale .env line."""
    bulk = _write_helper(tmp_path, "printf 'CMDTEST_API_KEY=fresh\\n'")
    reg.register_source(CommandSource())
    env = {"CMDTEST_API_KEY": "stale"}
    reg.apply_all(
        {"command": {"enabled": True, "argv": [str(bulk)]}},
        tmp_path, environ=env,
    )
    assert env["CMDTEST_API_KEY"] == "fresh"


# ---------------------------------------------------------------------------
# Conformance kit
# ---------------------------------------------------------------------------


class TestCommandConformance(SecretSourceConformance):
    @pytest.fixture
    def source(self):
        return CommandSource()
