"""``command`` secret source — resolve secrets via a user-configured helper CLI.

A registered :class:`~agent.secret_sources.base.SecretSource` that runs a
user-configured helper command and contributes the resulting
env-var-shaped secrets.  Typical helpers: ``keepassxc-cli`` against an
already-unlocked DB, ``secret-tool lookup``, ``pass show``, or a script
that ``cat``s a tmpfs env file.  The helper command comes from
``secrets.command`` in ``config.yaml`` — NEVER from ``.env`` (which holds
only secret values).

Two shapes, either or both selectable by config
-----------------------------------------------

* **Bulk** — ``secrets.command.argv`` is a list (e.g.
  ``["cat", "/run/user/1000/hermes-secrets.env"]``).  The helper runs ONCE
  and its stdout is parsed as a dotenv blob; every parsed ``KEY=VALUE``
  entry is contributed.  This is a ``"bulk"`` contribution — an implicit
  dump, the same intent as a Bitwarden project.

* **Mapped** — ``secrets.command.env`` maps ``ENV_VAR`` → an argv list.
  Each entry runs its own helper once and the helper's stdout (stripped)
  becomes that single secret's value.  These bindings are explicit, so
  they win over the bulk blob on any contested var.

Shape / precedence note
-----------------------
The orchestrator (:mod:`agent.secret_sources.registry`) keys precedence
off a single per-source ``shape`` class attribute, but this source can
carry BOTH a bulk blob and explicit mapped bindings at once.  It cannot
register as two shapes, so it declares ``shape = "bulk"`` and enforces
"mapped beats bulk" *inside* :meth:`fetch` — mapped entries are merged
last, overwriting any bulk key of the same name.  Relative to OTHER
sources, everything this source contributes is bulk-tier: an actual
mapped source (a 1Password ``env:`` map) still outranks it, which is the
correct ordering for an explicit per-var binding vs. a helper dump.

Subprocess safety (the whole point of this rework)
--------------------------------------------------
* Every helper runs via the shared
  :func:`~agent.secret_sources.base.run_secret_cli` — an argv LIST, never
  ``shell=True`` / ``/bin/sh -c``.
* argv comes from config as a list.  A config value that is a string (not
  a list) is a misconfiguration: it is warned about and skipped, NEVER
  ``shlex``-split into a shell string.
* The helper does NOT receive the full post-dotenv environment (which by
  startup holds every credential Hermes knows).  ``run_secret_cli`` passes
  only PATH/HOME/locale basics plus the auth/session var NAMES the user
  explicitly allowlists via ``secrets.command.allow_env``.
* :meth:`fetch` never raises and never prompts.  Every failure path
  returns a :class:`FetchResult` with ``error`` + an :class:`ErrorKind`;
  spawn failures / timeouts from ``run_secret_cli`` are caught and
  classified.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from agent.secret_sources.base import (
    DEFAULT_CLI_TIMEOUT_SECONDS,
    ErrorKind,
    FetchResult,
    SecretSource,
    is_valid_env_name,
    run_secret_cli,
)

__all__ = [
    "CommandSource",
    "parse_secret_output",
    "unquote_dotenv_value",
]

# Default per-helper CLI timeout (seconds) when the config section doesn't
# override it.  Helpers MUST be fast and NON-INTERACTIVE (an already-unlocked
# keyring, a tmpfs env file, `pass show`) — never something that prompts for a
# touch/PIN, which stdin=/dev/null in run_secret_cli would hang on anyway.
_DEFAULT_COMMAND_TIMEOUT = 10.0

# A line counts as a KEY=VALUE pair only when it matches an env-key shape
# before the '='.  Anchored; `.` does not cross newlines, so a multi-line blob
# never matches as a single "env-shaped" value.
_ENV_LINE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")


# ---------------------------------------------------------------------------
# Parsing — ported verbatim in spirit from the desktop TS provider.  These are
# pure functions with no I/O; the security-relevant guards (cross-key misroute,
# base64-padding disambiguation, whitespace-is-no-value) live here.
# ---------------------------------------------------------------------------


def unquote_dotenv_value(raw: str) -> str:
    """Strip a single layer of matching surrounding quotes from a dotenv value.

    Requires length >= 2 so a lone quote (``"``) is left intact rather than
    collapsing to empty, and ``""``/``''`` correctly yield an empty string.
    Shared by the single-value parser and the bulk map path so both unquote
    identically.
    """
    t = raw.strip()
    if len(t) >= 2 and (
        (t.startswith('"') and t.endswith('"'))
        or (t.startswith("'") and t.endswith("'"))
    ):
        return t[1:-1]
    return t


def parse_secret_output(stdout: str, wanted_key: str) -> Optional[str]:
    """Parse a per-var helper's stdout into that var's value.  Supports:

    * a bare value (single secret): the whole trimmed stdout is the value.
    * a dotenv blob (KEY=VALUE lines): parse them and return the entry for
      ``wanted_key`` only.

    Includes the cross-key misroute guard and the base64-padding
    disambiguation — a helper that prints a DIFFERENT key's line never
    leaks as ``wanted_key``'s value.  Returns None when there is no value
    for ``wanted_key`` (empty output, whitespace-only, or a misroute).
    """
    text = stdout.replace("\r\n", "\n")
    lines = text.split("\n")

    # 1. Exact dotenv match wins: scan for a `wanted_key=...` line.  This is
    #    deterministic and never returns another key's value.
    dotenv_lines = [
        line
        for line in (raw.strip() for raw in lines)
        if line and not line.startswith("#") and _ENV_LINE.match(line)
    ]
    for line in dotenv_lines:
        m = _ENV_LINE.match(line)
        assert m is not None  # filtered above
        if m.group(1) == wanted_key:
            value = unquote_dotenv_value(m.group(2))
            # Whitespace-only (e.g. a quoted `K="  "` placeholder) is "no
            # value": it would otherwise flow into an Authorization header
            # → guaranteed 401.
            return value if value.strip() != "" else None

    # 2. The output is a multi-key dotenv dump that does NOT contain the wanted
    #    key → None, rather than mis-returning an unrelated line as a bare
    #    value.  Only >=2 env-shaped lines count as a dump: a SINGLE
    #    non-matching env-shaped line falls through to the bare-value branch,
    #    because a bare secret can itself match the KEY=VALUE shape (e.g.
    #    base64 with '=' padding, "dGVzdA==") and must not be misclassified.
    if len(dotenv_lines) > 1:
        return None

    # 3. Otherwise treat the whole output as a single bare value (a per-key
    #    helper that printed just the secret).  Trim first so whitespace-only
    #    output resolves to None, never a "key".
    value = text.strip()
    if value == "":
        return None

    # SECURITY: a single env-shaped line for a DIFFERENT key must not be
    # returned as the wanted secret.  A sloppy helper (`head -1 env-file`, or a
    # grep that matched the wrong line) emitting `OTHER_KEY=realvalue` would
    # otherwise flow — key name, '=', and the OTHER key's value — into an
    # Authorization header sent to the WANTED key's endpoint: cross-provider
    # credential leakage, not just a 401.  Disambiguation from a bare base64
    # secret: base64 padding only ever produces an env-shaped line whose
    # "value" part is empty or all '=' (`dGVzdA==` → key `dGVzdA`, value `=`),
    # so a non-trivial value part after a non-matching key means a misrouted
    # dotenv entry → None.
    env_shaped = _ENV_LINE.match(value)
    if (
        env_shaped
        and env_shaped.group(1) != wanted_key
        and re.fullmatch(r"=*", env_shaped.group(2).strip()) is None
    ):
        return None
    return value


def _parse_dotenv_map(stdout: str) -> Dict[str, str]:
    """Parse a KEY=VALUE blob into a map (the bulk path).

    Only env-shaped lines contribute; comments and non-matching lines are
    skipped.  Whitespace-only values (e.g. a quoted `K="  "` placeholder) are
    "no value" and omitted, matching :func:`parse_secret_output`.  A
    bare-value helper (no env-shaped lines) yields ``{}``.
    """
    out: Dict[str, str] = {}
    for raw in stdout.replace("\r\n", "\n").split("\n"):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _ENV_LINE.match(line)
        if not m:
            continue
        value = unquote_dotenv_value(m.group(2))
        if value.strip() == "":
            continue
        out[m.group(1)] = value
    return out


# ---------------------------------------------------------------------------
# Config coercion helpers — every field is treated defensively; a malformed
# section degrades to a warning, never a raise.
# ---------------------------------------------------------------------------


def _resolve_cli_timeout(cfg: dict) -> float:
    """Per-helper CLI timeout from ``timeout_seconds`` (defensive)."""
    try:
        val = float((cfg or {}).get("timeout_seconds", _DEFAULT_COMMAND_TIMEOUT))
    except (TypeError, ValueError):
        return _DEFAULT_COMMAND_TIMEOUT
    return val if val > 0 else _DEFAULT_COMMAND_TIMEOUT


def _normalize_allow_env(raw) -> List[str]:
    """Keep only valid env-var NAMES from ``allow_env`` (a list of strings)."""
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, str) and is_valid_env_name(item)]


def _is_argv_list(argv) -> bool:
    """True when ``argv`` is a non-empty list of strings (a real command)."""
    return (
        isinstance(argv, list)
        and len(argv) > 0
        and all(isinstance(a, str) for a in argv)
    )


class CommandSource(SecretSource):
    """A user-configured helper CLI as a registered secret source.

    Declares ``shape = "bulk"`` (see the module docstring for why a source
    that can carry both a bulk blob and explicit mapped bindings still
    registers as a single bulk shape); mapped entries beat the bulk blob
    inside :meth:`fetch`.

    ``fetch()`` only *fetches* — precedence across sources, override
    semantics, conflict warnings, and the ``os.environ`` writes are the
    orchestrator's job (see ``agent.secret_sources.registry.apply_all``).
    """

    name = "command"
    label = "Command secret source"
    shape = "bulk"
    scheme = None  # owns no ref URI scheme — helpers emit plain values

    def override_existing(self, cfg: dict) -> bool:
        # Default True: pointing Hermes at a helper (a keyring, a tmpfs env
        # file) is explicit intent to source secrets there, so a stale .env
        # line should not silently defeat it — same rotation rationale as
        # the bitwarden/onepassword sources.
        return bool(isinstance(cfg, dict) and cfg.get("override_existing", True))

    def fetch_timeout_seconds(self, cfg: dict) -> float:
        # The orchestrator wall-clock budget must cover EVERY helper call:
        # one for the bulk blob plus one per mapped entry, each up to the
        # per-helper `timeout_seconds`.  The base default treats
        # `timeout_seconds` as the whole-fetch budget, which would strangle
        # a multi-entry mapped config, so compute a real budget here.
        cfg = cfg if isinstance(cfg, dict) else {}
        per_call = _resolve_cli_timeout(cfg)
        env_map = cfg.get("env")
        n_mapped = len(env_map) if isinstance(env_map, dict) else 0
        n_bulk = 1 if _is_argv_list(cfg.get("argv")) else 0
        n_calls = max(1, n_mapped + n_bulk)
        return per_call * n_calls + 5.0

    def config_schema(self) -> dict:
        return {
            "enabled": {"description": "Master switch", "default": False},
            "argv": {
                "description": "Bulk: argv list for a helper emitting a dotenv "
                               "blob on stdout (no shell)",
                "default": [],
            },
            "env": {
                "description": "Mapped: ENV_VAR -> argv list; each helper's "
                               "stdout (stripped) is that var's value",
                "default": {},
            },
            "allow_env": {
                "description": "Env var NAMES the helper may see (auth/session "
                               "vars) — never the full environment",
                "default": [],
            },
            "timeout_seconds": {
                "description": "Per-helper CLI timeout in seconds",
                "default": 10,
            },
            "override_existing": {
                "description": "Helper values overwrite .env/shell values",
                "default": True,
            },
        }

    # -- fetch --------------------------------------------------------------

    def fetch(self, cfg: dict, home_path: Path) -> FetchResult:
        cfg = cfg if isinstance(cfg, dict) else {}
        result = FetchResult()

        allow_env = _normalize_allow_env(cfg.get("allow_env"))
        timeout = _resolve_cli_timeout(cfg)

        raw_argv = cfg.get("argv")
        raw_env = cfg.get("env")

        # Detect configuration presence vs. misconfiguration up front so we can
        # emit the "argv/env must be a list, not a shell string" warning.
        has_argv = raw_argv is not None and raw_argv != [] and raw_argv != ""
        has_env = isinstance(raw_env, dict) and len(raw_env) > 0

        if not has_argv and not has_env:
            result.error = (
                "secrets.command.enabled is true but neither secrets.command."
                "argv (bulk) nor secrets.command.env (mapped) is set.  Add an "
                "argv list, an env: map of ENV_VAR -> argv list, or both."
            )
            result.error_kind = ErrorKind.NOT_CONFIGURED
            return result

        bulk: Dict[str, str] = {}
        if has_argv:
            bulk = self._fetch_bulk(raw_argv, allow_env, timeout, result)

        mapped: Dict[str, str] = {}
        if has_env:
            mapped = self._fetch_mapped(raw_env, allow_env, timeout, result)

        # Mapped entries beat the bulk blob on any contested var: merge bulk
        # first, then let mapped overwrite.
        merged = dict(bulk)
        merged.update(mapped)
        result.secrets = merged

        # If nothing was produced and no hard subprocess error was already
        # recorded, surface a clean NOT_CONFIGURED so an all-empty or
        # misconfigured section (e.g. a string argv, or a helper that emitted
        # no usable KEY=VALUE lines) isn't silently a no-op.  The per-entry
        # warnings above carry the specifics.
        if not merged and result.ok:
            result.error = (
                "secrets.command produced no secrets — check the warnings "
                "(a string argv/env value is a misconfiguration; argv/env "
                "values must be lists, never shell strings)."
            )
            result.error_kind = ErrorKind.NOT_CONFIGURED
        return result

    # -- bulk ---------------------------------------------------------------

    def _fetch_bulk(
        self,
        raw_argv,
        allow_env: Sequence[str],
        timeout: float,
        result: FetchResult,
    ) -> Dict[str, str]:
        """Run the bulk helper once; parse stdout as a dotenv blob."""
        if not _is_argv_list(raw_argv):
            # A string (or list-with-non-strings) is a misconfiguration: NEVER
            # shlex-split-and-shell it.  Warn and contribute nothing from bulk.
            result.warnings.append(
                "secrets.command.argv must be a list of strings (e.g. "
                '["cat", "/path/to/secrets.env"]), not a shell string; '
                "ignoring the bulk helper"
            )
            return {}

        proc, err_kind, err_msg = self._run(raw_argv, allow_env, timeout)
        if proc is None:
            result.warnings.append(f"bulk helper failed: {err_msg}")
            # Only escalate to a hard error if bulk is the only thing here.
            result.error = err_msg
            result.error_kind = err_kind
            return {}
        if result.binary_path is None:
            result.binary_path = Path(str(raw_argv[0]))

        parsed = _parse_dotenv_map(proc.stdout or "")
        if not parsed:
            result.warnings.append(
                "bulk helper output was not a KEY=VALUE dotenv blob; no bulk "
                "secrets contributed"
            )
        return parsed

    # -- mapped -------------------------------------------------------------

    def _fetch_mapped(
        self,
        raw_env: dict,
        allow_env: Sequence[str],
        timeout: float,
        result: FetchResult,
    ) -> Dict[str, str]:
        """Run one helper per ENV_VAR -> argv entry; stdout is the value."""
        out: Dict[str, str] = {}
        for var in sorted(raw_env):
            var_argv = raw_env[var]
            if not is_valid_env_name(var):
                result.warnings.append(
                    f"Skipping mapped entry {var!r}: not a valid env-var name"
                )
                continue
            if not _is_argv_list(var_argv):
                # String / non-list value: misconfiguration, never shelled.
                result.warnings.append(
                    f"Skipping mapped entry {var!r}: value must be an argv list "
                    "of strings (no shell), got "
                    f"{type(var_argv).__name__}"
                )
                continue

            proc, _err_kind, err_msg = self._run(var_argv, allow_env, timeout)
            if proc is None:
                result.warnings.append(f"helper for {var!r} failed: {err_msg}")
                continue
            if result.binary_path is None:
                result.binary_path = Path(str(var_argv[0]))

            # parse_secret_output enforces the cross-key misroute guard: a
            # helper that prints a DIFFERENT key's dotenv line never leaks as
            # this var's value.
            value = parse_secret_output(proc.stdout or "", var)
            if value is None:
                result.warnings.append(
                    f"helper for {var!r} returned no usable value "
                    "(empty, whitespace-only, or a mismatched key)"
                )
                continue
            out[var] = value
        return out

    # -- subprocess ---------------------------------------------------------

    @staticmethod
    def _run(
        argv: Sequence[str],
        allow_env: Sequence[str],
        timeout: float,
    ) -> Tuple[Optional["object"], Optional[ErrorKind], str]:
        """Invoke one helper via ``run_secret_cli``.  Never raises.

        Returns ``(completed_process, None, "")`` on a zero-exit run, or
        ``(None, error_kind, message)`` on spawn failure, timeout, or a
        non-zero exit.
        """
        try:
            proc = run_secret_cli(argv, allow_env=allow_env, timeout=timeout)
        except RuntimeError as exc:
            return None, _classify_command_error(str(exc)), str(exc)

        if proc.returncode != 0:
            # Never surface the helper's stderr verbatim (it can carry secret
            # material) beyond a short scrubbed prefix; run_secret_cli already
            # ANSI-scrubbed it.
            err = (proc.stderr or "").strip()[:120]
            msg = f"helper exited {proc.returncode}"
            if err:
                msg = f"{msg}: {err}"
            return None, _classify_command_error(msg), msg
        return proc, None, ""


def _classify_command_error(message: str) -> ErrorKind:
    """Best-effort mapping of helper failure text onto the shared taxonomy."""
    lowered = message.lower()
    if "timed out" in lowered:
        return ErrorKind.TIMEOUT
    if "failed to invoke" in lowered or "no such file" in lowered \
            or "not found" in lowered:
        return ErrorKind.BINARY_MISSING
    if any(tok in lowered for tok in ("unauthorized", "permission denied",
                                      "not authorized", "401", "403")):
        return ErrorKind.AUTH_FAILED
    return ErrorKind.INTERNAL
