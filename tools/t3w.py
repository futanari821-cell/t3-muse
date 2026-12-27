#!/usr/bin/env python3
"""t3w: ask T3 Code to do work, via the `t3 thread` CLI bundled with it.

Subcommands (all print the CLI's JSON output):
    python3 t3w.py start <project> <message> [--worktree <ref>
                       [--branch <name>]] [--wait]
    python3 t3w.py send <thread-id> <message> [--wait]
    python3 t3w.py show <thread-id>
    python3 t3w.py list [project]
    python3 t3w.py add-project <path> [--title <title>]

<project> is a project id or any path inside the project's folder.
`start` prints {"threadId", "projectId", "runId"}. With --wait the tool
waits for the run to finish and passes the CLI's exit code through
(0 = completed, 1 = run failed, 2 = the agent is waiting for a human
answer, which only the T3 Code app can give).

start/send are write operations: they create threads and send prompts.
The bridge only runs this tool for requests the user asked Muse to
make. The CLI itself needs no token on the host machine; it uses the
running T3 Code server's local session. The CLI path defaults to
~/.t3/bin/t3 (on Windows: ~/.t3/bin/t3.cmd, falling back to t3.exe,
then t3) and can be overridden with T3M_T3CLI (used by tests).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

_TOOLS_DIR = Path(__file__).resolve().parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

import t3a  # noqa: E402

CLI_TIMEOUT = 560  # the bridge caps requests at 600s; stay inside it

USAGE = "usage: t3w.py start|send|show|list ..."


def _default_cli() -> str:
    base = os.path.expanduser("~/.t3/bin")
    if os.name == "nt":
        for name in ("t3.cmd", "t3.exe", "t3"):
            candidate = os.path.join(base, name)
            if os.path.isfile(candidate):
                return candidate
        # Nothing installed yet: prefer the .cmd the desktop app writes.
        return os.path.join(base, "t3.cmd")
    return os.path.join(base, "t3")


DEFAULT_CLI = _default_cli()


class CliError(Exception):
    """A CLI resolution failure carrying the exit code to report."""

    def __init__(self, message: str, code: int = 3):
        super().__init__(message)
        self.message = message
        self.code = code


def fail(message: str, code: int) -> int:
    print(json.dumps({"error": message}))
    return code


def _to_cli_error(cli, error: t3a.T3aError) -> CliError:
    if cli and str(cli).lower().endswith((".cmd", ".bat")):
        return CliError(
            "unsupported .cmd/.bat launcher (point T3M_T3CLI at an "
            f"executable or T3 Code t3.cmd): {cli}", 3)
    return CliError(error.message, 3)


def _argv_and_env(prefix, extra_env, call):
    argv = [*prefix, *list(call)]
    if os.name != "nt" and not extra_env:
        return argv, None
    env = dict(os.environ)
    env.update(extra_env or {})
    return argv, env


def resolve_cli_invocation(cli: str, call: list) -> tuple[list[str], dict | None]:
    """Resolve cli to (argv, env) for subprocess.run with shell=False.

    All CLI resolution lives in t3a.resolve_t3_cli: on POSIX an
    executable check, on Windows a strictly parsed desktop .cmd/.bat
    shim (never run through cmd.exe), a trusted native .exe, or a
    Python stub only when the path was given explicitly here.
    """
    try:
        prefix, extra_env = t3a.resolve_t3_cli(explicit=str(cli))
    except t3a.T3aError as e:
        raise _to_cli_error(cli, e) from e
    return _argv_and_env(prefix, extra_env, call)


def _parse_start(rest: list):
    """Parse start arguments into a CLI call, or None when malformed."""
    if len(rest) < 2:
        return None
    call = ["thread", "start", rest[0], rest[1]]
    tail = rest[2:]
    wait = False
    i = 0
    while i < len(tail):
        token = tail[i]
        if token == "--wait":
            wait = True
            i += 1
        elif token in ("--worktree", "--branch") and i + 1 < len(tail):
            call += [token, tail[i + 1]]
            i += 2
        else:
            return None
    if wait:
        call.append("--wait")
    call.append("--json")
    return call


def build_call(argv: list):
    """Translate our argv into the t3 CLI argv, or return None."""
    cmd, rest = argv[1], argv[2:]
    wait = bool(rest) and rest[-1] == "--wait"
    if wait:
        rest = rest[:-1]
    if cmd == "start":
        return _parse_start(argv[2:])
    if cmd == "add-project" and not wait:
        # No --json here: `t3 project add` predates the JSON output
        # convention; pass its plain output through.
        if len(rest) == 1:
            return ["project", "add", rest[0]]
        if len(rest) == 3 and rest[1] == "--title":
            return ["project", "add", rest[0], "--title", rest[2]]
        return None
    if cmd == "send" and len(rest) == 2:
        call = ["thread", "send", rest[0], rest[1]]
    elif cmd == "show" and len(rest) == 1 and not wait:
        call = ["thread", "show", rest[0]]
    elif cmd == "list" and len(rest) <= 1 and not wait:
        call = ["thread", "list"]
        if rest:
            call += ["--project", rest[0]]
    else:
        return None
    if wait:
        call.append("--wait")
    call.append("--json")
    return call


def _reconfigure_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass


def main(argv: list) -> int:
    _reconfigure_streams()
    if len(argv) < 2:
        return fail(USAGE, 2)
    call = build_call(argv)
    if call is None:
        return fail(USAGE, 2)
    attempted = os.environ.get("T3M_T3CLI") or next(
        (c for c in t3a._default_cli_candidates() if os.path.isfile(c)),
        t3a._default_cli_candidates()[0])
    try:
        prefix, extra_env = t3a.resolve_t3_cli()
    except t3a.T3aError as e:
        error = _to_cli_error(attempted, e)
        return fail(error.message, error.code)
    argv_exec, env = _argv_and_env(prefix, extra_env, call)
    kwargs = dict(stdin=subprocess.DEVNULL, capture_output=True, text=True,
                  encoding="utf-8", errors="replace",
                  timeout=CLI_TIMEOUT, env=env, shell=False)
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(argv_exec, **kwargs)
    except subprocess.TimeoutExpired:
        return fail(f"t3 CLI timed out after {CLI_TIMEOUT}s", 4)
    except OSError as e:
        return fail(f"t3 CLI failed to start: {attempted}: {e}", 3)
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
