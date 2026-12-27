#!/usr/bin/env python3
"""T3 Bridge daemon for Muse (Mac or Windows side).

Watches ~/t3-muse-bridge/inbox/ for request JSON files placed there through
the user's Muse device channel, runs allowlisted T3 tool commands, and
writes results to ~/t3-muse-bridge/outbox/<id>.json.

Design rules:
- No network listener. Only local inbox files can request commands.
- Gadget notifications run separately using the configuration read at startup.
- Mailbox allowlist: the built-in bridge-ping, our read-only reader
  t3r.py (schema / health / status), our task writer t3w.py
  (start / send / show / list — the only write path, run solely for
  requests the user asked Muse to make), and our answer relay t3a.py
  (issue-token / renew / pending / answer — only relays decisions the user
  made; approvals need --user-approved). No arbitrary shell, no other
  programs.
- Every request and result is archived under done/ for audit.
"""
import json
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

BASE = os.path.expanduser("~/t3-muse-bridge")
INBOX = os.path.join(BASE, "inbox")
OUTBOX = os.path.join(BASE, "outbox")
DONE = os.path.join(BASE, "done")
TOOLS = os.path.expanduser("~/t3-muse-tools")

_WIN = os.name == "nt"
_CREATE_NO_WINDOW = 0x08000000
_t3a = None


def _load_t3a():
    """Best-effort t3a import for Windows ACL helpers.

    The bridge must start (bridge-ping) before ~/t3-muse-tools exists, so a
    missing tools folder is not an error here; helpers are re-tried lazily.
    """
    global _t3a
    if not _WIN:
        return None
    if _t3a is not None:
        return _t3a
    try:
        if TOOLS not in sys.path:
            sys.path.insert(1, TOOLS)
        import t3a as _mod
        _t3a = _mod
    except Exception:
        return None
    return _t3a


def _archive_replace(src, dst):
    if _WIN:
        mod = _load_t3a()
        if mod is not None:
            mod.replace_with_retry(src, dst)
            return
        deadline = time.monotonic() + 2.0
        delay = 0.02
        while True:
            try:
                os.replace(src, dst)
                return
            except OSError as e:
                if getattr(e, "winerror", None) not in (5, 32, 33) \
                        or time.monotonic() >= deadline:
                    raise
                time.sleep(delay)
                delay = min(delay * 2, 0.25)
    else:
        os.replace(src, dst)

POLL_SECONDS = 0.5
DEFAULT_TIMEOUT = 120
MAX_OUTPUT = 200_000  # bytes per stream

READER_SUBCOMMANDS = {"schema", "health", "status"}
WRITER_SUBCOMMANDS = {"start", "send", "show", "list", "add-project"}
THREAD_ID = re.compile(r"^(?:mcp:)?[0-9a-fA-F-]{32,40}\Z")
SAFE_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")
MAX_MESSAGE = 20_000
T3A_SUBCOMMANDS_NO_ARGS = {"issue-token", "pending", "renew"}
REQUEST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9:%_.~-]{0,799}")
APPROVAL_RESPONSES = {"approve", "deny"}
USER_APPROVED = "--user-approved"
MAX_ANSWER = 4000


def _validate_start(rest):
    if len(rest) < 2:
        return "t3w start needs a project and a message"
    project, message = rest[0], rest[1]
    if project.startswith("-") or message.startswith("-"):
        return "t3w arguments must not start with -"
    if len(project) > 500:
        return "t3w start project argument too long"
    if len(message) > MAX_MESSAGE:
        return "t3w message too long"
    tail = rest[2:]
    i = 0
    while i < len(tail):
        token = tail[i]
        if token == "--wait":
            i += 1
        elif token in ("--worktree", "--branch"):
            if i + 1 >= len(tail) or not SAFE_REF.match(tail[i + 1]):
                return f"t3w start {token} needs a safe ref value"
            i += 2
        else:
            return f"t3w start argument not allowed: {token}"
    return None


def _is_drive_abs(path):
    if not re.match(r"^[A-Za-z]:[\\/]", path):
        return False
    if ":" in path[2:]:
        return False
    if any(ord(c) < 32 or ord(c) == 127 or c in '"<>|?*' for c in path):
        return False
    return ".." not in re.split(r"[\\/]+", path[3:])


def _validate_writer(rest, sub):
    if sub == "start":
        return _validate_start(rest)
    if sub == "send":
        if rest and rest[-1] == "--wait":
            rest = rest[:-1]
        if len(rest) != 2:
            return "t3w send needs exactly two arguments"
        target, message = rest
        if target.startswith("-") or message.startswith("-"):
            return "t3w arguments must not start with -"
        if not THREAD_ID.match(target):
            return "t3w send needs a valid thread id"
        if len(message) > MAX_MESSAGE:
            return "t3w message too long"
        return None
    if sub == "add-project":
        if len(rest) == 1:
            path, title = rest[0], None
        elif len(rest) == 3 and rest[1] == "--title":
            path, title = rest[0], rest[2]
        else:
            return "t3w add-project needs a path and optional --title"
        if _WIN:
            if (path.startswith("-") or len(path) > 500
                    or not _is_drive_abs(path)):
                return "t3w add-project needs an absolute path"
        elif not path.startswith("/") or len(path) > 500 or "\n" in path:
            return "t3w add-project needs an absolute path"
        if title is not None and (not title or len(title) > 200
                                  or title.startswith("-")):
            return "t3w add-project title not allowed"
        return None
    if sub == "show":
        if len(rest) != 1 or not THREAD_ID.match(rest[0]):
            return "t3w show needs a valid thread id"
        return None
    if sub == "list":
        if len(rest) > 1:
            return "t3w list takes at most one project argument"
        if rest and rest[0].startswith("-"):
            return "t3w list project must not start with -"
        return None
    return f"t3w.py subcommand not allowed: {sub}"


def _validate_t3a(rest, sub):
    if sub in T3A_SUBCOMMANDS_NO_ARGS:
        return f"t3a {sub} takes no arguments" if rest else None
    if sub != "answer":
        return f"t3a.py subcommand not allowed: {sub}"
    user_approved = rest[-1:] == [USER_APPROVED]
    if user_approved:
        rest = rest[:-1]
    if len(rest) != 2:
        return "t3a answer needs a request id and a response"
    request_id, response = rest
    if not REQUEST_ID.fullmatch(request_id):
        return "t3a answer needs a valid request id"
    if response in APPROVAL_RESPONSES:
        if not user_approved:
            return f"t3a answer {response} needs {USER_APPROVED}"
        return None
    if user_approved:
        return f"t3a answer {USER_APPROVED} only goes with approve or deny"
    if not response.strip() or "\x00" in response:
        return "t3a answer text is empty or invalid"
    if len(response) > MAX_ANSWER:
        return "t3a answer text too long"
    if response.lstrip().startswith("-"):
        return "t3a answer text must not start with -"
    return None


def validate(argv):
    """Return an error string, or None when the argv is allowed."""
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        return "argv must be a non-empty list of strings"
    if argv == ["bridge-ping"]:
        return None
    if argv[:2] == ["python3", "t3r.py"] and len(argv) == 3:
        if argv[2] not in READER_SUBCOMMANDS:
            return f"t3r.py subcommand not allowed: {argv[2]}"
        return None
    if argv[:2] == ["python3", "t3w.py"] and len(argv) >= 3:
        return _validate_writer(argv[3:], argv[2])
    if argv[:2] == ["python3", "t3a.py"] and len(argv) >= 3:
        return _validate_t3a(argv[3:], argv[2])
    return "command not on the allowlist"


def run_request(req):
    # Only the daemon owner may choose tool paths and the T3 runtime.
    if "env" in req:
        return {"ok": False, "error": "mailbox environment overrides are not allowed"}
    argv = req.get("argv")
    err = validate(argv)
    if err:
        return {"ok": False, "error": err}
    if argv == ["bridge-ping"]:
        return {
            "ok": True,
            "exit_code": 0,
            "stdout": json.dumps(
                {
                    "pong": True,
                    "hostname": (os.uname().nodename if hasattr(os, "uname")
                                 else socket.gethostname()),
                    "tools_folder_exists": os.path.isdir(TOOLS),
                    "python": sys.version.split()[0],
                }
            ),
            "stderr": "",
        }
    timeout = req.get("timeout", DEFAULT_TIMEOUT)
    if not isinstance(timeout, (int, float)) or not (1 <= timeout <= 600):
        timeout = DEFAULT_TIMEOUT
    try:
        run_kwargs = dict(cwd=TOOLS, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)
        exec_argv = argv
        if _WIN:
            # validate() still requires the literal "python3"; only the
            # launch substitutes this interpreter. The daemon's own
            # environment is the base (mailbox "env" was rejected above).
            exec_argv = [sys.executable, *argv[1:]]
            env = dict(os.environ)
            env["PYTHONUTF8"] = "1"
            env["PYTHONIOENCODING"] = "utf-8"
            run_kwargs.update(env=env, creationflags=_CREATE_NO_WINDOW)
        proc = subprocess.run(exec_argv, **run_kwargs)
        return {
            "ok": True,
            "exit_code": proc.returncode,
            "stdout": proc.stdout[:MAX_OUTPUT],
            "stderr": proc.stderr[:MAX_OUTPUT],
        }
    except FileNotFoundError as e:
        return {"ok": False, "error": f"not found (tools folder or program): {e}"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"timeout after {timeout}s"}
    except Exception:
        return {"ok": False, "error": traceback.format_exc(limit=3)}


_WIN_RESERVED_STEMS = (
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{i}" for i in range(1, 10)} | {f"LPT{i}" for i in range(1, 10)}
    | {"COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³"}
)


def validate_request_id(req_id, outbox_dir) -> bool:
    """True when req_id is safe to use as <outbox_dir>/<id>.json (and done/)."""
    if "/" in req_id or not req_id.isprintable():
        return False
    try:
        if len(req_id.encode("utf-8")) > 250:
            return False
    except UnicodeEncodeError:
        return False
    if _WIN:
        if any(c in req_id for c in '\\:*?"<>|'):
            return False
        if req_id in (".", "..") or req_id.endswith((".", " ")):
            return False
        if req_id.split(".")[0].rstrip(" ").upper() in _WIN_RESERVED_STEMS:
            return False
        done_dir = os.path.join(os.path.dirname(outbox_dir), "done")
        for folder in (outbox_dir, done_dir):
            if len(os.path.join(folder, f"{req_id}.json")) > 240:
                return False
    return True


def write_result(req_id, result):
    final = os.path.join(OUTBOX, f"{req_id}.json")
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile(dir=OUTBOX, mode="w", encoding="utf-8", delete=False) as f:
            temp_name = f.name
            json.dump(result, f)
            f.flush()
        # The file is closed now; Windows cannot replace over an open file.
        if _WIN:
            mod = _load_t3a()
            if mod is not None:
                # Fail closed: an unrestricted result must not be published.
                mod.restrict_private_path(temp_name, is_dir=False)
            _archive_replace(temp_name, final)
        else:
            os.replace(temp_name, final)
        temp_name = None
    finally:
        if temp_name is not None:
            try:
                os.unlink(temp_name)
            except OSError:
                pass


def _done_name_collision(req_id) -> bool:
    """True when done/ holds <req_id>.json under a different case (Windows)."""
    target = f"{req_id}.json"
    try:
        entries = os.listdir(DONE)
    except OSError:
        return False
    return any(entry != target and entry.lower() == target.lower()
               for entry in entries)


def _failed_path(path):
    if path.endswith(".processing"):
        return path[: -len(".processing")] + ".failed"
    return path + ".failed"


def _fail_request(path, name, req_id, result):
    """Report a request that never ran, then archive it (or set it aside)."""
    if validate_request_id(req_id, OUTBOX):
        try:
            write_result(req_id, result)
        except Exception:
            pass
    try:
        if _WIN:
            stem = name[: -len(".json")] if name.endswith(".json") else name
            if _done_name_collision(stem):
                raise OSError("done archive name collision (case-insensitive)")
        _archive_replace(path, os.path.join(DONE, name))
    except Exception:
        try:
            _archive_replace(path, _failed_path(path))
        except Exception:
            pass


def _read_request(path):
    if _WIN:
        mod = _load_t3a()
        if mod is not None:
            fd = mod.open_checked_win(path, require_private=False)
        else:
            info = os.lstat(path)
            if getattr(info, "st_file_attributes", 0) & 0x400 \
                    or not stat.S_ISREG(info.st_mode):
                raise ValueError("expected a regular request file")
            fd = os.open(path, os.O_RDONLY)
            info = os.fstat(fd)
            if getattr(info, "st_file_attributes", 0) & 0x400 \
                    or not stat.S_ISREG(info.st_mode):
                os.close(fd)
                raise ValueError("expected a regular request file")
        with os.fdopen(fd, encoding="utf-8") as f:
            return json.load(f)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, encoding="utf-8") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("expected a regular request file")
        return json.load(f)


def process(path):
    name = os.path.basename(path)
    file_id = name[:-5] if name.endswith(".json") else name
    # Claim first, atomically: renaming to .processing removes the name
    # the next poll looks for, so a request can never execute twice. If
    # the claim itself fails the .json stays put and nothing has run.
    proc_path = path + ".processing"
    try:
        _archive_replace(path, proc_path)
    except Exception:
        return
    try:
        req = _read_request(proc_path)
    except Exception as e:
        _fail_request(proc_path, name, file_id,
                      {"ok": False, "error": f"bad request json: {e}"})
        return
    req_id = file_id
    if isinstance(req, dict) and req.get("id"):
        # Reply and archive names must stay inside their directories. In
        # particular an inbox request must never become ../notify.json.
        requested_id = str(req["id"])
        if not validate_request_id(requested_id, OUTBOX):
            _fail_request(proc_path, name, file_id,
                          {"ok": False, "error": "invalid request id"})
            return
        req_id = requested_id
    if not validate_request_id(req_id, OUTBOX):
        _fail_request(proc_path, name, file_id,
                      {"ok": False, "error": "invalid request id"})
        return
    if _WIN and _done_name_collision(req_id):
        # done/ is case-insensitive on Windows: archiving would overwrite
        # the other case's audit record, so refuse before anything runs.
        try:
            write_result(req_id, {
                "ok": False, "exit_code": 2,
                "error": "done archive name collision (case-insensitive)",
                "id": req_id})
        except Exception:
            pass
        try:
            _archive_replace(proc_path, _failed_path(proc_path))
        except Exception:
            print(f"bridge: done collision for {req_id}; request left "
                  "as .processing", flush=True)
        return
    result = run_request(req if isinstance(req, dict) else {})
    result.setdefault("exit_code", 0 if result.get("ok") else 2)
    result["id"] = req_id
    result["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    try:
        write_result(req_id, result)
        if _WIN and _done_name_collision(req_id):
            raise OSError("done archive name collision (case-insensitive)")
        _archive_replace(proc_path, os.path.join(DONE, f"{req_id}.json"))
    except Exception as e:
        # The command already ran. The claim rename means the request no
        # longer ends in .json, so even a failed set-aside cannot make
        # the next poll execute it a second time.
        try:
            _archive_replace(proc_path, _failed_path(proc_path))
            moved = True
        except Exception:
            moved = False
        if moved:
            print(f"bridge: could not publish result for {req_id} "
                  f"({type(e).__name__}); request set aside as .failed",
                  flush=True)
        else:
            print(f"bridge: could not publish result for {req_id} "
                  f"({type(e).__name__}); request left as .processing "
                  "and will not be re-executed", flush=True)


def main():
    for d in (INBOX, OUTBOX, DONE):
        os.makedirs(d, exist_ok=True)
    if os.path.isfile(os.path.join(BASE, "notify.json")):
        try:
            # Reuse the installed t3a transport and its adjacent credential.
            sys.path.insert(1, TOOLS)
            import notify
            notify.start(Path(BASE))
        except Exception as exc:
            print(f"notify: disabled, check module and notify.json ({type(exc).__name__})",
                  flush=True)
    print(f"t3-bridge watching {INBOX}", flush=True)
    while True:
        try:
            for name in sorted(os.listdir(INBOX)):
                if name.endswith(".json"):
                    process(os.path.join(INBOX, name))
        except Exception:
            traceback.print_exc()
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
