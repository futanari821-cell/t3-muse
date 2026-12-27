#!/usr/bin/env python3
"""Unit tests for t3a.py against a stub t3 CLI and a stub WebSocket server."""
import base64
import hashlib
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import t3a  # noqa: E402

T3A = Path(__file__).with_name("t3a.py")


def grant_allow(path, sid="S-1-1-0", rights="GR"):
    """Windows test helper: append an allow ACE (Everyone by default)."""
    import ctypes
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32.GetNamedSecurityInfoW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_int, ctypes.c_int,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p)]
    advapi32.GetNamedSecurityInfoW.restype = ctypes.c_ulong
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_ulong)]
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = ctypes.c_bool
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_ulong)]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = ctypes.c_bool
    advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_int)]
    advapi32.GetSecurityDescriptorDacl.restype = ctypes.c_bool
    advapi32.SetNamedSecurityInfoW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    advapi32.SetNamedSecurityInfoW.restype = ctypes.c_ulong
    sd = ctypes.c_void_p()
    err = advapi32.GetNamedSecurityInfoW(str(path), 1, 0x00000004, None, None,
                                         None, None, ctypes.byref(sd))
    assert err == 0, err
    try:
        text = ctypes.c_void_p()
        size = ctypes.c_ulong(0)
        ok = advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd, 1, 0x00000004, ctypes.byref(text), ctypes.byref(size))
        assert ok
        try:
            sddl = ctypes.cast(text, ctypes.c_wchar_p).value
        finally:
            kernel32.LocalFree(text)
    finally:
        kernel32.LocalFree(sd)
    new_sd = ctypes.c_void_p()
    ok = advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl + f"(A;;{rights};;;{sid})", 1, ctypes.byref(new_sd), None)
    assert ok, ctypes.get_last_error()
    try:
        dacl = ctypes.c_void_p()
        present, _defaulted = ctypes.c_int(), ctypes.c_int()
        ok = advapi32.GetSecurityDescriptorDacl(
            new_sd, ctypes.byref(present), ctypes.byref(dacl),
            ctypes.byref(_defaulted))
        assert ok and present.value
        err = advapi32.SetNamedSecurityInfoW(
            str(path), 1, 0x80000004, None, None, dacl, None)
        assert err == 0, err
    finally:
        kernel32.LocalFree(new_sd)
TOKEN = "T3A-SENTINEL-TOKEN.abc_123-XYZ"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

# Prints the token where the tool must never relay it, and records its argv.
STUB_CLI = f"""#!/usr/bin/env python3
import json, os, sys
with open(os.environ["STUB_RECORD"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")
sys.stderr.write("stderr chatter {TOKEN}\\n")
mode = os.environ.get("STUB_MODE", "ok")
if mode == "fail":
    print("{TOKEN}")
    raise SystemExit(7)
if mode != "empty":
    print("{TOKEN}")
"""

NEW_TOKEN = "T3A-NEW-SENTINEL-TOKEN.def_456-UVW"
OLD_SESSION = "11111111-1111-4111-8111-111111111111"
NEW_SESSION = "22222222-2222-4222-8222-222222222222"
SPARE_SESSION = "33333333-3333-4333-8333-333333333333"
OLD_EXPIRY = "2027-02-01T00:00:00.000Z"
NEW_EXPIRY = "2027-03-01T00:00:00.000Z"


def session(session_id, subject="t3-muse", label="t3-muse", expires=OLD_EXPIRY):
    """One row of `t3 auth session list --json`, as a real t3 CLI prints it."""
    return {"sessionId": session_id, "method": "bearer-access-token",
            "scopes": ["orchestration:read", "orchestration:operate"],
            "subject": subject, "client": {"label": label, "deviceType": "bot"},
            "connected": False, "issuedAt": "2026-11-07T11:11:24.074Z",
            "expiresAt": expires, "lastConnectedAt": None}


# Sessions that must survive every renew: other clients, and near misses.
BYSTANDERS = [
    session("44444444-4444-4444-8444-444444444444", "other-companion", "other-companion"),
    session("55555555-5555-4555-8555-555555555555", "mcp-client", "Muse"),
    session("66666666-6666-4666-8666-666666666666", "t3-muse", "other-label"),
    session("77777777-7777-4777-8777-777777777777", "other-subject", "t3-muse"),
]
NEW_ROW = session(NEW_SESSION, expires=NEW_EXPIRY)

# A t3 CLI with a session table, like the real one. It prints the new token on
# stderr as well, where the tool must never relay it, and like the real one it
# exits 0 when asked to revoke a session it does not know.
SESSION_CLI = """#!/usr/bin/env python3
import json, os, sys, time
args = sys.argv[1:]
with open(os.environ["STUB_RECORD"], "a") as f:
    f.write(json.dumps(args) + "\\n")
with open(os.environ["STUB_RECORD"]) as f:
    calls = [json.loads(line) for line in f]
with open(os.environ["STUB_SESSIONS"]) as f:
    sessions = json.load(f)
def save():
    with open(os.environ["STUB_SESSIONS"], "w") as f:
        json.dump(sessions, f)
verb = args[2]
new_token = os.environ["STUB_NEW_TOKEN"]
sys.stderr.write("stderr chatter " + new_token + "\\n")
if verb == "issue":
    time.sleep(float(os.environ.get("STUB_ISSUE_SLEEP", "0")))
    seen = os.fstat(1)
    folder = os.environ["STUB_TOOLS"]
    with open(os.environ["STUB_TEMP_SEEN"], "w") as f:
        json.dump({"mode": seen.st_mode & 0o777, "names": [
            name for name in os.listdir(folder)
            if os.lstat(os.path.join(folder, name)).st_ino == seen.st_ino]}, f)
    issued = json.loads(os.environ["STUB_ISSUED_ROWS"])
    if issued:
        sessions.extend(issued)
        save()
    sys.stdout.write(os.environ.get("STUB_ISSUE_OUTPUT", new_token + "\\n"))
    raise SystemExit(int(os.environ.get("STUB_ISSUE_EXIT", "0")))
if verb == "list":
    modes = os.environ.get("STUB_LIST", "ok").split(",")
    index = len([c for c in calls if c[2] == "list"]) - 1
    mode = modes[min(index, len(modes) - 1)]
    if mode == "fail":
        raise SystemExit(1)
    print("{not json" if mode == "garbage" else json.dumps(sessions))
if verb == "revoke":
    with open(os.environ["STUB_TOKEN_FILE"]) as f:
        token_at_revoke = f.read()
    with open(os.environ["STUB_REVOKE_SAW"], "a") as f:
        f.write(token_at_revoke)
    mode = os.environ.get("STUB_REVOKE", "ok")
    if mode == "fail":
        raise SystemExit(1)
    if mode == "ok":
        sessions[:] = [r for r in sessions if r["sessionId"] != args[3]]
        save()
"""

APPROVAL_ID = "runtime-request:provider:codex:provider-turn:provider-turn%3Aa:r_1"
SECOND_APPROVAL_ID = "runtime-request:provider:codex:provider-turn:provider-turn%3Aa:r_2"
RESOLVED_ID = "runtime-request:provider:codex:provider-turn:provider-turn%3Aa:r_0"
TOOL_CALL_ID = "runtime-request:provider:codex:provider-turn:provider-turn%3Aa:r_3"
QUESTION_ID = "runtime-request:provider:claudeAgent:provider-turn:b:q_1"
STRICT_ID = "runtime-request:provider:claudeAgent:provider-turn:b:q_2"
MULTI_ID = "runtime-request:provider:claudeAgent:provider-turn:c:q_1"
MULTISELECT_ID = "runtime-request:provider:claudeAgent:provider-turn:c:q_2"
DEAD_ID = "runtime-request:provider:opencode:provider-turn:d:r_1"
BLIND_ID = "runtime-request:provider:opencode:provider-turn:d:r_2"
LIMITED_ID = "runtime-request:provider:opencode:provider-turn:d:r_3"
WARNED_ID = "runtime-request:provider:opencode:provider-turn:d:r_4"


def rq(request_id, kind, status="pending", capability=None):
    return {"id": request_id, "kind": kind, "status": status,
            "createdAt": "2026-11-07T00:00:00.000Z",
            "responseCapability": capability or {
                "type": "live", "providerSessionId": "s"}}


def shell(thread_id, title, pending=None):
    return {"id": thread_id, "title": title, "pendingRuntimeRequest": pending}


def approval_item(request_id, prompt, **extra):
    return dict({"type": "approval_request", "requestId": request_id,
                 "requestKind": "command", "prompt": prompt, "title": None},
                **extra)


def question_item(request_id, *questions):
    return {"type": "user_input_request", "requestId": request_id,
            "questions": list(questions)}


def question(question_id, text, *options, **extra):
    return dict({"id": question_id, "header": "H", "question": text,
                 "options": list(options)}, **extra)


SUMMARY = {"id": "x", "kind": "command", "createdAt": "2026-11-07T00:00:00Z"}
# The padded idle thread pushes the snapshot past the 16-bit frame length.
THREADS = [
    shell("thread-idle", "idle " + "x" * 70000),
    shell("thread-a", "Approvals", SUMMARY),
    shell("thread-b", "Questions", SUMMARY),
    shell("thread-c", "Hard questions", SUMMARY),
    shell("thread-d", "Odd requests", SUMMARY),
]
PROJECTIONS = {
    "thread-a": {
        "runtimeRequests": [
            rq(RESOLVED_ID, "command", status="resolved"),
            rq(APPROVAL_ID, "command"),
            rq(SECOND_APPROVAL_ID, "file-change"),
            rq(TOOL_CALL_ID, "dynamic_tool_call"),
        ],
        "turnItems": [
            {"type": "command_execution", "input": "ls"},
            approval_item(APPROVAL_ID, "rm -rf build", reason="clean up"),
            approval_item(SECOND_APPROVAL_ID, "edit a.py"),
        ],
    },
    "thread-b": {
        "runtimeRequests": [rq(QUESTION_ID, "user_input"),
                            rq(STRICT_ID, "user_input")],
        "turnItems": [
            question_item(QUESTION_ID, question(
                "which", "Which database?",
                {"label": "Postgres", "description": "relational",
                 "value": "pg"},
                {"label": "SQLite", "description": "embedded"})),
            question_item(STRICT_ID, question(
                "strict", "Pick one",
                {"label": "A", "description": "first"},
                allowCustomAnswer=False)),
        ],
    },
    "thread-c": {
        "runtimeRequests": [rq(MULTI_ID, "user_input"),
                            rq(MULTISELECT_ID, "user_input")],
        "turnItems": [
            question_item(MULTI_ID,
                          question("q1", "First?"), question("q2", "Second?")),
            question_item(MULTISELECT_ID, question(
                "multi", "Which?",
                {"label": "One", "description": "1"}, multiSelect=True)),
        ],
    },
    "thread-d": {
        "runtimeRequests": [
            rq(DEAD_ID, "command", capability={
                "type": "not_resumable", "reason": "provider restarted"}),
            rq(BLIND_ID, "permission"),
            rq(LIMITED_ID, "mcp-elicitation"),
            rq(WARNED_ID, "permission"),
        ],
        "turnItems": [
            approval_item(DEAD_ID, "old command"),
            approval_item(LIMITED_ID, "use the tool", options=[
                {"decision": "decline", "label": "No"},
                {"decision": "acceptForSession", "label": "Yes"}]),
            approval_item(WARNED_ID, "full access", options=[
                {"decision": "decline", "label": "No"},
                {"decision": "accept", "label": "Yes", "warning": "careful"}]),
        ],
    },
}


class StubT3Server:
    """Just enough of T3's /ws endpoint, on stdlib sockets."""

    def __init__(self, status=101, dispatch_exit=None, close_after_upgrade=False,
                 reject_token=None, on_handshake=None):
        self.status = status
        self.reject_token = reject_token
        self.on_handshake = on_handshake
        self.dispatch_exit = dispatch_exit or {
            "_tag": "Success", "value": {"sequence": 42}}
        self.close_after_upgrade = close_after_upgrade
        self.handshakes = []
        self.requests = []
        self.pongs = []
        self.interrupted = []
        self.unmasked_frames = 0
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def stop(self):
        self.sock.close()

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,),
                             daemon=True).start()

    def _serve(self, conn):
        try:
            self._handle(conn)
        except (OSError, EOFError):
            pass
        finally:
            conn.close()

    def _handle(self, conn):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk
        head = data.split(b"\r\n\r\n", 1)[0].decode()
        self.handshakes.append(head)
        if self.on_handshake:
            self.on_handshake()
        status = self.status
        if self.reject_token and f"Bearer {self.reject_token}\r\n" in head + "\r\n":
            status = 401
        if status != 101:
            conn.sendall(f"HTTP/1.1 {status} Nope\r\n"
                         "Content-Length: 0\r\n\r\n".encode())
            return
        key = next(line.split(":", 1)[1].strip()
                   for line in head.split("\r\n")
                   if line.lower().startswith("sec-websocket-key"))
        accept = base64.b64encode(hashlib.sha1(
            (key + WS_GUID).encode()).digest()).decode()
        conn.sendall(("HTTP/1.1 101 Switching Protocols\r\n"
                      "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                      f"Sec-WebSocket-Accept: {accept}\r\n\r\n").encode())
        if self.close_after_upgrade:
            return
        self._rpc_loop(conn)

    @staticmethod
    def _frame(opcode, payload, fin=True):
        size = len(payload)
        head = bytes([(0x80 if fin else 0) | opcode])
        if size < 126:
            head += bytes([size])
        elif size < 65536:
            head += bytes([126]) + size.to_bytes(2, "big")
        else:
            head += bytes([127]) + size.to_bytes(8, "big")
        return head + payload

    def _send_json(self, conn, message):
        conn.sendall(self._frame(0x1, json.dumps(message).encode()))

    def _read(self, conn, count):
        data = b""
        while len(data) < count:
            chunk = conn.recv(count - len(data))
            if not chunk:
                raise EOFError
            data += chunk
        return data

    def _rpc_loop(self, conn):
        while True:
            byte0, byte1 = self._read(conn, 2)
            size = byte1 & 0x7F
            if size == 126:
                size = int.from_bytes(self._read(conn, 2), "big")
            elif size == 127:
                size = int.from_bytes(self._read(conn, 8), "big")
            if byte1 & 0x80:
                mask = self._read(conn, 4)
                body = self._read(conn, size)
                payload = bytes(b ^ mask[i & 3] for i, b in enumerate(body))
            else:
                self.unmasked_frames += 1
                payload = self._read(conn, size)
            opcode = byte0 & 0x0F
            if opcode == 0x9:
                self._ping(conn, payload)
            elif opcode == 0xA:
                self.pongs.append(payload)
            elif opcode == 0x8:
                return
            else:
                self._dispatch(conn, json.loads(payload))

    def _ping(self, conn, payload):
        conn.sendall(self._frame(0xA, payload))

    def _dispatch(self, conn, message):
        if message["_tag"] == "Interrupt":
            self.interrupted.append(message["requestId"])
            return
        if message["_tag"] != "Request":
            return
        self.requests.append(message)
        request_id, tag = message["id"], message["tag"]
        if tag == "orchestration.subscribeShell":
            # A ping and a fragmented message, as a real server may send.
            conn.sendall(self._frame(0x9, b"ka"))
            body = json.dumps({
                "_tag": "Chunk", "requestId": request_id,
                "values": [{"kind": "snapshot", "snapshot": {
                    "threads": THREADS}}]}).encode()
            conn.sendall(self._frame(0x1, body[:1000], fin=False))
            conn.sendall(self._frame(0x0, body[1000:]))
        elif tag == "orchestration.getThreadProjection":
            # A late item of the shell stream must not be taken for a reply.
            self._send_json(conn, {"_tag": "Chunk", "requestId": "1",
                                   "values": [{"kind": "synchronized"}]})
            self._send_json(conn, {
                "_tag": "Exit", "requestId": request_id,
                "exit": {"_tag": "Success",
                         "value": PROJECTIONS[message["payload"]["threadId"]]}})
        elif tag == "orchestration.dispatchCommand":
            self._send_json(conn, {"_tag": "Exit", "requestId": request_id,
                                   "exit": self.dispatch_exit})


class T3aCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t3a-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.tools = self.tmp / "tools"
        self.tools.mkdir()
        shutil.copy(T3A, self.tools / "t3a.py")
        self.token_file = self.tools / ".t3a-token"
        self.t3_home = self.tmp / "t3-home"
        (self.t3_home / "userdata").mkdir(parents=True)
        self.record = self.tmp / "cli-calls"
        self.cli = self.tmp / "stub-t3"
        self.cli.write_text(STUB_CLI)
        self.cli.chmod(self.cli.stat().st_mode | stat.S_IEXEC)

    def run_t3a(self, *args, **env):
        full_env = dict(os.environ)
        full_env.update(T3M_T3CLI=str(self.cli),
                        T3M_T3_HOME=str(self.t3_home),
                        HOME=str(self.home), USERPROFILE=str(self.home),
                        PYTHONUTF8="1",
                        STUB_RECORD=str(self.record))
        full_env.update(env)
        proc = subprocess.run(
            [sys.executable, str(self.tools / "t3a.py"), *args],
            env=full_env, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=60)
        self.assertNotIn(TOKEN, proc.stdout)
        self.assertNotIn(TOKEN, proc.stderr)
        return proc

    def assert_error(self, proc, code, exit_code):
        self.assertEqual(proc.stdout, "")
        self.assertEqual(json.loads(proc.stderr)["error"], code, proc.stderr)
        self.assertEqual(proc.returncode, exit_code)

    def write_token(self, mode=0o600):
        self.token_file.write_text(TOKEN + "\n", encoding="utf-8")
        if os.name == "nt":
            t3a.restrict_private_path(str(self.token_file), is_dir=False)
            if mode & 0o077:
                grant_allow(str(self.token_file), rights="GR")
        else:
            self.token_file.chmod(mode)

    def assert_private(self, path):
        if os.name == "nt":
            self.assertTrue(t3a.is_private_path(str(path)),
                            f"{path} should be private")
        else:
            self.assertEqual(stat.S_IMODE(Path(path).stat().st_mode), 0o600)

    def write_runtime(self, port, host="0.0.0.0"):
        (self.t3_home / "userdata" / "server-runtime.json").write_text(
            json.dumps({"host": host, "port": port}))

    def start_server(self, **kwargs):
        server = StubT3Server(**kwargs)
        self.addCleanup(server.stop)
        self.write_token()
        self.write_runtime(server.port)
        return server


class IssueTokenTest(T3aCase):
    def test_writes_token_only_to_a_0600_file(self):
        proc = self.run_t3a("issue-token")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.token_file.read_text().strip(), TOKEN)
        self.assert_private(self.token_file)
        out = json.loads(proc.stdout)
        self.assertIs(out["issued"], True)
        self.assertEqual(out["token_path"], str(self.token_file))
        self.assertIn("expires_at", out)
        self.assertIn("revoke", out["note"])
        self.assertEqual(proc.stderr, "")

    def test_passes_the_agreed_cli_arguments(self):
        self.run_t3a("issue-token")
        self.assertEqual(json.loads(self.record.read_text()), [
            "auth", "session", "issue",
            "--scope", "orchestration:read",
            "--scope", "orchestration:operate",
            "--ttl", "90d", "--label", "t3-muse", "--subject", "t3-muse",
            "--token-only"])

    def test_mode_is_0600_even_with_a_permissive_umask(self):
        script = (f"import os, runpy, sys; os.umask(0); "
                  f"sys.argv = ['t3a.py', 'issue-token']; "
                  f"runpy.run_path({str(self.tools / 't3a.py')!r}, "
                  f"run_name='__main__')")
        env = dict(os.environ, T3M_T3CLI=str(self.cli),
                   HOME=str(self.home), USERPROFILE=str(self.home),
                   STUB_RECORD=str(self.record))
        subprocess.run([sys.executable, "-c", script], env=env,
                       capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=60)
        self.assert_private(self.token_file)

    def test_refuses_to_overwrite(self):
        self.token_file.write_text("existing\n")
        proc = self.run_t3a("issue-token")
        self.assert_error(proc, "TOKEN_EXISTS", 3)
        self.assertEqual(self.token_file.read_text(), "existing\n")
        self.assertFalse(self.record.exists(), "the CLI must not have run")

    def test_refuses_a_symlink_in_the_way(self):
        target = self.tmp / "elsewhere"
        if os.name == "nt":
            import _winapi
            target.mkdir()
            _winapi.CreateJunction(str(target), str(self.token_file))
            proc = self.run_t3a("issue-token")
            self.assert_error(proc, "TOKEN_EXISTS", 3)
            self.assertEqual(list(target.iterdir()), [])
            return
        self.token_file.symlink_to(target)
        proc = self.run_t3a("issue-token")
        self.assert_error(proc, "TOKEN_EXISTS", 3)
        self.assertFalse(target.exists())

    def test_cli_failure_leaves_no_file_and_no_stderr_relay(self):
        proc = self.run_t3a("issue-token", STUB_MODE="fail")
        self.assert_error(proc, "ISSUE_FAILED", 5)
        self.assertFalse(self.token_file.exists())

    def test_empty_output_leaves_no_file(self):
        proc = self.run_t3a("issue-token", STUB_MODE="empty")
        self.assert_error(proc, "ISSUE_FAILED", 5)
        self.assertFalse(self.token_file.exists())

    def test_missing_cli(self):
        proc = self.run_t3a("issue-token", T3M_T3CLI=str(self.tmp / "nope"))
        self.assert_error(proc, "T3CLI_NOT_FOUND", 5)
        self.assertFalse(self.token_file.exists())


class RenewTest(T3aCase):
    def setUp(self):
        super().setUp()
        self.cli.write_text(SESSION_CLI)
        self.sessions_file = self.tmp / "sessions.json"
        self.temp_seen = self.tmp / "temp-seen"
        self.revoke_saw = self.tmp / "token-at-revoke"
        self.at_handshake = []

    def server(self, **kwargs):
        return self.start_server(
            on_handshake=lambda: self.at_handshake.append(
                self.token_file.read_text()), **kwargs)

    def renew(self, sessions=None, issued=None, **env):
        """Run renew, and check what must hold however the run went."""
        if sessions is None:
            sessions = [session(OLD_SESSION), *BYSTANDERS]
        self.sessions_file.write_text(json.dumps(sessions))
        stub_env = dict(
            STUB_SESSIONS=str(self.sessions_file),
            STUB_NEW_TOKEN=NEW_TOKEN,
            STUB_ISSUED_ROWS=json.dumps([NEW_ROW] if issued is None else issued),
            STUB_TOOLS=str(self.tools),
            STUB_TEMP_SEEN=str(self.temp_seen),
            STUB_TOKEN_FILE=str(self.token_file),
            STUB_REVOKE_SAW=str(self.revoke_saw))
        stub_env.update(env)
        proc = self.run_t3a("renew", **stub_env)
        for secret in (NEW_TOKEN, OLD_SESSION, NEW_SESSION, SPARE_SESSION):
            self.assertNotIn(secret, proc.stdout)
            self.assertNotIn(secret, proc.stderr)
        leftovers = [p.name for p in self.tools.iterdir()
                     if p.name.startswith(".t3a-token.")]
        self.assertEqual(leftovers, [], "no temp file may be left behind")
        return proc

    def renewed(self, *args, **kwargs):
        proc = self.renew(*args, **kwargs)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertEqual(self.token_file.read_text().strip(), NEW_TOKEN)
        self.assert_private(self.token_file)
        out = json.loads(proc.stdout)
        self.assertIs(out["renewed"], True)
        return out

    def failed(self, code, exit_code, *args, **kwargs):
        """Run a renew that must fail and leave the token file untouched."""
        before = self.token_file.read_text()
        before_stat = self.token_file.stat()
        proc = self.renew(*args, **kwargs)
        self.assert_error(proc, code, exit_code)
        self.assertEqual(self.token_file.read_text(), before)
        self.assertEqual(self.token_file.stat().st_ino, before_stat.st_ino)
        return json.loads(proc.stderr)["message"]

    def calls(self):
        if not self.record.exists():
            return []
        return [json.loads(line) for line in self.record.read_text().splitlines()]

    def verbs(self):
        return [call[2] for call in self.calls()]

    def revoked(self):
        return [call[3] for call in self.calls() if call[2] == "revoke"]

    def listed_ids(self):
        return {row["sessionId"]
                for row in json.loads(self.sessions_file.read_text())}

    def assert_left_active(self, out):
        self.assertEqual(out["old_session"], "left_active")
        self.assertEqual(self.revoked(), [], "nothing may be revoked")
        self.assertIn("not revoked", out["note"])
        self.assertIn("t3 auth session revoke", out["note"])

    # --- the normal run ---------------------------------------------------

    def test_replaces_the_token_and_revokes_the_old_session(self):
        self.server()
        out = self.renewed()
        self.assertEqual(out, {"renewed": True, "expires_at": NEW_EXPIRY,
                               "previous_expires_at": OLD_EXPIRY,
                               "old_session": "revoked"})
        self.assertEqual(self.revoked(), [OLD_SESSION])
        self.assertEqual(self.listed_ids(),
                         {NEW_SESSION} | {r["sessionId"] for r in BYSTANDERS})

    def test_steps_run_in_the_safe_order(self):
        server = self.server()
        self.renewed()
        self.assertEqual(self.verbs(),
                         ["list", "issue", "list", "revoke", "list"])
        # The check used the new token while the file still held the old one.
        self.assertEqual(self.at_handshake, [TOKEN + "\n"])
        self.assertIn(f"Authorization: Bearer {NEW_TOKEN}", server.handshakes[0])
        # By the time of the revoke, the file held the new one.
        self.assertEqual(self.revoke_saw.read_text().strip(), NEW_TOKEN)

    def test_check_only_lists(self):
        server = self.server()
        self.renewed()
        tags = {request["tag"] for request in server.requests}
        self.assertNotIn("orchestration.dispatchCommand", tags)
        self.assertIn("orchestration.subscribeShell", tags)

    def test_issues_with_the_same_arguments_as_issue_token(self):
        self.server()
        self.renewed()
        self.assertEqual(
            next(c for c in self.calls() if c[2] == "issue"), [
                "auth", "session", "issue",
                "--scope", "orchestration:read",
                "--scope", "orchestration:operate",
                "--ttl", "90d", "--label", "t3-muse", "--subject", "t3-muse",
                "--token-only"])

    def test_temp_file_is_private_and_beside_the_token(self):
        self.server()
        self.renewed()
        seen = json.loads(self.temp_seen.read_text())
        if os.name != "nt":
            self.assertEqual(seen["mode"], 0o600)
        self.assertEqual(len(seen["names"]), 1, "the temp file is in the folder")
        self.assertNotIn(NEW_TOKEN, seen["names"][0])

    def test_temp_file_is_private_even_with_a_permissive_umask(self):
        self.server()
        self.sessions_file.write_text(json.dumps([session(OLD_SESSION)]))
        script = (f"import os, runpy, sys; os.umask(0); "
                  f"sys.argv = ['t3a.py', 'renew']; "
                  f"runpy.run_path({str(self.tools / 't3a.py')!r}, "
                  f"run_name='__main__')")
        env = dict(os.environ, T3M_T3CLI=str(self.cli),
                   T3M_T3_HOME=str(self.t3_home),
                   HOME=str(self.home), USERPROFILE=str(self.home),
                   STUB_RECORD=str(self.record),
                   STUB_SESSIONS=str(self.sessions_file),
                   STUB_NEW_TOKEN=NEW_TOKEN,
                   STUB_ISSUED_ROWS=json.dumps([NEW_ROW]),
                   STUB_TOOLS=str(self.tools),
                   STUB_TEMP_SEEN=str(self.temp_seen),
                   STUB_TOKEN_FILE=str(self.token_file),
                   STUB_REVOKE_SAW=str(self.revoke_saw))
        proc = subprocess.run([sys.executable, "-c", script], env=env,
                              capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        if os.name != "nt":
            self.assertEqual(json.loads(self.temp_seen.read_text())["mode"], 0o600)
        self.assert_private(self.token_file)

    def test_an_expired_token_can_be_renewed(self):
        # Its session has already dropped out of the active list.
        self.server()
        out = self.renewed(sessions=list(BYSTANDERS))
        self.assertEqual(out["old_session"], "none_active")
        self.assertEqual(out["expires_at"], NEW_EXPIRY)
        self.assertNotIn("note", out)
        self.assertEqual(self.revoked(), [])

    def test_stale_temp_file_is_removed(self):
        self.server()
        stale = self.tools / ".t3a-token.renew-killedrun"
        stale.write_text("a token from a killed run\n")
        self.renewed()
        self.assertFalse(stale.exists())

    # --- refused before anything is issued --------------------------------

    def test_no_token_file_is_issue_tokens_job(self):
        proc = self.renew()
        self.assert_error(proc, "NO_TOKEN", 3)
        self.assertIn("issue-token", json.loads(proc.stderr)["message"])
        self.assertFalse(self.token_file.exists())
        self.assertEqual(self.calls(), [], "the CLI must not have run")

    def test_token_behind_a_symlink(self):
        real = self.tmp / "real-token"
        real.write_text(TOKEN, encoding="utf-8")
        if os.name == "nt":
            t3a.restrict_private_path(str(real), is_dir=False)
            try:
                self.token_file.symlink_to(real)
            except OSError as e:
                if getattr(e, "winerror", None) == 1314:
                    self.skipTest("file symlinks need privilege")
                raise
        else:
            real.chmod(0o600)
            self.token_file.symlink_to(real)
        proc = self.renew()
        self.assert_error(proc, "TOKEN_INSECURE", 3)
        self.assertTrue(self.token_file.is_symlink())
        self.assertEqual(real.read_text(), TOKEN)
        self.assertEqual(self.calls(), [])

    def test_token_readable_by_others(self):
        self.write_token(mode=0o644)
        self.failed("TOKEN_INSECURE", 3)
        self.assertEqual(self.calls(), [])

    def test_missing_cli(self):
        self.write_token()
        self.write_runtime(3773)
        self.failed("T3CLI_NOT_FOUND", 5, T3M_T3CLI=str(self.tmp / "nope"))

    def test_server_not_running_issues_nothing(self):
        self.write_token()
        self.failed("T3_NOT_RUNNING", 4)
        self.assertEqual(self.calls(), [])

    def test_non_local_server_issues_nothing(self):
        self.write_token()
        self.write_runtime(3773, host="93.184.216.34")
        self.failed("T3_NOT_LOCAL", 4)
        self.assertEqual(self.calls(), [])

    def test_arguments_are_refused(self):
        self.write_token()
        self.assert_error(self.run_t3a("renew", "extra"), "USAGE", 2)
        self.assert_error(self.run_t3a("renew", "--ttl", "1d"), "USAGE", 2)
        self.assertEqual(self.token_file.read_text(), TOKEN + "\n")
        self.assertEqual(self.calls(), [])

    # --- failures before the rename leave the token file intact -----------

    def test_issue_failure(self):
        self.server()
        message = self.failed("ISSUE_FAILED", 5, issued=[], STUB_ISSUE_EXIT="7")
        self.assertIn("not changed", message)
        self.assertIn("No new session", message)
        self.assertEqual(self.revoked(), [])

    def test_issue_failure_after_a_session_was_created(self):
        self.server()
        message = self.failed("ISSUE_FAILED", 5, STUB_ISSUE_EXIT="7")
        self.assertEqual(self.revoked(), [NEW_SESSION])
        self.assertIn("new session was revoked", message)

    def test_empty_issue_output(self):
        self.server()
        self.failed("ISSUE_FAILED", 5, issued=[], STUB_ISSUE_OUTPUT="")

    def test_unusable_issue_output_is_never_sent(self):
        server = self.server()
        self.failed("ISSUE_FAILED", 5, STUB_ISSUE_OUTPUT="not a token\n")
        self.assertEqual(server.handshakes, [])
        self.assertEqual(self.revoked(), [NEW_SESSION])

    def test_issue_timeout(self):
        (self.tools / "t3a.py").write_text(
            T3A.read_text().replace("CLI_TIMEOUT = 60", "CLI_TIMEOUT = 1"))
        self.server()
        self.failed("ISSUE_FAILED", 5, issued=[], STUB_ISSUE_SLEEP="5")

    def test_new_token_rejected(self):
        self.server(reject_token=NEW_TOKEN)
        message = self.failed("TOKEN_REJECTED", 3)
        # Nothing here may send anyone to delete the good token file.
        self.assertNotIn("elete", message)
        self.assertIn("not changed", message)
        self.assertEqual(self.revoked(), [NEW_SESSION])
        self.assertIn("new session was revoked", message)
        self.assertIn(OLD_SESSION, self.listed_ids())

    def test_server_gone_by_the_check(self):
        self.write_token()
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        self.write_runtime(port)
        self.failed("T3_NOT_RUNNING", 4)
        self.assertEqual(self.revoked(), [NEW_SESSION])

    def test_connection_dropped_during_the_check(self):
        self.server(close_after_upgrade=True)
        self.failed("T3_PROTOCOL", 4)
        self.assertEqual(self.revoked(), [NEW_SESSION])

    def test_failed_check_when_the_new_session_cannot_be_identified(self):
        self.server(reject_token=NEW_TOKEN)
        message = self.failed("TOKEN_REJECTED", 3, STUB_LIST="fail")
        self.assertEqual(self.revoked(), [], "nothing may be revoked blindly")
        self.assertIn("may be left behind", message)
        self.assertIn("issued last", message)

    def test_failed_check_with_two_new_sessions_revokes_nothing(self):
        self.server(reject_token=NEW_TOKEN)
        message = self.failed("TOKEN_REJECTED", 3,
                              issued=[NEW_ROW, session(SPARE_SESSION)])
        self.assertEqual(self.revoked(), [])
        self.assertIn("may be left behind", message)

    def test_rename_failure(self):
        # Something takes the token file's place, so the rename cannot work.
        def obstruct():
            self.token_file.unlink()
            self.token_file.mkdir()
        self.start_server(on_handshake=obstruct)
        proc = self.renew()
        self.assert_error(proc, "RENEW_FAILED", 5)
        self.assertTrue(self.token_file.is_dir())
        self.assertEqual(self.revoked(), [NEW_SESSION])

    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                     "root ignores folder permissions")
    def test_temp_file_cannot_be_created(self):
        self.server()
        self.tools.chmod(0o500)
        self.addCleanup(self.tools.chmod, 0o700)
        self.failed("RENEW_FAILED", 5, issued=[])
        self.assertNotIn("issue", self.verbs(), "nothing may be issued")

    # --- after the rename: renewed, and honest about the old session ------

    def test_list_unreadable_from_the_start(self):
        self.server()
        for mode in ("fail", "garbage"):
            with self.subTest(mode=mode):
                self.record.unlink(missing_ok=True)
                self.write_token()
                out = self.renewed(STUB_LIST=mode)
                self.assert_left_active(out)
                self.assertIsNone(out["expires_at"])

    def test_list_unreadable_after_the_rename(self):
        self.server()
        out = self.renewed(STUB_LIST="ok,fail")
        self.assert_left_active(out)
        self.assertIsNone(out["expires_at"])

    def test_list_shape_changed(self):
        self.server()
        for rows in ({"sessions": []}, ["not a row"], [{"subject": "t3-muse",
                                                        "client": {"label": "t3-muse"}}]):
            with self.subTest(rows=rows):
                self.record.unlink(missing_ok=True)
                self.write_token()
                out = self.renewed(sessions=rows, issued=[])
                self.assert_left_active(out)

    def test_flag_like_session_id_is_never_passed_on(self):
        self.server()
        out = self.renewed(sessions=[session("--all")])
        self.assert_left_active(out)

    def test_new_session_not_in_the_list(self):
        # The only candidate might be anything, so it must be left alone.
        self.server()
        out = self.renewed(issued=[])
        self.assert_left_active(out)
        self.assertIn(OLD_SESSION, self.listed_ids())

    def test_two_new_sessions(self):
        self.server()
        out = self.renewed(issued=[NEW_ROW, session(SPARE_SESSION)])
        self.assert_left_active(out)

    def test_two_old_sessions(self):
        self.server()
        out = self.renewed(sessions=[session(OLD_SESSION),
                                     session(SPARE_SESSION)])
        self.assert_left_active(out)
        self.assertEqual(out["expires_at"], NEW_EXPIRY)
        self.assertIn("2 older", out["note"])

    def test_only_the_session_the_old_token_names_is_revoked(self):
        def naming(session_id):
            claims = json.dumps({"sid": session_id, "sub": "t3-muse"})
            payload = base64.urlsafe_b64encode(claims.encode()).decode()
            return payload.rstrip("=") + ".signature\n"
        self.server()
        self.token_file.write_text(naming(OLD_SESSION))
        self.assertEqual(self.renewed()["old_session"], "revoked")
        self.assertEqual(self.revoked(), [OLD_SESSION])

        self.record.unlink()
        self.token_file.write_text(naming(SPARE_SESSION))
        out = self.renewed()
        self.assert_left_active(out)
        self.assertIn(OLD_SESSION, self.listed_ids())

    def test_revoke_failure_is_reported(self):
        self.server()
        out = self.renewed(STUB_REVOKE="fail")
        self.assertEqual(out["old_session"], "left_active")
        self.assertEqual(self.revoked(), [OLD_SESSION])
        self.assertIn("t3 auth session revoke", out["note"])

    def test_revoke_that_exits_0_without_revoking_is_not_believed(self):
        self.server()
        out = self.renewed(STUB_REVOKE="noop")
        self.assertEqual(out["old_session"], "left_active")
        self.assertIn(OLD_SESSION, self.listed_ids())

    def test_revoke_that_cannot_be_confirmed_is_not_believed(self):
        self.server()
        out = self.renewed(STUB_LIST="ok,ok,fail")
        self.assertEqual(out["old_session"], "left_active")
        self.assertIn("did not confirm", out["note"])


class AnswerArgumentsTest(T3aCase):
    """Refused before any file or socket is touched: no token, no server."""

    def test_approve_without_flag(self):
        self.assert_error(self.run_t3a("answer", APPROVAL_ID, "approve"),
                          "USER_APPROVAL_REQUIRED", 2)

    def test_deny_without_flag(self):
        self.assert_error(self.run_t3a("answer", APPROVAL_ID, "deny"),
                          "USER_APPROVAL_REQUIRED", 2)

    def test_flag_with_free_text(self):
        self.assert_error(
            self.run_t3a("answer", APPROVAL_ID, "yes", "--user-approved"),
            "USAGE", 2)

    def test_flag_only_counts_in_last_position(self):
        self.assert_error(
            self.run_t3a("answer", APPROVAL_ID, "--user-approved", "approve"),
            "USAGE", 2)
        self.assert_error(
            self.run_t3a("answer", "--user-approved", APPROVAL_ID, "approve"),
            "USAGE", 2)

    def test_empty_and_blank_text(self):
        for text in ("", "   ", "\n"):
            self.assert_error(self.run_t3a("answer", QUESTION_ID, text),
                              "INVALID_ANSWER", 2)

    def test_text_too_long(self):
        self.assert_error(self.run_t3a("answer", QUESTION_ID, "x" * 4001),
                          "INVALID_ANSWER", 2)

    def test_text_starting_with_a_dash(self):
        for text in ("-rf", "--user-approved-ish", "  -x"):
            self.assert_error(self.run_t3a("answer", QUESTION_ID, text),
                              "INVALID_ANSWER", 2)

    def test_bad_request_id(self):
        for bad in ("-x", "", "a b", "a\n", "a/b", "x" * 801):
            self.assert_error(self.run_t3a("answer", bad, "hello"),
                              "INVALID_REQUEST_ID", 2)

    def test_argument_counts(self):
        self.assert_error(self.run_t3a("answer"), "USAGE", 2)
        self.assert_error(self.run_t3a("answer", QUESTION_ID), "USAGE", 2)
        self.assert_error(self.run_t3a("answer", QUESTION_ID, "a", "b"),
                          "USAGE", 2)

    def test_top_level_usage(self):
        self.assert_error(self.run_t3a(), "USAGE", 2)
        self.assert_error(self.run_t3a("bogus"), "USAGE", 2)
        self.assert_error(self.run_t3a("pending", "extra"), "USAGE", 2)
        self.assert_error(self.run_t3a("issue-token", "--ttl", "1d"), "USAGE", 2)
        self.assertFalse(self.token_file.exists())


class ConnectionTest(T3aCase):
    def test_no_token(self):
        self.assert_error(self.run_t3a("pending"), "NO_TOKEN", 3)

    def test_token_readable_by_others(self):
        self.write_token(mode=0o644)
        self.assert_error(self.run_t3a("pending"), "TOKEN_INSECURE", 3)

    def test_token_behind_a_symlink(self):
        real = self.tmp / "real-token"
        real.write_text(TOKEN, encoding="utf-8")
        if os.name == "nt":
            t3a.restrict_private_path(str(real), is_dir=False)
            try:
                self.token_file.symlink_to(real)
            except OSError as e:
                if getattr(e, "winerror", None) == 1314:
                    self.skipTest("file symlinks need privilege")
                raise
        else:
            real.chmod(0o600)
            self.token_file.symlink_to(real)
        self.assert_error(self.run_t3a("pending"), "TOKEN_INSECURE", 3)

    def test_no_runtime_file(self):
        self.write_token()
        self.assert_error(self.run_t3a("pending"), "T3_NOT_RUNNING", 4)

    def test_boolean_is_not_a_runtime_port(self):
        self.write_token()
        self.write_runtime(True)
        self.assert_error(self.run_t3a("pending"), "T3_NOT_RUNNING", 4)

    def test_runtime_must_be_a_trusted_regular_file(self):
        self.write_token()
        self.write_runtime(3773)
        runtime = self.t3_home / "userdata" / "server-runtime.json"
        if os.name == "nt":
            grant_allow(str(runtime), rights="GW")
            self.assert_error(self.run_t3a("pending"), "T3_NOT_LOCAL", 4)
            moved = runtime.rename(runtime.with_suffix(".original"))
            target_dir = self.tmp / "runtime-target"
            target_dir.mkdir()
            import _winapi
            _winapi.CreateJunction(str(target_dir), str(runtime))
            self.assert_error(self.run_t3a("pending"), "T3_NOT_LOCAL", 4)
            return
        runtime.chmod(0o666)
        self.assert_error(self.run_t3a("pending"), "T3_NOT_LOCAL", 4)
        moved = runtime.rename(runtime.with_suffix(".original"))
        moved.chmod(0o600)
        runtime.symlink_to(moved)
        self.assert_error(self.run_t3a("pending"), "T3_NOT_RUNNING", 4)

    def test_credential_must_be_a_regular_file(self):
        if os.name == "nt":
            self.token_file.mkdir()
        else:
            os.mkfifo(self.token_file, 0o600)
        self.assert_error(self.run_t3a("pending"), "TOKEN_INSECURE", 3)

    def test_server_down(self):
        self.write_token()
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        self.write_runtime(port)
        self.assert_error(self.run_t3a("pending"), "T3_NOT_RUNNING", 4)

    def test_token_is_never_sent_off_the_mac(self):
        self.write_token()
        for host in ("93.184.216.34", "100.64.0.1", "example.com", "", None):
            self.write_runtime(3773, host=host)
            self.assert_error(self.run_t3a("pending"), "T3_NOT_LOCAL", 4)

    def test_rejected_token(self):
        for status in (401, 403):
            self.start_server(status=status)
            self.assert_error(self.run_t3a("pending"), "TOKEN_REJECTED", 3)

    def test_incompatible_server(self):
        self.start_server(status=426)
        self.assert_error(self.run_t3a("pending"), "T3_PROTOCOL", 4)

    def test_connection_dropped(self):
        self.start_server(close_after_upgrade=True)
        self.assert_error(self.run_t3a("pending"), "T3_PROTOCOL", 4)


class PendingTest(T3aCase):
    def listed(self):
        proc = self.run_t3a("pending")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return {entry["request_id"]: entry for entry in json.loads(proc.stdout)}

    def test_lists_every_answerable_kind(self):
        self.start_server()
        listed = self.listed()
        self.assertEqual(set(listed), {
            APPROVAL_ID, SECOND_APPROVAL_ID, QUESTION_ID, STRICT_ID, MULTI_ID,
            MULTISELECT_ID, DEAD_ID, BLIND_ID, LIMITED_ID, WARNED_ID})

    def test_approval_entry(self):
        self.start_server()
        entry = self.listed()[APPROVAL_ID]
        self.assertEqual(entry["kind"], "approval")
        self.assertEqual(entry["provider_kind"], "command")
        self.assertEqual(entry["thread_id"], "thread-a")
        self.assertEqual(entry["thread_title"], "Approvals")
        self.assertEqual(entry["summary"], "rm -rf build")
        self.assertEqual(entry["reason"], "clean up")
        self.assertEqual(entry["choices"],
                         [{"answer": "approve"}, {"answer": "deny"}])
        self.assertIs(entry["answerable"], True)

    def test_question_entry_with_choices(self):
        self.start_server()
        entry = self.listed()[QUESTION_ID]
        self.assertEqual(entry["kind"], "user-input")
        self.assertEqual(entry["summary"], "Which database?")
        self.assertEqual(entry["choices"], [
            {"answer": "pg", "label": "Postgres", "description": "relational"},
            {"answer": "SQLite", "label": "SQLite", "description": "embedded"},
        ])

    def test_multi_question_entry_is_flagged(self):
        self.start_server()
        entry = self.listed()[MULTI_ID]
        self.assertIs(entry["answerable"], False)
        self.assertEqual([q["id"] for q in entry["questions"]], ["q1", "q2"])

    def test_unanswerable_entries_say_why(self):
        self.start_server()
        listed = self.listed()
        self.assertEqual(listed[DEAD_ID]["unanswerable_reason"],
                         "provider restarted")
        self.assertIsNone(listed[BLIND_ID]["summary"])
        self.assertIs(listed[BLIND_ID]["answerable"], False)

    def test_offered_options_limit_and_warn(self):
        self.start_server()
        listed = self.listed()
        self.assertEqual(listed[LIMITED_ID]["choices"], [{"answer": "deny"}])
        self.assertEqual(listed[WARNED_ID]["choices"],
                         [{"answer": "approve", "warning": "careful"},
                          {"answer": "deny"}])

    def test_wire_format(self):
        server = self.start_server()
        self.listed()
        handshake = server.handshakes[0]
        request_line = handshake.split("\r\n")[0]
        self.assertEqual(request_line,
                         "GET /ws?orchestrationProtocol=2 HTTP/1.1")
        self.assertIn(f"Authorization: Bearer {TOKEN}", handshake)
        self.assertEqual(server.unmasked_frames, 0)
        self.assertEqual(server.pongs, [b"ka"], "pings must be answered")
        self.assertEqual(server.interrupted, ["1"], "the stream must be stopped")
        first = server.requests[0]
        self.assertEqual(first, {"_tag": "Request", "id": "1",
                                 "tag": "orchestration.subscribeShell",
                                 "payload": {}, "headers": []})
        fetched = [r["payload"]["threadId"] for r in server.requests[1:]]
        self.assertEqual(fetched, ["thread-a", "thread-b", "thread-c", "thread-d"])

    def test_pending_never_dispatches(self):
        server = self.start_server()
        self.listed()
        self.assertFalse([r for r in server.requests
                          if r["tag"] == "orchestration.dispatchCommand"])


class AnswerTest(T3aCase):
    def dispatched(self, server):
        return [r["payload"] for r in server.requests
                if r["tag"] == "orchestration.dispatchCommand"]

    def answered(self, *args, **server_kwargs):
        server = self.start_server(**server_kwargs)
        proc = self.run_t3a("answer", *args)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        commands = self.dispatched(server)
        self.assertEqual(len(commands), 1, "exactly one dispatch")
        self.assertTrue(commands[0].pop("commandId").startswith("t3a:"))
        return json.loads(proc.stdout), commands[0]

    def refused(self, code, exit_code, *args):
        server = self.start_server()
        self.assert_error(self.run_t3a("answer", *args), code, exit_code)
        self.assertEqual(self.dispatched(server), [], "nothing may be sent")

    def test_approve_is_single_use_accept(self):
        out, command = self.answered(APPROVAL_ID, "approve", "--user-approved")
        self.assertEqual(command, {
            "type": "runtime-request.respond", "threadId": "thread-a",
            "requestId": APPROVAL_ID, "decision": "accept"})
        self.assertIs(out["answered"], True)
        self.assertIs(out["user_approved"], True)
        self.assertEqual(out["decision"], "accept")
        self.assertEqual(out["ack"], {"sequence": 42})

    def test_deny_is_decline(self):
        _, command = self.answered(SECOND_APPROVAL_ID, "deny", "--user-approved")
        self.assertEqual(command["decision"], "decline")
        self.assertEqual(command["requestId"], SECOND_APPROVAL_ID)

    def test_free_text_on_an_approval_is_refused(self):
        self.refused("INVALID_APPROVAL_RESPONSE", 2, APPROVAL_ID, "yes")
        self.refused("INVALID_APPROVAL_RESPONSE", 2, APPROVAL_ID, "Approve")
        self.refused("INVALID_APPROVAL_RESPONSE", 2, APPROVAL_ID, "approve ")

    def test_question_custom_text(self):
        out, command = self.answered(QUESTION_ID, "  MySQL please  ")
        self.assertEqual(command["answers"], {"which": "MySQL please"})
        self.assertNotIn("decision", command)
        self.assertIs(out["user_approved"], False)

    def test_question_option_sends_its_value(self):
        _, by_value = self.answered(QUESTION_ID, "pg")
        self.assertEqual(by_value["answers"], {"which": "pg"})
        _, by_label = self.answered(QUESTION_ID, "Postgres")
        self.assertEqual(by_label["answers"], {"which": "pg"})
        _, labelled = self.answered(QUESTION_ID, "SQLite")
        self.assertEqual(labelled["answers"], {"which": "SQLite"})

    def test_question_answered_with_a_literal_approve(self):
        _, command = self.answered(QUESTION_ID, "approve", "--user-approved")
        self.assertEqual(command["answers"], {"which": "approve"})
        self.assertNotIn("decision", command)

    def test_multi_select_sends_a_list(self):
        _, command = self.answered(MULTISELECT_ID, "One")
        self.assertEqual(command["answers"], {"multi": ["One"]})

    def test_custom_text_refused_where_not_allowed(self):
        self.refused("ANSWER_NOT_A_CHOICE", 6, STRICT_ID, "Something else")

    def test_multi_question_is_refused(self):
        self.refused("MULTI_QUESTION", 6, MULTI_ID, "one text for both")

    def test_unknown_or_resolved_request(self):
        self.refused("REQUEST_NOT_FOUND", 6, "runtime-request:nope", "hello")
        self.refused("REQUEST_NOT_FOUND", 6, RESOLVED_ID, "approve",
                     "--user-approved")
        self.refused("REQUEST_NOT_FOUND", 6, TOOL_CALL_ID, "approve",
                     "--user-approved")

    def test_not_resumable_is_refused(self):
        self.refused("NOT_ANSWERABLE", 6, DEAD_ID, "approve", "--user-approved")

    def test_request_without_details_is_refused(self):
        self.refused("DETAILS_UNAVAILABLE", 6, BLIND_ID, "approve",
                     "--user-approved")

    def test_decision_the_request_does_not_offer(self):
        self.refused("DECISION_NOT_OFFERED", 6, LIMITED_ID, "approve",
                     "--user-approved")
        _, command = self.answered(LIMITED_ID, "deny", "--user-approved")
        self.assertEqual(command["decision"], "decline")

    def test_server_rejection_is_reported(self):
        server = self.start_server(dispatch_exit={
            "_tag": "Failure", "cause": [{"_tag": "Fail", "error": {
                "_tag": "OrchestrationV2DispatchCommandError",
                "message": "Failed", "detail": "already answered"}}]})
        proc = self.run_t3a("answer", APPROVAL_ID, "approve", "--user-approved")
        self.assert_error(proc, "SERVER_REJECTED", 7)
        self.assertIn("already answered", proc.stderr)
        self.assertEqual(len(self.dispatched(server)), 1)

    def test_missing_scope_is_reported(self):
        self.start_server(dispatch_exit={
            "_tag": "Failure", "cause": [{"_tag": "Fail", "error": {
                "_tag": "EnvironmentAuthorizationError",
                "message": "missing required scope",
                "requiredScope": "orchestration:operate"}}]})
        proc = self.run_t3a("answer", APPROVAL_ID, "deny", "--user-approved")
        self.assert_error(proc, "TOKEN_SCOPE", 3)

    def test_token_comes_from_the_file_not_the_arguments(self):
        server = self.start_server()
        self.run_t3a("answer", APPROVAL_ID, "deny", "--user-approved")
        for request in server.requests:
            self.assertNotIn(TOKEN, json.dumps(request))


@unittest.skipUnless(os.name == "nt", "Windows ACL and shim behavior")
class WindowsSecurityTest(T3aCase):
    def test_drive_abs_path_rules(self):
        for good in (r"C:\foo\bar", "c:/foo", "C:\\", r"Z:\a b\c.exe"):
            self.assertTrue(t3a.is_drive_abs_path(good), good)
        for bad in (r"\\server\share", r"\\.\pipe\x", r"C:foo", r"C:\a\..\b",
                    r"C:\a:b", 'C:\\a"b', "C:\\a|b", "", "C:", r"\foo", None, 7):
            self.assertFalse(t3a.is_drive_abs_path(bad), bad)

    def test_everyone_read_breaks_private_but_write_breaks_trusted(self):
        self.write_token()
        self.assertTrue(t3a.is_private_path(str(self.token_file)))
        grant_allow(str(self.token_file), rights="GR")
        self.assertFalse(t3a.is_private_path(str(self.token_file)))
        self.assertTrue(t3a.is_trusted_path(str(self.token_file)),
                        "read access for others stays trusted")
        grant_allow(str(self.token_file), rights="GW")
        self.assertFalse(t3a.is_trusted_path(str(self.token_file)))
        self.assert_error(self.run_t3a("pending"), "TOKEN_INSECURE", 3)

    def test_owner_rights_ace_is_accepted_once_owner_is_trusted(self):
        self.write_token()
        grant_allow(str(self.token_file), sid="S-1-3-4", rights="FA")
        self.assertTrue(t3a.is_private_path(str(self.token_file)))
        # The token is accepted; only the missing server is reported.
        self.assert_error(self.run_t3a("pending"), "T3_NOT_RUNNING", 4)

    def test_hardlinked_token_is_rejected(self):
        self.write_token()
        os.link(self.token_file, self.tmp / "hardlinked-token")
        self.assert_error(self.run_t3a("pending"), "TOKEN_INSECURE", 3)

    def test_junction_token_is_rejected(self):
        import _winapi
        target = self.tmp / "token-target-dir"
        target.mkdir()
        _winapi.CreateJunction(str(target), str(self.token_file))
        self.assert_error(self.run_t3a("pending"), "TOKEN_INSECURE", 3)

    def _shim_text(self, exe, entry, home, cli_value=None, run_exe=None,
                   *, chcp=False, escape=True):
        def esc(value):
            text = str(value)
            return text.replace("%", "%%") if escape else text

        lines = [
            "@echo off",
            "rem Written by T3 Code: runs the desktop app's bundled t3 CLI.",
            "setlocal EnableExtensions DisableDelayedExpansion",
        ]
        if chcp:
            lines.append(
                'for /f "tokens=2 delims=:." %%c in (\'chcp\') '
                'do set "t3_codepage=%%c"')
            lines.append("chcp 65001 >nul")
        lines += [
            f'set "T3CODE_CLI_PATH={esc(cli_value or exe)}"',
            f'if not defined T3CODE_HOME set "T3CODE_HOME={esc(home)}"',
            'set "ELECTRON_RUN_AS_NODE=1"',
            'set "T3CODE_DESKTOP_CLI_LAUNCHER=1"',
            f'if exist "{esc(exe)}" goto run',
        ]
        if chcp:
            lines.append("chcp %t3_codepage% >nul")
        lines += [
            "echo T3 Code has moved or been removed. Open the app once to update this command. 1>&2",
            "exit /b 127",
            ":run",
            f'"{esc(run_exe or exe)}" "{esc(entry)}" %*',
            'set "t3_exit=%ERRORLEVEL%"',
        ]
        if chcp:
            lines.append("chcp %t3_codepage% >nul")
        lines.append("exit /b %t3_exit%")
        return "\r\n".join(lines) + "\r\n"

    def _fake_install(self, name="shim-app"):
        app = self.tmp / name
        (app / "resources").mkdir(parents=True)
        exe = app / "T3 Code (Beta).exe"
        exe.write_bytes(b"fake")
        asar = app / "resources" / "server.asar"
        asar.write_bytes(b"asar")
        entry = str(asar) + r"\apps\server\dist\bin.mjs"
        home = str(self.tmp / "fake-t3-home")
        t3a.restrict_private_path(str(exe), is_dir=False)
        t3a.restrict_private_path(str(asar), is_dir=False)
        t3a.restrict_private_path(str(app / "resources"), is_dir=True)
        t3a.restrict_private_path(str(app), is_dir=True)
        return exe, asar, entry, home

    def test_desktop_cli_shim_is_parsed_without_cmd(self):
        exe, _asar, entry, home = self._fake_install()
        shim = self.tmp / "t3.cmd"
        shim.write_bytes(self._shim_text(str(exe), entry, home).encode())
        with unittest.mock.patch.dict(os.environ):
            os.environ.pop("T3M_T3_HOME", None)
            os.environ.pop("T3CODE_HOME", None)
            prefix, env = t3a.resolve_t3_cli(explicit=str(shim))
        self.assertEqual(prefix, [str(exe), entry])
        self.assertEqual(env["ELECTRON_RUN_AS_NODE"], "1")
        self.assertEqual(env["T3CODE_DESKTOP_CLI_LAUNCHER"], "1")
        self.assertEqual(env["T3CODE_HOME"], home)
        self.assertTrue(env["T3CODE_CLI_PATH"])

    def test_desktop_cli_shim_refusals(self):
        exe, _asar, entry, home = self._fake_install()
        cases = {
            "arbitrary": "@echo off\r\nevil --run-anything\r\n",
            "mismatched-exe": self._shim_text(
                str(exe), entry, home,
                run_exe=str(self.tmp / "other.exe")),
            "lone-percent": self._shim_text(str(exe) + "%X", entry, home,
                                             escape=False),
            "no-asar": self._shim_text(str(exe), str(exe), home),
            "missing-exe": self._shim_text(str(self.tmp / "nope.exe"),
                                           entry, home),
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                shim = self.tmp / f"t3-{name}.cmd"
                shim.write_bytes(text.encode())
                with self.assertRaises(t3a.T3aError) as caught:
                    t3a._resolve_cli_invocation(str(shim), explicit=False)
                self.assertEqual(caught.exception.code, "T3CLI_NOT_FOUND")
        # The same refusal surfaces through the CLI, leaving no token file.
        bad = self.tmp / "t3-arbitrary.cmd"
        proc = self.run_t3a("issue-token", T3M_T3CLI=str(bad))
        self.assert_error(proc, "T3CLI_NOT_FOUND", 5)
        self.assertFalse(self.token_file.exists())

    def test_desktop_cli_shim_codepage_and_percent_paths(self):
        exe, _asar, entry, home = self._fake_install("T3 Code %app%")
        for chcp in (False, True):
            with self.subTest(chcp=chcp):
                shim = self.tmp / f"t3-codepage-{chcp}.cmd"
                shim.write_bytes(self._shim_text(
                    str(exe), entry, home, chcp=chcp).encode("utf-8"))
                self.assertIn("%%", shim.read_text(encoding="utf-8"))
                with unittest.mock.patch.dict(os.environ):
                    os.environ.pop("T3M_T3_HOME", None)
                    os.environ.pop("T3CODE_HOME", None)
                    prefix, env = t3a.resolve_t3_cli(explicit=str(shim))
                self.assertEqual(prefix, [str(exe), entry])
                self.assertEqual(env["T3CODE_HOME"], home)
        valid = self._shim_text(str(exe), entry, home, chcp=True)
        for_line = ('for /f "tokens=2 delims=:." %%c in (\'chcp\') '
                    'do set "t3_codepage=%%c"')
        ascii_text = self._shim_text(str(exe), entry, home)
        variants = {
            "drop-for": valid.replace(for_line + "\r\n", "", 1),
            "drop-utf8": valid.replace("chcp 65001 >nul\r\n", "", 1),
            "drop-restore": valid.replace(
                "chcp %t3_codepage% >nul\r\nexit /b %t3_exit%",
                "exit /b %t3_exit%", 1),
            "modified-restore": valid.replace(
                "chcp %t3_codepage% >nul", "chcp 65001 >nul"),
            "ascii-with-restore": ascii_text.replace(
                "echo T3 Code has moved",
                "chcp %t3_codepage% >nul\r\necho T3 Code has moved", 1),
        }
        for name, text in variants.items():
            with self.subTest(variant=name):
                shim = self.tmp / f"t3-variant-{name}.cmd"
                shim.write_bytes(text.encode("utf-8"))
                with self.assertRaises(t3a.T3aError) as caught:
                    t3a.resolve_t3_cli(explicit=str(shim))
                self.assertEqual(caught.exception.code, "T3CLI_NOT_FOUND")

    def test_desktop_cli_shim_untrusted_exe_and_asar_rejected(self):
        exe, _asar, entry, home = self._fake_install("shim-app-untrusted")
        grant_allow(str(exe), rights="GW")
        shim = self.tmp / "t3-untrusted-exe.cmd"
        shim.write_bytes(self._shim_text(str(exe), entry, home).encode())
        with self.assertRaises(t3a.T3aError):
            t3a.resolve_t3_cli(explicit=str(shim))
        exe, asar, entry, home = self._fake_install("shim-app-untrusted2")
        grant_allow(str(asar), rights="GW")
        shim = self.tmp / "t3-untrusted-asar.cmd"
        shim.write_bytes(self._shim_text(str(exe), entry, home).encode())
        with self.assertRaises(t3a.T3aError):
            t3a.resolve_t3_cli(explicit=str(shim))

    def test_desktop_cli_shim_home_precedence(self):
        exe, _asar, entry, home = self._fake_install("shim-app-home")
        shim = self.tmp / "t3-home.cmd"
        shim.write_bytes(self._shim_text(str(exe), entry, home).encode())
        owner = str(self.tmp / "owner-home")
        existing = str(self.tmp / "existing-home")
        with unittest.mock.patch.dict(
                os.environ, {"T3M_T3_HOME": owner, "T3CODE_HOME": existing}):
            _prefix, env = t3a.resolve_t3_cli(explicit=str(shim))
            self.assertEqual(env["T3CODE_HOME"], owner)
        with unittest.mock.patch.dict(os.environ):
            os.environ.pop("T3M_T3_HOME", None)
            os.environ["T3CODE_HOME"] = existing
            _prefix, env = t3a.resolve_t3_cli(explicit=str(shim))
            self.assertNotIn("T3CODE_HOME", env)
        with unittest.mock.patch.dict(os.environ):
            os.environ.pop("T3M_T3_HOME", None)
            os.environ.pop("T3CODE_HOME", None)
            _prefix, env = t3a.resolve_t3_cli(explicit=str(shim))
            self.assertEqual(env["T3CODE_HOME"], home)

    def test_native_exe_requires_trusted_file_and_parent(self):
        exe, _asar, _entry, _home = self._fake_install("shim-app-exe")
        prefix, _env = t3a.resolve_t3_cli(explicit=str(exe))
        self.assertEqual(prefix, [str(exe)])
        grant_allow(str(exe), rights="GW")
        with self.assertRaises(t3a.T3aError):
            t3a.resolve_t3_cli(explicit=str(exe))
        exe, _asar, _entry, _home = self._fake_install("shim-app-exe2")
        grant_allow(str(exe.parent), rights="GW")
        with self.assertRaises(t3a.T3aError):
            t3a.resolve_t3_cli(explicit=str(exe))

    def test_python_stub_needs_explicit_env(self):
        stub = self.cli  # extensionless shebang stub from setUp
        with self.assertRaises(t3a.T3aError) as caught:
            t3a._resolve_cli_invocation(str(stub), explicit=False)
        self.assertEqual(caught.exception.code, "T3CLI_NOT_FOUND")
        prefix, _env = t3a._resolve_cli_invocation(str(stub), explicit=True)
        self.assertEqual(prefix, [sys.executable, str(stub)])

    def test_default_cli_falls_back_to_t3_exe(self):
        home = self.tmp / "profile-home"
        exe = home / ".t3" / "bin" / "t3.exe"
        exe.parent.mkdir(parents=True)
        exe.write_bytes(b"fake")
        t3a.restrict_private_path(str(exe), is_dir=False)
        t3a.restrict_private_path(str(exe.parent), is_dir=True)
        with unittest.mock.patch.dict(os.environ):
            os.environ.pop("T3M_T3CLI", None)
            os.environ["USERPROFILE"] = str(home)
            os.environ["HOME"] = str(home)
            prefix, _env = t3a.t3_cli()
            # An empty T3M_T3CLI is not explicit and falls back too.
            os.environ["T3M_T3CLI"] = ""
            prefix_empty, _env = t3a.resolve_t3_cli()
        self.assertEqual([os.path.normpath(p) for p in prefix],
                         [os.path.normpath(str(exe))])
        self.assertEqual([os.path.normpath(p) for p in prefix_empty],
                         [os.path.normpath(str(exe))])


if __name__ == "__main__":
    unittest.main()
