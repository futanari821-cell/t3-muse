#!/usr/bin/env python3
"""Checks launchd plists/restart-bridge.sh and the Windows supervisor."""
import ctypes
import json
import os
import plistlib
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOG_LINE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{4} kickstart exit=(\d+)$")
FAKE_LAUNCHCTL = """#!/bin/sh
printf '%s\\n' "$*" >> "$STUB_CALLS"
[ -z "$STUB_DROP" ] || : > "$STUB_DROP"
exit "$STUB_EXIT"
"""


def render(name: str, home: str) -> dict:
    template = (HERE / name).read_text(encoding="utf-8")
    assert "__HOME__" in template, name
    assert "/Users/" not in template, name
    return plistlib.loads(template.replace("__HOME__", home).encode())


def check_templates() -> None:
    home = "/home/someone"
    base = f"{home}/t3-muse-bridge"

    bridge = render("com.muse.t3bridge.plist", home)
    assert bridge["Label"] == "com.muse.t3bridge", bridge
    assert bridge["ProgramArguments"] == [
        "/usr/bin/python3", f"{base}/bridge.py"], bridge

    restarter = render("com.muse.t3bridge-restarter.plist", home)
    assert restarter["Label"] == "com.muse.t3bridge-restarter", restarter
    assert restarter["ProgramArguments"] == [
        "/bin/sh", f"{base}/restart-bridge.sh"], restarter
    assert restarter["QueueDirectories"] == [f"{base}/restart-trigger"], restarter
    assert restarter["StandardOutPath"] == f"{base}/restart.log", restarter
    assert restarter["StandardErrorPath"] == f"{base}/restart.log", restarter
    assert "KeepAlive" not in restarter, restarter
    assert "RunAtLoad" not in restarter, restarter

    # both templates point at a file this repo ships
    for plist in (bridge, restarter):
        program = Path(plist["ProgramArguments"][1]).name
        assert (HERE / program).is_file(), program


def run_script(stub_exit: int = 0, seed=None, drop: str = "") -> dict:
    """Run the script as the plist does; return what it left behind."""
    with tempfile.TemporaryDirectory(prefix="restarter-test-") as tmp:
        root = Path(tmp)
        base = root / "home" / "t3-muse-bridge"
        trigger = base / "restart-trigger"
        trigger.mkdir(parents=True)
        if seed:
            seed(trigger)
        stubs = root / "stubs"
        stubs.mkdir()
        fake = stubs / "launchctl"
        fake.write_text(FAKE_LAUNCHCTL)
        fake.chmod(0o755)
        calls = root / "calls"
        env = dict(
            os.environ,
            HOME=str(root / "home"),
            USERPROFILE=str(root / "home"),
            PATH=f"{stubs}{os.pathsep}{os.environ['PATH']}",
            STUB_CALLS=str(calls),
            STUB_EXIT=str(stub_exit),
            STUB_DROP=str(trigger / drop) if drop else "",
        )
        proc = subprocess.run(
            ["/bin/sh", str(HERE / "restart-bridge.sh")],
            env=env, capture_output=True, text=True)
        assert proc.stderr == "", proc.stderr
        log = base / "restart.log"
        return {
            "exit": proc.returncode,
            "calls": calls.read_text().splitlines() if calls.exists() else [],
            "trigger": sorted(p.name for p in trigger.iterdir()),
            "log": log.read_text().splitlines() if log.exists() else [],
        }


def check_log(result: dict, code: int) -> None:
    assert len(result["log"]) == 1, result
    match = LOG_LINE.match(result["log"][0])
    assert match and int(match.group(1)) == code, result


def seed_everything(trigger: Path) -> None:
    # launchd treats any entry as "non-empty", so a leftover of any of these
    # kinds would re-run the job, and bounce the bridge, every few seconds
    for name in ("go", ".DS_Store", "..odd"):
        (trigger / name).write_text("ignored")
    (trigger / "folder").mkdir()
    (trigger / "folder" / "nested").write_text("ignored")


def check_script() -> None:
    expected = f"kickstart -k gui/{os.getuid()}/com.muse.t3bridge"

    result = run_script(seed=seed_everything)
    assert result["calls"] == [expected], result
    assert result["trigger"] == [], result
    assert result["exit"] == 0, result
    check_log(result, 0)

    # a failed kickstart still clears the trigger, so launchd cannot loop on it
    result = run_script(stub_exit=113, seed=seed_everything)
    assert result["trigger"] == [], result
    assert result["exit"] == 113, result
    check_log(result, 113)

    # a trigger dropped during the kickstart survives and gets its own run
    result = run_script(seed=seed_everything, drop="late")
    assert result["calls"] == [expected], result
    assert result["trigger"] == ["late"], result
    check_log(result, 0)

    # launchd can re-run the job with the folder already empty: no second bounce
    result = run_script()
    assert result["calls"] == [], result
    assert result["log"] == [], result
    assert result["exit"] == 0, result


SUPERVISOR = HERE / "win_supervisor.py"
FAKE_BRIDGE = (
    "import os, time\n"
    "open('heartbeat.txt', 'a', encoding='utf-8').write(str(os.getpid()) + '\\n')\n"
    "while True:\n"
    "    time.sleep(0.2)\n"
)


def pid_alive(pid: int) -> bool:
    if os.name == "nt":
        # os.kill(pid, 0) would terminate the target on Windows; never use it.
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_bool,
                                         ctypes.c_ulong]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p,
                                                ctypes.POINTER(ctypes.c_ulong)]
        kernel32.GetExitCodeProcess.restype = ctypes.c_bool
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED
        if not handle:
            return False
        try:
            code = ctypes.c_ulong(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _supervisor_env(base: Path):
    home = base.parent
    return dict(os.environ, HOME=str(home), USERPROFILE=str(home),
                PYTHONUTF8="1")


def supervisor_call(base: Path, *args, timeout=30):
    return subprocess.run(
        [sys.executable, str(SUPERVISOR), *args, "--base", str(base)],
        env=_supervisor_env(base),
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout)


def supervisor_status(base: Path):
    proc = supervisor_call(base, "--status")
    return proc.returncode, json.loads(proc.stdout)


def heartbeats(base: Path):
    path = base / "heartbeat.txt"
    if not path.exists():
        return []
    return [int(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def wait_heartbeats(base: Path, count: int, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        beats = heartbeats(base)
        if len(beats) >= count:
            return beats
        time.sleep(0.1)
    raise AssertionError(f"expected {count} heartbeats, got {heartbeats(base)}")


def check_supervisor() -> None:
    with tempfile.TemporaryDirectory(prefix="supervisor-test-") as tmp:
        base = Path(tmp) / "home" / "t3-muse-bridge"
        base.mkdir(parents=True)
        (base / "bridge.py").write_text(FAKE_BRIDGE, encoding="utf-8")
        trigger = base / "restart-trigger"
        trigger.mkdir()
        proc = None
        try:
            code, state = supervisor_status(base)
            assert code == 1 and state == {"state": "stopped"}, (code, state)

            # A stale stop file from a dead instance must be ignored.
            (base / "stop.deadbeefdeadbeef").write_text("stop", encoding="utf-8")
            proc = subprocess.Popen(
                [sys.executable, str(SUPERVISOR), "--base", str(base)],
                env=_supervisor_env(base),
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL)
            first = wait_heartbeats(base, 1)[0]
            code, state = supervisor_status(base)
            assert code == 0 and state["state"] == "running", (code, state)
            assert state["pid"] == proc.pid, state
            assert not (base / "stop.deadbeefdeadbeef").exists()

            # A duplicate instance exits at once without a second bridge.
            dup = supervisor_call(base, timeout=20)
            assert dup.returncode == 0, dup.stdout + dup.stderr
            time.sleep(1.0)
            assert heartbeats(base) == [first], heartbeats(base)

            # KeepAlive: killing the bridge child brings a replacement.
            if os.name == "nt":
                subprocess.run(["taskkill", "/PID", str(first), "/F"],
                               env=_supervisor_env(base),
                               capture_output=True, timeout=30)
            else:
                os.kill(first, 9)
            second = wait_heartbeats(base, 2)[1]
            assert second != first

            # A trigger with hidden files, a folder and a link restarts the
            # bridge, clears everything, and leaves the link target intact.
            (trigger / ".hidden").write_text("x", encoding="utf-8")
            folder = trigger / "folder"
            folder.mkdir()
            (folder / "nested.txt").write_text("x", encoding="utf-8")
            target = Path(tmp) / "link-target"
            target.mkdir()
            (target / "sentinel.txt").write_text("keep", encoding="utf-8")
            if os.name == "nt":
                import _winapi
                _winapi.CreateJunction(str(target), str(trigger / "link"))
            else:
                (trigger / "link").symlink_to(target, target_is_directory=True)
            third = wait_heartbeats(base, 3, timeout=25)[2]
            assert third != second
            assert (target / "sentinel.txt").read_text(encoding="utf-8") == "keep"
            deadline = time.monotonic() + 10
            while list(trigger.iterdir()) and time.monotonic() < deadline:
                time.sleep(0.1)
            assert list(trigger.iterdir()) == []
            log = (base / "restart.log").read_text(encoding="utf-8").splitlines()
            assert log and LOG_LINE.match(log[-1]) \
                and int(LOG_LINE.match(log[-1]).group(1)) == 0, log

            # --stop ends the child and releases the lock.
            stop = supervisor_call(base, "--stop", timeout=30)
            assert stop.returncode == 0, stop.stdout + stop.stderr
            assert json.loads(stop.stdout) == {"stopped": True}
            proc.wait(timeout=10)
            assert proc.returncode == 0
            code, state = supervisor_status(base)
            assert code == 1 and state["state"] == "stopped", (code, state)
            deadline = time.monotonic() + 10
            while pid_alive(third) and time.monotonic() < deadline:
                time.sleep(0.1)
            assert not pid_alive(third)
            assert not (base / "supervisor.json").exists()
            proc = None
        finally:
            if proc is not None and proc.poll() is None:
                supervisor_call(base, "--stop", timeout=10)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)
            if proc is not None:
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except Exception:
                            pass


def _start_supervisor(base: Path):
    return subprocess.Popen(
        [sys.executable, str(SUPERVISOR), "--base", str(base)],
        env=_supervisor_env(base),
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL)


def _stop_supervisor_proc(base: Path, proc) -> None:
    if proc is not None and proc.poll() is None:
        supervisor_call(base, "--stop", timeout=10)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    if proc is not None:
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass


def check_trigger_junction_rejected() -> None:
    import _winapi
    with tempfile.TemporaryDirectory(prefix="supervisor-junction-") as tmp:
        base = Path(tmp) / "home" / "t3-muse-bridge"
        base.mkdir(parents=True)
        (base / "bridge.py").write_text(FAKE_BRIDGE, encoding="utf-8")
        trigger = base / "restart-trigger"
        trigger.mkdir()
        proc = None
        try:
            proc = _start_supervisor(base)
            first = wait_heartbeats(base, 1)[0]
            victim = Path(tmp) / "victim"
            victim.mkdir()
            (victim / "sentinel.txt").write_text("keep", encoding="utf-8")
            trigger.rmdir()
            _winapi.CreateJunction(str(victim), str(trigger))
            time.sleep(2.5)
            assert (victim / "sentinel.txt").read_text(
                encoding="utf-8") == "keep"
            assert heartbeats(base) == [first], heartbeats(base)
            log = (base / "restart.log").read_text(encoding="utf-8")
            assert "is not a real directory" in log, log
        finally:
            _stop_supervisor_proc(base, proc)
            proc = None
            try:
                info = os.lstat(trigger)
                if getattr(info, "st_file_attributes", 0) & 0x400:
                    os.rmdir(trigger)  # removes the junction, not its target
            except OSError:
                pass
            assert (Path(tmp) / "victim" / "sentinel.txt").read_text(
                encoding="utf-8") == "keep"


def check_supervisor_kill_takes_child() -> None:
    with tempfile.TemporaryDirectory(prefix="supervisor-job-") as tmp:
        base = Path(tmp) / "home" / "t3-muse-bridge"
        base.mkdir(parents=True)
        (base / "bridge.py").write_text(FAKE_BRIDGE, encoding="utf-8")
        proc = None
        try:
            proc = _start_supervisor(base)
            first = wait_heartbeats(base, 1)[0]
            proc.kill()
            proc.wait(timeout=10)
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()
            proc = None
            deadline = time.monotonic() + 10
            while pid_alive(first) and time.monotonic() < deadline:
                time.sleep(0.1)
            assert not pid_alive(first), "child survived a killed supervisor"
        finally:
            _stop_supervisor_proc(base, proc)


def main() -> None:
    check_templates()
    if os.name != "nt":
        check_script()
    check_supervisor()
    if os.name == "nt":
        check_trigger_junction_rejected()
        check_supervisor_kill_takes_child()
    print("restarter tests: OK")


if __name__ == "__main__":
    main()
