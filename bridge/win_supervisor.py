#!/usr/bin/env python3
"""Windows supervisor for the t3-muse bridge daemon.

Runs bridge.py (KeepAlive), restarts it when anything appears in
restart-trigger/, and stops cleanly -- and only once -- through a
stop.<instance_id> file plus an exclusive lock on supervisor.lock.
A second instance exits at once instead of running a second bridge.

    python win_supervisor.py [--base <dir>]
    python win_supervisor.py --status [--base <dir>]
    python win_supervisor.py --stop [--timeout <sec>] [--base <dir>]

The default base is ~/t3-muse-bridge. Nothing here needs stdout/stderr,
so pythonw.exe can host it. The child bridge.py is put in a Job Object
with kill-on-close, so a dead supervisor never leaves it orphaned.
Never uses os.kill(pid, 0): on Windows that terminates the target.
"""
import argparse
import datetime
import json
import os
import signal
import stat
import subprocess
import sys
import time
import uuid
from pathlib import Path

LOCK_FILE = "supervisor.lock"
META_FILE = "supervisor.json"
STOP_PREFIX = "stop."
TRIGGER_DIR = "restart-trigger"
BRIDGE_LOG = "bridge.log"
RESTART_LOG = "restart.log"
POLL_SECONDS = 0.5
RESTART_BACKOFF_MIN = 0.5
RESTART_BACKOFF_MAX = 10.0
STOP_TIMEOUT_SECONDS = 15.0
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_CREATE_NO_WINDOW = 0x08000000
_WIN = os.name == "nt"

if _WIN:
    import ctypes
    import msvcrt
else:
    import fcntl


def _try_lock(fd):
    if _WIN:
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock(fd):
    if _WIN:
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(fd, fcntl.LOCK_UN)


def _read_meta(base):
    try:
        data = json.loads((base / META_FILE).read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    meta = {}
    if isinstance(data.get("pid"), int):
        meta["pid"] = data["pid"]
    if isinstance(data.get("instance_id"), str):
        meta["instance_id"] = data["instance_id"]
    return meta


def supervisor_status(base):
    """{"state": "running"|"stopped"|"unknown", ...} without signaling anyone."""
    lock_path = base / LOCK_FILE
    if not lock_path.exists():
        return {"state": "stopped"}
    try:
        fd = os.open(lock_path, os.O_RDWR)
    except OSError as e:
        return {"state": "unknown", "error": type(e).__name__}
    try:
        try:
            _try_lock(fd)
        except OSError:
            result = {"state": "running"}
            result.update(_read_meta(base))
            return result
        _unlock(fd)
        return {"state": "stopped"}
    except Exception as e:
        return {"state": "unknown", "error": type(e).__name__}
    finally:
        os.close(fd)


def _acquire_once(base):
    """True when the lock is free (and was just taken and released)."""
    lock_path = base / LOCK_FILE
    if not lock_path.exists():
        return True
    fd = os.open(lock_path, os.O_RDWR)
    try:
        try:
            _try_lock(fd)
        except OSError:
            return False
        _unlock(fd)
        return True
    finally:
        os.close(fd)


def _atomic_write(base, target_name, data: bytes):
    temp = base / f".{target_name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    with open(temp, "wb") as f:
        f.write(data)
        f.flush()
    os.replace(temp, base / target_name)


def _create_stop_file(base, instance_id):
    _atomic_write(base, f"{STOP_PREFIX}{instance_id}", b"stop\n")


def stop_supervisor(base, timeout=STOP_TIMEOUT_SECONDS):
    """Ask the running instance to stop; return (state_dict, exit_code)."""
    status = supervisor_status(base)
    if status["state"] == "stopped":
        return {"stopped": True}, 0
    if status["state"] != "running":
        return status, 2
    instance_id = status.get("instance_id")
    deadline = time.monotonic() + timeout
    # The lock is held before supervisor.json lands; give it a moment.
    while instance_id is None and time.monotonic() < deadline:
        time.sleep(0.1)
        instance_id = _read_meta(base).get("instance_id")
    if instance_id is not None:
        _create_stop_file(base, instance_id)
    while time.monotonic() < deadline:
        if _acquire_once(base):
            if instance_id is not None:
                try:
                    os.unlink(base / f"{STOP_PREFIX}{instance_id}")
                except OSError:
                    pass
            return {"stopped": True}, 0
        time.sleep(0.1)
    return {"stopped": False, "state": "running"}, 1


def _timestamp():
    return datetime.datetime.now().astimezone().strftime("%Y-%m-%dT%H:%M:%S%z")


def _log_restart(base, line):
    try:
        with open(base / RESTART_LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def _is_reparse(info):
    if getattr(info, "st_file_attributes", 0) & 0x400:
        return True
    return stat.S_ISLNK(info.st_mode)


def _clear_entry(entry: Path):
    """Remove one trigger entry without following links or junctions."""
    info = os.lstat(entry)
    if _is_reparse(info):
        # File symlink, directory symlink or junction: remove only the link.
        try:
            os.unlink(entry)
        except OSError:
            os.rmdir(entry)
        return
    if stat.S_ISDIR(info.st_mode):
        with os.scandir(entry) as it:
            children = list(it)
        for child in children:
            _clear_entry(Path(child.path))
        os.rmdir(entry)
    else:
        os.unlink(entry)


def _clear_trigger(trigger_dir: Path) -> bool:
    """Clear every entry; False when something could not be removed."""
    try:
        info = os.lstat(trigger_dir)
    except OSError:
        return False
    if _is_reparse(info) or not stat.S_ISDIR(info.st_mode):
        return False
    for _ in range(10):
        try:
            with os.scandir(trigger_dir) as it:
                entries = list(it)
        except OSError:
            return False
        if not entries:
            return True
        ok = True
        for entry in entries:
            try:
                _clear_entry(Path(entry.path))
            except OSError:
                ok = False
        if not ok:
            return False
    try:
        with os.scandir(trigger_dir) as it:
            return next(it, None) is None
    except OSError:
        return False


class _JobObject:
    """Kill-on-close job so the bridge dies with its supervisor."""

    def __init__(self):
        self.handle = None
        if not _WIN:
            return
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        class BasicLimit(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64),
                        ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", ctypes.c_ulong),
                        ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t),
                        ("ActiveProcessLimit", ctypes.c_ulong),
                        ("Affinity", ctypes.c_size_t),
                        ("PriorityClass", ctypes.c_ulong),
                        ("SchedulingClass", ctypes.c_ulong)]

        class IoCounters(ctypes.Structure):
            _fields_ = [(name, ctypes.c_uint64) for name in (
                "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

        class ExtendedLimit(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", BasicLimit),
                        ("IoInfo", IoCounters),
                        ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]

        kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        kernel32.CreateJobObjectW.restype = ctypes.c_void_p
        kernel32.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int,
                                                     ctypes.c_void_p, ctypes.c_ulong]
        kernel32.SetInformationJobObject.restype = ctypes.c_bool
        kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p,
                                                      ctypes.c_void_p]
        kernel32.AssignProcessToJobObject.restype = ctypes.c_bool
        kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_bool,
                                         ctypes.c_ulong]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_bool
        self._kernel32 = kernel32
        handle = kernel32.CreateJobObjectW(None, None)
        if not handle:
            raise OSError(ctypes.get_last_error(),
                          "could not create the job object")
        self.handle = handle
        info = ExtendedLimit()
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        # JobObjectExtendedLimitInformation == 9
        if not kernel32.SetInformationJobObject(handle, 9, ctypes.byref(info),
                                                ctypes.sizeof(info)):
            error = ctypes.get_last_error()
            self.close()
            raise OSError(error, "could not configure the job object")

    def assign(self, pid):
        if not _WIN:
            return
        if not self.handle:
            raise OSError("the job object is not available")
        process = self._kernel32.OpenProcess(0x00000100 | 0x00000001, False, pid)
        if not process:
            raise OSError(ctypes.get_last_error(),
                          "could not open the child process for the job")
        try:
            if not self._kernel32.AssignProcessToJobObject(self.handle,
                                                           process):
                raise OSError(ctypes.get_last_error(),
                              "could not assign the child to the job object")
        finally:
            self._kernel32.CloseHandle(process)

    def close(self):
        if self.handle:
            self._kernel32.CloseHandle(self.handle)
            self.handle = None


def _python_exe():
    current = Path(sys.executable)
    if current.name.lower() == "pythonw.exe":
        sibling = current.with_name("python.exe")
        if sibling.exists():
            return str(sibling)
    return sys.executable


def _load_t3a(base):
    if not _WIN:
        return None
    # Only the tools folder beside this bridge folder is ever used. The
    # real home's tools are a fallback solely when base IS the default
    # ~/t3-muse-bridge, so a --base elsewhere (tests) can never bleed
    # into or load code from the real home.
    candidates = [base.parent / "t3-muse-tools"]
    default_base = Path(os.path.expanduser("~/t3-muse-bridge"))
    if (os.path.normcase(os.path.normpath(str(base)))
            == os.path.normcase(os.path.normpath(str(default_base)))):
        home_tools = Path(os.path.expanduser("~/t3-muse-tools"))
        if home_tools not in candidates:
            candidates.append(home_tools)
    for tools in candidates:
        if not tools.is_dir():
            continue
        try:
            if str(tools) not in sys.path:
                sys.path.insert(0, str(tools))
            import t3a
            return t3a
        except Exception:
            continue
    return None


def _restrict_dirs(base, folder_names):
    mod = _load_t3a(base)
    if mod is None:
        return True
    for name in folder_names:
        try:
            mod.restrict_private_path(base if name == "." else base / name,
                                      is_dir=True)
        except Exception:
            return False
    return True


def _terminate(proc, timeout=5.0):
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
    except OSError:
        pass
    try:
        proc.wait(timeout=timeout)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=5)
    except Exception:
        pass


def run_loop(base: Path) -> int:
    base.mkdir(parents=True, exist_ok=True)
    trigger_path = base / TRIGGER_DIR
    if os.path.lexists(trigger_path):
        try:
            trigger_info = os.lstat(trigger_path)
        except OSError:
            trigger_info = None
        if trigger_info is not None and (
                _is_reparse(trigger_info)
                or not stat.S_ISDIR(trigger_info.st_mode)):
            _log_restart(base, f"{_timestamp()} error: {TRIGGER_DIR} "
                               "is not a real directory")
            return 1
    for name in ("inbox", "outbox", "done", TRIGGER_DIR):
        (base / name).mkdir(parents=True, exist_ok=True)
    if not _restrict_dirs(base, (".", "inbox", "outbox", "done",
                                 TRIGGER_DIR)):
        _log_restart(base, f"{_timestamp()} error restricting "
                           "the bridge folders to private")
        return 1

    lock_fd = os.open(base / LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
    locked = False
    for attempt in range(5):
        try:
            _try_lock(lock_fd)
            locked = True
            break
        except OSError:
            if attempt < 4:
                time.sleep(0.03)
    if not locked:
        os.close(lock_fd)  # a live instance owns this bridge folder
        return 0
    instance_id = uuid.uuid4().hex
    job = None
    proc = None
    try:
        try:
            job = _JobObject()
        except Exception as e:
            _log_restart(base, f"{_timestamp()} error creating the job "
                               f"object ({type(e).__name__})")
            return 1
        if os.fstat(lock_fd).st_size == 0:
            os.write(lock_fd, b"0")
            os.lseek(lock_fd, 0, os.SEEK_SET)
        _atomic_write(base, META_FILE, json.dumps(
            {"pid": os.getpid(), "instance_id": instance_id}).encode("utf-8"))
        for stale in base.glob(f"{STOP_PREFIX}*"):
            if stale.name != f"{STOP_PREFIX}{instance_id}" and stale.is_file():
                try:
                    stale.unlink()
                except OSError:
                    pass

        def stop_requested():
            return (base / f"{STOP_PREFIX}{instance_id}").exists()

        def spawn():
            env = dict(os.environ)
            env["PYTHONUTF8"] = "1"
            env["PYTHONIOENCODING"] = "utf-8"
            kwargs = {}
            if _WIN:
                kwargs["creationflags"] = _CREATE_NO_WINDOW
            log = open(base / BRIDGE_LOG, "ab")
            try:
                child = subprocess.Popen(
                    [_python_exe(), "-u", str(base / "bridge.py")],
                    stdin=subprocess.DEVNULL, stdout=log,
                    stderr=subprocess.STDOUT, cwd=str(base), env=env, **kwargs)
            finally:
                log.close()  # the child holds its own duplicate now
            try:
                job.assign(child.pid)
            except Exception:
                _terminate(child)
                raise
            return child

        def sleep_interruptible(seconds):
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                if stop_requested():
                    return True
                time.sleep(min(POLL_SECONDS, max(0.0, end - time.monotonic())))
            return stop_requested()

        def on_signal(_signum, _frame):
            raise KeyboardInterrupt

        signal.signal(signal.SIGINT, on_signal)
        signal.signal(signal.SIGTERM, on_signal)
        try:
            proc = spawn()
        except Exception:
            _log_restart(base, f"{_timestamp()} error starting the bridge")
            proc = None
        started = time.monotonic()
        backoff = RESTART_BACKOFF_MIN
        trigger_retry_at = 0.0
        try:
            while True:
                if stop_requested():
                    break
                trigger_dir = base / TRIGGER_DIR
                has_trigger = False
                trigger_problem = False
                try:
                    trigger_info = os.lstat(trigger_dir)
                except OSError:
                    trigger_info = None
                if trigger_info is not None:
                    if _is_reparse(trigger_info) or not stat.S_ISDIR(
                            trigger_info.st_mode):
                        trigger_problem = True
                    else:
                        try:
                            with os.scandir(trigger_dir) as it:
                                has_trigger = next(it, None) is not None
                        except OSError:
                            has_trigger = False
                if trigger_problem and time.monotonic() >= trigger_retry_at:
                    _log_restart(base, f"{_timestamp()} error: "
                                       f"{TRIGGER_DIR} is not a real directory")
                    trigger_retry_at = time.monotonic() + backoff
                    backoff = min(backoff * 2, RESTART_BACKOFF_MAX)
                if has_trigger and time.monotonic() >= trigger_retry_at:
                    if _clear_trigger(trigger_dir):
                        try:
                            _terminate(proc)
                            proc = spawn()
                            started = time.monotonic()
                            backoff = RESTART_BACKOFF_MIN
                            _log_restart(base, f"{_timestamp()} kickstart exit=0")
                        except Exception:
                            _log_restart(base, f"{_timestamp()} kickstart exit=1")
                            proc = None
                    else:
                        _log_restart(base, f"{_timestamp()} error clearing "
                                           f"{TRIGGER_DIR}")
                        trigger_retry_at = time.monotonic() + backoff
                        backoff = min(backoff * 2, RESTART_BACKOFF_MAX)
                if proc is None or proc.poll() is not None:
                    if time.monotonic() - started > 10:
                        backoff = RESTART_BACKOFF_MIN
                    if sleep_interruptible(backoff):
                        break
                    backoff = min(backoff * 2, RESTART_BACKOFF_MAX)
                    try:
                        proc = spawn()
                        started = time.monotonic()
                    except Exception:
                        proc = None
                        if sleep_interruptible(backoff):
                            break
                elif sleep_interruptible(POLL_SECONDS):
                    break
        except KeyboardInterrupt:
            pass
        _terminate(proc)
        proc = None
        return 0
    finally:
        if proc is not None:
            _terminate(proc)
        if job is not None:
            job.close()
        for stale in (base / f"{STOP_PREFIX}{instance_id}",):
            try:
                stale.unlink()
            except OSError:
                pass
        if _read_meta(base).get("instance_id") == instance_id:
            try:
                os.unlink(base / META_FILE)
            except OSError:
                pass
        try:
            _unlock(lock_fd)
        except OSError:
            pass
        os.close(lock_fd)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="win_supervisor.py")
    parser.add_argument("--base", default=None,
                        help="bridge folder (default ~/t3-muse-bridge)")
    parser.add_argument("--status", action="store_true")
    parser.add_argument("--stop", action="store_true")
    parser.add_argument("--timeout", type=float, default=STOP_TIMEOUT_SECONDS)
    args = parser.parse_args(argv)
    base = Path(args.base) if args.base else Path(
        os.path.expanduser("~/t3-muse-bridge"))
    if args.status:
        result = supervisor_status(base)
        print(json.dumps(result), flush=True)
        return {"running": 0, "stopped": 1}.get(result["state"], 2)
    if args.stop:
        result, code = stop_supervisor(base, timeout=args.timeout)
        print(json.dumps(result), flush=True)
        return code
    return run_loop(base)


if __name__ == "__main__":
    raise SystemExit(main())
