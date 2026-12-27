#!/usr/bin/env python3
"""Unit tests for t3w.py against a fake t3 CLI."""
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

T3W = Path(__file__).with_name("t3w.py")

FAKE_CLI = """#!/usr/bin/env python3
import json, sys
print(json.dumps({"argv": sys.argv[1:], "threadId": "tid-123"}))
"""

ENV_ECHO_CLI = """import json, os, sys
print(json.dumps({"argv": sys.argv[1:], "T3CODE_HOME": os.environ.get("T3CODE_HOME"), "threadId": "tid-123"}))
"""

DANGEROUS = 'a" & calc & "%PATH%'


def _load_t3w():
    spec = importlib.util.spec_from_file_location("t3w_under_test", T3W)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_t3a():
    spec = importlib.util.spec_from_file_location(
        "t3a_under_test", Path(__file__).with_name("t3a.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


try:
    from test_t3a import grant_allow
except Exception:  # pragma: no cover - import path depends on the runner
    grant_allow = None


def _esc(path) -> str:
    """Escape % as %% for a batch file."""
    return str(path).replace("%", "%%")


def make_shim(directory: Path, *, exe: Path, entry: Path, chcp: bool = False,
              asar: bool = False) -> Path:
    """Write a valid T3 Code t3.cmd shim for exe/entry (paths with % and
    spaces are escaped as %% in the file)."""
    directory.mkdir(parents=True, exist_ok=True)
    if asar:
        # entry is <asar>\apps\server\dist\bin.mjs; only the .asar is real.
        asar_path = Path(str(entry)[: -len(r"\apps\server\dist\bin.mjs")])
        asar_path.parent.mkdir(parents=True, exist_ok=True)
        asar_path.write_bytes(b"asar")
    else:
        entry.parent.mkdir(parents=True, exist_ok=True)
        entry.write_bytes(b"fake entry")
    exe.parent.mkdir(parents=True, exist_ok=True)
    exe.write_bytes(b"fake exe")
    shim = directory / "t3.cmd"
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
        f'set "T3CODE_CLI_PATH={_esc(shim)}"',
        f'if not defined T3CODE_HOME set "T3CODE_HOME={_esc(directory)}"',
        'set "ELECTRON_RUN_AS_NODE=1"',
        'set "T3CODE_DESKTOP_CLI_LAUNCHER=1"',
        f'if exist "{_esc(exe)}" goto run',
    ]
    if chcp:
        lines.append("chcp %t3_codepage% >nul")
    lines += [
        "echo T3 Code has moved or been removed. Open the app once to update this command. 1>&2",
        "exit /b 127",
        ":run",
        f'"{_esc(exe)}" "{_esc(entry)}" %*',
        'set "t3_exit=%ERRORLEVEL%"',
    ]
    if chcp:
        lines.append("chcp %t3_codepage% >nul")
    lines.append("exit /b %t3_exit%")
    shim.write_bytes(("\r\n".join(lines) + "\r\n").encode("utf-8"))
    return shim


class T3wTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="t3w-test-")
        cls.home = Path(cls.tmp) / "home"
        cls.home.mkdir()
        name = "fake-t3.py" if os.name == "nt" else "fake-t3"
        cls.fake = Path(cls.tmp) / name
        cls.fake.write_text(FAKE_CLI)
        cls.fake.chmod(cls.fake.stat().st_mode | stat.S_IEXEC)

    def run_t3w(self, *args, cli=None, extra_env=None, drop=()):
        env = dict(os.environ, HOME=str(self.home),
                   USERPROFILE=str(self.home),
                   T3M_T3CLI=str(cli or self.fake))
        for key in drop:
            env.pop(key, None)
        if extra_env:
            env.update(extra_env)
        proc = subprocess.run(
            [sys.executable, str(T3W), *args],
            env=env, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=30)
        return proc

    def test_start(self):
        proc = self.run_t3w("start", "/path/to/project", "Fix the tests")
        self.assertEqual(proc.returncode, 0)
        out = json.loads(proc.stdout)
        self.assertEqual(out["argv"],
                         ["thread", "start", "/path/to/project",
                          "Fix the tests", "--json"])
        self.assertEqual(out["threadId"], "tid-123")

    def test_send_with_wait(self):
        proc = self.run_t3w("send", "tid-123", "Now fix it", "--wait")
        self.assertEqual(proc.returncode, 0)
        out = json.loads(proc.stdout)
        self.assertEqual(out["argv"],
                         ["thread", "send", "tid-123", "Now fix it",
                          "--wait", "--json"])

    def test_start_with_worktree(self):
        proc = self.run_t3w("start", "/path/to/project", "Fix the tests",
                            "--worktree", "main",
                            "--branch", "docs/rich-diagram")
        self.assertEqual(proc.returncode, 0)
        out = json.loads(proc.stdout)
        self.assertEqual(out["argv"],
                         ["thread", "start", "/path/to/project",
                          "Fix the tests", "--worktree", "main",
                          "--branch", "docs/rich-diagram", "--json"])

    def test_start_flag_without_value(self):
        proc = self.run_t3w("start", "/path/to/project", "Fix",
                            "--worktree")
        self.assertEqual(proc.returncode, 2)

    def test_show_and_list(self):
        proc = self.run_t3w("show", "tid-123")
        self.assertEqual(json.loads(proc.stdout)["argv"],
                         ["thread", "show", "tid-123", "--json"])
        proc = self.run_t3w("list", "/path/to/project")
        self.assertEqual(json.loads(proc.stdout)["argv"],
                         ["thread", "list",
                          "--project", "/path/to/project", "--json"])

    def test_add_project(self):
        proc = self.run_t3w("add-project", "/path/to/project",
                            "--title", "Demo")
        self.assertEqual(proc.returncode, 0)
        out = json.loads(proc.stdout)
        self.assertEqual(out["argv"],
                         ["project", "add", "/path/to/project",
                          "--title", "Demo"])

    def test_missing_cli(self):
        proc = self.run_t3w("list", cli=Path(self.tmp) / "nope")
        self.assertEqual(proc.returncode, 3)
        self.assertIn("not found", json.loads(proc.stdout)["error"])

    def test_usage(self):
        proc = self.run_t3w("bogus")
        self.assertEqual(proc.returncode, 2)

    def test_no_personal_paths_in_fixtures(self):
        text = Path(__file__).read_text(encoding="utf-8")
        self.assertNotIn("C:" + "\\Users", text)
        username = os.environ.get("USERNAME") or os.environ.get("USER")
        if username:
            self.assertNotIn(username, text)


@unittest.skipUnless(os.name == "nt", "Windows-only behavior")
class T3wWindowsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="t3w-win-test-"))
        cls.home = cls.tmp / "home"
        cls.home.mkdir()
        cls.t3w = _load_t3w()
        cls.t3a = _load_t3a()
        # A directory whose name contains a space and a %.
        cls.app_dir = cls.tmp / "T3 Code %app%"
        cls.app_dir.mkdir()

    def run_t3w(self, *args, cli=None, extra_env=None, drop=()):
        env = dict(os.environ, HOME=str(self.home),
                   USERPROFILE=str(self.home))
        env.pop("T3M_T3_HOME", None)
        env.pop("T3CODE_HOME", None)
        if cli is not None:
            env["T3M_T3CLI"] = str(cli)
        for key in drop:
            env.pop(key, None)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, str(T3W), *args], env=env,
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=30)

    def _shim_case(self, *, asar: bool, chcp: bool, tag="main"):
        app_dir = (self.app_dir if tag == "main"
                   else self.tmp / f"T3 Code {tag} %app%")
        app_dir.mkdir(parents=True, exist_ok=True)
        exe = app_dir / "T3 Code.exe"
        if asar:
            entry = (app_dir / "resources" / "server.asar"
                     / "apps" / "server" / "dist" / "bin.mjs")
            real_entry = app_dir / "resources" / "server.asar"
        else:
            entry = (app_dir / "resources" / "app"
                     / "apps" / "server" / "dist" / "bin.mjs")
            real_entry = entry
        shim = make_shim(self.tmp / f"bin-{tag}", exe=exe, entry=entry,
                         chcp=chcp, asar=asar)
        self.assertTrue(shim.read_text(encoding="utf-8").count("%%") >= 2)
        self.t3a.restrict_private_path(str(exe), is_dir=False)
        self.t3a.restrict_private_path(str(real_entry), is_dir=False)
        self.t3a.restrict_private_path(str(app_dir / "resources"),
                                       is_dir=True)
        self.t3a.restrict_private_path(str(app_dir), is_dir=True)
        return shim, exe, entry

    def test_shim_asar_codepage_variants_resolve_without_cmd(self):
        for chcp in (True, False):
            with self.subTest(chcp=chcp):
                shim, exe, entry = self._shim_case(asar=True, chcp=chcp)
                call = ["thread", "send", "tid-123", DANGEROUS, "--json"]
                with mock.patch.dict(os.environ, {"T3M_T3CLI": str(shim)},
                                     clear=False):
                    argv, env = self.t3w.resolve_cli_invocation(
                        str(shim), call)
                self.assertEqual(argv, [str(exe), str(entry), *call])
                self.assertNotIn("cmd.exe", " ".join(argv))
                self.assertEqual(env["ELECTRON_RUN_AS_NODE"], "1")
                self.assertEqual(env["T3CODE_DESKTOP_CLI_LAUNCHER"], "1")
                self.assertEqual(env["T3CODE_CLI_PATH"], str(shim))

    def test_shim_main_never_runs_cmd_and_preserves_message(self):
        shim, exe, entry = self._shim_case(asar=True, chcp=True)
        captured = {}

        def fake_run(argv, **kwargs):
            captured["argv"] = argv
            captured["kwargs"] = kwargs
            return subprocess.CompletedProcess(argv, 0, stdout="{}", stderr="")

        with mock.patch.dict(os.environ,
                             {"T3M_T3CLI": str(shim),
                              "T3M_T3_HOME": str(self.tmp / "custom-home")},
                             clear=False), \
             mock.patch.object(self.t3w.subprocess, "run", fake_run):
            with redirect_stdout(io.StringIO()):
                code = self.t3w.main(
                    ["t3w.py", "send", "tid-123", DANGEROUS])
        self.assertEqual(code, 0)
        self.assertEqual(captured["argv"],
                         [str(exe), str(entry), "thread", "send", "tid-123",
                          DANGEROUS, "--json"])
        self.assertIs(captured["kwargs"]["shell"], False)
        self.assertEqual(captured["kwargs"]["env"]["T3CODE_HOME"],
                         str(self.tmp / "custom-home"))
        self.assertEqual(captured["kwargs"]["env"]["ELECTRON_RUN_AS_NODE"],
                         "1")

    def test_partial_or_modified_codepage_rejected(self):
        shim, _exe, _entry = self._shim_case(asar=True, chcp=True,
                                             tag="partial")
        text = shim.read_bytes().decode("utf-8")
        variants = {
            "drop-restore": text.replace(
                "chcp %t3_codepage% >nul\r\nexit /b %t3_exit%",
                "exit /b %t3_exit%", 1),
            "modified-utf8": text.replace("chcp 65001 >nul", "chcp 65001", 1),
            "drop-for": text.replace(
                'for /f "tokens=2 delims=:." %%c in (\'chcp\') '
                'do set "t3_codepage=%%c"\r\n', "", 1),
        }
        for name, body in variants.items():
            with self.subTest(variant=name):
                shim.write_bytes(body.encode("utf-8"))
                proc = self.run_t3w("list", cli=shim)
                self.assertEqual(proc.returncode, 3, proc.stdout)
                self.assertIn("unsupported .cmd/.bat launcher",
                              json.loads(proc.stdout)["error"])

    def test_unpacked_entry_rejected(self):
        shim, _exe, _entry = self._shim_case(asar=False, chcp=False,
                                             tag="unpacked")
        proc = self.run_t3w("list", cli=shim)
        self.assertEqual(proc.returncode, 3, proc.stdout)

    def test_untrusted_exe_and_asar_rejected(self):
        if grant_allow is None:
            self.skipTest("grant_allow helper unavailable")
        shim, exe, _entry = self._shim_case(asar=True, chcp=True,
                                            tag="untrusted-exe")
        grant_allow(str(exe), rights="GW")
        proc = self.run_t3w("list", cli=shim)
        self.assertEqual(proc.returncode, 3, proc.stdout)
        shim, _exe, entry = self._shim_case(asar=True, chcp=True,
                                            tag="untrusted-asar")
        asar = Path(str(entry)[: -len(r"\apps\server\dist\bin.mjs")])
        grant_allow(str(asar), rights="GW")
        proc = self.run_t3w("list", cli=shim)
        self.assertEqual(proc.returncode, 3, proc.stdout)

    def test_shim_home_precedence(self):
        shim, _exe, _entry = self._shim_case(asar=True, chcp=False,
                                             tag="home")
        call = ["thread", "list", "--json"]
        owner = str(self.tmp / "owner-home")
        existing = str(self.tmp / "existing-home")
        with mock.patch.dict(os.environ,
                             {"T3M_T3_HOME": owner,
                              "T3CODE_HOME": existing}, clear=False):
            _argv, env = self.t3w.resolve_cli_invocation(str(shim), call)
            self.assertEqual(env["T3CODE_HOME"], owner)
        with mock.patch.dict(os.environ, clear=False):
            os.environ.pop("T3M_T3_HOME", None)
            os.environ["T3CODE_HOME"] = existing
            _argv, env = self.t3w.resolve_cli_invocation(str(shim), call)
            self.assertEqual(env["T3CODE_HOME"], existing)
        with mock.patch.dict(os.environ, clear=False):
            os.environ.pop("T3M_T3_HOME", None)
            os.environ.pop("T3CODE_HOME", None)
            _argv, env = self.t3w.resolve_cli_invocation(str(shim), call)
            self.assertEqual(env["T3CODE_HOME"], str(shim.parent))

    def test_empty_t3m_t3cli_falls_back_to_default_exe(self):
        home = self.tmp / "empty-home"
        exe = home / ".t3" / "bin" / "t3.exe"
        exe.parent.mkdir(parents=True)
        exe.write_bytes(b"fake")
        self.t3a.restrict_private_path(str(exe), is_dir=False)
        self.t3a.restrict_private_path(str(exe.parent), is_dir=True)
        captured = {}

        def fake_run(argv, **kwargs):
            captured["argv"] = argv
            return subprocess.CompletedProcess(argv, 0, stdout="{}", stderr="")

        with mock.patch.dict(os.environ,
                             {"T3M_T3CLI": "", "HOME": str(home),
                              "USERPROFILE": str(home)}, clear=False), \
             mock.patch.object(self.t3w.subprocess, "run", fake_run):
            with redirect_stdout(io.StringIO()):
                code = self.t3w.main(["t3w.py", "list"])
        self.assertEqual(code, 0)
        self.assertEqual(captured["argv"][0], str(exe))

    def test_non_t3_cmd_and_bat_rejected(self):
        for name, body in (("t3.cmd", "@echo off\r\necho hi\r\n"),
                           ("other.bat", "calc\r\n")):
            with self.subTest(name=name):
                path = self.tmp / name
                path.write_text(body, encoding="utf-8")
                proc = self.run_t3w("list", cli=path)
                self.assertEqual(proc.returncode, 3)
                self.assertIn("unsupported .cmd/.bat launcher",
                              json.loads(proc.stdout)["error"])

    def test_default_path_does_not_sniff_shebang(self):
        bin_dir = self.home / ".t3" / "bin"
        bin_dir.mkdir(parents=True)
        script = bin_dir / "t3"
        script.write_text(FAKE_CLI, encoding="utf-8")
        proc = self.run_t3w("list", drop=("T3M_T3CLI",))
        self.assertEqual(proc.returncode, 3)

    def test_python_stub_passes_dangerous_verbatim_and_home(self):
        stub = self.tmp / "fake-t3.py"
        stub.write_text(ENV_ECHO_CLI, encoding="utf-8")
        custom_home = str(self.tmp / "custom-home")
        proc = self.run_t3w("send", "tid-123", DANGEROUS, cli=stub,
                            extra_env={"T3M_T3_HOME": custom_home})
        self.assertEqual(proc.returncode, 0, proc.stdout)
        out = json.loads(proc.stdout)
        self.assertEqual(out["argv"],
                         ["thread", "send", "tid-123", DANGEROUS, "--json"])
        # The stub only reports T3CODE_HOME if t3w set it; it must not
        # have inherited a stale one, and T3M_T3_HOME must win via main.
        self.assertEqual(out["T3CODE_HOME"], custom_home)

    def test_oserror_returns_exit_3(self):
        stub = self.tmp / "fake-t3.py"
        stub.write_text(FAKE_CLI, encoding="utf-8")
        with mock.patch.dict(os.environ, {"T3M_T3CLI": str(stub)}), \
             mock.patch.object(self.t3w.subprocess, "run",
                               side_effect=OSError("command line too long")):
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = self.t3w.main(["t3w.py", "list"])
        self.assertEqual(code, 3)
        self.assertIn("error", json.loads(buf.getvalue()))


if __name__ == "__main__":
    unittest.main()
