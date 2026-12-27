#!/usr/bin/env node
'use strict';
// Installs the macOS or Windows side of t3-muse: the mailbox bridge daemon and its tools.
// Nothing runs on `npm install`; every change comes from an explicit subcommand.
//
// launchctl/xattr (macOS) are looked up on PATH, the Windows Run entry
// goes through a Python winreg helper, and the home folder comes from
// os.homedir(), which honors $HOME/$USERPROFILE.
// installer/test_t3_muse.py relies on all of that.

const { spawn, spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const readline = require('node:readline');

const USAGE = `usage: t3-muse <command>

commands:
  install            place the bridge and tools, start the bridge and verify
                     them through the mailbox; safe to run again. On a terminal,
                     offers to issue the t3a token if there is no token file
  status             report the state of the install; for the t3a token it only
                     says whether the file exists, never what is in it
  uninstall          stop the bridge and remove its service registration;
                     keeps the data folders
  uninstall --purge  the same, and delete ~/t3-muse-bridge and ~/t3-muse-tools
                     once you confirm
`;

const PACKAGE_ROOT = path.resolve(__dirname, '..');
const PYTHON = '/usr/bin/python3';
const QUARANTINE = 'com.apple.quarantine';
const BRIDGE_LABEL = 'com.muse.t3bridge';
const RESTARTER_LABEL = 'com.muse.t3bridge-restarter';
const PURGE_WORD = 'purge';
const TOKEN_PROMPT = 'No t3a token found. Issue one now? [y/N] ';
// What t3a.py issue-token asks for. test_t3_muse.py holds these to tools/t3a.py.
const TOKEN_SCOPES = ['orchestration:read', 'orchestration:operate'];
const TOKEN_TTL_DAYS = 90;
function isWin() {
  return process.platform === 'win32';
}

const RUN_KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';
const RUN_VALUE_NAME = 'com.muse.t3bridge';
const RUN_VALUE_MAX_LENGTH = 260;

function revokeSteps() {
  return isWin()
    ? '& "$HOME\\.t3\\bin\\t3.cmd" auth session list, then & "$HOME\\.t3\\bin\\t3.cmd" auth session revoke <session-id>'
    : '~/.t3/bin/t3 auth session list, then ~/.t3/bin/t3 auth session revoke <session-id>';
}

const POLL_MS = 100;
const COMMAND_TIMEOUT_MS = 30_000;
const JOB_STATE_WAIT_MS = 5_000;
const INBOX_DRAIN_WAIT_MS = 15_000;
const PING_WAIT_MS = 30_000;
const BRIDGE_TIMEOUT_SECONDS = 60; // how long the bridge lets a tool run
const TOOL_WAIT_MS = 75_000;
// t3a gives the T3 CLI 60s and removes the token file if that fails. A bridge
// timeout that cut in first would kill t3a before that and leave the file behind.
const ISSUE_BRIDGE_TIMEOUT_SECONDS = 120;
const ISSUE_WAIT_MS = 135_000;

const PROBES = [
  {
    name: 'bridge-ping',
    argv: ['bridge-ping'],
    waitMs: PING_WAIT_MS,
    accept: (out) => (out && out.pong === true && out.tools_folder_exists === true ? 'pong' : null),
  },
  {
    name: 't3r health',
    argv: ['python3', 't3r.py', 'health'],
    waitMs: TOOL_WAIT_MS,
    accept: (out) => (out && out.exists === true ? 'database readable' : null),
  },
  {
    name: 't3a pending',
    argv: ['python3', 't3a.py', 'pending'],
    waitMs: TOOL_WAIT_MS,
    accept: (out) => (Array.isArray(out) ? `${out.length} pending` : null),
  },
];
const PING = PROBES[0];
const PENDING = PROBES[2];

const ISSUE_TOKEN = {
  name: 't3a issue-token',
  argv: ['python3', 't3a.py', 'issue-token'],
  waitMs: ISSUE_WAIT_MS,
  bridgeTimeoutSeconds: ISSUE_BRIDGE_TIMEOUT_SECONDS,
  accept: (out) => (out && out.issued === true ? out : null),
};

function nextSteps() {
  if (isWin()) {
    return {
      NO_TOKEN: 'Issue the t3a token once: python "$HOME\\t3-muse-tools\\t3a.py" issue-token',
      TOKEN_REJECTED: 'Replace the t3a token: python "$HOME\\t3-muse-tools\\t3a.py" renew',
      T3_NOT_RUNNING: 'Start T3 Code.',
    };
  }
  return {
    NO_TOKEN: 'Issue the t3a token once: python3 ~/t3-muse-tools/t3a.py issue-token',
    TOKEN_REJECTED: 'Replace the t3a token: python3 ~/t3-muse-tools/t3a.py renew',
    T3_NOT_RUNNING: 'Start T3 Code.',
  };
}

// An expected failure: its message is all the user needs to see.
class Failure extends Error {}

function pathsFor(home, platform = process.platform) {
  const bridge = path.join(home, 't3-muse-bridge');
  const tools = path.join(home, 't3-muse-tools');
  const agents = path.join(home, 'Library', 'LaunchAgents');
  const inbox = path.join(bridge, 'inbox');
  const outbox = path.join(bridge, 'outbox');
  const done = path.join(bridge, 'done');
  const trigger = path.join(bridge, 'restart-trigger');
  const job = (label) => ({
    label,
    template: `bridge/${label}.plist`,
    plist: path.join(agents, `${label}.plist`),
  });
  const shared = {
    home,
    bridge,
    tools,
    inbox,
    outbox,
    done,
    trigger,
    token: path.join(tools, '.t3a-token'),
    log: path.join(bridge, 'bridge.log'),
  };
  if (platform === 'win32') {
    return {
      ...shared,
      folders: [inbox, outbox, done, trigger, tools],
      files: [
        { source: 'bridge/bridge.py', target: path.join(bridge, 'bridge.py'), mode: 0o644 },
        { source: 'bridge/notify.py', target: path.join(bridge, 'notify.py'), mode: 0o644 },
        { source: 'bridge/win_supervisor.py', target: path.join(bridge, 'win_supervisor.py'), mode: 0o644 },
        { source: 'tools/t3r.py', target: path.join(tools, 't3r.py'), mode: 0o644 },
        { source: 'tools/t3w.py', target: path.join(tools, 't3w.py'), mode: 0o644 },
        { source: 'tools/t3a.py', target: path.join(tools, 't3a.py'), mode: 0o644 },
      ],
      jobs: [],
    };
  }
  return {
    ...shared,
    folders: [inbox, outbox, done, trigger, tools, agents],
    files: [
      { source: 'bridge/bridge.py', target: path.join(bridge, 'bridge.py'), mode: 0o644 },
      { source: 'bridge/notify.py', target: path.join(bridge, 'notify.py'), mode: 0o644 },
      { source: 'bridge/restart-bridge.sh', target: path.join(bridge, 'restart-bridge.sh'), mode: 0o755 },
      { source: 'tools/t3r.py', target: path.join(tools, 't3r.py'), mode: 0o644 },
      { source: 'tools/t3w.py', target: path.join(tools, 't3w.py'), mode: 0o644 },
      { source: 'tools/t3a.py', target: path.join(tools, 't3a.py'), mode: 0o644 },
    ],
    // In load order. Unloading goes the other way, so the restarter cannot
    // kick the bridge while the bridge is on its way down.
    jobs: [job(BRIDGE_LABEL), job(RESTARTER_LABEL)],
  };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitUntil(condition, budgetMs) {
  const deadline = Date.now() + budgetMs;
  for (;;) {
    if (condition()) return true;
    if (Date.now() >= deadline) return false;
    await sleep(POLL_MS);
  }
}

function run(program, args) {
  const result = spawnSync(program, args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: COMMAND_TIMEOUT_MS,
  });
  if (result.error) throw new Failure(`could not run ${program}: ${result.error.message}`);
  return result;
}

// Every Windows Python call runs isolated with UTF-8 I/O, so a user's
// PYTHON* variables or a legacy console code page can never change what
// these helpers read or write (paths included).
function pythonSpawnOptions(extra = {}) {
  return {
    encoding: 'utf8',
    shell: false,
    timeout: COMMAND_TIMEOUT_MS,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8' },
    ...extra,
  };
}

const PYTHON_FLAGS = ['-I', '-X', 'utf8'];

function runPython(program, args) {
  const result = spawnSync(program, [...PYTHON_FLAGS, ...args],
                           pythonSpawnOptions());
  if (result.error) throw new Failure(`could not run ${program}: ${result.error.message}`);
  return result;
}

function parseJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function exists(file) {
  try {
    fs.lstatSync(file);
    return true;
  } catch {
    return false;
  }
}

// --- preflight -----------------------------------------------------------

const ELEVATION_MESSAGE =
  'Do not run t3-muse as Administrator. Run it under your normal Windows user account.';

let resolvedPythonWin = null;

function resolvePythonWin() {
  if (resolvedPythonWin) return resolvedPythonWin;
  const probe =
    'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}\\n{sys.executable}")';
  const candidates = [];
  if (process.env.T3M_PYTHON) candidates.push({ exe: process.env.T3M_PYTHON, args: [] });
  candidates.push(
    { exe: 'python', args: [] },
    { exe: 'py', args: ['-3'] },
    { exe: 'python3', args: [] },
  );
  for (const candidate of candidates) {
    const result = spawnSync(
      candidate.exe,
      [...candidate.args, ...PYTHON_FLAGS, '-c', probe],
      pythonSpawnOptions());
    if (result.error || result.status !== 0) continue;
    const lines = String(result.stdout).split(/\r?\n/).filter(Boolean);
    if (lines.length < 2) continue;
    const [major, minor] = lines[0].split('.').map(Number);
    if (!(major > 3 || (major === 3 && minor >= 9))) continue;
    const exe = lines[1].trim();
    // The Microsoft Store alias lives under WindowsApps and cannot be used
    // as another user's interpreter even when it starts.
    if (/\\WindowsApps\\python3\.exe$/i.test(exe)) continue;
    const siblingW = path.join(path.dirname(exe), 'pythonw.exe');
    resolvedPythonWin = { exe, winExe: fs.existsSync(siblingW) ? siblingW : exe };
    return resolvedPythonWin;
  }
  throw new Failure(
    'Python 3.9 or newer was not found on PATH, and the bridge needs it. ' +
      'Install Python from python.org (tick "Add python.exe to PATH"), then try again.',
  );
}

function preflight() {
  if (process.platform !== 'darwin' && process.platform !== 'win32') {
    throw new Failure(
      `t3-muse only runs on macOS and Windows, and this is ${process.platform}.`,
    );
  }
  if (isWin()) {
    const python = resolvePythonWin().exe;
    const snippet =
      'import sys; sys.path.insert(0, sys.argv[1]); import t3a; ' +
      'print("1" if t3a.is_elevated_win() else "0")';
    const result = spawnSync(
      python,
      [...PYTHON_FLAGS, '-c', snippet, path.join(PACKAGE_ROOT, 'tools')],
      pythonSpawnOptions(),
    );
    if (result.error || result.status !== 0) {
      throw new Failure(
        `could not verify this account is not elevated: ${result.error ? result.error.message : (result.stderr || '').trim()}`,
      );
    }
    if (String(result.stdout).trim() === '1') throw new Failure(ELEVATION_MESSAGE);
    return;
  }
  // As root, launchctl looks at a different domain than the one these jobs live
  // in, so nothing it reported or changed would be about them.
  if (process.getuid() === 0) {
    throw new Failure('LaunchAgents belong to your own user. Run t3-muse without sudo.');
  }
}

function requirePython() {
  if (isWin()) return resolvePythonWin();
  // On a Mac without the Command Line Tools this path is a stub that exists
  // but cannot run anything, so running it is the only real check.
  const result = spawnSync(PYTHON, ['--version'], { stdio: 'ignore', timeout: COMMAND_TIMEOUT_MS });
  if (result.error || result.status !== 0) {
    throw new Failure(
      `${PYTHON} is missing or does not run, and the bridge needs it. ` +
        'Install the Command Line Tools with xcode-select --install, then try again.',
    );
  }
  return null;
}

function queuedRequests(paths) {
  try {
    // A claimed .processing request is in flight: never interrupt it.
    return fs.readdirSync(paths.inbox).filter(
      (name) => name.endsWith('.json') || name.endsWith('.processing'));
  } catch (error) {
    if (error && error.code === 'ENOENT') return [];
    throw error;
  }
}

// A running request stays in the inbox until it finishes, and restarting the
// bridge makes it run again from the start. A t3w send must not happen twice.
async function requireIdleInbox(paths, running = isLoaded(BRIDGE_LABEL)) {
  if (running) await waitUntil(() => queuedRequests(paths).length === 0, INBOX_DRAIN_WAIT_MS);
  const queued = queuedRequests(paths).length;
  if (queued === 0) return;
  throw new Failure(
    running
      ? `${queued} request(s) are still in ${paths.inbox}, and restarting the bridge now would run them twice. ` +
          'Nothing was changed. Wait for them to finish and run install again.'
      : `${queued} request(s) are waiting in ${paths.inbox} and would run as soon as the bridge starts. ` +
          'Nothing was changed. Review or remove them and run install again.',
  );
}

// --- placing files -------------------------------------------------------

function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

// Windows sharing violations are transient while a reader holds a file.
function renameWithRetrySync(source, target) {
  for (let attempt = 0; ; attempt++) {
    try {
      fs.renameSync(source, target);
      return;
    } catch (error) {
      if (!['EPERM', 'EBUSY', 'EACCES'].includes(error.code) || attempt >= 9) throw error;
      sleepSync(50 * (attempt + 1));
    }
  }
}

function rmWithRetrySync(target, options) {
  for (let attempt = 0; ; attempt++) {
    try {
      fs.rmSync(target, options);
      return;
    } catch (error) {
      if (!['EPERM', 'EBUSY', 'EACCES'].includes(error.code) || attempt >= 19) throw error;
      sleepSync(100);
    }
  }
}

// A rename never leaves a half-written file behind, and a new file carries no
// attributes over from whatever it replaces.
function writeAtomically(target, data, mode) {
  const draft = `${target}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(draft, data, { mode, flag: 'wx' });
    fs.chmodSync(draft, mode);
    renameWithRetrySync(draft, target);
  } catch (error) {
    try {
      fs.rmSync(draft, { force: true });
    } catch {
      // The original error is the one to report.
    }
    throw error;
  }
}

function escapeXml(text) {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function renderPlist(template, home) {
  // split/join, because a replace() string would treat $& in a path as a pattern.
  return template.split('__HOME__').join(escapeXml(home));
}

function clearQuarantine(file) {
  // Listing first keeps a missing attribute, the normal case, from reading as
  // an error, without having to recognize xattr's message for it.
  const listed = run('xattr', [file]);
  if (listed.status !== 0) {
    throw new Failure(`xattr could not read ${file}: ${listed.stderr.trim()}`);
  }
  if (!listed.stdout.split('\n').includes(QUARANTINE)) return;
  const removed = run('xattr', ['-d', QUARANTINE, file]);
  if (removed.status !== 0) {
    throw new Failure(`launchd refuses a quarantined plist, and xattr could not clear ${file}: ${removed.stderr.trim()}`);
  }
}

// --- launchd -------------------------------------------------------------

// launchctl load and unload can exit 0 after failing, printing something like
// "Load failed: 5: Input/output error". Only launchctl list is taken as fact.
function isLoaded(label) {
  return run('launchctl', ['list', label]).status === 0;
}

async function unloadJob(job) {
  if (!isLoaded(job.label)) return false;
  const gone = () => !isLoaded(job.label);
  let output = '';
  if (exists(job.plist)) {
    output = run('launchctl', ['unload', job.plist]).stderr;
    if (await waitUntil(gone, JOB_STATE_WAIT_MS)) return true;
  }
  // Loaded with its plist deleted or damaged, which unload cannot act on.
  output += run('launchctl', ['remove', job.label]).stderr;
  if (await waitUntil(gone, JOB_STATE_WAIT_MS)) return true;
  throw new Failure(`could not unload ${job.label}: ${output.trim() || 'it is still loaded'}`);
}

async function loadJob(job) {
  const result = run('launchctl', ['load', job.plist]);
  if (await waitUntil(() => isLoaded(job.label), JOB_STATE_WAIT_MS)) return;
  throw new Failure(`could not load ${job.plist}: ${result.stderr.trim() || 'launchctl does not list it'}`);
}

// --- Windows service (Run key + win_supervisor.py) -----------------------
// The Run value is read and written through a tiny Python winreg helper
// (UTF-8 JSON on stdout), never by parsing reg.exe output in a legacy
// console code page. installer/test_t3_muse.py intercepts the helper's
// marker and redirects it to a stub file, so tests never touch the
// real registry.

function winregRun(pythonExe, action, value) {
  const snippet = [
    '# t3-muse-winreg-v1',
    'import json, sys, winreg',
    'action = sys.argv[1]',
    'value = sys.argv[2] if len(sys.argv) > 2 else None',
    'key_path = r"Software\\Microsoft\\Windows\\CurrentVersion\\Run"',
    'name = "com.muse.t3bridge"',
    'out = {}',
    'if action == "query":',
    '    try:',
    '        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ) as key:',
    '            out["value"] = winreg.QueryValueEx(key, name)[0]',
    '    except FileNotFoundError:',
    '        out["value"] = None',
    'elif action == "set":',
    '    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:',
    '        winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)',
    '    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ) as key:',
    '        actual = winreg.QueryValueEx(key, name)[0]',
    '    if actual != value:',
    '        raise SystemExit("Run value read-back mismatch")',
    '    out["value"] = actual',
    'elif action == "delete":',
    '    try:',
    '        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:',
    '            winreg.DeleteValue(key, name)',
    '        out["deleted"] = True',
    '    except FileNotFoundError:',
    '        out["deleted"] = False',
    'else:',
    '    raise SystemExit("unknown winreg action")',
    'sys.stdout.write(json.dumps(out))',
    '',
  ].join('\n');
  const args = [...PYTHON_FLAGS, '-c', snippet, action];
  if (value !== undefined) args.push(value);
  const result = spawnSync(pythonExe, args, pythonSpawnOptions());
  if (result.error || result.status !== 0) {
    throw new Failure(
      `could not ${action} the Run entry: ${result.error ? result.error.message : (result.stderr || '').trim()}`);
  }
  const parsed = parseJson(String(result.stdout));
  if (!parsed) throw new Failure(`could not ${action} the Run entry: unparseable reply`);
  return parsed;
}

function regQueryRunValue(pythonExe) {
  const parsed = winregRun(pythonExe, 'query');
  if (parsed.value !== null && typeof parsed.value !== 'string') {
    throw new Failure('could not read the Run entry: unexpected reply');
  }
  return parsed.value;
}

function expectedRunValue(paths, python) {
  const winExe = (python && python.winExe) || (python && python.exe) || 'pythonw.exe';
  return `"${winExe}" "${path.join(paths.bridge, 'win_supervisor.py')}"`;
}

function regAddRunValue(pythonExe, value) {
  winregRun(pythonExe, 'set', value);
  if (regQueryRunValue(pythonExe) !== value) {
    throw new Failure('the Run entry did not store the expected value');
  }
}

function regDeleteRunValue(pythonExe) {
  if (regQueryRunValue(pythonExe) === null) return false;
  return winregRun(pythonExe, 'delete').deleted === true;
}

function supervisorScript(paths) {
  return path.join(paths.bridge, 'win_supervisor.py');
}

function supervisorStatus(pythonExe, paths) {
  if (!exists(supervisorScript(paths))) return { state: 'stopped' };
  const result = spawnSync(
    pythonExe,
    [...PYTHON_FLAGS, supervisorScript(paths), '--status', '--base', paths.bridge],
    pythonSpawnOptions(),
  );
  if (result.error) return { state: 'unknown', error: result.error.message };
  const parsed = parseJson(String(result.stdout).split(/\r?\n/)[0]);
  if (!parsed || !['running', 'stopped', 'unknown'].includes(parsed.state)) {
    return { state: 'unknown', error: 'unparseable status' };
  }
  return parsed;
}

function isSupervisorRunning(pythonExe, paths) {
  return supervisorStatus(pythonExe, paths).state === 'running';
}

async function startSupervisor(paths, python) {
  const child = spawn(python.winExe || python.exe,
                      [...PYTHON_FLAGS, supervisorScript(paths)],
                      { detached: true, stdio: 'ignore', windowsHide: true,
                        cwd: paths.bridge,
                        env: { ...process.env, PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8' } });
  child.unref();
  child.on('error', () => {});
  if (!(await waitUntil(() => isSupervisorRunning(python.exe, paths), JOB_STATE_WAIT_MS))) {
    throw new Failure(
      `win_supervisor.py did not stay running; see ${path.join(paths.bridge, 'restart.log')} and ${paths.log}`,
    );
  }
}

async function stopSupervisor(paths, python) {
  const before = supervisorStatus(python.exe, paths);
  if (before.state === 'stopped') return;
  if (before.state === 'unknown') {
    throw new Failure(`could not tell whether win_supervisor is running: ${before.error || 'unknown status'}`);
  }
  const result = runPython(python.exe, [supervisorScript(paths), '--stop', '--base', paths.bridge]);
  const stopped = parseJson(String(result.stdout).split(/\r?\n/)[0]);
  if (result.status !== 0 || !stopped || stopped.stopped !== true) {
    throw new Failure('win_supervisor.py did not stop in time; the bridge may still be running');
  }
  if (!(await waitUntil(() => supervisorStatus(python.exe, paths).state === 'stopped', JOB_STATE_WAIT_MS))) {
    throw new Failure('win_supervisor.py is still running after --stop');
  }
}

function restrictPrivateWin(python, paths) {
  // Only the two roots cross the command line (a full walk could exceed
  // the Windows command-line limit); Python walks recursively, skips
  // reparse points, and any listing or ACL failure fails the install.
  const snippet = [
    'import os, stat, sys',
    'sys.path.insert(0, sys.argv[1])',
    'import t3a',
    'def walk(p):',
    '    info = os.lstat(p)',
    '    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:',
    '        return',
    '    is_dir = stat.S_ISDIR(info.st_mode)',
    '    t3a.restrict_private_path(p, is_dir=is_dir)',
    '    if is_dir:',
    '        with os.scandir(p) as it:',
    '            entries = list(it)',
    '        for entry in entries:',
    '            walk(entry.path)',
    'for root in sys.argv[2:]:',
    '    walk(root)',
    '',
  ].join('\n');
  const result = spawnSync(
    python.exe,
    [...PYTHON_FLAGS, '-c', snippet, paths.tools, paths.bridge, paths.tools],
    pythonSpawnOptions(),
  );
  if (result.error) {
    throw new Failure(`could not restrict the installed folders: ${result.error.message}`);
  }
  if (result.status !== 0) {
    throw new Failure(
      `could not restrict the installed folders to your account: ${(result.stderr || '').trim()}`,
    );
  }
}

// --- mailbox -------------------------------------------------------------

// Returns the bridge's result, or null when it did not answer in time.
async function askBridge(paths, argv, waitMs, bridgeTimeoutSeconds = BRIDGE_TIMEOUT_SECONDS) {
  const id = `t3-muse-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
  const request = path.join(paths.inbox, `${id}.json`);
  const answer = path.join(paths.outbox, `${id}.json`);
  // The bridge takes any *.json on its next poll, so that name appears only
  // once the content is complete.
  const draft = path.join(paths.inbox, `.${id}.tmp`);
  fs.writeFileSync(draft, JSON.stringify({ id, argv, timeout: bridgeTimeoutSeconds }), { flag: 'wx' });
  renameWithRetrySync(draft, request);
  if (await waitUntil(() => exists(answer), waitMs)) {
    return JSON.parse(fs.readFileSync(answer, 'utf8'));
  }
  // The bridge may have answered between the last poll and here; removing
  // its request now is harmless, removing an answered one is not.
  if (exists(answer)) {
    return JSON.parse(fs.readFileSync(answer, 'utf8'));
  }
  // Left there, it would run later with nobody waiting, and block the next install.
  rmWithRetrySync(request, { force: true });
  return null;
}

// The tools report through the error key: t3a as JSON on stderr, t3r on stdout.
function toolFailure(result) {
  const report = [result.stderr, result.stdout].map(parseJson).find((parsed) => parsed && parsed.error);
  if (!report) return { message: `exited ${result.exit_code}` };
  return report.message
    ? { code: report.error, message: `${report.error}: ${report.message}` }
    : { message: String(report.error) };
}

async function runProbe(paths, probe) {
  const result = await askBridge(paths, probe.argv, probe.waitMs, probe.bridgeTimeoutSeconds);
  if (result === null) {
    return { ok: false, message: `no answer in ${probe.waitMs / 1000}s; look in ${paths.log}` };
  }
  // The bridge sets ok whenever the program ran, so a tool that failed still
  // has ok: true, and only exit_code tells the two apart.
  if (result.ok !== true) return { ok: false, message: String(result.error) };
  if (result.exit_code !== 0) return { ok: false, ...toolFailure(result) };
  const detail = probe.accept(parseJson(result.stdout));
  return detail ? { ok: true, detail } : { ok: false, message: 'unexpected output' };
}

// --- subcommands ---------------------------------------------------------

// NO_TOKEN also covers a file with nothing usable in it, and issue-token refuses
// to overwrite that. Only a person at a terminal can agree to a new credential,
// so anything else, such as a script piping in a y, is never asked.
function canOfferToken(paths, outcome) {
  return outcome.code === 'NO_TOKEN' && !exists(paths.token) && process.stdin.isTTY === true;
}

function reportIssued(issued) {
  console.log('Issued a t3a token. Its value is never shown.');
  console.log(`  scopes:  ${TOKEN_SCOPES.join(', ')}`);
  console.log(`  ttl:     ${TOKEN_TTL_DAYS} days, expires ${issued.expires_at}`);
  console.log(`  file:    ${issued.token_path}`);
  console.log(`  revoke:  ${revokeSteps()}, then delete the file`);
}

function reportIncomplete(paths, probe, outcome) {
  console.error(`${probe.name}: FAILED: ${outcome.message}`);
  console.error(`\ninstall is not complete: ${probe.name} did not pass.`);
  // For an unusable token file, the message from t3a already says what to do.
  const unusableFile = outcome.code === 'NO_TOKEN' && exists(paths.token);
  const steps = nextSteps();
  if (steps[outcome.code] && !unusableFile) console.error(steps[outcome.code]);
  console.error(
    isWin()
      ? 'The files and the Run entry stay in place. Fix this and run install again.'
      : 'The files and LaunchAgents stay in place. Fix this and run install again.',
  );
  return 1;
}

async function runInstallProbes(paths) {
  for (const probe of PROBES) {
    let outcome = await runProbe(paths, probe);
    if (probe === PENDING && canOfferToken(paths, outcome)) {
      const answer = await ask(TOKEN_PROMPT);
      if (answer.trim().toLowerCase() === 'y') {
        const issued = await runProbe(paths, ISSUE_TOKEN);
        if (!issued.ok) return reportIncomplete(paths, ISSUE_TOKEN, issued);
        reportIssued(issued.detail);
        outcome = await runProbe(paths, probe);
      }
    }
    if (!outcome.ok) return reportIncomplete(paths, probe, outcome);
    console.log(`${probe.name}: ok (${outcome.detail})`);
  }
  console.log('\ninstall complete.');
  return 0;
}

async function installWindows(paths, python) {
  // Read everything first, so a damaged package fails before anything changes.
  const files = paths.files.map((file) => ({
    ...file,
    data: fs.readFileSync(path.join(PACKAGE_ROOT, file.source)),
  }));
  // Length and supervisor state are both checked before anything is
  // stopped or changed, so either refusal leaves the install untouched.
  const runValue = expectedRunValue(paths, python);
  if (runValue.length > RUN_VALUE_MAX_LENGTH) {
    throw new Failure(
      `the sign-in command would be ${runValue.length} characters, over the ` +
        `${RUN_VALUE_MAX_LENGTH}-character limit for the Run key. ` +
        'Move your Python install or profile folder to a shorter path, then try again.',
    );
  }
  const status = supervisorStatus(python.exe, paths);
  if (status.state === 'unknown') {
    throw new Failure(`could not tell whether win_supervisor is running: ${status.error || 'unknown status'}`);
  }
  const running = status.state === 'running';
  await requireIdleInbox(paths, running);
  // Files a running bridge holds open cannot always be replaced on Windows.
  if (running) await stopSupervisor(paths, python);

  for (const folder of paths.folders) fs.mkdirSync(folder, { recursive: true });
  for (const file of files) writeAtomically(file.target, file.data, file.mode);
  console.log(`placed the bridge in ${paths.bridge} and the tools in ${paths.tools}`);
  restrictPrivateWin(python, paths);

  regAddRunValue(python.exe, runValue);
  console.log(`registered ${RUN_VALUE_NAME} under ${RUN_KEY}`);
  await startSupervisor(paths, python);
  console.log('started win_supervisor.py');
  return runInstallProbes(paths);
}

async function install(paths) {
  preflight();
  if (isWin()) return installWindows(paths, resolvePythonWin());
  requirePython();
  // Read everything first, so a damaged package fails before anything changes.
  const files = paths.files.map((file) => ({
    ...file,
    data: fs.readFileSync(path.join(PACKAGE_ROOT, file.source)),
  }));
  const plists = paths.jobs.map((job) => ({
    ...job,
    data: renderPlist(fs.readFileSync(path.join(PACKAGE_ROOT, job.template), 'utf8'), paths.home),
  }));
  await requireIdleInbox(paths);

  for (const folder of paths.folders) fs.mkdirSync(folder, { recursive: true });
  for (const file of files) writeAtomically(file.target, file.data, file.mode);
  console.log(`placed the bridge in ${paths.bridge} and the tools in ${paths.tools}`);
  for (const job of plists) {
    writeAtomically(job.plist, job.data, 0o644);
    clearQuarantine(job.plist);
  }
  console.log(`placed the LaunchAgents in ${path.dirname(plists[0].plist)}`);

  for (const job of [...paths.jobs].reverse()) await unloadJob(job);
  for (const job of paths.jobs) await loadJob(job);
  console.log(`loaded ${paths.jobs.map((job) => job.label).join(' and ')}`);

  return runInstallProbes(paths);
}

async function statusWindows(paths) {
  const python = resolvePythonWin();
  let healthy = true;
  const report = (name, ok, text) => {
    healthy = healthy && ok;
    console.log(`${name.padEnd(29)} ${text}`);
  };
  const runValue = regQueryRunValue(python.exe);
  report('HKCU Run entry', runValue !== null, runValue !== null ? 'registered' : 'not registered');
  const sup = supervisorStatus(python.exe, paths);
  report('win_supervisor', sup.state === 'running', sup.state);
  if (sup.state === 'running' && exists(paths.inbox)) {
    const outcome = await runProbe(paths, PING);
    report(PING.name, outcome.ok, outcome.ok ? outcome.detail : outcome.message);
  } else {
    report(PING.name, false, 'skipped: the bridge is not running');
  }
  for (const file of paths.files) {
    const present = exists(file.target);
    report(path.basename(file.target), present, present ? 'present' : 'missing');
  }
  const hasToken = exists(paths.token);
  report('t3a token file', hasToken, hasToken ? 'present' : 'missing');
  return healthy ? 0 : 1;
}

async function status(paths) {
  preflight();
  if (isWin()) return statusWindows(paths);
  let healthy = true;
  const report = (name, ok, text) => {
    healthy = healthy && ok;
    console.log(`${name.padEnd(29)} ${text}`);
  };

  for (const job of paths.jobs) {
    const loaded = isLoaded(job.label);
    report(job.label, loaded, loaded ? 'loaded' : 'not loaded');
  }
  // The ping is the one file status writes. With no daemon to answer it, it
  // would only sit in the inbox, so it is not sent.
  if (isLoaded(BRIDGE_LABEL) && exists(paths.inbox)) {
    const outcome = await runProbe(paths, PING);
    report(PING.name, outcome.ok, outcome.ok ? outcome.detail : outcome.message);
  } else {
    report(PING.name, false, 'skipped: the bridge is not running');
  }
  for (const file of paths.files) {
    const present = exists(file.target);
    report(path.basename(file.target), present, present ? 'present' : 'missing');
  }
  const hasToken = exists(paths.token);
  report('t3a token file', hasToken, hasToken ? 'present' : 'missing');
  return healthy ? 0 : 1;
}

// Resolves to '' at end of input, where readline would otherwise never answer.
function ask(question) {
  return new Promise((resolve) => {
    const prompt = readline.createInterface({ input: process.stdin, output: process.stdout });
    let answered = false;
    prompt.question(question, (answer) => {
      answered = true;
      prompt.close();
      resolve(answer);
    });
    prompt.once('close', () => {
      if (answered) return;
      process.stdout.write('\n'); // the cursor is still on the prompt's line
      resolve('');
    });
  });
}

async function confirmPurge(paths) {
  console.log('This permanently deletes:');
  console.log(`  ${paths.bridge}  (the mailbox, its audit history in done/ and outbox/, the logs)`);
  console.log(`  ${paths.tools}  (the tools and the t3a token file)`);
  const answer = await ask(`Type "${PURGE_WORD}" to confirm: `);
  return answer.trim() === PURGE_WORD;
}

async function uninstallWindows(paths, purge) {
  const python = resolvePythonWin();
  // Asked first, so that answering no leaves everything exactly as it was.
  if (purge && !(await confirmPurge(paths))) {
    console.error('Not confirmed. Nothing was changed.');
    return 1;
  }
  await stopSupervisor(paths, python);
  const removed = regDeleteRunValue(python.exe);
  console.log(`${RUN_VALUE_NAME}: ${removed ? 'removed' : 'was not installed'}`);
  if (!purge) {
    console.log(`Kept ${paths.bridge} and ${paths.tools}. To delete them too: t3-muse uninstall --purge`);
    return 0;
  }
  const hadToken = exists(paths.token);
  rmWithRetrySync(paths.bridge, { recursive: true, force: true });
  rmWithRetrySync(paths.tools, { recursive: true, force: true });
  console.log(`Deleted ${paths.bridge} and ${paths.tools}.`);
  if (hadToken) {
    console.log(
      `The T3 session behind the deleted token stays valid until it expires. To revoke it: ${revokeSteps()}`,
    );
  }
  return 0;
}

async function uninstall(paths, purge) {
  preflight();
  if (isWin()) return uninstallWindows(paths, purge);
  // Asked first, so that answering no leaves everything exactly as it was.
  if (purge && !(await confirmPurge(paths))) {
    console.error('Not confirmed. Nothing was changed.');
    return 1;
  }
  for (const job of [...paths.jobs].reverse()) {
    const unloaded = await unloadJob(job);
    const hadPlist = exists(job.plist);
    fs.rmSync(job.plist, { force: true });
    console.log(`${job.label}: ${unloaded || hadPlist ? 'removed' : 'was not installed'}`);
  }
  if (!purge) {
    console.log(`Kept ${paths.bridge} and ${paths.tools}. To delete them too: t3-muse uninstall --purge`);
    return 0;
  }
  const hadToken = exists(paths.token);
  fs.rmSync(paths.bridge, { recursive: true, force: true });
  fs.rmSync(paths.tools, { recursive: true, force: true });
  console.log(`Deleted ${paths.bridge} and ${paths.tools}.`);
  if (hadToken) {
    console.log(
      `The T3 session behind the deleted token stays valid until it expires. To revoke it: ${revokeSteps()}`,
    );
  }
  return 0;
}

async function main(args) {
  const paths = pathsFor(path.resolve(os.homedir()));
  const command = args.join(' ');
  if (command === 'install') return install(paths);
  if (command === 'status') return status(paths);
  if (command === 'uninstall') return uninstall(paths, false);
  if (command === 'uninstall --purge') return uninstall(paths, true);
  if (command === '--help' || command === '-h') {
    process.stdout.write(USAGE);
    return 0;
  }
  process.stderr.write(USAGE);
  return 2;
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error) => {
    console.error(`t3-muse: ${error.message}`);
    process.exitCode = 1;
  },
);
