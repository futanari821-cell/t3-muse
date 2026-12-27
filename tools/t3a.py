#!/usr/bin/env python3
"""t3a: relay the user's answers to T3 Code's pending runtime requests.

Subcommands (a JSON result on stdout; errors are one JSON line on stderr):
    python3 t3a.py issue-token
    python3 t3a.py renew
    python3 t3a.py pending
    python3 t3a.py answer <request-id> <response> [--user-approved]

issue-token runs the bundled t3 CLI with its stdout redirected straight
into a private (0600) token file next to this script, so the token never passes
through this process, and refuses to overwrite an existing file. The
session lasts 90 days. pending lists every request waiting on a human.
answer resolves exactly one of them.

renew replaces an existing token. It issues the same session into a private
temp file beside the token file, runs pending with the new token, renames
the temp file over the token file, and only then revokes the old session.
A failure before the rename leaves the token file as it was. Once the
rename is done it exits 0 even if the old session could not be revoked:
old_session in the result says revoked, none_active or left_active, and
left_active comes with a note on revoking by hand. It revokes only what
the session lists prove is the old session, so nothing is revoked when
they do not.

For approvals <response> is exactly `approve` or `deny`, and
--user-approved records that the human decided; approve maps to T3's
single-use `accept`, never to a session-wide or permanent grant. Since
the flag is only required for those two words, a question whose answer
really is "approve" needs it as well. For questions <response> is the
answer text. A request with several questions cannot be answered with
one text and is refused (MULTI_QUESTION); use the T3 Code app.

Protocol (T3 Code's orchestration protocol 2, as used by its own app):
one WebSocket to GET /ws?orchestrationProtocol=2 with a bearer token in
the Authorization header, one JSON RPC message per text frame:
    -> {"_tag": "Request", "id", "tag", "payload", "headers"}
    <- {"_tag": "Chunk", "requestId", "values"}   (stream items)
    <- {"_tag": "Exit", "requestId", "exit"}      (Success or Failure)
No single call returns pending requests with their text, and the
respond command needs the thread and question ids, so one connection
makes several calls: subscribeShell for the threads that have a pending
request, getThreadProjection for each of them, then at most one
dispatchCommand. Requests the app does not put to the user
(dynamic_tool_call, auth_refresh) are not listed.

The token is only ever sent to the loopback address: a wildcard bind
address in server-runtime.json means loopback, anything else is refused
(T3_NOT_LOCAL). Paths default to ~/.t3/bin/t3 and ~/.t3, overridable
with T3M_T3CLI and T3M_T3_HOME.

Error codes and exit status:
    2  USAGE INVALID_REQUEST_ID INVALID_ANSWER USER_APPROVAL_REQUIRED
       INVALID_APPROVAL_RESPONSE
    3  NO_TOKEN TOKEN_EXISTS TOKEN_INSECURE TOKEN_REJECTED TOKEN_SCOPE
    4  T3_NOT_RUNNING T3_NOT_LOCAL T3_PROTOCOL
    5  T3CLI_NOT_FOUND ISSUE_FAILED RENEW_FAILED
    6  REQUEST_NOT_FOUND NOT_ANSWERABLE DETAILS_UNAVAILABLE MULTI_QUESTION
       ANSWER_NOT_A_CHOICE DECISION_NOT_OFFERED
    7  SERVER_REJECTED
"""
import base64
import datetime
import hashlib
import itertools
import json
import os
import re
import select
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid

_IS_WIN = os.name == "nt"
_CREATE_NO_WINDOW = 0x08000000


def _default_cli_candidates():
    home = os.path.normpath(os.path.expanduser("~/.t3/bin"))
    if _IS_WIN:
        return [os.path.join(home, "t3.cmd"), os.path.join(home, "t3.exe"),
                os.path.join(home, "t3")]
    return [os.path.join(home, "t3")]


DEFAULT_CLI = _default_cli_candidates()[0]
DEFAULT_T3_HOME = os.path.normpath(os.path.expanduser("~/.t3"))
TOKEN_FILE = ".t3a-token"
RENEW_TEMP_PREFIX = TOKEN_FILE + ".renew-"
TOKEN_TTL_DAYS = 90
SESSION_NAME = "t3-muse"
ISSUE_ARGS = [
    "auth", "session", "issue",
    "--scope", "orchestration:read",
    "--scope", "orchestration:operate",
    "--ttl", f"{TOKEN_TTL_DAYS}d",
    "--label", SESSION_NAME,
    "--subject", SESSION_NAME,
    "--token-only",
]
LIST_ARGS = ["auth", "session", "list", "--json"]
REVOKE_ARGS = ["auth", "session", "revoke"]
CLI_TIMEOUT = 60
CONNECT_TIMEOUT = 5
IO_TIMEOUT = 30
MAX_MESSAGE_BYTES = 128 * 1024 * 1024

REQUEST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9:%_.~-]{0,799}")
TOKEN_SHAPE = re.compile(r"[\x21-\x7e]+")
SESSION_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
MAX_ANSWER = 4000
MAX_SUMMARY = 2000
USER_APPROVED = "--user-approved"
DECISIONS = {"approve": "accept", "deny": "decline"}
APPROVAL_KINDS = {"command", "file-read", "file-change", "mcp-elicitation",
                  "permission"}
QUESTION_KIND = "user_input"
LOOPBACK = {"0.0.0.0": "127.0.0.1", "127.0.0.1": "127.0.0.1",
            "localhost": "127.0.0.1", "::": "::1", "::1": "::1"}
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
OP_CONTINUATION, OP_TEXT, OP_CLOSE, OP_PING, OP_PONG = 0x0, 0x1, 0x8, 0x9, 0xA

USAGE = ("usage: t3a.py issue-token | renew | pending | "
         "answer <request-id> <response> [--user-approved]")
EXIT_CODES = {
    "USAGE": 2, "INVALID_REQUEST_ID": 2, "INVALID_ANSWER": 2,
    "USER_APPROVAL_REQUIRED": 2, "INVALID_APPROVAL_RESPONSE": 2,
    "NO_TOKEN": 3, "TOKEN_EXISTS": 3, "TOKEN_INSECURE": 3,
    "TOKEN_REJECTED": 3, "TOKEN_SCOPE": 3,
    "T3_NOT_RUNNING": 4, "T3_NOT_LOCAL": 4, "T3_PROTOCOL": 4,
    "T3CLI_NOT_FOUND": 5, "ISSUE_FAILED": 5, "RENEW_FAILED": 5,
    "REQUEST_NOT_FOUND": 6, "NOT_ANSWERABLE": 6, "DETAILS_UNAVAILABLE": 6,
    "MULTI_QUESTION": 6, "ANSWER_NOT_A_CHOICE": 6, "DECISION_NOT_OFFERED": 6,
    "SERVER_REJECTED": 7,
}


class T3aError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def token_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), TOKEN_FILE)


# --- Windows security helpers (pure ctypes; no icacls, no account names) --

_WIN_GENERIC_READ = 0x80000000
_WIN_GENERIC_WRITE = 0x40000000
_WIN_WRITE_DAC = 0x00040000
_WIN_WRITE_OWNER = 0x00080000
_WIN_READ_CONTROL = 0x00020000
_SYSTEM_SID = "S-1-5-18"
_ADMINS_SID = "S-1-5-32-544"
_OWNER_RIGHTS_SID = "S-1-3-4"  # accepted only after the owner check passes
_CREATOR_OWNER_SID = "S-1-3-0"
# Write-class rights that MapGenericMask output must never grant an outsider.
_WIN_WRITE_CLASS_MASK = (0x00000002 | 0x00000004 | 0x00000010 | 0x00000040
                         | 0x00000100 | 0x00010000 | 0x00040000 | 0x00080000
                         | 0x10000000 | 0x40000000 | 0x02000000)

if _IS_WIN:
    import ctypes
    import ctypes.wintypes as _wt

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    class _SidAndAttributes(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", _wt.DWORD)]

    class _TokenUser(ctypes.Structure):
        _fields_ = [("User", _SidAndAttributes)]

    class _TokenElevation(ctypes.Structure):
        _fields_ = [("TokenIsElevated", _wt.DWORD)]

    class _GenericMapping(ctypes.Structure):
        _fields_ = [("GenericRead", _wt.DWORD), ("GenericWrite", _wt.DWORD),
                    ("GenericExecute", _wt.DWORD), ("GenericAll", _wt.DWORD)]

    class _ByHandleFileInformation(ctypes.Structure):
        _fields_ = [("dwFileAttributes", _wt.DWORD),
                    ("ftCreationTime", _wt.FILETIME),
                    ("ftLastAccessTime", _wt.FILETIME),
                    ("ftLastWriteTime", _wt.FILETIME),
                    ("dwVolumeSerialNumber", _wt.DWORD),
                    ("nFileSizeHigh", _wt.DWORD), ("nFileSizeLow", _wt.DWORD),
                    ("nNumberOfLinks", _wt.DWORD),
                    ("dwFileIndexHigh", _wt.DWORD),
                    ("dwFileIndexLow", _wt.DWORD)]

    class _SecurityAttributes(ctypes.Structure):
        _fields_ = [("nLength", _wt.DWORD),
                    ("lpSecurityDescriptor", ctypes.c_void_p),
                    ("bInheritHandle", _wt.BOOL)]

    class _AceHeader(ctypes.Structure):
        _fields_ = [("AceType", ctypes.c_ubyte), ("AceFlags", ctypes.c_ubyte),
                    ("AceSize", _wt.WORD)]

    class _AclSizeInformation(ctypes.Structure):
        _fields_ = [("AceCount", _wt.DWORD), ("AceSize", _wt.DWORD),
                    ("Sbz", _wt.DWORD)]

    def _win_setup():
        k, a = _kernel32, _advapi32
        k.OpenProcessToken.argtypes = [_wt.HANDLE, _wt.DWORD,
                                       ctypes.POINTER(_wt.HANDLE)]
        k.OpenProcessToken.restype = _wt.BOOL
        k.GetCurrentProcess.restype = _wt.HANDLE
        k.GetCurrentProcess.argtypes = []
        a.GetTokenInformation.argtypes = [_wt.HANDLE, ctypes.c_int,
                                          ctypes.c_void_p, _wt.DWORD,
                                          ctypes.POINTER(_wt.DWORD)]
        a.GetTokenInformation.restype = _wt.BOOL
        a.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p,
                                             ctypes.POINTER(ctypes.c_void_p)]
        a.ConvertSidToStringSidW.restype = _wt.BOOL
        a.ConvertStringSidToSidW.argtypes = [_wt.LPCWSTR,
                                             ctypes.POINTER(ctypes.c_void_p)]
        a.ConvertStringSidToSidW.restype = _wt.BOOL
        a.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            _wt.LPCWSTR, _wt.DWORD, ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(_wt.DWORD)]
        a.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = _wt.BOOL
        a.GetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(_wt.BOOL),
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(_wt.BOOL)]
        a.GetSecurityDescriptorDacl.restype = _wt.BOOL
        a.GetSecurityInfo.argtypes = [_wt.HANDLE, _wt.DWORD, _wt.DWORD,
                                      ctypes.POINTER(ctypes.c_void_p),
                                      ctypes.POINTER(ctypes.c_void_p),
                                      ctypes.POINTER(ctypes.c_void_p),
                                      ctypes.POINTER(ctypes.c_void_p),
                                      ctypes.POINTER(ctypes.c_void_p)]
        a.GetSecurityInfo.restype = _wt.DWORD
        a.SetSecurityInfo.argtypes = [_wt.HANDLE, _wt.DWORD, _wt.DWORD,
                                      ctypes.c_void_p, ctypes.c_void_p,
                                      ctypes.c_void_p, ctypes.c_void_p]
        a.SetSecurityInfo.restype = _wt.DWORD
        a.MapGenericMask.argtypes = [ctypes.POINTER(_wt.DWORD),
                                     ctypes.POINTER(_GenericMapping)]
        a.MapGenericMask.restype = None
        k.LocalFree.argtypes = [ctypes.c_void_p]
        k.LocalFree.restype = ctypes.c_void_p
        k.CloseHandle.argtypes = [_wt.HANDLE]
        k.CloseHandle.restype = _wt.BOOL
        k.CreateFileW.argtypes = [_wt.LPCWSTR, _wt.DWORD, _wt.DWORD,
                                  ctypes.c_void_p, _wt.DWORD, _wt.DWORD,
                                  ctypes.c_void_p]
        k.CreateFileW.restype = _wt.HANDLE
        k.GetFileType.argtypes = [_wt.HANDLE]
        k.GetFileType.restype = _wt.DWORD
        k.GetFileInformationByHandle.argtypes = [
            _wt.HANDLE, ctypes.POINTER(_ByHandleFileInformation)]
        k.GetFileInformationByHandle.restype = _wt.BOOL
        k.GetFileAttributesW.argtypes = [_wt.LPCWSTR]
        k.GetFileAttributesW.restype = _wt.DWORD
        a.GetAclInformation.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                        _wt.DWORD, _wt.DWORD]
        a.GetAclInformation.restype = _wt.BOOL
        a.GetAce.argtypes = [ctypes.c_void_p, _wt.DWORD,
                             ctypes.POINTER(ctypes.c_void_p)]
        a.GetAce.restype = _wt.BOOL

    _win_setup()
    _current_user_sid_cache = None


def _win_require():
    if not _IS_WIN:
        raise OSError("Windows security helpers are only available on Windows")


def _sid_to_string(psid) -> str:
    out = ctypes.c_void_p()
    if not _advapi32.ConvertSidToStringSidW(psid, ctypes.byref(out)):
        raise OSError(ctypes.get_last_error(), "could not read a SID")
    try:
        return ctypes.cast(out, ctypes.c_wchar_p).value or ""
    finally:
        _kernel32.LocalFree(out)


def current_user_sid() -> str:
    """The current user's SID, cached (OpenProcessToken + TokenUser)."""
    _win_require()
    global _current_user_sid_cache
    if _current_user_sid_cache is not None:
        return _current_user_sid_cache
    token = _wt.HANDLE()
    if not _kernel32.OpenProcessToken(_kernel32.GetCurrentProcess(), 0x0008,
                                      ctypes.byref(token)):
        raise OSError(ctypes.get_last_error(), "could not open the access token")
    try:
        size = _wt.DWORD(0)
        _advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        buf = ctypes.create_string_buffer(size.value)
        if not _advapi32.GetTokenInformation(token, 1, buf, size.value,
                                             ctypes.byref(size)):
            raise OSError(ctypes.get_last_error(), "could not read the user SID")
        user = ctypes.cast(buf, ctypes.POINTER(_TokenUser)).contents.User
        _current_user_sid_cache = _sid_to_string(user.Sid)
    finally:
        _kernel32.CloseHandle(token)
    return _current_user_sid_cache


def is_elevated_win() -> bool:
    _win_require()
    token = _wt.HANDLE()
    if not _kernel32.OpenProcessToken(_kernel32.GetCurrentProcess(), 0x0008,
                                      ctypes.byref(token)):
        raise OSError(ctypes.get_last_error(), "could not open the access token")
    try:
        elevation = _TokenElevation()
        size = _wt.DWORD(ctypes.sizeof(elevation))
        if not _advapi32.GetTokenInformation(token, 20, ctypes.byref(elevation),
                                             size, ctypes.byref(size)):
            raise OSError(ctypes.get_last_error(), "could not read token elevation")
        return bool(elevation.TokenIsElevated)
    finally:
        _kernel32.CloseHandle(token)


def _trusted_owner_sids():
    return {current_user_sid(), _SYSTEM_SID, _ADMINS_SID}


def _win_owner_and_acl_ok(handle, is_dir: bool, private: bool) -> bool:
    owner = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    sd = ctypes.c_void_p()
    # OWNER | DACL_SECURITY_INFORMATION: both results live inside the one
    # security descriptor GetSecurityInfo allocates, freed in finally below.
    err = _advapi32.GetSecurityInfo(handle, 1, 0x00000005, ctypes.byref(owner),
                                    None, ctypes.byref(dacl), None,
                                    ctypes.byref(sd))
    try:
        if err != 0 or not owner.value:
            return False
        try:
            if _sid_to_string(owner.value) not in _trusted_owner_sids():
                return False
        except OSError:
            return False
        if not dacl.value:
            return False  # no DACL at all grants everyone; an empty one is fine
        info = _AclSizeInformation()
        # ACL_INFORMATION_CLASS: AclSizeInformation == 2.
        if not _advapi32.GetAclInformation(dacl, ctypes.byref(info),
                                           ctypes.sizeof(info), 2):
            return False
        trusted = _trusted_owner_sids() | {_OWNER_RIGHTS_SID}
        mapping = _GenericMapping(0x120089, 0x120116, 0x1200A0, 0x1F01FF)
        for index in range(info.AceCount):
            ace = ctypes.c_void_p()
            if not _advapi32.GetAce(dacl, index, ctypes.byref(ace)):
                return False
            header = ctypes.cast(ace, ctypes.POINTER(_AceHeader)).contents
            ace_type, ace_flags = header.AceType, header.AceFlags
            if ace_type in (1, 6, 10, 12, 2, 7, 13, 14):
                continue  # deny and audit ACEs grant nothing
            if ace_type != 0:
                return False  # object/callback/unknown allow ACEs fail closed
            mask = _wt.DWORD.from_address(ace.value + 4).value
            try:
                sid = _sid_to_string(ace.value + 8)  # SID starts after mask
            except OSError:
                return False
            inherit_only = bool(ace_flags & 0x08)
            if sid == _CREATOR_OWNER_SID:
                if inherit_only:
                    continue
                return False
            if inherit_only and not is_dir:
                continue
            if private:
                if sid not in trusted and mask != 0:
                    return False
            elif sid not in trusted:
                mapped = _wt.DWORD(mask)
                _advapi32.MapGenericMask(ctypes.byref(mapped),
                                         ctypes.byref(mapping))
                if mapped.value & _WIN_WRITE_CLASS_MASK:
                    return False
        return True
    finally:
        if sd.value:
            _kernel32.LocalFree(sd)


def _verify_win_handle(handle, is_dir: bool, private: bool,
                       require_single_link: bool) -> None:
    if _kernel32.GetFileType(handle) != 1:  # FILE_TYPE_DISK
        raise PermissionError("not a regular disk file")
    info = _ByHandleFileInformation()
    if not _kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
        raise OSError(ctypes.get_last_error(), "could not inspect the file")
    if info.dwFileAttributes & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
        raise PermissionError("reparse points are not accepted")
    if bool(info.dwFileAttributes & 0x10) != is_dir:
        raise PermissionError("file or directory type does not match")
    if require_single_link and info.nNumberOfLinks != 1:
        raise PermissionError("hard-linked files are not accepted")
    if not _win_owner_and_acl_ok(handle, is_dir, private):
        raise PermissionError("untrusted owner or unsafe access control list")


def _private_sddl_descriptor(is_dir: bool):
    flags = "OICI" if is_dir else ""
    # Windows turns an owner-SID ACE set through a handle into an
    # inherit-only OWNER RIGHTS ACE, which would lock the owner out of the
    # file itself; the effective OWNER RIGHTS ACE beside it keeps the
    # owner's access (it only ever takes effect for the verified owner).
    sddl = "D:P" + "".join(f"(A;{flags};FA;;;{sid})"
                           for sid in (current_user_sid(), _OWNER_RIGHTS_SID,
                                       _SYSTEM_SID, _ADMINS_SID))
    descriptor = ctypes.c_void_p()
    if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, ctypes.byref(descriptor), None):
        raise OSError(ctypes.get_last_error(), "could not build a private ACL")
    return descriptor


def open_checked_win(path, *, for_dir: bool = False,
                     require_private: bool = False,
                     require_single_link: bool = False,
                     create_new_private: bool = False,
                     access: int = _WIN_GENERIC_READ) -> int:
    """Open path without following reparse points; verify it on this handle.

    Returns a CRT file descriptor (msvcrt.open_osfhandle) for the verified
    file, so callers read and write the object that was checked. Raises
    OSError (FileExists/FileNotFound included) on any failure.
    """
    _win_require()
    import msvcrt
    path = str(path)
    descriptor = None
    sec_attrs = None
    if create_new_private:
        descriptor = _private_sddl_descriptor(for_dir)
        sec_attrs = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes),
                                        descriptor, False)
    flags = 0x00200000  # FILE_FLAG_OPEN_REPARSE_POINT
    if for_dir:
        flags |= 0x02000000  # FILE_FLAG_BACKUP_SEMANTICS
    handle = _kernel32.CreateFileW(
        path, access, 0x00000001 | 0x00000002 | 0x00000004,
        ctypes.byref(sec_attrs) if sec_attrs is not None else None,
        1 if create_new_private else 3, flags, None)  # CREATE_NEW / OPEN_EXISTING
    error = ctypes.get_last_error()
    if descriptor is not None:
        _kernel32.LocalFree(descriptor)
    if handle == _wt.HANDLE(-1).value or not handle:
        if create_new_private and error in (80, 183):  # FILE/ALREADY_EXISTS
            raise FileExistsError(error, "file already exists", path)
        if error == 2:
            raise FileNotFoundError(error, "no such file", path)
        raise OSError(error, "could not open the file safely", path)
    try:
        _verify_win_handle(handle, for_dir, require_private, require_single_link)
    except BaseException:
        _kernel32.CloseHandle(handle)
        raise
    mode = os.O_RDONLY
    if access & _WIN_GENERIC_WRITE:
        mode = os.O_RDWR if access & _WIN_GENERIC_READ else os.O_WRONLY
    return msvcrt.open_osfhandle(handle, mode)


def restrict_private_path(path, *, is_dir=None) -> bool:
    """Set a protected owner-only DACL (user, SYSTEM, Administrators), verify."""
    _win_require()
    path = str(path)
    if is_dir is None:
        attrs = _kernel32.GetFileAttributesW(path)
        if attrs == 0xFFFFFFFF:
            raise FileNotFoundError(ctypes.get_last_error(), "no such file", path)
        is_dir = bool(attrs & 0x10)
    flags = 0x00200000 | (0x02000000 if is_dir else 0)
    access = (_WIN_GENERIC_READ | _WIN_GENERIC_WRITE | _WIN_WRITE_DAC
              | _WIN_WRITE_OWNER | _WIN_READ_CONTROL)
    handle = _kernel32.CreateFileW(path, access,
                                   0x00000001 | 0x00000002 | 0x00000004, None, 3,
                                   flags, None)
    if handle == _wt.HANDLE(-1).value or not handle:
        raise OSError(ctypes.get_last_error(), "could not open the file", path)
    descriptor = None
    owner_sid = ctypes.c_void_p()
    try:
        if _kernel32.GetFileType(handle) != 1:
            raise PermissionError("not a regular disk file")
        info = _ByHandleFileInformation()
        if not _kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise OSError(ctypes.get_last_error(), "could not inspect the file")
        if info.dwFileAttributes & 0x400:
            raise PermissionError("reparse points are not accepted")
        if bool(info.dwFileAttributes & 0x10) != is_dir:
            raise PermissionError("file or directory type does not match")
        descriptor = _private_sddl_descriptor(is_dir)
        dacl = ctypes.c_void_p()
        present, _defaulted = _wt.BOOL(), _wt.BOOL()
        if not _advapi32.GetSecurityDescriptorDacl(
                descriptor, ctypes.byref(present), ctypes.byref(dacl),
                ctypes.byref(_defaulted)):
            raise OSError(ctypes.get_last_error(), "could not read the new ACL")
        if not _advapi32.ConvertStringSidToSidW(current_user_sid(),
                                                ctypes.byref(owner_sid)):
            raise OSError(ctypes.get_last_error(), "could not build the owner SID")
        # OWNER | DACL | PROTECTED_DACL security information. Without the
        # DACL bit the ACEs are not applied (and the owner locks out).
        err = _advapi32.SetSecurityInfo(handle, 1, 0x80000005, owner_sid, None,
                                       dacl, None)
        if err != 0:
            raise OSError(err, "could not set the private ACL", path)
        _verify_win_handle(handle, is_dir, True, False)
    finally:
        if descriptor is not None:
            _kernel32.LocalFree(descriptor)
        if owner_sid.value:
            _kernel32.LocalFree(owner_sid)
        _kernel32.CloseHandle(handle)
    # Reopen from scratch: the ACL just set must let the owner back in.
    fd = open_checked_win(path, for_dir=is_dir, require_private=True)
    os.close(fd)
    return True


def _win_path_ok(path, is_dir, private: bool) -> bool:
    if not _IS_WIN:
        return False
    path = str(path)
    if is_dir is None:
        attrs = _kernel32.GetFileAttributesW(path)
        if attrs == 0xFFFFFFFF or attrs & 0x400:
            return False
        is_dir = bool(attrs & 0x10)
    try:
        fd = open_checked_win(path, for_dir=is_dir, require_private=private)
    except Exception:
        return False
    os.close(fd)
    return True


def is_private_path(path, *, is_dir=None) -> bool:
    """True when only the user, SYSTEM, Administrators and OWNER RIGHTS may
    hold any rights on path, and its owner is one of those first three."""
    return _win_path_ok(path, is_dir, True)


def is_trusted_path(path, *, is_dir=None) -> bool:
    """True when a trusted owner holds path and no outsider has write-class
    rights on it (read/execute access for others is allowed)."""
    return _win_path_ok(path, is_dir, False)


_DRIVE_ABS = re.compile(r"^[A-Za-z]:[\\/]")


def is_drive_abs_path(path) -> bool:
    """True for drive-absolute paths only (C:\\...); never UNC/device/relative."""
    if not isinstance(path, str) or not _DRIVE_ABS.match(path):
        return False
    if ":" in path[2:]:
        return False
    for char in path:
        if ord(char) < 32 or ord(char) == 127 or char in '"<>|?*':
            return False
    return ".." not in re.split(r"[\\/]+", path[3:])


def replace_with_retry(src, dst, timeout: float = 2.0) -> None:
    """os.replace with bounded retries on transient Windows sharing errors."""
    deadline = time.monotonic() + timeout
    delay = 0.02
    while True:
        try:
            os.replace(src, dst)
            return
        except OSError as error:
            if getattr(error, "winerror", None) not in (5, 32, 33) \
                    or time.monotonic() >= deadline:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 0.25)


# --- issue-token ---------------------------------------------------------

def _cli_not_found(cli: str):
    raise T3aError("T3CLI_NOT_FOUND",
                   f"t3 CLI not found or not executable: {cli}")


_MAX_SHIM_BYTES = 16384
_SHIM_ENTRY_SUFFIX = r"\resources\server.asar\apps\server\dist\bin.mjs"
_SHIM_ASAR_STRIP_SUFFIX = r"\apps\server\dist\bin.mjs"
_CHCP_FOR_LINE = (
    'for /f "tokens=2 delims=:." %%c in (\'chcp\') do set "t3_codepage=%%c"')
_CHCP_UTF8_LINE = "chcp 65001 >nul"
_CHCP_RESTORE_LINE = "chcp %t3_codepage% >nul"


def _is_reparse_or_symlink(path) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(info.st_mode):
        return True
    if getattr(info, "st_reparse_tag", 0) != 0:
        return True
    return bool(getattr(info, "st_file_attributes", 0) & 0x400)


def _t3code_home_env():
    """T3CODE_HOME from T3M_T3_HOME only; an inherited value is left alone."""
    owner_home = os.environ.get("T3M_T3_HOME")
    if owner_home:
        return {"T3CODE_HOME": owner_home}
    return {}


def _parse_desktop_cli_shim(path: str):
    """Strictly parse T3 Code's DesktopCliShim .cmd/.bat template.

    cmd.exe is never invoked: this returns the [exe, entry] pair the shim
    would run, with entry inside server.asar (validated via the .asar file
    itself, since entry is not a real filesystem path) and both the exe and
    the .asar required to be trusted paths.
    """
    def fail():
        _cli_not_found(path)

    try:
        if os.path.getsize(path) > _MAX_SHIM_BYTES:
            fail()
        with open(path, "rb") as f:
            data = f.read(_MAX_SHIM_BYTES + 1)
        if len(data) > _MAX_SHIM_BYTES:
            fail()
        text = data.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        fail()
    lines = text.splitlines()
    while lines and lines[-1] == "":
        lines.pop()
    pos = 0

    def expect(expected):
        nonlocal pos
        if pos >= len(lines) or lines[pos] != expected:
            fail()
        pos += 1

    def capture(pattern):
        nonlocal pos
        if pos >= len(lines):
            fail()
        match = re.fullmatch(pattern, lines[pos])
        if not match:
            fail()
        pos += 1
        return match.group(1)

    expect("@echo off")
    expect("rem Written by T3 Code: runs the desktop app's bundled t3 CLI.")
    expect("setlocal EnableExtensions DisableDelayedExpansion")
    # Non-ASCII shims carry all four chcp lines in exact positions; pure
    # ASCII shims carry none of them. Anything partial is rejected because
    # the following exact expectations then fail.
    non_ascii = False
    if pos < len(lines) and lines[pos] == _CHCP_FOR_LINE:
        pos += 1
        expect(_CHCP_UTF8_LINE)
        non_ascii = True
    cli_value = capture(r'set "T3CODE_CLI_PATH=([^"]*)"')
    home_value = capture(
        r'if not defined T3CODE_HOME set "T3CODE_HOME=([^"]*)"')
    expect('set "ELECTRON_RUN_AS_NODE=1"')
    expect('set "T3CODE_DESKTOP_CLI_LAUNCHER=1"')
    exe_raw = capture(r'if exist "([^"]*)" goto run')
    if non_ascii:
        expect(_CHCP_RESTORE_LINE)
    if pos >= len(lines) or not re.fullmatch(r"echo\s+.+", lines[pos]):
        fail()
    pos += 1
    expect("exit /b 127")
    expect(":run")
    if pos >= len(lines):
        fail()
    run_match = re.fullmatch(r'"([^"]*)" "([^"]*)" %\*', lines[pos])
    if not run_match:
        fail()
    exe_run_raw, entry_raw = run_match.group(1), run_match.group(2)
    pos += 1
    expect('set "t3_exit=%ERRORLEVEL%"')
    if non_ascii:
        expect(_CHCP_RESTORE_LINE)
    expect("exit /b %t3_exit%")
    if pos != len(lines):
        fail()

    def unescape(value):
        # Character-by-character: %% is a literal %, so a real path may
        # contain % after unescaping; a lone %, a quote or a control
        # character is never a legitimate launcher path.
        out = []
        index = 0
        while index < len(value):
            char = value[index]
            if char == "%":
                if index + 1 < len(value) and value[index + 1] == "%":
                    out.append("%")
                    index += 2
                    continue
                fail()
            if char == '"' or ord(char) < 32 or ord(char) == 127:
                fail()
            out.append(char)
            index += 1
        return "".join(out)

    exe = unescape(exe_run_raw)
    entry = unescape(entry_raw)
    if os.path.normcase(exe) != os.path.normcase(unescape(exe_raw)):
        fail()
    cli_value = unescape(cli_value)
    home_value = unescape(home_value)
    for candidate in (exe, entry):
        if not re.match(r"^[A-Za-z]:\\", candidate):
            fail()
        if not is_drive_abs_path(candidate):
            fail()
    if not exe.lower().endswith(".exe"):
        fail()
    if not entry.lower().endswith(_SHIM_ENTRY_SUFFIX.lower()):
        fail()
    asar = entry[: -len(_SHIM_ASAR_STRIP_SUFFIX)]
    if not asar.lower().endswith(r"\server.asar"):
        fail()
    for candidate in (exe, asar):
        if not os.path.isfile(candidate) or _is_reparse_or_symlink(candidate):
            fail()
    if not is_trusted_path(exe):
        fail()
    if not is_trusted_path(os.path.dirname(exe), is_dir=True):
        fail()
    if not is_trusted_path(asar):
        fail()
    if not is_trusted_path(os.path.dirname(asar), is_dir=True):
        fail()
    env = {"ELECTRON_RUN_AS_NODE": "1", "T3CODE_DESKTOP_CLI_LAUNCHER": "1",
           "T3CODE_CLI_PATH": cli_value or path}
    owner_home = os.environ.get("T3M_T3_HOME")
    if owner_home:
        env["T3CODE_HOME"] = owner_home
    elif os.environ.get("T3CODE_HOME"):
        pass  # an inherited T3CODE_HOME is never overwritten
    elif home_value:
        if not is_drive_abs_path(home_value):
            fail()
        env["T3CODE_HOME"] = home_value
    return [exe, entry], env


def _resolve_cli_invocation(cli: str, explicit: bool):
    """Return (argv prefix, extra env) for running the t3 CLI as [prefix, *args]."""
    if not os.path.isfile(cli):
        _cli_not_found(cli)
    if not _IS_WIN:
        if not os.access(cli, os.X_OK):
            _cli_not_found(cli)
        return [cli], {}
    lower = cli.lower()
    if lower.endswith((".cmd", ".bat")):
        return _parse_desktop_cli_shim(cli)
    if lower.endswith(".exe"):
        if (_is_reparse_or_symlink(cli) or not is_trusted_path(cli)
                or not is_trusted_path(os.path.dirname(cli), is_dir=True)):
            _cli_not_found(cli)
        return [cli], _t3code_home_env()
    utf8_env = {"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8",
                **_t3code_home_env()}
    if lower.endswith(".py"):
        if not explicit:
            _cli_not_found(cli)
        return [sys.executable, cli], utf8_env
    if explicit:
        try:
            with open(cli, "rb") as f:
                first = f.readline().decode("utf-8", "replace")
        except OSError:
            first = ""
        if first.startswith("#!") and "python" in first.lower():
            return [sys.executable, cli], utf8_env
    _cli_not_found(cli)


def resolve_t3_cli(explicit=None):
    """Resolve the t3 CLI to (argv prefix, extra env).

    ``explicit`` is a CLI path chosen by the caller; when it is None the
    non-empty T3M_T3CLI environment variable is used, and an empty
    T3M_T3CLI is never treated as explicit. Without either, the default
    install locations are tried in order. Any failure raises
    T3aError("T3CLI_NOT_FOUND", ...); cmd.exe is never invoked.
    """
    if explicit is None:
        explicit = os.environ.get("T3M_T3CLI") or None
    explicit = str(explicit) if explicit else None
    if explicit:
        return _resolve_cli_invocation(explicit, explicit=True)
    for candidate in _default_cli_candidates():
        if os.path.isfile(candidate):
            return _resolve_cli_invocation(candidate, explicit=False)
    _cli_not_found(_default_cli_candidates()[0])


def t3_cli():
    """Resolve the t3 CLI to (argv prefix, extra env); T3M_T3CLI wins."""
    return resolve_t3_cli()


def _cli_run_kwargs(extra_env):
    kwargs = {}
    if extra_env:
        kwargs["env"] = {**os.environ, **extra_env}
    if _IS_WIN:
        kwargs["creationflags"] = _CREATE_NO_WINDOW
    return kwargs


def write_issued_token(resolved, fd: int) -> None:
    """Issue a session with the CLI's stdout going straight into fd."""
    prefix, extra_env = resolved
    try:
        # The file is the CLI's stdout. Its stderr is discarded rather than
        # relayed: nothing it prints may reach the bridge's captured output.
        proc = subprocess.run(prefix + ISSUE_ARGS, stdin=subprocess.DEVNULL,
                              stdout=fd, stderr=subprocess.DEVNULL,
                              timeout=CLI_TIMEOUT,
                              **_cli_run_kwargs(extra_env))
        written = os.fstat(fd).st_size
    except (OSError, subprocess.TimeoutExpired) as e:
        raise T3aError("ISSUE_FAILED",
                       f"t3 CLI did not finish ({type(e).__name__}).")
    if proc.returncode != 0 or written == 0:
        raise T3aError("ISSUE_FAILED",
                       f"t3 CLI exited {proc.returncode} and wrote {written} "
                       "bytes.")


def issue_token() -> dict:
    resolved = t3_cli()
    path = token_path()
    if os.path.lexists(path):
        raise T3aError("TOKEN_EXISTS",
                       f"{path} already exists. To replace it, run t3a.py "
                       "renew.")
    if _IS_WIN:
        # Private DACL from the moment of creation; no permissive window.
        try:
            fd = open_checked_win(path, require_private=True,
                                  create_new_private=True,
                                  access=_WIN_GENERIC_READ | _WIN_GENERIC_WRITE)
        except FileExistsError:
            raise T3aError("TOKEN_EXISTS",
                           f"{path} already exists. To replace it, run t3a.py "
                           "renew.")
    else:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raise T3aError("TOKEN_EXISTS",
                           f"{path} already exists. To replace it, run t3a.py "
                           "renew.")
    open_fd = True
    try:
        write_issued_token(resolved, fd)
        if os.fstat(fd).st_nlink != 1:
            raise T3aError("ISSUE_FAILED",
                           "the token file gained another hard link.")
    except T3aError as e:
        os.close(fd)  # always close before unlink (Windows sharing rules)
        open_fd = False
        try:
            os.unlink(path)
        except OSError:
            pass
        raise T3aError(e.code,
                       f"{e.message} No token was saved. Run t3 auth session "
                       "issue by hand to see its error, and if a t3-muse "
                       "session now shows in t3 auth session list, revoke it.")
    finally:
        if open_fd:
            os.close(fd)
    expires = (datetime.datetime.now(datetime.timezone.utc)
               + datetime.timedelta(days=TOKEN_TTL_DAYS))
    return {
        "issued": True,
        "token_path": path,
        "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "note": (f"The token expires after {TOKEN_TTL_DAYS} days. To replace "
                 "it: t3a.py renew. To revoke it: t3 auth session list, then "
                 "t3 auth session revoke <id>."),
    }


def read_token(path: str = None) -> str:
    path = path or token_path()
    if _IS_WIN:
        # Check and read the same handle: no path re-walk between the two.
        try:
            fd = open_checked_win(path, require_private=True,
                                  require_single_link=True)
        except FileNotFoundError:
            raise T3aError("NO_TOKEN",
                           f"no token file at {path}; run t3a.py issue-token")
        except OSError as e:
            raise T3aError("TOKEN_INSECURE",
                           f"cannot open {path} safely "
                           f"({getattr(e, 'strerror', None) or type(e).__name__})")
        with os.fdopen(fd, encoding="ascii", errors="replace") as f:
            token = f.read().strip()
    else:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            raise T3aError("NO_TOKEN",
                           f"no token file at {path}; run t3a.py issue-token")
        except OSError as e:
            raise T3aError("TOKEN_INSECURE",
                           f"cannot open {path} safely ({e.strerror})")
        with os.fdopen(fd, encoding="ascii", errors="replace") as f:
            info = os.fstat(f.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077 or info.st_nlink != 1):
                raise T3aError("TOKEN_INSECURE",
                               f"{path} must be a private, user-owned regular file (0600)")
            token = f.read().strip()
    if not TOKEN_SHAPE.fullmatch(token):
        raise T3aError("NO_TOKEN",
                       f"{path} does not hold a usable token; delete it and "
                       "run t3a.py issue-token")
    return token


# --- server address ------------------------------------------------------

def server_address() -> tuple:
    """Return the loopback (host, port) of the running T3 Code server."""
    home = os.environ.get("T3M_T3_HOME", DEFAULT_T3_HOME)
    path = os.path.join(home, "userdata", "server-runtime.json")
    if _IS_WIN:
        try:
            fd = open_checked_win(path, require_private=False)
        except FileNotFoundError:
            raise T3aError("T3_NOT_RUNNING",
                           f"no readable server runtime file at {path}; "
                           "is T3 Code running?")
        except OSError:
            raise T3aError("T3_NOT_LOCAL", "unsafe server runtime file")
        # The immediate parent must also be a real, trusted directory
        # (checking stops there, so ordinary profile ACLs are unaffected).
        if not is_trusted_path(os.path.dirname(path), is_dir=True):
            os.close(fd)
            raise T3aError("T3_NOT_LOCAL", "unsafe server runtime file")
        try:
            with os.fdopen(fd, encoding="utf-8") as f:
                runtime = json.load(f)
        except (OSError, ValueError):
            raise T3aError("T3_NOT_RUNNING",
                           f"no readable server runtime file at {path}; "
                           "is T3 Code running?")
    else:
        try:
            # This file chooses where the local authentication header goes.
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, encoding="utf-8") as f:
                info = os.fstat(f.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or info.st_mode & 0o022):
                    raise T3aError("T3_NOT_LOCAL", "unsafe server runtime file")
                runtime = json.load(f)
        except (OSError, ValueError):
            raise T3aError("T3_NOT_RUNNING",
                           f"no readable server runtime file at {path}; "
                           "is T3 Code running?")
    host = runtime.get("host") if isinstance(runtime, dict) else None
    port = runtime.get("port") if isinstance(runtime, dict) else None
    if type(port) is not int or not 1 <= port <= 65535:
        raise T3aError("T3_NOT_RUNNING", f"no usable port in {path}")
    target = LOOPBACK.get(host) if isinstance(host, str) else None
    if target is None:
        raise T3aError("T3_NOT_LOCAL",
                       f"{path} names a non-local host; refusing to send the "
                       "token anywhere but this machine")
    return target, port


# --- minimal RFC 6455 client ---------------------------------------------

class WebSocket:
    """Just enough of a WebSocket client: text frames, ping, close."""

    def __init__(self, sock: socket.socket, leftover: bytes = b""):
        self._sock = sock
        self._buf = bytearray(leftover)
        self._heartbeat = None
        self._ping = None

    def monitor_heartbeat(self, interval: float, timeout: float) -> None:
        """Opt in for long-lived streams. Ordinary t3a calls keep IO_TIMEOUT."""
        self._heartbeat = (interval, timeout)
        self._deadline = time.monotonic() + interval

    def _check_heartbeat(self, wait: bool) -> None:
        # Keep partial frames in _buf while waiting. Check the deadline even
        # on a busy socket, where the peer may be ignoring control frames.
        _, timeout = self._heartbeat
        while True:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                if self._ping is not None:
                    raise TimeoutError("WebSocket heartbeat timed out")
                self._ping = os.urandom(8)
                self._send_frame(OP_PING, self._ping)
                self._deadline = time.monotonic() + timeout
                remaining = timeout
            if not wait or select.select([self._sock], [], [], remaining)[0]:
                return

    @classmethod
    def connect(cls, host: str, port: int, token: str) -> "WebSocket":
        try:
            sock = socket.create_connection((host, port),
                                            timeout=CONNECT_TIMEOUT)
        except OSError as e:
            raise T3aError("T3_NOT_RUNNING",
                           f"T3 Code is not reachable on {host}:{port} "
                           f"({type(e).__name__})")
        try:
            sock.settimeout(IO_TIMEOUT)
            leftover = cls._handshake(sock, host, port, token)
        except BaseException:
            sock.close()
            raise
        return cls(sock, leftover)

    @staticmethod
    def _handshake(sock, host, port, token) -> bytes:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        sock.sendall((
            "GET /ws?orchestrationProtocol=2 HTTP/1.1\r\n"
            f"Host: {authority}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            f"Authorization: Bearer {token}\r\n"
            "\r\n").encode("ascii"))
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk or len(data) > 65536:
                raise T3aError("T3_PROTOCOL", "no valid WebSocket handshake")
            data += chunk
        head, leftover = data.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        status = parts[1] if len(parts) > 1 else ""
        if status in ("401", "403"):
            raise T3aError("TOKEN_REJECTED",
                           f"T3 Code refused the token (HTTP {status}); it "
                           "may be expired or revoked. Run t3a.py renew")
        if status == "426":
            raise T3aError("T3_PROTOCOL",
                           "this T3 Code no longer speaks orchestration "
                           "protocol 2 (HTTP 426)")
        if status != "101":
            raise T3aError("T3_PROTOCOL",
                           f"WebSocket upgrade failed (HTTP {status})")
        headers = {}
        for line in lines[1:]:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
        expected = base64.b64encode(hashlib.sha1(
            (key + WS_GUID).encode("ascii")).digest()).decode("ascii")
        if headers.get("sec-websocket-accept") != expected:
            raise T3aError("T3_PROTOCOL", "bad Sec-WebSocket-Accept")
        return leftover

    def _read(self, count: int) -> bytes:
        while len(self._buf) < count:
            if self._heartbeat:
                self._check_heartbeat(wait=True)
            chunk = self._sock.recv(65536)
            if not chunk:
                raise T3aError("T3_PROTOCOL", "connection closed by T3 Code")
            self._buf += chunk
        data = bytes(self._buf[:count])
        del self._buf[:count]
        return data

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        size = len(payload)
        head = bytes([0x80 | opcode])
        if size < 126:
            head += bytes([0x80 | size])
        elif size < 65536:
            head += bytes([0x80 | 126]) + size.to_bytes(2, "big")
        else:
            head += bytes([0x80 | 127]) + size.to_bytes(8, "big")
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
        self._sock.sendall(head + mask + masked)

    def send_text(self, text: str) -> None:
        self._send_frame(OP_TEXT, text.encode("utf-8"))

    def recv_text(self) -> str:
        parts = []
        total = 0
        while True:
            if self._heartbeat:
                self._check_heartbeat(wait=False)
            byte0, byte1 = self._read(2)
            if byte0 & 0x70 or byte1 & 0x80:
                raise T3aError("T3_PROTOCOL", "unexpected WebSocket frame bits")
            size = byte1 & 0x7F
            if size == 126:
                size = int.from_bytes(self._read(2), "big")
            elif size == 127:
                size = int.from_bytes(self._read(8), "big")
            total += size
            if total > MAX_MESSAGE_BYTES:
                raise T3aError("T3_PROTOCOL", "WebSocket message too large")
            payload = self._read(size)
            opcode = byte0 & 0x0F
            if opcode == OP_PING:
                total -= size
                self._send_frame(OP_PONG, payload)
            elif opcode == OP_PONG:
                total -= size
                if self._heartbeat and payload == self._ping:
                    self._ping = None
                    self._deadline = time.monotonic() + self._heartbeat[0]
            elif opcode == OP_CLOSE:
                raise T3aError("T3_PROTOCOL", "connection closed by T3 Code")
            elif opcode in (OP_TEXT, OP_CONTINUATION):
                parts.append(payload)
                if byte0 & 0x80:
                    return b"".join(parts).decode("utf-8")
            else:
                raise T3aError("T3_PROTOCOL",
                               f"unexpected WebSocket opcode {opcode}")

    def close(self) -> None:
        try:
            self._send_frame(OP_CLOSE, (1000).to_bytes(2, "big"))
        except OSError:
            pass
        self._sock.close()


# --- orchestration RPC envelope ------------------------------------------

def _exit_value(exit_message: dict):
    """Return a Success value, or raise for a Failure."""
    if exit_message.get("_tag") == "Success":
        return exit_message.get("value")
    for cause in exit_message.get("cause") or []:
        error = cause.get("error")
        if isinstance(error, dict):
            if error.get("_tag") == "EnvironmentAuthorizationError":
                raise T3aError("TOKEN_SCOPE", str(error.get("message"))[:500])
            text = error.get("detail") or error.get("message") or error.get("_tag")
            raise T3aError("SERVER_REJECTED", str(text)[:500])
        if "defect" in cause:
            raise T3aError("SERVER_REJECTED", str(cause["defect"])[:500])
    raise T3aError("SERVER_REJECTED", "the request ended without a result")


class Rpc:
    def __init__(self, ws):
        self._ws = ws
        self._ids = itertools.count(1)

    def _send(self, message: dict) -> None:
        self._ws.send_text(json.dumps(message))

    def _request(self, tag: str, payload: dict) -> str:
        request_id = str(next(self._ids))
        self._send({"_tag": "Request", "id": request_id, "tag": tag,
                    "payload": payload, "headers": []})
        return request_id

    def _messages(self):
        while True:
            decoded = json.loads(self._ws.recv_text())
            for message in decoded if isinstance(decoded, list) else [decoded]:
                if message.get("_tag") == "Defect":
                    raise T3aError("T3_PROTOCOL",
                                   str(message.get("defect"))[:500])
                yield message

    def call(self, tag: str, payload: dict):
        request_id = self._request(tag, payload)
        for message in self._messages():
            if (message.get("_tag") == "Exit"
                    and message.get("requestId") == request_id):
                return _exit_value(message["exit"])

    def shell_stream(self):
        """Keep the full shell subscription open, acknowledging consumed chunks."""
        request_id = self._request("orchestration.subscribeShell", {})
        for message in self._messages():
            if message.get("requestId") != request_id:
                continue
            if message["_tag"] == "Exit":
                _exit_value(message["exit"])
                raise T3aError("T3_PROTOCOL", "shell stream ended")
            if message["_tag"] == "Chunk":
                yield from message["values"]
                self._send({"_tag": "Ack", "requestId": request_id})

    def shell_snapshot(self) -> dict:
        """First snapshot of the shell stream; the stream is then stopped."""
        request_id = self._request("orchestration.subscribeShell", {})
        for message in self._messages():
            if message.get("requestId") != request_id:
                continue
            if message.get("_tag") == "Exit":
                _exit_value(message["exit"])
                raise T3aError("T3_PROTOCOL", "shell stream had no snapshot")
            if message.get("_tag") == "Chunk":
                for item in message["values"]:
                    if item.get("kind") == "snapshot":
                        self._send({"_tag": "Interrupt",
                                    "requestId": request_id})
                        return item["snapshot"]
                self._send({"_tag": "Ack", "requestId": request_id})


def iter_pending(rpc: Rpc):
    """Yield (thread, request, turn item or None) for each pending request."""
    for thread in rpc.shell_snapshot()["threads"]:
        if not thread.get("pendingRuntimeRequest"):
            continue
        projection = rpc.call("orchestration.getThreadProjection",
                              {"threadId": thread["id"]})
        items = {item["requestId"]: item for item in projection["turnItems"]
                 if item.get("type") in ("approval_request",
                                         "user_input_request")}
        for request in projection["runtimeRequests"]:
            if request.get("status") == "pending" and (
                    request["kind"] in APPROVAL_KINDS
                    or request["kind"] == QUESTION_KIND):
                yield thread, request, items.get(request["id"])


# --- pending -------------------------------------------------------------

def _option_answer(option: dict) -> str:
    """The app sends an option's value when it has one, else its label."""
    return option["value"] if option.get("value") is not None else option["label"]


def _question_choices(question: dict) -> list:
    return [{"answer": _option_answer(option),
             "label": option.get("label"),
             "description": option.get("description")}
            for option in question.get("options") or []]


def _short(text):
    if text is None or len(text) <= MAX_SUMMARY:
        return text
    return text[:MAX_SUMMARY] + "…"


def _not_resumable_reason(request: dict):
    capability = request.get("responseCapability") or {}
    if capability.get("type") == "not_resumable":
        return capability.get("reason") or "T3 Code can no longer deliver this"
    return None


def _describe_approval(item: dict) -> dict:
    fields = {"summary": _short(item.get("prompt") or item.get("title"))}
    if item.get("reason"):
        fields["reason"] = _short(item["reason"])
    offered = {o["decision"]: o for o in item.get("options") or []}
    choices = []
    for answer, decision in DECISIONS.items():
        if offered and decision not in offered:
            continue
        choice = {"answer": answer}
        if offered.get(decision, {}).get("warning"):
            choice["warning"] = offered[decision]["warning"]
        choices.append(choice)
    fields["choices"] = choices
    return fields


def _describe_questions(item: dict) -> dict:
    questions = item.get("questions") or []
    if len(questions) == 1:
        fields = {"summary": _short(questions[0].get("question"))}
        choices = _question_choices(questions[0])
        if choices:
            fields["choices"] = choices
        return fields
    return {
        "summary": _short(" / ".join(str(q.get("question"))
                                     for q in questions)),
        "questions": [{"id": q.get("id"), "question": q.get("question"),
                       "choices": _question_choices(q)} for q in questions],
    }


def describe(thread: dict, request: dict, item) -> dict:
    is_question = request["kind"] == QUESTION_KIND
    entry = {
        "request_id": request["id"],
        "thread_id": thread["id"],
        "thread_title": thread.get("title"),
        "kind": "user-input" if is_question else "approval",
        "provider_kind": request["kind"],
        "created_at": request.get("createdAt"),
        "answerable": True,
    }
    if item is None:
        entry["summary"] = None
        entry["answerable"] = False
        entry["unanswerable_reason"] = "T3 Code returned no details for it"
        return entry
    if is_question:
        entry.update(_describe_questions(item))
        if len(item.get("questions") or []) != 1:
            entry["answerable"] = False
            entry["unanswerable_reason"] = (
                "it has several questions; answer it in the T3 Code app")
    else:
        entry.update(_describe_approval(item))
    reason = _not_resumable_reason(request)
    if reason:
        entry["answerable"] = False
        entry["unanswerable_reason"] = reason
    return entry


def list_pending(token: str) -> list:
    host, port = server_address()
    ws = WebSocket.connect(host, port, token)
    try:
        rpc = Rpc(ws)
        return [describe(*found) for found in iter_pending(rpc)]
    finally:
        ws.close()


def pending() -> list:
    return list_pending(read_token())


# --- answer --------------------------------------------------------------

def parse_answer(args: list) -> tuple:
    """Validate answer's arguments before anything else is touched."""
    user_approved = args[-1:] == [USER_APPROVED]
    rest = args[:-1] if user_approved else args
    if len(rest) != 2:
        raise T3aError("USAGE", USAGE)
    request_id, response = rest
    if not REQUEST_ID.fullmatch(request_id):
        raise T3aError("INVALID_REQUEST_ID", "not a valid request id")
    if response in DECISIONS:
        if not user_approved:
            raise T3aError("USER_APPROVAL_REQUIRED",
                           f"{response} needs {USER_APPROVED}, which records "
                           "that the human made this decision")
        return request_id, response, True
    if user_approved:
        raise T3aError("USAGE",
                       f"{USER_APPROVED} only goes with approve or deny")
    if not response.strip():
        raise T3aError("INVALID_ANSWER", "the answer text is empty")
    if len(response) > MAX_ANSWER:
        raise T3aError("INVALID_ANSWER",
                       f"the answer text is over {MAX_ANSWER} characters")
    if response.lstrip().startswith("-"):
        raise T3aError("INVALID_ANSWER",
                       "the answer text must not start with a dash")
    return request_id, response, False


def _question_answer(question: dict, text: str):
    resolved = next((_option_answer(option)
                     for option in question.get("options") or []
                     if text in (option.get("value"), option.get("label"))),
                    None)
    if resolved is None:
        if question.get("allowCustomAnswer") is False:
            raise T3aError("ANSWER_NOT_A_CHOICE",
                           "this question only accepts one of its choices")
        return text
    return [resolved] if question.get("multiSelect") else resolved


def respond_command(thread: dict, request: dict, item, response: str) -> dict:
    """Build the one runtime-request.respond command, or refuse."""
    reason = _not_resumable_reason(request)
    if reason:
        raise T3aError("NOT_ANSWERABLE", str(reason)[:500])
    if item is None:
        raise T3aError("DETAILS_UNAVAILABLE",
                       "T3 Code returned no details for this request, so it "
                       "cannot have been shown to the user; use the app")
    command = {
        "type": "runtime-request.respond",
        "commandId": f"t3a:{uuid.uuid4()}",
        "threadId": thread["id"],
        "requestId": request["id"],
    }
    if request["kind"] == QUESTION_KIND:
        questions = item.get("questions") or []
        if len(questions) != 1:
            raise T3aError("MULTI_QUESTION",
                           f"this request has {len(questions)} questions and "
                           "one text cannot answer them; use the app")
        question = questions[0]
        command["answers"] = {
            question["id"]: _question_answer(question, response.strip())}
        return command
    decision = DECISIONS.get(response)
    if decision is None:
        raise T3aError("INVALID_APPROVAL_RESPONSE",
                       "this request is an approval; the response must be "
                       f"exactly approve or deny, with {USER_APPROVED}")
    offered = [option["decision"] for option in item.get("options") or []]
    if offered and decision not in offered:
        raise T3aError("DECISION_NOT_OFFERED",
                       f"{response} is not offered for this request; use "
                       "the app")
    command["decision"] = decision
    return command


def answer(args: list) -> dict:
    request_id, response, user_approved = parse_answer(args)
    token = read_token()
    host, port = server_address()
    ws = WebSocket.connect(host, port, token)
    try:
        rpc = Rpc(ws)
        for thread, request, item in iter_pending(rpc):
            if request["id"] == request_id:
                break
        else:
            raise T3aError("REQUEST_NOT_FOUND",
                           "no pending request has that id; it may already "
                           "be answered")
        command = respond_command(thread, request, item, response)
        ack = rpc.call("orchestration.dispatchCommand", command)
    finally:
        ws.close()
    result = {
        "answered": True,
        "request_id": request_id,
        "thread_id": thread["id"],
        "kind": "user-input" if request["kind"] == QUESTION_KIND else "approval",
        "user_approved": user_approved,
        "ack": ack,
    }
    if "decision" in command:
        result["decision"] = command["decision"]
    return result


# --- renew ---------------------------------------------------------------

def muse_sessions(resolved):
    """Return {session id: expiry} for the sessions named t3-muse.

    None means the list could not be read, and so proves nothing. Nothing the
    CLI prints here is relayed.
    """
    prefix, extra_env = resolved
    try:
        proc = subprocess.run(prefix + LIST_ARGS, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True,
                              encoding="utf-8", errors="replace",
                              timeout=CLI_TIMEOUT,
                              **_cli_run_kwargs(extra_env))
        rows = json.loads(proc.stdout)
        if proc.returncode != 0 or not isinstance(rows, list):
            return None
        sessions = {}
        for row in rows:
            label = (row.get("client") or {}).get("label")
            if row.get("subject") == SESSION_NAME and label == SESSION_NAME:
                if not SESSION_ID.fullmatch(row["sessionId"]):
                    return None
                sessions[row["sessionId"]] = row.get("expiresAt")
    except (OSError, subprocess.TimeoutExpired, AttributeError, KeyError,
            TypeError, ValueError):
        return None
    return sessions


def new_session_id(before, after):
    """The one session that appeared since before, or None if not just one."""
    if before is None or after is None:
        return None
    new = [session_id for session_id in after if session_id not in before]
    return new[0] if len(new) == 1 else None


def token_session_id(token: str):
    """The session id a token names, or None when it cannot be read.

    T3 does not publish this format, so it is only used to refuse a revoke,
    never to choose what to revoke.
    """
    try:
        payload = token.split(".")[0]
        padded = payload + "=" * (-len(payload) % 4)
        session_id = json.loads(base64.urlsafe_b64decode(padded))["sid"]
    except (KeyError, TypeError, ValueError):
        return None
    return session_id if isinstance(session_id, str) else None


def revoke_session(resolved, session_id: str) -> bool:
    """Revoke a session and say whether it has left the session list.

    The list decides, because the CLI also exits 0 when it found nothing to
    revoke.
    """
    prefix, extra_env = resolved
    try:
        subprocess.run(prefix + REVOKE_ARGS + [session_id],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=CLI_TIMEOUT,
                       **_cli_run_kwargs(extra_env))
    except (OSError, subprocess.TimeoutExpired):
        pass
    remaining = muse_sessions(resolved)
    return remaining is not None and session_id not in remaining


def remove_stale_temp_files(path: str) -> None:
    """Clear what a run killed by the bridge's timeout could not clean up."""
    folder = os.path.dirname(path)
    for name in os.listdir(folder):
        if name.startswith(RENEW_TEMP_PREFIX):
            try:
                os.unlink(os.path.join(folder, name))
            except FileNotFoundError:
                pass


def check_new_token(temp: str) -> None:
    """Prove the new token works. Listing never answers anything."""
    try:
        token = read_token(temp)
    except T3aError:
        raise T3aError("ISSUE_FAILED",
                       "the t3 CLI did not print a usable token.")
    try:
        list_pending(token)
    except T3aError as e:
        raise T3aError(e.code,
                       f"the new token failed the pending check ({e.code}).")
    except (OSError, AttributeError, KeyError, TypeError, ValueError) as e:
        raise T3aError("T3_PROTOCOL",
                       "the new token failed the pending check "
                       f"({type(e).__name__}).")


def sync_folder(folder: str) -> None:
    """Make a rename durable; a filesystem that cannot do this is no failure."""
    try:
        fd = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _new_private_temp(folder: str):
    for _ in range(100):
        temp = os.path.join(folder, RENEW_TEMP_PREFIX + uuid.uuid4().hex)
        try:
            fd = open_checked_win(temp, require_private=True,
                                  create_new_private=True,
                                  access=_WIN_GENERIC_READ | _WIN_GENERIC_WRITE)
        except FileExistsError:
            continue
        return fd, temp
    raise OSError("could not create a private temp file")


def replace_token(resolved, path: str) -> None:
    """Issue, check, then rename. The rename is all that ever touches path."""
    folder = os.path.dirname(path)
    if _IS_WIN:
        try:
            fd, temp = _new_private_temp(folder)
        except OSError as e:
            raise T3aError("RENEW_FAILED",
                           f"could not create a temp file ({type(e).__name__}).")
    else:
        try:
            fd, temp = tempfile.mkstemp(prefix=RENEW_TEMP_PREFIX, dir=folder)
        except OSError as e:
            raise T3aError("RENEW_FAILED",
                           f"could not create a temp file ({type(e).__name__}).")
    try:
        try:
            write_issued_token(resolved, fd)
            os.fsync(fd)
        finally:
            os.close(fd)  # closed before the rename and before any unlink
        check_new_token(temp)
        if _IS_WIN:
            replace_with_retry(temp, path)
        else:
            os.replace(temp, path)
    except OSError as e:
        raise T3aError("RENEW_FAILED",
                       "could not put the new token in place "
                       f"({type(e).__name__}).")
    finally:
        try:
            os.unlink(temp)
        except OSError:
            pass
    # The revoke that follows cannot be undone, so the rename must last first.
    sync_folder(folder)


def discard_new_session(resolved, before) -> str:
    """Revoke the session of a token that was thrown away.

    Left active, it would also count as a second old session in the next renew
    and stop that run from revoking anything.
    """
    after = muse_sessions(resolved)
    if before is not None and after is not None and set(after) <= set(before):
        return "No new session was left behind."
    new = new_session_id(before, after)
    if new is not None and revoke_session(resolved, new):
        return "The new session was revoked."
    return ("A new t3-muse session may be left behind with its token already "
            "discarded. To revoke it by hand on this machine: t3 auth session "
            "list, then t3 auth session revoke <id> for the t3-muse session "
            "issued last; an older one belongs to the token file.")


def retire_old_session(resolved, before, old_token_session) -> dict:
    """Revoke the old session if the lists prove which one it is.

    Only a session listed before this run issued anything can be revoked here,
    so the new session is never a candidate.
    """
    after = muse_sessions(resolved)
    new = new_session_id(before, after)
    if new is None:
        result = {"expires_at": None}
        reason = "the session lists do not single out the new session"
    else:
        result = {"expires_at": after[new]}
        old = [session_id for session_id in before if session_id in after]
        if not old:
            return dict(result, old_session="none_active")
        if len(old) == 1:
            result["previous_expires_at"] = before[old[0]]
        if len(old) > 1:
            reason = f"{len(old)} older t3-muse sessions are active"
        elif old_token_session not in (None, old[0]):
            reason = "the older t3-muse session is not the old token's"
        elif revoke_session(resolved, old[0]):
            return dict(result, old_session="revoked")
        else:
            reason = "the session list did not confirm the revoke"
    return dict(
        result, old_session="left_active",
        note=(f"The old t3-muse session was not revoked ({reason}); treat it "
              "as still active. To revoke it by hand on this machine: t3 auth "
              "session list, then t3 auth session revoke <id> for each "
              "t3-muse session except the one issued last, which belongs to "
              "the new token."))


def renew() -> dict:
    # A token that has expired still passes this; it only proves the file is
    # there and safe. Checking the server first keeps a run that cannot verify
    # anything from issuing a session.
    old_token = read_token()
    resolved = t3_cli()
    server_address()
    path = token_path()
    remove_stale_temp_files(path)
    before = muse_sessions(resolved)
    try:
        replace_token(resolved, path)
    except T3aError as e:
        raise T3aError(e.code,
                       f"{e.message} The token file was not changed. "
                       f"{discard_new_session(resolved, before)}")
    return dict({"renewed": True},
                **retire_old_session(resolved, before, token_session_id(old_token)))


# --- entry point ---------------------------------------------------------

def run(args: list):
    command, rest = (args[0], args[1:]) if args else (None, [])
    if command == "answer":
        return answer(rest)
    commands = {"issue-token": issue_token, "renew": renew, "pending": pending}
    if rest or command not in commands:
        raise T3aError("USAGE", USAGE)
    return commands[command]()


def main(argv: list) -> int:
    try:
        print(json.dumps(run(argv[1:]), indent=2))
        return 0
    except T3aError as e:
        code, message = e.code, e.message
    except socket.timeout:
        code, message = "T3_PROTOCOL", "T3 Code did not answer in time"
    except OSError as e:
        code, message = "T3_PROTOCOL", f"connection failed ({type(e).__name__})"
    except (AttributeError, KeyError, TypeError, ValueError) as e:
        code, message = "T3_PROTOCOL", ("unexpected response from T3 Code "
                                        f"({type(e).__name__})")
    print(json.dumps({"error": code, "message": message}), file=sys.stderr)
    return EXIT_CODES[code]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
