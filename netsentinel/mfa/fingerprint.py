"""Windows Biometric Framework fingerprint integration.

Uses WinBioIdentify (fingerprint-only WBF system pool). No fingerprint images or templates
are accessed or stored by NetSentinel; Windows owns enrollment and matching.
"""
from __future__ import annotations

import ctypes
import csv
import json
import os
import subprocess
import sys
from ctypes import wintypes


class FingerprintError(RuntimeError):
    pass


def _current_windows_sid() -> str:
    if os.name != "nt":
        raise FingerprintError("Windows Biometric Framework is available only on Windows")
    try:
        p = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True, text=True, timeout=5, check=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        row = next(csv.reader([p.stdout.strip()]))
        sid = row[-1].strip()
        if not sid.startswith("S-1-"):
            raise ValueError("Windows did not return a valid user SID")
        return sid
    except Exception as exc:
        raise FingerprintError(f"could not determine current Windows user: {type(exc).__name__}") from exc


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _SIDValue(ctypes.Structure):
    _fields_ = [("Size", wintypes.ULONG), ("Data", ctypes.c_ubyte * 68)]


class _IdentityValue(ctypes.Union):
    _fields_ = [("TemplateGuid", _GUID), ("AccountSid", _SIDValue), ("Wildcard", wintypes.ULONG)]


class _Identity(ctypes.Structure):
    _fields_ = [("Type", wintypes.ULONG), ("Value", _IdentityValue)]


def _winbio_call(mode: str) -> dict:
    if os.name != "nt":
        raise FingerprintError("Windows Biometric Framework is available only on Windows")
    try:
        winbio = ctypes.WinDLL("winbio.dll")
    except Exception as exc:
        raise FingerprintError("Windows Biometric Framework library is unavailable") from exc

    handle = ctypes.c_size_t()
    open_session = winbio.WinBioOpenSession
    open_session.argtypes = [
        wintypes.ULONG, wintypes.ULONG, wintypes.ULONG,
        ctypes.POINTER(wintypes.ULONG), ctypes.c_size_t,
        ctypes.POINTER(_GUID), ctypes.POINTER(ctypes.c_size_t),
    ]
    open_session.restype = ctypes.c_long
    # WINBIO_TYPE_FINGERPRINT=0x00000008, WINBIO_POOL_SYSTEM=1, WINBIO_FLAG_DEFAULT=0
    hr = open_session(0x8, 1, 0, None, 0, None, ctypes.byref(handle))
    if hr != 0:
        raise FingerprintError(f"Windows fingerprint service could not open (HRESULT 0x{hr & 0xffffffff:08X})")
    try:
        if mode == "probe":
            return {"ok": True, "available": True}
        unit = wintypes.ULONG()
        identity = _Identity()
        subfactor = ctypes.c_ubyte()
        reject = wintypes.ULONG()
        identify = winbio.WinBioIdentify
        identify.argtypes = [
            ctypes.c_size_t, ctypes.POINTER(wintypes.ULONG), ctypes.POINTER(_Identity),
            ctypes.POINTER(ctypes.c_ubyte), ctypes.POINTER(wintypes.ULONG),
        ]
        identify.restype = ctypes.c_long
        hr = identify(handle, ctypes.byref(unit), ctypes.byref(identity),
                      ctypes.byref(subfactor), ctypes.byref(reject))
        if hr != 0:
            raise FingerprintError(f"fingerprint was not verified (HRESULT 0x{hr & 0xffffffff:08X}, reject={reject.value})")
        # WINBIO_ID_TYPE_SID = 3. Never accept a wildcard or template GUID identity.
        if identity.Type != 3:
            raise FingerprintError("Windows returned an unsupported biometric identity type")
        sid_value = identity.Value.AccountSid
        if not 1 <= sid_value.Size <= 68:
            raise FingerprintError("Windows returned an invalid biometric SID")
        advapi = ctypes.WinDLL("advapi32.dll")
        kernel = ctypes.WinDLL("kernel32.dll")
        sid_text = wintypes.LPWSTR()
        convert = advapi.ConvertSidToStringSidW
        convert.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
        convert.restype = wintypes.BOOL
        sid_buffer = (ctypes.c_ubyte * sid_value.Size).from_buffer_copy(bytes(sid_value.Data[:sid_value.Size]))
        if not convert(ctypes.cast(sid_buffer, ctypes.c_void_p), ctypes.byref(sid_text)):
            raise FingerprintError("could not read the Windows biometric account identity")
        try:
            return {"ok": True, "sid": sid_text.value}
        finally:
            kernel.LocalFree(ctypes.cast(sid_text, ctypes.c_void_p))
    finally:
        winbio.WinBioCloseSession.argtypes = [ctypes.c_size_t]
        winbio.WinBioCloseSession.restype = ctypes.c_long
        winbio.WinBioCloseSession(handle)


def _helper(mode: str, timeout: int = 45) -> dict:
    if os.name != "nt":
        return {"ok": False, "available": False, "error": "Windows-only feature"}
    try:
        p = subprocess.run(
            [sys.executable, "-m", "netsentinel.mfa.fingerprint", "--helper", mode],
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "available": True, "error": "fingerprint scan timed out"}
    except Exception as exc:
        return {"ok": False, "available": False, "error": f"fingerprint helper failed: {type(exc).__name__}"}
    try:
        result = json.loads(p.stdout.strip().splitlines()[-1])
    except Exception:
        result = {"ok": False, "available": False, "error": "fingerprint helper returned an invalid response"}
    if p.returncode != 0 and result.get("ok"):
        result["ok"] = False
    return result


def status() -> dict:
    if os.name != "nt":
        return {"available": False, "platform": "unsupported", "reason": "Windows is required"}
    result = _helper("probe", timeout=8)
    return {"available": bool(result.get("ok")), "platform": "windows",
            "reason": None if result.get("ok") else result.get("error", "fingerprint service unavailable")}


def identify_current_user(timeout: int = 45) -> str:
    """Prompt for a fingerprint and return the Windows SID identified by WBF."""
    current = _current_windows_sid()
    result = _helper("identify", timeout=timeout)
    if not result.get("ok") or not result.get("sid"):
        raise FingerprintError(result.get("error", "fingerprint verification failed"))
    if result["sid"] != current:
        raise FingerprintError("the scanned fingerprint belongs to a different Windows account")
    return current


def verify_bound_user(expected_sid: str, timeout: int = 45) -> bool:
    """Verify a live fingerprint and require it to identify the bound Windows account."""
    if not expected_sid:
        raise FingerprintError("no Windows fingerprint account is bound to this NetSentinel user")
    return identify_current_user(timeout=timeout) == expected_sid


def _main() -> int:
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--helper", choices=("probe", "identify"), required=True)
    args = parser.parse_args()
    try:
        result = _winbio_call(args.helper)
        print(json.dumps(result))
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)[:240]}))
        return 1


if __name__ == "__main__":
    raise SystemExit(_main())
