"""USB drive detection and key-file I/O.

Windows: removable volumes are enumerated with kernel32 (ctypes, no extra dependency) and polled in a background
thread while NetSentinel runs. On other systems (development/tests) /media, /run/media, /Volumes or the
NS_USB_FAKE_ROOTS variable (';'-separated folders) stand in for drives.
Safety: we never format, never delete the user's files, never execute anything from the stick. We only create ONE file
of our own (exclusive create, never overwrite) inside a '.netsentinel' folder.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Optional

from netsentinel.mfa.crypto import MAX_KEYFILE_BYTES, KeyFileError, parse_keyfile

log = logging.getLogger("usb")
KEY_DIRNAME, KEY_SUFFIX = ".netsentinel", ".nskey"
MIN_FREE_BYTES = 64 * 1024


class UsbError(Exception):
    pass


@dataclass(frozen=True)
class Drive:
    path: str            # e.g. "E:\\"
    label: str
    volume_serial: str   # hex volume serial; a secondary binding only
    fs: str
    total_bytes: int
    free_bytes: int

    def public(self) -> dict:
        return asdict(self)


def _win_drives() -> list[Drive]:
    import ctypes
    from ctypes import wintypes
    k = ctypes.windll.kernel32
    k.SetErrorMode(1)                                   # no "insert a disk" pop-ups for empty readers
    out: list[Drive] = []
    mask = k.GetLogicalDrives()
    for i in range(26):
        if not mask & (1 << i):
            continue
        root = f"{chr(65 + i)}:\\"
        if k.GetDriveTypeW(ctypes.c_wchar_p(root)) != 2:          # DRIVE_REMOVABLE only
            continue
        label, fs = ctypes.create_unicode_buffer(261), ctypes.create_unicode_buffer(261)
        serial, maxlen, flags = wintypes.DWORD(), wintypes.DWORD(), wintypes.DWORD()
        if not k.GetVolumeInformationW(ctypes.c_wchar_p(root), label, 261, ctypes.byref(serial), ctypes.byref(maxlen),
                                       ctypes.byref(flags), fs, 261):
            continue                                              # no media / unreadable
        free, total, tfree = ctypes.c_ulonglong(), ctypes.c_ulonglong(), ctypes.c_ulonglong()
        k.GetDiskFreeSpaceExW(ctypes.c_wchar_p(root), ctypes.byref(free), ctypes.byref(total), ctypes.byref(tfree))
        out.append(Drive(root, label.value, f"{serial.value:08X}", fs.value, int(total.value), int(free.value)))
    return out


def _posix_drives() -> list[Drive]:
    roots = [r for r in os.getenv("NS_USB_FAKE_ROOTS", "").split(";") if r.strip()]
    if not roots:
        for base in ("/media", "/run/media", "/Volumes"):
            if os.path.isdir(base):
                for p in Path(base).glob("*"):
                    roots += [str(q) for q in ([p] + list(p.glob("*"))) if q.is_dir() and os.path.ismount(str(q))]
    out = []
    for r in roots:
        if not os.path.isdir(r):
            continue
        try:
            st = os.statvfs(r)
        except OSError:
            continue
        out.append(Drive(os.path.abspath(r), os.path.basename(r.rstrip("/")) or r,
                         hashlib.sha1(os.path.abspath(r).encode()).hexdigest()[:8].upper(), "fs",
                         st.f_blocks * st.f_frsize, st.f_bavail * st.f_frsize))
    return out


def list_drives() -> list[Drive]:
    try:
        return _win_drives() if os.name == "nt" else _posix_drives()
    except Exception:
        log.exception("drive enumeration failed")
        return []


class UsbMonitor:
    """Polls for removable drives; calls on_change(inserted, removed) from its thread. Event-free polling is simple
    and robust on Windows; 1 s latency is plenty for a login flow. Runs only while NetSentinel runs."""

    def __init__(self, on_change: Optional[Callable[[list[Drive], list[Drive]], None]] = None, interval: float = 1.0,
                 provider: Callable[[], list[Drive]] = list_drives):
        self.on_change, self.interval, self.provider = on_change, interval, provider
        self._lock = threading.Lock()
        self._drives: dict[str, Drive] = {}
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.last_error: Optional[str] = None

    def poll_once(self) -> tuple[list[Drive], list[Drive]]:
        cur = {d.path: d for d in self.provider()}
        with self._lock:
            old = self._drives
            removed = [d for p, d in old.items() if p not in cur or cur[p].volume_serial != d.volume_serial]
            inserted = [d for p, d in cur.items() if p not in old or old[p].volume_serial != d.volume_serial]
            self._drives = cur
        if (inserted or removed) and self.on_change:
            try:
                self.on_change(inserted, removed)
            except Exception:
                log.exception("USB change handler failed")
        return inserted, removed

    def snapshot(self) -> list[Drive]:
        with self._lock:
            return list(self._drives.values())

    def get(self, path: str) -> Optional[Drive]:
        norm = os.path.normcase(os.path.abspath(path)) if os.name != "nt" else path.upper()
        with self._lock:
            for p, d in self._drives.items():
                if (os.path.normcase(os.path.abspath(p)) if os.name != "nt" else p.upper()) == norm:
                    return d
        return None

    def is_present(self, drive: Drive) -> bool:
        return any(d.path == drive.path and d.volume_serial == drive.volume_serial for d in self.snapshot())

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="usb-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def is_running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll_once()
                self.last_error = None
            except Exception as ex:
                self.last_error = f"{type(ex).__name__}: {ex}"
                log.exception("USB poll failed")
            self._stop.wait(self.interval)


# ------------------------------------------------------------------ key files on the stick
def key_dir(drive: Drive) -> Path:
    return Path(drive.path) / KEY_DIRNAME


def find_keyfiles(drive: Drive) -> list[dict]:
    """Return [{'path', 'doc'}] for valid NetSentinel key files. Untrusted input: size-capped and strictly parsed."""
    out: list[dict] = []
    d = key_dir(drive)
    try:
        files = sorted(d.glob("*" + KEY_SUFFIX))[:20]
    except OSError:
        return out
    for f in files:
        try:
            if f.stat().st_size > MAX_KEYFILE_BYTES or not f.is_file():
                continue
            out.append({"path": str(f), "doc": parse_keyfile(f.read_text(encoding="utf-8"))})
        except (OSError, UnicodeDecodeError, KeyFileError):
            continue
    return out


def _hide_windows(path: Path) -> None:
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x2)     # FILE_ATTRIBUTE_HIDDEN
        except Exception:
            pass


def write_keyfile(drive: Drive, doc: dict) -> str:
    """Create <drive>/.netsentinel/<device_id>.nskey. Never overwrites ('x' mode); raises UsbError if the stick is
    read-only/unsupported or full. Existing user files are untouched."""
    if drive.free_bytes < MIN_FREE_BYTES:
        raise UsbError("not enough free space on the USB drive")
    d = key_dir(drive)
    path = d / (doc["device_id"] + KEY_SUFFIX)
    try:
        d.mkdir(exist_ok=True)
        _hide_windows(d)
        with open(path, "x", encoding="utf-8") as f:
            json.dump(doc, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
    except FileExistsError:
        raise UsbError("a key file with this id already exists")
    except OSError as ex:
        raise UsbError(f"cannot write to this USB drive (read-only, write-protected or unsupported): {ex.strerror or ex}")
    return str(path)


def remove_own_keyfile(path: str, drive: Drive) -> None:
    """Rollback helper: removes only a NetSentinel key file we created inside <drive>/.netsentinel."""
    p = Path(path)
    if p.suffix == KEY_SUFFIX and p.parent == key_dir(drive) and p.exists():
        try:
            p.unlink()
        except OSError:
            log.warning("could not remove key file %s", path)


def read_keyfile(path: str) -> dict:
    p = Path(path)
    if p.stat().st_size > MAX_KEYFILE_BYTES:
        raise KeyFileError("key file too large")
    return parse_keyfile(p.read_text(encoding="utf-8"))
