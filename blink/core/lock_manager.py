"""
Blink Lock & Vault Manager.
Provides biometric application locking, file & folder encryption,
and native desktop file manager context menu integration for Linux & Windows.
"""

from __future__ import annotations

import ctypes
import gc
import io
import json
import math
import os
import re
import select
import shlex
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Set

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from blink.core.config import CONFIG_DIR, BlinkSettings, log_security_event
from blink.core.crypto import SecureCredentialManager
from blink.system.platform_info import IS_WINDOWS

MAGIC_HEADER = b"BLINKLOCK\x02"
MAGIC_HEADER_V3 = b"BLINKLOCK\x03"
MAGIC_PREFIX = b"BLINKLOCK"
ASSOCIATED_DATA = b"BLINKLOCK_V2"
ASSOCIATED_DATA_V3_META = b"BLINKLOCK_V3:META"
ASSOCIATED_DATA_V3_EOF = b"BLINKLOCK_V3:EOF:"
CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB streaming chunks -> constant ~8 MB RAM for multi-GB items
LOCKED_EXT = ".blink"
LEGACY_LOCKED_EXT = ".blinklock"
LOCK_STORE_FILE = CONFIG_DIR / "locked_items.json"
FOLDER_PAYLOAD_FILE = ".blink_payload.enc"
FOLDER_LAUNCHER_NAME = "🔒 Unlock with Face ID.desktop"
_WATCHER_X_ERR_HANDLER = None


def _trim_heap() -> None:
    """Returns freed arena pages back to Linux after large crypto/tar buffers."""
    if IS_WINDOWS:
        return
    try:
        ctypes.CDLL("libc.so.6").malloc_trim(0)
    except Exception:
        pass


def _resolve_blink_bin() -> str:
    repo_bin = Path(__file__).resolve().parent.parent.parent / "bin" / "blink"
    if repo_bin.exists():
        local_bin = Path.home() / ".local" / "bin" / "blink"
        if local_bin.exists():
            return str(local_bin)
        return str(repo_bin)
    found = shutil.which("blink")
    if found and os.path.exists(found):
        return found
    return str(Path.home() / ".local" / "bin" / "blink")


def _estimate_target_bytes(p: Path) -> int:
    """Fast recursive size calculation with symlink safety."""
    if not p.is_dir():
        return int(p.stat().st_size)
    total = 0
    stack = [p]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    if entry.name in (FOLDER_PAYLOAD_FILE, FOLDER_LAUNCHER_NAME):
                        continue
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def _chunk_nonce(base_nonce: bytes, chunk_idx: int) -> bytes:
    tail = int.from_bytes(base_nonce[4:], "big") ^ (chunk_idx + 1)
    return base_nonce[:4] + tail.to_bytes(8, "big")


class _ChunkedAEADWriter:
    """Streaming AES-256-GCM writer encrypting 4 MiB blocks directly to disk (O(1) RAM)."""

    def __init__(self, f, key: bytes, meta: Dict[str, Any]):
        self._f = f
        self._aesgcm = AESGCM(key)
        self._base_nonce = os.urandom(12)
        self._buf = bytearray()
        self._idx = 0
        self._total_plain = 0

        meta_bytes = json.dumps(meta).encode("utf-8")
        meta_ct = self._aesgcm.encrypt(self._base_nonce, meta_bytes, ASSOCIATED_DATA_V3_META)
        self._f.write(MAGIC_HEADER_V3)
        self._f.write(self._base_nonce)
        self._f.write(struct.pack(">I", len(meta_ct)))
        self._f.write(meta_ct)

    def tell(self) -> int:
        return self._total_plain + len(self._buf)

    def writable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return False

    def flush(self) -> None:
        pass

    def write(self, data: bytes | bytearray | memoryview) -> int:
        mv = memoryview(data)
        n = len(mv)
        if n == 0:
            return 0
        self._buf.extend(mv)
        while len(self._buf) >= CHUNK_SIZE:
            block = bytes(self._buf[:CHUNK_SIZE])
            del self._buf[:CHUNK_SIZE]
            self._flush_block(block)
        return n

    def _flush_block(self, plain: bytes) -> None:
        nonce = _chunk_nonce(self._base_nonce, self._idx)
        aad = b"BLINKLOCK_V3:" + self._idx.to_bytes(8, "big")
        ct = self._aesgcm.encrypt(nonce, plain, aad)
        self._f.write(struct.pack(">I", len(ct)))
        self._f.write(ct)
        self._idx += 1
        self._total_plain += len(plain)

    def close_stream(self) -> None:
        if self._buf:
            self._flush_block(bytes(self._buf))
            self._buf.clear()
        eof_nonce = _chunk_nonce(self._base_nonce, self._idx)
        eof_aad = ASSOCIATED_DATA_V3_EOF + self._idx.to_bytes(8, "big")
        eof_plain = struct.pack(">QQ", self._idx, self._total_plain)
        eof_ct = self._aesgcm.encrypt(eof_nonce, eof_plain, eof_aad)
        self._f.write(struct.pack(">II", 0, len(eof_ct)))
        self._f.write(eof_ct)
        self._f.flush()
        os.fsync(self._f.fileno())


class _ChunkedAEADReader:
    """Streaming AES-256-GCM reader decrypting & authenticating one 4 MiB chunk at a time."""

    def __init__(self, f, aesgcm: AESGCM, base_nonce: bytes):
        self._f = f
        self._aesgcm = aesgcm
        self._base_nonce = base_nonce
        self._cur = b""
        self._pos = 0
        self._idx = 0
        self._total_plain = 0
        self._eof_verified = False

    @classmethod
    def open_v3(cls, f, key: bytes) -> Tuple[Dict[str, Any], "_ChunkedAEADReader"]:
        base_nonce = f.read(12)
        if len(base_nonce) != 12:
            raise PermissionError("Corrupted container header nonce.")
        len_raw = f.read(4)
        if len(len_raw) != 4:
            raise PermissionError("Corrupted container metadata header.")
        meta_len = struct.unpack(">I", len_raw)[0]
        if meta_len <= 0 or meta_len > 16 * 1024 * 1024:
            raise PermissionError("Invalid container metadata length.")
        meta_ct = f.read(meta_len)
        aesgcm = AESGCM(key)
        try:
            meta_bytes = aesgcm.decrypt(base_nonce, meta_ct, ASSOCIATED_DATA_V3_META)
            meta = json.loads(meta_bytes.decode("utf-8"))
        except Exception as e:
            raise PermissionError(f"Failed to decrypt item. Key mismatch or corrupted data: {e}")
        return meta, cls(f, aesgcm, base_nonce)

    def _fill_next_chunk(self) -> bool:
        if self._eof_verified:
            return False
        hdr = self._f.read(4)
        if len(hdr) != 4:
            raise PermissionError("Truncated encrypted container stream.")
        ct_len = struct.unpack(">I", hdr)[0]
        if ct_len == 0:
            eof_len_raw = self._f.read(4)
            if len(eof_len_raw) != 4:
                raise PermissionError("Truncated encrypted container EOF marker.")
            eof_len = struct.unpack(">I", eof_len_raw)[0]
            eof_ct = self._f.read(eof_len)
            eof_nonce = _chunk_nonce(self._base_nonce, self._idx)
            eof_aad = ASSOCIATED_DATA_V3_EOF + self._idx.to_bytes(8, "big")
            try:
                eof_plain = self._aesgcm.decrypt(eof_nonce, eof_ct, eof_aad)
                exp_chunks, exp_bytes = struct.unpack(">QQ", eof_plain)
            except Exception as e:
                raise PermissionError(f"Container EOF authentication failed: {e}")
            if exp_chunks != self._idx or exp_bytes != self._total_plain:
                raise PermissionError("Container integrity check failed (chunk count/size mismatch).")
            self._eof_verified = True
            return False

        if ct_len > CHUNK_SIZE + 1024:
            raise PermissionError("Corrupted chunk size in encrypted container.")
        ct = self._f.read(ct_len)
        if len(ct) != ct_len:
            raise PermissionError("Truncated encrypted chunk data.")
        nonce = _chunk_nonce(self._base_nonce, self._idx)
        aad = b"BLINKLOCK_V3:" + self._idx.to_bytes(8, "big")
        try:
            plain = self._aesgcm.decrypt(nonce, ct, aad)
        except Exception as e:
            raise PermissionError(f"Failed to decrypt item. Key mismatch or corrupted data: {e}")
        self._idx += 1
        self._total_plain += len(plain)
        self._cur = plain
        self._pos = 0
        return True

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return False

    def read(self, size: int = -1) -> bytes:
        out = bytearray()
        want = -1 if size is None or size < 0 else int(size)
        while want != 0:
            if self._pos >= len(self._cur):
                if not self._fill_next_chunk():
                    break
            avail = len(self._cur) - self._pos
            take = avail if want < 0 else min(avail, want)
            out.extend(self._cur[self._pos:self._pos + take])
            self._pos += take
            if want > 0:
                want -= take
        return bytes(out)

    def assert_eof_verified(self) -> None:
        while not self._eof_verified:
            if self._pos < len(self._cur):
                self._pos = len(self._cur)
            if not self._fill_next_chunk():
                break

_MIME_ICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#22242c"/>
      <stop offset="100%" stop-color="#111217"/>
    </linearGradient>
    <linearGradient id="redtab" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#ff453a"/>
      <stop offset="100%" stop-color="#d70015"/>
    </linearGradient>
  </defs>
  <rect x="8" y="14" width="112" height="100" rx="22" fill="url(#bg)" stroke="#ff453a" stroke-opacity="0.45" stroke-width="3"/>
  <path d="M8 36c0-12.15 9.85-22 22-22h20c5 0 8.5 2.5 11.5 6.5l4.5 6h34c11.05 0 20 8.95 20 20v-4H8V36z" fill="url(#redtab)" opacity="0.9"/>
  <path d="M64 48c-9.94 0-18 8.06-18 18v7h-4.5c-3.59 0-6.5 2.91-6.5 6.5v22c0 3.59 2.91 6.5 6.5 6.5h45c3.59 0 6.5-2.91 6.5-6.5v-22c0-3.59-2.91-6.5-6.5-6.5H82v-7c0-9.94-8.06-18-18-18zm0 8c5.52 0 10 4.48 10 10v7H54v-7c0-5.52 4.48-10 10-10z" fill="#ffffff"/>
  <circle cx="64" cy="90" r="4.5" fill="#ff453a"/>
</svg>
"""


def _app_token_matches(part: str, needle: str) -> bool:
    """Matches app keys/executables on non-alphanumeric token boundaries so short keys like 'code'/'arc' don't false-positive."""
    if not part or not needle:
        return False
    if part == needle:
        return True
    return bool(re.search(rf"(?<![a-z0-9]){re.escape(needle)}(?![a-z0-9])", part))


def _run_gio_batch(cmds: List[List[str]]) -> None:
    if IS_WINDOWS or not cmds:
        return
    script = "; ".join(" ".join(shlex.quote(arg) for arg in c) for c in cmds)
    subprocess.Popen(
        ["sh", "-c", script],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def set_folder_red_styling(folder_path: Path | str) -> None:
    folder_path = Path(folder_path)
    if IS_WINDOWS or not folder_path.is_dir():
        return
    path_str = str(folder_path)
    try:
        cmds = [
            ["gio", "set", "-t", "string", path_str, "metadata::custom-icon-name", "folder-red"],
            ["gio", "set", "-t", "string", path_str, "metadata::nautilus-icon-name", "folder-red"],
            ["gio", "set", "-t", "string", path_str, "metadata::folder-color", "red"],
            ["gio", "set", "-t", "stringv", path_str, "metadata::emblems", "emblem-locked"],
        ]
        red_icon_candidates = [
            Path.home() / ".local/share/icons/WhiteSur-dark/places/scalable/folder-red.svg",
            Path.home() / ".local/share/icons/WhiteSur/places/scalable/folder-red.svg",
            Path("/usr/share/icons/Papirus/scalable/places/folder-red.svg"),
            Path("/usr/share/icons/ePapirus-Dark/16x16/places/folder-red.svg"),
        ]
        for cand in red_icon_candidates:
            if cand.exists():
                cmds.append(["gio", "set", "-t", "string", path_str, "metadata::custom-icon", cand.as_uri()])
                break
        _run_gio_batch(cmds)
        try:
            os.utime(folder_path, None)
        except OSError:
            pass
    except Exception as e:
        print(f"[BlinkLock] Note: could not set folder red styling: {e}")


def remove_folder_red_styling(folder_path: Path | str) -> None:
    folder_path = Path(folder_path)
    if IS_WINDOWS or not folder_path.is_dir():
        return
    path_str = str(folder_path)
    try:
        attrs = [
            "metadata::custom-icon-name",
            "metadata::nautilus-icon-name",
            "metadata::folder-color",
            "metadata::custom-icon",
            "metadata::emblems",
        ]
        _run_gio_batch([["gio", "set", "-t", "unset", path_str, attr] for attr in attrs])
        try:
            os.utime(folder_path, None)
        except OSError:
            pass
    except Exception as e:
        print(f"[BlinkLock] Note: could not remove folder red styling: {e}")


class _XClientMessageEvent(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_int),
        ("serial", ctypes.c_ulong),
        ("send_event", ctypes.c_int),
        ("display", ctypes.c_void_p),
        ("window", ctypes.c_ulong),
        ("message_type", ctypes.c_ulong),
        ("format", ctypes.c_int),
        ("data", ctypes.c_long * 5)
    ]


class _XEvent(ctypes.Union):
    _fields_ = [
        ("type", ctypes.c_int),
        ("xclient", _XClientMessageEvent),
        ("pad", ctypes.c_long * 24)
    ]


def unminimize_x11_window(win_id: str | int) -> bool:
    """Restores, unminimizes, and raises an X11 window over the current active window."""
    if IS_WINDOWS or not win_id:
        return False
    win_hex = None
    try:
        win_num = int(win_id, 16) if isinstance(win_id, str) and win_id.startswith("0x") else int(win_id)
        win_hex = hex(win_num)

        x11 = ctypes.cdll.LoadLibrary("libX11.so.6")
        x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
        x11.XOpenDisplay.restype = ctypes.c_void_p
        x11.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
        x11.XDefaultRootWindow.restype = ctypes.c_ulong
        x11.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
        x11.XInternAtom.restype = ctypes.c_ulong
        x11.XSendEvent.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
        x11.XMapWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        x11.XMapRaised.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        x11.XRaiseWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        x11.XFlush.argtypes = [ctypes.c_void_p]
        x11.XCloseDisplay.argtypes = [ctypes.c_void_p]

        # Keep C error callback alive on module global so async BadMatch/BadWindow never SIGSEGVs
        global _WATCHER_X_ERR_HANDLER
        if _WATCHER_X_ERR_HANDLER is None:
            err_t = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
            _WATCHER_X_ERR_HANDLER = err_t(lambda d, e: 0)
        x11.XSetErrorHandler.argtypes = [ctypes.c_void_p]
        x11.XSetErrorHandler(_WATCHER_X_ERR_HANDLER)

        disp = x11.XOpenDisplay(None)
        if disp:
            try:
                root = x11.XDefaultRootWindow(disp)
                atom_active = x11.XInternAtom(disp, b"_NET_ACTIVE_WINDOW", False)
                atom_state = x11.XInternAtom(disp, b"_NET_WM_STATE", False)
                atom_hidden = x11.XInternAtom(disp, b"_NET_WM_STATE_HIDDEN", False)
                atom_demands = x11.XInternAtom(disp, b"_NET_WM_STATE_DEMANDS_ATTENTION", False)
                mask = 0x00100000 | 0x00020000  # SubstructureRedirectMask | SubstructureNotifyMask

                # 1. Remove _NET_WM_STATE_HIDDEN and _NET_WM_STATE_DEMANDS_ATTENTION
                ev_state = _XEvent()
                ev_state.type = 33
                ev_state.xclient.window = win_num
                ev_state.xclient.message_type = atom_state
                ev_state.xclient.format = 32
                ev_state.xclient.data[0] = 0  # _NET_WM_STATE_REMOVE
                ev_state.xclient.data[1] = atom_hidden
                ev_state.xclient.data[2] = atom_demands
                ev_state.xclient.data[3] = 2  # pager/user interaction
                ev_state.xclient.data[4] = 0
                x11.XSendEvent(disp, root, False, mask, ctypes.byref(ev_state))

                # 2. Direct map and raise to top of stacking order
                x11.XMapWindow(disp, win_num)
                x11.XMapRaised(disp, win_num)
                x11.XRaiseWindow(disp, win_num)

                # 3. Request window manager activate/focus window over current window
                ev_act = _XEvent()
                ev_act.type = 33
                ev_act.xclient.window = win_num
                ev_act.xclient.message_type = atom_active
                ev_act.xclient.format = 32
                ev_act.xclient.data[0] = 2  # pager source bypasses focus-stealing prevention
                ev_act.xclient.data[1] = 0
                ev_act.xclient.data[2] = 0
                ev_act.xclient.data[3] = 0
                ev_act.xclient.data[4] = 0
                x11.XSendEvent(disp, root, False, mask, ctypes.byref(ev_act))
                x11.XFlush(disp)
            finally:
                x11.XCloseDisplay(disp)
            return True
    except Exception as e:
        print(f"[BlinkLock] Error unminimizing X11 window {win_id}: {e}")

    # Fallback to wmctrl only if direct X11 restore did not succeed
    if win_hex and shutil.which("wmctrl"):
        try:
            subprocess.Popen(
                ["wmctrl", "-i", "-a", win_hex],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
        except Exception:
            pass
    return False


class BlinkLockManager:
    """Manages locked applications, encrypted files/folders, and session tokens."""

    _instance: Optional["BlinkLockManager"] = None
    _lock = threading.Lock()

    def __init__(self):
        self._unlocked_app_sessions: Dict[str, float] = {}  # {app_key: timestamp}
        self._store_cache: Optional[Dict[str, Any]] = None
        self._store_mtime_ns: int = -1
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        self._ensure_store()

    @classmethod
    def get_instance(cls) -> "BlinkLockManager":
        with cls._lock:
            if cls._instance is None:
                cls._instance = BlinkLockManager()
            return cls._instance

    def _ensure_store(self) -> None:
        if not LOCK_STORE_FILE.exists():
            initial_data = {
                "enabled": True,
                "grace_period_seconds": 60,
                "locked_apps": [],
                "locked_items": [],
            }
            self._save_raw(initial_data)

    def _load_raw(self) -> Dict[str, Any]:
        try:
            if LOCK_STORE_FILE.exists():
                mtime_ns = LOCK_STORE_FILE.stat().st_mtime_ns
                if self._store_cache is not None and mtime_ns == self._store_mtime_ns:
                    return self._store_cache
                with open(LOCK_STORE_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                self._store_cache = data
                self._store_mtime_ns = mtime_ns
                return data
        except Exception as e:
            print(f"[BlinkLock] Error loading {LOCK_STORE_FILE}: {e}")
        return {
            "enabled": True,
            "grace_period_seconds": 60,
            "locked_apps": [],
            "locked_items": [],
        }

    def _save_raw(self, data: Dict[str, Any]) -> None:
        try:
            with tempfile.NamedTemporaryFile("w", dir=CONFIG_DIR, delete=False, encoding="utf-8") as tf:
                json.dump(data, tf, indent=2)
                temp_path = tf.name
            try:
                os.chmod(temp_path, 0o600)
            except OSError:
                pass
            os.replace(temp_path, LOCK_STORE_FILE)
            self._store_cache = data
            self._store_mtime_ns = LOCK_STORE_FILE.stat().st_mtime_ns
        except Exception as e:
            print(f"[BlinkLock] Error saving {LOCK_STORE_FILE}: {e}")

    # --------------------------------------------------------------------------
    # Settings & State
    # --------------------------------------------------------------------------
    def is_enabled(self) -> bool:
        data = self._load_raw()
        return bool(data.get("enabled", True))

    def set_enabled(self, enabled: bool) -> None:
        data = self._load_raw()
        data["enabled"] = bool(enabled)
        self._save_raw(data)

    def get_grace_period(self) -> int:
        data = self._load_raw()
        base = int(data.get("grace_period_seconds", 60))
        cap = BlinkSettings.load().effective_security_policy().get("max_grace_seconds")
        if cap is not None:
            return min(base, int(cap))
        return base

    def set_grace_period(self, seconds: int) -> None:
        data = self._load_raw()
        data["grace_period_seconds"] = max(0, int(seconds))
        self._save_raw(data)

    def get_auto_relock_on_screen_lock(self) -> bool:
        if BlinkSettings.load().effective_security_policy().get("force_auto_relock"):
            return True
        data = self._load_raw()
        return bool(data.get("auto_relock_on_screen_lock", False))

    def set_auto_relock_on_screen_lock(self, enabled: bool) -> None:
        data = self._load_raw()
        data["auto_relock_on_screen_lock"] = bool(enabled)
        self._save_raw(data)

    def get_active_app_sessions(self) -> Dict[str, float]:
        """Returns map of currently unlocked app keys still within their grace window."""
        grace = self.get_grace_period()
        if grace <= 0:
            return {}
        now = time.time()
        return {k: ts for k, ts in self._unlocked_app_sessions.items() if (now - ts) < grace}

    def get_recent_unlocked(self) -> List[Dict[str, Any]]:
        """Returns recently unlocked files/folders that still exist unencrypted on disk."""
        data = self._load_raw()
        recents = data.get("recent_unlocked", [])
        valid = []
        for r in recents:
            p = Path(r.get("path", ""))
            if p.exists() and not self.is_path_locked(p):
                valid.append(r)
        return valid

    def dismiss_recent_unlocked(self, target_path: str | Path) -> None:
        resolved = str(Path(target_path).resolve())
        data = self._load_raw()
        data["recent_unlocked"] = [
            r for r in data.get("recent_unlocked", [])
            if str(Path(r.get("path", "")).resolve()) != resolved
        ]
        self._save_raw(data)

    def relock_recent_items(self) -> int:
        """Smartly re-encrypts all tracked recently unlocked folders & files in-place."""
        count = 0
        for r in self.get_recent_unlocked():
            p = Path(r.get("path", ""))
            if p.exists() and not self.is_path_locked(p):
                try:
                    self.lock_path(p)
                    count += 1
                except Exception as e:
                    print(f"[BlinkLock] Could not auto re-lock {p}: {e}")
        return count

    # --------------------------------------------------------------------------
    # Application Lock Management
    # --------------------------------------------------------------------------
    def get_locked_apps(self) -> List[Dict[str, Any]]:
        data = self._load_raw()
        return list(data.get("locked_apps", []))

    def is_app_locked(self, app_key: str) -> bool:
        if not self.is_enabled():
            return False
        clean_key = app_key.strip().lower()
        for app in self.get_locked_apps():
            ak = app.get("key", "").strip().lower()
            aexe = app.get("exe", "").strip().lower()
            if ak == clean_key or aexe == clean_key or clean_key in ak or (aexe and aexe in clean_key):
                return True
        return False

    def add_locked_app(self, name: str, key: str, exe: Optional[str] = None) -> bool:
        data = self._load_raw()
        locked = data.get("locked_apps", [])
        clean_key = key.strip().lower()
        if any(a.get("key", "").lower() == clean_key for a in locked):
            return False

        locked.append({
            "id": str(uuid.uuid4()),
            "name": name.strip(),
            "key": clean_key,
            "exe": (exe or key).strip().lower(),
            "locked_at": time.time(),
        })
        data["locked_apps"] = locked
        self._save_raw(data)
        return True

    def remove_locked_app(self, key: str) -> bool:
        data = self._load_raw()
        locked = data.get("locked_apps", [])
        clean_key = key.strip().lower()
        initial_len = len(locked)
        filtered = [a for a in locked if a.get("key", "").lower() != clean_key and a.get("id") != key]
        if len(filtered) != initial_len:
            data["locked_apps"] = filtered
            self._save_raw(data)
            self._unlocked_app_sessions.pop(clean_key, None)
            return True
        return False

    def is_app_session_unlocked(self, app_key: str) -> bool:
        clean_key = app_key.strip().lower()
        unlocked_at = self._unlocked_app_sessions.get(clean_key)
        if unlocked_at is None:
            return False
        grace = self.get_grace_period()
        if grace <= 0:
            return False  # Always require re-verification
        return (time.time() - unlocked_at) < grace

    def grant_app_session_unlock(self, app_key: str) -> None:
        clean_key = app_key.strip().lower()
        self._unlocked_app_sessions[clean_key] = time.time()

    def revoke_all_app_sessions(self) -> None:
        self._unlocked_app_sessions.clear()

    # --------------------------------------------------------------------------
    # File & Folder Encryption (Vault)
    # --------------------------------------------------------------------------
    def get_locked_items(self) -> List[Dict[str, Any]]:
        data = self._load_raw()
        return list(data.get("locked_items", []))

    def is_path_locked(self, target_path: str | Path) -> bool:
        """Checks if target path is an existing Blink Lock encrypted container."""
        p = Path(target_path).resolve()
        if not p.exists():
            return False
        if p.is_dir():
            payload = p / FOLDER_PAYLOAD_FILE
            if payload.is_dir():
                return True
            if payload.exists():
                try:
                    with open(payload, "rb") as f:
                        return f.read(len(MAGIC_HEADER)) in (MAGIC_HEADER, MAGIC_HEADER_V3)
                except Exception:
                    return False
            for it in self.get_locked_items():
                if Path(it.get("locked_path", "")).resolve() == p:
                    return True
            return False
        try:
            with open(p, "rb") as f:
                return f.read(len(MAGIC_HEADER)) in (MAGIC_HEADER, MAGIC_HEADER_V3)
        except Exception:
            return False

    def get_container_metadata(self, target_path: str | Path) -> Optional[Dict[str, Any]]:
        """Reads metadata from an encrypted container without full payload decryption."""
        p = Path(target_path).resolve()
        if not p.exists():
            return None
        container_file = (p / FOLDER_PAYLOAD_FILE) if p.is_dir() else p
        if not container_file.exists():
            return None
        try:
            key = SecureCredentialManager.get_key()
            with open(container_file, "rb") as f:
                header = f.read(len(MAGIC_HEADER))
                if header == MAGIC_HEADER_V3:
                    meta, _ = _ChunkedAEADReader.open_v3(f, key)
                    return meta
                if header != MAGIC_HEADER:
                    return None
                nonce = f.read(12)
                ciphertext = f.read()
            decrypted = AESGCM(key).decrypt(nonce, ciphertext, ASSOCIATED_DATA)
            header_len = int.from_bytes(decrypted[:4], byteorder="big")
            return json.loads(decrypted[4:4 + header_len].decode("utf-8"))
        except Exception:
            return None

    @staticmethod
    def _locked_output_path(p: Path) -> Path:
        if p.name.endswith((LOCKED_EXT, LEGACY_LOCKED_EXT)):
            return p
        return p.with_name(f"{p.name}{LOCKED_EXT}")

    @staticmethod
    def _restored_path_from_container(lp: Path, meta: Dict[str, Any]) -> Path:
        if lp.name.endswith(LOCKED_EXT):
            return lp.with_name(lp.name[:-len(LOCKED_EXT)])
        if lp.name.endswith(LEGACY_LOCKED_EXT):
            return lp.with_name(lp.name[:-len(LEGACY_LOCKED_EXT)])
        fallback_name = meta.get("name")
        if fallback_name:
            cand = lp.with_name(fallback_name)
            if cand != lp:
                return cand
        return lp

    def ensure_linux_mime_handler(self, force: bool = False) -> None:
        """Registers .blink / .blinklock MIME type, icon, and double-click open handler once per user."""
        if IS_WINDOWS:
            return
        mime_pkg = Path.home() / ".local" / "share" / "mime" / "packages" / "blink-lock.xml"
        desktop_file = Path.home() / ".local" / "share" / "applications" / "blink-unlock.desktop"
        icon_file = Path.home() / ".local" / "share" / "icons" / "hicolor" / "scalable" / "mimetypes" / "application-x-blink-lock.svg"
        if (
            not force
            and mime_pkg.exists()
            and desktop_file.exists()
            and icon_file.exists()
            and "*.blink" in mime_pkg.read_text(encoding="utf-8", errors="ignore")
        ):
            return

        bin_path = _resolve_blink_bin()

        try:
            icon_file.parent.mkdir(parents=True, exist_ok=True)
            icon_file.write_text(_MIME_ICON_SVG, encoding="utf-8")

            mime_pkg.parent.mkdir(parents=True, exist_ok=True)
            mime_xml = """<?xml version="1.0" encoding="UTF-8"?>
<mime-info xmlns="http://www.freedesktop.org/standards/shared-mime-info">
    <mime-type type="application/x-blink-lock">
        <comment>Blink Protected Vault Container</comment>
        <magic priority="100">
            <match type="string" offset="0" value="BLINKLOCK"/>
        </magic>
        <glob pattern="*.blink" weight="80"/>
        <glob pattern="*.blinklock" weight="80"/>
        <icon name="application-x-blink-lock"/>
    </mime-type>
</mime-info>
"""
            mime_pkg.write_text(mime_xml, encoding="utf-8")

            desktop_file.parent.mkdir(parents=True, exist_ok=True)
            desktop_entry = f"""[Desktop Entry]
Version=1.0
Type=Application
Name=Blink Unlock
GenericName=Face ID Unlocker
Comment=Authenticate with Face ID to unlock encrypted files and folders
Exec={bin_path} shield --path %f
Icon=application-x-blink-lock
Terminal=false
MimeType=application/x-blink-lock;
Categories=Utility;Security;
NoDisplay=true
"""
            desktop_file.write_text(desktop_entry, encoding="utf-8")

            subprocess.run(["update-mime-database", str(Path.home() / ".local" / "share" / "mime")], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["update-desktop-database", str(desktop_file.parent)], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["xdg-mime", "default", "blink-unlock.desktop", "application/x-blink-lock"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["gtk-update-icon-cache", "-f", "-t", str(Path.home() / ".local" / "share" / "icons" / "hicolor")], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as e:
            print(f"[BlinkLock] Notice: could not configure Linux MIME handler: {e}")

    def lock_path(
        self,
        target_path: str | Path,
        *,
        precomputed_size: Optional[int] = None,
        skip_locked_check: bool = False,
    ) -> Dict[str, Any]:
        """Streams files/folders into AES-256-GCM v3 chunked containers (O(1) RAM, no 512 MB cap).
        Folders stay in-place with red emblem/icon; files seal into <filename>.blink.
        """
        p = Path(target_path).resolve()
        if not p.exists():
            raise FileNotFoundError(f"Path does not exist: {p}")

        if not skip_locked_check and self.is_path_locked(p):
            raise ValueError(f"Target '{p.name}' is already protected by Blink.")

        is_folder = p.is_dir()
        if is_folder:
            dest_path = p
            free_anchor = p
        else:
            dest_path = self._locked_output_path(p)
            free_anchor = p.parent
            if dest_path.exists():
                raise FileExistsError(f"Locked container already exists: {dest_path.name}")

        total_size = precomputed_size if precomputed_size is not None else _estimate_target_bytes(p)
        free_bytes = shutil.disk_usage(free_anchor).free
        if free_bytes < total_size + (64 * 1024 * 1024):
            need_mb = max(1, total_size // (1024 * 1024))
            free_mb = max(0, free_bytes // (1024 * 1024))
            raise ValueError(
                f"Not enough free disk space to lock '{p.name}' ({need_mb} MB needed, {free_mb} MB free)."
            )

        if not IS_WINDOWS:
            self.ensure_linux_mime_handler()

        key = SecureCredentialManager.get_key()
        meta: Dict[str, Any] = {
            "version": 3,
            "type": "folder" if is_folder else "file",
            "name": p.name,
            "original_path": str(p),
            "created_at": time.time(),
            "size_bytes": total_size,
        }

        temp_target = (
            (p / f".tmp_{FOLDER_PAYLOAD_FILE}_{os.getpid()}")
            if is_folder
            else dest_path.with_name(f".{dest_path.name}.blink_tmp_{os.getpid()}")
        )
        final_target = (p / FOLDER_PAYLOAD_FILE) if is_folder else dest_path

        policy = BlinkSettings.load().effective_security_policy()
        try:
            with open(temp_target, "wb") as out_f:
                writer = _ChunkedAEADWriter(out_f, key, meta)
                if is_folder:
                    # Stream uncompressed tar (w) directly into 4 MiB AEAD chunks -> fast, ~8 MB RAM total
                    with tarfile.open(fileobj=writer, mode="w") as tar:
                        for entry in p.iterdir():
                            if entry.name in (FOLDER_PAYLOAD_FILE, FOLDER_LAUNCHER_NAME) or entry.name.startswith(".tmp_.blink"):
                                continue
                            tar.add(str(entry), arcname=entry.name)
                else:
                    with open(p, "rb") as src_f:
                        while True:
                            chunk = src_f.read(CHUNK_SIZE)
                            if not chunk:
                                break
                            writer.write(chunk)
                writer.close_stream()
            try:
                os.chmod(temp_target, 0o600)
            except OSError:
                pass
            os.replace(temp_target, final_target)
        except Exception:
            if temp_target.exists():
                try:
                    temp_target.unlink()
                except OSError:
                    pass
            raise
        finally:
            if policy.get("clear_key_after_op"):
                SecureCredentialManager.lock_session()

        if is_folder:
            for entry in list(p.iterdir()):
                if entry.name != FOLDER_PAYLOAD_FILE:
                    if entry.is_dir() and not entry.is_symlink():
                        shutil.rmtree(entry)
                    else:
                        entry.unlink()
            set_folder_red_styling(p)
        else:
            p.unlink()
            if not IS_WINDOWS:
                try:
                    subprocess.run(["gio", "set", "-t", "stringv", str(dest_path), "metadata::emblems", "emblem-locked"], check=False, timeout=1.0, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    subprocess.run(["gio", "set", "-t", "string", str(dest_path), "metadata::custom-icon-name", "application-x-blink-lock"], check=False, timeout=1.0, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                except Exception:
                    pass

        if total_size > 16 * 1024 * 1024:
            gc.collect()
            _trim_heap()

        # Update registry
        item_record = {
            "id": str(uuid.uuid4()),
            "type": "folder" if is_folder else "file",
            "name": p.name,
            "original_path": str(p),
            "locked_path": str(dest_path),
            "size_bytes": total_size,
            "locked_at": time.time(),
        }
        data = self._load_raw()
        locked = data.get("locked_items", [])
        locked.append(item_record)
        data["locked_items"] = locked
        data["recent_unlocked"] = [
            r for r in data.get("recent_unlocked", [])
            if str(Path(r.get("path", "")).resolve()) not in (str(p), str(dest_path))
        ]
        self._save_raw(data)

        log_security_event("VAULT_LOCKED", f"{meta['type']} '{p.name}' ({total_size} bytes)")
        print(f"[BlinkLock] Successfully locked {p.name} -> {dest_path.name}")
        return item_record

    @staticmethod
    def _validate_tar_member(member: tarfile.TarInfo, target_dir: Path, target_resolved: Path) -> None:
        member_path = (target_dir / member.name).resolve()
        if member_path != target_resolved and not str(member_path).startswith(str(target_resolved) + os.sep):
            raise PermissionError(f"Malicious archive member path detected: {member.name}")
        if member_path != target_resolved and FOLDER_PAYLOAD_FILE in member_path.relative_to(target_resolved).parts:
            raise PermissionError(f"Forbidden payload member in archive: {member.name}")
        if member.issym() or member.islnk():
            link_base = member_path.parent if member.issym() else target_resolved
            link_target = (link_base / member.linkname).resolve()
            if link_target != target_resolved and not str(link_target).startswith(str(target_resolved) + os.sep):
                raise PermissionError(f"Malicious link target detected: {member.name} -> {member.linkname}")

    @staticmethod
    def _safe_extract_tar(payload: bytes, target_dir: Path) -> None:
        tar_buf = io.BytesIO(payload)
        target_resolved = target_dir.resolve()
        with tarfile.open(fileobj=tar_buf, mode="r:gz") as tar:
            for member in tar.getmembers():
                BlinkLockManager._validate_tar_member(member, target_dir, target_resolved)
            if sys.version_info >= (3, 12):
                try:
                    tar.extractall(path=target_dir, filter="data")
                except TypeError:
                    tar.extractall(path=target_dir)
            else:
                tar.extractall(path=target_dir)

    @staticmethod
    def _safe_extract_tar_stream(reader: _ChunkedAEADReader, target_dir: Path) -> None:
        target_resolved = target_dir.resolve()
        with tarfile.open(fileobj=reader, mode="r|") as tar:
            for member in tar:
                BlinkLockManager._validate_tar_member(member, target_dir, target_resolved)
                try:
                    tar.extract(member, path=target_dir, set_attrs=True, filter="data")
                except TypeError:
                    tar.extract(member, path=target_dir, set_attrs=True)
        reader.assert_eof_verified()

    def unlock_path(self, locked_path: str | Path, restore_dir: Optional[str | Path] = None) -> str:
        """Decrypts v2/v3 Blink Lock containers cleanly with O(1) RAM for v3 streams."""
        lp = Path(locked_path).resolve()
        if lp.name == FOLDER_PAYLOAD_FILE and lp.parent.is_dir():
            lp = lp.parent
        if not lp.exists():
            raise FileNotFoundError(f"Locked item not found: {lp}")

        is_legacy_folder_dir = lp.is_dir()
        if is_legacy_folder_dir:
            payload_path = lp / FOLDER_PAYLOAD_FILE
            if payload_path.is_symlink() or (payload_path.exists() and payload_path.resolve().parent != lp):
                raise PermissionError(f"Refusing to unlock symlinked or escaping payload: {FOLDER_PAYLOAD_FILE}")
            if payload_path.is_dir():
                for item in list(payload_path.iterdir()):
                    dst = lp / item.name
                    if not dst.exists():
                        shutil.move(str(item), str(dst))
                try:
                    payload_path.rmdir()
                except OSError:
                    pass
                if (lp / FOLDER_LAUNCHER_NAME).exists():
                    (lp / FOLDER_LAUNCHER_NAME).unlink()
                remove_folder_red_styling(lp)
                data = self._load_raw()
                data["locked_items"] = [
                    it for it in data.get("locked_items", [])
                    if Path(it.get("locked_path", "")).resolve() != lp
                ]
                self._save_raw(data)
                return str(lp)
            if not payload_path.exists():
                raise ValueError(f"Not a valid Blink locked folder: {lp.name}")
            container_file = payload_path
        else:
            container_file = lp

        key = SecureCredentialManager.get_key()
        policy = BlinkSettings.load().effective_security_policy()
        try:
            with open(container_file, "rb") as f:
                header = f.read(len(MAGIC_HEADER))
                if header == MAGIC_HEADER_V3:
                    meta, reader = _ChunkedAEADReader.open_v3(f, key)
                    item_type = meta.get("type", "folder" if is_legacy_folder_dir else "file")
                    original_name = meta.get("name") or self._restored_path_from_container(lp, {}).name

                    if is_legacy_folder_dir:
                        staging_dir = lp / f".blink_restore_{os.getpid()}_{uuid.uuid4().hex[:6]}"
                        staging_dir.mkdir(parents=True, exist_ok=True)
                        try:
                            self._safe_extract_tar_stream(reader, staging_dir)
                            for item in list(staging_dir.iterdir()):
                                shutil.move(str(item), str(lp / item.name))
                            staging_dir.rmdir()
                        except Exception:
                            shutil.rmtree(staging_dir, ignore_errors=True)
                            raise
                        f.close()
                        if (lp / FOLDER_PAYLOAD_FILE).exists():
                            (lp / FOLDER_PAYLOAD_FILE).unlink()
                        if (lp / FOLDER_LAUNCHER_NAME).exists():
                            (lp / FOLDER_LAUNCHER_NAME).unlink()
                        remove_folder_red_styling(lp)
                        dest_target = lp
                    elif item_type == "folder":
                        dest_target = self._restored_path_from_container(lp, meta)
                        if restore_dir is not None:
                            dest_target = Path(restore_dir).resolve() / dest_target.name
                        staging_dir = dest_target.parent / f".blink_restore_{os.getpid()}_{uuid.uuid4().hex[:6]}"
                        staging_dir.mkdir(parents=True, exist_ok=True)
                        try:
                            self._safe_extract_tar_stream(reader, staging_dir)
                            if dest_target == lp:
                                lp.unlink()
                            if dest_target.exists():
                                for item in list(staging_dir.iterdir()):
                                    shutil.move(str(item), str(dest_target / item.name))
                                staging_dir.rmdir()
                            else:
                                os.replace(staging_dir, dest_target)
                        except Exception:
                            shutil.rmtree(staging_dir, ignore_errors=True)
                            raise
                        if dest_target != lp and lp.exists():
                            lp.unlink()
                        remove_folder_red_styling(dest_target)
                    else:
                        dest_target = self._restored_path_from_container(lp, meta)
                        if restore_dir is not None:
                            dest_target = Path(restore_dir).resolve() / dest_target.name
                        temp_out = dest_target.with_name(f".{dest_target.name}.blink_restore_{os.getpid()}")
                        try:
                            with open(temp_out, "wb") as out_f:
                                while True:
                                    blk = reader.read(CHUNK_SIZE)
                                    if not blk:
                                        break
                                    out_f.write(blk)
                                out_f.flush()
                            reader.assert_eof_verified()
                            os.replace(temp_out, dest_target)
                        except Exception:
                            if temp_out.exists():
                                temp_out.unlink()
                            raise
                        if dest_target != lp and lp.exists():
                            lp.unlink()
                        if not IS_WINDOWS:
                            try:
                                _run_gio_batch([["gio", "set", "-t", "unset", str(dest_target), "metadata::emblems"]])
                            except Exception:
                                pass
                    total_size = int(meta.get("size_bytes", 0))
                else:
                    if header != MAGIC_HEADER:
                        raise ValueError(f"File is not a valid Blink Lock container: {container_file.name}")
                    nonce = f.read(12)
                    ciphertext = f.read()
                    try:
                        decrypted = AESGCM(key).decrypt(nonce, ciphertext, ASSOCIATED_DATA)
                    except Exception as e:
                        raise PermissionError(f"Failed to decrypt item. Key mismatch or corrupted data: {e}")

                    header_len = int.from_bytes(decrypted[:4], byteorder="big")
                    meta = json.loads(decrypted[4:4 + header_len].decode("utf-8"))
                    payload = decrypted[4 + header_len:]
                    total_size = len(payload)

                    item_type = meta.get("type", "folder" if is_legacy_folder_dir else "file")
                    original_name = meta.get("name") or self._restored_path_from_container(lp, {}).name

                    if is_legacy_folder_dir:
                        staging_dir = lp / f".blink_restore_{os.getpid()}_{uuid.uuid4().hex[:6]}"
                        staging_dir.mkdir(parents=True, exist_ok=True)
                        try:
                            self._safe_extract_tar(payload, staging_dir)
                            for item in list(staging_dir.iterdir()):
                                shutil.move(str(item), str(lp / item.name))
                            staging_dir.rmdir()
                        except Exception:
                            shutil.rmtree(staging_dir, ignore_errors=True)
                            raise
                        f.close()
                        if (lp / FOLDER_PAYLOAD_FILE).exists():
                            (lp / FOLDER_PAYLOAD_FILE).unlink()
                        if (lp / FOLDER_LAUNCHER_NAME).exists():
                            (lp / FOLDER_LAUNCHER_NAME).unlink()
                        remove_folder_red_styling(lp)
                        dest_target = lp
                    elif item_type == "folder":
                        dest_target = self._restored_path_from_container(lp, meta)
                        if restore_dir is not None:
                            dest_target = Path(restore_dir).resolve() / dest_target.name
                        staging_dir = dest_target.parent / f".blink_restore_{os.getpid()}_{uuid.uuid4().hex[:6]}"
                        staging_dir.mkdir(parents=True, exist_ok=True)
                        try:
                            self._safe_extract_tar(payload, staging_dir)
                            if dest_target == lp:
                                lp.unlink()
                            if dest_target.exists():
                                for item in list(staging_dir.iterdir()):
                                    shutil.move(str(item), str(dest_target / item.name))
                                staging_dir.rmdir()
                            else:
                                os.replace(staging_dir, dest_target)
                        except Exception:
                            shutil.rmtree(staging_dir, ignore_errors=True)
                            raise
                        if dest_target != lp and lp.exists():
                            lp.unlink()
                        remove_folder_red_styling(dest_target)
                    else:
                        dest_target = self._restored_path_from_container(lp, meta)
                        if restore_dir is not None:
                            dest_target = Path(restore_dir).resolve() / dest_target.name
                        temp_out = dest_target.with_name(f".{dest_target.name}.blink_restore_{os.getpid()}")
                        try:
                            with open(temp_out, "wb") as out_f:
                                out_f.write(payload)
                                out_f.flush()
                            os.replace(temp_out, dest_target)
                        except Exception:
                            if temp_out.exists():
                                temp_out.unlink()
                            raise
                        if dest_target != lp and lp.exists():
                            lp.unlink()
                        if not IS_WINDOWS:
                            try:
                                _run_gio_batch([["gio", "set", "-t", "unset", str(dest_target), "metadata::emblems"]])
                            except Exception:
                                pass
        finally:
            if policy.get("clear_key_after_op"):
                SecureCredentialManager.lock_session()

        if total_size > 16 * 1024 * 1024:
            gc.collect()
            _trim_heap()

        # Update registry & recent unlocked history for 1-click re-lock
        data = self._load_raw()
        data["locked_items"] = [
            it for it in data.get("locked_items", [])
            if Path(it.get("locked_path", "")).resolve() != lp
        ]
        recents = [
            r for r in data.get("recent_unlocked", [])
            if str(Path(r.get("path", "")).resolve()) != str(dest_target)
        ]
        recents.insert(0, {
            "name": original_name,
            "path": str(dest_target),
            "type": item_type,
            "unlocked_at": time.time(),
        })
        data["recent_unlocked"] = recents[:10]
        self._save_raw(data)

        print(f"[BlinkLock] Successfully unlocked {lp.name} -> {dest_target}")
        return str(dest_target)

    # --------------------------------------------------------------------------
    # File Manager Context Menu Integration (Linux & Windows)
    # --------------------------------------------------------------------------
    def install_context_menus(self) -> None:
        """Installs right-click context menu actions on Linux (Nemo, Nautilus, Caja) & Windows."""
        if IS_WINDOWS:
            self._install_context_menus_windows()
        else:
            self._install_context_menus_linux()

    def _install_context_menus_linux(self) -> None:
        bin_path = _resolve_blink_bin()

        # Remove duplicate Nemo Scripts so Blink actions never appear twice in right-click menu
        nemo_scripts_dir = Path.home() / ".local" / "share" / "nemo" / "scripts"
        for old_script in ("Lock with Blink", "Unlock with Blink"):
            old_p = nemo_scripts_dir / old_script
            if old_p.exists():
                try:
                    old_p.unlink()
                except OSError:
                    pass

        # 1. Nemo Actions: use system /usr/share/nemo/actions/ exclusively when .deb provides conditional check
        sys_nemo_dir = Path("/usr/share/nemo/actions")
        nemo_actions_dir = Path.home() / ".local" / "share" / "nemo" / "actions"
        has_sys_conditional = (
            (sys_nemo_dir / "blink-action-check").is_file()
            and (sys_nemo_dir / "blink_lock.nemo_action").is_file()
            and (sys_nemo_dir / "blink_unlock.nemo_action").is_file()
        )
        if has_sys_conditional:
            for stale in ("blink-action-check", "blink_lock.nemo_action", "blink_unlock.nemo_action", "blink_lock_app.nemo_action"):
                stale_p = nemo_actions_dir / stale
                if stale_p.exists():
                    try:
                        stale_p.unlink()
                    except OSError:
                        pass
        else:
            nemo_actions_dir.mkdir(parents=True, exist_ok=True)
            action_check_script = f"""#!/usr/bin/env bash
mode="$1"; shift
[ "$#" -gt 0 ] || exit 1
for target in "$@"; do
    locked=1
    if [ -d "$target" ]; then
        if [ -f "$target/{FOLDER_PAYLOAD_FILE}" ]; then
            head=$(LC_ALL=C dd if="$target/{FOLDER_PAYLOAD_FILE}" bs=9 count=1 2>/dev/null)
            [ "$head" = "BLINKLOCK" ] && locked=0
        elif [ -d "$target/{FOLDER_PAYLOAD_FILE}" ]; then
            locked=0
        fi
    elif [ -f "$target" ]; then
        case "$target" in
            *.blink|*.blinklock) locked=0 ;;
            *)
                head=$(LC_ALL=C dd if="$target" bs=9 count=1 2>/dev/null)
                [ "$head" = "BLINKLOCK" ] && locked=0
                ;;
        esac
    fi
    if [ "$mode" = "--locked" ]; then
        [ "$locked" -eq 0 ] || exit 1
    else
        [ "$locked" -eq 1 ] || exit 1
    fi
done
exit 0
"""
            check_path = nemo_actions_dir / "blink-action-check"
            check_path.write_text(action_check_script, encoding="utf-8")
            check_path.chmod(0o755)

            lock_action = f"""[Nemo Action]
Active=true
Name=Lock with Blink
Comment=Protect and encrypt this file or folder with Blink Face ID
Exec={bin_path} lock %F
Icon-Name=blink
Selection=notnone
Extensions=any;
Conditions=exec <blink-action-check --unlocked %F>;
Quote=double
"""
            unlock_action = f"""[Nemo Action]
Active=true
Name=Unlock with Blink
Comment=Authenticate with Face ID to decrypt this item
Exec={bin_path} shield --path %F
Icon-Name=application-x-blink-lock
Selection=notnone
Extensions=any;
Conditions=exec <blink-action-check --locked %F>;
Quote=double
"""
            lock_app_action = f"""[Nemo Action]
Active=true
Name=Lock App with Blink
Comment=Require Face ID every time this application is opened
Exec={bin_path} lock-desktop-app %F
Icon-Name=blink
Selection=notnone
Extensions=desktop;
Quote=double
"""
            (nemo_actions_dir / "blink_lock.nemo_action").write_text(lock_action, encoding="utf-8")
            (nemo_actions_dir / "blink_unlock.nemo_action").write_text(unlock_action, encoding="utf-8")
            (nemo_actions_dir / "blink_lock_app.nemo_action").write_text(lock_app_action, encoding="utf-8")

        # 2. File Manager Scripts (Nautilus & Caja)
        script_dirs = [
            Path.home() / ".local" / "share" / "nautilus" / "scripts",
            Path.home() / ".config" / "caja" / "scripts",
        ]

        lock_script = f"""#!/usr/bin/env bash
for file in "$@"; do
    "{bin_path}" lock "$file"
done
"""
        unlock_script = f"""#!/usr/bin/env bash
for file in "$@"; do
    "{bin_path}" shield --path "$file"
done
"""
        for sdir in script_dirs:
            try:
                sdir.mkdir(parents=True, exist_ok=True)
                ls = sdir / "Lock with Blink"
                ls.write_text(lock_script, encoding="utf-8")
                ls.chmod(0o755)

                us = sdir / "Unlock with Blink"
                us.write_text(unlock_script, encoding="utf-8")
                us.chmod(0o755)
            except Exception:
                pass

        # 3. Register .blink / .blinklock MIME type, icon, and default open handler
        self.ensure_linux_mime_handler(force=True)

        print("[BlinkLock] Installed Linux file manager context menu actions and MIME associations.")

    def _install_context_menus_windows(self) -> None:
        """Configures Windows Explorer context menu entries via HKCU registry."""
        try:
            import winreg
            python_exe = sys.executable
            main_script = str(CONFIG_DIR.parent / "blink" / "blink" / "main.py")
            if not os.path.exists(main_script):
                main_script = str(Path(__file__).resolve().parent.parent / "main.py")

            cmd_lock = f'"{python_exe}" "{main_script}" lock "%1"'
            cmd_unlock = f'"{python_exe}" "{main_script}" unlock "%1"'

            # File context menu
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Classes\*\shell\BlinkLock") as key:
                winreg.SetValueEx(key, "", 0, winreg.REG_SZ, "Lock with Blink")
                winreg.SetValueEx(key, "Icon", 0, winreg.REG_SZ, python_exe)
                with winreg.CreateKey(key, "command") as cmd_key:
                    winreg.SetValueEx(cmd_key, "", 0, winreg.REG_SZ, cmd_lock)

            # Folder context menu
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Classes\Directory\shell\BlinkLock") as key:
                winreg.SetValueEx(key, "", 0, winreg.REG_SZ, "Lock with Blink")
                winreg.SetValueEx(key, "Icon", 0, winreg.REG_SZ, python_exe)
                with winreg.CreateKey(key, "command") as cmd_key:
                    winreg.SetValueEx(cmd_key, "", 0, winreg.REG_SZ, cmd_lock)

            # .blink and legacy .blinklock file association
            for ext in (LOCKED_EXT, LEGACY_LOCKED_EXT):
                with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"Software\Classes\{ext}") as key:
                    winreg.SetValueEx(key, "", 0, winreg.REG_SZ, "BlinkLockFile")

            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Classes\BlinkLockFile\shell\open\command") as key:
                winreg.SetValueEx(key, "", 0, winreg.REG_SZ, cmd_unlock)

            print("[BlinkLock] Windows registry context menu shortcuts configured.")
        except Exception as e:
            print(f"[BlinkLock] Notice: Could not write Windows registry context menu: {e}")


# ------------------------------------------------------------------------------
# Asynchronous Background App Lock Interceptor Watcher
# ------------------------------------------------------------------------------
class AppLockWatcher(threading.Thread):
    """Monitors active foreground window and enforces biometric verification on locked apps and opened locked folders."""

    FILE_MANAGER_CLASSES = {
        "nemo", "nautilus", "org.gnome.nautilus", "caja",
        "thunar", "pcmanfm", "pcmanfm-qt", "dolphin",
    }

    def __init__(self, coordinator: Any, lock_manager: Optional[BlinkLockManager] = None):
        super().__init__(daemon=True, name="BlinkAppLockWatcher")
        self.coordinator = coordinator
        self.lock_manager = lock_manager or BlinkLockManager.get_instance()
        self._running = False
        self._last_active_window_id: Optional[str] = None
        self._last_window_is_fm: bool = False
        self._last_fm_title: str = ""
        self._folder_cooldown: Dict[str, float] = {}
        self._authenticating_lock = threading.Lock()
        self._intercepted_windows: Set[str] = set()
        self._snapshot_mtime_ns: int = -1
        self._snapshot: Tuple[bool, List[Dict[str, Any]], List[Dict[str, Any]]] = (True, [], [])
        self._watched_fm_win: int = 0
        self._wake_event = threading.Event()

    def start_watcher(self) -> None:
        if not self._running:
            self._running = True
            self._wake_event.clear()
            if not self.is_alive():
                self.start()

    def stop_watcher(self) -> None:
        self._running = False
        self._wake_event.set()

    def _get_watcher_snapshot(self) -> Tuple[bool, List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Single-stat cache so idle ticks never rebuild lists or re-read JSON."""
        try:
            mtime_ns = LOCK_STORE_FILE.stat().st_mtime_ns if LOCK_STORE_FILE.exists() else -1
        except OSError:
            mtime_ns = -1
        if mtime_ns == self._snapshot_mtime_ns:
            return self._snapshot
        data = self.lock_manager._load_raw()
        enabled = bool(data.get("enabled", True))
        apps = list(data.get("locked_apps", []))
        folders = [it for it in data.get("locked_items", []) if it.get("type") == "folder"] if not IS_WINDOWS else []
        self._snapshot = (enabled, apps, folders)
        self._snapshot_mtime_ns = mtime_ns
        return self._snapshot

    def _is_screen_locked_fast(self) -> bool:
        lm = getattr(self.coordinator, "lock_monitor", None) if self.coordinator else None
        if lm is not None:
            return bool(getattr(lm, "is_screen_locked", False))
        from blink.system.lock_monitor import LockMonitor
        return LockMonitor.is_screen_actually_locked()

    @staticmethod
    def _drain_x11_events(x11_state: Dict[str, Any]) -> None:
        lib = x11_state["lib"]
        disp = x11_state["disp"]
        ev_buf = (ctypes.c_char * 192)()
        while lib.XPending(disp) > 0:
            lib.XNextEvent(disp, ev_buf)

    def _watch_fm_window_title(self, x11_state: Optional[Dict[str, Any]], win_id_hex: str) -> None:
        if not x11_state or not x11_state.get("disp") or not x11_state.get("has_select_input"):
            return
        try:
            win_num = int(win_id_hex, 16)
        except Exception:
            return
        if win_num == self._watched_fm_win:
            return
        try:
            # PropertyChangeMask = 1 << 22
            x11_state["lib"].XSelectInput(x11_state["disp"], win_num, 1 << 22)
            x11_state["lib"].XFlush(x11_state["disp"])
            self._watched_fm_win = win_num
        except Exception:
            pass

    def run(self) -> None:
        print("[AppLockWatcher] Active window interception service started.")
        x11_state = self._init_x11_active_window_reader() if not IS_WINDOWS else None
        x11_fd = x11_state.get("fd", -1) if x11_state else -1
        try:
            while self._running:
                try:
                    enabled, locked_apps, locked_folders = self._get_watcher_snapshot()
                    if not enabled or (not locked_apps and not locked_folders):
                        self._wake_event.wait(timeout=2.0)
                        continue

                    if self._is_screen_locked_fast():
                        self._wake_event.wait(timeout=1.5)
                        continue  # Screen lock handles whole-system lock

                    if IS_WINDOWS:
                        self._wake_event.wait(timeout=0.35)
                        self._check_windows_active_window(locked_apps)
                    elif x11_state and x11_fd >= 0:
                        # Event-driven wait on X11 socket (~0.0% idle CPU, <1ms wakeup on focus/title change)
                        self._drain_x11_events(x11_state)
                        ready, _, _ = select.select([x11_fd], [], [], 2.0)
                        if not self._running:
                            break
                        if ready:
                            self._drain_x11_events(x11_state)
                        if self._is_screen_locked_fast():
                            continue
                        self._check_linux_active_window(locked_apps, locked_folders, x11_state)
                    else:
                        self._wake_event.wait(timeout=0.5)
                        self._check_linux_active_window(locked_apps, locked_folders, x11_state)
                except Exception:
                    self._wake_event.wait(timeout=1.0)
        finally:
            if x11_state and x11_state.get("disp"):
                try:
                    x11_state["lib"].XCloseDisplay(x11_state["disp"])
                except Exception:
                    pass

    @staticmethod
    def _init_x11_active_window_reader() -> Optional[Dict[str, Any]]:
        try:
            from blink.system.lock_monitor import is_wayland_session, resolve_x11_env
            if is_wayland_session():
                return None
            resolve_x11_env()
            lib = ctypes.cdll.LoadLibrary("libX11.so.6")
            lib.XOpenDisplay.argtypes = [ctypes.c_char_p]
            lib.XOpenDisplay.restype = ctypes.c_void_p
            lib.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
            lib.XDefaultRootWindow.restype = ctypes.c_ulong
            lib.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
            lib.XInternAtom.restype = ctypes.c_ulong
            lib.XGetWindowProperty.argtypes = [
                ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_long, ctypes.c_long,
                ctypes.c_int, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong),
                ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_ulong),
                ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_void_p),
            ]
            lib.XGetWindowProperty.restype = ctypes.c_int
            lib.XFree.argtypes = [ctypes.c_void_p]
            lib.XCloseDisplay.argtypes = [ctypes.c_void_p]
            lib.XSelectInput.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_long]
            lib.XConnectionNumber.argtypes = [ctypes.c_void_p]
            lib.XConnectionNumber.restype = ctypes.c_int
            lib.XPending.argtypes = [ctypes.c_void_p]
            lib.XPending.restype = ctypes.c_int
            lib.XNextEvent.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            lib.XIconifyWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int]
            lib.XFlush.argtypes = [ctypes.c_void_p]
            lib.XSetErrorHandler.argtypes = [ctypes.c_void_p]
            # Keep C error callback alive on module global so dead FM windows never abort daemon
            global _WATCHER_X_ERR_HANDLER
            err_t = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
            _WATCHER_X_ERR_HANDLER = err_t(lambda d, e: 0)
            lib.XSetErrorHandler(_WATCHER_X_ERR_HANDLER)
            disp = lib.XOpenDisplay(None)
            if not disp:
                return None
            root = lib.XDefaultRootWindow(disp)
            atom = lib.XInternAtom(disp, b"_NET_ACTIVE_WINDOW", True)
            if not atom:
                lib.XCloseDisplay(disp)
                return None
            # Subscribe to root PropertyChangeMask so _NET_ACTIVE_WINDOW wakes select() instantly
            lib.XSelectInput(disp, root, 1 << 22)
            lib.XFlush(disp)
            fd = int(lib.XConnectionNumber(disp))
            net_wm_name = lib.XInternAtom(disp, b"_NET_WM_NAME", False)
            wm_name = lib.XInternAtom(disp, b"WM_NAME", False)
            utf8_string = lib.XInternAtom(disp, b"UTF8_STRING", False)
            wm_class = lib.XInternAtom(disp, b"WM_CLASS", False)
            net_wm_pid = lib.XInternAtom(disp, b"_NET_WM_PID", False)
            return {
                "lib": lib,
                "disp": disp,
                "root": root,
                "atom": atom,
                "fd": fd,
                "has_select_input": True,
                "net_wm_name": net_wm_name,
                "wm_name": wm_name,
                "utf8_string": utf8_string,
                "wm_class": wm_class,
                "net_wm_pid": net_wm_pid,
            }
        except Exception:
            return None

    @staticmethod
    def _query_window_title(x11_state: Optional[Dict[str, Any]], win_id_hex: str) -> str:
        if x11_state and x11_state.get("disp"):
            try:
                lib = x11_state["lib"]
                win_num = int(win_id_hex, 16)
                for prop_atom, req_type in (
                    (x11_state.get("net_wm_name"), x11_state.get("utf8_string") or 0),
                    (x11_state.get("wm_name"), 0),
                ):
                    if not prop_atom:
                        continue
                    actual_type = ctypes.c_ulong()
                    actual_fmt = ctypes.c_int()
                    nitems = ctypes.c_ulong()
                    bytes_after = ctypes.c_ulong()
                    prop_ptr = ctypes.c_void_p()
                    rc = lib.XGetWindowProperty(
                        x11_state["disp"], win_num, prop_atom,
                        0, 256, 0, req_type,
                        ctypes.byref(actual_type), ctypes.byref(actual_fmt),
                        ctypes.byref(nitems), ctypes.byref(bytes_after), ctypes.byref(prop_ptr),
                    )
                    try:
                        if rc == 0 and prop_ptr.value and nitems.value > 0:
                            raw = ctypes.string_at(prop_ptr.value, nitems.value)
                            return raw.decode("utf-8", errors="ignore").strip()
                    finally:
                        if prop_ptr.value:
                            lib.XFree(prop_ptr)
            except Exception:
                pass
        if shutil.which("xprop"):
            try:
                out = subprocess.check_output(
                    ["xprop", "-id", win_id_hex, "_NET_WM_NAME"],
                    stderr=subprocess.DEVNULL,
                    timeout=0.15,
                ).decode("utf-8", errors="ignore")
                if "=" in out:
                    return out.split("=", 1)[1].strip().strip('"')
            except Exception:
                pass
        return ""

    @staticmethod
    def _match_locked_folder_title(title: str, locked_folders: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        t = title.strip()
        if not t:
            return None
        for it in locked_folders:
            lp = Path(it.get("locked_path", ""))
            fname = (it.get("name") or lp.name).strip()
            if not fname:
                continue
            if (
                t == fname
                or t.startswith(f"{fname} - ")
                or t.startswith(f"{fname} — ")
                or t == str(lp)
                or t.endswith(f"/{fname}")
            ):
                if (lp / FOLDER_PAYLOAD_FILE).exists():
                    return it
        return None

    @staticmethod
    def _query_active_window_hex(x11_state: Optional[Dict[str, Any]]) -> Optional[str]:
        if x11_state and x11_state.get("disp"):
            try:
                lib = x11_state["lib"]
                actual_type = ctypes.c_ulong()
                actual_fmt = ctypes.c_int()
                nitems = ctypes.c_ulong()
                bytes_after = ctypes.c_ulong()
                prop_ptr = ctypes.c_void_p()
                rc = lib.XGetWindowProperty(
                    x11_state["disp"], x11_state["root"], x11_state["atom"],
                    0, 1, 0, 33,  # XA_WINDOW = 33
                    ctypes.byref(actual_type), ctypes.byref(actual_fmt),
                    ctypes.byref(nitems), ctypes.byref(bytes_after), ctypes.byref(prop_ptr),
                )
                try:
                    if rc == 0 and prop_ptr.value and nitems.value >= 1:
                        wid = ctypes.cast(prop_ptr.value, ctypes.POINTER(ctypes.c_ulong))[0]
                        return hex(wid) if wid else None
                finally:
                    if prop_ptr.value:
                        lib.XFree(prop_ptr)
            except Exception:
                pass
        if shutil.which("xprop"):
            out = subprocess.check_output(["xprop", "-root", "_NET_ACTIVE_WINDOW"], stderr=subprocess.DEVNULL, timeout=0.15).decode("utf-8")
            if "window id #" in out:
                return out.split("window id #")[-1].strip().split()[0]
        return None

    @staticmethod
    def _query_window_class_and_pid(x11_state: Optional[Dict[str, Any]], win_id_hex: str) -> List[str]:
        """Queries WM_CLASS and _NET_WM_PID directly via libX11 with zero subprocess fork overhead."""
        parts: List[str] = []
        if x11_state and x11_state.get("disp") and x11_state.get("wm_class"):
            try:
                lib = x11_state["lib"]
                disp = x11_state["disp"]
                win_num = int(win_id_hex, 16)
                actual_type = ctypes.c_ulong()
                actual_fmt = ctypes.c_int()
                nitems = ctypes.c_ulong()
                bytes_after = ctypes.c_ulong()
                prop_ptr = ctypes.c_void_p()
                rc = lib.XGetWindowProperty(
                    disp, win_num, x11_state["wm_class"],
                    0, 256, 0, 31,  # XA_STRING = 31
                    ctypes.byref(actual_type), ctypes.byref(actual_fmt),
                    ctypes.byref(nitems), ctypes.byref(bytes_after), ctypes.byref(prop_ptr),
                )
                try:
                    if rc == 0 and prop_ptr.value and nitems.value > 0:
                        raw = ctypes.string_at(prop_ptr.value, nitems.value)
                        parts.extend(p.strip().lower() for p in raw.decode("utf-8", errors="ignore").split("\x00") if p.strip())
                finally:
                    if prop_ptr.value:
                        lib.XFree(prop_ptr)

                if x11_state.get("net_wm_pid"):
                    prop_ptr2 = ctypes.c_void_p()
                    rc2 = lib.XGetWindowProperty(
                        disp, win_num, x11_state["net_wm_pid"],
                        0, 1, 0, 6,  # XA_CARDINAL = 6
                        ctypes.byref(actual_type), ctypes.byref(actual_fmt),
                        ctypes.byref(nitems), ctypes.byref(bytes_after), ctypes.byref(prop_ptr2),
                    )
                    try:
                        if rc2 == 0 and prop_ptr2.value and nitems.value >= 1:
                            pid_val = ctypes.cast(prop_ptr2.value, ctypes.POINTER(ctypes.c_ulong))[0]
                            comm_path = Path(f"/proc/{pid_val}/comm")
                            if comm_path.exists():
                                cname = comm_path.read_text(encoding="utf-8", errors="ignore").strip().lower()
                                if cname:
                                    parts.append(cname)
                    finally:
                        if prop_ptr2.value:
                            lib.XFree(prop_ptr2)
                if parts:
                    return parts
            except Exception:
                pass

        # Fallback only if X11 C library state unavailable
        if shutil.which("xprop"):
            try:
                wm_out = subprocess.check_output(["xprop", "-id", win_id_hex, "WM_CLASS"], stderr=subprocess.DEVNULL, timeout=0.15).decode("utf-8")
                if "WM_CLASS" in wm_out:
                    parts.extend(p.strip().strip('"').lower() for p in wm_out.split("=")[-1].split(","))
            except Exception:
                pass
        return parts

    def _check_linux_active_window(
        self,
        locked_apps: List[Dict[str, Any]],
        locked_folders: Optional[List[Dict[str, Any]]] = None,
        x11_state: Optional[Dict[str, Any]] = None,
    ) -> None:
        try:
            win_id_hex = self._query_active_window_hex(x11_state)
            if not win_id_hex or win_id_hex == "0x0":
                return

            if win_id_hex in self._intercepted_windows:
                return

            if win_id_hex == self._last_active_window_id:
                if not (self._last_window_is_fm and locked_folders):
                    return
                title = self._query_window_title(x11_state, win_id_hex)
                if title == self._last_fm_title:
                    return
                self._last_fm_title = title
                matched_folder = self._match_locked_folder_title(title, locked_folders)
                if matched_folder:
                    lp_key = str(Path(matched_folder.get("locked_path", "")).resolve())
                    if time.monotonic() >= self._folder_cooldown.get(lp_key, 0.0) and not self._authenticating_lock.locked():
                        self._folder_cooldown[lp_key] = time.monotonic() + 3.0
                        threading.Thread(
                            target=self._authenticate_folder_unlock,
                            args=(matched_folder, win_id_hex, None),
                            daemon=True,
                        ).start()
                return

            parts = self._query_window_class_and_pid(x11_state, win_id_hex)
            if not parts:
                return
            is_fm = any(part in self.FILE_MANAGER_CLASSES for part in parts)

            matched_app = None
            for app in locked_apps:
                ak = app.get("key", "").lower()
                aexe = app.get("exe", "").lower()
                for part in parts:
                    if _app_token_matches(part, ak) or _app_token_matches(part, aexe):
                        matched_app = app
                        break
                if matched_app:
                    break

            if matched_app is None:
                # Maximum (Fortress) mode revokes unlocked app sessions immediately on focus change away from protected app
                if (
                    self._last_active_window_id is not None
                    and self.lock_manager._unlocked_app_sessions
                    and BlinkSettings.load().effective_security_policy().get("revoke_on_focus_loss")
                ):
                    self.lock_manager.revoke_all_app_sessions()
                self._last_active_window_id = win_id_hex
                self._last_window_is_fm = is_fm
                if is_fm and locked_folders:
                    self._watch_fm_window_title(x11_state, win_id_hex)
                    title = self._query_window_title(x11_state, win_id_hex)
                    self._last_fm_title = title
                    matched_folder = self._match_locked_folder_title(title, locked_folders)
                    if matched_folder:
                        lp_key = str(Path(matched_folder.get("locked_path", "")).resolve())
                        if time.monotonic() >= self._folder_cooldown.get(lp_key, 0.0) and not self._authenticating_lock.locked():
                            self._folder_cooldown[lp_key] = time.monotonic() + 3.0
                            threading.Thread(
                                target=self._authenticate_folder_unlock,
                                args=(matched_folder, win_id_hex, None),
                                daemon=True,
                            ).start()
                else:
                    self._last_fm_title = ""
                return

            app_key = matched_app.get("key", "")
            app_name = matched_app.get("name", "Application")

            if self.lock_manager.is_app_session_unlocked(app_key):
                self._last_active_window_id = win_id_hex
                self._last_window_is_fm = is_fm
                return

            # Mark window as intercepted to prevent duplicate minimize loops
            self._intercepted_windows.add(win_id_hex)
            self._last_active_window_id = win_id_hex
            self._last_window_is_fm = is_fm

            # App is locked! Immediately minimize the window to protect privacy
            print(f"[AppLockWatcher] Intercepted locked app '{app_name}' (Window {win_id_hex}). Minimizing...")
            try:
                win_num = int(win_id_hex, 16)
                if x11_state and x11_state.get("disp"):
                    x11_state["lib"].XIconifyWindow(x11_state["disp"], win_num, 0)
                    x11_state["lib"].XFlush(x11_state["disp"])
                else:
                    x11 = ctypes.cdll.LoadLibrary("libX11.so.6")
                    x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
                    x11.XOpenDisplay.restype = ctypes.c_void_p
                    x11.XIconifyWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int]
                    x11.XFlush.argtypes = [ctypes.c_void_p]
                    x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
                    disp = x11.XOpenDisplay(None)
                    if disp:
                        x11.XIconifyWindow(disp, win_num, 0)
                        x11.XFlush(disp)
                        x11.XCloseDisplay(disp)
            except Exception:
                pass

            threading.Thread(
                target=self._authenticate_app_unlock,
                args=(matched_app, win_id_hex),
                daemon=True
            ).start()

        except Exception:
            pass

    def _authenticate_folder_unlock(self, item: Dict[str, Any], win_id_hex: str, x11_state: Optional[Dict[str, Any]] = None) -> None:
        if not self._authenticating_lock.acquire(blocking=False):
            return
        locked_path = item.get("locked_path", "")
        folder_name = item.get("name") or Path(locked_path).name
        verified = False
        try:
            if not self.lock_manager.is_path_locked(locked_path):
                return
            print(f"[AppLockWatcher] Locked folder '{folder_name}' opened in file manager. Triggering Face ID...")
            if self.coordinator and hasattr(self.coordinator, "authenticate_with_fallback"):
                policy = BlinkSettings.load().effective_security_policy()
                eff_attempts = min(2, int(policy.get("max_face_attempts", 2)))
                gate = getattr(self.coordinator, "_auth_gate_lock", None)
                if gate is not None:
                    gate.acquire()
                try:
                    verified = self.coordinator.authenticate_with_fallback(
                        target_name=folder_name,
                        max_attempts=eff_attempts,
                        allow_password_fallback=True,
                    )
                finally:
                    if gate is not None:
                        gate.release()
            if verified:
                restored = self.lock_manager.unlock_path(locked_path)
                print(f"[AppLockWatcher] Decrypted locked folder '{folder_name}' -> {restored}")
                from blink.system.keystroke_injector import LinuxKeystrokeInjector
                time.sleep(0.04)
                if self._query_active_window_hex(x11_state) == win_id_hex:
                    LinuxKeystrokeInjector.send_key("f5", alt=False)
                _trim_heap()
            else:
                print(f"[AppLockWatcher] Folder unlock denied/cancelled for '{folder_name}'. Navigating back.")
                cur_win = self._query_active_window_hex(x11_state)
                if cur_win == win_id_hex:
                    cur_title = self._query_window_title(x11_state, win_id_hex)
                    if folder_name in cur_title:
                        from blink.system.keystroke_injector import LinuxKeystrokeInjector
                        LinuxKeystrokeInjector.send_key("left", alt=True)
        except Exception as e:
            print(f"[AppLockWatcher] Folder unlock error for '{folder_name}': {e}")
        finally:
            if self.coordinator and getattr(self.coordinator, "overlay", None) and not getattr(self.coordinator.overlay, "_is_dead", False):
                ov = self.coordinator.overlay
                self.coordinator.overlay = None
                if not verified and getattr(ov, "_auto_collapse_id", None) is None:
                    self.coordinator._run_on_ui(ov.clean_close)
            self._folder_cooldown[str(Path(locked_path).resolve())] = time.monotonic() + 3.0
            self._last_fm_title = ""
            self._authenticating_lock.release()

    def _check_windows_active_window(self, locked_apps: List[Dict[str, Any]]) -> None:
        try:
            import ctypes
            user32 = ctypes.windll.user32
            kernel32 = ctypes.windll.kernel32
            hwnd = user32.GetForegroundWindow()
            if not hwnd:
                return

            pid = ctypes.c_ulong()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if not pid.value:
                return

            # Get process image name
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            hproc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
            if not hproc:
                return

            buf = ctypes.create_unicode_buffer(1024)
            size = ctypes.c_ulong(1024)
            kernel32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(size))
            kernel32.CloseHandle(hproc)

            exe_name = Path(buf.value).name.lower()
            matched_app = None
            for app in locked_apps:
                ak = app.get("key", "").lower()
                aexe = app.get("exe", "").lower()
                if exe_name == ak or exe_name == aexe or ak in exe_name or aexe in exe_name:
                    matched_app = app
                    break

            if matched_app is None:
                return

            app_key = matched_app.get("key", "")
            app_name = matched_app.get("name", "Application")

            if self.lock_manager.is_app_session_unlocked(app_key):
                return

            # Minimize window
            user32.ShowWindow(hwnd, 6)  # SW_MINIMIZE

            threading.Thread(
                target=self._authenticate_app_unlock_win,
                args=(matched_app, hwnd),
                daemon=True
            ).start()
        except Exception:
            pass

    def _authenticate_app_unlock(self, app: Dict[str, Any], win_id_hex: str) -> None:
        if not self._authenticating_lock.acquire(blocking=False):
            return  # Already authenticating
        verified = False
        try:
            app_name = app.get("name", "Application")
            app_key = app.get("key", "")
            app_icon = app.get("icon")
            print(f"[AppLockWatcher] Launching Face ID verification for '{app_name}'...")

            if self.coordinator and hasattr(self.coordinator, "authenticate_with_fallback"):
                policy = BlinkSettings.load().effective_security_policy()
                eff_attempts = min(2, int(policy.get("max_face_attempts", 2)))
                gate = getattr(self.coordinator, "_auth_gate_lock", None)
                if gate is not None:
                    gate.acquire()
                try:
                    verified = self.coordinator.authenticate_with_fallback(
                        target_name=app_name,
                        target_icon=app_icon,
                        max_attempts=eff_attempts
                    )
                finally:
                    if gate is not None:
                        gate.release()
            else:
                main_py = Path(__file__).resolve().parent.parent / "main.py"
                bin_path = _resolve_blink_bin()
                if bin_path and os.path.exists(bin_path):
                    cmd = [bin_path, "shield", "--app", app_key, "--win-id", win_id_hex]
                else:
                    cmd = [sys.executable, str(main_py), "shield", "--app", app_key, "--win-id", win_id_hex]

                env = os.environ.copy()
                if "DISPLAY" not in env:
                    env["DISPLAY"] = ":0"
                res = subprocess.run(cmd, env=env)
                verified = (res.returncode == 0)

            if verified:
                print(f"[AppLockWatcher] Biometric unlock confirmed for '{app_name}'. Restoring window {win_id_hex}.")
                self.lock_manager.grant_app_session_unlock(app_key)
                self._last_active_window_id = win_id_hex
                unminimize_x11_window(win_id_hex)
                _trim_heap()
            else:
                print(f"[AppLockWatcher] Authentication cancelled or denied for '{app_name}'. Window remains minimized.")
        finally:
            if self.coordinator and getattr(self.coordinator, "overlay", None) and not getattr(self.coordinator.overlay, "_is_dead", False):
                ov = self.coordinator.overlay
                self.coordinator.overlay = None
                if not verified and getattr(ov, "_auto_collapse_id", None) is None:
                    self.coordinator._run_on_ui(ov.clean_close)
            self._authenticating_lock.release()
            # Keep debounce briefly without stalling the unlock worker thread
            t = threading.Timer(0.5, self._intercepted_windows.discard, args=(win_id_hex,))
            t.daemon = True
            t.start()

    def _authenticate_app_unlock_win(self, app: Dict[str, Any], hwnd: int) -> None:
        if not self._authenticating_lock.acquire(blocking=False):
            return
        try:
            app_name = app.get("name", "Application")
            app_key = app.get("key", "")
            main_py = Path(__file__).resolve().parent.parent / "main.py"
            res = subprocess.run([sys.executable, str(main_py), "shield", "--app", app_key, "--win-id", str(hwnd)])
            if res.returncode == 0:
                self.lock_manager.grant_app_session_unlock(app_key)
                import ctypes
                user32 = ctypes.windll.user32
                user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                user32.SetForegroundWindow(hwnd)
        finally:
            self._authenticating_lock.release()
