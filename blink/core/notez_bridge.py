"""
Notez integration bridge for Blink Lock.
Detects local Notez installs, exposes metadata-only locked notes (never reading/caching
body or password), launches Notez, and safely unlocks notes when Notez is not running.
"""

from __future__ import annotations

import configparser
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

NOTEZ_GITHUB_URL = "https://github.com/realsamay/Notez"
NOTEZ_FLATPAK_ID = "io.github.realsamay.Notez"

_cache_lock = threading.Lock()
_notes_cache_key: Optional[Tuple[str, int]] = None
_notes_cache_val: List[Dict[str, Any]] = []


def _find_notes_path() -> Optional[Path]:
    xdg_data = os.environ.get("XDG_DATA_HOME")
    candidates = [
        (Path(xdg_data) / "notez" / "notes.json") if xdg_data else (Path.home() / ".local" / "share" / "notez" / "notes.json"),
        Path.home() / ".var" / "app" / NOTEZ_FLATPAK_ID / "data" / "notez" / "notes.json",
    ]
    for p in candidates:
        if p.is_file():
            return p
    return None


def _find_desktop_file() -> Optional[Path]:
    candidates = [
        Path.home() / ".local" / "share" / "applications" / "notez.desktop",
        Path.home() / ".local" / "share" / "applications" / f"{NOTEZ_FLATPAK_ID}.desktop",
        Path("/usr/share/applications/notez.desktop"),
        Path(f"/usr/share/applications/{NOTEZ_FLATPAK_ID}.desktop"),
    ]
    for p in candidates:
        if p.is_file():
            return p
    return None


def _find_flatpak_dir() -> Optional[Path]:
    for p in (
        Path.home() / ".local" / "share" / "flatpak" / "app" / NOTEZ_FLATPAK_ID,
        Path(f"/var/lib/flatpak/app/{NOTEZ_FLATPAK_ID}"),
    ):
        if p.is_dir():
            return p
    return None


def _read_desktop_entry(desktop_file: Path) -> Dict[str, str]:
    try:
        cp = configparser.RawConfigParser(interpolation=None)
        cp.read(desktop_file, encoding="utf-8")
        if cp.has_section("Desktop Entry"):
            entry = cp["Desktop Entry"]
            return {
                "exec": entry.get("Exec", "").strip(),
                "icon": entry.get("Icon", "").strip(),
            }
    except Exception:
        pass
    return {}


def _is_notez_running() -> bool:
    proc_dir = Path("/proc")
    if not proc_dir.is_dir():
        return False
    my_pid = str(os.getpid())
    for entry in proc_dir.iterdir():
        name = entry.name
        if not name.isdigit() or name == my_pid:
            continue
        try:
            raw = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if not raw:
            continue
        parts = [seg.decode("utf-8", errors="ignore") for seg in raw.split(b"\x00") if seg]
        if not parts:
            continue
        argv0_base = os.path.basename(parts[0]).lower()
        if argv0_base == "notez" or NOTEZ_FLATPAK_ID.lower() in argv0_base:
            return True
        if any(p.lower().endswith("/notez/app.py") for p in parts):
            return True
        if argv0_base == "flatpak" and any(NOTEZ_FLATPAK_ID in p for p in parts[1:]):
            return True
    return False


def detect_notez() -> Dict[str, Any]:
    """Detects local Notez installation without touching note contents."""
    notes_path = _find_notes_path()
    desktop_file = _find_desktop_file()
    flatpak_dir = _find_flatpak_dir()
    settings_path = Path.home() / ".config" / "notez" / "settings.json"
    has_bin = bool(shutil.which("notez"))

    installed = bool(notes_path or desktop_file or flatpak_dir or has_bin or settings_path.is_file())

    icon_path: Optional[Path] = None
    if desktop_file is not None:
        icon_val = _read_desktop_entry(desktop_file).get("icon", "")
        if icon_val:
            cand = Path(icon_val)
            if cand.is_file():
                icon_path = cand
    if icon_path is None:
        bundled = Path(__file__).resolve().parent.parent / "resources" / "notez.png"
        if bundled.is_file():
            icon_path = bundled

    return {
        "installed": installed,
        "notes_path": notes_path,
        "desktop_file": desktop_file,
        "icon_path": icon_path,
        "is_running": _is_notez_running() if installed else False,
    }


def get_notez_mtime_ns(notes_path: Optional[Path] = None) -> int:
    """Returns st_mtime_ns of Notez's notes.json, or -1 if absent/unreadable."""
    target = notes_path if notes_path is not None else _find_notes_path()
    if target is None:
        return -1
    try:
        return target.stat().st_mtime_ns
    except OSError:
        return -1


def list_locked_notez_notes() -> List[Dict[str, Any]]:
    """Returns metadata-only dicts for notes where locked is strictly True (cached by mtime)."""
    global _notes_cache_key, _notes_cache_val

    notes_path = detect_notez().get("notes_path")
    if notes_path is None or not notes_path.is_file():
        return []
    mtime_ns = get_notez_mtime_ns(notes_path)
    if mtime_ns < 0:
        return []

    cache_key = (str(notes_path), mtime_ns)
    with _cache_lock:
        if _notes_cache_key == cache_key:
            return [dict(item) for item in _notes_cache_val]

    try:
        with open(notes_path, "r", encoding="utf-8") as f:
            raw_data = json.load(f)
    except Exception:
        return []

    notes = raw_data.get("notes") if isinstance(raw_data, dict) else None
    result: List[Dict[str, Any]] = []
    if isinstance(notes, list):
        for note in notes:
            if not isinstance(note, dict) or note.get("locked") is not True:
                continue
            # Explicitly pick safe metadata keys only; never store, cache, or log body/password
            result.append({
                "id": str(note.get("id", "")),
                "title": str(note.get("title") or ""),
                "folder": str(note.get("folder") or ""),
                "lock_type": str(note.get("lockType") or "blink"),
                "pinned": bool(note.get("pinned", False)),
                "trashed": bool(note.get("trashed", False)),
                "updated_at": str(note.get("updatedAt") or ""),
            })
    del raw_data

    with _cache_lock:
        _notes_cache_key = cache_key
        _notes_cache_val = result
        return [dict(item) for item in result]


def open_notez() -> bool:
    """Launches Notez via its .desktop Exec entry, Flatpak, or PATH binary."""
    info = detect_notez()
    desktop_file: Optional[Path] = info.get("desktop_file")

    if desktop_file is not None:
        exec_line = _read_desktop_entry(desktop_file).get("exec", "")
        if exec_line:
            try:
                cmd = [tok for tok in shlex.split(exec_line) if not tok.startswith("%")]
                if cmd and (Path(cmd[0]).exists() or shutil.which(cmd[0])):
                    subprocess.Popen(
                        cmd,
                        start_new_session=True,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    return True
            except Exception:
                pass
        for launcher, arg in (("gio", ["launch", str(desktop_file)]), ("gtk-launch", [desktop_file.stem])):
            if shutil.which(launcher):
                try:
                    subprocess.Popen(
                        [launcher, *arg],
                        start_new_session=True,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    return True
                except Exception:
                    pass

    if _find_flatpak_dir() is not None and shutil.which("flatpak"):
        try:
            subprocess.Popen(
                ["flatpak", "run", NOTEZ_FLATPAK_ID],
                start_new_session=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
        except Exception:
            pass

    notez_bin = shutil.which("notez")
    if notez_bin:
        try:
            subprocess.Popen(
                [notez_bin],
                start_new_session=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
        except Exception:
            pass

    return False


def unlock_notez_note(note_id: str) -> Tuple[bool, str]:
    """Atomically sets locked=False for one Notez note when Notez is not running."""
    global _notes_cache_key, _notes_cache_val

    info = detect_notez()
    notes_path: Optional[Path] = info.get("notes_path")
    if notes_path is None or not notes_path.is_file():
        return False, "Notez database not found."

    # Notez loads notes.json once at startup with no watcher, so concurrent edits get overwritten on save.
    if info.get("is_running"):
        return False, "Notez is currently running. Close Notez or unlock this note inside Notez to avoid overwriting changes."

    with _cache_lock:
        tmp_path: Optional[str] = None
        try:
            with open(notes_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            notes = data.get("notes") if isinstance(data, dict) else None
            if not isinstance(notes, list):
                return False, "Notez database format is invalid."

            target = None
            target_id = str(note_id)
            for note in notes:
                if isinstance(note, dict) and str(note.get("id", "")) == target_id:
                    target = note
                    break
            if target is None:
                return False, "Note not found in Notez."
            if target.get("locked") is not True:
                return True, "Note is already unlocked."

            target["locked"] = False
            with tempfile.NamedTemporaryFile(
                "w", dir=notes_path.parent, suffix=".tmp", delete=False, encoding="utf-8"
            ) as tf:
                tmp_path = tf.name
                json.dump(data, tf, indent=2, ensure_ascii=False)
                tf.flush()
                os.fsync(tf.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, notes_path)
            tmp_path = None
            _notes_cache_key = None
            _notes_cache_val = []
            return True, "Note unlocked."
        except Exception as e:
            return False, f"Failed to unlock note: {e}"
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
