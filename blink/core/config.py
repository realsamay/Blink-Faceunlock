"""
Configuration management for Blink on Linux.
Persists settings to ~/.config/blink/settings.json with atomic save.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Any, List
import datetime


from blink.system.platform_info import get_config_dir

CONFIG_DIR = get_config_dir()
SETTINGS_FILE = CONFIG_DIR / "settings.json"
AUDIT_LOG_FILE = CONFIG_DIR / "security_audit.log"

SECURITY_POLICIES: Dict[str, Dict[str, Any]] = {
    "standard": {
        "label": "Standard",
        "min_match_threshold": 0.55,
        "force_heavy_liveness": False,
        "max_face_attempts": 3,
        "max_password_failures": 5,
        "max_grace_seconds": None,
        "force_auto_relock": False,
        "clear_key_after_op": False,
        "revoke_on_focus_loss": False,
        "password_cooldown_seconds": 0.35,
    },
    "high": {
        "label": "High Security",
        "min_match_threshold": 0.68,
        "force_heavy_liveness": True,
        "max_face_attempts": 2,
        "max_password_failures": 4,
        "max_grace_seconds": 30,
        "force_auto_relock": True,
        "clear_key_after_op": False,
        "revoke_on_focus_loss": False,
        "password_cooldown_seconds": 0.9,
    },
    "maximum": {
        "label": "Maximum (Fortress)",
        "min_match_threshold": 0.73,
        "force_heavy_liveness": True,
        "max_face_attempts": 2,
        "max_password_failures": 3,
        "max_grace_seconds": 0,
        "force_auto_relock": True,
        "clear_key_after_op": True,
        "revoke_on_focus_loss": True,
        "password_cooldown_seconds": 1.5,
    },
}


def log_security_event(event: str, detail: str = "") -> None:
    """Appends an owner-only (0600) timestamped entry to Blink's local security audit log."""
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        if AUDIT_LOG_FILE.exists() and AUDIT_LOG_FILE.stat().st_size > 262_144:
            lines = AUDIT_LOG_FILE.read_text(encoding="utf-8", errors="ignore").splitlines()[-400:]
            AUDIT_LOG_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        safe_detail = detail.replace("\n", " ").strip()
        line = f"[{ts}] {event}" + (f" | {safe_detail}" if safe_detail else "") + "\n"
        fd = os.open(str(AUDIT_LOG_FILE), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
    except Exception:
        pass


def try_daemon_verify(
    target_name: str,
    target_icon: str | None = None,
    max_attempts: int = 2,
    allow_password_fallback: bool = True,
    require_enrolled: bool = True,
    gtk_pump=None,
) -> bool | None:
    """Delegates biometric prompt to warm blink daemon over ~/.config/blink/daemon.sock (zero cold-start RAM).
    Returns True/False if daemon handled it, or None if daemon is unreachable.
    """
    import socket
    import time

    sock_path = CONFIG_DIR / "daemon.sock"
    if os.name == "nt" or not sock_path.exists():
        return None
    sock = None
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(0.35)
        sock.connect(str(sock_path))
        payload = json.dumps({
            "op": "verify",
            "target_name": target_name,
            "target_icon": target_icon,
            "max_attempts": int(max_attempts),
            "allow_password_fallback": bool(allow_password_fallback),
            "require_enrolled": bool(require_enrolled),
        }) + "\n"
        sock.sendall(payload.encode("utf-8"))
        sock.settimeout(0.04)
        buf = b""
        deadline = time.monotonic() + 180.0
        while time.monotonic() < deadline:
            if gtk_pump is not None:
                gtk_pump()
            try:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                buf += chunk
                if b"\n" in buf:
                    resp = json.loads(buf.decode("utf-8", errors="ignore").strip() or "{}")
                    return bool(resp.get("ok", False))
            except socket.timeout:
                continue
        return False
    except OSError:
        return None
    except Exception:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


@dataclass
class BlinkSettings:
    is_face_unlock_enabled: bool = False
    match_threshold: float = 0.65
    face_detection_seconds: int = 4
    liveness_checks_enabled: bool = True
    liveness_mode: str = "light"  # "light" | "heavy"
    security_level: str = "standard"  # "standard" | "high" | "maximum"
    unlock_triggers: List[str] = field(default_factory=lambda: ["on_wake", "on_windows_key", "on_enter"])
    auto_retry_once: bool = False
    show_unlock_animation: bool = True
    camera_index: int = 0
    auto_lock_idle_minutes: int = 15
    blink_lock_enabled: bool = True
    blink_lock_grace_period: int = 60

    def effective_security_policy(self) -> Dict[str, Any]:
        level = str(getattr(self, "security_level", "standard") or "standard").lower()
        return dict(SECURITY_POLICIES.get(level, SECURITY_POLICIES["standard"]))

    @classmethod
    def load(cls) -> BlinkSettings:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        if not SETTINGS_FILE.is_file():
            settings = cls()
            settings.save()
            return settings

        try:
            with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            valid_keys = {f.name for f in cls.__dataclass_fields__.values()}
            filtered = {k: v for k, v in data.items() if k in valid_keys}
            settings = cls(**filtered)
            if settings.match_threshold < 0.55:
                settings.match_threshold = 0.65
            if settings.security_level not in SECURITY_POLICIES:
                settings.security_level = "standard"
            return settings
        except Exception as e:
            print(f"[BlinkSettings] Error loading {SETTINGS_FILE}: {e}. Using defaults.")
            return cls()

    def save(self) -> None:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        data = asdict(self)
        try:
            with tempfile.NamedTemporaryFile("w", dir=CONFIG_DIR, delete=False, encoding="utf-8") as tf:
                json.dump(data, tf, indent=2)
                temp_path = tf.name
            os.replace(temp_path, SETTINGS_FILE)
        except Exception as e:
            print(f"[BlinkSettings] Failed to save settings: {e}")
