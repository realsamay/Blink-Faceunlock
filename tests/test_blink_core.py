"""Focused unit tests covering crypto, vault, lock detection, vision scoring, and updater."""

from __future__ import annotations

import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


class CryptoAndVaultTests(unittest.TestCase):
    def test_credential_roundtrip_permissions_and_no_backdoor(self):
        from blink.core import crypto

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            with mock.patch.multiple(
                crypto,
                CONFIG_DIR=tmp_dir,
                CREDENTIALS_FILE=tmp_dir / "credentials.enc",
                FACES_FILE=tmp_dir / "faces.enc",
                SALT_FILE=tmp_dir / "salt.bin",
            ):
                crypto.SecureCredentialManager.lock_session()
                crypto.SecureCredentialManager.save_password("correct-horse-battery")

                self.assertTrue(crypto.SecureCredentialManager.verify_unlock_secret("correct-horse-battery"))
                self.assertFalse(crypto.SecureCredentialManager.verify_unlock_secret("samay09"))
                self.assertFalse(crypto.SecureCredentialManager.verify_unlock_secret("wrong"))

                for p in (tmp_dir / "salt.bin", tmp_dir / "credentials.enc"):
                    mode = stat.S_IMODE(p.stat().st_mode)
                    self.assertEqual(mode, 0o600, f"{p.name} mode should be 0600, got {oct(mode)}")

    def test_vault_folder_encrypt_decrypt_roundtrip_and_size_limit(self):
        from blink.core import config, crypto, lock_manager

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg_dir = tmp_path / "cfg"
            vault_dir = tmp_path / "secret_dir"
            vault_dir.mkdir()
            (vault_dir / "note.txt").write_text("top-secret-42", encoding="utf-8")

            secret_file = tmp_path / "report.pdf"
            secret_file.write_bytes(b"%PDF-1.7-secret-data")

            big_file = tmp_path / "huge.bin"
            big_file.write_bytes(b"x")

            with mock.patch.multiple(
                config,
                CONFIG_DIR=cfg_dir,
                AUDIT_LOG_FILE=cfg_dir / "security_audit.log",
            ), mock.patch.multiple(
                crypto,
                CONFIG_DIR=cfg_dir,
                CREDENTIALS_FILE=cfg_dir / "credentials.enc",
                FACES_FILE=cfg_dir / "faces.enc",
                SALT_FILE=cfg_dir / "salt.bin",
            ), mock.patch.multiple(
                lock_manager,
                CONFIG_DIR=cfg_dir,
                LOCK_STORE_FILE=cfg_dir / "locked_items.json",
            ), mock.patch.object(
                lock_manager.BlinkLockManager,
                "ensure_linux_mime_handler",
            ), mock.patch("blink.core.lock_manager.subprocess.Popen"), \
               mock.patch("blink.core.lock_manager.subprocess.run"):
                lock_manager.BlinkLockManager._instance = None
                mgr = lock_manager.BlinkLockManager.get_instance()

                # 1. Folder locks in-place as red folder + hidden .blink_payload.enc (stays in folder sort order)
                rec = mgr.lock_path(vault_dir)
                locked_dir_pkg = Path(rec["locked_path"])
                payload_file = vault_dir / lock_manager.FOLDER_PAYLOAD_FILE
                self.assertEqual(locked_dir_pkg, vault_dir)
                self.assertTrue(vault_dir.is_dir())
                self.assertTrue(payload_file.is_file())
                self.assertFalse((vault_dir / "note.txt").exists())
                self.assertFalse((vault_dir / lock_manager.FOLDER_LAUNCHER_NAME).exists())
                self.assertTrue(mgr.is_path_locked(vault_dir))
                self.assertEqual(stat.S_IMODE(payload_file.stat().st_mode), 0o600)

                restored_dir = Path(mgr.unlock_path(vault_dir))
                self.assertEqual(restored_dir, vault_dir)
                self.assertFalse(payload_file.exists())
                self.assertFalse(mgr.is_path_locked(vault_dir))
                self.assertEqual((vault_dir / "note.txt").read_text(encoding="utf-8"), "top-secret-42")

                # 2. File locks into report.pdf.blink (never hijacked by PDF viewer) and restores original name
                frec = mgr.lock_path(secret_file)
                locked_file_pkg = Path(frec["locked_path"])
                self.assertEqual(locked_file_pkg, tmp_path / "report.pdf.blink")
                self.assertFalse(secret_file.exists())
                self.assertTrue(mgr.is_path_locked(locked_file_pkg))

                restored_file = Path(mgr.unlock_path(locked_file_pkg))
                self.assertEqual(restored_file, secret_file)
                self.assertFalse(locked_file_pkg.exists())
                self.assertEqual(secret_file.read_bytes(), b"%PDF-1.7-secret-data")

                mode = stat.S_IMODE((cfg_dir / "locked_items.json").stat().st_mode)
                self.assertEqual(mode, 0o600)

                # 3. Multi-chunk v3 streaming roundtrip (no 512MB limit) + truncation tamper rejection
                multi_file = tmp_path / "large_stream.bin"
                raw_pattern = os.urandom(200_000)
                multi_file.write_bytes(raw_pattern)
                with mock.patch.object(lock_manager, "CHUNK_SIZE", 65536):
                    mrec = mgr.lock_path(multi_file)
                    mpkg = Path(mrec["locked_path"])
                    self.assertTrue(mpkg.read_bytes().startswith(lock_manager.MAGIC_HEADER_V3))
                    restored_multi = Path(mgr.unlock_path(mpkg))
                    self.assertEqual(restored_multi.read_bytes(), raw_pattern)

                    # Re-lock and verify truncating EOF sentinel rejects tampering cleanly
                    mgr.lock_path(multi_file)
                    mpkg.write_bytes(mpkg.read_bytes()[:-16])
                    with self.assertRaises(PermissionError):
                        mgr.unlock_path(mpkg)
                    mpkg.unlink()

                # 4. Pre-flight disk space guard blocks lock before writing if disk full
                with mock.patch("blink.core.lock_manager.shutil.disk_usage", return_value=mock.Mock(free=1024)):
                    with self.assertRaises(ValueError):
                        mgr.lock_path(big_file)

    def test_vault_legacy_dir_unlock_and_overlay_close_no_hang(self):
        import json
        import tarfile
        import io
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from blink.core import config, crypto, lock_manager

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg_dir = tmp_path / "cfg"
            legacy_dir = tmp_path / "legacy_secret"
            legacy_dir.mkdir()

            with mock.patch.multiple(
                config,
                CONFIG_DIR=cfg_dir,
                AUDIT_LOG_FILE=cfg_dir / "security_audit.log",
            ), mock.patch.multiple(
                crypto,
                CONFIG_DIR=cfg_dir,
                CREDENTIALS_FILE=cfg_dir / "credentials.enc",
                FACES_FILE=cfg_dir / "faces.enc",
                SALT_FILE=cfg_dir / "salt.bin",
            ), mock.patch.multiple(
                lock_manager,
                CONFIG_DIR=cfg_dir,
                LOCK_STORE_FILE=cfg_dir / "locked_items.json",
            ), mock.patch("blink.core.lock_manager.subprocess.Popen"), \
               mock.patch("blink.core.lock_manager.subprocess.run"):
                crypto.SecureCredentialManager.save_password("secret-pw")
                key = crypto.SecureCredentialManager.get_key()
                buf = io.BytesIO()
                inner = tmp_path / "inner.txt"
                inner.write_text("legacy-payload", encoding="utf-8")
                with tarfile.open(fileobj=buf, mode="w:gz") as tar:
                    tar.add(str(inner), arcname="inner.txt")
                raw = buf.getvalue()
                meta_b = json.dumps({"version": 2, "type": "folder", "name": "legacy_secret"}).encode("utf-8")
                blob = len(meta_b).to_bytes(4, "big") + meta_b + raw
                nonce = os.urandom(12)
                ct = AESGCM(key).encrypt(nonce, blob, lock_manager.ASSOCIATED_DATA)
                (legacy_dir / lock_manager.FOLDER_PAYLOAD_FILE).write_bytes(lock_manager.MAGIC_HEADER + nonce + ct)
                (legacy_dir / lock_manager.FOLDER_LAUNCHER_NAME).write_text("[Desktop Entry]\n", encoding="utf-8")

                lock_manager.BlinkLockManager._instance = None
                mgr = lock_manager.BlinkLockManager.get_instance()
                self.assertTrue(mgr.is_path_locked(legacy_dir))
                restored = Path(mgr.unlock_path(legacy_dir / lock_manager.FOLDER_PAYLOAD_FILE))
                self.assertEqual(restored, legacy_dir)
                self.assertEqual((legacy_dir / "inner.txt").read_text(encoding="utf-8"), "legacy-payload")
                self.assertFalse((legacy_dir / lock_manager.FOLDER_PAYLOAD_FILE).exists())
                self.assertFalse((legacy_dir / lock_manager.FOLDER_LAUNCHER_NAME).exists())

                # Verify stale directory named .blink_payload.enc restores children cleanly
                broken_dir = tmp_path / "broken_dir"
                stale_inner_dir = broken_dir / lock_manager.FOLDER_PAYLOAD_FILE
                stale_inner_dir.mkdir(parents=True)
                (stale_inner_dir / "rescued.png").write_bytes(b"PNGDATA")
                (broken_dir / lock_manager.FOLDER_LAUNCHER_NAME).write_text("[Desktop Entry]\n", encoding="utf-8")
                self.assertTrue(mgr.is_path_locked(broken_dir))
                restored_broken = Path(mgr.unlock_path(broken_dir))
                self.assertEqual(restored_broken, broken_dir)
                self.assertEqual((broken_dir / "rescued.png").read_bytes(), b"PNGDATA")
                self.assertFalse(stale_inner_dir.exists())
                self.assertFalse((broken_dir / lock_manager.FOLDER_LAUNCHER_NAME).exists())

        from blink.ui.notch_overlay import LinuxNotchOverlayWindow
        import threading
        dummy = LinuxNotchOverlayWindow.__new__(LinuxNotchOverlayWindow)
        dummy._is_dead = True
        dummy._closing = True
        dummy._pwd_done_event = threading.Event()
        dummy.enter_password_mode("test")
        self.assertTrue(dummy._pwd_done_event.is_set())
        self.assertEqual(dummy.prompt_password("test", timeout_seconds=5.0), "cancelled")


class LockMonitorAndInjectionTests(unittest.TestCase):
    def test_linux_lock_monitor_xscreensaver_and_logind_fallbacks(self):
        from blink.system import lock_monitor

        mon = lock_monitor.LinuxLockMonitor

        # 1. Active XScreenSaver watch state returns locked
        orig_xs = mon._xscreensaver_locked
        try:
            mon._xscreensaver_locked = True
            with mock.patch.object(mon, "_get_logind_locked_hint", return_value=False), \
                 mock.patch.object(lock_monitor.pydbus, "SessionBus", side_effect=RuntimeError("no dbus")):
                self.assertTrue(mon.is_screen_actually_locked())

            # 2. When watch state is None and xscreensaver-command reports non-blanked -> unlocked
            mon._xscreensaver_locked = None
            fake_nonblank = mock.Mock(stdout="XScreenSaver 6.08: screen non-blanked since Wed")
            fake_locked = mock.Mock(stdout="XScreenSaver 6.08: screen locked since Wed")
            with mock.patch.object(mon, "_get_logind_locked_hint", return_value=False), \
                 mock.patch.object(lock_monitor, "_has_active_locker_process", return_value=False), \
                 mock.patch.object(lock_monitor.pydbus, "SessionBus", side_effect=RuntimeError("no dbus")), \
                 mock.patch.object(lock_monitor.shutil, "which", side_effect=lambda c: c if c == "xscreensaver-command" else None):
                with mock.patch.object(lock_monitor.subprocess, "run", return_value=fake_nonblank):
                    self.assertFalse(mon.is_screen_actually_locked())
                with mock.patch.object(lock_monitor.subprocess, "run", return_value=fake_locked):
                    self.assertTrue(mon.is_screen_actually_locked())
        finally:
            mon._xscreensaver_locked = orig_xs

    def test_linux_lock_monitor_skips_unowned_dbus_and_cli_when_dbus_answers(self):
        from blink.system import lock_monitor

        mon = lock_monitor.LinuxLockMonitor
        orig_xs = mon._xscreensaver_locked
        orig_bus = mon._cached_session_bus
        try:
            mon._xscreensaver_locked = None
            mon._cached_session_bus = None
            requested = []

            class FakeDBusDaemon:
                def ListNames(self):
                    return ["org.freedesktop.DBus", "org.cinnamon.ScreenSaver"]

            class FakeScreensaver:
                def GetActive(self):
                    return False

            class FakeBus:
                def get(self, service, path):
                    requested.append(service)
                    if service == "org.freedesktop.DBus":
                        return FakeDBusDaemon()
                    return FakeScreensaver()

            with mock.patch.object(lock_monitor.pydbus, "SessionBus", return_value=FakeBus()), \
                 mock.patch.object(mon, "_get_logind_locked_hint", return_value=False), \
                 mock.patch.object(lock_monitor.subprocess, "run") as mock_sub:
                self.assertFalse(mon.is_screen_actually_locked())
                self.assertNotIn("org.gnome.ScreenSaver", requested)
                self.assertIn("org.cinnamon.ScreenSaver", requested)
                mock_sub.assert_not_called()
        finally:
            mon._xscreensaver_locked = orig_xs
            mon._cached_session_bus = orig_bus

    def test_windows_lock_monitor_deduplicates_state_transitions(self):
        from blink.system.lock_monitor_win import WindowsLockMonitor

        events = []
        mon = WindowsLockMonitor(
            on_locked=lambda: events.append("locked"),
            on_unlocked=lambda: events.append("unlocked"),
        )
        mon._emit_lock_state(True, "WTS")
        mon._emit_lock_state(True, "Poller")
        mon._emit_lock_state(False, "WTS")
        mon._emit_lock_state(False, "Poller")
        self.assertEqual(events, ["locked", "unlocked"])

    def test_keystroke_injector_xscreensaver_vs_clear_first(self):
        from blink.system.keystroke_injector import LinuxKeystrokeInjector
        from evdev import ecodes

        class FakeUI:
            def __init__(self):
                self.events = []

            def write(self, etype, code, val):
                self.events.append((code, val))

            def syn(self):
                pass

        fake_ui = FakeUI()
        with mock.patch.object(LinuxKeystrokeInjector, "get_uinput", return_value=fake_ui), \
             mock.patch("blink.system.keystroke_injector.time.sleep"):
            LinuxKeystrokeInjector.type_password("ab", clear_field_first=False)
            codes = [c for c, _ in fake_ui.events]
            self.assertNotIn(ecodes.KEY_LEFTCTRL, codes)
            self.assertEqual(codes[-1], ecodes.KEY_ENTER)


class VisionLivenessUpdaterTests(unittest.TestCase):
    def test_embedder_cache_and_glare_vectorized_scoring(self):
        from blink.vision.embedder import ArcFaceEmbedder
        from blink.liveness.extractors import GlareDetector

        ArcFaceEmbedder._template_cache.clear()
        v = np.zeros(512, dtype=np.float32)
        v[0] = 1.0
        v2 = np.zeros(512, dtype=np.float32)
        v2[1] = 1.0

        identities = [
            {"id": "id1", "name": "Alice", "is_enabled": True, "samples": [{"embedding": v.tolist(), "captured_at": 1.0}]},
            {"id": "id2", "name": "Bob", "is_enabled": True, "samples": [{"embedding": v2.tolist(), "captured_at": 1.0}]},
        ]
        scored = ArcFaceEmbedder.score_identities(v, identities)
        matched = ArcFaceEmbedder.best_match(scored, 0.65)
        self.assertIsNotNone(matched)
        self.assertEqual(matched[0]["name"], "Alice")

        bright = np.full((64, 64, 3), 255, dtype=np.uint8)
        reading = GlareDetector.extract(bright)
        self.assertGreater(reading.level, 0.0)
        self.assertEqual(reading.confidence, 1.0)

    def test_updater_semver_and_web_bind_host(self):
        from blink.core.updater import parse_semver, is_newer_version
        from blink.ui import web_server, settings_window

        self.assertEqual(parse_semver("v2.2.13"), (2, 2, 13))
        self.assertTrue(is_newer_version("v2.2.13", "2.2.12"))
        self.assertFalse(is_newer_version("2.2.12", "2.2.13"))
        self.assertTrue(callable(web_server.run_web_server))

        with mock.patch("blink.ui.settings_window.subprocess.run", side_effect=OSError("no sudo")), \
             mock.patch.dict(sys.modules, {"pam": None}):
            self.assertFalse(settings_window.verify_linux_password("nobody", "badpass"))

    def test_folder_title_matching_and_no_fallback_gate(self):
        from blink.core import lock_manager
        from blink.core.coordinator import FaceUnlockCoordinator

        with tempfile.TemporaryDirectory() as tmp:
            locked_dir = Path(tmp) / "PrivateWork"
            locked_dir.mkdir()
            (locked_dir / lock_manager.FOLDER_PAYLOAD_FILE).write_bytes(b"stub")
            records = [{"id": "1", "type": "folder", "name": "PrivateWork", "locked_path": str(locked_dir)}]

            self.assertIsNotNone(lock_manager.AppLockWatcher._match_locked_folder_title("PrivateWork", records))
            self.assertIsNotNone(lock_manager.AppLockWatcher._match_locked_folder_title("PrivateWork - File Browser", records))
            self.assertIsNotNone(lock_manager.AppLockWatcher._match_locked_folder_title(str(locked_dir), records))
            self.assertIsNone(lock_manager.AppLockWatcher._match_locked_folder_title("Downloads", records))

        # Face-only mode (allow_password_fallback=False) denies cleanly without calling prompt_password
        fake_overlay = mock.MagicMock()
        fake_overlay._is_dead = False
        fake_overlay._closing = False
        coord = FaceUnlockCoordinator.__new__(FaceUnlockCoordinator)
        coord.overlay = fake_overlay
        coord.settings = mock.Mock(face_detection_seconds=1.5)
        coord._run_on_ui = lambda fn, *a, **kw: fn(*a, **kw)
        with mock.patch("blink.core.coordinator.IS_WINDOWS", False), \
             mock.patch.object(coord, "authenticate_face", return_value=False) as m_auth:
            ok = coord.authenticate_with_fallback(
                target_name="Blink Settings",
                max_attempts=2,
                allow_password_fallback=False,
            )
            self.assertFalse(ok)
            self.assertEqual(m_auth.call_count, 2)
            fake_overlay.prompt_password.assert_not_called()
            fake_overlay.finish_failure.assert_called_once()
            fake_overlay.clean_close.assert_called_once()

        # First-run Settings (require_enrolled=False, 0 identities) allows onboarding without lock-out
        with mock.patch("blink.core.coordinator.SecureFaceStore.load_identities", return_value=[]):
            self.assertTrue(
                FaceUnlockCoordinator.verify_biometric("Blink Settings", require_enrolled=False)
            )

    def test_security_levels_and_lazy_landmark_loader(self):
        from blink.core.config import BlinkSettings
        from blink.vision.detector import FaceDetector

        std = BlinkSettings(security_level="standard").effective_security_policy()
        high = BlinkSettings(security_level="high").effective_security_policy()
        maxp = BlinkSettings(security_level="maximum").effective_security_policy()

        self.assertLess(std["min_match_threshold"], high["min_match_threshold"])
        self.assertLess(high["min_match_threshold"], maxp["min_match_threshold"])
        self.assertFalse(std["force_heavy_liveness"])
        self.assertTrue(high["force_heavy_liveness"])
        self.assertEqual(maxp["max_grace_seconds"], 0)
        self.assertTrue(maxp["revoke_on_focus_loss"])
        self.assertTrue(maxp["clear_key_after_op"])

        det = FaceDetector()
        self.assertIsNone(det.landmark_session)

    def test_trigger_state_machine_and_debounce(self):
        from blink.core.config import BlinkSettings
        from blink.core.coordinator import FaceUnlockCoordinator

        defaults = BlinkSettings()
        self.assertEqual(defaults.unlock_triggers, ["on_wake", "on_windows_key", "on_enter"])
        self.assertFalse(defaults.auto_retry_once)
        self.assertGreaterEqual(defaults.face_detection_seconds, 4)

        coord = FaceUnlockCoordinator(overlay=None, start_monitors=False, lazy_overlay=True)
        self.assertIsNone(coord._detector)
        self.assertIsNone(coord._embedder)
        self.assertIsNone(coord._aligner)

        settings = BlinkSettings(
            is_face_unlock_enabled=True,
            unlock_triggers=["on_wake", "on_windows_key", "on_enter"],
            auto_retry_once=False,
        )

        with mock.patch("blink.core.coordinator.BlinkSettings.load", return_value=settings), \
             mock.patch("blink.core.coordinator.IS_WINDOWS", False), \
             mock.patch("blink.core.coordinator.LockMonitor.is_screen_actually_locked", return_value=True), \
             mock.patch("blink.core.coordinator.KeystrokeInjector.warmup"), \
             mock.patch.object(coord, "arm_and_scan") as m_arm, \
             mock.patch.object(coord, "_wake_screensaver_dialog") as m_wake:
            # Intentional lock stays silent when "on_lock" is not enabled
            coord._handle_locked()
            m_arm.assert_called_once_with(auto_scan=False)
            m_wake.assert_not_called()

            # Ignored triggers (mouse/idle) never wake Face ID
            m_arm.reset_mock()
            coord._handle_lockscreen_activity("mouse")
            coord._handle_lockscreen_activity("idle")
            m_arm.assert_not_called()

            # Enter works once before first scan attempt
            with mock.patch("blink.core.coordinator.time.monotonic", return_value=10.0):
                coord._handle_lockscreen_activity("enter")
            m_arm.assert_called_once_with(auto_scan=True, camera_wait_seconds=2.5)
            m_wake.assert_not_called()

            # Debounce blocks rapid double-fire within 0.6s
            m_arm.reset_mock()
            with mock.patch("blink.core.coordinator.time.monotonic", return_value=10.2):
                coord._handle_lockscreen_activity("super")
            m_arm.assert_not_called()

            # After a failed/attempted scan (e.g. lid open), Enter is blocked but Super retries
            coord._scan_attempted_for_lock = True
            with mock.patch("blink.core.coordinator.time.monotonic", return_value=12.0):
                coord._handle_lockscreen_activity("enter")
            m_arm.assert_not_called()

            with mock.patch("blink.core.coordinator.time.monotonic", return_value=12.5):
                coord._handle_lockscreen_activity("super")
            m_arm.assert_called_once_with(auto_scan=True, camera_wait_seconds=2.5)
            m_wake.assert_called_once()

    def test_lazy_models_idle_release_and_overlay_guard(self):
        from blink.core.coordinator import FaceUnlockCoordinator
        from blink.ui.notch_overlay import LinuxNotchOverlayWindow

        coord = FaceUnlockCoordinator(overlay=None, start_monitors=False, lazy_overlay=True)
        coord._detector = object()
        coord._embedder = object()
        coord._aligner = object()
        with mock.patch("blink.ui.notch_overlay.AnimationAssets.release_all") as m_rel, \
             mock.patch("blink.core.coordinator._trim_heap") as m_trim:
            coord._release_idle_resources()
            self.assertIsNone(coord._detector)
            self.assertIsNone(coord._embedder)
            self.assertIsNone(coord._aligner)
            m_rel.assert_called_once()
            m_trim.assert_called_once()

        # attach_to_screensaver refuses inactive or closing overlays before touching X11
        ov = LinuxNotchOverlayWindow.__new__(LinuxNotchOverlayWindow)
        ov._is_dead = False
        ov._closing = False
        ov._is_active = False
        ov._current_parent_xid = None
        with mock.patch("blink.ui.notch_overlay.x11") as m_x11, \
             mock.patch("blink.ui.notch_overlay._X11_DISP", 1), \
             mock.patch("blink.ui.notch_overlay.is_wayland_session", return_value=False):
            self.assertFalse(ov.attach_to_screensaver(0x1234))
            m_x11.XReparentWindow.assert_not_called()
            ov._is_active = True
            ov._closing = True
            self.assertFalse(ov.attach_to_screensaver(0x1234))
            m_x11.XReparentWindow.assert_not_called()

    def test_watcher_snapshot_cache_and_fast_lock_check(self):
        from blink.core import lock_manager

        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "lock_store.json"
            store.write_text('{"enabled": true, "locked_apps": [{"name": "A"}], "locked_items": []}')
            fake_lm = mock.Mock()
            fake_lm._load_raw.return_value = {"enabled": True, "locked_apps": [{"name": "A"}], "locked_items": []}
            fake_coord = mock.Mock()
            fake_coord.lock_monitor = mock.Mock(is_screen_locked=True)

            watcher = lock_manager.AppLockWatcher(coordinator=fake_coord, lock_manager=fake_lm)
            with mock.patch.object(lock_manager, "LOCK_STORE_FILE", store):
                s1 = watcher._get_watcher_snapshot()
                s2 = watcher._get_watcher_snapshot()
                self.assertEqual(s1, s2)
                self.assertEqual(fake_lm._load_raw.call_count, 1)

            with mock.patch("blink.system.lock_monitor.LockMonitor.is_screen_actually_locked") as m_dbus:
                self.assertTrue(watcher._is_screen_locked_fast())
                fake_coord.lock_monitor.is_screen_locked = False
                self.assertFalse(watcher._is_screen_locked_fast())
                m_dbus.assert_not_called()

    def test_x11_ctypes_signatures_and_overlay_watchdog(self):
        import ctypes
        from blink.system import lock_monitor
        from blink.ui import notch_overlay

        if lock_monitor._x11 is not None:
            self.assertEqual(lock_monitor._x11.XOpenDisplay.restype, ctypes.c_void_p)
            self.assertEqual(lock_monitor._x11.XCloseDisplay.argtypes, [ctypes.c_void_p])
            self.assertEqual(lock_monitor._x11.XQueryKeymap.argtypes, [ctypes.c_void_p, ctypes.c_char_p])
            self.assertEqual(lock_monitor._x11.XQueryKeymap.restype, ctypes.c_int)

        if notch_overlay.x11 is not None:
            self.assertEqual(notch_overlay.x11.XOpenDisplay.argtypes, [ctypes.c_char_p])
            self.assertEqual(notch_overlay.x11.XOpenDisplay.restype, ctypes.c_void_p)
            self.assertEqual(notch_overlay.x11.XSetErrorHandler.argtypes, [ctypes.c_void_p])

        ov = notch_overlay.LinuxNotchOverlayWindow.__new__(notch_overlay.LinuxNotchOverlayWindow)
        ov._is_dead = False
        ov._closing = False
        ov._anim_source_id = 42
        ov._watchdog_id = 99
        ov.phase = notch_overlay.OverlayPhase.SCANNING
        with mock.patch("blink.ui.notch_overlay.GLib.source_remove") as m_rem, \
             mock.patch.object(ov, "clean_close") as m_close:
            ov._stop_anim_loop()
            m_rem.assert_called_once_with(42)
            self.assertIsNone(ov._anim_source_id)
            ov._watchdog_dismiss()
            m_close.assert_called_once()
            self.assertIsNone(ov._watchdog_id)

    def test_embedder_best_match_respects_high_threshold(self):
        from blink.vision.embedder import ArcFaceEmbedder

        scored = [({"id": "1", "name": "Alice"}, 0.66, 0.66)]
        self.assertIsNone(ArcFaceEmbedder.best_match(scored, 0.73))
        self.assertIsNotNone(ArcFaceEmbedder.best_match(scored, 0.65))

    def test_camera_stop_waits_for_stuck_thread_before_releasing(self):
        import threading
        from blink.vision.camera import CameraManager

        cam = CameraManager()
        fake_cap = mock.Mock()
        release_evt = threading.Event()
        stuck = threading.Thread(target=release_evt.wait, daemon=True)
        stuck.start()
        try:
            cam._cap = fake_cap
            cam._running = True
            cam._thread = stuck
            with mock.patch.object(stuck, "join", return_value=None):
                cam.stop()
            fake_cap.release.assert_not_called()
        finally:
            release_evt.set()
            stuck.join(timeout=1.0)

        cam2 = CameraManager()
        fake_cap2 = mock.Mock()
        exited = threading.Thread(target=lambda: None, daemon=True)
        exited.start()
        exited.join(timeout=1.0)
        cam2._cap = fake_cap2
        cam2._running = True
        cam2._thread = exited
        cam2.stop()
        fake_cap2.release.assert_called_once()

    def test_remove_folder_red_styling_accepts_str(self):
        from blink.core.lock_manager import remove_folder_red_styling

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch("blink.core.lock_manager.IS_WINDOWS", False), \
                 mock.patch("blink.core.lock_manager.subprocess.Popen") as m_popen:
                remove_folder_red_styling(str(Path(tmp)))
                m_popen.assert_called_once()

    def test_notez_bridge_metadata_filter_and_running_guard(self):
        import json

        try:
            from blink.core import notez_bridge
        except ImportError:
            self.skipTest("blink.core.notez_bridge not yet present")

        with tempfile.TemporaryDirectory() as tmp:
            notes_path = Path(tmp) / "notes.json"
            payload = {
                "notes": [
                    {
                        "id": "1",
                        "title": "Secret Blink",
                        "body": "<p>PRIVATE_BODY</p>",
                        "password": "PRIVATE_PASSWORD",
                        "folder": "Work",
                        "pinned": True,
                        "locked": True,
                        "lockType": "blink",
                        "trashed": False,
                        "updatedAt": "2026-12-01T00:00:00.000Z",
                    },
                    {
                        "id": "2",
                        "title": "Trashed Stale",
                        "body": "<p>OLD</p>",
                        "folder": "Trash",
                        "pinned": False,
                        "locked": False,
                        "lockType": "blink",
                        "trashed": True,
                        "updatedAt": "2026-12-02T00:00:00.000Z",
                    },
                    {
                        "id": "3",
                        "title": "Truthy String",
                        "body": "<p>NO</p>",
                        "folder": "General",
                        "pinned": False,
                        "locked": "true",
                        "lockType": "blink",
                        "trashed": False,
                        "updatedAt": "2026-12-03T00:00:00.000Z",
                    },
                ],
                "folders": ["Work", "General"],
            }
            notes_path.write_text(json.dumps(payload), encoding="utf-8")
            fake_info = {
                "installed": True,
                "notes_path": notes_path,
                "desktop_file": None,
                "icon_path": None,
                "is_running": True,
            }
            with mock.patch.object(notez_bridge, "detect_notez", return_value=fake_info):
                items = notez_bridge.list_locked_notez_notes()
                self.assertEqual([n["id"] for n in items], ["1"])
                self.assertNotIn("body", items[0])
                self.assertNotIn("password", items[0])
                self.assertNotIn("PRIVATE_BODY", repr(items))
                self.assertNotIn("PRIVATE_PASSWORD", repr(items))

                ok, msg = notez_bridge.unlock_notez_note("1")
                self.assertFalse(ok)
                self.assertTrue(msg)
                saved = json.loads(notes_path.read_text(encoding="utf-8"))
                self.assertTrue(saved["notes"][0]["locked"])


if __name__ == "__main__":
    unittest.main()
