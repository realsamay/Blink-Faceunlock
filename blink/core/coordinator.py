"""
FaceUnlockCoordinator: Connects face recognition, liveness, screen lock monitoring,
notch overlay, and keystroke injection into a unified unlock pipeline.
"""

from __future__ import annotations

import ctypes
import gc
import json
import os
import shutil
import socket
import struct
import subprocess
import threading
import time
from pathlib import Path
from typing import Optional, Dict, Any, List

import cv2
import numpy as np

from blink.system.platform_info import IS_WINDOWS

if IS_WINDOWS:
    class WinGLib:
        @staticmethod
        def idle_add(func, *args, **kwargs):
            try:
                return func(*args, **kwargs)
            except Exception:
                return False
    GLib = WinGLib()
    Gtk = None
    Gdk = None
else:
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    from gi.repository import GLib, Gtk, Gdk

from blink.core.config import BlinkSettings, CONFIG_DIR, log_security_event, try_daemon_verify
from blink.core.crypto import SecureCredentialManager, SecureFaceStore
from blink.liveness.analyzer import LivenessAnalyzer
from blink.liveness.cues import LivenessDecisionKind
from blink.system.keystroke_injector import KeystrokeInjector
from blink.system.lock_monitor import LockMonitor
from blink.ui.notch_overlay import NotchOverlayWindow
from blink.vision.aligner import FaceAligner
from blink.vision.camera import CameraManager
from blink.vision.detector import FaceDetector
from blink.vision.embedder import ArcFaceEmbedder

DAEMON_SOCK_PATH = CONFIG_DIR / "daemon.sock"


def _trim_heap() -> None:
    if IS_WINDOWS:
        return
    try:
        ctypes.CDLL("libc.so.6").malloc_trim(0)
    except Exception:
        pass


def try_daemon_revoke_sessions() -> bool:
    """Asks the running blink daemon over IPC to revoke temporary app unlock sessions."""
    if IS_WINDOWS or not DAEMON_SOCK_PATH.exists():
        return False
    sock = None
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        sock.connect(str(DAEMON_SOCK_PATH))
        sock.sendall(b'{"op": "revoke_sessions"}\n')
        resp = sock.recv(1024).decode("utf-8", errors="ignore").strip()
        return bool(json.loads(resp or "{}").get("ok"))
    except Exception:
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


class FaceUnlockCoordinator:
    def __init__(self, overlay: Optional[NotchOverlayWindow] = None, start_monitors: bool = True, lazy_overlay: bool = False):
        self.settings = BlinkSettings.load()
        if overlay is not None:
            self.overlay = overlay
        elif lazy_overlay:
            self.overlay = None
        else:
            try:
                self.overlay = NotchOverlayWindow(on_retry_clicked=self.start_scan_cycle)
            except Exception as e:
                print(f"[Coordinator] Headless mode (no overlay display): {e}")
                self.overlay = None
        if self.overlay is not None and start_monitors:
            self.overlay.on_retry_clicked = self.start_scan_cycle
        self._start_monitors = start_monitors

        self.camera = CameraManager(device_index=self.settings.camera_index)
        # Lazy-load ONNX/YuNet vision models on first scan and release after 600s idle (-70+ MB idle RAM)
        self._detector: Optional[FaceDetector] = None
        self._aligner: Optional[FaceAligner] = None
        self._embedder: Optional[ArcFaceEmbedder] = None
        self._models_lock = threading.Lock()
        self._idle_trim_timer: Optional[threading.Timer] = None
        self._auto_retry_timer: Optional[threading.Timer] = None

        self.scan_generation = 0
        self._scan_thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._auth_gate_lock = threading.Lock()
        self._ipc_server = None
        self._ipc_thread: Optional[threading.Thread] = None
        self._ipc_running = False

        self.has_armed_for_current_lock = False
        self.has_auto_retried_for_current_lock = False
        self._scan_attempted_for_lock = False
        self._scan_in_progress = False
        self._last_activity_trigger_ts: float = 0.0
        self.status_message = "Idle"
        self.last_outcome: Optional[str] = None

        if start_monitors:
            self.lock_monitor = LockMonitor(
                on_locked=self._handle_locked,
                on_unlocked=self._handle_unlocked,
                on_wake=self._handle_wake,
                on_sleep=self._handle_sleep,
                on_activity=self._handle_lockscreen_activity,
            )
            KeystrokeInjector.warmup()
            from blink.core.lock_manager import BlinkLockManager, AppLockWatcher
            self.lock_manager = BlinkLockManager.get_instance()
            self.app_lock_watcher = AppLockWatcher(coordinator=self, lock_manager=self.lock_manager)
        else:
            self.lock_monitor = None
            self.lock_manager = None
            self.app_lock_watcher = None

    @property
    def detector(self) -> FaceDetector:
        if self._detector is None:
            with self._models_lock:
                if self._detector is None:
                    self._detector = FaceDetector()
        return self._detector

    @property
    def aligner(self) -> FaceAligner:
        if self._aligner is None:
            with self._models_lock:
                if self._aligner is None:
                    self._aligner = FaceAligner()
        return self._aligner

    @property
    def embedder(self) -> ArcFaceEmbedder:
        if self._embedder is None:
            with self._models_lock:
                if self._embedder is None:
                    self._embedder = ArcFaceEmbedder()
        return self._embedder

    def _cancel_idle_trim(self) -> None:
        t = self._idle_trim_timer
        if t is not None:
            try:
                t.cancel()
            except Exception:
                pass
            self._idle_trim_timer = None

    def _schedule_idle_trim(self, delay_seconds: float = 600.0) -> None:
        if not self._start_monitors:
            return
        self._cancel_idle_trim()
        timer = threading.Timer(delay_seconds, self._release_idle_resources)
        timer.daemon = True
        timer.name = "BlinkIdleTrim"
        self._idle_trim_timer = timer
        timer.start()

    def _release_idle_resources(self) -> None:
        if self._scan_in_progress or self._auth_gate_lock.locked() or self.camera.is_running:
            self._schedule_idle_trim(60.0)
            return
        with self._models_lock:
            self._detector = None
            self._embedder = None
            self._aligner = None
        try:
            from blink.ui.notch_overlay import AnimationAssets
            AnimationAssets.release_all()
        except Exception:
            pass
        gc.collect()
        _trim_heap()

    def _run_on_ui(self, func, *args) -> None:
        if IS_WINDOWS or GLib is None or threading.current_thread() == threading.main_thread():
            func(*args)
        else:
            GLib.idle_add(func, *args)

    def ensure_overlay(self) -> NotchOverlayWindow:
        if (
            self.overlay is None
            or getattr(self.overlay, "_is_dead", False)
            or getattr(self.overlay, "_closing", False)
        ):
            if self.overlay is not None:
                try:
                    self.overlay.clean_close()
                except Exception:
                    pass
                self.overlay = None
            if IS_WINDOWS or threading.current_thread() == threading.main_thread():
                self.overlay = NotchOverlayWindow(on_retry_clicked=self.start_scan_cycle if self._start_monitors else None)
            else:
                event = threading.Event()
                def _create():
                    try:
                        self.overlay = NotchOverlayWindow(on_retry_clicked=self.start_scan_cycle if self._start_monitors else None)
                    except Exception as e:
                        print(f"[Coordinator] Error creating NotchOverlayWindow: {e}")
                    finally:
                        event.set()
                    return False
                GLib.idle_add(_create)
                event.wait(timeout=1.5)
        return self.overlay

    def stop_all_active(self) -> None:
        self.cancel_scan()
        if self.overlay and not getattr(self.overlay, "_is_dead", False) and not getattr(self.overlay, "_closing", False):
            overlay_to_close = self.overlay
            self.overlay = None
            self._run_on_ui(overlay_to_close.clean_close)

    def start(self) -> None:
        if self.lock_monitor is not None:
            self.lock_monitor.start()
        if self.app_lock_watcher is not None:
            self.app_lock_watcher.start_watcher()
        if not IS_WINDOWS and self._start_monitors:
            self._start_ipc_server()
        print("[Coordinator] FaceUnlockCoordinator and AppLockWatcher started.")

    def stop(self) -> None:
        self._cancel_idle_trim()
        self._stop_ipc_server()
        if self.lock_monitor is not None:
            self.lock_monitor.stop()
        if self.app_lock_watcher is not None:
            self.app_lock_watcher.stop_watcher()
        self.stop_all_active()

    def _start_ipc_server(self) -> None:
        if IS_WINDOWS or self._ipc_running:
            return
        try:
            CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            if DAEMON_SOCK_PATH.exists():
                DAEMON_SOCK_PATH.unlink()
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(DAEMON_SOCK_PATH))
            os.chmod(DAEMON_SOCK_PATH, 0o600)
            srv.listen(8)
            srv.settimeout(0.6)
            self._ipc_server = srv
            self._ipc_running = True
            self._ipc_thread = threading.Thread(target=self._ipc_loop, daemon=True, name="BlinkDaemonIPC")
            self._ipc_thread.start()
        except Exception as e:
            print(f"[Coordinator] IPC server setup skipped: {e}")

    def _stop_ipc_server(self) -> None:
        self._ipc_running = False
        if self._ipc_server is not None:
            try:
                self._ipc_server.close()
            except Exception:
                pass
            self._ipc_server = None
        if not IS_WINDOWS and DAEMON_SOCK_PATH.exists():
            try:
                DAEMON_SOCK_PATH.unlink()
            except Exception:
                pass

    def _ipc_loop(self) -> None:
        uid = os.getuid()
        while self._ipc_running and self._ipc_server is not None:
            try:
                conn, _ = self._ipc_server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._handle_ipc_client,
                args=(conn, uid),
                daemon=True,
                name="BlinkIPCWorker",
            ).start()

    def _effective_scan_window(self, interactive: bool = False) -> float:
        raw = float(self.settings.face_detection_seconds)
        return min(2.0, max(1.3, raw)) if interactive else max(4.0, raw)

    def _handle_ipc_client(self, conn: socket.socket, expected_uid: int) -> None:
        try:
            conn.settimeout(2.0)
            try:
                creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                _, peer_uid, _ = struct.unpack("3i", creds)
                if peer_uid != expected_uid:
                    conn.sendall(b'{"ok": false, "error": "unauthorized"}\n')
                    return
            except Exception:
                pass

            raw = b""
            while len(raw) < 4096:
                chunk = conn.recv(1024)
                if not chunk:
                    break
                raw += chunk
                if b"\n" in raw:
                    break
            req = json.loads(raw.decode("utf-8", errors="ignore").strip() or "{}")
            op = req.get("op")
            if op == "revoke_sessions":
                if self.lock_manager is not None:
                    self.lock_manager.revoke_all_app_sessions()
                conn.sendall(b'{"ok": true}\n')
                return
            if op != "verify":
                conn.sendall(b'{"ok": false, "error": "unsupported"}\n')
                return

            active_identities = [i for i in SecureFaceStore.load_identities() if i.get("is_enabled", True)]
            if not active_identities and not req.get("require_enrolled", True):
                conn.sendall(b'{"ok": true}\n')
                return

            need_clear_key = False
            with self._auth_gate_lock:
                ok = False
                try:
                    ok = self.authenticate_with_fallback(
                        target_name=str(req.get("target_name", "Protected Item")),
                        target_icon=req.get("target_icon"),
                        max_attempts=int(req.get("max_attempts", 2)),
                        allow_password_fallback=bool(req.get("allow_password_fallback", True)),
                    )
                finally:
                    if self.overlay and not getattr(self.overlay, "_is_dead", False):
                        overlay_ref = self.overlay
                        self.overlay = None
                        # On success let overlay's own 340ms _auto_dismiss close the checkmark asynchronously
                        if not ok or IS_WINDOWS:
                            self._run_on_ui(overlay_ref.clean_close)
                    need_clear_key = bool(BlinkSettings.load().effective_security_policy().get("clear_key_after_op"))
            conn.sendall((json.dumps({"ok": bool(ok)}) + "\n").encode("utf-8"))
            if need_clear_key:
                SecureCredentialManager.lock_session()
            gc.collect()
            _trim_heap()
        except Exception:
            try:
                conn.sendall(b'{"ok": false}\n')
            except Exception:
                pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def authenticate_face(
        self,
        purpose: str = "Blink Lock",
        timeout: float = 2.2,
        keep_overlay_on_fail: bool = False,
    ) -> bool:
        """Synchronously triggers desktop Face ID verification with Dynamic Island card animation.
        Returns True if face matches and liveness passes, False otherwise.
        """
        self.settings = BlinkSettings.load()
        policy = self.settings.effective_security_policy()
        eff_threshold = max(float(self.settings.match_threshold), float(policy.get("min_match_threshold", 0.55)))
        eff_heavy = bool(policy.get("force_heavy_liveness") or self.settings.liveness_mode == "heavy")

        identities = SecureFaceStore.load_identities()
        active_identities = [ident for ident in identities if ident.get("is_enabled", True)]
        if not active_identities:
            print("[Coordinator] No enrolled face profiles to verify against.")
            return False

        self._cancel_idle_trim()
        with self._lock:
            self.scan_generation += 1
            cam_owner = self.scan_generation
        started = self.camera.start(device_index=self.settings.camera_index, owner=cam_owner)
        if not started:
            print("[Coordinator] Could not start camera.")
            if self.overlay and not keep_overlay_on_fail:
                self._run_on_ui(self.overlay.finish_failure)
            return False

        # Wait for the first real frame before showing the card so camera delay never eats scan time
        if not self.camera.wait_until_ready(timeout=2.2):
            print("[Coordinator] Camera timed out waiting for initial frame.")
            self.camera.stop(owner=cam_owner)
            if self.overlay and not keep_overlay_on_fail:
                self._run_on_ui(self.overlay.finish_failure)
            return False

        self.ensure_overlay()
        if self.overlay:
            self.overlay._is_desktop_preview = True
            self._run_on_ui(self.overlay.begin_scanning)

        from blink.liveness.analyzer import LivenessAnalyzer
        from blink.liveness.cues import LivenessDecisionKind
        liveness = LivenessAnalyzer(mode="heavy" if eff_heavy else self.settings.liveness_mode)
        t0 = time.time()
        verified = False
        liveness_confirmed = not (self.settings.liveness_checks_enabled or eff_heavy)
        last_fid = -1

        def _pump_events():
            if threading.current_thread() == threading.main_thread():
                if not IS_WINDOWS and Gtk is not None:
                    while Gtk.events_pending():
                        Gtk.main_iteration_do(False)
                elif IS_WINDOWS and self.overlay and hasattr(self.overlay, "root"):
                    try:
                        self.overlay.root.update_idletasks()
                        self.overlay.root.update()
                    except Exception:
                        pass

        try:
            while (time.time() - t0) < timeout:
                _pump_events()
                if self.overlay and (getattr(self.overlay, "_is_dead", False) or getattr(self.overlay, "_closing", False)):
                    break
                res = self.camera.get_latest_frame()
                if res is None or res[0] == last_fid:
                    time.sleep(0.015)
                    continue

                frame_id, frame = res
                last_fid = frame_id
                need_106 = bool((self.settings.liveness_checks_enabled or eff_heavy) and eff_heavy)
                faces = self.detector.detect_faces_fast(frame, max_dim=480, compute_106_landmarks=need_106)

                if faces:
                    dominant = FaceDetector.select_dominant_face(faces, frame_width=frame.shape[1])
                    if dominant is not None:
                        aligned = self.aligner.align(dominant, frame)
                        if aligned is not None:
                            if self.settings.liveness_checks_enabled or eff_heavy:
                                fx, fy, fw, fh = dominant.bbox
                                crop = frame[max(0, fy):min(frame.shape[0], fy + fh), max(0, fx):min(frame.shape[1], fx + fw)]
                                decision = liveness.observe(frame, dominant, crop)
                                if decision.kind == LivenessDecisionKind.CONFIRMED:
                                    liveness_confirmed = True
                                elif decision.kind == LivenessDecisionKind.DENIED:
                                    liveness_confirmed = False
                                if not liveness_confirmed and not eff_heavy:
                                    continue

                            emb = self.embedder.compute_embedding(aligned, flip_augment=False)
                            scored = self.embedder.score_identities(emb, active_identities)
                            matched = self.embedder.best_match(scored, eff_threshold)
                            if matched and liveness_confirmed:
                                verified = True
                                log_security_event("FACE_VERIFIED", f"{purpose} (sim={matched[1]:.3f})")
                                break

                time.sleep(0.015)

            if verified:
                print(f"[Coordinator] Biometric authentication confirmed for '{purpose}'.")
                if self.overlay:
                    self._run_on_ui(self.overlay.finish_success, 340)
                # Release camera asynchronously so app/folder unlocks immediately
                threading.Thread(target=self.camera.stop, kwargs={"owner": cam_owner}, daemon=True).start()
                if IS_WINDOWS:
                    t_end = time.time() + 0.50
                    while time.time() < t_end:
                        _pump_events()
                        time.sleep(0.012)
                else:
                    _pump_events()
            else:
                print(f"[Coordinator] Biometric authentication failed/timed out for '{purpose}'.")
                if keep_overlay_on_fail and not IS_WINDOWS:
                    # Keep overlay visible so it morphs smoothly into expanded password card
                    threading.Thread(target=self.camera.stop, kwargs={"owner": cam_owner}, daemon=True).start()
                    _pump_events()
                else:
                    if self.overlay:
                        self._run_on_ui(self.overlay.finish_failure)
                    t_end = time.time() + 0.80
                    while time.time() < t_end:
                        _pump_events()
                        time.sleep(0.016)

        finally:
            if not (keep_overlay_on_fail and not verified and not IS_WINDOWS) and not verified:
                self.camera.stop(owner=cam_owner)
            if self.overlay and not (keep_overlay_on_fail and not verified and not IS_WINDOWS):
                if verified and not IS_WINDOWS:
                    # Caller (or _auto_dismiss inside daemon) completes finish_success animation
                    pass
                else:
                    self._run_on_ui(self.overlay.clean_close)
            _pump_events()

        return verified

    def authenticate_with_fallback(
        self,
        target_name: str = "Protected Item",
        target_icon: Optional[str] = None,
        max_attempts: int = 2,
        allow_password_fallback: bool = True,
    ) -> bool:
        """
        Attempts Face ID with Top Notch Dynamic Island overlay under the camera.
        On Linux, if Face ID fails or cannot detect a face after max_attempts, smoothly
        expands the pill itself into the password entry card when allow_password_fallback=True,
        or displays brief Face ID Required denial and closes when allow_password_fallback=False.
        """
        print(f"[Coordinator] Biometric authentication requested for '{target_name}' (max face attempts: {max_attempts}, pwd fallback: {allow_password_fallback})...")

        if IS_WINDOWS:
            for attempt in range(1, max(1, max_attempts) + 1):
                print(f"[Coordinator] Face ID attempt {attempt}/{max_attempts} for '{target_name}'...")
                verified = self.authenticate_face(purpose=target_name, timeout=3.0)
                if verified:
                    return True
                if attempt < max_attempts:
                    time.sleep(0.3)
            if not allow_password_fallback:
                return False
            from blink.ui.password_dialog import BlinkPasswordDialog
            return BlinkPasswordDialog.prompt(target_name=target_name, target_icon=target_icon)

        # Linux: multi-attempt biometric scan -> optional smooth in-pill password expansion
        scan_timeout = self._effective_scan_window(interactive=True)
        attempts = max(1, int(max_attempts))
        while True:
            verified = False
            cancelled = False
            for attempt in range(1, attempts + 1):
                try:
                    verified = self.authenticate_face(
                        purpose=target_name,
                        timeout=scan_timeout,
                        keep_overlay_on_fail=True,
                    )
                except TypeError:
                    verified = self.authenticate_face(target_name, scan_timeout)

                if verified:
                    print(f"[Coordinator] Face ID verified for '{target_name}' on attempt {attempt}/{attempts}.")
                    return True

                if self.overlay and (getattr(self.overlay, "_is_dead", False) or getattr(self.overlay, "_closing", False)):
                    cancelled = True
                    break

                if attempt < attempts:
                    print(f"[Coordinator] Face scan attempt {attempt}/{attempts} missed for '{target_name}', retrying...")
                    time.sleep(0.12)

            if cancelled:
                return False

            if not allow_password_fallback:
                print(f"[Coordinator] Face ID verification denied for '{target_name}' (no password fallback).")
                if self.overlay:
                    self._run_on_ui(self.overlay.finish_failure, "Face ID Required", "Access Denied", 1200)
                    t_end = time.time() + 0.75
                    while time.time() < t_end:
                        if threading.current_thread() == threading.main_thread() and Gtk is not None:
                            while Gtk.events_pending():
                                Gtk.main_iteration_do(False)
                        time.sleep(0.015)
                    self._run_on_ui(self.overlay.clean_close)
                return False

            print(f"[Coordinator] Face not detected for '{target_name}' after {attempts} attempts. Expanding notch pill to password entry...")
            overlay = self.ensure_overlay()
            if overlay is not None and hasattr(overlay, "prompt_password"):
                outcome = overlay.prompt_password(
                    reason_text="Unable to detect face",
                    target_name=target_name,
                )
                if outcome == "verified":
                    return True
                elif outcome == "retry_face":
                    continue
                else:
                    return False
            else:
                from blink.ui.password_dialog import BlinkPasswordDialog
                return BlinkPasswordDialog.prompt(target_name=target_name, target_icon=target_icon)

    @classmethod
    def verify_biometric(
        cls,
        target_name: str = "Protected Item",
        target_icon: Optional[str] = None,
        max_attempts: int = 2,
        allow_password_fallback: bool = True,
        require_enrolled: bool = True,
    ) -> bool:
        """Runs a single-shot Dynamic Island Face ID check, delegating to warm daemon IPC when available."""
        active_identities = [i for i in SecureFaceStore.load_identities() if i.get("is_enabled", True)]
        if not active_identities and not require_enrolled:
            return True

        policy = BlinkSettings.load().effective_security_policy()
        eff_attempts = min(int(max_attempts), int(policy.get("max_face_attempts", max_attempts)))

        def _pump():
            if Gtk is not None and threading.current_thread() == threading.main_thread() and Gtk.main_level() > 0:
                while Gtk.events_pending():
                    Gtk.main_iteration_do(False)

        ipc_res = try_daemon_verify(
            target_name=target_name,
            target_icon=target_icon,
            max_attempts=eff_attempts,
            allow_password_fallback=allow_password_fallback,
            require_enrolled=require_enrolled,
            gtk_pump=_pump,
        )
        if ipc_res is not None:
            return ipc_res

        if IS_WINDOWS:
            coordinator = cls(start_monitors=False)
            try:
                return coordinator.authenticate_with_fallback(
                    target_name=target_name,
                    target_icon=target_icon,
                    max_attempts=eff_attempts,
                    allow_password_fallback=allow_password_fallback,
                )
            finally:
                coordinator.camera.stop()

        if Gtk is None:
            return not require_enrolled

        from blink.ui.notch_overlay import NotchOverlayWindow

        overlay = None
        coordinator = None
        try:
            overlay = NotchOverlayWindow()
            overlay._is_desktop_preview = True
            coordinator = cls(overlay=overlay, start_monitors=False)
            verified = coordinator.authenticate_with_fallback(
                target_name=target_name,
                target_icon=target_icon,
                max_attempts=eff_attempts,
                allow_password_fallback=allow_password_fallback,
            )
            if verified:
                anim_deadline = time.monotonic() + 0.40
                while time.monotonic() < anim_deadline:
                    while Gtk.events_pending():
                        Gtk.main_iteration_do(False)
                    time.sleep(0.014)
            return verified
        finally:
            if coordinator is not None:
                coordinator.camera.stop()
            if overlay is not None:
                overlay.clean_close()
                while Gtk.events_pending():
                    Gtk.main_iteration_do(False)

    def _handle_locked(self) -> None:
        self.settings = BlinkSettings.load()
        # Smart security: re-lock all temporary app unlock sessions whenever screen locks
        if hasattr(self, "lock_manager") and self.lock_manager:
            self.lock_manager.revoke_all_app_sessions()
            if not IS_WINDOWS and self.lock_manager.get_auto_relock_on_screen_lock():
                threading.Thread(target=self.lock_manager.relock_recent_items, daemon=True).start()

        if not self.settings.is_face_unlock_enabled:
            print("[Coordinator] Screen locked, but Face Unlock is disabled in settings. Skipping.")
            self.stop_all_active()
            return

        print("[Coordinator] Detected screen locked.")
        KeystrokeInjector.warmup()
        self.has_armed_for_current_lock = False
        self.has_auto_retried_for_current_lock = False
        self._scan_attempted_for_lock = False
        self.cancel_scan()

        if IS_WINDOWS:
            print("[Coordinator] (Windows) Screen locked on clock wallpaper. Awaiting Enter/Space to scan.")
            return

        # Intentional lock stays silent unless user explicitly enabled "on_lock" in settings
        if "on_lock" in self.settings.unlock_triggers:
            self._wake_screensaver_dialog()
            self.arm_and_scan(auto_scan=True)
        else:
            self.arm_and_scan(auto_scan=False)

    def _handle_unlocked(self) -> None:
        print("[Coordinator] Detected screen unlocked.")
        self.has_armed_for_current_lock = False
        self.has_auto_retried_for_current_lock = False
        self._scan_attempted_for_lock = False
        self.cancel_scan()
        if self.overlay and not getattr(self.overlay, "_is_dead", False):
            overlay_to_dismiss = self.overlay
            self.overlay = None
            GLib.idle_add(overlay_to_dismiss.dismiss_and_close)
        self._schedule_idle_trim()

    def _handle_wake(self) -> None:
        self.settings = BlinkSettings.load()
        if not self.settings.is_face_unlock_enabled:
            self.stop_all_active()
            return

        print("[Coordinator] Detected display wake / lid open.")
        if self._scan_in_progress or self.camera.is_running:
            print("[Coordinator] Scan already running on wake; continuing.")
            return

        if IS_WINDOWS:
            print("[Coordinator] (Windows) Wake detected. Awaiting Enter/Space on lockscreen to scan.")
            return

        if "on_wake" not in self.settings.unlock_triggers:
            self.arm_and_scan(auto_scan=False)
            return

        # Some laptops fire PrepareForSleep(False) right before screensaver reports LockedHint=True
        is_locked = LockMonitor.is_screen_actually_locked()
        if not is_locked:
            for _ in range(6):
                time.sleep(0.25)
                if LockMonitor.is_screen_actually_locked():
                    is_locked = True
                    break
        if not is_locked:
            print("[Coordinator] Wake detected on unlocked desktop; skipping scan.")
            return

        self.has_armed_for_current_lock = False
        self.has_auto_retried_for_current_lock = False
        self._scan_attempted_for_lock = False
        self._wake_screensaver_dialog()
        self.arm_and_scan(auto_scan=True, camera_wait_seconds=4.5)

    def _wake_screensaver_dialog(self) -> None:
        """Simulates activity on lockscreen to wake and focus the password prompt."""
        if IS_WINDOWS:
            try:
                from blink.system.keystroke_injector_win import WindowsKeystrokeInjector
                WindowsKeystrokeInjector.wake_lockscreen()
            except Exception:
                pass
            return

        try:
            import pydbus
            bus = pydbus.SessionBus()
            for obj in LockMonitor.iter_active_screensavers(bus, use_cache=False):
                try:
                    if hasattr(obj, "SimulateUserActivity"):
                        obj.SimulateUserActivity()
                        break
                except Exception:
                    continue
        except Exception:
            pass
        if not IS_WINDOWS and getattr(LockMonitor, "is_xscreensaver_locked", lambda: False)():
            self._deactivate_xscreensaver()
        KeystrokeInjector.wake_screen()

    @staticmethod
    def _deactivate_xscreensaver() -> None:
        if IS_WINDOWS or not shutil.which("xscreensaver-command"):
            return
        try:
            from blink.system.lock_monitor import resolve_x11_env
            subprocess.run(["xscreensaver-command", "-deactivate"], env=resolve_x11_env(), capture_output=True, timeout=0.4)
        except Exception:
            pass

    def _handle_sleep(self) -> None:
        self.cancel_scan()

    def _handle_lockscreen_activity(self, source: str = "super") -> None:
        """Handles deliberate lockscreen trigger keys with strict debounce:
        - 'super' (Windows key) always triggers/retries Face ID.
        - 'enter' triggers Face ID only once before any attempt on an intentional lock;
          after any failure/timeout, only 'super' re-triggers so password typing is never interrupted.
        """
        self.settings = BlinkSettings.load()
        if not self.settings.is_face_unlock_enabled:
            return
        if not LockMonitor.is_screen_actually_locked():
            return
        if self._scan_in_progress or self.camera.is_running:
            return

        now = time.monotonic()
        if (now - self._last_activity_trigger_ts) < 0.6:
            return

        triggers = set(self.settings.unlock_triggers)
        src = (source or "super").lower()
        if src == "super":
            if "on_windows_key" not in triggers and "on_space" not in triggers:
                return
        elif src == "enter":
            if "on_enter" not in triggers or self._scan_attempted_for_lock:
                return
        else:
            return

        self._last_activity_trigger_ts = now
        print(f"[Coordinator] Lockscreen '{src}' trigger received. Initiating scan cycle...")
        self.has_armed_for_current_lock = False
        self.has_auto_retried_for_current_lock = False
        self.cancel_scan()

        if IS_WINDOWS:
            time.sleep(0.15)
        elif src == "super":
            self._wake_screensaver_dialog()

        self.arm_and_scan(auto_scan=True, camera_wait_seconds=2.5)

    def arm_and_scan(self, auto_scan: bool = True, camera_wait_seconds: float = 2.0) -> None:
        self.settings = BlinkSettings.load()
        if not self.settings.is_face_unlock_enabled:
            return

        if not SecureCredentialManager.has_stored_password():
            self.status_message = "No stored password."
            print("[Coordinator] Screen locked, but no password is stored.")
            return

        identities = SecureFaceStore.load_identities()
        active_identities = [ident for ident in identities if ident.get("is_enabled", True)]
        if not active_identities:
            self.status_message = "No enrolled face identities."
            print("[Coordinator] Screen locked, but no faces are enrolled.")
            return

        self.has_armed_for_current_lock = True
        if auto_scan:
            self.start_scan_cycle(camera_wait_seconds=camera_wait_seconds)

    def cancel_scan(self) -> None:
        if self._auto_retry_timer is not None:
            try:
                self._auto_retry_timer.cancel()
            except Exception:
                pass
            self._auto_retry_timer = None
        with self._lock:
            self.scan_generation += 1
        self.camera.stop()

    def start_scan_cycle(self, force: bool = False, camera_wait_seconds: float = 2.0) -> None:
        self.settings = BlinkSettings.load()
        if not force and not self.settings.is_face_unlock_enabled:
            return

        with self._lock:
            self.scan_generation += 1
            gen = self.scan_generation

        self._scan_thread = threading.Thread(
            target=self._run_scan_cycle,
            args=(gen, force, camera_wait_seconds),
            daemon=True,
            name=f"BlinkScanCycle-{gen}"
        )
        self._scan_thread.start()

    def test_scan(self) -> None:
        """Demonstration test scan executed on desktop without locking screen."""
        self.start_scan_cycle(force=True)

    def _run_scan_cycle(self, generation: int, force: bool = False, camera_wait_seconds: float = 2.0) -> None:
        if not force and not LockMonitor.is_screen_actually_locked():
            return

        self.settings = BlinkSettings.load()
        if not force and not self.settings.is_face_unlock_enabled:
            return

        self._cancel_idle_trim()
        self._scan_in_progress = True
        if not force:
            self._scan_attempted_for_lock = True
        scan_outcome = "no_resolution"
        scan_overlay = None
        should_auto_retry = False
        policy = self.settings.effective_security_policy()
        try:
            print(f"[Coordinator] Starting scan cycle (generation {generation}, force={force}, camera={self.settings.camera_index})...")

            # 1. Start camera FIRST (retry cleanly across USB resume delay) before showing the card,
            # so animation never pops early and times out before the webcam is actually streaming.
            cam_deadline = time.monotonic() + max(1.0, float(camera_wait_seconds))
            started = self.camera.start(device_index=self.settings.camera_index, owner=generation)
            while not started and time.monotonic() < cam_deadline:
                with self._lock:
                    if generation != self.scan_generation:
                        return
                time.sleep(0.2)
                started = self.camera.start(device_index=self.settings.camera_index, owner=generation)

            if not started:
                self.status_message = "Camera unavailable."
                print("[Coordinator] Camera unavailable.")
                if self.settings.show_unlock_animation:
                    self.ensure_overlay()
                    if force and self.overlay:
                        self.overlay._is_desktop_preview = True
                    if self.overlay:
                        GLib.idle_add(self.overlay.finish_failure, "Camera unavailable", "Face ID")
                return

            ready_timeout = 3.5 if camera_wait_seconds > 2.5 else 2.2
            camera_ready = self.camera.wait_until_ready(timeout=ready_timeout)
            if not camera_ready:
                with self._lock:
                    if generation != self.scan_generation:
                        return
                print("[Coordinator] Camera timed out waiting for initial frame; retrying once after reset...")
                if self.camera.reset(owner=generation):
                    camera_ready = self.camera.wait_until_ready(timeout=ready_timeout)
            if not camera_ready:
                print("[Coordinator] Camera timed out waiting for initial frame.")
                if self.settings.show_unlock_animation:
                    self.ensure_overlay()
                    if force and self.overlay:
                        self.overlay._is_desktop_preview = True
                    if self.overlay:
                        GLib.idle_add(self.overlay.finish_failure, "Camera timeout", "Face ID")
                return

            with self._lock:
                if generation != self.scan_generation:
                    return
            if not force and not LockMonitor.is_screen_actually_locked():
                return

            # 2. Camera is live and delivering frames -> pop the Dynamic Island card instantaneously
            if self.settings.show_unlock_animation:
                self.ensure_overlay()
                scan_overlay = self.overlay
                if force and self.overlay:
                    self.overlay._is_desktop_preview = True
                if self.overlay:
                    GLib.idle_add(self.overlay.begin_scanning)
                if not force and not IS_WINDOWS and self.overlay:
                    ss_xid = NotchOverlayWindow.find_screensaver_window_xid()
                    if ss_xid:
                        GLib.idle_add(self.overlay.attach_to_screensaver, ss_xid, False)

            eff_threshold = max(float(self.settings.match_threshold), float(policy.get("min_match_threshold", 0.55)))
            eff_heavy = bool(policy.get("force_heavy_liveness") or self.settings.liveness_mode == "heavy")

            liveness = LivenessAnalyzer(
                mode="heavy" if eff_heavy else self.settings.liveness_mode,
                window_seconds=2.0
            )
            identities = SecureFaceStore.load_identities()
            active_identities = [ident for ident in identities if ident.get("is_enabled", True)]

            if not active_identities:
                self.status_message = "No enrolled face identities."
                print("[Coordinator] No active enrolled identities found.")
                if self.overlay:
                    GLib.idle_add(self.overlay.finish_failure, "No face enrolled", "Face ID")
                return

            # Start scan timer AFTER camera is streaming frames (never burn scan time on camera warmup)
            scan_window = self._effective_scan_window(interactive=False)
            cycle_start_time = time.time()
            deadline = cycle_start_time + scan_window
            last_processed_frame_id = -1
            prev_bbox = None
            has_seen_any_face = False
            wrong_face_started_at = None
            wrong_face_grace_seconds = 3.0
            liveness_confirmed = not (self.settings.liveness_checks_enabled or eff_heavy)
            low_light_frame_count = 0
            frames_observed = 0
            spoof_first_seen = None
            consecutive_unlocked_checks = 0

            while time.time() < deadline:
                with self._lock:
                    if generation != self.scan_generation:
                        scan_outcome = "cancelled"
                        return

                if not force and not LockMonitor.is_screen_actually_locked():
                    consecutive_unlocked_checks += 1
                    if consecutive_unlocked_checks >= 3:
                        scan_outcome = "cancelled"
                        break
                else:
                    consecutive_unlocked_checks = 0

                latest = self.camera.get_latest_frame()
                if latest is None or latest[0] == last_processed_frame_id:
                    time.sleep(0.015)
                    continue

                frame_id, frame_bgr = latest
                last_processed_frame_id = frame_id
                frames_observed += 1

                # Skip initial auto-exposure warmup frames on resume so dark startup frames don't abort early
                brightness = float(np.mean(frame_bgr[::4, ::4]))
                if frames_observed > 12 and brightness < 26.0:
                    low_light_frame_count += 1
                    if low_light_frame_count >= 5:
                        print(f"[Coordinator] Ambient light too low (level: {brightness:.1f} < 26.0).")
                        scan_outcome = "low_light"
                        break
                else:
                    low_light_frame_count = 0

                frame_h, frame_w = frame_bgr.shape[:2]
                need_106 = bool((self.settings.liveness_checks_enabled or eff_heavy) and eff_heavy)
                faces = self.detector.detect_faces_fast(frame_bgr, max_dim=480, compute_106_landmarks=need_106)

                dominant = FaceDetector.select_dominant_face(
                    faces,
                    frame_width=frame_w,
                    previous_bbox=prev_bbox,
                    min_width_fraction=0.03
                )

                if dominant is None:
                    wrong_face_started_at = None
                    prev_bbox = None
                    if not has_seen_any_face and (time.time() - cycle_start_time) >= min(3.5, scan_window):
                        print("[Coordinator] No face detected within timeout window. Waiting for Windows key...")
                        scan_outcome = "no_face_timeout"
                        break
                    time.sleep(0.02)
                    continue
                else:
                    has_seen_any_face = True

                prev_bbox = dominant.bbox
                aligned_face = self.aligner.align(dominant, frame_bgr)
                if aligned_face is None:
                    continue

                x, y, w, h = dominant.bbox
                x1, y1 = max(0, x), max(0, y)
                x2, y2 = min(frame_w, x + w), min(frame_h, y + h)
                face_crop = frame_bgr[y1:y2, x1:x2] if (x2 > x1 and y2 > y1) else None

                progress = min(0.95, (scan_window - max(0.0, deadline - time.time())) / max(scan_window, 1.0))
                if self.overlay:
                    status_msg = "Verifying identity…" if liveness_confirmed else "Scanning your face…"
                    GLib.idle_add(self.overlay.set_progress, progress, status_msg)

                if self.settings.liveness_checks_enabled or eff_heavy:
                    decision = liveness.observe(frame_bgr, dominant, face_crop)
                    if decision.kind == LivenessDecisionKind.DENIED:
                        if spoof_first_seen is None:
                            spoof_first_seen = time.time()
                        elif (time.time() - spoof_first_seen) >= 1.5:
                            print(f"[Coordinator] Sustained liveness DENIED: {decision.reason}")
                            scan_outcome = "spoof_suspected"
                            break
                        liveness_confirmed = False
                    elif decision.kind == LivenessDecisionKind.CONFIRMED:
                        spoof_first_seen = None
                        liveness_confirmed = True
                    if not liveness_confirmed and not eff_heavy:
                        time.sleep(0.015)
                        continue

                emb = self.embedder.compute_embedding(aligned_face, flip_augment=False)
                scored = self.embedder.score_identities(emb, active_identities)
                matched = self.embedder.best_match(scored, eff_threshold)

                if matched:
                    wrong_face_started_at = None
                    top_identity, centroid_sim, max_sim = matched
                    if liveness_confirmed:
                        print(f"[Coordinator] Match confirmed: {top_identity['name']} (sim {centroid_sim:.3f}). Unlocking...")
                        self.status_message = f"Matched {top_identity['name']}"
                        self.last_outcome = f"Matched {top_identity['name']} at {centroid_sim:.3f}"

                        if self.settings.show_unlock_animation and self.overlay and not getattr(self.overlay, "_is_dead", False):
                            GLib.idle_add(self.overlay.finish_success)

                        time.sleep(0.45)

                        if LockMonitor.is_screen_actually_locked():
                            password = SecureCredentialManager.read_password()
                            if password:
                                if not IS_WINDOWS and getattr(LockMonitor, "is_xscreensaver_locked", lambda: False)():
                                    self._deactivate_xscreensaver()
                                    KeystrokeInjector.wake_screen()
                                    time.sleep(0.40)
                                    typed_ok = KeystrokeInjector.type_password(password, clear_field_first=False)
                                else:
                                    KeystrokeInjector.wake_screen()
                                    time.sleep(0.35)
                                    typed_ok = KeystrokeInjector.type_password(password)
                                if not typed_ok:
                                    print("[Coordinator] Password injection failed; unlock not submitted.")
                                    log_security_event("UNLOCK_INJECT_FAILED", top_identity["name"])
                                else:
                                    def _check_still_locked():
                                        if LockMonitor.is_screen_actually_locked():
                                            print("[Coordinator] Screen still locked ~1s after password injection.")
                                    t = threading.Timer(1.0, _check_still_locked)
                                    t.daemon = True
                                    t.start()
                        elif force:
                            time.sleep(0.70)

                        scan_outcome = "matched"
                        break
                else:
                    if wrong_face_started_at is None:
                        wrong_face_started_at = time.time()
                    elif (time.time() - wrong_face_started_at) >= wrong_face_grace_seconds:
                        scan_outcome = "consistently_wrong_face"
                        break

                time.sleep(0.015)

            with self._lock:
                if generation != self.scan_generation:
                    return

            if self.settings.show_unlock_animation and self.overlay and not getattr(self.overlay, "_is_dead", False):
                if scan_outcome == "matched":
                    pass
                elif scan_outcome == "cancelled":
                    GLib.idle_add(self.overlay.clean_close)
                elif scan_outcome == "low_light":
                    GLib.idle_add(self.overlay.finish_failure, "Enter Password", "Low Light", 2000)
                elif scan_outcome == "no_face_timeout":
                    GLib.idle_add(self.overlay.finish_failure, "Enter Password", "No Face Detected", 1800)
                elif scan_outcome == "spoof_suspected":
                    GLib.idle_add(self.overlay.finish_failure, "Enter Password", "Spoof Rejected", 1800)
                elif scan_outcome == "consistently_wrong_face":
                    GLib.idle_add(self.overlay.finish_failure, "Enter Password", "Face Not Recognized", 1800)
                elif scan_outcome == "no_resolution":
                    GLib.idle_add(self.overlay.finish_failure, "Enter Password", "No Face Detected", 1800)

            if scan_outcome in ("no_face_timeout", "low_light", "no_resolution"):
                self.has_armed_for_current_lock = False

            if scan_outcome in ("spoof_suspected", "consistently_wrong_face") and self.settings.auto_retry_once:
                should_auto_retry = True

            if force and self.overlay and not getattr(self.overlay, "_is_dead", False):
                time.sleep(0.5)
                GLib.idle_add(self.overlay.clean_close)
        except Exception as e:
            print(f"[Coordinator] Scan cycle error: {e}")
            if self.overlay and not getattr(self.overlay, "_is_dead", False):
                GLib.idle_add(self.overlay.clean_close)
        finally:
            self.camera.stop(owner=generation)
            self._scan_in_progress = False
            # Never strand an active scanning overlay if cancelled, superseded, or screen already unlocked
            if scan_overlay and not getattr(scan_overlay, "_is_dead", False):
                with self._lock:
                    superseded = (generation != self.scan_generation)
                if (superseded or scan_outcome == "cancelled") and self.overlay is scan_overlay:
                    if not force and not LockMonitor.is_screen_actually_locked():
                        self.overlay = None
                        GLib.idle_add(scan_overlay.clean_close)
                    elif scan_outcome == "cancelled":
                        GLib.idle_add(scan_overlay.clean_close)
            if should_auto_retry:
                self._schedule_auto_retry(expected_generation=generation)
            if policy.get("clear_key_after_op"):
                SecureCredentialManager.lock_session()
            gc.collect()
            _trim_heap()
            self._schedule_idle_trim()

    def _schedule_auto_retry(self, expected_generation: Optional[int] = None) -> None:
        self.settings = BlinkSettings.load()
        if not self.settings.is_face_unlock_enabled:
            return
        if self.settings.auto_retry_once and not self.has_auto_retried_for_current_lock:
            self.has_auto_retried_for_current_lock = True
            if self._auto_retry_timer is not None:
                try:
                    self._auto_retry_timer.cancel()
                except Exception:
                    pass

            def _fire_retry():
                with self._lock:
                    if expected_generation is not None and expected_generation != self.scan_generation:
                        return
                if not self._scan_in_progress and LockMonitor.is_screen_actually_locked():
                    self.start_scan_cycle()

            timer = threading.Timer(1.5, _fire_retry)
            timer.daemon = True
            timer.name = "BlinkAutoRetry"
            self._auto_retry_timer = timer
            timer.start()
