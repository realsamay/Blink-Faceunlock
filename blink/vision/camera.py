"""
CameraManager for Linux using V4L2 and OpenCV.
Captures frames asynchronously in a dedicated worker thread, preventing I/O blocking.
"""

from __future__ import annotations

import glob
import os
import sys
import threading
import time
from typing import List, Optional, Tuple
import cv2
import numpy as np

from blink.system.platform_info import IS_WINDOWS


class CameraManager:
    def __init__(self, device_index: int = 0):
        self.device_index = device_index
        self._cap: Optional[cv2.VideoCapture] = None
        self._cap_lock = threading.Lock()
        self._stop_event: Optional[threading.Event] = None
        self._owner_token: Optional[int] = None
        self._thread: Optional[threading.Thread] = None
        self._running = False
        self._lock = threading.Lock()

        self._current_frame: Optional[np.ndarray] = None
        self._frame_id: int = 0
        self.error_message: Optional[str] = None
        self._lifecycle_lock = threading.RLock()

    @property
    def is_running(self) -> bool:
        return self._running

    def wait_until_ready(self, timeout: float = 2.0) -> bool:
        """Blocks until the camera is running and captures its first valid frame."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self._lock:
                if self._running and self._current_frame is not None and self._frame_id > 0:
                    return True
            time.sleep(0.02)
        return False

    @staticmethod
    def list_devices() -> List[int]:
        """Enumerates available video capture devices on Linux and Windows without disrupting active streams."""
        devices = []
        if IS_WINDOWS:
            # Probe indices 0..3 using DirectShow for fast check
            for idx in range(4):
                try:
                    cap = cv2.VideoCapture(idx, cv2.CAP_DSHOW)
                    if cap.isOpened():
                        devices.append(idx)
                        cap.release()
                except Exception:
                    continue
            return devices if devices else [0]

        # Linux: non-disruptive check using V4L2 capability query without allocation
        try:
            import fcntl
            import struct
            for dev in sorted(glob.glob("/dev/video*")):
                fd = -1
                try:
                    idx = int(dev.replace("/dev/video", ""))
                    fd = os.open(dev, os.O_RDWR | os.O_NONBLOCK)
                    buf = bytearray(104)
                    fcntl.ioctl(fd, 0x80685600, buf)
                    _, dev_caps = struct.unpack_from("II", buf, 80)
                    if dev_caps & 0x00000001:  # V4L2_CAP_VIDEO_CAPTURE
                        devices.append(idx)
                except Exception:
                    continue
                finally:
                    if fd >= 0:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
        except Exception:
            pass

        return devices if devices else [0]

    @staticmethod
    def _open_capture(index: int) -> cv2.VideoCapture:
        """Opens a video device using DirectShow on Windows and V4L2 first on Linux."""
        if IS_WINDOWS:
            return cv2.VideoCapture(index, cv2.CAP_DSHOW)
        cap = cv2.VideoCapture(index, cv2.CAP_V4L2)
        if cap.isOpened():
            return cap
        try:
            cap.release()
        except Exception:
            pass
        return cv2.VideoCapture(index)

    @staticmethod
    def _configure_capture(cap: cv2.VideoCapture) -> None:
        cap.set(cv2.CAP_PROP_BUFFERSIZE, 1)
        cap.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
        cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
        cap.set(cv2.CAP_PROP_FPS, 30)

    def reset(self, owner: Optional[int] = None) -> bool:
        """Safely resets and reopens the camera device to clear any driver stalls without thread races."""
        try:
            with self._lifecycle_lock:
                if owner is not None and self._owner_token is not None and owner != self._owner_token:
                    return False
                cur_idx = self.device_index
                self.stop(owner=owner)
            time.sleep(0.08)
            return self.start(device_index=cur_idx, owner=owner)
        except Exception as e:
            print(f"[CameraManager] Error resetting camera: {e}")
            return False

    def _reopen_internal(self, old_cap: Optional[cv2.VideoCapture]) -> Optional[cv2.VideoCapture]:
        """Internal recovery called solely within the capture loop thread."""
        if old_cap is not None:
            try:
                old_cap.release()
            except Exception:
                pass
            with self._cap_lock:
                if self._cap is old_cap:
                    self._cap = None
        try:
            time.sleep(0.08)
            cap = self._open_capture(self.device_index)
            if not cap.isOpened():
                available = self.list_devices()
                for cand in available:
                    if cand != self.device_index:
                        try:
                            cap.release()
                        except Exception:
                            pass
                        self.device_index = cand
                        cap = self._open_capture(cand)
                        if cap.isOpened():
                            break
            if not cap.isOpened() and self.device_index != 0:
                try:
                    cap.release()
                except Exception:
                    pass
                self.device_index = 0
                cap = self._open_capture(0)
            if cap.isOpened():
                self._configure_capture(cap)
                with self._cap_lock:
                    self._cap = cap
                return cap
            try:
                cap.release()
            except Exception:
                pass
        except Exception as e:
            print(f"[CameraManager] Error in _reopen_internal: {e}")
        return None

    def start(self, device_index: Optional[int] = None, owner: Optional[int] = None) -> bool:
        with self._lifecycle_lock:
            if device_index is not None:
                self.device_index = device_index

            if self._running:
                if owner is not None and (self._owner_token is None or owner >= self._owner_token):
                    self._owner_token = owner
                return True

            self.error_message = None
            cap = self._open_capture(self.device_index)
            if not cap.isOpened():
                available = self.list_devices()
                for cand in available:
                    if cand != self.device_index:
                        try:
                            cap.release()
                        except Exception:
                            pass
                        self.device_index = cand
                        cap = self._open_capture(cand)
                        if cap.isOpened():
                            break
            if not cap.isOpened() and self.device_index != 0:
                print(f"[CameraManager] Camera index {self.device_index} failed to open. Falling back to device 0.")
                try:
                    cap.release()
                except Exception:
                    pass
                self.device_index = 0
                cap = self._open_capture(0)
            if not cap.isOpened():
                try:
                    cap.release()
                except Exception:
                    pass
                dev_str = f"index {self.device_index}" if IS_WINDOWS else f"/dev/video{self.device_index}"
                self.error_message = f"Could not open camera {dev_str}."
                print(f"[CameraManager] {self.error_message}")
                return False

            self._configure_capture(cap)
            stop_event = threading.Event()
            with self._cap_lock:
                self._cap = cap
            self._stop_event = stop_event
            self._owner_token = owner
            self._running = True
            with self._lock:
                self._current_frame = None
                self._frame_id = 0
            self._thread = threading.Thread(
                target=self._capture_loop,
                args=(stop_event, cap),
                daemon=True,
                name="BlinkCameraWorker",
            )
            self._thread.start()
            return True

    def stop(self, owner: Optional[int] = None) -> None:
        with self._lifecycle_lock:
            if owner is not None and self._owner_token is not None and owner != self._owner_token:
                return
            self._running = False
            self._owner_token = None
            if self._stop_event is not None:
                self._stop_event.set()
            thread = self._thread
            if thread and thread.is_alive() and threading.current_thread() is not thread:
                thread.join(timeout=1.0)
            thread_alive = bool(thread and thread.is_alive())
            cap_to_release = None
            with self._cap_lock:
                if thread_alive:
                    # Stuck inside cap.read(): let _capture_loop release its local cap in finally:
                    self._cap = None
                else:
                    cap_to_release = self._cap
                    self._cap = None
            if not thread_alive:
                self._thread = None
                if cap_to_release is not None:
                    try:
                        cap_to_release.release()
                    except Exception:
                        pass
            with self._lock:
                self._current_frame = None

    def get_latest_frame(self) -> Optional[Tuple[int, np.ndarray]]:
        with self._lock:
            if self._current_frame is None:
                return None
            return (self._frame_id, self._current_frame.copy())

    def _capture_loop(
        self,
        stop_event: Optional[threading.Event] = None,
        cap: Optional[cv2.VideoCapture] = None,
    ) -> None:
        if cap is None:
            with self._cap_lock:
                cap = self._cap
        consecutive_errors = 0
        try:
            while self._running and (stop_event is None or not stop_event.is_set()):
                if cap is None or not cap.isOpened():
                    time.sleep(0.04)
                    continue
                try:
                    ret, frame = cap.read()
                except Exception:
                    ret, frame = False, None

                if ret and frame is not None:
                    consecutive_errors = 0
                    with self._lock:
                        self._frame_id += 1
                        self._current_frame = frame
                else:
                    consecutive_errors += 1
                    if consecutive_errors >= 20 and (stop_event is None or not stop_event.is_set()):
                        # Auto-recover camera device if driver drops frame buffer
                        cap = self._reopen_internal(cap)
                        consecutive_errors = 0
                    time.sleep(0.02)
        finally:
            if cap is not None:
                with self._cap_lock:
                    if self._cap is cap:
                        self._cap = None
                try:
                    cap.release()
                except Exception:
                    pass
