"""Kali desktop read-only screen capture backend (Step 34C).

Provides a strictly read-only capture pipeline using VMware Fusion's
`vmrun captureScreen` primitive behind the existing VmrunCredentialBoundary.

Hard invariants:
1. READ-ONLY: zero guest input authority (no mouse, keyboard, clipboard, upload,
   or terminal command primitives).
2. BOUNDED: max 2 FPS, max 1920x1080 resolution, max 2 MiB encoded frame size.
3. EPHEMERAL: temporary capture files are created with restrictive mode (0600)
   and deleted immediately after reading into memory.
4. ZERO PERSISTENCE: frame bytes are never written to SQLite or audit logs.
5. LATEST FRAME ONLY: slow clients do not cause frame queues to grow; older
   frames are discarded in favor of the latest capture.
6. IDENTITY GUARDED: captures only the authorized, verified Kali VMX; rejects
   power operations and unauthorized VM identities fail-closed.
"""
from __future__ import annotations

import datetime
import os
import struct
import tempfile
import threading
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from .guest_credentials import GuestCredentialRequest
from .vmrun_credential_boundary import VmrunCredentialBoundary
from .vmrun_program_adapter import RealVmrunSubprocessRunner
from .vmware_kali_channel import VMwareChannelConfig


class CaptureOutcome(str, Enum):
    FRAME_READY = "FRAME_READY"
    DISPLAY_BLANKED = "DISPLAY_BLANKED"
    VM_POWERED_OFF = "VM_POWERED_OFF"
    VM_IDENTITY_MISMATCH = "VM_IDENTITY_MISMATCH"
    CAPTURE_UNAVAILABLE = "CAPTURE_UNAVAILABLE"
    CAPTURE_TIMEOUT = "CAPTURE_TIMEOUT"
    INVALID_FRAME = "INVALID_FRAME"
    FRAME_TOO_LARGE = "FRAME_TOO_LARGE"
    VIEW_SESSION_CLOSED = "VIEW_SESSION_CLOSED"


@dataclass(frozen=True)
class DesktopFrame:
    """Immutable, bounded in-memory representation of a captured desktop frame."""
    sequence_number: int
    timestamp: str  # ISO 8601 UTC
    width: int
    height: int
    size_bytes: int
    image_format: str  # Always "PNG"
    frame_bytes: bytes
    vm_identifier: str
    viewer_session_id: str


@dataclass(frozen=True)
class CaptureResult:
    """Result of a capture attempt with typed outcome."""
    outcome: CaptureOutcome
    frame: DesktopFrame | None = None
    error_message: str | None = None


# PNG Magic Bytes
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

# Bounds
MAX_WIDTH = 1920
MAX_HEIGHT = 1080
MAX_FRAME_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_FPS = 2.0
MIN_CAPTURE_INTERVAL_S = 1.0 / MAX_FPS  # 0.5s


def check_display_blanked(png_bytes: bytes) -> tuple[bool, float, float]:
    """Check if PNG frame represents a blanked display (e.g. screensaver / power-manager).

    Returns (is_blanked, entropy, variance).
    """
    import math
    import zlib

    pos = 8
    idat_data = bytearray()
    while pos < len(png_bytes):
        if pos + 8 > len(png_bytes):
            break
        length = struct.unpack(">I", png_bytes[pos:pos + 4])[0]
        chunk_type = png_bytes[pos + 4:pos + 8]
        if chunk_type == b"IDAT":
            idat_data.extend(png_bytes[pos + 8:pos + 8 + length])
        pos += 8 + length + 4

    if not idat_data:
        return False, 0.0, 0.0

    try:
        decompressed = zlib.decompress(bytes(idat_data))
    except Exception:
        return False, 0.0, 0.0

    if not decompressed:
        return False, 0.0, 0.0

    counts = [0] * 256
    for b in decompressed:
        counts[b] += 1
    total = len(decompressed)
    entropy = -sum((c / total) * math.log2(c / total) for c in counts if c > 0)
    mean = sum(decompressed) / total
    variance = sum((b - mean) ** 2 for b in decompressed) / total

    is_blanked = (entropy == 0.0 and variance == 0.0) or (len([c for c in counts if c > 0]) <= 1)
    return is_blanked, entropy, variance


class KaliDesktopCapture:
    """Thread-safe, read-only desktop capture manager for Kali VM."""

    def __init__(
        self,
        *,
        vm_config: VMwareChannelConfig,
        cred_boundary: VmrunCredentialBoundary,
        expected_vmx_path: str | None = None,
        max_width: int = MAX_WIDTH,
        max_height: int = MAX_HEIGHT,
        max_frame_bytes: int = MAX_FRAME_BYTES,
        max_fps: float = MAX_FPS,
        runner: Any = None,
    ) -> None:
        self._vm_config = vm_config
        self._cred_boundary = cred_boundary
        self._expected_vmx_path = expected_vmx_path or vm_config.vmx_path
        self._max_width = int(max_width)
        self._max_height = int(max_height)
        self._max_frame_bytes = int(max_frame_bytes)
        self._max_fps = float(max_fps)
        self._min_interval = 1.0 / self._max_fps if self._max_fps > 0 else 0.5
        self._runner = runner or RealVmrunSubprocessRunner()

        self._lock = threading.Lock()
        self._sequence = 0
        self._last_capture_time = 0.0
        self._latest_frame: DesktopFrame | None = None
        self._closed = False

    @property
    def is_closed(self) -> bool:
        with self._lock:
            return self._closed

    def verify_vm_identity(self) -> tuple[bool, str | None]:
        """Verify configured VMX matches expected VMX path."""
        norm_configured = os.path.realpath(self._vm_config.vmx_path)
        norm_expected = os.path.realpath(self._expected_vmx_path)
        if norm_configured != norm_expected:
            return False, f"VMX path mismatch: {norm_configured} != {norm_expected}"
        return True, None

    def check_vm_powered_on(self) -> bool:
        """Query vmrun list to verify VM is currently powered on."""
        argv = [self._vm_config.vmrun_path, "list"]
        try:
            if hasattr(self._runner, "run"):
                outcome = self._runner.run(argv, timeout_s=10)
                stdout = outcome.stdout if hasattr(outcome, "stdout") else ""
                exit_code = outcome.exit_code if hasattr(outcome, "exit_code") else 0
            elif hasattr(self._runner, "run_vmrun"):
                exit_code, stdout, _ = self._runner.run_vmrun("list", [])
            else:
                return False

            if exit_code != 0:
                return False

            norm_vmx = os.path.realpath(self._vm_config.vmx_path)
            for line in stdout.splitlines():
                line = line.strip()
                if line and os.path.exists(line) and os.path.realpath(line) == norm_vmx:
                    return True
            return False
        except Exception:
            return False

    def capture(self, viewer_session_id: str, force: bool = False) -> CaptureResult:
        """Capture the current Kali desktop frame.

        Enforces rate limiting (max 2 FPS), frame dimensions, file size,
        and immediate temp-file cleanup.
        """
        with self._lock:
            if self._closed:
                return CaptureResult(
                    outcome=CaptureOutcome.VIEW_SESSION_CLOSED,
                    error_message="Capture session is closed",
                )

            # Check identity match
            id_valid, id_err = self.verify_vm_identity()
            if not id_valid:
                return CaptureResult(
                    outcome=CaptureOutcome.VM_IDENTITY_MISMATCH,
                    error_message=id_err,
                )

            # Rate limiting: return cached latest frame if called too frequently
            now = time.monotonic()
            elapsed = now - self._last_capture_time
            if not force and elapsed < self._min_interval and self._latest_frame is not None:
                return CaptureResult(
                    outcome=CaptureOutcome.FRAME_READY,
                    frame=self._latest_frame,
                )

            # Check powered-on state
            if not self.check_vm_powered_on():
                return CaptureResult(
                    outcome=CaptureOutcome.VM_POWERED_OFF,
                    error_message="Kali VM is not powered on in VMware Fusion",
                )

            # Prepare secure temp file (mode 0600)
            fd, temp_png_path = tempfile.mkstemp(prefix="nova_cap_", suffix=".png")
            os.close(fd)
            os.chmod(temp_png_path, 0o600)

            try:
                # Build vmrun command with credentials
                req = GuestCredentialRequest(session_id="desktop_capture")
                frag = self._cred_boundary.build_credential_argv(req)
                cred_argv = frag.reveal_argv()

                argv = [
                    self._vm_config.vmrun_path,
                    *cred_argv,
                    "captureScreen",
                    self._vm_config.vmx_path,
                    temp_png_path,
                ]

                # Run capture
                if hasattr(self._runner, "run"):
                    outcome = self._runner.run(argv, timeout_s=15)
                    exit_code = outcome.exit_code
                    timed_out = getattr(outcome, "timed_out", False)
                    stderr = outcome.stderr
                elif hasattr(self._runner, "run_vmrun"):
                    exit_code, _, stderr = self._runner.run_vmrun(
                        "captureScreen", [temp_png_path]
                    )
                    timed_out = False
                else:
                    return CaptureResult(
                        outcome=CaptureOutcome.CAPTURE_UNAVAILABLE,
                        error_message="No valid runner available",
                    )

                if timed_out:
                    return CaptureResult(
                        outcome=CaptureOutcome.CAPTURE_TIMEOUT,
                        error_message="vmrun captureScreen timed out",
                    )

                if exit_code != 0:
                    return CaptureResult(
                        outcome=CaptureOutcome.CAPTURE_UNAVAILABLE,
                        error_message=f"vmrun captureScreen failed (code {exit_code}): {stderr}",
                    )

                # Validate file exists and read bytes
                if not os.path.exists(temp_png_path):
                    return CaptureResult(
                        outcome=CaptureOutcome.CAPTURE_UNAVAILABLE,
                        error_message="Output capture file not created",
                    )

                file_size = os.path.getsize(temp_png_path)
                if file_size == 0:
                    return CaptureResult(
                        outcome=CaptureOutcome.INVALID_FRAME,
                        error_message="Captured frame is 0 bytes",
                    )

                if file_size > self._max_frame_bytes:
                    return CaptureResult(
                        outcome=CaptureOutcome.FRAME_TOO_LARGE,
                        error_message=f"Frame size {file_size} exceeds maximum {self._max_frame_bytes}",
                    )

                with open(temp_png_path, "rb") as f:
                    frame_bytes = f.read()

                # Validate PNG magic bytes
                if not frame_bytes.startswith(_PNG_MAGIC):
                    return CaptureResult(
                        outcome=CaptureOutcome.INVALID_FRAME,
                        error_message="Invalid image format (not a valid PNG header)",
                    )

                # Parse IHDR to get dimensions (width, height)
                # PNG structure: 8 bytes magic + 4 bytes chunk length + 4 bytes chunk type ("IHDR") + 13 bytes data
                if len(frame_bytes) < 24:
                    return CaptureResult(
                        outcome=CaptureOutcome.INVALID_FRAME,
                        error_message="PNG file too short for IHDR header",
                    )

                chunk_type = frame_bytes[12:16]
                if chunk_type != b"IHDR":
                    return CaptureResult(
                        outcome=CaptureOutcome.INVALID_FRAME,
                        error_message="First PNG chunk is not IHDR",
                    )

                try:
                    width, height = struct.unpack(">II", frame_bytes[16:24])
                except struct.error as e:
                    return CaptureResult(
                        outcome=CaptureOutcome.INVALID_FRAME,
                        error_message=f"Failed to unpack IHDR dimensions: {e}",
                    )

                if width <= 0 or height <= 0:
                    return CaptureResult(
                        outcome=CaptureOutcome.INVALID_FRAME,
                        error_message=f"Invalid dimensions {width}x{height}",
                    )

                if width > self._max_width or height > self._max_height:
                    return CaptureResult(
                        outcome=CaptureOutcome.FRAME_TOO_LARGE,
                        error_message=(
                            f"Frame resolution {width}x{height} exceeds limit "
                            f"{self._max_width}x{self._max_height}"
                        ),
                    )

                # Monotonic sequence & timestamp
                self._sequence += 1
                self._last_capture_time = time.monotonic()
                iso_timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()

                frame = DesktopFrame(
                    sequence_number=self._sequence,
                    timestamp=iso_timestamp,
                    width=width,
                    height=height,
                    size_bytes=len(frame_bytes),
                    image_format="PNG",
                    frame_bytes=frame_bytes,
                    vm_identifier=Path(self._vm_config.vmx_path).stem,
                    viewer_session_id=viewer_session_id,
                )

                self._latest_frame = frame
                is_blanked, _, _ = check_display_blanked(frame_bytes)
                if is_blanked:
                    return CaptureResult(
                        outcome=CaptureOutcome.DISPLAY_BLANKED,
                        frame=frame,
                        error_message="Kali display is blanked or locked. Wake/unlock the VM manually.",
                    )
                return CaptureResult(outcome=CaptureOutcome.FRAME_READY, frame=frame)

            finally:
                # Immediate temp file cleanup
                try:
                    if os.path.exists(temp_png_path):
                        os.unlink(temp_png_path)
                except OSError:
                    pass

    def get_latest_frame(self) -> DesktopFrame | None:
        """Return the current cached latest frame without triggering capture."""
        with self._lock:
            return self._latest_frame

    def close(self) -> None:
        """Clear the frame buffer and mark capture session closed."""
        with self._lock:
            self._closed = True
            self._latest_frame = None
