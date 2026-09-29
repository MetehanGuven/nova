"""Explicit disposable packaged acceptance: host document, Kali target, Burp proxy."""
import ipaddress
import os
from pathlib import Path
import tempfile
import time
import uuid

from .local_lab import LocalResearchLab
from ..persistence import db
from ..control.state_machine import SessionMachine
from ..tools.terminal_task_runner import TerminalTaskRunner
from ..tools.guest_supervisor_client import KaliGuestSupervisorClient


class KaliBurpLab(LocalResearchLab):
    tool = "burp"

    def __init__(self, settings):
        super().__init__()
        root = Path(settings.db_path).resolve().parent
        marker = root / ".nova-acceptance"
        if (not root.is_relative_to(Path(tempfile.gettempdir()).resolve())
                or not root.name.startswith("nova-acceptance-") or marker.is_symlink()
                or not marker.is_file() or marker.read_text() != "isolated acceptance\n"
                or Path(settings.control_dir).resolve() != root / "control"):
            raise ValueError("Kali Burp acceptance requires an isolated acceptance DB/control profile")
        self.settings = settings
        self._stopped = False
        if any((Path(settings.control_dir)/name).exists() for name in ("EMERGENCY_GLOBAL","EMERGENCY","EMERGENCY_ALL")):
            raise ValueError("Emergency state prevents fixture setup")
        base = TerminalTaskRunner._build_default_supervisor_client()
        # Explicit private VMware interface; no wildcard/public listener.
        bind = os.environ.get("NOVA_AUTHORITY_BIND_HOST", "172.16.204.1")
        if not ipaddress.ip_address(bind).is_private:
            raise ValueError("Private authority interface required")
        self.client = KaliGuestSupervisorClient(vm_config=base._vm_config,
            cred_boundary=base._cred_boundary, guest_root="/tmp/nova-chat-burp-" + uuid.uuid4().hex,
            authority_bind_host=bind)
        self.sid = "s-fixture-" + uuid.uuid4().hex[:12]
        self.jid = "job-" + uuid.uuid4().hex
        self.counts_path = self.client._guest_jobs + "/counts.json"

    def start(self):
        self.client.deploy_artifacts()
        conn = db.connect(self.settings.db_path)
        try:
            machine = SessionMachine.create(conn, self.settings, self.sid, program="lab:owned-burp-fixture")
            if machine.kill_switch_engaged():
                raise ValueError("Emergency state prevents fixture setup")
            ready = self.client._guest_jobs + "/ready.json"
            self.client.start_job(conn=conn, session_id=self.sid, experiment_id="owned-fixture",
                tool_id="acceptance", action_type="fixture.setup", policy_hash="owned-fixture",
                program="nova-burp-fixture", job_id=self.jid,
                args=["--foreground", "--ready-file", ready, "--counts-file", self.counts_path,
                      "--path", "/", "--timeout", "600", "--max-requests", "10"])
            deadline = time.monotonic() + 15
            while True:
                try:
                    port = self.client.read_guest_json(ready)["port"]
                    break
                except Exception:
                    if time.monotonic() > deadline:
                        raise ValueError("Owned Kali fixture unavailable") from None
                    time.sleep(.1)
            super().start()  # Host-side owned program document; no target GET.
            self.target_url = f"http://127.0.0.1:{port}/"
            return self
        except Exception:
            try:
                self.client.cancel_job(self.jid, conn=conn, reason="owned setup failed")
            except Exception:
                pass
            raise
        finally:
            conn.close()

    def receipt(self):
        return self.client.read_guest_json(self.counts_path)

    def stop(self):
        if self._stopped:
            return
        super().stop()
        conn = db.connect(self.settings.db_path)
        try:
            self.client.cancel_job(self.jid, conn=conn, reason="owned packaged acceptance finished")
            self._stopped = True
        finally:
            conn.close()
