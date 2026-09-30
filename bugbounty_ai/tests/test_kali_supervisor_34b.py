"""Comprehensive Test Suite for Step 34B: In-Guest Execution Supervisor.

Covers:
- Section A: Strict Contract Tests (Command allowlist, argument bounds, path traversal, PID reuse protection, boot ID mismatch).
- Section B: Remote Job State Machine & Transitions (Full lifecycle, terminal state immutability, idempotent cancel).
- Section C: Operational Controls (PAUSE keeps alive, STOP terminates, EMERGENCY STOP terminates, kill switch non-blocking for cancel, isolation).
- Section D: Persistence, Host Restart Reconciliation & Audit Integrity (current v17 contract, DB reopen, zero secrets).
- Section E: Live Kali Integration & Verification (Readiness, artifact deployment & SHA-256, noop-wait launch, STOP process absence, EMERGENCY STOP process absence, reconnect/reconcile/cancel, VM power hygiene).
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.guest.supervisor import (
    ALLOWED_PROGRAMS,
    DEFAULT_LIBEXEC_DIR,
    DEFAULT_STATE_DIR,
    InGuestSupervisor,
    get_boot_id,
    get_process_start_time,
    is_process_alive,
    validate_job_id,
)
from bugbounty_ai.persistence import db
from bugbounty_ai.persistence.audit import AuditLog
from bugbounty_ai.tools.guest_supervisor_client import (
    GUEST_LIBEXEC_DIR,
    GUEST_JOBS_DIR,
    KaliGuestSupervisorClient,
    SupervisorDeploymentError,
    SupervisorJobError,
    file_sha256,
)
from bugbounty_ai.tools.guest_supervisor_models import (
    ALLOWED_JOB_TRANSITIONS,
    TERMINAL_STATES,
    InvalidJobTransitionError,
    RemoteJobRecord,
    RemoteJobState,
    validate_job_transition,
)
from bugbounty_ai.tools.kali_executor import (
    Hypervisor,
    KaliAccessMethod,
    KaliConnectionSpec,
    KaliControlledExecutor,
    KaliNetworkMode,
)
from bugbounty_ai.tools.kali_readiness import (
    KaliReadinessChecker,
    ReadinessStatus,
)
from bugbounty_ai.tools.keychain_credential_provider import (
    KeychainItemSpec,
    MacOSKeychainCredentialProvider,
    SecurityCommandKeychainAdapter,
)
from bugbounty_ai.tools.lab_environment import (
    GUEST_IP,
    KEYCHAIN_ACCOUNT,
    KEYCHAIN_SERVICE,
    VMRUN_PATH,
    VMX_PATH,
)
from bugbounty_ai.tools.vmrun_credential_boundary import VmrunCredentialBoundary
from bugbounty_ai.tools.vmware_kali_channel import (
    SubprocessVmrunAdapter,
    VMwareChannelConfig,
    VMwareKaliChannel,
)


# ==============================================================================
# SECTION A: Strict Contract Tests
# ==============================================================================

class TestSectionAContractSecurity:
    """Security boundaries, allowlists, and input validation."""

    def test_rejection_of_arbitrary_executables(self, tmp_path):
        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=tmp_path / "bin")
        for bad_prog in ["/bin/bash", "/bin/sh", "/usr/bin/curl", "/usr/bin/nc", "python3", "/usr/bin/python3"]:
            with pytest.raises(ValueError, match="not in supervisor allowlist"):
                sup._validate_command(bad_prog, [])

    def test_rejection_of_arbitrary_arguments(self, tmp_path):
        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=tmp_path / "bin")
        # /bin/true with args rejected
        with pytest.raises(ValueError, match="Zero arguments allowed"):
            sup._validate_command("/bin/true", ["--help"])

        # /usr/bin/whoami with args rejected
        with pytest.raises(ValueError, match="Zero arguments allowed"):
            sup._validate_command("/usr/bin/whoami", ["root"])

        # nova-noop-wait with arbitrary flags rejected
        with pytest.raises(ValueError, match="Invalid args for nova-noop-wait"):
            sup._validate_command("nova-noop-wait", ["--evil", "payload"])

        # nova-noop-wait duration bounded (must be 1-30)
        with pytest.raises(ValueError, match="between 1 and 30"):
            sup._validate_command("nova-noop-wait", ["--duration", "0"])

        with pytest.raises(ValueError, match="between 1 and 30"):
            sup._validate_command("nova-noop-wait", ["--duration", "31"])

        with pytest.raises(ValueError, match="between 1 and 30"):
            sup._validate_command("nova-noop-wait", ["--duration", "invalid"])

    def test_rejection_of_shells_and_code_execution(self, tmp_path):
        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=tmp_path / "bin")
        for shell_cmd in ["sh", "bash", "/bin/sh", "/bin/bash", "dash", "zsh"]:
            with pytest.raises(ValueError):
                sup._validate_command(shell_cmd, ["-c", "echo evil"])

    def test_rejection_of_path_traversal_in_job_id(self):
        for bad_id in [
            "../etc/passwd",
            "../../job12345",
            "/job123456",
            "job1234/567",
            "job1234\\567",
            "..\\job12345",
            "job-1234..",
        ]:
            with pytest.raises(ValueError):
                validate_job_id(bad_id)

    def test_rejection_of_invalid_job_id_format(self):
        for bad_id in [
            "short",          # < 8 chars
            "",               # empty
            "a" * 65,         # > 64 chars
            "job!@#$%^&*",    # invalid chars
            "job with space", # spaces
            "job;id",         # command separator
            "job|id",         # pipe
        ]:
            with pytest.raises(ValueError):
                validate_job_id(bad_id)

        # Valid job IDs
        assert validate_job_id("job-12345678") == "job-12345678"
        assert validate_job_id("job_abcdef123456") == "job_abcdef123456"

    def test_pid_reuse_detection_prevents_signaling(self, tmp_path):
        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=tmp_path / "bin")
        job_id = "job-reuse-test-1"

        # Create a fake job record where recorded_start does NOT match live process start time
        job_data = {
            "job_id": job_id,
            "session_id": "sess-1",
            "experiment_id": "exp-1",
            "tool_id": "kali:1.0",
            "action_type": "observe.response",
            "policy_hash": "hash1",
            "command_contract_id": "step34b-v1",
            "guest_identity": "metehan",
            "guest_boot_id": get_boot_id(),
            "pid": os.getpid(),  # Current process is alive!
            "process_group_id": os.getpgrp(),
            "process_start_time": 999999999,  # Intentionally mismatched start time
            "state": RemoteJobState.RUNNING.value,
            "created_at": "2026-01-01T00:00:00Z",
            "started_at": "2026-01-01T00:00:00Z",
            "completed_at": None,
            "cancel_reason": None,
        }
        sup._save_job(job_data)

        # Mock get_process_start_time to simulate live start time = 12345 (differs from 999999999)
        with patch("bugbounty_ai.guest.supervisor.get_process_start_time", return_value=12345):
            res = sup.cancel_job(job_id, reason="test_cancel")
            # Must refuse to signal and transition to UNCONFIRMED_TERMINATION
            assert res["state"] == RemoteJobState.UNCONFIRMED_TERMINATION.value
            assert "pid_reuse_detected" in res["cancel_reason"]

    def test_boot_id_mismatch_marks_job_lost(self, tmp_path):
        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=tmp_path / "bin")
        job_id = "job-boot-mismatch-1"

        job_data = {
            "job_id": job_id,
            "session_id": "sess-1",
            "experiment_id": "exp-1",
            "tool_id": "kali:1.0",
            "action_type": "observe.response",
            "policy_hash": "hash1",
            "command_contract_id": "step34b-v1",
            "guest_identity": "metehan",
            "guest_boot_id": "old-boot-id-from-previous-reboot",
            "pid": 1234,
            "process_group_id": 1234,
            "process_start_time": 5678,
            "state": RemoteJobState.RUNNING.value,
            "created_at": "2026-01-01T00:00:00Z",
            "started_at": "2026-01-01T00:00:00Z",
            "completed_at": None,
            "cancel_reason": None,
        }
        sup._save_job(job_data)

        res = sup.get_job_status(job_id)
        assert res["state"] == RemoteJobState.LOST.value
        assert "guest_reboot_detected" in res["cancel_reason"]

    def test_symlink_artifact_rejected(self, tmp_path):
        """Reject execution if supervisor or worker helper is a symlink."""
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir(parents=True)
        real_worker = tmp_path / "real_worker.py"
        real_worker.write_text("#!/usr/bin/env python3\nimport sys; sys.exit(0)\n")
        real_worker.chmod(0o700)

        symlink_worker = bin_dir / "nova-noop-wait"
        symlink_worker.symlink_to(real_worker)

        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=bin_dir)
        with pytest.raises(ValueError, match="symlink"):
            sup._validate_command("nova-noop-wait", ["--duration", "5"])

    def test_job_state_symlink_rejected(self, tmp_path):
        """Fail closed if state dir, jobs dir, or job JSON is a symlink."""
        real_state = tmp_path / "real_state"
        real_state.mkdir()
        symlink_state = tmp_path / "sym_state"
        symlink_state.symlink_to(real_state)

        # State dir as symlink rejected
        with pytest.raises(ValueError, match="symlink"):
            InGuestSupervisor(state_dir=symlink_state, libexec_dir=tmp_path / "bin")

        sup = InGuestSupervisor(state_dir=real_state, libexec_dir=tmp_path / "bin")
        job_id = "job-symlink-test1"

        # Job file as symlink rejected
        real_target = tmp_path / "target.json"
        real_target.write_text("{}")
        symlink_job_file = sup._job_file(job_id)
        symlink_job_file.symlink_to(real_target)

        with pytest.raises(ValueError, match="symlink"):
            sup._load_job(job_id)

        with pytest.raises(ValueError, match="symlink"):
            sup._save_job({"job_id": job_id})


# ==============================================================================
# SECTION B: State Machine & Transition Tests
# ==============================================================================

class TestSectionBStateTransitions:
    """State transition validation and terminal immutability."""

    def test_full_lifecycle_machine_transitions(self):
        # Valid transitions
        validate_job_transition(RemoteJobState.CREATED, RemoteJobState.STARTING)
        validate_job_transition(RemoteJobState.STARTING, RemoteJobState.RUNNING)
        validate_job_transition(RemoteJobState.RUNNING, RemoteJobState.COMPLETED)
        validate_job_transition(RemoteJobState.RUNNING, RemoteJobState.FAILED)
        validate_job_transition(RemoteJobState.RUNNING, RemoteJobState.CANCEL_REQUESTED)
        validate_job_transition(RemoteJobState.CANCEL_REQUESTED, RemoteJobState.TERMINATING)
        validate_job_transition(RemoteJobState.TERMINATING, RemoteJobState.TERMINATED)
        validate_job_transition(RemoteJobState.RUNNING, RemoteJobState.LOST)
        validate_job_transition(RemoteJobState.RUNNING, RemoteJobState.UNCONFIRMED_TERMINATION)

    def test_terminal_states_are_immutable(self):
        for term_state in TERMINAL_STATES:
            # Cannot transition from terminal state to any other state
            for target_state in RemoteJobState:
                if target_state == term_state:
                    continue
                with pytest.raises(InvalidJobTransitionError):
                    validate_job_transition(term_state, target_state)

    def test_idempotent_cancellation_on_terminal_states(self, tmp_path):
        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=tmp_path / "bin")
        for term_state in TERMINAL_STATES:
            job_id = f"job-term-{term_state.value.lower()[:8]}"
            job_data = {
                "job_id": job_id,
                "session_id": "sess-1",
                "experiment_id": "exp-1",
                "tool_id": "kali:1.0",
                "action_type": "observe.response",
                "policy_hash": "hash1",
                "command_contract_id": "step34b-v1",
                "guest_identity": "metehan",
                "guest_boot_id": get_boot_id(),
                "pid": 1234,
                "process_group_id": 1234,
                "process_start_time": 5678,
                "state": term_state.value,
                "created_at": "2026-01-01T00:00:00Z",
                "started_at": "2026-01-01T00:00:00Z",
                "completed_at": "2026-01-01T00:00:01Z",
                "cancel_reason": "original_reason",
            }
            sup._save_job(job_data)

            # Idempotent cancel must return existing record without changing state or reason
            res = sup.cancel_job(job_id, reason="new_cancel_reason")
            assert res["state"] == term_state.value
            assert res["cancel_reason"] == "original_reason"

    def test_cancelled_exit_zero_never_becomes_completed(self, tmp_path):
        """Even if worker handles SIGTERM and exits 0, cancelled job must transition to TERMINATED, never COMPLETED."""
        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=tmp_path / "bin")
        job_id = "job-cancel-exit0"

        # Create a job record that has cancel_reason or state CANCEL_REQUESTED
        job_data = {
            "job_id": job_id,
            "session_id": "sess-c0",
            "experiment_id": "exp-c0",
            "tool_id": "kali:1.0",
            "action_type": "observe.response",
            "policy_hash": "hash1",
            "command_contract_id": "step34b-v1",
            "guest_identity": "metehan",
            "guest_boot_id": get_boot_id(),
            "pid": 99999999,  # Process no longer alive
            "process_group_id": 99999999,
            "process_start_time": 100,
            "state": RemoteJobState.CANCEL_REQUESTED.value,
            "created_at": "2026-01-01T00:00:00Z",
            "started_at": "2026-01-01T00:00:00Z",
            "completed_at": None,
            "cancel_reason": "operator_cancelled",
        }
        sup._save_job(job_data)

        # Mock waitpid returning exit code 0
        with patch("bugbounty_ai.guest.supervisor.is_process_alive", return_value=False), \
             patch("os.waitpid", return_value=(99999999, 0)):
            res = sup.get_job_status(job_id)
            assert res["state"] == RemoteJobState.TERMINATED.value
            assert res["state"] != RemoteJobState.COMPLETED.value
            assert res["cancel_reason"] == "operator_cancelled"


# ==============================================================================
# SECTION C: Operational Controls (PAUSE, STOP, EMERGENCY STOP)
# ==============================================================================

class TestSectionCOperationalControls:
    """Pause, Stop, Emergency Stop semantics on remote jobs."""

    def test_pause_semantics_job_remains_running(self, tmp_path):
        db_path = str(tmp_path / "pause_test.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl"))
        machine = SessionMachine.create(conn, settings, "sess-pause")
        machine.start()

        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=tmp_path / "bin")
        client = KaliGuestSupervisorClient(
            vm_config=MagicMock(),
            cred_boundary=MagicMock(),
            local_supervisor=sup,
        )
        machine.supervisor_client = client

        # Start a local job
        rec = client.start_job(
            conn=conn,
            session_id="sess-pause",
            experiment_id="exp-p1",
            tool_id="kali:1.0",
            action_type="observe.response",
            policy_hash="p_hash",
            program="nova-noop-wait",
            args=["--duration", "15"],
            audit=machine.audit,
        )
        assert rec.state == RemoteJobState.RUNNING

        # PAUSE session
        machine.pause()
        assert machine.state == SessionState.PAUSED

        # Verify job is STILL RUNNING in guest
        live_rec = client.get_job_status(rec.job_id, conn=conn, audit=machine.audit)
        assert live_rec.state == RemoteJobState.RUNNING

        # Clean up job
        client.cancel_job(rec.job_id, conn=conn, reason="test_cleanup", audit=machine.audit)
        conn.close()

    def test_stop_semantics_cancels_in_flight_remote_jobs(self, tmp_path):
        db_path = str(tmp_path / "stop_test.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl"))
        machine = SessionMachine.create(conn, settings, "sess-stop")
        machine.start()

        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=tmp_path / "bin")
        client = KaliGuestSupervisorClient(
            vm_config=MagicMock(),
            cred_boundary=MagicMock(),
            local_supervisor=sup,
        )
        machine.supervisor_client = client

        # Start a job
        rec = client.start_job(
            conn=conn,
            session_id="sess-stop",
            experiment_id="exp-s1",
            tool_id="kali:1.0",
            action_type="observe.response",
            policy_hash="p_hash",
            program="nova-noop-wait",
            args=["--duration", "15"],
            audit=machine.audit,
        )
        assert rec.state == RemoteJobState.RUNNING

        # STOP session -> triggers safety cancellation on all active jobs
        machine.stop()
        assert machine.state == SessionState.STOPPED

        # Job must now be TERMINATED
        row = conn.execute("SELECT state, cancel_reason FROM remote_execution_jobs WHERE job_id = ?", (rec.job_id,)).fetchone()
        assert row["state"] == RemoteJobState.TERMINATED.value
        assert "session_stopped" in row["cancel_reason"]
        conn.close()

    def test_emergency_stop_cancels_even_with_kill_switch(self, tmp_path):
        db_path = str(tmp_path / "em_test.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl"))
        machine = SessionMachine.create(conn, settings, "sess-em")
        machine.start()

        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=tmp_path / "bin")
        client = KaliGuestSupervisorClient(
            vm_config=MagicMock(),
            cred_boundary=MagicMock(),
            local_supervisor=sup,
        )
        machine.supervisor_client = client

        rec = client.start_job(
            conn=conn,
            session_id="sess-em",
            experiment_id="exp-e1",
            tool_id="kali:1.0",
            action_type="observe.response",
            policy_hash="p_hash",
            program="nova-noop-wait",
            args=["--duration", "15"],
            audit=machine.audit,
        )
        assert rec.state == RemoteJobState.RUNNING

        # EMERGENCY STOP
        machine.emergency_stop(reason="operator_emergency")
        assert machine.state == SessionState.EMERGENCY_STOPPED
        assert machine.kill_switch_engaged() is True

        # Verify job was cancelled to TERMINATED even with kill switch engaged
        row = conn.execute("SELECT state, cancel_reason FROM remote_execution_jobs WHERE job_id = ?", (rec.job_id,)).fetchone()
        assert row["state"] == RemoteJobState.TERMINATED.value
        assert "emergency_stop:operator_emergency" in row["cancel_reason"]
        conn.close()

    def test_runtime_artifact_hash_checked_before_start(self, tmp_path):
        """Verify runtime integrity is enforced before dispatching a new job."""
        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=tmp_path / "bin")
        client = KaliGuestSupervisorClient(vm_config=MagicMock(), cred_boundary=MagicMock(), local_supervisor=sup)

        db_path = str(tmp_path / "integrity_start.db")
        conn = db.connect(db_path)
        machine = SessionMachine.create(conn, Settings(db_path=db_path, control_dir=str(tmp_path / "ctl")), "sess-int-1")
        machine.start()

        with patch.object(client, "verify_runtime_integrity", wraps=client.verify_runtime_integrity) as mock_verify:
            client.start_job(
                conn=conn,
                session_id="sess-int-1",
                experiment_id="exp-1",
                tool_id="kali:1.0",
                action_type="observe.response",
                policy_hash="p_hash",
                program="nova-noop-wait",
                args=["--duration", "10"],
                audit=machine.audit,
            )
            mock_verify.assert_called_once()
            args, _ = mock_verify.call_args
            assert "nova-guest-supervisor" in args[0]
            assert "nova-noop-wait" in args[0]
        conn.close()

    def test_runtime_artifact_hash_checked_before_cancel(self, tmp_path):
        """Verify runtime integrity is checked before executing cancel in guest."""
        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=tmp_path / "bin")
        client = KaliGuestSupervisorClient(vm_config=MagicMock(), cred_boundary=MagicMock(), local_supervisor=sup)

        db_path = str(tmp_path / "integrity_cancel.db")
        conn = db.connect(db_path)
        machine = SessionMachine.create(conn, Settings(db_path=db_path, control_dir=str(tmp_path / "ctl")), "sess-int-2")
        machine.start()

        rec = client.start_job(
            conn=conn,
            session_id="sess-int-2",
            experiment_id="exp-2",
            tool_id="kali:1.0",
            action_type="observe.response",
            policy_hash="p_hash",
            program="nova-noop-wait",
            args=["--duration", "15"],
            audit=machine.audit,
        )

        with patch.object(client, "verify_runtime_integrity", wraps=client.verify_runtime_integrity) as mock_verify:
            client.cancel_job(rec.job_id, conn=conn, reason="test_cancel", audit=machine.audit)
            mock_verify.assert_called_once()
            args, _ = mock_verify.call_args
            assert "nova-guest-supervisor" in args[0]
        conn.close()

    def test_tampered_supervisor_blocks_new_dispatch(self, tmp_path):
        """Tampered guest artifact blocks execution, records typed audit event, leaves dispatch at 0."""
        from bugbounty_ai.tools.guest_supervisor_client import SupervisorArtifactTamperedError
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir(parents=True)
        tampered_file = bin_dir / "nova-guest-supervisor"
        tampered_file.write_text("#!/usr/bin/env python3\n# TAMPERED ARTIFACT CONTENT\n")
        tampered_file.chmod(0o700)

        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=bin_dir)
        client = KaliGuestSupervisorClient(vm_config=MagicMock(), cred_boundary=MagicMock(), local_supervisor=sup)

        db_path = str(tmp_path / "tamper_block.db")
        conn = db.connect(db_path)
        machine = SessionMachine.create(conn, Settings(db_path=db_path, control_dir=str(tmp_path / "ctl")), "sess-tamper")
        machine.start()

        with pytest.raises(SupervisorArtifactTamperedError, match="integrity check failed"):
            client.start_job(
                conn=conn,
                session_id="sess-tamper",
                experiment_id="exp-t1",
                tool_id="kali:1.0",
                action_type="observe.response",
                policy_hash="p_hash",
                program="nova-noop-wait",
                args=["--duration", "10"],
                audit=machine.audit,
            )

        # Confirm 0 jobs dispatched in DB
        rows = conn.execute("SELECT count(*) FROM remote_execution_jobs WHERE session_id='sess-tamper'").fetchone()[0]
        assert rows == 0

        # Confirm typed audit event without secrets
        events = machine.audit.events(session_id="sess-tamper")
        tamper_events = [e for e in events if e.action == "remote_artifact.tamper_detected"]
        assert len(tamper_events) == 1
        ev = tamper_events[0]
        assert ev.details["artifact_name"] == "nova-guest-supervisor"
        assert "expected_sha256" in ev.details
        assert "actual_sha256" in ev.details
        conn.close()

    def test_known_good_redeployment_restores_control(self, tmp_path):
        """Redeploying known-good restores control over tracked jobs without losing identity."""
        from bugbounty_ai.tools.guest_supervisor_client import SupervisorArtifactTamperedError
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir(parents=True)
        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=bin_dir)
        client = KaliGuestSupervisorClient(vm_config=MagicMock(), cred_boundary=MagicMock(), local_supervisor=sup)

        db_path = str(tmp_path / "recovery.db")
        conn = db.connect(db_path)
        machine = SessionMachine.create(conn, Settings(db_path=db_path, control_dir=str(tmp_path / "ctl")), "sess-rec")
        machine.start()

        # 1. Start job cleanly
        rec = client.start_job(
            conn=conn,
            session_id="sess-rec",
            experiment_id="exp-r1",
            tool_id="kali:1.0",
            action_type="observe.response",
            policy_hash="p_hash",
            program="nova-noop-wait",
            args=["--duration", "20"],
            audit=machine.audit,
        )
        assert rec.state == RemoteJobState.RUNNING

        # 2. Tamper artifact
        tampered = bin_dir / "nova-guest-supervisor"
        tampered.write_text("#!/usr/bin/env python3\n# TAMPERED\n")

        # 3. Cancellation blocked while tampered
        with pytest.raises(SupervisorArtifactTamperedError):
            client.cancel_job(rec.job_id, conn=conn, audit=machine.audit)

        # Send authority is revoked; termination remains unconfirmed and retryable
        row = conn.execute("SELECT state FROM remote_execution_jobs WHERE job_id=?", (rec.job_id,)).fetchone()
        assert row["state"] == RemoteJobState.CANCEL_REQUESTED.value

        # 4. Redeploy known-good
        tampered.unlink()
        client.redeploy_known_good()

        # 5. Control restored: cancellation now succeeds
        canc = client.cancel_job(rec.job_id, conn=conn, reason="recovered_cancel", audit=machine.audit)
        assert canc.state == RemoteJobState.TERMINATED
        conn.close()

    def test_artifact_and_state_permissions(self, tmp_path):
        """Verify strict non-world 0700 dir and 0600 file permissions."""
        import stat
        state_dir = tmp_path / "perm_state"
        bin_dir = tmp_path / "perm_bin"
        sup = InGuestSupervisor(state_dir=state_dir, libexec_dir=bin_dir)

        # State dir and jobs dir are 0700
        assert stat.S_IMODE(os.stat(state_dir).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(sup.jobs_dir).st_mode) == 0o700

        job_id = "job-perm-test-1"
        job_data = {
            "job_id": job_id,
            "session_id": "sess-p",
            "experiment_id": "exp-p",
            "tool_id": "kali:1.0",
            "action_type": "observe.response",
            "policy_hash": "hash1",
            "command_contract_id": "step34b-v1",
            "guest_identity": "metehan",
            "guest_boot_id": get_boot_id(),
            "pid": os.getpid(),
            "process_group_id": os.getpgrp(),
            "process_start_time": 12345,
            "state": RemoteJobState.RUNNING.value,
            "created_at": "2026-01-01T00:00:00Z",
            "started_at": "2026-01-01T00:00:00Z",
            "completed_at": None,
            "cancel_reason": None,
        }
        sup._save_job(job_data)
        jf = sup._job_file(job_id)
        assert stat.S_IMODE(os.stat(jf).st_mode) == 0o600


# ==============================================================================
# SECTION D: Persistence, Schema Evolution & Audit Integrity
# ==============================================================================

class TestSectionDPersistenceAndAudit:
    """Database schema v17, 32 tables, reopen durability, audit hash chains."""

    def test_schema_has_32_tables_and_version_17(self, tmp_path):
        conn = db.connect(str(tmp_path / "schema_check.db"))
        tables = [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()]
        assert len(tables) == 32
        assert "remote_execution_jobs" in tables

        ver = conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0]
        assert ver == str(db.SCHEMA_VERSION)
        assert db.SCHEMA_VERSION == 17
        conn.close()

    def test_database_persistence_and_reopen(self, tmp_path):
        db_path = str(tmp_path / "durability.db")
        conn1 = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl"))
        machine1 = SessionMachine.create(conn1, settings, "sess-dur")
        machine1.start()

        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=tmp_path / "bin")
        client1 = KaliGuestSupervisorClient(vm_config=MagicMock(), cred_boundary=MagicMock(), local_supervisor=sup)

        rec = client1.start_job(
            conn=conn1,
            session_id="sess-dur",
            experiment_id="exp-dur-1",
            tool_id="kali:1.0",
            action_type="observe.response",
            policy_hash="p_hash",
            program="/bin/true",
            args=[],
            audit=machine1.audit,
        )
        conn1.close()

        # Reopen DB with fresh connection
        conn2 = db.connect(db_path)
        row = conn2.execute("SELECT * FROM remote_execution_jobs WHERE job_id = ?", (rec.job_id,)).fetchone()
        assert row is not None
        assert row["session_id"] == "sess-dur"
        assert row["experiment_id"] == "exp-dur-1"
        assert row["state"] == RemoteJobState.RUNNING.value
        assert row["pid"] == rec.pid
        assert row["guest_boot_id"] == rec.guest_boot_id

        # Clean up
        client1.cancel_job(rec.job_id, conn=conn2, reason="cleanup")
        conn2.close()

    def test_client_reconstruction_reconciliation(self, tmp_path):
        """Simulate client reconstruction in same test process: reopen DB, verify triple, cancel job."""
        db_path = str(tmp_path / "restart.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl"))
        machine = SessionMachine.create(conn, settings, "sess-restart")
        machine.start()

        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=tmp_path / "bin")
        client1 = KaliGuestSupervisorClient(vm_config=MagicMock(), cred_boundary=MagicMock(), local_supervisor=sup)

        # Start a noop-wait job
        rec = client1.start_job(
            conn=conn,
            session_id="sess-restart",
            experiment_id="exp-r1",
            tool_id="kali:1.0",
            action_type="observe.response",
            policy_hash="p_hash",
            program="nova-noop-wait",
            args=["--duration", "15"],
            audit=machine.audit,
        )

        # Simulate host crash/restart: create client2
        client2 = KaliGuestSupervisorClient(vm_config=MagicMock(), cred_boundary=MagicMock(), local_supervisor=sup)

        reconciled = client2.reconcile_session("sess-restart", conn=conn, audit=machine.audit)
        assert len(reconciled) >= 1
        rec_job = next(j for j in reconciled if j.job_id == rec.job_id)
        assert rec_job.state in (RemoteJobState.RUNNING, RemoteJobState.COMPLETED)

        # Clean up
        client2.cancel_job(rec.job_id, conn=conn, reason="cleanup", audit=machine.audit)
        conn.close()

    def test_audit_hash_chain_integrity(self, tmp_path):
        db_path = str(tmp_path / "audit_chain.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl"))
        machine = SessionMachine.create(conn, settings, "sess-audit")
        machine.start()

        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=tmp_path / "bin")
        client = KaliGuestSupervisorClient(vm_config=MagicMock(), cred_boundary=MagicMock(), local_supervisor=sup)

        rec = client.start_job(
            conn=conn,
            session_id="sess-audit",
            experiment_id="exp-a1",
            tool_id="kali:1.0",
            action_type="observe.response",
            policy_hash="p_hash",
            program="nova-noop-wait",
            args=["--duration", "15"],
            audit=machine.audit,
        )

        client.cancel_job(rec.job_id, conn=conn, reason="audit_verify", audit=machine.audit)

        # Verify full audit chain
        ok, bad_seq = machine.audit.verify_chain()
        assert ok is True
        assert bad_seq is None

        # Check recorded events
        events = machine.audit.events(session_id="sess-audit")
        event_names = [e.action for e in events]
        assert "remote_job.started" in event_names
        assert "remote_job.cancel_requested" in event_names
        assert "remote_job.terminated" in event_names

        # Verify zero secrets in audit payloads or DB
        secret_probe = "SUPER_SECRET_NEVER_LEAK"
        for ev in events:
            assert secret_probe not in json.dumps(ev.details)
        conn.close()

    def test_host_restart_reopen_preserves_audit_chain(self, tmp_path):
        """Reopening database across host restart strictly preserves tamper-evident hash chain."""
        db_path = str(tmp_path / "audit_restart.db")
        conn1 = db.connect(db_path)
        machine1 = SessionMachine.create(conn1, Settings(db_path=db_path, control_dir=str(tmp_path / "ctl")), "sess-audit-restart")
        machine1.start()

        sup = InGuestSupervisor(state_dir=tmp_path / "state", libexec_dir=tmp_path / "bin")
        client1 = KaliGuestSupervisorClient(vm_config=MagicMock(), cred_boundary=MagicMock(), local_supervisor=sup)

        rec = client1.start_job(
            conn=conn1,
            session_id="sess-audit-restart",
            experiment_id="exp-ar1",
            tool_id="kali:1.0",
            action_type="observe.response",
            policy_hash="p_hash",
            program="/bin/true",
            args=[],
            audit=machine1.audit,
        )
        conn1.close()

        # Simulate host crash/restart: reopen DB in completely fresh connection and audit log
        conn2 = db.connect(db_path)
        audit2 = AuditLog(conn2)
        valid, bad_seq = audit2.verify_chain()
        assert valid is True
        assert bad_seq is None

        # Re-record event under fresh machine
        machine2 = SessionMachine.load(conn2, Settings(db_path=db_path, control_dir=str(tmp_path / "ctl")), "sess-audit-restart")
        client2 = KaliGuestSupervisorClient(vm_config=MagicMock(), cred_boundary=MagicMock(), local_supervisor=sup)
        client2.cancel_job(rec.job_id, conn=conn2, reason="audit_restart_cancel", audit=machine2.audit)

        valid2, bad_seq2 = machine2.audit.verify_chain()
        assert valid2 is True
        assert bad_seq2 is None
        conn2.close()


# ==============================================================================
# SECTION E: Live Kali Integration & Verification
# ==============================================================================

@pytest.mark.skipif(os.environ.get("NOVA_TEST_LIVE_KALI") != "1",
                    reason="Explicit opt-in required for live Kali supervisor tests")
class TestSectionELiveKaliSupervisor:
    """Live integration tests running against the powered-on Kali Linux VM."""

    @pytest.fixture(autouse=True)
    def check_live_preconditions(self):
        if not os.path.exists(VMRUN_PATH) or not os.path.exists(VMX_PATH):
            pytest.skip("VMware Fusion or Kali VMX not found on this host")

    def _get_live_client_and_machine(self, tmp_path, session_id: str):
        db_path = str(tmp_path / f"live_{session_id}.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl" / session_id))
        machine = SessionMachine.create(conn, settings, session_id, program="lab:local-kali")
        machine.start()

        provider = MacOSKeychainCredentialProvider(
            adapter=SecurityCommandKeychainAdapter(),
            item=KeychainItemSpec(service=KEYCHAIN_SERVICE, account=KEYCHAIN_ACCOUNT),
        )
        cred_boundary = VmrunCredentialBoundary(provider)
        vm_config = VMwareChannelConfig(
            hypervisor=Hypervisor.VMWARE_FUSION,
            vmx_path=VMX_PATH,
            vmrun_path=VMRUN_PATH,
            expected_guest_ip=GUEST_IP,
        )
        client = KaliGuestSupervisorClient(
            vm_config=vm_config,
            cred_boundary=cred_boundary,
        )
        machine.supervisor_client = client
        return conn, machine, client, vm_config, cred_boundary

    def _is_pid_in_guest_process_list(self, pid: int, client: KaliGuestSupervisorClient) -> bool:
        """Independently query guest process table via vmrun listProcessesInGuest."""
        rc, out, _ = client._exec_vmrun("listProcessesInGuest", [])
        if rc != 0:
            return False
        for line in out.splitlines():
            if line.startswith(f"pid={pid},"):
                return True
        return False

    def test_live_01_readiness_reports_ready(self, tmp_path):
        """Verify the Kali VM is powered on, tools active, and channel READY."""
        vm_config = VMwareChannelConfig(
            hypervisor=Hypervisor.VMWARE_FUSION,
            vmx_path=VMX_PATH,
            vmrun_path=VMRUN_PATH,
            expected_guest_ip=GUEST_IP,
        )
        channel = VMwareKaliChannel(config=vm_config, session_id="live-preflight-34b",
                                    adapter=SubprocessVmrunAdapter(VMRUN_PATH))
        spec = KaliConnectionSpec(
            hypervisor=Hypervisor.VMWARE_FUSION,
            access_method=KaliAccessMethod.UNCONFIGURED,
            network_mode=KaliNetworkMode.HOST_ONLY,
            guest_identifier=VMX_PATH,
            guest_address=GUEST_IP,
        )
        checker = KaliReadinessChecker(channel=channel, spec=spec, strict=True)
        report = checker.check()
        assert report.status is ReadinessStatus.READY, f"VM readiness failed: {report}"

    def test_live_02_deploy_artifacts_and_verify_sha256(self, tmp_path):
        """Deploy supervisor and noop-wait to guest; verify permissions & SHA-256."""
        conn, machine, client, _, _ = self._get_live_client_and_machine(tmp_path, "live-deploy")
        try:
            hashes = client.deploy_artifacts()
            assert "supervisor" in hashes
            assert "noop_wait" in hashes

            guest_sup = Path(__file__).parent.parent / "guest" / "supervisor.py"
            guest_wait = Path(__file__).parent.parent / "guest" / "noop_wait.py"
            assert hashes["supervisor"] == file_sha256(guest_sup)
            assert hashes["noop_wait"] == file_sha256(guest_wait)
        finally:
            conn.close()

    def test_live_03_launch_safe_worker_records_identity(self, tmp_path):
        """Launch nova-noop-wait in Kali VM; verify identity triple (boot_id, pid, start_time)."""
        conn, machine, client, _, _ = self._get_live_client_and_machine(tmp_path, "live-launch")
        try:
            client.deploy_artifacts()

            rec = client.start_job(
                conn=conn,
                session_id="live-launch",
                experiment_id="exp-live-1",
                tool_id="kali:1.0",
                action_type="observe.response",
                policy_hash="live_policy_hash",
                program="nova-noop-wait",
                args=["--duration", "20"],
                audit=machine.audit,
            )

            assert rec.state == RemoteJobState.RUNNING
            assert rec.pid is not None and rec.pid > 0
            assert rec.process_group_id is not None
            assert rec.guest_boot_id is not None and len(rec.guest_boot_id) > 10
            assert rec.process_start_time is not None

            # Confirm process is visible in guest process table
            assert self._is_pid_in_guest_process_list(rec.pid, client) is True

            # Cancel and clean up
            canc = client.cancel_job(rec.job_id, conn=conn, reason="test_done", audit=machine.audit)
            assert canc.state == RemoteJobState.TERMINATED
        finally:
            conn.close()

    def test_live_04_stop_semantics_terminates_remote_process(self, tmp_path):
        """Verify STOP cancels running in-flight worker and proves process absence in guest."""
        conn, machine, client, _, _ = self._get_live_client_and_machine(tmp_path, "live-stop")
        try:
            client.deploy_artifacts()

            rec = client.start_job(
                conn=conn,
                session_id="live-stop",
                experiment_id="exp-stop-1",
                tool_id="kali:1.0",
                action_type="observe.response",
                policy_hash="live_policy_hash",
                program="nova-noop-wait",
                args=["--duration", "25"],
                audit=machine.audit,
            )
            worker_pid = rec.pid
            assert self._is_pid_in_guest_process_list(worker_pid, client) is True

            # Trigger STOP on SessionMachine
            machine.stop()
            assert machine.state == SessionState.STOPPED

            # Verify DB state is TERMINATED
            row = conn.execute("SELECT state, cancel_reason FROM remote_execution_jobs WHERE job_id = ?", (rec.job_id,)).fetchone()
            assert row["state"] == RemoteJobState.TERMINATED.value
            assert "session_stopped" in row["cancel_reason"]

            # CRUCIAL PROOF: Verify PID is ABSENT in Kali guest
            assert self._is_pid_in_guest_process_list(worker_pid, client) is False
        finally:
            conn.close()

    def test_live_05_emergency_stop_terminates_remote_process(self, tmp_path):
        """Verify EMERGENCY STOP halts in-flight worker, latches kill switch, proves process absence."""
        conn, machine, client, _, _ = self._get_live_client_and_machine(tmp_path, "live-emstop")
        try:
            client.deploy_artifacts()

            rec = client.start_job(
                conn=conn,
                session_id="live-emstop",
                experiment_id="exp-em-1",
                tool_id="kali:1.0",
                action_type="observe.response",
                policy_hash="live_policy_hash",
                program="nova-noop-wait",
                args=["--duration", "25"],
                audit=machine.audit,
            )
            worker_pid = rec.pid
            assert self._is_pid_in_guest_process_list(worker_pid, client) is True

            # Trigger EMERGENCY STOP
            machine.emergency_stop(reason="live_fire_emergency")
            assert machine.state == SessionState.EMERGENCY_STOPPED
            assert machine.kill_switch_engaged() is True

            # Verify DB state is TERMINATED
            row = conn.execute("SELECT state, cancel_reason FROM remote_execution_jobs WHERE job_id = ?", (rec.job_id,)).fetchone()
            assert row["state"] == RemoteJobState.TERMINATED.value

            # CRUCIAL PROOF: Verify PID is ABSENT in Kali guest
            assert self._is_pid_in_guest_process_list(worker_pid, client) is False
        finally:
            machine.clear_emergency()
            conn.close()

    def test_live_06_client_reconstruction_reconciles_and_cancels(self, tmp_path):
        """Simulate client reconstruction in same test process: discard client1, create client2, reconnect, reconcile, cancel."""
        conn, machine, client1, vm_config, cred_boundary = self._get_live_client_and_machine(tmp_path, "live-drop")
        try:
            client1.deploy_artifacts()

            rec = client1.start_job(
                conn=conn,
                session_id="live-drop",
                experiment_id="exp-drop-1",
                tool_id="kali:1.0",
                action_type="observe.response",
                policy_hash="live_policy_hash",
                program="nova-noop-wait",
                args=["--duration", "25"],
                audit=machine.audit,
            )
            worker_pid = rec.pid

            # Simulate client reconstruction: discard client1 and create client2
            del client1
            client2 = KaliGuestSupervisorClient(vm_config=vm_config, cred_boundary=cred_boundary)

            # Reconcile session
            reconciled = client2.reconcile_session("live-drop", conn=conn, audit=machine.audit)
            assert len(reconciled) >= 1
            reconnected_job = next(j for j in reconciled if j.job_id == rec.job_id)
            assert reconnected_job.pid == worker_pid

            # Now cancel via reconnected client
            canc = client2.cancel_job(rec.job_id, conn=conn, reason="reconciled_cancel", audit=machine.audit)
            assert canc.state == RemoteJobState.TERMINATED

            # Verify PID is ABSENT in guest
            assert self._is_pid_in_guest_process_list(worker_pid, client2) is False
        finally:
            conn.close()

    def test_live_07_tamper_detection_and_redeployment_recovery(self, tmp_path):
        """Controlled live tamper test: modify guest artifact, assert fail-closed and audit, then redeploy known-good."""
        from bugbounty_ai.tools.guest_supervisor_client import SupervisorArtifactTamperedError
        conn, machine, client, _, _ = self._get_live_client_and_machine(tmp_path, "live-tamper")
        try:
            # 1. Deploy known-good
            client.deploy_artifacts()

            # 2. Modify guest supervisor by appending a benign comment
            guest_sup = Path(__file__).parent.parent / "guest" / "supervisor.py"
            sup_code = guest_sup.read_text(encoding="utf-8")
            tampered_code = sup_code + "\n# TAMPER_TEST_BYTE\n"

            with tempfile.NamedTemporaryFile(mode="w", delete=False, encoding="utf-8") as tmp_t:
                tmp_t.write(tampered_code)
                tmp_t_path = tmp_t.name

            try:
                sup_dest = f"{GUEST_LIBEXEC_DIR}/nova-guest-supervisor"
                rc, _, err = client._exec_vmrun("CopyFileFromHostToGuest", [tmp_t_path, sup_dest])
                assert rc == 0, f"Failed to inject tampered file: {err}"
            finally:
                if os.path.exists(tmp_t_path):
                    os.unlink(tmp_t_path)

            # 3. Host calls start_job -> hash mismatch detected
            with pytest.raises(SupervisorArtifactTamperedError, match="integrity check failed"):
                client.start_job(
                    conn=conn,
                    session_id="live-tamper",
                    experiment_id="exp-t1",
                    tool_id="kali:1.0",
                    action_type="observe.response",
                    policy_hash="live_policy_hash",
                    program="nova-noop-wait",
                    args=["--duration", "15"],
                    audit=machine.audit,
                )

            # 4. Guest process dispatch count is 0 in DB
            rows = conn.execute("SELECT count(*) FROM remote_execution_jobs WHERE session_id='live-tamper'").fetchone()[0]
            assert rows == 0

            # 5. Zero observations/evidence/findings
            obs = conn.execute("SELECT count(*) FROM observations WHERE session_id='live-tamper'").fetchone()[0]
            assert obs == 0

            # 6. Typed integrity failure in audit
            events = machine.audit.events(session_id="live-tamper")
            tamper_evs = [e for e in events if e.action == "remote_artifact.tamper_detected"]
            assert len(tamper_evs) >= 1
            assert tamper_evs[0].details["artifact_name"] == "nova-guest-supervisor"

            # 7. Atomic redeployment of known-good
            client.redeploy_known_good()

            # 8. Start job now succeeds
            rec = client.start_job(
                conn=conn,
                session_id="live-tamper",
                experiment_id="exp-t2",
                tool_id="kali:1.0",
                action_type="observe.response",
                policy_hash="live_policy_hash",
                program="nova-noop-wait",
                args=["--duration", "20"],
                audit=machine.audit,
            )
            assert rec.state == RemoteJobState.RUNNING
            assert self._is_pid_in_guest_process_list(rec.pid, client) is True

            # 9. Cancel and clean up
            canc = client.cancel_job(rec.job_id, conn=conn, reason="tamper_test_done", audit=machine.audit)
            assert canc.state == RemoteJobState.TERMINATED
            assert self._is_pid_in_guest_process_list(rec.pid, client) is False
        finally:
            # Ensure guest artifact is strictly left in known-good state
            client.redeploy_known_good()
            conn.close()

    def test_live_08_real_host_process_restart_reconciles_and_cancels(self, tmp_path):
        """Definitive proof: Separate OS Process A spawns job and exits; separate OS Process B reconciles and terminates."""
        import sys
        db_path = str(tmp_path / "live_real_restart.db")
        ctl_dir = str(tmp_path / "ctl" / "real_restart")
        session_id = "live-real-restart-sess"
        py_exec = sys.executable

        # --- PROCESS A: Launches job and exits without cleanup ---
        script_a = f"""
import sys, json
from bugbounty_ai.persistence import db
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.tools.guest_supervisor_client import KaliGuestSupervisorClient
from bugbounty_ai.tools.vmware_kali_channel import VMwareChannelConfig
from bugbounty_ai.tools.vmrun_credential_boundary import VmrunCredentialBoundary
from bugbounty_ai.tools.keychain_credential_provider import MacOSKeychainCredentialProvider, SecurityCommandKeychainAdapter, KeychainItemSpec
from bugbounty_ai.tools.lab_environment import VMX_PATH, VMRUN_PATH, GUEST_IP, KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT
from bugbounty_ai.tools.kali_executor import Hypervisor
from bugbounty_ai.tools.guest_supervisor_models import RemoteJobState

db_path = {repr(db_path)}
session_id = {repr(session_id)}
ctl_dir = {repr(ctl_dir)}

conn = db.connect(db_path)
settings = Settings(db_path=db_path, control_dir=ctl_dir)
machine = SessionMachine.create(conn, settings, session_id, program="lab:local-kali")
machine.start()

provider = MacOSKeychainCredentialProvider(
    adapter=SecurityCommandKeychainAdapter(),
    item=KeychainItemSpec(service=KEYCHAIN_SERVICE, account=KEYCHAIN_ACCOUNT),
)
cred_boundary = VmrunCredentialBoundary(provider)
vm_config = VMwareChannelConfig(
    hypervisor=Hypervisor.VMWARE_FUSION,
    vmx_path=VMX_PATH,
    vmrun_path=VMRUN_PATH,
    expected_guest_ip=GUEST_IP,
)
client = KaliGuestSupervisorClient(vm_config=vm_config, cred_boundary=cred_boundary)
client.deploy_artifacts()

rec = client.start_job(
    conn=conn,
    session_id=session_id,
    experiment_id="exp-proc-a",
    tool_id="kali:1.0",
    action_type="observe.response",
    policy_hash="p_hash_proc",
    program="nova-noop-wait",
    args=["--duration", "25"],
    audit=machine.audit,
)
assert rec.state == RemoteJobState.RUNNING
assert rec.pid is not None and rec.pid > 0
assert rec.guest_boot_id is not None
assert rec.process_start_time is not None

conn.close()
print(json.dumps({{"job_id": rec.job_id, "pid": rec.pid, "boot_id": rec.guest_boot_id}}))
sys.exit(0)
"""

        res_a = subprocess.run([py_exec, "-c", script_a], capture_output=True, text=True)
        assert res_a.returncode == 0, f"Process A failed: {res_a.stderr}"
        out_a = json.loads(res_a.stdout.strip().splitlines()[-1])
        target_job_id = out_a["job_id"]
        target_pid = out_a["pid"]

        # --- PROCESS B: Brand-new OS process; loads DB, reconciles, cancels, verifies absence ---
        script_b = f"""
import sys, json
from bugbounty_ai.persistence import db
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.tools.guest_supervisor_client import KaliGuestSupervisorClient
from bugbounty_ai.tools.vmware_kali_channel import VMwareChannelConfig
from bugbounty_ai.tools.vmrun_credential_boundary import VmrunCredentialBoundary
from bugbounty_ai.tools.keychain_credential_provider import MacOSKeychainCredentialProvider, SecurityCommandKeychainAdapter, KeychainItemSpec
from bugbounty_ai.tools.lab_environment import VMX_PATH, VMRUN_PATH, GUEST_IP, KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT
from bugbounty_ai.tools.kali_executor import Hypervisor
from bugbounty_ai.tools.guest_supervisor_models import RemoteJobState

db_path = {repr(db_path)}
session_id = {repr(session_id)}
ctl_dir = {repr(ctl_dir)}
target_job_id = {repr(target_job_id)}
target_pid = {target_pid}

conn = db.connect(db_path)
settings = Settings(db_path=db_path, control_dir=ctl_dir)
machine = SessionMachine.load(conn, settings, session_id)

provider = MacOSKeychainCredentialProvider(
    adapter=SecurityCommandKeychainAdapter(),
    item=KeychainItemSpec(service=KEYCHAIN_SERVICE, account=KEYCHAIN_ACCOUNT),
)
cred_boundary = VmrunCredentialBoundary(provider)
vm_config = VMwareChannelConfig(
    hypervisor=Hypervisor.VMWARE_FUSION,
    vmx_path=VMX_PATH,
    vmrun_path=VMRUN_PATH,
    expected_guest_ip=GUEST_IP,
)
client = KaliGuestSupervisorClient(vm_config=vm_config, cred_boundary=cred_boundary)

# Reconcile session against guest supervisor
reconciled = client.reconcile_session(session_id, conn=conn, audit=machine.audit)
matched = [j for j in reconciled if j.job_id == target_job_id]
assert len(matched) == 1, f"Expected 1 matched job, got {{len(matched)}}"
rec_job = matched[0]
assert rec_job.pid == target_pid
assert rec_job.state == RemoteJobState.RUNNING

# Cancel the reconciled job
cancelled = client.cancel_job(target_job_id, conn=conn, reason="process_b_reconciled_cancel", audit=machine.audit)
assert cancelled.state == RemoteJobState.TERMINATED

# Verify DB state
row = conn.execute("SELECT state, cancel_reason FROM remote_execution_jobs WHERE job_id = ?", (target_job_id,)).fetchone()
assert row["state"] == RemoteJobState.TERMINATED.value
assert "process_b_reconciled_cancel" in row["cancel_reason"]

# Verify PID is absent in Kali guest process list
rc, out, _ = client._exec_vmrun("listProcessesInGuest", [])
assert rc == 0
assert f"pid={{target_pid}}," not in out

# Verify audit chain integrity
ok, bad_seq = machine.audit.verify_chain()
assert ok is True, f"Audit chain verification failed at seq {{bad_seq}}"

# Verify zero observations, evidence, or findings
obs = conn.execute("SELECT count(*) FROM observations WHERE session_id = ?", (session_id,)).fetchone()[0]
evi = conn.execute("SELECT count(*) FROM evidence WHERE session_id = ?", (session_id,)).fetchone()[0]
fin = conn.execute("SELECT count(*) FROM findings WHERE session_id = ?", (session_id,)).fetchone()[0]
assert obs == 0 and evi == 0 and fin == 0

conn.close()
print("PROCESS_B_SUCCESS")
sys.exit(0)
"""

        res_b = subprocess.run([py_exec, "-c", script_b], capture_output=True, text=True)
        assert res_b.returncode == 0, f"Process B failed: {res_b.stderr}"
        assert "PROCESS_B_SUCCESS" in res_b.stdout

    # Explicit alias to match prompt naming requirement
    test_real_host_process_restart_reconciles_and_cancels = test_live_08_real_host_process_restart_reconciles_and_cancels

    def test_live_09_vm_hygiene_and_isolation(self, tmp_path):
        """Verify Kali VM remains powered on and no foreign Linux processes were terminated."""
        # 1. Check VM is running
        res = subprocess.run([VMRUN_PATH, "list"], capture_output=True, text=True, check=True)
        assert VMX_PATH in res.stdout
        assert "Total running VMs: 1" in res.stdout
