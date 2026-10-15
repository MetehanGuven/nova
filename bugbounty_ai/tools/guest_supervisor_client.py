"""Host-Side Client for In-Guest Execution Supervisor (Step 34B).

Manages deployment, process-group lifecycle tracking, cancellation,
and state reconciliation across the VMware boundary.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
import uuid
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from ..core.actors import Actor, utc_now_iso
from ..guest.supervisor import InGuestSupervisor
from .guest_actions import GuestOperationKind
from .guest_execution_preparation import PreparedGuestExecution
from .guest_supervisor_models import (
    ALLOWED_JOB_TRANSITIONS,
    TERMINAL_STATES,
    ArtifactVerificationResult,
    GuestArtifactManifest,
    InvalidJobTransitionError,
    RemoteJobRecord,
    RemoteJobState,
    validate_job_transition,
)
from .vmrun_credential_boundary import VmrunCredentialBoundary
from .vmware_kali_channel import VMwareChannelConfig


class SupervisorError(RuntimeError):
    """Base error for supervisor client operations."""


class SupervisorDeploymentError(SupervisorError):
    """Failed to deploy or verify supervisor artifacts."""


class SupervisorJobError(SupervisorError):
    """Failed to manage remote execution job."""


class SupervisorArtifactTamperedError(SupervisorError):
    """Guest supervisor or worker artifact SHA-256 does not match authoritative manifest."""


GUEST_LIBEXEC_DIR = "/home/metehan/.local/libexec/nova"
GUEST_STATE_DIR = "/home/metehan/.local/state/nova"
GUEST_JOBS_DIR = f"{GUEST_STATE_DIR}/jobs"


def file_sha256(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def get_authoritative_manifests() -> dict[str, GuestArtifactManifest]:
    """Authoritative manifest sourced strictly from host repository artifacts."""
    guest_dir = Path(__file__).parent.parent / "guest"
    tools_dir = Path(__file__).parent
    sup_host = guest_dir / "supervisor.py"
    wait_host = guest_dir / "noop_wait.py"
    burp_client_host = guest_dir / "burp_client.py"
    burp_fixture_host = guest_dir / "burp_fixture.py"
    burp_probe_host = guest_dir / "burp_probe.py"
    terminal_exec_host = guest_dir / "terminal_exec.py"

    sup_hash = file_sha256(sup_host) if sup_host.is_file() else ""
    wait_hash = file_sha256(wait_host) if wait_host.is_file() else ""
    client_hash = file_sha256(burp_client_host) if burp_client_host.is_file() else ""
    fixture_hash = file_sha256(burp_fixture_host) if burp_fixture_host.is_file() else ""
    probe_hash = file_sha256(burp_probe_host) if burp_probe_host.is_file() else ""
    terminal_hash = file_sha256(terminal_exec_host) if terminal_exec_host.is_file() else ""

    return {
        "account_evidence.py": GuestArtifactManifest(artifact_name="account_evidence.py", artifact_version="75.1",
            expected_sha256=file_sha256(guest_dir / "account_evidence.py"), expected_path=f"{GUEST_LIBEXEC_DIR}/account_evidence.py", command_contract_id="account-v2"),
        "nova-browser-client": GuestArtifactManifest(artifact_name="nova-browser-client", artifact_version="74.1",
            expected_sha256=file_sha256(guest_dir / "browser_client.py"), expected_path=f"{GUEST_LIBEXEC_DIR}/nova-browser-client", command_contract_id="browser-single-v1"),
        "cdp_client.py": GuestArtifactManifest(artifact_name="cdp_client.py", artifact_version="74.1",
            expected_sha256=file_sha256(guest_dir / "cdp_client.py"), expected_path=f"{GUEST_LIBEXEC_DIR}/cdp_client.py", command_contract_id="browser-single-v1"),
        "send_authority_client.py": GuestArtifactManifest(artifact_name="send_authority_client.py", artifact_version="45.1",
            expected_sha256=file_sha256(guest_dir / "send_authority_client.py"), expected_path=f"{GUEST_LIBEXEC_DIR}/send_authority_client.py", command_contract_id="step45-v1"),
        "burp_envelope.py": GuestArtifactManifest(artifact_name="burp_envelope.py", artifact_version="45.1",
            expected_sha256=file_sha256(tools_dir / "burp_envelope.py"), expected_path=f"{GUEST_LIBEXEC_DIR}/burp_envelope.py", command_contract_id="step45-v1"),
        "nova-guest-supervisor": GuestArtifactManifest(
            artifact_name="nova-guest-supervisor",
            artifact_version="34b.1",
            expected_sha256=sup_hash,
            expected_path=f"{GUEST_LIBEXEC_DIR}/nova-guest-supervisor",
            command_contract_id="step34b-v1",
        ),
        "nova-noop-wait": GuestArtifactManifest(
            artifact_name="nova-noop-wait",
            artifact_version="34b.1",
            expected_sha256=wait_hash,
            expected_path=f"{GUEST_LIBEXEC_DIR}/nova-noop-wait",
            command_contract_id="step34b-v1",
        ),
        "nova-burp-client": GuestArtifactManifest(
            artifact_name="nova-burp-client",
            artifact_version="35a.1",
            expected_sha256=client_hash,
            expected_path=f"{GUEST_LIBEXEC_DIR}/nova-burp-client",
            command_contract_id="step35a-v1",
        ),
        "nova-burp-fixture": GuestArtifactManifest(
            artifact_name="nova-burp-fixture",
            artifact_version="35a.1",
            expected_sha256=fixture_hash,
            expected_path=f"{GUEST_LIBEXEC_DIR}/nova-burp-fixture",
            command_contract_id="step35a-v1",
        ),
        "nova-burp-probe": GuestArtifactManifest(
            artifact_name="nova-burp-probe",
            artifact_version="35a.1",
            expected_sha256=probe_hash,
            expected_path=f"{GUEST_LIBEXEC_DIR}/nova-burp-probe",
            command_contract_id="step35a-v1",
        ),
        "nova-terminal-exec": GuestArtifactManifest(
            artifact_name="nova-terminal-exec",
            artifact_version="36.1",
            expected_sha256=terminal_hash,
            expected_path=f"{GUEST_LIBEXEC_DIR}/nova-terminal-exec",
            command_contract_id="step36-v1",
        ),
    }


class KaliGuestSupervisorClient:
    """Host-side manager interfacing with the guest supervisor."""

    def __init__(
        self,
        *,
        vm_config: VMwareChannelConfig,
        cred_boundary: VmrunCredentialBoundary,
        runner: Any = None,
        local_supervisor: InGuestSupervisor | None = None,
        guest_root: str | None = None,
        authority_bind_host: str | None = None,
    ) -> None:
        self._vm_config = vm_config
        self._cred_boundary = cred_boundary
        self._runner = runner
        self._local_supervisor = local_supervisor  # Used for simulated/direct testing
        if guest_root is not None and not re.fullmatch(r"/tmp/nova-[a-z0-9-]{8,80}", guest_root):
            raise SupervisorJobError("Isolated guest root must be an owned /tmp/nova-* path")
        self.guest_root = guest_root
        self.authority_bind_host = authority_bind_host
        self._guest_libexec = guest_root + "/libexec" if guest_root else GUEST_LIBEXEC_DIR
        self._guest_state = guest_root + "/state" if guest_root else GUEST_STATE_DIR
        self._guest_jobs = self._guest_state + "/jobs"

    def _manifests(self):
        return {name: replace(manifest, expected_path=self._guest_libexec + "/" + Path(manifest.expected_path).name)
                for name, manifest in get_authoritative_manifests().items()}

    def _supervisor_args(self, *args):
        return (["--state-dir", self._guest_state, "--libexec-dir", self._guest_libexec] if self.guest_root else []) + list(args)

    def copy_to_guest(self, host_path, guest_path, *, atomic=False):
        if not str(guest_path).startswith(self._guest_state + "/"):
            raise SupervisorJobError("Copy outside owned job state")
        delivered = str(guest_path) + ".pending-" + uuid.uuid4().hex if atomic else str(guest_path)
        rc, _, _ = self._exec_vmrun("CopyFileFromHostToGuest", [str(host_path), delivered])
        if rc:
            raise SupervisorJobError("Guest file delivery failed")
        if atomic:
            # One guest invocation keeps permission hardening before publication
            # without spending another VMware round trip on activation delivery.
            code = ("import os,stat; src=" + repr(delivered) + "; dst=" + repr(str(guest_path)) + "; "
                    "fd=os.open(src,os.O_RDONLY|os.O_NOFOLLOW); s=os.fstat(fd); "
                    "assert stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid(); "
                    "os.fchmod(fd,0o600); os.fsync(fd); os.replace(src,dst); os.close(fd)")
            rc, _, _ = self._exec_vmrun("runProgramInGuest", ["/usr/bin/python3", "-c", code])
            if rc:
                raise SupervisorJobError("Guest atomic publication unavailable")
        else:
            rc, _, _ = self._exec_vmrun("runProgramInGuest", ["/bin/chmod", "0600", delivered])
            if rc:
                raise SupervisorJobError("Guest file permissions unavailable")

    def read_guest_json(self, guest_path):
        if not str(guest_path).startswith(self._guest_state + "/"):
            raise SupervisorJobError("Read outside owned job state")
        with tempfile.NamedTemporaryFile() as tmp:
            rc, _, _ = self._exec_vmrun("CopyFileFromGuestToHost", [str(guest_path), tmp.name])
            if rc:
                raise SupervisorJobError("Guest result unavailable")
            if Path(tmp.name).stat().st_size > 2_000_000:
                raise SupervisorJobError("Guest result oversized")
            return json.loads(Path(tmp.name).read_text())

    def copy_browser_bootstrap(self, root, certificate, bootstrap, envelope):
        """One private transfer; bounded filenames, no archive path extraction.

        Avoid spending the send envelope lifetime on six serial VMware calls.
        This does not renew or extend any envelope/decision lifetime.
        """
        import base64
        if Path(root).parent != Path(self._guest_jobs) or not re.fullmatch(r"job-[0-9a-f]{32}", Path(root).name):
            raise SupervisorJobError("Invalid Browser bootstrap root")
        contents = {suffix: base64.b64encode(Path(path).read_bytes()).decode('ascii') for suffix, path in
            ((".pem", certificate), (".authority.json", bootstrap), (".envelope.json", envelope))}
        if sum(len(v) for v in contents.values()) > 65536:
            raise SupervisorJobError("Browser bootstrap oversized")
        with tempfile.NamedTemporaryFile(mode='w') as temporary:
            json.dump(contents, temporary); temporary.flush()
            bundle = root + '.bootstrap.json'
            rc, _, _ = self._exec_vmrun('CopyFileFromHostToGuest', [temporary.name, bundle])
            if rc:
                raise SupervisorJobError("Browser bootstrap transfer failed")
        code = ("import os,json,base64; root=" + repr(root) + "; p=root+'.bootstrap.json'; "
            "os.chmod(p,0o600); d=json.load(open(p)); "
            "assert set(d)=={'.pem','.authority.json','.envelope.json'}; "
            "assert sum(len(v) for v in d.values())<=65536\n"
            "for suffix,value in d.items():\n"
            " fd=os.open(root+suffix,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)\n"
            " with os.fdopen(fd,'wb') as f: f.write(base64.b64decode(value,validate=True)); f.flush(); os.fsync(f.fileno())\n"
            "os.unlink(p)\n")
        rc, _, _ = self._exec_vmrun('runProgramInGuest', ['/usr/bin/python3', '-c', code])
        if rc:
            raise SupervisorJobError("Browser bootstrap publication failed")

    def _exec_vmrun(self, subcommand: str, sub_args: list[str]) -> tuple[int, str, str]:
        """Execute a vmrun command with credentials injected securely."""
        if self._runner is not None and hasattr(self._runner, "run_vmrun"):
            return self._runner.run_vmrun(subcommand, sub_args)

        from .guest_credentials import GuestCredentialRequest
        from .vmrun_program_adapter import RealVmrunSubprocessRunner

        # Resolve credential fragment
        req = GuestCredentialRequest(session_id="supervisor")
        frag = self._cred_boundary.build_credential_argv(req)
        cred_argv = frag.reveal_argv()

        argv = [
            self._vm_config.vmrun_path,
            *cred_argv,
            subcommand,
            self._vm_config.vmx_path,
            *sub_args,
        ]
        sub_runner = RealVmrunSubprocessRunner()
        outcome = sub_runner.run(argv, timeout_s=30)
        del argv
        return outcome.exit_code, outcome.stdout, outcome.stderr

    def deploy_artifacts(self) -> dict[str, str]:
        """Atomically deploy in-guest supervisor and worker with SHA-256 validation."""
        manifests = self._manifests()
        sup_manifest = manifests["nova-guest-supervisor"]
        wait_manifest = manifests["nova-noop-wait"]
        sup_hash = sup_manifest.expected_sha256
        wait_hash = wait_manifest.expected_sha256

        if self._local_supervisor is not None:
            return {"supervisor": sup_hash, "noop_wait": wait_hash}

        guest_dir = Path(__file__).parent.parent / "guest"
        sup_host = guest_dir / "supervisor.py"
        wait_host = guest_dir / "noop_wait.py"

        if not sup_host.is_file() or not wait_host.is_file():
            raise SupervisorDeploymentError("Host supervisor artifacts not found")

        # 1. Create directories in guest with 0700 permissions
        if self.guest_root:
            rc, _, _ = self._exec_vmrun("createDirectoryInGuest", [self.guest_root])
            if rc and not getattr(self,"_root_created",False):
                raise SupervisorDeploymentError("Fresh isolated guest root could not be created")
            self._root_created = True
            self._exec_vmrun("runProgramInGuest", ["/bin/chmod", "0700", self.guest_root])
        self._exec_vmrun("createDirectoryInGuest", [self._guest_libexec])
        self._exec_vmrun("createDirectoryInGuest", [self._guest_state])
        self._exec_vmrun("createDirectoryInGuest", [self._guest_jobs])
        self._exec_vmrun("runProgramInGuest", ["/bin/chmod", "0700", self._guest_libexec])
        self._exec_vmrun("runProgramInGuest", ["/bin/chmod", "0700", self._guest_state])
        self._exec_vmrun("runProgramInGuest", ["/bin/chmod", "0700", self._guest_jobs])

        # 2. Copy artifacts to guest
        sup_dest = f"{self._guest_libexec}/nova-guest-supervisor"
        wait_dest = f"{self._guest_libexec}/nova-noop-wait"
        client_dest = f"{self._guest_libexec}/nova-burp-client"
        fixture_dest = f"{self._guest_libexec}/nova-burp-fixture"
        env_dest = f"{self._guest_libexec}/burp_envelope.py"

        rc1, _, err1 = self._exec_vmrun("CopyFileFromHostToGuest", [str(sup_host), sup_dest])
        if rc1 != 0:
            raise SupervisorDeploymentError(f"Failed to copy supervisor to guest: {err1}")

        rc2, _, err2 = self._exec_vmrun("CopyFileFromHostToGuest", [str(wait_host), wait_dest])
        if rc2 != 0:
            raise SupervisorDeploymentError(f"Failed to copy noop_wait to guest: {err2}")

        for helper in ("send_authority_client.py",):
            rc, _, _ = self._exec_vmrun("CopyFileFromHostToGuest", [str(guest_dir / helper), self._guest_libexec + "/" + helper])
            if rc:
                raise SupervisorDeploymentError("Authority helper deployment failed")
        for source, name in (("browser_client.py", "nova-browser-client"), ("cdp_client.py", "cdp_client.py"), ("account_evidence.py", "account_evidence.py")):
            rc, _, _ = self._exec_vmrun("CopyFileFromHostToGuest", [str(guest_dir / source), self._guest_libexec + "/" + name])
            if rc:
                raise SupervisorDeploymentError("Browser helper deployment failed")
        # Copy burp client, fixture, and envelope helper if present
        burp_client_host = guest_dir / "burp_client.py"
        burp_fixture_host = guest_dir / "burp_fixture.py"
        burp_probe_host = guest_dir / "burp_probe.py"
        env_host = Path(__file__).parent / "burp_envelope.py"

        probe_dest = f"{self._guest_libexec}/nova-burp-probe"

        if burp_client_host.is_file():
            rc3, _, err3 = self._exec_vmrun("CopyFileFromHostToGuest", [str(burp_client_host), client_dest])
            if rc3 != 0:
                raise SupervisorDeploymentError(f"Failed to copy burp client to guest: {err3}")
            self._exec_vmrun("runProgramInGuest", ["/bin/chmod", "0700", client_dest])

        if burp_fixture_host.is_file():
            rc4, _, err4 = self._exec_vmrun("CopyFileFromHostToGuest", [str(burp_fixture_host), fixture_dest])
            if rc4 != 0:
                raise SupervisorDeploymentError(f"Failed to copy burp fixture to guest: {err4}")
            self._exec_vmrun("runProgramInGuest", ["/bin/chmod", "0700", fixture_dest])

        if burp_probe_host.is_file():
            rc5, _, err5 = self._exec_vmrun("CopyFileFromHostToGuest", [str(burp_probe_host), probe_dest])
            if rc5 != 0:
                raise SupervisorDeploymentError(f"Failed to copy burp probe to guest: {err5}")
            self._exec_vmrun("runProgramInGuest", ["/bin/chmod", "0700", probe_dest])

        if env_host.is_file():
            self._exec_vmrun("CopyFileFromHostToGuest", [str(env_host), env_dest])
            self._exec_vmrun("runProgramInGuest", ["/bin/chmod", "0600", env_dest])

        terminal_exec_host = guest_dir / "terminal_exec.py"
        term_dest = f"{self._guest_libexec}/nova-terminal-exec"
        if terminal_exec_host.is_file():
            rc6, _, err6 = self._exec_vmrun("CopyFileFromHostToGuest", [str(terminal_exec_host), term_dest])
            if rc6 != 0:
                raise SupervisorDeploymentError(f"Failed to copy terminal_exec to guest: {err6}")
            self._exec_vmrun("runProgramInGuest", ["/bin/chmod", "0755", term_dest])

        # 3. Make executables with 0700 (owner-only execution)
        self._exec_vmrun("runProgramInGuest", ["/bin/chmod", "0700", sup_dest])
        self._exec_vmrun("runProgramInGuest", ["/bin/chmod", "0700", wait_dest])

        # 4. Deploy authoritative manifest to guest (0600)
        manifest_payload = {
            name: {
                "artifact_name": m.artifact_name,
                "artifact_version": m.artifact_version,
                "expected_sha256": m.expected_sha256,
                "expected_path": m.expected_path,
                "command_contract_id": m.command_contract_id,
            }
            for name, m in manifests.items()
        }
        with tempfile.NamedTemporaryFile(mode="w", delete=False, encoding="utf-8") as tmp_man:
            json.dump(manifest_payload, tmp_man, indent=2)
            tmp_man_path = tmp_man.name

        try:
            guest_manifest = f"{self._guest_state}/manifest.json"
            rc_m, _, err_m = self._exec_vmrun("CopyFileFromHostToGuest", [tmp_man_path, guest_manifest])
            if rc_m != 0:
                raise SupervisorDeploymentError(f"Failed to copy manifest to guest: {err_m}")
            self._exec_vmrun("runProgramInGuest", ["/bin/chmod", "0600", guest_manifest])
        finally:
            if os.path.exists(tmp_man_path):
                os.unlink(tmp_man_path)

        # 5. Verify in-guest artifacts by copying back and verifying SHA-256 against host manifest
        artifacts_to_verify = ["nova-guest-supervisor", "nova-noop-wait"]
        if burp_client_host.is_file():
            artifacts_to_verify.append("nova-burp-client")
        if burp_fixture_host.is_file():
            artifacts_to_verify.append("nova-burp-fixture")
        if burp_probe_host.is_file():
            artifacts_to_verify.append("nova-burp-probe")
        artifacts_to_verify += ["send_authority_client.py", "burp_envelope.py", "nova-browser-client", "cdp_client.py", "account_evidence.py"]
        self.verify_runtime_integrity(artifacts_to_verify)

        return {
            "supervisor": sup_hash,
            "noop_wait": wait_hash,
            "burp_client": manifests["nova-burp-client"].expected_sha256,
            "burp_fixture": manifests["nova-burp-fixture"].expected_sha256,
            "burp_probe": manifests["nova-burp-probe"].expected_sha256,
        }

    def redeploy_known_good(self) -> dict[str, str]:
        """Atomically redeploy known-good supervisor and worker artifacts."""
        return self.deploy_artifacts()

    def verify_runtime_integrity(
        self,
        artifact_names: list[str] | None = None,
        *,
        audit: Any = None,
        session_id: str | None = None,
    ) -> dict[str, ArtifactVerificationResult]:
        """Verify in-guest artifact SHA-256 against authoritative host manifest."""
        manifests = self._manifests()
        names = artifact_names or ["nova-guest-supervisor"]
        results: dict[str, ArtifactVerificationResult] = {}
        now = utc_now_iso()

        if self._local_supervisor is not None:
            for name in names:
                m = manifests.get(name)
                if not m:
                    continue
                local_path = self._local_supervisor.libexec_dir / name
                if not local_path.is_file():
                    guest_dir = Path(__file__).parent.parent / "guest"
                    local_path = (Path(__file__).parent / "burp_envelope.py" if name == "burp_envelope.py" else guest_dir / {"nova-guest-supervisor": "supervisor.py", "nova-noop-wait": "noop_wait.py", "nova-burp-client": "burp_client.py"}.get(name, name))
                actual_hash = file_sha256(local_path)
                if actual_hash != m.expected_sha256:
                    if audit:
                        audit.record(
                            Actor.SYSTEM,
                            "remote_artifact.tamper_detected",
                            session_id or "system",
                            {
                                "artifact_name": name,
                                "expected_sha256": m.expected_sha256,
                                "actual_sha256": actual_hash,
                            },
                        )
                    raise SupervisorArtifactTamperedError(
                        f"Local artifact {name} integrity check failed: expected {m.expected_sha256}, got {actual_hash}"
                    )
                results[name] = ArtifactVerificationResult(
                    artifact_name=name,
                    expected_sha256=m.expected_sha256,
                    actual_sha256=actual_hash,
                    matched=True,
                    verified_at=now,
                )
            return results

        # Browser startup has five pinned artifacts. Copy their exact bytes in
        # one bounded snapshot, then hash on the host as in the original path.
        if "nova-browser-client" in names:
            import base64
            paths = {name: manifests[name].expected_path for name in names}
            output = self._guest_jobs + '/integrity-' + uuid.uuid4().hex + '.json'
            code = ("import os,json,base64,pathlib; paths=" + repr(paths) + "; out=" + repr(output) + "\n"
                "data={}\nfor name,path in paths.items():\n"
                " p=pathlib.Path(path); assert not p.is_symlink() and p.stat().st_size<500000\n"
                " data[name]=base64.b64encode(p.read_bytes()).decode('ascii')\n"
                "fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)\n"
                "with os.fdopen(fd,'w') as f: json.dump(data,f)\n")
            rc, _, _ = self._exec_vmrun('runProgramInGuest', ['/usr/bin/python3','-c',code])
            if rc:
                raise SupervisorArtifactTamperedError("Browser artifact snapshot unavailable")
            snapshot = self.read_guest_json(output)
            if set(snapshot) != set(names):
                raise SupervisorArtifactTamperedError("Browser artifact snapshot mismatch")
            for name in names:
                actual = hashlib.sha256(base64.b64decode(snapshot[name],validate=True)).hexdigest()
                if actual != manifests[name].expected_sha256:
                    raise SupervisorArtifactTamperedError("Browser artifact hash mismatch: " + name)
                results[name] = ArtifactVerificationResult(artifact_name=name, expected_sha256=actual,
                    actual_sha256=actual, matched=True, verified_at=now)
            return results

        # Real VM verification via bounded copy to host
        for name in names:
            m = manifests.get(name)
            if not m:
                raise SupervisorArtifactTamperedError(f"Unknown artifact name: {name}")

            with tempfile.NamedTemporaryFile(delete=False) as tmp_f:
                tmp_path = tmp_f.name

            try:
                rc, _, err = self._exec_vmrun("CopyFileFromGuestToHost", [m.expected_path, tmp_path])
                if rc != 0:
                    if audit:
                        audit.record(
                            Actor.SYSTEM,
                            "remote_artifact.tamper_detected",
                            session_id or "system",
                            {
                                "artifact_name": name,
                                "expected_sha256": m.expected_sha256,
                                "actual_sha256": "UNREADABLE_OR_MISSING",
                                "error": err.strip()[:100],
                            },
                        )
                    raise SupervisorArtifactTamperedError(
                        f"Failed to read guest artifact for verification: {name} ({err.strip()})"
                    )

                actual_hash = file_sha256(tmp_path)
                if actual_hash != m.expected_sha256:
                    if audit:
                        audit.record(
                            Actor.SYSTEM,
                            "remote_artifact.tamper_detected",
                            session_id or "system",
                            {
                                "artifact_name": name,
                                "expected_sha256": m.expected_sha256,
                                "actual_sha256": actual_hash,
                            },
                        )
                    raise SupervisorArtifactTamperedError(
                        f"Guest artifact {name} integrity check failed: expected {m.expected_sha256}, got {actual_hash}"
                    )

                results[name] = ArtifactVerificationResult(
                    artifact_name=name,
                    expected_sha256=m.expected_sha256,
                    actual_sha256=actual_hash,
                    matched=True,
                    verified_at=now,
                )
            finally:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)

        return results

    def start_job(
        self,
        *,
        conn: Any,
        session_id: str,
        experiment_id: str,
        tool_id: str,
        action_type: str,
        policy_hash: str,
        program: str,
        args: list[str],
        job_id: str | None = None,
        audit: Any = None,
    ) -> RemoteJobRecord:
        """Start a new supervised job in the guest."""
        job_id = job_id or f"job-{uuid.uuid4().hex[:16]}"
        now = utc_now_iso()

        # Runtime integrity verification BEFORE dispatch
        artifacts_to_verify = ["nova-guest-supervisor"]
        if "noop-wait" in program or program == "nova-noop-wait":
            artifacts_to_verify.append("nova-noop-wait")
        if "burp-fixture" in program:
            artifacts_to_verify.append("nova-burp-fixture")
        if "burp-client" in program or program == "nova-burp-client":
            artifacts_to_verify += ["nova-burp-client", "send_authority_client.py", "burp_envelope.py"]
        if program == "nova-browser-client":
            artifacts_to_verify += ["nova-browser-client", "cdp_client.py", "send_authority_client.py", "burp_envelope.py", "account_evidence.py"]
        self.verify_runtime_integrity(artifacts_to_verify, audit=audit, session_id=session_id)

        # Write request file
        req_payload = {
            "job_id": job_id,
            "session_id": session_id,
            "experiment_id": experiment_id,
            "tool_id": tool_id,
            "action_type": action_type,
            "policy_hash": policy_hash,
            "command_contract_id": "step34b-v1",
            "program": program,
            "args": args,
            "created_at": now,
        }

        # Durable intent exists before any guest worker can start or ask for permission.
        conn.execute("""INSERT INTO remote_execution_jobs
            (job_id,session_id,experiment_id,tool_id,guest_identity,command_contract_id,policy_hash,state,created_at,updated_at,version)
            VALUES (?,?,?,?,?,'step34b-v1',?,'STARTING',?,?,1)""",
            (job_id,session_id,experiment_id,tool_id,"pending",policy_hash,now,now))
        conn.commit()

        # Handle local/simulated vs real VMware
        if self._local_supervisor is not None:
            req_file = self._local_supervisor._request_file(job_id)
            req_file.write_text(json.dumps(req_payload), encoding="utf-8")
            job_data = self._local_supervisor.start_job(job_id)
        else:
            with tempfile.NamedTemporaryFile(mode="w", delete=False, encoding="utf-8") as tmp_f:
                tmp_f.write(json.dumps(req_payload))
                tmp_path = tmp_f.name

            try:
                guest_req = f"{self._guest_jobs}/{job_id}.request.json"
                rc, _, err = self._exec_vmrun("CopyFileFromHostToGuest", [tmp_path, guest_req])
                if rc != 0:
                    raise SupervisorJobError(f"Failed to copy request to guest: {err}")

                # Execute start command
                sup_bin = f"{self._guest_libexec}/nova-guest-supervisor"
                rc_start, _, err_start = self._exec_vmrun("runProgramInGuest", [sup_bin, *self._supervisor_args("start", job_id)])
                if rc_start != 0:
                    raise SupervisorJobError(f"Supervisor start failed: {err_start}")

                # Copy status file back
                guest_status = f"{self._guest_jobs}/{job_id}.json"
                rc_cp, _, _ = self._exec_vmrun("CopyFileFromGuestToHost", [guest_status, tmp_path])
                if rc_cp != 0:
                    raise SupervisorJobError("Failed to retrieve started job metadata")

                job_data = json.loads(Path(tmp_path).read_text(encoding="utf-8"))
            finally:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)

        rec = RemoteJobRecord(
            job_id=job_id,
            session_id=session_id,
            experiment_id=experiment_id,
            tool_id=tool_id,
            guest_identity=job_data.get("guest_identity", "metehan"),
            guest_boot_id=job_data.get("guest_boot_id"),
            pid=job_data.get("pid"),
            process_group_id=job_data.get("process_group_id"),
            process_start_time=job_data.get("process_start_time"),
            command_contract_id=job_data.get("command_contract_id", "step34b-v1"),
            policy_hash=policy_hash,
            state=RemoteJobState(job_data["state"]),
            created_at=now,
            updated_at=now,
            completed_at=job_data.get("completed_at"),
            cancel_reason=job_data.get("cancel_reason"),
            version=1,
        )

        # Do not resurrect a job that STOP/cancel changed during startup.
        cursor = conn.execute("""UPDATE remote_execution_jobs SET
            guest_identity=?,guest_boot_id=?,pid=?,process_group_id=?,process_start_time=?,
            command_contract_id=?,state=?,updated_at=?,completed_at=?,cancel_reason=?,version=version+1
            WHERE job_id=? AND state='STARTING'""",
            (rec.guest_identity,rec.guest_boot_id,rec.pid,rec.process_group_id,rec.process_start_time,
             rec.command_contract_id,rec.state.value,now,rec.completed_at,rec.cancel_reason,job_id))
        conn.commit()
        if cursor.rowcount != 1:
            raise SupervisorJobError("Job interrupted during startup; activation refused")

        if audit:
            audit.record(
                Actor.SYSTEM,
                "remote_job.started",
                session_id,
                {
                    "job_id": rec.job_id,
                    "experiment_id": rec.experiment_id,
                    "pid": rec.pid,
                    "pgid": rec.process_group_id,
                    "boot_id": rec.guest_boot_id,
                    "state": rec.state.value,
                },
            )
        return rec

    def get_job_status(self, job_id: str, *, conn: Any, audit: Any = None) -> RemoteJobRecord:
        """Get live status of a job and synchronize with database."""
        row = conn.execute("SELECT * FROM remote_execution_jobs WHERE job_id = ?", (job_id,)).fetchone()
        if not row:
            raise SupervisorJobError(f"Job not found in database: {job_id}")

        current_state = RemoteJobState(row["state"])
        if current_state in TERMINAL_STATES:
            return RemoteJobRecord(
                job_id=row["job_id"], session_id=row["session_id"], experiment_id=row["experiment_id"],
                tool_id=row["tool_id"], guest_identity=row["guest_identity"], guest_boot_id=row["guest_boot_id"],
                pid=row["pid"], process_group_id=row["process_group_id"], process_start_time=row["process_start_time"],
                command_contract_id=row["command_contract_id"], policy_hash=row["policy_hash"],
                state=current_state, created_at=row["created_at"], updated_at=row["updated_at"],
                completed_at=row["completed_at"], cancel_reason=row["cancel_reason"], version=row["version"],
            )

        # Verify supervisor runtime integrity before checking status
        self.verify_runtime_integrity(["nova-guest-supervisor"], audit=audit, session_id=row["session_id"])

        if self._local_supervisor is not None:
            job_data = self._local_supervisor.get_job_status(job_id)
        else:
            with tempfile.NamedTemporaryFile(delete=False) as tmp_f:
                tmp_path = tmp_f.name
            try:
                sup_bin = f"{self._guest_libexec}/nova-guest-supervisor"
                rc_stat, _, _ = self._exec_vmrun("runProgramInGuest", [sup_bin, *self._supervisor_args("status", job_id)])
                guest_status = f"{self._guest_jobs}/{job_id}.json"
                rc_cp, _, _ = self._exec_vmrun("CopyFileFromGuestToHost", [guest_status, tmp_path])
                if rc_cp != 0:
                    raise SupervisorJobError("Failed to retrieve job status from guest")
                job_data = json.loads(Path(tmp_path).read_text(encoding="utf-8"))
            finally:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)

        new_state = RemoteJobState(job_data["state"])
        now = utc_now_iso()

        conn.execute(
            """UPDATE remote_execution_jobs
            SET state = ?, updated_at = ?, completed_at = ?, cancel_reason = ?, version = version + 1
            WHERE job_id = ?""",
            (new_state.value, now, job_data.get("completed_at"), job_data.get("cancel_reason"), job_id),
        )
        conn.commit()

        if audit and new_state != current_state:
            audit.record(
                Actor.SYSTEM,
                f"remote_job.{new_state.value.lower()}",
                row["session_id"],
                {"job_id": job_id, "prev_state": current_state.value, "new_state": new_state.value},
            )

        return RemoteJobRecord(
            job_id=row["job_id"], session_id=row["session_id"], experiment_id=row["experiment_id"],
            tool_id=row["tool_id"], guest_identity=row["guest_identity"], guest_boot_id=job_data.get("guest_boot_id", row["guest_boot_id"]),
            pid=job_data.get("pid", row["pid"]), process_group_id=job_data.get("process_group_id", row["process_group_id"]),
            process_start_time=job_data.get("process_start_time", row["process_start_time"]),
            command_contract_id=row["command_contract_id"], policy_hash=row["policy_hash"],
            state=new_state, created_at=row["created_at"], updated_at=now,
            completed_at=job_data.get("completed_at"), cancel_reason=job_data.get("cancel_reason"),
            version=row["version"] + 1,
        )

    def cancel_job(
        self,
        job_id: str,
        *,
        conn: Any,
        reason: str = "cancelled_by_operator",
        audit: Any = None,
    ) -> RemoteJobRecord:
        """Safety control plane method: Cancel a tracked in-flight remote job."""
        row = conn.execute("SELECT * FROM remote_execution_jobs WHERE job_id = ?", (job_id,)).fetchone()
        if not row:
            raise SupervisorJobError(f"Job not found in database: {job_id}")

        current_state = RemoteJobState(row["state"])
        if current_state in TERMINAL_STATES:
            # Idempotent return without side-effect
            return RemoteJobRecord(
                job_id=row["job_id"], session_id=row["session_id"], experiment_id=row["experiment_id"],
                tool_id=row["tool_id"], guest_identity=row["guest_identity"], guest_boot_id=row["guest_boot_id"],
                pid=row["pid"], process_group_id=row["process_group_id"], process_start_time=row["process_start_time"],
                command_contract_id=row["command_contract_id"], policy_hash=row["policy_hash"],
                state=current_state, created_at=row["created_at"], updated_at=row["updated_at"],
                completed_at=row["completed_at"], cancel_reason=row["cancel_reason"], version=row["version"],
            )

        # Revoke wire authority durably before a possibly unavailable control call.
        conn.execute("UPDATE remote_execution_jobs SET state='CANCEL_REQUESTED',cancel_reason=?,updated_at=?,version=version+1 WHERE job_id=?", (reason,utc_now_iso(),job_id))
        conn.commit()
        # Verify supervisor runtime integrity before invoking cancel in guest
        self.verify_runtime_integrity(["nova-guest-supervisor"], audit=audit, session_id=row["session_id"])

        if audit:
            audit.record(
                Actor.SYSTEM,
                "remote_job.cancel_requested",
                row["session_id"],
                {"job_id": job_id, "reason": reason},
            )

        if self._local_supervisor is not None:
            job_data = self._local_supervisor.cancel_job(job_id, reason=reason)
        else:
            with tempfile.NamedTemporaryFile(delete=False) as tmp_f:
                tmp_path = tmp_f.name
            try:
                sup_bin = f"{self._guest_libexec}/nova-guest-supervisor"
                rc_canc, _, _ = self._exec_vmrun("runProgramInGuest", [sup_bin, *self._supervisor_args("cancel", job_id, "--reason", reason)])
                guest_status = f"{self._guest_jobs}/{job_id}.json"
                rc_cp, _, _ = self._exec_vmrun("CopyFileFromGuestToHost", [guest_status, tmp_path])
                if rc_cp != 0:
                    raise SupervisorJobError("Failed to retrieve cancelled job metadata from guest")
                job_data = json.loads(Path(tmp_path).read_text(encoding="utf-8"))
            finally:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)

        new_state = RemoteJobState(job_data["state"])
        now = utc_now_iso()

        conn.execute(
            """UPDATE remote_execution_jobs
            SET state = ?, updated_at = ?, completed_at = ?, cancel_reason = ?, version = version + 1
            WHERE job_id = ?""",
            (new_state.value, now, job_data.get("completed_at", now), job_data.get("cancel_reason", reason), job_id),
        )
        conn.commit()

        if audit:
            audit.record(
                Actor.SYSTEM,
                f"remote_job.{new_state.value.lower()}",
                row["session_id"],
                {"job_id": job_id, "state": new_state.value, "reason": reason},
            )

        return RemoteJobRecord(
            job_id=row["job_id"], session_id=row["session_id"], experiment_id=row["experiment_id"],
            tool_id=row["tool_id"], guest_identity=row["guest_identity"], guest_boot_id=job_data.get("guest_boot_id", row["guest_boot_id"]),
            pid=job_data.get("pid", row["pid"]), process_group_id=job_data.get("process_group_id", row["process_group_id"]),
            process_start_time=job_data.get("process_start_time", row["process_start_time"]),
            command_contract_id=row["command_contract_id"], policy_hash=row["policy_hash"],
            state=new_state, created_at=row["created_at"], updated_at=now,
            completed_at=job_data.get("completed_at", now), cancel_reason=job_data.get("cancel_reason", reason),
            version=row["version"] + 1,
        )

    def reconcile_session(self, session_id: str, *, conn: Any, audit: Any = None) -> list[RemoteJobRecord]:
        """Reconcile all active remote jobs for this session against the guest supervisor."""
        # Verify supervisor runtime integrity before invoking reconcile in guest
        self.verify_runtime_integrity(["nova-guest-supervisor"], audit=audit, session_id=session_id)

        if self._local_supervisor is not None:
            guest_results = self._local_supervisor.reconcile_session(session_id)
        else:
            with tempfile.NamedTemporaryFile(delete=False) as tmp_f:
                tmp_path = tmp_f.name
            try:
                sup_bin = f"{self._guest_libexec}/nova-guest-supervisor"
                rc_rec, stdout_rec, err_rec = self._exec_vmrun("runProgramInGuest", [sup_bin, *self._supervisor_args("reconcile", session_id)])
                # We can write reconcile output or read directly
                # If reconcile writes to stdout:
                if stdout_rec.strip().startswith("["):
                    guest_results = json.loads(stdout_rec)
                else:
                    # Collect individual status for uncompleted DB rows
                    guest_results = []
                    active_rows = conn.execute(
                        "SELECT job_id FROM remote_execution_jobs WHERE session_id = ? AND state IN ('STARTING', 'RUNNING', 'CANCEL_REQUESTED', 'TERMINATING')",
                        (session_id,),
                    ).fetchall()
                    for r in active_rows:
                        try:
                            self.get_job_status(r["job_id"], conn=conn, audit=audit)
                        except Exception:
                            pass
            finally:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)

        now = utc_now_iso()
        reconciled = []
        for g_data in guest_results:
            jid = g_data.get("job_id")
            g_state = RemoteJobState(g_data.get("state", "LOST"))
            conn.execute(
                """UPDATE remote_execution_jobs
                SET state = ?, updated_at = ?, completed_at = ?, cancel_reason = ?, version = version + 1
                WHERE job_id = ?""",
                (g_state.value, now, g_data.get("completed_at"), g_data.get("cancel_reason"), jid),
            )
            conn.commit()

        # Load all session jobs from database
        rows = conn.execute("SELECT * FROM remote_execution_jobs WHERE session_id = ?", (session_id,)).fetchall()
        for row in rows:
            reconciled.append(
                RemoteJobRecord(
                    job_id=row["job_id"], session_id=row["session_id"], experiment_id=row["experiment_id"],
                    tool_id=row["tool_id"], guest_identity=row["guest_identity"], guest_boot_id=row["guest_boot_id"],
                    pid=row["pid"], process_group_id=row["process_group_id"], process_start_time=row["process_start_time"],
                    command_contract_id=row["command_contract_id"], policy_hash=row["policy_hash"],
                    state=RemoteJobState(row["state"]), created_at=row["created_at"], updated_at=row["updated_at"],
                    completed_at=row["completed_at"], cancel_reason=row["cancel_reason"], version=row["version"],
                )
            )

        if audit:
            audit.record(
                Actor.SYSTEM,
                "remote_job.reconciled",
                session_id,
                {"session_id": session_id, "reconciled_count": len(reconciled)},
            )
        return reconciled
