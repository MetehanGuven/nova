"""Low-level VMware `vmrun runProgramInGuest` adapter (Phase 6.13).

Turns an already-built PreparedGuestExecution into a single, deterministic,
shell-free `vmrun runProgramInGuest` argv and (only through an explicitly
injected runner) hands it to one narrow subprocess boundary. It is NOT wired
into VMwareGuestTransport, KaliControlledExecutor, ExecutionBoundary, the 7-gate
runner or the research loop: building this adapter grants no execution authority,
and there remains an open integration boundary between "prepare" and "run".

Determinism / safety, by construction:

* vmrun path and VMX come ONLY from a validated VMwareChannelConfig. The caller
  cannot choose an executable or a VMX.
* `runProgramInGuest` is a fixed constant. The guest executable + arguments are
  taken verbatim from the PreparedGuestExecution's allowlist-produced program
  argv (never re-parsed, re-interpreted or string-joined), and the executable is
  additionally checked for membership in the static allowlist.
* Credentials come only from the PreparedGuestExecution's fragment (produced by
  VmrunCredentialBoundary). The `-gu`/`-gp` flags and their values are validated
  for shape; the secret is used ONLY inside the subprocess argv and never enters
  a return value, repr, log, audit or exception.
* subprocess is `shell=False`, with a bounded finite timeout from config, behind
  one method. stdout/stderr are size-bounded in the result and never appear in
  exceptions. The default runner is fail-closed (executes nothing).
"""
from __future__ import annotations

import abc
import subprocess
from dataclasses import dataclass

from .guest_actions import GuestOperationKind
from .guest_execution_preparation import PreparedGuestExecution
from .guest_program_allowlist import ALLOWLIST
from .kali_executor import Hypervisor
from .vmware_kali_channel import VMwareChannelConfig

_RUN_PROGRAM_SUBCOMMAND = "runProgramInGuest"   # fixed; never caller-supplied
_MAX_TIMEOUT_S = 3600
_MAX_OUTPUT_BYTES_CAP = 1_000_000

# Executables the static allowlist can produce. Membership check only -- the
# program argv itself is never re-parsed.
_ALLOWED_EXECUTABLES = frozenset(spec.executable for spec in ALLOWLIST.values())


class VmrunProgramError(RuntimeError):
    """Base for adapter failures."""


class VmrunExecutionDisabled(VmrunProgramError):
    """The (default) null runner refuses to execute. Fail closed."""


class VmrunInvalidPreparation(VmrunProgramError):
    """The PreparedGuestExecution is not usable: not the right type, a
    non-allowlisted executable, or a malformed credential fragment."""


class VmrunSubprocessError(VmrunProgramError):
    """The subprocess could not be launched. Its message never contains the
    argv, the credential or the command output."""


class VmrunConfigError(VmrunProgramError):
    """Adapter configuration/policy did not validate."""


@dataclass(frozen=True)
class VmrunProgramPolicy:
    """Bounded execution policy. Timeout/output limits are config-defined, never
    caller-per-call; invalid values fail closed."""
    timeout_s: int = 30
    max_output_bytes: int = 4096

    def __post_init__(self) -> None:
        # `type is int` rejects bool and float (incl. inf/nan) outright.
        if type(self.timeout_s) is not int or not (0 < self.timeout_s <= _MAX_TIMEOUT_S):
            raise VmrunConfigError("timeout_s must be a finite int in (0, 3600]")
        if type(self.max_output_bytes) is not int or not (0 < self.max_output_bytes <= _MAX_OUTPUT_BYTES_CAP):
            raise VmrunConfigError("max_output_bytes must be a finite int in (0, 1_000_000]")


@dataclass(frozen=True)
class RawRunOutcome:
    """Raw result from the subprocess boundary (internal)."""
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False


@dataclass(frozen=True)
class VmrunProgramResult:
    """Typed, frozen, secret-free result. Carries operation metadata and bounded
    output only -- never a credential or credential-derived data."""
    success: bool
    timed_out: bool
    exit_code: int | None
    stdout_preview: str
    stderr_preview: str
    stdout_bytes: int
    stderr_bytes: int
    session_id: str
    experiment_id: str
    kind: GuestOperationKind


class VmrunSubprocessRunner(abc.ABC):
    """The one subprocess boundary. Injected so tests never run a real process."""

    @abc.abstractmethod
    def run(self, argv: list[str], *, timeout_s: int) -> RawRunOutcome:
        ...


class NullVmrunSubprocessRunner(VmrunSubprocessRunner):
    """Default, fail-closed runner: executes nothing."""

    def run(self, argv: list[str], *, timeout_s: int) -> RawRunOutcome:
        raise VmrunExecutionDisabled(
            "vmrun guest execution is disabled: no real runner is configured")


class RealVmrunSubprocessRunner(VmrunSubprocessRunner):
    """Real subprocess runner. shell=False, bounded timeout. NEVER used in
    tests (they inject a fake or the null runner)."""

    def run(self, argv: list[str], *, timeout_s: int) -> RawRunOutcome:
        try:
            proc = subprocess.run(
                argv, shell=False, capture_output=True, text=True,
                # stdin must never be a TTY: vmrun prompts interactively for
                # guest credentials when they are missing (seen in Phase 6.19F)
                # and would otherwise block forever.
                stdin=subprocess.DEVNULL,
                timeout=timeout_s, check=False)
        except subprocess.TimeoutExpired:
            return RawRunOutcome(exit_code=-1, stdout="", stderr="", timed_out=True)
        except (OSError, subprocess.SubprocessError):
            # No argv, no output, no cause chained -- nothing sensitive leaks.
            raise VmrunSubprocessError(
                "vmrun runProgramInGuest could not be launched") from None
        return RawRunOutcome(exit_code=proc.returncode, stdout=proc.stdout or "",
                             stderr=proc.stderr or "", timed_out=False)


class VmrunProgramAdapter:
    """Builds the deterministic vmrun argv and runs it through one boundary."""

    def __init__(self, *, config: VMwareChannelConfig,
                 policy: VmrunProgramPolicy | None = None,
                 runner: VmrunSubprocessRunner | None = None) -> None:
        if not isinstance(config, VMwareChannelConfig):
            raise VmrunConfigError("config must be a VMwareChannelConfig")
        if config.hypervisor is not Hypervisor.VMWARE_FUSION:
            raise VmrunConfigError("config hypervisor must be VMware Fusion")
        if policy is None:
            policy = VmrunProgramPolicy()
        if not isinstance(policy, VmrunProgramPolicy):
            raise VmrunConfigError("policy must be a VmrunProgramPolicy")
        # Default is fail-closed: a bare adapter cannot execute anything.
        if runner is None:
            runner = NullVmrunSubprocessRunner()
        if not isinstance(runner, VmrunSubprocessRunner):
            raise VmrunConfigError("runner must be a VmrunSubprocessRunner")
        self._config = config
        self._policy = policy
        self._runner = runner

    def _build_argv(self, prepared: PreparedGuestExecution) -> list[str]:
        program = prepared.program_argv()
        if not program or program[0] not in _ALLOWED_EXECUTABLES:
            raise VmrunInvalidPreparation("guest executable is not allowlisted")
        credential = prepared.reveal_credential_argv()
        if (len(credential) != 4 or credential[0] != "-gu" or credential[2] != "-gp"):
            raise VmrunInvalidPreparation("credential argv fragment is malformed")
        # Deterministic, fixed structure. Pure list composition of already-typed
        # fragments -- no parsing, no string joining, no shell.
        #
        # ORDER IS PART OF THE CONTRACT: vmrun's own usage states that the
        # authentication flags "must appear before the command and any command
        # parameters". Emitting -gu/-gp after the subcommand makes vmrun treat
        # them as command parameters instead of credentials, which fails with
        # exit 255 before the guest is ever contacted (Phase 6.18A).
        return [self._config.vmrun_path, *credential,
                _RUN_PROGRAM_SUBCOMMAND, self._config.vmx_path, *program]

    def _clip(self, text: str) -> tuple[str, int]:
        raw = text if isinstance(text, str) else ""
        return raw[: self._policy.max_output_bytes], len(raw)

    def run_prepared(self, prepared: PreparedGuestExecution) -> VmrunProgramResult:
        """Build the argv and run it once. With the default null runner this
        fails closed before any process starts."""
        if not isinstance(prepared, PreparedGuestExecution):
            raise VmrunInvalidPreparation(
                f"expected a PreparedGuestExecution; got {type(prepared).__name__}")
        argv = self._build_argv(prepared)          # contains the secret; kept local
        outcome = self._runner.run(argv, timeout_s=self._policy.timeout_s)
        del argv                                    # drop the secret-bearing argv
        out_preview, out_len = self._clip(outcome.stdout)
        err_preview, err_len = self._clip(outcome.stderr)
        return VmrunProgramResult(
            success=(not outcome.timed_out and outcome.exit_code == 0),
            timed_out=outcome.timed_out,
            exit_code=None if outcome.timed_out else outcome.exit_code,
            stdout_preview=out_preview, stderr_preview=err_preview,
            stdout_bytes=out_len, stderr_bytes=err_len,
            session_id=prepared.session_id, experiment_id=prepared.experiment_id,
            kind=prepared.kind)
