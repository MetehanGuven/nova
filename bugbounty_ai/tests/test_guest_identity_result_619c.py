"""Phase 6.19C -- guest identity result adapter (pure transformation).

Every case uses hand-built VmrunProgramResult values. Nothing here executes,
spawns a subprocess, calls vmrun, touches the Keychain or reaches a network.
"""
import ast
import dataclasses
import pathlib
import subprocess

import pytest

from bugbounty_ai.research.execution_semantics import (
    ExecutionSemantics, classify_observation)
from bugbounty_ai.tools.guest_actions import (
    GuestIdentityObservation, GuestIdentityOperation, GuestOperationKind,
    InvalidGuestIdentity)
from bugbounty_ai.tools.guest_identity_result import (
    EXPECTED_ARGV, EXPECTED_EXECUTABLE, GuestIdentityResultError, adapt_identity_result)
from bugbounty_ai.tools.guest_program_allowlist import resolve_program
from bugbounty_ai.tools.vmrun_program_adapter import VmrunProgramResult

_ROOT = pathlib.Path(__file__).resolve().parent.parent
KIND = GuestOperationKind.OBSERVE_GUEST_IDENTITY
SID, XID = "s-1", "x-1"


def _op(session_id=SID, experiment_id=XID):
    return GuestIdentityOperation(session_id=session_id, experiment_id=experiment_id)


def _result(stdout="metehan\n", *, exit_code=0, timed_out=False, stderr="",
            session_id=SID, experiment_id=XID, kind=KIND, stdout_bytes=None):
    return VmrunProgramResult(
        success=(exit_code == 0 and not timed_out), timed_out=timed_out,
        exit_code=None if timed_out else exit_code,
        stdout_preview=stdout, stderr_preview=stderr,
        stdout_bytes=len(stdout) if stdout_bytes is None else stdout_bytes,
        stderr_bytes=len(stderr), session_id=session_id,
        experiment_id=experiment_id, kind=kind)


def _adapt(result, op=None, argv=None):
    return adapt_identity_result(result, operation=op or _op(),
                                 program_argv=argv if argv is not None else EXPECTED_ARGV)


# ===================== accepted contract =====================================

def test_expected_executable_comes_from_the_allowlist():
    assert EXPECTED_EXECUTABLE == resolve_program(KIND).executable == "/usr/bin/whoami"
    assert EXPECTED_ARGV == ("/usr/bin/whoami",)      # executable + zero arguments


def test_username_with_trailing_newline_is_accepted():
    obs = _adapt(_result("metehan\n"))
    assert isinstance(obs, GuestIdentityObservation)
    assert obs.username == "metehan"
    assert obs.session_id == SID and obs.experiment_id == XID and obs.kind is KIND


def test_username_without_newline_is_accepted():
    assert _adapt(_result("metehan")).username == "metehan"


def test_crlf_line_terminator_is_accepted():
    assert _adapt(_result("metehan\r\n")).username == "metehan"


def test_only_one_trailing_newline_is_removed():
    # "metehan\n\n" leaves "metehan\n", which is not a whole username token.
    with pytest.raises(InvalidGuestIdentity):
        _adapt(_result("metehan\n\n"))


# ===================== rejected output =======================================

@pytest.mark.parametrize("stdout", [
    "",                       # empty
    "\n",                     # newline only
    "metehan\nextra",         # multiple lines
    "metehan\nroot\n",        # multiple usernames
    "user: metehan",          # extra text
    "metehan other",          # second token
    " metehan",               # leading whitespace (never stripped)
    "metehan ",               # trailing whitespace (never stripped)
    "\tmetehan\n",            # tab
    "$(whoami)",              # substitution-looking
    "root; id",               # shell-looking
    "x" * 200,                # oversized token
])
def test_invalid_stdout_rejected(stdout):
    with pytest.raises((InvalidGuestIdentity, GuestIdentityResultError)):
        _adapt(_result(stdout))


def test_non_zero_exit_rejected():
    with pytest.raises(GuestIdentityResultError):
        _adapt(_result("metehan\n", exit_code=1))


def test_timeout_rejected():
    with pytest.raises(GuestIdentityResultError):
        _adapt(_result("metehan\n", timed_out=True))


def test_stderr_cannot_establish_identity():
    """A username on stderr with empty stdout establishes nothing."""
    with pytest.raises((InvalidGuestIdentity, GuestIdentityResultError)):
        _adapt(_result("", stderr="metehan\n"))


def test_stderr_is_never_read_for_the_username():
    # stdout wins and stderr is ignored entirely: no mixing, no fallback.
    obs = _adapt(_result("metehan\n", stderr="root\n"))
    assert obs.username == "metehan"


def test_truncated_output_rejected():
    # stdout_bytes > len(preview) means the bound clipped real output.
    with pytest.raises(GuestIdentityResultError):
        _adapt(_result("metehan\n", stdout_bytes=5000))


# ===================== identity/shape of the operation =======================

@pytest.mark.parametrize("argv", [
    (),                                     # nothing
    ("/bin/true",),                         # wrong executable
    ("/usr/bin/whoami", "-a"),              # arguments present
    ("/usr/bin/whoami2",),                  # look-alike path
    ("whoami",),                            # not absolute
    ("/bin/sh", "-c", "whoami"),            # shell
])
def test_wrong_executable_or_arguments_rejected(argv):
    with pytest.raises(GuestIdentityResultError):
        _adapt(_result(), argv=argv)


def test_session_mismatch_rejected():
    with pytest.raises(GuestIdentityResultError):
        _adapt(_result(session_id="other-session"))


def test_experiment_mismatch_rejected():
    with pytest.raises(GuestIdentityResultError):
        _adapt(_result(experiment_id="other-experiment"))


def test_wrong_operation_kind_rejected():
    with pytest.raises(GuestIdentityResultError):
        _adapt(_result(kind=GuestOperationKind.OBSERVE_RESPONSE))


@pytest.mark.parametrize("bad", ["metehan", {"username": "metehan"}, 42, None])
def test_non_result_and_non_operation_rejected(bad):
    with pytest.raises(GuestIdentityResultError):
        adapt_identity_result(bad, operation=_op(), program_argv=EXPECTED_ARGV)
    with pytest.raises(GuestIdentityResultError):
        adapt_identity_result(_result(), operation=bad, program_argv=EXPECTED_ARGV)


# ===================== security boundaries ===================================

def test_adapter_cannot_execute_anything(monkeypatch):
    def boom(*a, **k):  # pragma: no cover - must never run
        raise AssertionError("the result adapter attempted execution")
    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    assert _adapt(_result("metehan\n")).username == "metehan"


def test_adapter_module_has_no_io_keychain_or_provider():
    src = (_ROOT / "tools" / "guest_identity_result.py").read_text()
    tree = ast.parse(src)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        if isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__"}
        if isinstance(node, ast.Attribute):
            assert node.attr not in {"system", "popen", "environ"}
    forbidden = {"subprocess", "socket", "os", "ssl", "requests", "urllib",
                 "keyring", "sqlite3", "re"}
    assert imported & forbidden == set(), imported & forbidden
    # No credential surface in CODE (the docstring may mention the Keychain to
    # state that it is not touched; the import scan above is the real proof).
    for banned in ("-gu", "-gp", "reveal_credential_argv", "MacOSKeychain"):
        assert banned not in src, banned


def test_adapter_does_not_search_or_split_output():
    """No tokenising/searching primitives: only a single trailing-newline trim."""
    src = (_ROOT / "tools" / "guest_identity_result.py").read_text()
    tree = ast.parse(src)
    attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    for banned in ("split", "splitlines", "strip", "lstrip", "rstrip", "find",
                   "search", "match", "partition", "rsplit", "index"):
        assert banned not in attrs, banned
    assert "endswith" in attrs            # the only inspection performed


# ===================== result semantics ======================================

def test_observation_contains_only_typed_environment_metadata():
    obs = _adapt(_result("metehan\n"))
    names = {f.name for f in dataclasses.fields(GuestIdentityObservation)}
    assert names == {"session_id", "experiment_id", "username", "kind"}
    assert names & {"stdout", "stderr", "exit_code", "argv", "command",
                    "credential", "secret", "password"} == set()


def test_no_secret_can_enter_the_observation():
    obs = _adapt(_result("metehan\n", stderr="password=hunter2"))
    assert "hunter2" not in repr(obs) and "password" not in repr(obs)


def test_identity_observation_is_not_a_research_observation():
    obs = _adapt(_result("metehan\n"))
    assert not hasattr(obs, "outcome")
    assert classify_observation(obs) is ExecutionSemantics.EXECUTION_SUCCESS_NO_OBSERVATION


def test_adapter_creates_no_research_records():
    """A pure transformation: it has no store, connection or session handle."""
    src = (_ROOT / "tools" / "guest_identity_result.py").read_text()
    for banned in ("ObservationStore", "EvidenceStore", "FindingStore",
                   "create_from_result", "create_from_observation", "conn"):
        assert banned not in src, banned


# ===================== nothing else changed ==================================

def test_bin_true_path_unchanged():
    assert resolve_program(GuestOperationKind.OBSERVE_RESPONSE).executable == "/bin/true"
    assert resolve_program(GuestOperationKind.OBSERVE_RESPONSE).slots == ()


def test_619a_semantics_unchanged():
    from bugbounty_ai.research.execution_semantics import (
        NO_OBSERVATION_OUTCOME, SECURITY_OBSERVATION_OUTCOMES, classify_outcome)
    assert SECURITY_OBSERVATION_OUTCOMES == {"access_differs", "no_difference", "unknown"}
    assert classify_outcome(NO_OBSERVATION_OUTCOME) is \
        ExecutionSemantics.EXECUTION_SUCCESS_NO_OBSERVATION
    assert classify_outcome("access_differs") is ExecutionSemantics.OBSERVATION_AVAILABLE
