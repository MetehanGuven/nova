"""Phase 6.8 -- guest credential abstraction (fail-closed, no I/O).

Adversarial focus: no fail-open, no secret leakage into repr/str/format/pickle/
audit-redaction, no arbitrary provider injection, and no credential field on any
pipeline-carried type.
"""
import ast
import copy
import dataclasses
import pathlib
import pickle

import pytest

from bugbounty_ai.core.redaction import REDACTED, redact
from bugbounty_ai.tools.guest_credentials import (
    CredentialError,
    CredentialPurpose,
    CredentialUnavailableError,
    GuestCredential,
    GuestCredentialProvider,
    GuestCredentialRequest,
    NullCredentialProvider,
    UnsafeCredentialProviderError,
    require_provider,
)

_ROOT = pathlib.Path(__file__).resolve().parent.parent
SECRET = "hunter2-TOPSECRET"


class FakeProvider(GuestCredentialProvider):
    """Test-only provider proving the scoped-consumer pattern works without the
    secret escaping."""
    def use(self, request, consumer):
        if not isinstance(request, GuestCredentialRequest):
            raise CredentialError("bad request")
        return consumer(GuestCredential(username="kali", secret=SECRET))


# --- null provider fails closed, never fails open -------------------------------

def test_null_provider_fails_closed_and_never_calls_consumer():
    calls = []
    provider = NullCredentialProvider()
    req = GuestCredentialRequest(session_id="s1")
    with pytest.raises(CredentialUnavailableError):
        provider.use(req, lambda cred: calls.append(cred))
    assert calls == []  # consumer never ran -> no fail-open


def test_null_provider_is_the_default_provider_type():
    assert isinstance(NullCredentialProvider(), GuestCredentialProvider)


# --- request carries no secret --------------------------------------------------

def test_request_has_no_secret_field():
    fields = {f.name for f in dataclasses.fields(GuestCredentialRequest)}
    assert fields == {"session_id", "purpose"}
    forbidden = {"secret", "password", "passwd", "token", "api_key", "credential",
                 "gu", "gp", "username", "key", "passphrase"}
    assert fields & forbidden == set()


def test_request_requires_session_and_typed_purpose():
    with pytest.raises(CredentialError):
        GuestCredentialRequest(session_id="")
    with pytest.raises(CredentialError):
        GuestCredentialRequest(session_id="s", purpose="guest_program_execution")  # type: ignore[arg-type]
    assert GuestCredentialRequest(session_id="s").purpose is \
        CredentialPurpose.GUEST_PROGRAM_EXECUTION


# --- credential holder is leak-resistant ----------------------------------------

def test_secret_never_appears_in_repr_str_or_format():
    cred = GuestCredential(username="kali", secret=SECRET)
    for rendered in (repr(cred), str(cred), f"{cred}", format(cred), f"{cred!r}",
                     f"{cred!s}", "{}".format(cred)):
        assert SECRET not in rendered
        assert REDACTED in rendered
    assert cred.reveal() == SECRET  # only explicit accessor exposes it


def test_credential_cannot_be_pickled_or_copied():
    cred = GuestCredential(username="kali", secret=SECRET)
    with pytest.raises(Exception):
        pickle.dumps(cred)
    with pytest.raises(Exception):
        copy.copy(cred)
    with pytest.raises(Exception):
        copy.deepcopy(cred)


def test_credential_has_no_public_secret_attribute():
    cred = GuestCredential(username="kali", secret=SECRET)
    # __slots__ keeps the secret private; only reveal() exposes it.
    assert not hasattr(cred, "secret")
    assert not hasattr(cred, "__dict__")
    public = [n for n in dir(cred) if not n.startswith("_")]
    assert set(public) == {"reveal", "username"}


def test_redaction_masks_credential_shaped_audit_payloads():
    # Defence in depth: even if a dict with a secret key reached the audit path.
    out = redact({"password": SECRET, "credential": SECRET, "note": "ok"})
    assert out["password"] == REDACTED and out["credential"] == REDACTED
    assert out["note"] == "ok"


# --- scoped consumer: secret does not escape use() ------------------------------

def test_use_returns_consumer_value_not_the_credential():
    provider = FakeProvider()
    req = GuestCredentialRequest(session_id="s1")
    # A well-behaved consumer returns a non-secret summary.
    result = provider.use(req, lambda cred: f"user={cred.username}")
    assert result == "user=kali"
    assert SECRET not in result


def test_consumer_receives_a_leak_resistant_credential():
    provider = FakeProvider()
    captured = {}
    provider.use(GuestCredentialRequest(session_id="s1"),
                 lambda cred: captured.update(repr=repr(cred), user=cred.username))
    assert SECRET not in captured["repr"]
    assert captured["user"] == "kali"


# --- arbitrary injection fails closed -------------------------------------------

@pytest.mark.parametrize("bad", [
    "root:toor", {"username": "x", "secret": "y"}, lambda r, c: c(None),
    object(), None, 42,
])
def test_require_provider_rejects_non_providers(bad):
    with pytest.raises(UnsafeCredentialProviderError):
        require_provider(bad)


def test_require_provider_accepts_real_providers():
    assert isinstance(require_provider(NullCredentialProvider()), GuestCredentialProvider)


# --- module does no I/O ----------------------------------------------------------

def test_module_imports_no_io_or_keychain_primitive():
    src = (_ROOT / "tools" / "guest_credentials.py").read_text()
    tree = ast.parse(src)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        if isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__"}
    forbidden = {"subprocess", "socket", "ssl", "os", "paramiko", "fabric",
                 "requests", "urllib", "keyring", "ctypes", "pty"}
    assert imported & forbidden == set(), imported & forbidden


# --- no credential field leaks into any pipeline-carried type --------------------

def test_pipeline_types_have_no_credential_fields():
    from bugbounty_ai.research.experiment import Experiment
    from bugbounty_ai.tools.execution import ExecutionRequest
    from bugbounty_ai.tools.guest_actions import GuestEnvironmentOperation, GuestOperation
    from bugbounty_ai.tools.vmware_kali_channel import VMwareChannelConfig
    forbidden = {"secret", "password", "passwd", "token", "api_key", "apikey",
                 "credential", "credentials", "gu", "gp", "passphrase",
                 "private_key"}
    for cls in (Experiment, ExecutionRequest, GuestOperation,
                GuestEnvironmentOperation, VMwareChannelConfig):
        names = {f.name for f in dataclasses.fields(cls)}
        assert names & forbidden == set(), (cls.__name__, names & forbidden)


# --- credential layer not yet wired into execution ------------------------------

def test_credential_layer_not_wired_into_execution():
    for rel in ("research/runner.py", "research/executor.py",
                "tools/vmware_kali_channel.py", "tools/kali_executor.py",
                "tools/guest_actions.py"):
        text = (_ROOT / rel).read_text().lower()
        assert "guestcredential" not in text and "credentialprovider" not in text, rel
