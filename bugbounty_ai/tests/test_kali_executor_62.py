"""Phase 6.2 -- Kali executor safe skeleton.

Verifies the skeleton fills the existing executor slot without opening any
capability: correct ABC, immutable secret-free spec, VMware-Fusion-only,
fail-closed metadata, and an `execute()` that refuses before doing any I/O.
Also pins that the LAB default path and the tool registry are untouched, and
that nothing wired the Kali executor into the production pipeline.
"""
import ast
import dataclasses
import pathlib
import socket
import subprocess

import pytest

from bugbounty_ai.research.executor import ExecutorError, ExperimentExecutor
from bugbounty_ai.tools.kali_executor import (
    Hypervisor,
    KaliAccessMethod,
    KaliConnectionSpec,
    KaliConnectionSpecError,
    KaliControlledExecutor,
    KaliExecutorNotEnabledError,
    KaliNetworkMode,
)
from bugbounty_ai.tools.registry import default_lab_registry

_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _spec(**over):
    base = dict(hypervisor=Hypervisor.VMWARE_FUSION,
                access_method=KaliAccessMethod.UNCONFIGURED,
                network_mode=KaliNetworkMode.HOST_ONLY,
                guest_identifier="kali-lab")
    base.update(over)
    return KaliConnectionSpec(**base)


# --- ABC / slot -----------------------------------------------------------------

def test_implements_the_existing_executor_abc():
    ex = KaliControlledExecutor(spec=_spec())
    assert isinstance(ex, ExperimentExecutor)
    assert issubclass(KaliControlledExecutor, ExperimentExecutor)


# --- spec immutability + no secret field ----------------------------------------

def test_connection_spec_is_frozen():
    spec = _spec()
    with pytest.raises(dataclasses.FrozenInstanceError):
        spec.hypervisor = Hypervisor.VMWARE_FUSION  # type: ignore[misc]


def test_connection_spec_carries_no_secret_field():
    fields = {f.name for f in dataclasses.fields(KaliConnectionSpec)}
    assert fields == {"hypervisor", "access_method", "network_mode",
                      "guest_identifier", "guest_address"}
    forbidden = {"password", "secret", "api_key", "apikey", "token",
                 "credential", "credentials", "key", "passphrase"}
    assert fields & forbidden == set()


# --- VMware Fusion only ----------------------------------------------------------

def test_vmware_fusion_metadata_is_accepted():
    spec = _spec(guest_address="192.0.2.10")
    assert spec.hypervisor is Hypervisor.VMWARE_FUSION
    assert spec.hypervisor.value == "vmware_fusion"
    assert KaliControlledExecutor(spec=spec).spec is spec


def test_other_hypervisors_are_not_selectable():
    # The type has no UTM / VirtualBox members at all.
    names = {m.name for m in Hypervisor}
    assert names == {"VMWARE_FUSION"}
    with pytest.raises(ValueError):
        Hypervisor("utm")
    with pytest.raises(ValueError):
        Hypervisor("virtualbox")


# --- fail-closed metadata --------------------------------------------------------

@pytest.mark.parametrize("over", [
    {"hypervisor": "vmware_fusion"},          # raw string, not the enum
    {"access_method": "ssh"},                 # unknown/raw access method
    {"network_mode": "bridged"},              # bridging is not selectable
    {"network_mode": "nat"},
    {"guest_identifier": ""},                 # empty identifier
    {"guest_identifier": "   "},
    {"guest_address": ""},                    # provided but empty
])
def test_invalid_metadata_fails_closed(over):
    with pytest.raises(KaliConnectionSpecError):
        _spec(**over)


def test_executor_requires_a_validated_spec():
    with pytest.raises(KaliConnectionSpecError):
        KaliControlledExecutor(spec=object())  # type: ignore[arg-type]


# --- execute() refuses without any I/O ------------------------------------------

def test_execute_refuses_and_is_an_executor_error():
    ex = KaliControlledExecutor(spec=_spec())
    with pytest.raises(KaliExecutorNotEnabledError):
        ex.execute(experiment=None)  # type: ignore[arg-type]
    # Refusal is catchable as the generic executor failure the pipeline expects.
    with pytest.raises(ExecutorError):
        ex.execute(experiment=None)  # type: ignore[arg-type]


def test_execute_performs_no_io(monkeypatch):
    """If execute() tried to touch the network or a subprocess we would see the
    tripwire, not the refusal. We see the refusal -> no I/O was attempted."""
    def boom(*a, **k):  # pragma: no cover - must never be called
        raise AssertionError("I/O attempted by the Kali skeleton")

    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(subprocess, "run", boom)
    ex = KaliControlledExecutor(spec=_spec())
    with pytest.raises(KaliExecutorNotEnabledError):
        ex.execute(experiment=None)  # type: ignore[arg-type]


def test_module_imports_no_execution_primitive():
    src = (_ROOT / "tools" / "kali_executor.py").read_text()
    tree = ast.parse(src)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    forbidden = {"subprocess", "socket", "ssl", "paramiko", "fabric",
                 "requests", "urllib", "http", "importlib", "os", "pty",
                 "telnetlib", "asyncio"}
    assert imported & forbidden == set(), imported & forbidden


# --- LAB default path + registry untouched, Kali not wired in -------------------

def test_lab_registry_is_unchanged():
    reg = default_lab_registry()
    names = sorted(t.name for t in reg.all())
    assert names == ["lab.observer", "lab.parameter-probe",
                     "lab.resource-compare", "lab.role-compare"]


def test_kali_executor_is_confined_to_the_opt_in_coordinated_registry():
    # The core research pipeline stays Kali-free: the loop, the runner and the
    # tool boundary/adapter never hardcode Kali. (Step 32 added Kali as a typed
    # tool DEFINITION, but only inside the explicit default_coordinated_registry
    # opt-in in registry.py -- asserted positively below -- so registry.py is no
    # longer part of this ban.)
    for rel in ("research/runner.py", "research/loop.py",
                "tools/execution.py", "tools/adapter.py"):
        text = (_ROOT / rel).read_text().lower()
        assert "kali" not in text, f"{rel} references Kali; the core pipeline must not"
    # The LAB default registry remains Kali-free; Kali only ever enters through
    # the explicit coordinated registry, whose execution is still gated.
    from bugbounty_ai.tools.registry import (
        default_coordinated_registry, default_lab_registry)
    assert not any("kali" in t.name.lower() for t in default_lab_registry().all())
    assert any("kali" in t.name.lower() for t in default_coordinated_registry().all())
