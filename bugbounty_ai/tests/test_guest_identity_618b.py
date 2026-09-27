"""Phase 6.18B -- real guest identity correction (deterministic, fakes only).

The Kali guest's login name is `metehan`, so the vmrun `-gu` value and the
Keychain account must both be `metehan`. No real Keychain, no real vmrun, no
guest execution here -- and no real password anywhere (a dummy is used).
"""
import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.persistence import db
from bugbounty_ai.research.experiment import Experiment
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools import lab_environment as lab
from bugbounty_ai.tools.execution_backend import (
    ExecutionBackend, KaliExecutionConfig, build_executor)
from bugbounty_ai.tools.guest_execution_preparation import GuestExecutionPreparer
from bugbounty_ai.tools.keychain_credential_provider import (
    KeychainItemSpec, KeychainItemSpecError, KeychainLookupAdapter,
    MacOSKeychainCredentialProvider)
from bugbounty_ai.tools.kali_executor import (
    Hypervisor, KaliAccessMethod, KaliConnectionSpec, KaliControlledExecutor,
    KaliNetworkMode)
from bugbounty_ai.tools.lab_executor import LabControlledToolExecutor
from bugbounty_ai.tools.vmrun_credential_boundary import VmrunCredentialBoundary
from bugbounty_ai.tools.vmrun_program_adapter import (
    RawRunOutcome, VmrunProgramAdapter, VmrunSubprocessRunner)
from bugbounty_ai.tools.vmware_kali_channel import VMwareChannelConfig

# A stand-in secret. The real password is never stored in this repository.
DUMMY = "dummy-not-the-real-password"
USER = "metehan"
IP = "172.16.17.128"
VMX = "/Users/x/Kali.vmwarevm/Kali.vmx"
VMRUN = "/Applications/VMware Fusion.app/Contents/Library/vmrun"


def M(v):
    return MetricValue.ok(v)


NORMAL = HostSnapshot(memory_pressure=M(0.2), free_memory_gb=M(6.0), total_memory_gb=M(16.0),
                      swap_used_gb=M(0.0), cpu_load_ratio=M(0.3), thermal_pressure=M(0.1))


class FakeKeychain(KeychainLookupAdapter):
    """Mirrors the real provider contract: the username IS the item account."""
    def __init__(self, *, error=None):
        self.calls, self.seen, self._error = 0, [], error

    def lookup(self, item):
        self.calls += 1
        self.seen.append((item.service, item.account))
        if self._error is not None:
            raise self._error
        return (item.account, DUMMY)


class SpyRunner(VmrunSubprocessRunner):
    def __init__(self, outcome=None):
        self.calls, self.last_argv = 0, None
        self._outcome = outcome or RawRunOutcome(exit_code=0, stdout="", stderr="")

    def run(self, argv, *, timeout_s):
        self.calls += 1
        self.last_argv = list(argv)
        return self._outcome


def _policy():
    return ProgramPolicy(program="lab:local-kali", policy_version="p1", scope_version="s1",
                         authorization_source="lab:local-kali",
                         rules=(ScopeRule(ScopeRuleKind.DOMAIN, IP, True),))


def _spec():
    return KaliConnectionSpec(hypervisor=Hypervisor.VMWARE_FUSION,
                              access_method=KaliAccessMethod.UNCONFIGURED,
                              network_mode=KaliNetworkMode.HOST_ONLY,
                              guest_identifier="kali", guest_address=IP)


def _kali_config(sid, *, account=USER, keychain=None, runner=None):
    provider = MacOSKeychainCredentialProvider(
        adapter=keychain or FakeKeychain(),
        item=KeychainItemSpec(service=lab.KEYCHAIN_SERVICE, account=account))
    return KaliExecutionConfig(
        spec=_spec(), session_id=sid,
        preparer=GuestExecutionPreparer(VmrunCredentialBoundary(provider)),
        program_adapter=VmrunProgramAdapter(
            config=VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION,
                                       vmx_path=VMX, vmrun_path=VMRUN),
            runner=runner or SpyRunner()),
        enabled=True)


def _session(tmp_path):
    sid = f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / "bb.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:local-kali")
    rs = ResearchSession.create(conn, machine, _policy().authorization(), objective="618b")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=10))
    return conn, machine, rs, sid, budget, ResourceGovernor(FakeMetricProvider(NORMAL))


def _runner(conn, machine, rs, sid, budget, gov, executor=None):
    return ExperimentRunner(conn=conn, session_id=sid, machine=machine,
                            scope_guard=ScopeGuard(), approval_gate=rs.approval_gate(),
                            budget_store=budget, resource_governor=gov, executor=executor)


def _experiment(sid):
    auth = _policy().authorization()
    return Experiment(
        experiment_id=str(uuid.uuid4()), session_id=sid, hypothesis_id=None,
        target_ref=IP, action_type="observe.response", idempotency_key="k1",
        parameters={}, authorization_source=auth.authorization_source,
        scope_version=auth.scope_version, policy_version=auth.policy_version)


T = Target(scheme="https", host=IP, path="/")


def _run(runner, sid, x, *, target=T):
    return runner.run(x, target=target, policy=_policy(), scopes=[(BudgetScope.SESSION, sid)])


# ===================== identity configuration =================================

def test_guest_username_is_metehan():
    assert lab.GUEST_USERNAME == "metehan"


def test_keychain_account_equals_guest_username():
    # The provider derives the vmrun -gu value from the item account, so these
    # must never drift apart.
    assert lab.KEYCHAIN_ACCOUNT == lab.GUEST_USERNAME == "metehan"
    assert lab.KEYCHAIN_SERVICE == "nova-lab-kali"
    item = lab.keychain_item()
    assert (item.service, item.account) == ("nova-lab-kali", "metehan")


def test_username_defined_in_exactly_one_place():
    """Both manual harnesses must import the identity, not redefine it."""
    import bugbounty_ai.tools.real_kali_readiness_check as readiness
    import bugbounty_ai.tools.real_kali_smoke_test as smoke
    assert smoke.KEYCHAIN_ACCOUNT is lab.KEYCHAIN_ACCOUNT
    assert readiness.KEYCHAIN_ACCOUNT is lab.KEYCHAIN_ACCOUNT
    assert smoke.KEYCHAIN_SERVICE is lab.KEYCHAIN_SERVICE
    assert readiness.KEYCHAIN_SERVICE is lab.KEYCHAIN_SERVICE


def test_lab_environment_holds_no_secret():
    import dataclasses  # noqa: F401
    src = {k: v for k, v in vars(lab).items() if isinstance(v, str)}
    for name in src:
        assert not any(t in name.lower() for t in ("password", "secret", "token", "pass"))
    # and nothing that looks like a stored credential value
    assert DUMMY not in "".join(src.values())


# ===================== lookup + argv carry the right identity =================

def test_keychain_lookup_uses_the_intended_account():
    kc = FakeKeychain()
    provider = MacOSKeychainCredentialProvider(adapter=kc, item=lab.keychain_item())
    from bugbounty_ai.tools.guest_credentials import GuestCredentialRequest
    user = provider.use(GuestCredentialRequest(session_id="s1"), lambda c: c.username)
    assert kc.seen == [("nova-lab-kali", "metehan")]
    assert user == "metehan"


def test_vmrun_argv_contains_metehan_after_gu(tmp_path):
    spy, kc = SpyRunner(), FakeKeychain()
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, keychain=kc, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    assert _run(runner, sid, _experiment(sid)).outcome is RunOutcome.EXECUTED
    argv = spy.last_argv
    assert argv[argv.index("-gu") + 1] == "metehan"
    assert argv.index("-gu") < argv.index("runProgramInGuest")   # order still right
    assert argv[-1] == "/bin/true"
    assert kc.seen == [("nova-lab-kali", "metehan")]
    conn.close()


def test_password_never_asserted_or_present_in_observation(tmp_path):
    """This test deliberately asserts identity only -- never a password value."""
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    _run(runner, sid, _experiment(sid))
    obs = rs.observations().all()[0]
    assert DUMMY not in obs.detail and DUMMY not in repr(obs)
    rows = conn.execute("SELECT details FROM audit_events").fetchall()
    assert all(DUMMY not in (r["details"] or "") for r in rows)
    conn.close()


# ===================== fail-closed behaviours preserved =======================

def test_wrong_username_item_fails_closed(tmp_path):
    """Looking up an account that has no Keychain item fails closed -- no vmrun."""
    from bugbounty_ai.tools.keychain_credential_provider import KeychainCredentialNotFound
    spy = SpyRunner()
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(
        ExecutionBackend.KALI, conn=conn, session_id=sid,
        kali_config=_kali_config(sid, account="wronguser", runner=spy,
                                 keychain=FakeKeychain(
                                     error=KeychainCredentialNotFound("no item"))))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "executor"
    assert spy.calls == 0 and rs.observations().all() == []
    conn.close()


def test_session_mismatch_still_fails_closed(tmp_path):
    spy, kc = SpyRunner(), FakeKeychain()
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    cfg = _kali_config("other-session", keychain=kc, runner=spy)
    ex = KaliControlledExecutor(spec=_spec(), session_id="other-session", enabled=True,
                                preparer=cfg.preparer, program_adapter=cfg.program_adapter)
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "executor"
    assert kc.calls == 0 and spy.calls == 0
    conn.close()


@pytest.mark.parametrize("bad", ["-gu", "--user", "me tehan", "me;tehan", "$(whoami)",
                                 "a|b", "", "root -gp x"])
def test_arbitrary_username_injection_impossible(bad):
    """The account is a validated identifier: option/shell injection is rejected
    before any Keychain lookup or argv construction."""
    with pytest.raises(KeychainItemSpecError):
        KeychainItemSpec(service=lab.KEYCHAIN_SERVICE, account=bad)


# ===================== unchanged architecture =================================

def test_lab_default_unchanged(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    runner = _runner(conn, machine, rs, sid, budget, gov)
    assert isinstance(runner._executor, LabControlledToolExecutor)
    conn.close()


def test_gate_failure_still_blocks_credential_and_vmrun(tmp_path):
    spy, kc = SpyRunner(), FakeKeychain()
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, keychain=kc, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    machine.emergency_stop(reason="human")
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "emergency"
    assert kc.calls == 0 and spy.calls == 0
    conn.close()
