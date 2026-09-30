"""Step 35B: Kali-Resident Real Burp Multi-Leg Integration Test Suite.

Verifies all mandatory corrections:
1. Immutable Precommitted Multi-Leg Execution Plan (UUIDv5, deterministic group and request IDs, SHA-256 group contract hash)
2. Security Boundaries & Rejections (Deference of compare.role_access, banned parameter names, safe header allowlist, URL hygiene)
3. Gate 3 Approval Binding & Atomic Single-Use Consumption (status GRANTED -> CONSUMED)
4. Budget Accounting (reserve 2, commit 2 on completion; release 1 on partial/aborted)
5. Inter-Leg Dual Barriers (Host-side session state check and In-guest pre-socket cancel marker check)
6. 8-Level Deterministic Outcome Precedence Order
7. Real In-Guest Kali Acceptance Tests via Burp (127.0.0.1:8080) to loopback fixture
8. Process Hygiene & Invariance (Zero leaked processes, Burp remains alive, 24 app tables)
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
from typing import Any, Mapping
import urllib.request
import uuid

import pytest

from bugbounty_ai.approval.gate import ApprovalGate, ApprovalStatus
from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.guest.burp_client import execute_request_via_proxy
from bugbounty_ai.research.experiment import ActionRisk, Experiment, ExperimentStatus
from bugbounty_ai.tools.burp_envelope import (
    ALLOWED_OUTBOUND_HEADERS,
    BANNED_PROBE_PARAM_KEYS,
    BurpExecutionOutcome,
    BurpRequestEnvelope,
    MultiLegExecutionPlan,
    build_multi_leg_execution_plan,
    make_action_group_id,
)
from bugbounty_ai.tools.burp_executor import (
    BurpAccessMethod,
    BurpConnectionSpec,
    BurpControlledExecutor,
    BurpExecutionConfig,
    BurpExecutionError,
    BurpResponse,
    KaliGuestBurpTransport,
    MalformedRequestError,
)
from bugbounty_ai.tools.guest_supervisor_client import KaliGuestSupervisorClient
from bugbounty_ai.tools.kali_burp_readiness import KaliBurpReadinessChecker, KaliBurpReadinessStatus
from bugbounty_ai.tools.kali_executor import Hypervisor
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
from bugbounty_ai.tools.vmware_kali_channel import VMwareChannelConfig


# ==============================================================================
# 1. Immutable Multi-Leg Plan & Envelope Binding Tests
# ==============================================================================

class TestMultiLegPlanAndEnvelopeBinding:
    """Verifies precommitted execution plan construction, UUIDv5 identifiers, and canonical binding."""

    def test_plan_deterministic_uuidv5_and_request_ids(self):
        sid = "sess-uuid-test"
        eid = "exp-001"
        pol_hash = hashlib.sha256(b"policy_v1").hexdigest()
        action = "probe.parameter"

        gid1 = make_action_group_id(sid, eid, "idemp-1", pol_hash, action)
        gid2 = make_action_group_id(sid, eid, "idemp-1", pol_hash, action)
        assert gid1 == gid2
        assert gid1.startswith("grp-")
        assert len(gid1) == 20

        # Different idempotency key produces different group ID
        gid3 = make_action_group_id(sid, eid, "idemp-2", pol_hash, action)
        assert gid3 != gid1

        plan, env1, env2 = build_multi_leg_execution_plan(
            session_id=sid,
            experiment_id=eid,
            idempotency_key="idemp-1",
            compiled_policy_hash=pol_hash,
            action_type=action,
            leg1_url="http://127.0.0.1:8080/probe",
            probe_param_name="test_param",
            probe_param_marker="marker_alpha",
            timeout_s=5.0,
        )

        assert plan.action_group_id == gid1
        assert plan.expected_requests == 2
        assert plan.leg1_request_id == f"req-{gid1}-leg1"
        assert plan.leg2_request_id == f"req-{gid1}-leg2"
        assert plan.leg1_url == "http://127.0.0.1:8080/probe"
        assert plan.leg2_url == "http://127.0.0.1:8080/probe?test_param=marker_alpha"
        assert len(plan.group_contract_hash) == 64

        assert env1.request_id == f"req-{gid1}-leg1"
        assert env1.leg_number == 1
        assert env1.total_legs == 2
        assert env1.action_group_id == gid1
        assert env1.group_contract_hash == plan.group_contract_hash

        assert env2 is not None
        assert env2.request_id == f"req-{gid1}-leg2"
        assert env2.leg_number == 2
        assert env2.total_legs == 2
        assert env2.action_group_id == gid1
        assert env2.group_contract_hash == plan.group_contract_hash

    def test_canonical_group_contract_hash_tamper_resistance(self):
        sid = "sess-tamper-test"
        eid = "exp-002"
        pol_hash = hashlib.sha256(b"policy_v2").hexdigest()

        plan1, _, _ = build_multi_leg_execution_plan(
            session_id=sid,
            experiment_id=eid,
            idempotency_key="idemp-tamper",
            compiled_policy_hash=pol_hash,
            action_type="compare.resource_access",
            leg1_url="http://127.0.0.1:8080/res1",
            leg2_url="http://127.0.0.1:8080/res2",
            timeout_s=10.0,
        )

        # Altering leg2_url changes group contract hash
        plan2, _, _ = build_multi_leg_execution_plan(
            session_id=sid,
            experiment_id=eid,
            idempotency_key="idemp-tamper",
            compiled_policy_hash=pol_hash,
            action_type="compare.resource_access",
            leg1_url="http://127.0.0.1:8080/res1",
            leg2_url="http://127.0.0.1:8080/res3",
            timeout_s=10.0,
        )
        assert plan1.group_contract_hash != plan2.group_contract_hash

        # Leg envelopes pass double validation
        assert plan1.group_contract_hash == plan1.compute_group_contract_hash()
        import dataclasses
        tampered_plan = dataclasses.replace(plan1, leg2_url="http://127.0.0.1:8080/res_tampered")
        assert tampered_plan.compute_group_contract_hash() != plan1.group_contract_hash


# ==============================================================================
# 2. Security Boundaries & Rejection Tests
# ==============================================================================

class TestSecurityBoundariesAndRejections:
    """Verifies fail-closed rejection of banned actions, parameters, headers, and out-of-scope targets."""

    def test_compare_role_access_deferred_fails_closed(self):
        pol_hash = hashlib.sha256(b"pol").hexdigest()
        with pytest.raises(MalformedRequestError, match="Unsupported action type"):
            build_multi_leg_execution_plan(
                session_id="sess-role",
                experiment_id="exp-role",
                idempotency_key="idemp-role",
                compiled_policy_hash=pol_hash,
                action_type="compare.role_access",
                leg1_url="http://127.0.0.1:8080/test",
            )

        transport = KaliGuestBurpTransport(proxy_port=8080)
        with pytest.raises(BurpExecutionError, match="compare.role_access is deferred"):
            transport.execute_role_compare(
                target_ref="http://127.0.0.1:8080/test",
                parameters={},
                limits={},
            )

    def test_banned_probe_parameter_names_rejected(self):
        pol_hash = hashlib.sha256(b"pol").hexdigest()
        for banned in BANNED_PROBE_PARAM_KEYS:
            with pytest.raises(MalformedRequestError, match="Banned probe parameter"):
                build_multi_leg_execution_plan(
                    session_id="sess-banned",
                    experiment_id="exp-banned",
                    idempotency_key="idemp-banned",
                    compiled_policy_hash=pol_hash,
                    action_type="probe.parameter",
                    leg1_url="http://127.0.0.1:8080/probe",
                    probe_param_name=banned,
                    probe_param_marker="inert",
                )

    def test_probe_parameter_syntax_validation(self):
        pol_hash = hashlib.sha256(b"pol").hexdigest()
        # Disallow spaces, punctuation other than [a-zA-Z0-9_.-]
        invalid_names = ["param name", "param$val", "param;id", "a" * 65, ""]
        for bad_name in invalid_names:
            with pytest.raises(MalformedRequestError, match="Invalid probe parameter name"):
                build_multi_leg_execution_plan(
                    session_id="sess-syntax",
                    experiment_id="exp-syntax",
                    idempotency_key="idemp-syntax",
                    compiled_policy_hash=pol_hash,
                    action_type="probe.parameter",
                    leg1_url="http://127.0.0.1:8080/probe",
                    probe_param_name=bad_name,
                    probe_param_marker="inert",
                )

    def test_base_url_with_preexisting_query_rejected(self):
        pol_hash = hashlib.sha256(b"pol").hexdigest()
        with pytest.raises(MalformedRequestError, match="pre-existing query parameters"):
            build_multi_leg_execution_plan(
                session_id="sess-query",
                experiment_id="exp-query",
                idempotency_key="idemp-query",
                compiled_policy_hash=pol_hash,
                action_type="probe.parameter",
                leg1_url="http://127.0.0.1:8080/probe?foo=bar",
                probe_param_name="valid_param",
                probe_param_marker="inert",
            )

    def test_non_loopback_target_rejected(self):
        pol_hash = hashlib.sha256(b"pol").hexdigest()
        with pytest.raises(MalformedRequestError, match="not loopback"):
            build_multi_leg_execution_plan(
                session_id="sess-ext",
                experiment_id="exp-ext",
                idempotency_key="idemp-ext",
                compiled_policy_hash=pol_hash,
                action_type="probe.parameter",
                leg1_url="http://attacker.com:8080/probe",
                probe_param_name="param",
                probe_param_marker="inert",
            )

    def test_envelope_forbids_sensitive_headers(self):
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        exp_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 60))

        env = BurpRequestEnvelope(
            request_id="req-hdr-test",
            session_id="sess-hdr",
            experiment_id="exp-hdr",
            tool_id="burp_controlled",
            action_type="observe.response",
            method="GET",
            target_url="http://127.0.0.1:8080/test",
            policy_hash="pol-hash",
            clearance_id="clr-001",
            issued_at=now_iso,
            expires_at=exp_iso,
            headers={"Authorization": "Bearer secret-token", "Cookie": "session=secret"},
        ).with_computed_hash()

        is_valid, outcome, detail = env.validate_content()
        assert is_valid is False
        assert outcome == BurpExecutionOutcome.CONTRACT_MISMATCH
        assert "forbidden" in detail.lower()


# ==============================================================================
# 3. Gate 3 Approval Binding & Atomic Consumption Tests
# ==============================================================================

class TestGate3ApprovalBindingAndAtomicConsumption:
    """Verifies Gate 3 group contract hash binding and single-use atomic consumption."""

    def test_group_contract_hash_approval_binding_and_consumption(self, tmp_path):
        from bugbounty_ai.persistence import db
        conn = db.connect(str(tmp_path / "appr.db"))

        sid = f"sess-appr-{uuid.uuid4().hex[:8]}"
        eid = "exp-appr-01"
        pol_hash = hashlib.sha256(b"pol_gate3").hexdigest()

        plan, _, _ = build_multi_leg_execution_plan(
            session_id=sid,
            experiment_id=eid,
            idempotency_key="idemp-appr",
            compiled_policy_hash=pol_hash,
            action_type="probe.parameter",
            leg1_url="http://127.0.0.1:8080/probe",
            probe_param_name="p",
            probe_param_marker="m",
        )

        gate = ApprovalGate(conn, sid)
        gate.request(eid, reason=f"Group plan {plan.group_contract_hash}")
        assert gate.is_approved(eid) is False
        assert gate.is_approved_for_group(eid, plan.group_contract_hash) is False

        # Human approves
        gate.grant(eid, Actor.HUMAN)
        assert gate.is_approved(eid) is True
        assert gate.is_approved_for_group(eid, plan.group_contract_hash) is True
        # Mismatched group hash fails
        assert gate.is_approved_for_group(eid, "0" * 64) is False

        # Atomic single-use spend
        consumed = gate.consume_approval(eid, plan.group_contract_hash)
        assert consumed is True
        assert gate.status_of(eid) == ApprovalStatus.CONSUMED
        assert gate.is_approved(eid) is False
        assert gate.is_approved_for_group(eid, plan.group_contract_hash) is False

        # Second spend fails (single-use guarantee)
        assert gate.consume_approval(eid, plan.group_contract_hash) is False


# ==============================================================================
# 4. Budget Accounting Tests
# ==============================================================================

class TestBudgetGovernorAccounting:
    """Verifies reservation of 2 units and release of 1 unit on partial/aborted execution."""

    def test_budget_reserve_2_and_release_1_on_partial(self, tmp_path):
        from bugbounty_ai.persistence import db
        db_path = str(tmp_path / "budget.db")
        db.connect(db_path)
        budget = BudgetStore(db_path)
        sid = "sess-budget"
        scope = (BudgetScope.SESSION, sid)
        budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=10))

        # Reserve 2 units prospective calls for multi-leg execution
        dec = budget.reserve([scope], count=2)
        assert dec.granted is True

        usage = budget.get_usage(BudgetScope.SESSION, sid)
        assert usage.calls_used == 2

        # Partial execution: only Leg 1 executed, release 1 unit
        budget.release([scope], count=1)  # Releases 1 unused call unit

        final_usage = budget.get_usage(BudgetScope.SESSION, sid)
        assert final_usage.calls_used == 1


# ==============================================================================
# 5. Dual Barrier Interruption Tests
# ==============================================================================

class TestInterruptionAndDualBarriers:
    """Verifies Race Point 1 (Host session state check) and Race Point 2 (Guest cancel marker)."""

    def test_barrier_1_host_side_check_aborts_leg_2_on_paused(self, tmp_path):
        from bugbounty_ai.persistence import db
        conn = db.connect(str(tmp_path / "barrier1.db"))
        sid = f"sess-b1-{uuid.uuid4().hex[:8]}"

        # Initialize session in RUNNING
        conn.execute(
            "INSERT INTO sessions (session_id, mode, state, created_at, updated_at) VALUES (?, 'STANDARD', 'RUNNING', datetime('now'), datetime('now'))",
            (sid,),
        )
        conn.commit()

        transport = KaliGuestBurpTransport(
            proxy_port=8080,
            session_id=sid,
            conn=conn,
        )

        call_log = []

        def mock_dispatch(env: BurpRequestEnvelope) -> dict[str, Any]:
            call_log.append(env.leg_number)
            if env.leg_number == 1:
                # Transition session to PAUSED after Leg 1
                conn.execute("UPDATE sessions SET state = 'PAUSED' WHERE session_id = ?", (sid,))
                conn.commit()
                return {
                    "status": "EXECUTED",
                    "outcome": "EXECUTED",
                    "status_code": 200,
                    "headers": {},
                    "body": "baseline",
                    "duration_ms": 10.0,
                    "request_id": env.request_id,
                }
            return {
                "status": "EXECUTED",
                "outcome": "EXECUTED",
                "status_code": 200,
                "headers": {},
                "body": "probe_marker",
                "duration_ms": 10.0,
                "request_id": env.request_id,
            }

        transport._dispatch_leg = mock_dispatch  # type: ignore

        resp = transport.execute_probe(
            target_ref="http://127.0.0.1:8080/probe",
            parameters={"probe_param_name": "test", "probe_param_marker": "marker"},
            limits={"timeout_s": 5.0, "max_response_bytes": 1048576},
        )

        assert resp.outcome == "comparison_aborted"
        assert "Barrier 1" in resp.detail
        # Exactly Leg 1 was called; Leg 2 was NEVER dispatched
        assert call_log == [1]

    def test_barrier_2_in_guest_cancel_marker_halts_pre_socket(self, tmp_path, monkeypatch):
        sid = f"sess-b2-{uuid.uuid4().hex[:8]}"
        marker_file = tmp_path / f"cancel_{sid}"
        marker_file.write_text("CANCEL")
        monkeypatch.setenv("NOVA_CANCEL_MARKER_PATH", str(marker_file))

        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        exp_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 60))
        env = BurpRequestEnvelope(
            request_id="req-cancel-test",
            session_id=sid,
            experiment_id="exp-cancel",
            tool_id="burp_controlled",
            action_type="probe.parameter",
            method="GET",
            target_url="http://127.0.0.1:8080/probe",
            policy_hash="pol-hash",
            clearance_id="clr-001",
            issued_at=now_iso,
            expires_at=exp_iso,
        ).with_computed_hash()

        res = execute_request_via_proxy(env, proxy_host="127.0.0.1", proxy_port=8080)
        assert res["status"] == "FAILED"
        assert res["outcome"] == "INTERRUPTED"
        assert "cancelled prior to wire" in res["error_detail"].lower()


# ==============================================================================
# 6. Eight-Level Outcome Precedence Order Tests
# ==============================================================================

class TestEightLevelPrecedenceOrder:
    """Verifies all 8 precedence levels compute deterministically without ambiguity."""

    def test_level_1_operator_interruption_wins(self):
        transport = KaliGuestBurpTransport(proxy_port=8080)
        transport._dispatch_leg = lambda env: {  # type: ignore
            "status": "FAILED", "outcome": "INTERRUPTED", "status_code": 0,
            "headers": {}, "body": "", "duration_ms": 1.0, "request_id": env.request_id,
        }
        resp = transport.execute_probe(
            target_ref="http://127.0.0.1:8080/probe",
            parameters={"probe_param_name": "p", "probe_param_marker": "m"},
            limits={"timeout_s": 5.0, "max_response_bytes": 1048576},
        )
        assert resp.outcome == "comparison_aborted"

    def test_level_2_leg_1_incomplete_wins(self):
        transport = KaliGuestBurpTransport(proxy_port=8080)
        transport._dispatch_leg = lambda env: {  # type: ignore
            "status": "FAILED", "outcome": "TIMEOUT", "status_code": 0,
            "error_detail": "Socket timed out", "headers": {}, "body": "",
            "duration_ms": 5000.0, "request_id": env.request_id,
        }
        resp = transport.execute_probe(
            target_ref="http://127.0.0.1:8080/probe",
            parameters={"probe_param_name": "p", "probe_param_marker": "m"},
            limits={"timeout_s": 5.0, "max_response_bytes": 1048576},
        )
        assert resp.outcome == "comparison_incomplete"

    def test_level_3_truncated_without_marker_wins(self):
        transport = KaliGuestBurpTransport(proxy_port=8080)

        def mock_dispatch(env: BurpRequestEnvelope) -> dict[str, Any]:
            if env.leg_number == 1:
                return {"status": "EXECUTED", "outcome": "EXECUTED", "status_code": 200, "headers": {}, "body": "base", "duration_ms": 1.0}
            return {
                "status": "EXECUTED", "outcome": "EXECUTED", "status_code": 200, "headers": {},
                "body": "huge_truncated", "truncated": True, "marker_observed": False,
                "captured_prefix_sha256": "abc123", "duration_ms": 1.0,
            }

        transport._dispatch_leg = mock_dispatch  # type: ignore
        resp = transport.execute_probe(
            target_ref="http://127.0.0.1:8080/probe",
            parameters={"probe_param_name": "p", "probe_param_marker": "m"},
            limits={"timeout_s": 5.0, "max_response_bytes": 1048576},
        )
        assert resp.outcome == "parameter_marker_not_observed_within_capture"

    def test_level_4_access_denied_wins_over_reflection(self):
        transport = KaliGuestBurpTransport(proxy_port=8080)

        def mock_dispatch(env: BurpRequestEnvelope) -> dict[str, Any]:
            if env.leg_number == 1:
                return {"status": "EXECUTED", "outcome": "EXECUTED", "status_code": 403, "headers": {}, "body": "forbidden", "duration_ms": 1.0}
            return {
                "status": "EXECUTED", "outcome": "EXECUTED", "status_code": 403, "headers": {},
                "body": "forbidden marker", "marker_observed": True, "duration_ms": 1.0,
            }

        transport._dispatch_leg = mock_dispatch  # type: ignore
        resp = transport.execute_probe(
            target_ref="http://127.0.0.1:8080/probe",
            parameters={"probe_param_name": "p", "probe_param_marker": "marker"},
            limits={"timeout_s": 5.0, "max_response_bytes": 1048576},
        )
        assert resp.outcome == "access_denied"

    def test_level_5_parameter_marker_reflected(self):
        transport = KaliGuestBurpTransport(proxy_port=8080)

        def mock_dispatch(env: BurpRequestEnvelope) -> dict[str, Any]:
            if env.leg_number == 1:
                return {"status": "EXECUTED", "outcome": "EXECUTED", "status_code": 200, "headers": {}, "body": "hello", "duration_ms": 1.0}
            return {
                "status": "EXECUTED", "outcome": "EXECUTED", "status_code": 200, "headers": {},
                "body": "hello marker_xyz", "marker_observed": True, "duration_ms": 1.0,
            }

        transport._dispatch_leg = mock_dispatch  # type: ignore
        resp = transport.execute_probe(
            target_ref="http://127.0.0.1:8080/probe",
            parameters={"probe_param_name": "q", "probe_param_marker": "marker_xyz"},
            limits={"timeout_s": 5.0, "max_response_bytes": 1048576},
        )
        assert resp.outcome == "parameter_marker_reflected"

    def test_level_6_parameter_marker_not_reflected(self):
        transport = KaliGuestBurpTransport(proxy_port=8080)

        def mock_dispatch(env: BurpRequestEnvelope) -> dict[str, Any]:
            if env.leg_number == 1:
                return {"status": "EXECUTED", "outcome": "EXECUTED", "status_code": 200, "headers": {}, "body": "content1", "duration_ms": 1.0}
            return {
                "status": "EXECUTED", "outcome": "EXECUTED", "status_code": 200, "headers": {},
                "body": "content2", "marker_observed": False, "duration_ms": 1.0,
            }

        transport._dispatch_leg = mock_dispatch  # type: ignore
        resp = transport.execute_probe(
            target_ref="http://127.0.0.1:8080/probe",
            parameters={"probe_param_name": "q", "probe_param_marker": "marker_xyz"},
            limits={"timeout_s": 5.0, "max_response_bytes": 1048576},
        )
        assert resp.outcome == "parameter_marker_not_reflected"

    def test_level_7_response_equivalent(self):
        transport = KaliGuestBurpTransport(proxy_port=8080)

        def mock_dispatch(env: BurpRequestEnvelope) -> dict[str, Any]:
            return {
                "status": "EXECUTED", "outcome": "EXECUTED", "status_code": 200, "headers": {},
                "body": "same_body", "body_sha256": "hash_same", "duration_ms": 1.0,
            }

        transport._dispatch_leg = mock_dispatch  # type: ignore
        resp = transport.execute_resource_compare(
            target_ref="http://127.0.0.1:8080/res1",
            parameters={"comparison_target_url": "http://127.0.0.1:8080/res2"},
            limits={"timeout_s": 5.0, "max_response_bytes": 1048576},
        )
        assert resp.outcome == "response_equivalent"

    def test_level_8_response_difference_observed(self):
        transport = KaliGuestBurpTransport(proxy_port=8080)

        def mock_dispatch(env: BurpRequestEnvelope) -> dict[str, Any]:
            if env.leg_number == 1:
                return {
                    "status": "EXECUTED", "outcome": "EXECUTED", "status_code": 200, "headers": {},
                    "body": "alpha", "body_sha256": "hash_a", "duration_ms": 1.0,
                }
            return {
                "status": "EXECUTED", "outcome": "EXECUTED", "status_code": 200, "headers": {},
                "body": "beta", "body_sha256": "hash_b", "duration_ms": 1.0,
            }

        transport._dispatch_leg = mock_dispatch  # type: ignore
        resp = transport.execute_resource_compare(
            target_ref="http://127.0.0.1:8080/res1",
            parameters={"comparison_target_url": "http://127.0.0.1:8080/res2"},
            limits={"timeout_s": 5.0, "max_response_bytes": 1048576},
        )
        assert resp.outcome == "response_difference_observed"


# ==============================================================================
# 7. Real In-Guest Kali Burp Acceptance Tests (Live Wire)
# ==============================================================================

@pytest.mark.skipif(os.environ.get("NOVA_TEST_LIVE_KALI_BURP") != "1",
                    reason="Explicit opt-in required for real Kali/Burp acceptance")
class TestRealBurpLiveAcceptance35B:
    """Rigorous end-to-end acceptance tests for multi-leg execution against real Kali Burp Suite."""

    @pytest.fixture(autouse=True)
    def _require_live_env(self):
        if not os.path.exists(VMRUN_PATH) or not os.path.exists(VMX_PATH):
            pytest.skip("VMware Fusion or Kali VMX not found on this host")

    def _get_live_supervisor_client(self) -> KaliGuestSupervisorClient:
        provider = MacOSKeychainCredentialProvider(
            adapter=SecurityCommandKeychainAdapter(),
            item=KeychainItemSpec(service=KEYCHAIN_SERVICE, account=KEYCHAIN_ACCOUNT),
        )
        cred = VmrunCredentialBoundary(provider)
        config = VMwareChannelConfig(
            hypervisor=Hypervisor.VMWARE_FUSION,
            vmx_path=VMX_PATH,
            vmrun_path=VMRUN_PATH,
            expected_guest_ip=GUEST_IP,
        )
        return KaliGuestSupervisorClient(vm_config=config, cred_boundary=cred)

    def _start_fixture_in_guest(
        self,
        client: KaliGuestSupervisorClient,
        path: str = "/nova-kali-burp-live-acceptance",
        timeout: int = 60,
        max_requests: int = 1,
    ) -> tuple[int, int]:
        ready_guest = f"/home/metehan/.local/state/nova/fixture_ready_{uuid.uuid4().hex[:8]}.json"
        client._exec_vmrun("runProgramInGuest", ["/bin/rm", "-f", ready_guest])
        cmd = [
            "-activeWindow",
            "/home/metehan/.local/libexec/nova/nova-burp-fixture",
            "--ready-file", ready_guest,
            "--path", path,
            "--timeout", str(timeout),
            "--max-requests", str(max_requests),
        ]
        client._exec_vmrun("runProgramInGuest", cmd)

        with tempfile.NamedTemporaryFile(delete=False) as tmp_f:
            tmp_ready = tmp_f.name
        try:
            deadline = time.time() + 10.0
            while time.time() < deadline:
                rc_cp, _, _ = client._exec_vmrun("CopyFileFromGuestToHost", [ready_guest, tmp_ready])
                if rc_cp == 0 and os.path.exists(tmp_ready) and os.path.getsize(tmp_ready) > 0:
                    with open(tmp_ready, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    client._exec_vmrun("runProgramInGuest", ["/bin/rm", "-f", ready_guest])
                    return int(data["port"]), int(data["pid"])
                time.sleep(0.5)
            raise RuntimeError("Guest loopback fixture failed to report readiness")
        finally:
            if os.path.exists(tmp_ready):
                os.unlink(tmp_ready)

    def _is_pid_alive_in_guest(self, client: KaliGuestSupervisorClient, pid: int) -> bool:
        rc, out, _ = client._exec_vmrun("listProcessesInGuest", [])
        if rc != 0:
            return False
        for line in out.splitlines():
            if line.startswith(f"pid={pid},"):
                return True
        return False

    def test_live_01_probe_parameter_reflected_via_burp(self, tmp_path):
        """Live: probe.parameter executes 2 legs through Burp (127.0.0.1:8080); marker reflected."""
        from bugbounty_ai.config.settings import Settings
        from bugbounty_ai.persistence import db

        client = self._get_live_supervisor_client()
        port, pid = self._start_fixture_in_guest(
            client,
            path="/probe",
            timeout=60,
            max_requests=2,
        )
        try:
            sid = f"live-probe-{uuid.uuid4().hex[:8]}"
            db_path = str(tmp_path / f"{sid}.db")
            conn = db.connect(db_path)
            settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl" / sid))
            machine = SessionMachine.create(conn, settings, sid, program="lab:burp-probe")
            machine.start()
            machine.supervisor_client = client

            valid_hash = hashlib.sha256(b"live_probe_policy_hash").hexdigest()
            valid_clearance = f"clearance-{uuid.uuid4().hex}"
            transport = KaliGuestBurpTransport(
                supervisor_client=client,
                proxy_port=8080,
                session_id=sid,
                policy_hash=valid_hash,
                clearance_id=valid_clearance,
                conn=conn,
                audit=machine.audit,
            )

            marker = f"marker_{uuid.uuid4().hex[:8]}"
            resp = transport.execute_probe(
                target_ref=f"http://127.0.0.1:{port}/probe",
                parameters={"probe_param_name": "test_param", "probe_param_marker": marker},
                limits={"timeout_s": 10.0, "max_response_bytes": 1048576},
            )

            assert resp.status_code == 200
            assert resp.outcome == "parameter_marker_reflected"
            assert "marker reflected" in resp.detail.lower()

            # Prove exactly 2 requests processed and fixture self-terminated
            deadline = time.time() + 4.0
            while time.time() < deadline and self._is_pid_alive_in_guest(client, pid):
                time.sleep(0.5)
            assert self._is_pid_alive_in_guest(client, pid) is False
        finally:
            client._exec_vmrun("runProgramInGuest", ["/bin/kill", "-9", str(pid)])

    def test_live_02_probe_parameter_not_reflected_via_burp(self, tmp_path):
        """Live: probe.parameter executes 2 legs through Burp; marker suppressed -> not reflected."""
        from bugbounty_ai.config.settings import Settings
        from bugbounty_ai.persistence import db

        client = self._get_live_supervisor_client()
        port, pid = self._start_fixture_in_guest(
            client,
            path="/probe",
            timeout=60,
            max_requests=2,
        )
        try:
            sid = f"live-noref-{uuid.uuid4().hex[:8]}"
            db_path = str(tmp_path / f"{sid}.db")
            conn = db.connect(db_path)
            settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl" / sid))
            machine = SessionMachine.create(conn, settings, sid, program="lab:burp-noref")
            machine.start()
            machine.supervisor_client = client

            valid_hash = hashlib.sha256(b"live_noref_policy_hash").hexdigest()
            valid_clearance = f"clearance-{uuid.uuid4().hex}"
            transport = KaliGuestBurpTransport(
                supervisor_client=client,
                proxy_port=8080,
                session_id=sid,
                policy_hash=valid_hash,
                clearance_id=valid_clearance,
                conn=conn,
                audit=machine.audit,
            )

            marker = f"marker_{uuid.uuid4().hex[:8]}"
            resp = transport.execute_probe(
                target_ref=f"http://127.0.0.1:{port}/probe",
                # no_reflect parameter instructs fixture not to reflect the marker
                parameters={"probe_param_name": "no_reflect", "probe_param_marker": marker},
                limits={"timeout_s": 10.0, "max_response_bytes": 1048576},
            )

            assert resp.status_code == 200
            assert resp.outcome == "parameter_marker_not_reflected"
            assert "not reflected" in resp.detail.lower()

            deadline = time.time() + 4.0
            while time.time() < deadline and self._is_pid_alive_in_guest(client, pid):
                time.sleep(0.5)
            assert self._is_pid_alive_in_guest(client, pid) is False
        finally:
            client._exec_vmrun("runProgramInGuest", ["/bin/kill", "-9", str(pid)])

    def test_live_03_compare_resource_access_differential_via_burp(self, tmp_path):
        """Live: compare.resource_access executes 2 legs through Burp; different responses detected."""
        from bugbounty_ai.config.settings import Settings
        from bugbounty_ai.persistence import db

        client = self._get_live_supervisor_client()
        port, pid = self._start_fixture_in_guest(
            client,
            path="/resource/alpha,/resource/beta",
            timeout=60,
            max_requests=2,
        )
        try:
            sid = f"live-diff-{uuid.uuid4().hex[:8]}"
            db_path = str(tmp_path / f"{sid}.db")
            conn = db.connect(db_path)
            settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl" / sid))
            machine = SessionMachine.create(conn, settings, sid, program="lab:burp-diff")
            machine.start()
            machine.supervisor_client = client

            valid_hash = hashlib.sha256(b"live_diff_policy_hash").hexdigest()
            valid_clearance = f"clearance-{uuid.uuid4().hex}"
            transport = KaliGuestBurpTransport(
                supervisor_client=client,
                proxy_port=8080,
                session_id=sid,
                policy_hash=valid_hash,
                clearance_id=valid_clearance,
                conn=conn,
                audit=machine.audit,
            )

            resp = transport.execute_resource_compare(
                target_ref=f"http://127.0.0.1:{port}/resource/alpha",
                parameters={"comparison_target_url": f"http://127.0.0.1:{port}/resource/beta"},
                limits={"timeout_s": 10.0, "max_response_bytes": 1048576},
            )

            assert resp.status_code == 200
            assert resp.outcome == "response_difference_observed"
            assert "difference observed" in resp.detail.lower()

            deadline = time.time() + 4.0
            while time.time() < deadline and self._is_pid_alive_in_guest(client, pid):
                time.sleep(0.5)
            assert self._is_pid_alive_in_guest(client, pid) is False
        finally:
            client._exec_vmrun("runProgramInGuest", ["/bin/kill", "-9", str(pid)])

    def test_live_04_barrier_2_in_guest_cancel_marker_aborts_leg_2(self, tmp_path):
        """Live: Barrier 2 cancel marker created in guest halts before Leg 2 socket dispatch."""
        from bugbounty_ai.config.settings import Settings
        from bugbounty_ai.persistence import db

        client = self._get_live_supervisor_client()
        port, pid = self._start_fixture_in_guest(
            client,
            path="/probe",
            timeout=60,
            max_requests=2,
        )
        try:
            sid = f"live-abort-{uuid.uuid4().hex[:8]}"
            db_path = str(tmp_path / f"{sid}.db")
            conn = db.connect(db_path)
            settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl" / sid))
            machine = SessionMachine.create(conn, settings, sid, program="lab:burp-abort")
            machine.start()
            machine.supervisor_client = client

            valid_hash = hashlib.sha256(b"live_abort_policy_hash").hexdigest()
            valid_clearance = f"clearance-{uuid.uuid4().hex}"
            transport = KaliGuestBurpTransport(
                supervisor_client=client,
                proxy_port=8080,
                session_id=sid,
                policy_hash=valid_hash,
                clearance_id=valid_clearance,
                conn=conn,
                audit=machine.audit,
            )

            # Plant in-guest cancel marker before Leg 2 dispatch by instrumenting _execute
            orig_dispatch = transport._dispatch_leg
            def intercept_dispatch(env):
                res = orig_dispatch(env)
                if env.leg_number == 1:
                    # Write cancel marker in guest
                    marker = f"/home/metehan/.local/state/nova/cancel_{sid}"
                    client._exec_vmrun("runProgramInGuest", ["/bin/touch", marker])
                return res

            transport._dispatch_leg = intercept_dispatch

            resp = transport.execute_probe(
                target_ref=f"http://127.0.0.1:{port}/probe",
                parameters={"probe_param_name": "test", "probe_param_marker": "marker"},
                limits={"timeout_s": 10.0, "max_response_bytes": 1048576},
            )

            assert resp.outcome == "comparison_aborted"
            assert "Barrier 2" in resp.detail or "cancelled" in resp.detail.lower()

            # Clean up cancel marker in guest
            client._exec_vmrun("runProgramInGuest", ["/bin/rm", "-f", f"/home/metehan/.local/state/nova/cancel_{sid}"])
        finally:
            client._exec_vmrun("runProgramInGuest", ["/bin/kill", "-9", str(pid)])
            deadline = time.time() + 3.0
            while time.time() < deadline and self._is_pid_alive_in_guest(client, pid):
                time.sleep(0.3)

    def test_live_05_post_test_hygiene_and_invariance(self, tmp_path):
        """Live: Post-test hygiene proves zero leaked processes, Burp running, 24 app tables preserved."""
        from bugbounty_ai.persistence import db

        client = self._get_live_supervisor_client()

        # 1. Zero leaked guest processes
        rc, proc_out, _ = client._exec_vmrun("listProcessesInGuest", [])
        assert rc == 0
        assert "nova-burp-fixture" not in proc_out
        assert "nova-burp-client" not in proc_out

        # 2. Burp remains running in Kali on 127.0.0.1:8080
        checker = KaliBurpReadinessChecker(supervisor_client=client, expected_port=8080)
        res = checker.check()
        assert res.is_ready is True
        assert res.pid is not None and res.pid > 0
        assert res.active_listener == "127.0.0.1:8080"
        assert res.identity_match is True

        # 3. Database schema version and table count invariance
        db_path = str(tmp_path / "hygiene.db")
        conn = db.connect(db_path)
        tables = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        table_names = [t[0] for t in tables]
        app_tables = [t for t in table_names if t != "sqlite_sequence"]
        assert len(app_tables) == 31, f"Expected 31 application tables, got {len(app_tables)}"
        assert len(table_names) == 32, f"Expected 32 total tables including sqlite_sequence, got {len(table_names)}"

        # 4. Schema version 15
        version_row = conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
        assert int(version_row[0]) == db.SCHEMA_VERSION == 17
