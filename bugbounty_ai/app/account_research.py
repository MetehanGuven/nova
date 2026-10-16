"""Bounded two-account observation through existing adapters, gates and wire authority."""
import uuid
from dataclasses import asdict, replace

from .account_contract import assess, digest, evidence_digest
from ..core.actors import Actor
from ..budget.store import BudgetStore, BudgetScope
from ..persistence.audit import AuditLog
from ..research.artifact import WebArtifactStore, KIND_RESPONSE
from ..research.evidence import EvidenceStore
from ..research.observation import ObservationStore
from ..research.hypothesis import Hypothesis, HypothesisStore, hypothesis_id_for
from ..research.finding import Finding, FindingGate, FindingStatus, FindingStore, finding_id_for
from ..research.loop import LoopReport, LoopStop, IterationRecord
from ..research.states import ResearchSubstate
from ..research.runner import ExperimentRunner, RunOutcome
from ..scope.guard import ScopeGuard, Target
from ..tools.adapter import ToolAdapter
from ..tools.execution import ExecutionBoundary, ExecutionRequest
from ..tools.execution_backend import ExecutionBackend, BrowserExecutionConfig, build_executor
from ..tools.browser_adapter import default_browser_registry
from ..tools.browser_bridge import ControlledBrowserBridge, ChromeStartupError
from ..tools.browser_executor import BrowserConnectionSpec, BrowserRequestInterceptor, RealBrowserTransport
from ..tools.network_request_guard import NetworkRequestGuard
from ..tools.registry import tool_id_for


def run_account_comparison(conn, settings, sid, machine, rs, policy, contract, governor, ai_brain=None):
    public = contract.public
    registry = default_browser_registry()
    guard = ScopeGuard()
    wire = NetworkRequestGuard(settings, sid, max_requests=8, account_contract=contract)
    artifacts = {}
    evidence_ids = []
    iterations = []
    kali = policy.metadata.get('account_environment') == 'KALI'
    client = None
    if kali:
        from .local_burp_campaign import campaign_client
        client = campaign_client(policy)
        client.deploy_artifacts()
        if client._exec_vmrun('fileExistsInGuest',['/usr/bin/chromium'])[0]:
            raise ValueError('Kali Chromium capability unavailable; no host fallback')
    # Each identity has a fresh process/profile; the independent repeat gets
    # another fresh process and must independently verify the other subject.
    groups = (
        ('owner', (('owner_identity', 'identity_url'), ('owner_object', 'object_url'))),
        (None, (('anonymous_object', 'object_url'), ('public_control', 'public_url'))),
        ('other', (('other_identity', 'identity_url'), ('other_object', 'object_url'))),
        ('other', (('repeat_identity', 'identity_url'), ('repeat_object', 'object_url'))),
    )
    review=(policy.metadata.get('execution_constraints') or {}).get('operator_review') or {}
    discovery=review.get('phase')=='discovery'
    constraints=policy.metadata.get('execution_constraints') or {}
    stage=constraints.get('account_stage')
    learned=constraints.get('learning_receipt')
    if public.get('version')==3 and stage not in ('learning','research'):
        raise ValueError('Staged V3 approval missing')
    if stage=='research':
        from .account_learning import validate_receipt
        validate_receipt(conn,learned,contract.sha256,policy.metadata['source_content_hash'],contract.input_revision)
    if stage=='learning':
        groups=(groups[0],('other',(('other_identity','identity_url'),)))
    if discovery:
        groups=((None,(('public_control','public_url'),)),)
    for account, legs in groups:
        profile_id = uuid.uuid4().hex
        wire.validate_live_sources()
        bridge = ControlledBrowserBridge(port=0,
            interceptor=BrowserRequestInterceptor(scope_guard=guard, policy=policy, session_id=sid, request_guard=wire),
            account_mode=True, account_contract=public, account_credential=contract.credentials.get(account),
            account_secrets=tuple(contract.credentials.values())) if not kali else None
        if kali:
            from ..tools.kali_account_transport import KaliAccountTransport
            bridge = KaliAccountTransport(client=client,conn=conn,sid=sid,wire=wire,
                contract=contract,account=account,profile_id=profile_id)
        try:
            try:
                bridge.start()
            except (ChromeStartupError, ConnectionError) as exc:
                AuditLog(conn).record(Actor.SYSTEM, 'browser.start_failed', sid, {
                    'reason': str(exc) if isinstance(exc, ChromeStartupError) else 'cdp_connection_closed',
                    'stage': getattr(bridge, 'startup_stage', 'unknown')})
                raise
            spec = BrowserConnectionSpec(host='127.0.0.1', port=bridge.port if not kali else 9222)
            executor = build_executor(ExecutionBackend.BROWSER, conn=conn, session_id=sid, machine=machine,
                browser_config=BrowserExecutionConfig(spec=spec, session_id=sid, enabled=True,
                    transport=bridge if kali else RealBrowserTransport(spec=spec, control_token=bridge.control_token), scope_guard=guard, policy=policy, timeout_s=10))
            runner = ExperimentRunner(conn=conn, session_id=sid, machine=machine, scope_guard=guard,
                approval_gate=rs.approval_gate(), budget_store=BudgetStore(settings.db_path),
                resource_governor=governor, executor=executor)
            for role, url_key in legs:
                wire.await_request_slot(policy)
                target = public[url_key]
                statement = 'Observe approved local account boundary leg: ' + role
                hid = hypothesis_id_for(sid, target, 'PUBLIC_RESOURCE', statement)
                h = Hypothesis(hypothesis_id=hid, session_id=sid, vuln_class='PUBLIC_RESOURCE',
                    statement=statement, target_ref=target, expected_behavior='Approved account and object contract')
                HypothesisStore(conn, sid).create(h)
                adapter = ToolAdapter(registry, conn, sid)
                binding = adapter.resolve(tool_id_for('browser', '1.0'), 'observe.response')
                exp = adapter.prepare_experiment(binding, hypothesis=h, target_ref=target,
                    auth=policy.authorization(), action_type='observe.response',
                    parameters={'account_role':role,'account_profile':profile_id,**({'discovery':True} if discovery else {})} if kali else None)
                adapter.record_binding(binding, exp)
                req = ExecutionRequest(session_id=sid, experiment_id=exp.experiment_id,
                    tool_id=binding.tool_id, action_type='observe.response', target_ref=target)
                result = ExecutionBoundary(conn, sid, registry).submit(req, runner=runner, target=Target.from_url(target),
                    policy=policy, scopes=[(BudgetScope.PROGRAM, policy.program), (BudgetScope.SESSION, sid)])
                if result.outcome is not RunOutcome.EXECUTED:
                    raise ValueError('Account comparison stopped by execution boundary')
                items = [a for a in WebArtifactStore(conn, sid).by_experiment(exp.experiment_id) if a.kind == KIND_RESPONSE]
                if len(items) != 1:
                    raise ValueError('Account observation artifact missing')
                artifact = items[0]
                artifacts[role] = artifact
                rows = ObservationStore(conn, sid).by_experiment(exp.experiment_id)
                if len(rows) != 1:
                    raise ValueError('Account observation link missing')
                evidence_ids.append(EvidenceStore(conn, sid).create_from_observation(rows[0]).evidence_id)
                iterations.append(IterationRecord(hypothesis_id=hid, experiment_id=exp.experiment_id,
                    tool_id=binding.tool_id, run_outcome=RunOutcome.EXECUTED.value,
                    observation_id=rows[0].observation_id, evidence_id=evidence_ids[-1]))
                AuditLog(conn).record(Actor.SYSTEM, 'account.observed', sid, {
                    'role': role, 'profile_id': profile_id, 'contract_sha256': contract.sha256,
                    'artifact_id': artifact.artifact_id, 'artifact_sha256': digest(asdict(artifact)),
                    'experiment_id': exp.experiment_id,
                    **(bridge.last_receipt if kali else {})})
                if stage=='research' and role in ('owner_identity','other_identity','repeat_identity','owner_object'):
                    key='record_sha256' if role=='owner_object' else 'owner_sha256' if role=='owner_identity' else 'other_sha256'
                    actual=evidence_digest(artifact.body,'record_sha256' if role=='owner_object' else 'identity_sha256')
                    if actual!=learned[key]:
                        raise ValueError('Learned identity or object changed; new learning and approval required')
                if role.endswith('identity'):
                    try:
                        from ..guest.account_evidence import learned_identity_valid
                        matching_identity = (learned_identity_valid(role, artifact, artifacts) if public.get('version') == 3 else
                            evidence_digest(artifact.body, 'identity_sha256') == public['owner_subject_sha256' if role == 'owner_identity' else 'other_subject_sha256'])
                        identity_valid = (artifact.status == 200 and not artifact.truncated and artifact.final_url == target and matching_identity)
                    except (ValueError, KeyError, TypeError, IndexError):
                        identity_valid = False
                    if not identity_valid:
                        AuditLog(conn).record(Actor.SYSTEM, 'account.boundary_assessment', sid, {
                            'status': 'INCONCLUSIVE', 'reason': 'invalid_or_mixed_identity', 'finding_id': None,
                            'artifact_ids': [a.artifact_id for a in artifacts.values()], 'contract_sha256': contract.sha256})
                        return LoopReport(stop_reason=LoopStop.ALL_ATTEMPTED, substate=ResearchSubstate.CONSOLIDATING, iterations=tuple(iterations))

        finally:
            bridge.stop()
    wire.validate_live_sources()
    if discovery:
        import json
        summary=json.loads(artifacts['public_control'].body)
        if artifacts['public_control'].truncated or artifacts['public_control'].status!=200:
            raise ValueError('Discovery document incomplete; no candidate plan')
        AuditLog(conn).record(Actor.SYSTEM,'discovery.candidates',sid,{
            'candidates':summary['candidates'],'unfollowed_count':summary['unfollowed_count'],
            'artifact_id':artifacts['public_control'].artifact_id,'source_revision':policy.metadata['source_content_hash'],
            'reason':'Explicit links in the approved entry; not automatically followed or authorized'})
        return LoopReport(stop_reason=LoopStop.ALL_ATTEMPTED,substate=ResearchSubstate.CONSOLIDATING,iterations=tuple(iterations))
    if stage=='learning':
        from .account_learning import make_receipt
        receipt=make_receipt(contract,artifacts,sid,policy.metadata['source_content_hash'])
        AuditLog(conn).record(Actor.SYSTEM,'account.learning_completed',sid,receipt)
        if ai_brain is not None:
            AuditLog(conn).record(Actor.SYSTEM,'account.model_review',sid,
                ai_brain.review_account_evidence(artifacts,'learning',sid))
        return LoopReport(stop_reason=LoopStop.ALL_ATTEMPTED,substate=ResearchSubstate.CONSOLIDATING,iterations=tuple(iterations))
    if ai_brain is not None:
        AuditLog(conn).record(Actor.SYSTEM,'account.model_review',sid,
            ai_brain.review_account_evidence(artifacts,'research',sid))
    state, reason = assess(public, artifacts)
    fid = None
    if state == 'REPRODUCED':
        title = 'Distinct test account read an owner-only local object'
        fid = finding_id_for(sid, 'ACCOUNT_OBJECT_ACCESS', public['object_url'], title)
        store = FindingStore(conn, sid)
        store.create(Finding(finding_id=fid, session_id=sid, title=title,
            vuln_class='ACCOUNT_OBJECT_ACCESS', target_ref=public['object_url'], hypothesis_ref=hid))
        for eid in evidence_ids:
            store.add_evidence(fid, eid)
        for status in (FindingStatus.HYPOTHESIS, FindingStatus.POSSIBLE, FindingStatus.INVESTIGATING, FindingStatus.VALIDATING):
            store.transition(fid, status)
        store.set_gate(fid, FindingGate(scope_verified=True, impact_demonstrated=True,
            evidence_sufficient=True, fp_challenged=True))
        store.attest_account_boundary(fid, {role: a.artifact_id for role, a in artifacts.items()}, evidence_ids)
        store.transition(fid, FindingStatus.CONFIRMED)
        iterations[-1] = replace(iterations[-1], finding_id=fid)
    AuditLog(conn).record(Actor.SYSTEM, 'account.boundary_assessment', sid, {
        'status': 'CONFIRMED' if fid else state, 'reason': reason, 'finding_id': fid,
        'artifact_ids': [a.artifact_id for a in artifacts.values()], 'contract_sha256': contract.sha256})
    return LoopReport(stop_reason=LoopStop.ALL_ATTEMPTED, substate=ResearchSubstate.CONSOLIDATING, iterations=tuple(iterations))
