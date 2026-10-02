"""Owned-fixture anonymous private-record check through the normal Browser gates.

This does not grant the human-only FindingGate independent-reproduction flag.
The separate owned-fixture proof is rechecked by FindingStore at confirmation.
"""
import hashlib
from ..budget.store import BudgetScope
from ..core.actors import Actor
from ..research.artifact import KIND_RESPONSE, WebArtifactStore
from ..research.evidence import EvidenceStore
from ..research.finding import Finding, FindingGate, FindingStatus, FindingStore, contains_owned_record, finding_id_for
from ..research.hypothesis import Hypothesis, HypothesisStore, hypothesis_id_for
from ..research.observation import ObservationStore
from ..research.runner import RunOutcome
from ..scope.guard import Target
from ..tools.adapter import ToolAdapter
from ..tools.execution import ExecutionBoundary, ExecutionRequest
from ..tools.network_request_guard import NetworkRequestGuard
from ..tools.registry import tool_id_for


def validate_owned_auth_boundary(conn, settings, session_id, policy, lab, runner, registry):
    mode = (policy.metadata or {}).get("local_auth_boundary")
    if mode not in ("vulnerable", "fixed") or mode != lab.auth_boundary:
        raise ValueError("Owned fixture validation mode mismatch")
    oracle = (policy.metadata or {}).get("local_fixture_oracle") or {}
    if oracle.get("private_path") != lab.private_path or oracle.get("public_path") != lab.public_path or \
            oracle.get("record_sha256") != hashlib.sha256(lab.private_record.encode()).hexdigest():
        raise ValueError("Owned fixture privacy oracle mismatch")
    target = lab.target_url + lab.private_path.lstrip("/")
    public_target = lab.target_url + lab.public_path.lstrip("/")
    if conn.execute("SELECT target FROM research_sessions WHERE session_id=?", (session_id,)).fetchone()[0] != lab.target_url:
        raise ValueError("Owned fixture target mismatch")
    boundary_rules = ((policy.metadata or {}).get("source_rules") or {}).get("testing_rules") or []
    if not any(r.get("category") == "private_resource_expectation" and
               r.get("action_or_condition") == f"{lab.private_path}:anonymous:403" and
               (r.get("provenance") or {}).get("source_id") == (policy.metadata or {}).get("source_url")
               for r in boundary_rules):
        raise ValueError("Source-backed private resource expectation is missing")
    if not any(r.get("category") == "public_control_expectation" and
               r.get("action_or_condition") == lab.public_path and
               (r.get("provenance") or {}).get("source_id") == (policy.metadata or {}).get("source_url")
               for r in boundary_rules):
        raise ValueError("Source-backed public control expectation is missing")
    NetworkRequestGuard(settings, session_id).validate_live_sources()
    artifacts = WebArtifactStore(conn, session_id)
    first = next((a for a in artifacts.all() if a.kind == KIND_RESPONSE and a.source_url == target), None)
    public = next((a for a in artifacts.all() if a.kind == KIND_RESPONSE and a.source_url == public_target), None)
    if first is None or public is None:
        _record(conn, session_id, "INCONCLUSIVE", (), "initial_or_control_missing")
        return

    result, experiment = _repeat_private(conn, session_id, policy, target, runner, registry)
    if result.outcome is not RunOutcome.EXECUTED:
        _record(conn, session_id, "INCONCLUSIVE", (first.artifact_id,),
            "independent_recheck_not_executed")
        return
    repeat = next((a for a in artifacts.by_experiment(experiment.experiment_id)
                   if a.kind == KIND_RESPONSE and a.source_url == target), None)
    if repeat is None or first.truncated or repeat.truncated:
        _record(conn, session_id, "INCONCLUSIVE", (first.artifact_id,), "response_missing_or_truncated")
        return
    hid = experiment.hypothesis_id
    private_hash = oracle["record_sha256"]
    direct_control = (public.status == 200 and public.final_url == public_target and
        not public.truncated and not contains_owned_record(public.body, private_hash))
    direct_private = first.final_url == repeat.final_url == target
    exposed = (first.status == repeat.status == 200 and direct_private and direct_control and
        contains_owned_record(first.body, private_hash) and
        contains_owned_record(repeat.body, private_hash) and
        not lab.credentialed_requests)
    blocked = (first.status == repeat.status == 403 and direct_private and direct_control and
        lab.private_record not in (first.body or "") and lab.private_record not in (repeat.body or "") and
        not lab.credentialed_requests)
    if not exposed:
        _record(conn, session_id, "NO_FINDING" if blocked else "INCONCLUSIVE",
            (first.artifact_id, repeat.artifact_id, public.artifact_id),
            "anonymous_private_record_not_exposed" if blocked else "inconsistent_boundary_evidence")
        return
    if lab.hits.count(lab.private_path) < 2 or lab.hits.count(lab.public_path) < 1:
        _record(conn, session_id, "INCONCLUSIVE", (first.artifact_id, repeat.artifact_id), "receiver_receipt_missing")
        return
    # An approval/source change between the second send and the conclusion
    # invalidates the claim even though it cannot retract the sent request.
    NetworkRequestGuard(settings, session_id).validate_live_sources()
    from ..persistence.audit import AuditLog
    AuditLog(conn).record(Actor.SYSTEM, "fixture.anonymous_receipt", session_id, {
        "artifact_ids": [first.artifact_id, repeat.artifact_id, public.artifact_id],
        "private_path": lab.private_path, "public_path": lab.public_path,
        "private_hits": lab.hits.count(lab.private_path),
        "public_hits": lab.hits.count(lab.public_path), "credentialed_hits": len(lab.credentialed_requests)})

    observations = ObservationStore(conn, session_id)
    evidence_store = EvidenceStore(conn, session_id)
    evidence_ids = []
    for artifact in (first, repeat):
        row = observations.by_experiment(artifact.experiment_id)
        if len(row) != 1:
            _record(conn, session_id, "INCONCLUSIVE", (first.artifact_id, repeat.artifact_id), "observation_link_missing")
            return
        evidence = evidence_store.create_from_observation(row[0])
        evidence_ids.append(evidence.evidence_id)
    title = "Anonymous access to owner-designated private fixture record"
    fid = finding_id_for(session_id, "UNAUTHORIZED_DATA_EXPOSURE", target, title)
    findings = FindingStore(conn, session_id)
    findings.create(Finding(finding_id=fid, session_id=session_id, title=title,
        vuln_class="UNAUTHORIZED_DATA_EXPOSURE", target_ref=target, hypothesis_ref=hid))
    for evidence_id in evidence_ids:
        findings.add_evidence(fid, evidence_id)
    for state in (FindingStatus.HYPOTHESIS, FindingStatus.POSSIBLE,
                  FindingStatus.INVESTIGATING, FindingStatus.VALIDATING):
        findings.transition(fid, state)
    findings.set_gate(fid, FindingGate(scope_verified=True, impact_demonstrated=True,
        evidence_sufficient=True, fp_challenged=True), actor=Actor.SYSTEM)
    findings.attest_owned_fixture_reproduction(fid,
        artifact_ids=(first.artifact_id, repeat.artifact_id, public.artifact_id),
        evidence_ids=(evidence_ids[0], evidence_ids[1]), anonymous=True)
    findings.transition(fid, FindingStatus.CONFIRMED)
    _record(conn, session_id, "MACHINE_REPRODUCED",
        (first.artifact_id, repeat.artifact_id, public.artifact_id),
        "two_anonymous_gets_matched_owner_private_record_oracle",
        finding_id=fid, evidence_ids=evidence_ids)


def _repeat_private(conn, session_id, policy, target, runner, registry):
    """Fresh experiment and clearance; never replay the first observation."""
    statement = "Independently repeat anonymous private-record boundary observation"
    hid = hypothesis_id_for(session_id, target, "PUBLIC_RESOURCE", statement)
    hypothesis = Hypothesis(hypothesis_id=hid, session_id=session_id,
        vuln_class="PUBLIC_RESOURCE", statement=statement, target_ref=target,
        expected_behavior="Anonymous GET returns 403 without the source-designated private fixture record")
    HypothesisStore(conn, session_id).create(hypothesis)
    adapter = ToolAdapter(registry, conn, session_id)
    binding = adapter.resolve(tool_id_for("browser", "1.0"), "observe.response")
    experiment = adapter.prepare_experiment(binding, hypothesis=hypothesis,
        target_ref=target, auth=policy.authorization(), action_type="observe.response")
    adapter.record_binding(binding, experiment)
    request = ExecutionRequest(session_id=session_id, experiment_id=experiment.experiment_id,
        tool_id=binding.tool_id, action_type="observe.response", target_ref=target)
    result = ExecutionBoundary(conn, session_id, registry).submit(request,
        runner=runner, target=Target.from_url(target), policy=policy,
        scopes=[(BudgetScope.PROGRAM, policy.program), (BudgetScope.SESSION, session_id)])
    return result, experiment


def recheck_source_private_boundary(conn, settings, session_id, policy, runner, registry):
    """Repeat a source-designated local boundary without minting a finding.

    A third-party owned target supplies no trusted private-record oracle or
    independent receiver receipt to Nova. Even two HTTP 200 responses therefore
    remain an unverified possibility, never an automated CONFIRMED finding.
    """
    from ..persistence.audit import AuditLog
    rules = ((policy.metadata or {}).get("source_rules") or {}).get("testing_rules") or []
    private = [r["action_or_condition"].split(":anonymous:403")[0] for r in rules
        if r.get("category") == "private_resource_expectation" and
        r.get("status") == "EXPLICIT" and r.get("action_or_condition", "").endswith(":anonymous:403")]
    public = [r["action_or_condition"] for r in rules
        if r.get("category") == "public_control_expectation" and r.get("status") == "EXPLICIT"]
    if len(private) != 1 or len(public) != 1:
        raise ValueError("One explicit source-designated private path and public control are required")
    base = conn.execute("SELECT target FROM research_sessions WHERE session_id=?", (session_id,)).fetchone()[0]
    private_url, public_url = base + private[0].lstrip("/"), base + public[0].lstrip("/")
    planned = set((policy.metadata or {}).get("source_observation_urls") or ())
    if private_url not in planned or public_url not in planned:
        raise ValueError("Source-designated comparison paths are absent from the approved plan")
    NetworkRequestGuard(settings, session_id).validate_live_sources()
    artifacts = WebArtifactStore(conn, session_id)
    first = next((a for a in artifacts.all() if a.kind == KIND_RESPONSE and a.source_url == private_url), None)
    control = next((a for a in artifacts.all() if a.kind == KIND_RESPONSE and a.source_url == public_url), None)
    if first is None or control is None:
        raise ValueError("Source-designated comparison observations are missing")
    result, experiment = _repeat_private(conn, session_id, policy, private_url, runner, registry)
    if result.outcome is not RunOutcome.EXECUTED:
        raise ValueError("Independent source-designated recheck was not executed")
    repeat = next((a for a in artifacts.by_experiment(experiment.experiment_id)
                   if a.kind == KIND_RESPONSE and a.source_url == private_url), None)
    if repeat is None:
        raise ValueError("Independent source-designated response is missing")
    NetworkRequestGuard(settings, session_id).validate_live_sources()
    consistent = (not any(a.truncated for a in (first, repeat, control)) and
        first.final_url == repeat.final_url == private_url and control.final_url == public_url and
        first.status == repeat.status == 403 and control.status == 200)
    status = "BOUNDARY_OBSERVED" if consistent else "INCONCLUSIVE"
    AuditLog(conn).record(Actor.SYSTEM, "source.private_boundary_assessment", session_id, {
        "status": status, "artifact_ids": [first.artifact_id, repeat.artifact_id, control.artifact_id],
        "private_path": private[0], "public_path": public[0],
        "reason": "repeated_denial_no_private_oracle" if consistent else "inconsistent_or_incomplete_responses"})


def _record(conn, session_id, status, artifact_ids, reason, *, finding_id=None, evidence_ids=()):
    from ..persistence.audit import AuditLog
    AuditLog(conn).record(Actor.SYSTEM, "fixture.auth_boundary_assessment", session_id, {
        "status": status, "reason": reason, "artifact_ids": list(artifact_ids),
        "finding_id": finding_id, "evidence_ids": list(evidence_ids),
        "vuln_class": "UNAUTHORIZED_DATA_EXPOSURE",
    })
