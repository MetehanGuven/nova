"""Revalidate local account evidence at CONFIRMED and report time."""
from dataclasses import asdict
import json

from ..app.account_contract import assess, digest
from ..persistence.audit import AuditLog
from ..scope.program import ProgramStore
from .artifact import WebArtifactStore, KIND_RESPONSE
from .evidence import EvidenceStore, verify_integrity, effective_quality, EvidenceQuality


def verify(conn, sid, finding, proof):
    try:
        if finding.vuln_class != 'ACCOUNT_OBJECT_ACCESS' or proof.get('scheme') != 'owned-account-boundary-v1':
            return False
        if not AuditLog(conn).verify_chain()[0]:
            return False
        row = conn.execute('SELECT program,policy_version FROM research_sessions WHERE session_id=?', (sid,)).fetchone()
        policy = ProgramStore(conn).load(*row)
        public = policy.metadata.get('account_boundary_contract')
        if not public or policy.metadata.get('lifecycle_state') != 'ACTIVE' or finding.target_ref != public['object_url']:
            return False
        from urllib.parse import urlsplit
        from ..scope.guard import ScopeGuard, ScopeVerdict, Target
        urls = [public[k] for k in ('identity_url', 'object_url', 'public_url')]
        parsed = [urlsplit(u) for u in urls]
        if (len({(p.scheme, p.hostname, p.port) for p in parsed}) != 1 or
                any(p.scheme != 'http' or p.hostname != '127.0.0.1' or p.username or p.password or p.query or p.fragment for p in parsed) or
                any(ScopeGuard().check(Target.from_url(u), policy).verdict is not ScopeVerdict.ALLOWED for u in urls)):
            return False
        rules = policy.metadata.get('source_rules', {}).get('testing_rules', [])
        if not any(r.get('category') == 'account_boundary_contract' and r.get('status') == 'EXPLICIT' and
                   r.get('action_or_condition') == digest(public) and r.get('provenance', {}).get('source_id') in {d['url'] for d in policy.metadata.get('source_documents', [])} for r in rules):
            return False
        ids, eids = proof['artifacts'], proof['evidence']
        if len(ids) != 8 or len(set(ids.values())) != 8 or len(eids) != 8 or len(set(eids)) != 8:
            return False
        artifacts = {role: WebArtifactStore(conn, sid).get(aid) for role, aid in ids.items()}
        if any(a is None or a.kind != KIND_RESPONSE for a in artifacts.values()):
            return False
        if len({a.experiment_id for a in artifacts.values()}) != 8 or assess(public, artifacts)[0] != 'REPRODUCED':
            return False
        receipts = [json.loads(r[0]) for r in conn.execute("SELECT details FROM audit_events WHERE session_id=? AND action='account.observed'", (sid,))]
        profiles = {}
        for role, artifact in artifacts.items():
            matches = [r for r in receipts if r.get('role') == role and r.get('artifact_id') == artifact.artifact_id and
                r.get('experiment_id') == artifact.experiment_id and r.get('artifact_sha256') == digest(asdict(artifact)) and
                r.get('contract_sha256') == digest(public)]
            if len(matches) != 1:
                return False
            profiles[role] = matches[0]['profile_id']
            if policy.metadata.get('account_environment') == 'KALI':
                receipt=matches[0]
                permit=conn.execute('SELECT state,result_state,experiment_id,job_id FROM network_send_permits WHERE request_id=? AND session_id=?',
                    (receipt.get('request_id'),sid)).fetchone()
                if (receipt.get('environment') != 'KALI' or not permit or tuple(permit) !=
                        ('CONSUMED','RESPONSE_RECEIVED',artifact.experiment_id,receipt.get('job_id'))):
                    return False
            state = conn.execute('SELECT status FROM experiments WHERE session_id=? AND experiment_id=?', (sid, artifact.experiment_id)).fetchone()
            if not state or state[0] != 'COMPLETED':
                return False
        groups = (('owner_identity','owner_object'),('anonymous_object','public_control'),
                  ('other_identity','other_object'),('repeat_identity','repeat_object'))
        if any(profiles[a] != profiles[b] for a,b in groups) or len({profiles[a] for a,b in groups}) != 4:
            return False
        covered = set()
        for eid in eids:
            if eid not in finding.evidence_refs:
                return False
            evidence = EvidenceStore(conn, sid).get(eid)
            if not evidence or not verify_integrity(evidence) or effective_quality(evidence) is EvidenceQuality.INVALID:
                return False
            # Every independent experiment must have its own referenced evidence.
            covered.add(evidence.experiment_id)
        return covered == {a.experiment_id for a in artifacts.values()}
    except (ValueError, TypeError, KeyError, AttributeError):
        return False
