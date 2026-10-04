"""Finding model + state machine (spec sections 19, 61, 62; Phase 3c).

Deterministic finding lifecycle. Crucially, CONFIRMED and REPORT_READY can NEVER
be reached on model confidence alone (spec section 19; 3c/14): the transition to
CONFIRMED requires referenced evidence AND independent reproduction: a HUMAN
flag, or a separately validated proof restricted to Nova's owned synthetic
fixture. REPORT_READY requires the full quality gate; HUMAN_VALIDATED
requires an explicit human action. model_confidence has no field here at all.

Fingerprint infrastructure is provided (3c/16) but the novelty/dedup engine is
deferred to a later phase.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import uuid
from dataclasses import asdict, dataclass
from enum import Enum

from ..core.actors import Actor, utc_now_iso
from ..core.redaction import redact
from ..persistence.audit import AuditLog

_NS = uuid.UUID("c1d2e3f4-5a6b-4c7d-8e9f-0a1b2c3d4e5f")


def contains_owned_record(body: str | None, expected_sha256: str) -> bool:
    """Match an owner-provided random record token in a bounded response body.

    Token contents and URLs are not baked into the detector. The oracle remains
    restricted to the owned local fixture; a source document alone cannot mint it.
    """
    return bool(body) and any(hashlib.sha256(token.encode()).hexdigest() == expected_sha256
                              for token in re.findall(r"[A-Za-z0-9_]+", body))


class FindingStatus(str, Enum):
    OBSERVED = "OBSERVED"
    HYPOTHESIS = "HYPOTHESIS"
    POSSIBLE = "POSSIBLE"
    INVESTIGATING = "INVESTIGATING"
    VALIDATING = "VALIDATING"
    CONFIRMED = "CONFIRMED"
    REPORT_READY = "REPORT_READY"
    HUMAN_VALIDATED = "HUMAN_VALIDATED"
    # Rejections / terminal negatives
    REJECTED = "REJECTED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    DUPLICATE = "DUPLICATE"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    INSUFFICIENT_IMPACT = "INSUFFICIENT_IMPACT"
    UNREPRODUCIBLE = "UNREPRODUCIBLE"


_S = FindingStatus
ALLOWED_F: dict[FindingStatus, set[FindingStatus]] = {
    _S.OBSERVED: {_S.HYPOTHESIS, _S.REJECTED, _S.OUT_OF_SCOPE},
    _S.HYPOTHESIS: {_S.POSSIBLE, _S.REJECTED, _S.DUPLICATE, _S.OUT_OF_SCOPE},
    _S.POSSIBLE: {_S.INVESTIGATING, _S.REJECTED, _S.FALSE_POSITIVE, _S.DUPLICATE,
                  _S.OUT_OF_SCOPE, _S.INSUFFICIENT_IMPACT},
    _S.INVESTIGATING: {_S.VALIDATING, _S.REJECTED, _S.FALSE_POSITIVE, _S.DUPLICATE,
                       _S.INSUFFICIENT_IMPACT, _S.UNREPRODUCIBLE},
    _S.VALIDATING: {_S.CONFIRMED, _S.FALSE_POSITIVE, _S.UNREPRODUCIBLE, _S.INSUFFICIENT_IMPACT},
    _S.CONFIRMED: {_S.REPORT_READY, _S.FALSE_POSITIVE},
    _S.REPORT_READY: {_S.HUMAN_VALIDATED, _S.FALSE_POSITIVE},
    _S.HUMAN_VALIDATED: set(),
    # terminal negatives
    _S.REJECTED: set(), _S.FALSE_POSITIVE: set(), _S.DUPLICATE: set(),
    _S.OUT_OF_SCOPE: set(), _S.INSUFFICIENT_IMPACT: set(), _S.UNREPRODUCIBLE: set(),
}


@dataclass
class FindingGate:
    """Deterministic quality-gate flags. None of these is model confidence."""
    # Required for CONFIRMED. Raising it False->True is a privileged act: only
    # a HUMAN may assert it (enforced in FindingStore.set_gate), mirroring
    # ApprovalGate.grant. Lowering it back to False needs no privilege.
    independent_reproduction: bool = False
    scope_verified: bool = False
    impact_demonstrated: bool = False
    evidence_sufficient: bool = False
    fp_challenged: bool = False
    novelty_checked: bool = False            # set by future novelty engine
    severity_justified: bool = False
    human_validated: bool = False            # set only by a human action
    # Narrow alternative to human reproduction: a persisted, independently
    # rechecked proof from Nova's owned synthetic private-record fixture only.
    automated_fixture_proof: dict | None = None

    def report_ready_ok(self) -> bool:
        return all([
            self.scope_verified, self.impact_demonstrated, self.evidence_sufficient,
            self.fp_challenged, self.novelty_checked, self.severity_justified,
        ])


class InvalidFindingTransition(RuntimeError):
    pass


class FindingGateError(RuntimeError):
    """A transition was blocked because its evidence/validation gate is unmet."""


class InvalidEvidenceReference(ValueError):
    """Raised when an evidence reference cannot be validated against this
    session's evidence store: unknown id, another session's evidence, a
    tampered row, or Evidence whose effective quality is INVALID."""


def finding_id_for(session_id: str, vuln_class: str, target_ref: str | None, title: str) -> str:
    return str(uuid.uuid5(_NS, f"{session_id}|{vuln_class}|{target_ref or '-'}|{title}"))


def compute_fingerprint(
    *, root_cause_class: str, endpoint_template: str, parameter: str,
    vuln_class: str, impact_class: str,
) -> str:
    """Deterministic fingerprint for later novelty/dedup (infra only, 3c/16)."""
    basis = "|".join([root_cause_class, endpoint_template, parameter, vuln_class, impact_class])
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()


@dataclass
class Finding:
    finding_id: str
    session_id: str
    title: str
    vuln_class: str
    target_ref: str | None = None
    hypothesis_ref: str | None = None
    status: FindingStatus = FindingStatus.OBSERVED
    evidence_refs: list[str] = None  # type: ignore[assignment]
    fingerprint: str | None = None
    gate: FindingGate = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.evidence_refs is None:
            self.evidence_refs = []
        if self.gate is None:
            self.gate = FindingGate()


class FindingStore:
    def __init__(self, conn: sqlite3.Connection, session_id: str) -> None:
        self._conn = conn
        self._sid = session_id

    def create(self, f: Finding) -> str:
        """Create a NEW finding in the safe initial state only.

        create() is a constructor, not a back door: every value it writes that
        the CONFIRMED / REPORT_READY / HUMAN_VALIDATED gates later read must be
        earned through the hardened paths, never supplied up front. Otherwise a
        single call could persist status=VALIDATING + evidence_refs=["FAKE"] +
        independent_reproduction=True and reach CONFIRMED, bypassing
        add_evidence(), set_gate()'s HUMAN provenance check, and ALLOWED_F all
        at once. Fail closed on each of those; unprivileged gate flags
        (scope_verified and friends) stay settable as before.
        """
        if f.status is not FindingStatus.OBSERVED:
            raise FindingGateError(
                f"create() only accepts the initial status "
                f"{FindingStatus.OBSERVED.value}; got {f.status.value}. Use "
                "transition() to advance a finding."
            )
        if f.evidence_refs:
            raise InvalidEvidenceReference(
                "create() cannot seed evidence_refs; attach evidence via "
                "add_evidence(), which validates it against the evidence store"
            )
        if f.gate.independent_reproduction:
            raise FindingGateError(
                "create() cannot assert independent_reproduction; only "
                "set_gate(..., actor=Actor.HUMAN) may"
            )
        if f.gate.automated_fixture_proof:
            raise FindingGateError("create() cannot seed an automated fixture proof")
        if f.gate.human_validated:
            raise FindingGateError(
                "create() cannot assert human_validated; it is reached only "
                "through the HUMAN_VALIDATED transition by a HUMAN actor"
            )

        now = utc_now_iso()
        self._conn.execute(
            """INSERT OR IGNORE INTO findings
               (finding_id, session_id, title, vuln_class, target_ref, hypothesis_ref,
                status, evidence_refs, fingerprint, gate, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (f.finding_id, self._sid, redact({"t": f.title})["t"], f.vuln_class,
             f.target_ref, f.hypothesis_ref, f.status.value,
             json.dumps(f.evidence_refs), f.fingerprint, json.dumps(asdict(f.gate)), now, now),
        )
        self._conn.commit()
        return f.finding_id

    def get(self, finding_id: str) -> Finding | None:
        row = self._conn.execute(
            "SELECT * FROM findings WHERE finding_id=? AND session_id=?",
            (finding_id, self._sid),
        ).fetchone()
        if row is None:
            return None
        return Finding(
            finding_id=row["finding_id"], session_id=row["session_id"], title=row["title"],
            vuln_class=row["vuln_class"], target_ref=row["target_ref"],
            hypothesis_ref=row["hypothesis_ref"], status=FindingStatus(row["status"]),
            evidence_refs=json.loads(row["evidence_refs"] or "[]"),
            fingerprint=row["fingerprint"],
            gate=FindingGate(**json.loads(row["gate"] or "{}")),
        )

    def all(self) -> list[Finding]:
        rows = self._conn.execute(
            "SELECT finding_id FROM findings WHERE session_id=? ORDER BY created_at ASC",
            (self._sid,),
        ).fetchall()
        return [self.get(r["finding_id"]) for r in rows]  # type: ignore[misc]

    def add_evidence(self, finding_id: str, evidence_id: str) -> None:
        """Attach a REAL, session-scoped, integrity-verified Evidence reference.

        evidence_refs feeds the CONFIRMED gate (which requires >= 1 reference),
        so an unvalidated id would let a finding be confirmed with nothing real
        behind it. Validation is delegated to the existing EvidenceStore -- no
        parallel evidence system is introduced here.

        LOW / MEDIUM / HIGH are all acceptable references (quality thresholds
        are NOT part of the gate contract); only INVALID -- which includes
        tampered rows, see evidence.effective_quality -- is refused. No gate is
        relaxed: independent_reproduction and every other condition in
        transition() stay exactly as they were.
        """
        # Imported locally, matching ResearchSession's lazy-accessor pattern, so
        # the finding layer keeps no module-level dependency on the evidence layer.
        from .evidence import EvidenceQuality, EvidenceStore, effective_quality, verify_integrity

        f = self.get(finding_id)
        if f is None:
            raise KeyError(finding_id)

        # Session-scoped lookup: another session's evidence resolves to None.
        evidence = EvidenceStore(self._conn, self._sid).get(evidence_id)
        if evidence is None:
            raise InvalidEvidenceReference(
                f"evidence_id={evidence_id!r} does not exist in session {self._sid!r}"
            )
        if not verify_integrity(evidence):
            raise InvalidEvidenceReference(
                f"evidence_id={evidence_id!r} failed integrity verification (tampered)"
            )
        if effective_quality(evidence) is EvidenceQuality.INVALID:
            raise InvalidEvidenceReference(
                f"evidence_id={evidence_id!r} has INVALID quality and cannot support a finding"
            )

        if evidence_id not in f.evidence_refs:
            f.evidence_refs.append(evidence_id)
        self._conn.execute(
            "UPDATE findings SET evidence_refs=?, updated_at=? WHERE finding_id=? AND session_id=?",
            (json.dumps(f.evidence_refs), utc_now_iso(), finding_id, self._sid),
        )
        self._conn.commit()

    def set_gate(self, finding_id: str, gate: FindingGate, *,
                 actor: Actor = Actor.SYSTEM) -> None:
        """Write the quality gate.

        Raising independent_reproduction from False to True is the one
        privileged change here: it is what unlocks CONFIRMED, so only a HUMAN
        may assert it -- the same authority rule ApprovalGate.grant uses. Every
        other flag, and lowering the value back to False, is unprivileged and
        behaves exactly as before. The CONFIRMED transition itself is
        unchanged; this only makes the flag it reads trustworthy.
        """
        current = self.get(finding_id)
        if current is None:
            # Session-scoped: another session's finding is not visible here.
            raise KeyError(finding_id)

        was = current.gate.independent_reproduction
        now_flag = gate.independent_reproduction
        if now_flag and not was and actor is not Actor.HUMAN:
            raise FindingGateError(
                "only a HUMAN may assert independent_reproduction; "
                f"actor was {actor.value}"
            )
        if gate.automated_fixture_proof != current.gate.automated_fixture_proof:
            raise FindingGateError("automated fixture proof requires validated attestation")

        self._conn.execute(
            "UPDATE findings SET gate=?, updated_at=? WHERE finding_id=? AND session_id=?",
            (json.dumps(asdict(gate)), utc_now_iso(), finding_id, self._sid),
        )
        self._conn.commit()

        if now_flag != was:
            # Existing hash-chained audit log; no new audit mechanism.
            AuditLog(self._conn).record(
                actor, "finding.independent_reproduction", self._sid,
                {"finding_id": finding_id, "independent_reproduction": now_flag},
            )

    def set_fingerprint(self, finding_id: str, fingerprint: str) -> None:
        self._conn.execute(
            "UPDATE findings SET fingerprint=?, updated_at=? WHERE finding_id=? AND session_id=?",
            (fingerprint, utc_now_iso(), finding_id, self._sid),
        )
        self._conn.commit()

    def _resolve_valid_evidence(self, evidence_refs: list[str]) -> list[str]:
        """Of the given references, those that STILL hold up right now: present
        in this session's evidence store, integrity-verified, and not INVALID.

        Reuses the evidence layer's own integrity/quality functions -- none of
        that logic is reimplemented here. Quality thresholds are deliberately
        not applied: LOW/MEDIUM/HIGH all count, exactly as add_evidence()
        accepts them; only INVALID (which includes tampered rows) is excluded.
        """
        from .evidence import EvidenceQuality, EvidenceStore, effective_quality, verify_integrity

        store = EvidenceStore(self._conn, self._sid)
        valid: list[str] = []
        for ref in evidence_refs:
            evidence = store.get(ref)          # session-scoped: foreign -> None
            if evidence is None:
                continue
            if not verify_integrity(evidence):
                continue
            if effective_quality(evidence) is EvidenceQuality.INVALID:
                continue
            valid.append(ref)
        return valid

    def attest_account_boundary(self, finding_id, artifacts, evidence_ids):
        """Machine proof for a source-bound, operator-owned local account contract."""
        from .account_proof import verify
        f = self.get(finding_id)
        proof = {"scheme": "owned-account-boundary-v1", "artifacts": artifacts, "evidence": list(evidence_ids)}
        if f is None or f.status is not FindingStatus.VALIDATING or not verify(self._conn, self._sid, f, proof):
            raise FindingGateError("account boundary proof failed")
        gate = f.gate
        gate.automated_fixture_proof = proof
        self._conn.execute("UPDATE findings SET gate=?,updated_at=? WHERE finding_id=? AND session_id=?",
            (json.dumps(asdict(gate)), utc_now_iso(), finding_id, self._sid))
        self._conn.commit()
        AuditLog(self._conn).record(Actor.SYSTEM, "finding.account_boundary_reproduction", self._sid,
            {"finding_id": finding_id, "artifact_ids": list(artifacts.values())})

    def attest_owned_fixture_reproduction(self, finding_id: str, *,
                                          artifact_ids: tuple[str, str, str],
                                          evidence_ids: tuple[str, str],
                                          anonymous: bool) -> None:
        """Mint a machine proof only for the owned synthetic fixture.

        The proof is rechecked at CONFIRMED; callers cannot set it via set_gate.
        No real program or arbitrary 2xx response can use this route.
        """
        if anonymous is not True:
            raise FindingGateError("anonymous fixture observation was not verified")
        f = self.get(finding_id)
        if f is None or f.status is not FindingStatus.VALIDATING or f.vuln_class != "UNAUTHORIZED_DATA_EXPOSURE":
            raise FindingGateError("owned fixture finding is not validating")
        proof = {"scheme": "owned-private-record-v2", "artifacts": list(artifact_ids),
                 "evidence": list(evidence_ids), "anonymous": True}
        if not self._verify_owned_fixture_proof(f, proof):
            raise FindingGateError("owned fixture reproduction proof failed")
        gate = f.gate
        gate.automated_fixture_proof = proof
        self._conn.execute("UPDATE findings SET gate=?,updated_at=? WHERE finding_id=? AND session_id=?",
                           (json.dumps(asdict(gate)), utc_now_iso(), finding_id, self._sid))
        self._conn.commit()
        AuditLog(self._conn).record(Actor.SYSTEM, "finding.automated_fixture_reproduction", self._sid,
            {"finding_id": finding_id, "artifact_ids": list(artifact_ids), "evidence_ids": list(evidence_ids)})

    def _verify_owned_fixture_proof(self, finding: Finding, proof: dict) -> bool:
        from .artifact import KIND_RESPONSE, WebArtifactStore
        from .evidence import EvidenceStore, effective_quality, verify_integrity, EvidenceQuality
        from ..scope.program import ProgramStore
        if isinstance(proof, dict) and proof.get("scheme") == "owned-account-boundary-v1":
            from .account_proof import verify
            return verify(self._conn, self._sid, finding, proof)
        if not isinstance(proof, dict) or proof.get("scheme") != "owned-private-record-v2" or proof.get("anonymous") is not True:
            return False
        ids, evidence_ids = proof.get("artifacts"), proof.get("evidence")
        if not isinstance(ids, list) or len(ids) != 3 or len(set(ids)) != 3:
            return False
        if not isinstance(evidence_ids, list) or len(evidence_ids) != 2 or len(set(evidence_ids)) != 2:
            return False
        if not all(x in finding.evidence_refs for x in evidence_ids):
            return False
        if not AuditLog(self._conn).verify_chain()[0]:
            return False
        receipt_rows = self._conn.execute(
            "SELECT details FROM audit_events WHERE session_id=? AND action='fixture.anonymous_receipt' ORDER BY seq DESC",
            (self._sid,)).fetchall()
        if not any((receipt := json.loads(r[0])).get("artifact_ids") == ids and
                   receipt.get("credentialed_hits") == 0 and
                   receipt.get("private_hits", 0) >= 2 and receipt.get("public_hits", 0) >= 1
                   for r in receipt_rows):
            return False
        row = self._conn.execute("SELECT program,policy_version,target FROM research_sessions WHERE session_id=?", (self._sid,)).fetchone()
        if row is None:
            return False
        policy = ProgramStore(self._conn).load(row["program"], row["policy_version"])
        if policy is None or (policy.metadata or {}).get("local_auth_boundary") != "vulnerable" or \
                (policy.metadata or {}).get("lifecycle_state") != "ACTIVE":
            return False
        oracle = (policy.metadata or {}).get("local_fixture_oracle") or {}
        private_path, public_path = oracle.get("private_path"), oracle.get("public_path")
        expected_hash = oracle.get("record_sha256")
        if not isinstance(private_path, str) or not private_path.startswith("/") or \
                not isinstance(public_path, str) or not public_path.startswith("/") or \
                not isinstance(expected_hash, str) or re.fullmatch(r"[a-f0-9]{64}", expected_hash) is None:
            return False
        source_rules = ((policy.metadata or {}).get("source_rules") or {}).get("testing_rules") or []
        if not any(r.get("category") == "private_resource_expectation" and
                   r.get("action_or_condition") == f"{private_path}:anonymous:403" and
                   (r.get("provenance") or {}).get("source_id") == (policy.metadata or {}).get("source_url")
                   for r in source_rules):
            return False
        if not any(r.get("category") == "public_control_expectation" and
                   r.get("action_or_condition") == public_path and
                   (r.get("provenance") or {}).get("source_id") == (policy.metadata or {}).get("source_url")
                   for r in source_rules):
            return False
        target = row["target"] + private_path.lstrip("/")
        control_target = row["target"] + public_path.lstrip("/")
        if not any((receipt := json.loads(r[0])).get("artifact_ids") == ids and
                   receipt.get("private_path") == private_path and receipt.get("public_path") == public_path
                   for r in receipt_rows):
            return False
        if finding.target_ref != target:
            return False
        store = WebArtifactStore(self._conn, self._sid)
        first, repeat, control = (store.get(x) for x in ids)
        if any(a is None or a.kind != KIND_RESPONSE or a.truncated for a in (first, repeat, control)):
            return False
        if first.source_url != target or repeat.source_url != target or control.source_url != control_target:
            return False
        if first.final_url != target or repeat.final_url != target or control.final_url != control_target:
            return False
        if first.status != 200 or repeat.status != 200 or control.status != 200:
            return False
        if first.experiment_id == repeat.experiment_id:
            return False
        if any((state := self._conn.execute(
            "SELECT status FROM experiments WHERE session_id=? AND experiment_id=?",
            (self._sid, artifact.experiment_id)).fetchone()) is None or state[0] != "COMPLETED"
               for artifact in (first, repeat, control)):
            return False
        if not first.body or not repeat.body or not control.body:
            return False
        if not all(contains_owned_record(a.body, expected_hash) for a in (first, repeat)):
            return False
        if contains_owned_record(control.body, expected_hash):
            return False
        evidence_store = EvidenceStore(self._conn, self._sid)
        for eid, artifact in zip(evidence_ids, (first, repeat)):
            e = evidence_store.get(eid)
            if e is None or e.experiment_id != artifact.experiment_id or not verify_integrity(e) or effective_quality(e) is EvidenceQuality.INVALID:
                return False
        return True

    def transition(
        self, finding_id: str, dst: FindingStatus, *, actor: Actor = Actor.SYSTEM,
    ) -> FindingStatus:
        f = self.get(finding_id)
        if f is None:
            raise KeyError(finding_id)
        if dst not in ALLOWED_F.get(f.status, set()):
            raise InvalidFindingTransition(f"{f.status.value} -> {dst.value} not allowed")

        # --- gating (never model confidence) ---
        if dst is FindingStatus.CONFIRMED:
            if not f.gate.independent_reproduction and not (f.gate.automated_fixture_proof and self._verify_owned_fixture_proof(f, f.gate.automated_fixture_proof)):
                raise FindingGateError("CONFIRMED requires independent_reproduction")
            if len(f.evidence_refs) < 1:
                raise FindingGateError("CONFIRMED requires at least one evidence reference")
            # Validation at add_evidence() time is not enough: a row may have
            # been tampered with, or the refs written by some other path, in
            # between. Re-resolve them here, at the moment the claim is made.
            if not self._resolve_valid_evidence(f.evidence_refs):
                raise FindingGateError(
                    "CONFIRMED requires at least one evidence reference that still "
                    "resolves in this session, passes integrity verification, and is "
                    "not INVALID"
                )
        if dst is FindingStatus.REPORT_READY:
            if not f.gate.report_ready_ok():
                raise FindingGateError("REPORT_READY requires the full quality gate")
        if dst is FindingStatus.HUMAN_VALIDATED:
            if actor is not Actor.HUMAN or not f.gate.human_validated:
                raise FindingGateError("HUMAN_VALIDATED requires an explicit human action")

        self._conn.execute(
            "UPDATE findings SET status=?, updated_at=? WHERE finding_id=? AND session_id=?",
            (dst.value, utc_now_iso(), finding_id, self._sid),
        )
        self._conn.commit()
        return dst
