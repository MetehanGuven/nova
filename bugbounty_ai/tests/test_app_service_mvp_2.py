"""Desktop MVP step 2 -- NovaApplicationService (read-only facade).

Runs against a real in-memory-ish engine (temp SQLite + real stores) so the
mapping is verified against actual domain objects, never mocks of them. No VM,
no credential, no executor, no loop run.
"""
import ast
import dataclasses
import json
import pathlib
import uuid

import pytest

from bugbounty_ai.app.commands import CommandValidationError
from bugbounty_ai.app.dto import (
    AttackSurfaceItemDTO, ExperimentDTO, FindingDTO, HypothesisDTO,
    ObservationDTO, ResearchSnapshotDTO, ResearchSummaryDTO)
from bugbounty_ai.app.service import (
    ApplicationServiceError, NovaApplicationService, UnknownSessionError)
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.persistence import db
from bugbounty_ai.research.attack_surface import EndpointSpec, ParameterSpec, TargetSpec
from bugbounty_ai.research.experiment import Experiment, ExperimentStatus
from bugbounty_ai.research.finding import Finding, FindingStatus
from bugbounty_ai.research.graph import NodeKind
from bugbounty_ai.research.hypothesis import Hypothesis, HypothesisStatus, hypothesis_id_for
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.execution_backend import ExecutionBackend

_ROOT = pathlib.Path(__file__).resolve().parent.parent
HOST = "app.example.com"


def _policy(host=HOST):
    return ProgramPolicy(program="lab:juice-shop", policy_version="p1",
                         scope_version="s1", authorization_source="lab:juice-shop",
                         rules=(ScopeRule(ScopeRuleKind.DOMAIN, host, True),))


def _spec(host=HOST):
    return TargetSpec(program="lab:juice-shop", host=host, application="web",
                      endpoints=(EndpointSpec(path="/api/account", method="GET",
                                              parameters=(ParameterSpec(name="user_id"),),
                                              behaviors=("authorization",)),))


def _make_session(conn, tmp_path, *, objective="find BOLA", host=HOST, sub="a"):
    sid = f"s-{uuid.uuid4().hex[:8]}"
    settings = Settings(db_path=str(tmp_path / f"bb-{sub}.db"),
                        control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    rs = ResearchSession.create(conn, machine, _policy(host).authorization(),
                                objective=objective)
    machine.start()
    return sid, settings, machine, rs


@pytest.fixture()
def env(tmp_path):
    path = str(tmp_path / "bb.db")
    conn = db.connect(path)
    sid, settings, machine, rs = _make_session(conn, tmp_path)
    service = NovaApplicationService(conn, settings, backend=ExecutionBackend.LAB)
    yield conn, settings, sid, rs, service
    conn.close()


def _seed(rs, *, host=HOST, key="k1"):
    """Populate one session with real domain objects across every collection."""
    rs.attack_surface().build(_spec(host), _policy(host))
    h = Hypothesis(hypothesis_id=hypothesis_id_for(rs.session_id, host, "IDOR", key),
                   session_id=rs.session_id, vuln_class="IDOR",
                   statement="IDOR on account", target_ref=host,
                   status=HypothesisStatus.PROPOSED, priority=7,
                   model_confidence=0.93)          # must never surface in a DTO
    rs.hypotheses().create(h)
    x = Experiment(experiment_id=str(uuid.uuid4()), session_id=rs.session_id,
                   hypothesis_id=h.hypothesis_id, target_ref=host,
                   action_type="compare.resource_access", idempotency_key=key,
                   parameters={}, status=ExperimentStatus.PLANNED)
    rs.experiments().create(x)
    f = Finding(finding_id=str(uuid.uuid4()), session_id=rs.session_id,
                title="Broken object level authorization", vuln_class="IDOR",
                target_ref=host, hypothesis_ref=h.hypothesis_id,
                status=FindingStatus.OBSERVED, evidence_refs=[], fingerprint="fp-1")
    rs.findings().create(f)
    return h, x, f


# ===================== summary ==============================================

def test_summary_maps_real_session_state(env):
    conn, settings, sid, rs, service = env
    _seed(rs)
    s = service.get_research_summary(sid)
    assert isinstance(s, ResearchSummaryDTO)
    assert s.session_id == sid
    assert s.session_state == "RUNNING"
    assert s.research_substate == rs.substate.value
    assert s.backend == "lab"
    assert s.objective_summary == "find BOLA"
    assert s.target_summary == HOST            # from the ASSET node
    assert s.created_at and s.updated_at
    assert s.stop_reason is None               # a run outcome, not a column


def test_backend_reflects_injected_wiring(env, tmp_path):
    conn, settings, sid, rs, service = env
    kali_view = NovaApplicationService(conn, settings, backend=ExecutionBackend.KALI)
    assert kali_view.get_research_summary(sid).backend == "kali"
    assert service.get_research_summary(sid).backend == "lab"


def test_backend_must_be_the_typed_enum(env):
    conn, settings, sid, rs, service = env
    for bad in ("lab", "kali", None, 1):
        with pytest.raises(ApplicationServiceError):
            NovaApplicationService(conn, settings, backend=bad)


def test_target_summary_falls_back_to_program_without_a_surface(env):
    conn, settings, sid, rs, service = env      # no attack surface built
    assert service.get_research_summary(sid).target_summary == "lab:juice-shop"


# ===================== collections ==========================================

def test_attack_surface_mapping_and_parent_from_edges(env):
    conn, settings, sid, rs, service = env
    _seed(rs)
    items = service.list_attack_surface(sid)
    assert items and all(isinstance(i, AttackSurfaceItemDTO) for i in items)
    kinds = {i.kind for i in items}
    assert {"PROGRAM", "ASSET", "APPLICATION", "ENDPOINT"} <= kinds
    # research nodes must not appear in a surface view
    assert kinds & {"HYPOTHESIS", "EXPERIMENT", "OBSERVATION", "EVIDENCE",
                    "FINDING"} == set()
    by_id = {i.id: i for i in items}
    program = next(i for i in items if i.kind == "PROGRAM")
    assert program.parent_id is None                     # root has no parent
    child = next(i for i in items if i.kind == "ENDPOINT")
    assert child.parent_id is not None                   # derived from CONTAINS
    assert child.parent_id in by_id                      # and points at a real node
    asset = next(i for i in items if i.kind == "ASSET")
    assert asset.reference == HOST


def test_hypothesis_mapping(env):
    conn, settings, sid, rs, service = env
    h, _, _ = _seed(rs)
    (dto,) = service.list_hypotheses(sid)
    assert isinstance(dto, HypothesisDTO)
    assert dto.id == h.hypothesis_id and dto.statement == "IDOR on account"
    assert dto.vuln_class == "IDOR" and dto.status == "PROPOSED"
    assert dto.priority == 7 and dto.target_ref == HOST


def test_model_confidence_never_reaches_the_dto(env):
    conn, settings, sid, rs, service = env
    h, _, _ = _seed(rs)
    assert rs.hypotheses().get(h.hypothesis_id).model_confidence == 0.93   # in engine
    (dto,) = service.list_hypotheses(sid)
    assert "model_confidence" not in {f.name for f in dataclasses.fields(dto)}
    assert "0.93" not in json.dumps(dataclasses.asdict(dto))


def test_experiment_mapping(env):
    conn, settings, sid, rs, service = env
    h, x, _ = _seed(rs)
    (dto,) = service.list_experiments(sid)
    assert isinstance(dto, ExperimentDTO)
    assert dto.id == x.experiment_id and dto.hypothesis_id == h.hypothesis_id
    assert dto.action_type == "compare.resource_access"
    assert dto.status == "PLANNED" and dto.target_ref == HOST
    assert dto.tool_id is None                 # never bound to a tool
    assert dto.requires_approval is False


def test_experiment_tool_id_comes_from_the_binding_table(env):
    conn, settings, sid, rs, service = env
    _, x, _ = _seed(rs)
    conn.execute(
        "INSERT INTO experiment_tool_bindings (session_id, experiment_id, tool_id,"
        " tool_name, action_type, created_at) VALUES (?,?,?,?,?,?)",
        (sid, x.experiment_id, "tool-123", "lab.resource-compare",
         "compare.resource_access", "2026-01-01T00:00:00Z"))
    conn.commit()
    (dto,) = service.list_experiments(sid)
    assert dto.tool_id == "tool-123"


def test_observation_mapping_and_semantics(env):
    conn, settings, sid, rs, service = env
    _, x, _ = _seed(rs)
    rs.experiments().transition(x.experiment_id, ExperimentStatus.GATE_CHECKING)
    rs.experiments().grant_gate_clearance(x.experiment_id)
    rs.experiments().transition(x.experiment_id, ExperimentStatus.EXECUTING)
    from bugbounty_ai.research.executor import SimulatedResult
    obs = rs.observations().create_from_result(
        rs.experiments().get(x.experiment_id),
        SimulatedResult(experiment_id=x.experiment_id, observation_key="obs-1",
                        outcome="access_differs", detail="d"))
    (dto,) = service.list_observations(sid)
    assert isinstance(dto, ObservationDTO)
    assert dto.id == obs.observation_id and dto.experiment_id == x.experiment_id
    assert dto.outcome == "access_differs"
    assert dto.semantics == "OBSERVATION_AVAILABLE"
    assert dto.created_at


def test_observation_dto_invents_no_status(env):
    conn, settings, sid, rs, service = env
    names = {f.name for f in dataclasses.fields(ObservationDTO)}
    assert "status" not in names               # the domain model has none
    assert "semantics" in names and "outcome" in names


def test_finding_mapping(env):
    conn, settings, sid, rs, service = env
    _, _, f = _seed(rs)
    (dto,) = service.list_findings(sid)
    assert isinstance(dto, FindingDTO)
    assert dto.id == f.finding_id and dto.title == f.title
    assert dto.vuln_class == "IDOR" and dto.status == "OBSERVED"
    assert dto.fingerprint == "fp-1" and dto.evidence_count == 0
    assert dto.target_ref == HOST


def test_empty_collections_are_safe_empty_tuples(env):
    conn, settings, sid, rs, service = env      # nothing seeded
    snap = service.get_research_snapshot(sid)
    for coll in (snap.attack_surface, snap.hypotheses, snap.experiments,
                 snap.observations, snap.findings):
        assert coll == () and isinstance(coll, tuple)


# ===================== snapshot =============================================

def test_snapshot_aggregates_every_view(env):
    conn, settings, sid, rs, service = env
    _seed(rs)
    snap = service.get_research_snapshot(sid)
    assert isinstance(snap, ResearchSnapshotDTO)
    assert snap.research.session_id == sid
    assert snap.attack_surface and snap.hypotheses and snap.experiments
    assert snap.findings
    assert json.dumps(dataclasses.asdict(snap))     # JSON-safe end to end


def test_snapshot_matches_the_individual_readers(env):
    conn, settings, sid, rs, service = env
    _seed(rs)
    snap = service.get_research_snapshot(sid)
    assert snap.hypotheses == service.list_hypotheses(sid)
    assert snap.experiments == service.list_experiments(sid)
    assert snap.findings == service.list_findings(sid)
    assert snap.attack_surface == service.list_attack_surface(sid)


# ===================== session isolation ====================================

def test_session_isolation_across_every_collection(tmp_path):
    path = str(tmp_path / "iso.db")
    conn = db.connect(path)
    sid_a, settings_a, _, rs_a = _make_session(conn, tmp_path, objective="A", sub="a")
    sid_b, settings_b, _, rs_b = _make_session(conn, tmp_path, objective="B",
                                               host="other.example.com", sub="b")
    _seed(rs_a, key="ka")
    _seed(rs_b, host="other.example.com", key="kb")

    svc_a = NovaApplicationService(conn, settings_a)
    snap_a = svc_a.get_research_snapshot(sid_a)

    assert snap_a.research.objective_summary == "A"
    assert snap_a.research.target_summary == HOST
    a_ids = {h.id for h in snap_a.hypotheses}
    b_ids = {h.hypothesis_id for h in rs_b.hypotheses().all()}
    assert a_ids and b_ids and a_ids & b_ids == set()
    assert all(h.target_ref == HOST for h in snap_a.hypotheses)
    assert all(x.target_ref == HOST for x in snap_a.experiments)
    assert all(f.target_ref == HOST for f in snap_a.findings)
    assert all(i.reference != "other.example.com" for i in snap_a.attack_surface)
    assert len(snap_a.hypotheses) == 1 and len(snap_a.experiments) == 1
    conn.close()


def test_unknown_session_fails_closed(env):
    conn, settings, sid, rs, service = env
    for missing in ("s-doesnotexist", "probe-000000"):
        with pytest.raises(UnknownSessionError):
            service.get_research_snapshot(missing)
        with pytest.raises(UnknownSessionError):
            service.get_research_summary(missing)
        with pytest.raises(UnknownSessionError):
            service.list_findings(missing)
    # UnknownSessionError still behaves like the engine's KeyError
    with pytest.raises(KeyError):
        service.get_research_summary("s-doesnotexist")


@pytest.mark.parametrize("bad", ["", "  ", None, 42, "a b", "a;b", "s\n", "-s1",
                                 "$(id)", "../x"])
def test_malformed_session_id_rejected_before_any_read(env, bad):
    conn, settings, sid, rs, service = env
    with pytest.raises(CommandValidationError):
        service.get_research_snapshot(bad)


# ===================== no engine object escapes =============================

def test_service_returns_only_dtos_and_primitives(env):
    conn, settings, sid, rs, service = env
    _seed(rs)
    snap = service.get_research_snapshot(sid)
    allowed = (ResearchSummaryDTO, AttackSurfaceItemDTO, HypothesisDTO,
               ExperimentDTO, ObservationDTO, FindingDTO)
    for coll in (snap.attack_surface, snap.hypotheses, snap.experiments,
                 snap.observations, snap.findings):
        for item in coll:
            assert isinstance(item, allowed)
            for value in dataclasses.asdict(item).values():
                assert value is None or isinstance(value, (str, int, bool))
    # no store / connection / engine handle hangs off the returned graph
    for name in ("conn", "_conn", "machine", "session", "store", "graph"):
        assert not hasattr(snap, name) and not hasattr(snap.research, name)


def test_service_keeps_no_research_state(env):
    conn, settings, sid, rs, service = env
    _seed(rs)
    service.get_research_snapshot(sid)
    held = set(vars(service))
    # `_ai_brain` (Step 17) is injected wiring, like `_worker`/`_policy` -- an
    # optional local advisor used only for read-only status, never research state.
    assert held == {"_conn", "_settings", "_backend", "_worker",
                    "_policy", "_budget_call_limit", "_ai_brain"}  # wiring only


# ===================== static security scan =================================

def _scan(rel):
    """AST scan of CODE only: docstrings are excluded, because this module
    deliberately NAMES what it excludes."""
    src = (_ROOT / rel).read_text()
    tree = ast.parse(src)
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef)):
            body = getattr(node, "body", None)
            if body and isinstance(body[0], ast.Expr) and \
               isinstance(body[0].value, ast.Constant) and \
               isinstance(body[0].value.value, str):
                docstrings.add(id(body[0].value))
    modules, names, literals, identifiers = set(), set(), set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(a.name.split(".")[0] for a in node.names)
            names.update(a.asname or a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                modules.add(node.module.split(".")[0])
            names.update(a.asname or a.name for a in node.names)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if id(node) not in docstrings:
                literals.add(node.value)
        elif isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__", "open"}
            identifiers.add(node.id)
        elif isinstance(node, ast.Attribute):
            assert node.attr not in {"system", "popen", "environ"}
            identifiers.add(node.attr)
    return modules, names, literals, identifiers


def test_service_imports_no_execution_credential_or_transport_machinery():
    modules, names, literals, _ = _scan("app/service.py")
    forbidden_modules = {"subprocess", "socket", "ssl", "threading", "asyncio",
                         "http", "requests", "urllib", "keyring", "multiprocessing"}
    assert modules & forbidden_modules == set(), modules & forbidden_modules
    for text in literals:
        low = text.lower()
        for banned in ("vmrun", "keychain", "runprograminguest", "-gu", "-gp",
                       "/bin/", "/usr/bin/", "password", "secret"):
            assert banned not in low, (banned, text)


def test_service_does_not_import_executors_credentials_or_the_loop():
    _, names, _, identifiers = _scan("app/service.py")
    banned = {"ResearchLoop", "ExperimentRunner", "ExecutionBoundary",
              "KaliControlledExecutor", "LabControlledToolExecutor",
              "VmrunProgramAdapter", "GuestExecutionPreparer",
              "MacOSKeychainCredentialProvider", "VmrunCredentialBoundary",
              "GuestCredential", "ToolAdapter", "ToolRegistry"}
    assert names & banned == set(), names & banned
    assert identifiers & banned == set(), identifiers & banned


def test_service_never_runs_a_research_loop_or_starts_anything():
    """Receiver-aware: `conn.execute(...)` is a SQLite read and is allowed;
    calling run/start/stop/execute on anything else is not."""
    src = (_ROOT / "app" / "service.py").read_text()
    tree = ast.parse(src)
    lifecycle = {"run", "start", "stop", "pause", "resume", "emergency_stop",
                 "submit", "execute", "observe_identity", "read"}
    db_receivers = {"_conn", "conn", "cursor", "cur"}
    # Step 4: the service may DELEGATE lifecycle to the worker, and may read
    # the database -- but it must never drive the loop/runner itself.
    worker_receivers = {"_worker", "_require_worker", "worker"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            if attr not in lifecycle:
                continue
            recv = node.func.value
            if isinstance(recv, ast.Call) and isinstance(recv.func, ast.Attribute):
                recv_name = recv.func.attr            # self._require_worker().start()
            elif isinstance(recv, ast.Attribute):
                recv_name = recv.attr
            elif isinstance(recv, ast.Name):
                recv_name = recv.id
            else:
                recv_name = None
            if attr == "execute":
                assert recv_name in db_receivers, (attr, recv_name)
            else:
                assert recv_name in worker_receivers, (attr, recv_name)
        if isinstance(node, ast.Name):
            assert node.id not in {"Thread", "Popen", "ResearchLoop",
                                   "ExperimentRunner"}


def test_service_exposes_only_bounded_facade_methods():
    import inspect
    public = sorted(n for n, _ in inspect.getmembers(NovaApplicationService,
                                                     inspect.isfunction)
                    if not n.startswith("_"))
    # Step 4 added lifecycle wiring; reads plus exactly these three commands.
    # Step 5 added create_research (build() is a classmethod, not in this list).
    # Durable chat methods only read/write Nova's scoped archive; neither executes a task.
    assert public == ["create_research", "emergency_stop", "get_research_snapshot",
                      "get_research_summary", "list_artifacts", "list_attack_surface",
                      "list_experiments", "list_findings", "list_hypotheses",
                      "list_observations", "load_chat_archive", "save_chat_archive",
                      "start_research", "stop_research"]


def test_step_two_modules_are_present():
    """The step-2 module exists alongside the step-1 contracts. Deliberately a
    subset check: an exact-contents lock would break every later MVP step."""
    present = {p.name for p in (_ROOT / "app").glob("*.py")}
    assert {"__init__.py", "commands.py", "dto.py", "service.py"} <= present
