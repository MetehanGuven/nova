"""Desktop MVP step 1 -- typed application contracts (DTOs + commands).

Pure contract tests: no engine, no database, no VM, no credential. They pin the
shape of the UI boundary and that engine internals cannot cross it.
"""
import ast
import dataclasses
import json
import pathlib

import pytest

from bugbounty_ai.app.commands import (
    MAX_OBJECTIVE_LEN,
    MAX_SCOPE_LEN,
    MAX_SESSION_ID_LEN,
    MAX_TARGET_LEN,
    CommandValidationError,
    CreateResearch,
    EmergencyStop,
    StartResearch,
    StopResearch,
    parse_backend,
    validate_session_id,
)
from bugbounty_ai.app.dto import (
    AttackSurfaceItemDTO,
    ExperimentDTO,
    FindingDTO,
    HypothesisDTO,
    ObservationDTO,
    ResearchSnapshotDTO,
    ResearchSummaryDTO,
)
from bugbounty_ai.tools.execution_backend import ExecutionBackend

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_APP = _ROOT / "app"
SID = "s-abc123"

ALL_DTOS = (ResearchSummaryDTO, AttackSurfaceItemDTO, HypothesisDTO, ExperimentDTO,
            ObservationDTO, FindingDTO, ResearchSnapshotDTO)
ALL_COMMANDS = (CreateResearch, StartResearch, StopResearch, EmergencyStop)


def _summary(**kw):
    base = dict(session_id=SID, session_state="RUNNING", research_substate="HYPOTHESIZING",
                backend="lab", target_summary="app.example.com",
                objective_summary="find broken object level authorization",
                created_at="2026-01-01T00:00:00Z", updated_at="2026-01-01T00:01:00Z")
    base.update(kw)
    return ResearchSummaryDTO(**base)


# ===================== DTOs: frozen, primitive, JSON-safe ====================

@pytest.mark.parametrize("cls", ALL_DTOS)
def test_every_dto_is_a_frozen_dataclass(cls):
    assert dataclasses.is_dataclass(cls)
    assert cls.__dataclass_params__.frozen is True


def test_dtos_cannot_be_mutated():
    s = _summary()
    with pytest.raises(dataclasses.FrozenInstanceError):
        s.session_state = "STOPPED"          # type: ignore[misc]
    item = AttackSurfaceItemDTO(id="n1", kind="ENDPOINT", name="/api/account")
    with pytest.raises(dataclasses.FrozenInstanceError):
        item.name = "/other"                 # type: ignore[misc]


def test_research_summary_fields_match_the_contract():
    names = {f.name for f in dataclasses.fields(ResearchSummaryDTO)}
    assert names == {"session_id", "session_state", "research_substate", "backend",
                     "target_summary", "objective_summary", "created_at",
                     "updated_at", "stop_reason"}
    assert _summary().stop_reason is None    # in-progress runs have no stop reason


def test_snapshot_aggregates_all_views_and_defaults_to_empty():
    snap = ResearchSnapshotDTO(research=_summary())
    assert snap.attack_surface == () and snap.hypotheses == ()
    assert snap.experiments == () and snap.observations == () and snap.findings == ()
    assert isinstance(snap.attack_surface, tuple)   # immutable collections


def test_snapshot_is_json_serialisable_with_primitives_only():
    snap = ResearchSnapshotDTO(
        research=_summary(stop_reason="ALL_ATTEMPTED"),
        attack_surface=(AttackSurfaceItemDTO(id="n1", kind="ENDPOINT",
                                             name="/api/account"),),
        hypotheses=(HypothesisDTO(id="h1", statement="IDOR on account",
                                  vuln_class="IDOR", status="PROPOSED", priority=7),),
        experiments=(ExperimentDTO(id="x1", action_type="compare.resource_access",
                                   status="COMPLETED", hypothesis_id="h1"),),
        observations=(ObservationDTO(id="o1", experiment_id="x1",
                                     action_type="compare.resource_access",
                                     outcome="no_observation",
                                     semantics="EXECUTION_SUCCESS_NO_OBSERVATION",
                                     created_at="2026-01-01T00:02:00Z"),),
        findings=(FindingDTO(id="f1", title="t", vuln_class="IDOR",
                             status="OBSERVED", evidence_count=0),))
    encoded = json.dumps(dataclasses.asdict(snap))      # must not raise
    decoded = json.loads(encoded)
    assert decoded["research"]["session_id"] == SID
    assert decoded["observations"][0]["semantics"] == "EXECUTION_SUCCESS_NO_OBSERVATION"

    def _primitive(v):
        assert v is None or isinstance(v, (str, int, float, bool, list, dict)), v
        if isinstance(v, dict):
            for inner in v.values():
                _primitive(inner)
        if isinstance(v, list):
            for inner in v:
                _primitive(inner)
    _primitive(decoded)


def test_dtos_expose_no_enum_or_engine_object():
    """DTO values are primitives, so no engine enum/domain object leaks out."""
    snap = ResearchSnapshotDTO(research=_summary())
    for value in dataclasses.asdict(snap)["research"].values():
        assert value is None or isinstance(value, (str, int, bool))


def test_model_confidence_is_never_exposed():
    """Hypothesis.model_confidence is 'NEVER evidence' in the domain; it must
    not reach a UI that could render it as confidence."""
    names = {f.name for f in dataclasses.fields(HypothesisDTO)}
    assert "model_confidence" not in names
    assert not any("confidence" in n for n in names)


def test_no_dto_carries_a_secret_or_execution_field():
    forbidden = {"password", "secret", "token", "api_key", "credential", "argv",
                 "command", "cmd", "executable", "shell", "env", "vmx", "vmrun",
                 "conn", "connection", "path", "keychain"}
    for cls in ALL_DTOS:
        names = {f.name for f in dataclasses.fields(cls)}
        assert names & forbidden == set(), (cls.__name__, names & forbidden)


def test_dto_field_names_track_real_domain_models():
    """Spot-check that DTO fields correspond to fields that actually exist."""
    from bugbounty_ai.research.finding import Finding
    from bugbounty_ai.research.hypothesis import Hypothesis
    from bugbounty_ai.research.observation import Observation
    hyp = {f.name for f in dataclasses.fields(Hypothesis)}
    assert {"statement", "vuln_class", "status", "priority", "target_ref"} <= hyp
    fnd = {f.name for f in dataclasses.fields(Finding)}
    assert {"title", "vuln_class", "status", "fingerprint", "target_ref"} <= fnd
    obs = {f.name for f in dataclasses.fields(Observation)}
    assert {"experiment_id", "action_type", "outcome", "created_at"} <= obs
    # ...and that we did NOT invent a status the domain lacks
    assert "status" not in obs


# ===================== commands: valid construction ==========================

def test_create_research_valid():
    cmd = CreateResearch(target="app.example.com", objective="find IDOR",
                         scope="app.example.com", backend=ExecutionBackend.LAB)
    assert cmd.backend is ExecutionBackend.LAB
    assert cmd.target == "app.example.com"


def test_create_research_defaults_to_lab():
    assert CreateResearch(target="a.example.com", objective="o",
                          scope="a.example.com").backend is ExecutionBackend.LAB


@pytest.mark.parametrize("raw,expected", [
    ("lab", ExecutionBackend.LAB),
    ("kali", ExecutionBackend.KALI),
    (ExecutionBackend.LAB, ExecutionBackend.LAB),
    (ExecutionBackend.KALI, ExecutionBackend.KALI),
])
def test_parse_backend_accepts_only_known_members(raw, expected):
    assert parse_backend(raw) is expected


@pytest.mark.parametrize("bad", ["LAB", "Kali", "", "shell", "bash", None, 1, 0,
                                 [], {}, "lab;kali", "lab "])
def test_unknown_backend_fails_closed(bad):
    with pytest.raises(CommandValidationError):
        parse_backend(bad)
    with pytest.raises(CommandValidationError):
        CreateResearch.from_input(target="a.example.com", objective="o",
                                  scope="a.example.com", backend=bad)


def test_from_input_maps_raw_json_values():
    cmd = CreateResearch.from_input(target="a.example.com", objective="o",
                                    scope="a.example.com", backend="kali")
    assert cmd.backend is ExecutionBackend.KALI


def test_backend_must_be_the_enum_in_the_constructor():
    with pytest.raises(CommandValidationError):
        CreateResearch(target="a.example.com", objective="o",
                       scope="a.example.com", backend="lab")   # type: ignore[arg-type]


# ===================== commands: rejected input ==============================

@pytest.mark.parametrize("field", ["target", "objective", "scope"])
@pytest.mark.parametrize("bad", ["", "   ", None, 42, [], {}])
def test_empty_or_non_string_fields_rejected(field, bad):
    kw = dict(target="a.example.com", objective="o", scope="a.example.com")
    kw[field] = bad
    with pytest.raises(CommandValidationError):
        CreateResearch(**kw)                                   # type: ignore[arg-type]


@pytest.mark.parametrize("field,limit", [("target", MAX_TARGET_LEN),
                                         ("scope", MAX_SCOPE_LEN),
                                         ("objective", MAX_OBJECTIVE_LEN)])
def test_oversized_input_rejected(field, limit):
    kw = dict(target="a.example.com", objective="o", scope="a.example.com")
    kw[field] = "a" * (limit + 1)
    with pytest.raises(CommandValidationError):
        CreateResearch(**kw)


@pytest.mark.parametrize("hostile", [
    "app.example.com; rm -rf /", "app.example.com | id", "$(whoami)", "`id`",
    "app.example.com\n", "app .example.com", "-app.example.com", "a/b",
    "app.example.com\x00", "app.example.com\t", "<script>", "a&b", "a>b",
])
def test_hostile_target_and_scope_rejected(hostile):
    with pytest.raises(CommandValidationError):
        CreateResearch(target=hostile, objective="o", scope="app.example.com")
    with pytest.raises(CommandValidationError):
        CreateResearch(target="app.example.com", objective="o", scope=hostile)


def test_objective_allows_spaces_but_not_control_characters():
    ok = CreateResearch(target="a.example.com", scope="a.example.com",
                        objective="find broken object level authorization (BOLA)")
    assert "BOLA" in ok.objective
    for bad in ("line\nbreak", "tab\there", "nul\x00byte"):
        with pytest.raises(CommandValidationError):
            CreateResearch(target="a.example.com", objective=bad, scope="a.example.com")


@pytest.mark.parametrize("cmd_cls", [StartResearch, StopResearch, EmergencyStop])
@pytest.mark.parametrize("bad", ["", "  ", None, 42, "a b", "a;b", "s\n", "-s1",
                                 "a" * (MAX_SESSION_ID_LEN + 1), "$(id)", "../x"])
def test_invalid_session_id_rejected(cmd_cls, bad):
    with pytest.raises(CommandValidationError):
        cmd_cls(session_id=bad)                                # type: ignore[arg-type]


@pytest.mark.parametrize("cmd_cls", [StartResearch, StopResearch, EmergencyStop])
def test_session_commands_accept_a_valid_id(cmd_cls):
    assert cmd_cls(session_id=SID).session_id == SID


def test_validate_session_id_is_shape_only():
    assert validate_session_id("probe-9f8e7d") == "probe-9f8e7d"
    assert validate_session_id("s-1") == "s-1"


# ===================== commands: immutability ================================

@pytest.mark.parametrize("cls", ALL_COMMANDS)
def test_commands_are_frozen(cls):
    assert dataclasses.is_dataclass(cls) and cls.__dataclass_params__.frozen is True


def test_command_instances_cannot_be_mutated():
    cmd = CreateResearch(target="a.example.com", objective="o", scope="a.example.com")
    with pytest.raises(dataclasses.FrozenInstanceError):
        cmd.target = "evil.com"                                # type: ignore[misc]
    stop = EmergencyStop(session_id=SID)
    with pytest.raises(dataclasses.FrozenInstanceError):
        stop.session_id = "other"                              # type: ignore[misc]


def test_commands_have_no_execution_or_credential_field():
    forbidden = {"command", "cmd", "argv", "args", "executable", "program",
                 "shell", "interpreter", "env", "vmx", "vmrun", "path",
                 "password", "secret", "credential", "token", "api_key",
                 "force", "override", "conn", "connection"}
    for cls in ALL_COMMANDS:
        names = {f.name for f in dataclasses.fields(cls)}
        assert names & forbidden == set(), (cls.__name__, names & forbidden)


# ===================== security / engine isolation (static) ==================

def _scan(rel):
    """AST scan of CODE only. Module/class/function docstrings are excluded:
    these modules deliberately NAME the things they exclude (ResearchLoop, the
    Keychain, vmrun...), and prose must not be mistaken for a reference."""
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

    imported_modules, imported_names, literals, identifiers = set(), set(), set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.update(a.name.split(".")[0] for a in node.names)
            imported_names.update(a.asname or a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported_modules.add(node.module.split(".")[0])
            imported_names.update(a.asname or a.name for a in node.names)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if id(node) not in docstrings:
                literals.add(node.value)
        elif isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__", "open"}
            identifiers.add(node.id)
        elif isinstance(node, ast.Attribute):
            assert node.attr not in {"system", "popen", "environ"}
            identifiers.add(node.attr)
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "shell":
                    assert not (isinstance(kw.value, ast.Constant) and kw.value.value is True)
    return src, imported_modules, imported_names, literals, identifiers


@pytest.mark.parametrize("rel", ["app/dto.py", "app/commands.py"])
def test_app_layer_imports_no_execution_or_credential_machinery(rel):
    # Full dotted module paths, so `urllib.parse` (pure string parsing, no I/O --
    # used by Step 13 to parse a target URL) is distinguished from the network
    # submodules. Bare `urllib` and `urllib.request`/`urllib.error` stay banned.
    import ast as _ast
    _, _, _, literals, _ = _scan(rel)          # code-only string literals
    tree = _ast.parse((_ROOT / rel).read_text())
    full: set[str] = set()
    for node in _ast.walk(tree):
        if isinstance(node, _ast.Import):
            full.update(a.name for a in node.names)
        elif isinstance(node, _ast.ImportFrom) and node.module:
            full.add(node.module)
    forbidden = {"subprocess", "socket", "os", "sqlite3", "ssl", "requests",
                 "urllib", "urllib.request", "urllib.error", "keyring", "shutil",
                 "pathlib", "threading"}
    assert full & forbidden == set(), full & forbidden
    # Anything under urllib must be the pure parser, nothing else.
    for module in full:
        if module.split(".")[0] == "urllib":
            assert module == "urllib.parse", module
    # No credential/vmrun/path token may appear as an actual code literal.
    for text in literals:
        low = text.lower()
        for banned in ("vmrun", "keychain", "runprograminguest", "readvariable",
                       "-gu", "-gp", "/bin/", "/usr/bin/", "password", "secret"):
            assert banned not in low, (rel, banned, text)


@pytest.mark.parametrize("rel", ["app/dto.py", "app/commands.py"])
def test_app_layer_does_not_import_engine_execution_objects(rel):
    _, _, names, _, identifiers = _scan(rel)
    banned = {"ResearchLoop", "ExperimentRunner", "ExecutionBoundary", "ToolAdapter",
              "KaliControlledExecutor", "LabControlledToolExecutor",
              "GuestExecutionPreparer", "VmrunProgramAdapter",
              "MacOSKeychainCredentialProvider", "ObservationStore",
              "FindingStore", "EvidenceStore", "ResearchSession", "SessionMachine"}
    assert names & banned == set(), names & banned
    assert identifiers & banned == set(), identifiers & banned


def test_only_sanctioned_engine_import_is_the_backend_enum():
    """commands.py may reach into the engine for exactly one thing: the typed
    ExecutionBackend enum. dto.py imports nothing from the engine at all."""
    _, dto_modules, dto_names, _, _ = _scan("app/dto.py")
    assert dto_modules <= {"__future__", "dataclasses"}, dto_modules

    cmd_src, _, cmd_names, _, _ = _scan("app/commands.py")
    engine_imports = [ln.strip() for ln in cmd_src.splitlines()
                      if ln.strip().startswith("from ..")]
    assert engine_imports == ["from ..tools.execution_backend import ExecutionBackend"]
    assert "ExecutionBackend" in cmd_names


def test_step_one_modules_are_present():
    """The step-1 contract modules exist. The EXACT contents of app/ are pinned
    by the current step's own test (test_app_service_mvp_2), so this one does
    not freeze the package against later steps."""
    present = sorted(p.name for p in _APP.glob("*.py"))
    assert {"__init__.py", "commands.py", "dto.py"} <= set(present)
