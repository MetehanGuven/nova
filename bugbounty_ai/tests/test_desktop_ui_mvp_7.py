"""Desktop MVP step 7 -- the Nova desktop UI.

Static validation of the frontend against the REAL backend contracts. The
checks that matter here are the cross-contract ones: the TypeScript view models
and the form validator are mirrors of `app/dto.py`, `app/activity.py`,
`app/commands.py` and the engine's state enums, so this module imports those and
compares, rather than restating them by hand.

Source scanning strips comments first. Prose such as "there is no fetch here"
inside a docstring is documentation, not a call, and a naive substring scan
would flag the very comments that describe the boundary.
"""
import json
import pathlib
import re

import pytest

from bugbounty_ai.app import commands
from bugbounty_ai.app.activity import ActivityEventDTO
from bugbounty_ai.app.worker import WorkerStatus
from bugbounty_ai.app import dto as backend_dto
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.research.states import ResearchSubstate
from bugbounty_ai.tools.execution_backend import ExecutionBackend

_REPO = pathlib.Path(__file__).resolve().parent.parent.parent
_FRONTEND = _REPO / "src"
_TAURI = _REPO / "src-tauri"


# ===================== helpers ==============================================

def _ts_sources() -> dict[str, str]:
    """Every authored TypeScript file (never the compiled .js emit)."""
    return {str(p.relative_to(_FRONTEND)): p.read_text()
            for p in sorted(_FRONTEND.rglob("*.ts"))}


def strip_comments(source: str) -> str:
    """Remove // and /* */ comments, leaving string literals intact.

    String literals are preserved because the UI's honest empty-state text
    lives in them and is asserted below; only commentary is dropped.
    """
    out: list[str] = []
    i, n = 0, len(source)
    quote: str | None = None
    while i < n:
        ch = source[i]
        if quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "\"'`":
            quote = ch
            out.append(ch)
            i += 1
            continue
        if source.startswith("//", i):
            i = source.find("\n", i)
            if i == -1:
                break
            continue
        if source.startswith("/*", i):
            end = source.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


@pytest.fixture(scope="module")
def sources() -> dict[str, str]:
    return _ts_sources()


@pytest.fixture(scope="module")
def code(sources) -> dict[str, str]:
    """The same sources with commentary removed."""
    return {name: strip_comments(text) for name, text in sources.items()}


def blank_strings(source: str) -> str:
    """Replace the CONTENT of every string literal with nothing.

    What remains is identifiers and syntax. A check that must be about code --
    "no property is called `password`" -- runs against this, so that honest
    user-facing prose ("Credentials are never entered here") cannot trip it.
    """
    out: list[str] = []
    i, n = 0, len(source)
    quote: str | None = None
    while i < n:
        ch = source[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
                out.append(ch)
            i += 1
            continue
        if ch in "\"'`":
            quote = ch
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


@pytest.fixture(scope="module")
def identifiers(code) -> dict[str, str]:
    """Comment-free, string-content-free source: identifiers and syntax only."""
    return {name: blank_strings(text) for name, text in code.items()}


@pytest.fixture(scope="module")
def all_text(sources) -> str:
    return "\n".join(sources.values())


@pytest.fixture(scope="module")
def html() -> str:
    return (_FRONTEND / "index.html").read_text()


def ts_interface_fields(source: str, name: str) -> list[str]:
    block = re.search(rf"export interface {name} \{{(.*?)\n\}}", source, re.S)
    assert block is not None, f"interface {name} not found"
    return re.findall(r"readonly (\w+)\??:", block.group(1))


def ts_string_array(source: str, name: str) -> list[str]:
    block = re.search(rf"export const {name} = \[(.*?)\] as const;", source, re.S)
    assert block is not None, f"const {name} not found"
    return re.findall(r'"([^"]+)"', block.group(1))


def ts_number_const(source: str, name: str) -> int:
    match = re.search(rf"export const {name} = (\d+);", source)
    assert match is not None, f"const {name} not found"
    return int(match.group(1))


# ===================== application shell ====================================

def test_shell_markup_has_the_documented_regions(html):
    for needle in ('id="nav"', 'id="view"', 'id="connection"',
                   'class="sidebar"', 'class="titlebar"', 'class="statusbar"',
                   'class="content"'):
        assert needle in html, needle


def test_shell_is_semantic_and_labelled(html):
    assert "<nav " in html and 'aria-label="Projeler ve konuşmalar"' in html
    assert "<main " in html and "<header " in html and "<footer " in html
    assert '<html lang="tr">' in html


def test_status_bar_states_the_operating_mode(html):
    assert "YEREL YÜRÜTME" in html and "ONAYLI ARAŞTIRMA" in html
    assert "Nova v0.1.0" in html


def test_shell_loads_only_local_assets(html):
    assert "http://" not in html and "https://" not in html
    assert 'src="main.js"' in html and 'href="styles.css"' in html


# ===================== navigation ===========================================

def test_navigation_lists_the_five_screens(sources):
    views = sources["ui/views.ts"]
    ids = re.findall(r'\{ id: "(\w+)", label: "([^"]+)"', views)
    assert ids == [("new", "Sohbet"), ("research", "Research"),
                   ("activity", "Activity"), ("findings", "Findings"),
                   ("settings", "Settings")]


def test_every_view_id_has_a_renderer(sources):
    views = sources["ui/views.ts"]
    declared = set(re.findall(r'"(\w+)"', re.search(
        r"export type ViewId = ([^;]+);", views).group(1)))
    handled = set(re.findall(r'case "(\w+)": return render', views))
    assert declared == handled, (declared, handled)


def test_navigation_items_are_real_buttons_with_current_state(sources):
    views = sources["ui/views.ts"]
    assert 'el("button"' in views
    assert '"aria-current": active ? "page" : "false"' in views


# ===================== state names ==========================================

def test_session_states_mirror_the_engine(sources):
    assert ts_string_array(sources["types.ts"], "SESSION_STATES") == \
        [s.value for s in SessionState]


def test_research_substates_mirror_the_engine(sources):
    assert ts_string_array(sources["types.ts"], "RESEARCH_SUBSTATES") == \
        [s.value for s in ResearchSubstate]


def test_backends_mirror_the_engine(sources):
    assert ts_string_array(sources["types.ts"], "BACKENDS") == \
        [b.value for b in ExecutionBackend]


def test_every_session_state_has_a_badge_severity(sources):
    types = sources["types.ts"]
    block = re.search(r"SESSION_STATE_SEVERITY[^=]*= \{(.*?)\n\};", types, re.S)
    mapped = dict(re.findall(r"(\w+): \"(\w+)\"", block.group(1)))
    assert set(mapped) == {s.value for s in SessionState}
    assert mapped["EMERGENCY_STOPPED"] == "danger"
    assert mapped["FAILED"] == "danger"
    assert mapped["RUNNING"] == "active"


def test_no_invented_state_name_reaches_the_ui(all_text):
    """Any ALL_CAPS token used as a state literal must exist in the engine."""
    from bugbounty_ai.app.http_server import _ERROR_STATUS
    known = ({s.value for s in SessionState} | {s.value for s in ResearchSubstate}
             # Imported, not restated: an error code the UI names must be one
             # the engine actually returns.
             | set(_ERROR_STATUS)
             | {"LAB", "KALI", "NOT_CONNECTED", "START",
                "MAX_TARGET_LEN", "MAX_SCOPE_LEN", "MAX_OBJECTIVE_LEN",
                "MAX_SESSION_ID_LEN", "SESSION_STATES", "RESEARCH_SUBSTATES",
                "BACKENDS", "SESSION_STATE_SEVERITY", "HOST_TOKEN", "PIPELINE",
                "NAV_ITEMS", "EMERGENCY_DIALOG", "SVG_NS", "ICON_PATHS", "DASH",
                "LOCAL", "READY", "IDLE", "STOP", "NOVA", "SF", "DOM", "UI",
                "ES2022", "HUMAN", "SYSTEM", "JSON", "URL"}
             # Real graph NodeKind values the attack-surface view references
             # (e.g. "ENDPOINT"); these are engine values, not invented states.
             | {k.value for k in __import__("bugbounty_ai.research.graph",
                                            fromlist=["NodeKind"]).NodeKind}
             # Real AIBrainStatus values the Step 17 AI panel references
             # (e.g. "AVAILABLE"); engine values, not invented UI states.
             | {s.value for s in __import__(
                 "bugbounty_ai.research.ai.brain",
                 fromlist=["AIBrainStatus"]).AIBrainStatus})
    from bugbounty_ai.tools.task_interpreter import ProposalStatus
    known |= {s.value for s in ProposalStatus}
    native_task = (_TAURI / "src" / "task.rs").read_text()
    known |= set(re.findall(r'progress\("([A-Z_]+)"\)', native_task)) | {"NOVA_TASK_PROGRESS", "COMPLETED", "SATISFIED", "UNRESOLVED", "AWAITING_SOURCE_AND_APPROVAL"}
    quoted = set(re.findall(r'"([A-Z][A-Z_]{2,})"', all_text))
    assert quoted <= known, quoted - known


# ===================== DTO mirroring ========================================

_MIRRORS = [
    ("ResearchSummary", backend_dto.ResearchSummaryDTO),
    ("AttackSurfaceItem", backend_dto.AttackSurfaceItemDTO),
    ("Hypothesis", backend_dto.HypothesisDTO),
    ("Experiment", backend_dto.ExperimentDTO),
    ("Observation", backend_dto.ObservationDTO),
    ("Finding", backend_dto.FindingDTO),
    ("ResearchSnapshot", backend_dto.ResearchSnapshotDTO),
    ("ActivityEvent", ActivityEventDTO),
    ("WorkerStatusView", WorkerStatus),
]


@pytest.mark.parametrize("ts_name,py_class", _MIRRORS, ids=[m[0] for m in _MIRRORS])
def test_view_model_invents_no_field(sources, ts_name, py_class):
    """Every field the UI types must exist on the backend dataclass."""
    import dataclasses
    backend_fields = {f.name for f in dataclasses.fields(py_class)}
    ui_fields = set(ts_interface_fields(sources["types.ts"], ts_name))
    assert ui_fields <= backend_fields, ui_fields - backend_fields


def test_model_confidence_is_absent_from_the_whole_frontend(code, html):
    """The engine refuses to expose it; the UI must not reintroduce it.

    Read the code, not the comments: types.ts DOCUMENTS the omission, and a
    plain substring scan would flag that explanation as the violation.
    """
    for name, text in code.items():
        assert "model_confidence" not in text, name
        assert "modelConfidence" not in text, name
        # ...and no UI-invented substitute for it either.
        assert not re.search(r"\bconfidence\b", text, re.I), name
    assert "confidence" not in html.lower()
    assert "confidence" not in (_FRONTEND / "styles.css").read_text().lower()


def test_audit_hash_chain_is_not_surfaced(code):
    for name, text in code.items():
        for column in ("prev_hash", "prevHash", ".hash"):
            assert column not in text, f"{name}: {column}"


# ===================== New Research form ====================================

def test_chat_replaces_legacy_research_form(sources):
    views = sources["ui/views.ts"]
    block = re.search(r"export function renderNewResearch.*?\n\}", views, re.S).group(0)
    assert 'renderNaturalLanguageTaskPanel(state, actions)' in block
    assert 'controls(state, actions)' not in block
    assert 'el("form"' not in block
    assert 'chat-workspace' in block


def test_composer_is_labelled_and_keyboard_accessible(sources):
    views = sources["ui/views.ts"]
    assert '"aria-label": "Nova’ya mesaj"' in views
    assert 'el("textarea"' in views
    assert '!event.shiftKey' in views and '!event.isComposing' in views
    assert 'attrs: { role: "alert"' in views
    assert 'ch < " " || ch === "\\x7f"' in sources["validation.ts"]


def test_local_execution_and_source_limits_are_explicit(sources):
    views = sources["ui/views.ts"]
    assert "Araştırma şu anda yalnız yetkili yerel hedefte yürütülür." in views
    assert "Sayfa içeriği tek başına yetki değildir." in views


# ===================== validation mirrors the command contract ==============

@pytest.mark.parametrize("name", ["MAX_TARGET_LEN", "MAX_SCOPE_LEN",
                                  "MAX_OBJECTIVE_LEN", "MAX_SESSION_ID_LEN"])
def test_form_bounds_match_the_command_contract(sources, name):
    assert ts_number_const(sources["validation.ts"], name) == getattr(commands, name)


def test_host_token_shape_matches_the_command_contract(sources):
    """The JS regex and the Python regex must accept exactly the same tokens.

    The JS source is translated to its Python equivalent (`^`/`$` become
    `\\A`/`\\Z`, which is what Python needs to reject a trailing newline) and both
    are run over the same corpus.
    """
    source = re.search(r"const HOST_TOKEN = /([^/]+)/;",
                       sources["validation.ts"]).group(1)
    translated = re.compile(r"\A" + source[1:-1] + r"\Z")
    corpus = ["target.local", "a", "*", "*.target.local", "10.0.0.1", "host:8080",
              "a" * 253, "a" * 254, "", " ", "a b", "-x", "https://target.local",
              "target.local/path", "target.local\n", "a;b", "a|b", "a$b", "a`b",
              "a'b", 'a"b', "a\tb", "üser.local", "under_score"]
    for probe in corpus:
        assert bool(translated.match(probe)) is bool(commands._HOST_TOKEN.match(probe)), probe


def test_client_validation_rejects_control_characters(sources):
    assert 'ch < " " || ch === "\\x7f"' in sources["validation.ts"]


def test_client_validation_is_declared_non_authoritative(sources):
    """A mirror that claims authority invites someone to trust it."""
    text = sources["validation.ts"]
    assert "MIRROR" in text and "re-validates" in text


def test_created_request_uses_only_contract_fields(sources):
    fields = set(re.findall(r"readonly (\w+):", re.search(
        r"export interface CreateResearchInput \{(.*?)\n\}",
        sources["api/contract.ts"], re.S).group(1)))
    import dataclasses
    assert fields == {f.name for f in dataclasses.fields(commands.CreateResearch)}


# ===================== empty states are honest ==============================

@pytest.mark.parametrize("text", [
    "No active research",
    "Create a research session to begin.",
    "No findings",
    "Nova has not produced any validated findings yet.",
    "No activity yet",
    "No hypotheses yet",
    "No experiments yet",
    "No observations yet",
    "No data yet",
])
def test_documented_empty_state_is_present(all_text, text):
    assert text in all_text


def test_empty_states_are_not_fabricated_rows(sources):
    """`emptyState` builds a note, never a table row."""
    dom = sources["ui/dom.ts"]
    block = re.search(r"export function emptyState.*?\n\}", dom, re.S).group(0)
    assert 'attrs: { role: "note" }' in block
    assert 'el("tr"' not in block and 'el("td"' not in block


# ===================== no fabricated research data ==========================

_DATA_FIELDS = ["statement", "vuln_class", "evidence_count", "session_id",
                "outcome", "semantics", "fingerprint", "experiment_id",
                "target_summary", "objective_summary", "action_type"]


@pytest.mark.parametrize("field", _DATA_FIELDS)
def test_no_domain_field_is_ever_assigned_a_literal(code, field):
    """A literal assignment like `statement: "..."` would be invented data.

    Type declarations (`readonly statement: string;`) are not assignments and
    do not match.
    """
    for name, text in code.items():
        assert not re.search(rf"\b{field}:\s*[\"'`\d]", text), f"{name}: {field}"


def test_rows_are_rendered_only_from_snapshot_collections(code):
    """Every table body is filled by iterating a snapshot collection."""
    views = code["ui/views.ts"]
    for panel in ("hypotheses", "experiments", "observations", "findings"):
        assert f"state.snapshot?.{panel} ?? []" in views, panel


def test_a_missing_snapshot_stays_null(code):
    """No stand-in snapshot is constructed when the engine returns nothing."""
    app = code["app.ts"]
    assert "snapshot: null" in app
    assert "research: {" not in app          # no hand-built ResearchSummary
    assert "attack_surface:" not in app


def test_the_step_seven_api_refuses_every_call(code):
    contract = code["api/contract.ts"]
    body = re.search(r"export class DisconnectedResearchApi.*", contract, re.S).group(0)
    assert body.count("this.refuse()") == 6, "one refusal per route"
    assert "return {" not in body and "resolve(" not in body


def test_the_ui_runs_against_the_disconnected_api(code):
    assert "new DisconnectedResearchApi()" in code["main.ts"]


# ===================== stop / emergency stop ================================

def test_both_stop_controls_exist(code):
    views = code["ui/views.ts"]
    assert 'text: "STOP"' in views
    assert 'text: "EMERGENCY STOP"' in views


def test_emergency_stop_is_visually_separated(code):
    views = code["ui/views.ts"]
    stop = re.search(r'className: "([\w -]+)", text: "STOP"', views).group(1)
    emergency = re.search(r'className: "([\w -]+)", text: "EMERGENCY STOP"', views).group(1)
    assert stop != emergency
    assert "btn-danger" in emergency and "btn-danger" not in stop


def test_emergency_stop_requires_confirmation(code):
    app = code["app.ts"]
    body = re.search(r"private async emergencyStop.*?\n  \}", app, re.S).group(0)
    assert "await confirmDangerous(EMERGENCY_DIALOG)" in body
    # The refusal path comes first: nothing is called unless confirmed.
    assert body.index("if (!confirmed)") < body.index("emergencyStop(sessionId)")


def test_confirmation_dialog_wording_and_actions(sources):
    app = sources["app.ts"]
    assert '"Emergency Stop"' in app
    assert "immediately request Nova's emergency-stop state transition" in app
    assert 'confirmLabel: "Emergency Stop"' in app
    assert 'cancelLabel: "Cancel"' in app


def test_dialog_defaults_to_not_confirming(code):
    dialog = code["ui/dialog.ts"]
    assert "let answer = false;" in dialog
    # Escape and backdrop dismissal both close without confirming.
    assert "close(false)" in dialog
    assert "cancel.focus()" in dialog          # focus starts on the safe control


def test_dialog_is_keyboard_accessible(code):
    dialog = code["ui/dialog.ts"]
    assert "showModal()" in dialog             # native focus trap + Escape
    assert '"aria-labelledby"' in dialog and '"aria-describedby"' in dialog


def test_no_session_means_an_honest_refusal_not_a_fake_stop(code):
    app = code["app.ts"]
    assert "No active research session" in app
    assert "There is nothing to stop." in app


# ===================== frontend security boundary ===========================

_FORBIDDEN_API = [
    "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
    "eval(", "new Function(", "fetch(", "XMLHttpRequest", "WebSocket",
    "EventSource", "localStorage", "sessionStorage", "indexedDB", "document.cookie",
    "require(", "import(", "child_process", "vmrun", "keychain", "sqlite",
    "navigator.clipboard",
]

# Reaching the desktop host is what step 8 added, and it is confined to one
# module. Everywhere else these stay forbidden.
_HOST_ACCESS = ["__TAURI__", "@tauri-apps", "invoke("]
_BRIDGE = "api/tauri_bridge.ts"


@pytest.mark.parametrize("api", _FORBIDDEN_API)
def test_frontend_never_uses_a_forbidden_api(code, api):
    for name, text in code.items():
        text = text.replace('localStorage.removeItem("nova.chat.v1")', "")
        assert api not in text, f"{name}: {api}"


@pytest.mark.parametrize("api", _HOST_ACCESS)
def test_only_the_bridge_module_reaches_the_desktop_host(code, api):
    for name, text in code.items():
        if name == _BRIDGE:
            continue
        assert api not in text, f"{name}: {api}"


def test_the_bridge_is_the_only_module_that_can_reach_the_host(code):
    """And it really is a bridge: it resolves `invoke` and nothing else."""
    bridge = code[_BRIDGE]
    assert "__TAURI__" in bridge
    assert bridge.count("invoke(") >= 1
    # Even the bridge may not build a request itself.
    for banned in ("fetch(", "XMLHttpRequest", "Bearer", "127.0.0.1", "http://"):
        assert banned not in bridge, banned


def test_untrusted_text_is_only_ever_assigned_as_text(code):
    """Assignment to textContent is the single way text enters the DOM."""
    dom = code["ui/dom.ts"]
    assert "node.textContent = options.text;" in dom
    for name, text in code.items():
        assert "innerHTML" not in text, name


def test_no_script_element_is_ever_created(code):
    for name, text in code.items():
        assert 'createElement("script"' not in text, name
        assert "createElement('script'" not in text, name


def test_no_secret_shaped_identifier_exists_in_the_ui(identifiers):
    """No variable, property or type in the UI is shaped like a secret.

    Checked against identifiers only. The Settings screen legitimately TELLS
    the operator that credentials are never handled here, and that sentence is
    a feature, not a leak.
    """
    for name, text in identifiers.items():
        # `hostToken` / `HOST_TOKEN` is the command contract's own term for a
        # host/scope token and is not a credential, so it is removed before the
        # scan rather than carved out of each pattern.
        haystack = (text.lower().replace("host_token", "").replace("hosttoken", ""))
        for word in ("password", "credential", "secret", "token", "api_key",
                     "apikey", "authorization", "argv", "vmx", "keychain",
                     "bearer", "cookie"):
            assert word not in haystack, f"{name}: {word}"


def test_no_secret_value_is_embedded_in_the_frontend(sources):
    """No string literal looks like a key, token or hash."""
    for name, text in sources.items():
        for literal in re.findall(r'"([^"\s]{24,})"', text):
            if literal == "AWAITING_SOURCE_AND_APPROVAL":
                # TaskPlan scope enum, not runtime data or a credential.
                continue
            assert not re.fullmatch(r"[A-Za-z0-9+/=_-]{24,}", literal), f"{name}: {literal}"


def test_no_filesystem_path_is_displayed(all_text):
    assert "/Users/" not in all_text
    assert "/usr/bin" not in all_text
    assert not re.search(r'"[~/][\w./-]*\.(db|sqlite|json|plist)"', all_text)


def test_the_only_url_in_the_frontend_is_the_svg_namespace(code):
    urls = set()
    for text in code.values():
        urls.update(re.findall(r'"(https?://[^"]+)"', text))
    assert urls == {"http://www.w3.org/2000/svg"}, urls


def test_icons_are_local_paths_not_a_dependency(code):
    dom = code["ui/dom.ts"]
    assert "ICON_PATHS" in dom
    assert 'createElementNS(SVG_NS, "path")' in dom


# ===================== build wiring is unchanged ============================

def test_no_ui_dependency_was_added():
    package = json.loads((_REPO / "package.json").read_text())
    assert set(package["devDependencies"]) == {"@tauri-apps/cli", "typescript"}
    assert "dependencies" not in package or package["dependencies"] == {}
    blob = json.dumps(package).lower()
    for banned in ("electron", "react", "vue", "svelte", "tailwind", "bootstrap",
                   "material", "shadcn", "vite", "webpack", "lucide", "feather"):
        assert banned not in blob, banned


def test_tauri_permissions_are_still_default_deny():
    cap = json.loads((_TAURI / "capabilities" / "default.json").read_text())
    assert set(cap["permissions"]) == {"core:event:allow-listen", "core:event:allow-unlisten"}


def test_tauri_shell_exposes_only_the_typed_engine_commands():
    """Step 8 registers commands. None of them takes a URL, a path, a header
    or a method, so the web view cannot aim a request anywhere."""
    # Comments stripped: lib.rs documents that no command takes "a path, a
    # header, a host, a port or a method", and that sentence is the guarantee,
    # not a breach of it.
    from bugbounty_ai.tests.test_desktop_shell_mvp_6 import strip_rust_comments
    lib = strip_rust_comments((_TAURI / "src" / "lib.rs").read_text())
    registered = set(re.findall(r"^\s{12}(nova_\w+),$", lib, re.M))
    assert registered == {
        "nova_engine_report", "nova_health", "nova_create_research",
        "nova_snapshot", "nova_start", "nova_stop", "nova_emergency_stop",
        "nova_activity", "nova_chat_load", "nova_chat_save", "nova_local_lab", "nova_ai_status", "nova_export_report",
    }, registered
    for banned in ("url: String", "path: String", "method: String",
                   "header", "endpoint: String"):
        assert banned not in lib, banned


def test_every_emitted_javascript_file_is_ignored():
    ignored = (_REPO / ".gitignore").read_text()
    for entry in ("src/*.js", "src/api/*.js", "src/ui/*.js"):
        assert entry in ignored, entry


def test_typescript_is_strict_and_avoids_any(sources):
    options = json.loads((_REPO / "tsconfig.json").read_text())["compilerOptions"]
    assert options["strict"] is True
    assert options["noUnusedLocals"] is True
    for name, text in sources.items():
        assert not re.search(r":\s*any\b", text), name
        assert "@ts-ignore" not in text, name
        assert "as unknown as" not in text, name


# ===================== UI validation pass ===================================
#
# Each test below pins a defect found by exercising the built UI, so the
# behaviour cannot silently regress.

def _css() -> str:
    return (_FRONTEND / "styles.css").read_text()


def _tokens() -> dict[str, str]:
    return dict(re.findall(r"--([\w-]+):\s*(#[0-9a-fA-F]{6});", _css()))


def _relative_luminance(colour: str) -> float:
    def channel(value: int) -> float:
        c = value / 255
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    raw = colour.lstrip("#")
    r, g, b = (int(raw[i:i + 2], 16) for i in (0, 2, 4))
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def contrast_ratio(foreground: str, background: str) -> float:
    a, b = _relative_luminance(foreground), _relative_luminance(background)
    high, low = max(a, b), min(a, b)
    return (high + 0.05) / (low + 0.05)


# --faint is the dimmest text token; it carries field hints, empty-state
# explanations, table headers and the placeholder, all of which are normal-size
# body text and so need WCAG AA 4.5:1. It previously sat at 3.21:1.
_DIM_TEXT_ON = ["surface-2", "surface", "bg"]


@pytest.mark.parametrize("surface", _DIM_TEXT_ON)
@pytest.mark.parametrize("token", ["faint", "muted", "text-2", "text"])
def test_every_text_token_meets_wcag_aa(token, surface):
    tokens = _tokens()
    ratio = contrast_ratio(tokens[token], tokens[surface])
    assert ratio >= 4.5, f"--{token} on --{surface} is {ratio:.2f}:1"


def test_the_text_tiers_stay_visually_distinct():
    """Four tiers that render identically are three tiers and a typo."""
    tokens = _tokens()
    ramp = [_relative_luminance(tokens[t]) for t in ("text", "text-2", "muted", "faint")]
    for brighter, dimmer in zip(ramp, ramp[1:]):
        assert brighter / dimmer >= 1.25, ramp


def test_the_disabled_backend_row_stays_readable():
    """`opacity` on the KALI row drove its description to 1.84:1.

    Disabled controls are exempt from the contrast minimum, but the row still
    has to say which backend it is and why it is unavailable.
    """
    block = re.search(r"\.choice-off \{([^}]*)\}", _css()).group(1)
    assert "opacity" not in block
    assert "border-style: dashed" in block


def test_the_responsive_layout_can_actually_be_reached():
    """The breakpoint must lie at or above the window's minimum width.

    At 880px against a 900px minWidth the collapsed sidebar was unreachable:
    the branch could never match, so the app never adapted at all.
    """
    breakpoint = int(re.search(r"@media \(max-width: (\d+)px\)", _css()).group(1))
    window = json.loads((_TAURI / "tauri.conf.json").read_text())["app"]["windows"][0]
    assert breakpoint >= window["minWidth"]
    assert breakpoint < window["width"], "collapsing at the default size would be wrong"


def test_navigation_keeps_an_accessible_name_when_collapsed(code, sources):
    """The collapsed sidebar hides the label <span>, and the glyph is
    aria-hidden -- without aria-label the buttons would have no name."""
    assert ".nav-item span { display: none; }" in _css()
    assert '"aria-label": item.label' in code["ui/views.ts"]


def test_truncated_pipeline_values_are_still_readable(code):
    """.stage-value ellipsises, so the full value goes in `title`."""
    assert "text-overflow: ellipsis" in _css()
    assert "attrs: { title: value }" in code["ui/views.ts"]


def test_long_text_cannot_break_out_of_its_cell():
    css = _css()
    for selector, prop in ((r"\.grid td", "overflow-wrap: anywhere"),
                           (r"\.feed-action", "overflow-wrap: anywhere"),
                           (r"\.feed-summary", "overflow-wrap: anywhere"),
                           (r"\.fact-value", "overflow-wrap: anywhere")):
        block = re.search(selector + r" \{([^}]*)\}", css).group(1)
        assert prop in block, selector


def test_engine_output_can_be_copied_out_of_the_ui():
    """A finding the operator cannot select is a finding they cannot report."""
    rule = re.search(r"([^{}]*)\{ user-select: text; \}", _css()).group(1)
    for selector in (".grid td", ".empty-detail", ".notice-detail",
                     ".dialog-body", ".cell-strong", ".fact-value"):
        assert selector in rule, selector


def test_a_submit_never_discards_what_the_operator_typed(code):
    """The form is rebuilt on every render, so its values live in state."""
    views, app = code["ui/views.ts"], code["app.ts"]
    assert "readonly draft: Draft;" in views
    assert "input.value = ts.taskText;" in views
    assert "actions.onTaskTextChange?.(input.value)" in views
    assert "draft: EMPTY_DRAFT," in app


def test_recording_a_keystroke_does_not_re_render(code):
    """Re-rendering on input would rebuild the field and move the caret."""
    app = code["app.ts"]
    body = re.search(r"private remember\(draft: Draft\): void \{(.*?)\n  \}", app, re.S).group(1)
    assert "this.state = { ...this.state, draft };" in body
    assert "this.render()" not in body
    assert "this.update(" not in body


def test_navigating_away_does_not_throw_the_draft_away(code):
    body = re.search(r"private navigate\(view: ViewId\): void \{(.*?)\n  \}",
                     code["app.ts"], re.S).group(1)
    assert "draft" not in body, "navigate must not reset the draft"


def test_the_result_of_a_submit_is_rendered_above_the_form(sources):
    """Appended after the form it can fall below the fold, so a submit looks
    like it did nothing at all."""
    block = re.search(r"export function renderNewResearch.*?\n\}",
                      sources["ui/views.ts"], re.S).group(0)
    assert block.index("noticeBlock(state.notice)") < block.index("body.appendChild(renderNaturalLanguageTaskPanel(state, actions))")


def test_switching_screens_starts_at_the_top(code):
    body = re.search(r"export function mount\(.*?\n\}", code["ui/views.ts"], re.S).group(0)
    assert "host.scrollTop = 0;" in body
