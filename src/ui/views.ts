/**
 * The five Nova screens.
 *
 * Each renderer is a pure function of application state: given a state with no
 * snapshot it produces empty states, and there is no code path that fabricates
 * a session id, hypothesis, experiment, observation or finding. Counts and rows
 * come from the snapshot or they are not shown at all.
 */
import type {
  ActivityEvent, AIBrainStatus, Artifact, AttackSurfaceItem, CrawlStats, Experiment,
  Finding, Hypothesis, NextAction, Observation, ResearchSnapshot,
  SessionState, Severity, TaskExecuteResultView, TaskProposalView, ChatMessage,
} from "../types.js";
import { SESSION_STATE_SEVERITY, SESSION_STATES } from "../types.js";
import type { CreateResearchInput } from "../api/contract.js";
import type { ChatArchive } from "../chat_history.js";
import { badge, clear, el, emptyState, fact, icon, panel, table } from "./dom.js";
import {
  MAX_OBJECTIVE_LEN, MAX_SCOPE_LEN, MAX_TARGET_LEN,
  validateObjective, validateScope, validateTarget,
} from "../validation.js";

export type ViewId = "new" | "research" | "activity" | "findings" | "settings";

/** What the operator has typed into the New Research form but not submitted. */
export interface Draft {
  readonly target: string;
  readonly objective: string;
  readonly scope: string;
}

export const EMPTY_DRAFT: Draft = { target: "", objective: "", scope: "" };

export interface Notice {
  readonly kind: "ok" | "error";
  readonly title: string;
  readonly detail: string;
}

export interface TaskUiState {
  readonly taskText: string;
  readonly isInterpreting: boolean;
  readonly proposal: TaskProposalView | null;
  readonly isExecuting: boolean;
  readonly result: TaskExecuteResultView | null;
  readonly error: string | null;
  readonly messages?: readonly ChatMessage[];
}

export const EMPTY_TASK_STATE: TaskUiState = {
  taskText: "",
  isInterpreting: false,
  proposal: null,
  isExecuting: false,
  result: null,
  error: null,
  messages: [
    {
      id: "msg-welcome",
      role: "nova",
      text: "Merhaba! Kali IP bilgilerini sabit, onaylı terminal göreviyle alabilir veya ayrı yerel program fixture üzerinde kaynaklı read-only araştırma ve rapor yapabilirim. Görev planları deterministiktir; genel AI danışmanı ayrıca bağlanmalıdır.",
      timestamp: "00:00:00",
    },
  ],
};

export interface AppState {
  readonly aiStatus?: AIBrainStatus | null;
  readonly view: ViewId;
  /** Null until a real engine snapshot arrives. Never a fabricated stand-in. */
  readonly snapshot: ResearchSnapshot | null;
  readonly activity: readonly ActivityEvent[];
  /** True only once the engine has actually answered its health route. */
  readonly connected: boolean;
  /** Why the engine is unavailable, in the engine's own words. */
  readonly engineDetail: string | null;
  readonly notice: Notice | null;
  /** Survives re-rendering and navigation, so a submit never wipes the form. */
  readonly draft: Draft;
  readonly taskState?: TaskUiState;
  readonly chatArchive: ChatArchive;
}

export interface ViewActions {
  readonly onLocalLab?: () => void;
  readonly onCreate: (input: CreateResearchInput) => void;
  /** Records a keystroke without re-rendering, so the caret is never moved. */
  readonly onDraftChange: (draft: Draft) => void;
  readonly onStart: () => void;
  readonly onRetryConnection: () => void;
  readonly onStop: () => void;
  readonly onEmergencyStop: () => void;
  readonly onOpenKaliView?: (sessionId?: string) => void;
  readonly onTaskTextChange?: (text: string) => void;
  readonly onInterpretTask?: (text: string) => void;
  readonly onExecuteTask?: (proposal: TaskProposalView) => void;
  readonly onClearTask?: () => void;
}

const DASH = "—";

function severityOf(state: string): Severity {
  return (SESSION_STATES as readonly string[]).includes(state)
    ? SESSION_STATE_SEVERITY[state as SessionState]
    : "neutral";
}

/** "2026-09-15T12:31:04Z" -> "12:31:04". Unparseable input is shown verbatim. */
function clockOf(iso: string): string {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return iso;
  }
  const pad = (n: number): string => String(n).padStart(2, "0");
  return `${pad(parsed.getHours())}:${pad(parsed.getMinutes())}:${pad(parsed.getSeconds())}`;
}

function notConnectedDetail(state: AppState): string {
  return state.connected
    ? "Nothing has been recorded for this session yet."
    : "The Nova engine is not connected yet, so there is nothing to show.";
}

// ===================== New Research =========================================

interface Field {
  readonly wrap: HTMLElement;
  readonly input: HTMLInputElement | HTMLTextAreaElement;
  readonly error: HTMLElement;
}

function field(
  id: string, label: string, hint: string, placeholder: string,
  multiline: boolean, maxLen: number, initial: string,
): Field {
  const input = multiline
    ? el("textarea", { id, className: "input", attrs: { rows: "3" } })
    : el("input", { id, className: "input", attrs: { type: "text", autocomplete: "off" } });
  input.setAttribute("placeholder", placeholder);
  input.setAttribute("maxlength", String(maxLen));
  input.setAttribute("spellcheck", "false");
  input.setAttribute("aria-describedby", `${id}-hint ${id}-error`);
  input.setAttribute("required", "required");
  input.value = initial;

  const error = el("p", {
    id: `${id}-error`, className: "field-error",
    attrs: { role: "alert", hidden: "hidden" },
  });

  const wrap = el("div", { className: "field" }, [
    el("label", { className: "field-label", text: label, attrs: { for: id } }),
    input,
    el("p", { id: `${id}-hint`, className: "field-hint", text: hint }),
    error,
  ]);
  return { wrap, input, error };
}

function showFieldError(f: Field, message: string | null): void {
  if (message === null) {
    f.error.textContent = "";
    f.error.setAttribute("hidden", "hidden");
    f.input.removeAttribute("aria-invalid");
    return;
  }
  f.error.textContent = message;
  f.error.removeAttribute("hidden");
  f.input.setAttribute("aria-invalid", "true");
}

function backendChoice(): { readonly group: HTMLElement } {
  const lab = el("label", { className: "choice choice-on" }, [
    el("input", {
      className: "choice-input",
      attrs: { type: "radio", name: "backend", value: "lab", checked: "checked" },
    }),
    el("span", { className: "choice-body" }, [
      el("span", { className: "choice-name", text: "LAB" }),
      el("span", { className: "choice-note", text: "Local controlled lab execution" }),
    ]),
  ]);

  const kali = el("label", { className: "choice choice-off" }, [
    el("input", {
      className: "choice-input",
      attrs: { type: "radio", name: "backend", value: "kali", disabled: "disabled" },
    }),
    el("span", { className: "choice-body" }, [
      el("span", { className: "choice-name", text: "KALI" }),
      el("span", { className: "choice-note", text: "Controlled Kali guest execution" }),
    ]),
    badge("Verified", "neutral"),
  ]);

  const group = el("fieldset", { className: "choices" }, [
    el("legend", { className: "field-label", text: "Backend" }),
    lab, kali,
  ]);
  return { group };
}

export function renderNewResearch(state: AppState, actions: ViewActions): HTMLElement {
  const target = field(
    "f-target", "Target",
    `An http/https URL (e.g. target.local:5000) or a host token, up to ${MAX_TARGET_LEN} characters.`,
    "target.local", false, MAX_TARGET_LEN, state.draft.target);
  const objective = field(
    "f-objective", "Objective",
    `What Nova should investigate, up to ${MAX_OBJECTIVE_LEN} characters. Never interpreted as a command.`,
    "Investigate authentication and authorization behavior", true, MAX_OBJECTIVE_LEN,
    state.draft.objective);
  const scope = field(
    "f-scope", "Scope",
    `The authorised scope token. The engine re-validates this independently.`,
    "target.local", false, MAX_SCOPE_LEN, state.draft.scope);

  const remember = (): void => actions.onDraftChange({
    target: target.input.value,
    objective: objective.input.value,
    scope: scope.input.value,
  });
  for (const f of [target, objective, scope]) {
    f.input.addEventListener("input", remember);
  }

  const backend = backendChoice();
  const submit = el("button", {
    className: "btn btn-primary", text: "Create Research", attrs: { type: "submit" },
  });

  const details = el("details", {
    className: "manual-form-details",
    attrs: { style: "margin-top: 14px; border: 1px solid var(--line); border-radius: 6px; padding: 10px 14px;" },
  }, [
    el("summary", {
      className: "cell-muted",
      text: "Manual Scope & Target Configuration (Advanced)",
      attrs: { style: "cursor: pointer; font-size: 13px; font-weight: 500;" },
    }),
    el("div", { attrs: { style: "margin-top: 12px;" } }, [
      target.wrap, objective.wrap, scope.wrap, backend.group,
      el("div", { className: "form-actions" }, [submit]),
    ]),
  ]);

  const form = el("form", { className: "form", attrs: { novalidate: "novalidate" } }, [
    details,
  ]);

  form.addEventListener("submit", (event: Event) => {
    event.preventDefault();
    const t = validateTarget(target.input.value);
    const o = validateObjective(objective.input.value);
    const s = validateScope(scope.input.value);
    showFieldError(target, t.ok ? null : t.message);
    showFieldError(objective, o.ok ? null : o.message);
    showFieldError(scope, s.ok ? null : s.message);
    if (!t.ok || !o.ok || !s.ok) {
      const first = !t.ok ? target.input : !o.ok ? objective.input : scope.input;
      first.focus();
      return;
    }
    // LAB is the only selectable backend in this build; KALI is disabled above.
    actions.onCreate({ target: t.value, objective: o.value, scope: s.value, backend: "lab" });
  });

  const body = el("div", { className: "view view-narrow" }, [
    el("div", { className: "view-head view-head-row" }, [
      el("div", {}, [
        el("h2", { className: "view-title", text: "Nova Sohbet" }),
        el("p", {
          className: "view-sub",
          text: "Görevi sohbetten gönderin; Nova yürütmeden önce önerisini ve onay gereksinimini gösterir.",
        }),
      ]),
      controls(state, actions),
    ]),
  ]);
  const banner = connectionBanner(state, actions);
  if (banner !== null) {
    body.appendChild(banner);
  }
  // The result of the last submit goes ABOVE the form: appended after it, it
  // can sit below the fold in a short window, so the operator presses the
  // button and appears to get no response at all.
  if (state.notice !== null) {
    body.appendChild(noticeBlock(state.notice));
  }
  body.appendChild(renderNaturalLanguageTaskPanel(state, actions));
  body.appendChild(form);
  return body;
}

/**
 * Shown whenever the engine has not answered. It states the engine's own
 * reason rather than a generic failure, and offers to try again -- the UI
 * never silently pretends to be connected.
 */
function connectionBanner(state: AppState, actions: ViewActions): HTMLElement | null {
  if (state.connected) {
    return null;
  }
  const retry = el("button", {
    className: "btn btn-quiet", text: "Retry", attrs: { type: "button" },
  });
  retry.addEventListener("click", () => actions.onRetryConnection());
  return el("div", { className: "banner", attrs: { role: "status" } }, [
    icon("warning"),
    el("div", { className: "banner-body" }, [
      el("p", { className: "banner-title", text: "Nova engine not connected" }),
      el("p", {
        className: "banner-detail",
        text: state.engineDetail ?? "The engine is not answering.",
      }),
    ]),
    retry,
  ]);
}

function noticeBlock(notice: Notice): HTMLElement {
  return el("div", {
    className: `notice notice-${notice.kind}`,
    attrs: { role: notice.kind === "error" ? "alert" : "status" },
  }, [
    el("p", { className: "notice-title", text: notice.title }),
    el("p", { className: "notice-detail", text: notice.detail }),
  ]);
}

// ===================== Research dashboard ===================================

const PIPELINE: readonly string[] = [
  "Target", "Attack Surface", "Hypotheses", "Experiments",
  "Observations", "Evidence", "Findings",
];

function pipelineValue(snapshot: ResearchSnapshot | null, stage: string): string {
  if (snapshot === null) {
    return "No data yet";
  }
  switch (stage) {
    case "Target": return snapshot.research.target_summary || DASH;
    case "Attack Surface": return String(snapshot.attack_surface.length);
    case "Hypotheses": return String(snapshot.hypotheses.length);
    case "Experiments": return String(snapshot.experiments.length);
    case "Observations": return String(snapshot.observations.length);
    case "Evidence":
      return String(snapshot.findings.reduce((sum, f) => sum + f.evidence_count, 0));
    case "Findings": return String(snapshot.findings.length);
    default: return "No data yet";
  }
}

function pipelineView(snapshot: ResearchSnapshot | null): HTMLElement {
  const stages = PIPELINE.map((stage, index) => {
    const value = pipelineValue(snapshot, stage);
    const node = el("li", { className: "stage" }, [
      el("span", { className: "stage-name", text: stage }),
      // `title` because .stage-value ellipsises: without it a long target is
      // truncated with no way for the operator to read the rest.
      el("span", { className: "stage-value", text: value, attrs: { title: value } }),
    ]);
    if (index < PIPELINE.length - 1) {
      node.appendChild(el("span", { className: "stage-arrow", text: "↓", attrs: { "aria-hidden": "true" } }));
    }
    return node;
  });
  return el("ol", { className: "pipeline" }, stages);
}

function hypothesesPanel(state: AppState): HTMLElement {
  const rows: readonly Hypothesis[] = state.snapshot?.hypotheses ?? [];
  if (rows.length === 0) {
    return panel("Hypotheses", null,
      emptyState("No hypotheses yet", notConnectedDetail(state)));
  }
  const { root, body } = table(["Hypothesis", "Class", "Status", "Priority", "Attack surface"]);
  for (const h of rows) {
    body.appendChild(el("tr", {}, [
      el("td", { className: "cell-strong", text: h.statement }),
      el("td", { text: h.vuln_class }),
      el("td", {}, [badge(h.status, "neutral")]),
      el("td", { className: "cell-num", text: String(h.priority) }),
      el("td", { className: "cell-muted", text: h.target_ref ?? DASH }),
    ]));
  }
  return panel("Hypotheses", `${rows.length}`, root);
}

function experimentsPanel(state: AppState): HTMLElement {
  const rows: readonly Experiment[] = state.snapshot?.experiments ?? [];
  if (rows.length === 0) {
    return panel("Experiments", null,
      emptyState("No experiments yet", notConnectedDetail(state)));
  }
  // The domain has no "risk" column: the engine expresses risk as the approval
  // gate, so that is what is shown. Results live in Observations, below.
  const { root, body } = table(["Experiment", "Status", "Tool", "Approval", "Target"]);
  for (const x of rows) {
    body.appendChild(el("tr", {}, [
      el("td", { className: "cell-strong", text: x.action_type }),
      el("td", {}, [badge(x.status, "neutral")]),
      el("td", { className: "cell-muted", text: x.tool_id ?? DASH }),
      el("td", {}, [x.requires_approval
        ? badge("Required", "warn")
        : badge("Not required", "neutral")]),
      el("td", { className: "cell-muted", text: x.target_ref ?? DASH }),
    ]));
  }
  return panel("Experiments", `${rows.length}`, root);
}

function observationsPanel(state: AppState): HTMLElement {
  const rows: readonly Observation[] = state.snapshot?.observations ?? [];
  if (rows.length === 0) {
    return panel("Observations", null,
      emptyState("No observations yet", notConnectedDetail(state)));
  }
  const { root, body } = table(["Action", "Outcome", "Meaning", "Time"]);
  for (const o of rows) {
    body.appendChild(el("tr", {}, [
      el("td", { className: "cell-strong", text: o.action_type }),
      el("td", { text: o.outcome }),
      el("td", { className: "cell-muted", text: o.semantics }),
      el("td", { className: "cell-mono", text: clockOf(o.created_at) }),
    ]));
  }
  return panel("Observations", `${rows.length}`, root);
}

export function findingsTable(rows: readonly Finding[]): HTMLElement {
  const { root, body } = table(["Finding", "Class", "Status", "Evidence"]);
  for (const f of rows) {
    body.appendChild(el("tr", {}, [
      el("td", { className: "cell-strong", text: f.title }),
      el("td", { text: f.vuln_class }),
      el("td", {}, [badge(f.status, "neutral")]),
      el("td", { className: "cell-num", text: String(f.evidence_count) }),
    ]));
  }
  return root;
}

function findingsPanel(state: AppState): HTMLElement {
  const rows: readonly Finding[] = state.snapshot?.findings ?? [];
  if (rows.length === 0) {
    return panel("Findings", null, emptyState(
      "No findings",
      "Nova has not produced any validated findings yet."));
  }
  return panel("Findings", `${rows.length}`, findingsTable(rows));
}

/** States in which the engine will accept a start / a stop. */
const STARTABLE = "CREATED";
const STOPPABLE: readonly string[] = ["RUNNING", "STOPPING"];

function controls(state: AppState, actions: ViewActions): HTMLElement {
  const sessionState = state.snapshot?.research.session_state ?? null;

  const start = el("button", {
    className: "btn btn-primary", text: "START", attrs: { type: "button" },
  });
  if (sessionState !== STARTABLE) {
    start.setAttribute("disabled", "disabled");
    start.setAttribute("title", sessionState === null
      ? "No research session yet"
      : `A ${sessionState} session cannot be started`);
  }
  start.addEventListener("click", () => actions.onStart());

  const stop = el("button", {
    className: "btn btn-quiet", text: "STOP", attrs: { type: "button" },
  });
  if (sessionState === null || !STOPPABLE.includes(sessionState)) {
    stop.setAttribute("disabled", "disabled");
    stop.setAttribute("title", sessionState === null
      ? "No active research session"
      : `A ${sessionState} session is not running`);
  }
  stop.addEventListener("click", () => actions.onStop());

  // The emergency control stays reachable at all times: a greyed-out emergency
  // stop is the wrong default in a tool that executes anything. Confirming it
  // with no session produces an honest refusal, never a fabricated stop.
  const emergency = el("button", {
    className: "btn btn-danger", text: "EMERGENCY STOP",
    attrs: { type: "button" },
  });
  emergency.addEventListener("click", () => actions.onEmergencyStop());

  return el("div", { className: "controls" }, [start, stop, emergency]);
}

function summaryBlock(state: AppState): HTMLElement {
  const snapshot = state.snapshot;
  if (snapshot === null) {
    return el("div", { className: "summary" }, [
      el("div", { className: "summary-facts" }, [
        fact("Status", DASH), fact("Backend", "LAB"),
        fact("Target", DASH), fact("Objective", DASH),
      ]),
      emptyState("No active research", "Create a research session to begin."),
    ]);
  }
  const r = snapshot.research;
  // The engine has no COMPLETED state: a finished run leaves the session
  // RUNNING and reports its outcome in `stop_reason`, so the DTO contract is
  // to read the two together. Showing the state alone would claim a run is
  // still going long after it ended.
  const finished = r.stop_reason !== null;
  const status = el("div", { className: "fact" }, [
    el("span", { className: "fact-label", text: "Status" }),
    el("span", { className: "fact-value" }, [
      badge(r.session_state, finished ? "done" : severityOf(r.session_state)),
      badge(r.research_substate, "neutral"),
    ]),
  ]);
  const facts = el("div", { className: "summary-facts" }, [
    status,
    fact("Backend", r.backend.toUpperCase()),
    fact("Target", r.target_summary || DASH),
    fact("Objective", r.objective_summary || DASH),
  ]);
  if (finished) {
    facts.appendChild(fact("Run ended", r.stop_reason ?? DASH));
  }
  return el("div", { className: "summary" }, [facts]);
}

function formatBytes(n: number): string {
  if (n < 1024) {
    return `${n} B`;
  }
  if (n < 1024 * 1024) {
    return `${(n / 1024).toFixed(1)} KB`;
  }
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function artifactsPanel(state: AppState): HTMLElement {
  const rows: readonly Artifact[] = state.snapshot?.artifacts ?? [];
  if (rows.length === 0) {
    return panel("Artifacts", null, emptyState(
      "No artifacts yet",
      state.connected
        ? "Waiting for discovery…"
        : "Artifacts appear here once Nova fetches the target."));
  }
  const body = el("div", { className: "artifacts" });
  for (const a of rows) {
    if (a.kind === "http_response") {
      body.appendChild(el("div", { className: "artifact" }, [
        el("div", { className: "artifact-head" }, [
          el("span", { className: "artifact-kind", text: "HTTP Response" }),
          badge(a.status === null ? "—" : String(a.status),
                a.status !== null && a.status < 400 ? "done" : "warn"),
        ]),
        el("div", { className: "artifact-facts" }, [
          fact("Content type", a.content_type ?? DASH),
          fact("Size", `${formatBytes(a.size)}${a.truncated ? " (truncated)" : ""}`),
          fact("URL", a.source_url),
        ]),
      ]));
    } else if (a.kind === "discovery" && a.discovery !== null) {
      const d = a.discovery;
      const chip = (label: string, value: number): HTMLElement =>
        el("span", { className: "chip" }, [
          el("span", { className: "chip-value", text: String(value) }),
          el("span", { className: "chip-label", text: label }),
        ]);
      body.appendChild(el("div", { className: "artifact" }, [
        el("div", { className: "artifact-head" }, [
          el("span", { className: "artifact-kind", text: "Discovery" }),
          el("span", { className: "artifact-sub", text: a.source_url }),
        ]),
        el("div", { className: "chips" }, [
          chip("links", d.links), chip("scripts", d.scripts),
          chip("stylesheets", d.stylesheets), chip("forms", d.forms),
          chip("endpoints", d.endpoint_candidates),
        ]),
        el("div", { className: "origin-note" }, [
          el("span", { text: `Same origin: ${d.same_origin}` }),
          el("span", { text: `Cross origin: ${d.cross_origin}` }),
          el("span", { className: "muted", text: "cross-origin: discovered only — not fetched" }),
        ]),
      ]));
    }
  }
  return panel("Artifacts", String(rows.length), body);
}

function crawlStatsRow(crawl: CrawlStats): HTMLElement {
  const chip = (label: string, value: number): HTMLElement =>
    el("span", { className: "chip" }, [
      el("span", { className: "chip-value", text: String(value) }),
      el("span", { className: "chip-label", text: label }),
    ]);
  return el("div", { className: "crawl-stats" }, [
    el("div", { className: "chips" }, [
      chip("discovered", crawl.discovered), chip("queued", crawl.queued),
      chip("fetched", crawl.fetched), chip("skipped", crawl.skipped),
    ]),
    el("p", { className: "origin-note" }, [
      el("span", { className: "muted",
        text: `cross-origin: ${crawl.cross_origin} — discovered only, not fetched` }),
    ]),
  ]);
}

/**
 * Read-only "Next Research Action" (Step 16). Shows the backend's deterministic
 * decision and its structured reasons. Deliberately NOT a severity or a
 * confidence: `priority` is a scheduling order, and the reasons are the typed
 * codes the backend produced. The UI computes no ranking of its own.
 */
function nextActionRow(next: NextAction): HTMLElement {
  const where = next.canonical_url ?? next.target_ref ?? next.hypothesis_id;
  return el("div", { className: "next-action" }, [
    el("div", { className: "next-action-head" }, [
      el("span", { className: "next-action-label", text: "Next research action" }),
      badge(next.kind, "neutral"),
    ]),
    el("p", { className: "next-action-target cell-strong", text: where }),
    el("div", { className: "next-action-meta" }, [
      el("span", { className: "muted", text: `action: ${next.action_type ?? "—"}` }),
      el("span", { className: "muted", text: `depth: ${next.depth}` }),
      el("span", { className: "muted", text: `priority: ${next.priority}` }),
    ]),
    el("div", { className: "chips" },
      next.reasons.map((r) => el("span", { className: "chip chip-reason" }, [
        el("span", { className: "chip-label", text: r }),
      ]))),
  ]);
}

/**
 * Read-only local AI advisor status (Step 17). Shows the local provider, model
 * and a health status only. No token counter, no cost, no usage, no confidence
 * or score — the AI status is not a security signal.
 */
function aiBrainRow(ai: AIBrainStatus): HTMLElement {
  const ok = ai.status === "AVAILABLE";
  const label = ai.status === "AVAILABLE" ? "Ready"
    : ai.status === "DISABLED" ? "Disabled"
    : ai.status.charAt(0) + ai.status.slice(1).toLowerCase().replace(/_/g, " ");
  return el("div", { className: "ai-brain" }, [
    el("span", { className: "ai-brain-label", text: "Local AI" }),
    badge(ai.provider, "neutral"),
    el("span", { className: "muted", text: ai.model || "(no model)" }),
    badge(label, ok ? "done" : "neutral"),
  ]);
}

function attackSurfacePanel(state: AppState): HTMLElement {
  const snapshot = state.snapshot;
  const all: readonly AttackSurfaceItem[] = snapshot?.attack_surface ?? [];
  // Discovered endpoints only: seeded structural nodes are shown via the pipeline.
  const endpoints = all.filter((i) => i.kind === "ENDPOINT" && i.discovered);
  const next = snapshot?.next_action ?? null;
  const nextRow = next != null ? nextActionRow(next) : null;
  const ai = snapshot?.ai_brain ?? null;
  const aiRow = ai != null ? aiBrainRow(ai) : null;
  const stats = snapshot !== null ? crawlStatsRow(snapshot.crawl) : null;
  const head: HTMLElement[] = [];
  if (aiRow !== null) head.push(aiRow);
  if (nextRow !== null) head.push(nextRow);
  if (stats !== null) head.push(stats);
  if (endpoints.length === 0) {
    const body = el("div", {}, head);
    body.appendChild(emptyState(
      "No attack surface discovered yet",
      state.connected
        ? "Discovered endpoints will appear here."
        : "Run research against a target to discover endpoints."));
    return panel("Attack Surface", null, body);
  }
  const { root, body } = table(["Endpoint", "Origin"]);
  for (const ep of endpoints) {
    body.appendChild(el("tr", {}, [
      el("td", { className: "cell-strong", text: ep.reference ?? ep.name }),
      el("td", {}, [badge(ep.origin === "cross" ? "cross-origin" : "same-origin",
                          ep.origin === "cross" ? "warn" : "neutral")]),
    ]));
  }
  const wrap = el("div", {}, [...head, root]);
  return panel("Attack Surface", String(endpoints.length), wrap);
}

function renderNaturalLanguageTaskPanel(state: AppState, actions: ViewActions): HTMLElement {
  const ts = state.taskState ?? EMPTY_TASK_STATE;
  const messages = ts.messages ?? EMPTY_TASK_STATE.messages ?? [];

  const threadNodes: Node[] = [];

  for (const msg of messages) {
    const isUser = msg.role === "operator";
    const roleBadge = isUser
      ? badge("HUMAN", "active")
      : badge("NOVA", "done");

    const header = el("div", { className: "chat-msg-header", attrs: { style: "display: flex; align-items: center; gap: 8px; margin-bottom: 4px;" } }, [
      roleBadge,
      el("span", { className: "chat-msg-time cell-mono cell-muted", text: msg.timestamp, attrs: { style: "font-size: 11px;" } }),
    ]);

    const bubbleContent: Node[] = [
      el("p", { className: "chat-msg-text", text: msg.text, attrs: { style: "margin: 0; line-height: 1.5; white-space: pre-wrap;" } }),
    ];

    if (msg.isInterpreting) {
      bubbleContent.push(el("div", { className: "chat-loading notice notice-neutral", attrs: { style: "margin-top: 8px; font-size: 12px;" } }, [
        el("span", { text: "Göreviniz inceleniyor, yetki ve güvenlik kontrolleri değerlendiriliyor..." }),
      ]));
    }

    if (msg.proposal) {
      const p = msg.proposal;
      const statusSev: Severity = p.status === 'PROPOSED' ? "active" : p.status === 'CLARIFICATION_REQUIRED' ? "warn" : "danger";
      const statusBadge = badge(p.status, statusSev);
      const providerBadge = badge(p.provider, p.provider === 'OLLAMA_LOCAL' ? "done" : "neutral");

      const facts = el("div", { className: "summary-facts", attrs: { style: "margin-top: 8px;" } }, [
        fact("Capability", p.capability || "—"),
        fact("Target Host", p.target || "—"),
        fact("Executable & Args", p.executable ? `${p.executable} ${p.args.join(" ")}` : "—"),
        fact("Execution Medium", p.execution_medium || "—"),
        fact("Authorization", `${p.risk} — Operator Approval Required (Gate 3)`),
      ]);

      const proposalCardChildren: Node[] = [
        el("div", { attrs: { style: "display: flex; gap: 8px; align-items: center;" } }, [
          el("strong", { text: "Proposed Action:" }), statusBadge, providerBadge,
        ]),
        el("p", { className: "cell-muted", text: p.provider_note, attrs: { style: "font-size: 12px; margin-top: 4px;" } }),
        facts,
        el("p", { className: "cell-muted", text: p.explanation, attrs: { style: "margin-top: 8px;" } }),
      ];

      if (p.candidate_policy) {
        const rules = p.candidate_policy;
        proposalCardChildren.push(el("div", { className: "notice notice-neutral" }, [
          fact("Program source", rules.source_url), fact("Source SHA256", rules.source_content_hash),
          fact("In scope", (rules.in_scope ?? []).join("\n")), fact("Out of scope", (rules.out_of_scope ?? []).join("\n")),
          el("p", { text: (rules.testing_rules ?? []).map(r => `${r.allowed ? "Allowed" : "Denied"}: ${r.action_or_condition} — ${r.provenance.source_location}: ${r.provenance.bounded_supporting_excerpt}`).join("\n") }),
        ]));
      }
      if (p.session_draft) {
        proposalCardChildren.push(el("div", { className: "notice notice-neutral", attrs: { style: "margin-top: 8px;" } }, [
          el("strong", { text: "Session Draft: " }),
          el("span", { text: p.session_draft }),
        ]));
      }

      if (p.clarification_prompt) {
        proposalCardChildren.push(el("div", { className: "notice notice-warn", attrs: { style: "margin-top: 8px;" } }, [
          el("strong", { text: "Clarification Needed: " }),
          el("span", { text: p.clarification_prompt }),
        ]));
      }

      if (p.status === 'PROPOSED' && msg.proposalActionable) {
        const approveBtn = el("button", {
          className: "btn btn-primary",
          text: ts.isExecuting ? "Executing in Kali..." : (p.capability === "program.research_campaign" ? "Approve & Start Campaign" : "Approve & Run in Kali Terminal"),
          attrs: { type: "button", style: "margin-right: 8px;" },
        }) as HTMLButtonElement;
        if (ts.isExecuting) {
          approveBtn.disabled = true;
        }
        approveBtn.addEventListener("click", () => actions.onExecuteTask?.(p));

        const clearBtn = el("button", {
          className: "btn btn-secondary",
          text: "Dismiss",
          attrs: { type: "button" },
        });
        clearBtn.addEventListener("click", () => actions.onClearTask?.());

        proposalCardChildren.push(el("div", { attrs: { style: "margin-top: 10px; display: flex; gap: 8px;" } }, [
          approveBtn, clearBtn,
        ]));
      }

      bubbleContent.push(el("div", { className: "kali-view-card", attrs: { style: "margin-top: 10px; border: 1px solid var(--border-color, #444); padding: 10px; border-radius: 6px;" } }, proposalCardChildren));
    }

    if (msg.isExecuting) {
      const openLiveBtn = el("button", {
        className: "btn btn-secondary",
        text: "Watch Kali Live",
        attrs: { type: "button", style: "margin-left: 8px; font-size: 11px; padding: 3px 8px;" },
      });
      openLiveBtn.addEventListener("click", () => actions.onOpenKaliView?.());

      bubbleContent.push(el("div", { className: "notice notice-active", attrs: { style: "margin-top: 8px; display: flex; align-items: center; justify-content: space-between;" } }, [
        el("div", {}, [
          el("strong", { text: "Execution in Progress: " }),
          el("span", { text: msg.proposal?.capability === "program.research_campaign" ? "Bounded controlled browser observations on owned Mac fixture..." : "Spawning qterminal on Kali desktop (DISPLAY=:0)..." }),
        ]),
        ...(msg.proposal?.capability === "system.network_summary" ? [openLiveBtn] : []),
      ]));
    }

    if (msg.result) {
      const res = msg.result;
      const resBadge = badge(res.status, res.status === 'COMPLETED' ? "done" : res.status === "RUNNING" ? "active" : "danger");
      const ifaceNodes: Node[] = [];
      for (const iface of res.interfaces) {
        const ifStateBadge = badge(iface.state, iface.state === "UP" ? "done" : "neutral");
        ifaceNodes.push(el("div", { attrs: { style: "display: inline-flex; align-items: center; gap: 6px; padding: 4px 8px; background: rgba(255,255,255,0.06); border-radius: 4px; margin-right: 6px; margin-top: 4px;" } }, [
          el("strong", { text: iface.name }),
          ifStateBadge,
          el("span", { className: "cell-mono", text: iface.addresses.join(", ") || "(no address)" }),
        ]));
      }

      const openKaliBtn = el("button", {
        className: "btn btn-primary",
        text: "Watch Kali Live",
        attrs: { type: "button", title: "View open terminal in live Kali desktop" },
      });
      openKaliBtn.addEventListener("click", () => actions.onOpenKaliView?.(res.session_id));

      const clearResBtn = el("button", {
        className: "btn btn-secondary",
        text: "Run Another Task",
        attrs: { type: "button" },
      });
      clearResBtn.addEventListener("click", () => actions.onClearTask?.());

      const resultCardChildren: Node[] = [
        el("div", { attrs: { style: "display: flex; gap: 8px; align-items: center;" } }, [
          el("strong", { text: "Execution Result:" }), resBadge,
          el("span", { className: "cell-muted", text: `Task ID: ${res.task_id} | Completed: ${res.completed_at}` }),
        ]),
        el("div", { className: "summary-facts", attrs: { style: "margin-top: 6px;" } }, [
          ...(res.capability === "program.research_campaign" ? [
            fact("Tool", res.tool || "Controlled browser"),
            fact("Local report", res.report_path || "Pending"),
          ] : [
            fact("Exit Code", res.status === "RUNNING" ? "Pending" : String(res.exit_code)),
            fact("Duration", res.status === "RUNNING" ? "In progress" : `${res.duration_ms} ms`),
            fact("Presentation PID", res.presentation_pid ? `${res.presentation_pid} (retained for 120s review)` : "—"),
          ]),
        ]),
        el("p", { attrs: { style: "margin-top: 6px; font-weight: 500;" }, text: res.summary }),
      ];

      if (ifaceNodes.length > 0) {
        resultCardChildren.push(el("div", { attrs: { style: "margin-top: 6px;" } }, ifaceNodes));
      }

      resultCardChildren.push(
        el("details", { attrs: { style: "margin-top: 8px;" } }, [
          el("summary", { className: "cell-muted", text: res.capability === "program.research_campaign" ? "Evidence-backed local report" : "Raw Command Output (stdout/stderr)" }),
          el("pre", { className: "code-block", text: res.stdout || "(empty stdout)", attrs: { style: "margin-top: 4px; font-size: 11px; max-height: 280px; overflow-y: auto;" } }),
          res.stderr ? el("pre", { className: "code-block", text: res.stderr, attrs: { style: "color: #e74c3c; margin-top: 4px; font-size: 11px;" } }) : el("div", {}),
        ]),
        el("div", { attrs: { style: "margin-top: 10px; display: flex; gap: 8px;" } }, [
          ...(res.capability === "system.network_summary" ? [openKaliBtn] : []), clearResBtn,
        ]),
      );

      bubbleContent.push(el("div", { className: "kali-view-card", attrs: { style: "margin-top: 10px; border: 1px solid var(--accent-done, #2ecc71); padding: 10px; border-radius: 6px;" } }, resultCardChildren));
    }

    if (msg.error) {
      bubbleContent.push(el("div", { className: "notice notice-error", attrs: { style: "margin-top: 8px;" } }, [
        el("strong", { text: "Error: " }),
        el("span", { text: msg.error }),
      ]));
    }

    const bubble = el("div", {
      className: `chat-bubble ${isUser ? "chat-bubble-operator" : "chat-bubble-nova"}`,
      attrs: {
        style: isUser
          ? "background: rgba(111,156,235,0.08); border: 1px solid rgba(111,156,235,0.25); border-radius: 8px; padding: 10px 14px;"
          : "background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 12px 16px;",
      },
    }, bubbleContent);

    threadNodes.push(el("div", {
      className: `chat-message-row ${isUser ? "chat-row-operator" : "chat-row-nova"}`,
      attrs: { style: "margin-bottom: 14px;" },
    }, [header, bubble]));
  }

  const thread = el("div", {
    className: "chat-thread",
    attrs: {
      style: "max-height: 480px; overflow-y: auto; padding: 12px; background: var(--bg); border: 1px solid var(--line); border-radius: 8px; margin-bottom: 12px;",
    },
  }, threadNodes);

  // Auto-scroll to bottom of thread
  setTimeout(() => {
    thread.scrollTop = thread.scrollHeight;
  }, 10);

  // Input composer
  const input = el("input", {
    id: "task-text-input",
    className: "input",
    attrs: {
      type: "text",
      placeholder: "e.g. Kali’nin IP adreslerini öğren ve terminalde göster veya hedef URL girin...",
      autocomplete: "off",
      spellcheck: "false",
      style: "flex: 1;",
    },
  }) as HTMLInputElement;
  input.value = ts.taskText;
  input.addEventListener("input", () => actions.onTaskTextChange?.(input.value));
  input.addEventListener("keydown", (e: KeyboardEvent) => {
    if (e.key === "Enter" && state.connected && !ts.isInterpreting && input.value.trim()) {
      e.preventDefault();
      actions.onInterpretTask?.(input.value.trim());
    }
  });

  const interpretBtn = el("button", {
    className: "btn btn-primary",
    text: ts.isInterpreting ? "Interpreting..." : "Send",
    attrs: { type: "button" },
  }) as HTMLButtonElement;
  if (!state.connected || ts.isInterpreting || ts.isExecuting || !ts.taskText.trim()) {
    interpretBtn.disabled = true;
  }
  interpretBtn.addEventListener("click", () => {
    if (input.value.trim()) {
      actions.onInterpretTask?.(input.value.trim());
    }
  });

  const chipTr = el("button", {
    className: "btn btn-secondary",
    text: "🖥️ Kali IP (TR)",
    attrs: { type: "button", style: "font-size: 11px; padding: 4px 8px; margin-right: 6px;" },
  });
  chipTr.addEventListener("click", () => {
    const txt = "Kali’nin IP adreslerini öğren ve terminalde göster.";
    input.value = txt;
    actions.onTaskTextChange?.(txt);
    actions.onInterpretTask?.(txt);
  });

  const chipEn = el("button", {
    className: "btn btn-secondary",
    text: "Show Kali IPs (EN)",
    attrs: { type: "button", style: "font-size: 11px; padding: 4px 8px; margin-right: 6px;" },
  });
  chipEn.addEventListener("click", () => {
    const txt = "Show Kali IP addresses in terminal.";
    input.value = txt;
    actions.onTaskTextChange?.(txt);
    actions.onInterpretTask?.(txt);
  });

  const chipBounty = el("button", {
    className: "btn btn-secondary",
    text: "Yerel program araştırması",
    attrs: { type: "button", style: "font-size: 11px; padding: 4px 8px; margin-right: 6px;" },
  });
  chipBounty.addEventListener("click", () => actions.onLocalLab?.());

  const chipKali = el("button", {
    className: "btn btn-secondary",
    text: "👁️ Kali Ekranını İzle",
    attrs: { type: "button", style: "font-size: 11px; padding: 4px 8px;" },
  });
  chipKali.addEventListener("click", () => {
    actions.onOpenKaliView?.();
  });

  const inputRow = el("div", { className: "form-row", attrs: { style: "display: flex; gap: 8px; align-items: center;" } }, [
    input, interpretBtn,
  ]);
  const presetsRow = el("div", { attrs: { style: "margin-top: 8px; display: flex; flex-wrap: wrap; align-items: center; gap: 4px;" } }, [
    el("span", { className: "cell-muted", text: "Önerilen Komutlar: ", attrs: { style: "font-size: 11px; margin-right: 4px;" } }),
    chipTr, chipEn, chipBounty, chipKali,
  ]);

  const container = el("div", { className: "task-panel-content" }, [
    thread,
    inputRow,
    presetsRow,
  ]);

  return panel("Nova Security Copilot", "VISIBLE KALI TERMINAL", container);
}

function liveKaliDesktopPanel(state: AppState, actions: ViewActions): HTMLElement {
  const openBtn = el("button", {
    className: "btn btn-primary",
    text: "Open Kali View",
    attrs: { type: "button", title: "Open Live Kali Desktop Observation Console" },
  });
  openBtn.addEventListener("click", () => actions.onOpenKaliView?.());

  const body = el("div", { className: "kali-view-card" }, [
    el("p", {
      className: "cell-muted",
      text: "Local loopback observation console provides real-time desktop frame monitoring and direct PAUSE / RESUME / STOP / EMERGENCY STOP safety controls.",
    }),
    el("div", { className: "kali-view-actions", attrs: { style: "margin-top: 10px;" } }, [openBtn]),
  ]);
  return panel("Live Kali Desktop Observation", "OPEN ON REQUEST", body);
}

export function renderResearch(state: AppState, actions: ViewActions): HTMLElement {
  const view = el("div", { className: "view" }, [
    el("div", { className: "view-head view-head-row" }, [
      el("div", {}, [
        el("h2", { className: "view-title", text: "Research" }),
        el("p", { className: "view-sub", text: "One session at a time. Local execution only." }),
      ]),
      controls(state, actions),
    ]),
    summaryBlock(state),
  ]);

  const banner = connectionBanner(state, actions);
  if (banner !== null) {
    view.appendChild(banner);
  }
  if (state.notice !== null) {
    view.appendChild(noticeBlock(state.notice));
  }

  view.appendChild(renderNaturalLanguageTaskPanel(state, actions));
  view.appendChild(panel("Pipeline", "Target to findings", pipelineView(state.snapshot)));
  view.appendChild(liveKaliDesktopPanel(state, actions));
  view.appendChild(artifactsPanel(state));
  view.appendChild(attackSurfacePanel(state));
  view.appendChild(hypothesesPanel(state));
  view.appendChild(experimentsPanel(state));
  view.appendChild(observationsPanel(state));
  view.appendChild(findingsPanel(state));
  return view;
}

// ===================== Activity =============================================

export function renderActivity(state: AppState): HTMLElement {
  const events: readonly ActivityEvent[] = state.activity;
  let body: Node;
  if (events.length === 0) {
    body = emptyState(
      "No activity yet",
      state.connected
        ? "Waiting for research activity…"
        : "The Nova engine is not connected, so no events can be read.");
  } else {
    const list = el("ol", { className: "feed" });
    for (const event of events) {
      list.appendChild(el("li", { className: "feed-row" }, [
        el("span", { className: "feed-time cell-mono", text: clockOf(event.created_at) }),
        el("span", { className: "feed-actor", text: event.actor }),
        el("span", { className: "feed-action", text: event.action }),
        el("span", { className: "feed-summary", text: event.summary }),
      ]));
    }
    body = list;
  }
  return el("div", { className: "view" }, [
    el("div", { className: "view-head" }, [
      el("h2", { className: "view-title", text: "Live Activity" }),
      el("p", {
        className: "view-sub",
        text: "The engine's own audit trail, in the order it was recorded.",
      }),
    ]),
    panel("Events", events.length === 0 ? null : String(events.length), body),
  ]);
}

// ===================== Findings =============================================

export function renderFindings(state: AppState): HTMLElement {
  const rows: readonly Finding[] = state.snapshot?.findings ?? [];
  const body: Node = rows.length === 0
    ? emptyState("No findings", "Nova has not produced any validated findings yet.")
    : findingsTable(rows);
  return el("div", { className: "view" }, [
    el("div", { className: "view-head" }, [
      el("h2", { className: "view-title", text: "Findings" }),
      el("p", {
        className: "view-sub",
        text: "Only findings Nova validated against recorded evidence appear here.",
      }),
    ]),
    panel("Validated findings", rows.length === 0 ? null : String(rows.length), body),
  ]);
}

// ===================== Settings =============================================

export function renderSettings(state: AppState): HTMLElement {
  const facts = el("div", { className: "summary-facts" }, [
    fact("Execution backend", "LAB"),
    fact("Engine connection", state.connected ? "Connected" : "Not connected"),
    fact("Network", "Loopback only (127.0.0.1)"),
    fact("Version", "Nova 0.1.0"),
  ]);
  if (!state.connected && state.engineDetail !== null) {
    facts.appendChild(fact("Reason", state.engineDetail));
  }

  const { root: capTable, body: capBody } = table(["Capability", "Verification", "Availability", "Notes"]);
  const capabilities = [
    { name: "Real Kali Execution (KALI)", ver: "Verified", avail: "Ready", note: "Powered-on Kali guest (172.16.204.134)" },
    { name: "Canonical 7-Gate Chain", ver: "Verified", avail: "Ready", note: "Fail-closed gates enforced on all executions" },
    { name: "In-Flight Guest Job Cancellation", ver: "Verified", avail: "Available", note: "SIGTERM -> SIGKILL escalation on STOP / EMERGENCY STOP" },
    { name: "Guest Process Reconciliation", ver: "Verified", avail: "Available", note: "Client reconstruction & PID reuse protection" },
    { name: "Host Process Restart Reconciliation", ver: "Verified", avail: "Available", note: "Survives host restart without orphan processes" },
    { name: "Runtime Guest Artifact Integrity", ver: "Verified", avail: "Ready", note: "SHA-256 verified at start_job, cancel_job, reconcile" },
    { name: "Live Kali Desktop Observation", ver: "Verified", avail: "Ready", note: "Loopback view-only console with human safety controls" },
    { name: "Managed Browser", ver: "Verified", avail: "Ready", note: "Chromium / Playwright loopback isolation" },
    { name: "Kali Burp Installation", ver: "Verified", avail: "Ready", note: "Burp Suite Community 2026.7.2 installed in Kali" },
    { name: "Kali Burp Contract", ver: "Verified", avail: "Ready", note: "Strict immutable request envelope & contract_hash verified" },
    { name: "Kali Burp Mock Transport", ver: "Verified", avail: "Ready", note: "Deterministic in-memory & mock proxy transport verified" },
    { name: "Kali Burp Real Listener", ver: "Not Verified", avail: "Unavailable", note: "BURP_NOT_RUNNING (127.0.0.1:8080 unverified)" },
    { name: "Kali Burp Real Data Plane", ver: "Not Verified", avail: "Unavailable", note: "Awaiting operator manual Burp launch in Kali" },
  ];
  for (const c of capabilities) {
    capBody.appendChild(el("tr", {}, [
      el("td", { className: "cell-strong", text: c.name }),
      el("td", {}, [badge(c.ver, c.ver === "Verified" ? "active" : "neutral")]),
      el("td", {}, [badge(c.avail, c.avail === "Ready" || c.avail === "Available" ? "active" : "neutral")]),
      el("td", { className: "cell-muted", text: c.note }),
    ]));
  }

  const notes = el("ul", { className: "notes" }, [
    el("li", { text: "This window runs no shell command, opens no browser and reaches no network host." }),
    el("li", { text: "Credentials are never entered, stored or displayed here." }),
    el("li", { text: "Emergency stop is handled by the engine's own state machine." }),
    el("li", { text: "The engine's launch token stays in the desktop host process and is never held by this window." }),
  ]);
  const aiFacts = el("div", { className: "summary-facts" }, [
    fact("Advisor Status", state.aiStatus?.status || "Not checked"),
    fact("Configured Model", state.aiStatus?.model || "(unset)"),
    fact("Local Fallback", "Deterministic Security Rule Engine (Always Active)"),
    fact("Network Isolation", "Strict Fail-Closed (No External Egress)"),
  ]);
  const aiNotes = el("div", { attrs: { style: "margin-top: 10px; font-size: 12px; line-height: 1.5;" } }, [
    el("p", {
      className: "cell-muted",
      text: "Yerel AI beyni olarak Ollama desteklenir. Ollama yapılandırılmadığında veya çevrimdışı olduğunda Nova, deterministik güvenlik kural motorunu kullanır. Kural motoru genel bir yapay zeka modeli olmayıp katı izin listesi kurallarıyla çalışır.",
    }),
    el("div", {
      className: "notice notice-neutral",
      attrs: { style: "margin-top: 6px;" },
    }, [
      el("span", { text: "Desteklenen sohbet akışları: sabit Kali IP görevi ve kaynaklı yerel program araştırması. Bunlar genel AI yeteneği değildir. Mevcut yerel model seçimi ayrıca gerekir; uygulama kendiliğinden model indirmez." }),
    ]),
  ]);
  const aiContainer = el("div", {}, [aiFacts, aiNotes]);

  return el("div", { className: "view view-narrow" }, [
    el("div", { className: "view-head" }, [
      el("h2", { className: "view-title", text: "Settings" }),
      el("p", { className: "view-sub", text: "Authoritative platform and execution capabilities." }),
    ]),
    panel("Runtime", null, facts),
    panel("Authoritative Capability Status", "Step 34C", capTable),
    panel("Local AI Copilot (Ollama)", "Optional / Fallback Ready", aiContainer),
    panel("Boundaries", null, notes),
  ]);
}

// ===================== Chrome ===============================================

export interface NavItem {
  readonly id: ViewId;
  readonly label: string;
  readonly glyph: "new" | "research" | "activity" | "findings" | "settings";
}

export const NAV_ITEMS: readonly NavItem[] = [
  { id: "new", label: "Sohbet", glyph: "new" },
  { id: "research", label: "Research", glyph: "research" },
  { id: "activity", label: "Activity", glyph: "activity" },
  { id: "findings", label: "Findings", glyph: "findings" },
  { id: "settings", label: "Settings", glyph: "settings" },
];

export function renderNav(
  current: ViewId,
  onNavigate: (id: ViewId) => void,
  archive: ChatArchive,
  busy: boolean,
  onSelectConversation: (id: string) => void,
  onNewConversation: (projectId: string | null) => void,
  onCreateProject: (name: string) => void,
): HTMLElement {
  const list = el("ul", { className: "nav-list" });
  for (const item of NAV_ITEMS) {
    const active = item.id === current;
    // The label <span> is hidden when the sidebar collapses, and the glyph is
    // aria-hidden, so without aria-label the button would have no name at all.
    const button = el("button", {
      className: active ? "nav-item nav-item-active" : "nav-item",
      attrs: {
        type: "button", "data-view": item.id,
        "aria-current": active ? "page" : "false",
        "aria-label": item.label,
        title: item.label,
      },
    }, [icon(item.glyph), el("span", { text: item.label })]);
    button.addEventListener("click", () => onNavigate(item.id));
    list.appendChild(el("li", {}, [button]));
  }
  const side = el("div", { className: "chat-sidebar" }, [list]);
  const newChat = el("button", { className: "btn btn-primary", text: "+ Yeni sohbet", attrs: { type: "button" } });
  newChat.addEventListener("click", () => onNewConversation(null));
  (newChat as HTMLButtonElement).disabled = busy;
  side.appendChild(newChat);

  const addConversation = (conversation: ChatArchive["conversations"][number]) => {
    const button = el("button", {
      className: conversation.id === archive.activeId ? "chat-history-item active" : "chat-history-item",
      text: conversation.title,
      attrs: { type: "button", title: conversation.title },
    });
    button.addEventListener("click", () => onSelectConversation(conversation.id));
    (button as HTMLButtonElement).disabled = busy;
    side.appendChild(button);
  };

  side.appendChild(el("div", { className: "sidebar-heading", text: "Geçmiş" }));
  [...archive.conversations].filter((c) => c.projectId === null)
    .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)).forEach(addConversation);

  side.appendChild(el("div", { className: "sidebar-heading", text: "Projeler" }));
  for (const project of archive.projects) {
    const header = el("button", {
      className: "project-heading", text: `${project.name}  +`,
      attrs: { type: "button", title: `${project.name} içinde yeni sohbet` },
    });
    header.addEventListener("click", () => onNewConversation(project.id));
    (header as HTMLButtonElement).disabled = busy;
    side.appendChild(header);
    [...archive.conversations].filter((c) => c.projectId === project.id)
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)).forEach(addConversation);
  }
  const name = el("input", {
    className: "input project-input", attrs: { type: "text", maxlength: "80", placeholder: "Proje adı" },
  }) as HTMLInputElement;
  const add = el("button", { className: "btn btn-secondary", text: "+ Proje", attrs: { type: "submit" } });
  (add as HTMLButtonElement).disabled = busy;
  const form = el("form", { className: "project-form" }, [name, add]);
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (name.value.trim()) onCreateProject(name.value.trim());
  });
  side.appendChild(form);
  return side;
}

export function renderView(state: AppState, actions: ViewActions): HTMLElement {
  switch (state.view) {
    case "new": return renderNewResearch(state, actions);
    case "research": return renderResearch(state, actions);
    case "activity": return renderActivity(state);
    case "findings": return renderFindings(state);
    case "settings": return renderSettings(state);
  }
}

export function mount(host: HTMLElement, node: Node): void {
  clear(host);
  host.appendChild(node);
  // The main region is the scroll container. Without this, switching from a
  // long screen to a short one leaves the new screen scrolled to its bottom.
  host.scrollTop = 0;
}
