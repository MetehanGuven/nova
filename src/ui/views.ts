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
  readonly executionPhase?: string;
  readonly liveEvents?: readonly ActivityEvent[];
  readonly bridgeEvents?: readonly { readonly proposal_id: string; readonly session_id?: string; readonly stage: string; readonly at_ms: number }[];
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
      text: "Birlikte neyi inceleyelim? Kali ağ bilgilerini terminalde gösterebilir veya bir program bağlantısının kapsam ve kurallarını okuyabilirim. Araştırma şu anda yalnız yetkili yerel hedefte yürütülür.",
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
  readonly onKaliLab?: () => void;
  readonly onAuthBoundaryLab?: (variant: "vulnerable" | "fixed") => void;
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
  readonly onExportReport?: (taskId: string, format: "markdown" | "json") => void;
  readonly onExecuteTask?: (proposal: TaskProposalView) => void;
  readonly onOperatorScope?: (proposalId: string, entries: readonly { value: string; in_scope: boolean }[], review?: Record<string, unknown>) => void;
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

export function renderNewResearch(state: AppState, actions: ViewActions): HTMLElement {
  const conversation = state.chatArchive?.conversations.find(c => c.id === state.chatArchive?.activeId);
  const project = state.chatArchive?.projects.find(p => p.id === conversation?.projectId);
  const viewer = el("button", { className: "btn btn-secondary", text: "Kali Viewer", attrs: { type: "button" } });
  viewer.addEventListener("click", () => actions.onOpenKaliView?.(state.taskState?.result?.session_id));
  const body = el("section", { className: "view chat-workspace", attrs: { "aria-label": "Nova sohbet çalışma alanı" } }, [
    el("header", { className: "chat-workspace-head" }, [
      el("div", {}, [el("p", { className: "workspace-project", text: project?.name || "Kişisel çalışma alanı" }),
        el("h1", { className: "view-title", text: conversation?.title || "Yeni sohbet" })]), viewer,
    ]),
  ]);
  const banner = connectionBanner(state, actions);
  if (banner) body.appendChild(banner);
  if (state.notice) body.appendChild(noticeBlock(state.notice));
  body.appendChild(renderNaturalLanguageTaskPanel(state, actions));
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

/** Render source data as text only; external content cannot create controls. */
function sourceReview(p: TaskProposalView): HTMLElement {
  const rules = p.candidate_policy;
  const source = p.source_acquisition;
  const children: Node[] = [];
  if (source) children.push(fact("Kaynak adresi", source.final_url || source.source_url),
    fact("Edinme zamanı", source.fetched_at), fact("Kaynak durumu", source.status));
  if (source?.revision) children.push(fact("Onaylanacak kaynak sürümü", source.revision));
  for (const document of source?.documents ?? []) children.push(fact("Bağlantılı kural belgesi",
    `${document.url}\nEdinme: ${document.fetched_at}\nSHA256: ${document.content_hash}`));
  for (const document of source?.documents ?? []) {
    if (document.review?.interpretation) {
      const meaning = document.review.interpretation;
      children.push(el("details", {}, [el("summary", {text:"Kaynaklı yorum · eksikler ve araç sınırları"}), el("p",{text:meaning.notice}),
        ...meaning.clauses.map(c => el("blockquote",{text:`${c.support} · ${c.kind}: ${c.meaning} İşlem: ${c.operation}; koşul: ${c.condition ?? "belirlenmedi"}; istisnalar: ${c.exceptions.join("; ") || "ayrıca incelenmeli"}; değerler: ${JSON.stringify(c.values)} — ${document.url} ${c.location}`}))]));
    }
    if (document.review?.facts.length) {
      const review: Node[] = [el("summary", {text:"Belgeden okunan koşullar · yürütme izni değildir"}), el("p", {text:document.review.notice})];
      for (const item of document.review.facts) review.push(el("blockquote", {text:`${item.category}: ${item.value ? item.value + " · " : ""}${item.excerpt} — ${document.url} ${item.location}`}));
      const pending = document.review.references.filter(r => r.relationship === "cross_origin_unverified" || r.relationship === "unread_document");
      for (const ref of pending) review.push(fact("Bağlı kaynak okunmadı; koşulları ayrıca incelenmeli", ref.url));
      children.push(el("details", {}, review));
    }
  }
  if (source?.request_constraints) children.push(fact("Kaynaklı gönderim sınırları", JSON.stringify(source.request_constraints)));
  const uncompiledPlatform = source?.documents?.some(d => d.review?.facts.some(f => f.category === "submission_asset" || f.category === "source_clause"));
  if (rules) {
    if (!source) children.push(fact("Kaynak adresi", rules.source_url), fact("Edinme zamanı", rules.fetch_timestamp || "Kaydedilmemiş"));
    children.push(fact("Kapsam içinde", (rules.in_scope ?? []).join("\n") || (uncompiledPlatform ? "Platform kayıtları yukarıda; yürütülebilir izne çevrilmedi" : "Belirlenemedi")),
      fact("Kapsam dışında", (rules.out_of_scope ?? []).join("\n") || (uncompiledPlatform ? "İstisnalar kaynak metninde; otomatik yorumlanmadı" : "Kaynakta belirtilmemiş")));
    for (const asset of rules.candidate_assets ?? []) children.push(el("blockquote", { className: "source-quote", text:
      `${asset.provenance.bounded_supporting_excerpt} — ${asset.provenance.source_id} ${asset.provenance.source_location}` }));
    for (const rule of rules.testing_rules ?? []) children.push(el("blockquote", { className: "source-quote", text:
      `${rule.allowed ? "İzin" : "Kısıt"}: ${rule.provenance.bounded_supporting_excerpt} — ${rule.provenance.source_id} ${rule.provenance.source_location}` }));
  }
  return el("details", { className: "source-review", attrs: { open: "" } }, [
    el("summary", { text: "Kapsam ve kural kaynağı" }), ...children,
    el("p", { className: "cell-muted", text: p.capability === "program.rules_read" ? "Bu işlem yalnız belge okumasıdır; araştırma onayı veya hedef testi içermez." : "Sayfa içeriği tek başına yetki değildir. Kaynağın resmî olduğunu ve bu kapsamda araştırma yetkinizi doğrulayın." }),
  ]);
}

/** Operator scope completion: shows the differentiated card (source-verified /
 * operator draft / ambiguous / excluded) and lets the operator add missing
 * scope in the same conversation. Operator entries are claims, not authority. */
function scopeCompletion(
  p: TaskProposalView,
  msg: ChatMessage,
  actions: ViewActions,
  busy: boolean,
  connected: boolean,
): HTMLElement {
  const children: Node[] = [];
  const card = msg.scopeCard;
  if (card) {
    const section = (title: string, rows: readonly { value: string; source_id: string; locator: string }[], cls: string) => {
      if (!rows.length) return;
      children.push(el("p", { className: `scope-bucket scope-${cls}`, text: title }));
      for (const r of rows) children.push(el("blockquote", { className: "source-quote",
        text: `${r.value} — ${r.source_id} ${r.locator}` }));
    };
    section("Kaynakla doğrulanan — kapsam içinde", card.scope_card.auto_verified, "ok");
    section("Operatör taslağı — yetki değil", card.scope_card.operator_draft, "draft");
    section("Belirsiz — yürütülemez", card.scope_card.ambiguous, "warn");
    section("Kapsam dışı", card.scope_card.excluded, "excluded");
    if (card.conflicts.length) children.push(el("p", { className: "clarification", text: `Çelişki: ${card.conflicts.join("; ")}` }));
    children.push(fact("Politika sürümü (hash)", card.policy_hash));
  }
  const value = el("input", { className: "scope-input", attrs: { type: "text", placeholder: "ör. api.example.com", "aria-label": "Kapsam varlığı" } }) as HTMLInputElement;
  const inOut = el("select", { className: "scope-inout", attrs: { "aria-label": "Dahil/Hariç" } }, [
    el("option", { text: "Kapsam içinde", attrs: { value: "in" } }),
    el("option", { text: "Kapsam dışında", attrs: { value: "out" } }),
  ]) as HTMLSelectElement;
  const add = el("button", { className: "btn btn-secondary", text: "Kapsama ekle ve yeniden incele", attrs: { type: "button" } }) as HTMLButtonElement;
  add.disabled = busy || !connected || !p.proposal_id || !msg.proposalActionable || !!msg.result;
  add.addEventListener("click", () => {
    const v = value.value.trim();
    if (!v || !p.proposal_id) return;
    actions.onOperatorScope?.(p.proposal_id, [{ value: v, in_scope: inOut.value !== "out" }]);
    value.value = "";
  });
  children.push(el("div", { className: "operator-scope-form" }, [value, inOut, add]));
  if (p.task_plan?.environment === "KALI" && p.capability === "program.research_campaign") {
    children.push(el("h4", {text:"Test hesaplarını güvenli tanıt"}), el("p", {text:"Desteklenen biçim: iki ayrı Bearer test oturumu. Parola/token/cookie sohbete yazmayın. Mevcut 0600 özel sözleşme dosyasının yalnız yolunu girin; bu adım hedefe istek göndermez ve hesapları doğrulanmış saymaz."}));
    const accountFile = el("input", {attrs:{type:"text",autocomplete:"off", "aria-label":"Özel hesap dosyasının yolu",placeholder:"Özel dosyanın tam yolu"}}) as HTMLInputElement;
    const importAccounts = el("button", {text:"Hesap dosyasını bu projeye bağla",attrs:{type:"button"}}) as HTMLButtonElement;
    importAccounts.disabled=busy || !connected || !p.proposal_id || !!msg.result;
    importAccounts.addEventListener("click",()=>{
      const path=accountFile.value.trim();
      if(path && p.proposal_id) actions.onOperatorScope?.(p.proposal_id,[],{phase:"register_accounts",private_file:path});
      accountFile.value="";
    });
    children.push(accountFile,importAccounts);
    if(p.account_setup) children.push(fact("Hesaplar",p.account_setup.accounts.join(" / ")),fact("Bağlı origin",p.account_setup.origin),el("p",{text:p.account_setup.notice}));
    children.push(el("h4", {text:"Operatör sınırları — program izni değildir"}), el("p", {text:"Bu seçimler kaynak iznini yalnız daraltır; belirsiz kuralları kaldırmaz. Değişiklik yeni öneri ve açık onay gerektirir."}));
    if(p.account_stage) children.push(fact("Ayrı onay aşaması",p.account_stage === "learning" ? "Kimlik ve nesne öğrenmesi · en çok 3 GET · araştırma değil" : "Öğrenilen adayın araştırılması · yeni onay · 8 GET"));
    if(p.learning_context) children.push(fact("Kaynaklı öğrenme adayı",`${p.learning_context.target} · ${p.learning_context.evidence_count} kanıt · ${p.learning_context.source_revision}`));
    const phase = el("select", {attrs:{"aria-label":"Plan aşaması"}}, [el("option",{text:"Sınırlı keşif · 1 anonim GET",attrs:{value:"discovery"}}),el("option",{text:"Aday hesap araştırması · 8 GET",attrs:{value:"research"}})]) as HTMLSelectElement;
    phase.value = p.discovery_context ? "research" : "discovery";
    const target = el("select",{attrs:{"aria-label":"Seçilen kaynak adayı"}}) as HTMLSelectElement;
    for (const url of p.discovery_context?.candidates ?? p.candidate_policy?.in_scope ?? []) target.appendChild(el("option",{text:url,attrs:{value:url}}));
    if (!p.discovery_context && p.target) target.value=p.target;
    const number = (label:string, val:number) => el("input",{attrs:{type:"number",value:String(val),"aria-label":label}}) as HTMLInputElement;
    const budget=number("Ortak toplam istek sınırı",12), interval=number("En az gönderim aralığı ms",1000), duration=number("Azami çalışma süresi saniye",600);
    const ownership=el("input",{attrs:{type:"checkbox","aria-label":"Seçilen nesnenin sahiplik sözleşmesini doğruluyorum"}}) as HTMLInputElement;
    const review=el("button",{text:"Sınırları uygula ve yeni planı incele",attrs:{type:"button"}}) as HTMLButtonElement;
    review.disabled=add.disabled;
    review.addEventListener("click",()=>actions.onOperatorScope?.(p.proposal_id!,[],{phase:phase.value,target:target.value,max_requests:Number(budget.value),min_interval_ms:Number(interval.value),duration_s:Number(duration.value),ownership_confirmed:ownership.checked,discovery_task_id:p.discovery_context?.task_id}));
    children.push(el("label",{text:"Aşama"},[phase]),el("label",{text:"Kaynak/aday"},[target]),el("label",{text:"Ortak istek üst sınırı"},[budget]),el("label",{text:"En az aralık (ms)"},[interval]),el("label",{text:"Süre (saniye)"},[duration]),el("label",{text:"Seçilen nesnenin kaynakla bağlı özel hesap/sahiplik sözleşmesini doğruluyorum. Kimlik bilgilerini sohbete yazmayın."},[ownership]),review);
    if(p.operator_review) children.push(fact("Operatör tercihi · program kuralı değil",JSON.stringify(p.operator_review)));
  }

  return el("details", { className: "operator-scope", attrs: { open: "" } }, [
    el("summary", { text: "Kapsamı tamamla (operatör)" }), ...children,
    el("p", { className: "cell-muted", text: "Yazdığınız varlık tek başına yetki değildir; yalnız resmî kaynağın yapısal kapsamıyla doğrulanırsa kapsam olur. Güncelleme sonrası önceki onay geçersizdir ve yeniden onay gerekir." }),
  ]);
}

function readableReport(text: string): HTMLElement {
  const body = el("div", { className: "readable-report" });
  for (const line of text.split("\n")) {
    if (!line.trim() || /^(Session:|Politika:|Kaynak SHA256:|\s*Gözlem SHA256:|\s*- Kanıt |\s*- [a-f0-9-]{36} \/)/.test(line)) continue;
    if (line.trim().startsWith("{")) {
      try { const observation = JSON.parse(line); body.appendChild(el("p", { className: "observation-summary", text: `HTTP ${observation.status} · ${observation.url}${observation.title ? ` · ${observation.title}` : ""}` })); } catch { /* Full raw evidence remains under technical details. */ }
      continue;
    }
    body.appendChild(el(line.startsWith("# ") ? "h3" : line.startsWith("## ") ? "h4" : "p",
      { text: line.replace(/^#{1,2} /, "") }));
  }
  return body;
}

export function taskStatusText(ts: TaskUiState): string {
  if (ts.isInterpreting) return "Kaynak ve yetki inceleniyor…";
  if (ts.isExecuting) return ts.executionPhase || "Onaylanan görev hazırlanıyor…";
  // Historical results remain available for session controls, but do not
  // describe a newer request, including after restoring SQLite history.
  const latest = ts.messages?.at(-1);
  if (latest?.result) return latest.result.summary;
  if (latest?.proposal) {
    if (latest.proposal.status === "CLARIFICATION_REQUIRED") return "Yanıtınız bekleniyor; görev yürütülmedi.";
    if (latest.proposal.status === "INFORMATION") return "Kaynaklı bilgi hazır; yeni hedef testi yapılmadı.";
    if (latest.proposal.status === "PROPOSED") return latest.proposalActionable
      ? "Onayınız bekleniyor; görev başlamadı."
      : "Önceki öneri yürütülemez; yeni bir istek gönderin.";
    return "Bu istek yürütülmedi.";
  }
  return "Görevler yürütülmeden önce onayınız alınır.";
}

function renderNaturalLanguageTaskPanel(state: AppState, actions: ViewActions): HTMLElement {
  const ts = state.taskState ?? EMPTY_TASK_STATE;
  const busy = Boolean(ts.isInterpreting || ts.isExecuting);
  const statusText = taskStatusText(ts);
  const thread = el("div", { className: "chat-thread", attrs: { role: "log", "aria-label": "Konuşma mesajları", "aria-busy": String(busy), "aria-live": "off", tabindex: "0" } });
  for (const msg of ts.messages ?? []) {
    const user = msg.role === "operator";
    const content: Node[] = msg.result || msg.proposal ? [] : [el("p", { className: "chat-msg-text", text: msg.text })];
    if (msg.isInterpreting || msg.isExecuting) content.push(el("p", { className: "task-progress", text: msg.isInterpreting ? "Görev inceleniyor…" : "Sonuç aynı mesajda gösterilecek." }));
    if (msg.proposal) {
      const p = msg.proposal;
      const ready = p.status === "PROPOSED";
      const card: Node[] = [el("div", { className: "card-heading" }, [el("strong", { text: ready ? msg.result ? "Uygulanan plan" : msg.proposalActionable ? "Onayınızı bekleyen plan" : "Önceki plan" : p.status === "INFORMATION" ? "Kaynaklı bilgi" : p.status === "CLARIFICATION_REQUIRED" ? "Devam etmek için bilgi gerekiyor" : "Bu amaç şu anda desteklenmiyor" }),
        badge(ready ? msg.result ? "Onaylanmış" : msg.proposalActionable ? "Onay bekliyor" : "Yürütülemez" : p.status === "CLARIFICATION_REQUIRED" ? "Duraklatıldı" : p.status === "INFORMATION" ? "Salt okunur" : "Desteklenmiyor", ready ? "active" : "warn")]),
        el("p", { text: p.explanation }),
      ];
      if (p.task_plan) {
        const goals: Record<string, string> = { interface_addresses: "Makinenin kendi arayüz/IP bilgileri", network_devices: "Ağdaki diğer cihazları keşfetme", program_rules: "Program kapsamı ve kurallarını okuma", bounded_research: "Sınırlı yerel gözlem ve kanıtlı rapor", saved_report: "Kayıtlı proje raporunu okuma", active_web_test: "Aktif web güvenlik testi", active_discovery: "Aktif hedef keşfi", terminal_action: "Terminal eylemi", public_address: "Harici IP doğrulama", network_routes: "Ağ geçidi ve yönlendirme", link_addresses: "Donanım adresleri", remote_address: "Uzak hedefin adres bilgileri", address_verification: "Belirtilen IP iddiasını doğrulama", address_attribution: "Adresin sahiplik/DNS/konum bilgileri", unresolved: "Amaç belirlenemedi", compound_unresolved: "Birden fazla amaç; netleştirilmeli" };
        const capabilities: Record<string, string> = { "system.network_summary": "Kali arayüz/IP özeti", "program.rules_read": "Salt okunur kapsam/kural edinimi", "program.research_campaign": "Kapsama bağlı read-only HTTP gözlemi", "report.read": "Kaydedilmiş proje raporunu okuma" };
        card.push(el("div", { className: "plan-contract" }, [fact("Amaç", goals[p.task_plan.goal] || p.task_plan.goal),
          fact("Hedef", ({ "kali-guest": "Kali sanal makinesi", CURRENT_PROJECT: "Mevcut proje", UNRESOLVED: "Netleştirilmeli" } as Record<string,string>)[p.task_plan.target] || p.task_plan.target),
          fact("Ortam", p.task_plan.environment === "UNRESOLVED" ? "Netleştirilmeli" : p.task_plan.environment),
          fact("Gereken yetenek", capabilities[p.task_plan.required_capability] || `${goals[p.task_plan.goal] || "İstenen işlem"} için bağlı araç yok`),
          fact("Beklenen kanıt", p.task_plan.expected_output), fact("Kapsam", msg.result?.status === "COMPLETED" && p.task_plan.scope === "AWAITING_SOURCE_AND_APPROVAL" ? "Onaylanan kaynak politikasına bağlı" : ({ LOCAL_GUEST_ONLY: "Yalnız Kali’nin kendi arayüzleri", READ_ONLY_SOURCE: "Yalnız kaynak okuma; hedef testi yok", PROJECT_BOUND: "Yalnız bu projedeki kayıtlar", AWAITING_SOURCE_AND_APPROVAL: "Kaynak ve insan onayı bekleniyor", UNAPPROVED: "Yetki verilmedi" } as Record<string,string>)[p.task_plan.scope] || p.task_plan.scope)]));
      }
      if (p.task_plan?.viewing_mode === "HEADLESS_RESEARCH_V1") card.push(el("p", { className: "clarification", text: "KALI · Görüntüsüz araştırma. Canlı ekran izlenmez; Viewer açılması veya kapanması bu işi durdurmaz. Kapsam, onay ve STOP/EMERGENCY denetimleri geçerlidir." }));
      if (p.report_reference) card.push(el("details", { className: "report-review", attrs: { open: "" } }, [
        el("summary", { text: "Kayıtlı rapor · yeni test yapılmadı" }), el("p", { text: p.report_reference.summary }), readableReport(p.report_reference.report || "Rapor içeriği kaydedilmemiş."),
      ]));
      if (p.candidate_policy || p.source_acquisition) card.push(sourceReview(p));
      if (p.capability === "program.research_campaign" && (p.candidate_policy || msg.scopeCard))
        card.push(scopeCompletion(p, msg, actions, busy, state.connected));
      if (p.clarification_prompt) card.push(el("p", { className: "clarification", text: p.clarification_prompt }));
      card.push(el("details", { className: "technical-details" }, [el("summary", { text: "Planın teknik ayrıntıları" }),
        fact("Araç", p.execution_medium || "Henüz seçilmedi"), fact("Hedef", p.target || "Belirlenmedi"),
        fact("İşlem", p.executable ? `${p.executable} ${p.args.join(" ")}` : "Yürütme kapalı"),
        el("p", { className: "cell-muted", text: p.provider_note }),
      ]));
      if (ready && msg.proposalActionable) {
        const approve = el("button", { className: "btn btn-primary", text: busy ? "Çalışıyor…" : p.capability === "program.research_campaign" ? "Kapsamı ve yetkimi onayla · Başlat" : "Onayla · Kali terminalinde çalıştır", attrs: { type: "button" } }) as HTMLButtonElement;
        approve.disabled = busy || !state.connected;
        approve.addEventListener("click", () => actions.onExecuteTask?.(p));
        const dismiss = el("button", { className: "btn btn-quiet", text: "Vazgeç", attrs: { type: "button" } }) as HTMLButtonElement;
        dismiss.disabled = busy;
        dismiss.addEventListener("click", () => actions.onClearTask?.());
        card.push(el("div", { className: "card-actions" }, [approve, dismiss]));
      } else if (ready && !msg.result) card.push(el("p", { className: "cell-muted", text: "Bu eski öneri yürütülemez. Yeni bir öneri için görevi tekrar gönderin." }));
      content.push(el("section", { className: "approval-card" }, card));
    }
    if (msg.result) {
      const r = msg.result;
      const card: Node[] = [el("div", { className: "card-heading" }, [el("strong", { text: "Görev sonucu" }), badge(r.status === "COMPLETED" ? r.outcome_assessment ? "Tamamlandı" : "Eski sonuç kaydı" : r.status === "RUNNING" ? "Çalışıyor" : "Tamamlanamadı", r.status === "COMPLETED" ? "done" : r.status === "RUNNING" ? "active" : "danger")]),
        el("p", { text: r.summary })];
      for (const iface of r.interfaces) card.push(el("p", { className: "interface-result", text: `${iface.name} · ${iface.state} · ${iface.addresses.join(", ") || "Adres yok"}` }));
      if (r.capability === "program.research_campaign") card.push(el("details", { className: "report-review", attrs: { open: "" } }, [el("summary", { text: "Gözlemler, doğrulanmış bulgular ve olasılıklar" }), readableReport(r.stdout)]));
      if (r.capability === "program.research_campaign" && r.status === "COMPLETED" && (r.discovery || r.learning) && msg.proposal?.task_text) {
        const next = el("button", {className:"btn btn-secondary",text:"Adaydan yeni araştırma planına devam et",attrs:{type:"button"}}) as HTMLButtonElement;
        next.disabled=busy || !state.connected;
        next.addEventListener("click",()=>actions.onInterpretTask?.(msg.proposal!.task_text));
        card.push(el("p",{text:"Kaynak yeniden okunur; hesap/nesne sözleşmesi ve ayrı açık onay gerekir. Bu düğme araştırmayı başlatmaz."}),next);
      }
      if (r.capability === "program.research_campaign" && r.status !== "RUNNING") {
        for (const format of ["markdown", "json"] as const) {
          const button = el("button", {className:"btn btn-secondary", text: format === "markdown" ? "Redakte Markdown dışa aktar" : "Redakte JSON dışa aktar", attrs:{type:"button"}});
          button.addEventListener("click", () => actions.onExportReport?.(r.task_id, format));
          card.push(button);
        }
      }
      const details: Node[] = [el("summary", { text: "İşlem kaydı ve ham çıktı" }), fact("Görev", r.task_id), fact("Oturum", r.session_id), fact("Tamamlanma", r.completed_at || "Bekleniyor"),
        el("pre", { className: "code-block", text: r.stdout || "Çıktı yok" })];
      if (r.stderr) details.push(el("pre", { className: "code-block", text: r.stderr }));
      if (!r.outcome_assessment) card.push(el("p", { className: "cell-muted", text: r.status === "RUNNING" ? "Kanıt değerlendirmesi yürütme tamamlandığında gösterilecek." : "Bu eski kayıtta kullanıcı amacı için ayrı kanıt değerlendirmesi yapılmamış." }));
      if (r.outcome_assessment) card.push(el("p", { className: r.outcome_assessment.status === "SATISFIED" ? "assessment-ok" : "clarification", text:
        r.outcome_assessment.status === "SATISFIED" ? "Planın beklenen kanıtı elde edildi. Sonuç, bu planın sınırları içinde doğrulandı." : "Komut sonucu planın başarı ölçütünü doğrulamadı; kullanıcı görevi tamamlanmış sayılmadı." }));
      if (r.viewer_ready_at_ms && r.terminal_requested_at_ms) details.push(fact("Canlı görüntü hazır", new Date(r.viewer_ready_at_ms).toISOString()), fact("Terminal yürütme isteği", new Date(r.terminal_requested_at_ms).toISOString()));
      card.push(el("details", { className: "technical-details" }, details));
      if (r.capability === "system.network_summary" || r.tool === "burp") {
        const viewer = el("button", { className: "btn btn-secondary", text: r.tool === "burp" ? "Kali Viewer’ı göster" : "Terminali Kali Viewer’da göster", attrs: { type: "button" } });
        viewer.addEventListener("click", () => actions.onOpenKaliView?.(r.session_id));
        card.push(viewer);
      }
      content.push(el("section", { className: "result-card" }, card));
    }
    const ownBridge = (ts.bridgeEvents ?? []).filter(e => e.proposal_id === msg.proposal?.proposal_id);
    const liveSession = msg.result?.session_id ?? ownBridge.find(e => e.session_id)?.session_id;
    const ownAudit = liveSession ? (ts.liveEvents ?? []).filter(e => e.session_id === liveSession) : [];
    if ((msg.isExecuting || msg.result) && (ownBridge.length || ownAudit.length)) {
      const stageNames: Record<string, string> = {
        VIEWER_STARTING: "Viewer açma istendi", SESSION_PREPARED: "Oturum hazırlandı",
        VIEWER_READY: "Gerçek görüntü doğrulandı", GUEST_START_REQUESTED: "Guest yürütmesi istendi",
      };
      const actionNames: Record<string, string> = {
        "viewer.started": "Viewer başladı", "viewer.stage_reported": "Viewer kare/durum bildirdi",
        "viewer.closed": "Viewer kapandı", "viewer.paused": "Oturum duraklatıldı",
        "viewer.resumed": "Oturum sürdürüldü", "remote_job.started": "Guest işi başladı",
        "remote_job.completed": "Guest işi tamamlandı", "network.guest_send_consumed": "Burp gönderimine izin tüketildi",
        "network.guest_send_denied": "Burp gönderimi engellendi", "network.send_decision": "Ağ gönderim kararı",
        "network.guest_send_result": "Burp yanıt/teslim durumu kaydedildi", "campaign.result_recorded": "Kanıtlı rapor kaydedildi",
        "terminal.dispatch_preparing": "Terminal işi hazırlanıyor", "terminal.dispatch_failed": "Terminal işi başarısız",
        "terminal.result_collected": "Gerçek terminal çıktısı alındı",
        "scope.source_revision_stale": "Kaynak sürümü değişti",
      };
      const records = [
        ...ownBridge.map(e => ({ at: e.at_ms, label: stageNames[e.stage] ?? e.stage, detail: e.session_id ?? "", key: `bridge-${e.at_ms}-${e.stage}` })),
        ...ownAudit.map(e => ({ at: Date.parse(e.created_at), label: actionNames[e.action] ?? e.action, detail: e.summary, key: `audit-${e.seq}` })),
      ].sort((a, b) => a.at - b.at).slice(-80);
      const rows = records.map(e => el("li", { className: "live-event" }, [
        el("time", { text: Number.isFinite(e.at) ? new Date(e.at).toLocaleTimeString("tr-TR") : "—" }),
        el("strong", { text: e.label }), el("span", { text: e.detail }),
      ]));
      const panel: Node[] = [el("h4", { text: "Canlı yürütme kaydı" }),
        el("p", { className: "cell-muted", text: "Yalnız gerçekleşen Viewer ve audit olayları; komut veya fare animasyonu yok." }),
        el("ol", { className: "live-events", attrs: { "aria-live": "polite" } }, rows)];
      if (liveSession && msg.isExecuting) {
        const viewer = el("button", { className: "btn btn-secondary", text: "Kali Viewer’a dön", attrs: { type: "button" } });
        viewer.addEventListener("click", () => actions.onOpenKaliView?.(liveSession));
        panel.push(viewer);
      }
      content.push(el("section", { className: "live-event-panel" }, panel));
    }
    if (msg.error) content.push(el("div", { className: "notice notice-error", attrs: { role: "alert" }, text: msg.error }));
    thread.appendChild(el("article", { className: `chat-message-row ${user ? "chat-row-operator" : "chat-row-nova"}`, attrs: { "data-message-id": msg.id } }, [
      el("div", { className: "chat-msg-header" }, [el("strong", { text: user ? "Siz" : "Nova" }), ...(msg.id === "msg-welcome" ? [] : [el("time", { className: "chat-msg-time", text: msg.timestamp })])]),
      el("div", { className: `chat-bubble ${user ? "chat-bubble-operator" : "chat-bubble-nova"}` }, content),
    ]));
  }
  const input = el("textarea", { id: "task-text-input", className: "input chat-input", attrs: { rows: "2", placeholder: "Görevinizi yazın veya resmî program bağlantısını paylaşın…", "aria-label": "Nova’ya mesaj", maxlength: "4096" } }) as HTMLTextAreaElement;
  input.value = ts.taskText;
  const send = el("button", { className: "btn btn-primary", text: "Gönder", attrs: { type: "button" } }) as HTMLButtonElement;
  const submit = () => { if (state.connected && !busy && input.value.trim()) actions.onInterpretTask?.(input.value.trim()); };
  send.disabled = !state.connected || busy || !input.value.trim();
  input.addEventListener("input", () => { actions.onTaskTextChange?.(input.value); send.disabled = !state.connected || busy || !input.value.trim(); });
  input.addEventListener("keydown", (event: KeyboardEvent) => { if (event.key === "Enter" && !event.shiftKey && !event.isComposing) { event.preventDefault(); submit(); } });
  send.addEventListener("click", submit);
  const shortcuts = el("div", { className: "chat-shortcuts" });
  for (const [label, action] of [["Kali IP adresleri", () => actions.onInterpretTask?.("Kali’nin IP adreslerini öğren ve terminalde göster")], ["Yerel program araştırması", () => actions.onLocalLab?.()]] as const) {
    const button = el("button", { className: "btn btn-quiet", text: label, attrs: { type: "button" } }) as HTMLButtonElement;
    button.disabled = !state.connected || busy;
    button.addEventListener("click", action); shortcuts.appendChild(button);
  }
  return el("div", { className: "chat-session" }, [thread,
    el("div", { className: "chat-composer" }, [el("p", { className: "composer-status", text: statusText, attrs: { role: "status", "aria-live": "polite", "aria-atomic": "true" } }),
      el("div", { className: "composer-row" }, [input, send]), shortcuts,
      el("p", { className: "composer-hint", text: "Enter: gönder · Shift+Enter: yeni satır · Planlar deterministik; genel AI ayrıca bağlanmalıdır." }),
    ]),
  ]);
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

export function renderSettings(state: AppState, actions?: ViewActions): HTMLElement {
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
    { name: "Kali Burp Real Listener", ver: "Runtime check", avail: "Conditional", note: "127.0.0.1:8080 is checked for each job; installation alone does not prove a live listener" },
    { name: "Kali Burp Real Data Plane", ver: "Verified local fixture", avail: "Conditional", note: "Approved Kali-loopback HTTP through Burp; source, scope, live authority and listener checked per job. No Burp GUI clicks." },
    { name: "Visible GUI actions", ver: "Terminal only", avail: "Limited", note: "Owned Kali qterminal has real mouse/key input. Browser, Burp GUI, Wireshark and other apps lack verified visible action drivers." },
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
  const burpAcceptance = el("button", { className: "btn btn-secondary", text: "İzole Kali/Burp yerel kabulü" });
  burpAcceptance.addEventListener("click", () => actions?.onKaliLab?.());
  const vulnerableFixture = el("button", { className: "btn btn-secondary", text: "Özel kayıt erişimi: kusurlu yerel fikstür" });
  vulnerableFixture.addEventListener("click", () => actions?.onAuthBoundaryLab?.("vulnerable"));
  const fixedFixture = el("button", { className: "btn btn-secondary", text: "Özel kayıt erişimi: düzeltilmiş yerel fikstür" });
  fixedFixture.addEventListener("click", () => actions?.onAuthBoundaryLab?.("fixed"));

  return el("div", { className: "view view-narrow" }, [
    el("div", { className: "view-head" }, [
      el("h2", { className: "view-title", text: "Settings" }),
      el("p", { className: "view-sub", text: "Authoritative platform and execution capabilities." }),
    ]),
    panel("Runtime", null, facts),
    panel("Authoritative Capability Status", "Step 34C", capTable),
    burpAcceptance,
    vulnerableFixture,
    fixedFixture,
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
  const side = el("div", { className: "chat-sidebar" });
  const newChat = el("button", { className: "btn btn-primary", text: "+ Yeni sohbet", attrs: { type: "button" } });
  newChat.addEventListener("click", () => onNewConversation(null));
  (newChat as HTMLButtonElement).disabled = busy;
  side.appendChild(newChat);

  const addConversation = (conversation: ChatArchive["conversations"][number]) => {
    const button = el("button", {
      className: conversation.id === archive.activeId ? "chat-history-item active" : "chat-history-item",
      text: conversation.title,
      attrs: { type: "button", title: conversation.title, "aria-current": conversation.id === archive.activeId ? "page" : "false" },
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
    className: "input project-input", attrs: { type: "text", maxlength: "80", placeholder: "Proje adı", "aria-label": "Yeni proje adı" },
  }) as HTMLInputElement;
  const add = el("button", { className: "btn btn-secondary", text: "+ Proje", attrs: { type: "submit" } });
  (add as HTMLButtonElement).disabled = busy;
  const form = el("form", { className: "project-form" }, [name, add]);
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (name.value.trim()) onCreateProject(name.value.trim());
  });
  side.appendChild(form);
  side.appendChild(el("details", { className: "sidebar-tools", attrs: current === "new" ? {} : { open: "" } }, [el("summary", { text: "Araçlar ve ayarlar" }), list]));
  return side;
}

export function renderView(state: AppState, actions: ViewActions): HTMLElement {
  switch (state.view) {
    case "new": return renderNewResearch(state, actions);
    case "research": return renderResearch(state, actions);
    case "activity": return renderActivity(state);
    case "findings": return renderFindings(state);
    case "settings": return renderSettings(state, actions);
  }
}

export function mount(host: HTMLElement, node: Node): void {
  clear(host);
  host.appendChild(node);
  // The main region is the scroll container. Without this, switching from a
  // long screen to a short one leaves the new screen scrolled to its bottom.
  host.scrollTop = 0;
}
