/**
 * UI-facing types, mirrored from the Python app-layer contracts.
 *
 * These are read-only VIEW models. Every field here exists in the backend DTO
 * of the same name (bugbounty_ai/app/dto.py, bugbounty_ai/app/activity.py);
 * nothing is invented. Three omissions are deliberate:
 *
 *  * `Hypothesis.model_confidence` is NOT mirrored. The backend refuses to
 *    expose it and the UI must never present a model's own confidence as if it
 *    were evidence.
 *  * The audit hash-chain columns (`prev_hash`, `hash`) are not mirrored: they
 *    are integrity machinery, and showing them would imply a verification the
 *    UI did not perform.
 *  * No credential, token, path, argv, command or executable field exists in
 *    this module, because none exists in the backend contract either.
 */

/** SessionState values -- bugbounty_ai/control/states.py. */
export const SESSION_STATES = [
  "CREATED", "RUNNING", "PAUSED", "STOPPING", "STOPPED",
  "EMERGENCY_STOPPED", "RECOVERING", "FAILED",
] as const;
export type SessionState = (typeof SESSION_STATES)[number];

/** ResearchSubstate values -- bugbounty_ai/research/states.py. */
export const RESEARCH_SUBSTATES = [
  "SCOPING", "MODELING", "HYPOTHESIZING", "PLANNING", "EXPERIMENTING",
  "ANALYZING", "VALIDATING", "CONSOLIDATING",
  "AWAITING_APPROVAL", "BLOCKED", "EXHAUSTED",
] as const;
export type ResearchSubstate = (typeof RESEARCH_SUBSTATES)[number];

/** ExecutionBackend values -- bugbounty_ai/tools/execution_backend.py. */
export const BACKENDS = ["lab", "kali", "burp", "browser", "coordinated"] as const;
export type Backend = (typeof BACKENDS)[number];

/**
 * How a state should read to a human. Severity drives colour only; it invents
 * no state and is never persisted.
 */
export type Severity = "neutral" | "active" | "warn" | "danger" | "done";

export const SESSION_STATE_SEVERITY: Readonly<Record<SessionState, Severity>> = {
  CREATED: "neutral",
  RUNNING: "active",
  PAUSED: "warn",
  STOPPING: "warn",
  STOPPED: "done",
  RECOVERING: "warn",
  EMERGENCY_STOPPED: "danger",
  FAILED: "danger",
};

/** ResearchSummaryDTO. */
export interface ResearchSummary {
  readonly session_id: string;
  readonly session_state: string;
  readonly research_substate: string;
  readonly backend: string;
  readonly target_summary: string;
  readonly objective_summary: string;
  readonly created_at: string;
  readonly updated_at: string;
  readonly stop_reason: string | null;
}

/** AttackSurfaceItemDTO. */
export interface AttackSurfaceItem {
  readonly id: string;
  readonly kind: string;
  readonly name: string;
  readonly reference: string | null;
  readonly scope_ref: string | null;
  readonly parent_id: string | null;
  /** "same" | "cross" for a discovered endpoint; null otherwise. */
  readonly origin: string | null;
  /** True when this node was found by web discovery, not seeded from the spec. */
  readonly discovered: boolean;
}

/** A form control found on a page. Names/types are page structure, never a value. */
export interface DiscoveryFormField {
  readonly tag: string;
  readonly name: string | null;
  readonly type: string | null;
}

export interface DiscoveryForm {
  readonly action: string | null;
  readonly method: string;
  readonly fields: readonly DiscoveryFormField[];
}

/** Bounded, typed projection of a discovery artifact -- counts + refs, no body. */
export interface DiscoverySummary {
  readonly links: number;
  readonly scripts: number;
  readonly stylesheets: number;
  readonly images: number;
  readonly frames: number;
  readonly forms: number;
  readonly endpoint_candidates: number;
  readonly same_origin: number;
  readonly cross_origin: number;
  readonly endpoints: readonly string[];
  readonly forms_detail: readonly DiscoveryForm[];
}

/**
 * A web artifact (ArtifactDTO). Bounded metadata only -- there is deliberately
 * no response-body field, and no header value, cookie, credential or token.
 */
export interface Artifact {
  readonly artifact_id: string;
  readonly kind: string;                 // "http_response" | "discovery"
  readonly source_url: string;
  readonly final_url: string | null;
  readonly content_type: string | null;
  readonly status: number | null;
  readonly size: number;
  readonly truncated: boolean;
  readonly created_at: string;
  readonly discovery: DiscoverySummary | null;
}

/** HypothesisDTO -- model_confidence is absent by design. */
export interface Hypothesis {
  readonly id: string;
  readonly statement: string;
  readonly vuln_class: string;
  readonly status: string;
  readonly priority: number;
  readonly target_ref: string | null;
}

/**
 * ExperimentDTO.
 *
 * There is no `risk` column and no `result` column in the domain: the engine
 * expresses risk as the approval gate (`requires_approval`) and results as
 * Observations. The UI therefore renders those, rather than inventing fields.
 */
export interface Experiment {
  readonly id: string;
  readonly action_type: string;
  readonly status: string;
  readonly hypothesis_id: string | null;
  readonly target_ref: string | null;
  readonly tool_id: string | null;
  readonly requires_approval: boolean;
}

/** ObservationDTO -- `outcome` is the raw token, `semantics` its classification. */
export interface Observation {
  readonly id: string;
  readonly experiment_id: string;
  readonly action_type: string;
  readonly outcome: string;
  readonly semantics: string;
  readonly created_at: string;
  readonly hypothesis_id: string | null;
}

/** FindingDTO -- evidence is a count, never inlined. */
export interface Finding {
  readonly id: string;
  readonly title: string;
  readonly vuln_class: string;
  readonly status: string;
  readonly evidence_count: number;
  readonly fingerprint: string | null;
  readonly target_ref: string | null;
}

/** ResearchSnapshotDTO -- one render pass. */
export interface ResearchSnapshot {
  readonly research: ResearchSummary;
  readonly attack_surface: readonly AttackSurfaceItem[];
  readonly hypotheses: readonly Hypothesis[];
  readonly experiments: readonly Experiment[];
  readonly observations: readonly Observation[];
  readonly findings: readonly Finding[];
  readonly artifacts: readonly Artifact[];
  readonly crawl: CrawlStats;
  readonly next_action?: NextAction | null;
  readonly ai_brain?: AIBrainStatus | null;
}

/**
 * Local AI advisor status (Step 17). Local-only: `provider` is a local runtime
 * and there is no token counter, cost, usage or confidence score here. `status`
 * is a health signal, never a security state — Nova stays safe whatever the AI
 * status is.
 */
export interface AIBrainStatus {
  readonly provider: string;
  readonly model: string;
  readonly status: string;   // AVAILABLE | DISABLED | UNAVAILABLE | TIMEOUT | ...
  readonly enabled: boolean;
  readonly detail: string;
}

/** Controlled discovery-queue counts (Step 15). Real progress, never faked. */
export interface CrawlStats {
  readonly discovered: number;
  readonly queued: number;
  readonly fetched: number;
  readonly skipped: number;
  readonly cross_origin: number;
}

/**
 * Deterministic next-action decision (Step 16). A SCHEDULING order, never a
 * verdict: `priority` says why look here before there, not how dangerous.
 * There is deliberately no severity and no confidence here, and `reasons` are
 * typed reason codes from the backend, never model prose. The backend decision
 * is the single source of truth; the UI ranks nothing itself.
 */
export interface NextAction {
  readonly hypothesis_id: string;
  readonly kind: string;
  readonly vuln_class: string;
  readonly status: string;
  readonly priority: number;
  readonly depth: number;
  readonly action_type: string | null;
  readonly target_ref: string | null;
  readonly canonical_url: string | null;
  readonly reasons: readonly string[];
  readonly candidate_count: number;
}

/** ActivityEventDTO. */
export interface ActivityEvent {
  readonly seq: number;
  readonly session_id: string;
  readonly created_at: string;
  readonly actor: string;
  readonly action: string;
  readonly summary: string;
}

/** WorkerStatus -- bugbounty_ai/app/worker.py. `error_category` is a class name. */
export interface WorkerStatusView {
  readonly session_id: string | null;
  readonly running: boolean;
  readonly stop_reason: string | null;
  readonly substate: string | null;
  readonly executed: number;
  readonly finding_count: number;
  readonly error_category: string | null;
}

/** Natural-language task interpretation proposal (Step 36). */
export interface TaskPlanView {
  readonly viewing_mode?: string | null;
  readonly goal: string; readonly target: string; readonly environment: string;
  readonly required_capability: string; readonly scope: string;
  readonly expected_output: string; readonly supported: boolean; readonly source_url?: string;
}
export interface OutcomeAssessment {
  readonly status: string; readonly goal: string; readonly criteria: Readonly<Record<string, boolean>>;
  readonly limitation: string;
}

export interface TaskProposalView {
  readonly account_setup?: { readonly authentication: string; readonly accounts: readonly string[]; readonly origin: string; readonly status: string; readonly notice: string };
  readonly account_stage?: "learning" | "research";
  readonly learning_context?: {readonly target: string; readonly source_revision: string; readonly evidence_count: number};
  readonly operator_review?: Record<string, unknown>;
  readonly discovery_context?: { readonly task_id: string; readonly candidates: readonly string[] };

  readonly task_plan?: TaskPlanView;
  readonly report_reference?: { readonly task_id: string; readonly session_id: string; readonly status: string; readonly report: string; readonly summary: string };
  readonly status: string;
  readonly provider: string;
  readonly provider_status: string;
  readonly provider_note: string;
  readonly task_text: string;
  readonly capability: string | null;
  readonly target: string | null;
  readonly executable: string | null;
  readonly args: readonly string[];
  readonly execution_medium: string | null;
  readonly risk: string;
  readonly requires_approval: boolean;
  readonly explanation: string;
  readonly clarification_prompt: string | null;
  readonly proposal_id?: string;
  readonly session_draft?: string | null;
  readonly source_acquisition?: { readonly source_url: string; readonly final_url: string; readonly fetched_at: string; readonly status: string; readonly revision?: string; readonly documents?: readonly { readonly url: string; readonly final_url: string; readonly fetched_at: string; readonly content_hash: string; readonly review?: { readonly interpretation?: { readonly version: string; readonly notice: string; readonly clauses: readonly { readonly clause_id: string; readonly kind: string; readonly meaning: string; readonly operation: string; readonly condition: string | null; readonly support: string; readonly location: string; readonly exceptions: readonly string[]; readonly values: Readonly<Record<string, unknown>> }[] }; readonly facts: readonly { readonly category: string; readonly value: string | null; readonly excerpt: string; readonly location: string }[]; readonly references: readonly { readonly url: string; readonly relationship: string }[]; readonly notice: string } }[]; readonly request_constraints?: { readonly methods: readonly string[]; readonly min_interval_ms: number; readonly max_concurrent: number; readonly max_requests: number } };
  readonly candidate_policy?: { readonly fetch_timestamp?: string; readonly candidate_assets?: readonly { readonly provenance: { readonly source_id: string; readonly source_location: string; readonly bounded_supporting_excerpt: string } }[]; readonly source_url: string; readonly source_content_hash: string;
    readonly in_scope?: readonly string[]; readonly out_of_scope?: readonly string[];
    readonly testing_rules?: readonly { readonly action_or_condition: string; readonly provenance: {readonly source_id: string; readonly source_location: string; readonly bounded_supporting_excerpt: string}; readonly allowed: boolean }[] };
}

/** One asset row on the sourced scope card. */
export interface ScopeCardEntry {
  readonly value: string;
  readonly asset_type: string;
  readonly in_scope: boolean;
  readonly source_id: string;
  readonly locator: string;
}

/** The differentiated scope card returned by /api/task/operator-scope. */
export interface ScopeCardView {
  readonly proposal?: TaskProposalView;
  readonly proposal_id: string;
  readonly policy_hash: string;
  readonly lifecycle_state: string;
  readonly scope_card: {
    readonly auto_verified: readonly ScopeCardEntry[];
    readonly operator_draft: readonly ScopeCardEntry[];
    readonly ambiguous: readonly ScopeCardEntry[];
    readonly excluded: readonly ScopeCardEntry[];
  };
  readonly ambiguities: readonly string[];
  readonly conflicts: readonly string[];
}

/** Network interface info parsed from /bin/ip -brief address. */
export interface NetworkInterfaceView {
  readonly name: string;
  readonly state: string;
  readonly addresses: readonly string[];
}

/** Result of executing a visible terminal task in Kali. */
export interface TaskExecuteResultView {
  readonly learning?: {readonly target: string; readonly source_revision: string};
  readonly discovery?: { readonly candidates: readonly string[]; readonly source_revision: string; readonly unfollowed_count: number };
  readonly task_plan?: TaskPlanView;
  readonly outcome_assessment?: OutcomeAssessment;
  readonly viewer_ready_at_ms?: number;
  readonly terminal_requested_at_ms?: number;
  readonly task_id: string;
  readonly session_id: string;
  readonly capability: string;
  readonly status: string;
  readonly executable: string;
  readonly args: readonly string[];
  readonly exit_code: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly duration_ms: number;
  readonly presentation_pid: number | null;
  readonly completed_at: string;
  readonly interfaces: readonly NetworkInterfaceView[];
  readonly summary: string;
  readonly error?: string | null;
  readonly report?: string;
  readonly report_path?: string;
  readonly tool?: string;
}

/** Conversational chat message between operator and Nova security assistant. */
export interface ChatMessage {
  readonly id: string;
  readonly role: "operator" | "nova" | "system";
  readonly text: string;
  readonly timestamp: string;
  readonly proposal?: TaskProposalView | null;
  readonly proposalActionable?: boolean;
  readonly scopeCard?: ScopeCardView | null;
  readonly result?: TaskExecuteResultView | null;
  readonly isExecuting?: boolean;
  readonly isInterpreting?: boolean;
  readonly error?: string | null;
}
