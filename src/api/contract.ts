/**
 * The single seam between the Nova UI and the Nova engine.
 *
 * `ResearchApi` mirrors the six routes the Python loopback server already
 * exposes (bugbounty_ai/app/http_server.py), one method per route:
 *
 *   POST /api/research                        -> createResearch
 *   GET  /api/research/{id}                   -> getSnapshot
 *   GET  /api/research/{id}/activity          -> readActivity
 *   POST /api/research/{id}/start             -> startResearch
 *   POST /api/research/{id}/stop              -> stopResearch
 *   POST /api/research/{id}/emergency-stop    -> emergencyStop
 *
 * No transport lives here. There is no fetch, no XMLHttpRequest, no WebSocket,
 * no URL and no token: wiring a real client is step 8, and it will implement
 * this interface without the views changing. Until then the application runs
 * against `DisconnectedResearchApi`, which refuses every call honestly rather
 * than returning invented data.
 */
import type {
  AIBrainStatus, ActivityEvent, Backend, ResearchSnapshot, ResearchSummary,
  ScopeCardView, TaskExecuteResultView, TaskProposalView, WorkerStatusView,
} from "../types.js";
import type { ChatArchive } from "../chat_history.js";

/**
 * Every code the engine returns, copied from `_ERROR_STATUS` in
 * `bugbounty_ai/app/http_server.py`, plus one the UI owns.
 *
 * `NOT_CONNECTED` is frontend-only and means no HTTP exchange happened at all
 * -- the engine is not running, or this page is not inside the desktop
 * window. It is never produced from a response.
 */
export const BACKEND_ERROR_CODES = [
  "VALIDATION_ERROR", "BAD_JSON", "UNSUPPORTED_MEDIA_TYPE", "PAYLOAD_TOO_LARGE",
  "UNAUTHORIZED", "FORBIDDEN_ORIGIN", "FORBIDDEN_SCOPE", "UNKNOWN_SESSION", "NOT_FOUND",
  "METHOD_NOT_ALLOWED", "WORKER_BUSY", "CONFLICT", "BACKEND_UNAVAILABLE", "INTERNAL",
  "OPERATIONAL_ERROR", "APPROVAL_REQUIRED", "GATE_FAILURE", "EXECUTION_ERROR",
] as const;

export type BackendErrorCode = (typeof BACKEND_ERROR_CODES)[number];
export type ApiErrorCode = BackendErrorCode | "NOT_CONNECTED";

/**
 * The HTTP status, application error code, correlation ID, and diagnostic message.
 */
export class ApiError extends Error {
  readonly code: ApiErrorCode;
  readonly status: number | null;
  readonly correlationId: string | null;
  readonly rawMessage: string | null;

  constructor(
    code: ApiErrorCode,
    message: string,
    status: number | null = null,
    correlationId: string | null = null,
    rawMessage: string | null = null,
  ) {
    super(message);
    this.name = "ApiError";
    this.code = code;
    this.status = status;
    this.correlationId = correlationId;
    this.rawMessage = rawMessage;
  }
}

/** Operator-facing wording. One entry per code -- none invented, none merged. */
export const ERROR_MESSAGES: Readonly<Record<ApiErrorCode, string>> = {
  NOT_CONNECTED: "The Nova engine is not connected.",
  VALIDATION_ERROR: "The engine rejected this input.",
  BAD_JSON: "The request could not be read by the engine.",
  UNSUPPORTED_MEDIA_TYPE: "The engine refused the request format.",
  PAYLOAD_TOO_LARGE: "The request was too large for the engine.",
  UNAUTHORIZED: "The engine refused this request.",
  FORBIDDEN_ORIGIN: "The engine refused this request.",
  FORBIDDEN_SCOPE: "The requested target or scope is not authorised.",
  UNKNOWN_SESSION: "That research session does not exist.",
  NOT_FOUND: "The engine has no such resource.",
  METHOD_NOT_ALLOWED: "The engine does not allow that operation.",
  WORKER_BUSY: "Another research session is already running. Nova runs one at a time.",
  CONFLICT: "The session is not in a state that allows this.",
  BACKEND_UNAVAILABLE: "The requested execution backend is not available.",
  INTERNAL: "The engine failed to complete the request.",
  OPERATIONAL_ERROR: "The operation cannot proceed in the current operational state.",
  APPROVAL_REQUIRED: "Operator approval is required for this operation.",
  GATE_FAILURE: "The operation failed a security quality gate.",
  EXECUTION_ERROR: "The task execution failed in the target environment.",
};

export function isBackendErrorCode(value: unknown): value is BackendErrorCode {
  return typeof value === "string"
    && (BACKEND_ERROR_CODES as readonly string[]).includes(value);
}

/** The body of POST /api/research. Description only -- no tool, no argv. */
export interface CreateResearchInput {
  readonly target: string;
  readonly objective: string;
  readonly scope: string;
  readonly backend: Backend;
}

export interface ResearchApi {
  onTaskProgress?(callback: (event: { proposal_id: string; session_id?: string; stage: string; at_ms?: number }) => void): Promise<() => void>;
  aiStatus?(): Promise<AIBrainStatus>;
  loadChatArchive?(): Promise<ChatArchive | null>;
  saveChatArchive?(archive: ChatArchive): Promise<void>;
  exportReport?(taskId: string, conversationId: string, projectId: string, format: "markdown" | "json"): Promise<{ path: string }>;
  taskStatus?(taskId: string): Promise<TaskExecuteResultView>;
  startLocalLab?(tool?: "browser" | "burp", authBoundary?: "off" | "vulnerable" | "fixed"): Promise<{ program_url: string; target_url: string; medium: string }>;
  createResearch(input: CreateResearchInput): Promise<ResearchSummary>;
  getSnapshot(sessionId: string): Promise<ResearchSnapshot>;
  readActivity(sessionId: string, afterSeq: number, limit: number): Promise<readonly ActivityEvent[]>;
  startResearch(sessionId: string): Promise<WorkerStatusView>;
  stopResearch(sessionId: string): Promise<WorkerStatusView>;
  emergencyStop(sessionId: string): Promise<WorkerStatusView>;
  openKaliView?(sessionId: string): Promise<{ readonly status: string; readonly message: string }>;
  interpretTask?(taskText: string, sessionId?: string, conversationId?: string): Promise<TaskProposalView>;
  operatorScope?(
    proposalId: string,
    entries: readonly { value: string; in_scope: boolean; note?: string }[],
    operatorId?: string,
    conversationId?: string,
    review?: Record<string, unknown>,
  ): Promise<ScopeCardView>;
  executeTask?(
    taskText: string,
    sessionId?: string,
    capability?: string,
    approvalGranted?: boolean,
    keepVisible?: number,
    proposalId?: string,
    conversationId?: string,
    messageId?: string,
    kaliViewer?: boolean,
    viewingMode?: string,
  ): Promise<TaskExecuteResultView>;
}

const NOT_CONNECTED = "The Nova engine is not connected yet.";

/**
 * The step 7 implementation: every call fails closed.
 *
 * This is what keeps the UI honest. A stub that returned an empty snapshot
 * would let the dashboard claim "0 findings" for a session that was never
 * created; refusing instead means every panel shows a real "not connected"
 * state and no screen can display data the engine did not produce.
 */
export class DisconnectedResearchApi implements ResearchApi {
  private refuse<T>(): Promise<T> {
    return Promise.reject(new ApiError("NOT_CONNECTED", NOT_CONNECTED));
  }

  createResearch(_input: CreateResearchInput): Promise<ResearchSummary> {
    return this.refuse();
  }

  getSnapshot(_sessionId: string): Promise<ResearchSnapshot> {
    return this.refuse();
  }

  readActivity(_sessionId: string, _afterSeq: number, _limit: number): Promise<readonly ActivityEvent[]> {
    return this.refuse();
  }

  startResearch(_sessionId: string): Promise<WorkerStatusView> {
    return this.refuse();
  }

  stopResearch(_sessionId: string): Promise<WorkerStatusView> {
    return this.refuse();
  }

  emergencyStop(_sessionId: string): Promise<WorkerStatusView> {
    return this.refuse();
  }
}

export function isConnected(api: ResearchApi): boolean {
  return !(api instanceof DisconnectedResearchApi);
}
