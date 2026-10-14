/**
 * `ResearchApi` backed by the real Nova engine.
 *
 * One method per engine route, each one a single typed Tauri command. This is
 * the only place that knows an HTTP status exists; views receive DTOs or an
 * `ApiError` and nothing else. It holds no token, no port, no host and no URL,
 * because the bridge does not expose any of those.
 */
import type {
  AIBrainStatus, ActivityEvent, ResearchSnapshot, ResearchSummary,
  ScopeCardView, TaskExecuteResultView, TaskProposalView, WorkerStatusView,
} from "../types.js";
import {
  ApiError, ERROR_MESSAGES, isBackendErrorCode,
} from "./contract.js";
import type { CreateResearchInput, ResearchApi } from "./contract.js";
import type { ChatArchive } from "../chat_history.js";
import { persistenceBatches } from "../chat_history.js";
import {
  BridgeError, callRoute, engineReport, hasDesktopHost, listenTaskProgress,
  openKaliView as bridgeOpenKaliView,
  taskExecute as bridgeTaskExecute,
  taskInterpret as bridgeTaskInterpret,
  taskOperatorScope as bridgeTaskOperatorScope,
} from "./tauri_bridge.js";
import type { OperatorScopeEntry } from "./tauri_bridge.js";
import type { BridgeCommand, BridgeReply, ViewerReply } from "./tauri_bridge.js";

/** Read the engine's own `{"error": {"code", "message", "correlation_id"}}` envelope. */
function errorFrom(reply: BridgeReply): ApiError {
  const body = reply.body as { error?: { code?: unknown; message?: unknown; correlation_id?: unknown } } | null;
  const code = body?.error?.code;
  const rawMsg = typeof body?.error?.message === "string" ? body.error.message : null;
  const corrId = typeof body?.error?.correlation_id === "string" ? body.error.correlation_id : null;

  if (isBackendErrorCode(code)) {
    const msg = rawMsg || ERROR_MESSAGES[code];
    return new ApiError(code, msg, reply.status, corrId, rawMsg);
  }
  // A non-2xx the engine did not label. Reported as INTERNAL rather than
  // invented as a new code -- the frontend does not extend the contract.
  const defaultMsg = rawMsg || ERROR_MESSAGES.INTERNAL;
  return new ApiError("INTERNAL", defaultMsg, reply.status, corrId, rawMsg);
}

function notConnected(detail?: string): ApiError {
  return new ApiError("NOT_CONNECTED", detail ?? ERROR_MESSAGES.NOT_CONNECTED, null);
}

async function route(
  command: Exclude<BridgeCommand, "nova_engine_report">,
  args: Record<string, unknown> = {},
): Promise<unknown> {
  let reply: BridgeReply;
  try {
    reply = await callRoute(command, args);
  } catch (error) {
    // No HTTP exchange happened: the engine is down or absent.
    throw notConnected(error instanceof BridgeError ? error.message : undefined);
  }
  if (reply.status < 200 || reply.status >= 300) {
    throw errorFrom(reply);
  }
  return reply.body;
}

function requireObject(value: unknown, what: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new ApiError("INTERNAL", `The engine returned an unreadable ${what}.`, null);
  }
  return value as Record<string, unknown>;
}

/**
 * The single decode boundary between JSON and a typed DTO.
 *
 * A JSON document is `unknown` and no amount of casting makes it safe, so the
 * check is a real one: the reply must be an object carrying the field that
 * identifies its DTO, or this throws instead of handing a malformed value to
 * the views. The cast to `T` is confined to this one function.
 */
function decode<T>(value: unknown, field: string, what: string): T {
  const object = requireObject(value, what);
  if (!(field in object)) {
    throw new ApiError("INTERNAL", `The engine returned an unreadable ${what}.`, null);
  }
  return object as T;
}

export class EngineResearchApi implements ResearchApi {
  async loadChatArchive(): Promise<ChatArchive | null> {
    const body = requireObject(await route("nova_chat_load"), "chat archive");
    return body.archive === null ? null : decode<ChatArchive>(body.archive, "conversations", "chat archive");
  }

  onTaskProgress(callback: (event: { proposal_id: string; session_id?: string; stage: string; at_ms?: number }) => void): Promise<() => void> { return listenTaskProgress(callback); }

  async saveChatArchive(archive: ChatArchive): Promise<void> {
    for (const batch of persistenceBatches(archive)) await route("nova_chat_save", { archive: batch });
  }

  async startLocalLab(tool: "browser" | "burp" = "browser", authBoundary: "off" | "vulnerable" | "fixed" = "off"): Promise<{ program_url: string; target_url: string; medium: string }> {
    return decode(await route("nova_local_lab", { tool, authBoundary }), "program_url", "local lab");
  }
  /** Whether the desktop host exists at all. Not a claim about the engine. */
  static isAvailable(): boolean {
    return hasDesktopHost();
  }

  /** The engine's own account of itself: running, or why not. */
  async report(): Promise<{ running: boolean; detail: string | null }> {
    try {
      return await engineReport();
    } catch (error) {
      return {
        running: false,
        detail: error instanceof BridgeError ? error.message : ERROR_MESSAGES.NOT_CONNECTED,
      };
    }
  }

  /** GET /api/health -- unauthenticated, and says only that a server answered. */
  async health(): Promise<boolean> {
    try {
      const body = await route("nova_health");
      return requireObject(body, "health reply").status === "ok";
    } catch {
      return false;
    }
  }

  async createResearch(input: CreateResearchInput): Promise<ResearchSummary> {
    const body = await route("nova_create_research", {
      target: input.target,
      objective: input.objective,
      scope: input.scope,
    });
    return decode<ResearchSummary>(body, "session_id", "research summary");
  }

  async getSnapshot(sessionId: string): Promise<ResearchSnapshot> {
    const body = await route("nova_snapshot", { sessionId });
    return decode<ResearchSnapshot>(body, "research", "snapshot");
  }

  async readActivity(
    sessionId: string, afterSeq: number, limit: number,
  ): Promise<readonly ActivityEvent[]> {
    const body = await route("nova_activity", { sessionId, afterSeq, limit });
    const events = decode<{ events: unknown }>(body, "events", "activity page").events;
    if (!Array.isArray(events)) {
      throw new ApiError("INTERNAL", "The engine returned an unreadable activity page.", null);
    }
    return events as readonly ActivityEvent[];
  }

  async startResearch(sessionId: string): Promise<WorkerStatusView> {
    return await this.lifecycle("nova_start", sessionId);
  }

  async stopResearch(sessionId: string): Promise<WorkerStatusView> {
    return await this.lifecycle("nova_stop", sessionId);
  }

  async emergencyStop(sessionId: string): Promise<WorkerStatusView> {
    return await this.lifecycle("nova_emergency_stop", sessionId);
  }

  async openKaliView(sessionId: string): Promise<ViewerReply> {
    return await bridgeOpenKaliView(sessionId);
  }

  async interpretTask(taskText: string, sessionId?: string, conversationId?: string): Promise<TaskProposalView> {
    const reply = await bridgeTaskInterpret(taskText, sessionId, conversationId);
    if (reply.status < 200 || reply.status >= 300) {
      throw errorFrom(reply);
    }
    return decode<TaskProposalView>(reply.body, "status", "task proposal");
  }

  async executeTask(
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
  ): Promise<TaskExecuteResultView> {
    const reply = await bridgeTaskExecute(
      taskText,
      sessionId,
      capability,
      approvalGranted,
      keepVisible,
      proposalId,
      conversationId,
      messageId,
      kaliViewer,
      viewingMode,
    );
    if (reply.status < 200 || reply.status >= 300) {
      throw errorFrom(reply);
    }
    return decode<TaskExecuteResultView>(reply.body, "status", "task execute result");
  }

  async operatorScope(
    proposalId: string,
    entries: readonly OperatorScopeEntry[],
    operatorId?: string,
    conversationId?: string,
    review?: Record<string, unknown>,
  ): Promise<ScopeCardView> {
    const reply = await bridgeTaskOperatorScope(proposalId, entries, operatorId, conversationId, review);
    if (reply.status < 200 || reply.status >= 300) {
      throw errorFrom(reply);
    }
    return decode<ScopeCardView>(reply.body, "proposal_id", "scope card");
  }

  async aiStatus(): Promise<AIBrainStatus> {
    return decode(await route("nova_ai_status"), "status", "AI advisor status");
  }

  async exportReport(taskId: string, conversationId: string, projectId: string, format: "markdown" | "json"): Promise<{ path: string }> {
    return decode(await route("nova_export_report", {taskId, conversationId, projectId, format}), "path", "report export");
  }

  async taskStatus(taskId: string): Promise<TaskExecuteResultView> {
    return decode<TaskExecuteResultView>(await route("task_status", { taskId }), "status", "task result");
  }

  private async lifecycle(
    command: "nova_start" | "nova_stop" | "nova_emergency_stop",
    sessionId: string,
  ): Promise<WorkerStatusView> {
    const body = await route(command, { sessionId });
    return decode<WorkerStatusView>(body, "running", "worker status");
  }
}
