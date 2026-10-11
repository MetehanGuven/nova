/**
 * The ONLY module in the frontend that touches Tauri.
 *
 * Everything the UI can ask the engine for is a named command implemented in
 * Rust (`src-tauri/src/lib.rs`). This module cannot construct a URL, a header,
 * a host, a port or an HTTP method, because none of those are parameters of
 * any command: it passes typed arguments and receives a status plus a decoded
 * JSON body.
 *
 * The launch token does not exist on this side of the boundary. Rust reads it
 * from the engine's handshake pipe and writes it into request headers there.
 * No command returns it, so there is nothing here to store, log or leak --
 * which is why this file has no storage access of any kind.
 */

/** One engine reply. `status` is HTTP; the application code lives in `body`. */
export interface BridgeReply {
  readonly status: number;
  readonly body: unknown;
}

export interface EngineReport {
  readonly running: boolean;
  readonly detail: string | null;
}

/** The exact set of commands Rust exposes. Nothing else is callable. */
export type BridgeCommand =
  | "nova_engine_report"
  | "nova_health"
  | "nova_chat_load"
  | "nova_chat_save"
  | "nova_export_report"
  | "nova_local_lab"
  | "nova_ai_status"
  | "task_status"
  | "nova_create_research"
  | "nova_snapshot"
  | "nova_start"
  | "nova_stop"
  | "nova_emergency_stop"
  | "nova_activity";

type Invoke = (command: string, args?: Record<string, unknown>) => Promise<unknown>;

interface TauriGlobal {
  readonly core?: { readonly invoke?: Invoke };
  readonly event?: { listen: (name: string, callback: (event: { payload: TaskProgress }) => void) => Promise<() => void> };
}

/** Thrown when the desktop host is absent or a command itself failed. */
export class BridgeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BridgeError";
  }
}

function resolveInvoke(): Invoke | null {
  const host = (globalThis as { __TAURI__?: TauriGlobal }).__TAURI__;
  const found = host?.core?.invoke;
  return typeof found === "function" ? found : null;
}

/** True when the page is running inside the Nova desktop window. */
export function hasDesktopHost(): boolean {
  return resolveInvoke() !== null;
}

export async function callCommand(
  command: BridgeCommand,
  args: Record<string, unknown> = {},
): Promise<unknown> {
  const invoke = resolveInvoke();
  if (invoke === null) {
    throw new BridgeError("This page is not running inside the Nova desktop window.");
  }
  try {
    return await invoke(command, args);
  } catch (error) {
    // A command rejects with an operator-facing string built in Rust. It never
    // carries a token, a path or a traceback.
    throw new BridgeError(typeof error === "string" ? error : "The Nova engine could not be reached.");
  }
}

export async function engineReport(): Promise<EngineReport> {
  const raw = await callCommand("nova_engine_report");
  const value = raw as { running?: unknown; detail?: unknown };
  return {
    running: value.running === true,
    detail: typeof value.detail === "string" ? value.detail : null,
  };
}

export async function callRoute(
  command: Exclude<BridgeCommand, "nova_engine_report">,
  args: Record<string, unknown> = {},
): Promise<BridgeReply> {
  const raw = await callCommand(command, args);
  const value = raw as { status?: unknown; body?: unknown };
  if (typeof value.status !== "number") {
    throw new BridgeError("The Nova engine sent an unreadable reply.");
  }
  return { status: value.status, body: value.body };
}

export interface ViewerReply {
  readonly status: string;
  readonly message: string;
}

export async function openKaliView(sessionId: string): Promise<ViewerReply> {
  const invoke = resolveInvoke();
  if (invoke === null) {
    throw new BridgeError('This page is not running inside the Nova desktop window.');
  }
  try {
    const raw = await invoke('open_kali_view', { sessionId });
    const val = raw as { status?: unknown; message?: unknown };
    return {
      status: typeof val.status === 'string' ? val.status : 'VIEWER_READY',
      message: typeof val.message === 'string' ? val.message : 'Kali viewer opened and authenticated.',
    };
  } catch (error) {
    throw new BridgeError(typeof error === 'string' ? error : 'The Kali viewer could not be opened.');
  }
}

export async function taskInterpret(taskText: string, sessionId?: string, conversationId?: string): Promise<BridgeReply> {
  const invoke = resolveInvoke();
  if (invoke === null) {
    throw new BridgeError("This page is not running inside the Nova desktop window.");
  }
  try {
    const raw = await invoke("task_interpret", { taskText, sessionId, conversationId });
    const value = raw as { status?: unknown; body?: unknown };
    if (typeof value.status !== "number") {
      throw new BridgeError("The Nova engine sent an unreadable reply.");
    }
    return { status: value.status, body: value.body };
  } catch (error) {
    throw new BridgeError(typeof error === "string" ? error : error instanceof Error ? error.message : "The task interpretation request failed.");
  }
}

export async function taskExecute(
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
): Promise<BridgeReply> {
  const invoke = resolveInvoke();
  if (invoke === null) {
    throw new BridgeError("This page is not running inside the Nova desktop window.");
  }
  try {
    const raw = await invoke("task_execute", {
      taskText,
      sessionId: sessionId ?? null,
      capability: capability ?? "system.network_summary",
      approvalGranted: approvalGranted ?? false,
      proposalId: proposalId ?? null,
      keepVisible: keepVisible ?? 120,
      conversationId: conversationId ?? null,
      messageId: messageId ?? null,
      kaliViewer: kaliViewer ?? false,
      viewingMode,
    });
    const value = raw as { status?: unknown; body?: unknown };
    if (typeof value.status !== "number") {
      throw new BridgeError("The Nova engine sent an unreadable reply.");
    }
    return { status: value.status, body: value.body };
  } catch (error) {
    throw new BridgeError(typeof error === "string" ? error : error instanceof Error ? error.message : "The task execution request failed.");
  }
}

export interface OperatorScopeEntry { readonly value: string; readonly in_scope: boolean; readonly note?: string }

export async function taskOperatorScope(
  proposalId: string,
  entries: readonly OperatorScopeEntry[],
  operatorId?: string,
  conversationId?: string,
  review?: Record<string, unknown>,
): Promise<BridgeReply> {
  const invoke = resolveInvoke();
  if (invoke === null) {
    throw new BridgeError("This page is not running inside the Nova desktop window.");
  }
  try {
    const raw = await invoke("task_operator_scope", {
      proposalId,
      entries: entries.map(e => ({ value: e.value, in_scope: e.in_scope, note: e.note ?? "" })),
      operatorId: operatorId ?? null,
      conversationId: conversationId ?? null,
      review: review ?? null,
    });
    const value = raw as { status?: unknown; body?: unknown };
    if (typeof value.status !== "number") {
      throw new BridgeError("The Nova engine sent an unreadable reply.");
    }
    return { status: value.status, body: value.body };
  } catch (error) {
    throw new BridgeError(typeof error === "string" ? error : error instanceof Error ? error.message : "The operator scope request failed.");
  }
}

export interface TaskProgress { readonly proposal_id: string; readonly session_id?: string; readonly stage: string; readonly at_ms?: number }
export async function listenTaskProgress(callback: (progress: TaskProgress) => void): Promise<() => void> {
  const host = (globalThis as { __TAURI__?: TauriGlobal }).__TAURI__;
  return host?.event ? host.event.listen("NOVA_TASK_PROGRESS", event => callback(event.payload)) : () => {};
}
