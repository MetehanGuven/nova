/**
 * Application controller: state, navigation, engine calls and the activity tail.
 *
 * It owns one immutable `AppState` and re-renders on change. Every engine call
 * goes through `ResearchApi`; when a call fails the UI reports the failure and
 * keeps whatever it last genuinely knew. Nothing here fabricates a session,
 * a status, an event or a finding, and no screen shows "connected" unless the
 * engine answered.
 */
import { ApiError, ERROR_MESSAGES } from "./api/contract.js";
import type { CreateResearchInput, ResearchApi } from "./api/contract.js";
import { EngineResearchApi } from "./api/engine.js";
import { emptyArchive, newConversation } from "./chat_history.js";
import type { ChatArchive } from "./chat_history.js";
import { confirmDangerous } from "./ui/dialog.js";
import { EMPTY_DRAFT, EMPTY_TASK_STATE, mount, renderNav, renderView } from "./ui/views.js";
import type { AppState, Draft, Notice, ViewActions, ViewId } from "./ui/views.js";
import type { ActivityEvent, ChatMessage, ResearchSnapshot, TaskProposalView } from "./types.js";

const EMERGENCY_DIALOG = {
  title: "Emergency Stop",
  body: [
    "This will immediately request Nova's emergency-stop state transition.",
    "The engine latches an out-of-band kill switch and halts at its next safe boundary. Clearing it afterwards is a deliberate, separate action.",
  ],
  confirmLabel: "Emergency Stop",
  cancelLabel: "Cancel",
} as const;

/** How often the activity tail and the snapshot are refreshed while running. */
const POLL_INTERVAL_MS = 1500;
/** Upper bound on one activity page. The engine clamps its own range too. */
const ACTIVITY_PAGE = 200;
/** States in which there is still something to watch. */
const LIVE_STATES = new Set(["RUNNING", "STOPPING", "RECOVERING"]);

export class NovaApp {
  private state: AppState;
  private archive: ChatArchive;
  private historyReady = false;
  private localLabPreparing = false;
  private historyLoading: Promise<void> | null = null;
  private historyQueue: Promise<void> = Promise.resolve();
  private historyError: string | null = null;
  private unlistenTaskProgress: (() => void) | null = null;
  private disposed = false;
  private pollTimer: number | null = null;
  /** Exclusive: a slow tick must not overlap the next one. */
  private polling = false;
  /** The activity cursor. Sent as `after_seq`; never reset to 0 mid-session. */
  private lastSeq = 0;
  private taskActivitySession: string | null = null;

  constructor(
    private readonly api: ResearchApi,
    private readonly navHost: HTMLElement,
    private readonly viewHost: HTMLElement,
    private readonly connectionLabel: HTMLElement,
  ) {
    this.archive = emptyArchive(EMPTY_TASK_STATE);
    this.historyReady = typeof api.loadChatArchive !== "function";
    const active = this.archive.conversations.find((c) => c.id === this.archive.activeId);
    this.state = {
      view: "new",
      snapshot: null,
      activity: [],
      connected: false,
      engineDetail: null,
      notice: null,
      draft: EMPTY_DRAFT,
      taskState: active?.taskState ?? EMPTY_TASK_STATE,
      chatArchive: this.archive,
    };
  }

  /** Render immediately, then ask the engine what it actually is. */
  start(): void {
    this.render();
    if (this.api.onTaskProgress) void this.api.onTaskProgress(event => this.taskProgress(event)).then(unlisten => {
      if (this.disposed) unlisten(); else this.unlistenTaskProgress = unlisten;
    });
    void this.refreshConnection();
  }

  /** Release the timer. Called when the window goes away. */
  dispose(): void {
    this.disposed = true;
    this.unlistenTaskProgress?.();
    this.stopPolling();
  }

  private get sessionId(): string | null {
    return this.state.snapshot?.research.session_id ?? null;
  }

  private update(patch: Partial<AppState>): void {
    this.state = { ...this.state, ...patch };
    if (patch.taskState) {
      const current = this.archive.conversations.find((c) => c.id === this.archive.activeId);
      if (current) {
        const changed = {
          ...current,
          title: patch.taskState.messages?.find(m => m.role === "operator")?.text.slice(0, 64) || current.title,
          updatedAt: new Date().toISOString(),
          taskState: patch.taskState,
        };
        this.archive = {
          ...this.archive,
          conversations: this.archive.conversations.map((c) => c.id === current.id ? changed : c),
        };
        this.state = { ...this.state, chatArchive: this.archive };
        this.persistHistory();
      }
    }
    this.render();
  }

  private newChat(projectId: string | null): void {
    if (!this.historyReady) return;
    if (this.state.taskState?.isInterpreting || this.state.taskState?.isExecuting) return;
    this.stopPolling();
    this.lastSeq = 0;
    const conversation = newConversation(projectId, EMPTY_TASK_STATE);
    this.archive = {
      ...this.archive,
      conversations: [...this.archive.conversations, conversation],
      activeId: conversation.id,
    };
    this.update({ view: "new", snapshot: null, activity: [], taskState: conversation.taskState, chatArchive: this.archive, notice: null });
  }

  private selectChat(id: string): void {
    if (!this.historyReady) return;
    if (this.state.taskState?.isInterpreting || this.state.taskState?.isExecuting) return;
    const conversation = this.archive.conversations.find((c) => c.id === id);
    if (!conversation) return;
    this.stopPolling();
    this.lastSeq = 0;
    this.archive = { ...this.archive, activeId: id };
    this.persistHistory();
    this.state = { ...this.state, view: "new", snapshot: null, activity: [], taskState: conversation.taskState,
      chatArchive: this.archive, notice: null };
    this.render();
    void this.restoreConversationSnapshot(conversation.id, conversation.taskState.result?.session_id);
  }

  private async restoreConversationSnapshot(conversationId: string, sessionId?: string): Promise<void> {
    if (!sessionId) return;
    try {
      const [snapshot, events] = await Promise.all([this.api.getSnapshot(sessionId), this.api.readActivity(sessionId, 0, ACTIVITY_PAGE)]);
      if (this.archive.activeId === conversationId) this.update({ snapshot, taskState: { ...this.state.taskState ?? EMPTY_TASK_STATE, liveEvents: events } });
    } catch { /* Historical messages remain available if the session cannot be loaded. */ }
  }

  private createProject(name: string): void {
    if (!this.historyReady) return;
    if (this.state.taskState?.isInterpreting || this.state.taskState?.isExecuting) return;
    const project = { id: crypto.randomUUID(), name: name.slice(0, 80) };
    this.archive = { ...this.archive, projects: [...this.archive.projects, project] };
    this.newChat(project.id);
  }

  private navigate(view: ViewId): void {
    // A notice belongs to the action that produced it, not to the next screen.
    // The draft is NOT cleared: leaving a half-filled form to check another
    // screen must not throw the operator's typing away.
    this.update({ view, notice: null });
  }

  /**
   * Record a keystroke without re-rendering.
   *
   * The DOM already shows the character; re-rendering here would rebuild the
   * input and move the caret to the end on every key press.
   */
  private remember(draft: Draft): void {
    this.state = { ...this.state, draft };
  }

  private render(): void {
    const focused = document.activeElement;
    const composerFocused = focused?.id === "task-text-input";
    const selection = composerFocused && focused instanceof HTMLTextAreaElement ? [focused.selectionStart, focused.selectionEnd] : null;
    const oldThread = this.viewHost.querySelector<HTMLElement>(".chat-thread");
    const oldCid = this.viewHost.dataset.conversationId;
    const sameChat = oldCid === this.archive.activeId;
    const pinned = !oldThread || oldThread.scrollHeight - oldThread.scrollTop - oldThread.clientHeight < 60;
    const position = oldThread?.scrollTop ?? 0;
    const expanded = new Map<string, boolean>();
    this.viewHost.querySelectorAll<HTMLElement>("[data-message-id]").forEach(row => row.querySelectorAll<HTMLDetailsElement>("details").forEach((detail, index) => expanded.set(`${row.dataset.messageId}:${index}`, detail.open)));
    const actions: ViewActions = {
      onCreate: (input) => void this.create(input),
      onDraftChange: (draft) => this.remember(draft),
      onStart: () => void this.startResearch(),
      onStop: () => void this.stop(),
      onEmergencyStop: () => void this.emergencyStop(),
      onRetryConnection: () => void this.refreshConnection(),
      onOpenKaliView: (sessionId) => void this.openKaliView(sessionId),
      onTaskTextChange: (text) => this.onTaskTextChange(text),
      onInterpretTask: (text) => void this.onInterpretTask(text),
      onExportReport: (taskId, format) => void this.exportReport(taskId, format),
      onExecuteTask: (proposal) => void this.onExecuteTask(proposal),
      onOperatorScope: (proposalId, entries, review) => void this.onOperatorScope(proposalId, entries, review),
      onClearTask: () => this.onClearTask(),
      onLocalLab: () => void this.localLab(),
      onKaliLab: () => void this.localLab("burp"),
      onAuthBoundaryLab: (variant) => void this.localLab("browser", variant),
    };
    mount(this.navHost, renderNav(
      this.state.view, (id) => this.navigate(id), this.archive,
      Boolean(this.state.taskState?.isInterpreting || this.state.taskState?.isExecuting),
      (id) => this.selectChat(id), (projectId) => this.newChat(projectId),
      (name) => this.createProject(name),
    ));
    mount(this.viewHost, renderView(this.state, actions));
    this.viewHost.dataset.conversationId = this.archive.activeId;
    if (sameChat) this.viewHost.querySelectorAll<HTMLElement>("[data-message-id]").forEach(row => row.querySelectorAll<HTMLDetailsElement>("details").forEach((detail, index) => {
      const open = expanded.get(`${row.dataset.messageId}:${index}`); if (open !== undefined) detail.open = open;
    }));
    const newThread = this.viewHost.querySelector<HTMLElement>(".chat-thread");
    if (newThread) newThread.scrollTop = !sameChat || pinned ? newThread.scrollHeight : position;
    if (composerFocused) {
      const input = this.viewHost.querySelector<HTMLTextAreaElement>("#task-text-input");
      input?.focus({ preventScroll: true });
      if (selection) input?.setSelectionRange(selection[0], selection[1]);
    }
    this.connectionLabel.dataset.state = this.state.connected ? "ready" : "disconnected";
    this.connectionLabel.textContent = this.state.connected
      ? "LOCAL / READY"
      : "LOCAL / DISCONNECTED";
  }

  private async openKaliView(requestedSessionId?: string): Promise<void> {
    const sessionId = requestedSessionId ?? this.state.taskState?.result?.session_id ?? this.sessionId;
    if (!sessionId) {
      this.update({
        notice: {
          kind: 'error',
          title: 'VIEWER_BACKEND_START_FAILED',
          detail: 'No active research session.',
        },
      });
      return;
    }

    try {
      if (typeof this.api.openKaliView === 'function') {
        const reply = await this.api.openKaliView(sessionId);
        this.update({
          notice: {
            kind: 'ok',
            title: reply.status || 'VIEWER_READY',
            detail: reply.message || 'Kali viewer opened and authenticated.',
          },
        });
      } else {
        this.update({
          notice: {
            kind: 'error',
            title: 'VIEWER_WINDOW_CREATE_FAILED',
            detail: 'Kali viewer requires the native Nova desktop host.',
          },
        });
      }
    } catch (err: unknown) {
      const errStr = err instanceof Error ? err.message : String(err);
      const category = errStr.split(':')[0].trim();
      const title = category.startsWith('VIEWER_') ? category : 'VIEWER_WINDOW_CREATE_FAILED';
      const stageMatch = errStr.match(/\[last_stage:\s*([a-zA-Z0-9_.]+)\]/);
      const stageText = stageMatch ? ` (last_stage: ${stageMatch[1]})` : '';

      this.update({
        notice: {
          kind: 'error',
          title,
          detail: `${errStr}${stageText}`,
        },
      });
    }
  }

  // --- natural-language terminal task execution ---------------------------

  private onTaskTextChange(text: string): void {
    const current = this.state.taskState ?? EMPTY_TASK_STATE;
    this.state = {
      ...this.state,
      taskState: {
        ...current,
        taskText: text,
      },
    };
  }

  private async onOperatorScope(
    proposalId: string,
    entries: readonly { value: string; in_scope: boolean }[],
    review?: Record<string, unknown>,
  ): Promise<void> {
    const current = this.state.taskState ?? EMPTY_TASK_STATE;
    if (current.isInterpreting || current.isExecuting || typeof this.api.operatorScope !== "function") return;
    try {
      const card = await this.api.operatorScope(proposalId, entries, undefined, this.archive.activeId, review);
      // The scope changed -> the policy hash changed. This card is the current
      // proposal review; its button requires a fresh explicit click. Historical
      // messages remain non-actionable after a restart.
      const messages = (current.messages ?? []).map((m) =>
        m.proposal?.proposal_id === proposalId
          ? { ...m, scopeCard: card, proposal: card.proposal ?? m.proposal,
              proposalActionable: (card.proposal ?? m.proposal).status === "PROPOSED" && !m.result,
              text: "Kapsam güncellendi. Güncel kaynaklı kapsamı inceleyip açıkça yeniden onaylayın." }
          : m);
      this.update({ taskState: { ...current, error: null, messages } });
      await this.flushHistory();
    } catch (err: unknown) {
      const errStr = err instanceof Error ? err.message : String(err);
      const now = this.state.taskState ?? current;
      this.update({ taskState: { ...now, error: errStr,
        messages: now.messages?.map((m) => m.proposal?.proposal_id === proposalId
          ? { ...m, proposalActionable: false, text: "Kapsam değişikliği reddedildi. Yeni bir kaynak incelemesi isteyin." }
          : m) } });
      await this.flushHistory();
    }
  }

  private onClearTask(): void {
    const current = this.state.taskState ?? EMPTY_TASK_STATE;
    this.update({ taskState: {
      ...current, taskText: "", proposal: null, result: null, error: null,
      isInterpreting: false, isExecuting: false,
      messages: current.messages?.map((m) => ({ ...m, proposalActionable: false })),
    } });
  }

  private async onInterpretTask(text: string): Promise<void> {
    if (!this.historyReady || !text.trim() || this.state.taskState?.isInterpreting || this.state.taskState?.isExecuting) {
      return;
    }
    const current = this.state.taskState ?? EMPTY_TASK_STATE;
    const nowStr = new Date().toLocaleTimeString();
    const userMsg: ChatMessage = {
      id: `msg-${Date.now()}-user`,
      role: "operator",
      text: text.trim(),
      timestamp: nowStr,
    };
    const assistantMsgId = `msg-${Date.now() + 1}-nova`;
    const assistantPlaceholder: ChatMessage = {
      id: assistantMsgId,
      role: "nova",
      text: "Göreviniz inceleniyor, yetki ve güvenlik kontrolleri değerlendiriliyor...",
      timestamp: nowStr,
      isInterpreting: true,
    };
    const baseMessages = current.messages ?? EMPTY_TASK_STATE.messages ?? [];
    const pendingMessages = [...baseMessages, userMsg, assistantPlaceholder];

    this.update({
      taskState: {
        ...current,
        taskText: text,
        isInterpreting: true,
        error: null,
        proposal: null,
        result: null,
        messages: pendingMessages,
      },
    });

    try {
      await this.flushHistory();
      if (typeof this.api.interpretTask === "function") {
        // A chat task is not bound to the dashboard's last research session.
        // The server binds the approved proposal to the session it provisions.
        const proposal = await this.api.interpretTask(text.trim(), undefined, this.archive.activeId);
        const resolvedMessages = (this.state.taskState?.messages ?? pendingMessages).map((m) => {
          if (m.id === assistantMsgId) {
            return {
              ...m,
              text: proposal.status === 'PROPOSED'
                ? "Görevinizi inceledim. Onay vermeniz durumunda aşağıdaki eylem başlatılacaktır:"
                : (proposal.explanation || "Göreviniz değerlendirildi."),
              isInterpreting: false,
              proposal,
              proposalActionable: proposal.status === "PROPOSED",
            };
          }
          return m;
        });

        this.update({
          taskState: {
            ...this.state.taskState ?? current,
            isInterpreting: false,
            proposal,
            error: null,
            messages: resolvedMessages,
          },
        });
        await this.flushHistory();
      } else {
        throw new Error("Task interpretation is not supported by the current API.");
      }
    } catch (err: unknown) {
      const errStr = err instanceof Error ? err.message : String(err);
      const failedMessages = (this.state.taskState?.messages ?? pendingMessages).map((m) => {
        if (m.id === assistantMsgId) {
          return {
            ...m,
            text: "Görev yorumlanırken bir hata oluştu.",
            isInterpreting: false,
            error: `Interpretation failed: ${errStr}`,
          };
        }
        return m;
      });
      this.update({
        taskState: {
          ...this.state.taskState ?? current,
          isInterpreting: false,
          error: `Interpretation failed: ${errStr}`,
          messages: failedMessages,
        },
      });
    }
  }

  private taskProgress(event: { proposal_id: string; session_id?: string; stage: string; at_ms?: number }): void {
    if (!this.state.taskState?.isExecuting) return;
    const labels: Record<string, string> = {
      VIEWER_STARTING: "Kali Viewer açılıyor; canlı görüntü hazır olmadan terminal başlamayacak.",
      SESSION_PREPARED: "Oturum hazırlandı; Viewer'ın gerçek ilk karesi bekleniyor.",
      VIEWER_READY: "Kali Viewer’da canlı görüntü hazır. Terminal henüz başlatılmadı.",
      GUEST_START_REQUESTED: "Canlı görüntü hazır. Onaylı Kali işi başlatılıyor.",
    };
    const text = labels[event.stage];
    if (!text) return;
    const current = this.state.taskState;
    if (!current.messages?.some(m => m.proposal?.proposal_id === event.proposal_id && m.isExecuting)) return;
    const bridgeEvents = [...(current.bridgeEvents ?? []), { proposal_id: event.proposal_id, session_id: event.session_id, stage: event.stage, at_ms: event.at_ms ?? Date.now() }];
    this.update({ taskState: { ...current, executionPhase: text, bridgeEvents, messages: current.messages.map(m =>
      m.proposal?.proposal_id === event.proposal_id ? { ...m, text } : m) } });
    if (event.session_id && this.taskActivitySession !== event.session_id) void this.followTaskActivity(event.session_id);
  }

  private async followTaskActivity(sessionId: string): Promise<void> {
    this.taskActivitySession = sessionId;
    let cursor = 0;
    try {
      while (!this.disposed && this.taskActivitySession === sessionId) {
        const page = await this.api.readActivity(sessionId, cursor, ACTIVITY_PAGE);
        if (page.length) {
          cursor = page[page.length - 1].seq;
          const state = this.state.taskState;
          if (state && this.taskActivitySession === sessionId) this.update({ taskState: { ...state, liveEvents: [...(state.liveEvents ?? []), ...page].slice(-ACTIVITY_PAGE) } });
        }
        if (!this.state.taskState?.isExecuting) break;
        await new Promise(resolve => setTimeout(resolve, 600));
      }
    } catch {
      const state = this.state.taskState;
      if (state?.isExecuting) this.update({ taskState: { ...state, executionPhase: "Canlı olay bağlantısı kesildi; yürütme durumu sunucudan doğrulanıyor." } });
    } finally {
      if (this.taskActivitySession === sessionId) this.taskActivitySession = null;
    }
  }

  private async exportReport(taskId: string, format: "markdown" | "json"): Promise<void> {
    const conversation = this.archive.conversations.find(c => c.id === this.archive.activeId);
    try {
      if (!conversation?.projectId || !this.api.exportReport) throw new Error("Proje raporu dışa aktarımı kullanılamıyor.");
      const reply = await this.api.exportReport(taskId, conversation.id, conversation.projectId, format);
      this.update({notice: {kind:"ok", title:"Redakte rapor kaydedildi", detail:reply.path}});
    } catch (error) {
      this.update({notice: {kind:"error", title:"Rapor dışa aktarılamadı", detail:error instanceof Error ? error.message : "Export failed"}});
    }
  }

  private async onExecuteTask(proposal: TaskProposalView): Promise<void> {
    if (!this.historyReady || this.state.taskState?.isExecuting || this.state.taskState?.isInterpreting) return;
    if (!proposal.proposal_id || !this.state.taskState?.messages?.some(
      m => m.proposalActionable && m.proposal?.proposal_id === proposal.proposal_id)) return;
    if (!proposal.capability) {
      const current = this.state.taskState ?? EMPTY_TASK_STATE;
      this.update({
        taskState: {
          ...current,
          error: "No executable capability found in proposal.",
        },
      });
      return;
    }

    const current = this.state.taskState ?? EMPTY_TASK_STATE;
    const currentMessages = (current.messages ?? EMPTY_TASK_STATE.messages ?? []).map((m) => {
      if (m.proposal?.proposal_id === proposal.proposal_id) {
        return {
          ...m,
          isExecuting: true,
          text: proposal.capability === "system.network_summary" ? "Kali Viewer açılıyor; terminal henüz başlamadı." : "Onaylanan yerel araştırma hazırlanıyor.",
          proposalActionable: false,
          error: null,
        };
      }
      return m;
    });

    this.update({
      taskState: {
        ...current,
        isExecuting: true,
        executionPhase: proposal.capability === "system.network_summary" ? "Canlı görüntü bekleniyor; terminal henüz başlamadı." : "Yerel araştırma hazırlanıyor.",
        error: null,
        result: null,
        liveEvents: [], bridgeEvents: [],
        messages: currentMessages,
      },
    });

    try {
      await this.flushHistory();
      if (typeof this.api.executeTask === "function") {
        let result = await this.api.executeTask(
          proposal.task_text,
          undefined,
          proposal.capability,
          true,
          120,
          proposal.proposal_id,
          this.archive.activeId,
          currentMessages.find(m => m.proposal?.proposal_id === proposal.proposal_id)?.id,
          proposal.task_plan?.environment === "KALI" && proposal.task_plan?.viewing_mode !== "HEADLESS_RESEARCH_V1",
          proposal.task_plan?.viewing_mode ?? undefined,
        );
        if (result.status === "RUNNING") {
          this.update({ taskState: { ...this.state.taskState ?? current, result,
            messages: currentMessages.map(m => m.proposal?.proposal_id === proposal.proposal_id ? { ...m, result, text: result.summary } : m) } });
          await this.flushHistory();
          if (!this.api.taskStatus) throw new Error("Durable task status is unavailable.");
          while (result.status === "RUNNING") {
            await new Promise(resolve => setTimeout(resolve, 600));
            result = await this.api.taskStatus(result.task_id);
          }
        }
        let snapshot = this.state.snapshot;
        if (result.session_id && result.session_id !== this.sessionId) {
          try {
            snapshot = await this.api.getSnapshot(result.session_id);
          } catch (_) {}
        }
        const completedMessages = (this.state.taskState?.messages ?? currentMessages).map((m) => {
          if (m.proposal?.proposal_id === proposal.proposal_id) {
            return {
              ...m,
              isExecuting: false,
              proposalActionable: false,
              result,
              text: result.summary ? `${result.summary}\n\nDetaylar aşağıda gösterilmektedir.` : m.text,
              error: result.status === 'COMPLETED' ? null : (result.error ?? result.stderr ?? "Execution failed"),
            };
          }
          return m;
        });

        this.update({
          ...(snapshot ? { snapshot } : {}),
          taskState: {
            ...this.state.taskState ?? current,
            isExecuting: false,
            result,
            error: result.status === 'COMPLETED' ? null : (result.error ?? result.stderr ?? "Execution failed"),
            messages: completedMessages,
          },
          notice: {
            kind: result.status === 'COMPLETED' ? "ok" : "error",
            title: `Task ${result.status}`,
            detail: `${result.capability}: ${result.summary}`,
          },
        });
        await this.flushHistory();
        if (!(this.api instanceof EngineResearchApi) && result.status === "COMPLETED" && result.capability === "system.network_summary"
            && result.session_id && typeof this.api.openKaliView === "function") {
          // Open the returned task's session while its qterminal is retained.
          void this.openKaliView(result.session_id);
        }
      } else {
        throw new Error("Task execution is not supported by the current API.");
      }
    } catch (err: unknown) {
      let code = "EXECUTION_ERROR";
      let detail = "The task execution request failed.";
      let corrId: string | null = null;
      if (err instanceof ApiError) {
        code = err.code;
        detail = err.rawMessage || err.message;
        corrId = err.correlationId;
      } else if (err instanceof Error) {
        detail = err.message;
      }
      const title = corrId ? `${code} [${corrId}]` : code;
      const errMessages = (this.state.taskState?.messages ?? currentMessages).map((m) => {
        if (m.proposal?.proposal_id === proposal.proposal_id) {
          return {
            ...m,
            isExecuting: false,
            error: `Execution failed: ${detail}`,
          };
        }
        return m;
      });

      this.update({
        taskState: {
          ...this.state.taskState ?? current,
          isExecuting: false,
          error: `Execution failed: ${detail}`,
          messages: errMessages,
        },
        notice: {
          kind: "error",
          title,
          detail: corrId ? `${detail} (Correlation ID: ${corrId})` : detail,
        },
      });
    }
  }

  // --- connection ---------------------------------------------------------

  private async localLab(tool: "browser" | "burp" = "browser", authBoundary: "off" | "vulnerable" | "fixed" = "off"): Promise<void> {
    if (!this.historyReady || !this.api.startLocalLab || this.state.taskState?.isExecuting || this.localLabPreparing) return;
    this.localLabPreparing = true;
    try {
      const lab = await this.api.startLocalLab(tool, authBoundary);
      this.createProject(`Yerel araştırma ${new Date().toLocaleTimeString("tr-TR")}`);
      await this.onInterpretTask(`Programı incele ve yerel araştırma raporu hazırla: ${lab.program_url}`);
    } catch (error) { this.update({ notice: this.noticeFor(error, "Local lab") }); }
    finally { this.localLabPreparing = false; }
  }

  private persistHistory(): void {
    if (!this.historyReady || !this.api.saveChatArchive) return;
    const archive = this.archive;
    this.historyQueue = this.historyQueue.then(async () => {
      await this.api.saveChatArchive!(archive);
      this.historyError = null;
    }).catch(error => {
      this.historyError = error instanceof Error ? error.message : "SQLite history save failed.";
      this.state = { ...this.state, notice: { kind: "error", title: "Geçmiş kaydedilemedi", detail: this.historyError } };
      this.render();
    });
  }

  async flushHistory(): Promise<void> {
    await this.historyQueue;
    if (this.historyError) throw new Error(this.historyError);
  }

  private async initializeHistory(): Promise<void> {
    if (this.historyReady) return;
    if (this.historyLoading) return this.historyLoading;
    this.historyLoading = this.loadHistoryOnce();
    try { await this.historyLoading; } finally { this.historyLoading = null; }
  }

  private async loadHistoryOnce(): Promise<void> {
    const restored = await this.api.loadChatArchive!();
    if (restored) this.archive = restored;
    const active = this.archive.conversations.find(c => c.id === this.archive.activeId);
    this.state = { ...this.state, chatArchive: this.archive, taskState: active?.taskState ?? EMPTY_TASK_STATE };
    this.historyReady = true;
    if (active) void this.restoreConversationSnapshot(active.id, active.taskState.result?.session_id);
    // Remove the obsolete placeholder cache; it is never treated as history.
    try { localStorage.removeItem("nova.chat.v1"); } catch { /* Storage may be unavailable. */ }
    if (!restored) { this.persistHistory(); await this.flushHistory(); }
  }

  /** Ask the engine whether it is there. Never assumes; never pretends. */
  private async refreshConnection(): Promise<void> {
    if (!(this.api instanceof EngineResearchApi)) {
      this.update({ connected: false, engineDetail: ERROR_MESSAGES.NOT_CONNECTED });
      return;
    }
    const report = await this.api.report();
    // The process may be alive while the server is not yet answering, so a
    // running report is confirmed with the engine's own health route.
    const healthy = report.running ? await this.api.health() : false;
    if (healthy) {
      try { await this.initializeHistory(); if (this.api.aiStatus) this.state = { ...this.state, aiStatus: await this.api.aiStatus() }; }
      catch (error) {
        this.update({ connected: false, engineDetail: error instanceof Error ? error.message : "SQLite history could not be loaded." });
        return;
      }
    }
    this.update({
      connected: healthy,
      engineDetail: healthy ? null : (report.detail ?? ERROR_MESSAGES.NOT_CONNECTED),
    });
  }

  /** Turn a failure into an honest notice. Never invents a result. */
  private noticeFor(error: unknown, action: string): Notice {
    if (error instanceof ApiError) {
      return {
        kind: "error",
        title: error.code === "NOT_CONNECTED" ? `${action} not sent` : error.code,
        detail: error.status === null
          ? error.message
          : `${error.message} (HTTP ${error.status})`,
      };
    }
    return { kind: "error", title: `${action} failed`, detail: "The request could not be completed." };
  }

  // --- research lifecycle -------------------------------------------------

  private async create(input: CreateResearchInput): Promise<void> {
    try {
      const summary = await this.api.createResearch(input);
      const snapshot = await this.api.getSnapshot(summary.session_id);
      this.adoptSession(snapshot, {
        kind: "ok",
        title: "Research created",
        detail: `Session ${summary.session_id} is ${summary.session_state}. Start it when you are ready.`,
      });
    } catch (error) {
      this.update({ notice: this.noticeFor(error, "Create") });
      if (error instanceof ApiError && error.code === "NOT_CONNECTED") {
        void this.refreshConnection();
      }
    }
  }

  /** Take on a new session: reset the activity tail and show the dashboard. */
  private adoptSession(snapshot: ResearchSnapshot, notice: Notice): void {
    this.stopPolling();
    this.lastSeq = 0;
    this.update({
      view: "research",
      snapshot,
      activity: [],
      notice,
      draft: EMPTY_DRAFT,
      taskState: this.state.taskState ?? EMPTY_TASK_STATE,
    });
    void this.pollOnce();
  }

  private async startResearch(): Promise<void> {
    await this.lifecycle("Start", (sessionId) => this.api.startResearch(sessionId));
  }

  private async stop(): Promise<void> {
    await this.lifecycle("Stop", (sessionId) => this.api.stopResearch(sessionId));
  }

  private async emergencyStop(): Promise<void> {
    const confirmed = await confirmDangerous(EMERGENCY_DIALOG);
    if (!confirmed) {
      return;
    }
    await this.lifecycle("Emergency stop",
      (sessionId) => this.api.emergencyStop(sessionId), "research");
  }

  /**
   * Run one lifecycle command, then re-read the engine.
   *
   * The new state is whatever the SNAPSHOT says after the call returns. The UI
   * never marks a session stopped on its own: if the engine refuses, the
   * refusal is what the operator sees and the status is left untouched.
   */
  private async lifecycle(
    action: string,
    call: (sessionId: string) => Promise<unknown>,
    view?: ViewId,
  ): Promise<void> {
    const sessionId = this.sessionId;
    if (sessionId === null) {
      this.update({
        view: view ?? this.state.view,
        notice: { kind: "error", title: "No active research session", detail: "There is nothing to stop." },
      });
      return;
    }
    try {
      await call(sessionId);
      const snapshot = await this.api.getSnapshot(sessionId);
      this.update({ snapshot, notice: null });
      this.syncPolling();
    } catch (error) {
      this.update({ notice: this.noticeFor(error, action) });
      if (error instanceof ApiError && error.code === "NOT_CONNECTED") {
        void this.refreshConnection();
      }
    }
  }

  // --- activity tail ------------------------------------------------------

  /**
   * Start or stop the timer to match what the session is actually doing.
   *
   * A finished run leaves the session RUNNING -- the engine has no COMPLETED
   * state and reports the outcome in `stop_reason` instead. Polling on the
   * state alone would therefore never stop, so both are read, exactly as the
   * DTO contract prescribes.
   */
  private syncPolling(): void {
    const research = this.state.snapshot?.research;
    const live = research !== undefined
      && research.stop_reason === null
      && LIVE_STATES.has(research.session_state);
    if (live) {
      this.startPolling();
    } else {
      this.stopPolling();
    }
  }

  private startPolling(): void {
    if (this.pollTimer !== null) {
      return;
    }
    this.pollTimer = globalThis.setInterval(() => void this.pollOnce(), POLL_INTERVAL_MS);
  }

  private stopPolling(): void {
    if (this.pollTimer !== null) {
      globalThis.clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }

  /**
   * One refresh: the events after the cursor, then the snapshot.
   *
   * Only events with a sequence above the cursor are appended, so a repeated
   * or overlapping page cannot duplicate a row, and the whole tail is never
   * re-fetched.
   */
  private async pollOnce(): Promise<void> {
    const sessionId = this.sessionId;
    const conversationId = this.archive.activeId;
    if (sessionId === null || this.polling) {
      return;
    }
    this.polling = true;
    try {
      const page = await this.api.readActivity(sessionId, this.lastSeq, ACTIVITY_PAGE);
      const fresh = page.filter((event) => event.seq > this.lastSeq);
      const snapshot = await this.api.getSnapshot(sessionId);
      if (this.archive.activeId !== conversationId || this.sessionId !== sessionId) return;
      if (fresh.length > 0) {
        this.lastSeq = fresh.reduce((high, event) => Math.max(high, event.seq), this.lastSeq);
      }
      const activity: readonly ActivityEvent[] =
        fresh.length > 0 ? [...this.state.activity, ...fresh] : this.state.activity;
      this.update({ snapshot, activity });
      this.syncPolling();
    } catch (error) {
      this.stopPolling();
      if (error instanceof ApiError && error.code === "NOT_CONNECTED") {
        void this.refreshConnection();
      }
    } finally {
      this.polling = false;
    }
  }
}
