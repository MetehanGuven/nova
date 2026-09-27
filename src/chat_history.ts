/** Local desktop chat archive. No credentials or engine launch tokens are stored. */
import type { TaskUiState } from "./ui/views.js";

const KEY = "nova.chat.v1";
const STORED_MESSAGE = "Mesaj içeriği yerel güvenlik nedeniyle arşivlenmedi.";

export interface ChatProject {
  readonly id: string;
  readonly name: string;
}

export interface ChatConversation {
  readonly id: string;
  readonly projectId: string | null;
  readonly title: string;
  readonly updatedAt: string;
  readonly taskState: TaskUiState;
}

export interface ChatArchive {
  readonly projects: readonly ChatProject[];
  readonly conversations: readonly ChatConversation[];
  readonly activeId: string;
}

export function newConversation(projectId: string | null, taskState: TaskUiState): ChatConversation {
  return {
    id: crypto.randomUUID(), projectId,
    title: `Sohbet ${new Date().toLocaleString("tr-TR")}`,
    updatedAt: new Date().toISOString(), taskState,
  };
}

/** Keep only conversation structure in WebView storage. Content and authority stay in memory. */
function safeState(value: TaskUiState): TaskUiState {
  return {
    taskText: "",
    isInterpreting: false,
    isExecuting: false,
    proposal: null,
    result: null,
    error: null,
    messages: (Array.isArray(value.messages) ? value.messages : []).map((message) => ({
      id: message.id, role: message.role, timestamp: message.timestamp,
      text: STORED_MESSAGE,
      proposalActionable: false,
    })),
  };
}

function safeArchive(archive: ChatArchive): ChatArchive {
  return {
    projects: archive.projects.map((project, index) => ({
      ...project,
      name: /(?:password|passwd|secret|token|api.?key|bearer|https?:|[=:]|[A-Fa-f0-9]{32,})/i.test(project.name)
        ? `Proje ${index + 1}` : project.name.slice(0, 80),
    })),
    activeId: archive.activeId,
    conversations: archive.conversations.map((conversation) => ({
      ...conversation,
      title: `Sohbet ${new Date(conversation.updatedAt).toLocaleString("tr-TR")}`,
      taskState: safeState(conversation.taskState),
    })),
  };
}

export function loadArchive(emptyState: TaskUiState): ChatArchive {
  try {
    const raw = localStorage.getItem(KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as Partial<ChatArchive>;
      if (Array.isArray(parsed.projects) && Array.isArray(parsed.conversations)
          && typeof parsed.activeId === "string" && parsed.conversations.some((c) => c.id === parsed.activeId)) {
        const archive = safeArchive({
          projects: parsed.projects.filter((p) => typeof p.id === "string" && typeof p.name === "string"),
          conversations: parsed.conversations
            .filter((c) => typeof c.id === "string" && typeof c.title === "string" && c.taskState)
            .map((c) => ({ ...c, taskState: safeState(c.taskState) })),
          activeId: parsed.activeId,
        });
        localStorage.setItem(KEY, JSON.stringify(archive));
        return archive;
      }
    }
  } catch { /* Unavailable or malformed storage: keep an in-memory chat. */ }
  const initial = newConversation(null, emptyState);
  return { projects: [], conversations: [initial], activeId: initial.id };
}

export function saveArchive(archive: ChatArchive): boolean {
  try {
    localStorage.setItem(KEY, JSON.stringify(safeArchive(archive)));
    return true;
  } catch {
    return false;
  }
}
