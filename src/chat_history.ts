/** In-memory chat DTOs. Durable history belongs to the Nova SQLite API. */
import type { TaskUiState } from "./ui/views.js";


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

export function emptyArchive(emptyState: TaskUiState): ChatArchive {
  const initial = newConversation(null, emptyState);
  return { projects: [], conversations: [initial], activeId: initial.id };
}
