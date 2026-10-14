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
    title: "Yeni sohbet",
    updatedAt: new Date().toISOString(), taskState,
  };
}

export function emptyArchive(emptyState: TaskUiState): ChatArchive {
  const initial = newConversation(null, emptyState);
  return { projects: [], conversations: [initial], activeId: initial.id };
}

/** Bounded upserts; do not resend transient duplicate proposal/result state.
 * Every batch retains active/project binding. No message/evidence is truncated.
 */
export function persistenceBatches(archive: ChatArchive): object[] {
  const active = archive.conversations.find(c => c.id === archive.activeId);
  if (!active) throw new Error("Active conversation is absent.");
  const skeleton = (c: ChatConversation) => ({ ...c, taskState: { messages: [], messageOffset: 0 } });
  const output: object[] = [];
  for (const conversation of archive.conversations) {
    const messages = conversation.taskState.messages ?? [];
    let offset = 0;
    do {
      const selected: typeof messages[number][] = [];
      const batch = () => ({ projects: archive.projects, activeId: archive.activeId,
        conversations: [...(active.id === conversation.id ? [] : [skeleton(active)]),
          { ...conversation, taskState: { messages: selected, messageOffset: offset } }] });
      while (offset + selected.length < messages.length) {
        selected.push(messages[offset + selected.length]);
        if (new TextEncoder().encode(JSON.stringify({ archive: batch() })).length > 900_000) {
          selected.pop();
          if (!selected.length) throw new Error("Tek sohbet mesajı kayıt sınırını aşıyor; içerik kırpılmadı.");
          break;
        }
      }
      output.push(batch());
      offset += selected.length;
    } while (offset < messages.length);
  }
  return output;
}
