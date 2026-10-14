"""Durable conversation history. Historical proposals never carry execution authority."""
from __future__ import annotations

import json
import re

from ..core.redaction import redact

_ID = re.compile(r"^[A-Za-z0-9_.:@-]{1,128}$")
_SECRETS = (
    re.compile(r"-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----", re.S),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]+|sk-[A-Za-z0-9_-]{20,})\b"),
    re.compile(r"(?i)\b(?:password|passwd|pwd|credential|approval[_-]?token|viewer[_-]?token)\s*[=:]\s*[^\s,;]+"),
    re.compile(r"(?i)(https?://)[^\s/@]+:[^\s/@]+@"),
)
_PROPOSAL_FIELDS = frozenset({"status", "provider", "provider_status", "provider_note", "task_text",
    "capability", "target", "executable", "args", "execution_medium", "risk", "requires_approval",
    "explanation", "clarification_prompt", "session_draft"})
_RESULT_FIELDS = frozenset({"task_id", "session_id", "capability", "status", "executable", "args",
    "exit_code", "stdout", "stderr", "duration_ms", "presentation_pid", "completed_at", "interfaces",
    "summary", "error", "target"})
_RESULT_FIELDS = _RESULT_FIELDS | {"report", "report_path", "report_data", "started_at", "sources", "tool", "viewer_ready_at_ms", "terminal_requested_at_ms", "task_plan", "outcome_assessment", "discovery", "learning"}
_PROPOSAL_FIELDS = _PROPOSAL_FIELDS | {"candidate_policy", "source_acquisition", "task_plan", "report_reference", "operator_review", "discovery_context", "account_setup", "account_stage", "learning_context"}


def clean(value):
    """Redact known credential shapes while preserving opaque session/task references."""
    if isinstance(value, str):
        value = redact(value)
        for pattern in _SECRETS:
            value = pattern.sub("***REDACTED***", value)
        return value
    if isinstance(value, list):
        return [clean(v) for v in value]
    if isinstance(value, dict):
        return {k: clean(v) for k, v in value.items()
                if not re.search(r"(?i)(token|secret|password|credential|approval_id|proposal_id)", k)}
    return value


def _id(value):
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ValueError("Invalid history identifier.")
    return value


def _text(value, limit=32768):
    if not isinstance(value, str) or len(value) > limit:
        raise ValueError("Invalid history text.")
    return clean(value)


class ChatStore:
    def __init__(self, conn):
        self.conn = conn

    def record_result(self, conversation_id, message_id, result):
        cid, mid = _id(conversation_id), _id(message_id)
        if not self.conn.execute("SELECT 1 FROM chat_messages WHERE conversation_id=? AND message_id=?", (cid, mid)).fetchone():
            raise ValueError("Task message is not persisted in this conversation.")
        result = clean({k: v for k, v in result.items() if k in _RESULT_FIELDS})
        old = self.conn.execute("SELECT conversation_id,message_id FROM chat_tasks WHERE task_id=?", (_id(result.get("task_id")),)).fetchone()
        if old and (old[0], old[1]) != (cid, mid):
            raise ValueError("Task conversation binding cannot change.")
        self.conn.execute("INSERT INTO chat_tasks VALUES (?,?,?,?,?,?,?) ON CONFLICT(task_id) DO UPDATE SET status=excluded.status,result_json=excluded.result_json",
            (result["task_id"], cid, mid, _id(result["session_id"]), result["capability"], result["status"], json.dumps(result)))
        self.conn.commit()

    def task_result(self, task_id):
        row = self.conn.execute("SELECT result_json FROM chat_tasks WHERE task_id=?", (_id(task_id),)).fetchone()
        if not row:
            raise ValueError("Unknown durable task.")
        return json.loads(row[0])

    def save(self, archive):
        if not isinstance(archive, dict):
            raise ValueError("Invalid chat archive.")
        projects, conversations = archive.get("projects"), archive.get("conversations")
        if not isinstance(projects, list) or not isinstance(conversations, list) or len(projects) > 500 or len(conversations) > 500:
            raise ValueError("Invalid chat archive collections.")
        active_id = _id(archive.get("activeId"))
        if active_id not in {c.get("id") for c in conversations if isinstance(c, dict)}:
            raise ValueError("Active conversation is absent.")
        # The whole snapshot is atomic. Upserts never delete existing history.
        with self.conn:
            for project in projects:
                pid = _id(project.get("id"))
                self.conn.execute("INSERT INTO chat_projects(project_id,name) VALUES (?,?) ON CONFLICT(project_id) DO UPDATE SET name=excluded.name",
                                  (pid, _text(project.get("name"), 80)))
            for conversation in conversations:
                cid = _id(conversation.get("id"))
                pid = conversation.get("projectId")
                if pid is not None:
                    _id(pid)
                    if not self.conn.execute("SELECT 1 FROM chat_projects WHERE project_id=?", (pid,)).fetchone():
                        raise ValueError("Unknown chat project.")
                old = self.conn.execute("SELECT project_id FROM chat_conversations WHERE conversation_id=?", (cid,)).fetchone()
                if old and old["project_id"] != pid:
                    raise ValueError("Conversation project binding cannot change.")
                self.conn.execute("INSERT INTO chat_conversations VALUES (?,?,?,?) ON CONFLICT(conversation_id) DO UPDATE SET title=excluded.title,updated_at=excluded.updated_at",
                                  (cid, pid, _text(conversation.get("title"), 200), _text(conversation.get("updatedAt"), 80)))
                state = conversation.get("taskState") or {}
                messages = state.get("messages") or []
                offset = state.get('messageOffset', 0)
                if type(offset) is not int or offset < 0 or not isinstance(messages, list) or offset + len(messages) > 5000:
                    raise ValueError("Invalid chat messages.")
                for position, message in enumerate(messages):
                    mid = _id(message.get("id"))
                    role = message.get("role")
                    if role not in ("operator", "nova", "system"):
                        raise ValueError("Invalid chat role.")
                    proposal = message.get("proposal")
                    proposal = clean({k: v for k, v in proposal.items() if k in _PROPOSAL_FIELDS}) if isinstance(proposal, dict) else None
                    self.conn.execute("INSERT INTO chat_messages VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(conversation_id,message_id) DO UPDATE SET position=excluded.position,text=excluded.text,proposal_json=excluded.proposal_json,error=excluded.error",
                                      (cid, mid, offset + position, role, _text(message.get("text")), _text(message.get("timestamp"), 80),
                                       json.dumps(proposal) if proposal else None, _text(message["error"]) if message.get("error") else None))
                    result = message.get("result")
                    if isinstance(result, dict):
                        result = clean({k: v for k, v in result.items() if k in _RESULT_FIELDS})
                        tid, sid = _id(result.get("task_id")), _id(result.get("session_id"))
                        if not self.conn.execute("SELECT 1 FROM sessions WHERE session_id=?", (sid,)).fetchone():
                            raise ValueError("Task history refers to an unknown session.")
                        old_task = self.conn.execute("SELECT conversation_id,message_id,status FROM chat_tasks WHERE task_id=?", (tid,)).fetchone()
                        if old_task and (old_task["conversation_id"], old_task["message_id"]) != (cid, mid):
                            raise ValueError("Task conversation binding cannot change.")
                        if old_task:
                            continue  # existing canonical task results cannot be overwritten by UI snapshots
                        self.conn.execute("INSERT INTO chat_tasks VALUES (?,?,?,?,?,?,?) ON CONFLICT(task_id) DO UPDATE SET status=excluded.status,result_json=excluded.result_json",
                                          (tid, cid, mid, sid, _text(result.get("capability"), 128), _text(result.get("status"), 40), json.dumps(result)))
            self.conn.execute("INSERT INTO chat_meta VALUES ('activeId',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (active_id,))

    def load(self):
        projects = [{"id": row["project_id"], "name": row["name"]} for row in self.conn.execute("SELECT * FROM chat_projects ORDER BY rowid")]
        conversations = []
        for row in self.conn.execute("SELECT * FROM chat_conversations ORDER BY rowid"):
            messages = []
            for msg in self.conn.execute("SELECT * FROM chat_messages WHERE conversation_id=? ORDER BY position,rowid", (row["conversation_id"],)):
                message = {"id": msg["message_id"], "role": msg["role"], "text": msg["text"], "timestamp": msg["timestamp"],
                           "proposalActionable": False, "isExecuting": False, "isInterpreting": False,
                           "proposal": json.loads(msg["proposal_json"]) if msg["proposal_json"] else None, "error": msg["error"]}
                task = self.conn.execute("SELECT result_json FROM chat_tasks WHERE conversation_id=? AND message_id=?", (row["conversation_id"], msg["message_id"])).fetchone()
                message["result"] = json.loads(task[0]) if task else None
                messages.append(message)
            last_result = next((m["result"] for m in reversed(messages) if m["result"]), None)
            conversations.append({"id": row["conversation_id"], "projectId": row["project_id"], "title": row["title"], "updatedAt": row["updated_at"],
                                  "taskState": {"taskText": "", "isInterpreting": False, "isExecuting": False, "proposal": None,
                                                "result": last_result, "error": None, "messages": messages}})
        if not conversations:
            return None
        active = self.conn.execute("SELECT value FROM chat_meta WHERE key='activeId'").fetchone()
        active_id = active[0] if active and any(c["id"] == active[0] for c in conversations) else conversations[-1]["id"]
        return {"projects": projects, "conversations": conversations, "activeId": active_id}
