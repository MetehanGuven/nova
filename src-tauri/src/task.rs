//! Task execution bridge commands for Nova (Step 36).
//!
//! Exposes bounded natural-language task interpretation and execution
//! commands to the desktop webview, strictly routing them to the local
//! engine's loopback HTTP endpoints (/api/task/interpret, /api/task/execute).

use crate::{call, ApiReply, EngineState};

#[tauri::command]
pub fn task_interpret(
    state: tauri::State<'_, EngineState>,
    task_text: String,
    session_id: Option<String>,
    conversation_id: Option<String>,
) -> Result<ApiReply, String> {
    let payload = serde_json::json!({
        "task_text": task_text,
        "session_id": session_id,
        "conversation_id": conversation_id,
    });
    call(&state, "POST", "/api/task/interpret", Some(payload.to_string()))
}

#[tauri::command]
pub fn task_execute(
    state: tauri::State<'_, EngineState>,
    session_id: Option<String>,
    task_text: String,
    capability: String,
    approval_granted: bool,
    proposal_id: Option<String>,
    keep_visible: Option<u32>,
    conversation_id: Option<String>,
    message_id: Option<String>,
) -> Result<ApiReply, String> {
    let payload = serde_json::json!({
        "session_id": session_id,
        "task_text": task_text,
        "capability": capability,
        "approval_granted": approval_granted,
        "proposal_id": proposal_id,
        "keep_visible": keep_visible.unwrap_or(120),
        "message_id": message_id,
        "conversation_id": conversation_id,
    });
    call(&state, "POST", "/api/task/execute", Some(payload.to_string()))
}

#[tauri::command]
pub fn task_status(state: tauri::State<'_, EngineState>, task_id: String) -> Result<ApiReply, String> {
    call(&state, "POST", "/api/task/status", Some(serde_json::json!({"task_id": task_id}).to_string()))
}
