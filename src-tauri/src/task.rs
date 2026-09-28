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
pub async fn task_execute(
    app: tauri::AppHandle,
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
    let mut payload = serde_json::json!({
        "session_id": session_id,
        "task_text": task_text,
        "capability": capability,
        "approval_granted": approval_granted,
        "proposal_id": proposal_id,
        "keep_visible": keep_visible.unwrap_or(120),
        "message_id": message_id,
        "conversation_id": conversation_id,
    });
    use tauri::{Emitter, Manager};
    let mut viewer_ready_at = None;
    if capability == "system.network_summary" {
        let progress = |stage: &str| { let _ = app.emit_to("main", "NOVA_TASK_PROGRESS", serde_json::json!({
            "proposal_id": proposal_id, "stage": stage })); };
        progress("VIEWER_STARTING");
        payload["prepare_only"] = serde_json::json!(true);
        let prepared = call(&state, "POST", "/api/task/execute", Some(payload.to_string()))?;
        if prepared.status != 200 { return Ok(prepared); }
        let sid = prepared.body.get("session_id").and_then(|v| v.as_str())
            .ok_or("VIEWER_PREPARATION_FAILED: no session; terminal was not started")?.to_string();
        let (port, token) = {
            let guard = state.0.lock().map_err(|_| "engine state is poisoned")?;
            match &*guard { crate::Engine::Running(b) => (b.port, b.token().to_string()),
                _ => return Err("VIEWER_PREPARATION_FAILED: engine unavailable; terminal was not started".into()) }
        };
        // open_kali_view_impl returns only after a real frame has been decoded
        // and painted by the visible native viewer. No terminal has started yet.
        crate::viewer::open_kali_view_impl(app.clone(), port, &token, &sid).await
            .map_err(|e| format!("{e}; terminal was not started"))?;
        viewer_ready_at = Some(epoch_ms());
        progress("VIEWER_READY");
        payload["prepare_only"] = serde_json::json!(false);
        payload["session_id"] = serde_json::json!(sid);
        progress("TERMINAL_STARTING");
    }
    let requested_at = epoch_ms();
    let handle = app.clone();
    let mut reply = tauri::async_runtime::spawn_blocking(move || {
        call(&handle.state::<EngineState>(), "POST", "/api/task/execute", Some(payload.to_string()))
    }).await.map_err(|_| "Task bridge interrupted".to_string())??;
    if let Some(ready_at) = viewer_ready_at {
        if reply.status == 200 {
            reply.body["viewer_ready_at_ms"] = serde_json::json!(ready_at);
            reply.body["terminal_requested_at_ms"] = serde_json::json!(requested_at);
        }
    }
    Ok(reply)
}

#[tauri::command]
pub fn task_status(state: tauri::State<'_, EngineState>, task_id: String) -> Result<ApiReply, String> {
    call(&state, "POST", "/api/task/status", Some(serde_json::json!({"task_id": task_id}).to_string()))
}

fn epoch_ms() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis()
}
