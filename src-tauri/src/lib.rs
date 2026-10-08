//! Nova desktop shell (MVP step 8) -- the bridge between the window and the
//! local Python engine.
//!
//! ```text
//!   web view  --invoke-->  these commands  --127.0.0.1 HTTP-->  Nova engine
//! ```
//!
//! What the web view can ask for is fixed here. There is one command per
//! engine route and every one of them builds its own URL from validated
//! parts, so the frontend never supplies a path, a header, a host, a port or a
//! method. There is no generic "make a request" command, no command that takes
//! a URL, and no command that runs anything.
//!
//! The launch token never crosses the IPC boundary in either direction: it is
//! read once from the engine's handshake pipe, kept in this process, written
//! into outgoing request headers, and returned to nobody.

mod backend;
mod loopback;
mod viewer;
mod task;

use std::sync::Mutex;

use serde::Serialize;
use tauri::{Manager, RunEvent};

use backend::Backend;

/// Mirrors `commands._SESSION_ID` in the Python contract. Shape only -- the
/// engine re-validates, and whether the session exists stays its decision.
fn valid_session_id(id: &str) -> bool {
    let mut chars = id.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    id.len() <= 128
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '@' | '-'))
}

enum Engine {
    Running(Backend),
    /// Why there is no engine. Operator-facing text, never a secret.
    Unavailable(String),
}

pub struct EngineState(Mutex<Engine>);

/// One engine reply: the HTTP status and the decoded JSON body, kept separate
/// so the UI can use the application error code AND the status.
#[derive(Serialize)]
pub struct ApiReply {
    status: u16,
    body: serde_json::Value,
}

#[derive(Serialize)]
pub struct EngineReport {
    running: bool,
    /// Present only when the engine is not running.
    detail: Option<String>,
}

fn call(
    state: &EngineState,
    method: &str,
    path: &str,
    body: Option<String>,
) -> Result<ApiReply, String> {
    let mut guard = state.0.lock().map_err(|_| "engine state is poisoned".to_string())?;
    let engine = match &mut *guard {
        Engine::Running(backend) => backend,
        Engine::Unavailable(reason) => return Err(reason.clone()),
    };
    if !engine.is_alive() {
        let reason = "The Nova engine stopped running.".to_string();
        *guard = Engine::Unavailable(reason.clone());
        return Err(reason);
    }
    let response = loopback::request(engine.port, engine.token(), method, path, body.as_deref())?;
    let value = if response.body.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_str(&response.body).unwrap_or(serde_json::Value::Null)
    };
    Ok(ApiReply { status: response.status, body: value })
}

fn session_path(session_id: &str, suffix: &str) -> Result<String, String> {
    if !valid_session_id(session_id) {
        return Err("invalid session id".into());
    }
    Ok(format!("/api/research/{session_id}{suffix}"))
}

// ===================== commands =============================================

#[tauri::command]
fn nova_engine_report(state: tauri::State<'_, EngineState>) -> EngineReport {
    let mut guard = match state.0.lock() {
        Ok(guard) => guard,
        Err(_) => {
            return EngineReport { running: false, detail: Some("engine state is poisoned".into()) }
        }
    };
    // The liveness probe is taken first: a pattern guard may not borrow the
    // matched value mutably, and noticing a dead child must be able to
    // rewrite the state.
    let alive = match &mut *guard {
        Engine::Running(backend) => backend.is_alive(),
        Engine::Unavailable(_) => false,
    };
    match &*guard {
        Engine::Running(_) if alive => EngineReport { running: true, detail: None },
        Engine::Running(_) => {
            let reason = "The Nova engine stopped running.".to_string();
            *guard = Engine::Unavailable(reason.clone());
            EngineReport { running: false, detail: Some(reason) }
        }
        Engine::Unavailable(reason) => {
            EngineReport { running: false, detail: Some(reason.clone()) }
        }
    }
}

#[tauri::command]
fn nova_health(state: tauri::State<'_, EngineState>) -> Result<ApiReply, String> {
    call(&state, "GET", "/api/health", None)
}

#[tauri::command]
fn nova_chat_load(state: tauri::State<'_, EngineState>) -> Result<ApiReply, String> {
    call(&state, "GET", "/api/chat/archive", None)
}

#[tauri::command]
fn nova_ai_status(state: tauri::State<'_, EngineState>) -> Result<ApiReply, String> {
    call(&state, "GET", "/api/ai/status", None)
}

#[tauri::command]
async fn nova_local_lab(app: tauri::AppHandle, tool: Option<String>, auth_boundary: Option<String>) -> Result<ApiReply, String> {
    let payload = serde_json::json!({"tool": tool.unwrap_or_else(|| "browser".to_string()),
        "auth_boundary": auth_boundary.unwrap_or_else(|| "off".to_string())});
    tauri::async_runtime::spawn_blocking(move || {
        call(&app.state::<EngineState>(), "POST", "/api/lab/local", Some(payload.to_string()))
    }).await.map_err(|_| "Local fixture bridge interrupted".to_string())?
}

#[tauri::command]
fn nova_export_report(state: tauri::State<'_, EngineState>, task_id: String, conversation_id: String, project_id: String, format: String) -> Result<ApiReply, String> {
    let payload = serde_json::json!({"task_id":task_id,"conversation_id":conversation_id,"project_id":project_id,"format":format});
    call(&state, "POST", "/api/task/export", Some(payload.to_string()))
}

#[tauri::command]
fn nova_chat_save(state: tauri::State<'_, EngineState>, archive: serde_json::Value) -> Result<ApiReply, String> {
    let payload = serde_json::json!({"archive": archive});
    call(&state, "POST", "/api/chat/archive", Some(payload.to_string()))
}

#[tauri::command]
fn nova_create_research(
    state: tauri::State<'_, EngineState>,
    target: String,
    objective: String,
    scope: String,
) -> Result<ApiReply, String> {
    // Built with serde_json, never by string concatenation, so no field value
    // can alter the shape of the request. The backend is not taken from the
    // web view: this build runs LAB, and the engine refuses a mismatch anyway.
    let payload = serde_json::json!({
        "target": target,
        "objective": objective,
        "scope": scope,
        "backend": "lab",
    });
    call(&state, "POST", "/api/research", Some(payload.to_string()))
}

#[tauri::command]
fn nova_snapshot(state: tauri::State<'_, EngineState>, session_id: String) -> Result<ApiReply, String> {
    let path = session_path(&session_id, "")?;
    call(&state, "GET", &path, None)
}

#[tauri::command]
fn nova_start(state: tauri::State<'_, EngineState>, session_id: String) -> Result<ApiReply, String> {
    let path = session_path(&session_id, "/start")?;
    call(&state, "POST", &path, None)
}

#[tauri::command]
fn nova_stop(state: tauri::State<'_, EngineState>, session_id: String) -> Result<ApiReply, String> {
    let path = session_path(&session_id, "/stop")?;
    call(&state, "POST", &path, None)
}

#[tauri::command]
fn nova_emergency_stop(
    state: tauri::State<'_, EngineState>,
    session_id: String,
) -> Result<ApiReply, String> {
    let path = session_path(&session_id, "/emergency-stop")?;
    call(&state, "POST", &path, None)
}

#[tauri::command]
fn nova_activity(
    state: tauri::State<'_, EngineState>,
    session_id: String,
    after_seq: u32,
    limit: u32,
) -> Result<ApiReply, String> {
    // Numeric, so the query string cannot be steered by the web view. The
    // engine validates the ranges itself and refuses anything it dislikes.
    let limit = limit.clamp(1, 500);
    let path = session_path(&session_id, &format!("/activity?after_seq={after_seq}&limit={limit}"))?;
    call(&state, "GET", &path, None)
}

// ===================== wiring ===============================================

pub fn run() {
    let app = tauri::Builder::default()
        .setup(|app| {
            // A failure to start the engine is a state the UI renders, not a
            // reason to refuse to open the window.
            let engine = match backend::start() {
                Ok(backend) => Engine::Running(backend),
                Err(reason) => Engine::Unavailable(reason),
            };
            app.manage(EngineState(Mutex::new(engine)));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            nova_engine_report,
            nova_health,
            nova_chat_load,
            nova_local_lab,
            nova_ai_status,
            nova_chat_save,
            nova_export_report,
            nova_create_research,
            nova_snapshot,
            nova_start,
            nova_stop,
            nova_emergency_stop,
            nova_activity,
            viewer::open_kali_view,
            task::task_interpret,
            task::task_execute,
            task::task_operator_scope,
            task::task_status,
        ])
        .build(tauri::generate_context!())
        .expect("error while building the Nova desktop shell");

    app.run(|handle, event| {
        if let RunEvent::Exit = event {
            // Stop the engine with the window, so closing Nova never leaves a
            // loopback server and a research worker behind.
            if let Some(state) = handle.try_state::<EngineState>() {
                if let Ok(mut guard) = state.0.lock() {
                    if let Engine::Running(backend) = &mut *guard {
                        backend.shutdown();
                    }
                }
            }
        }
    });
}
