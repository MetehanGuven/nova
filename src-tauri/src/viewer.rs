use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use serde::Serialize;
use tauri::{AppHandle, Emitter, Listener, Manager, WebviewUrl, WebviewWindowBuilder};

#[derive(Serialize)]
pub struct ViewerReply {
    pub status: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewerState {
    Starting,
    WaitingReady,
    WaitingAck,
    Ready,
    Failed,
    Closed,
}

#[allow(dead_code)]
struct SessionViewerContext {
    state: ViewerState,
    backend_port: u16,
    backend_token: String,
    viewer_port: u16,
    window_label: String,
    last_stage: String,
    last_error: Option<String>,
}

fn get_sessions() -> &'static Mutex<HashMap<String, SessionViewerContext>> {
    static SESSIONS: OnceLock<Mutex<HashMap<String, SessionViewerContext>>> = OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn set_session_state(session_id: &str, state: ViewerState, stage: &str, error: Option<String>) {
    let mut guard = get_sessions().lock().unwrap();
    if let Some(ctx) = guard.get_mut(session_id) {
        ctx.state = state;
        ctx.last_stage = stage.to_string();
        ctx.last_error = error;
    }
}

fn set_session_ready(session_id: &str, viewer_port: u16) {
    let mut guard = get_sessions().lock().unwrap();
    if let Some(ctx) = guard.get_mut(session_id) {
        ctx.state = ViewerState::Ready;
        ctx.viewer_port = viewer_port;
        ctx.last_stage = "viewer.ready".to_string();
        ctx.last_error = None;
    }
}

fn query_backend_stage(viewer_port: u16) -> (String, Option<String>) {
    if viewer_port == 0 {
        return ("viewer.backend_not_started".to_string(), None);
    }
    if let Ok(resp) = crate::loopback::request(viewer_port, "", "GET", "/api/stage", None) {
        if resp.status == 200 {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&resp.body) {
                let stage = v.get("last_stage").and_then(|s| s.as_str()).unwrap_or("unknown").to_string();
                let err = v.get("last_error").and_then(|s| s.as_str()).map(|s| s.to_string());
                return (stage, err);
            }
        }
    }
    ("viewer.backend_unreachable".to_string(), None)
}

/// Validate that the viewer URL is strictly a loopback URL with the expected port.
/// Rejects userinfo, fragments, query strings, unexpected schemes, and non-loopback hosts.
pub fn validate_viewer_url(raw: &str, expected_port: u16) -> Result<(), &'static str> {
    if !raw.starts_with("http://") {
        return Err("scheme must be http");
    }
    if raw.contains('@') {
        return Err("userinfo not allowed");
    }
    if raw.contains('#') {
        return Err("fragment not allowed");
    }
    if raw.contains('?') {
        return Err("query string not allowed");
    }
    let p_v4 = format!("http://127.0.0.1:{expected_port}/");
    let p_v4_idx = format!("http://127.0.0.1:{expected_port}/index.html");
    let p_v6 = format!("http://[::1]:{expected_port}/");
    let p_v6_idx = format!("http://[::1]:{expected_port}/index.html");

    if raw == p_v4 || raw == p_v4_idx || raw == p_v6 || raw == p_v6_idx {
        Ok(())
    } else {
        Err("URL must be exactly http://127.0.0.1:<port>/ or IPv6 equivalent")
    }
}

pub fn viewer_window_label(session_id: &str) -> String {
    let safe_sid: String = session_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' })
        .collect();
    format!("kali-view-{}", safe_sid)
}

pub fn revoke_viewer_session(port: u16, token: &str, session_id: &str) {
    let path = format!("/api/research/{session_id}/viewer/close");
    let _ = crate::loopback::request(port, token, "POST", &path, None);
}

#[tauri::command]
pub async fn open_kali_view(
    app: AppHandle,
    state: tauri::State<'_, crate::EngineState>,
    session_id: String,
) -> Result<ViewerReply, String> {
    let (backend_port, backend_token) = {
        let guard = state.0.lock().map_err(|_| "VIEWER_BACKEND_START_FAILED: engine state is poisoned".to_string())?;
        match &*guard {
            crate::Engine::Running(b) => (b.port, b.token().to_string()),
            crate::Engine::Unavailable(r) => return Err(format!("VIEWER_BACKEND_START_FAILED: {r}")),
        }
    };
    open_kali_view_impl(app, backend_port, &backend_token, &session_id).await
}

pub async fn open_kali_view_impl(
    app: AppHandle,
    backend_port: u16,
    backend_token: &str,
    session_id: &str,
) -> Result<ViewerReply, String> {
    if !crate::valid_session_id(session_id) {
        return Err("VIEWER_BACKEND_START_FAILED: invalid session id".into());
    }

    let window_label = viewer_window_label(session_id);

    // 1. Check existing session state in registry
    let (is_ready, is_known) = {
        let guard = get_sessions().lock().unwrap();
        if let Some(ctx) = guard.get(session_id) {
            (ctx.state == ViewerState::Ready, true)
        } else {
            (false, false)
        }
    };

    if is_ready {
        if let Some(existing) = app.get_webview_window(&window_label) {
            if existing.is_visible().unwrap_or(false) {
                let _ = existing.set_focus();
                return Ok(ViewerReply {
                    status: "VIEWER_READY".into(),
                    message: "Kali viewer window focused.".into(),
                });
            }
        }
    }

    // 2. State machine & retry handling: clean up any stale window handle or previous session
    if let Some(stale) = app.get_webview_window(&window_label) {
        let _ = stale.destroy();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    if is_known {
        revoke_viewer_session(backend_port, backend_token, session_id);
    }

    {
        let mut guard = get_sessions().lock().unwrap();
        guard.insert(
            session_id.to_string(),
            SessionViewerContext {
                state: ViewerState::Starting,
                backend_port,
                backend_token: backend_token.to_string(),
                viewer_port: 0,
                window_label: window_label.clone(),
                last_stage: "viewer.retry_started".into(),
                last_error: None,
            },
        );
    }

    // 3. Request viewer backend start
    let start_path = format!("/api/research/{session_id}/viewer/start");
    let response = crate::loopback::request(backend_port, backend_token, "POST", &start_path, None)
        .map_err(|e| format!("VIEWER_BACKEND_START_FAILED: {e}"))?;

    if response.status != 200 {
        return Err("VIEWER_BACKEND_START_FAILED: engine returned non-200 status".into());
    }

    let data: serde_json::Value = serde_json::from_str(&response.body)
        .map_err(|_| "VIEWER_BACKEND_START_FAILED: unreadable JSON from backend".to_string())?;

    let viewer_url = data.get("viewer_url").and_then(|v| v.as_str())
        .ok_or_else(|| "VIEWER_BACKEND_START_FAILED: missing viewer_url".to_string())?;
    let viewer_port = data.get("port").and_then(|v| v.as_u64())
        .ok_or_else(|| "VIEWER_BACKEND_START_FAILED: missing port".to_string())? as u16;
    let viewer_token = data.get("token").and_then(|v| v.as_str())
        .ok_or_else(|| "VIEWER_BACKEND_START_FAILED: missing token".to_string())?;

    {
        let mut guard = get_sessions().lock().unwrap();
        if let Some(ctx) = guard.get_mut(session_id) {
            ctx.viewer_port = viewer_port;
            ctx.last_stage = "viewer.backend_started".into();
        }
    }

    // 4. Validate loopback URL
    if let Err(e) = validate_viewer_url(viewer_url, viewer_port) {
        revoke_viewer_session(backend_port, backend_token, session_id);
        set_session_state(session_id, ViewerState::Failed, "viewer.url_validation_failed", Some(e.to_string()));
        return Err(format!("VIEWER_BACKEND_START_FAILED: {e}"));
    }

    let parsed_url = url::Url::parse(viewer_url).map_err(|e| {
        revoke_viewer_session(backend_port, backend_token, session_id);
        set_session_state(session_id, ViewerState::Failed, "viewer.url_parse_failed", Some(e.to_string()));
        format!("VIEWER_BACKEND_START_FAILED: {e}")
    })?;

    // 5. Setup async channels for handshake
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<(String, String, Option<String>)>();
    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel::<(String, String, Option<String>)>();

    let expected_label = window_label.clone();
    let expected_sid = session_id.to_string();

    let r_label = expected_label.clone();
    let r_sid = expected_sid.clone();
    let ready_tx_cell = std::sync::Arc::new(Mutex::new(Some(ready_tx)));
    let ready_tx_clone = std::sync::Arc::clone(&ready_tx_cell);
    let ready_listener_id = app.listen("NOVA_VIEWER_READY", move |event| {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(event.payload()) {
            let l = val.get("label").and_then(|v| v.as_str()).unwrap_or("");
            let s = val.get("session_id").and_then(|v| v.as_str()).unwrap_or("");
            let corr = val.get("correlation_id").and_then(|v| v.as_str()).map(|c| c.to_string());
            if l == r_label && s == r_sid {
                if let Ok(mut lock) = ready_tx_clone.lock() {
                    if let Some(tx) = lock.take() {
                        let _ = tx.send((l.to_string(), s.to_string(), corr));
                    }
                }
            }
        }
    });

    let (frame_tx, frame_rx) = tokio::sync::oneshot::channel::<()>();
    let frame_cell = std::sync::Arc::new(Mutex::new(Some(frame_tx)));
    let frame_label = expected_label.clone();
    let frame_sid = expected_sid.clone();
    let frame_listener_id = app.listen("NOVA_VIEWER_FRAME_READY", move |event| {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(event.payload()) {
            if value.get("label").and_then(|v| v.as_str()) == Some(&frame_label)
                && value.get("session_id").and_then(|v| v.as_str()) == Some(&frame_sid)
                && value.get("sequence").and_then(|v| v.as_u64()).is_some()
            {
                if let Ok(mut cell) = frame_cell.lock() { if let Some(tx) = cell.take() { let _ = tx.send(()); } }
            }
        }
    });

    let a_label = expected_label.clone();
    let a_sid = expected_sid.clone();
    let ack_tx_cell = std::sync::Arc::new(Mutex::new(Some(ack_tx)));
    let ack_tx_clone = std::sync::Arc::clone(&ack_tx_cell);
    let ack_listener_id = app.listen("NOVA_VIEWER_BOOTSTRAP_ACK", move |event| {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(event.payload()) {
            let l = val.get("label").and_then(|v| v.as_str()).unwrap_or("");
            let s = val.get("session_id").and_then(|v| v.as_str()).unwrap_or("");
            let corr = val.get("correlation_id").and_then(|v| v.as_str()).map(|c| c.to_string());
            if l == a_label && s == a_sid {
                if let Ok(mut lock) = ack_tx_clone.lock() {
                    if let Some(tx) = lock.take() {
                        let _ = tx.send((l.to_string(), s.to_string(), corr));
                    }
                }
            }
        }
    });

    set_session_state(session_id, ViewerState::WaitingReady, "viewer.window_build_requested", None);

    // 6. Build native WebviewWindow
    let window = match WebviewWindowBuilder::new(
        &app,
        &window_label,
        WebviewUrl::External(parsed_url),
    )
    .title(format!("Nova — Live Kali Desktop [{}]", session_id))
    .inner_size(1050.0, 750.0)
    .min_inner_size(800.0, 600.0)
    .resizable(true)
    .focused(true)
    .build()
    {
        Ok(win) => {
            let _ = win.set_focus();
            win
        }
        Err(e) => {
            app.unlisten(ready_listener_id);
            app.unlisten(ack_listener_id);
        app.unlisten(frame_listener_id);
            revoke_viewer_session(backend_port, backend_token, session_id);
            set_session_state(session_id, ViewerState::Failed, "viewer.window_create_failed", Some(e.to_string()));
            return Err(format!("VIEWER_WINDOW_CREATE_FAILED: {e} [last_stage: viewer.window_create_failed]"));
        }
    };

    set_session_state(session_id, ViewerState::WaitingReady, "viewer.window_created", None);

    // 7. Setup window destruction / close handler
    let close_sid = session_id.to_string();
    let close_token = backend_token.to_string();
    let app_handle = app.clone();

    let c_label = window_label.clone();
    let c_sid = session_id.to_string();
    let c_window = window.clone();
    let c_token = backend_token.to_string();
    let close_req_listener_id = app.listen("NOVA_VIEWER_REQUEST_CLOSE", move |event| {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(event.payload()) {
            let l = val.get("label").and_then(|v| v.as_str()).unwrap_or("");
            let s = val.get("session_id").and_then(|v| v.as_str()).unwrap_or("");
            if l == c_label && s == c_sid {
                // Event dispatch owns the listener lock. Destroying the window
                // here re-enters dispatch/unlisten and can freeze the UI.
                let window = c_window.clone();
                let token = c_token.clone();
                let sid = c_sid.clone();
                tauri::async_runtime::spawn_blocking(move || {
                    revoke_viewer_session(backend_port, &token, &sid);
                    let _ = window.destroy();
                });
            }
        }
    });

    window.on_window_event(move |event| {
        if let tauri::WindowEvent::Destroyed = event {
            let handle = app_handle.clone();
            let token = close_token.clone();
            let sid = close_sid.clone();
            tauri::async_runtime::spawn_blocking(move || {
                handle.unlisten(close_req_listener_id);
                revoke_viewer_session(backend_port, &token, &sid);
                set_session_state(&sid, ViewerState::Closed, "viewer.window_destroyed", None);
            });
        }
    });

    // 8. Await NOVA_VIEWER_READY (bounded timeout: 8s)
    let ready_res = match tokio::time::timeout(Duration::from_secs(8), ready_rx).await {
        Ok(Ok(data)) => Ok(data),
        _ => Err(()),
    };

    if ready_res.is_err() {
        app.unlisten(ready_listener_id);
        app.unlisten(ack_listener_id);
        app.unlisten(frame_listener_id);
        let (last_stage, last_error) = query_backend_stage(viewer_port);
        let _ = window.destroy();
        revoke_viewer_session(backend_port, backend_token, session_id);
        set_session_state(session_id, ViewerState::Failed, &last_stage, last_error.clone());
        let err_suffix = last_error.map(|e| format!(" - {e}")).unwrap_or_default();
        return Err(format!("VIEWER_BOOTSTRAP_TIMEOUT: viewer page did not send ready signal [last_stage: {last_stage}]{err_suffix}"));
    }

    let correlation_id = ready_res.as_ref().ok().and_then(|r| r.2.clone());

    // 9. Emit targeted NOVA_VIEWER_BOOTSTRAP strictly to that window
    set_session_state(session_id, ViewerState::WaitingAck, "viewer.bootstrap_emitted", None);
    let bootstrap_payload = serde_json::json!({
        "token": viewer_token,
        "session_id": session_id,
        "correlation_id": correlation_id,
    });
    if let Err(e) = app.emit_to(&window_label, "NOVA_VIEWER_BOOTSTRAP", bootstrap_payload) {
        app.unlisten(ready_listener_id);
        app.unlisten(ack_listener_id);
        app.unlisten(frame_listener_id);
        let _ = window.destroy();
        revoke_viewer_session(backend_port, backend_token, session_id);
        set_session_state(session_id, ViewerState::Failed, "viewer.bootstrap_emit_failed", Some(e.to_string()));
        return Err(format!("VIEWER_BOOTSTRAP_REJECTED: failed to emit bootstrap: {e} [last_stage: viewer.bootstrap_emit_failed]"));
    }

    // 10. Await NOVA_VIEWER_BOOTSTRAP_ACK (bounded timeout: 8s)
    let ack_res = match tokio::time::timeout(Duration::from_secs(8), ack_rx).await {
        Ok(Ok(data)) => Ok(data),
        _ => Err(()),
    };

    app.unlisten(ready_listener_id);
    app.unlisten(ack_listener_id);

    if ack_res.is_err() {
        app.unlisten(frame_listener_id);
        let (last_stage, last_error) = query_backend_stage(viewer_port);
        let _ = window.destroy();
        revoke_viewer_session(backend_port, backend_token, session_id);
        set_session_state(session_id, ViewerState::Failed, &last_stage, last_error.clone());
        let err_suffix = last_error.map(|e| format!(" - {e}")).unwrap_or_default();
        return Err(format!("VIEWER_BOOTSTRAP_TIMEOUT: viewer did not acknowledge bootstrap [last_stage: {last_stage}]{err_suffix}"));
    }

    if !matches!(tokio::time::timeout(Duration::from_secs(20), frame_rx).await, Ok(Ok(()))) {
        app.unlisten(frame_listener_id);
        let _ = window.destroy();
        revoke_viewer_session(backend_port, backend_token, session_id);
        set_session_state(session_id, ViewerState::Failed, "viewer.live_frame_timeout", None);
        return Err("VIEWER_LIVE_FRAME_TIMEOUT: no visible live frame; terminal was not started".into());
    }
    app.unlisten(frame_listener_id);
    if !window.is_visible().unwrap_or(false) {
        return Err("VIEWER_NOT_VISIBLE: terminal was not started".into());
    }
    set_session_ready(session_id, viewer_port);

    Ok(ViewerReply {
        status: "VIEWER_READY".into(),
        message: "Kali viewer authenticated; live desktop frame is visible.".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_viewer_url_valid() {
        assert!(validate_viewer_url("http://127.0.0.1:51234/", 51234).is_ok());
        assert!(validate_viewer_url("http://127.0.0.1:51234/index.html", 51234).is_ok());
        assert!(validate_viewer_url("http://[::1]:51234/", 51234).is_ok());
    }

    #[test]
    fn test_validate_viewer_url_rejects_non_loopback() {
        assert!(validate_viewer_url("http://192.168.1.1:51234/", 51234).is_err());
        assert!(validate_viewer_url("http://example.com:51234/", 51234).is_err());
        assert!(validate_viewer_url("https://127.0.0.1:51234/", 51234).is_err());
    }

    #[test]
    fn test_validate_viewer_url_rejects_userinfo_query_fragment() {
        assert!(validate_viewer_url("http://user:pass@127.0.0.1:51234/", 51234).is_err());
        assert!(validate_viewer_url("http://127.0.0.1:51234/?token=secret", 51234).is_err());
        assert!(validate_viewer_url("http://127.0.0.1:51234/#frag", 51234).is_err());
        assert!(validate_viewer_url("http://127.0.0.1:51234/evil/path", 51234).is_err());
    }

    #[test]
    fn test_validate_viewer_url_port_mismatch() {
        assert!(validate_viewer_url("http://127.0.0.1:51235/", 51234).is_err());
    }

    #[test]
    fn test_viewer_window_label_sanitization() {
        assert_eq!(viewer_window_label("s-12345"), "kali-view-s-12345");
        assert_eq!(viewer_window_label("s/123:45"), "kali-view-s_123_45");
    }
}
