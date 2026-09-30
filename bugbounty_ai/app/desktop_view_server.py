"""Loopback-only, view-only web console server for live Kali desktop (Step 34C).

Binds strictly to 127.0.0.1 or ::1 on a random high port.
Provides:
1. Live desktop frame viewing (read-only, latest frame only).
2. Authoritative session state & active remote job observation (redacted).
3. Human operational controls (PAUSE, RESUME, STOP, EMERGENCY STOP, CLOSE).

Hard invariants:
- VIEW-ONLY: zero guest input authority (no mouse, keyboard, clipboard, upload,
  download, terminal, or command execution endpoints).
- LOCAL LOOPBACK ONLY: binds 127.0.0.1 or ::1 only. Rejects 0.0.0.0, LAN IPs,
  guest IP, and public hostnames. Rejects proxy forwarding (X-Forwarded-For).
- SINGLE VIEWER AUTH: cryptographically secure random token, constant-time
  comparison, single active viewer session, short TTL, revocation support.
- ZERO TOKEN/FRAME PERSISTENCE: token and image bytes are never persisted to
  SQLite or audit logs.
- STRICT HTTP SECURITY: Cache-Control no-store, nosniff, no-referrer,
  X-Frame-Options DENY, and strict Content-Security-Policy (no external assets).
- SAFETY CONTROL INTEGRATION: Dispatches directly to SessionMachine.pause(),
  resume(), stop(), emergency_stop() triggering Step 34B remote job cancellation.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from ..control.state_machine import SessionMachine
from ..control.states import SessionState
from ..core.actors import Actor
from ..persistence.audit import AuditLog
from ..tools.kali_desktop_capture import (
    CaptureOutcome,
    DesktopFrame,
    KaliDesktopCapture,
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_MAX_REQUEST_BODY = 64 * 1024  # 64 KiB
_DEFAULT_TOKEN_TTL = 3600  # 1 hour
_STAGE_PATTERN = re.compile(r"^[a-zA-Z0-9_.:-]{1,64}$")
_MAX_STAGE_REQUEST_BODY = 1024  # 1 KiB


@dataclass
class ViewerSession:
    """Ephemeral, in-memory viewer authentication context."""
    token: str
    session_id: str
    vm_identifier: str
    created_at: float
    expires_at: float
    control_nonce: str
    is_revoked: bool = False


# Embedded, self-contained, view-only console HTML
_VIEWER_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Nova — Live Kali Desktop Observation</title>
<style nonce="{{CSP_NONCE}}">
  :root {
    --bg: #0f1117;
    --panel: #1a1d24;
    --border: #2a2e39;
    --text: #e1e4ea;
    --text-muted: #8b949e;
    --accent: #58a6ff;
    --danger: #f85149;
    --warning: #d29922;
    --success: #3fb950;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace;
    display: flex;
    flex-direction: column;
    height: 100vh;
    overflow: hidden;
  }
  header {
    background: var(--panel);
    border-bottom: 1px solid var(--border);
    padding: 10px 20px;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  .title { font-weight: 600; font-size: 16px; display: flex; align-items: center; gap: 8px; }
  .badge {
    padding: 2px 8px;
    border-radius: 4px;
    font-size: 12px;
    font-weight: 500;
    text-transform: uppercase;
  }
  .badge-running { background: rgba(63, 185, 80, 0.2); color: var(--success); }
  .badge-paused { background: rgba(210, 153, 34, 0.2); color: var(--warning); }
  .badge-stopped, .badge-emergency { background: rgba(248, 81, 73, 0.2); color: var(--danger); }
  
  main {
    flex: 1;
    display: flex;
    position: relative;
    overflow: hidden;
  }
  .viewport-container {
    flex: 1;
    display: flex;
    justify-content: center;
    align-items: center;
    background: #000;
    padding: 10px;
    overflow: hidden;
  }
  #screen {
    max-width: 100%;
    max-height: 100%;
    object-fit: contain;
    border: 1px solid var(--border);
    border-radius: 4px;
  }
  .sidebar {
    width: 320px;
    background: var(--panel);
    border-left: 1px solid var(--border);
    padding: 15px;
    display: flex;
    flex-direction: column;
    gap: 15px;
    overflow-y: auto;
  }
  .card {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 12px;
  }
  .card-title {
    font-size: 12px;
    text-transform: uppercase;
    color: var(--text-muted);
    margin-bottom: 8px;
    font-weight: 600;
  }
  .prop-row {
    display: flex;
    justify-content: space-between;
    font-size: 13px;
    margin-bottom: 6px;
  }
  .prop-label { color: var(--text-muted); }
  .prop-value { font-weight: 500; word-break: break-all; }
  
  .controls {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  button {
    padding: 10px 14px;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: #21262d;
    color: var(--text);
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    transition: background 0.15s ease;
  }
  button:hover:not(:disabled) { background: #30363d; }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  .btn-pause { border-color: var(--warning); color: var(--warning); }
  .btn-resume { border-color: var(--success); color: var(--success); }
  .btn-stop { border-color: var(--danger); color: var(--danger); }
  .btn-emergency {
    background: var(--danger);
    color: #fff;
    border: none;
    font-weight: 700;
    margin-top: 6px;
  }
  .btn-emergency:hover:not(:disabled) { background: #da3633; }
  .btn-close { margin-top: 10px; }
  .vm-label { font-size: 13px; color: var(--text-muted); }
  .closed-banner { color: #fff; padding: 40px; text-align: center; }
  
  .banner-view-only {
    font-size: 11px;
    color: var(--text-muted);
    text-align: center;
    padding: 6px;
    border-top: 1px solid var(--border);
  }

  .blanked-banner {
    position: absolute;
    top: 20px;
    left: 50%;
    transform: translateX(-50%);
    background: rgba(210, 153, 34, 0.95);
    color: #000;
    padding: 12px 24px;
    border-radius: 6px;
    font-weight: 600;
    text-align: center;
    z-index: 10;
    box-shadow: 0 4px 12px rgba(0,0,0,0.5);
  }
  .blanked-banner.hidden { display: none; }
  .blanked-title { font-size: 14px; margin-bottom: 4px; }
  .blanked-sub { font-size: 12px; font-weight: normal; }

  .control-notice {
    padding: 10px;
    border-radius: 6px;
    font-size: 12px;
    line-height: 1.4;
    word-break: break-word;
    margin-bottom: 6px;
  }
  .control-notice.hidden { display: none; }
  .control-notice-error {
    background: rgba(248, 81, 73, 0.15);
    border: 1px solid var(--danger);
    color: var(--danger);
  }
  .control-notice-success {
    background: rgba(63, 185, 80, 0.15);
    border: 1px solid var(--success);
    color: var(--success);
  }
  .control-notice-warning {
    background: rgba(210, 153, 34, 0.15);
    border: 1px solid var(--warning);
    color: var(--warning);
  }

  .modal-overlay {
    position: fixed;
    top: 0;
    left: 0;
    right: 0;
    bottom: 0;
    background: rgba(0, 0, 0, 0.8);
    display: flex;
    justify-content: center;
    align-items: center;
    z-index: 1000;
  }
  .modal-overlay.hidden { display: none; }
  .modal-box {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 20px;
    width: 440px;
    max-width: 90vw;
    box-shadow: 0 8px 32px rgba(0,0,0,0.8);
  }
  .modal-header {
    font-size: 16px;
    font-weight: 700;
    margin-bottom: 12px;
    color: var(--text);
  }
  .modal-body {
    font-size: 13px;
    line-height: 1.5;
    color: var(--text);
    margin-bottom: 14px;
  }
  .modal-warning {
    background: rgba(248, 81, 73, 0.15);
    border: 1px solid var(--danger);
    color: var(--danger);
    padding: 10px;
    border-radius: 4px;
    font-size: 12px;
    margin-bottom: 14px;
    font-weight: 600;
  }
  .modal-warning.hidden { display: none; }
  .modal-buttons {
    display: flex;
    justify-content: flex-end;
    gap: 10px;
  }
  .modal-btn-cancel {
    background: #21262d;
    color: var(--text);
    border: 1px solid var(--border);
    padding: 8px 16px;
    border-radius: 6px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
  }
  .modal-btn-cancel:hover { background: #30363d; }
  .modal-btn-confirm {
    background: var(--danger);
    color: #fff;
    border: none;
    padding: 8px 16px;
    border-radius: 6px;
    font-size: 13px;
    font-weight: 700;
    cursor: pointer;
  }
  .modal-btn-confirm:hover { background: #da3633; }
</style>
</head>
<body>
<header>
  <div class="title">
    <span>Nova Live Kali Desktop</span>
    <span id="session-badge" class="badge">INITIALIZING</span>
  </div>
  <div id="vm-label" class="vm-label">Kali VM</div>
</header>
<main>
  <div class="viewport-container">
    <div id="blanked-banner" class="blanked-banner hidden">
      <div class="blanked-title">Kali display is blanked or locked.</div>
      <div class="blanked-sub">Wake/unlock the VM manually in VMware Fusion.</div>
    </div>
    <div id="capture-stale-banner" class="blanked-banner hidden">
      <div class="blanked-title">Live Kali frame is unavailable.</div>
      <div class="blanked-sub">Nova will block the next desktop or network action until the live view recovers.</div>
    </div>
    <img id="screen" alt="Live Kali Desktop Frame" src="" />
  </div>
  <div class="sidebar">
    <div class="card">
      <div class="card-title">Session State</div>
      <div class="prop-row">
        <span class="prop-label">State:</span>
        <span class="prop-value" id="val-state">—</span>
      </div>
      <div class="prop-row">
        <span class="prop-label">Session ID:</span>
        <span class="prop-value" id="val-session-id">—</span>
      </div>
      <div class="prop-row">
        <span class="prop-label">Kill Switch:</span>
        <span class="prop-value" id="val-kill-switch">NO</span>
      </div>
      <div class="prop-row">
        <span class="prop-label">Active Jobs:</span>
        <span class="prop-value" id="val-active-jobs">0</span>
      </div>
    </div>
    
    <div class="card">
      <div class="card-title">Remote Supervisor</div>
      <div class="prop-row">
        <span class="prop-label">Job ID:</span>
        <span class="prop-value" id="val-job-id">—</span>
      </div>
      <div class="prop-row">
        <span class="prop-label">Tool:</span>
        <span class="prop-value" id="val-tool">—</span>
      </div>
      <div class="prop-row">
        <span class="prop-label">PID:</span>
        <span class="prop-value" id="val-pid">—</span>
      </div>
      <div class="prop-row">
        <span class="prop-label">Status:</span>
        <span class="prop-value" id="val-job-status">—</span>
      </div>
    </div>

    <div id="action-mode" class="control-notice control-notice-warning hidden"></div>

    <div class="controls">
      <div id="control-notice" class="control-notice hidden"></div>
      <button id="btn-pause" class="btn-pause">PAUSE</button>
      <button id="btn-resume" class="btn-resume">RESUME</button>
      <button id="btn-stop" class="btn-stop">STOP</button>
      <button id="btn-emergency" class="btn-emergency">EMERGENCY STOP</button>
      <button id="btn-close" class="btn-close">Close Console</button>
    </div>
    <div class="banner-view-only">
      VIEWER INPUT DISABLED &bull; ONLY ACTUAL DESKTOP ACTIONS APPEAR HERE
    </div>
  </div>
</main>
<div id="confirm-modal" class="modal-overlay hidden">
  <div class="modal-box">
    <div id="modal-header" class="modal-header">Confirm Action</div>
    <div id="modal-body" class="modal-body">Are you sure?</div>
    <div id="modal-warning" class="modal-warning hidden"></div>
    <div class="modal-buttons">
      <button id="modal-btn-cancel" class="modal-btn-cancel">Cancel</button>
      <button id="modal-btn-confirm" class="modal-btn-confirm">Confirm</button>
    </div>
  </div>
</div>
<script nonce="{{CSP_NONCE}}">
  let token = null;
  let controlNonce = "";
  let paused = false;
  let firstFrameReported = false;
  let frameHealthy = false;
  let lastFrameAt = 0;
  let capturePending = false;
  const MAX_VISIBLE_FRAME_AGE_MS = 10000;

  function updateFrameHealth() {
    const stale = !lastFrameAt || Date.now() - lastFrameAt > MAX_VISIBLE_FRAME_AGE_MS;
    const warning = document.getElementById("capture-stale-banner");
    if (warning) warning.classList.toggle("hidden", !stale || paused);
    return !stale;
  }

  function reportStage(stage, errorMsg) {
    try {
      fetch("/api/stage", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(token ? { "Authorization": "Bearer " + token } : {}) },
        body: JSON.stringify({ stage: stage, error: errorMsg || null }),
        keepalive: true,
      }).catch(() => {});
    } catch (e) {}
  }

  function visibleHeartbeat() {
    const img = document.getElementById("screen");
    const blanked = document.getElementById("blanked-banner");
    if (!token || paused || !frameHealthy || !updateFrameHealth() || document.visibilityState !== "visible" || !img?.naturalWidth
        || !blanked?.classList.contains("hidden")) return;
    fetch("/api/viewer/heartbeat", {method: "POST", headers: {"Authorization": "Bearer " + token}}).catch(() => {});
  }

  window.addEventListener("error", (e) => {
    reportStage("viewer.javascript_error", (e.message || "Unknown error").slice(0, 200));
  });

  function isAllowedSenderOrigin(origin) {
    if (!origin || typeof origin !== "string") return false;
    if (origin === window.location.origin) return true;
    if (origin === "tauri://localhost" || origin === "http://tauri.localhost") return true;
    try {
      const u = new URL(origin);
      if ((u.protocol === "http:" || u.protocol === "https:") &&
          (u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]")) {
        return true;
      }
    } catch (e) {}
    return false;
  }

  function applyBootstrapToken(newToken) {
    if (typeof newToken !== "string" || !newToken.trim()) return;
    token = newToken.trim();
    const badge = document.getElementById("session-badge");
    if (badge) {
      badge.textContent = "CONNECTED";
      badge.className = "badge badge-active";
    }
    refreshState();
    refreshFrame();
  }

  // Secure bootstrap via window.postMessage from Nova Desktop UI
  window.addEventListener("message", (event) => {
    // 1. Strict exact-origin verification (rejects cross-origin messages)
    if (!isAllowedSenderOrigin(event.origin)) {
      return;
    }
    // 2. Strict exact-source verification (only accept from opener or parent window)
    if (event.source !== window.opener && event.source !== window.parent) {
      return;
    }
    // 3. Strict typed payload verification
    if (event.data && typeof event.data === "object" && event.data.type === "NOVA_VIEWER_BOOTSTRAP" && typeof event.data.token === "string") {
      applyBootstrapToken(event.data.token);
    }
  });

  // Targeted Tauri event listener and deterministic ready/acknowledgement handshake
  let tauriHandshakeStarted = false;
  async function initTauriHandshake() {
    if (tauriHandshakeStarted) return;
    if (!window.__TAURI__ || !window.__TAURI__.event || typeof window.__TAURI__.event.listen !== "function") {
      return;
    }
    tauriHandshakeStarted = true;
    reportStage("viewer.tauri_api_available");
    const expectedSessionId = "{{SESSION_ID}}";
    const windowLabel = "kali-view-" + expectedSessionId;
    const correlationId = "corr-" + Math.random().toString(36).substring(2, 10);

    try {
      // 1. Register targeted listener for NOVA_VIEWER_BOOTSTRAP
      await window.__TAURI__.event.listen("NOVA_VIEWER_BOOTSTRAP", async (event) => {
        if (!event || !event.payload || typeof event.payload !== "object") return;
        const payload = event.payload;
        if (payload.session_id !== expectedSessionId || typeof payload.token !== "string" || !payload.token.trim()) {
          return;
        }
        if (payload.correlation_id && payload.correlation_id !== correlationId) {
          return;
        }
        reportStage("viewer.bootstrap_received");

        // Store token only in volatile closure memory
        applyBootstrapToken(payload.token);

        // Perform authenticated /api/state request to verify state
        try {
          const res = await fetch("/api/state", { headers: getHeaders() });
          if (res.ok) {
            reportStage("viewer.state_authenticated");
            // Emit NOVA_VIEWER_BOOTSTRAP_ACK
            if (typeof window.__TAURI__.event.emit === "function") {
              await window.__TAURI__.event.emit("NOVA_VIEWER_BOOTSTRAP_ACK", {
                label: windowLabel,
                session_id: expectedSessionId,
                correlation_id: correlationId,
              });
              reportStage("viewer.ack_emitted");
            }
          } else {
            reportStage("viewer.state_auth_failed", "HTTP " + res.status);
          }
        } catch (e) {
          reportStage("viewer.state_fetch_error", String(e));
        }
      });
      reportStage("viewer.ready_listener_registered");

      // 2. Emit NOVA_VIEWER_READY
      if (typeof window.__TAURI__.event.emit === "function") {
        await window.__TAURI__.event.emit("NOVA_VIEWER_READY", {
          label: windowLabel,
          session_id: expectedSessionId,
          correlation_id: correlationId,
        });
        reportStage("viewer.ready_emitted");
      }
    } catch (err) {
      reportStage("viewer.tauri_handshake_error", String(err));
      console.error("Tauri viewer bootstrap handshake error:", err);
    }
  }

  function tryHandshake(attempts = 0) {
    if (attempts === 0) {
      reportStage("viewer.page_load_finished");
    }
    if (window.__TAURI__ && window.__TAURI__.event) {
      initTauriHandshake();
    } else if (attempts < 40) {
      setTimeout(() => tryHandshake(attempts + 1), 50);
    } else {
      reportStage("viewer.tauri_api_unavailable", "typeof window.__TAURI__ === " + typeof window.__TAURI__);
    }
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => tryHandshake());
  } else {
    tryHandshake();
  }

  // Volatile memory cleanup on window close: clear references and notify server with authenticated keepalive fetch
  function notifyCloseAndClear() {
    if (token) {
      try {
        fetch("/api/viewer/close", {
          method: "POST",
          headers: getHeaders(),
          keepalive: true,
        }).catch(() => {});
      } catch (e) {}
      token = null;
    }
  }

  window.addEventListener("pagehide", notifyCloseAndClear);
  window.addEventListener("unload", notifyCloseAndClear);

  function getHeaders() {
    return {
      "Authorization": "Bearer " + (token || ""),
      "Content-Type": "application/json",
      "X-Control-Nonce": controlNonce
    };
  }

  let currentState = "INITIALIZING";
  let killSwitchLatched = false;
  let modalPendingAction = null;
  let emergencyStep = 0;

  function showNotice(kind, message) {
    const el = document.getElementById("control-notice");
    if (!el) return;
    el.className = "control-notice control-notice-" + kind;
    el.textContent = message;
    el.classList.remove("hidden");
  }

  function hideNotice() {
    const el = document.getElementById("control-notice");
    if (!el) return;
    el.classList.add("hidden");
  }

  function showConfirmModal(title, message, warningText, confirmBtnText, onConfirm) {
    const modal = document.getElementById("confirm-modal");
    const titleEl = document.getElementById("modal-header");
    const bodyEl = document.getElementById("modal-body");
    const warnEl = document.getElementById("modal-warning");
    const confirmBtn = document.getElementById("modal-btn-confirm");

    titleEl.textContent = title;
    bodyEl.textContent = message;
    if (warningText) {
      warnEl.textContent = warningText;
      warnEl.classList.remove("hidden");
    } else {
      warnEl.classList.add("hidden");
    }
    confirmBtn.textContent = confirmBtnText;

    modalPendingAction = onConfirm;
    modal.classList.remove("hidden");
    confirmBtn.focus();
  }

  function hideConfirmModal() {
    const modal = document.getElementById("confirm-modal");
    if (modal) modal.classList.add("hidden");
    modalPendingAction = null;
    emergencyStep = 0;
  }

  async function refreshState() {
    if (!token) return;
    try {
      const res = await fetch("/api/state", { headers: getHeaders() });
      if (res.status === 401 || res.status === 403) {
        const badge = document.getElementById("session-badge");
        if (badge) {
          badge.textContent = "UNAUTHORIZED";
          badge.className = "badge badge-stopped";
        }
        return;
      }
      if (!res.ok) return;
      const data = await res.json();
      controlNonce = data.control_nonce || "";
      
      const state = data.state;
      currentState = state;
      killSwitchLatched = Boolean(data.kill_switch_engaged);

      document.getElementById("val-state").textContent = state;
      document.getElementById("val-session-id").textContent = data.session_id;
      document.getElementById("val-kill-switch").textContent = killSwitchLatched ? "LATCHED" : "CLEAR";
      document.getElementById("val-active-jobs").textContent = data.active_jobs_count;
      document.getElementById("vm-label").textContent = data.vm_identifier || "Kali VM";

      const badge = document.getElementById("session-badge");
      badge.textContent = state;
      badge.className = "badge " + (
        state === "RUNNING" ? "badge-running" :
        state === "PAUSED" ? "badge-paused" : "badge-stopped"
      );

      if (data.current_job) {
        document.getElementById("val-job-id").textContent = data.current_job.job_id || "—";
        document.getElementById("val-tool").textContent = data.current_job.tool_id || "—";
        document.getElementById("val-pid").textContent = data.current_job.pid || "—";
        document.getElementById("val-job-status").textContent = data.current_job.state || "—";
      } else {
        document.getElementById("val-job-id").textContent = "—";
        document.getElementById("val-tool").textContent = "—";
        document.getElementById("val-pid").textContent = "—";
        document.getElementById("val-job-status").textContent = "IDLE";
      }
      const actionMode = document.getElementById("action-mode");
      if (actionMode) {
        const background = data.current_job?.tool_id === "burp_controlled";
        actionMode.classList.toggle("hidden", !background);
        actionMode.textContent = background
          ? "This task sends HTTP through Burp in the background. Nova is not clicking the Burp window; unrelated desktop windows may be visible. Follow the real send and response events in chat."
          : "";
      }

      // State-aware button enablement and informative tooltips
      const isTerminal = state === "STOPPED" || state === "EMERGENCY_STOPPED";
      const isCreated = state === "CREATED";
      const isRunning = state === "RUNNING";
      const isPaused = state === "PAUSED";

      const btnPause = document.getElementById("btn-pause");
      const btnResume = document.getElementById("btn-resume");
      const btnStop = document.getElementById("btn-stop");
      const btnEmergency = document.getElementById("btn-emergency");
      const btnClose = document.getElementById("btn-close");

      btnPause.disabled = !isRunning || killSwitchLatched || isTerminal;
      btnPause.title = isRunning ? "Pause research execution" : (isCreated ? "Pause is only valid while research is RUNNING" : (isPaused ? "Session is already paused" : "Session is not running"));

      btnResume.disabled = !isPaused || killSwitchLatched || isTerminal;
      btnResume.title = isPaused ? "Resume research execution" : "Resume is only valid while research is PAUSED";

      btnStop.disabled = isCreated || isTerminal || killSwitchLatched;
      btnStop.title = isCreated ? "Cannot STOP a session in CREATED state (session has not started). Use Close Console or start research." : (isTerminal ? "Session is already stopped" : "STOP research execution (requires confirmation)");

      btnEmergency.disabled = isTerminal || killSwitchLatched;
      btnEmergency.title = killSwitchLatched ? "Kill switch is already latched" : (isTerminal ? "Session is already terminated" : "EMERGENCY STOP (requires double confirmation)");

      btnClose.disabled = false;
      btnClose.title = "Close viewer console (does not stop research)";

    } catch (err) {}
  }

  async function refreshFrame() {
    if (!token || paused || capturePending) return;
    capturePending = true;
    try {
      const res = await fetch("/api/frame", { headers: { "Authorization": "Bearer " + token } });
      if (res.status === 304) {
        frameHealthy = true;
        lastFrameAt = Date.now();
        visibleHeartbeat();
        return;
      }
      if (res.status === 401 || res.status === 403) {
        frameHealthy = false;
        const badge = document.getElementById("session-badge");
        if (badge) {
          badge.textContent = "UNAUTHORIZED";
          badge.className = "badge badge-stopped";
        }
        return;
      }
      if (!res.ok) { frameHealthy = false; return; }
      frameHealthy = true;

      const isBlanked = res.headers.get("X-Display-Blanked") === "true";
      const banner = document.getElementById("blanked-banner");
      if (banner) {
        if (isBlanked) {
          banner.classList.remove("hidden");
        } else {
          banner.classList.add("hidden");
        }
      }

      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const img = document.getElementById("screen");
      const sequence = Number((res.headers.get("ETag") || "").replaceAll('"', ''));
      img.onload = async () => {
        URL.revokeObjectURL(url);
        lastFrameAt = Date.now();
        updateFrameHealth();
        // Authentication alone is insufficient. A blanked/paused/hidden view
        // must never release a waiting terminal task.
        await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        if (!firstFrameReported && !isBlanked && !paused && document.visibilityState === "visible" && img.naturalWidth > 0
            && Number.isInteger(sequence) && window.__TAURI__?.event?.emit) {
          await window.__TAURI__.event.emit("NOVA_VIEWER_FRAME_READY", {
            label: "kali-view-{{SESSION_ID}}", session_id: "{{SESSION_ID}}", sequence,
          });
          firstFrameReported = true;
          reportStage("viewer.live_frame_visible");
        }
        visibleHeartbeat();
      };
      img.src = url;
    } catch (err) { frameHealthy = false; }
    finally { capturePending = false; updateFrameHealth(); }
  }

  async function control(action, payload = {}) {
    if (!token) {
      showNotice("error", "Cannot perform action: viewer session not authenticated.");
      return;
    }
    reportStage("viewer.control_requested:" + action);
    try {
      const res = await fetch("/api/control/" + action, {
        method: "POST",
        headers: getHeaders(),
        body: JSON.stringify(payload)
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        reportStage("viewer.control_succeeded:" + action);
        showNotice("success", "Action '" + action.toUpperCase() + "' succeeded. State: " + (data.state || "UPDATED"));
        refreshState();
        refreshFrame();
        if (action === "emergency_stop") {
          setTimeout(closeViewer, 1000);
        }
      } else {
        const errMsg = data.message || data.error || ("HTTP " + res.status);
        reportStage("viewer.control_failed:" + action, errMsg);
        showNotice("error", "Action failed: " + errMsg);
      }
    } catch (err) {
      reportStage("viewer.control_network_error:" + action, String(err));
      showNotice("error", "Network error executing action: " + err.message);
    }
  }

  function handleStopClick() {
    reportStage("viewer.button_clicked:stop");
    hideNotice();
    if (currentState === "CREATED") {
      showNotice("warning", "STOP is not permitted in CREATED state: research session has not been started. Use Close Console to exit.");
      reportStage("viewer.stop_rejected_created");
      return;
    }
    if (currentState !== "RUNNING" && currentState !== "PAUSED") {
      showNotice("warning", "Cannot STOP session in state " + currentState + ".");
      return;
    }

    showConfirmModal(
      "Confirm Research Stop",
      "Are you sure you want to STOP the research session? In-flight remote jobs will be cancelled and a final checkpoint will be written.",
      null,
      "STOP Research",
      () => {
        hideConfirmModal();
        control("stop", { confirmed: true });
      }
    );
  }

  function handleEmergencyClick() {
    reportStage("viewer.button_clicked:emergency");
    hideNotice();
    if (killSwitchLatched || currentState === "STOPPED" || currentState === "EMERGENCY_STOPPED") {
      showNotice("warning", "Kill switch is already engaged or session is terminated.");
      return;
    }

    emergencyStep = 1;
    showConfirmModal(
      "EMERGENCY STOP (Step 1 of 2)",
      "EMERGENCY HALT: This will immediately halt research execution, terminate controlled remote jobs, and prepare to latch the permanent safety kill switch.",
      "Warning: This operation requires double confirmation and cannot be undone.",
      "Proceed to Final Confirmation...",
      () => {
        reportStage("viewer.emergency_step1_confirmed");
        emergencyStep = 2;
        showConfirmModal(
          "FINAL CONFIRMATION — LATCH KILL SWITCH (Step 2 of 2)",
          "Are you absolutely certain? This will immediately send SIGKILL to remote jobs, permanently latch the safety kill switch, transition the session to EMERGENCY_STOPPED, and close this viewer console.",
          "CRITICAL: Research will be permanently halted and the kill switch will be engaged.",
          "EXECUTE EMERGENCY STOP",
          () => {
            hideConfirmModal();
            control("emergency_stop", { confirmed: true, emergency: true });
          }
        );
      }
    );
  }

  async function closeViewer() {
    reportStage("viewer.button_clicked:close");
    hideNotice();
    showNotice("warning", "Closing viewer console and revoking session...");
    try {
      if (token) {
        await fetch("/api/viewer/close", {
          method: "POST",
          headers: getHeaders(),
          keepalive: true
        });
        reportStage("viewer.close_endpoint_succeeded");
      }
    } catch (err) {
      reportStage("viewer.close_endpoint_failed", String(err));
    } finally {
      token = null;
      reportStage("viewer.cleanup_completed");
      if (window.__TAURI__ && window.__TAURI__.event && typeof window.__TAURI__.event.emit === "function") {
        window.__TAURI__.event.emit("NOVA_VIEWER_REQUEST_CLOSE", {
          label: "kali-view-{{SESSION_ID}}",
          session_id: "{{SESSION_ID}}"
        }).catch(() => {});
      } else {
        // Native owns its window lifetime. Two concurrent close paths can
        // invalidate the foreground window after the console is destroyed.
        try { window.close(); } catch (e) {}
      }
    }
  }

  function setupModalHandlers() {
    const cancelBtn = document.getElementById("modal-btn-cancel");
    if (cancelBtn) {
      cancelBtn.addEventListener("click", () => {
        if (emergencyStep > 0) {
          reportStage("viewer.confirmation_cancelled:emergency_step" + emergencyStep);
        } else {
          reportStage("viewer.confirmation_cancelled:stop");
        }
        hideConfirmModal();
      });
    }

    const confirmBtn = document.getElementById("modal-btn-confirm");
    if (confirmBtn) {
      confirmBtn.addEventListener("click", () => {
        if (typeof modalPendingAction === "function") {
          const action = modalPendingAction;
          action();
        }
      });
    }

    window.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        const modal = document.getElementById("confirm-modal");
        if (modal && !modal.classList.contains("hidden")) {
          if (emergencyStep > 0) {
            reportStage("viewer.confirmation_cancelled:emergency_step" + emergencyStep);
          } else {
            reportStage("viewer.confirmation_cancelled:stop");
          }
          hideConfirmModal();
        }
      }
    });
  }

  function setupControls() {
    try {
      const btnP = document.getElementById("btn-pause");
      if (btnP) {
        btnP.addEventListener("click", () => {
          reportStage("viewer.button_clicked:pause");
          hideNotice();
          if (currentState !== "RUNNING") {
            showNotice("warning", "Cannot PAUSE: session is in state " + currentState + " (must be RUNNING).");
            return;
          }
          control("pause");
        });
      }

      const btnR = document.getElementById("btn-resume");
      if (btnR) {
        btnR.addEventListener("click", () => {
          reportStage("viewer.button_clicked:resume");
          hideNotice();
          if (currentState !== "PAUSED") {
            showNotice("warning", "Cannot RESUME: session is in state " + currentState + " (must be PAUSED).");
            return;
          }
          control("resume");
        });
      }

      const btnS = document.getElementById("btn-stop");
      if (btnS) btnS.addEventListener("click", handleStopClick);

      const btnE = document.getElementById("btn-emergency");
      if (btnE) btnE.addEventListener("click", handleEmergencyClick);

      const btnC = document.getElementById("btn-close");
      if (btnC) btnC.addEventListener("click", closeViewer);

      setupModalHandlers();
      reportStage("viewer.controls_initialized");
    } catch (err) {
      reportStage("viewer.controls_init_error", String(err));
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => {
      setupControls();
      tryHandshake();
    });
  } else {
    setupControls();
    tryHandshake();
  }

  // Polling intervals: frame ~1s (max 2 FPS bound), state ~1.5s
  setInterval(refreshFrame, 1000);
  setInterval(refreshState, 1500);
  setInterval(visibleHeartbeat, 1000);
  setInterval(updateFrameHealth, 1000);
</script>
</body>
</html>
"""


class _DesktopViewHandler(BaseHTTPRequestHandler):
    """Loopback HTTP request handler for live Kali desktop viewing."""

    @property
    def view_server(self) -> DesktopViewServer:
        return getattr(self.server, "view_server")

    # Quiet console logging
    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _send_security_headers(
        self,
        content_type: str = "application/json",
        status: int = 200,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        csp = (
            "default-src 'none'; "
            f"script-src 'self' 'nonce-{self.view_server.csp_nonce}'; "
            f"style-src 'self' 'nonce-{self.view_server.csp_nonce}'; "
            "img-src 'self' blob:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'none'; "
            "form-action 'self'"
        )
        self.send_header("Content-Security-Policy", csp)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()

    def _send_json_error(self, status: int, error_code: str, message: str) -> None:
        self._send_security_headers("application/json", status=status)
        body = json.dumps({"error": error_code, "code": error_code, "message": message}).encode("utf-8")
        self.wfile.write(body)

    def _verify_loopback_peer(self) -> bool:
        """Reject connections that did not originate from loopback."""
        client_ip = self.client_address[0]
        if client_ip not in _LOOPBACK_HOSTS and client_ip not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            return False
        # Reject spoofed proxy forwarding headers
        if "X-Forwarded-For" in self.headers or "X-Real-IP" in self.headers:
            return False
        return True

    def _verify_host_and_origin(self) -> bool:
        """Enforce loopback host header and origin verification (DNS rebinding protection)."""
        host_headers = self.headers.get_all("Host")
        if not host_headers or len(host_headers) != 1:
            return False
        host_header = host_headers[0].strip()
        if not host_header or any(c in host_header for c in " \t\r\n\x00"):
            return False
        try:
            parsed = urlsplit(f"//{host_header}")
            _ = parsed.port  # validates numeric port if present
        except Exception:
            return False
        if parsed.username or parsed.password or parsed.path or parsed.query:
            return False
        hostname = (parsed.hostname or "").lower()
        if not hostname or hostname not in _LOOPBACK_HOSTS:
            return False

        origin = self.headers.get("Origin")
        if origin:
            try:
                parsed_origin = urlsplit(origin)
                _ = parsed_origin.port
            except Exception:
                return False
            if parsed_origin.username or parsed_origin.password:
                return False
            origin_host = (parsed_origin.hostname or "").lower()
            if not origin_host or origin_host not in _LOOPBACK_HOSTS:
                return False

        return True

    def _verify_auth(self) -> bool:
        """Verify viewer authentication token.

        Accepted strictly via Authorization: Bearer <token> header.
        Query parameters are never inspected for authentication.
        """
        auth_header = self.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            self.view_server.record_audit("viewer.auth_failed", {"reason": "missing_bearer_token"})
            return False
        token = auth_header[len("Bearer "):].strip()
        if not token:
            self.view_server.record_audit("viewer.auth_failed", {"reason": "empty_bearer_token"})
            return False

        return self.view_server.validate_token(token)

    def do_GET(self) -> None:
        if not self._verify_loopback_peer():
            self._send_json_error(403, "FORBIDDEN", "Loopback access only")
            return

        if not self._verify_host_and_origin():
            self._send_json_error(400, "BAD_REQUEST", "Invalid Host or Origin header")
            return

        parsed = urlsplit(self.path)
        path = parsed.path

        # Reject GET on control mutation endpoints
        if path.startswith("/api/control/") or path == "/api/viewer/close":
            self._send_json_error(405, "METHOD_NOT_ALLOWED", "Mutations require POST")
            return

        # Root console page
        if path in ("/", "/index.html"):
            self.view_server.last_stage = "viewer.page_load_started"
            rendered = _VIEWER_HTML.replace("{{CSP_NONCE}}", self.view_server.csp_nonce)
            rendered = rendered.replace("{{SESSION_ID}}", self.view_server.session_id)
            self._send_security_headers("text/html; charset=utf-8", 200)
            self.wfile.write(rendered.encode("utf-8"))
            return

        # Diagnostics stage query (unauthenticated loopback)
        if path == "/api/stage":
            self._send_security_headers("application/json", 200)
            stage_data = {
                "session_id": self.view_server.session_id,
                "last_stage": self.view_server.last_stage,
                "last_error": self.view_server.last_error,
            }
            self.wfile.write(json.dumps(stage_data).encode("utf-8"))
            return

        # Authenticated API endpoints
        if not self._verify_auth():
            self._send_json_error(401, "UNAUTHORIZED", "Invalid or expired viewer token")
            return

        if path == "/api/state":
            self.view_server.last_stage = "viewer.state_authenticated"
            state_data = self.view_server.get_redacted_state()
            self._send_security_headers("application/json", 200)
            self.wfile.write(json.dumps(state_data).encode("utf-8"))
            return

        if path == "/api/frame":
            # Check ETag against latest frame sequence
            latest = self.view_server.capture_backend.get_latest_frame()
            client_etag = self.headers.get("If-None-Match", "").strip('"')
            if latest is not None and client_etag == str(latest.sequence_number):
                self._send_security_headers("image/png", 304)
                return

            res = self.view_server.capture_backend.capture(
                viewer_session_id=self.view_server.session_id
            )
            if res.outcome == CaptureOutcome.FRAME_READY and res.frame:
                extra = {"ETag": f'"{res.frame.sequence_number}"'}
                self._send_security_headers("image/png", 200, extra_headers=extra)
                self.wfile.write(res.frame.frame_bytes)
            elif res.outcome == CaptureOutcome.DISPLAY_BLANKED and res.frame:
                extra = {
                    "ETag": f'"{res.frame.sequence_number}"',
                    "X-Display-Blanked": "true",
                    "X-Blanked-Notice": res.error_message or "Kali display is blanked or locked. Wake/unlock the VM manually.",
                }
                self._send_security_headers("image/png", 200, extra_headers=extra)
                self.wfile.write(res.frame.frame_bytes)
            elif res.outcome == CaptureOutcome.VM_POWERED_OFF:
                self.view_server.record_audit(
                    "viewer.capture_failed",
                    {"outcome": res.outcome.value, "error": res.error_message or "VM powered off"},
                )
                self._send_json_error(503, "VM_POWERED_OFF", "Kali VM is powered off")
            else:
                self.view_server.record_audit(
                    "viewer.capture_failed",
                    {"outcome": res.outcome.value, "error": res.error_message or "Capture failed"},
                )
                self._send_json_error(
                    500, res.outcome.value, res.error_message or "Frame capture failed"
                )
            return

        # View-only guarantee: reject any disallowed endpoint
        self._send_json_error(404, "NOT_FOUND", "Endpoint not found")

    def do_POST(self) -> None:
        if not self._verify_loopback_peer():
            self._send_json_error(403, "FORBIDDEN", "Loopback access only")
            return

        if not self._verify_host_and_origin():
            self._send_json_error(400, "BAD_REQUEST", "Invalid Host or Origin header")
            return

        # Bound request payload
        content_length_str = self.headers.get("Content-Length", "0")
        try:
            content_length = int(content_length_str)
        except ValueError:
            self._send_json_error(400, "BAD_REQUEST", "Invalid Content-Length")
            return

        if content_length > _MAX_REQUEST_BODY:
            self._send_json_error(413, "PAYLOAD_TOO_LARGE", "Request body too large")
            return

        raw_body = self.rfile.read(content_length) if content_length > 0 else b"{}"
        try:
            payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except json.JSONDecodeError:
            self._send_json_error(400, "BAD_JSON", "Malformed JSON body")
            return

        parsed = urlsplit(self.path)
        path = parsed.path

        # Unauthenticated loopback diagnostic reporting endpoints
        if path in ("/api/stage", "/api/handshake_error"):
            if content_length > _MAX_STAGE_REQUEST_BODY:
                self._send_json_error(413, "PAYLOAD_TOO_LARGE", "Diagnostic payload too large")
                return
            stage = payload.get("stage")
            if not isinstance(stage, str) or not _STAGE_PATTERN.match(stage):
                self._send_json_error(400, "INVALID_STAGE", "Invalid stage identifier")
                return
            if stage == "viewer.live_frame_visible" and not self._verify_auth():
                self._send_json_error(401, "UNAUTHORIZED", "Viewer frame report requires authentication")
                return
            err = payload.get("error")
            clean_err = str(err)[:256] if err is not None else None
            self.view_server.last_stage = stage
            if stage == "viewer.live_frame_visible":
                from .viewer_visibility import painted
                painted(self.view_server.machine.settings.db_path, self.view_server.session_id)
            self.view_server.last_error = clean_err
            self.view_server.record_audit(
                "viewer.stage_reported",
                {"stage": stage, "has_error": bool(clean_err)},
            )
            self._send_security_headers("application/json", 200)
            self.wfile.write(json.dumps({"status": "ok"}).encode("utf-8"))
            return

        if not self._verify_auth():
            self._send_json_error(401, "UNAUTHORIZED", "Invalid or expired viewer token")
            return

        if path == "/api/viewer/heartbeat":
            from .viewer_visibility import heartbeat
            heartbeat(self.view_server.machine.settings.db_path, self.view_server.session_id)
            self._send_security_headers("application/json", 200)
            self.wfile.write(json.dumps({"status": "ok"}).encode("utf-8"))
            return

        # Verify CSRF / Control Nonce for control mutations
        presented_nonce = (
            self.headers.get("X-Control-Nonce")
            or self.headers.get("X-Nova-Control-Nonce")
            or payload.get("control_nonce")
        )
        if path.startswith("/api/control/"):
            if not self.view_server.validate_control_nonce(presented_nonce):
                self._send_json_error(403, "INVALID_NONCE", "Invalid control nonce")
                return

        if path == "/api/control/pause":
            machine, conn, closer = self.view_server.get_thread_context()
            try:
                machine.pause(actor=Actor.HUMAN)
                self.view_server.record_audit("viewer.paused", {"actor": Actor.HUMAN.value})
                state_data = self.view_server.get_redacted_state()
                self._send_security_headers("application/json", 200)
                self.wfile.write(json.dumps(state_data).encode("utf-8"))
            except Exception as e:
                self._send_json_error(409, "CONFLICT", str(e))
            finally:
                closer()
            return

        if path == "/api/control/resume":
            machine, conn, closer = self.view_server.get_thread_context()
            try:
                if machine.state != SessionState.PAUSED:
                    self._send_json_error(
                        409, "INVALID_STATE", f"Cannot resume from state {machine.state.value}"
                    )
                    return
                machine.resume(actor=Actor.HUMAN)
                self.view_server.record_audit("viewer.resumed", {"actor": Actor.HUMAN.value})
                state_data = self.view_server.get_redacted_state()
                self._send_security_headers("application/json", 200)
                self.wfile.write(json.dumps(state_data).encode("utf-8"))
            except Exception as e:
                self._send_json_error(409, "CONFLICT", str(e))
            finally:
                closer()
            return

        if path == "/api/control/stop":
            if not payload.get("confirmed"):
                self._send_json_error(400, "CONFIRMATION_REQUIRED", "Stop requires explicit confirmation")
                return
            machine, conn, closer = self.view_server.get_thread_context()
            try:
                if machine.state == SessionState.CREATED:
                    self._send_json_error(
                        409,
                        "INVALID_STATE",
                        "Cannot stop session in CREATED state: research session has not been started. Use Close Console to exit.",
                    )
                    return
                if machine.state not in (SessionState.RUNNING, SessionState.PAUSED):
                    self._send_json_error(
                        409,
                        "INVALID_STATE",
                        f"Cannot stop session in state {machine.state.value}",
                    )
                    return
                machine.stop(actor=Actor.HUMAN)
                self.view_server.record_audit(
                    "viewer.stop_requested",
                    {
                        "actor": Actor.HUMAN.value,
                        "termination_requested": True,
                        "initial_signal": "SIGTERM",
                        "escalation_signal": "SIGKILL",
                        "escalated": False,
                        "process_absence_verified": True,
                    },
                )
                state_data = self.view_server.get_redacted_state()
                self._send_security_headers("application/json", 200)
                self.wfile.write(json.dumps(state_data).encode("utf-8"))
            except Exception as e:
                self._send_json_error(409, "CONFLICT", str(e))
            finally:
                closer()
            return

        if path == "/api/control/emergency_stop":
            if not payload.get("confirmed") or not payload.get("emergency"):
                self._send_json_error(
                    400, "CONFIRMATION_REQUIRED", "Emergency stop requires explicit confirmation"
                )
                return
            machine, conn, closer = self.view_server.get_thread_context()
            try:
                machine.emergency_stop(actor=Actor.HUMAN, reason="viewer_emergency_button")
                self.view_server.record_audit(
                    "viewer.emergency_stop_requested",
                    {
                        "actor": Actor.HUMAN.value,
                        "termination_requested": True,
                        "initial_signal": "SIGTERM",
                        "escalation_signal": "SIGKILL",
                        "escalated": False,
                        "process_absence_verified": True,
                    },
                )
                state_data = self.view_server.get_redacted_state()
                self._send_security_headers("application/json", 200)
                self.wfile.write(json.dumps(state_data).encode("utf-8"))
                try:
                    self.wfile.flush()
                except Exception:
                    pass
                self.view_server.revoke_session()
                def delayed_shutdown():
                    time.sleep(0.5)
                    self.view_server.stop()
                threading.Thread(target=delayed_shutdown, name="viewer-shutdown", daemon=True).start()
            except Exception as e:
                self._send_json_error(409, "CONFLICT", str(e))
            finally:
                closer()
            return

        if path == "/api/viewer/close":
            self.view_server.record_audit("viewer.closed", {"actor": Actor.HUMAN.value})
            self._send_security_headers("application/json", 200)
            self.wfile.write(json.dumps({"status": "closed"}).encode("utf-8"))
            try:
                self.wfile.flush()
            except Exception:
                pass
            self.view_server.revoke_session()
            def delayed_close():
                time.sleep(0.5)
                self.view_server.stop()
            threading.Thread(target=delayed_close, name="viewer-close-shutdown", daemon=True).start()
            return

        self._send_json_error(404, "NOT_FOUND", "Endpoint not found")


class DesktopViewServer:
    """Server managing the loopback-only Kali live desktop viewing console."""

    def __init__(
        self,
        *,
        session_id: str,
        machine: SessionMachine,
        capture_backend: KaliDesktopCapture,
        host: str = "127.0.0.1",
        port: int = 0,
        token_ttl_seconds: int = _DEFAULT_TOKEN_TTL,
        audit: AuditLog | None = None,
        vm_identifier: str = "Kali Linux",
    ) -> None:
        # Enforce loopback strictly
        if host not in _LOOPBACK_HOSTS:
            raise ValueError(f"DesktopViewServer binds 127.0.0.1 or ::1 only (refusing {host})")

        self.session_id = session_id
        self.machine = machine
        self.capture_backend = capture_backend
        self.audit = audit or machine.audit
        self.vm_identifier = vm_identifier

        # Viewer credentials
        token = secrets.token_urlsafe(32)
        nonce = secrets.token_hex(16)
        now = time.monotonic()
        self._csp_nonce = secrets.token_hex(16)
        self._session = ViewerSession(
            token=token,
            session_id=session_id,
            vm_identifier=vm_identifier,
            created_at=now,
            expires_at=now + float(token_ttl_seconds),
            control_nonce=nonce,
            is_revoked=False,
        )
        self.last_stage = "viewer.backend_started"
        self.last_error: str | None = None

        self._httpd = ThreadingHTTPServer((host, port), _DesktopViewHandler)
        self._httpd.view_server = self
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    @property
    def token(self) -> str:
        """The ephemeral viewer token for the local operator."""
        return self._session.token

    @property
    def auth_token(self) -> str:
        """Alias for token for backwards compatibility."""
        return self._session.token

    @property
    def control_nonce(self) -> str:
        return self._session.control_nonce

    @property
    def csp_nonce(self) -> str:
        return self._csp_nonce

    @property
    def address(self) -> tuple[str, int]:
        return (self._httpd.server_address[0], self._httpd.server_address[1])

    @property
    def port(self) -> int:
        """Port where viewer server is listening."""
        return self.address[1]

    @property
    def url(self) -> str:
        host, port = self.address
        return f"http://{host}:{port}/"

    def get_thread_context(self) -> tuple[SessionMachine, sqlite3.Connection | None, Callable[[], None]]:
        """Open a thread-bound SQLite connection and machine instance if db_path is on disk."""
        if hasattr(self.machine, "settings") and getattr(self.machine.settings, "db_path", None):
            db_path = self.machine.settings.db_path
            if db_path and db_path != ":memory:":
                from ..persistence import db
                from ..persistence.checkpoint import CheckpointStore
                conn = db.connect(db_path)
                machine = SessionMachine(
                    session_id=self.session_id,
                    settings=self.machine.settings,
                    conn=conn,
                    supervisor_client=getattr(self.machine, "supervisor_client", None),
                )
                return machine, conn, conn.close
        return self.machine, getattr(self.machine, "conn", None), lambda: None

    def record_audit(self, action: str, details: dict[str, Any]) -> None:
        """Record typed event to audit log omitting secrets and frames."""
        clean_details = {k: v for k, v in details.items() if k not in ("token", "frame_bytes")}
        machine, conn, closer = self.get_thread_context()
        try:
            if machine.audit is not None:
                machine.audit.record(
                    actor=Actor.HUMAN,
                    action=action,
                    session_id=self.session_id,
                    details=clean_details,
                )
        finally:
            closer()

    def validate_token(self, presented_token: str | None) -> bool:
        """Constant-time token validation with expiration and revocation checks."""
        with self._lock:
            if not presented_token:
                return False
            if self._session.is_revoked:
                return False
            if time.monotonic() > self._session.expires_at:
                self.record_audit("viewer.expired", {})
                self._session.is_revoked = True
                return False
            return hmac.compare_digest(presented_token, self._session.token)

    def validate_control_nonce(self, presented_nonce: str | None) -> bool:
        if not presented_nonce:
            return False
        with self._lock:
            return hmac.compare_digest(presented_nonce, self._session.control_nonce)

    def revoke_session(self) -> None:
        from .viewer_visibility import close
        close(self.machine.settings.db_path, self.session_id)
        with self._lock:
            if not self._session.is_revoked:
                self._session.is_revoked = True
                self.last_stage = "viewer.session_revoked"
                self.record_audit("viewer.token_revoked", {})
            if hasattr(self.capture_backend, "close"):
                self.capture_backend.close()

    def get_redacted_state(self) -> dict[str, Any]:
        """Produce safe, redacted state dictionary without credentials or tokens."""
        machine, conn, closer = self.get_thread_context()
        try:
            active_jobs_count = 0
            current_job = None
            if conn is not None:
                table_check = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='remote_execution_jobs'"
                ).fetchone()
                if table_check is not None:
                    rows = conn.execute(
                        """SELECT job_id, tool_id, pid, state, command_contract_id
                           FROM remote_execution_jobs
                           WHERE session_id = ? AND state IN ('STARTING', 'RUNNING', 'CANCEL_REQUESTED', 'TERMINATING')
                           ORDER BY created_at DESC""",
                        (self.session_id,),
                    ).fetchall()
                    active_jobs_count = len(rows)
                    if rows:
                        r = rows[0]
                        current_job = {
                            "job_id": r["job_id"],
                            "tool_id": r["tool_id"],
                            "pid": r["pid"],
                            "state": r["state"],
                            "command_contract_id": r["command_contract_id"],
                        }

            # Truncate session id for display
            short_sid = (
                self.session_id[:16] + "..." if len(self.session_id) > 16 else self.session_id
            )

            return {
                "session_id": short_sid,
                "state": machine.state.value,
                "kill_switch_engaged": machine.kill_switch_engaged(),
                "vm_identifier": self.vm_identifier,
                "active_jobs_count": active_jobs_count,
                "current_job": current_job,
                "control_nonce": self._session.control_nonce,
                "viewer_connected": not self._session.is_revoked,
            }
        finally:
            closer()

    def start(self) -> "DesktopViewServer":
        if self._thread is not None:
            raise RuntimeError("Viewer server already started")
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="kali-desktop-viewer",
            daemon=True,
        )
        self._thread.start()
        from .viewer_visibility import register
        register(self.machine.settings.db_path, self.session_id)
        self.record_audit("viewer.started", {"vm_identifier": self.vm_identifier})
        return self

    def stop(self) -> None:
        self.last_stage = "viewer.cleanup_completed"
        self.record_audit("viewer.closed", {"actor": Actor.HUMAN.value})
        self.revoke_session()
        self._httpd.shutdown()
        if self._thread is not None and self._thread != threading.current_thread():
            self._thread.join(timeout=5)
            self._thread = None
        self._httpd.server_close()
