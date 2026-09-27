/**
 * Entry point for the Nova desktop window.
 *
 * Picks the API implementation from what the host actually provides: the real
 * engine bridge inside the Nova desktop window, and the refusing stub anywhere
 * else (a plain browser opening the file, for instance), so the page degrades
 * to honest empty states instead of throwing.
 *
 * This module touches no engine detail of its own. It holds no token, no port
 * and no URL -- see `api/tauri_bridge.ts`, the single file that talks to the
 * desktop host, and `src-tauri/src/lib.rs`, where the token actually lives.
 */
import { NovaApp } from "./app.js";
import { DisconnectedResearchApi } from "./api/contract.js";
import type { ResearchApi } from "./api/contract.js";
import { EngineResearchApi } from "./api/engine.js";

function required(id: string): HTMLElement {
  const node = document.getElementById(id);
  if (node === null) {
    throw new Error(`missing element: ${id}`);
  }
  return node;
}

function chooseApi(): ResearchApi {
  return EngineResearchApi.isAvailable()
    ? new EngineResearchApi()
    : new DisconnectedResearchApi();
}

window.addEventListener("DOMContentLoaded", () => {
  const app = new NovaApp(
    chooseApi(),
    required("nav"),
    required("view"),
    required("connection"),
  );
  // Release the activity timer when the window goes away.
  window.addEventListener("beforeunload", () => app.dispose());
  app.start();
});
