/**
 * Client-side form validation -- a MIRROR of the backend command contract.
 *
 * The authority is Python: `bugbounty_ai/app/commands.py` re-validates every
 * field, and the engine re-validates scope again through ScopeGuard and
 * ProgramPolicy. Nothing here grants anything; it exists so the operator gets
 * immediate feedback instead of a round trip.
 *
 * The bounds and the accepted shapes below are copied from that module and are
 * pinned by a test that imports the Python constants and compares them. This
 * file must never be LOOSER than the backend (which would produce a form that
 * accepts input the engine rejects) and never invent a rule of its own.
 */

/** commands.MAX_TARGET_LEN -- a full URL, not just a host token. */
export const MAX_TARGET_LEN = 2048;
/** commands.MAX_SCOPE_LEN. */
export const MAX_SCOPE_LEN = 253;
/** commands.MAX_OBJECTIVE_LEN. */
export const MAX_OBJECTIVE_LEN = 2000;
/** commands.MAX_SESSION_ID_LEN. */
export const MAX_SESSION_ID_LEN = 128;

/**
 * commands._HOST_TOKEN. No whitespace, no shell metacharacters, no control
 * characters, no leading '-' (option-injection shape), and no URL scheme or
 * path: the backend takes a host/scope TOKEN, not a URL.
 *
 * JavaScript's `$` (without the `m` flag) matches only at the very end of the
 * input, so this is the direct equivalent of Python's `\A...\Z`.
 */
const HOST_TOKEN = /^[A-Za-z0-9*][A-Za-z0-9._:-]{0,252}$/;

export type Validated =
  | { readonly ok: true; readonly value: string }
  | { readonly ok: false; readonly message: string };

function hasControlCharacter(value: string): boolean {
  for (const ch of value) {
    if (ch < " " || ch === "\x7f") {
      return true;
    }
  }
  return false;
}

/** commands._require_text. */
export function validateText(label: string, raw: string, maxLen: number): Validated {
  if (raw.trim() === "") {
    return { ok: false, message: `${label} must not be empty` };
  }
  if (raw.length > maxLen) {
    return { ok: false, message: `${label} exceeds ${maxLen} characters` };
  }
  if (hasControlCharacter(raw)) {
    return { ok: false, message: `${label} contains control characters` };
  }
  return { ok: true, value: raw };
}

/** commands._require_host_token. */
export function validateHostToken(label: string, raw: string, maxLen: number): Validated {
  const text = validateText(label, raw, maxLen);
  if (!text.ok) {
    return text;
  }
  if (!HOST_TOKEN.test(text.value)) {
    return {
      ok: false,
      message: `${label} must be a host or address token — no scheme, path, space or quote`,
    };
  }
  return text;
}

/**
 * A research target: an http/https URL (scheme/host/port/path preserved by the
 * backend) OR a bare host / host:port token. Mirrors commands.parse_target for
 * immediate feedback; the backend re-validates and is the authority. Dangerous
 * schemes (javascript:, data:, file:, blob:, ftp:, mailto:, tel:, ...) are
 * refused here too.
 */
export function validateTarget(raw: string): Validated {
  const text = validateText("Target", raw, MAX_TARGET_LEN);
  if (!text.ok) {
    return text;
  }
  const value = text.value;
  const lowered = value.toLowerCase();
  if (lowered.startsWith("http://") || lowered.startsWith("https://") || lowered.startsWith("system://")) {
    try {
      const url = new URL(value);
      if (url.protocol !== "http:" && url.protocol !== "https:" && url.protocol !== "system:") {
        return { ok: false, message: "Target must use http://, https:// or system://" };
      }
      if (url.hostname === "") {
        return { ok: false, message: "Target URL has no host" };
      }
      return { ok: true, value };
    } catch {
      return { ok: false, message: "Target is not a valid URL" };
    }
  }
  if (value.includes("://")) {
    return { ok: false, message: "Target must use http://, https:// or system://" };
  }
  // A "word:rest" where rest is not a pure port is an unsupported scheme.
  const colon = value.indexOf(":");
  if (colon !== -1) {
    const rest = value.slice(colon + 1);
    if (!/^[0-9]+$/.test(rest)) {
      return { ok: false, message: "Target must use http:// or https://" };
    }
  }
  // Otherwise a bare host / host:port token.
  return validateHostToken("Target", value, MAX_TARGET_LEN);
}

export function validateScope(raw: string): Validated {
  return validateHostToken("Scope", raw, MAX_SCOPE_LEN);
}

export function validateObjective(raw: string): Validated {
  return validateText("Objective", raw, MAX_OBJECTIVE_LEN);
}
