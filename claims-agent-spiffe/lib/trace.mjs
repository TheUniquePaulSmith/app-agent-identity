// The step-by-step trace the workload prints, and the rule that keeps tokens
// out of it.
//
// Only allow-listed, non-secret claims are shown for each hop. A token itself
// appears only as `<jwt, N chars>`. As a second line of defence every line
// passes through redact() on its way out: tokens registered with protect(),
// and anything else shaped like a JWT, are replaced before they are written.
//
// The one exception is opt-in: with showTokens (the --show-tokens flag, meant
// for demos and teaching) the raw tokens are part of the output and nothing is
// redacted. Never use it where the output is kept.

// Claims shown per hop. Anything not listed here is never printed.
export const TRACED_CLAIMS = Object.freeze({
  svid: Object.freeze(["iss", "sub", "aud", "exp"]),
  exchangeToken: Object.freeze(["aud", "azp", "sub"]),
  accessToken: Object.freeze(["azp", "roles", "xms_par_app_azp", "xms_act_fct", "idtyp", "aud"]),
});

const JWT_SHAPE = /eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*/g;

/** The only form in which a token may be shown. */
export function describeToken(token) {
  return `<jwt, ${String(token).length} chars>`;
}

/** Replaces the given tokens, and anything else shaped like a JWT, with `<jwt, N chars>`. */
export function redact(text, tokens = []) {
  let out = String(text);
  for (const token of tokens) {
    if (token) out = out.split(token).join(describeToken(token));
  }
  return out.replace(JWT_SHAPE, (match) => describeToken(match));
}

/**
 * Decodes the payload of a JWT WITHOUT verifying it. Used for the trace and
 * for the local pre-check only: Entra and the Claims API do the verifying.
 * The error it throws never contains the token.
 */
export function decodeJwtClaims(token) {
  const parts = typeof token === "string" ? token.split(".") : [];
  if (parts.length !== 3 || parts.some((part) => part.length === 0)) {
    throw new Error("not a JWT (expected three dot-separated parts)");
  }
  let claims;
  try {
    claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  } catch {
    throw new Error("not a JWT (the payload is not JSON)");
  }
  if (!claims || typeof claims !== "object" || Array.isArray(claims)) {
    throw new Error("not a JWT (the payload is not a JSON object)");
  }
  return claims;
}

/** The allow-listed claims of one hop; a claim the token does not carry is null. */
export function pickClaims(claims, names) {
  return Object.fromEntries(names.map((name) => [name, claims?.[name] ?? null]));
}

function formatClaim(name, value) {
  if (value === null || value === undefined) return "(absent)";
  if (name === "exp" && typeof value === "number") {
    return `${value} (${new Date(value * 1000).toISOString()})`;
  }
  return typeof value === "string" ? value : JSON.stringify(value);
}

const TITLE = "claims-agent-spiffe: JWT-SVID (SPIRE) -> Entra Agent ID -> Claims API";
const RULE = "=".repeat(76);
const LABEL_WIDTH = 22; // fits "claim xms_par_app_azp"

function renderStep({ step, name, ok, details = {}, claims, error }) {
  const lines = [`[${step}] ${name}: ${ok ? "OK" : "FAILED"}`];
  for (const [label, value] of Object.entries(details)) {
    lines.push(`      ${label.padEnd(LABEL_WIDTH)} ${value}`);
  }
  for (const [claim, value] of Object.entries(claims ?? {})) {
    lines.push(`      ${`claim ${claim}`.padEnd(LABEL_WIDTH)} ${formatClaim(claim, value)}`);
  }
  if (error) lines.push(`      ${"error".padEnd(LABEL_WIDTH)} ${error}`);
  return lines;
}

/**
 * @param {{ json?: boolean, write?: (line: string) => void }} [options]
 *   json: collect the steps and write one JSON document at the end.
 *   write: where lines go (default: stdout).
 *   showTokens: demo mode. Raw tokens are written and nothing is redacted.
 */
export function createTrace({ json = false, showTokens = false, write = (line) => process.stdout.write(`${line}\n`) } = {}) {
  const secrets = new Set();
  const steps = [];
  const tokens = {};
  const clean = (text) => (showTokens ? String(text) : redact(text, secrets));
  const emit = (line) => write(clean(line));

  if (!json) {
    emit(TITLE);
    emit(RULE);
  }

  return {
    /** Registers a token so it can never be written, and returns its printable form. */
    protect(token) {
      secrets.add(token);
      return describeToken(token);
    },

    /** Demo mode only: keeps the raw token under a name (svid, exchangeToken, accessToken) for the output. */
    reveal(name, token) {
      if (!showTokens) return;
      tokens[name] = token;
      if (!json) emit(`      ${`raw ${name}`.padEnd(LABEL_WIDTH)} ${token}`);
    },

    /** Removes every protected token (and anything JWT-shaped) from a text. */
    clean,

    /** Records one step: { step, name, ok, details?, claims?, error? }. */
    step(record) {
      steps.push(record);
      if (!json) for (const line of renderStep(record)) emit(line);
    },

    /** Writes the closing line (or the JSON document) and returns the full result. */
    finish(summary) {
      const result = showTokens ? { ...summary, steps, tokens } : { ...summary, steps };
      if (json) {
        emit(JSON.stringify(result, null, 2));
      } else {
        emit(RULE);
        emit(summary.ok ? `RESULT: PASS (${summary.summary})` : `RESULT: FAIL (${summary.summary})`);
      }
      return result;
    },
  };
}
