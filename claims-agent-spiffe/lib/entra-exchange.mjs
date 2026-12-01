// The two token requests that turn a JWT-SVID into an Entra Agent ID access
// token. Neither carries a secret: the first is authenticated by the JWT-SVID
// (matched against the federated credential on the blueprint), the second by
// the exchange token the first one returned.
//
//   request 1  client_id = blueprint, fmi_path = agent identity,
//              client_assertion = JWT-SVID, scope = api://AzureADTokenExchange/.default
//              -> exchange token T1
//   request 2  client_id = agent identity, client_assertion = T1,
//              scope = the resource (Claims API)
//              -> access token
//
// Errors carry Entra's `error`, `error_codes`, `trace_id` and `correlation_id`.
// They never carry a token: the request body is never quoted and the error
// description is redacted before it is used.

import { redact } from "./trace.mjs";

export const DEFAULT_AUTHORITY_HOST = "https://login.microsoftonline.com";
export const TOKEN_EXCHANGE_AUDIENCE = "api://AzureADTokenExchange";
export const TOKEN_EXCHANGE_SCOPE = `${TOKEN_EXCHANGE_AUDIENCE}/.default`;
export const CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

// AADSTS70021: "No matching federated identity record found for presented
// assertion". Entra answers this for a short while after a federated
// credential is created (replication), so it is the one error worth retrying.
// A real mismatch of issuer, subject or audience gives the same code and
// simply fails again once the retries are used up.
export const RETRYABLE_ERROR_CODE = 70021;
export const DEFAULT_RETRY = Object.freeze({ retries: 4, delayMs: 3000 });

export class EntraTokenError extends Error {
  constructor(message, info = {}) {
    super(message);
    this.name = "EntraTokenError";
    this.status = info.status;
    this.error = info.error;
    this.errorCodes = info.errorCodes ?? [];
    this.traceId = info.traceId;
    this.correlationId = info.correlationId;
    this.attempts = info.attempts;
  }
}

export function tokenEndpoint(authorityHost, tenantId) {
  const host = String(authorityHost || DEFAULT_AUTHORITY_HOST).replace(/\/+$/, "");
  return `${host}/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`;
}

/** A short, token-free reason for a fetch() that threw. */
export function describeFetchFailure(err) {
  if (err?.name === "TimeoutError" || err?.name === "AbortError") return "the request timed out";
  const cause = err?.cause;
  return cause?.code || cause?.message || err?.message || "request failed";
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function isRetryable(body) {
  const codes = Array.isArray(body?.error_codes) ? body.error_codes.map(Number) : [];
  return codes.includes(RETRYABLE_ERROR_CODE) || /AADSTS70021\b/.test(String(body?.error_description ?? ""));
}

function errorFromResponse(label, status, body, assertion, attempts) {
  if (!body || typeof body !== "object") {
    return new EntraTokenError(`${label} failed: HTTP ${status} with a body that is not JSON.`, { status, attempts });
  }
  const errorCodes = Array.isArray(body.error_codes) ? body.error_codes : [];
  const description = redact(String(body.error_description ?? ""), [assertion]).replace(/\s+/g, " ").trim().slice(0, 600);
  const message =
    `${label} failed: HTTP ${status}` +
    ` error=${redact(String(body.error ?? "(none)"), [assertion])}` +
    ` error_codes=[${errorCodes.join(",")}]` +
    ` trace_id=${body.trace_id ?? "(none)"}` +
    ` correlation_id=${body.correlation_id ?? "(none)"}` +
    (attempts > 1 ? ` after ${attempts} attempts` : "") +
    (description ? `: ${description}` : "");
  return new EntraTokenError(message, {
    status,
    error: body.error,
    errorCodes,
    traceId: body.trace_id,
    correlationId: body.correlation_id,
    attempts,
  });
}

/**
 * Posts one form-encoded client_credentials request with a client assertion.
 * Retries only on AADSTS70021, at most `retry.retries` times, waiting
 * `retry.delayMs` times the attempt number in between.
 */
async function postTokenRequest({ label, url, form, retry = {}, timeoutMs = 30_000 }) {
  const { retries, delayMs } = { ...DEFAULT_RETRY, ...retry };
  const assertion = form.client_assertion;

  for (let attempt = 1; ; attempt += 1) {
    let response;
    try {
      response = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
        body: new URLSearchParams(form).toString(),
        redirect: "error", // never re-post the assertion somewhere else
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (err) {
      throw new EntraTokenError(`${label} failed: cannot reach ${url}: ${describeFetchFailure(err)}`, { attempts: attempt });
    }

    let body;
    try {
      body = JSON.parse(await response.text());
    } catch {
      body = undefined;
    }

    if (response.ok && typeof body?.access_token === "string" && body.access_token.length > 0) {
      return { token: body.access_token, expiresIn: body.expires_in, attempts: attempt };
    }
    if (response.ok) {
      throw new EntraTokenError(`${label} failed: HTTP ${response.status} without an access_token.`, {
        status: response.status,
        attempts: attempt,
      });
    }
    if (isRetryable(body) && attempt <= retries) {
      await sleep(delayMs * attempt);
      continue;
    }
    throw errorFromResponse(label, response.status, body, assertion, attempt);
  }
}

/**
 * Token request 1: the blueprint, authenticated by the JWT-SVID, asks for an
 * exchange token (T1) for one of its agent identities (`fmi_path`).
 */
export function requestExchangeToken({ authorityHost, tenantId, blueprintClientId, fmiPath, svid, retry, timeoutMs }) {
  return postTokenRequest({
    label: "token request 1 (JWT-SVID -> exchange token)",
    url: tokenEndpoint(authorityHost, tenantId),
    form: {
      client_id: blueprintClientId,
      scope: TOKEN_EXCHANGE_SCOPE,
      fmi_path: fmiPath,
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: svid,
      grant_type: "client_credentials",
    },
    retry,
    timeoutMs,
  });
}

/**
 * Token request 2: the agent identity, authenticated by T1, asks for an
 * app-only access token for the resource.
 */
export function requestAccessToken({ authorityHost, tenantId, agentIdentityClientId, scope, exchangeToken, retry, timeoutMs }) {
  return postTokenRequest({
    label: "token request 2 (exchange token -> access token)",
    url: tokenEndpoint(authorityHost, tenantId),
    form: {
      client_id: agentIdentityClientId,
      scope,
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: exchangeToken,
      grant_type: "client_credentials",
    },
    retry,
    timeoutMs,
  });
}
