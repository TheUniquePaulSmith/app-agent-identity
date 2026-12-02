#!/usr/bin/env node
// Agent workload for the SPIFFE/SPIRE on-prem lab (docs/spiffe-onprem.md).
//
// It runs on a machine that has no Azure managed identity and holds no Entra
// secret. What it is comes from the local SPIRE agent, which attests the
// process and hands it a short-lived JWT-SVID. Entra accepts that JWT-SVID
// through a federated credential on the agent identity blueprint.
//
//   1. Fetch a JWT-SVID (audience api://AzureADTokenExchange) from the SPIFFE
//      Workload API.
//   2. Pre-check it locally: the audience, and the subject if
//      EXPECTED_SPIFFE_ID is set. Nothing is sent to Entra if it fails.
//   3. Token request 1: blueprint + fmi_path + JWT-SVID -> exchange token T1.
//   4. Token request 2: agent identity + T1 -> access token for the Claims API.
//   5. POST /claims/analyze, expecting 200 (the agent holds Claims.Analyze.All).
//   6. POST /claims/archive, expecting 403 (it was never granted archive).
//
// Every step is traced with allow-listed, non-secret claims only. A token
// appears only as `<jwt, N chars>`.
//
// Usage: node agent.mjs [--json] [--fmi-path <agent identity client id>]
//   --json            one machine-readable JSON document instead of the trace
//   --show-tokens     DEMO ONLY: include the raw JWT-SVID, T1 and access token in
//                     the output (used by the web UI tab). Off by default.
//   --fmi-path <id>   act as this agent identity instead of
//                     AGENT_IDENTITY_CLIENT_ID (negative test: an agent
//                     identity that belongs to another blueprint)
//
// Exit code: 0 only if analyze answered 200 and archive answered 403;
//            1 if the flow failed; 2 for a configuration or usage error.

import { realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { loadConfig } from "./lib/config.mjs";
import { fetchJwtSvid } from "./lib/workload-api.mjs";
import {
  TOKEN_EXCHANGE_AUDIENCE,
  TOKEN_EXCHANGE_SCOPE,
  describeFetchFailure,
  requestAccessToken,
  requestExchangeToken,
  tokenEndpoint,
} from "./lib/entra-exchange.mjs";
import { TRACED_CLAIMS, createTrace, decodeJwtClaims, describeToken, pickClaims, redact } from "./lib/trace.mjs";

const USAGE = "Usage: node agent.mjs [--json] [--show-tokens] [--fmi-path <agent identity client id>]";

const EXPECTED_STATUS = Object.freeze({ analyze: 200, archive: 403 });

export function parseCliArgs(argv = []) {
  let values;
  try {
    ({ values } = parseArgs({
      args: argv,
      options: {
        json: { type: "boolean", default: false },
        "show-tokens": { type: "boolean", default: false },
        "fmi-path": { type: "string" },
      },
      strict: true,
      allowPositionals: false,
    }));
  } catch (err) {
    throw new Error(`${err.message}\n${USAGE}`);
  }
  const fmiPath = values["fmi-path"]?.trim();
  if (values["fmi-path"] !== undefined && !fmiPath) throw new Error(`--fmi-path needs a value.\n${USAGE}`);
  return { json: values.json, showTokens: values["show-tokens"], fmiPath };
}

// Claims of a token Entra issued, for the trace only. A token that cannot be
// decoded is not an error here: the Claims API is the one that validates it.
function tracedClaims(token, names) {
  try {
    return pickClaims(decodeJwtClaims(token), names);
  } catch {
    return pickClaims({}, names);
  }
}

// The few fields of a Claims API answer that are worth showing. Never the
// whole body.
function summarizeApiBody(body) {
  const summary = {};
  if (!body || typeof body !== "object") return summary;
  if (typeof body.result === "string") summary.result = body.result;
  if (typeof body.error === "string") summary["api error"] = body.error;
  if (typeof body.detail === "string") summary.detail = body.detail;
  if (Array.isArray(body.required)) summary.required = body.required.join(" or ");
  const callerKind = body._debug?.tokenInfo?.callerKind;
  if (typeof callerKind === "string") summary["API saw caller"] = callerKind;
  return summary;
}

async function postToClaimsApi({ url, accessToken, body, timeoutMs = 30_000 }) {
  let response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(body),
      redirect: "error", // never carry the bearer token to another address
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    throw new Error(`cannot reach the Claims API at ${url}: ${describeFetchFailure(err)}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(await response.text());
  } catch {
    parsed = undefined;
  }
  return { status: response.status, summary: summarizeApiBody(parsed) };
}

/**
 * Runs the whole flow once.
 *
 * @param {object} [options]
 * @param {string[]} [options.argv]        command-line flags (--json, --fmi-path <id>)
 * @param {Record<string, string | undefined>} [options.env]  default process.env
 * @param {string} [options.configPath]    default config.json next to the package
 * @param {(line: string) => void} [options.write]  where the trace goes (default stdout)
 * @param {{ retries?: number, delayMs?: number }} [options.retry]  AADSTS70021 retry policy
 * @returns {Promise<{ ok: boolean, exitCode: number, summary: string, analyzeStatus: number | null,
 *   archiveStatus: number | null, error: { step: number, message: string } | null, steps: object[] }>}
 *
 * A configuration or usage error throws before anything is attempted. Every
 * other failure is returned (ok: false, exitCode: 1) with the trace so far.
 */
export async function run({ argv = [], env = process.env, configPath, write, retry } = {}) {
  const args = parseCliArgs(argv);
  const config = loadConfig({ env, configPath });
  const agentIdentity = args.fmiPath ?? config.agentIdentityClientId;
  const overridden = args.fmiPath !== undefined && args.fmiPath !== config.agentIdentityClientId;
  const tokenUrl = tokenEndpoint(config.authorityHost, config.tenantId);
  const trace = createTrace({ json: args.json, showTokens: args.showTokens, write });

  const outcome = { analyzeStatus: null, archiveStatus: null };
  // The step in progress. If it throws, it is recorded as failed with whatever
  // detail it had gathered, and the flow stops there.
  let stage;

  try {
    // 1. JWT-SVID from the local SPIRE agent.
    stage = {
      step: 1,
      name: "Fetch a JWT-SVID from the SPIFFE Workload API",
      details: { endpoint: config.spiffeEndpointSocket, audience: TOKEN_EXCHANGE_AUDIENCE },
    };
    const svid = await fetchJwtSvid({
      endpoint: config.spiffeEndpointSocket,
      audience: TOKEN_EXCHANGE_AUDIENCE,
      spiffeId: config.expectedSpiffeId || undefined,
    });
    stage.details["JWT-SVID"] = trace.protect(svid.token);
    let svidClaims;
    try {
      svidClaims = decodeJwtClaims(svid.token);
    } catch (err) {
      throw new Error(`the Workload API returned an SVID that is ${err.message}. Nothing was sent to Entra.`);
    }
    trace.step({ ...stage, ok: true, claims: pickClaims(svidClaims, TRACED_CLAIMS.svid) });
    trace.reveal("svid", svid.token);

    // 2. Local pre-check, before the SVID leaves this machine.
    stage = { step: 2, name: "Pre-check the JWT-SVID before anything is sent to Entra", details: {} };
    const audiences = [svidClaims.aud ?? []].flat();
    if (!audiences.includes(TOKEN_EXCHANGE_AUDIENCE)) {
      throw new Error(
        `the SVID audience ${JSON.stringify(svidClaims.aud ?? null)} does not contain ${TOKEN_EXCHANGE_AUDIENCE}. ` +
          "Nothing was sent to Entra."
      );
    }
    stage.details["aud"] = `contains ${TOKEN_EXCHANGE_AUDIENCE}`;
    if (config.expectedSpiffeId) {
      if (svidClaims.sub !== config.expectedSpiffeId) {
        throw new Error(
          `the SVID subject ${JSON.stringify(svidClaims.sub ?? null)} is not the expected ${config.expectedSpiffeId}. ` +
            "Nothing was sent to Entra."
        );
      }
      stage.details["sub"] = "equals EXPECTED_SPIFFE_ID";
    } else {
      stage.details["sub"] = "not checked (EXPECTED_SPIFFE_ID is not set)";
    }
    trace.step({ ...stage, ok: true });

    // 3. Blueprint + JWT-SVID -> exchange token T1.
    stage = {
      step: 3,
      name: "Token request 1: blueprint + JWT-SVID -> exchange token (T1)",
      details: {
        POST: tokenUrl,
        client_id: `${config.blueprintClientId} (blueprint)`,
        fmi_path: `${agentIdentity} (agent identity${overridden ? ", overridden by --fmi-path" : ""})`,
        scope: TOKEN_EXCHANGE_SCOPE,
        grant_type: "client_credentials",
        client_assertion: `${describeToken(svid.token)} (the JWT-SVID)`,
      },
    };
    const exchange = await requestExchangeToken({
      authorityHost: config.authorityHost,
      tenantId: config.tenantId,
      blueprintClientId: config.blueprintClientId,
      fmiPath: agentIdentity,
      svid: svid.token,
      retry,
    });
    stage.details.attempts = exchange.attempts;
    stage.details["T1"] = trace.protect(exchange.token);
    trace.step({ ...stage, ok: true, claims: tracedClaims(exchange.token, TRACED_CLAIMS.exchangeToken) });
    trace.reveal("exchangeToken", exchange.token);

    // 4. Agent identity + T1 -> access token for the Claims API.
    stage = {
      step: 4,
      name: "Token request 2: agent identity + T1 -> access token",
      details: {
        POST: tokenUrl,
        client_id: `${agentIdentity} (agent identity${overridden ? ", overridden by --fmi-path" : ""})`,
        scope: config.claimsApiScope,
        grant_type: "client_credentials",
        client_assertion: `${describeToken(exchange.token)} (T1)`,
      },
    };
    const access = await requestAccessToken({
      authorityHost: config.authorityHost,
      tenantId: config.tenantId,
      agentIdentityClientId: agentIdentity,
      scope: config.claimsApiScope,
      exchangeToken: exchange.token,
      retry,
    });
    stage.details.attempts = access.attempts;
    stage.details["access token"] = trace.protect(access.token);
    trace.step({ ...stage, ok: true, claims: tracedClaims(access.token, TRACED_CLAIMS.accessToken) });
    trace.reveal("accessToken", access.token);

    // 5 and 6. Call the Claims API as the agent identity.
    const calls = [
      { step: 5, key: "analyze", tool: "analyze_claim", name: "Claims API: analyze (allowed for this agent identity)" },
      { step: 6, key: "archive", tool: "archive_claim", name: "Claims API: archive (must be refused)" },
    ];
    for (const call of calls) {
      const url = `${config.claimsApiUrl}/claims/${call.key}`;
      stage = { step: call.step, name: call.name, details: { POST: url, claimId: config.claimId } };
      const answer = await postToClaimsApi({
        url,
        accessToken: access.token,
        body: { claimId: config.claimId, operation: call.key, selectedTool: call.tool },
      });
      outcome[`${call.key}Status`] = answer.status;
      const expected = EXPECTED_STATUS[call.key];
      const ok = answer.status === expected;
      trace.step({
        ...stage,
        ok,
        details: { ...stage.details, status: `${answer.status} (expected ${expected})`, ...answer.summary },
        ...(ok ? {} : { error: `expected HTTP ${expected}, got ${answer.status}` }),
      });
    }
  } catch (err) {
    const message = trace.clean(err?.message || String(err));
    trace.step({ ...stage, ok: false, error: message });
    return trace.finish({
      ok: false,
      exitCode: 1,
      summary: `stopped at step ${stage.step}`,
      ...outcome,
      error: { step: stage.step, message },
    });
  }

  const ok = outcome.analyzeStatus === EXPECTED_STATUS.analyze && outcome.archiveStatus === EXPECTED_STATUS.archive;
  return trace.finish({
    ok,
    exitCode: ok ? 0 : 1,
    summary:
      `analyze ${outcome.analyzeStatus}, expected ${EXPECTED_STATUS.analyze}; ` +
      `archive ${outcome.archiveStatus}, expected ${EXPECTED_STATUS.archive}`,
    ...outcome,
    error: null,
  });
}

function isMain() {
  if (!process.argv[1]) return false;
  try {
    const invoked = pathToFileURL(realpathSync(process.argv[1])).href;
    return process.platform === "win32"
      ? invoked.toLowerCase() === import.meta.url.toLowerCase()
      : invoked === import.meta.url;
  } catch {
    return false;
  }
}

if (isMain()) {
  const argv = process.argv.slice(2);
  try {
    const result = await run({ argv });
    process.exitCode = result.exitCode;
  } catch (err) {
    // Configuration or usage error: nothing was attempted.
    const message = redact(err?.message || String(err));
    if (argv.includes("--json")) {
      console.log(JSON.stringify({ ok: false, exitCode: 2, error: { step: 0, message }, steps: [] }, null, 2));
    } else {
      console.error(`claims-agent-spiffe: ${message}`);
    }
    process.exitCode = 2;
  }
}
