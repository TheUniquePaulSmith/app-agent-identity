// End-to-end tests for the workload, run with: npm test
// No network and no SPIRE: a fake SPIFFE Workload API (gRPC), a fake Entra
// token endpoint and a fake Claims API, all on loopback. Every id below is
// made up.

import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawn } from "node:child_process";
import { createSign, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import grpc from "@grpc/grpc-js";
import { run, parseCliArgs } from "../agent.mjs";
import { ConfigError, loadConfig } from "../lib/config.mjs";
import { CLIENT_ASSERTION_TYPE, TOKEN_EXCHANGE_AUDIENCE, TOKEN_EXCHANGE_SCOPE } from "../lib/entra-exchange.mjs";
import { DEFAULT_ENDPOINT, SECURITY_HEADER, fetchJwtSvid, grpcTarget, loadWorkloadApi } from "../lib/workload-api.mjs";
import { decodeJwtClaims, describeToken, redact } from "../lib/trace.mjs";

const TENANT = "7e7a7e7a-0000-4000-8000-000000000001";
const BLUEPRINT = "b1b1b1b1-0000-4000-8000-000000000002";
const AGENT = "a9e7a9e7-0000-4000-8000-000000000003";
const OTHER_AGENT = "0bad0bad-0000-4000-8000-000000000004"; // agent identity of some other blueprint
const CLAIMS_API = "c1a1c1a1-0000-4000-8000-000000000005";
const CLAIMS_API_SCOPE = `api://${CLAIMS_API}/.default`;
const SPIFFE_ID = "spiffe://onprem.poc.example/agents/claims-onprem";
const SVID_ISSUER = "https://issuer.poc.example";
const AGENT_PATH = fileURLToPath(new URL("../agent.mjs", import.meta.url));
const SAMPLE_CONFIG = fileURLToPath(new URL("../config.sample.json", import.meta.url));
const NO_CONFIG_FILE = join(tmpdir(), "claims-agent-spiffe-test-no-such-config.json");
const FAST_RETRY = { retries: 2, delayMs: 1 };

// ---------------------------------------------------------------------------
// Tokens: RS256 JWTs signed with a throwaway node:crypto key
// ---------------------------------------------------------------------------

const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const b64url = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
const now = () => Math.floor(Date.now() / 1000);

function signJwt(claims) {
  const signingInput = `${b64url({ alg: "RS256", typ: "JWT", kid: "test-key-1" })}.${b64url(claims)}`;
  const signature = createSign("RSA-SHA256").update(signingInput).sign(privateKey).toString("base64url");
  return `${signingInput}.${signature}`;
}

const mintSvid = (overrides = {}) =>
  signJwt({ iss: SVID_ISSUER, sub: SPIFFE_ID, aud: [TOKEN_EXCHANGE_AUDIENCE], iat: now(), exp: now() + 300, ...overrides });

const mintExchangeToken = () =>
  signJwt({
    iss: `https://login.microsoftonline.com/${TENANT}/v2.0`,
    aud: TOKEN_EXCHANGE_AUDIENCE,
    azp: BLUEPRINT,
    sub: `/eid1/c/pub/t/dGVuYW50/a/Ymx1ZXByaW50/${AGENT}`,
    tid: TENANT,
    uti: "t1-uti-not-allow-listed",
    exp: now() + 3600,
  });

const mintAccessToken = () =>
  signJwt({
    iss: `https://login.microsoftonline.com/${TENANT}/v2.0`,
    aud: CLAIMS_API,
    azp: AGENT,
    roles: ["Claims.Analyze.All"],
    xms_par_app_azp: BLUEPRINT,
    xms_act_fct: "3 9 11",
    idtyp: "app",
    tid: TENANT,
    uti: "at-uti-not-allow-listed",
    exp: now() + 3600,
  });

// ---------------------------------------------------------------------------
// Fake SPIFFE Workload API (gRPC). Like the SPIRE agent it rejects a call that
// lacks the security header.
// ---------------------------------------------------------------------------

async function startWorkloadApi({ svid, bind = "127.0.0.1:0", denied = false } = {}) {
  const state = { calls: 0, audiences: [], rejectedForMissingHeader: 0 };
  const server = new grpc.Server();
  server.addService(loadWorkloadApi().service, {
    FetchJWTSVID(call, callback) {
      state.calls += 1;
      if (call.metadata.get(SECURITY_HEADER)[0] !== "true") {
        state.rejectedForMissingHeader += 1;
        return callback({ code: grpc.status.INVALID_ARGUMENT, details: "security header missing from request" });
      }
      state.audiences.push(call.request.audience);
      if (denied) return callback({ code: grpc.status.PERMISSION_DENIED, details: "no identity issued" });
      return callback(null, { svids: [{ spiffe_id: decodeJwtClaims(svid).sub, svid, hint: "" }] });
    },
  });
  const port = await new Promise((resolve, reject) => {
    server.bindAsync(bind, grpc.ServerCredentials.createInsecure(), (err, boundPort) => (err ? reject(err) : resolve(boundPort)));
  });
  return {
    state,
    endpoint: bind.startsWith("unix:") ? bind : `tcp://127.0.0.1:${port}`,
    close: () => server.forceShutdown(),
  };
}

// ---------------------------------------------------------------------------
// Fake Entra token endpoint. Validates both form posts field by field.
// ---------------------------------------------------------------------------

function listen(handler) {
  const server = http.createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    const send = (status, payload) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(payload));
    };
    handler(req, body, send);
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({
        url: `http://127.0.0.1:${server.address().port}`,
        close: () => new Promise((done) => {
          server.closeAllConnections();
          server.close(done);
        }),
      });
    });
  });
}

/**
 * @param {object} options
 * @param {string} options.svid           the JWT-SVID request 1 must present
 * @param {string} options.exchangeToken  issued by request 1, must be presented by request 2
 * @param {string} options.accessToken    issued by request 2
 * @param {string} [options.agent]        agent identity both requests must name
 * @param {object[]} [options.failExchange]  canned error bodies for the first request-1 posts
 */
async function startTokenEndpoint({ svid, exchangeToken, accessToken, agent = AGENT, failExchange = [] }) {
  const state = { posts: [], problems: [] };
  const queuedFailures = [...failExchange];
  const expectedForms = {
    exchange: {
      client_id: BLUEPRINT,
      scope: TOKEN_EXCHANGE_SCOPE,
      fmi_path: agent,
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: svid,
      grant_type: "client_credentials",
    },
    access: {
      client_id: agent,
      scope: CLAIMS_API_SCOPE,
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: exchangeToken,
      grant_type: "client_credentials",
    },
  };

  const server = await listen((req, body, send) => {
    const form = Object.fromEntries(new URLSearchParams(body));
    const kind = "fmi_path" in form ? "exchange" : "access";
    const expected = expectedForms[kind];
    const problems = [];
    if (req.method !== "POST") problems.push(`${kind}: method ${req.method}`);
    if (req.url !== `/${TENANT}/oauth2/v2.0/token`) problems.push(`${kind}: path ${req.url}`);
    if (req.headers["content-type"] !== "application/x-www-form-urlencoded") {
      problems.push(`${kind}: content-type ${req.headers["content-type"]}`);
    }
    // Field by field. The message names the field only, never its value.
    for (const [field, value] of Object.entries(expected)) {
      if (form[field] !== value) problems.push(`${kind}: field ${field} is ${field in form ? "wrong" : "missing"}`);
    }
    for (const field of Object.keys(form)) {
      if (!(field in expected)) problems.push(`${kind}: unexpected field ${field}`);
    }
    state.posts.push({ kind, form });
    state.problems.push(...problems);

    if (problems.length > 0) {
      return send(400, { error: "invalid_request", error_description: `fake: ${problems.join("; ")}`, error_codes: [900144] });
    }
    if (kind === "exchange" && queuedFailures.length > 0) {
      const { status = 400, ...errorBody } = queuedFailures.shift();
      return send(status, errorBody);
    }
    return send(200, { token_type: "Bearer", expires_in: 3599, access_token: kind === "exchange" ? exchangeToken : accessToken });
  });
  return { ...server, state };
}

const aadsts70021 = () => ({
  status: 400,
  error: "invalid_client",
  error_description:
    "AADSTS70021: No matching federated identity record found for presented assertion. " +
    `Assertion Issuer: '${SVID_ISSUER}'. Assertion Subject: '${SPIFFE_ID}'. Trace ID: 70021000-aaaa-4000-8000-00000000000a`,
  error_codes: [70021],
  trace_id: "70021000-aaaa-4000-8000-00000000000a",
  correlation_id: "70021000-bbbb-4000-8000-00000000000b",
});

// ---------------------------------------------------------------------------
// Fake Claims API: analyze is allowed, archive is refused (as for an agent
// identity that holds Claims.Analyze.All only).
// ---------------------------------------------------------------------------

async function startClaimsApi({ accessToken, archiveStatus = 403 }) {
  const state = { calls: [] };
  const server = await listen((req, body, send) => {
    state.calls.push({ method: req.method, path: req.url, contentType: req.headers["content-type"], body: JSON.parse(body || "null") });
    if (req.headers.authorization !== `Bearer ${accessToken}`) return send(401, { error: "invalid token" });
    if (req.method === "POST" && req.url === "/claims/analyze") {
      return send(200, { result: "analyzed (debug stub)", _debug: { tokenInfo: { callerKind: "agent-identity (app-only)" } } });
    }
    if (req.method === "POST" && req.url === "/claims/archive") {
      if (archiveStatus === 403) {
        return send(403, { error: "forbidden", required: ["Claims.Archive", "Claims.Archive.All"], roles: ["Claims.Analyze.All"] });
      }
      return send(archiveStatus, { result: "archived (debug stub)" });
    }
    return send(404, { error: "No debug route for this path" });
  });
  return { ...server, state };
}

// ---------------------------------------------------------------------------
// One lab per test: the three fakes plus the environment that points at them
// ---------------------------------------------------------------------------

async function withLab(options, body) {
  const tokens = {
    svid: options.svid ?? mintSvid(),
    exchangeToken: mintExchangeToken(),
    accessToken: mintAccessToken(),
  };
  const workloadApi = await startWorkloadApi({ svid: tokens.svid, denied: options.denied });
  const tokenEndpoint = await startTokenEndpoint({ ...tokens, agent: options.agent, failExchange: options.failExchange });
  const claimsApi = await startClaimsApi({ accessToken: tokens.accessToken, archiveStatus: options.archiveStatus });
  // Every setting is given explicitly so a real config.json next to the
  // package can never leak into a test.
  const env = {
    TENANT_ID: TENANT,
    BLUEPRINT_CLIENT_ID: BLUEPRINT,
    AGENT_IDENTITY_CLIENT_ID: AGENT,
    CLAIMS_API_SCOPE,
    CLAIMS_API_URL: claimsApi.url,
    SPIFFE_ENDPOINT_SOCKET: workloadApi.endpoint,
    EXPECTED_SPIFFE_ID: SPIFFE_ID,
    CLAIM_ID: "CLAIM-1001",
    AUTHORITY_HOST: tokenEndpoint.url,
    ...options.env,
  };
  const lines = [];
  const runAgent = (argv = []) =>
    run({ argv, env, configPath: NO_CONFIG_FILE, write: (line) => lines.push(line), retry: FAST_RETRY });
  try {
    await body({ tokens, workloadApi, tokenEndpoint, claimsApi, env, runAgent, output: () => lines.join("\n") });
  } finally {
    workloadApi.close();
    await tokenEndpoint.close();
    await claimsApi.close();
  }
}

function assertNoToken(text, tokens, what) {
  for (const [name, token] of Object.entries(tokens)) {
    assert.ok(!text.includes(token), `${what} contains the ${name}`);
    // Not even the signature or payload part on its own.
    for (const part of token.split(".").slice(1)) assert.ok(!text.includes(part), `${what} contains part of the ${name}`);
  }
}

function runCli(args, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [AGENT_PATH, ...args], { env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => (stdout += chunk));
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test("happy path: SVID -> T1 -> access token -> analyze 200, archive 403", async () => {
  await withLab({}, async ({ tokens, workloadApi, tokenEndpoint, claimsApi, runAgent, output }) => {
    const result = await runAgent();

    assert.equal(result.ok, true, output());
    assert.equal(result.exitCode, 0);
    assert.equal(result.analyzeStatus, 200);
    assert.equal(result.archiveStatus, 403);
    assert.deepEqual(result.steps.map((s) => [s.step, s.ok]), [[1, true], [2, true], [3, true], [4, true], [5, true], [6, true]]);

    // Workload API: one call, with the security header, for the Entra exchange audience.
    assert.equal(workloadApi.state.calls, 1);
    assert.equal(workloadApi.state.rejectedForMissingHeader, 0);
    assert.deepEqual(workloadApi.state.audiences, [["api://AzureADTokenExchange"]]);

    // Token endpoint: request 1 then request 2, every field as specified.
    assert.deepEqual(tokenEndpoint.state.problems, []);
    assert.deepEqual(tokenEndpoint.state.posts.map((p) => p.kind), ["exchange", "access"]);
    assert.deepEqual(tokenEndpoint.state.posts[0].form, {
      client_id: BLUEPRINT,
      scope: "api://AzureADTokenExchange/.default",
      fmi_path: AGENT,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: tokens.svid,
      grant_type: "client_credentials",
    });
    assert.deepEqual(tokenEndpoint.state.posts[1].form, {
      client_id: AGENT,
      scope: CLAIMS_API_SCOPE,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: tokens.exchangeToken,
      grant_type: "client_credentials",
    });

    // Claims API: analyze, then archive, as JSON posts for the configured claim.
    assert.deepEqual(claimsApi.state.calls, [
      { method: "POST", path: "/claims/analyze", contentType: "application/json", body: { claimId: "CLAIM-1001", operation: "analyze", selectedTool: "analyze_claim" } },
      { method: "POST", path: "/claims/archive", contentType: "application/json", body: { claimId: "CLAIM-1001", operation: "archive", selectedTool: "archive_claim" } },
    ]);
  });
});

test("trace: allow-listed claims per hop, tokens only as <jwt, N chars>", async () => {
  await withLab({}, async ({ tokens, runAgent, output }) => {
    const result = await runAgent();
    const text = output();

    assert.deepEqual(Object.keys(result.steps[0].claims), ["iss", "sub", "aud", "exp"]);
    assert.deepEqual(Object.keys(result.steps[2].claims), ["aud", "azp", "sub"]);
    assert.deepEqual(Object.keys(result.steps[3].claims), ["azp", "roles", "xms_par_app_azp", "xms_act_fct", "idtyp", "aud"]);
    assert.deepEqual(result.steps[0].claims.aud, [TOKEN_EXCHANGE_AUDIENCE]);
    assert.equal(result.steps[0].claims.sub, SPIFFE_ID);
    assert.equal(result.steps[2].claims.azp, BLUEPRINT);
    assert.deepEqual(result.steps[3].claims, {
      azp: AGENT,
      roles: ["Claims.Analyze.All"],
      xms_par_app_azp: BLUEPRINT,
      xms_act_fct: "3 9 11",
      idtyp: "app",
      aud: CLAIMS_API,
    });

    for (const expected of [SVID_ISSUER, SPIFFE_ID, "Claims.Analyze.All", "200 (expected 200)", "403 (expected 403)", "RESULT: PASS"]) {
      assert.ok(text.includes(expected), `trace should show ${expected}`);
    }
    for (const token of Object.values(tokens)) {
      assert.ok(text.includes(describeToken(token)), "each token is shown as <jwt, N chars>");
    }
    // Claims outside the allow-list are not printed.
    assert.ok(!text.includes("not-allow-listed"), "a claim outside the allow-list was printed");
    assertNoToken(text, tokens, "the trace");
    assertNoToken(JSON.stringify(result), tokens, "the returned result");
  });
});

test("--json: one machine-readable document, still without tokens", async () => {
  await withLab({}, async ({ tokens, runAgent, output }) => {
    await runAgent(["--json"]);
    const doc = JSON.parse(output());
    assert.equal(doc.ok, true);
    assert.equal(doc.exitCode, 0);
    assert.equal(doc.analyzeStatus, 200);
    assert.equal(doc.archiveStatus, 403);
    assert.equal(doc.steps.length, 6);
    assert.equal(doc.steps[3].claims.xms_par_app_azp, BLUEPRINT);
    assertNoToken(output(), tokens, "the JSON output");
  });
});

test("--show-tokens: demo mode puts the three raw tokens in the output, and only then", async () => {
  await withLab({}, async ({ tokens, runAgent, output }) => {
    await runAgent(["--json", "--show-tokens"]);
    const doc = JSON.parse(output());
    assert.equal(doc.ok, true);
    assert.deepEqual(Object.keys(doc.tokens), ["svid", "exchangeToken", "accessToken"]);
    for (const token of Object.values(doc.tokens)) assert.equal(token.split(".").length, 3);
    // Every token the fakes handed out is one of the three revealed ones.
    for (const token of Object.values(tokens).flat().filter((t) => typeof t === "string")) {
      if (output().includes(token)) assert.ok(Object.values(doc.tokens).includes(token));
    }
  });
});

test("the fake Workload API rejects a call without the workload.spiffe.io header", async () => {
  const workloadApi = await startWorkloadApi({ svid: mintSvid() });
  const Client = loadWorkloadApi();
  assert.equal(Client.service.FetchJWTSVID.path, "/SpiffeWorkloadAPI/FetchJWTSVID");
  assert.equal(SECURITY_HEADER, "workload.spiffe.io");
  const client = new Client(grpcTarget(workloadApi.endpoint), grpc.credentials.createInsecure());
  try {
    const err = await new Promise((resolve) => {
      client.FetchJWTSVID({ audience: [TOKEN_EXCHANGE_AUDIENCE] }, (error, response) => resolve(error ?? response));
    });
    assert.equal(err.code, grpc.status.INVALID_ARGUMENT);
    assert.match(err.details, /security header missing/);
    assert.equal(workloadApi.state.rejectedForMissingHeader, 1);

    // The workload's own client sends it, so the same fake answers.
    const svid = await fetchJwtSvid({ endpoint: workloadApi.endpoint, audience: TOKEN_EXCHANGE_AUDIENCE });
    assert.equal(svid.spiffeId, SPIFFE_ID);
    assert.equal(workloadApi.state.rejectedForMissingHeader, 1);
  } finally {
    client.close();
    workloadApi.close();
  }
});

test("PermissionDenied: 'no identity issued', and nothing is sent to the token endpoint", async () => {
  await withLab({ denied: true }, async ({ workloadApi, tokenEndpoint, claimsApi, runAgent, output }) => {
    await assert.rejects(
      fetchJwtSvid({ endpoint: workloadApi.endpoint, audience: TOKEN_EXCHANGE_AUDIENCE }),
      (err) => err.name === "WorkloadApiError" && err.code === "NO_IDENTITY" && /no identity issued for this process/.test(err.message)
    );

    const result = await runAgent();
    assert.equal(result.ok, false);
    assert.equal(result.exitCode, 1);
    assert.equal(result.error.step, 1);
    assert.match(result.error.message, /no identity issued for this process/);
    assert.match(output(), /RESULT: FAIL \(stopped at step 1\)/);
    assert.equal(tokenEndpoint.state.posts.length, 0);
    assert.equal(claimsApi.state.calls.length, 0);
  });
});

test("SVID with the wrong audience stops before the token endpoint", async () => {
  const svid = mintSvid({ aud: ["https://some-other-audience.example"] });
  await withLab({ svid }, async ({ tokens, tokenEndpoint, claimsApi, runAgent, output }) => {
    const result = await runAgent();
    assert.equal(result.exitCode, 1);
    assert.equal(result.error.step, 2);
    assert.match(result.error.message, /does not contain api:\/\/AzureADTokenExchange/);
    assert.match(result.error.message, /Nothing was sent to Entra/);
    assert.equal(tokenEndpoint.state.posts.length, 0);
    assert.equal(claimsApi.state.calls.length, 0);
    assertNoToken(output(), tokens, "the trace");
  });
});

test("SVID with the wrong subject stops before the token endpoint", async () => {
  const svid = mintSvid({ sub: "spiffe://onprem.poc.example/agents/someone-else" });
  await withLab({ svid }, async ({ tokens, tokenEndpoint, claimsApi, runAgent, output }) => {
    const result = await runAgent();
    assert.equal(result.exitCode, 1);
    assert.equal(result.error.step, 2);
    assert.match(result.error.message, /is not the expected spiffe:\/\/onprem\.poc\.example\/agents\/claims-onprem/);
    assert.equal(tokenEndpoint.state.posts.length, 0);
    assert.equal(claimsApi.state.calls.length, 0);
    assertNoToken(output(), tokens, "the trace");
  });
});

test("AADSTS70021 is retried, then the exchange succeeds", async () => {
  await withLab({ failExchange: [aadsts70021(), aadsts70021()] }, async ({ tokenEndpoint, runAgent, output }) => {
    const result = await runAgent();
    assert.equal(result.ok, true, output());
    assert.equal(result.steps[2].details.attempts, 3);
    assert.equal(result.steps[3].details.attempts, 1);
    assert.deepEqual(tokenEndpoint.state.posts.map((p) => p.kind), ["exchange", "exchange", "exchange", "access"]);
    assert.deepEqual(tokenEndpoint.state.problems, []);
  });
});

test("AADSTS70021 retries are bounded", async () => {
  const failExchange = [aadsts70021(), aadsts70021(), aadsts70021(), aadsts70021(), aadsts70021()];
  await withLab({ failExchange }, async ({ tokens, tokenEndpoint, claimsApi, runAgent, output }) => {
    const result = await runAgent();
    assert.equal(result.exitCode, 1);
    assert.equal(result.error.step, 3);
    assert.match(result.error.message, /error_codes=\[70021\]/);
    assert.match(result.error.message, /after 3 attempts/);
    // One first try plus FAST_RETRY.retries, then it gives up.
    assert.equal(tokenEndpoint.state.posts.length, 1 + FAST_RETRY.retries);
    assert.equal(claimsApi.state.calls.length, 0);
    assertNoToken(output(), tokens, "the trace");
  });
});

test("a token error that is not AADSTS70021 surfaces with its codes and is not retried", async () => {
  const svid = mintSvid();
  const failure = {
    status: 401,
    error: "invalid_client",
    // A hostile description that echoes the assertion: it must not reach the output.
    error_description: `AADSTS700213: No matching federated identity record found for presented assertion subject. Assertion: ${svid} Trace ID: 70021300-aaaa-4000-8000-00000000000a`,
    error_codes: [700213],
    trace_id: "70021300-aaaa-4000-8000-00000000000a",
    correlation_id: "70021300-bbbb-4000-8000-00000000000b",
  };
  await withLab({ svid, failExchange: [failure] }, async ({ tokens, tokenEndpoint, claimsApi, runAgent, output }) => {
    const result = await runAgent();
    assert.equal(result.ok, false);
    assert.equal(result.exitCode, 1);
    assert.equal(result.error.step, 3);
    for (const expected of [
      "HTTP 401",
      "error=invalid_client",
      "error_codes=[700213]",
      "trace_id=70021300-aaaa-4000-8000-00000000000a",
      "correlation_id=70021300-bbbb-4000-8000-00000000000b",
      "AADSTS700213",
    ]) {
      assert.ok(result.error.message.includes(expected), `error should include ${expected}: ${result.error.message}`);
    }
    assert.equal(tokenEndpoint.state.posts.length, 1, "not retried");
    assert.equal(claimsApi.state.calls.length, 0);
    assertNoToken(result.error.message, tokens, "the error message");
    assertNoToken(output(), tokens, "the trace");
  });
});

test("exit code is 1 when archive is not refused", async () => {
  await withLab({ archiveStatus: 200 }, async ({ runAgent, output }) => {
    const result = await runAgent();
    assert.equal(result.ok, false);
    assert.equal(result.exitCode, 1);
    assert.equal(result.analyzeStatus, 200);
    assert.equal(result.archiveStatus, 200);
    assert.equal(result.steps[5].ok, false);
    assert.match(output(), /RESULT: FAIL/);
  });
});

test("--fmi-path overrides the agent identity in both token requests", async () => {
  await withLab({ agent: OTHER_AGENT }, async ({ tokenEndpoint, runAgent, output }) => {
    const result = await runAgent(["--fmi-path", OTHER_AGENT]);
    assert.equal(result.ok, true, output());
    assert.deepEqual(tokenEndpoint.state.problems, []);
    assert.equal(tokenEndpoint.state.posts[0].form.fmi_path, OTHER_AGENT);
    assert.equal(tokenEndpoint.state.posts[1].form.client_id, OTHER_AGENT);
    assert.match(output(), /overridden by --fmi-path/);
  });
  assert.deepEqual(parseCliArgs(["--json", "--fmi-path", OTHER_AGENT]), { json: true, showTokens: false, fmiPath: OTHER_AGENT });
  assert.throws(() => parseCliArgs(["--nope"]), /Usage: node agent\.mjs/);
});

test("stdout and stderr of the real process never contain a token", async () => {
  // Success, as text and as JSON.
  for (const args of [[], ["--json"]]) {
    await withLab({}, async ({ tokens, env, tokenEndpoint }) => {
      const cli = await runCli(args, env);
      assert.equal(cli.code, 0, cli.stdout + cli.stderr);
      assert.deepEqual(tokenEndpoint.state.problems, []);
      assert.ok(cli.stdout.includes(describeToken(tokens.accessToken)));
      if (args.includes("--json")) assert.equal(JSON.parse(cli.stdout).ok, true);
      else assert.match(cli.stdout, /RESULT: PASS/);
      assertNoToken(cli.stdout + cli.stderr, tokens, `process output (${args.join(" ") || "text"})`);
    });
  }

  // Failure, with Entra (the fake) echoing the assertion back in its error.
  const svid = mintSvid();
  const failure = { status: 400, error: "invalid_request", error_description: `AADSTS900000: echo ${svid}`, error_codes: [900000] };
  await withLab({ svid, failExchange: [failure] }, async ({ tokens, env }) => {
    const cli = await runCli([], env);
    assert.equal(cli.code, 1, cli.stdout + cli.stderr);
    assert.match(cli.stdout, /error_codes=\[900000\]/);
    assertNoToken(cli.stdout + cli.stderr, tokens, "process output (failure)");
  });

  // Configuration error: exit code 2, message on stderr.
  await withLab({}, async ({ env }) => {
    const cli = await runCli([], { ...env, CLAIMS_API_SCOPE: "api://<claims api client id>/.default" });
    assert.equal(cli.code, 2);
    assert.match(cli.stderr, /CLAIMS_API_SCOPE still holds a <placeholder> value/);
  });
});

test("redact() replaces known tokens and anything shaped like a JWT", () => {
  const token = mintSvid();
  const stranger = mintAccessToken();
  const text = redact(`known ${token} and unknown ${stranger}.`, [token]);
  assert.equal(text, `known <jwt, ${token.length} chars> and unknown <jwt, ${stranger.length} chars>.`);
});

test("config: missing or placeholder values throw, environment wins over config.json", async () => {
  // Nothing set at all.
  assert.throws(
    () => loadConfig({ env: {}, configPath: NO_CONFIG_FILE }),
    (err) =>
      err instanceof ConfigError &&
      ["TENANT_ID", "BLUEPRINT_CLIENT_ID", "AGENT_IDENTITY_CLIENT_ID", "CLAIMS_API_SCOPE", "CLAIMS_API_URL"].every((key) =>
        err.message.includes(`Missing ${key}`)
      )
  );
  await assert.rejects(run({ env: {}, configPath: NO_CONFIG_FILE, write: () => {} }), /Missing TENANT_ID/);

  // The committed sample holds placeholders only, so it must be refused as it is.
  assert.throws(() => loadConfig({ env: {}, configPath: SAMPLE_CONFIG }), /TENANT_ID still holds a <placeholder> value/);

  const dir = mkdtempSync(join(tmpdir(), "claims-agent-spiffe-"));
  try {
    const configPath = join(dir, "config.json");
    const fileConfig = {
      TENANT_ID: TENANT,
      BLUEPRINT_CLIENT_ID: BLUEPRINT,
      AGENT_IDENTITY_CLIENT_ID: AGENT,
      CLAIMS_API_SCOPE,
      CLAIMS_API_URL: "http://127.0.0.1:5001/",
    };
    // With a byte order mark, as Windows PowerShell writes UTF-8.
    writeFileSync(configPath, `﻿${JSON.stringify(fileConfig)}`);

    const fromFile = loadConfig({ env: {}, configPath });
    assert.equal(fromFile.tenantId, TENANT);
    assert.equal(fromFile.claimsApiUrl, "http://127.0.0.1:5001");
    assert.equal(fromFile.spiffeEndpointSocket, "unix:///run/spire/agent/public/api.sock");
    assert.equal(fromFile.authorityHost, "https://login.microsoftonline.com");
    assert.equal(fromFile.expectedSpiffeId, "");
    assert.equal(fromFile.claimId, "CLAIM-1001");

    const withEnv = loadConfig({ env: { AGENT_IDENTITY_CLIENT_ID: OTHER_AGENT, CLAIM_ID: "CLAIM-1002" }, configPath });
    assert.equal(withEnv.agentIdentityClientId, OTHER_AGENT);
    assert.equal(withEnv.claimId, "CLAIM-1002");
    assert.equal(withEnv.blueprintClientId, BLUEPRINT);

    // The JWT-SVID is never posted over cleartext to anything but loopback.
    assert.throws(() => loadConfig({ env: { AUTHORITY_HOST: "http://login.example" }, configPath }), /AUTHORITY_HOST must use https/);

    writeFileSync(configPath, "{ not json");
    assert.throws(() => loadConfig({ env: {}, configPath }), /is not valid JSON/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("SPIFFE_ENDPOINT_SOCKET: unix:///path and tcp://host:port, nothing else", () => {
  assert.equal(DEFAULT_ENDPOINT, "unix:///run/spire/agent/public/api.sock");
  assert.equal(grpcTarget(DEFAULT_ENDPOINT), "unix:///run/spire/agent/public/api.sock");
  assert.equal(grpcTarget("tcp://127.0.0.1:8081"), "127.0.0.1:8081");
  assert.equal(grpcTarget("tcp://[::1]:8081"), "[::1]:8081");
  for (const bad of ["", "/run/spire/agent/public/api.sock", "unix://relative/path", "tcp://127.0.0.1", "http://127.0.0.1:8081"]) {
    assert.throws(() => grpcTarget(bad), /SPIFFE_ENDPOINT_SOCKET .* is not valid/, bad);
  }
});

test("fetches the JWT-SVID over a Unix domain socket", { skip: process.platform === "win32" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "claims-agent-spiffe-"));
  const svid = mintSvid();
  const workloadApi = await startWorkloadApi({ svid, bind: `unix://${join(dir, "agent.sock")}` });
  try {
    const fetched = await fetchJwtSvid({ endpoint: workloadApi.endpoint, audience: TOKEN_EXCHANGE_AUDIENCE });
    assert.equal(fetched.token, svid);
    assert.equal(fetched.spiffeId, SPIFFE_ID);
    assert.equal(workloadApi.state.rejectedForMissingHeader, 0);
  } finally {
    workloadApi.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
