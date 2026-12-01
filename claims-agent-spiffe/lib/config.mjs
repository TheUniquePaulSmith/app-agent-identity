// Settings for the workload.
//
// Each setting comes from an environment variable, else from config.json next
// to this package (git-ignored; copy config.sample.json). Nothing in it is a
// secret: the only credential this workload ever holds is the short-lived
// JWT-SVID the SPIRE agent hands it at run time.
//
//   required: TENANT_ID, BLUEPRINT_CLIENT_ID, AGENT_IDENTITY_CLIENT_ID,
//             CLAIMS_API_SCOPE, CLAIMS_API_URL
//   optional: SPIFFE_ENDPOINT_SOCKET (default unix:///run/spire/agent/public/api.sock),
//             EXPECTED_SPIFFE_ID (default: the SVID subject is not checked),
//             CLAIM_ID (default CLAIM-1001),
//             AUTHORITY_HOST (default https://login.microsoftonline.com)
//
// A missing value, or one still holding a `<placeholder>` from the sample,
// throws a ConfigError. Nothing here calls process.exit.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { DEFAULT_AUTHORITY_HOST } from "./entra-exchange.mjs";
import { DEFAULT_ENDPOINT } from "./workload-api.mjs";

export const DEFAULT_CONFIG_PATH = fileURLToPath(new URL("../config.json", import.meta.url));
export const DEFAULT_CLAIM_ID = "CLAIM-1001";

const REQUIRED_KEYS = ["TENANT_ID", "BLUEPRINT_CLIENT_ID", "AGENT_IDENTITY_CLIENT_ID", "CLAIMS_API_SCOPE", "CLAIMS_API_URL"];
const OPTIONAL_KEYS = {
  SPIFFE_ENDPOINT_SOCKET: DEFAULT_ENDPOINT,
  EXPECTED_SPIFFE_ID: "",
  CLAIM_ID: DEFAULT_CLAIM_ID,
  AUTHORITY_HOST: DEFAULT_AUTHORITY_HOST,
};

// `<directory (tenant) id>`, and also `api://<claims api client id>/.default`.
const PLACEHOLDER = /<[^<>]*>/;
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

export class ConfigError extends Error {
  constructor(message, problems = []) {
    super(message);
    this.name = "ConfigError";
    this.problems = problems;
  }
}

function readConfigFile(configPath) {
  let text;
  try {
    text = readFileSync(configPath, "utf8");
  } catch (err) {
    if (err.code === "ENOENT") return {}; // no config.json: environment only
    throw new ConfigError(`Cannot read ${configPath}: ${err.code || err.message}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(text.replace(/^﻿/, "")); // tolerate a UTF-8 byte order mark
  } catch {
    throw new ConfigError(`${configPath} is not valid JSON.`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new ConfigError(`${configPath} must contain a JSON object.`);
  }
  return parsed;
}

function parseUrl(key, value, problems) {
  let url;
  try {
    url = new URL(value);
  } catch {
    problems.push(`${key} is not a URL.`);
    return null;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    problems.push(`${key} must be an http or https URL.`);
    return null;
  }
  return url;
}

/**
 * @param {{ env?: Record<string, string | undefined>, configPath?: string }} [options]
 */
export function loadConfig({ env = process.env, configPath = DEFAULT_CONFIG_PATH } = {}) {
  const fileConfig = readConfigFile(configPath);
  const problems = [];
  const where = "set it in claims-agent-spiffe/config.json (see config.sample.json) or as an environment variable";

  const read = (key, fallback) => {
    const raw = env[key] || fileConfig[key];
    const value = raw === undefined || raw === null ? "" : String(raw).trim();
    if (PLACEHOLDER.test(value)) {
      problems.push(`${key} still holds a <placeholder> value: ${where}.`);
      return "";
    }
    if (!value) {
      if (fallback === undefined) problems.push(`Missing ${key}: ${where}.`);
      return fallback ?? "";
    }
    return value;
  };

  const values = {};
  for (const key of REQUIRED_KEYS) values[key] = read(key);
  for (const [key, fallback] of Object.entries(OPTIONAL_KEYS)) values[key] = read(key, fallback);

  if (values.CLAIMS_API_URL) parseUrl("CLAIMS_API_URL", values.CLAIMS_API_URL, problems);
  if (values.AUTHORITY_HOST) {
    // The JWT-SVID is posted here, so cleartext is refused except on loopback (tests).
    const url = parseUrl("AUTHORITY_HOST", values.AUTHORITY_HOST, problems);
    if (url && url.protocol === "http:" && !LOOPBACK_HOSTS.has(url.hostname)) {
      problems.push("AUTHORITY_HOST must use https (http is accepted for a loopback address only).");
    }
  }
  if (values.EXPECTED_SPIFFE_ID && !values.EXPECTED_SPIFFE_ID.startsWith("spiffe://")) {
    problems.push("EXPECTED_SPIFFE_ID must be a SPIFFE ID (spiffe://<trust domain>/<path>), or empty to skip the check.");
  }

  if (problems.length > 0) throw new ConfigError(problems.join("\n"), problems);

  return Object.freeze({
    tenantId: values.TENANT_ID,
    blueprintClientId: values.BLUEPRINT_CLIENT_ID,
    agentIdentityClientId: values.AGENT_IDENTITY_CLIENT_ID,
    claimsApiScope: values.CLAIMS_API_SCOPE,
    claimsApiUrl: values.CLAIMS_API_URL.replace(/\/+$/, ""),
    spiffeEndpointSocket: values.SPIFFE_ENDPOINT_SOCKET,
    expectedSpiffeId: values.EXPECTED_SPIFFE_ID,
    claimId: values.CLAIM_ID,
    authorityHost: values.AUTHORITY_HOST.replace(/\/+$/, ""),
  });
}
