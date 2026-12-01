// Client for the SPIFFE Workload API (JWT-SVID profile only).
//
// One unary call, /SpiffeWorkloadAPI/FetchJWTSVID, over an insecure channel to
// the SPIRE agent on this machine. The channel carries no credential on
// purpose: the agent works out who is calling from the kernel (peer uid, pid,
// binary path, systemd unit) and decides from that which identity, if any, to
// issue. So the process that makes this call IS the attested workload.
//
// The service definition is the SPIFFE project's own workload.proto, vendored
// unmodified in ../proto (see ../proto/NOTICE.md).

import { fileURLToPath } from "node:url";
import grpc from "@grpc/grpc-js";
import protoLoader from "@grpc/proto-loader";

export const PROTO_PATH = fileURLToPath(new URL("../proto/workload.proto", import.meta.url));

// Every Workload API request must carry this header (SPIFFE Workload Endpoint
// specification); the agent rejects a request without it. It is there so a
// request forged through another service (SSRF) cannot reach the endpoint.
export const SECURITY_HEADER = "workload.spiffe.io";

export const DEFAULT_ENDPOINT = "unix:///run/spire/agent/public/api.sock";

export class WorkloadApiError extends Error {
  /**
   * @param {string} message
   * @param {{ code?: string, grpcCode?: number }} [info]
   *   code: NO_IDENTITY | UNAVAILABLE | TIMEOUT | BAD_ENDPOINT | EMPTY | FAILED
   */
  constructor(message, { code = "FAILED", grpcCode } = {}) {
    super(message);
    this.name = "WorkloadApiError";
    this.code = code;
    this.grpcCode = grpcCode;
  }
}

let cachedClient;

/** The generated client constructor; its `.service` is the service definition (used by the test fake). */
export function loadWorkloadApi() {
  if (!cachedClient) {
    const definition = protoLoader.loadSync(PROTO_PATH, {
      keepCase: true,
      longs: String,
      enums: String,
      defaults: true,
      oneofs: true,
    });
    cachedClient = grpc.loadPackageDefinition(definition).SpiffeWorkloadAPI;
  }
  return cachedClient;
}

/**
 * Turns a SPIFFE_ENDPOINT_SOCKET value into a gRPC target.
 *   unix:///absolute/path  ->  unix:///absolute/path
 *   tcp://host:port        ->  host:port
 */
export function grpcTarget(endpoint) {
  const value = String(endpoint ?? "").trim();
  if (value.startsWith("unix://")) {
    const path = value.slice("unix://".length);
    if (!path.startsWith("/") || path.length < 2) {
      throw new WorkloadApiError(
        `SPIFFE_ENDPOINT_SOCKET '${value}' is not valid: a Unix socket is written unix:///absolute/path.`,
        { code: "BAD_ENDPOINT" }
      );
    }
    return `unix://${path}`;
  }
  if (value.startsWith("tcp://")) {
    const authority = value.slice("tcp://".length);
    if (!/^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):\d{1,5}$/.test(authority)) {
      throw new WorkloadApiError(
        `SPIFFE_ENDPOINT_SOCKET '${value}' is not valid: a TCP endpoint is written tcp://host:port.`,
        { code: "BAD_ENDPOINT" }
      );
    }
    return authority;
  }
  throw new WorkloadApiError(
    `SPIFFE_ENDPOINT_SOCKET '${value}' is not valid: use unix:///absolute/path or tcp://host:port.`,
    { code: "BAD_ENDPOINT" }
  );
}

function translate(err, endpoint) {
  if (err instanceof WorkloadApiError) return err;
  const grpcCode = typeof err?.code === "number" ? err.code : undefined;
  const info = (code) => ({ code, grpcCode });
  switch (grpcCode) {
    case grpc.status.PERMISSION_DENIED:
      return new WorkloadApiError(
        "no identity issued for this process: the SPIRE agent has no registration entry whose selectors " +
          "match this workload (for example its uid, its binary path or its systemd unit).",
        info("NO_IDENTITY")
      );
    case grpc.status.UNAVAILABLE:
      return new WorkloadApiError(
        `cannot reach the SPIFFE Workload API at ${endpoint}: is the SPIRE agent running, and may this user open the socket?`,
        info("UNAVAILABLE")
      );
    case grpc.status.DEADLINE_EXCEEDED:
      return new WorkloadApiError(`the SPIFFE Workload API at ${endpoint} did not answer in time.`, info("TIMEOUT"));
    default: {
      const name = grpcCode === undefined ? "error" : (grpc.status[grpcCode] ?? `status ${grpcCode}`);
      return new WorkloadApiError(
        `the SPIFFE Workload API call failed (${name}): ${err?.details || err?.message || "no detail"}`,
        info("FAILED")
      );
    }
  }
}

/**
 * Fetches a JWT-SVID for this process from the local SPIRE agent.
 *
 * @param {{ endpoint?: string, audience: string, spiffeId?: string, timeoutMs?: number }} options
 *   spiffeId: when the agent returns more than one SVID, prefer the one with
 *             this SPIFFE ID. It is not sent to the agent and it is not a
 *             check: the caller still verifies the token's `sub`.
 * @returns {Promise<{ spiffeId: string, token: string, hint: string }>}
 */
export async function fetchJwtSvid({ endpoint = DEFAULT_ENDPOINT, audience, spiffeId, timeoutMs = 10_000 } = {}) {
  if (!audience) throw new WorkloadApiError("an audience is required to fetch a JWT-SVID.");
  const target = grpcTarget(endpoint);
  const Client = loadWorkloadApi();
  // The Workload API is always local: never send it through an HTTP proxy
  // picked up from the environment.
  const client = new Client(target, grpc.credentials.createInsecure(), { "grpc.enable_http_proxy": 0 });
  const metadata = new grpc.Metadata();
  metadata.set(SECURITY_HEADER, "true");

  let response;
  try {
    response = await new Promise((resolve, reject) => {
      client.FetchJWTSVID(
        { audience: [audience] },
        metadata,
        { deadline: new Date(Date.now() + timeoutMs) },
        (err, res) => (err ? reject(err) : resolve(res))
      );
    });
  } catch (err) {
    throw translate(err, endpoint);
  } finally {
    client.close();
  }

  const svids = (response?.svids ?? []).filter((entry) => typeof entry?.svid === "string" && entry.svid.length > 0);
  if (svids.length === 0) {
    throw new WorkloadApiError("the SPIFFE Workload API answered without a JWT-SVID.", { code: "EMPTY" });
  }
  const chosen = (spiffeId && svids.find((entry) => entry.spiffe_id === spiffeId)) || svids[0];
  return { spiffeId: chosen.spiffe_id, token: chosen.svid, hint: chosen.hint ?? "" };
}
