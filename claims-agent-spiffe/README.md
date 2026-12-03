# claims-agent-spiffe

The agent workload for the SPIFFE/SPIRE on-prem lab. The full walkthrough (what it proves, how to
deploy the lab, expected output, negative tests) is in
[docs/spiffe-onprem.md](../docs/spiffe-onprem.md). This page only covers the package.

It runs on a machine with no Azure managed identity and no Entra secret:

1. Fetches a JWT-SVID (audience `api://AzureADTokenExchange`) from the local SPIRE agent over the
   SPIFFE Workload API.
2. Checks the SVID's `aud`, and its `sub` when `EXPECTED_SPIFFE_ID` is set, before anything leaves
   the machine.
3. Token request 1: blueprint + `fmi_path` + JWT-SVID gives an exchange token.
4. Token request 2: agent identity + exchange token gives an access token for the Claims API.
5. Calls `POST /claims/analyze` (expects 200) and `POST /claims/archive` (expects 403).

It prints a trace of each step with allow-listed claims only. A token is only ever shown as
`<jwt, N chars>`.

## Run

Needs Node 22 or later.

```
npm install
node agent.mjs
```

| Flag | Effect |
| --- | --- |
| `--json` | One JSON document instead of the text trace. |
| `--fmi-path <id>` | Act as this agent identity instead of `AGENT_IDENTITY_CLIENT_ID`. For a negative test with an agent identity of another blueprint. |

Exit code: `0` only if analyze answered 200 and archive answered 403, `1` if the flow failed, `2`
for a configuration or usage error.

A token request is retried only when Entra answers `AADSTS70021` (no matching federated identity
record, which also happens for a short while after the federated credential is created): at most
four more times, about 30 seconds in total. Every other error stops the run at once.

## Settings

Environment variables first, then `config.json` in this folder (git-ignored; copy
`config.sample.json`, or let the lab's Entra setup script write it). None of the values is a secret.

| Setting | Meaning |
| --- | --- |
| `TENANT_ID` | Directory (tenant) id. |
| `BLUEPRINT_CLIENT_ID` | App (client) id of the agent identity blueprint that holds the federated credential. |
| `AGENT_IDENTITY_CLIENT_ID` | App (client) id of the agent identity. |
| `CLAIMS_API_SCOPE` | `api://<claims api client id>/.default`. |
| `CLAIMS_API_URL` | Base URL of the hosted Claims API (`claims-api-azure` App Service), which sends every call to the Cedar PDP. |
| `SPIFFE_ENDPOINT_SOCKET` | Optional. `unix:///path` or `tcp://host:port`. Default `unix:///run/spire/agent/public/api.sock`. |
| `EXPECTED_SPIFFE_ID` | Optional. When set, the SVID's `sub` must equal it. Leave empty to skip the check. |
| `CLAIM_ID` | Optional. Claim to analyze and archive. Default `CLAIM-1001`. |
| `AUTHORITY_HOST` | Optional. Default `https://login.microsoftonline.com`. The tests point it at a local fake. |

## Tests

```
npm test
```

The tests need no network and no SPIRE: they start a fake Workload API (gRPC), a fake token endpoint
and a fake Claims API on loopback.

## Third-party file

`proto/workload.proto` is the SPIFFE Workload API definition, vendored unmodified from the SPIFFE
project under the Apache License 2.0. See [proto/NOTICE.md](proto/NOTICE.md).
