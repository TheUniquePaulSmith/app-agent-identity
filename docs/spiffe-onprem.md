# 10. On-prem workload: SPIFFE/SPIRE + TPM, federated to an agent blueprint

[Back to the README](../README.md)

Everything else in this POC gives the agent identity blueprint a **client secret**. This lab shows the
blueprint with no secret at all, for a workload that runs where an Azure managed identity cannot:
on a machine outside Azure.

The workload proves what it is with [SPIFFE](https://spiffe.io/) instead:

1. The host's **TPM** proves to a SPIRE server which machine this is (node attestation).
2. The SPIRE agent on that host checks which **process** is asking (uid, executable, systemd unit)
   and hands it a short-lived signed token, a **JWT-SVID**, carrying its SPIFFE ID.
3. Microsoft Entra trusts that token through a **federated identity credential** on a dedicated
   blueprint, and issues tokens for one agent identity.
4. The Claims API sees an ordinary agent identity token. Nothing changes for the resource.

It is an optional lab. The web UI tab *On-prem workload (SPIFFE)* views it ([10J](#10j-the-web-ui-tab));
nothing of it runs in the host application. It runs on two Azure VMs; the second one stands in
for the on-prem machine.

## 10A. The identity stack

Four layers, each answering a different question. They are separate from the five governance layers
in [Emerging standards](emerging-standards.md); this stack sits underneath layer 3.

| Layer | Question | Here |
| --- | --- | --- |
| Agent identity blueprint | What kind of agent is this, who sponsors it, how does it authenticate? | `POC Claims OnPrem Blueprint`: no secret, no certificate, one federated credential |
| Agent identity | Which agent, and what may it access? | `POC Claims OnPrem Agent`: `Claims.Analyze.All` on the Claims API |
| SPIFFE ID | Which running workload is this? | `spiffe://<trust-domain>/agents/claims-onprem` |
| Execution | What actually runs, and where? | uid `svc-claims-agent`, the Node binary, unit `claims-agent-spiffe.service`, on the host whose TPM is enrolled |

Creating an identity for an agent and proving which software is running as that agent are two
problems. Entra Agent ID solves the first. SPIFFE/SPIRE solves the second. The federated credential
is the one line that joins them.

## 10B. What runs where

| Piece | Path | Runs on | Role |
| --- | --- | --- | --- |
| SPIRE server | `spiffe/conf/server.conf.tmpl` | VM1 | Its own private CA; attests nodes by TPM; signs SVIDs; publishes its public keys |
| TPM node attestor | [spiffe/spire-tpm-plugin](https://github.com/spiffe/spire-tpm-plugin) | VM1 and VM2 | Proves the agent holds the TPM whose endorsement key (EK) hash is on the server's allowlist |
| Issuer | (deployed by Bicep) | Storage static website | `/.well-known/openid-configuration` and `/keys`, the only things Entra reads |
| Mock Claims API | `claims-api/` | VM1, private address | The downstream resource: validates the Entra token, enforces `Claims.*` |
| SPIRE agent | `spiffe/conf/agent.conf.tmpl` | VM2 | Attests itself with the TPM; attests each calling process; serves the Workload API on a Unix socket |
| Agent workload | `claims-agent-spiffe/` | VM2 | Fetches the JWT-SVID, exchanges it at Entra, calls the Claims API, prints a trace |
| Infrastructure and setup | `Configure/Bicep/spiffe-lab.bicep`, `Configure/Deploy-SpiffeLab.ps1`, `spiffe/setup/` | PowerShell 7 + Azure CLI | Deploys and configures everything above |
| Entra objects | `Configure/Configure-SpiffeEntra.ps1` | PowerShell 7 + Azure CLI | Blueprint, federated credential, agent identity, role |

VM2 has **no managed identity and no public IP**. It reaches Entra through a NAT gateway, as an
on-prem host would through a firewall. VM1 has a managed identity for one purpose: writing the public
keys to storage. See [Architecture, section 9](ARCHITECTURE.md#9-on-prem-workload-spiffespire--tpm)
for the sequence diagram.

## 10C. Where a public endpoint is needed, and where it is not

- **Inside SPIFFE, nothing is public.** SPIRE is its own CA. Server, agent and workload trust each
  other through SPIRE's self-signed trust bundle, over private addresses. No public DNS, no public
  certificate authority.
- **Entra has to read the signing keys.** To validate a JWT-SVID, Entra fetches the issuer's
  discovery document and key set over the public internet. It cannot resolve private DNS and cannot
  be told to trust a private CA. So that one URL must be public, with a publicly trusted certificate.
- **It does not have to be your domain.** The lab uses a storage static website
  (`https://<account>.z##.web.core.windows.net`): Microsoft's DNS name and Microsoft's certificate.
  SPIRE's built-in `azure_blob` bundle publisher writes the key set there whenever it changes. Only
  public keys are published.

Write access to that location is the root of trust for the whole federation: whoever can replace
`/keys` can mint tokens Entra accepts. Only VM1's identity holds it.

## 10D. The mapping, and the trust gap

| SPIFFE (runtime) | Entra (enterprise) |
| --- | --- |
| Trust domain `<trust-domain>`, issuer `https://<account>.z##.web.core.windows.net` | Federated credential `issuer` |
| SPIFFE ID `spiffe://<trust-domain>/agents/claims-onprem` | Federated credential `subject` |
| JWT-SVID audience `api://AzureADTokenExchange` | Federated credential `audiences` |
| (one workload) | Blueprint `POC Claims OnPrem Blueprint` → agent identity `POC Claims OnPrem Agent` |

Entra matches `iss`, `sub` and `aud` exactly, checks the signature against the published keys, and
nothing else. It knows nothing about SPIRE's registration entries, TPMs or uids.

**The trust gap:** the federated credential authenticates the *blueprint*, not the agent identity.
The workload then names the agent identity it wants in `fmi_path`, and a blueprint may act as any of
its own agent identities. Had the credential been added to the shared POC blueprint, this on-prem
workload could have become Agent1, 2, 3 or 4.

So this lab gives the workload **a blueprint of its own**: one SPIFFE ID, one federated credential,
one agent identity. The blueprint is the credential boundary. Entra enforces the other side of it:
asking for an agent identity that belongs to a different blueprint fails at the second token request
with `AADSTS7002134` (negative test N5).

## 10E. Deploy

Prerequisites: the [core POC](run-locally.md) set up (the Claims API registration must exist), the
Azure CLI with Bicep (`az login`, `az bicep install`), the OpenSSH client, and your public IP address.
Roles: Agent ID Administrator, Cloud Application Administrator, and Owner on the subscription or
resource group (the template creates a role assignment).

```powershell
# 1. Two VMs, NAT gateway, storage issuer, SPIRE, TPM enrollment (about 10 minutes)
.\Configure\Deploy-SpiffeLab.ps1 -NamePrefix <prefix> -AllowSshFrom <your-public-ip>/32

# 2. Secretless blueprint, federated credential, agent identity, Claims.Analyze.All
.\Configure\Configure-SpiffeEntra.ps1 -WriteConfig

# 3. Push the ids to the on-prem host and run the workload once
.\Configure\Deploy-SpiffeLab.ps1 -SkipInfra -SkipSetup -Run
```

Step 1 writes `Configure/spiffe-lab.local.json`; step 2 writes `claims-agent-spiffe/config.json`.
Both are git-ignored and hold ids only. The first run after step 2 can fail with `AADSTS70021` for a
few minutes while the new federated credential replicates; the workload retries.

Azure resources: two `Standard_B2s` VMs, a NAT gateway, two public IPs (VM1 for SSH, one for the NAT
gateway) and a storage account. The VMs and the NAT gateway cost money while they exist.

Clean up:

```powershell
.\Configure\Configure-SpiffeEntra.ps1 -Remove     # agent identity, federated credential, blueprint
.\Configure\Deploy-SpiffeLab.ps1 -Remove          # the resource group
```

## 10F. What the workload does

`claims-agent-spiffe/agent.mjs`, run by the `claims-agent-spiffe.service` unit as `svc-claims-agent`:

| Step | Call | Proves |
| --- | --- | --- |
| 1 | `FetchJWTSVID(audience = api://AzureADTokenExchange)` on the agent's Unix socket | The agent attested this process and it matches the registration entry |
| 2 | Token request 1: `client_id` = blueprint, `fmi_path` = agent identity, `client_assertion` = JWT-SVID, `scope = api://AzureADTokenExchange/.default` | Entra accepts the SVID as the blueprint's credential; returns exchange token T1 |
| 3 | Token request 2: `client_id` = agent identity, `client_assertion` = T1, `scope = api://<claims-api>/.default` | The blueprint may act as that agent identity; returns the access token |
| 4 | `POST /claims/analyze` | 200: the agent identity holds `Claims.Analyze.All` |
| 5 | `POST /claims/archive` | 403: it was never granted archive |

Both token requests use `grant_type=client_credentials` and
`client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`. This path is app-only:
there is no user.

The access token the Claims API receives (ids replaced):

```json
{
  "aud": "<claims-api-app-id>",
  "azp": "<onprem-agent-id>",
  "roles": ["Claims.Analyze.All"],
  "idtyp": "app",
  "xms_par_app_azp": "<onprem-blueprint-id>",
  "xms_act_fct": "9 11 3",
  "xms_sub_fct": "3 9 11"
}
```

(The order of the numbers in `xms_act_fct` / `xms_sub_fct` varies between tokens.) It is the same shape as scenario 3 in [Scenarios at a glance](scenarios.md). The resource cannot
tell, and does not need to know, that the blueprint authenticated with a SPIFFE token and not a secret.

## 10G. Checks and negative tests

`S` is `ssh -F ~/.ssh/poc-spiffe-lab.config` (written by the deploy script; hosts `poc-spire` and `poc-onprem`).

| # | Check | Expect |
| --- | --- | --- |
| P1 | `curl <issuer>/.well-known/openid-configuration` and `<issuer>/keys` from anywhere | Exact `issuer`; RSA keys |
| P2 | `S poc-spire sudo /opt/spire/bin/spire-server agent list -socketPath /run/spire/server/private/api.sock` | One agent, `.../spire/agent/tpm/<EK hash>`, attestation type `tpm` |
| P3 | `S poc-onprem "sudo systemctl start claims-agent-spiffe; sudo journalctl -u claims-agent-spiffe -n 60 -o cat"` | Trace of every hop; analyze 200; archive 403; no raw token anywhere |
| P4 | `S poc-onprem "curl -s -o /dev/null -w '%{http_code}' -H Metadata:true 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/'"` | `400`: this host has no managed identity |
| P5 | Blueprint in the Entra admin center, **Credentials** | 0 secrets, 0 certificates, 1 federated credential |
| N1 | Another uid: `S poc-onprem "sudo -u nobody /opt/spire/bin/spire-agent api fetch jwt -audience api://AzureADTokenExchange -socketPath /run/spire/agent/public/api.sock"` | `PermissionDenied ... no identity issued` |
| N2 | Right uid, wrong binary: the same command with `sudo -u svc-claims-agent` | No identity: the caller is `spire-agent`, not the Node binary |
| N3 | Right uid and binary, outside the unit: `sudo -u svc-claims-agent /opt/node/bin/node /opt/claims-agent-spiffe/agent.mjs` | No identity: not `claims-agent-spiffe.service` |
| N4 | A SPIFFE ID with no federated credential (add a second registration entry, exchange its SVID) | SPIRE issues the SVID; Entra refuses token request 1, `AADSTS700213` |
| N5 | An agent identity of the other blueprint: run the workload with `--fmi-path <AgentIdentity:ClientId>` | Token request 2 fails, `AADSTS7002134` |
| N6 | Un-enroll the TPM: `S poc-spire sudo bash /opt/lab/spiffe/setup/enroll-node.sh unenroll <EK hash>`, then restart `spire-agent` on VM2 | Attestation refused (`could not validate EK`); P3 fails. Re-run the deploy script with `-SkipInfra` to restore |

`Tests/Invoke-SpiffeLabTests.ps1` runs all of these over SSH and prints PASS or FAIL per check
(`-IncludeDisruptive` adds N6 and restores the enrollment afterwards).

After N6 or a deleted registration entry, an SVID already issued stays valid for up to 5 minutes and
an Entra access token until it expires. For revocation faster than that, see the kill switch in
[Local LLM & Gateway MCP](gateway.md).

## 10H. Pointing at the hosted Claims API

The lab calls the simple mock on VM1 so it does not depend on the gateway deployment. To call the
hosted `claims-api-azure` from [section 9](gateway.md) instead, set `CLAIMS_API_URL` in
`claims-agent-spiffe/config.json` to its URL and register the on-prem blueprint and agent in the PDP
registry (the *PDP entities* sub-tab), or the PDP denies an agent it does not know.

## 10I. Limitations

- **A vTPM stands in for a hardware TPM.** The protocol is the same; the root of trust is Azure's
  Trusted Launch virtual TPM, not a chip.
- **EK-hash allowlist, not an EK certificate chain.** The server trusts a TPM because its endorsement
  key hash was enrolled by an operator, which the deploy script does for you. With hardware TPMs you
  can instead verify the manufacturer's EK certificate (`ca_path` in the plugin).
- **Attestation proves identity, not integrity.** The TPM plugin proves possession of an enrolled TPM.
  It does not check PCR values, so it does not prove the host booted unmodified software.
- **The selectors are deliberately simple.** `unix:path` matches the Node binary, not the script; the
  `systemd:id` selector is what ties the identity to this workload. The script directory is root-owned.
- **VM1 uses a managed identity to publish keys.** That is fine for a SPIRE server hosted in Azure. A
  SPIRE server that is itself on-prem would publish with a storage key or a service principal, which
  the same plugin supports.
- **RS256 only, and Entra caches keys.** The server is set to RSA keys and keeps them on disk.
  Rebuilding VM1 creates new keys and Entra may reject SVIDs until its cache refreshes.
- **App-only.** This path has no user and no on-behalf-of exchange.
- **Lab shortcuts.** The mock Claims API is plain HTTP inside the VNet; the SPIRE server uses SQLite
  and an on-disk key; one registration entry; no high availability.

How each of these would change for hundreds of hosts and many workload types (node enrollment from
inventory or DevID certificates, node aliases, one blueprint per workload type, lifecycle, high
availability, audit) is described in [On-prem workload at scale](spiffe-at-scale.md).

## 10J. The web UI tab

The host application's tab *On-prem workload (SPIFFE)* is a viewer for presenting the lab. It does not
take part in the flow: the JWT-SVID is fetched and exchanged on the on-prem host, never on the machine
that runs the web app, and the host application's own client secrets are not involved.

| Button | What it does | Where |
| --- | --- | --- |
| Run the workload on the on-prem host | starts `claims-agent-spiffe.service` once with `--json --show-tokens` and shows every step, what the host is (uid, binary, unit, TPM endorsement key hash) and the three raw tokens with their decoded header and claims | VM2 |
| Ask for another blueprint's agent (must fail) | the same run with `--fmi-path` set to `AgentIdentity:ClientId`; Entra refuses token request 2 (`AADSTS7002134`) | VM2 |
| Negative tests on the host | N1, N2, N3 and the managed identity probe from [10G](#10g-checks-and-negative-tests) | VM2 |
| SPIRE server state | attested agents, registration entries, the TPM allowlist, the key publisher settings | VM1 |
| Issuer: what Entra reads | the discovery document and the published key set | storage static website |

How it reaches the lab: each button makes the host application (`SpiffeEndpoints.cs`) open **one SSH
connection** with the lab-only config that `Deploy-SpiffeLab.ps1` wrote, the same path an operator
uses. The on-prem host still accepts nothing from the internet. So the tab works only on the machine
that deployed the lab (it needs `Configure/spiffe-lab.local.json` and the lab's SSH key). If SSH is
briefly unreachable the tab waits and retries.

**Raw tokens are shown on purpose.** This is a teaching tool: `--show-tokens` makes the workload include
the JWT-SVID, the exchange token and the access token in its output, and the tab displays them. The
flag is off by default, so `systemctl start claims-agent-spiffe` and the test driver still print no
token. A real workload must never log or return its tokens.

After pulling a version with this tab into an existing lab, re-run `Deploy-SpiffeLab.ps1 -SkipInfra`
once: the on-prem host needs the updated workload and unit.
