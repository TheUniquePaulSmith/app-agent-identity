# 10. On-prem workload: SPIFFE/SPIRE + TPM DevID, federated to an agent blueprint

[Back to the README](../README.md)

Everything else in this POC gives the agent identity blueprint a **client secret**. This lab shows the
blueprint with no secret at all, for a workload that runs where an Azure managed identity cannot:
on a machine outside Azure.

The workload proves what it is with [SPIFFE](https://spiffe.io/) instead, and the identity belongs to
the **workload**, not to the host it happens to run on:

1. An internal CA issues each trusted host a **DevID certificate** whose private key lives in the
   host's **TPM** and cannot leave it. The certificate names the host's **role**.
2. The SPIRE agent proves to the SPIRE server that it holds that TPM-bound key (node attestation,
   `tpm_devid`). The server groups hosts by role into a **node alias**.
3. On any host of that role, the SPIRE agent checks which **process** is asking (user, executable,
   systemd unit) and hands it a short-lived signed token, a **JWT-SVID**, carrying the workload's
   SPIFFE ID. Every host gets the *same* SPIFFE ID.
4. Microsoft Entra trusts that token through a **federated identity credential** on a dedicated
   blueprint, and issues tokens for one agent identity.
5. The hosted Claims API sees an ordinary agent identity token, and its Cedar PDP decides as for any
   other agent.

Adding a third host of the same role needs a DevID certificate and nothing else: no SPIRE entry, no
Entra change. It is an optional lab. The web UI tab *On-prem workload (SPIFFE)* views it
([10J](#10j-the-web-ui-tab)); nothing of it runs in the host application. It runs on four Azure VMs;
two of them stand in for on-prem machines.

## 10A. The identity stack

Five layers, each answering a different question. They are separate from the five governance layers
in [Emerging standards](emerging-standards.md); this stack sits underneath layer 3.

| Layer | Question | Here |
| --- | --- | --- |
| Agent identity blueprint | What kind of agent is this, who sponsors it, how does it authenticate? | `POC Claims OnPrem Blueprint`: no secret, no certificate, one federated credential |
| Agent identity | Which agent, and what may it access? | `POC Claims OnPrem Agent`: `Claims.Analyze.All` on the Claims API, registered in the PDP with an autonomous limit of 2,000 |
| SPIFFE ID | Which running workload is this? | `spiffe://<trust-domain>/agents/claims-onprem` |
| Node alias | Which hosts may run it? | `spiffe://<trust-domain>/nodes/claims-agent-hosts`: every host whose DevID was issued by `POC DevID CA` with `OU=claims-agent-hosts` |
| Execution | What actually runs, and where? | user `svc-claims-agent`, the Node binary, unit `claims-agent-spiffe.service`, on a host in the alias |

Creating an identity for an agent and proving which software is running as that agent are two
problems. Entra Agent ID solves the first. SPIFFE/SPIRE solves the second. The federated credential
is the one line that joins them.

## 10B. What runs where

| Piece | Path | Runs on | Role |
| --- | --- | --- | --- |
| SPIRE server | `spiffe/conf/server.conf.tmpl` | VM1 `spire` | Its own private CA; attests nodes with `tpm_devid`; signs SVIDs; publishes its public keys |
| Registry as code | `spiffe/registry/entries.json`, `spiffe/setup/apply-registry.sh` | VM1 | The node alias and the workload entry; the script makes the server match the file |
| Internal CA | `spiffe/setup/setup-ca.sh`, `spiffe/setup/devid-ca.sh` | VM3 `ca` | `POC DevID CA` issues DevID certificates after the TPM proofs; `POC vTPM EK CA` (see [10I](#10i-limitations)) |
| Issuer | (deployed by Bicep) | Storage static website | `/.well-known/openid-configuration` and `/keys`, the only things Entra reads |
| SPIRE agent | `spiffe/conf/agent.conf.tmpl` | `onprem1`, `onprem2` | Attests itself with the TPM-bound DevID; attests each calling process; serves the Workload API on a Unix socket |
| DevID tooling | `spiffe/setup/devid-host.sh` | `onprem1`, `onprem2` | Creates the DevID key in the TPM, answers the CA's challenge, installs the certificate |
| Agent workload | `claims-agent-spiffe/` | `onprem1`, `onprem2` | Fetches the JWT-SVID, exchanges it at Entra, calls the hosted Claims API, prints a trace |
| Claims API + PDP | `claims-api-azure/`, `claims-pdp/` ([section 9](gateway.md)) | App Service | Validates the Entra token; asks the Cedar PDP for every call |
| Infrastructure and setup | `Configure/Bicep/spiffe-lab.bicep`, `Configure/Deploy-SpiffeLab.ps1`, `spiffe/setup/` | PowerShell 7 + Azure CLI | Deploys and configures everything above |
| Entra objects | `Configure/Configure-SpiffeEntra.ps1` | PowerShell 7 + Azure CLI | Blueprint, federated credential, agent identity, role, PDP registration |

The on-prem hosts and the CA have **no managed identity and no public IP**. They reach the internet
through a NAT gateway, as an on-prem host would through a firewall. The CA accepts SSH only from VM1.
VM1 has a managed identity for one purpose: writing the public keys to storage. See
[Architecture, section 9](ARCHITECTURE.md#9-on-prem-workload-spiffespire--tpm) for the sequence diagram.

```mermaid
flowchart LR
  subgraph ca["VM3 ca"]
    DCA["POC DevID CA"]
  end
  subgraph hosts["on-prem hosts (role claims-agent-hosts)"]
    H1["onprem1<br/>TPM: DevID key"]
    H2["onprem2<br/>TPM: DevID key"]
  end
  subgraph vm1["VM1 spire"]
    S["SPIRE server<br/>alias /nodes/claims-agent-hosts<br/>entry /agents/claims-onprem"]
  end
  ISS["issuer<br/>storage static website"]
  E["Microsoft Entra<br/>federated credential"]
  API["hosted Claims API<br/>+ Cedar PDP"]
  DCA -- "DevID cert, OU = role" --> H1
  DCA -- "DevID cert, OU = role" --> H2
  H1 -- "tpm_devid" --> S
  H2 -- "tpm_devid" --> S
  S -- "public keys" --> ISS
  H1 -- "JWT-SVID" --> E
  H2 -- "JWT-SVID" --> E
  E -. "reads keys" .-> ISS
  E -- "agent identity token" --> API
```

## 10C. Where a public endpoint is needed, and where it is not

- **Inside SPIFFE, nothing is public.** SPIRE is its own CA. Server, agent and workload trust each
  other through SPIRE's self-signed trust bundle, over private addresses. The DevID CA is private too.
  No public DNS, no public certificate authority.
- **Entra has to read the signing keys.** To validate a JWT-SVID, Entra fetches the issuer's
  discovery document and key set over the public internet. It cannot resolve private DNS and cannot
  be told to trust a private CA. So that one URL must be public, with a publicly trusted certificate.
- **It does not have to be your domain.** The lab uses a storage static website
  (`https://<account>.z##.web.core.windows.net`): Microsoft's DNS name and Microsoft's certificate.
  SPIRE's built-in `azure_blob` bundle publisher writes the key set there whenever it changes. Only
  public keys are published.

Write access to that location is the root of trust for the whole federation: whoever can replace
`/keys` can mint tokens Entra accepts. Only VM1's identity holds it. The DevID CA key is the root of
trust for *which hosts* may run the workload.

## 10D. Host enrollment: how a host gets its DevID

`Deploy-SpiffeLab.ps1` relays five steps between the host and the CA, one SSH session each, the way an
operator or an enrollment service would. The role comes from the operator's inventory (the `-Role`
parameter), never from the host.

| Step | Where | What | Proves |
| --- | --- | --- | --- |
| 1 `request` | host | Creates a DevID signing key inside the TPM (fixedTPM, cannot be exported) and certifies it with the TPM's attestation key (AK). Sends the Azure AK certificate, the AK and EK public keys, the DevID public key and the certification | |
| 2 `challenge` | CA | Verifies the AK certificate chains to the pinned *Azure Virtual TPM Root Certificate Authority 2023*; checks AK and EK attributes; encrypts a random secret to the EK, bound to the AK's name (`tpm2_makecredential`) | |
| 3 `activate` | host | `tpm2_activatecredential`: only the TPM holding both that EK and that AK can recover the secret | The AK and EK live in the same genuine TPM |
| 4 `issue` | CA | Checks the secret; verifies the AK's signature over the certification and that it names the DevID key, which is fixedTPM and a signing key. Issues the DevID certificate `CN=<host>, OU=<role>` (30 days) and an EK certificate | The DevID key lives in that TPM and cannot leave it |
| 5 `install` | host | Stores the certificate and key blobs for the SPIRE agent and the EK certificate in the TPM's NV index; starts the agent | |

When the agent starts, `tpm_devid` makes the SPIRE server repeat the proof on every attestation:
the DevID certificate chains to `POC DevID CA`, the EK certificate chains to the trusted endorsement
CA, and a fresh credential activation shows the DevID key and the EK are in the same TPM. The agent's
SPIFFE ID is `spiffe://<trust-domain>/spire/agent/tpm_devid/<SHA-1 of the DevID certificate>`, with
selectors such as `tpm_devid:subject:oid:2.5.4.11:claims-agent-hosts`.

The agent ID changes whenever the certificate is renewed. That is why nothing is parented on it: the
workload entry hangs off the node alias, whose selectors match every host with the role.

## 10E. The mapping, and the trust gap

| SPIFFE (runtime) | Entra (enterprise) |
| --- | --- |
| Trust domain `<trust-domain>`, issuer `https://<account>.z##.web.core.windows.net` | Federated credential `issuer` |
| SPIFFE ID `spiffe://<trust-domain>/agents/claims-onprem` | Federated credential `subject` |
| JWT-SVID audience `api://AzureADTokenExchange` | Federated credential `audiences` |
| (one workload type, any number of hosts) | Blueprint `POC Claims OnPrem Blueprint` → agent identity `POC Claims OnPrem Agent` |

Entra matches `iss`, `sub` and `aud` exactly, checks the signature against the published keys, and
nothing else. It knows nothing about SPIRE's registration entries, TPMs, DevIDs or users.

**The trust gap:** the federated credential authenticates the *blueprint*, not the agent identity.
The workload then names the agent identity it wants in `fmi_path`, and a blueprint may act as any of
its own agent identities. Had the credential been added to the shared POC blueprint, this on-prem
workload could have become Agent1, 2, 3 or 4.

So this lab gives the workload **a blueprint of its own**: one SPIFFE ID, one federated credential,
one agent identity. The blueprint is the credential boundary. Entra enforces the other side of it:
asking for an agent identity that belongs to a different blueprint fails at the second token request
with `AADSTS7002134` (negative test N5).

## 10F. Deploy

Prerequisites: the [core POC](run-locally.md) set up and the [gateway](gateway.md) deployed (the
hosted Claims API and the PDP; `GatewayMcp:*` filled in `appsettings.json`), the Azure CLI with Bicep
(`az login`, `az bicep install`), the OpenSSH client, and your public IP address. Roles: Agent ID
Administrator, Cloud Application Administrator, and Owner on the subscription or resource group (the
template creates a role assignment).

```powershell
# 1. Four VMs, NAT gateway, storage issuer, CA, SPIRE, registry, DevID for each host (about 15 minutes)
.\Configure\Deploy-SpiffeLab.ps1 -NamePrefix <prefix> -AllowSshFrom <your-public-ip>/32

# 2. Secretless blueprint, federated credential, agent identity, Claims.Analyze.All, PDP registration
.\Configure\Configure-SpiffeEntra.ps1 -WriteConfig -RegisterPdp

# 3. Push the ids to every on-prem host and run the workload once on each
.\Configure\Deploy-SpiffeLab.ps1 -SkipInfra -SkipSetup -Run
```

Step 1 writes `Configure/spiffe-lab.local.json`; step 2 writes `claims-agent-spiffe/config.json`.
Both are git-ignored and hold ids only. The first run after step 2 can fail with `AADSTS70021` for a
few minutes while the new federated credential replicates; the workload retries. The PDP policy that
lets an agent call the Claims API directly (`agent-direct-analyze` in
`claims-pdp/policies/claims/claims.cedar`) ships with the gateway; redeploy the gateway once if yours
predates it.

Day-two operations:

```powershell
.\Configure\Deploy-SpiffeLab.ps1 -SkipInfra -ProvisionHost 2                    # renew host 2's DevID
.\Configure\Deploy-SpiffeLab.ps1 -SkipInfra -ProvisionHost 2 -Role billing-hosts # move it to another role
.\Configure\Deploy-SpiffeLab.ps1 -SkipInfra -RevokeHost 2                       # revoke its DevID, ban its agent
.\Configure\Deploy-SpiffeLab.ps1 -SkipInfra -ApplyRegistry                      # apply spiffe/registry/entries.json
.\Configure\Deploy-SpiffeLab.ps1 -OnPremCount 3                                 # one more host: infra + DevID
```

A new DevID means a new agent ID, so `-ProvisionHost` evicts the host's previous agent ID. A banned
one stays banned, so a revoked certificate cannot attest again.

Azure resources: four `Standard_B2s` VMs (SPIRE server, CA, two on-prem hosts), a NAT gateway, two
public IPs (VM1 for SSH, one for the NAT gateway) and a storage account. The VMs and the NAT gateway
cost money while they exist.

Clean up:

```powershell
.\Configure\Configure-SpiffeEntra.ps1 -Remove     # agent identity, federated credential, blueprint, PDP rows
.\Configure\Deploy-SpiffeLab.ps1 -Remove          # the resource group
```

## 10G. What the workload does

`claims-agent-spiffe/agent.mjs`, run by the `claims-agent-spiffe.service` unit as `svc-claims-agent`:

| Step | Call | Proves |
| --- | --- | --- |
| 1 | `FetchJWTSVID(audience = api://AzureADTokenExchange)` on the agent's Unix socket | The host is in the node alias and this process matches the workload entry |
| 2 | Token request 1: `client_id` = blueprint, `fmi_path` = agent identity, `client_assertion` = JWT-SVID, `scope = api://AzureADTokenExchange/.default` | Entra accepts the SVID as the blueprint's credential; returns exchange token T1 |
| 3 | Token request 2: `client_id` = agent identity, `client_assertion` = T1, `scope = api://<claims-api>/.default` | The blueprint may act as that agent identity; returns the access token |
| 4 | `POST /claims/analyze` on the hosted Claims API | 200: Entra granted `Claims.Analyze.All` and the PDP permits (`agent-direct-analyze`, within the autonomous limit) |
| 5 | `POST /claims/archive` | 403: never granted archive, and no policy permits an agent to archive |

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

(The order of the numbers in `xms_act_fct` / `xms_sub_fct` varies between tokens.) It is the same
shape as scenario 3 in [Scenarios at a glance](scenarios.md). The resource cannot tell, and does not
need to know, that the blueprint authenticated with a SPIFFE token and not a secret. The PDP treats it
as any agent: registration, kill switch, autonomous limit, litigation hold and archived claims all
still apply.

## 10H. Checks and negative tests

`S` is `ssh -F ~/.ssh/poc-spiffe-lab.config` (written by the deploy script; hosts `poc-spire`,
`poc-ca`, `poc-onprem1`, `poc-onprem2`). `SS` is
`sudo /opt/spire/bin/spire-server ... -socketPath /run/spire/server/private/api.sock`.

| # | Check | Expect |
| --- | --- | --- |
| P1 | `curl <issuer>/.well-known/openid-configuration` and `<issuer>/keys` from anywhere | Exact `issuer`; RSA keys |
| P2 | `S poc-spire SS agent list` | One agent per host, `.../spire/agent/tpm_devid/<40 hex>`, attestation type `tpm_devid` |
| P2b | `S poc-spire SS entry show -spiffeID spiffe://<td>/agents/claims-onprem` | Parent ID is the node alias, not a host |
| P3 | `S poc-onprem<n> "sudo systemctl start claims-agent-spiffe; sudo journalctl -u claims-agent-spiffe -n 60 -o cat"` on every host | Trace of every hop; analyze 200; archive 403; no raw token anywhere |
| P4 | The managed identity endpoint, from every host | `400`: no managed identity |
| P5 | The SPIFFE ID in each host's trace | The same ID on every host: identity follows the workload |
| P6 | Blueprint in the Entra admin center, **Credentials** | 0 secrets, 0 certificates, 1 federated credential |
| N1 | Another user: `sudo -u nobody /opt/spire/bin/spire-agent api fetch jwt -audience api://AzureADTokenExchange -socketPath /run/spire/agent/public/api.sock` | `PermissionDenied ... no identity issued` |
| N2 | Right user, wrong binary: the same command with `sudo -u svc-claims-agent` | No identity: the caller is `spire-agent`, not the Node binary |
| N3 | Right user and binary, outside the unit | No identity: not `claims-agent-spiffe.service` |
| N4 | A SPIFFE ID with no federated credential (a second entry under the alias, exchange its SVID) | SPIRE issues the SVID; Entra refuses token request 1 (`AADSTS700213`) |
| N5 | An agent identity of the other blueprint: `--fmi-path <AgentIdentity:ClientId>` | Token request 2 fails, `AADSTS7002134` |
| N6 | Revoke a host: `-RevokeHost 2` | That host cannot attest and gets no SVID; the other host still passes. `-ProvisionHost 2` restores |
| N7 | Right TPM, right CA, wrong role: `-ProvisionHost 2 -Role billing-hosts` | The host attests, but is not in the alias: `no identity issued` |
| N8 | Remove the agent from the PDP registry | Entra still issues the token, the hosted API refuses analyze (`agent-must-be-registered`) |

`Tests/Invoke-SpiffeLabTests.ps1` runs all of these over SSH and prints PASS or FAIL per check
(`-IncludeDisruptive` adds N6 to N8 on the last host and restores everything afterwards).

After a revocation or a deleted registration entry, an SVID already issued stays valid for up to 5
minutes and an Entra access token until it expires. For faster revocation, use the PDP's kill switch
([Local LLM & Gateway MCP](gateway.md)): it applies on the next call.

## 10I. Limitations

- **A vTPM stands in for a hardware TPM.** The protocol is the same; the root of trust is Azure's
  Trusted Launch virtual TPM, not a chip.
- **The lab issues its own EK certificates.** `tpm_devid` needs an EK certificate in the TPM, signed by
  a CA the server trusts. Hardware TPMs ship one from the manufacturer; Azure vTPMs do not. They ship an
  *attestation key* certificate, chained to Azure's vTPM root, instead. So the lab's `POC vTPM EK CA`
  issues an EK certificate only after verifying that Azure AK certificate and that the EK and AK are in
  the same TPM (credential activation, step 2-3 of [10D](#10d-host-enrollment-how-a-host-gets-its-devid)).
  With hardware TPMs you point `endorsement_ca_path` at the manufacturers' CAs and drop that CA.
- **Provisioning is the trust anchor.** Whoever can get a DevID with a given OU can run that workload.
  In the lab the operator's deploy script chooses the role; in production it comes from the CMDB or
  enrollment service, with approval.
- **Single-tier CA, keys on disk.** Production: an offline root, an issuing CA with its key in Key
  Vault Managed HSM or an HSM, and a CRL or short validity. SPIRE checks no revocation list; the lab
  uses 30-day DevIDs plus `agent ban`.
- **Attestation proves identity, not integrity.** `tpm_devid` proves possession of a TPM-bound key. It
  does not check PCR values, so it does not prove the host booted unmodified software.
- **The selectors are deliberately simple.** `unix:path` matches the Node binary, not the script; the
  `systemd:id` selector is what ties the identity to this workload. The script directory is root-owned.
- **VM1 uses a managed identity to publish keys.** That is fine for a SPIRE server hosted in Azure. A
  SPIRE server that is itself on-prem would publish with a storage key or a service principal, which
  the same plugin supports.
- **RS256 only, and Entra caches keys.** The server is set to RSA keys and keeps them on disk.
  Rebuilding VM1 creates new keys and Entra may reject SVIDs until its cache refreshes.
- **App-only.** This path has no user and no on-behalf-of exchange.
- **Lab shortcuts.** The SPIRE server uses SQLite and an on-disk key; one server, no high
  availability.

The production design behind this lab (an enrollment authority that turns ownership plus TPM proof
into a hardware-bound certificate, across many platforms; one blueprint per workload type;
lifecycle, high availability, hosts without a TPM, audit) is described in
[Workload identity at scale](spiffe-at-scale.md).

## 10J. The web UI tab

The host application's tab *On-prem workload (SPIFFE)* is a viewer for presenting the lab. It does not
take part in the flow: the JWT-SVID is fetched and exchanged on the on-prem host, never on the machine
that runs the web app, and the host application's own client secrets are not involved. A host picker
chooses which on-prem host the buttons act on.

| Button | What it does | Where |
| --- | --- | --- |
| Run the workload on this host | starts `claims-agent-spiffe.service` once with `--json --show-tokens` and shows every step, what the host is (DevID subject, issuer, expiry and SHA-1; user, binary, unit) and the three raw tokens with their decoded header and claims | the chosen host |
| Ask for another blueprint's agent (must fail) | the same run with `--fmi-path` set to `AgentIdentity:ClientId`; Entra refuses token request 2 (`AADSTS7002134`) | the chosen host |
| Negative tests on the host | N1, N2, N3 and the managed identity probe from [10H](#10h-checks-and-negative-tests) | the chosen host |
| SPIRE server state | attested agents, the node alias and workload entry, the registry file as applied, the DevID and EK CAs the server trusts, the key publisher settings | VM1 |
| Issuer: what Entra reads | the discovery document and the published key set | storage static website |

How it reaches the lab: each button makes the host application (`SpiffeEndpoints.cs`) open **one SSH
connection** with the lab-only config that `Deploy-SpiffeLab.ps1` wrote, the same path an operator
uses. The host picker sends a host *number*; the SSH target comes from
`Configure/spiffe-lab.local.json`. The on-prem hosts still accept nothing from the internet. So the tab
works only on the machine that deployed the lab (it needs that file and the lab's SSH key). If SSH is
briefly unreachable the tab waits and retries.

**Raw tokens are shown on purpose.** This is a teaching tool: `--show-tokens` makes the workload include
the JWT-SVID, the exchange token and the access token in its output, and the tab displays them. The
flag is off by default, so `systemctl start claims-agent-spiffe` and the test driver still print no
token. A real workload must never log or return its tokens.
