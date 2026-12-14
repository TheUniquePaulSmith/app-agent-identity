# 10. On-prem workload: SPIFFE/SPIRE + TPM DevID, federated to an agent blueprint

[Back to the README](../README.md)

Everything else in this POC gives the agent identity blueprint a **client secret**. This lab shows the
blueprint with no secret at all, for a workload that runs where an Azure managed identity cannot:
on a machine outside Azure.

The workload proves what it is with [SPIFFE](https://spiffe.io/) instead, and the identity belongs to
the **workload**, not to the host it happens to run on:

1. An internal CA issues a **DevID certificate** to each host that a **source of record** names as
   ours. The certificate's private key lives in the host's **TPM** and cannot leave it, and the
   certificate carries the **role** the record gives.
2. The SPIRE agent proves to the SPIRE server that it holds that TPM-bound key (node attestation,
   `tpm_devid`). The server groups hosts by role into a **node alias**.
3. On any host of that role, the SPIRE agent checks which **process** is asking (user, executable,
   systemd unit) and hands it a short-lived signed token, a **JWT-SVID**, carrying the workload's
   SPIFFE ID. Every host gets the *same* SPIFFE ID.
4. Microsoft Entra trusts that token through a **federated identity credential** on a dedicated
   blueprint, and issues tokens for one agent identity.
5. The hosted Claims API sees an ordinary agent identity token, and its Cedar PDP decides as for any
   other agent.

Adding a third host of the same role needs a record and a DevID certificate, and nothing else: no
SPIRE entry, no Entra change. It is an optional lab. The web UI tab *On-prem workload (SPIFFE)* views
it ([10J](#10j-the-web-ui-tab)); nothing of it runs in the host application. It runs on four Azure
VMs, two of which stand in for on-prem machines, and can add a real one: a Linux VM on your own
Hyper-V server ([10F](#adding-a-hyper-v-host)).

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
| Internal CA (enrollment authority) | `spiffe/setup/setup-ca.sh`, `spiffe/setup/devid-ca.sh` | VM3 `ca` | Looks the host up in the source of record, checks the TPM proofs, then `POC DevID CA` issues the DevID and `POC vTPM EK CA` the EK certificate (see [10I](#10i-limitations)) |
| Source of record | (deployed by Bicep) | ARM tags; storage table `hostregistry` | Which hosts are ours, with which role ([10D](#the-source-of-record)) |
| Issuer | (deployed by Bicep) | Storage static website | `/.well-known/openid-configuration` and `/keys`, the only things Entra reads |
| SPIRE agent | `spiffe/conf/agent.conf.tmpl` | `onprem1`, `onprem2` (and any registered host) | Attests itself with the TPM-bound DevID; attests each calling process; serves the Workload API on a Unix socket |
| DevID tooling | `spiffe/setup/devid-host.sh` | every host | Creates the DevID key in the TPM, answers the CA's challenge, installs the certificate; `show-ek` prints the EK a registry row records |
| Agent workload | `claims-agent-spiffe/` | every host | Fetches the JWT-SVID, exchanges it at Entra, calls the hosted Claims API, prints a trace |
| Hyper-V host (optional) | `Configure/New-HyperVLabHost.ps1` | your Hyper-V server | Creates a Gen2 Linux VM with a virtual TPM over PowerShell remoting |
| Claims API + PDP | `claims-api-azure/`, `claims-pdp/` ([section 9](gateway.md)) | App Service | Validates the Entra token; asks the Cedar PDP for every call |
| Infrastructure and setup | `Configure/Bicep/spiffe-lab.bicep`, `Configure/Deploy-SpiffeLab.ps1`, `spiffe/setup/` | PowerShell 7 + Azure CLI | Deploys and configures everything above |
| Entra objects | `Configure/Configure-SpiffeEntra.ps1` | PowerShell 7 + Azure CLI | Blueprint, federated credential, agent identity, role, PDP registration |

The on-prem hosts have **no managed identity and no public IP**. They reach the internet through a NAT
gateway, as an on-prem host would through a firewall. The CA has no public IP and accepts SSH only from
VM1. Two VMs have a managed identity, each for one purpose: VM1 writes the public keys to storage, and
the CA *reads* the source of record (Reader on the resource group, Table Data Reader on the registry).
Neither identity plays any part in attestation, which stays TPM-only. See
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

A host gets a DevID only if two things hold: a **source of record** says it is ours, with a role, and
its **TPM** proves it holds the keys. The first is a lookup the CA makes itself; the second is the
TPM protocol below.

### The source of record

The CA looks a host up by name, with its own managed identity (read-only), at every issuance:

| Host | Its record | Who can change it | What the CA also checks |
| --- | --- | --- | --- |
| Azure VM (`onprem1`, `onprem2`) | The VM's `spiffeRole` tag in ARM, in the lab's resource group | Anyone with write access to the VM in Azure RBAC | Azure's AK certificate chains to the pinned *Azure Virtual TPM Root Certificate Authority 2023* (a genuine Azure vTPM), is for the AK the host presents. Azure's AK certificate names no VM, so this binds the evidence to a genuine Azure vTPM, not to this VM (see limitations) |
| Outside Azure (`hyperv1`) | A row in the `hostregistry` table of the lab's registry storage account: `ek`, `role`, `status`, `addedBy` | Only Entra identities with **Storage Table Data Contributor** on that account (the deployer). No shared keys | The EK the host presents is exactly the EK recorded in the row |

No record, a revoked row, or a VM without the tag: `REFUSED`, before any challenge is issued. The
role on the certificate is the record's role. The operator running the relay passes only the host's
name and its TPM evidence, so it cannot pick a role, or enroll a machine nobody recorded (test N10).

This is a small version of the production design in [Workload identity at scale](spiffe-at-scale.md):
cloud machines are recorded by the platform (pull), others in a governed registry (push), and the
enrollment authority consults both itself. In production the registry is a CMDB or a Git repository
with reviewed pull requests, and Table data-plane changes would be logged (storage diagnostic logs,
off in the lab).

### The TPM proofs

`Deploy-SpiffeLab.ps1` relays five steps between the host and the CA, one SSH session each, the way an
enrollment service would.

| Step | Where | What | Proves |
| --- | --- | --- | --- |
| 1 `request` | host | Creates a DevID signing key inside the TPM (fixedTPM, cannot be exported) and certifies it with the TPM's attestation key (AK): Azure's AK on Azure, a lab AK created under the EK elsewhere. Sends the AK and EK public keys (and Azure's AK certificate, on Azure), the DevID public key and the certification | |
| 2 `challenge` | CA | Finds the host's record (above) and checks the evidence against it; checks AK and EK attributes; encrypts a random secret to the EK, bound to the AK's name (`tpm2_makecredential`) | The host is in the source of record |
| 3 `activate` | host | `tpm2_activatecredential`: only the TPM holding both that EK and that AK can recover the secret | The AK and EK live in the same genuine TPM |
| 4 `issue` | CA | Checks the secret; verifies the AK's signature over the certification and that it names the DevID key, which is fixedTPM and a signing key. Issues the DevID certificate `CN=<host>, OU=<role from the record>` (30 days) and an EK certificate | The DevID key lives in that TPM and cannot leave it |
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
# 1. Four VMs, NAT gateway, storage issuer, host registry, CA, SPIRE, DevID for each host (about 15 minutes)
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
.\Configure\Deploy-SpiffeLab.ps1 -ProvisionHost 2                   # renew host 2's DevID (by number or name)
az vm update -g rg-poc-agent-spiffe -n <prefix>-onprem2 --set tags.spiffeRole=billing-hosts
.\Configure\Deploy-SpiffeLab.ps1 -ProvisionHost onprem2             # ...then re-issue: it moves to the new role
.\Configure\Deploy-SpiffeLab.ps1 -RevokeHost 2                      # revoke its DevID, ban its agent
.\Configure\Deploy-SpiffeLab.ps1 -ApplyRegistry                     # apply spiffe/registry/entries.json
.\Configure\Deploy-SpiffeLab.ps1 -OnPremCount 3 -AllowSshFrom <ip>/32  # one more Azure host: infra + DevID
```

A new DevID means a new agent ID, so `-ProvisionHost` evicts the host's previous agent ID. A banned
one stays banned, so a revoked certificate cannot attest again. A role change takes effect at the
next issuance: the record is read then, not cached.

Azure resources: four `Standard_B2s` VMs (SPIRE server, CA, two on-prem hosts), a NAT gateway, two
public IPs (VM1 for SSH, one for the NAT gateway) and two storage accounts (the issuer and the host
registry). The VMs and the NAT gateway cost money while they exist.

### Adding a Hyper-V host

A Linux VM on your own Hyper-V server joins the lab as a host outside Azure. It shows the push model:
nothing in Azure knows the machine until you record its TPM's EK in the registry.

What it needs:
- **PowerShell remoting to the Hyper-V server.** On the server, `Enable-PSRemoting`. If neither
  machine is in a domain, on this PC (elevated):
  `Set-Item WSMan:\localhost\Client\TrustedHosts -Value <server> -Concatenate`.
- **The Ubuntu Server 24.04 ISO**, on the server or on this PC (it is copied over if needed).
- **A route to the SPIRE server.** The VM reaches it on VM1's public IP, port 8081, which the NSG
  opens to `-AllowAgentFrom` only (default: `-AllowSshFrom`). If your Hyper-V server's internet
  address differs from this PC's, redeploy with `-AllowAgentFrom <its-public-ip>/32`. The agent and
  server use mutual TLS, and attestation still needs the TPM-bound DevID.

```powershell
# 1. Create the VM: asks for the server's credentials, then which switch and (optionally) VLAN.
#    Gen2, 2 vCPU, 4 GB, 32 GB dynamic disk, Secure Boot (Microsoft UEFI CA), virtual TPM, no checkpoints.
.\Configure\New-HyperVLabHost.ps1 -ComputerName <hyper-v-server> -IsoPath <path-to-ubuntu-24.04-server.iso>

# 2. Install Ubuntu from the Hyper-V console (host name hyperv1, OpenSSH server), then in the guest
#    install linux-cloud-tools-virtual, add the lab's SSH public key, and give your user passwordless
#    sudo (the lab runs its steps as root over non-interactive SSH). The script prints all three.
#    When the installer asks to remove the medium:
.\Configure\New-HyperVLabHost.ps1 -ComputerName <hyper-v-server> -VMName hyperv1 -FinishInstall

# 3. Record it in the source of record and provision it: reads its EK over SSH, asks you to
#    confirm, writes the registry row as you, then installs the SPIRE agent and workload.
.\Configure\Deploy-SpiffeLab.ps1 -RegisterHost hyperv1 -Address <vm-ip> -SshUser <ubuntu-user>
```

**Hyper-V's EK certificate, and a patched SPIRE agent.** A Hyper-V vTPM fills the RSA EK certificate
index (`0x01c00002`), the only place stock `tpm_devid` reads the EK certificate from, with one SPIRE
cannot use in any way:
- **The agent cannot read it.** The index has an authorization value, and the agent reads it with the
  index's own (empty) authorization: `0x9A2`, authorization failure. With owner authorization it reads
  only in chunks: the vTPM does not report its NV buffer size and refuses a single 1536-byte read.
- **The guest cannot replace it.** The index is platform-created, so only platform authorization could
  undefine it, and writes fail with both the index and the owner authorization.
- **Nobody can verify it.** It is issued by `CN=Microsoft Hyper-V CA`, a per-host CA that is not in
  any of the host's certificate stores, and it has no AIA.
- **It changes at every VM start.** Hyper-V issues a new certificate each boot: same EK, same issuer
  key, new serial, a new one-year validity. Pinning the certificate itself would break at the next
  restart.
- **The server rejects it even if pinned.** It carries the critical extension `2.5.29.10` (the obsolete
  basic constraints OID). `tpm_devid` tolerates only the SAN among unhandled critical extensions, so
  Go's verification fails with `x509: unhandled critical extension` before it looks at the trust pool.

So there is no way to use Hyper-V's certificate, pinned or chained. The lab issues its own instead,
without weakening any check:
- `devid-host.sh install` sees the platform-created index and writes the lab EK CA's certificate to
  `/etc/spire/agent/devid/ek.crt.pem` (a single PEM certificate) instead of NV.
- `setup-onprem-host.sh` builds a spire-agent from SPIRE v1.16.0 plus `tpm_devid`'s
  `endorsement_cert_path`, which sends that file instead of reading the index, and adds the setting to
  `agent.conf`. `versions.env` pins the commit (`SPIRE_EKCERT_*`) and the Go toolchain's checksum. The
  build takes several minutes, once per pinned commit; the result is kept in `/opt/spire/ekcert/`, and
  every setup run copies it over the stock agent that the SPIRE download installs.
- The SPIRE server is unchanged: the certificate must still chain to the lab EK CA and match the TPM's
  EK, and the agent must still pass credential activation for that EK.

Azure hosts keep the stock agent: their index is empty, so the lab writes the certificate there.

The setting is proposed upstream in [spiffe/spire#7500](https://github.com/spiffe/spire/pull/7500)
(issue [#7501](https://github.com/spiffe/spire/issues/7501)), which is open: the maintainers have
yet to decide whether `tpm_devid` should accept EK certificates the operator issues, because that
changes what the proof of residency shows (next limitation). The pinned commit is v1.16.0 plus that
PR's commits. If SPIRE ships the setting, upgrade the server and then the agents to that release and
drop the build step; if it ships with a different shape, the pin and this section change with it.

From then on `hyperv1` is a host like the others: `-Run`, the tests and the web UI include it, and it
gets the same SPIFFE ID and agent identity. `-UnregisterHost hyperv1` marks its row revoked (the CA
will refuse it), bans its agent and deletes its DevID. The switch, VLAN and server name are typed on
the command line or picked at the prompt; none of them is stored in the repository.

### After a redeploy

Redeploying the lab (step 1 into a new resource group, or after `-Remove`) creates a new SPIRE server,
CA, EK CA, issuer URL and host registry. Redeploying the gateway creates a new Claims API, PDP and
PDP registry. Nothing on this PC follows either change by itself:

```powershell
# After a lab redeploy: a Hyper-V VM you kept is not in the new registry, and trusts nothing new.
# If the lab SSH key changed (~/.ssh/poc-spiffe-lab_ed25519), add the new public key to the VM first.
.\Configure\Deploy-SpiffeLab.ps1 -RegisterHost hyperv1 -Address <vm-ip> -SshUser <ubuntu-user>

# After a lab or gateway redeploy: the federated credential still names the old issuer (-Force
# replaces it), config.json still names the old Claims API, and the new PDP has no registration.
.\Configure\Configure-SpiffeEntra.ps1 -WriteConfig -RegisterPdp -Force

# Push the new config.json to every host and run the workload.
.\Configure\Deploy-SpiffeLab.ps1 -Run
```

`Deploy-SpiffeLab.ps1` warns when `claims-agent-spiffe/config.json` names a different Claims API from
the lab's (`claimsApiUrl` in `Configure/spiffe-lab.local.json`, taken from `GatewayMcp:ClaimsApiUrl`),
because the hosts and the web UI's runs would call the old one.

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
`poc-ca`, `poc-onprem1`, `poc-onprem2`, and `poc-<name>` for each registered host). `SS` is
`sudo /opt/spire/bin/spire-server ... -socketPath /run/spire/server/private/api.sock`.

| # | Check | Expect |
| --- | --- | --- |
| P1 | `curl <issuer>/.well-known/openid-configuration` and `<issuer>/keys` from anywhere | Exact `issuer`; RSA keys |
| P2 | `S poc-spire SS agent list` | One agent per host, `.../spire/agent/tpm_devid/<40 hex>`, attestation type `tpm_devid` |
| P2b | `S poc-spire SS entry show -spiffeID spiffe://<td>/agents/claims-onprem` | Parent ID is the node alias, not a host |
| P3 | `S poc-onprem<n> "sudo systemctl start claims-agent-spiffe; sudo journalctl -u claims-agent-spiffe -n 60 -o cat"` on every host | Trace of every hop; analyze 200; archive 403; no raw token anywhere |
| P4 | The managed identity endpoint, from every host | `400` on an Azure host (no managed identity); no answer outside Azure |
| P5 | The SPIFFE ID in each host's trace | The same ID on every host: identity follows the workload |
| P6 | Blueprint in the Entra admin center, **Credentials** | 0 secrets, 0 certificates, 1 federated credential |
| N1 | Another user: `sudo -u nobody /opt/spire/bin/spire-agent api fetch jwt -audience api://AzureADTokenExchange -socketPath /run/spire/agent/public/api.sock` | `PermissionDenied ... no identity issued` |
| N2 | Right user, wrong binary: the same command with `sudo -u svc-claims-agent` | No identity: the caller is `spire-agent`, not the Node binary |
| N3 | Right user and binary, outside the unit | No identity: not `claims-agent-spiffe.service` |
| N4 | A SPIFFE ID with no federated credential (a second entry under the alias, exchange its SVID) | SPIRE issues the SVID; Entra refuses token request 1 (`AADSTS700213`) |
| N5 | An agent identity of the other blueprint: `--fmi-path <AgentIdentity:ClientId>` | Token request 2 fails, `AADSTS7002134` |
| N6 | Revoke a host: `-RevokeHost 2` | That host cannot attest and gets no SVID; the other host still passes. `-ProvisionHost 2` restores |
| N7 | Right TPM, right CA, another role in the source of record: set the host's `spiffeRole` tag to `billing-hosts`, `-ProvisionHost` | The host attests, but is not in the alias: `no identity issued` |
| N8 | Remove the agent from the PDP registry | Entra still issues the token, the hosted API refuses analyze (`agent-must-be-registered`) |
| N9 | Take a host out of its source of record: mark a registered host's row `revoked` (or remove an Azure host's tag), `-ProvisionHost` | The CA refuses: `REFUSED: ... revoked` (or `no spiffeRole tag`) |
| N10 | Send a host's genuine TPM evidence to the CA under a name no record has | `REFUSED: ... not in the source of record`: the relay cannot claim an identity |

`Tests/Invoke-SpiffeLabTests.ps1` runs all of these over SSH and prints PASS or FAIL per check
(`-IncludeDisruptive` adds N6 to N9, on the last Azure host and the first registered host, and restores
everything afterwards).

After a revocation or a deleted registration entry, an SVID already issued stays valid for up to 5
minutes. The Entra tokens it buys last longer: a cached blueprint exchange token can mint new agent
identity tokens for 60–90 minutes, and each of those lives 60–90 minutes more. That makes 1.5 to 3
hours in the worst case. Use the PDP's kill switch first ([Local LLM & Gateway MCP](gateway.md)): it
applies on the next call. Then ban the agent. See
[Revoking a compromised server](spiffe-at-scale.md#revoking-a-compromised-server).

## 10I. Limitations

- **A vTPM stands in for a hardware TPM.** The protocol is the same; the root of trust is Azure's
  Trusted Launch virtual TPM, or Hyper-V's, not a chip. A Hyper-V vTPM is only as strong as the
  Hyper-V host: whoever controls it could export the VM with its vTPM state (Host Guardian Service and
  shielded VMs close that).
- **The lab issues its own EK certificates.** `tpm_devid` needs an EK certificate signed by a CA the
  server trusts. Hardware TPMs ship one from the manufacturer; an Azure vTPM has none, and a Hyper-V
  vTPM has one SPIRE cannot read, verify or pin. So the lab's `POC vTPM EK CA` issues one after the
  record and the TPM proofs check out (steps 2-3 of [10D](#the-tpm-proofs)), and SPIRE trusts that one
  CA whatever the platform: the normalization described in
  [Workload identity at scale](spiffe-at-scale.md). That changes what the proof of residency shows:
  the DevID key is in a TPM the lab enrolled, not in a TPM a manufacturer vouches for, and the
  enrollment is only as strong as the way the EK was read. Hyper-V hosts also run a spire-agent built
  with `endorsement_cert_path` ([Adding a Hyper-V host](#adding-a-hyper-v-host)), which upstream has
  not accepted yet.
- **The source of record is the trust anchor.** Whoever can set a host's `spiffeRole` tag, or write a
  `hostregistry` row, decides which workload it may run. Keep those rights as narrow as the most
  sensitive role. A registered EK is only as trustworthy as the way it was read: the lab reads it over
  SSH from the VM you just built.
- **Azure hosts are matched by name, not bound to the VM.** Azure's AK certificate names no VM: its
  subject is an opaque `<12 hex>.TrustedVM.Azure.windows.net`, with no SAN (checked 4 Dec 2026). So
  the CA proves "a genuine Azure vTPM, presented under the name of a tagged VM in our resource
  group", and any Azure vTPM relayed under that name would pass; the relay must reach the right VM.
  The CA's vmId comparison stays in place for a certificate that does carry one. The production
  answer (`spiffe-at-scale.md`, platform adapters) adds the IMDS attested document, signed by Azure
  and carrying `vmId`, with its nonce bound to the TPM request.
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
| SPIRE server state | the source of record as the CA reads it (registered hosts, tagged Azure VMs) and its issuance log; attested agents, the node alias and workload entry, the registry file as applied, the DevID and EK CAs the server trusts, the key publisher settings | VM1 and the CA |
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
