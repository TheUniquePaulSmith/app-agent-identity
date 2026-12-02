# On-prem workload at scale: managing NHIs with TPM attestation

[Back to the on-prem workload lab](spiffe-onprem.md) · [Back to the README](../README.md)

The [on-prem workload lab](spiffe-onprem.md) proves the path for **one host and one workload**. This
page describes how the same design would change to run hundreds or thousands of hosts and many
workload types without losing track of the non-human identities (NHIs) behind them.

It is design guidance, not something this repository deploys. Nothing here has been tested in the
lab unless it says so.

At scale, keep two questions apart:

1. **Which machines are trusted?** A hardware fact, owned by provisioning and inventory.
2. **Which workload is a process?** A declaration made once per **workload type**, not once per host.

The lab hard-wires both per node. That is the part that does not scale.

## Contents

- [What the lab does today](#what-the-lab-does-today)
- [The target picture](#the-target-picture)
- [1. Node enrollment: from a hand-made allowlist to a provisioning pipeline](#1-node-enrollment-from-a-hand-made-allowlist-to-a-provisioning-pipeline)
- [2. Workload registration: once per workload type](#2-workload-registration-once-per-workload-type)
- [3. Entra: the constraint that shapes everything](#3-entra-the-constraint-that-shapes-everything)
- [4. Lifecycle: joiner, mover, leaver](#4-lifecycle-joiner-mover-leaver)
- [5. Running the SPIRE server at scale](#5-running-the-spire-server-at-scale)
- [6. Audit across both systems](#6-audit-across-both-systems)
- [7. Rollout order](#7-rollout-order)
- [8. Hosts without a TPM](#8-hosts-without-a-tpm)
- [9. Enterprise deployment model](#9-enterprise-deployment-model)
- [10. Third-party SaaS AI that needs M365 data](#10-third-party-saas-ai-that-needs-m365-data)
- [Summary: lab versus at scale](#summary-lab-versus-at-scale)

## What the lab does today

The lab already follows the target design of this guide in miniature: Option B (TPM DevID), one node
alias, registry as code, two hosts of one role ([On-prem workload](spiffe-onprem.md)).

| Layer | Lab | Where |
| --- | --- | --- |
| Node trust | A TPM-bound DevID per host, `OU=<role>`, issued by the lab CA VM after the TPM proofs; SPIRE's `tpm_devid` attestor | [devid-ca.sh](../spiffe/setup/devid-ca.sh), [devid-host.sh](../spiffe/setup/devid-host.sh) |
| Grouping hosts | One node alias, `spiffe://<td>/nodes/claims-agent-hosts`, selecting on the DevID issuer and OU | [entries.json](../spiffe/registry/entries.json) |
| Workload entry | One entry, parented on the alias, kept in Git and reconciled | [apply-registry.sh](../spiffe/setup/apply-registry.sh) |
| Entra | One blueprint, one federated credential, exact match on issuer and SPIFFE ID | [Configure-SpiffeEntra.ps1](../Configure/Configure-SpiffeEntra.ps1) |
| SPIRE server | One server, SQLite datastore, signing keys on local disk | [server.conf.tmpl](../spiffe/conf/server.conf.tmpl) |

Before that, the lab was host-centric, the way most first SPIRE deployments start. The picture below
is that starting point, and the reason to move away from it:

```mermaid
flowchart LR
    subgraph Today["Host-centric: everything is per host"]
        direction LR
        H1["Host 1<br/>EK hash a1b2…"] --> A1["agent ID<br/>…/agent/tpm/a1b2…"]
        H2["Host 2<br/>EK hash c3d4…"] --> A2["agent ID<br/>…/agent/tpm/c3d4…"]
        H3["Host N<br/>EK hash e5f6…"] --> A3["agent ID<br/>…/agent/tpm/e5f6…"]
        A1 --> E1["workload entry #1"]
        A2 --> E2["workload entry #2"]
        A3 --> E3["workload entry #N"]
        E1 & E2 & E3 --> W["spiffe://td/agents/claims-onprem"]
    end
```

For one workload on 500 hosts, that is 500 allowlist files written by hand and 500 workload entries.
Changing the workload's selectors (a new binary path, say) means editing all 500.

## The target picture

```mermaid
flowchart TB
    subgraph Prov["Provisioning (source of truth)"]
        INV[("Inventory / CMDB<br/>host, site, role, EK hash or DevID")]
        PIPE["Imaging / build pipeline"]
    end

    subgraph SPIRE["SPIRE control plane"]
        RECON["Reconciler<br/>(runs on a schedule)"]
        SRV["SPIRE servers (HA)"]
        DB[("PostgreSQL datastore")]
        KV[("Key Vault<br/>JWT signing keys")]
    end

    subgraph Git["Git (identity as code)"]
        WL["workload types<br/>selectors, SPIFFE IDs, TTLs"]
        MAP["SPIFFE ID → blueprint map"]
    end

    subgraph Fleet["On-prem fleet"]
        N1["host + TPM + SPIRE agent"]
        N2["host + TPM + SPIRE agent"]
        N3["…"]
    end

    subgraph Entra["Microsoft Entra"]
        BP["one blueprint per workload type<br/>one federated credential each"]
        AI["agent identities"]
    end

    ISS["Issuer<br/>storage static website<br/>/.well-known + /keys"]

    PIPE -- "reads EK / issues DevID" --> INV
    INV --> RECON
    WL --> RECON
    RECON -- "node allowlist,<br/>node aliases,<br/>workload entries" --> SRV
    SRV --- DB
    SRV --- KV
    SRV -- "azure_blob publisher" --> ISS
    Fleet -- "TPM attestation" --> SRV
    MAP -- "pipeline creates" --> BP
    BP --> AI
    ISS -. "Entra reads keys" .-> Entra
```

Everything on the left is automated from two sources of truth: **inventory** (which machines) and
**Git** (which workloads). Nobody edits the SPIRE server or the blueprints by hand.

## 1. Node enrollment: from a hand-made allowlist to a provisioning pipeline

### Option A: keep `spire-tpm-plugin`, feed the allowlist from inventory

This is the smallest change from the lab. The plugin stays; the allowlist is generated instead of
typed.

```mermaid
sequenceDiagram
    autonumber
    participant Img as Imaging pipeline
    participant Host as New host (TPM)
    participant Inv as Inventory / CMDB
    participant Rec as Reconciler
    participant Srv as SPIRE server
    participant Agt as SPIRE agent (on host)

    Img->>Host: image the machine
    Img->>Host: run get_tpm_pubhash
    Host-->>Img: EK public key hash
    Img->>Inv: record host, site, role, EK hash
    Rec->>Inv: read approved hosts
    Rec->>Srv: write tpm-ek-hashes/<hash> and the node-alias entry
    Agt->>Srv: attest (TPM credential activation)
    Srv->>Srv: EK hash on the allowlist?
    Srv-->>Agt: agent SVID, spiffe://td/spire/agent/tpm/<hash>
```

- The lab's setup script already reads the hash the same way (`get_tpm_pubhash` in
  [setup-onprem-host.sh](../spiffe/setup/setup-onprem-host.sh)). At scale, the imaging pipeline runs
  it, not an operator.
- With hardware TPMs, also set the plugin's `ca_path` to the TPM manufacturers' EK CA certificates.
  That proves the TPM is **genuine**, but not that it is **ours**, so keep the allowlist alongside it.
- The plugin only gives per-host selectors (the EK hash). Grouping hosts therefore takes one small
  node-alias entry per host (see [section 2](#2-workload-registration-once-per-workload-type)),
  generated from inventory along with the allowlist file.

### Option B: TPM DevID certificates (SPIRE's built-in `tpm_devid` attestor)

The longer-term answer. When a machine is provisioned, your own CA issues it a **DevID**
certificate (IEEE 802.1AR) whose key lives in the TPM. The SPIRE server trusts that CA, not a list.

```mermaid
sequenceDiagram
    autonumber
    participant Prov as Provisioning station
    participant TPM as Host TPM
    participant CA as DevID CA (yours)
    participant Srv as SPIRE server
    participant Agt as SPIRE agent

    Prov->>TPM: create DevID key (never leaves the TPM)
    Prov->>CA: CSR + proof the key is in this TPM (EK)
    CA-->>Prov: DevID cert, subject CN = host, OU/issuer = site or role
    Prov->>TPM: store the cert next to the key
    Note over Srv: trusts the DevID CA bundle, no per-host list
    Agt->>Srv: attest with DevID cert, signed by the TPM key
    Srv->>Srv: chain to the DevID CA? key in a TPM with a genuine EK?
    Srv-->>Agt: agent SVID + selectors from the cert (subject, issuer, fingerprint)
```

- **Enrollment becomes "provisioning issued a certificate".** Revoking or not renewing the DevID
  is how a host is removed.
- **Grouping comes free.** The certificate subject or issuer can carry the site or role, so one
  node-alias entry covers a whole group of hosts.
- **Check before you commit to it:** the exact selector names for the SPIRE version you deploy, and
  whether Azure Trusted Launch vTPMs make DevID provisioning practical. That needs a spike like the
  ones that preceded this lab.

### Option B in depth: TPM DevID

#### Two identities in one TPM

| | Endorsement key (EK) | Local DevID (LDevID) |
| --- | --- | --- |
| Created by | the TPM manufacturer | you, at provisioning |
| Proves | "this is a genuine TPM" | "this is a host we enrolled, with these attributes" |
| Certificate signed by | the manufacturer's CA (for an Azure vTPM: Microsoft's Azure Virtual TPM CA) | your own DevID CA |
| Key | fixed in the TPM | generated inside the TPM, never leaves it |
| Changes when | the TPM is replaced | you reissue or renew the certificate |

There is also an *IDevID*, a DevID the manufacturer installs at the factory. SPIRE's `tpm_devid`
attestor supports only LDevIDs. That suits an enterprise: you own the CA, so you decide what the
certificate says.

#### The chain of trust, from chip to agent identity

```mermaid
flowchart TB
    MCA["TPM manufacturer CA<br/>(endorsement_ca_path)"] -- signs --> EK["EK certificate<br/>genuine TPM"]
    DCA["Your DevID CA<br/>(devid_ca_path)"] -- "signs, after the TPM proofs" --> DEVID["LDevID certificate<br/>CN = host, OU = role<br/>key resident in that same TPM"]
    EK -. "same TPM" .- DEVID
    DEVID -- "tpm_devid attestation" --> AGENT["SPIRE agent ID<br/>…/agent/tpm_devid/&lt;cert fingerprint&gt;<br/>selectors from the certificate"]
    AGENT -- "selectors match" --> ALIAS["Node alias<br/>spiffe://td/nodes/claims-agent-hosts"]
    ALIAS -- "parentID" --> WL["Workload entry<br/>spiffe://td/agents/claims-onprem<br/>+ user, binary, systemd unit"]
    WL -- "JWT-SVID sub" --> FIC["Federated credential<br/>on the blueprint"]
    FIC --> AI["Agent identity<br/>Claims.Analyze.All"]
```

Read it top to bottom. A process gets the agent identity only when:

1. it runs as the expected user, binary and unit (workload entry),
2. on a host whose certificate says the right role (node alias),
3. the certificate came from your CA,
4. and its key sits in a genuine TPM.

#### What the server checks at attestation

1. **The certificate is yours:** the DevID certificate chains to `devid_ca_path`.
2. **The agent holds the key:** it signs a fresh server nonce with the DevID key.
3. **The key lives in a genuine TPM:** the agent answers an encrypted challenge that only the TPM
   holding the DevID key can solve. Its EK certificate must chain to `endorsement_ca_path`.

If all three pass, the agent gets `spiffe://<td>/spire/agent/tpm_devid/<fingerprint>` and these
selectors:

| Selector | From | Use it for |
| --- | --- | --- |
| `tpm_devid:subject:cn:<cn>` | subject common name | one host (rarely what you want) |
| `tpm_devid:subject:oid:<OID>:<value>` | any string subject attribute, standard or custom OID | **role, site, environment**: the grouping you match on |
| `tpm_devid:issuer:cn:<cn>` | issuing CA | "issued by our DevID CA" |
| `tpm_devid:ca:fingerprint:<sha1>` | each CA in the chain, not the leaf | pinning a specific issuing CA |

The fingerprint in the agent ID is the **leaf certificate's**, so the agent ID changes on every
renewal. Never parent a workload entry on an agent ID; parent it on a node alias.

#### Provisioning: where the trust actually comes from

The TPM proofs show the key is in a genuine TPM. They say nothing about whether `OU=claims-agent-hosts`
is true. The SPIRE documentation is explicit that the DevID issuer must validate subject attributes
before signing. So the provisioning step carries the trust:

```mermaid
sequenceDiagram
    autonumber
    participant Op as Operator / provisioning pipeline
    participant Host as New host (TPM)
    participant CA as DevID CA
    participant Inv as Inventory

    Op->>Host: request
    Host->>Host: create DevID key (sign, fixedTPM, fixedParent)
    Host->>Host: create attestation key (AK)
    Host->>Host: tpm2_certify: AK signs "this DevID key is in me"
    Host-->>Op: EK cert, EK pub, AK pub, DevID pub, certify proof
    Op->>CA: challenge(request)
    CA->>CA: EK cert chains to the manufacturer CA? EK pub matches?
    CA->>CA: tpm2_makecredential(secret, EK pub, AK name)
    CA-->>Op: encrypted credential
    Op->>Host: activate(credential)
    Host->>Host: tpm2_activatecredential: only this TPM, holding this AK, can decrypt
    Host-->>Op: secret
    Op->>Inv: role for this host?
    Inv-->>Op: claims-agent-hosts
    Op->>CA: issue(secret, host, role)
    CA->>CA: secret matches? certify signed by that AK? names the DevID key?
    CA-->>Op: LDevID cert, CN = host, OU = role, valid 30 days
    Op->>Host: install cert (+ key blobs for the SPIRE agent)
```

- **Credential activation** proves the AK is in the same TPM as that EK.
- **`tpm2_certify`** proves the DevID key is in the same TPM as that AK.
- Together they put the DevID key in the genuine TPM the EK certificate describes.
- **The role comes from inventory**, never from the host's request.

How to protect it:

| Concern | Practice |
| --- | --- |
| The CA key | root offline, or in Key Vault / Managed HSM; a dedicated issuing CA that signs only DevIDs |
| What gets signed | never sign without the EK chain, credential activation and certify all passing |
| Attributes | role, site and environment from inventory or the purchase order |
| Removal | short lifetimes (days to weeks) with automatic renewal, plus `spire-server agent ban` for anything urgent. The SPIRE docs do not describe revocation-list checking, so do not rely on one. |

#### Practical notes

- `tpm2_create` writes key blobs with a two-byte length prefix. The SPIRE agent wants raw
  `TPMT_PUBLIC` / `TPMT_PRIVATE`, so strip the prefix.
- `tpm_devid` needs TPM 2.0 and an EK **certificate** in NV index `0x01c00002`, not just an EK.
  Check the platform has one before designing around it. **An Azure Trusted Launch vTPM does not.**
  It has an Azure-issued *attestation key* certificate instead (NV `0x01C101D0`, for the persistent
  AK `0x81000003`), chaining to *Azure Virtual TPM Root Certificate Authority 2023*. The lab bridges
  the gap with its own EK CA: after checking Azure's AK certificate and binding the AK to the EK by
  credential activation, it issues an EK certificate and the host writes it to `0x01c00002`
  ([lab](spiffe-onprem.md)). On hardware with a manufacturer EK certificate, that step disappears.
- The agent creates a temporary RSA attestation key, whatever the DevID key type.

### Integrity is a separate decision

Neither option checks PCR values, so neither proves the host booted unmodified software. If that
matters, add measured boot (or a remote attestation service) as a separate gate. Do not assume
TPM attestation gives it to you.

## 2. Workload registration: once per workload type

Use **node aliases**. A node-alias entry (`spire-server entry create -node`) gives a group of
attested agents one extra SPIFFE ID. Workload entries then use that alias as their `parentID`.

```mermaid
flowchart LR
    subgraph Nodes["Attested agents"]
        A1["…/agent/tpm/a1b2…"]
        A2["…/agent/tpm/c3d4…"]
        A3["…/agent/tpm/e5f6…"]
        A4["…/agent/tpm/9f8e…"]
    end

    subgraph Aliases["Node aliases (one per group)"]
        G1["spiffe://td/nodes/claims-hosts"]
        G2["spiffe://td/nodes/billing-hosts"]
    end

    subgraph Workloads["Workload entries (one per type)"]
        W1["spiffe://td/agents/claims-onprem<br/>unix:uid, unix:path, systemd:id"]
        W2["spiffe://td/agents/billing-recon<br/>unix:uid, unix:path, systemd:id"]
    end

    A1 & A2 & A3 --> G1
    A4 --> G2
    G1 --> W1
    G2 --> W2
```

| | Lab | With node aliases |
| --- | --- | --- |
| New host for an existing workload type | new allowlist file + new workload entry | allowlist file + alias membership (Option A), or nothing (Option B) |
| Change a workload's selectors | edit one entry per host | edit one entry |
| Entries for 500 hosts × 3 workload types | 1,500 | 3 workload entries + up to 500 alias entries (Option A) or a handful (Option B) |

How alias membership is expressed:

- **Option A (`spire-tpm-plugin`):** many node entries can share the same alias SPIFFE ID, each
  with one host's `tpm:pub_hash` selector. The reconciler generates them from inventory.
- **Option B (`tpm_devid`):** one node entry per group, matching a selector every host in the
  group shares (for example the DevID issuer or a subject field).

### Identity as code

Keep workload types in Git and let a reconciler apply them through the SPIRE server API. It deletes
anything not in Git. On Kubernetes, `spire-controller-manager` does this job.

```mermaid
flowchart LR
    PR["Pull request<br/>new or changed workload type"] --> REV{"Review<br/>(owner + security)"}
    REV -- "merge" --> CI["Pipeline"]
    CI --> R1["SPIRE: workload entry<br/>(server API)"]
    CI --> R2["Entra: blueprint + federated credential<br/>+ agent identity + role"]
    CI --> R3["Map file: SPIFFE ID ↔ blueprint ↔ owner"]
    NIGHT["Scheduled reconcile"] -. "delete what is not in Git" .-> R1
    NIGHT -. "report drift" .-> R2
```

One pull request creates both sides, the SPIRE entry and the Entra objects, so they cannot drift
apart without someone noticing.

## 3. Entra: the constraint that shapes everything

- An Entra application allows **at most 20 federated identity credentials**, and each one matches
  issuer, subject and audience **exactly**. Blueprints are applications, so expect the same cap
  (not yet confirmed for blueprints specifically).
- Entra's wildcard-style ("flexible") federated credentials are only offered for a few named
  issuers. A SPIRE issuer is not one of them at the time of writing.

So you **cannot** map hosts to Entra identities. You map **workload types**:

```mermaid
flowchart LR
    subgraph SPIRE["SPIRE (runtime, many)"]
        H["500 hosts"] --> S1["spiffe://td/agents/claims-onprem"]
        H2["40 hosts"] --> S2["spiffe://td/agents/billing-recon"]
    end

    subgraph Entra["Entra (governed, few)"]
        B1["Blueprint: Claims OnPrem<br/>1 federated credential"]
        B2["Blueprint: Billing Recon<br/>1 federated credential"]
        I1["Agent identity: Claims OnPrem Agent"]
        I2["Agent identity: Billing Recon Agent"]
        B1 --> I1
        B2 --> I2
    end

    S1 -- "subject = SPIFFE ID" --> B1
    S2 -- "subject = SPIFFE ID" --> B2
```

| Rule | Why |
| --- | --- |
| One blueprint per workload type, one federated credential per blueprint | The credential authenticates the **blueprint**, and a blueprint may act as any of its agent identities ([10D, the trust gap](spiffe-onprem.md#10e-the-mapping-and-the-trust-gap)). A shared blueprint lets every workload type become every agent. |
| The SPIFFE ID names the workload type, never the host | Keeps the Entra identity count proportional to workload types, and keeps you under the 20-credential cap. |
| Host-level detail stays in SPIRE | Which host made a call is answered by SPIRE's logs ([section 6](#6-audit-across-both-systems)), not by Entra. |
| Every blueprint has an owner and a sponsor, and an access review | Orphaned NHIs are found in Entra reviews, not in SPIRE. |
| Permissions go on the agent identity, least privilege per type | A compromised host can only reach what its workload type could. |

## 4. Lifecycle: joiner, mover, leaver

```mermaid
stateDiagram-v2
    [*] --> Provisioned: imaged, EK read or DevID issued
    Provisioned --> Approved: recorded in inventory
    Approved --> Attested: SPIRE agent attests with the TPM
    Attested --> Attested: re-image (EK unchanged)
    Attested --> Moved: role or site changes
    Moved --> Attested: alias membership updated by reconciler
    Attested --> Replaced: motherboard / TPM swapped
    Replaced --> Approved: new EK or DevID recorded, old one removed
    Attested --> Decommissioned: removed from inventory
    Decommissioned --> [*]: allowlist removed, agent evicted and banned
```

| Event | SPIRE | Entra |
| --- | --- | --- |
| New host, existing workload type | allowlist + alias membership (Option A) or nothing (Option B) | nothing |
| Re-image | nothing: the EK is stable (confirmed in the lab across deallocate) | nothing |
| Role change | move the host to another alias | nothing |
| TPM or motherboard replaced | remove the old EK, enroll the new one | nothing |
| Decommission | remove from the allowlist, `agent evict`, and `agent ban` so it cannot re-attest | nothing |
| Compromised host | `agent ban` first, then investigate | consider disabling the agent identity if the whole workload type is suspect |
| New workload type | workload entry from Git | blueprint, federated credential, agent identity, role (same pull request) |
| Workload type retired | delete the entry | delete the federated credential, blueprint and agent identity |

The lab's `unenroll` does the first two steps of decommissioning (remove the hash, evict). It does
not ban.

### The reconcile loop

```mermaid
flowchart TB
    START(["Scheduled run"]) --> READ["Read inventory, Git,<br/>SPIRE agents and entries,<br/>Entra blueprints"]
    READ --> C1{"Agent attested<br/>but not in inventory?"}
    C1 -- yes --> X1["Ghost host: evict + ban, alert"]
    C1 -- no --> C2{"In inventory<br/>but never attested?"}
    C2 -- yes --> X2["Stuck enrollment: report"]
    C2 -- no --> C3{"Entry or blueprint<br/>not in Git?"}
    C3 -- yes --> X3["Drift: delete (SPIRE) / report (Entra)"]
    C3 -- no --> C4{"Blueprint with no owner,<br/>or more than one credential?"}
    C4 -- yes --> X4["Governance gap: open a ticket"]
    C4 -- no --> OK(["Clean"])
```

## 5. Running the SPIRE server at scale

```mermaid
flowchart TB
    subgraph Azure["Azure (or primary data centre)"]
        LB["Load balancer :8081"]
        S1["SPIRE server 1"]
        S2["SPIRE server 2"]
        PG[("Azure Database for PostgreSQL")]
        KV[("Azure Key Vault<br/>KeyManager azure_key_vault")]
        BLOB["Storage static website<br/>issuer + /keys"]
        LB --> S1 & S2
        S1 & S2 --- PG
        S1 & S2 --- KV
        S1 -- "BundlePublisher azure_blob" --> BLOB
    end

    subgraph SiteA["On-prem site A"]
        DA["Downstream SPIRE server"]
        AA["SPIRE agents + TPMs"]
        AA --> DA
    end

    subgraph SiteB["On-prem site B"]
        DB2["Downstream SPIRE server"]
        AB["SPIRE agents + TPMs"]
        AB --> DB2
    end

    DA -- "UpstreamAuthority spire" --> LB
    DB2 -- "UpstreamAuthority spire" --> LB
    BLOB -. "one issuer, one JWKS" .-> ENTRA["Microsoft Entra"]
```

| Lab | At scale | Why |
| --- | --- | --- |
| SQLite | PostgreSQL (`DataStore "sql"`, `database_type = "postgres"`) | Several servers share one datastore |
| One server | Two or more behind a load balancer | Agents keep renewing during a server restart |
| `KeyManager "disk"` | `KeyManager "azure_key_vault"`, with the servers' managed identities | Signing keys never sit on disk, and every server signs for the same issuer. Fits the Azure-native rule of this POC. |
| One site | A nested (downstream) server per site, chained to the root | A site keeps working during a WAN outage. Downstream JWT signing keys are propagated to the root bundle, so Entra still sees **one issuer and one key set**. Set the same `jwt_issuer` everywhere. |

### Key rotation and Entra's cache

Entra caches the issuer's key set. A new signing key must be **published before it is used**, or
Entra rejects SVIDs until its cache refreshes. SPIRE prepares the next key ahead of time and the
`azure_blob` publisher writes it as soon as the bundle changes.

```mermaid
sequenceDiagram
    participant Srv as SPIRE server
    participant Blob as Issuer /keys
    participant Entra as Microsoft Entra
    participant Wl as Workload

    Note over Srv: key K1 active
    Srv->>Srv: prepare K2 (part way through K1's lifetime)
    Srv->>Blob: publish JWKS {K1, K2}
    Entra->>Blob: refresh cache (its own schedule)
    Note over Srv: K2 becomes active
    Wl->>Srv: fetch JWT-SVID (signed with K2)
    Wl->>Entra: token exchange
    Entra->>Entra: K2 already cached, accept
    Srv->>Blob: later, publish JWKS {K2} (K1 retired)
```

Keep `ca_ttl` long enough (the lab uses 168 hours) that the overlap is comfortably longer than
Entra's cache refresh.

## 6. Audit across both systems

Neither system can answer "which machine was behind this Entra token?" on its own:

- **Entra's sign-in logs** show which blueprint signed in and when. With one federated credential
  per blueprint ([section 3](#3-entra-the-constraint-that-shapes-everything)), the blueprint tells
  you the SPIFFE ID.
- **The SPIRE server's logs** show which agent (and so which TPM and host) was issued a JWT-SVID
  for that SPIFFE ID, and when.

```mermaid
sequenceDiagram
    autonumber
    participant Host as Host (agent ID …/tpm/a1b2…)
    participant Srv as SPIRE server
    participant Entra as Microsoft Entra
    participant API as Claims API
    participant LA as Log Analytics / Sentinel

    Host->>Srv: workload asks for a JWT-SVID
    Srv-->>Host: SVID, sub = …/agents/claims-onprem, valid 5 min
    Srv->>LA: log: agent ID, SPIFFE ID, time
    Host->>Entra: exchange SVID (federated credential)
    Entra->>LA: sign-in log: blueprint, time
    Host->>API: call with the agent identity token
    API->>LA: request log: agent identity, time
    LA->>LA: join on SPIFFE ID ↔ blueprint, within the 5-minute window
```

The short JWT-SVID lifetime (5 minutes in the lab) keeps that join window small. Send both logs to
the same workspace from the start; reconstructing it after an incident is much harder.

## 7. Rollout order

```mermaid
flowchart LR
    P1["1. Inventory feeds<br/>the EK allowlist"] --> P2["2. Node aliases;<br/>workload entries from Git"]
    P2 --> P3["3. One pipeline creates<br/>SPIRE entry + Entra objects"]
    P3 --> P4["4. HA servers,<br/>PostgreSQL, Key Vault"]
    P4 --> P5["5. Reconciler<br/>+ joined audit logs"]
    P5 --> P6["6. Spike DevID;<br/>move to tpm_devid"]
    P6 --> P7["7. Nested servers per site;<br/>measured boot if needed"]
```

Steps 1 to 3 remove the manual work and are useful even at ten hosts. Steps 4 and 5 matter once the
SPIRE server is something production depends on. Steps 6 and 7 are the long-term shape.

## 8. Hosts without a TPM

Not every host has a TPM. Pick the strongest root of trust available, in this order. Each step
down is weaker.

| Order | Root of trust | SPIRE node attestor | Notes |
| --- | --- | --- | --- |
| 1 | **Enable a virtual TPM** in the hypervisor | `tpm_devid` (or `tpm`) | Hyper-V Gen2, VMware vSphere and KVM/libvirt all offer vTPMs. Check whether yours provides an EK certificate, and who signs it. If it signs with its own CA, your PKI can trust that CA directly. Often the cheapest fix. |
| 2 | **The platform vouches** for the node | `k8s_psat`, `aws_iid`, `gcp_iit`, Azure instance or managed-identity attestors | For pods and cloud VMs: the cluster or cloud signs the node's identity. Strong for "which instance", not for hardware integrity. |
| 3 | **An internal-PKI certificate on disk** | `x509pop` | Provisioning issues the host a certificate from a dedicated host CA. It proves possession of the key, but the key is a file, so it can be copied. |
| 4 | **The existing SSH host CA** | `sshpop` | The same idea, reusing SSH host certificates that many estates already issue. |
| 5 | **One-time bootstrap only** | `join_token` | First boot or labs. Never a standing identity. |

### Compensating controls when the key is a file

- **Short lifetimes:** hours to days, renewed automatically by provisioning. A copied key expires
  soon.
- **Inventory decides:** issue only to hosts in inventory, with the role taken from inventory.
- **Detect cloning:** alert when one agent ID attests from two addresses, and `agent ban` on
  suspicion.
- **Protect the file:** tight permissions, disk encryption, and a platform key store where one
  exists.

### Make the assurance level part of the identity

The design rule: **a weaker attestation must never reach a stronger identity.** Group hosts into
node aliases by how they were attested, and only allow a sensitive workload's entry under the
hardware-attested alias. Carry the same split into Entra.

```mermaid
flowchart LR
    subgraph HW["Hardware-attested"]
        T1["tpm_devid hosts"] --> A1["spiffe://td/nodes/hw/claims-hosts"]
    end
    subgraph SW["Key on disk"]
        X1["x509pop / sshpop hosts"] --> A2["spiffe://td/nodes/sw/claims-hosts"]
    end
    A1 --> W1["spiffe://td/hw/agents/claims-onprem"]
    A2 --> W2["spiffe://td/sw/agents/claims-onprem"]
    W1 --> B1["Blueprint: Claims OnPrem (hardware)<br/>Claims.Analyze.All"]
    W2 --> B2["Blueprint: Claims OnPrem (software)<br/>narrower permissions, lower PDP limit"]
```

A workload on a TPM-less host still gets an identity, just never the one reserved for
hardware-attested hosts. The PDP can tighten it further, for example a lower autonomous limit for
the software-attested agent.

## 9. Enterprise deployment model

### Internal PKI around SPIRE

Keep SPIRE's own signing authority separate from the CAs that identify hosts. One job per CA.

```mermaid
flowchart TB
    ROOT["Enterprise root CA<br/>offline, or Managed HSM"]
    ROOT --> HOST["Host CA<br/>DevID / x509pop host certificates<br/>used only by provisioning"]
    ROOT --> EKCA["EK CA (only where needed)<br/>vouches for vTPMs that ship<br/>without an EK certificate"]
    ROOT --> SI["SPIRE intermediate<br/>via an UpstreamAuthority plugin"]
    SI --> SV["SPIRE servers"]
    SV --> X509["X.509-SVIDs<br/>chain to the enterprise root"]
    SV --> JWT["JWT-SVID signing keys<br/>SPIRE's own, published as a JWKS<br/>(what Entra reads)"]
    HOST -. "trusted by" .-> SV
    EKCA -. "trusted by" .-> SV
```

| Practice | Why |
| --- | --- |
| SPIRE's X.509 CA chains to the enterprise root through `UpstreamAuthority` (`disk`, `vault`, `aws_pca`, `gcp_cas`, `cert-manager`, `ejbca`, or `spire` for nesting) | Existing TLS clients trust workload certificates without a new root |
| The host CA never signs workload certificates; SPIRE never signs host certificates | Compromising one does not hand over the other |
| Root and issuing CA keys in Managed HSM / Key Vault; SPIRE uses the `azure_key_vault` KeyManager | No signing key on a disk |
| JWT signing keys stay SPIRE's own | Entra trusts the published key set, not a certificate chain |

### Topology

```mermaid
flowchart TB
    subgraph Core["Core (two or more regions)"]
        R1["Root SPIRE servers (HA)"]
        PG[("PostgreSQL")]
        KMS[("Key Vault / Managed HSM")]
        OIDC["OIDC issuer<br/>discovery + JWKS"]
        R1 --- PG
        R1 --- KMS
        R1 --> OIDC
    end

    subgraph DC["Data centre / site"]
        D1["Downstream SPIRE server"]
        V1["VMs: agent as a systemd service<br/>tpm_devid, x509pop"]
        V1 --> D1
    end

    subgraph K8S["Kubernetes cluster"]
        D2["Downstream SPIRE server"]
        P1["Nodes: agent DaemonSet<br/>k8s_psat<br/>spire-controller-manager"]
        P1 --> D2
    end

    subgraph Cloud["Cloud VMs"]
        C1["Agents<br/>cloud instance attestors"]
    end

    D1 --> R1
    D2 --> R1
    C1 --> R1
    OIDC -. "federated credentials" .-> ENTRA["Microsoft Entra / AWS / GCP"]
    R1 <-. "SPIFFE federation" .-> OTHER["Other trust domains<br/>(non-prod, partners)"]
```

### The model, in short

1. **Trust domains follow security boundaries, not teams.**
   - Typically one for production and one for non-production, possibly one per regulated area.
   - Connect them with SPIFFE federation.
   - Connect to clouds through an OIDC issuer: SPIRE's `oidc-discovery-provider`, or a bundle
     publisher as in the lab.
2. **Servers are highly available and nested.**
   - Root servers in two or more regions, sharing PostgreSQL, with keys in a key service.
   - A downstream server per site or cluster, so agents talk to something local and survive WAN
     outages.
3. **An agent on every node.** A systemd service on VMs, a DaemonSet on Kubernetes. Workloads get
   identities through the Workload API, by one of:
   - a SPIFFE SDK
   - Envoy's SDS
   - `spiffe-helper` for apps that only read files
4. **Attestation matches the platform, and the assurance level is visible in the SPIFFE ID**
   ([section 8](#8-hosts-without-a-tpm)).
5. **Registration is automated only.**
   - `spire-controller-manager` on Kubernetes, GitOps plus a reconciler for VMs
     ([section 2](#2-workload-registration-once-per-workload-type)).
   - A naming convention such as `spiffe://<td>/<env>/<team>/<workload>`.
6. **Entra mapping:** one blueprint and one federated credential per workload type and assurance
   level, each with an owner and access reviews ([section 3](#3-entra-the-constraint-that-shapes-everything)).
7. **Operations:**
   - Prometheus telemetry from servers and agents.
   - Upgrade servers before agents; agents may lag one minor version.
   - Back up the datastore.
   - Rehearse CA and key rotation.
   - Alert on attestation failures and bans.
8. **Build or buy.** Open-source SPIRE as above, or a commercially supported SPIRE distribution if
   you would rather not run the control plane yourselves.

## 10. Third-party SaaS AI that needs M365 data

SPIFFE proves which workload is running, and only the party that runs the workload can attest it.
A SaaS vendor's agents run in the vendor's cloud, on the vendor's SPIRE (if any), so your SPIRE
cannot attest them. The design question becomes: **which side holds the Entra credential, and which
trust domain does Entra federate with?** There are three workable patterns.

```mermaid
flowchart LR
    subgraph P1["1. Vendor-owned app"]
        direction LR
        V1["Vendor workload<br/>(vendor SPIRE, optional)"] --> VA["Vendor multi-tenant app<br/>vendor's federated credential"]
        VA -- "token from YOUR tenant<br/>after admin consent" --> G1["Microsoft Graph"]
    end
    subgraph P2["2. Your blueprint, vendor's issuer"]
        direction LR
        V2["Vendor workload<br/>SVID sub = .../tenants/&lt;you&gt;/agent-x"] --> FIC["YOUR blueprint for this vendor<br/>federated credential: vendor issuer"]
        FIC --> AI["YOUR agent identity<br/>scoped Graph permissions"]
        AI --> G2["Microsoft Graph"]
    end
    subgraph P3["3. Broker you run"]
        direction LR
        V3["Vendor SaaS"] -- "request, no M365 token" --> C["Your connector<br/>attested by YOUR SPIRE"]
        C --> PDP["Your Cedar PDP"]
        C -- "token via your blueprint" --> G3["Microsoft Graph"]
    end
```

### Pattern 1: the vendor owns the identity (the usual case)

The vendor registers a multi-tenant app or agent blueprint in its own tenant. Its workloads may
authenticate to it with their own SPIFFE federation, secretless, but that is invisible to you. You
grant admin consent, and the vendor requests tokens from your tenant.

- **You see:** a service principal or agent identity with Graph permissions. Never an SVID.
- **You control:** consent and scope (`Sites.Selected` instead of `Sites.Read.All`, Exchange RBAC for
  Applications to limit mailboxes), sign-in logs, disabling the service principal.
- **You cannot control:** how the vendor attests its workloads. You trust its operations as a whole.

### Pattern 2: your blueprint, federated to the vendor's trust domain

The lab's model with someone else's SPIRE. You create **a dedicated blueprint per vendor** in your
tenant and add a federated credential whose `issuer` is the vendor's public OIDC discovery URL for its
trust domain and whose `subject` is a SPIFFE ID scoped to your tenant, for example
`spiffe://vendor.example/tenants/<your-tenant>/claims-agent`. The vendor's SVID becomes your agent
identity's credential.

- **Gains:** no secret in either direction; the agent identity, its permissions and its sponsor live
  in your tenant; deleting the federated credential revokes the vendor at once.
- **Requirements:**
  - One blueprint per vendor: the credential authenticates the blueprint, and a blueprint can act as
    any of its agent identities ([the trust gap](spiffe-onprem.md#10e-the-mapping-and-the-trust-gap)).
  - A tenant-specific `subject`. Otherwise another customer of the same vendor could present an SVID
    that matches your credential.
  - The vendor's signing key is now your credential: whoever controls its `/keys` endpoint can mint
    tokens your tenant accepts. Put key custody, rotation and incident notice in the contract.
  - Both sides must support it: few SaaS vendors expose a per-customer SPIFFE issuer today, and agent
    identities cannot use every Graph permission. Check both before committing to it.

### Pattern 3: a broker you run (the strongest control)

The SaaS never holds M365 access. It calls a connector or gateway that you run, on-prem or in your
Azure, attested by your SPIRE exactly like the lab's on-prem hosts. The connector gets the M365
token through your own blueprint, and uses on-behalf-of when a user is involved.

- **Gains:** your Cedar PDP decides every call (Graph never consults your PDP, so this is the only
  place for per-call policy, kill switches and limits); per-call audit; data minimization, so you can
  filter what goes back to the SaaS.
- **Costs:** you run and scale the connector, and the SaaS must support a bring-your-own-connector or
  custom-action model.

### Across all three

- **User context:** SPIFFE proves the workload, never the user. A SaaS acting for a user still needs
  delegated consent and on-behalf-of (or agent-user) flows, and Conditional Access then applies to the
  user.
- **Conditional Access for workload identities** covers service principals of apps registered in your
  own tenant, not third-party multi-tenant apps. That favors patterns 2 and 3. Check Microsoft's
  current documentation for scope and licensing.
- **Least privilege lives in M365, not SPIFFE:** SPIFFE narrows *who* can obtain a token; Graph
  permission scoping narrows *what* the token can do.

| | Pattern 1: vendor app | Pattern 2: your blueprint, vendor issuer | Pattern 3: your broker |
| --- | --- | --- | --- |
| Who owns the Entra identity | vendor | you | you |
| Secrets | vendor's choice | none | none |
| Per-call policy (your PDP) | no | no | yes |
| Revocation | disable the service principal | delete the federated credential | stop the connector, or kill switch |
| Effort for you | low | medium | high |
| Fits | commodity SaaS, with tight scoping | vendors that support issuer federation | sensitive data: mail, HR, legal |

## Summary: lab versus at scale

| Concern | Lab | At scale |
| --- | --- | --- |
| Which hosts are trusted | TPM DevID from a single-tier lab CA, role chosen by the operator | Generated from inventory (Option A), or a DevID CA fed by the CMDB, key in an HSM (Option B) |
| Grouping hosts | one node alias | node aliases per role and site |
| Workload entries | one, parented on the alias, kept in Git | one per workload type, kept in Git, applied by a pipeline |
| Entra objects | one blueprint, one credential | one blueprint and one credential **per workload type**, created by the same pipeline |
| Host removal | `Deploy-SpiffeLab.ps1 -RevokeHost`: delete the DevID, `agent ban` | reconciler: revoke, evict, ban |
| SPIRE server | single, SQLite, keys on disk | HA, PostgreSQL, Key Vault, nested per site |
| Audit | read each log by hand | SPIRE and Entra logs joined in one workspace |
| Boot integrity | not checked | separate measured-boot gate, if required |
