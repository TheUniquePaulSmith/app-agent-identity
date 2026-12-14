# Workload identity at scale: hardware-bound trust for SPIFFE and Entra

[Back to the on-prem workload lab](spiffe-onprem.md) · [Back to the README](../README.md)

The goal is a server estate where a workload's identity is **as hard to steal as a passkey**. A
server is trusted because two things are true at once:

- **We own it.** Provisioning or procurement says it is ours, with a given role.
- **Its hardware proves it.** The proof is a key held in the server's TPM. The key can be used but
  never exported, so copying files, certificates or a whole disk to another machine gets an
  attacker nothing.

Adding a server should take one inventory record and a boot. It should need no SPIRE edit and no
Entra change.

The [on-prem workload lab](spiffe-onprem.md) proves this design in miniature. This page is the
design itself: what each part does, why, and how it scales across many clouds and data centres. It
is design guidance. Nothing here has been tested in the lab unless it says so.

## Contents

- [The design in one picture](#the-design-in-one-picture)
- [1. The trust model](#1-the-trust-model)
- [2. The enrollment authority](#2-the-enrollment-authority)
- [3. SPIRE: hardware attestation and node aliases](#3-spire-hardware-attestation-and-node-aliases)
- [4. Entra: one identity per workload type](#4-entra-one-identity-per-workload-type)
- [5. Lifecycle: joiner, mover, leaver](#5-lifecycle-joiner-mover-leaver)
- [6. Running the SPIRE server at scale](#6-running-the-spire-server-at-scale)
- [7. Audit across both systems](#7-audit-across-both-systems)
- [8. Hosts without a TPM](#8-hosts-without-a-tpm)
- [9. Enterprise deployment model](#9-enterprise-deployment-model)
- [10. Third-party SaaS AI that needs M365 data](#10-third-party-saas-ai-that-needs-m365-data)
- [The lab versus production](#the-lab-versus-production)
- [Rollout order](#rollout-order)

## The design in one picture

There are three parts. Each has one job.

```mermaid
flowchart LR
    subgraph Own["1. Ownership (sources of record)"]
        CLOUD["Cloud control planes<br/>AWS, GCP, Azure"]
        PRIV["Private cloud<br/>vCenter, Hyper-V"]
        CMDB[("Procurement / CMDB<br/>physical servers")]
    end

    subgraph EA["2. Enrollment authority"]
        SVC["Enrollment service<br/>checks the TPM proofs<br/>and the EK against the source"]
        EKCA["Internal EK CA"]
        DCA["DevID CA<br/>CN = host, OU = role"]
        SVC --> EKCA
        SVC --> DCA
    end

    subgraph Run["3. Runtime identity"]
        HOST["Server + TPM<br/>SPIRE agent"]
        SRV["SPIRE server<br/>tpm_devid"]
        ALIAS["Node alias per role"]
        WL["One SPIFFE ID<br/>per workload type"]
        BP["Entra blueprint<br/>federated credential"]
        HOST -- "attests with the TPM" --> SRV
        SRV --> ALIAS --> WL --> BP
    end

    Own -- "this EK is ours,<br/>with role R" --> SVC
    HOST -- "first boot: TPM evidence" --> SVC
    SVC -- "EK certificate + DevID" --> HOST
```

1. **Ownership** says which machines are ours and what role each has. It comes from systems you
   already trust: a cloud API called with your own credentials, your private-cloud management
   plane, or procurement records.
2. **The enrollment authority** is the only place where ownership and hardware meet. A server
   proves, with its TPM, that it holds a particular endorsement key (EK) and that a new key lives
   in the same TPM. The authority checks that a source of record vouches for that EK, then issues a
   **DevID certificate** for the TPM-held key, carrying the role.
3. **Runtime identity** is SPIRE plus Entra. At every attestation, SPIRE checks that the DevID key
   is still in that TPM. The role in the certificate puts the server in a group (a node alias), and
   each workload type in that group gets one SPIFFE ID and one Entra agent identity.

## 1. The trust model

### The passkey analogy

| Passkeys | This design |
| --- | --- |
| The authenticator generates the private key; it never leaves the device | The TPM generates the DevID key (`fixedTPM`, `sensitiveDataOrigin`); it never leaves the TPM |
| The attestation statement, signed by the vendor, proves "a genuine authenticator" | The EK and the TPM proofs show "a genuine TPM, and the key is inside it" |
| Registration binds the credential to one user account | Enrollment binds the TPM key to one host and role, from your inventory |
| Every sign-in signs a fresh challenge | Every SPIRE attestation signs a fresh challenge and answers one encrypted to the TPM |
| A stolen password is useless without the authenticator | A copied certificate, or a cloned disk, is useless without the TPM |

The DevID certificate is only a public statement: "the key with this public half belongs to host
X, role Y". The private half is stored on disk as a blob that only the TPM that created it can
load. So:

- **Copy the certificate** to another machine: attestation fails, because that machine cannot sign
  with the key.
- **Clone the whole disk** to another VM or server: attestation fails, because the new TPM cannot
  load the blob.
- **Move the same VM**, for example an Azure host migration or a resize: it still works, because
  the vTPM moves with the VM. That is the same machine, not a clone.

### Two facts, and why you need both

The enrollment authority must establish two separate facts:

| Fact | What it proves | What goes wrong without it |
| --- | --- | --- |
| **Hardware**: the key is resident in a genuine TPM | The key cannot be exported | An attacker runs a software TPM emulator such as `swtpm`. It reports `fixedTPM` like a real TPM, but the key sits in a file that can be copied. |
| **Ownership**: this TPM is ours, with role R | The machine is one you provisioned | An attacker with a real TPM of their own enrolls a machine you never owned. |

On its own, "genuine" proves very little: anyone can buy a real TPM. Its only job is to make
"this key cannot be exported" believable, because key attributes are reported by the TPM itself.

The simplification that makes this practical across many platforms: **if your source of ownership
names the exact EK, that one statement covers both facts.** When your cloud's API, called with your
credentials, says "your instance i-123 has the vTPM whose EK is K", the cloud is vouching that K is
a genuine vTPM *and* that it is yours. The authority then needs only:

> A source of record I already trust says this exact EK is ours, with role R. The server proves,
> with the TPM, that it holds that EK and that the new key is inside the same TPM.

### What hardware binding does not give you

- **It stops theft, not use.** Someone with root on the live server can ask the TPM to sign while
  they are there, just as malware on a laptop can use its passkey. Limit the damage with short-lived
  SVIDs, precise workload selectors, and least-privilege permissions per workload type.
- **A vTPM is only as strong as its hypervisor.** On a public cloud, the provider protects the
  vTPM's state. On your own Hyper-V or VMware, whoever controls the host could export a VM together
  with its vTPM state. Shielded VMs with Host Guardian Service, or vSphere's encryption and key
  provider, close that gap. Physical TPMs are strongest.
- **It says nothing about what booted.** TPM attestation proves the key is in that TPM, not that the
  server's software is unmodified. If that matters, add measured boot as a separate gate
  ([Keylime](#adding-boot-and-runtime-integrity-keylime)).

## 2. The enrollment authority

### What it checks

A server enrolls once, on first boot, and renews automatically before its certificate expires. The
authority issues nothing unless every check passes:

| # | Check | Proves |
| --- | --- | --- |
| 1 | A source of record vouches for the EK the server presents, and gives its role | **Ours**, with that role; and, through the source, a genuine TPM |
| 2 | Credential activation: a secret encrypted to that EK, bound to the server's attestation key (AK), comes back decrypted | The AK is in the same TPM as that EK |
| 3 | The AK and the new DevID key have the attributes `fixedTPM`, `fixedParent`, `sensitiveDataOrigin` | Neither key can leave the TPM |
| 4 | `tpm2_certify`: the AK signed a statement naming the DevID key | The DevID key is in the same TPM as the AK |

Checks 2 to 4 chain together: EK → AK → DevID key, all in one TPM. Check 1 ties that TPM to you.
**The role always comes from the source of record, never from the server's request.**

### The enrollment flow

```mermaid
sequenceDiagram
    autonumber
    participant Host as New server (TPM)
    participant Svc as Enrollment service
    participant Src as Source of record<br/>(cloud API, vCenter, CMDB)
    participant CA as EK CA + DevID CA

    Note over Host: first boot, from the base image
    Host->>Host: create AK and DevID key in the TPM
    Host->>Host: tpm2_certify: AK signs "the DevID key is in me"
    Host->>Svc: request: EK pub, AK pub, DevID pub, certify proof, platform evidence
    Svc->>Src: is this EK ours? which role?
    Src-->>Svc: yes: host name, role claims-agent-hosts
    Svc->>Svc: check key attributes and the certify signature
    Svc-->>Host: challenge: secret encrypted to the EK, bound to the AK
    Host->>Host: tpm2_activatecredential: only this TPM can decrypt
    Host->>Svc: response: the secret
    Svc->>CA: issue EK certificate and DevID (CN = host, OU = role)
    CA-->>Svc: certificates, logged
    Svc-->>Host: EK certificate + DevID certificate
    Host->>Host: install both, start the SPIRE agent
```

Nothing that crosses the network is secret. The private keys never leave the TPM, so the
service can sit behind an ordinary HTTPS endpoint. It needs no prior secret on the server: the
server's only credential is its TPM.

### Platform adapters: where "this EK is ours" comes from

Each platform needs one adapter in the enrollment service. The adapter queries the source of record
with **your** credentials and compares the EK it returns with the EK the server proved.

| Platform | Source of record | How the adapter gets the EK and role |
| --- | --- | --- |
| **AWS** (NitroTPM) | EC2 API | `GetInstanceTpmEkPub` returns the instance's EK; the role comes from an instance tag |
| **GCP** (Shielded VM) | Compute Engine API | `instances.getShieldedInstanceIdentity` returns the EK and its certificate; the role from a label |
| **Azure** (Trusted Launch) | Azure Resource Manager + the vTPM | No EK API that we know of. The server sends Azure's AK certificate (proves a genuine Azure vTPM) plus an IMDS attested document, which Azure signs and which carries `vmId` and `subscriptionId`. Its nonce is set to a hash of the TPM request, so both are one transaction. The adapter checks the subscription is yours and reads the role from the VM's tag. |
| **VMware vSphere** | vCenter | vCenter issues vTPM EK certificates from its own CA. Trust your vCenter's CA; read the role from a vCenter tag. |
| **Physical servers** | Procurement / CMDB | The vendor's EK certificate or TCG platform certificate, delivered with the purchase and keyed to the serial number, imported into the CMDB with the role. Or captured at receiving or imaging, in a controlled step. |
| **Hyper-V** (standalone) | Build pipeline | No API to read a guest's EK. The build pipeline records the EK when it creates the VM. This is the weakest seed, because you trust that step; Host Guardian Service strengthens it. |

Confirm each API's current behaviour before building on it; cloud TPM features change. Platforms
that offer none of the above fall back to [hosts without a TPM](#8-hosts-without-a-tpm).

### Governing the source of record

The allowlist is keyed on the **EK**, deliberately. The EK is the one identifier that is:

- **unique per TPM**, and fixed in it;
- **provable**: credential activation shows the server holds it, which a host name, MAC address,
  serial number or VM ID cannot do;
- **stable** across re-images, so a rebuild needs no re-approval.

It changes only when the TPM does: a motherboard swap, or a cloud VM deleted and recreated. That
is the right behaviour, because it is a new machine.

At its core, the source of record is one table:

| EK hash | Host | Role | Source | Approved by | Status / expiry |
| --- | --- | --- | --- | --- | --- |
| `sha256:9f3a…` | claims-prod-017 | claims-agent-hosts | Azure subscription `prod-claims` | pipeline `vm-build` | active |

**The column that matters most is Role.** Whoever can set a server's role decides which workload
identity it gets, and so which Entra permissions it can use. Govern role assignment, not the EK.

There are two ways to control the table. Most estates use both.

| | Delegate to the platform (pull) | An explicit registry (push) |
| --- | --- | --- |
| How it works | At enrollment, the adapter asks the platform whether this EK belongs to an instance in **your** account, and reads its role tag | The enrollment authority owns a registry; entries are added by a governed change |
| Your control is | Cloud access control: which subscriptions or accounts count, who can create machines in them, and who can set the role tag | Who can add or change an entry, and who approves it |
| Entries come from | The cloud or vCenter, when the build pipeline creates the machine | A procurement import (vendor EK or platform certificates by serial number), or the build pipeline recording the EK |
| Fits | Public and private clouds with an API | Physical servers, standalone Hyper-V, and roles too sensitive to leave to a tag |

For the pull model to be safe, lock down the tag:

- The adapter accepts only listed subscriptions or accounts and ignores everything else.
- Only the build pipeline's identity can set the `role` tag. In Azure, enforce that with Azure
  Policy (deny tag changes by anyone else) and RBAC on who can create VMs in those subscriptions.
- "Allowed" then means "created by our pipeline, in our subscription, with a role it was permitted
  to set". No person edits a list.

For the push model, keep the registry in Git or a database with an approval workflow: a pull
request with two-person review, for example.

Make approval proportional to the role:

- **Low-risk roles:** approved automatically when a rule matches, for example "created in
  subscription X by pipeline identity Y".
- **High-privilege roles:** a named person approves each machine.

Either way, the enrollment authority keeps **its own copy** of the table, recording what each
source said and when. That gives you:

- **Simple revocation:** mark the row revoked, or delete the instance. Renewal stops, and
  `agent ban` makes it immediate.
- **A complete audit trail:** why every certificate was issued, on whose authority, and from which
  evidence.

### Normalizing: one internal EK CA

SPIRE's `tpm_devid` attestor needs every server's **EK certificate** to chain to a root it is
configured with. Across many platforms that means many roots, some platforms (Azure Trusted Launch,
AWS NitroTPM) have no EK certificate at all, and Hyper-V has one that SPIRE can neither read nor
verify: a per-host CA that cannot be exported, a certificate reissued at every VM start, and a
critical extension the server rejects.

So the enrollment authority **normalizes**. Once an adapter has confirmed an EK, the authority
issues an EK certificate from **one internal EK CA**, and the server writes it to the standard NV
index. SPIRE trusts that one root, whatever the platform. Supporting a new platform means one new
adapter; SPIRE does not change.

```mermaid
flowchart TB
    subgraph Evidence["Platform evidence (varies)"]
        AWS["AWS EK API"]
        GCP["GCP EK certificate"]
        AZ["Azure AK certificate<br/>+ IMDS document"]
        VC["vCenter EK certificate"]
        MFR["Manufacturer EK certificate<br/>+ CMDB record"]
    end

    SVC["Enrollment service<br/>one adapter per platform"]
    Evidence --> SVC

    SVC -- "after the TPM proofs" --> EKCA["Internal EK CA<br/>(endorsement_ca_path)"]
    SVC -- "after the TPM proofs" --> DCA["DevID CA<br/>(devid_ca_path)"]
    EKCA --> EKC["EK certificate<br/>genuine TPM, confirmed by us"]
    DCA --> DEVID["DevID certificate<br/>CN = host, OU = role<br/>key in that same TPM"]
    EKC & DEVID --> SPIRE["SPIRE server: tpm_devid<br/>trusts two roots, nothing per host"]
```

The EK CA and the DevID CA are separate keys with separate jobs: one says "this is a TPM we
confirmed", the other says "this key belongs to host X, role Y".

### Renewal and revocation

- **Short-lived DevIDs** (days to a few weeks). The server renews automatically before expiry by
  proving itself on the same TPM again. The authority re-checks the source of record each time.
- **Revocation is "stop renewing" plus "ban now".** Remove the server from the source of record (or
  terminate the instance) and renewal fails. For immediate effect, `spire-server agent ban`. The SPIRE
  docs do not describe revocation-list checking, so do not rely on one.
- **A ban stops the next credential, not the ones already issued.** It does not reach Entra tokens
  the workload already holds; see [Revoking a compromised server](#revoking-a-compromised-server).
- **Role changes** take effect at the next renewal, or immediately by forcing one.

### Build or adopt

The service is small: one HTTPS endpoint, two round trips, a set of adapters, and two CAs. Before
building one, evaluate existing tools:

- **smallstep `step-ca`** supports the ACME `device-attest-01` challenge with TPM attestation. It
  is closest to the certificate-issuing half.
- **Keylime**'s registrar already does EK checks and credential activation. It is only a partial
  fit: it does not issue the EK and DevID certificates SPIRE needs, and it has no platform adapters.
  Its real value is integrity ([below](#adding-boot-and-runtime-integrity-keylime)).

Whichever you choose, keep the CA keys in an HSM (Azure Key Vault Managed HSM, for example), use two
tiers (an offline or HSM-held root, and issuing CAs that sign only EK certificates or only DevIDs),
and log every issuance with the evidence that justified it.

### The admin experience

1. Give the machine a role where its source of record keeps it: a cloud tag, a vCenter tag, or the
   CMDB record.
2. Boot it from the standard image. A first-boot unit enrolls, installs the certificates and starts
   the SPIRE agent.

No SSH, no file copying, and no per-host change in SPIRE or Entra.

### Adding boot and runtime integrity: Keylime

Everything above proves **which machine** this is. It does not prove the machine is still in a
known-good state. An identical, legitimately enrolled server running tampered software keeps its
identity. If that matters, add Keylime, a CNCF remote-attestation project, alongside the
enrollment authority:

| Keylime part | What it does | Relation to this design |
| --- | --- | --- |
| **Registrar** | Registers a server's TPM: checks the EK certificate, binds an AK to it by credential activation | Overlaps with checks 2 to 4 of the enrollment authority |
| **Verifier** | Repeatedly requests TPM-signed *quotes* of the PCRs (measured boot) and the IMA log (files executed), and compares them with a policy | **New:** the integrity gate this design otherwise lacks |
| **Agent** | Runs on the server and answers the verifier | One more agent per server, next to the SPIRE agent |

```mermaid
flowchart LR
    HOST["Server<br/>TPM + Keylime agent<br/>+ SPIRE agent"] -- "signed PCR / IMA quotes" --> VER["Keylime verifier<br/>policy: Secure Boot,<br/>kernel, allowed binaries"]
    VER -- "quote fails:<br/>revocation webhook" --> HOOK["Your handler"]
    HOOK -- "spire-server agent ban" --> SRV["SPIRE server"]
    HOOK -- "mark revoked" --> EA["Enrollment authority<br/>(no more renewals)"]
```

When a quote fails, Keylime's revocation webhook calls a small handler of yours, which bans the
SPIRE agent and stops DevID renewal. The workload then loses its SVID, and with it the Entra agent
identity, within one SVID lifetime.

- **You do not need it for hardware-bound identity.** Add it when you also want "tampered software
  loses its identity".
- **Expect to write the handler.** We are not aware of a maintained SPIRE integration.
- **The policy is the hard part.** Measured-boot and IMA policies must track every kernel and
  package update, or they raise false alarms. Start with boot state (Secure Boot, kernel) and add
  runtime file checks later.

## 3. SPIRE: hardware attestation and node aliases

### What the SPIRE server checks at every attestation

With SPIRE's built-in `tpm_devid` node attestor:

1. **The DevID is ours:** it chains to `devid_ca_path`.
2. **The agent holds the key:** it signs a fresh server nonce with the DevID key, through the TPM.
3. **The key is in a TPM we confirmed:** the agent answers a challenge encrypted to its EK, and the
   EK certificate chains to `endorsement_ca_path`.

If all three pass, the agent gets `spiffe://<td>/spire/agent/tpm_devid/<fingerprint>` and selectors
taken from the certificate:

| Selector | From | Use it for |
| --- | --- | --- |
| `tpm_devid:subject:cn:<cn>` | subject common name | one host (rarely what you want) |
| `tpm_devid:subject:oid:<OID>:<value>` | any string subject attribute, standard or custom OID | **role, site, environment**: the grouping you match on |
| `tpm_devid:issuer:cn:<cn>` | issuing CA | "issued by our DevID CA" |
| `tpm_devid:ca:fingerprint:<sha1>` | each CA in the chain, not the leaf | pinning a specific issuing CA |

The fingerprint in the agent ID is the **leaf certificate's**, so it changes on every renewal.
Never parent a workload entry on an agent ID; parent it on a node alias.

### The chain of trust, from TPM to agent identity

```mermaid
flowchart TB
    EKCA["Internal EK CA"] -- "signs, after the adapter<br/>and TPM checks" --> EK["EK certificate"]
    DCA["DevID CA"] -- "signs, after the same checks" --> DEVID["DevID certificate<br/>CN = host, OU = role<br/>key resident in that same TPM"]
    EK -. "same TPM" .- DEVID
    DEVID -- "tpm_devid attestation" --> AGENT["SPIRE agent ID<br/>…/agent/tpm_devid/&lt;fingerprint&gt;<br/>selectors from the certificate"]
    AGENT -- "selectors match" --> ALIAS["Node alias<br/>spiffe://td/nodes/claims-agent-hosts"]
    ALIAS -- "parentID" --> WL["Workload entry<br/>spiffe://td/agents/claims-onprem<br/>+ user, binary, systemd unit"]
    WL -- "JWT-SVID sub" --> FIC["Federated credential<br/>on the blueprint"]
    FIC --> AI["Agent identity<br/>Claims.Analyze.All"]
```

A process gets the agent identity only when:

1. it runs as the expected user, binary and unit (the workload entry),
2. on a server whose certificate says the right role (the node alias),
3. the certificate came from your DevID CA,
4. and its key sits in a TPM your enrollment authority confirmed.

### Node aliases: register once per workload type

A node-alias entry (`spire-server entry create -node`) gives every attested agent that matches its
selectors one extra SPIFFE ID. Workload entries use that alias as their `parentID`. Because the role
is in the certificate, **one alias entry covers every server with that role**, now and in future.

```mermaid
flowchart LR
    subgraph Nodes["Attested agents (any number)"]
        A1["…/agent/tpm_devid/1a2b…<br/>OU = claims-agent-hosts"]
        A2["…/agent/tpm_devid/3c4d…<br/>OU = claims-agent-hosts"]
        A3["…/agent/tpm_devid/5e6f…<br/>OU = claims-agent-hosts"]
        A4["…/agent/tpm_devid/7a8b…<br/>OU = billing-hosts"]
    end

    subgraph Aliases["Node aliases (one per role)"]
        G1["spiffe://td/nodes/claims-agent-hosts"]
        G2["spiffe://td/nodes/billing-hosts"]
    end

    subgraph Workloads["Workload entries (one per type)"]
        W1["spiffe://td/agents/claims-onprem<br/>unix:user, unix:path, systemd:id"]
        W2["spiffe://td/agents/billing-recon<br/>unix:user, unix:path, systemd:id"]
    end

    A1 & A2 & A3 --> G1
    A4 --> G2
    G1 --> W1
    G2 --> W2
```

| | Per host (how most first SPIRE deployments start) | Role in the DevID + node aliases |
| --- | --- | --- |
| New server for an existing workload type | allowlist the EK, add a workload entry | nothing in SPIRE |
| Change a workload's selectors | edit one entry per host | edit one entry |
| Entries for 500 servers × 3 workload types | 1,500 | 3 alias entries + 3 workload entries |

Use selectors that are the same on every server, such as `unix:user` rather than `unix:uid`.

### Identity as code

Keep node aliases and workload types in Git, and let a reconciler apply them through the SPIRE
server API, deleting anything not in Git. On Kubernetes, `spire-controller-manager` does this job.

```mermaid
flowchart LR
    PR["Pull request<br/>new or changed workload type"] --> REV{"Review<br/>(owner + security)"}
    REV -- "merge" --> CI["Pipeline"]
    CI --> R1["SPIRE: alias + workload entry<br/>(server API)"]
    CI --> R2["Entra: blueprint + federated credential<br/>+ agent identity + role"]
    CI --> R3["Map file: SPIFFE ID ↔ blueprint ↔ owner"]
    NIGHT["Scheduled reconcile"] -. "delete what is not in Git" .-> R1
    NIGHT -. "report drift" .-> R2
```

One pull request creates both sides, the SPIRE entries and the Entra objects, so they cannot drift
apart without someone noticing.

### Practical notes

- `tpm2_create` writes key blobs with a two-byte length prefix. The SPIRE agent wants raw
  `TPMT_PUBLIC` / `TPMT_PRIVATE`, so strip the prefix.
- `tpm_devid` reads the EK certificate from NV index `0x01c00002`. Where the platform has none, the
  server writes the internal EK CA's certificate there at enrollment.
- The DevID key follows SPIRE's TPM deployment walkthrough: ECC P-256 under the standard ECC
  primary in the owner hierarchy, which the agent recreates when it loads the key.
- The agent creates a temporary RSA attestation key at each attestation, whatever the DevID key
  type.

## 4. Entra: one identity per workload type

- An Entra application allows **at most 20 federated identity credentials**, and each one matches
  issuer, subject and audience **exactly**. Blueprints are applications, so expect the same cap
  (not yet confirmed for blueprints specifically).
- Entra's wildcard-style ("flexible") federated credentials are only offered for a few named
  issuers. A SPIRE issuer is not one of them at the time of writing.

So you **cannot** map servers to Entra identities. You map **workload types**:

```mermaid
flowchart LR
    subgraph SPIRE["SPIRE (runtime, many)"]
        H["500 servers"] --> S1["spiffe://td/agents/claims-onprem"]
        H2["40 servers"] --> S2["spiffe://td/agents/billing-recon"]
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
| One blueprint per workload type, one federated credential per blueprint | The credential authenticates the **blueprint**, and a blueprint may act as any of its agent identities ([the trust gap](spiffe-onprem.md#10e-the-mapping-and-the-trust-gap)). A shared blueprint lets every workload type become every agent. |
| The SPIFFE ID names the workload type, never the server | Keeps the Entra identity count proportional to workload types, and keeps you under the 20-credential cap. |
| Server-level detail stays in SPIRE | Which server made a call is answered by SPIRE's logs ([section 7](#7-audit-across-both-systems)), not by Entra. |
| Every blueprint has an owner and a sponsor, and an access review | Orphaned NHIs are found in Entra reviews, not in SPIRE. |
| Permissions go on the agent identity, least privilege per type | A compromised server can only reach what its workload type could. |

## 5. Lifecycle: joiner, mover, leaver

```mermaid
stateDiagram-v2
    [*] --> Recorded: role set in the source of record
    Recorded --> Enrolled: first boot, TPM proofs pass, DevID issued
    Enrolled --> Attested: SPIRE agent attests with the TPM
    Attested --> Attested: DevID renewed (same TPM)
    Attested --> Moved: role changed in the source of record
    Moved --> Attested: next renewal carries the new role
    Attested --> Replaced: TPM or motherboard swapped
    Replaced --> Enrolled: new EK confirmed by the source, re-enrolled
    Attested --> Decommissioned: removed from the source of record
    Decommissioned --> [*]: renewal refused, agent banned
```

| Event | Enrollment authority | SPIRE | Entra |
| --- | --- | --- | --- |
| New server, existing workload type | enrolls it from the source of record | nothing | nothing |
| Re-image | re-enrolls (the EK is stable; confirmed in the lab across deallocate) | nothing | nothing |
| Role change | next DevID carries the new role | nothing: the alias follows the certificate | nothing |
| TPM or motherboard replaced | new EK must be confirmed by the source; old one stops renewing | nothing | nothing |
| Clone of a disk onto other hardware | refused: the EK is not the recorded one | attestation fails: the key blob will not load | nothing |
| Decommission | renewal refused | `agent evict` and `agent ban` | nothing |
| Compromised server | remove from the source of record | `agent ban`, *after* the kill list entry | kill list first (agent identity, or blueprint if the whole workload type is suspect); then disable the agent identity or delete the federated credential as a backstop. See [below](#revoking-a-compromised-server) |
| New workload type | nothing | alias + workload entry from Git | blueprint, federated credential, agent identity, role (same pull request) |
| Workload type retired | nothing | delete the entries | delete the federated credential, blueprint and agent identity |

### Revoking a compromised server

The SVID is short-lived, but the Entra tokens it buys are not. `agent ban` stops new SVIDs, and
disabling the agent identity in Entra stops new tokens. Neither one touches what the workload
already holds:

| Credential the workload may hold | Lifetime | After `agent ban` | After Entra disable |
| --- | --- | --- | --- |
| JWT-SVID (the federated credential assertion) | up to ~5 min | Entra still exchanges it until `exp` | still buys a T1 (that exchange is with the blueprint), but no new agent identity token |
| Blueprint exchange token (T1, audience `api://AzureADTokenExchange`) | 60–90 min | still mints **new** agent identity tokens, for any resource the agent may reach | still valid until `exp` *(to be checked in a spike: whether a disabled agent identity can still exchange it)* |
| Agent identity access token | 60–90 min | accepted by every resource until `exp` | accepted until `exp` |

The worst case: the workload takes a fresh SVID just before the ban, exchanges it for T1, and
keeps minting access tokens for the life of T1. Each of those tokens can then live another 60–90
minutes. That is roughly **1.5 to 3 hours**, not the 5 minutes the SVID TTL suggests. Client
credentials issue no refresh token, so the window ends there.

Entra's Continuous Access Evaluation does not close it either. Entra sends no CAE events to custom
resources, and the Claims API and MCP server validate JWTs locally. Entra's configurable token
lifetime has a 10-minute floor; whether it applies to agent identity tokens is unverified. Even if it
does, it only shortens the window.

The only control that takes effect in seconds is a check at the resource on every call: the kill list
([Local LLM & Gateway MCP](gateway.md)). Order matters:

1. **Kill list.** Kill the agent identity (`kill-switch-principal`). If the whole workload type is
   suspect, kill the blueprint (`kill-switch-blueprint`): one entry then blocks every token
   minted from a cached T1 for any agent of that blueprint. The runbook needs the mapping from
   SPIFFE ID to blueprint and agent identity, because the ban names neither.
2. **`spire-server agent ban`**, and remove the server from its source of record, so it gets no
   new SVID or DevID.
3. **Entra backstop.** Delete the blueprint's federated credential for that SPIFFE ID if other
   workloads share the blueprint, or disable the agent identity. Either stops new tokens. Keep the
   kill list entry until the longest token lifetime has passed.

Microsoft resources such as Graph do not read the kill list. For those, step 3 plus waiting out
the token lifetime is all there is, unless the resource supports CAE for workload identities
(not verified for agent identities).

### The reconcile loop

```mermaid
flowchart TB
    START(["Scheduled run"]) --> READ["Read the sources of record,<br/>DevID issuance log, Git,<br/>SPIRE agents and entries,<br/>Entra blueprints"]
    READ --> C1{"Agent attested<br/>but not in any source?"}
    C1 -- yes --> X1["Ghost server: ban, alert"]
    C1 -- no --> C2{"In a source<br/>but never enrolled?"}
    C2 -- yes --> X2["Stuck enrollment: report"]
    C2 -- no --> C3{"Entry or blueprint<br/>not in Git?"}
    C3 -- yes --> X3["Drift: delete (SPIRE) / report (Entra)"]
    C3 -- no --> C4{"Blueprint with no owner,<br/>or more than one credential?"}
    C4 -- yes --> X4["Governance gap: open a ticket"]
    C4 -- no --> OK(["Clean"])
```

## 6. Running the SPIRE server at scale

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

    subgraph SiteB["Other cloud or site B"]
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
| `KeyManager "disk"` | `KeyManager "azure_key_vault"`, with the servers' managed identities | Signing keys never sit on disk, and every server signs for the same issuer |
| One site | A nested (downstream) server per site or cloud, chained to the root | A site keeps working during a WAN outage. Downstream JWT signing keys are propagated to the root bundle, so Entra still sees **one issuer and one key set**. Set the same `jwt_issuer` everywhere. |

Every server, root or downstream, trusts the same two roots: the internal EK CA and the DevID CA.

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

## 7. Audit across both systems

No single system answers "which machine was behind this Entra token?":

- **Entra's sign-in logs** show which blueprint signed in and when. With one federated credential
  per blueprint ([section 4](#4-entra-one-identity-per-workload-type)), the blueprint tells you the
  SPIFFE ID.
- **The SPIRE server's logs** show which agent, and so which certificate and server, was issued a
  JWT-SVID for that SPIFFE ID, and when.
- **The enrollment authority's log** ties that certificate to its TPM, its source of record and the
  role it was given.

```mermaid
sequenceDiagram
    autonumber
    participant Host as Server (agent …/tpm_devid/1a2b…)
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

The short JWT-SVID lifetime (5 minutes in the lab) keeps that join window small. Send all three logs
to the same workspace from the start; reconstructing them after an incident is much harder.

## 8. Hosts without a TPM

Not every server has a TPM. Pick the strongest root of trust available, in this order. Each step
down is weaker.

| Order | Root of trust | SPIRE node attestor | Notes |
| --- | --- | --- | --- |
| 1 | **Enable a virtual TPM** in the hypervisor | `tpm_devid` | Hyper-V Gen2, VMware vSphere and KVM/libvirt all offer vTPMs. Then it is just another [platform adapter](#platform-adapters-where-this-ek-is-ours-comes-from). Often the cheapest fix. |
| 2 | **The platform vouches** for the node | `k8s_psat`, `aws_iid`, `gcp_iit`, Azure instance or managed-identity attestors | For pods and cloud VMs: the cluster or cloud signs the node's identity. Strong for "which instance", not hardware-bound. |
| 3 | **An internal-PKI certificate on disk** | `x509pop` | Provisioning issues the server a certificate from a dedicated host CA. It proves possession of the key, but the key is a file, so it can be copied. |
| 4 | **The existing SSH host CA** | `sshpop` | The same idea, reusing SSH host certificates that many estates already issue. |
| 5 | **One-time bootstrap only** | `join_token` | First boot or labs. Never a standing identity. |

### Compensating controls when the key is a file

- **Short lifetimes:** hours to days, renewed automatically by provisioning. A copied key expires
  soon.
- **The source of record decides:** issue only to servers it lists, with the role taken from it.
- **Detect cloning:** alert when one agent ID attests from two addresses, and `agent ban` on
  suspicion.
- **Protect the file:** tight permissions, disk encryption, and a platform key store where one
  exists.

### Make the assurance level part of the identity

The design rule: **a weaker attestation must never reach a stronger identity.** Group servers into
node aliases by how they were attested, and only allow a sensitive workload's entry under the
hardware-attested alias. Carry the same split into Entra.

```mermaid
flowchart LR
    subgraph HW["Hardware-attested"]
        T1["tpm_devid servers"] --> A1["spiffe://td/nodes/hw/claims-hosts"]
    end
    subgraph SW["Key on disk"]
        X1["x509pop / sshpop servers"] --> A2["spiffe://td/nodes/sw/claims-hosts"]
    end
    A1 --> W1["spiffe://td/hw/agents/claims-onprem"]
    A2 --> W2["spiffe://td/sw/agents/claims-onprem"]
    W1 --> B1["Blueprint: Claims OnPrem (hardware)<br/>Claims.Analyze.All"]
    W2 --> B2["Blueprint: Claims OnPrem (software)<br/>narrower permissions, lower PDP limit"]
```

A workload on a TPM-less server still gets an identity, just never the one reserved for
hardware-attested servers. The PDP can tighten it further, for example a lower autonomous limit for
the software-attested agent.

## 9. Enterprise deployment model

### Internal PKI around SPIRE

One job per CA. The enrollment authority's CAs identify machines; SPIRE's CA identifies workloads.

```mermaid
flowchart TB
    ROOT["Enterprise root CA<br/>offline, or Managed HSM"]
    ROOT --> EKCA["Internal EK CA<br/>confirms TPMs, any platform<br/>used only by the enrollment authority"]
    ROOT --> HOST["DevID CA<br/>host + role certificates<br/>used only by the enrollment authority"]
    ROOT --> SI["SPIRE intermediate<br/>via an UpstreamAuthority plugin"]
    SI --> SV["SPIRE servers"]
    SV --> X509["X.509-SVIDs<br/>chain to the enterprise root"]
    SV --> JWT["JWT-SVID signing keys<br/>SPIRE's own, published as a JWKS<br/>(what Entra reads)"]
    EKCA -. "trusted by (endorsement_ca_path)" .-> SV
    HOST -. "trusted by (devid_ca_path)" .-> SV
```

| Practice | Why |
| --- | --- |
| SPIRE's X.509 CA chains to the enterprise root through `UpstreamAuthority` (`disk`, `vault`, `aws_pca`, `gcp_cas`, `cert-manager`, `ejbca`, or `spire` for nesting) | Existing TLS clients trust workload certificates without a new root |
| The machine CAs never sign workload certificates; SPIRE never signs machine certificates | Compromising one does not hand over the other |
| Root and issuing CA keys in Managed HSM / Key Vault; SPIRE uses the `azure_key_vault` KeyManager | No signing key on a disk |
| JWT signing keys stay SPIRE's own | Entra trusts the published key set, not a certificate chain |

### Topology

```mermaid
flowchart TB
    subgraph Core["Core (two or more regions)"]
        R1["Root SPIRE servers (HA)"]
        EA["Enrollment authority<br/>adapters + CAs in HSM"]
        PG[("PostgreSQL")]
        KMS[("Key Vault / Managed HSM")]
        OIDC["OIDC issuer<br/>discovery + JWKS"]
        R1 --- PG
        R1 --- KMS
        EA --- KMS
        R1 --> OIDC
    end

    subgraph DC["Data centre / private cloud"]
        D1["Downstream SPIRE server"]
        V1["Servers and VMs: agent as a systemd service<br/>tpm_devid"]
        V1 --> D1
    end

    subgraph PubCloud["Public clouds"]
        D3["Downstream SPIRE server"]
        C1["VMs with vTPMs<br/>tpm_devid"]
        C1 --> D3
    end

    subgraph K8S["Kubernetes cluster"]
        D2["Downstream SPIRE server"]
        P1["Nodes: agent DaemonSet<br/>k8s_psat<br/>spire-controller-manager"]
        P1 --> D2
    end

    V1 & C1 -. "first boot: enroll" .-> EA
    D1 & D2 & D3 --> R1
    OIDC -. "federated credentials" .-> ENTRA["Microsoft Entra / AWS / GCP"]
    R1 <-. "SPIFFE federation" .-> OTHER["Other trust domains<br/>(non-prod, partners)"]
```

### The model, in short

1. **Trust domains follow security boundaries, not teams.**
   - Typically one for production and one for non-production, possibly one per regulated area.
   - Connect them with SPIFFE federation.
   - Connect to clouds through an OIDC issuer: SPIRE's `oidc-discovery-provider`, or a bundle
     publisher as in the lab.
2. **One enrollment authority**, with an adapter per platform, is the only thing that turns
   ownership into a hardware-bound certificate.
3. **Servers are highly available and nested.**
   - Root servers in two or more regions, sharing PostgreSQL, with keys in a key service.
   - A downstream server per site, cloud or cluster, so agents talk to something local and survive
     WAN outages.
4. **An agent on every node.** A systemd service on VMs, a DaemonSet on Kubernetes. Workloads get
   identities through the Workload API, by one of:
   - a SPIFFE SDK
   - Envoy's SDS
   - `spiffe-helper` for apps that only read files
5. **Attestation is hardware-bound wherever possible, and the assurance level is visible in the
   SPIFFE ID** ([section 8](#8-hosts-without-a-tpm)).
6. **Registration is automated only.**
   - `spire-controller-manager` on Kubernetes, GitOps plus a reconciler for VMs
     ([section 3](#identity-as-code)).
   - A naming convention such as `spiffe://<td>/<env>/<team>/<workload>`.
7. **Entra mapping:** one blueprint and one federated credential per workload type and assurance
   level, each with an owner and access reviews ([section 4](#4-entra-one-identity-per-workload-type)).
8. **Operations:**
   - Prometheus telemetry from servers and agents.
   - Upgrade servers before agents; agents may lag one minor version.
   - Back up the datastore.
   - Rehearse CA and key rotation.
   - Alert on enrollment refusals, attestation failures and bans.
9. **Build or buy.** Open-source SPIRE as above, or a commercially supported SPIRE distribution if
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

## The lab versus production

The lab has the same three parts, with each one cut down to what a demo needs
([On-prem workload](spiffe-onprem.md)).

| Part | Lab | Production |
| --- | --- | --- |
| Source of record | Both models, read by the CA itself with a read-only managed identity. **Pull:** Azure VMs' `spiffeRole` tag in ARM, plus Azure's AK certificate as proof of a genuine Azure vTPM. **Push:** a `hostregistry` Azure Table (EK, role, status), written only by Entra identities with Table Data Contributor | Platform adapters: cloud APIs, vCenter; a CMDB or a Git repository with reviewed pull requests |
| Enrollment service | No service. [devid-ca.sh](../spiffe/setup/devid-ca.sh) on a CA VM; [Deploy-SpiffeLab.ps1](../Configure/Deploy-SpiffeLab.ps1) relays files between it and [devid-host.sh](../spiffe/setup/devid-host.sh) over SSH | An HTTPS service the server calls on first boot, with automatic renewal |
| CAs | Single tier, keys on the CA VM's disk | Two tiers, keys in an HSM, every issuance logged |
| Platforms | Azure Trusted Launch, and Hyper-V VMs recorded by EK in the registry | One adapter per platform |
| SPIRE | `tpm_devid`, one node alias, registry in Git ([entries.json](../spiffe/registry/entries.json), [apply-registry.sh](../spiffe/setup/apply-registry.sh)) | The same, applied by a pipeline |
| SPIRE server | One server, SQLite, signing keys on disk | HA, PostgreSQL, Key Vault, nested per site |
| Entra | One blueprint, one federated credential ([Configure-SpiffeEntra.ps1](../Configure/Configure-SpiffeEntra.ps1)) | One per workload type, created by the same pipeline |
| Removal | `Deploy-SpiffeLab.ps1 -RevokeHost`: delete the DevID, `agent ban` | Remove from the source of record; renewal stops; `agent ban` |
| Audit | Read each log by hand | Enrollment, SPIRE and Entra logs joined in one workspace |
| Boot integrity | Not checked | A Keylime verifier that bans failing servers, if required |

What the lab's SSH relay carries, step by step. None of it is secret, which is why a plain HTTPS
service can replace it:

| Step | From → to | Contents |
| --- | --- | --- |
| 1. Request | server → CA | EK public key, Azure's AK certificate, AK public key, DevID public key, the `certify` statement and its signature |
| 2. Challenge | CA → server | A random secret encrypted to the EK and bound to the AK |
| 3. Response | server → CA | The decrypted secret |
| 4. Issue | CA → server | The EK certificate and the DevID certificate |

## Rollout order

```mermaid
flowchart LR
    P1["1. Node aliases and<br/>workload entries in Git"] --> P2["2. One pipeline creates<br/>SPIRE entries + Entra objects"]
    P2 --> P3["3. Enrollment service with<br/>the first platform adapter"]
    P3 --> P4["4. CAs in an HSM,<br/>short DevIDs, auto-renewal"]
    P4 --> P5["5. HA SPIRE servers,<br/>PostgreSQL, Key Vault"]
    P5 --> P6["6. Reconciler<br/>+ joined audit logs"]
    P6 --> P7["7. More adapters;<br/>nested servers per site;<br/>Keylime if needed"]
```

Steps 1 and 2 remove the manual SPIRE and Entra work and are useful even at ten servers. Steps 3
and 4 remove manual enrollment and are what make "add a server by booting it" true. Steps 5 and 6
matter once production depends on the SPIRE server. Step 7 is the long-term shape.
