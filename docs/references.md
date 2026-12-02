# References

[← Back to README](../README.md)

- Agent token claims: https://learn.microsoft.com/entra/agent-id/agent-token-claims
- Agent identities, service principals and applications: https://learn.microsoft.com/entra/agent-id/agent-service-principals
- Call custom APIs from an agent (.NET): https://learn.microsoft.com/entra/agent-id/call-api-custom
- Authenticate agent identities with Microsoft.Identity.Web: https://learn.microsoft.com/entra/msidweb/call-downstream-apis/agent-identities
- Autonomous agent flow (granting application permissions): https://learn.microsoft.com/entra/agent-id/autonomous-agent-authentication-authorization-flow
- Interactive agent flow (blueprint audience, OBO): https://learn.microsoft.com/entra/agent-id/interactive-agent-authentication-authorization-flow
- Create an agent identity blueprint: https://learn.microsoft.com/entra/agent-id/create-blueprint
- Create agent identities: https://learn.microsoft.com/entra/agent-id/create-delete-agent-identities
- Inheritable permissions: https://learn.microsoft.com/entra/agent-id/concept-inheritable-permissions and https://learn.microsoft.com/entra/agent-id/configure-inheritable-permissions-blueprints
- Expose scopes and app roles on a web API: https://learn.microsoft.com/entra/identity-platform/scenario-protected-web-api-expose-scopes
- Add app roles: https://learn.microsoft.com/entra/identity-platform/howto-add-app-roles-in-apps
- Permissions and consent overview: https://learn.microsoft.com/entra/identity-platform/permissions-consent-overview
- Optional claims (`idtyp`): https://learn.microsoft.com/entra/identity-platform/optional-claims-reference
- Secure an MCP server with Microsoft Entra ID: https://learn.microsoft.com/entra/agent-id/secure-mcp-server-with-entra-id
- MCP authorization specification (2026-07-28): https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization
- MCP authorization security considerations (token passthrough): https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations
- MCP client registration (DCR deprecated, pre-registration): https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration

On-prem workload lab ([SPIFFE/SPIRE + TPM](spiffe-onprem.md)):

- Federate a SPIFFE/SPIRE workload identity with Microsoft Entra ID: https://learn.microsoft.com/entra/workload-id/workload-identity-federation-spiffe-spire
- Federated identity credential considerations (RS256, exact matching, propagation): https://learn.microsoft.com/entra/workload-id/workload-identity-federation-considerations
- An external workload identity as a blueprint credential (the AWS example): https://learn.microsoft.com/entra/agent-id/integrate-aws-agent
- Agent autonomous app OAuth flow (the two token requests, `fmi_path`): https://learn.microsoft.com/entra/agent-id/agent-autonomous-app-oauth-flow
- How agent identities are created (delegated creation by a blueprint owner): https://learn.microsoft.com/entra/agent-id/agent-id-creation-channels
- Static website hosting in Azure Storage: https://learn.microsoft.com/azure/storage/blobs/storage-blob-static-website
- Trusted Launch (Secure Boot, vTPM): https://learn.microsoft.com/azure/virtual-machines/trusted-launch
- SPIFFE and SPIRE documentation: https://spiffe.io/docs/latest/
- SPIRE `azure_blob` bundle publisher: https://github.com/spiffe/spire/blob/v1.16.0/doc/plugin_server_bundlepublisher_azure_blob.md
- SPIRE `tpm_devid` node attestor (server): https://github.com/spiffe/spire/blob/main/doc/plugin_server_nodeattestor_tpm_devid.md
- SPIRE `tpm_devid` node attestor (agent): https://github.com/spiffe/spire/blob/main/doc/plugin_agent_nodeattestor_tpm_devid.md
- Azure Trusted Launch vTPM attestation key certificate and root CA: https://learn.microsoft.com/azure/virtual-machines/trusted-launch-faq
- A. Staykov, "Your SPIFFE workload can authenticate as an Entra Agent ID, but mind the trust gap": https://dev.to/astaykov/your-spiffe-workload-can-authenticate-as-an-entra-agent-id-but-mind-the-trust-gap-3969
