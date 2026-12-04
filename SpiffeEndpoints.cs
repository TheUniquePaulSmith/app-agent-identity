using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;

// ============================================================================
// "On-prem workload (SPIFFE)" tab (docs/spiffe-onprem.md).
//
// The host app is only a VIEWER here. The identity never comes to this machine:
// the workload runs on an on-prem host (onprem1..N), inside its systemd unit, where
// SPIRE attests it. Each host proved itself with a TPM-bound DevID certificate
// from the lab CA VM (tpm_devid); the workload entry hangs off the node alias of
// the hosts' role, so every host runs the SAME workload identity. These endpoints reach the lab the way an operator does, over
// the lab-only SSH config written by Configure/Deploy-SpiffeLab.ps1, one
// connection per request, and return what the machines report.
//
//   GET  /api/spiffe/info        lab and Entra ids (from the git-ignored local files)
//   GET  /api/spiffe/issuer      discovery document + key set, as Entra reads them
//   POST /api/spiffe/run?host=n        run the workload once on host n; returns every step AND the raw tokens
//   POST /api/spiffe/run-other?host=n  same, asking for an agent identity of the OTHER blueprint (negative test)
//   POST /api/spiffe/negative?host=n   on host n: other uid, other binary, outside the unit, managed identity probe
//   GET  /api/spiffe/server            on VM1: attested agents, node alias and entries, DevID CA
//
// host is a NUMBER, checked against the hosts in Configure/spiffe-lab.local.json;
// the SSH target comes from that file, never from the request.
//
// DEMO ONLY: /api/spiffe/run returns raw tokens (JWT-SVID, exchange token, access
// token) so they can be shown in the browser. They are short-lived, but never do
// this outside a teaching tool. No request value reaches a shell: the scripts
// below are fixed, and the only id put into one comes from appsettings.json.
// ============================================================================

public static partial class SpiffeEndpoints
{
    // One SSH connection at a time: some networks drop SSH after a burst of connections.
    private static readonly SemaphoreSlim SshGate = new(1, 1);

    private const string Preamble = """
        A=/opt/spire/bin/spire-agent; SS=/opt/spire/bin/spire-server
        ASOCK=/run/spire/agent/public/api.sock; SSOCK=/run/spire/server/private/api.sock
        AUD=api://AzureADTokenExchange
        """;

    // Runs the workload inside its unit with the given options, then reports what the host is.
    private const string RunScript = """
        printf 'AGENT_ARGS=%s\n' "__ARGS__" > /run/claims-agent-spiffe.env
        T=$(date +%s); timeout 120 systemctl start claims-agent-spiffe >/dev/null 2>&1; R=$?
        rm -f /run/claims-agent-spiffe.env
        echo "##UNIT_EXIT $R"
        echo "##HOSTNAME $(hostname)"
        echo "##WORKLOAD_UID $(id -u svc-claims-agent) (svc-claims-agent)"
        echo "##WORKLOAD_BINARY $(readlink -f /opt/node/bin/node)"
        echo "##WORKLOAD_UNIT claims-agent-spiffe.service"
        C=/etc/spire/agent/devid/devid.crt.pem
        echo "##DEVID_SUBJECT $(openssl x509 -in $C -noout -subject -nameopt RFC2253 2>&1 | sed 's/^subject=//')"
        echo "##DEVID_ISSUER $(openssl x509 -in $C -noout -issuer -nameopt RFC2253 2>&1 | sed 's/^issuer=//')"
        echo "##DEVID_EXPIRES $(openssl x509 -in $C -noout -enddate 2>&1 | sed 's/^notAfter=//')"
        echo "##DEVID_SHA1 $(openssl x509 -in $C -noout -fingerprint -sha1 2>&1 | sed 's/^.*=//; s/://g' | tr 'A-F' 'a-f')"
        echo "##AGENT_HEALTH $($A healthcheck -socketPath $ASOCK 2>&1 | head -1)"
        echo "##MANAGED_IDENTITY_HTTP $(curl -s -o /dev/null -m 5 -w '%{http_code}' -H Metadata:true 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/')"
        echo "##OUTPUT_BEGIN"
        journalctl -u claims-agent-spiffe --since "@$T" -o cat --no-pager
        echo "##OUTPUT_END"
        """;

    private const string NegativeScript = """
        echo "##N1 $(sudo -u nobody $A api fetch jwt -audience $AUD -socketPath $ASOCK -timeout 5s 2>&1 | head -1)"
        echo "##N2 $(sudo -u svc-claims-agent $A api fetch jwt -audience $AUD -socketPath $ASOCK -timeout 5s 2>&1 | head -1)"
        echo "##N3 $(cd /opt/claims-agent-spiffe && sudo -u svc-claims-agent env SPIFFE_ENDPOINT_SOCKET=unix://$ASOCK /opt/node/bin/node agent.mjs 2>&1 | grep -i -m1 'no identity' | sed 's/^ *error *//' | cut -c1-200)"
        echo "##P4 $(curl -s -o /dev/null -m 5 -w '%{http_code}' -H Metadata:true 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/')"
        """;

    private const string ServerScript = """
        echo "##SECTION agents"
        $SS agent list -socketPath $SSOCK 2>&1
        echo "##SECTION entries"
        $SS entry show -socketPath $SSOCK 2>&1
        echo "##SECTION devidca"
        openssl x509 -in /etc/spire/server/devid-ca.pem -noout -subject -enddate -nameopt RFC2253 2>&1
        echo "##SECTION ekca"
        openssl x509 -in /etc/spire/server/ek-ca.pem -noout -subject -nameopt RFC2253 2>&1
        echo "##SECTION registry"
        cat /etc/spire/server/entries.json 2>&1
        echo "##SECTION publisher"
        grep -A6 'BundlePublisher' /etc/spire/server/server.conf | grep -E 'storage_account_name|container_name|blob_name|format' | sed 's/^ *//'
        """;

    // On the CA VM: what the source of record says right now (registry rows and tagged Azure VMs),
    // read by the CA with its own managed identity, and what it has issued.
    private const string CaScript = """
        bash /opt/lab/spiffe/setup/devid-ca.sh show 2>&1
        """;

    public static void MapSpiffeEndpoints(this WebApplication app)
    {
        var root = app.Environment.ContentRootPath;
        var labPath = Path.Combine(root, "Configure", "spiffe-lab.local.json");
        var workloadConfigPath = Path.Combine(root, "claims-agent-spiffe", "config.json");

        JsonElement? ReadJson(string path)
        {
            if (!File.Exists(path)) return null;
            try { return JsonDocument.Parse(File.ReadAllText(path)).RootElement.Clone(); } catch (JsonException) { return null; }
        }
        static string? Text(JsonElement? json, string name) =>
            json is { ValueKind: JsonValueKind.Object } o && o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

        app.MapGet("/api/spiffe/info", () =>
        {
            var lab = ReadJson(labPath);
            var workload = ReadJson(workloadConfigPath);
            var blueprint = Text(workload, "BLUEPRINT_CLIENT_ID");
            return Results.Ok(new
            {
                deployed = lab is not null,
                configured = workload is not null,
                issuerUrl = Text(lab, "issuerUrl"),
                trustDomain = Text(lab, "trustDomain"),
                spiffeId = Text(lab, "spiffeId"),
                claimsApiUrl = Text(lab, "claimsApiUrl"),
                role = Text(lab, "role"),
                hosts = Hosts(lab).Select((h, i) => new { number = i + 1, name = h.Name }),
                tenantId = Text(workload, "TENANT_ID"),
                onPremBlueprintClientId = blueprint,
                onPremAgentIdentityClientId = Text(workload, "AGENT_IDENTITY_CLIENT_ID"),
                claimsApiScope = Text(workload, "CLAIMS_API_SCOPE"),
                // The shared blueprint and Agent1 of the other tabs, for the side-by-side comparison.
                sharedBlueprintClientId = app.Configuration["AgentBlueprint:ClientId"],
                sharedAgentIdentityClientId = app.Configuration["AgentIdentity:ClientId"],
                blueprintCredentialsUrl = blueprint is null ? null
                    : $"https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationMenuBlade/~/Credentials/appId/{blueprint}",
                deployCommands = new[]
                {
                    @".\Configure\Deploy-SpiffeLab.ps1 -NamePrefix <prefix> -AllowSshFrom <your-public-ip>/32",
                    @".\Configure\Configure-SpiffeEntra.ps1 -WriteConfig -RegisterPdp",
                    @".\Configure\Deploy-SpiffeLab.ps1 -SkipInfra -SkipSetup -Run"
                }
            });
        });

        // Fetched by the server so the browser needs no cross-origin access to the storage site.
        app.MapGet("/api/spiffe/issuer", async (IHttpClientFactory http, CancellationToken ct) =>
        {
            var issuer = Text(ReadJson(labPath), "issuerUrl");
            if (issuer is null) return NotDeployed();
            var client = http.CreateClient();
            try
            {
                var discoveryText = await client.GetStringAsync($"{issuer}/.well-known/openid-configuration", ct);
                using var discovery = JsonDocument.Parse(discoveryText);
                var jwksUri = discovery.RootElement.GetProperty("jwks_uri").GetString()!;
                using var keys = JsonDocument.Parse(await client.GetStringAsync(jwksUri, ct));
                return Results.Ok(new
                {
                    issuerUrl = issuer,
                    discoveryUrl = $"{issuer}/.well-known/openid-configuration",
                    discovery = discovery.RootElement.Clone(),
                    jwksUri,
                    keys = keys.RootElement.Clone()
                });
            }
            catch (Exception ex) when (ex is HttpRequestException or JsonException or KeyNotFoundException)
            {
                return Results.Json(new { error = "issuer_unreachable", detail = ex.Message }, statusCode: 502);
            }
        });

        app.MapPost("/api/spiffe/run", (int? host, CancellationToken ct) => RunWorkloadAsync(labPath, host, "--json --show-tokens", ct));

        app.MapPost("/api/spiffe/run-other", (int? host, CancellationToken ct) =>
        {
            // The only id that goes into a remote script, and it comes from configuration, never from the request.
            var other = app.Configuration["AgentIdentity:ClientId"];
            return Guid.TryParse(other, out var id)
                ? RunWorkloadAsync(labPath, host, $"--json --show-tokens --fmi-path {id:D}", ct)
                : Task.FromResult(Results.Json(new { error = "not_configured", detail = "AgentIdentity:ClientId is not set in appsettings.json." }, statusCode: 409));
        });

        app.MapPost("/api/spiffe/negative", async (int? host, CancellationToken ct) =>
        {
            var target = HostTarget(labPath, host);
            if (target.Failure is not null) return target.Failure;
            var ssh = await InvokeRemoteAsync(labPath, target.Target!, NegativeScript, ct);
            if (ssh.Failure is not null) return ssh.Failure;
            var marks = Marks(ssh.Output);
            object Check(string id, string title, string expect, bool passed) => new { id, title, expect, observed = marks.GetValueOrDefault(id, ""), passed };
            bool Refused(string id) => marks.GetValueOrDefault(id, "").Contains("no identity", StringComparison.OrdinalIgnoreCase);
            return Results.Ok(new
            {
                host = target.Name,
                checks = new[]
                {
                    Check("N1", "Another uid (nobody) asks the SPIRE agent for the SVID", "no identity issued", Refused("N1")),
                    Check("N2", "The right uid with another binary (spire-agent CLI)", "no identity issued", Refused("N2")),
                    Check("N3", "The right uid and binary, outside the systemd unit", "no identity issued", Refused("N3")),
                    Check("P4", "Azure managed identity endpoint on the on-prem host", "HTTP 400: no managed identity", marks.GetValueOrDefault("P4") == "400")
                }
            });
        });

        app.MapGet("/api/spiffe/server", async (CancellationToken ct) =>
        {
            var ssh = await InvokeRemoteAsync(labPath, "poc-spire", ServerScript, ct);
            if (ssh.Failure is not null) return ssh.Failure;
            var sections = new Dictionary<string, string>();
            foreach (Match m in SectionPattern().Matches(ssh.Output))
                sections[m.Groups[1].Value] = m.Groups[2].Value.Trim();
            // A CA that cannot be read does not hide the server's state.
            var ca = await InvokeRemoteAsync(labPath, "poc-ca", CaScript, ct);
            var sourceOfRecord = ca.Failure is null ? ca.Output.Trim() : "(could not reach the CA VM)";
            return Results.Ok(new
            {
                agents = sections.GetValueOrDefault("agents"),
                entries = sections.GetValueOrDefault("entries"),
                devIdCa = sections.GetValueOrDefault("devidca"),
                endorsementCa = sections.GetValueOrDefault("ekca"),
                registry = sections.GetValueOrDefault("registry"),
                keyPublisher = sections.GetValueOrDefault("publisher"),
                sourceOfRecord
            });
        });
    }

    private record LabHost(string Target, string Name);

    private static List<LabHost> Hosts(JsonElement? lab)
    {
        var list = new List<LabHost>();
        if (lab is { ValueKind: JsonValueKind.Object } o && o.TryGetProperty("hosts", out var hosts) && hosts.ValueKind == JsonValueKind.Array)
            foreach (var h in hosts.EnumerateArray())
                if (h.TryGetProperty("target", out var t) && t.GetString() is { } target)
                    list.Add(new LabHost(target, h.TryGetProperty("name", out var n) ? n.GetString() ?? target : target));
        return list;
    }

    // Host number (1-based, default 1) -> SSH target from the lab file. The request never names a target.
    private static (string? Target, string? Name, IResult? Failure) HostTarget(string labPath, int? number)
    {
        if (!File.Exists(labPath)) return (null, null, NotDeployed());
        List<LabHost> hosts;
        try { hosts = Hosts(JsonDocument.Parse(File.ReadAllText(labPath)).RootElement.Clone()); }
        catch (JsonException) { return (null, null, NotDeployed()); }
        var n = number ?? 1;
        if (n < 1 || n > hosts.Count)
            return (null, null, Results.Json(new { error = "unknown_host", detail = $"The lab has {hosts.Count} on-prem host(s)." }, statusCode: 400));
        return (hosts[n - 1].Target, hosts[n - 1].Name, null);
    }

    private static async Task<IResult> RunWorkloadAsync(string labPath, int? hostNumber, string agentArgs, CancellationToken ct)
    {
        var target = HostTarget(labPath, hostNumber);
        if (target.Failure is not null) return target.Failure;
        var ssh = await InvokeRemoteAsync(labPath, target.Target!, RunScript.Replace("__ARGS__", agentArgs), ct);
        if (ssh.Failure is not null) return ssh.Failure;

        var marks = Marks(ssh.Output);
        var output = OutputPattern().Match(ssh.Output).Groups[1].Value;
        // The unit's journal: systemd's own lines around one JSON document written by agent.mjs --json.
        JsonElement? result = null;
        int start = output.IndexOf("\n{", StringComparison.Ordinal), end = output.LastIndexOf("\n}", StringComparison.Ordinal);
        if (output.StartsWith('{')) start = -1;
        if (end > start)
        {
            try { result = JsonDocument.Parse(output[(start + 1)..(end + 2)]).RootElement.Clone(); } catch (JsonException) { }
        }
        return Results.Ok(new
        {
            agentArgs,
            unitExitCode = marks.GetValueOrDefault("UNIT_EXIT"),
            host = new
            {
                hostname = marks.GetValueOrDefault("HOSTNAME"),
                workloadUid = marks.GetValueOrDefault("WORKLOAD_UID"),
                workloadBinary = marks.GetValueOrDefault("WORKLOAD_BINARY"),
                workloadUnit = marks.GetValueOrDefault("WORKLOAD_UNIT"),
                devId = new
                {
                    subject = marks.GetValueOrDefault("DEVID_SUBJECT"),
                    issuer = marks.GetValueOrDefault("DEVID_ISSUER"),
                    expires = marks.GetValueOrDefault("DEVID_EXPIRES"),
                    sha1 = marks.GetValueOrDefault("DEVID_SHA1")
                },
                spireAgent = marks.GetValueOrDefault("AGENT_HEALTH"),
                managedIdentityProbeHttp = marks.GetValueOrDefault("MANAGED_IDENTITY_HTTP")
            },
            result,
            rawOutput = result is null ? output.Trim() : null
        });
    }

    private static IResult NotDeployed() => Results.Json(new
    {
        error = "lab_not_deployed",
        detail = "No Configure/spiffe-lab.local.json. Deploy the lab with Configure/Deploy-SpiffeLab.ps1 (docs/spiffe-onprem.md)."
    }, statusCode: 409);

    private static Dictionary<string, string> Marks(string text)
    {
        var marks = new Dictionary<string, string>();
        foreach (Match m in MarkPattern().Matches(text)) marks[m.Groups[1].Value] = m.Groups[2].Value.Trim();
        return marks;
    }

    // Runs a fixed bash script as root on a lab VM over the lab-only SSH config (one connection).
    private static async Task<(string Output, IResult? Failure)> InvokeRemoteAsync(string labPath, string target, string script, CancellationToken ct)
    {
        string? sshConfig = null;
        if (File.Exists(labPath))
        {
            using var lab = JsonDocument.Parse(await File.ReadAllTextAsync(labPath, ct));
            if (lab.RootElement.TryGetProperty("sshConfig", out var v)) sshConfig = v.GetString();
        }
        if (sshConfig is null || !File.Exists(sshConfig)) return ("", NotDeployed());

        await SshGate.WaitAsync(ct);
        try
        {
            var start = new ProcessStartInfo("ssh")
            {
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true
            };
            foreach (var arg in new[] { "-F", sshConfig, "-o", "ConnectTimeout=20", target, "tr -d '\\r' | sudo bash -s" }) start.ArgumentList.Add(arg);
            using var process = Process.Start(start)!;
            await process.StandardInput.WriteAsync((Preamble + "\n" + script).Replace("\r", ""));
            process.StandardInput.Close();
            var stdout = process.StandardOutput.ReadToEndAsync(ct);
            var stderr = process.StandardError.ReadToEndAsync(ct);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromMinutes(4));
            try { await process.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException) { process.Kill(entireProcessTree: true); throw; }

            // 255 = ssh could not connect (the remote script did not run). The UI retries these.
            if (process.ExitCode == 255)
                return ("", Results.Json(new { error = "ssh_unreachable", retryable = true, detail = (await stderr).Trim() }, statusCode: 503));
            return (await stdout, null);
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            return ("", Results.Json(new { error = "ssh_missing", detail = $"Could not start the OpenSSH client: {ex.Message}" }, statusCode: 500));
        }
        finally { SshGate.Release(); }
    }

    [GeneratedRegex(@"(?m)^##(\w+) ?(.*)$")]
    private static partial Regex MarkPattern();

    [GeneratedRegex(@"(?s)##OUTPUT_BEGIN\r?\n(.*?)\r?\n?##OUTPUT_END")]
    private static partial Regex OutputPattern();

    [GeneratedRegex(@"(?s)##SECTION (\w+)\r?\n(.*?)(?=##SECTION |\z)")]
    private static partial Regex SectionPattern();
}
