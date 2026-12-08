// "On-prem workload (SPIFFE)" tab. A viewer: every button asks the host app to open one SSH
// connection to the lab (SpiffeEndpoints.cs) and renders what the machines report. Uses $, pretty,
// escapeHtml and decodeJwt from app.js.
//
// DEMO ONLY: this tab shows raw tokens on purpose, so the flow can be followed token by token.

(() => {
  const el = (id) => document.getElementById(id);
  const esc = (value) => escapeHtml(String(value ?? ""));
  const buttons = ["spf-run", "spf-run-other", "spf-negative", "spf-server", "spf-issuer", "spf-host-pick"].map(el);
  const hostNumber = () => el("spf-host-pick").value || "1";
  const hostName = () => el("spf-host-pick").selectedOptions[0]?.textContent || "the on-prem host";
  let info = null;

  const setStatus = (text) => { el("spf-status").textContent = text; };
  const setBusy = (busy) => buttons.forEach((b) => { b.disabled = busy; });

  // The lab's SSH endpoint is sometimes unreachable for a few minutes after several connections.
  // The server answers 503 { retryable: true } then; wait and try again.
  async function callLab(method, url, what) {
    setBusy(true);
    try {
      for (let attempt = 1; ; attempt++) {
        setStatus(`${what}… (one SSH connection${attempt > 1 ? `, attempt ${attempt}` : ""})`);
        const response = await fetch(url, { method });
        const body = await response.json().catch(() => ({}));
        if (response.ok) { setStatus(`${what}: done at ${new Date().toLocaleTimeString()}.`); return body; }
        if (response.status === 503 && body.retryable && attempt < 10) {
          for (let s = 30; s > 0; s -= 5) {
            setStatus(`${what}: the lab is not reachable over SSH right now, retrying in ${s} s (attempt ${attempt} of 10).`);
            await new Promise((r) => setTimeout(r, 5000));
          }
          continue;
        }
        setStatus(`${what} failed: ${body.detail || body.error || `HTTP ${response.status}`}`);
        return null;
      }
    } catch (err) {
      setStatus(`${what} failed: ${err.message}`);
      return null;
    } finally { setBusy(false); }
  }

  function decodePart(part) {
    try {
      const b64 = part.replace(/-/g, "+").replace(/_/g, "/");
      return JSON.parse(decodeURIComponent(escape(atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4)))));
    } catch { return null; }
  }

  function showExtra(title, html) {
    el("spf-extra-title").textContent = title;
    el("spf-extra").innerHTML = html;
    el("spf-extra-card").hidden = false;
    el("spf-extra-card").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  // ---------------------------------------------------------------------------
  // Run
  // ---------------------------------------------------------------------------
  const TOKEN_INFO = {
    svid: {
      title: "1. JWT-SVID",
      from: "issued by the SPIRE server, handed to the workload by the SPIRE agent on the on-prem host",
      use: "sent to Entra as client_assertion in token request 1: it is the blueprint's credential",
    },
    exchangeToken: {
      title: "2. Exchange token (T1)",
      from: "issued by Entra to the blueprint, for the agent identity named in fmi_path",
      use: "sent to Entra as client_assertion in token request 2: it lets the agent identity ask for a resource token",
    },
    accessToken: {
      title: "3. Access token",
      from: "issued by Entra to the agent identity, for the Claims API",
      use: "sent to the Claims API as the Bearer token",
    },
  };

  function renderSteps(result) {
    const container = el("spf-steps");
    container.innerHTML = "";
    for (const step of result.steps || []) {
      const rows = Object.entries(step.details || {})
        .map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`)
        .concat(Object.entries(step.claims || {}).map(([k, v]) =>
          `<tr><td>claim ${esc(k)}</td><td>${v === null ? "<em>(absent)</em>" : esc(typeof v === "string" ? v : JSON.stringify(v))}</td></tr>`))
        .concat(step.error ? [`<tr><td>error</td><td class="status-deny">${esc(step.error)}</td></tr>`] : []);
      const div = document.createElement("div");
      div.className = "trace-step";
      div.innerHTML = `
        <div class="head">
          <span><b>[${esc(step.step)}]</b> ${esc(step.name)}</span>
          <span class="${step.ok ? "status-ok" : "status-deny"}">${step.ok ? "OK" : "FAILED"}</span>
        </div>
        <table class="spf-step">${rows.join("")}</table>`;
      container.appendChild(div);
    }
  }

  function renderTokens(tokens) {
    const container = el("spf-tokens");
    const names = Object.keys(TOKEN_INFO).filter((n) => tokens && tokens[n]);
    if (names.length === 0) { container.innerHTML = `<p class="hint">This run produced no tokens.</p>`; return; }
    container.innerHTML = names.map((name) => {
      const token = tokens[name];
      const [h, p, s] = token.split(".");
      const meta = TOKEN_INFO[name];
      return `
        <div class="trace-step">
          <div class="head"><span><b>${esc(meta.title)}</b></span><span class="hint">${token.length} characters</span></div>
          <p class="hint">${esc(meta.from)}.<br>${esc(meta.use)}.</p>
          <pre class="json jwt-raw"><span class="jwt-h">${esc(h)}</span>.<span class="jwt-p">${esc(p)}</span>.<span class="jwt-s">${esc(s)}</span></pre>
          <div class="grid two">
            <div><div class="hint jwt-h">header</div><pre class="json">${esc(pretty(decodePart(h) ?? "(not decodable)"))}</pre></div>
            <div><div class="hint jwt-p">payload (all claims)</div><pre class="json">${esc(pretty(decodePart(p) ?? "(not decodable)"))}</pre></div>
          </div>
        </div>`;
    }).join("");
  }

  function renderRun(data) {
    const host = data.host || {};
    el("spf-host").textContent = host.hostname || "—";
    const devId = host.devId || {};
    el("spf-devid-subject").textContent = devId.subject || "—";
    el("spf-devid-issuer").textContent = devId.issuer ? `${devId.issuer} · ${devId.expires || "?"}` : "—";
    el("spf-devid-sha1").textContent = devId.sha1 || "—";
    el("spf-agent-health").textContent = host.spireAgent || "—";
    el("spf-uid").textContent = host.workloadUid || "—";
    el("spf-binary").textContent = host.workloadBinary || "—";
    el("spf-unit").textContent = host.workloadUnit || "—";
    el("spf-mi").textContent = host.managedIdentityProbeHttp === "400"
      ? "none (the metadata endpoint answers HTTP 400)" : `metadata endpoint answered HTTP ${host.managedIdentityProbeHttp || "?"}`;

    const result = data.result;
    const tag = el("spf-result");
    if (!result) {
      tag.textContent = "no result";
      el("spf-steps").innerHTML = `<p class="hint">The workload did not produce a result. Unit output:</p><pre class="json">${esc(data.rawOutput || "(none)")}</pre>`;
      el("spf-tokens").innerHTML = `<p class="hint">No tokens.</p>`;
      return;
    }
    tag.textContent = `${result.ok ? "PASS" : "FAIL"} · ${result.summary}${data.agentArgs.includes("--fmi-path") ? " · --fmi-path override" : ""}`;
    tag.className = `tag ${result.ok ? "status-ok" : "status-deny"}`;
    renderSteps(result);
    renderTokens(result.tokens);

    const claims = result.tokens?.accessToken ? decodePart(result.tokens.accessToken.split(".")[1]) : null;
    el("spf-cmp-azp").textContent = claims?.azp ?? "— (no access token in this run)";
    el("spf-cmp-bp").textContent = claims?.xms_par_app_azp ?? "—";
    el("spf-cmp-roles").textContent = claims?.roles ? claims.roles.join(" ") : "—";
    el("spf-cmp-idtyp").textContent = claims?.idtyp ?? "—";
  }

  el("spf-run").addEventListener("click", async () => {
    const data = await callLab("POST", `/api/spiffe/run?host=${hostNumber()}`, `Running the workload on ${hostName()}`);
    if (data) renderRun(data);
  });
  el("spf-run-other").addEventListener("click", async () => {
    const data = await callLab("POST", `/api/spiffe/run-other?host=${hostNumber()}`, `Running the workload on ${hostName()} with another blueprint's agent identity`);
    if (data) renderRun(data);
  });

  // ---------------------------------------------------------------------------
  // Negative tests, SPIRE server state, issuer
  // ---------------------------------------------------------------------------
  el("spf-negative").addEventListener("click", async () => {
    const data = await callLab("POST", `/api/spiffe/negative?host=${hostNumber()}`, `Running the negative tests on ${hostName()}`);
    if (!data) return;
    showExtra(`Negative tests on ${data.host || hostName()}`, `
      <table class="kv">
        <tr><th>Check</th><th>Expected</th><th>Observed</th><th></th></tr>
        ${data.checks.map((c) => `<tr><td><b>${esc(c.id)}</b> ${esc(c.title)}</td><td>${esc(c.expect)}</td><td><code>${esc(c.observed)}</code></td>
          <td class="${c.passed ? "status-ok" : "status-deny"}">${c.passed ? "PASS" : "FAIL"}</td></tr>`).join("")}
      </table>
      <p class="hint">In N1 to N3 the SPIRE agent refuses before anything reaches Entra: the caller does not match the registration entry.</p>`);
  });

  el("spf-server").addEventListener("click", async () => {
    const data = await callLab("GET", "/api/spiffe/server", "Reading the SPIRE server state");
    if (!data) return;
    showExtra("SPIRE server and enrollment authority state", `
      <h3>Source of record (read by the CA VM with its own identity): registered hosts, tagged Azure VMs, issuance log</h3>
      <pre class="json">${esc(data.sourceOfRecord)}</pre>
      <p class="hint">The CA issues a DevID only to a host one of these records names, with the role the record gives. Registered rows are written in the hostregistry table by an Entra identity with Table Data Contributor; Azure hosts' roles are their spiffeRole tags.</p>
      <h3>Attested agents (hosts that proved a TPM-bound DevID)</h3><pre class="json">${esc(data.agents)}</pre>
      <h3>Registration entries: node alias (which hosts) and workload (which process)</h3><pre class="json">${esc(data.entries)}</pre>
      <h3>Registry as code (spiffe/registry/entries.json, as applied)</h3><pre class="json">${esc(data.registry)}</pre>
      <h3>DevID CA the server trusts (issued by the lab CA VM)</h3><pre class="json">${esc(data.devIdCa)}</pre>
      <h3>Endorsement CA the server trusts (the lab's EK CA, see docs)</h3><pre class="json">${esc(data.endorsementCa)}</pre>
      <h3>Key publisher (where the public signing keys go)</h3><pre class="json">${esc(data.keyPublisher)}</pre>`);
  });

  el("spf-issuer").addEventListener("click", async () => {
    setBusy(true);
    setStatus("Reading the issuer…");
    try {
      const response = await fetch("/api/spiffe/issuer");
      const data = await response.json();
      if (!response.ok) { setStatus(`Issuer: ${data.detail || data.error}`); return; }
      setStatus("Issuer: read.");
      showExtra("Issuer: what Entra reads to validate the JWT-SVID", `
        <p class="hint">A storage static website with Microsoft's DNS name and certificate. SPIRE publishes only public keys here; the
          key whose <code>kid</code> matches the JWT-SVID's header signed it. Entries without a <code>kid</code> are SPIRE's X.509 authorities.</p>
        <h3><a href="${esc(data.discoveryUrl)}" target="_blank" rel="noopener">${esc(data.discoveryUrl)}</a></h3>
        <pre class="json">${esc(pretty(data.discovery))}</pre>
        <h3><a href="${esc(data.jwksUri)}" target="_blank" rel="noopener">${esc(data.jwksUri)}</a></h3>
        <pre class="json">${esc(pretty(data.keys))}</pre>`);
    } catch (err) { setStatus(`Issuer: ${err.message}`); }
    finally { setBusy(false); }
  });

  // ---------------------------------------------------------------------------
  // Start
  // ---------------------------------------------------------------------------
  (async () => {
    try { info = await (await fetch("/api/spiffe/info")).json(); } catch { return; }
    if (!info.deployed || !info.configured) {
      el("spf-commands").textContent = info.deployCommands.join("\n");
      el("spf-missing").hidden = false;
      return;
    }
    el("spf-main").hidden = false;
    el("spf-blueprint").textContent = `POC Claims OnPrem Blueprint · ${info.onPremBlueprintClientId}`;
    if (info.blueprintCredentialsUrl) el("spf-blueprint-link").href = info.blueprintCredentialsUrl;
    el("spf-agent").textContent = `POC Claims OnPrem Agent · ${info.onPremAgentIdentityClientId} · Claims.Analyze.All`;
    el("spf-spiffe-id").textContent = info.spiffeId;
    el("spf-issuer-url").textContent = info.issuerUrl;
    el("spf-api").textContent = `${info.claimsApiUrl} (hosted Claims API, App Service, via the PDP)`;
    el("spf-alias").textContent = info.trustDomain && info.role ? `spiffe://${info.trustDomain}/nodes/${info.role}` : "—";
    const pick = el("spf-host-pick");
    pick.innerHTML = (info.hosts || []).map((h) => `<option value="${h.number}">${esc(h.name)}</option>`).join("")
      || `<option value="1">onprem1</option>`;
    el("spf-cmp-azp-shared").textContent = info.sharedAgentIdentityClientId || "—";
    el("spf-cmp-bp-shared").textContent = info.sharedBlueprintClientId || "—";
  })();
})();
