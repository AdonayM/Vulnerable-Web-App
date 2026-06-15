/**
 * VULNERABLE APP - DIAGNOSTICS + INJECTION ROUTES
 *
 * [VULN: CMDI]    Command injection via ping/nslookup feature (Hard)
 * [VULN: SSTI]    Server-side template injection via custom template engine (Hard)
 * [VULN: LDAPI]   LDAP injection simulation (Medium)
 * [VULN: SSRF]    Server-Side Request Forgery via URL fetch feature (Hard)
 * [VULN: CSRF]    All diagnostic actions have no CSRF protection (Medium)
 * [VULN: VERBOSE-ERRORS] Stack traces returned in responses (Easy)
 */

import { Router, type Request, type Response } from "express";
import { exec } from "node:child_process";
import { layout } from "../layout.js";

const router = Router();

function requireAuth(req: Request, res: Response): boolean {
  if (!(req.session as any).userId) {
    res.redirect("/?msg=Please+login+first");
    return false;
  }
  return true;
}

// ─── DIAGNOSTICS PAGE ────────────────────────────────────────────────────────

router.get("/diagnostics", (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const session = req.session as any;
  const user = { id: session.userId, username: session.username, role: session.role };

  res.send(layout("Diagnostics", `
    <h2><i class="bi bi-tools"></i> System Diagnostics</h2>
    <p class="text-muted">Administrative tools for network diagnostics and system testing.</p>

    <div class="row g-4">

      <!-- COMMAND INJECTION -->
      <div class="col-md-6">
        <div class="card border-danger h-100">
          <div class="card-header bg-danger text-white">
            <strong>[VULN: CMDI]</strong> Network Ping Tool
          </div>
          <div class="card-body">
            <p class="small">Ping a host to test connectivity.</p>
            <form method="POST" action="/diagnostics/ping">
              <!-- [VULN: CSRF] No CSRF token -->
              <div class="mb-2">
                <input type="text" name="host" class="form-control"
                  placeholder="e.g. 127.0.0.1" value="">
                <div class="form-text text-danger">
                  Try: <code>127.0.0.1; id</code> or <code>127.0.0.1 && cat /etc/passwd</code>
                </div>
              </div>
              <button class="btn btn-danger w-100">Ping Host</button>
            </form>
          </div>
        </div>
      </div>

      <!-- SSTI -->
      <div class="col-md-6">
        <div class="card border-danger h-100">
          <div class="card-header bg-danger text-white">
            <strong>[VULN: SSTI]</strong> Email Template Preview
          </div>
          <div class="card-body">
            <p class="small">Preview email templates with variable substitution.</p>
            <form method="POST" action="/diagnostics/template">
              <!-- [VULN: CSRF] No CSRF token -->
              <div class="mb-2">
                <textarea name="template" class="form-control font-monospace" rows="4"
                  placeholder="Hello {{username}}, your role is {{role}}">Hello {{username}}, your role is {{role}}</textarea>
                <div class="form-text text-danger">
                  Try: <code>{{constructor.constructor('return process.env')()}}</code>
                </div>
              </div>
              <button class="btn btn-danger w-100">Render Template</button>
            </form>
          </div>
        </div>
      </div>

      <!-- SSRF -->
      <div class="col-md-6">
        <div class="card border-warning h-100">
          <div class="card-header bg-warning">
            <strong>[VULN: SSRF]</strong> URL Fetch / Webhook Tester
          </div>
          <div class="card-body">
            <p class="small">Fetch a URL and display the response.</p>
            <form method="POST" action="/diagnostics/fetch">
              <!-- [VULN: CSRF] No CSRF token -->
              <div class="mb-2">
                <input type="text" name="url" class="form-control"
                  placeholder="https://example.com">
                <div class="form-text text-warning">
                  Try: <code>http://169.254.169.254/latest/meta-data/</code> (AWS metadata)<br>
                  Or: <code>file:///etc/passwd</code> or <code>http://localhost:8080/api/debug/users</code>
                </div>
              </div>
              <button class="btn btn-warning w-100">Fetch URL</button>
            </form>
          </div>
        </div>
      </div>

      <!-- LDAP SIMULATION -->
      <div class="col-md-6">
        <div class="card border-warning h-100">
          <div class="card-header bg-warning">
            <strong>[VULN: LDAPI]</strong> LDAP Directory Lookup (Simulated)
          </div>
          <div class="card-body">
            <p class="small">Look up employees in the corporate LDAP directory.</p>
            <form method="POST" action="/diagnostics/ldap">
              <!-- [VULN: CSRF] No CSRF token -->
              <div class="mb-2">
                <input type="text" name="username" class="form-control" placeholder="john.doe">
                <div class="form-text text-warning">
                  Try: <code>*)(uid=*))(|(uid=*</code> (LDAP injection) or <code>admin)(&amp;</code>
                </div>
              </div>
              <button class="btn btn-warning w-100">Lookup User</button>
            </form>
          </div>
        </div>
      </div>

    </div>
  `, user));
});

// ─── COMMAND INJECTION ────────────────────────────────────────────────────────

router.post("/diagnostics/ping", (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const session = req.session as any;
  const user = { id: session.userId, username: session.username, role: session.role };
  const host = req.body.host || "";

  // [VULN: CMDI] User input directly concatenated into shell command
  // Payload: 127.0.0.1; id
  // Payload: 127.0.0.1 && cat /etc/passwd
  // Payload: 127.0.0.1 | ls /
  // Payload: $(id)
  const command = `ping -c 2 ${host}`;

  exec(command, { timeout: 5000 }, (error, stdout, stderr) => {
    const output = stdout + stderr + (error ? `\nError: ${error.message}` : "");
    res.send(layout("Ping Result", `
      <h3>Ping Result</h3>
      <div class="alert alert-danger small mb-2">
        <strong>[VULN: CMDI]</strong> Command executed: <code>${command}</code>
      </div>
      <pre class="bg-dark text-success p-3 rounded">${output || "(no output)"}</pre>
      <a href="/diagnostics" class="btn btn-secondary">Back</a>
    `, user));
  });
});

// ─── SERVER-SIDE TEMPLATE INJECTION ──────────────────────────────────────────

router.post("/diagnostics/template", (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const session = req.session as any;
  const user = { id: session.userId, username: session.username, role: session.role };
  const template = req.body.template || "";

  // [VULN: SSTI] Template expressions evaluated using Function constructor
  // This allows arbitrary code execution via:
  //   {{constructor.constructor('return process.env')()}}
  //   {{constructor.constructor('return require("child_process").execSync("id").toString()')()}}
  const context = {
    username: session.username,
    role: session.role,
    date: new Date().toISOString(),
  };

  function renderTemplate(tmpl: string, ctx: Record<string, unknown>): string {
    return tmpl.replace(/\{\{(.+?)\}\}/g, (_match: string, expr: string) => {
      try {
        // [VULN: SSTI] Arbitrary expression evaluated — NEVER do this in production
        const fn = new Function(...Object.keys(ctx), `return ${expr.trim()}`);
        const result = fn(...Object.values(ctx));
        return String(result);
      } catch (e: any) {
        return `[Error: ${e.message}]`;
      }
    });
  }

  let rendered = "";
  try {
    rendered = renderTemplate(template, context);
  } catch (e: any) {
    // [VULN: VERBOSE-ERRORS] Stack trace in response
    rendered = `Error: ${e.stack}`;
  }

  res.send(layout("Template Result", `
    <h3>Template Rendered</h3>
    <div class="alert alert-danger small mb-2">
      <strong>[VULN: SSTI]</strong> Template expressions evaluated via <code>new Function()</code> — arbitrary JS execution possible
    </div>
    <div class="row">
      <div class="col-md-6">
        <div class="card">
          <div class="card-header">Input Template</div>
          <div class="card-body"><pre class="mb-0">${template.replace(/</g, "&lt;")}</pre></div>
        </div>
      </div>
      <div class="col-md-6">
        <div class="card border-danger">
          <div class="card-header bg-danger text-white">Rendered Output</div>
          <div class="card-body"><pre class="mb-0 text-break">${String(rendered).replace(/</g, "&lt;")}</pre></div>
        </div>
      </div>
    </div>
    <div class="card mt-3 border-warning">
      <div class="card-header bg-warning">Payloads to Try</div>
      <div class="card-body small">
        <ul class="mb-0">
          <li><code>{"{{constructor.constructor('return process.env')()"}}}</code></li>
          <li><code>{"{{constructor.constructor('return process.version')()"}}}</code></li>
          <li><code>{"{{constructor.constructor('return Object.keys(process.env).join(\",\")()"}}}</code></li>
        </ul>
      </div>
    </div>
    <a href="/diagnostics" class="btn btn-secondary mt-3">Back</a>
  `, user));
});

// ─── SSRF ─────────────────────────────────────────────────────────────────────

router.post("/diagnostics/fetch", async (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const session = req.session as any;
  const user = { id: session.userId, username: session.username, role: session.role };
  const url = req.body.url || "";

  // [VULN: SSRF] No URL validation — allows fetching internal services, metadata endpoints, local files
  // Payloads:
  //   http://169.254.169.254/latest/meta-data/  (AWS instance metadata)
  //   http://localhost:8080/api/debug/users       (internal API without auth)
  //   http://127.0.0.1:8080/config               (internal config)
  let responseBody = "";
  let status = 0;
  let error = "";

  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);
    const fetchRes = await fetch(url, { signal: controller.signal });
    clearTimeout(timeout);
    status = fetchRes.status;
    responseBody = await fetchRes.text();
    if (responseBody.length > 5000) responseBody = responseBody.slice(0, 5000) + "\n...(truncated)";
  } catch (e: any) {
    // [VULN: VERBOSE-ERRORS] Error details leaked to user
    error = e.message;
  }

  res.send(layout("Fetch Result", `
    <h3>URL Fetch Result</h3>
    <div class="alert alert-warning small mb-2">
      <strong>[VULN: SSRF]</strong> Server fetched: <code>${url}</code> — no URL validation performed
    </div>
    ${status ? `<div class="badge bg-${status < 400 ? "success" : "danger"} mb-2">HTTP ${status}</div>` : ""}
    ${error ? `<div class="alert alert-danger">Error: ${error}</div>` : ""}
    ${responseBody ? `<pre class="bg-dark text-success p-3 rounded" style="max-height:400px;overflow:auto">${responseBody.replace(/</g, "&lt;")}</pre>` : ""}
    <a href="/diagnostics" class="btn btn-secondary">Back</a>
  `, user));
});

// ─── LDAP INJECTION SIMULATION ────────────────────────────────────────────────

router.post("/diagnostics/ldap", (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const session = req.session as any;
  const user = { id: session.userId, username: session.username, role: session.role };
  const username = req.body.username || "";

  // [VULN: LDAPI] Username inserted directly into LDAP filter string
  // Simulated filter — in a real app this would query an LDAP server
  // Injection payload: *)(uid=*))(|(uid=*
  // This would change filter from (&(uid=INPUT)(active=true)) to (&(uid=*)(uid=*))(|(uid=*)(active=true))
  const ldapFilter = `(&(uid=${username})(active=true)(objectClass=employee))`;

  const isInjected = username.includes("*") || username.includes(")(") || username.includes("|");
  const simulatedResult = isInjected
    ? ["admin", "john.doe", "jane.smith", "bob.jones", "alice.hr", "test"]
    : username
      ? [username]
      : [];

  res.send(layout("LDAP Result", `
    <h3>LDAP Lookup Result</h3>
    <div class="alert alert-warning small mb-2">
      <strong>[VULN: LDAPI]</strong> Input inserted directly into LDAP filter string (simulated)
    </div>
    <div class="card mb-3">
      <div class="card-header">LDAP Filter Constructed</div>
      <div class="card-body">
        <code>${ldapFilter.replace(/</g, "&lt;")}</code>
        ${isInjected ? `<br><span class="badge bg-danger mt-2">⚠ Injection detected — filter modified!</span>` : ""}
      </div>
    </div>
    <div class="card">
      <div class="card-header">Simulated Results</div>
      <div class="card-body">
        ${simulatedResult.length > 0
          ? `<ul>${simulatedResult.map(u => `<li><code>${u}</code></li>`).join("")}</ul>
             ${isInjected ? "<strong>All users returned due to wildcard injection!</strong>" : ""}`
          : "<em>No results</em>"}
      </div>
    </div>
    <div class="card mt-3 border-warning">
      <div class="card-header bg-warning">Payloads to Try</div>
      <div class="card-body small">
        <ul class="mb-0">
          <li><code>*</code> — wildcard dumps all users</li>
          <li><code>*)(uid=*))(|(uid=*</code> — classic LDAP injection</li>
          <li><code>admin)(&amp;</code> — bypass additional filters</li>
          <li><code>*)(objectClass=*</code> — expand search scope</li>
        </ul>
      </div>
    </div>
    <a href="/diagnostics" class="btn btn-secondary mt-3">Back</a>
  `, user));
});

export default router;
