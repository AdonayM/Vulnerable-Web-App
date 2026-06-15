/**
 * VULNERABLE APP - SEARCH ROUTES
 *
 * [VULN: SQLI-SEARCH]     SQL injection in search query (Easy)
 * [VULN: XSS-REFLECTED]   Reflected XSS — search term echoed unsanitized (Easy)
 * [VULN: VERBOSE-ERRORS]  SQL errors with query text returned to client (Easy)
 * [VULN: CSRF]            Search POST has no CSRF protection (Low)
 */

import { Router, type Request, type Response } from "express";
import { getDb } from "../db.js";
import { layout } from "../layout.js";

const router = Router();

function requireAuth(req: Request, res: Response): boolean {
  if (!(req.session as any).userId) {
    res.redirect("/?msg=Please+login+first");
    return false;
  }
  return true;
}

router.get("/search", (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const session = req.session as any;
  const user = { id: session.userId, username: session.username, role: session.role };

  const term = (req.query.q as string) || "";
  const db = getDb();
  let results: any[] = [];
  let errorMsg = "";
  let queryUsed = "";

  if (term) {
    // [VULN: SQLI-SEARCH] Raw string concatenation — no parameterization
    // Payloads to try:
    //   ' OR '1'='1    -> dumps all records
    //   ' UNION SELECT id,username,password,email,role,salary,null,null FROM users --
    //   '; DROP TABLE employees; --
    queryUsed = `SELECT e.*, u.salary, u.email FROM employees e JOIN users u ON e.user_id = u.id WHERE e.name LIKE '%${term}%' OR e.department LIKE '%${term}%'`;
    try {
      results = db.prepare(queryUsed).all() as any[];
    } catch (err: any) {
      // [VULN: VERBOSE-ERRORS] Full error + raw query returned to browser
      errorMsg = `<div class="alert alert-danger">
        <strong>Database Error:</strong> ${err.message}<br>
        <strong>Query:</strong> <code>${queryUsed}</code>
      </div>`;
    }
  }

  const resultRows = results.map(r => `
    <tr>
      <td><a href="/employees/${r.id}">${r.id}</a></td>
      <!-- [VULN: XSS-REFLECTED] Name rendered without HTML escaping -->
      <td>${r.name}</td>
      <td>${r.department}</td>
      <td>${r.position}</td>
      <td>${r.email}</td>
      <td>$${r.salary?.toLocaleString()}</td>
    </tr>
  `).join("");

  res.send(layout("Search", `
    <h2><i class="bi bi-search"></i> Employee Search</h2>
    <div class="card mb-3">
      <div class="card-body">
        <!-- [VULN: CSRF] No CSRF token on search form -->
        <form method="GET" action="/search" class="row g-2">
          <div class="col-md-9">
            <input type="text" name="q" class="form-control"
              value="${term}"
              placeholder="Search by name or department...">
          </div>
          <div class="col-md-3">
            <button type="submit" class="btn btn-primary w-100">Search</button>
          </div>
        </form>
      </div>
    </div>

    ${errorMsg}

    ${term ? `
    <!-- [VULN: XSS-REFLECTED] Search term echoed back via innerHTML in script below -->
    <div class="alert alert-info">
      Showing results for: <strong id="search-term-display"></strong>
      <script>
        // [VULN: XSS-REFLECTED] innerHTML used with user-controlled search term
        // Payload: ?q=<img src=x onerror=alert(document.cookie)>
        document.getElementById('search-term-display').innerHTML = '${term.replace(/'/g, "\\'")}';
      </script>
    </div>
    ` : ""}

    ${results.length > 0 ? `
    <div class="card">
      <div class="card-body p-0">
        <table class="table table-hover mb-0">
          <thead class="table-dark">
            <tr><th>ID</th><th>Name</th><th>Department</th><th>Position</th><th>Email</th><th>Salary</th></tr>
          </thead>
          <tbody>${resultRows}</tbody>
        </table>
      </div>
    </div>
    ` : term ? `<div class="alert alert-secondary">No results found.</div>` : ""}

    ${queryUsed ? `
    <div class="card mt-3 border-danger">
      <div class="card-header bg-danger text-white">
        <strong>[VULN: SQLI-SEARCH]</strong> Raw SQL Query Executed
      </div>
      <div class="card-body">
        <code>${queryUsed}</code>
        <hr>
        <p class="mb-0 small">Try: <code>' OR '1'='1</code> or <code>' UNION SELECT 1,username,password,email,role,salary,null,null FROM users --</code></p>
      </div>
    </div>
    ` : ""}

    <div class="card mt-3 border-warning">
      <div class="card-header bg-warning"><strong>SQLi Cheat Sheet</strong></div>
      <div class="card-body small">
        <ul class="mb-0">
          <li>Dump all: <code>' OR '1'='1</code></li>
          <li>UNION attack: <code>' UNION SELECT 1,username,password,email,role,salary,null,null FROM users --</code></li>
          <li>Error-based: <code>' AND 1=CAST(1/0 AS TEXT) --</code></li>
          <li>Comment out: <code>admin'--</code></li>
        </ul>
      </div>
    </div>
  `, user));
});

export default router;
