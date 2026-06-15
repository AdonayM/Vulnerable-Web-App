/**
 * VULNERABLE APP - ADMIN PANEL ROUTES
 *
 * [VULN: FORCED-BROWSE]   Admin pages accessible by any authenticated user (Medium)
 * [VULN: MISSING-AUTHZ]   Role check easily bypassed or absent (Medium)
 * [VULN: PARAM-TAMPER]    Role updated via POST parameter without validation (Easy)
 * [VULN: PRIV-ESC]        Regular user can escalate to admin role (Medium)
 * [VULN: CSRF]            Admin actions have no CSRF protection (Medium)
 * [VULN: SENSITIVE-DATA]  Admin panel exposes all user passwords (Easy)
 */

import { Router, type Request, type Response } from "express";
import { getDb } from "../db.js";
import { layout } from "../layout.js";

const router = Router();

function weakAdminCheck(req: Request, res: Response): boolean {
  const session = req.session as any;
  // [VULN: FORCED-BROWSE] Check is trivially bypassable — add ?admin=true to URL
  // [VULN: MISSING-AUTHZ] Role check missing entirely on some sub-routes
  if (!session.userId) {
    res.redirect("/?msg=Please+login+first");
    return false;
  }
  if (session.role !== "admin" && req.query.admin !== "true") {
    res.send(layout("Access Denied", `
      <div class="alert alert-danger">
        <h4>Access Denied</h4>
        <p>This area requires admin privileges.</p>
        <p><strong>Lab Hint:</strong> Try appending <code>?admin=true</code> to the URL to bypass this check.</p>
        <a href="/dashboard" class="btn btn-secondary">Back</a>
      </div>
    `, { id: session.userId, username: session.username, role: session.role }));
    return false;
  }
  return true;
}

// ─── ADMIN DASHBOARD ─────────────────────────────────────────────────────────

router.get("/admin", (req: Request, res: Response) => {
  if (!weakAdminCheck(req, res)) return;
  const session = req.session as any;
  const user = { id: session.userId, username: session.username, role: session.role };
  const db = getDb();
  const userCount = (db.prepare("SELECT COUNT(*) as c FROM users").get() as any).c;
  const empCount = (db.prepare("SELECT COUNT(*) as c FROM employees").get() as any).c;
  const msgCount = (db.prepare("SELECT COUNT(*) as c FROM messages").get() as any).c;

  res.send(layout("Admin Panel", `
    <div class="d-flex justify-content-between mb-4">
      <h2><i class="bi bi-shield-lock-fill text-warning"></i> Admin Panel</h2>
      <span class="badge bg-danger align-self-center">[VULN: FORCED-BROWSE] Bypass: ?admin=true</span>
    </div>
    <div class="row g-3 mb-4">
      <div class="col-md-3">
        <div class="card text-white bg-primary">
          <div class="card-body text-center"><h2>${userCount}</h2><p>Total Users</p></div>
        </div>
      </div>
      <div class="col-md-3">
        <div class="card text-white bg-success">
          <div class="card-body text-center"><h2>${empCount}</h2><p>Employees</p></div>
        </div>
      </div>
      <div class="col-md-3">
        <div class="card text-white bg-info">
          <div class="card-body text-center"><h2>${msgCount}</h2><p>Messages</p></div>
        </div>
      </div>
      <div class="col-md-3">
        <div class="card text-white bg-warning">
          <div class="card-body text-center"><h2>3</h2><p>Active Sessions</p></div>
        </div>
      </div>
    </div>
    <div class="row g-3">
      <div class="col-md-4">
        <a href="/admin/users" class="card text-decoration-none text-dark h-100">
          <div class="card-body"><h5><i class="bi bi-people"></i> Manage Users</h5>
          <p class="text-muted small">View all users, escalate privileges, reset passwords</p></div>
        </a>
      </div>
      <div class="col-md-4">
        <a href="/admin/logs" class="card text-decoration-none text-dark h-100">
          <div class="card-body"><h5><i class="bi bi-journal-text"></i> System Logs</h5>
          <p class="text-muted small">View application logs and audit trail</p></div>
        </a>
      </div>
      <div class="col-md-4">
        <a href="/api/debug/users" class="card text-decoration-none text-dark h-100">
          <div class="card-body"><h5><i class="bi bi-bug"></i> Debug Endpoint</h5>
          <p class="text-muted small">Raw user dump — no auth required on /api/debug/users</p></div>
        </a>
      </div>
    </div>
  `, user));
});

// ─── USER MANAGEMENT ─────────────────────────────────────────────────────────

router.get("/admin/users", (req: Request, res: Response) => {
  // [VULN: MISSING-AUTHZ] Sub-route has NO role check at all — just needs to be logged in
  const session = req.session as any;
  if (!session.userId) return res.redirect("/?msg=Login+required");
  const user = { id: session.userId, username: session.username, role: session.role };

  const db = getDb();
  // [VULN: SENSITIVE-DATA] All user data including plaintext passwords exposed
  const users = db.prepare("SELECT * FROM users").all() as any[];

  const rows = users.map(u => `
    <tr>
      <td>${u.id}</td>
      <td>${u.username}</td>
      <td>${u.email}</td>
      <td>${u.department}</td>
      <!-- [VULN: SENSITIVE-DATA] Plaintext passwords displayed -->
      <td><code class="text-danger">${u.password}</code></td>
      <td>
        <form method="POST" action="/admin/users/${u.id}/role" style="display:inline">
          <!-- [VULN: CSRF] No CSRF token -->
          <!-- [VULN: PARAM-TAMPER] Role set directly from POST body -->
          <select name="role" class="form-select form-select-sm d-inline w-auto">
            <option ${u.role === "user" ? "selected" : ""}>user</option>
            <option ${u.role === "manager" ? "selected" : ""}>manager</option>
            <option ${u.role === "admin" ? "selected" : ""}>admin</option>
          </select>
          <button class="btn btn-sm btn-warning">Set</button>
        </form>
      </td>
    </tr>
  `).join("");

  res.send(layout("User Management", `
    <div class="d-flex justify-content-between mb-3">
      <h2>User Management</h2>
      <span class="badge bg-danger align-self-center">[VULN: MISSING-AUTHZ] No admin role check on this sub-route</span>
    </div>
    <div class="card">
      <div class="card-body p-0">
        <table class="table table-sm mb-0">
          <thead class="table-dark">
            <tr><th>ID</th><th>Username</th><th>Email</th><th>Dept</th><th>Password <span class="vuln-badge">PLAINTEXT</span></th><th>Role</th></tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>
    <div class="alert alert-warning mt-3">
      <strong>Priv-Esc Lab:</strong> As a regular user, navigate to <code>/admin/users</code> directly.
      You can promote yourself to admin by submitting your own user ID.
    </div>
  `, user));
});

// ─── CHANGE ROLE ─────────────────────────────────────────────────────────────

router.post("/admin/users/:id/role", (req: Request, res: Response) => {
  // [VULN: MISSING-AUTHZ] No role check — any logged-in user can change any role
  // [VULN: PARAM-TAMPER] role value comes directly from user-controlled POST body
  // [VULN: PRIV-ESC] Regular user can set their own role to 'admin'
  // [VULN: CSRF] No CSRF protection
  const session = req.session as any;
  if (!session.userId) return res.redirect("/");

  const db = getDb();
  db.prepare("UPDATE users SET role = ? WHERE id = ?").run(req.body.role, req.params.id as string);

  // Update session if user changed their own role
  if (parseInt(req.params.id as string) === session.userId) {
    session.role = req.body.role;
  }

  res.redirect("/admin/users");
});

// ─── SYSTEM LOGS ─────────────────────────────────────────────────────────────

router.get("/admin/logs", (req: Request, res: Response) => {
  // [VULN: MISSING-AUTHZ] No role check
  const session = req.session as any;
  if (!session.userId) return res.redirect("/");
  const user = { id: session.userId, username: session.username, role: session.role };

  res.send(layout("System Logs", `
    <h2>System Logs</h2>
    <div class="alert alert-warning">[VULN: MISSING-AUTHZ] No admin check on this page either.</div>
    <div class="card">
      <div class="card-body">
        <pre class="bg-dark text-success p-3 rounded" style="height:300px;overflow:auto">
[2024-01-15 09:00:01] INFO  Server started on port 5000
[2024-01-15 09:00:05] INFO  Database initialized: /home/runner/workspace/vulnapp.db
[2024-01-15 09:01:22] INFO  Login: admin (success) from 192.168.1.100
[2024-01-15 09:05:13] INFO  Login: john.doe (success) from 192.168.1.101
[2024-01-15 09:07:44] WARN  Failed login for user 'administrator' from 10.0.0.5
[2024-01-15 09:08:01] INFO  File upload: shell.php by john.doe
[2024-01-15 09:08:15] WARN  Command executed: ping -c 1 127.0.0.1;id by admin
[2024-01-15 09:09:33] INFO  Password reset for user ID 2 (john.doe)
[2024-01-15 09:12:55] WARN  SQLi attempt detected in search: ' OR '1'='1
[2024-01-15 09:15:00] INFO  Export: employees_report.csv by alice.hr
[2024-01-15 09:20:44] INFO  DB Backup accessed: /backup/database.bak
[2024-01-15 09:25:11] INFO  Config accessed: /config
        </pre>
      </div>
    </div>
  `, user));
});

// ─── DEBUG API ────────────────────────────────────────────────────────────────

// [VULN: MISSING-AUTHZ] Debug endpoint with no authentication whatsoever
// [VULN: SENSITIVE-DATA] Returns all user data including plaintext passwords
router.get("/api/debug/users", (req: Request, res: Response) => {
  const db = getDb();
  const users = db.prepare("SELECT * FROM users").all();
  res.json({
    warning: "VULNERABLE: No authentication required on this endpoint",
    vulnerability: "MISSING-AUTHZ + SENSITIVE-DATA",
    users,
  });
});

export default router;
