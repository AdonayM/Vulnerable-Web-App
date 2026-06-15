/**
 * VULNERABLE APP - EMPLOYEE ROUTES
 *
 * [VULN: IDOR]            Access any employee record by ID without ownership check (Easy)
 * [VULN: MISSING-AUTHZ]   Some endpoints accessible without login (Medium)
 * [VULN: SENSITIVE-DATA]  SSN and salary returned in API responses (Easy)
 * [VULN: CSRF]            Profile update has no CSRF protection (Medium)
 * [VULN: XSS-STORED]      Employee notes rendered without sanitization (Medium)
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

// ─── EMPLOYEE DIRECTORY ──────────────────────────────────────────────────────

router.get("/employees", (req: Request, res: Response) => {
  // [VULN: MISSING-AUTHZ] No authentication check — anyone can view directory
  const db = getDb();
  const employees = db.prepare("SELECT e.*, u.email, u.salary FROM employees e JOIN users u ON e.user_id = u.id").all() as any[];

  const user = (req.session as any).userId
    ? { id: (req.session as any).userId, username: (req.session as any).username, role: (req.session as any).role }
    : null;

  const rows = employees.map(e => `
    <tr>
      <td>${e.id}</td>
      <td><a href="/employees/${e.id}">${e.name}</a></td>
      <td>${e.department}</td>
      <td>${e.position}</td>
      <td>${e.phone}</td>
      <td><a href="/employees/${e.id}" class="btn btn-sm btn-outline-primary">View</a></td>
    </tr>
  `).join("");

  res.send(layout("Employee Directory", `
    <div class="d-flex justify-content-between align-items-center mb-3">
      <h2><i class="bi bi-people-fill"></i> Employee Directory</h2>
      <span class="badge bg-warning text-dark">
        [VULN: MISSING-AUTHZ] No auth check on this page
      </span>
    </div>
    <div class="card">
      <div class="card-body p-0">
        <table class="table table-hover mb-0">
          <thead class="table-dark">
            <tr><th>ID</th><th>Name</th><th>Dept</th><th>Position</th><th>Phone</th><th>Action</th></tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>
    <div class="alert alert-warning mt-3">
      <strong>Lab Note:</strong> Try accessing <code>/employees/1</code> (admin profile) while logged in as a regular user.
      IDs are sequential — enumerate all records.
    </div>
  `, user));
});

// ─── EMPLOYEE PROFILE ────────────────────────────────────────────────────────

router.get("/employees/:id", (req: Request, res: Response): void => {
  if (!requireAuth(req, res)) return;

  const db = getDb();
  const sessionUser = { id: (req.session as any).userId, username: (req.session as any).username, role: (req.session as any).role };

  // [VULN: IDOR] No ownership check — any logged-in user can view any profile
  // e.g. employee ID 1 = admin profile with sensitive notes
  const employee = db.prepare(
    "SELECT e.*, u.email, u.salary, u.role as user_role FROM employees e JOIN users u ON e.user_id = u.id WHERE e.id = ?"
  ).get(req.params.id) as any;

  if (!employee) {
    res.send(layout("Not Found", `<div class="alert alert-danger">Employee #${req.params.id} not found.</div>`, sessionUser)); return;
  }

  // [VULN: XSS-STORED] Notes rendered directly without sanitization
  // Try updating notes to: <script>alert(document.cookie)</script>
  const isOwner = employee.user_id === sessionUser.id;

  res.send(layout(`Profile: ${employee.name}`, `
    <div class="row">
      <div class="col-md-4">
        <div class="card">
          <div class="card-body text-center">
            <div class="rounded-circle bg-secondary d-inline-flex align-items-center justify-content-center mb-3"
                 style="width:80px;height:80px;font-size:2rem;color:white">
              ${employee.name.charAt(0).toUpperCase()}
            </div>
            <h4>${employee.name}</h4>
            <p class="text-muted">${employee.position}</p>
            <span class="badge bg-primary">${employee.department}</span>
          </div>
        </div>
        <div class="card mt-3">
          <div class="card-header"><strong>Contact</strong></div>
          <div class="card-body">
            <p><i class="bi bi-telephone"></i> ${employee.phone}</p>
            <p><i class="bi bi-envelope"></i> ${employee.email}</p>
          </div>
        </div>
      </div>
      <div class="col-md-8">
        <div class="card mb-3">
          <div class="card-header d-flex justify-content-between">
            <strong>Employee Details</strong>
            ${!isOwner ? '<span class="badge bg-danger">IDOR: Viewing another user\'s record</span>' : '<span class="badge bg-success">Your own record</span>'}
          </div>
          <div class="card-body">
            <table class="table">
              <tr><th>Employee ID</th><td>${employee.id}</td></tr>
              <tr><th>Department</th><td>${employee.department}</td></tr>
              <tr><th>Role</th><td>${employee.user_role}</td></tr>
              <!-- [VULN: SENSITIVE-DATA] SSN and salary exposed to any authenticated user -->
              <tr><th>SSN <span class="vuln-badge">SENSITIVE</span></th><td>${employee.ssn}</td></tr>
              <tr><th>Salary <span class="vuln-badge">SENSITIVE</span></th><td>$${employee.salary?.toLocaleString()}</td></tr>
            </table>
          </div>
        </div>
        <div class="card">
          <div class="card-header"><strong>Notes</strong> <span class="vuln-badge">XSS-STORED</span></div>
          <div class="card-body">
            <!-- [VULN: XSS-STORED] Notes rendered unsanitized -->
            <div id="employee-notes">${employee.notes || "No notes."}</div>
          </div>
        </div>
        <div class="card mt-3">
          <div class="card-header"><strong>Update Notes</strong></div>
          <div class="card-body">
            <!-- [VULN: CSRF] No CSRF protection -->
            <!-- [VULN: MISSING-AUTHZ] Any user can update any employee's notes -->
            <form method="POST" action="/employees/${employee.id}/update">
              <div class="mb-2">
                <textarea name="notes" class="form-control" rows="3"
                  placeholder="Try: &lt;script&gt;alert(document.cookie)&lt;/script&gt;">${employee.notes || ""}</textarea>
              </div>
              <button type="submit" class="btn btn-sm btn-warning">Update Notes (no auth check)</button>
            </form>
          </div>
        </div>
      </div>
    </div>
    <div class="alert alert-warning mt-3">
      <strong>IDOR Lab:</strong> You are viewing employee #${employee.id}.
      Try: <a href="/employees/1">/employees/1</a>, <a href="/employees/2">/employees/2</a>, etc.
    </div>
  `, sessionUser));
});

// ─── UPDATE NOTES (IDOR + CSRF + Stored XSS) ─────────────────────────────────

router.post("/employees/:id/update", (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;

  const db = getDb();
  // [VULN: IDOR] No check that the logged-in user owns this employee record
  // [VULN: MISSING-AUTHZ] Any authenticated user can update any employee
  // [VULN: XSS-STORED] Notes stored without sanitization
  db.prepare("UPDATE employees SET notes = ? WHERE id = ?").run(req.body.notes, req.params.id);

  res.redirect(`/employees/${req.params.id}`);
});

// ─── MY PROFILE ──────────────────────────────────────────────────────────────

router.get("/profile", (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const sessionUser = { id: (req.session as any).userId, username: (req.session as any).username, role: (req.session as any).role };
  const db = getDb();
  const user = db.prepare("SELECT * FROM users WHERE id = ?").get(sessionUser.id) as any;
  // [VULN: SENSITIVE-DATA] Shows password in plaintext on profile page
  res.send(layout("My Profile", `
    <div class="row justify-content-center">
      <div class="col-md-6">
        <div class="card">
          <div class="card-header"><strong>My Profile</strong></div>
          <div class="card-body">
            <table class="table">
              <tr><th>Username</th><td>${user.username}</td></tr>
              <tr><th>Email</th><td>${user.email}</td></tr>
              <tr><th>Role</th><td>${user.role}</td></tr>
              <tr><th>Department</th><td>${user.department}</td></tr>
              <tr><th>Salary</th><td>$${user.salary?.toLocaleString()}</td></tr>
              <!-- [VULN: SENSITIVE-DATA] Plaintext password shown to user -->
              <tr class="table-danger"><th>Password <span class="vuln-badge">PLAINTEXT</span></th><td>${user.password}</td></tr>
            </table>
          </div>
        </div>
      </div>
    </div>
  `, sessionUser));
});

export default router;
