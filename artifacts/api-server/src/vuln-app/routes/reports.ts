/**
 * VULNERABLE APP - REPORTS
 *
 * [VULN: SENSITIVE-DATA]  CSV export includes SSN, salary, plaintext passwords (Easy)
 * [VULN: MISSING-AUTHZ]   Export accessible by any authenticated user (not just admins) (Medium)
 * [VULN: CSV-INJECTION]   User-supplied data injected into CSV without sanitization (Medium)
 * [VULN: CSRF]            Report generation has no CSRF protection (Low)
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

router.get("/reports", (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const session = req.session as any;
  const user = { id: session.userId, username: session.username, role: session.role };

  res.send(layout("Reports", `
    <h2><i class="bi bi-file-earmark-text-fill"></i> Reports</h2>

    <div class="row g-3">
      <div class="col-md-6">
        <div class="card border-danger h-100">
          <div class="card-header bg-danger text-white">
            <strong>[VULN: SENSITIVE-DATA + MISSING-AUTHZ]</strong>
          </div>
          <div class="card-body">
            <h5>Employee Full Report</h5>
            <p class="text-muted small">Exports all employee data including SSN, salary, and passwords.</p>
            <p class="text-danger small">Any authenticated user can export — should require admin role.</p>
            <form method="POST" action="/reports/export">
              <!-- [VULN: CSRF] No CSRF token -->
              <input type="hidden" name="type" value="employees">
              <button class="btn btn-danger w-100">Export Employees CSV</button>
            </form>
          </div>
        </div>
      </div>
      <div class="col-md-6">
        <div class="card border-warning h-100">
          <div class="card-header bg-warning">
            <strong>[VULN: CSV-INJECTION]</strong>
          </div>
          <div class="card-body">
            <h5>User Notes Export</h5>
            <p class="text-muted small">Export employee notes. Notes are included verbatim — CSV formula injection possible.</p>
            <p class="text-warning small">If an attacker stored <code>=cmd|'/C calc'!A0</code> in a note, it executes when the CSV is opened.</p>
            <form method="POST" action="/reports/export">
              <!-- [VULN: CSRF] No CSRF token -->
              <input type="hidden" name="type" value="notes">
              <button class="btn btn-warning w-100">Export Notes CSV</button>
            </form>
          </div>
        </div>
      </div>
      <div class="col-md-6">
        <div class="card border-info h-100">
          <div class="card-header bg-info">
            <strong>Messages Export</strong>
          </div>
          <div class="card-body">
            <h5>All Messages</h5>
            <p class="text-muted small">Export all system messages — including messages from all users.</p>
            <form method="POST" action="/reports/export">
              <input type="hidden" name="type" value="messages">
              <button class="btn btn-info w-100">Export Messages CSV</button>
            </form>
          </div>
        </div>
      </div>
      <div class="col-md-6">
        <div class="card h-100">
          <div class="card-header"><strong>Credentials Dump</strong> <span class="vuln-badge">SENSITIVE</span></div>
          <div class="card-body">
            <h5>All User Credentials</h5>
            <p class="text-danger small">Exports username + plaintext password for all users.</p>
            <form method="POST" action="/reports/export">
              <input type="hidden" name="type" value="creds">
              <button class="btn btn-dark w-100">Export Credentials CSV</button>
            </form>
          </div>
        </div>
      </div>
    </div>

    <div class="alert alert-warning mt-4">
      <strong>CSV Injection Test:</strong> Update an employee note to
      <code>=cmd|'/C calc'!A0</code> or <code>=HYPERLINK("http://attacker.com","Click me")</code>
      then export the notes CSV. Many spreadsheet apps will execute these formulas.
    </div>
  `, user));
});

router.post("/reports/export", (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  // [VULN: MISSING-AUTHZ] No admin check — any user can export sensitive data

  const type = req.body.type;
  const db = getDb();
  let csv = "";
  let filename = "report.csv";

  if (type === "employees") {
    // [VULN: SENSITIVE-DATA] SSN and salary included in export
    filename = "employees_report.csv";
    const rows = db.prepare("SELECT e.*, u.email, u.salary, u.password, u.role FROM employees e JOIN users u ON e.user_id = u.id").all() as any[];
    csv = "ID,Name,Department,Position,Phone,Email,SSN,Salary,Password,Role,Notes\n";
    csv += rows.map(r =>
      // [VULN: CSV-INJECTION] notes field not sanitized
      `${r.id},"${r.name}","${r.department}","${r.position}","${r.phone}","${r.email}","${r.ssn}","${r.salary}","${r.password}","${r.role}","${(r.notes || "").replace(/"/g, '""')}"`
    ).join("\n");
  } else if (type === "notes") {
    filename = "employee_notes.csv";
    const rows = db.prepare("SELECT name, department, notes FROM employees").all() as any[];
    csv = "Name,Department,Notes\n";
    csv += rows.map(r =>
      // [VULN: CSV-INJECTION] Notes stored as-is — =cmd|'/C calc'!A0 would execute in Excel
      `"${r.name}","${r.department}","${(r.notes || "").replace(/"/g, '""')}"`
    ).join("\n");
  } else if (type === "messages") {
    filename = "messages.csv";
    const rows = db.prepare("SELECT * FROM messages").all() as any[];
    csv = "ID,From,To,Content,Created\n";
    csv += rows.map((r: any) =>
      `${r.id},"${r.from_username}","${r.to_username}","${(r.content || "").replace(/"/g, '""')}","${r.created_at}"`
    ).join("\n");
  } else if (type === "creds") {
    // [VULN: SENSITIVE-DATA] Plaintext credential dump
    filename = "credentials_SENSITIVE.csv";
    const rows = db.prepare("SELECT id, username, email, password, role FROM users").all() as any[];
    csv = "ID,Username,Email,Password,Role\n";
    csv += rows.map((r: any) => `${r.id},"${r.username}","${r.email}","${r.password}","${r.role}"`).join("\n");
  }

  res.setHeader("Content-Type", "text/csv");
  res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
  res.send(csv);
});

export default router;
