/**
 * VULNERABLE APP - AUTHENTICATION ROUTES
 *
 * Vulnerabilities present:
 * [VULN: SQLI-LOGIN]      SQL injection in login query (Easy)
 * [VULN: USER-ENUM]       User enumeration via different error messages (Easy)
 * [VULN: SESSION-FIXATION] Session ID not regenerated after login (Medium)
 * [VULN: WEAK-PASSWORD]   No password strength enforcement on registration (Easy)
 * [VULN: WEAK-RESET]      Predictable password reset token (Medium)
 * [VULN: PLAINTEXT-PASS]  Passwords compared and stored in plaintext (Easy)
 * [VULN: CSRF]            No CSRF token on any form (Medium)
 * [VULN: DEFAULT-CREDS]   Default admin/admin123 account exists (Easy)
 */

import { Router, type Request, type Response } from "express";
import { getDb } from "../db.js";
import { layout } from "../layout.js";

const router = Router();

// ─── LOGIN ───────────────────────────────────────────────────────────────────

router.get("/", (req: Request, res: Response) => {
  if ((req.session as any).userId) return res.redirect("/dashboard");
  const msg = (req.query.msg as string) || "";
  res.send(layout("Login", `
    <div class="row justify-content-center mt-5">
      <div class="col-md-4">
        <div class="card shadow">
          <div class="card-header bg-dark text-white text-center">
            <h4 class="mb-0"><i class="bi bi-building-fill-gear"></i> Employee Portal</h4>
            <small class="text-warning">⚠ Vulnerable Lab Environment</small>
          </div>
          <div class="card-body">
            ${msg ? `<div class="alert alert-danger">${msg}</div>` : ""}
            <form method="POST" action="/login">
              <!-- [VULN: CSRF] No CSRF token -->
              <div class="mb-3">
                <label class="form-label">Username</label>
                <input type="text" name="username" class="form-control" placeholder="admin" required>
              </div>
              <div class="mb-3">
                <label class="form-label">Password</label>
                <input type="password" name="password" class="form-control" placeholder="admin123" required>
              </div>
              <button type="submit" class="btn btn-primary w-100">Login</button>
            </form>
            <hr>
            <div class="text-center small">
              <a href="/register">Create account</a> &nbsp;|&nbsp;
              <a href="/password-reset">Forgot password?</a>
            </div>
          </div>
          <div class="card-footer text-muted text-center small">
            <!-- [VULN: HTML-COMMENTS] Credentials in source -->
            <!-- Default: admin/admin123 | test/test | john.doe/password123 -->
            Try: admin/admin123
          </div>
        </div>
      </div>
    </div>
  `));
});

router.post("/login", (req: Request, res: Response) => {
  const { username, password } = req.body;
  const db = getDb();

  // [VULN: SQLI-LOGIN] Raw string interpolation — no prepared statements
  // Payload: username = ' OR '1'='1' --
  // Payload: admin'--
  const query = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
  let user: any;
  try {
    // [VULN: VERBOSE-ERRORS] Raw SQL error sent to client
    user = db.prepare(query).get();
  } catch (err: any) {
    return res.send(layout("Login", `
      <div class="row justify-content-center mt-5"><div class="col-md-6">
        <div class="alert alert-danger">
          <strong>Database Error:</strong><br>
          <code>${err.message}</code><br>
          <small>Query: <code>${query}</code></small>
        </div>
        <a href="/" class="btn btn-secondary">Back</a>
      </div></div>
    `));
  }

  if (!user) {
    // [VULN: USER-ENUM] Check if user exists first to give distinct error messages
    const existsQuery = `SELECT id FROM users WHERE username = '${username}'`;
    const exists = db.prepare(existsQuery).get();
    if (exists) {
      // Different error = confirms username exists
      return res.redirect("/?msg=Incorrect+password+for+this+account");
    }
    return res.redirect("/?msg=No+account+found+with+that+username");
  }

  // [VULN: SESSION-FIXATION] Session is NOT regenerated after login
  // Attacker sets session ID before login; it remains valid after auth
  (req.session as any).userId = user.id;
  (req.session as any).username = user.username;
  (req.session as any).role = user.role;

  res.redirect("/dashboard");
});

// ─── REGISTER ────────────────────────────────────────────────────────────────

router.get("/register", (req: Request, res: Response) => {
  res.send(layout("Register", `
    <div class="row justify-content-center mt-5">
      <div class="col-md-5">
        <div class="card shadow">
          <div class="card-header bg-dark text-white"><h5 class="mb-0">Create Account</h5></div>
          <div class="card-body">
            <!-- [VULN: CSRF] No CSRF token on registration form -->
            <form method="POST" action="/register">
              <div class="mb-3">
                <label class="form-label">Username</label>
                <input type="text" name="username" class="form-control" required>
              </div>
              <div class="mb-3">
                <label class="form-label">Email</label>
                <input type="email" name="email" class="form-control" required>
              </div>
              <div class="mb-3">
                <label class="form-label">Password</label>
                <!-- [VULN: WEAK-PASSWORD] No minlength, no complexity requirement -->
                <input type="password" name="password" class="form-control" required>
                <div class="form-text text-muted">No requirements — any password accepted.</div>
              </div>
              <div class="mb-3">
                <label class="form-label">Department</label>
                <input type="text" name="department" class="form-control">
              </div>
              <!-- [VULN: PARAM-TAMPER] Role field hidden but can be changed via DevTools/Burp -->
              <input type="hidden" name="role" value="user">
              <button type="submit" class="btn btn-success w-100">Register</button>
            </form>
          </div>
        </div>
      </div>
    </div>
  `));
});

router.post("/register", (req: Request, res: Response) => {
  const { username, email, password, department } = req.body;
  // [VULN: PARAM-TAMPER] role comes directly from POST body — attacker sets role=admin
  const role = req.body.role || "user";

  if (!username || !email || !password) {
    return res.redirect("/register?msg=All+fields+required");
  }

  // [VULN: WEAK-PASSWORD] No password strength check whatsoever — "a" is a valid password
  const db = getDb();
  try {
    // [VULN: PLAINTEXT-PASS] Password stored without hashing
    db.prepare("INSERT INTO users (username, email, password, role, department) VALUES (?, ?, ?, ?, ?)").run(
      username, email, password, role, department || "General"
    );
    const newUser = db.prepare("SELECT * FROM users WHERE username = ?").get(username) as any;
    db.prepare("INSERT OR IGNORE INTO balances (user_id, amount) VALUES (?, ?)").run(newUser.id, 1000);
    db.prepare("INSERT INTO employees (user_id, name, department, position) VALUES (?, ?, ?, ?)").run(
      newUser.id, username, department || "General", "Employee"
    );
  } catch (err: any) {
    return res.send(layout("Register", `<div class="container mt-5">
      <div class="alert alert-danger"><strong>Error:</strong> ${err.message}</div>
      <a href="/register" class="btn btn-secondary">Back</a>
    </div>`));
  }

  res.redirect("/?msg=Account+created+successfully");
});

// ─── LOGOUT ──────────────────────────────────────────────────────────────────

router.get("/logout", (req: Request, res: Response) => {
  req.session.destroy(() => res.redirect("/"));
});

// ─── PASSWORD RESET ──────────────────────────────────────────────────────────

router.get("/password-reset", (req: Request, res: Response): void => {
  const token = req.query.token as string;
  const userId = req.query.uid as string;

  if (token && userId) {
    // [VULN: WEAK-RESET] Token is just user ID + hardcoded salt — trivially brute-forced
    // [VULN: WEAK-RESET] No expiry check, token reusable forever
    const db = getDb();
    const user = db.prepare("SELECT * FROM users WHERE id = ? AND reset_token = ?").get(userId, token) as any;
    if (!user) {
      res.send(layout("Password Reset", `<div class="container mt-5">
        <div class="alert alert-danger">Invalid or expired reset token.</div>
        <a href="/password-reset" class="btn btn-secondary">Try Again</a>
      </div>`)); return;
    }
    res.send(layout("Set New Password", `
      <div class="row justify-content-center mt-5"><div class="col-md-5">
        <div class="card shadow">
          <div class="card-header bg-dark text-white"><h5 class="mb-0">Set New Password</h5></div>
          <div class="card-body">
            <form method="POST" action="/password-reset/confirm">
              <!-- [VULN: CSRF] No CSRF token -->
              <input type="hidden" name="uid" value="${userId}">
              <input type="hidden" name="token" value="${token}">
              <div class="mb-3">
                <label class="form-label">New Password</label>
                <!-- [VULN: WEAK-PASSWORD] Still no strength requirements -->
                <input type="password" name="password" class="form-control" required>
              </div>
              <button type="submit" class="btn btn-primary w-100">Reset Password</button>
            </form>
          </div>
        </div>
      </div></div>
    `)); return;
  }

  res.send(layout("Password Reset", `
    <div class="row justify-content-center mt-5"><div class="col-md-5">
      <div class="card shadow">
        <div class="card-header bg-dark text-white"><h5 class="mb-0">Reset Password</h5></div>
        <div class="card-body">
          <p class="text-muted">Enter your user ID to receive a reset link.</p>
          <form method="POST" action="/password-reset">
            <!-- [VULN: CSRF] No CSRF token -->
            <!-- [VULN: WEAK-RESET] Reset by user ID instead of email — enumerable -->
            <div class="mb-3">
              <label class="form-label">Your User ID</label>
              <input type="number" name="uid" class="form-control" placeholder="1" required>
              <div class="form-text">Hint: Admin is user ID 1</div>
            </div>
            <button type="submit" class="btn btn-warning w-100">Get Reset Link</button>
          </form>
        </div>
      </div>
    </div></div>
  `));
});

router.post("/password-reset", (req: Request, res: Response): void => {
  const uid = parseInt(req.body.uid);
  const db = getDb();
  const user = db.prepare("SELECT * FROM users WHERE id = ?").get(uid) as any;
  if (!user) {
    res.send(layout("Reset", `<div class="container mt-5">
      <div class="alert alert-danger">No user with ID ${uid}</div>
    </div>`)); return;
  }

  // [VULN: WEAK-RESET] Predictable token: userId + hardcoded string, base64-encoded
  // Attacker can generate token for any user ID without server access
  const token = Buffer.from(`${uid}:reset-salt-2024`).toString("base64");
  db.prepare("UPDATE users SET reset_token = ? WHERE id = ?").run(token, uid);

  const resetUrl = `/password-reset?uid=${uid}&token=${encodeURIComponent(token)}`;
  res.send(layout("Reset Link", `
    <div class="container mt-5">
      <div class="alert alert-success">
        Reset link (would be emailed, shown here for the lab):<br>
        <a href="${resetUrl}">${resetUrl}</a>
      </div>
      <div class="alert alert-warning">
        <strong>Vulnerability:</strong> Token is predictable: <code>base64("${uid}:reset-salt-2024")</code><br>
        Any attacker who knows a user's ID can generate their reset token offline.
      </div>
    </div>
  `));
});

router.post("/password-reset/confirm", (req: Request, res: Response) => {
  const { uid, token, password } = req.body;
  const db = getDb();
  // [VULN: WEAK-RESET] Token never invalidated after use
  const user = db.prepare("SELECT * FROM users WHERE id = ? AND reset_token = ?").get(uid, token) as any;
  if (!user) return res.redirect("/password-reset?msg=Invalid+token");
  // [VULN: PLAINTEXT-PASS] New password stored in plaintext
  db.prepare("UPDATE users SET password = ? WHERE id = ?").run(password, uid);
  res.redirect("/?msg=Password+reset+successfully");
});

export default router;
