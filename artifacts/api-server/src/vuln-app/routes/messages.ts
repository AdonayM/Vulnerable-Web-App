/**
 * VULNERABLE APP - MESSAGES / STORED XSS
 *
 * [VULN: XSS-STORED]   Message content stored and rendered without sanitization (Medium)
 * [VULN: CSRF]         Send message form has no CSRF protection (Medium)
 * [VULN: MISSING-AUTHZ] Messages retrievable by any logged-in user via recipient param (Medium)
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

router.get("/messages", (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const session = req.session as any;
  const user = { id: session.userId, username: session.username, role: session.role };
  const db = getDb();

  // [VULN: MISSING-AUTHZ] recipient param overrides session — view anyone's inbox
  const recipient = (req.query.user as string) || session.username;
  const isOwnInbox = recipient === session.username;

  const messages = db.prepare(
    "SELECT * FROM messages WHERE to_username = ? ORDER BY created_at DESC"
  ).all(recipient) as any[];

  const msgItems = messages.map(m => `
    <div class="card mb-2 ${!isOwnInbox ? "border-danger" : ""}">
      <div class="card-header d-flex justify-content-between">
        <span><strong>From:</strong> ${m.from_username}</span>
        <small class="text-muted">${m.created_at}</small>
      </div>
      <div class="card-body">
        <!-- [VULN: XSS-STORED] innerHTML used — stored XSS payload executes here -->
        <!-- Pre-seeded payload in DB: <img src=x onerror="document.title='XSS by '+document.cookie"> -->
        <div class="message-content">${m.content}</div>
      </div>
    </div>
  `).join("") || `<div class="alert alert-secondary">No messages for ${recipient}.</div>`;

  res.send(layout("Messages", `
    <div class="d-flex justify-content-between mb-3">
      <h2><i class="bi bi-envelope-fill"></i> Messages
        ${!isOwnInbox ? `<span class="badge bg-danger">Viewing: ${recipient}'s inbox [IDOR]</span>` : ""}
      </h2>
    </div>

    <div class="row">
      <div class="col-md-8">
        <div class="alert alert-danger small">
          <strong>[VULN: XSS-STORED]</strong> Messages rendered via innerHTML without sanitization.<br>
          A pre-seeded XSS payload is in john.doe's inbox. Login as john.doe/password123 to see it trigger.
        </div>
        <h5>Inbox ${!isOwnInbox ? `(${recipient})` : ""}</h5>
        ${msgItems}
      </div>
      <div class="col-md-4">
        <div class="card">
          <div class="card-header"><strong>Send Message</strong></div>
          <div class="card-body">
            <!-- [VULN: CSRF] No CSRF token -->
            <form method="POST" action="/messages">
              <div class="mb-2">
                <label class="form-label small">To (username)</label>
                <input type="text" name="to" class="form-control form-control-sm" placeholder="john.doe">
              </div>
              <div class="mb-2">
                <label class="form-label small">Message</label>
                <textarea name="content" class="form-control form-control-sm" rows="4"
                  placeholder="Try: &lt;script&gt;alert(document.cookie)&lt;/script&gt;"></textarea>
                <div class="form-text text-danger small">HTML/JS not sanitized — stored XSS!</div>
              </div>
              <button type="submit" class="btn btn-primary btn-sm w-100">Send</button>
            </form>
          </div>
        </div>
        <div class="card mt-3 border-warning">
          <div class="card-header bg-warning">IDOR: Read other inboxes</div>
          <div class="card-body small">
            <p>Append <code>?user=admin</code> to read admin's inbox.</p>
            <div class="list-group list-group-flush">
              <a href="/messages?user=admin" class="list-group-item list-group-item-action small py-1">admin's inbox</a>
              <a href="/messages?user=john.doe" class="list-group-item list-group-item-action small py-1">john.doe's inbox (XSS)</a>
              <a href="/messages?user=alice.hr" class="list-group-item list-group-item-action small py-1">alice.hr's inbox</a>
            </div>
          </div>
        </div>
      </div>
    </div>
  `, user));
});

router.post("/messages", (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const session = req.session as any;
  const { to, content } = req.body;

  if (!to || !content) return res.redirect("/messages");

  const db = getDb();
  // [VULN: XSS-STORED] Content stored directly without sanitization
  db.prepare("INSERT INTO messages (from_username, to_username, content) VALUES (?, ?, ?)").run(
    session.username, to, content
  );

  res.redirect(`/messages?user=${to}&sent=1`);
});

export default router;
