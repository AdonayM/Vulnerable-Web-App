/**
 * VULNERABLE APP - FILE UPLOAD ROUTES
 *
 * [VULN: UPLOAD-UNRESTRICTED]  No file type validation — any file accepted (Medium)
 * [VULN: UPLOAD-EXT]           Dangerous extensions (.php, .js, .sh) accepted (Medium)
 * [VULN: DIR-LISTING]          Upload directory browsable — exposes all files (Easy)
 * [VULN: CSRF]                 Upload form has no CSRF protection (Medium)
 * [VULN: MISSING-AUTHZ]        Directory listing accessible without auth (Easy)
 */

import { Router, type Request, type Response } from "express";
import multer from "multer";
import path from "node:path";
import fs from "node:fs";
import { getDb } from "../db.js";
import { layout } from "../layout.js";

const router = Router();

const UPLOAD_DIR = path.join(process.cwd(), "uploads");

// Ensure upload directory exists
if (!fs.existsSync(UPLOAD_DIR)) {
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
}

// [VULN: UPLOAD-UNRESTRICTED] No fileFilter — accepts every file type
// [VULN: UPLOAD-EXT] .php, .sh, .exe, .js all accepted
const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
  filename: (_req, file, cb) => {
    // [VULN: UPLOAD-EXT] Original extension preserved — dangerous files keep their type
    cb(null, Date.now() + "-" + file.originalname);
  },
});

const upload = multer({
  storage,
  // [VULN: UPLOAD-UNRESTRICTED] No limits on file type or content
  // Dangerous: would accept shell.php, evil.js, malware.exe, etc.
});

function requireAuth(req: Request, res: Response): boolean {
  if (!(req.session as any).userId) {
    res.redirect("/?msg=Please+login+first");
    return false;
  }
  return true;
}

// ─── UPLOAD FORM ─────────────────────────────────────────────────────────────

router.get("/upload", (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const session = req.session as any;
  const user = { id: session.userId, username: session.username, role: session.role };
  const db = getDb();
  const files = db.prepare("SELECT * FROM files ORDER BY upload_time DESC LIMIT 10").all() as any[];

  const fileRows = files.map(f => `
    <tr>
      <td><a href="/uploads/${f.filename}" target="_blank">${f.original_name}</a></td>
      <td><code>${path.extname(f.filename)}</code></td>
      <td>${f.uploaded_by}</td>
      <td>${f.upload_time}</td>
    </tr>
  `).join("");

  res.send(layout("File Upload", `
    <h2><i class="bi bi-cloud-upload-fill"></i> File Upload</h2>
    <div class="row">
      <div class="col-md-6">
        <div class="card border-danger">
          <div class="card-header bg-danger text-white">
            <strong>[VULN: UPLOAD-UNRESTRICTED]</strong> No File Type Validation
          </div>
          <div class="card-body">
            <!-- [VULN: CSRF] No CSRF token -->
            <form method="POST" action="/upload" enctype="multipart/form-data">
              <div class="mb-3">
                <label class="form-label">Select File (any type accepted)</label>
                <input type="file" name="file" class="form-control" required>
                <div class="form-text text-danger">
                  Try uploading: shell.php, evil.js, test.sh, malware.exe
                </div>
              </div>
              <button type="submit" class="btn btn-danger w-100">Upload File</button>
            </form>
          </div>
        </div>
      </div>
      <div class="col-md-6">
        <div class="card">
          <div class="card-header"><strong>Dangerous Extensions to Try</strong></div>
          <div class="card-body small">
            <ul>
              <li><code>.php</code> — PHP web shell (RCE on PHP servers)</li>
              <li><code>.sh</code> — Shell script</li>
              <li><code>.exe</code> — Windows executable</li>
              <li><code>.html</code> — Phishing page / XSS host</li>
              <li><code>.svg</code> — SVG with embedded JavaScript</li>
              <li><code>.xml</code> — XXE attack vector</li>
              <li><code>.zip</code> — Zip bomb / path traversal</li>
              <li><code>.htaccess</code> — Apache config override</li>
            </ul>
            <p>All files stored at: <code>/uploads/[timestamp]-[filename]</code></p>
            <a href="/uploads/" class="btn btn-sm btn-outline-warning">Browse Upload Directory</a>
          </div>
        </div>
      </div>
    </div>

    ${files.length > 0 ? `
    <div class="card mt-3">
      <div class="card-header"><strong>Recent Uploads</strong></div>
      <div class="card-body p-0">
        <table class="table table-sm mb-0">
          <thead class="table-secondary">
            <tr><th>Filename</th><th>Extension</th><th>Uploaded By</th><th>Time</th></tr>
          </thead>
          <tbody>${fileRows}</tbody>
        </table>
      </div>
    </div>
    ` : ""}
  `, user));
});

// ─── HANDLE UPLOAD ────────────────────────────────────────────────────────────

router.post("/upload", upload.single("file"), (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const session = req.session as any;

  if (!req.file) {
    return res.redirect("/upload?msg=No+file+selected");
  }

  const db = getDb();
  // [VULN: UPLOAD-UNRESTRICTED] File saved without any type checking
  db.prepare("INSERT INTO files (filename, original_name, uploaded_by) VALUES (?, ?, ?)").run(
    req.file.filename,
    req.file.originalname,
    session.username
  );

  const ext = path.extname(req.file.originalname).toLowerCase();
  const dangerous = [".php", ".sh", ".exe", ".bat", ".cmd", ".ps1", ".py", ".rb", ".pl"];
  const isDangerous = dangerous.includes(ext);

  const user = { id: session.userId, username: session.username, role: session.role };
  res.send(layout("Upload Success", `
    <div class="alert alert-${isDangerous ? "danger" : "success"}">
      <strong>File uploaded successfully!</strong><br>
      Filename: <code>${req.file.filename}</code><br>
      Original: <code>${req.file.originalname}</code><br>
      ${isDangerous ? `<strong>⚠ Dangerous extension <code>${ext}</code> accepted without restriction!</strong>` : ""}
    </div>
    <p>File accessible at: <a href="/uploads/${req.file.filename}">/uploads/${req.file.filename}</a></p>
    <a href="/upload" class="btn btn-primary">Upload Another</a>
    <a href="/uploads/" class="btn btn-warning ms-2">Browse Uploads</a>
  `, user));
});

// ─── DIRECTORY LISTING ────────────────────────────────────────────────────────

// [VULN: DIR-LISTING] Full directory listing of uploaded files
// [VULN: MISSING-AUTHZ] No auth required to browse all uploaded files
router.get("/uploads/", (req: Request, res: Response) => {
  const session = req.session as any;
  const user = session.userId
    ? { id: session.userId, username: session.username, role: session.role }
    : null;

  let files: string[] = [];
  try {
    files = fs.readdirSync(UPLOAD_DIR);
  } catch {
    files = [];
  }

  const fileItems = files
    .filter(f => !f.startsWith("."))
    .map(f => {
      const stat = fs.statSync(path.join(UPLOAD_DIR, f));
      const ext = path.extname(f).toLowerCase();
      const dangerous = [".php", ".sh", ".exe", ".bat", ".html", ".svg"];
      const badge = dangerous.includes(ext)
        ? `<span class="badge bg-danger ms-2">${ext}</span>`
        : `<span class="badge bg-secondary ms-2">${ext || "no-ext"}</span>`;
      return `
        <tr>
          <td><a href="/uploads/${f}">${f}</a>${badge}</td>
          <td>${stat.size} bytes</td>
          <td>${stat.mtime.toISOString()}</td>
        </tr>
      `;
    }).join("");

  res.send(layout("Directory Listing", `
    <div class="d-flex justify-content-between mb-3">
      <h2><i class="bi bi-folder-open"></i> /uploads/</h2>
      <span class="badge bg-danger align-self-center">[VULN: DIR-LISTING] No auth required</span>
    </div>
    <div class="alert alert-warning">
      This directory listing is intentionally exposed. In a real app, this would let attackers
      enumerate and download all uploaded files, including sensitive documents or uploaded web shells.
    </div>
    <div class="card">
      <div class="card-body p-0">
        <table class="table table-hover mb-0">
          <thead class="table-secondary">
            <tr><th>Filename</th><th>Size</th><th>Modified</th></tr>
          </thead>
          <tbody>
            ${fileItems || "<tr><td colspan='3' class='text-center text-muted'>No files uploaded yet</td></tr>"}
          </tbody>
        </table>
      </div>
    </div>
  `, user));
});

export default router;
export { UPLOAD_DIR };
