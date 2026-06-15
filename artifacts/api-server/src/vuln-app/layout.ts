/**
 * VULNERABLE APP - HTML LAYOUT
 * [VULN: MISSING-HEADERS] No security headers (CSP, X-Frame-Options, HSTS, etc.)
 * [VULN: HTML-COMMENTS] Sensitive data in HTML comments (visible in source)
 * [VULN: EXPOSED-BACKUP] Backup and config links in footer
 * [VULN: XSS-DOM] DOM-based XSS via URL hash - innerHTML used on user-controlled data
 */

export interface User {
  id: number;
  username: string;
  role: string;
  department?: string;
}

export function layout(
  title: string,
  content: string,
  user?: User | null,
  flash?: { type: string; msg: string } | null
): string {
  const isAdmin = user?.role === "admin" || user?.role === "manager";
  const flashHtml = flash
    ? `<div class="alert alert-${flash.type} alert-dismissible fade show" role="alert">
        ${flash.msg}
        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
       </div>`
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${title} - Employee Portal</title>
  <!-- [VULN: MISSING-HEADERS] No Content-Security-Policy, no X-Frame-Options, no HSTS -->
  <!-- [VULN: HTML-COMMENTS] Sensitive info leaked in HTML source:
    Default admin credentials: admin / admin123
    Test accounts: john.doe/password123, test/test, jane.smith/qwerty
    DB backup: /backup/database.bak
    Config: /config
    API Key: sk-prod-abc123xyz789-CHANGEME
    Internal admin panel: /admin
    Debug endpoint: /api/debug/users
  -->
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css">
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.css">
  <style>
    .vuln-badge { font-size: 0.65rem; background: #dc3545; color: white; padding: 1px 5px; border-radius: 3px; vertical-align: middle; }
    .sidebar { min-height: 100vh; background: #212529; }
    body { background: #f8f9fa; }
    .nav-card { background: white; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,.1); }
  </style>
</head>
<body>
  <nav class="navbar navbar-expand-lg navbar-dark bg-dark mb-0">
    <div class="container-fluid">
      <a class="navbar-brand fw-bold" href="/dashboard">
        <i class="bi bi-building-fill-gear"></i> Employee Portal
        <span class="badge bg-danger ms-2" style="font-size:.6rem">VULNERABLE LAB</span>
      </a>
      <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#nav">
        <span class="navbar-toggler-icon"></span>
      </button>
      <div class="collapse navbar-collapse" id="nav">
        <ul class="navbar-nav ms-auto">
          ${user ? `
          <li class="nav-item"><a class="nav-link" href="/dashboard"><i class="bi bi-speedometer2"></i> Dashboard</a></li>
          <li class="nav-item"><a class="nav-link" href="/employees"><i class="bi bi-people"></i> Employees</a></li>
          <li class="nav-item"><a class="nav-link" href="/search"><i class="bi bi-search"></i> Search</a></li>
          <li class="nav-item"><a class="nav-link" href="/messages"><i class="bi bi-envelope"></i> Messages</a></li>
          <li class="nav-item"><a class="nav-link" href="/upload"><i class="bi bi-cloud-upload"></i> Upload</a></li>
          <li class="nav-item"><a class="nav-link" href="/shop"><i class="bi bi-cart"></i> Shop</a></li>
          <li class="nav-item"><a class="nav-link" href="/reports"><i class="bi bi-file-earmark-text"></i> Reports</a></li>
          <li class="nav-item"><a class="nav-link" href="/diagnostics"><i class="bi bi-tools"></i> Diagnostics</a></li>
          ${isAdmin ? `<li class="nav-item"><a class="nav-link text-warning" href="/admin"><i class="bi bi-shield-lock"></i> Admin</a></li>` : ""}
          <li class="nav-item dropdown">
            <a class="nav-link dropdown-toggle" href="#" data-bs-toggle="dropdown">
              <i class="bi bi-person-circle"></i> ${user.username}
            </a>
            <ul class="dropdown-menu dropdown-menu-end">
              <li><a class="dropdown-item" href="/profile">My Profile</a></li>
              <li><a class="dropdown-item" href="/hints">Hints</a></li>
              <li><hr class="dropdown-divider"></li>
              <li><a class="dropdown-item text-danger" href="/logout">Logout</a></li>
            </ul>
          </li>
          ` : `
          <li class="nav-item"><a class="nav-link" href="/"><i class="bi bi-box-arrow-in-right"></i> Login</a></li>
          <li class="nav-item"><a class="nav-link" href="/register">Register</a></li>
          <li class="nav-item"><a class="nav-link" href="/hints"><i class="bi bi-question-circle"></i> Hints</a></li>
          `}
        </ul>
      </div>
    </div>
  </nav>

  <div class="container-fluid px-4 py-3">
    <div id="greeting"></div>
    ${flashHtml}
    ${content}
  </div>

  <footer class="bg-dark text-center py-2 mt-5">
    <small class="text-muted">
      Employee Portal v2.1.0 &nbsp;|&nbsp;
      <a href="/config" class="text-warning text-decoration-none">System Config</a> &nbsp;|&nbsp;
      <a href="/backup/database.bak" class="text-warning text-decoration-none">DB Backup</a> &nbsp;|&nbsp;
      <a href="/uploads/" class="text-warning text-decoration-none">Upload Dir</a> &nbsp;|&nbsp;
      <a href="/hints" class="text-info text-decoration-none">Security Hints</a>
      <!-- [VULN: EXPOSED-BACKUP] Direct links to sensitive files intentionally exposed -->
    </small>
  </footer>

  <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>
  <script>
    // [VULN: XSS-DOM] DOM-based XSS: URL hash value inserted via innerHTML without sanitization
    // Test payload: /#<img src=x onerror=alert(document.cookie)>
    const hash = window.location.hash.slice(1);
    if (hash) {
      const el = document.getElementById('greeting');
      if (el) el.innerHTML = '<div class="alert alert-info">' + decodeURIComponent(hash) + '</div>';
    }
  </script>
</body>
</html>`;
}
