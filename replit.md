# VulnApp — OWASP Employee Portal (Deliberately Vulnerable Lab)

A deliberately vulnerable web application for security training, based on the OWASP Web Security Testing Guide (WSTG) and OWASP Top 10. **Never deploy to production.**

## Run & Operate

- `pnpm --filter @workspace/api-server run dev` — run the vulnerable app (served at `/`)
- `pnpm run typecheck` — full typecheck across all packages
- `pnpm run build` — typecheck + build all packages

## Stack

- pnpm workspaces, Node.js 24, TypeScript 5.9
- API: Express 5 with express-session, multer
- DB: SQLite via Node.js built-in `node:sqlite` (Node 24+)
- Frontend: Server-rendered HTML + Bootstrap 5 from CDN

## Where things live

- `artifacts/api-server/src/vuln-app/` — all vulnerable app code
- `artifacts/api-server/src/vuln-app/db.ts` — SQLite setup & seed data
- `artifacts/api-server/src/vuln-app/layout.ts` — HTML layout templates
- `artifacts/api-server/src/vuln-app/routes/` — all route handlers with vulnerabilities
- `artifacts/api-server/src/app.ts` — Express app setup (session config, middleware)
- `vulnapp.db` — SQLite DB created at server start in project root
- `uploads/` — file upload directory (no type restrictions)

## Test Accounts

| Username | Password | Role |
|---|---|---|
| admin | admin123 | admin |
| john.doe | password123 | user (has XSS in inbox) |
| jane.smith | qwerty | user |
| bob.jones | test | user |
| test | test | user |

## Vulnerability Map

| Route | Vulnerability |
|---|---|
| `POST /login` | SQL injection, user enumeration, session fixation |
| `POST /register` | Weak password policy, param tampering (role=admin) |
| `GET /password-reset` | Predictable reset token |
| `GET /employees/:id` | IDOR (no ownership check) |
| `GET /employees` | Missing authz (no login required) |
| `GET /search?q=` | SQL injection, reflected XSS |
| `GET /messages?user=` | IDOR inbox, stored XSS |
| `POST /upload` | Unrestricted file upload |
| `GET /uploads/` | Directory listing (no auth) |
| `GET /admin` | Forced browsing (`?admin=true` bypass) |
| `GET /admin/users` | Missing authz (no admin check) |
| `POST /admin/users/:id/role` | Privilege escalation via param tamper |
| `POST /diagnostics/ping` | Command injection |
| `POST /diagnostics/template` | Server-side template injection (SSTI) |
| `POST /diagnostics/fetch` | SSRF |
| `POST /diagnostics/ldap` | LDAP injection simulation |
| `GET /config` | Exposed secrets, hardcoded API keys |
| `GET /backup/database.bak` | Exposed database backup |
| `GET /api/debug/users` | Auth-free user dump |
| `POST /shop/buy` | Price manipulation (hidden field) |
| `POST /shop/coupon` | Coupon abuse (race condition) |
| `POST /reports/export` | Sensitive data export (SSN, passwords) |
| `/#<payload>` | DOM-based XSS via URL hash |

## Architecture decisions

- Uses Node.js 24 built-in `node:sqlite` — no native module compilation required
- All SQL queries use deliberate string concatenation (for SQLi demos) — never use this pattern in real code
- Sessions intentionally configured with `httpOnly: false` and `saveUninitialized: true` for session fixation demos
- No Helmet / CSP headers by design — demonstrates security misconfiguration
- Passwords stored as plaintext to demonstrate OWASP A02: Cryptographic Failures

## Gotchas

- `node:sqlite` is experimental in Node 24 — `--experimental-sqlite` flag not needed as it auto-enables
- Always delete `vulnapp.db` to reset the database to its seeded state
- The `uploads/` directory persists between restarts — manually clear it between test sessions

## User preferences

_Populate as you build — explicit user instructions worth remembering across sessions._
