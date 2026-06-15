---
name: Node.js built-in SQLite
description: In this Replit environment, better-sqlite3 cannot compile (no Python/gcc for node-gyp). Use node:sqlite instead.
---

## Rule
Use `import { DatabaseSync } from 'node:sqlite'` instead of `better-sqlite3`.

**Why:** The Replit environment (NixOS) lacks Python and gcc in PATH at install time, so node-gyp cannot build native bindings for better-sqlite3. Node.js 24 ships `node:sqlite` as a built-in that works without any compilation.

## How to apply
- Remove `better-sqlite3` and `@types/better-sqlite3` from package.json
- Do NOT add `better-sqlite3` to `onlyBuiltDependencies` in pnpm-workspace.yaml
- Import: `import { DatabaseSync } from 'node:sqlite'` (experimental, use `@ts-ignore`)
- API is nearly identical to better-sqlite3: `new DatabaseSync(path)`, `.exec()`, `.prepare()`, `.run()`, `.get()`, `.all()`
- The module shows an ExperimentalWarning but works reliably in Node 24
