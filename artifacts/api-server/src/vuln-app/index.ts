/**
 * VULNERABLE APP - MAIN ROUTER
 *
 * Mounts all route modules and serves static files.
 * [VULN: MISSING-HEADERS] No security headers middleware applied
 * [VULN: VERBOSE-ERRORS] Global error handler leaks stack traces
 */

import { Router, type Request, type Response, type NextFunction } from "express";
import path from "node:path";
import { getDb } from "./db.js";
import authRouter from "./routes/auth.js";
import employeesRouter from "./routes/employees.js";
import adminRouter from "./routes/admin.js";
import searchRouter from "./routes/search.js";
import uploadRouter from "./routes/upload.js";
import diagnosticsRouter from "./routes/diagnostics.js";
import messagesRouter from "./routes/messages.js";
import shopRouter from "./routes/shop.js";
import reportsRouter from "./routes/reports.js";
import miscRouter from "./routes/misc.js";
import { UPLOAD_DIR } from "./routes/upload.js";
import express from "express";

const router = Router();

// Initialize the database on first access
getDb();

// Serve uploaded files statically (for individual file access)
router.use("/uploads", express.static(UPLOAD_DIR, {
  // [VULN: DIR-LISTING] index:false so /uploads/ route handles directory listing manually
  index: false,
}));

// Mount all route modules
router.use("/", authRouter);
router.use("/", employeesRouter);
router.use("/", adminRouter);
router.use("/", searchRouter);
router.use("/", uploadRouter);
router.use("/", diagnosticsRouter);
router.use("/", messagesRouter);
router.use("/", shopRouter);
router.use("/", reportsRouter);
router.use("/", miscRouter);

// [VULN: VERBOSE-ERRORS] Global error handler returns stack trace to client
router.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
  res.status(500).json({
    error: err.message,
    // [VULN: VERBOSE-ERRORS] Stack trace exposed in production error responses
    stack: err.stack,
    vulnerability: "VERBOSE-ERRORS: Stack trace should never be exposed in production",
  });
});

export default router;
