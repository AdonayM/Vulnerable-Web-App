/**
 * VULNERABLE APP - Express Application Setup
 *
 * [VULN: MISSING-HEADERS] No security headers (Helmet, CSP, HSTS, etc.)
 * [VULN: CORS-WILDCARD]   CORS allows all origins — no restriction
 * [VULN: SESSION-CONFIG]  Session cookie has no httpOnly/secure enforced
 */

import express, { type Express } from "express";
import cors from "cors";
import session from "express-session";
import pinoHttp from "pino-http";
import router from "./routes/index.js";
import vulnRouter from "./vuln-app/index.js";
import { logger } from "./lib/logger.js";

const app: Express = express();

app.use(
  pinoHttp({
    logger,
    serializers: {
      req(req) {
        return { id: req.id, method: req.method, url: req.url?.split("?")[0] };
      },
      res(res) {
        return { statusCode: res.statusCode };
      },
    },
  }),
);

// [VULN: CORS-WILDCARD] No origin restriction — accepts requests from any site
app.use(cors({ origin: true, credentials: true }));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// [VULN: MISSING-HEADERS] No Helmet or security header middleware applied
// Missing: Content-Security-Policy, X-Frame-Options, X-Content-Type-Options,
//          Strict-Transport-Security, Referrer-Policy, Permissions-Policy

// [VULN: SESSION-CONFIG] Session secret exposed in /config endpoint
// [VULN: SESSION-FIXATION] saveUninitialized:true allows pre-auth session IDs
app.use(
  session({
    secret: process.env["SESSION_SECRET"] || "dev-secret-key-change-in-production",
    resave: false,
    saveUninitialized: true, // [VULN: SESSION-FIXATION] creates session before login
    cookie: {
      // [VULN: SESSION-CONFIG] secure:false — cookie sent over HTTP
      // [VULN: SESSION-CONFIG] httpOnly:false — accessible via JavaScript (document.cookie)
      secure: false,
      httpOnly: false,
      maxAge: 24 * 60 * 60 * 1000,
    },
  })
);

// Health check endpoint (existing)
app.use("/api", router);

// Vulnerable app routes — mounted at root
app.use("/", vulnRouter);

export default app;
