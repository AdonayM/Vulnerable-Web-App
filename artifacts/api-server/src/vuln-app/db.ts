/**
 * VULNERABLE APP - DATABASE SETUP
 * Educational purposes only - DO NOT deploy to production
 *
 * Uses Node.js built-in node:sqlite (Node 24+) - no native compilation required.
 *
 * [VULN: PLAINTEXT-PASSWORDS] All passwords stored as plaintext - no hashing
 * [VULN: SENSITIVE-DATA] SSN, salary stored without encryption
 * [VULN: DEFAULT-CREDS] Default admin/admin123 credentials seeded
 * [VULN: HARDCODED-KEYS] API keys hardcoded in application
 */

// eslint-disable-next-line @typescript-eslint/ban-ts-comment
// @ts-ignore - node:sqlite is experimental in Node 24, types may be incomplete
import { DatabaseSync } from "node:sqlite";
import path from "node:path";

export const HARDCODED_API_KEY = "sk-prod-abc123xyz789-CHANGEME"; // [VULN: HARDCODED-KEYS]
export const INTERNAL_SECRET = "super_secret_internal_token_9876"; // [VULN: HARDCODED-KEYS]

let db: any;

export function getDb(): any {
  if (!db) {
    const dbPath = path.join(process.cwd(), "vulnapp.db");
    db = new DatabaseSync(dbPath);
    initDb(db);
  }
  return db;
}

function initDb(database: any): void {
  database.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      role TEXT DEFAULT 'user',
      department TEXT,
      salary REAL DEFAULT 50000,
      reset_token TEXT,
      reset_token_expiry INTEGER,
      created_at TEXT DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS employees (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      name TEXT NOT NULL,
      department TEXT,
      position TEXT,
      phone TEXT,
      photo_url TEXT,
      notes TEXT,
      ssn TEXT,
      FOREIGN KEY(user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      from_username TEXT,
      to_username TEXT,
      content TEXT,
      created_at TEXT DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS coupons (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      code TEXT UNIQUE,
      discount INTEGER,
      used_count INTEGER DEFAULT 0,
      max_uses INTEGER DEFAULT 100
    );

    CREATE TABLE IF NOT EXISTS orders (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      item TEXT,
      original_price REAL,
      paid_price REAL,
      created_at TEXT DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS balances (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER UNIQUE,
      amount REAL DEFAULT 1000
    );

    CREATE TABLE IF NOT EXISTS files (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      filename TEXT,
      original_name TEXT,
      uploaded_by TEXT,
      upload_time TEXT DEFAULT (datetime('now'))
    );
  `);

  const count = (
    database.prepare("SELECT COUNT(*) as c FROM users").get() as { c: number }
  ).c;
  if (count === 0) {
    seedDb(database);
  }
}

function seedDb(database: any): void {
  // [VULN: DEFAULT-CREDS] Well-known default credentials
  // [VULN: PLAINTEXT-PASSWORDS] No password hashing at all
  const insertUser = database.prepare(
    "INSERT INTO users (username, email, password, role, department, salary) VALUES (?, ?, ?, ?, ?, ?)"
  );
  insertUser.run("admin", "admin@company.com", "admin123", "admin", "IT", 95000);
  insertUser.run("john.doe", "john.doe@company.com", "password123", "user", "Engineering", 75000);
  insertUser.run("jane.smith", "jane.smith@company.com", "qwerty", "user", "HR", 65000);
  insertUser.run("bob.jones", "bob.jones@company.com", "test", "user", "Finance", 70000);
  insertUser.run("alice.hr", "alice.hr@company.com", "alice2024", "manager", "HR", 80000);
  insertUser.run("test", "test@company.com", "test", "user", "IT", 45000);

  const insertEmp = database.prepare(
    "INSERT INTO employees (user_id, name, department, position, phone, notes, ssn) VALUES (?, ?, ?, ?, ?, ?, ?)"
  );
  // [VULN: SENSITIVE-DATA] SSN stored without encryption
  insertEmp.run(1, "Admin User", "IT", "System Administrator", "555-0001", "Has root access to all systems. AWS key: AKIAIOSFODNN7EXAMPLE", "123-45-6789");
  insertEmp.run(2, "John Doe", "Engineering", "Senior Developer", "555-0002", "Works on backend API. Personal laptop password: johndoe2024", "234-56-7890");
  insertEmp.run(3, "Jane Smith", "HR", "HR Manager", "555-0003", "Handles sensitive employee records", "345-67-8901");
  insertEmp.run(4, "Bob Jones", "Finance", "Accountant", "555-0004", "Handles payroll processing", "456-78-9012");
  insertEmp.run(5, "Alice HR", "HR", "Department Head", "555-0005", "Senior management contact", "567-89-0123");
  insertEmp.run(6, "Test User", "IT", "Junior Developer", "555-0006", "Test account - plaintext password is 'test'", "678-90-1234");

  database.prepare("INSERT OR IGNORE INTO coupons (code, discount, max_uses) VALUES (?, ?, ?)").run("SAVE10", 10, 100);
  database.prepare("INSERT OR IGNORE INTO coupons (code, discount, max_uses) VALUES (?, ?, ?)").run("DISCOUNT20", 20, 100);
  database.prepare("INSERT OR IGNORE INTO coupons (code, discount, max_uses) VALUES (?, ?, ?)").run("ADMIN50", 50, 100);

  for (let i = 1; i <= 6; i++) {
    database.prepare("INSERT OR IGNORE INTO balances (user_id, amount) VALUES (?, ?)").run(i, 1000);
  }

  // [VULN: XSS-STORED] Pre-seeded stored XSS payload in messages
  database.prepare("INSERT INTO messages (from_username, to_username, content) VALUES (?, ?, ?)").run(
    "system",
    "john.doe",
    "Welcome to the Employee Portal! Check your profile at /employees/2"
  );
  database.prepare("INSERT INTO messages (from_username, to_username, content) VALUES (?, ?, ?)").run(
    "admin",
    "john.doe",
    `<img src=x onerror="document.title='XSS by '+document.cookie"> Hi John, please review your profile.`
  );
}
