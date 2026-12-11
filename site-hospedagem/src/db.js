const { DatabaseSync } = require("node:sqlite");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const path = require("path");

const dbPath = process.env.DB_PATH || path.join(__dirname, "..", "database.sqlite");
const db = new DatabaseSync(dbPath);
db.exec("PRAGMA journal_mode = WAL;");

db.transaction = (fn) => {
  return (...args) => {
    db.exec("BEGIN");
    try {
      const result = fn(...args);
      db.exec("COMMIT");
      return result;
    } catch (err) {
      db.exec("ROLLBACK");
      throw err;
    }
  };
};

db.exec(`
  CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS subscriptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    level INTEGER NOT NULL,
    description TEXT DEFAULT '',
    color TEXT DEFAULT '#22c55e'
  );

  CREATE TABLE IF NOT EXISTS licenses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    license_key TEXT UNIQUE NOT NULL,
    product TEXT NOT NULL,
    level INTEGER NOT NULL,
    days INTEGER NOT NULL,
    note TEXT DEFAULT '',
    used INTEGER NOT NULL DEFAULT 0,
    used_by TEXT DEFAULT NULL,
    hwid TEXT DEFAULT NULL,
    banned INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER DEFAULT NULL,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    product TEXT NOT NULL,
    level INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    hwid TEXT DEFAULT NULL,
    banned INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action TEXT NOT NULL,
    actor TEXT DEFAULT '',
    target TEXT DEFAULT '',
    details TEXT DEFAULT '',
    ip TEXT DEFAULT '',
    created_at INTEGER NOT NULL
  );
`);

function seedDefaults() {
  const adminCount = db.prepare("SELECT COUNT(*) AS c FROM admins").get().c;
  if (adminCount === 0) {
    const defaultUser = process.env.ADMIN_USER || "admin";
    const defaultPass = process.env.ADMIN_PASSWORD || "admin123";
    const hash = bcrypt.hashSync(defaultPass, 10);
    db.prepare("INSERT INTO admins (username, password_hash, created_at) VALUES (?, ?, ?)").run(
      defaultUser,
      hash,
      Date.now()
    );
  }

  const ensureSetting = (key, gen) => {
    const row = db.prepare("SELECT value FROM settings WHERE key = ?").get(key);
    if (!row) {
      db.prepare("INSERT INTO settings (key, value) VALUES (?, ?)").run(key, gen());
    }
  };

  ensureSetting("jwt_secret", () => crypto.randomBytes(32).toString("hex"));
  ensureSetting("app_secret", () => "app_" + crypto.randomBytes(24).toString("hex"));
  ensureSetting("seller_key", () => "slr_" + crypto.randomBytes(24).toString("hex"));

  const tiers = [
    { name: "Spoofer", level: 1, description: "Acesso ao HWID Spoofer", color: "#3b82f6" },
    { name: "Macro", level: 2, description: "Acesso ao Macro + Spoofer", color: "#a855f7" },
    { name: "Private", level: 3, description: "Acesso completo Private", color: "#22c55e" }
  ];
  const insertTier = db.prepare(
    "INSERT OR IGNORE INTO subscriptions (name, level, description, color) VALUES (?, ?, ?, ?)"
  );
  for (const t of tiers) {
    insertTier.run(t.name, t.level, t.description, t.color);
  }
}

seedDefaults();

function getSetting(key) {
  const row = db.prepare("SELECT value FROM settings WHERE key = ?").get(key);
  return row ? row.value : null;
}

function setSetting(key, value) {
  db.prepare(
    "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
  ).run(key, value);
}

function getLevelForProduct(product) {
  const row = db.prepare("SELECT level FROM subscriptions WHERE name = ?").get(product);
  if (row) return row.level;
  if (product === "Spoofer") return 1;
  if (product === "Macro") return 2;
  if (product === "Private") return 3;
  return 1;
}

function addLog(action, actor = "", target = "", details = "", ip = "") {
  db.prepare(
    "INSERT INTO logs (action, actor, target, details, ip, created_at) VALUES (?, ?, ?, ?, ?, ?)"
  ).run(action, actor, target, details, ip, Date.now());
}

function computeExpiresAt(days, fromMs = Date.now()) {
  const d = Number(days);
  if (d >= 99999) {
    // 2099-12-31T23:59:59Z sentinel for Lifetime
    return 4102444799000;
  }
  return fromMs + d * 24 * 60 * 60 * 1000;
}

module.exports = {
  db,
  getSetting,
  setSetting,
  getLevelForProduct,
  addLog,
  computeExpiresAt
};
