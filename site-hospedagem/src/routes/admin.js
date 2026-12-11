const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const {
  db,
  getSetting,
  setSetting,
  getLevelForProduct,
  addLog,
  computeExpiresAt
} = require("../db");
const { createRateLimiter, requireAdminJwt } = require("../middleware");

const router = express.Router();
const adminLoginLimiter = createRateLimiter({
  windowMs: 60_000,
  max: 10,
  message: "Muitas tentativas de login. Aguarde 1 minuto."
});

function formatMaskKey(mask, product) {
  const chars = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const prefix = String(product).toUpperCase();
  const template = (mask || `${prefix}-XXXX-XXXX`).trim();
  if (template.includes("X")) {
    return template.replace(/X/g, () => chars[crypto.randomInt(chars.length)]);
  }
  const part1 = Array.from({ length: 4 }, () => chars[crypto.randomInt(chars.length)]).join("");
  const part2 = Array.from({ length: 4 }, () => chars[crypto.randomInt(chars.length)]).join("");
  return `${template}-${part1}-${part2}`;
}

router.post("/login", adminLoginLimiter, (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) {
    return res.status(400).json({ success: false, message: "Informe usuário e senha." });
  }

  const admin = db.prepare("SELECT * FROM admins WHERE username = ?").get(String(username).trim());
  if (!admin || !bcrypt.compareSync(String(password), admin.password_hash)) {
    addLog("admin_login_fail", String(username), "", "Credenciais inválidas", req.ip);
    return res.status(401).json({ success: false, message: "Usuário ou senha inválidos." });
  }

  const token = jwt.sign(
    { id: admin.id, username: admin.username },
    getSetting("jwt_secret"),
    { expiresIn: "12h" }
  );
  addLog("admin_login", admin.username, "", "Login no painel admin", req.ip);

  res.json({
    success: true,
    message: "Autenticado com sucesso.",
    data: { token, username: admin.username }
  });
});

router.use(requireAdminJwt);

router.get("/stats", (req, res) => {
  const now = Date.now();
  const totalUsers = db.prepare("SELECT COUNT(*) AS c FROM users").get().c;
  const activeSubs = db
    .prepare("SELECT COUNT(*) AS c FROM users WHERE banned = 0 AND expires_at > ?")
    .get(now).c;
  const bannedUsers = db.prepare("SELECT COUNT(*) AS c FROM users WHERE banned = 1").get().c;
  const totalKeys = db.prepare("SELECT COUNT(*) AS c FROM licenses").get().c;
  const unusedKeys = db
    .prepare("SELECT COUNT(*) AS c FROM licenses WHERE used = 0 AND banned = 0")
    .get().c;
  const recentLogs = db
    .prepare("SELECT * FROM logs ORDER BY id DESC LIMIT 20")
    .all();

  res.json({
    success: true,
    data: {
      totalUsers,
      activeSubs,
      bannedUsers,
      totalKeys,
      unusedKeys,
      recentLogs
    }
  });
});

router.get("/licenses", (req, res) => {
  const filter = req.query.filter || "all";
  const search = String(req.query.search || "").trim();

  let sql = "SELECT * FROM licenses WHERE 1=1";
  const params = [];

  if (filter === "unused") {
    sql += " AND used = 0 AND banned = 0";
  } else if (filter === "used") {
    sql += " AND used = 1";
  }

  if (search) {
    sql += " AND license_key LIKE ?";
    params.push(`%${search}%`);
  }

  sql += " ORDER BY id DESC LIMIT 300";
  const rows = db.prepare(sql).all(...params);
  res.json({ success: true, data: rows });
});

router.post("/licenses/generate", (req, res) => {
  const { product, days, amount, mask, note } = req.body || {};
  if (!product || !days) {
    return res.status(400).json({ success: false, message: "Informe produto e duração." });
  }

  const qty = Math.max(1, Math.min(100, Number(amount) || 1));
  const validDays = Number(days);
  const level = getLevelForProduct(product);
  const now = Date.now();
  const insert = db.prepare(
    "INSERT INTO licenses (license_key, product, level, days, note, created_at) VALUES (?, ?, ?, ?, ?, ?)"
  );

  const generated = [];
  const tx = db.transaction(() => {
    for (let i = 0; i < qty; i++) {
      const key = formatMaskKey(mask, product);
      insert.run(key, product, level, validDays, String(note || "").slice(0, 120), now);
      generated.push(key);
    }
  });
  tx();

  addLog("generate_keys", req.admin.username, product, `${qty} key(s) (${validDays}d)`, req.ip);
  res.status(201).json({ success: true, message: `${qty} key(s) gerada(s).`, data: generated });
});

router.post("/licenses/:id/ban", (req, res) => {
  const id = Number(req.params.id);
  const row = db.prepare("SELECT * FROM licenses WHERE id = ?").get(id);
  if (!row) return res.status(404).json({ success: false, message: "Key não encontrada." });

  const nextBanned = row.banned ? 0 : 1;
  db.prepare("UPDATE licenses SET banned = ? WHERE id = ?").run(nextBanned, id);
  addLog("ban_key", req.admin.username, row.license_key, nextBanned ? "Banida" : "Desbanida", req.ip);
  res.json({ success: true, message: nextBanned ? "Key banida." : "Key desbanida." });
});

router.delete("/licenses/:id", (req, res) => {
  const id = Number(req.params.id);
  const row = db.prepare("SELECT * FROM licenses WHERE id = ?").get(id);
  if (!row) return res.status(404).json({ success: false, message: "Key não encontrada." });

  db.prepare("DELETE FROM licenses WHERE id = ?").run(id);
  addLog("delete_key", req.admin.username, row.license_key, "Excluída", req.ip);
  res.json({ success: true, message: "Key excluída." });
});

router.get("/users", (req, res) => {
  const search = String(req.query.search || "").trim();
  let rows;
  if (search) {
    rows = db
      .prepare(
        "SELECT id, username, product, level, expires_at, hwid, banned, created_at FROM users WHERE username LIKE ? ORDER BY id DESC LIMIT 300"
      )
      .all(`%${search}%`);
  } else {
    rows = db
      .prepare(
        "SELECT id, username, product, level, expires_at, hwid, banned, created_at FROM users ORDER BY id DESC LIMIT 300"
      )
      .all();
  }
  res.json({ success: true, data: rows });
});

router.post("/users", (req, res) => {
  const { username, password, product, days } = req.body || {};
  if (!username || !password || !product || !days) {
    return res.status(400).json({ success: false, message: "Preencha todos os campos." });
  }
  if (String(username).trim().length < 3 || String(password).length < 4) {
    return res.status(400).json({ success: false, message: "Usuário >= 3 e senha >= 4 chars." });
  }

  const level = getLevelForProduct(product);
  const hash = bcrypt.hashSync(String(password), 10);
  const expiresAt = computeExpiresAt(days);

  try {
    db.prepare(
      "INSERT INTO users (username, password_hash, product, level, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)"
    ).run(String(username).trim(), hash, product, level, expiresAt, Date.now());
    addLog("create_user", req.admin.username, String(username).trim(), `${product} (${days}d)`, req.ip);
    res.status(201).json({ success: true, message: `Usuário ${username} criado.` });
  } catch {
    res.status(409).json({ success: false, message: "Nome de usuário já existe." });
  }
});

router.post("/users/:username/update", (req, res) => {
  const username = String(req.params.username).trim();
  const user = db.prepare("SELECT * FROM users WHERE username = ?").get(username);
  if (!user) return res.status(404).json({ success: false, message: "Usuário não encontrado." });

  const { newProduct, addDays, setLifetime, resetHwid, toggleBan } = req.body || {};
  const product = newProduct || user.product;
  const level = getLevelForProduct(product);

  let expiresAt = user.expires_at;
  if (setLifetime) {
    expiresAt = computeExpiresAt(99999);
  } else if (addDays && Number(addDays) > 0) {
    const base = expiresAt > Date.now() ? expiresAt : Date.now();
    expiresAt = computeExpiresAt(addDays, base);
  }

  const hwid = resetHwid ? null : user.hwid;
  const banned = toggleBan ? (user.banned ? 0 : 1) : user.banned;

  db.prepare(
    "UPDATE users SET product = ?, level = ?, expires_at = ?, hwid = ?, banned = ? WHERE id = ?"
  ).run(product, level, expiresAt, hwid, banned, user.id);

  const changes = [];
  if (newProduct) changes.push(`produto->${newProduct}`);
  if (setLifetime) changes.push("Lifetime");
  if (addDays) changes.push(`+${addDays}d`);
  if (resetHwid) changes.push("Reset HWID");
  if (toggleBan) changes.push(banned ? "Banido" : "Desbanido");

  addLog("update_user", req.admin.username, username, changes.join(", "), req.ip);
  res.json({ success: true, message: "Usuário atualizado com sucesso." });
});

router.post("/users/reset-all-hwid", (req, res) => {
  const info = db.prepare("UPDATE users SET hwid = NULL").run();
  addLog("reset_all_hwid", req.admin.username, "ALL", `${info.changes} usuário(s)`, req.ip);
  res.json({ success: true, message: `HWID resetado para ${info.changes} usuário(s).` });
});

router.delete("/users/:username", (req, res) => {
  const username = String(req.params.username).trim();
  const info = db.prepare("DELETE FROM users WHERE username = ?").run(username);
  if (info.changes === 0) {
    return res.status(404).json({ success: false, message: "Usuário não encontrado." });
  }
  addLog("delete_user", req.admin.username, username, "Excluído", req.ip);
  res.json({ success: true, message: "Usuário excluído." });
});

router.get("/subscriptions", (req, res) => {
  const rows = db.prepare("SELECT * FROM subscriptions ORDER BY level ASC").all();
  res.json({ success: true, data: rows });
});

router.post("/subscriptions/:id", (req, res) => {
  const id = Number(req.params.id);
  const { description, color } = req.body || {};
  const row = db.prepare("SELECT * FROM subscriptions WHERE id = ?").get(id);
  if (!row) return res.status(404).json({ success: false, message: "Nível não encontrado." });

  db.prepare("UPDATE subscriptions SET description = ?, color = ? WHERE id = ?").run(
    description ?? row.description,
    color ?? row.color,
    id
  );
  addLog("update_subscription", req.admin.username, row.name, "Configuração atualizada", req.ip);
  res.json({ success: true, message: "Nível atualizado." });
});

router.get("/settings/keys", (req, res) => {
  res.json({
    success: true,
    data: {
      app_secret: getSetting("app_secret"),
      seller_key: getSetting("seller_key")
    }
  });
});

router.post("/settings/regenerate", (req, res) => {
  const { target } = req.body || {};
  if (target === "app_secret") {
    const val = "app_" + crypto.randomBytes(24).toString("hex");
    setSetting("app_secret", val);
    addLog("regen_app_secret", req.admin.username, "app_secret", "Regenerado", req.ip);
    return res.json({ success: true, message: "App Secret regenerado.", data: { app_secret: val } });
  }
  if (target === "seller_key") {
    const val = "slr_" + crypto.randomBytes(24).toString("hex");
    setSetting("seller_key", val);
    addLog("regen_seller_key", req.admin.username, "seller_key", "Regenerada", req.ip);
    return res.json({ success: true, message: "Seller Key regenerada.", data: { seller_key: val } });
  }
  res.status(400).json({ success: false, message: "Alvo inválido." });
});

module.exports = router;
