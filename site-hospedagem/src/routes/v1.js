const express = require("express");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const { db, getLevelForProduct, addLog, computeExpiresAt } = require("../db");
const { createRateLimiter, requireAppSecret, requireSellerKey } = require("../middleware");

const router = express.Router();

const loaderAuthLimiter = createRateLimiter({
  windowMs: 60_000,
  max: 25,
  message: "Muitas tentativas. Aguarde antes de tentar novamente."
});

// POST /api/v1/register
router.post("/register", loaderAuthLimiter, requireAppSecret, (req, res) => {
  const { username, password, license_key, hwid } = req.body || {};
  if (!username || !password || !license_key || !hwid) {
    return res.status(400).json({ success: false, message: "Dados incompletos." });
  }

  const cleanUser = String(username).trim();
  const cleanKey = String(license_key).trim();
  const cleanHwid = String(hwid).trim();

  if (cleanUser.length < 3 || String(password).length < 4) {
    return res.status(400).json({
      success: false,
      message: "Usuário precisa de ao menos 3 caracteres e senha de 4."
    });
  }

  const license = db.prepare("SELECT * FROM licenses WHERE license_key = ?").get(cleanKey);
  if (!license || license.banned === 1 || license.used === 1) {
    return res.status(400).json({ success: false, message: "Key inválida, banida ou já usada." });
  }

  const hash = bcrypt.hashSync(String(password), 10);
  const expiresAt = computeExpiresAt(license.days);

  try {
    const tx = db.transaction(() => {
      db.prepare(
        "INSERT INTO users (username, password_hash, product, level, expires_at, hwid, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
      ).run(cleanUser, hash, license.product, license.level, expiresAt, cleanHwid, Date.now());

      db.prepare("UPDATE licenses SET used = 1, used_by = ?, hwid = ?, expires_at = ? WHERE id = ?").run(
        cleanUser,
        cleanHwid,
        expiresAt,
        license.id
      );
    });
    tx();

    addLog("loader_register", cleanUser, license.product, `Key ${cleanKey}`, req.ip);

    res.status(201).json({
      success: true,
      message: "Conta criada e ativada com sucesso!",
      data: {
        username: cleanUser,
        product: license.product,
        level: license.level,
        expires_at: expiresAt
      }
    });
  } catch {
    res.status(409).json({ success: false, message: "Nome de usuário indisponível." });
  }
});

// POST /api/v1/login
router.post("/login", loaderAuthLimiter, requireAppSecret, (req, res) => {
  const { username, password, hwid } = req.body || {};
  if (!username || !password || !hwid) {
    return res.status(400).json({ success: false, message: "Informe usuário, senha e HWID." });
  }

  const cleanUser = String(username).trim();
  const cleanHwid = String(hwid).trim();
  const user = db.prepare("SELECT * FROM users WHERE username = ?").get(cleanUser);

  if (!user || !bcrypt.compareSync(String(password), user.password_hash)) {
    addLog("loader_login_fail", cleanUser, "", "Senha incorreta", req.ip);
    return res.status(401).json({ success: false, message: "Usuário ou senha incorretos." });
  }
  if (user.banned === 1) {
    return res.status(403).json({ success: false, message: "Conta banida." });
  }
  if (Date.now() > user.expires_at) {
    return res.status(403).json({ success: false, message: "Sua assinatura expirou." });
  }

  if (!user.hwid) {
    db.prepare("UPDATE users SET hwid = ? WHERE id = ?").run(cleanHwid, user.id);
  } else if (user.hwid !== cleanHwid) {
    addLog("loader_hwid_mismatch", cleanUser, user.product, "HWID divergente", req.ip);
    return res.status(403).json({
      success: false,
      message: "HWID não corresponde. Solicite Reset HWID ao suporte."
    });
  }

  addLog("loader_login", cleanUser, user.product, `Level ${user.level}`, req.ip);

  res.json({
    success: true,
    message: "Login autorizado!",
    username: user.username,
    product: user.product,
    level: user.level,
    expires_at: user.expires_at,
    data: {
      username: user.username,
      product: user.product,
      level: user.level,
      expires_at: user.expires_at
    }
  });
});

// POST /api/v1/license
router.post("/license", loaderAuthLimiter, requireAppSecret, (req, res) => {
  const { license_key, hwid } = req.body || {};
  if (!license_key || !hwid) {
    return res.status(400).json({ success: false, message: "Informe license_key e hwid." });
  }

  const cleanKey = String(license_key).trim();
  const cleanHwid = String(hwid).trim();
  const license = db.prepare("SELECT * FROM licenses WHERE license_key = ?").get(cleanKey);

  if (!license) {
    return res.status(404).json({ success: false, message: "License key inválida." });
  }
  if (license.banned === 1) {
    return res.status(403).json({ success: false, message: "License key banida." });
  }

  const now = Date.now();
  let expiresAt = license.expires_at;

  if (!license.used) {
    expiresAt = computeExpiresAt(license.days, now);
    db.prepare("UPDATE licenses SET used = 1, hwid = ?, expires_at = ? WHERE id = ?").run(
      cleanHwid,
      expiresAt,
      license.id
    );
  } else {
    if (expiresAt && now > expiresAt) {
      return res.status(403).json({ success: false, message: "License key expirada." });
    }
    if (license.hwid && license.hwid !== cleanHwid) {
      return res.status(403).json({ success: false, message: "HWID vinculado a outro PC." });
    }
    if (!license.hwid) {
      db.prepare("UPDATE licenses SET hwid = ? WHERE id = ?").run(cleanHwid, license.id);
    }
  }

  addLog("loader_license_login", cleanKey, license.product, `Level ${license.level}`, req.ip);

  res.json({
    success: true,
    message: "Licença validada!",
    data: {
      license_key: cleanKey,
      product: license.product,
      level: license.level,
      expires_at: expiresAt
    }
  });
});

// POST /api/v1/seller (Discord Bot / Automation)
router.post("/seller", requireSellerKey, (req, res) => {
  const { action } = req.body || {};

  if (action === "generate_key") {
    const { product = "Spoofer", days = 30, amount = 1, note = "" } = req.body;
    const qty = Math.max(1, Math.min(50, Number(amount) || 1));
    const level = getLevelForProduct(product);
    const chars = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    const prefix = String(product).toUpperCase();
    const keys = [];
    const insert = db.prepare(
      "INSERT INTO licenses (license_key, product, level, days, note, created_at) VALUES (?, ?, ?, ?, ?, ?)"
    );
    const now = Date.now();

    for (let i = 0; i < qty; i++) {
      const p1 = Array.from({ length: 4 }, () => chars[crypto.randomInt(chars.length)]).join("");
      const p2 = Array.from({ length: 4 }, () => chars[crypto.randomInt(chars.length)]).join("");
      const key = `${prefix}-${p1}-${p2}`;
      insert.run(key, product, level, Number(days), String(note).slice(0, 120), now);
      keys.push(key);
    }

    addLog("seller_generate_key", "seller_api", product, `${qty} key(s) (${days}d)`, req.ip);
    return res.status(201).json({ success: true, message: "Keys geradas.", data: { keys } });
  }

  if (action === "upgrade_user") {
    const { username, product } = req.body;
    const user = db.prepare("SELECT * FROM users WHERE username = ?").get(String(username || "").trim());
    if (!user) return res.status(404).json({ success: false, message: "Usuário não encontrado." });

    const level = getLevelForProduct(product);
    db.prepare("UPDATE users SET product = ?, level = ? WHERE id = ?").run(product, level, user.id);
    addLog("seller_upgrade", "seller_api", user.username, `${product} (Level ${level})`, req.ip);
    return res.json({ success: true, message: `Upgrade para ${product} aplicado.` });
  }

  if (action === "add_days") {
    const { username, days } = req.body;
    const user = db.prepare("SELECT * FROM users WHERE username = ?").get(String(username || "").trim());
    if (!user) return res.status(404).json({ success: false, message: "Usuário não encontrado." });

    const base = user.expires_at > Date.now() ? user.expires_at : Date.now();
    const expiresAt = computeExpiresAt(days, base);
    db.prepare("UPDATE users SET expires_at = ? WHERE id = ?").run(expiresAt, user.id);
    addLog("seller_add_days", "seller_api", user.username, `+${days}d`, req.ip);
    return res.json({ success: true, message: "Dias adicionados.", data: { expires_at: expiresAt } });
  }

  if (action === "reset_hwid") {
    const { username } = req.body;
    const info = db
      .prepare("UPDATE users SET hwid = NULL WHERE username = ?")
      .run(String(username || "").trim());
    if (info.changes === 0) {
      return res.status(404).json({ success: false, message: "Usuário não encontrado." });
    }
    addLog("seller_reset_hwid", "seller_api", String(username).trim(), "Reset via API", req.ip);
    return res.json({ success: true, message: "HWID resetado." });
  }

  return res.status(400).json({
    success: false,
    message: "Ação inválida. Use: generate_key, upgrade_user, add_days ou reset_hwid."
  });
});

module.exports = router;
