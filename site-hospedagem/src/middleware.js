const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const { getSetting } = require("./db");

// Sliding-window brute-force limiter keyed by IP + route bucket.
const rateBuckets = new Map();

function createRateLimiter({ windowMs = 60_000, max = 20, message = "Muitas tentativas. Aguarde um minuto." } = {}) {
  return (req, res, next) => {
    const ip = req.ip || req.socket?.remoteAddress || "unknown";
    const key = `${ip}:${req.baseUrl}${req.path}`;
    const now = Date.now();
    const timestamps = (rateBuckets.get(key) || []).filter((t) => now - t < windowMs);

    if (timestamps.length >= max) {
      return res.status(429).json({ success: false, message });
    }

    timestamps.push(now);
    rateBuckets.set(key, timestamps);
    next();
  };
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function requireAdminJwt(req, res, next) {
  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (!token) {
    return res.status(401).json({ success: false, message: "Token não fornecido." });
  }
  try {
    const decoded = jwt.verify(token, getSetting("jwt_secret"));
    req.admin = decoded;
    next();
  } catch {
    return res.status(401).json({ success: false, message: "Sessão expirada ou inválida." });
  }
}

function requireAppSecret(req, res, next) {
  const provided = req.body?.app_secret || req.headers["x-app-secret"] || "";
  const expected = getSetting("app_secret");
  if (!safeEqual(String(provided), String(expected))) {
    return res.status(401).json({ success: false, message: "app_secret inválido." });
  }
  next();
}

function requireSellerKey(req, res, next) {
  const provided = req.body?.seller_key || req.headers["x-seller-key"] || "";
  const expected = getSetting("seller_key");
  if (!safeEqual(String(provided), String(expected))) {
    return res.status(401).json({ success: false, message: "seller_key inválida." });
  }
  next();
}

module.exports = {
  createRateLimiter,
  requireAdminJwt,
  requireAppSecret,
  requireSellerKey
};
