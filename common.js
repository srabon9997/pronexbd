// Shared helpers for the Vercel serverless functions.
// Environment variables (Vercel -> Project -> Settings -> Environment Variables):
//   RECAPTCHA_SECRET_KEY      reCAPTCHA secret (server only)
//   FIREBASE_SERVICE_ACCOUNT  Firebase Admin service-account JSON (plain JSON or base64)
//   OWNER_ADMIN_EMAILS        optional, comma separated (default: hemelbala84@gmail.com)
const admin = require("firebase-admin");

function getAdmin() {
  if (admin.apps.length) return admin;
  let raw = process.env.FIREBASE_SERVICE_ACCOUNT;
  if (!raw) {
    const e = new Error("FIREBASE_SERVICE_ACCOUNT is not set");
    e.status = 500; e.code = "server-misconfigured";
    throw e;
  }
  raw = raw.trim();
  if (raw[0] !== "{") raw = Buffer.from(raw, "base64").toString("utf8");
  const sa = JSON.parse(raw);
  if (sa.private_key) sa.private_key = sa.private_key.replace(/\\n/g, "\n");
  admin.initializeApp({ credential: admin.credential.cert(sa) });
  return admin;
}

const OWNER_EMAILS = (process.env.OWNER_ADMIN_EMAILS || "hemelbala84@gmail.com")
  .split(",").map(s => s.trim().toLowerCase()).filter(Boolean);

function clientIp(req) {
  const xf = req.headers["x-forwarded-for"];
  if (xf) return String(xf).split(",")[0].trim();
  return (req.socket && req.socket.remoteAddress) || "unknown";
}

// Best-effort in-memory limiter (per warm serverless instance).
const buckets = new Map();
function rateLimit(key, max, windowMs) {
  const now = Date.now();
  const b = buckets.get(key) || { n: 0, reset: now + windowMs };
  if (now > b.reset) { b.n = 0; b.reset = now + windowMs; }
  b.n += 1;
  buckets.set(key, b);
  if (buckets.size > 5000) for (const [k, v] of buckets) if (now > v.reset) buckets.delete(k);
  return b.n <= max;
}

function send(res, status, obj) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(obj));
}
function fail(res, status, code, message) { send(res, status, { ok: false, code, error: message || code }); }

function parseBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  try { return JSON.parse(req.body || "{}"); } catch (e) { return {}; }
}

async function verifyRecaptcha(token, expectedAction, ip) {
  const secret = process.env.RECAPTCHA_SECRET_KEY;
  if (!secret) { const e = new Error("RECAPTCHA_SECRET_KEY is not set"); e.status = 500; e.code = "server-misconfigured"; throw e; }
  if (!token || typeof token !== "string") { const e = new Error("Missing reCAPTCHA token"); e.status = 400; e.code = "recaptcha-missing"; throw e; }
  const params = new URLSearchParams({ secret, response: token });
  if (ip && ip !== "unknown") params.set("remoteip", ip);
  const r = await fetch("https://www.google.com/recaptcha/api/siteverify", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: params.toString()
  });
  const j = await r.json();
  if (!j.success) { const e = new Error("reCAPTCHA failed"); e.status = 400; e.code = "recaptcha-invalid"; throw e; }
  if (expectedAction && j.action && j.action !== expectedAction) { const e = new Error("reCAPTCHA action mismatch"); e.status = 400; e.code = "recaptcha-action"; throw e; }
  if (typeof j.score === "number" && j.score < 0.5) { const e = new Error("Suspicious activity detected"); e.status = 403; e.code = "recaptcha-score"; throw e; }
  return { score: typeof j.score === "number" ? j.score : null };
}

async function requireUser(req) {
  const h = req.headers.authorization || "";
  const m = h.match(/^Bearer (.+)$/);
  if (!m) { const e = new Error("Sign in required"); e.status = 401; e.code = "unauthenticated"; throw e; }
  try {
    return await getAdmin().auth().verifyIdToken(m[1]);
  } catch (err) {
    const e = new Error("Invalid or expired session"); e.status = 401; e.code = "unauthenticated"; throw e;
  }
}

function isOwnerDecoded(d) { return !!(d && d.email && OWNER_EMAILS.includes(String(d.email).toLowerCase())); }

// Owner (by email) or an ACTIVE sub-admin (admins/{uid}.active == true). Checked on the server.
async function requireAdmin(req) {
  const d = await requireUser(req);
  if (isOwnerDecoded(d)) return { decoded: d, owner: true };
  const snap = await getAdmin().firestore().collection("admins").doc(d.uid).get();
  if (snap.exists && snap.data().active === true) return { decoded: d, owner: false };
  const e = new Error("Not authorized"); e.status = 403; e.code = "forbidden"; throw e;
}

function gmailCanonical(email) {
  const [local, domain] = String(email).toLowerCase().split("@");
  return local.split("+")[0].replace(/\./g, "") + "@" + domain;
}
const isLegacyEmail = (email) => /@login\.primex\.local$/i.test(String(email || ""));
const isGmail = (email) => /^[a-z0-9][a-z0-9._-]{3,62}@gmail\.com$/i.test(String(email || ""));

async function writeLog(entry) {
  try {
    await getAdmin().firestore().collection("securityLogs").add({
      ...entry,
      createdAt: admin.firestore.FieldValue.serverTimestamp()
    });
  } catch (e) { console.error("log write failed", e.message); }
}

function wrap(handler) {
  return async (req, res) => {
    try {
      if (req.method !== "POST") return fail(res, 405, "method-not-allowed", "POST only");
      await handler(req, res);
    } catch (e) {
      const status = e.status || 500;
      if (status >= 500) console.error(e);
      fail(res, status, e.code || "server-error", status >= 500 ? "Server error" : e.message);
    }
  };
}

module.exports = {
  admin, getAdmin, OWNER_EMAILS, clientIp, rateLimit, send, fail, parseBody,
  verifyRecaptcha, requireUser, requireAdmin, isOwnerDecoded,
  gmailCanonical, isLegacyEmail, isGmail, writeLog, wrap
};
