const { getAdmin, clientIp, rateLimit, send, fail, parseBody, writeLog, wrap } = require("./_lib/common");

const EVENTS = new Set([
  "login_success", "login_failed", "register_success", "email_verified", "verification_resent",
  "password_reset_requested", "email_change_requested", "logout"
]);
const cut = (v, n) => (v == null ? null : String(v).slice(0, n));

// POST /api/security { action:"log", event, email?, detail?, device? }  (Authorization optional)
module.exports = wrap(async (req, res) => {
  const ip = clientIp(req);
  if (!rateLimit("sec:" + ip, 30, 60 * 1000)) return fail(res, 429, "rate-limited", "Too many requests");
  const b = parseBody(req);
  if (b.action !== "log" || !EVENTS.has(b.event)) return fail(res, 400, "bad-request", "Bad request");

  let uid = null, verifiedEmail = null;
  const h = req.headers.authorization || "";
  const m = h.match(/^Bearer (.+)$/);
  if (m) {
    try { const d = await getAdmin().auth().verifyIdToken(m[1]); uid = d.uid; verifiedEmail = d.email || null; } catch (e) {}
  }
  const dev = b.device && typeof b.device === "object" ? b.device : {};
  await writeLog({
    event: b.event,
    uid,
    email: cut(verifiedEmail || b.email, 120),
    emailVerifiedByServer: !!verifiedEmail,
    detail: cut(b.detail, 200),
    ip,
    ua: cut(req.headers["user-agent"], 300),
    device: { platform: cut(dev.platform, 60), screen: cut(dev.screen, 20), lang: cut(dev.lang, 20), tz: cut(dev.tz, 60) }
  });
  send(res, 200, { ok: true });
});
