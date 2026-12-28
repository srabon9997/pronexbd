const { clientIp, rateLimit, send, fail, parseBody, verifyRecaptcha, wrap } = require("./_lib/common");

// POST /api/recaptcha  { token, action }  ->  { ok:true, score }
module.exports = wrap(async (req, res) => {
  const ip = clientIp(req);
  if (!rateLimit("rc:" + ip, 40, 60 * 1000)) return fail(res, 429, "rate-limited", "Too many requests");
  const { token, action } = parseBody(req);
  const out = await verifyRecaptcha(token, action, ip);
  send(res, 200, { ok: true, score: out.score });
});
