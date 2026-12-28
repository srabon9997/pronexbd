const {
  getAdmin, OWNER_EMAILS, clientIp, rateLimit, send, fail, parseBody,
  requireAdmin, isLegacyEmail, writeLog, wrap
} = require("./_lib/common");

const iso = (s) => (s ? new Date(s).toISOString() : null);

// POST /api/admin   Authorization: Bearer <admin ID token>
//   { action:"listUsers", filter:"all|verified|unverified", pageToken?, pageSize? }
//   { action:"setSuspended", uid, suspended:true|false }       (owner only)
//   { action:"logs", limit? }
module.exports = wrap(async (req, res) => {
  const ip = clientIp(req);
  if (!rateLimit("adm:" + ip, 60, 60 * 1000)) return fail(res, 429, "rate-limited", "Too many requests");
  const ctx = await requireAdmin(req);          // server-side authorization on EVERY call
  const b = parseBody(req);
  const A = getAdmin();
  const db = A.firestore();

  if (b.action === "listUsers") {
    const filter = ["all", "verified", "unverified"].includes(b.filter) ? b.filter : "all";
    const want = Math.min(Math.max(parseInt(b.pageSize, 10) || 50, 10), 200);
    let token = b.pageToken || undefined;
    const rows = [];
    let guard = 0;
    do {
      const page = await A.auth().listUsers(1000, token);
      token = page.pageToken;
      for (const u of page.users) {
        const legacy = isLegacyEmail(u.email);
        const verified = legacy || u.emailVerified === true;
        if (filter === "verified" && !verified) continue;
        if (filter === "unverified" && verified) continue;
        rows.push({
          uid: u.uid, email: u.email || "", verified, legacy, disabled: u.disabled === true,
          created: iso(u.metadata.creationTime), lastSignIn: iso(u.metadata.lastSignInTime)
        });
        if (rows.length >= want) break;
      }
      guard++;
    } while (rows.length < want && token && guard < 6);

    if (rows.length) {
      const refs = rows.map(r => db.collection("users").doc(r.uid));
      const snaps = await db.getAll(...refs, { fieldMask: ["name", "userId", "phone", "banned", "status"] });
      snaps.forEach((s, i) => {
        const d = s.exists ? s.data() : {};
        rows[i].name = d.name || ""; rows[i].userId = d.userId || ""; rows[i].phone = d.phone || "";
        rows[i].banned = d.banned === true; rows[i].profile = s.exists;
      });
    }
    return send(res, 200, { ok: true, users: rows, nextPageToken: token || null });
  }

  if (b.action === "setSuspended") {
    if (!ctx.owner) return fail(res, 403, "owner-only", "Only the owner admin can suspend accounts");
    const uid = String(b.uid || "");
    if (!uid) return fail(res, 400, "bad-request", "uid required");
    const suspend = b.suspended === true;
    const target = await A.auth().getUser(uid);
    if (OWNER_EMAILS.includes(String(target.email || "").toLowerCase())) return fail(res, 400, "protected", "The owner account cannot be suspended");
    const adm = await db.collection("admins").doc(uid).get();
    if (adm.exists) return fail(res, 400, "protected", "Admin accounts cannot be suspended here");

    await A.auth().updateUser(uid, { disabled: suspend });
    if (suspend) await A.auth().revokeRefreshTokens(uid);   // sign them out everywhere
    const ref = db.collection("users").doc(uid);
    if ((await ref.get()).exists) {
      await ref.update({ banned: suspend, updatedAt: A.firestore.FieldValue.serverTimestamp() });
    }
    await writeLog({
      event: suspend ? "account_suspended" : "account_reactivated", uid,
      email: target.email || null, detail: "by " + ctx.decoded.email, ip,
      ua: String(req.headers["user-agent"] || "").slice(0, 300)
    });
    return send(res, 200, { ok: true });
  }

  if (b.action === "logs") {
    const limit = Math.min(Math.max(parseInt(b.limit, 10) || 100, 10), 300);
    const snap = await db.collection("securityLogs").orderBy("createdAt", "desc").limit(limit).get();
    const logs = snap.docs.map(d => {
      const x = d.data();
      return {
        id: d.id, event: x.event, email: x.email || "", uid: x.uid || "", ip: x.ip || "",
        ua: x.ua || "", detail: x.detail || "", device: x.device || {},
        createdAt: x.createdAt && x.createdAt.toDate ? x.createdAt.toDate().toISOString() : null
      };
    });
    return send(res, 200, { ok: true, logs });
  }

  fail(res, 400, "bad-action", "Unknown action");
});
