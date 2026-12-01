// x-purge — paced, official-API-only X post deletion on Cloudflare Workers.
// One deployment = one X account. Reuse by changing env vars + secrets.
import { DurableObject } from "cloudflare:workers";

const X_API = "https://api.x.com";
const AUTH_URL = "https://x.com/i/oauth2/authorize";
const SCOPES = "tweet.read tweet.write users.read offline.access";
const DO_NAME = "main";
const MIN = 60e3;

// ---------------------------------------------------------------- utils
const enc = new TextEncoder();
const dec = new TextDecoder();
const now = () => Date.now();
const b64u = (buf) => {
  const a = new Uint8Array(buf); let s = "";
  for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const b64uDecode = (s) => {
  s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
};
const randB64u = (n = 32) => b64u(crypto.getRandomValues(new Uint8Array(n)));
const jit = (a, b) => a + Math.random() * (b - a);
const padId = (id) => String(id).padStart(20, "0");
const int = (v, d) => (v === undefined || v === "" || isNaN(+v) ? d : Math.trunc(+v));
const num = (v, d) => (v === undefined || v === "" || isNaN(+v) ? d : +v);
const json = (o, status = 200) =>
  new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const text = (t, status = 200) => new Response(t, { status, headers: { "content-type": "text/plain; charset=utf-8" } });

function cfg(env) {
  return {
    username: (env.ALLOWED_X_USERNAME || "").replace(/^@/, "").toLowerCase(),
    keepOldest: int(env.KEEP_OLDEST, 10),
    targetDays: num(env.TARGET_DAYS, 7),
    maxPer15: Math.max(1, int(env.MAX_PER_15MIN, 5)),
    activeHours: env.ACTIVE_HOURS || "",
    tz: env.TIMEZONE || "UTC",
    floor: int(env.RATE_REMAINING_FLOOR, Math.max(0, 48 - Math.max(1, int(env.MAX_PER_15MIN, 5)))),
    paceMode: env.PACE_MODE === "cap" ? "cap" : "spread",
    guard: {
      failLimit: Math.max(1, int(env.AUTH_FAIL_LIMIT, 10)),      // attempts per window before throttling
      windowMs: Math.max(1, num(env.AUTH_FAIL_WINDOW_MIN, 15)) * MIN,
      blockLimit: Math.max(1, int(env.AUTH_BLOCK_LIMIT, 30)),    // attempts per 24h before blocking the IP
      blockMs: Math.max(1, num(env.AUTH_BLOCK_HOURS, 24)) * 3600e3,
    },
    publicUrl: (env.PUBLIC_URL || "").replace(/\/$/, ""),
    deleteCost: num(env.COST_PER_DELETE, 0.01),
    readCost: num(env.COST_PER_READ, 0.001),
    api: env.X_API_BASE || X_API,
  };
}

// ---------------------------------------------------------------- crypto
async function hmacKey(secret) {
  return crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
async function signTok(secret, payload) {
  const data = b64u(enc.encode(JSON.stringify(payload)));
  const sig = await crypto.subtle.sign("HMAC", await hmacKey(secret), enc.encode(data));
  return `${data}.${b64u(sig)}`;
}
async function verifyTok(secret, tok) {
  if (!tok || !secret) return null;
  const [data, sig] = tok.split(".");
  if (!data || !sig) return null;
  try {
    const ok = await crypto.subtle.verify("HMAC", await hmacKey(secret), b64uDecode(sig), enc.encode(data));
    if (!ok) return null;
    const p = JSON.parse(dec.decode(b64uDecode(data)));
    return p.exp && p.exp < now() ? null : p;
  } catch { return null; }
}
async function aesKey(k) { return crypto.subtle.importKey("raw", b64uDecode(k), "AES-GCM", false, ["encrypt", "decrypt"]); }
async function encrypt(k, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await aesKey(k), enc.encode(JSON.stringify(obj)));
  return `${b64u(iv)}.${b64u(ct)}`;
}
async function decrypt(k, s) {
  const [iv, ct] = s.split(".");
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64uDecode(iv) }, await aesKey(k), b64uDecode(ct));
  return JSON.parse(dec.decode(pt));
}
function getCookie(req, name) {
  for (const part of (req.headers.get("cookie") || "").split(/;\s*/)) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i) === name) return decodeURIComponent(part.slice(i + 1));
  }
  return null;
}
const setCookie = (n, v, maxAge) => `${n}=${encodeURIComponent(v)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
const clientId = (env) => String(env.X_CLIENT_ID || "").trim();
const basicAuth = (env) => "Basic " + btoa(`${clientId(env)}:${String(env.X_CLIENT_SECRET || "").trim()}`);

// Token endpoint call. Confidential client (Basic auth) first; if X rejects the client
// auth as unauthorized_client, retry as a public client (client_id in body, no secret).
async function tokenRequest(env, apiBase, params) {
  const body = new URLSearchParams({ ...params, client_id: clientId(env) }).toString();
  const ct = { "content-type": "application/x-www-form-urlencoded" };
  const url = `${apiBase}/2/oauth2/token`;
  const r = await fetch(url, { method: "POST", headers: { ...ct, authorization: basicAuth(env) }, body });
  const j = await r.json().catch(() => ({}));
  if (r.ok || r.status !== 401 || j.error !== "unauthorized_client") return { ok: r.ok, status: r.status, j, mode: "confidential" };
  const r2 = await fetch(url, { method: "POST", headers: ct, body });
  const j2 = await r2.json().catch(() => ({}));
  if (r2.ok) return { ok: true, status: r2.status, j: j2, mode: "public" };
  return { ok: false, status: r.status, j: { confidential: j, public_retry: { status: r2.status, ...j2 } }, mode: "failed" };
}

// ---------------------------------------------------------------- time windows
function hours(c) { const m = /^(\d{1,2})-(\d{1,2})$/.exec(c.activeHours); return m ? [+m[1], +m[2]] : null; }
function hourAt(tz, t) { return +new Intl.DateTimeFormat("en-GB", { timeZone: tz, hour: "2-digit", hourCycle: "h23" }).format(new Date(t)) % 24; }
function isActive(c, t) {
  const h = hours(c); if (!h || h[0] === h[1]) return true;
  const x = hourAt(c.tz, t);
  return h[0] < h[1] ? x >= h[0] && x < h[1] : x >= h[0] || x < h[1];
}
function nextActive(c, t) { for (let i = 1; i <= 24 * 12; i++) { const tt = t + i * 5 * MIN; if (isActive(c, tt)) return tt; } return t + 5 * MIN; }
function activeFraction(c) { const h = hours(c); if (!h || h[0] === h[1]) return 1; return (h[0] < h[1] ? h[1] - h[0] : 24 - h[0] + h[1]) / 24; }

// Average gap between deletes. "spread": stretch n deletes over TARGET_DAYS (never faster than the cap).
// "cap": run at MAX_PER_15MIN; TARGET_DAYS is only an upper bound.
function baseGap(c, n) {
  const capGap = (15 * MIN) / c.maxPer15;
  if (c.paceMode === "cap") return capGap;
  return Math.max((c.targetDays * 86400e3 * activeFraction(c)) / Math.max(n, 1), capGap);
}

class AuthError extends Error {}

// ---------------------------------------------------------------- worker
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const c = cfg(env);
    const stub = env.CLEANER.get(env.CLEANER.idFromName(DO_NAME));
    const missing = ["X_CLIENT_ID", "X_CLIENT_SECRET", "TOKEN_ENC_KEY", "SESSION_SECRET", "ALLOWED_X_USERNAME", "PUBLIC_URL"].filter((k) => !env[k]);
    const ip = req.headers.get("cf-connecting-ip") || "unknown";
    try {
      // A valid operator session is never throttled; everyone else goes through the per-IP guard.
      const sess = await verifyTok(env.SESSION_SECRET, getCookie(req, "sess"));
      if (!sess) {
        const g = await stub.guard(ip);
        if (!g.ok) {
          if (g.status === 429) await stub.recordAttempt(ip, "request while throttled");
          const secs = Math.max(1, Math.ceil((g.retry - now()) / 1000));
          return new Response(g.status === 403 ? "Access blocked." : "Too many attempts. Try again later.",
            { status: g.status, headers: { "content-type": "text/plain; charset=utf-8", "retry-after": String(secs), "cache-control": "no-store" } });
        }
      }
      if (url.pathname === "/auth/login") {
        if (missing.length) return text("Service not configured.", 503);
        await stub.recordAttempt(ip, "sign-in started");
        return login(env, c);
      }
      if (url.pathname === "/auth/callback") {
        const res = await callback(req, env, c, stub);
        if (res.status >= 400) await stub.recordAttempt(ip, `sign-in failed (${res.status})`);
        else await stub.clearAttempts(ip);
        return res;
      }
      if (url.pathname === "/auth/logout" && req.method === "POST")
        return new Response(null, { status: 303, headers: { location: "/", "set-cookie": setCookie("sess", "", 0) } });

      if (url.pathname === "/") {
        const nonce = randB64u(16);
        return new Response(page(!!sess, c, nonce, missing), {
          headers: {
            "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-frame-options": "DENY",
            "referrer-policy": "no-referrer",
            "content-security-policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
          },
        });
      }
      if (!url.pathname.startsWith("/api/")) return text("Not found", 404);
      if (!sess) { await stub.recordAttempt(ip, "unauthorized API call"); return json({ error: "unauthorized" }, 401); }
      if (!(await stub.isOwner(sess.uid))) return json({ error: "forbidden" }, 403);
      if (req.method !== "GET" && req.headers.get("x-cleaner") !== "1") return json({ error: "bad request" }, 400);

      const body = req.method === "POST" ? await req.json().catch(() => ({})) : {};
      switch (`${req.method} ${url.pathname}`) {
        case "GET /api/status": return json(await stub.status());
        case "POST /api/inventory": return json(await stub.startInventory());
        case "POST /api/import": return json(await stub.importPosts(body.posts));
        case "POST /api/start": return json(await stub.start(body.confirm));
        case "POST /api/pause": return json(await stub.pause("Paused by operator"));
        case "POST /api/resume": return json(await stub.resume());
        case "POST /api/cancel": return json(await stub.cancel());
        case "POST /api/reset": return json(await stub.resetQueue(body.confirm));
        case "GET /api/log.csv":
          return new Response(await stub.logCsv(), {
            headers: { "content-type": "text/csv; charset=utf-8", "content-disposition": `attachment; filename="deleted-posts.csv"` },
          });
      }
      return json({ error: "not found" }, 404);
    } catch (e) {
      return json({ error: String(e?.message || e) }, 500);
    }
  },
};

async function login(env, c) {
  const state = randB64u(16), verifier = randB64u(48);
  const challenge = b64u(await crypto.subtle.digest("SHA-256", enc.encode(verifier)));
  const p = new URLSearchParams({
    response_type: "code", client_id: clientId(env), redirect_uri: `${c.publicUrl}/auth/callback`,
    scope: SCOPES, state, code_challenge: challenge, code_challenge_method: "S256",
  });
  const tok = await signTok(env.SESSION_SECRET, { state, verifier, exp: now() + 10 * MIN });
  return new Response(null, { status: 302, headers: { location: `${AUTH_URL}?${p}`, "set-cookie": setCookie("oauth", tok, 600) } });
}

async function callback(req, env, c, stub) {
  const url = new URL(req.url);
  if (url.searchParams.get("error")) return text(`X returned: ${url.searchParams.get("error")}`, 400);
  const o = await verifyTok(env.SESSION_SECRET, getCookie(req, "oauth"));
  if (!o || o.state !== url.searchParams.get("state")) return text("State mismatch or expired. Go back and sign in again.", 400);

  const tr = await tokenRequest(env, c.api, {
    grant_type: "authorization_code", code: url.searchParams.get("code") || "",
    redirect_uri: `${c.publicUrl}/auth/callback`, code_verifier: o.verifier,
  });
  const t = tr.j;
  if (!tr.ok || !t.access_token)
    return text(`Token exchange failed (${tr.status}): ${JSON.stringify(t)}\n\nCheck in the X developer console: OAuth 2.0 Client ID/Secret (not API Key/Secret), app type Web App, callback ${c.publicUrl}/auth/callback.`, 502);
  if (!t.refresh_token) return text("No refresh token returned — offline.access scope missing on the X App.", 502);

  const me = await fetch(`${c.api}/2/users/me?user.fields=public_metrics`, { headers: { authorization: `Bearer ${t.access_token}` } });
  const u = (await me.json().catch(() => ({}))).data;
  if (!u) return text(`/2/users/me failed (${me.status})`, 502);
  if (u.username.toLowerCase() !== c.username) {
    await fetch(`${c.api}/2/oauth2/revoke`, {
      method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", authorization: basicAuth(env) },
      body: new URLSearchParams({ token: t.refresh_token, token_type_hint: "refresh_token" }),
    }).catch(() => {});
    return text("This X account is not authorized for this deployment.", 403);
  }
  const res = await stub.linkAccount({
    tokens: { access: t.access_token, refresh: t.refresh_token, exp: now() + (t.expires_in || 7200) * 1000 },
    user: { id: u.id, username: u.username, tweet_count: u.public_metrics?.tweet_count ?? null },
  });
  if (res.error) return text(res.error, 403);
  const h = new Headers({ location: "/" });
  h.append("set-cookie", setCookie("sess", await signTok(env.SESSION_SECRET, { uid: u.id, exp: now() + 12 * 3600e3 }), 12 * 3600));
  h.append("set-cookie", setCookie("oauth", "", 0));
  return new Response(null, { status: 302, headers: h });
}

// ---------------------------------------------------------------- durable object
export class Cleaner extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.c = cfg(env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
      CREATE TABLE IF NOT EXISTS posts (
        id TEXT PRIMARY KEY, idp TEXT NOT NULL, created_at TEXT, text TEXT, kind TEXT,
        source_id TEXT, status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
        error TEXT, origin TEXT, deleted_at INTEGER);
      CREATE INDEX IF NOT EXISTS posts_status ON posts(status, idp);
      CREATE TABLE IF NOT EXISTS events (ts INTEGER, level TEXT, msg TEXT);
      CREATE TABLE IF NOT EXISTS auth_attempts (ip TEXT NOT NULL, ts INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS auth_attempts_ip ON auth_attempts(ip, ts);
      CREATE TABLE IF NOT EXISTS ip_blocks (ip TEXT PRIMARY KEY, until INTEGER NOT NULL);
    `);
  }

  kget(k, d = null) { const r = this.sql.exec("SELECT v FROM kv WHERE k=?", k).toArray()[0]; return r ? JSON.parse(r.v) : d; }
  kset(k, v) { this.sql.exec("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", k, JSON.stringify(v)); }
  log(level, msg) {
    this.sql.exec("INSERT INTO events VALUES(?,?,?)", now(), level, String(msg).slice(0, 500));
    this.sql.exec("DELETE FROM events WHERE rowid NOT IN (SELECT rowid FROM events ORDER BY ts DESC LIMIT 400)");
  }
  phase() { return this.kget("phase", "idle"); }
  setPhase(p, reason = null) { this.kset("phase", p); this.kset("reason", reason); }
  async schedule(ts) { this.kset("next_at", ts); await this.ctx.storage.setAlarm(ts); }
  async unschedule() { this.kset("next_at", null); await this.ctx.storage.deleteAlarm(); }

  // -------- per-IP guard for unauthenticated traffic
  guard(ip) {
    const g = this.c.guard, t = now();
    const b = this.sql.exec("SELECT until FROM ip_blocks WHERE ip=?", ip).toArray()[0];
    if (b && b.until > t) return { ok: false, status: 403, retry: b.until };
    const r = this.sql.exec("SELECT count(*) n, min(ts) first FROM auth_attempts WHERE ip=? AND ts>?", ip, t - g.windowMs).one();
    if (r.n >= g.failLimit) return { ok: false, status: 429, retry: r.first + g.windowMs };
    return { ok: true };
  }
  recordAttempt(ip, why) {
    const g = this.c.guard, t = now();
    this.sql.exec("DELETE FROM auth_attempts WHERE ts < ?", t - 24 * 3600e3);
    this.sql.exec("DELETE FROM ip_blocks WHERE until < ?", t);
    this.sql.exec("INSERT INTO auth_attempts VALUES(?,?)", ip, t);
    const day = this.sql.exec("SELECT count(*) n FROM auth_attempts WHERE ip=?", ip).one().n;
    const win = this.sql.exec("SELECT count(*) n FROM auth_attempts WHERE ip=? AND ts>?", ip, t - g.windowMs).one().n;
    if (day >= g.blockLimit) {
      this.sql.exec("INSERT INTO ip_blocks VALUES(?,?) ON CONFLICT(ip) DO UPDATE SET until=excluded.until", ip, t + g.blockMs);
      this.log("error", `Blocked IP ${ip} for ${Math.round(g.blockMs / 3600e3)}h after ${day} attempts in 24h (last: ${why})`);
    } else if (win === g.failLimit) {
      this.log("warn", `Throttled IP ${ip}: ${win} attempts in ${Math.round(g.windowMs / MIN)} min (last: ${why})`);
    }
  }
  clearAttempts(ip) { this.sql.exec("DELETE FROM auth_attempts WHERE ip=?", ip); }

  // -------- auth
  isOwner(uid) { const u = this.kget("user"); return !!u && u.id === uid; }
  async linkAccount({ tokens, user }) {
    const pinned = this.kget("user");
    if (pinned && pinned.id !== user.id) return { error: "This X account is not authorized for this deployment." };
    this.kset("user", { ...user, connected_at: now() });
    await this.saveTokens(tokens);
    this.kset("auth_fail", 0);
    if (this.phase() === "needs_reconnect") this.setPhase("paused", "Reconnected — press Resume");
    this.log("info", `Connected as @${user.username} (profile count: ${user.tweet_count ?? "n/a"})`);
    return { ok: true };
  }
  async saveTokens(t) { this.kset("tokens", await encrypt(this.env.TOKEN_ENC_KEY, t)); }
  async accessToken(force = false) {
    const s = this.kget("tokens");
    if (!s) throw new AuthError("Not connected");
    const t = await decrypt(this.env.TOKEN_ENC_KEY, s);
    if (!force && t.exp - now() > 5 * MIN) return t.access;
    const tr = await tokenRequest(this.env, this.c.api, { grant_type: "refresh_token", refresh_token: t.refresh });
    const j = tr.j;
    if (!tr.ok || !j.access_token) throw new AuthError(`Token refresh failed (${tr.status} ${JSON.stringify(j).slice(0, 200)})`);
    await this.saveTokens({ access: j.access_token, refresh: j.refresh_token || t.refresh, exp: now() + (j.expires_in || 7200) * 1000 });
    return j.access_token;
  }
  async xfetch(method, path, force = false) {
    const tok = await this.accessToken(force);
    const r = await fetch(this.c.api + path, { method, headers: { authorization: `Bearer ${tok}` } });
    const h = (k) => (r.headers.has(k) ? +r.headers.get(k) : null);
    const rl = { limit: h("x-rate-limit-limit"), remaining: h("x-rate-limit-remaining"), reset: h("x-rate-limit-reset") ? h("x-rate-limit-reset") * 1000 : null };
    let body = null; try { body = await r.json(); } catch {}
    return { status: r.status, body, rl };
  }
  errMsg(r) {
    const b = r.body || {};
    return [b.title, b.detail, b.type, b.errors?.map((e) => e.message || e.detail).join("; ")].filter(Boolean).join(" | ").slice(0, 300) || `HTTP ${r.status}`;
  }

  // -------- operator actions
  async startInventory() {
    if (!["idle", "ready", "done"].includes(this.phase())) return { error: `Cannot sync while ${this.phase()}` };
    this.kset("inv", { next: null, pages: 0, fetched: 0, started_at: now(), done: false });
    this.setPhase("inventory");
    this.log("info", "Inventory started");
    await this.schedule(now() + 1000);
    return { ok: true };
  }
  importPosts(posts) {
    if (["running", "inventory"].includes(this.phase())) return { error: "Pause first" };
    if (!Array.isArray(posts)) return { error: "posts[] required" };
    let n = 0;
    for (const p of posts.slice(0, 5000)) {
      if (!/^\d{1,20}$/.test(String(p.id))) continue;
      const kind = ["post", "reply", "quote", "repost"].includes(p.kind) ? p.kind : "post";
      this.sql.exec(
        `INSERT INTO posts(id,idp,created_at,text,kind,origin) VALUES(?,?,?,?,?,'archive') ON CONFLICT(id) DO NOTHING`,
        String(p.id), padId(p.id), p.created_at ? String(p.created_at) : null, String(p.text || "").slice(0, 1000), kind);
      n++;
    }
    this.kset("archive_imported", true);
    this.recomputeKeep();
    if (this.phase() === "idle") this.setPhase("ready");
    this.log("info", `Imported ${n} posts from archive`);
    return { ok: true, imported: n };
  }
  recomputeKeep() {
    this.sql.exec("UPDATE posts SET status='pending' WHERE status='keep'");
    if (this.c.keepOldest > 0)
      this.sql.exec(
        `UPDATE posts SET status='keep' WHERE id IN (SELECT id FROM posts WHERE kind!='repost' AND status='pending' ORDER BY idp ASC LIMIT ?)`,
        this.c.keepOldest);
  }
  pendingCount() { return this.sql.exec("SELECT count(*) n FROM posts WHERE status IN ('pending','in_flight')").one().n; }
  async start(confirm) {
    if (!["ready", "done"].includes(this.phase())) return { error: `Cannot start while ${this.phase()}` };
    const n = this.pendingCount();
    if (!n) return { error: "Nothing to delete" };
    if (confirm !== `DELETE ${n}`) return { error: `Type exactly: DELETE ${n}` };
    const c = this.c;
    const base = baseGap(c, n);
    this.kset("run", { started_at: now(), total: n, base_ms: Math.round(base) });
    this.kset("consec", 0);
    this.setPhase("running");
    this.log("info", `Run started: ${n} to delete, avg gap ${(base / 1000).toFixed(0)}s, pace ${c.paceMode}, cap ${c.maxPer15}/15min`);
    await this.schedule(now() + 5000);
    return { ok: true };
  }
  async pause(reason) {
    if (!["running", "inventory"].includes(this.phase())) return { error: `Not running (${this.phase()})` };
    const wasInv = this.phase() === "inventory";
    await this.unschedule();
    this.kset("resume_to", wasInv ? "inventory" : "running");
    this.setPhase("paused", reason);
    this.log("warn", reason);
    return { ok: true };
  }
  async resume() {
    if (!["paused", "halted"].includes(this.phase())) return { error: `Cannot resume from ${this.phase()}` };
    if (!this.kget("tokens")) return { error: "Reconnect first" };
    this.kset("consec", 0);
    this.setPhase(this.kget("resume_to", "running"));
    this.log("info", "Resumed by operator");
    await this.schedule(now() + 5000);
    return { ok: true };
  }
  // Wipe the queue (pending/failed/kept/in-flight) and run state. Keeps: posts already deleted
  // (audit log), tokens + pinned user, rate-limit memory (reqs, rl). Next step: Sync.
  async resetQueue(confirm) {
    const p = this.phase();
    if (!["idle", "ready", "done", "paused", "halted"].includes(p)) return { error: `Pause first (currently ${p})` };
    if (confirm !== "RESET") return { error: "Type exactly: RESET" };
    await this.unschedule();
    const n = this.sql.exec("SELECT count(*) n FROM posts WHERE status!='deleted'").one().n;
    this.sql.exec("DELETE FROM posts WHERE status!='deleted'");
    for (const k of ["inv", "run", "consec", "archive_imported", "resume_to", "next_at"]) this.sql.exec("DELETE FROM kv WHERE k=?", k);
    this.setPhase("idle", "Queue reset — run Sync");
    const kept = this.sql.exec("SELECT count(*) n FROM posts").one().n;
    this.log("warn", `Queue reset by operator: removed ${n} queued rows; kept ${kept} deleted-post log entries`);
    return { ok: true, removed: n };
  }

  async cancel() {
    await this.unschedule();
    this.sql.exec("UPDATE posts SET status='pending' WHERE status='in_flight'");
    this.setPhase(this.sql.exec("SELECT count(*) n FROM posts").one().n ? "ready" : "idle", "Cancelled by operator");
    this.log("warn", "Cancelled by operator");
    return { ok: true };
  }
  async halt(reason) {
    await this.unschedule();
    this.kset("resume_to", "running");
    this.setPhase("halted", reason);
    this.log("error", `HALTED: ${reason}`);
  }
  async needsReconnect(reason) {
    await this.unschedule();
    this.kset("resume_to", this.phase() === "inventory" ? "inventory" : "running");
    this.setPhase("needs_reconnect", reason);
    this.log("error", `Reconnect needed: ${reason}`);
  }
  async errorBump(msg) {
    const n = this.kget("consec", 0) + 1;
    this.kset("consec", n);
    this.log("warn", `${msg} (consecutive errors: ${n})`);
    if (n >= 3) { await this.unschedule(); this.setPhase("paused", `Auto-paused after 3 consecutive errors: ${msg}`); this.log("error", "Auto-paused"); return true; }
    return false;
  }

  // -------- alarm loop
  async alarm() {
    try {
      const p = this.phase();
      if (p === "inventory") await this.inventoryTick();
      else if (p === "running") await this.deleteTick();
    } catch (e) {
      if (e instanceof AuthError) await this.needsReconnect(e.message);
      else if (!(await this.errorBump(`Internal: ${e?.message || e}`))) await this.schedule(now() + 10 * MIN);
    }
  }

  async inventoryTick() {
    const inv = this.kget("inv"), user = this.kget("user");
    if (inv.pages === 0 && !inv.next) {
      const me = await this.xfetch("GET", "/2/users/me?user.fields=public_metrics", this.kget("auth_fail", 0) > 0);
      const tc = me.body?.data?.public_metrics?.tweet_count;
      if (me.status === 200 && tc != null) { user.tweet_count = tc; if (me.body.data.username) user.username = me.body.data.username; this.kset("user", user); this.log("info", `Profile count now ${tc}`); }
    }
    const q = new URLSearchParams({ max_results: "100", "tweet.fields": "created_at,referenced_tweets" });
    if (inv.next) q.set("pagination_token", inv.next);
    const r = await this.xfetch("GET", `/2/users/${user.id}/tweets?${q}`, (this.kget("auth_fail", 0)) > 0);
    if (r.status === 429) { this.log("warn", "Inventory 429 — waiting for reset"); return this.schedule((r.rl.reset || now() + 15 * MIN) + jit(2 * MIN, 5 * MIN)); }
    if (r.status === 401) {
      const f = this.kget("auth_fail", 0) + 1; this.kset("auth_fail", f);
      if (f >= 2) throw new AuthError("401 on inventory after refresh");
      return this.schedule(now() + MIN);
    }
    if (r.status === 403) return this.halt(`Inventory 403: ${this.errMsg(r)}`);
    if (r.status >= 400 || r.status === 0) {
      if (!(await this.errorBump(`Inventory ${r.status}: ${this.errMsg(r)}`))) await this.schedule(now() + 5 * MIN);
      return;
    }
    this.kset("auth_fail", 0); this.kset("consec", 0);
    const rows = r.body?.data || [];
    for (const p of rows) {
      const ref = p.referenced_tweets || [];
      const rt = ref.find((x) => x.type === "retweeted");
      const kind = rt ? "repost" : ref.some((x) => x.type === "replied_to") ? "reply" : ref.some((x) => x.type === "quoted") ? "quote" : "post";
      this.sql.exec(
        `INSERT INTO posts(id,idp,created_at,text,kind,source_id,origin) VALUES(?,?,?,?,?,?,'timeline')
         ON CONFLICT(id) DO UPDATE SET created_at=excluded.created_at, text=excluded.text, kind=excluded.kind, source_id=excluded.source_id, origin='timeline'`,
        p.id, padId(p.id), p.created_at || null, (p.text || "").slice(0, 1000), kind, rt ? rt.id : null);
    }
    inv.pages++; inv.fetched += rows.length; inv.next = r.body?.meta?.next_token || null;
    if (inv.next) { this.kset("inv", inv); return this.schedule(now() + jit(20e3, 45e3)); }
    inv.done = true; inv.finished_at = now(); this.kset("inv", inv);
    this.recomputeKeep();
    this.setPhase("ready");
    this.log("info", `Inventory done: ${inv.fetched} posts in ${inv.pages} pages`);
    await this.unschedule();
  }

  async deleteTick() {
    const c = this.c, t = now();
    if (!isActive(c, t)) return this.schedule(nextActive(c, t) + jit(0, 20 * MIN));

    const reqs = this.kget("reqs", []).filter((x) => x > t - 15 * MIN);
    if (reqs.length >= c.maxPer15) { this.kset("reqs", reqs); return this.schedule(reqs[0] + 15 * MIN + jit(30e3, 3 * MIN)); }
    const rl = this.kget("rl");
    if (rl && rl.remaining != null && rl.remaining < c.floor && rl.reset && rl.reset > t) return this.schedule(rl.reset + jit(2 * MIN, 8 * MIN));

    this.sql.exec("UPDATE posts SET status='pending' WHERE status='in_flight'");
    const row = this.sql.exec("SELECT * FROM posts WHERE status='pending' ORDER BY idp DESC LIMIT 1").toArray()[0];
    if (!row) {
      this.setPhase("done", "Queue empty");
      this.log("info", "Run complete");
      return this.unschedule();
    }
    this.sql.exec("UPDATE posts SET status='in_flight', attempts=attempts+1 WHERE id=?", row.id);
    reqs.push(t); this.kset("reqs", reqs);

    const uid = this.kget("user").id;
    const path = row.kind === "repost" && row.source_id ? `/2/users/${uid}/retweets/${row.source_id}` : `/2/tweets/${row.id}`;
    const r = await this.xfetch("DELETE", path, this.kget("auth_fail", 0) > 0);
    if (r.rl.remaining != null) this.kset("rl", { ...r.rl, at: t });
    const back = (err = null) => this.sql.exec("UPDATE posts SET status='pending', error=? WHERE id=?", err, row.id);
    const label = `${row.kind} ${row.id}`;

    if (r.status === 200 && (r.body?.data?.deleted === true || r.body?.data?.retweeted === false)) {
      this.sql.exec("UPDATE posts SET status='deleted', deleted_at=?, error=NULL WHERE id=?", t, row.id);
      this.kset("consec", 0); this.kset("auth_fail", 0);
    } else if (r.status === 404) {
      this.sql.exec("UPDATE posts SET status='deleted', deleted_at=?, error='already gone (404)' WHERE id=?", t, row.id);
      this.kset("consec", 0);
    } else if (r.status === 429) {
      back("429");
      this.log("warn", `429 on ${label} — sleeping to reset`);
      return this.schedule((r.rl.reset || t + 15 * MIN) + jit(5 * MIN, 15 * MIN));
    } else if (r.status === 401) {
      back("401");
      const f = this.kget("auth_fail", 0) + 1; this.kset("auth_fail", f);
      if (f >= 2) throw new AuthError("401 after token refresh");
      return this.schedule(t + MIN);
    } else if (r.status === 403) {
      back(this.errMsg(r));
      return this.halt(`403 on ${label}: ${this.errMsg(r)}`);
    } else if (r.status === 402 || /usage-capped|credit/i.test(JSON.stringify(r.body || ""))) {
      back("credits/usage cap");
      return this.pause(`Credits or usage cap: ${this.errMsg(r)}`);
    } else {
      const msg = `${r.status} on ${label}: ${this.errMsg(r)}`;
      if (r.status >= 400 && r.status < 500 && row.attempts + 1 >= 3) this.sql.exec("UPDATE posts SET status='failed', error=? WHERE id=?", msg, row.id);
      else back(msg);
      if (await this.errorBump(msg)) return;
      return this.schedule(t + jit(5 * MIN, 10 * MIN));
    }

    const base = this.kget("run")?.base_ms || 6 * MIN;
    await this.schedule(t + Math.max(base * jit(0.6, 1.4), 20e3));
  }

  // -------- read models
  status() {
    const c = this.c;
    const counts = {};
    for (const r of this.sql.exec("SELECT status, kind, count(*) n FROM posts GROUP BY status, kind").toArray()) {
      counts[r.status] ??= { total: 0 }; counts[r.status][r.kind] = r.n; counts[r.status].total += r.n;
    }
    const tot = (s) => counts[s]?.total || 0;
    const all = this.sql.exec("SELECT count(*) n FROM posts").one().n;
    const remaining = tot("pending") + tot("in_flight");
    const run = this.kget("run"), user = this.kget("user"), inv = this.kget("inv");
    const base = run?.base_ms || baseGap(c, remaining);
    const live = all - tot("deleted");
    const gap = user?.tweet_count != null && inv?.done && this.phase() === "ready" ? user.tweet_count - live : null;
    return {
      phase: this.phase(), reason: this.kget("reason"), user, inv, run,
      next_at: this.kget("next_at"), rl: this.kget("rl"),
      counts, all, live, remaining, deleted: tot("deleted"), failed: tot("failed"), keep: tot("keep"),
      eta: remaining ? now() + (remaining * base) / activeFraction(c) : null,
      cost: { reads_spent: +((inv?.fetched || 0) * c.readCost).toFixed(3), deletes_to_go: +(remaining * c.deleteCost).toFixed(2), per_delete: c.deleteCost },
      gap, archive_imported: this.kget("archive_imported", false),
      config: { keepOldest: c.keepOldest, targetDays: c.targetDays, maxPer15: c.maxPer15, paceMode: c.paceMode, activeHours: c.activeHours || "24h", tz: c.tz, username: c.username },
      confirm_phrase: `DELETE ${remaining}`,
      kept: this.sql.exec("SELECT id, created_at, kind, text FROM posts WHERE status='keep' ORDER BY idp ASC").toArray(),
      failures: this.sql.exec("SELECT id, kind, error FROM posts WHERE status='failed' ORDER BY idp DESC LIMIT 20").toArray(),
      events: this.sql.exec("SELECT ts, level, msg FROM events ORDER BY ts DESC LIMIT 40").toArray(),
    };
  }
  logCsv() {
    const q = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
    const rows = this.sql.exec("SELECT id, created_at, kind, text, deleted_at, error FROM posts WHERE status='deleted' ORDER BY deleted_at ASC").toArray();
    return ["id,created_at,kind,deleted_at,note,text",
      ...rows.map((r) => [q(r.id), q(r.created_at), q(r.kind), q(new Date(r.deleted_at).toISOString()), q(r.error), q(r.text)].join(","))].join("\n");
  }
}

// ---------------------------------------------------------------- dashboard
function page(authed, c, nonce, missing) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>x-purge</title>
<style>
:root{--bg:#0b0d10;--fg:#e8eaed;--mut:#8b929b;--line:#1f242b;--card:#12161b;--acc:#4da3ff;--ok:#3ecf8e;--warn:#f5a524;--bad:#ff5d5d}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:760px;margin:0 auto;padding:20px 16px 60px}h1{font-size:18px;margin:0}small,.mut{color:var(--mut)}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.sp{justify-content:space-between}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;margin-top:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px}
.k{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--mut)}.v{font-size:22px;font-variant-numeric:tabular-nums}
.pill{padding:2px 10px;border-radius:99px;border:1px solid var(--line);font-size:12px}
.p-running{color:var(--ok);border-color:var(--ok)}.p-halted,.p-needs_reconnect{color:var(--bad);border-color:var(--bad)}.p-paused,.p-inventory{color:var(--warn);border-color:var(--warn)}
button,a.btn{background:#1b2129;color:var(--fg);border:1px solid #2a313a;border-radius:8px;padding:8px 14px;font:inherit;cursor:pointer;text-decoration:none}
button.pri,a.pri{background:var(--acc);border-color:var(--acc);color:#04111f;font-weight:600}button.dng{border-color:var(--bad);color:var(--bad)}
input{background:#0b0d10;border:1px solid #2a313a;color:var(--fg);border-radius:8px;padding:8px 10px;font:inherit;min-width:180px}
.bar{height:8px;background:#1b2129;border-radius:99px;overflow:hidden}.bar>i{display:block;height:100%;background:var(--ok);width:0}
.ev{font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;max-height:260px;overflow:auto;white-space:pre-wrap}
.e-warn{color:var(--warn)}.e-error{color:var(--bad)}.note{border-left:3px solid var(--warn);padding-left:10px}.bad{border-left-color:var(--bad)}
ol{padding-left:20px;margin:6px 0}li{margin:3px 0}.hide{display:none}
</style></head><body><main>
<div class="row sp"><h1>x-purge <span class="mut" id="who"></span></h1><span id="phase" class="pill">…</span></div>
${missing.length ? `<div class="card note bad">Service not configured.</div>` : ""}
${!authed ? `<div class="card"><p>Sign in with the authorized X account for this deployment. Unauthorized accounts are rejected, and repeated failed attempts are rate-limited and then blocked.</p><a class="btn pri" href="/auth/login">Sign in with X</a></div>` : `
<div id="reason" class="card note hide"></div>
<div class="card"><div class="grid">
<div><div class="k">Deleted</div><div class="v" id="deleted">–</div></div>
<div><div class="k">Remaining</div><div class="v" id="remaining">–</div></div>
<div><div class="k">Failed</div><div class="v" id="failed">–</div></div>
<div><div class="k">Kept</div><div class="v" id="keep">–</div></div></div>
<div class="bar" style="margin-top:12px"><i id="bar"></i></div>
<div class="row sp" style="margin-top:8px"><small id="eta"></small><small id="next"></small></div>
<small id="meta" class="mut"></small></div>
<div class="card"><div class="row" id="actions"></div><div id="confirmBox" class="hide" style="margin-top:12px">
<p class="note">Deletion is permanent. Posts leave the profile and X search, but quotes, screenshots and copies others made stay up. Estimated delete cost: <b id="estCost"></b> (verify the per-request rate in the Developer Console).</p>
<div class="row"><input id="confirm" autocomplete="off" placeholder=""><button class="dng" id="go">Start deletion</button></div></div></div>
<div id="gapBox" class="card note hide"></div>
<div class="card"><div class="k">Kept (oldest ${c.keepOldest}, reposts excluded)</div><ol id="kept"></ol></div>
<div class="card"><div class="row sp"><div class="k">Activity</div><a class="btn" href="/api/log.csv">Export deletion log (CSV)</a></div><div class="ev" id="events"></div></div>
<div class="card"><div class="k">Archive fallback</div><small>Only if the timeline sync misses posts. Upload <code>data/tweets.js</code> from the X archive — parsed in this browser, only id/date/text/kind are sent.</small>
<div class="row" style="margin-top:8px"><input type="file" id="arch" accept=".js,.json"><button id="imp">Import</button></div></div>
<form method="post" action="/auth/logout" style="margin-top:14px"><button>Sign out</button></form>`}
</main>
${authed ? `<script nonce="${nonce}">
const $=id=>document.getElementById(id);let S=null;
const fmt=t=>t?new Date(t).toLocaleString():'–';
async function api(p,b){const r=await fetch('/api/'+p,{method:'POST',headers:{'content-type':'application/json','x-cleaner':'1'},body:JSON.stringify(b||{})});const j=await r.json().catch(()=>({}));if(j.error)alert(j.error);await load();}
function btn(label,fn,cls){const b=document.createElement('button');b.textContent=label;if(cls)b.className=cls;b.onclick=fn;return b;}
async function load(){
 const r=await fetch('/api/status');if(r.status===401){location.reload();return;}S=await r.json();
 $('who').textContent=S.user?('@'+S.user.username):'';$('phase').textContent=S.phase.replace('_',' ');$('phase').className='pill p-'+S.phase;
 $('deleted').textContent=S.deleted;$('remaining').textContent=S.remaining;$('failed').textContent=S.failed;$('keep').textContent=S.keep;
 const tot=S.deleted+S.remaining+S.failed;$('bar').style.width=(tot?100*S.deleted/tot:0)+'%';
 $('eta').textContent=S.remaining?'ETA ≈ '+fmt(S.eta):'';$('next').textContent=S.next_at?'next action '+fmt(S.next_at):'';
 $('meta').textContent=(S.config.paceMode==='cap'?'pace: cap (≤'+S.config.targetDays+'d)':'pace: spread '+S.config.targetDays+'d')+' · max '+S.config.maxPer15+'/15min · hours '+S.config.activeHours+' '+S.config.tz+(S.rl?' · X remaining '+S.rl.remaining+'/'+S.rl.limit:'')+(S.inv?' · inventory '+S.inv.fetched+' posts / '+S.inv.pages+' pages':'')+' · reads ≈ $'+S.cost.reads_spent;
 const rs=$('reason');if(S.reason&&!['running','done'].includes(S.phase)){rs.textContent=S.reason;rs.classList.remove('hide');rs.classList.toggle('bad',['halted','needs_reconnect'].includes(S.phase));}else rs.classList.add('hide');
 const a=$('actions');a.innerHTML='';const p=S.phase;
 if(['idle','ready','done'].includes(p))a.append(btn(S.all?'Re-sync posts':'1 · Sync posts from X',()=>api('inventory'),S.all?'':'pri'));
 if(p==='running'||p==='inventory')a.append(btn('Pause',()=>api('pause')));
 if(p==='paused'||p==='halted')a.append(btn(p==='halted'?'Resume (I checked the account)':'Resume',()=>{if(p!=='halted'||confirm('X returned an account-level error. Resume only after checking the account is healthy.'))api('resume')},'pri'));
 if(p==='needs_reconnect'){const l=document.createElement('a');l.href='/auth/login';l.className='btn pri';l.textContent='Reconnect X';a.append(l);}
 if(['idle','ready','done','paused','halted'].includes(p)&&(S.all-S.deleted)>0)a.append(btn('Reset queue',()=>{const v=prompt('Reset wipes the queue (pending/failed/kept) and run state. Deleted-post log, sign-in and rate-limit memory are kept. Then run Sync again. Type RESET to confirm:');if(v!==null)api('reset',{confirm:v.trim()})},'dng'));
 if(['running','paused','halted'].includes(p))a.append(btn('Cancel run',()=>{if(confirm('Cancel the run? Progress is kept; you must confirm again to restart.'))api('cancel')},'dng'));
 const cb=$('confirmBox');if(['ready','done'].includes(p)&&S.remaining>0){cb.classList.remove('hide');$('confirm').placeholder=S.confirm_phrase;$('estCost').textContent='$'+S.cost.deletes_to_go+' ('+S.remaining+' × $'+S.cost.per_delete+')';}else cb.classList.add('hide');
 const g=$('gapBox');if(S.gap&&S.gap>0){g.classList.remove('hide');g.textContent='Profile reports '+S.user.tweet_count+' posts but sync found '+S.live+' ('+S.gap+' missing). If the missing ones are old, the "keep oldest" set may be wrong — import the archive before starting.'+(S.archive_imported?' Archive already imported.':'');}else g.classList.add('hide');
 $('kept').innerHTML='';for(const k of S.kept){const li=document.createElement('li');li.textContent=(k.created_at||'').slice(0,10)+' · '+k.kind+' · '+(k.text||'').slice(0,90);$('kept').append(li);}
 $('events').innerHTML='';for(const e of S.events){const d=document.createElement('div');d.className='e-'+e.level;d.textContent=new Date(e.ts).toLocaleString()+'  '+e.msg;$('events').append(d);}
}
$('go').onclick=()=>api('start',{confirm:$('confirm').value.trim()});
$('imp').onclick=async()=>{const f=$('arch').files[0];if(!f)return;let t=await f.text();t=t.replace(/^[^=\\[]*=\\s*/,'');let arr;try{arr=JSON.parse(t)}catch(e){alert('Could not parse file');return;}
 const posts=arr.map(x=>x.tweet||x).filter(x=>x&&x.id_str).map(x=>({id:x.id_str,created_at:x.created_at?new Date(x.created_at).toISOString():null,text:x.full_text||'',kind:(x.full_text||'').startsWith('RT @')?'repost':x.in_reply_to_status_id_str?'reply':'post'}));
 for(let i=0;i<posts.length;i+=1000)await api('import',{posts:posts.slice(i,i+1000)});alert('Imported '+posts.length);};
load();setInterval(load,10000);
</script>` : ""}
</body></html>`;
}
