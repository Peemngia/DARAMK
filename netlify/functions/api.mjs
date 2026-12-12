import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

// ===== ตั้งรหัสแอดมินตรงนี้ (แก้ข้อความในเครื่องหมายคำพูด แล้ว commit ขึ้น GitHub) =====
const ADMIN_PASSWORD = "Dev_123456";
// ===== (ไม่บังคับ) ใส่ Discord Webhook URL เพื่อให้แจ้งเตือนเมื่อมีใบสมัครใหม่ =====
const DISCORD_WEBHOOK = "";
// =====================================================================================
const PASS = ADMIN_PASSWORD;
const READY = PASS && PASS !== "เปลี่ยนรหัสตรงนี้";

const J = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const sha = (x) => crypto.createHash("sha256").update(x).digest();
const sign = (e) => `${e}.${crypto.createHmac("sha256", PASS).update(String(e)).digest("hex")}`;
const valid = (req) => {
  const t = (req.headers.get("authorization") || "").replace("Bearer ", "");
  if (!t || !READY) return false;
  const [e, s] = t.split(".");
  if (!(+e > Date.now())) return false;
  const x = sign(e).split(".")[1];
  return !!s && s.length === x.length && crypto.timingSafeEqual(Buffer.from(s), Buffer.from(x));
};
const clean = (v, n) => String(v ?? "").replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, "").trim().slice(0, n);
const ipOf = (req) => (req.headers.get("x-nf-client-connection-ip") || "x").replace(/[^\w]/g, "_");

// จำกัดจำนวนครั้งต่อ IP: คืน false ถ้าเกินโควตา
async function limit(store, key, max, windowMs) {
  const now = Date.now();
  const r = (await store.get(key, { type: "json" })) || { n: 0, t: now };
  if (now - r.t > windowMs) { r.n = 0; r.t = now; }
  if (r.n >= max) return false;
  r.n++;
  await store.setJSON(key, r);
  return true;
}

let cache = { t: 0, k: "", v: null };
async function status(store) {
  const cfg = (await store.get("config", { type: "json" })) || {};
  const s = String(cfg.srv || "").trim();
  if (!s) return { online: false, error: "ยังไม่ได้ตั้งเซิร์ฟเวอร์" };
  if (cache.k === s && Date.now() - cache.t < 15000) return cache.v;
  let out = { online: false };
  try {
    if (/^[a-z0-9]{5,8}$/i.test(s)) {
      const r = await fetch("https://servers-frontend.fivem.net/api/servers/single/" + s, { headers: { "user-agent": "Mozilla/5.0" }, signal: AbortSignal.timeout(6000) });
      if (r.ok) {
        const d = (await r.json()).Data || {};
        out = { online: true, name: String(d.hostname || "FiveM Server").replace(/\^\d/g, "").slice(0, 120), clients: d.clients ?? (d.players || []).length, max: d.sv_maxclients || d.vars?.sv_maxClients || 0, players: (d.players || []).map((p) => String(p.name).slice(0, 40)).slice(0, 150) };
      }
    } else if (/^[\w.-]+:\d{2,5}$/.test(s)) {
      const base = "http://" + s, o = { signal: AbortSignal.timeout(6000) };
      const [i, p] = await Promise.all([fetch(base + "/info.json", o).then((r) => r.json()), fetch(base + "/players.json", o).then((r) => r.json())]);
      out = { online: true, name: String(i.vars?.sv_projectName || i.vars?.sv_hostname || s).replace(/\^\d/g, "").slice(0, 120), clients: p.length, max: +(i.vars?.sv_maxClients || 0), players: p.map((x) => String(x.name).slice(0, 40)).slice(0, 150) };
    }
  } catch {}
  cache = { t: Date.now(), k: s, v: out };
  return out;
}

export default async (req) => {
  const { pathname } = new URL(req.url);
  const store = getStore("winterfell");
  const m = req.method;

  if (pathname === "/api/config") {
    if (m === "GET") return J((await store.get("config", { type: "json" })) || {});
    if (m === "POST") {
      if (!valid(req)) return J({ error: "unauthorized" }, 401);
      const body = await req.text();
      if (body.length > 5e6) return J({ error: "too large" }, 413);
      let d; try { d = JSON.parse(body); } catch { return J({ error: "bad json" }, 400); }
      await store.setJSON("config", d);
      return J({ ok: true });
    }
  }

  if (pathname === "/api/login" && m === "POST") {
    if (!READY) return J({ error: "ยังไม่ได้ตั้งรหัส: แก้ ADMIN_PASSWORD ในไฟล์ netlify/functions/api.mjs" }, 500);
    const key = "lock-" + ipOf(req);
    const L = (await store.get(key, { type: "json" })) || { n: 0, u: 0 };
    if (L.u > Date.now()) return J({ error: "ล็อกชั่วคราว", wait: Math.ceil((L.u - Date.now()) / 1000) }, 429);
    const { password = "" } = await req.json().catch(() => ({}));
    if (crypto.timingSafeEqual(sha(String(password)), sha(PASS))) {
      await store.delete(key);
      return J({ token: sign(Date.now() + 8 * 3600e3) });
    }
    L.n++;
    if (L.n >= 5) L.u = Date.now() + Math.min(3600, 30 * 2 ** (L.n - 5)) * 1000;
    await store.setJSON(key, L);
    return J({ error: "รหัสผ่านไม่ถูกต้อง", left: Math.max(0, 5 - L.n) }, 401);
  }

  if (pathname === "/api/status" && m === "GET") return J(await status(store));

  if (pathname === "/api/visit") {
    const v = (await store.get("visits", { type: "json" })) || { n: 0 };
    if (m === "POST") { v.n++; await store.setJSON("visits", v); }
    return J({ n: v.n });
  }

  if (pathname === "/api/apply" && m === "POST") {
    const b = await req.json().catch(() => null);
    if (!b) return J({ error: "ข้อมูลไม่ถูกต้อง" }, 400);
    if (b.website) return J({ ok: true });
    if (!(await limit(store, "rl-apply-" + ipOf(req), 3, 3600e3))) return J({ error: "ส่งบ่อยเกินไป ลองใหม่ภายหลัง" }, 429);
    const a = { name: clean(b.name, 40), discord: clean(b.discord, 60), age: clean(b.age, 3), fb: /^https?:\/\//i.test(b.fb || "") ? clean(b.fb, 200) : "", reason: clean(b.reason, 1000) };
    if (a.name.length < 2 || a.discord.length < 2 || a.reason.length < 10) return J({ error: "กรอกข้อมูลให้ครบ" }, 400);
    a.id = "app-" + Date.now() + "-" + crypto.randomBytes(3).toString("hex");
    a.ts = Date.now(); a.status = "new";
    await store.setJSON(a.id, a);
    if (/^https:\/\/(discord|discordapp)\.com\/api\/webhooks\//.test(DISCORD_WEBHOOK)) {
      fetch(DISCORD_WEBHOOK, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ allowed_mentions: { parse: [] }, embeds: [{ title: "ใบสมัครใหม่: " + a.name, description: a.reason.slice(0, 500), fields: [{ name: "Discord", value: a.discord }, { name: "อายุ", value: a.age || "-" }] }] }) }).catch(() => {});
    }
    return J({ ok: true });
  }

  if (pathname === "/api/apps") {
    if (!valid(req)) return J({ error: "unauthorized" }, 401);
    if (m === "GET") {
      const { blobs } = await store.list({ prefix: "app-" });
      const apps = (await Promise.all(blobs.slice(0, 300).map((b) => store.get(b.key, { type: "json" })))).filter(Boolean).sort((x, y) => y.ts - x.ts);
      return J({ apps });
    }
    if (m === "POST") {
      const { id = "", action = "" } = await req.json().catch(() => ({}));
      if (!/^app-\d+-[0-9a-f]{6}$/.test(id)) return J({ error: "bad id" }, 400);
      if (action === "delete") { await store.delete(id); return J({ ok: true }); }
      const a = await store.get(id, { type: "json" });
      if (!a) return J({ error: "not found" }, 404);
      a.status = action === "approve" ? "approved" : action === "reject" ? "rejected" : "new";
      await store.setJSON(id, a);
      return J({ ok: true });
    }
  }
  return J({ error: "not found" }, 404);
};

export const config = { path: "/api/*" };
