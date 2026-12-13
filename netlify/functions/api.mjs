import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

// ===== ตั้งรหัสแอดมินตรงนี้ แก้เฉพาะข้อความ "ระหว่าง" เครื่องหมายคำพูด (ต้องมีเครื่องหมาย " ครบทั้งหน้าและหลัง, ห้ามใช้ " หรือ \ ในรหัส) =====
// (ถ้าไม่ได้แก้บรรทัดนี้ จะใช้ตัวแปร ADMIN_PASSWORD ที่ตั้งใน Netlify แทน ถ้ามี)
const ADMIN_PASSWORD = "Dev_123456";
// ===== (ไม่บังคับ) ใส่ Discord Webhook URL เพื่อให้แจ้งเตือนเมื่อมีใบสมัครใหม่ =====
const DISCORD_WEBHOOK = "";
// =====================================================================================
const PASS = ADMIN_PASSWORD && ADMIN_PASSWORD !== "เปลี่ยนรหัสตรงนี้" ? ADMIN_PASSWORD : (process.env.ADMIN_PASSWORD || "");
// ถ้าลืมรหัสที่เปลี่ยนในเว็บ: แก้ ADMIN_PASSWORD ด้านบน แล้วเพิ่มเลขนี้ (เช่น 1 → 2) รหัสในไฟล์จะกลับมาใช้แทน
const RESET_VERSION = 1;
const codeReady = !!PASS;
const scr = (p, salt) => crypto.scryptSync(String(p), salt, 32).toString("hex");
async function getAuth(store) {
  const a = await store.get("admin-pass", { type: "json" });
  const stored = a && (a.rv || 0) >= RESET_VERSION ? a : null;
  return { stored, secret: stored ? stored.h : codeReady ? PASS : "" };
}
function passOk(auth, password) {
  const p = String(password ?? "");
  if (auth.stored) {
    const a = Buffer.from(scr(p, auth.stored.s), "hex"), b = Buffer.from(auth.stored.h, "hex");
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }
  return crypto.timingSafeEqual(sha(p), sha(PASS));
}

const J = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const sha = (x) => crypto.createHash("sha256").update(x).digest();
const sign = (e, secret) => `${e}.${crypto.createHmac("sha256", secret).update(String(e)).digest("hex")}`;
const valid = (req, secret) => {
  const t = (req.headers.get("authorization") || "").replace("Bearer ", "");
  if (!t || !secret) return false;
  const [e, s] = t.split(".");
  if (!(+e > Date.now())) return false;
  const x = sign(e, secret).split(".")[1];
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
let dcCache = { t: 0, k: "", v: null };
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
  const AUTH = await getAuth(store), SEC = AUTH.secret, ready = !!AUTH.stored || !!codeReady;
  const m = req.method;

  if (pathname === "/api/config") {
    if (m === "GET") return J((await store.get("config", { type: "json" })) || {});
    if (m === "POST") {
      if (!(valid(req, SEC))) return J({ error: "unauthorized" }, 401);
      const body = await req.text();
      if (body.length > 5e6) return J({ error: "too large" }, 413);
      let d; try { d = JSON.parse(body); } catch { return J({ error: "bad json" }, 400); }
      const prev = await store.get("config", { type: "json" });
      if (prev) {
        const last = (await store.get("bak-last", { type: "json" })) || { t: 0 };
        if (Date.now() - last.t > 300000) {
          await store.setJSON("bak-" + Date.now(), prev);
          await store.setJSON("bak-last", { t: Date.now() });
          const keys = (await store.list({ prefix: "bak-" })).blobs.map((b) => b.key).filter((k) => /^bak-\d+$/.test(k)).sort();
          for (const k of keys.slice(0, -15)) await store.delete(k);
        }
      }
      await store.setJSON("config", d);
      return J({ ok: true });
    }
  }

  if (pathname === "/api/login" && m === "POST") {
    if (!ready) return J({ error: "ยังไม่ได้ตั้งรหัส: แก้ ADMIN_PASSWORD ในไฟล์ netlify/functions/api.mjs" }, 500);
    const key = "lock-" + ipOf(req);
    const L = (await store.get(key, { type: "json" })) || { n: 0, u: 0 };
    if (L.u > Date.now()) return J({ error: "ล็อกชั่วคราว", wait: Math.ceil((L.u - Date.now()) / 1000) }, 429);
    const { password = "" } = await req.json().catch(() => ({}));
    if (passOk(AUTH, password)) {
      await store.delete(key);
      return J({ token: sign(Date.now() + 8 * 3600e3, SEC), def: !AUTH.stored });
    }
    L.n++;
    if (L.n >= 5) L.u = Date.now() + Math.min(3600, 30 * 2 ** (L.n - 5)) * 1000;
    await store.setJSON(key, L);
    return J({ error: "รหัสผ่านไม่ถูกต้อง", left: Math.max(0, 5 - L.n) }, 401);
  }

  // เปลี่ยนรหัสผ่านในเว็บ (ต้องล็อกอินอยู่ + ใส่รหัสเดิม)
  if (pathname === "/api/passwd" && m === "POST") {
    if (!(valid(req, SEC))) return J({ error: "unauthorized" }, 401);
    if (!(await limit(store, "rl-pw-" + ipOf(req), 6, 600e3))) return J({ error: "ลองบ่อยเกินไป รอสักครู่" }, 429);
    const { current = "", next = "" } = (await req.json().catch(() => ({}))) || {};
    if (!passOk(AUTH, current)) return J({ error: "รหัสปัจจุบันไม่ถูกต้อง" }, 401);
    const n = String(next);
    if (n.length < 8 || n.length > 100 || !/[A-Za-z]/.test(n) || !/\d/.test(n)) return J({ error: "รหัสใหม่ต้องยาว 8 ตัวขึ้นไป และมีทั้งตัวอักษรและตัวเลข" }, 400);
    const salt = crypto.randomBytes(16).toString("hex"), h = scr(n, salt);
    await store.setJSON("admin-pass", { s: salt, h, rv: RESET_VERSION });
    return J({ ok: true, token: sign(Date.now() + 8 * 3600e3, h) });
  }

  if (pathname === "/api/status" && m === "GET") return J(await status(store));

  if (pathname === "/api/visit") {
    const v = (await store.get("visits", { type: "json" })) || { n: 0 };
    if (m === "POST") { v.n++; await store.setJSON("visits", v); }
    return J({ n: v.n });
  }

  // ดึงชื่อเพลง/วิดีโอจากลิงก์ (เฉพาะแอดมิน, ปลายทางคงที่)
  if (pathname === "/api/meta" && m === "GET") {
    if (!(valid(req, SEC))) return J({ error: "unauthorized" }, 401);
    const u = new URL(req.url).searchParams.get("u") || "";
    let ep = "";
    if (/^https:\/\/((www|m|music)\.)?youtube\.com\//.test(u) || /^https:\/\/youtu\.be\//.test(u)) ep = "https://www.youtube.com/oembed?format=json&url=";
    else if (/^https:\/\/open\.spotify\.com\//.test(u)) ep = "https://open.spotify.com/oembed?url=";
    else if (/^https:\/\/(www\.|m\.)?soundcloud\.com\//.test(u)) ep = "https://soundcloud.com/oembed?format=json&url=";
    if (!ep) return J({ error: "unsupported" }, 400);
    try {
      const r = await fetch(ep + encodeURIComponent(u), { signal: AbortSignal.timeout(6000) });
      if (!r.ok) throw 0;
      const d = await r.json();
      return J({ title: String(d.title || "").slice(0, 120), thumb: d.thumbnail_url || "" });
    } catch { return J({ error: "ไม่พบข้อมูลของลิงก์นี้" }, 404); }
  }

  // อัปโหลดรูปเก็บบนเซิร์ฟเวอร์ (แอดมิน) และเปิดดูได้ทุกคน
  if (pathname === "/api/img" && m === "POST") {
    if (!(valid(req, SEC))) return J({ error: "unauthorized" }, 401);
    const b = await req.json().catch(() => null);
    const mm = /^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/.exec((b && b.data) || "");
    if (!mm || mm[2].length > 2.6e6) return J({ error: "ไฟล์รูปไม่ถูกต้องหรือใหญ่เกินไป" }, 400);
    const name = crypto.randomBytes(5).toString("hex") + "." + (mm[1] === "jpeg" ? "jpg" : mm[1]);
    await store.set("img-" + name, mm[2]);
    return J({ url: "/api/img/" + name });
  }
  if (pathname.startsWith("/api/img/") && m === "GET") {
    const name = pathname.slice(9);
    if (!/^[0-9a-f]{10}\.(jpg|png|webp)$/.test(name)) return J({ error: "not found" }, 404);
    const b64 = await store.get("img-" + name);
    if (!b64) return J({ error: "not found" }, 404);
    const type = { jpg: "image/jpeg", png: "image/png", webp: "image/webp" }[name.split(".")[1]];
    return new Response(Buffer.from(b64, "base64"), { headers: { "content-type": type, "cache-control": "public, max-age=31536000, immutable" } });
  }

  // ===== อัปโหลดเพลง (เสียงล้วน) =====
  const AUD = { mp3: "audio/mpeg", m4a: "audio/mp4", aac: "audio/aac", ogg: "audio/ogg", wav: "audio/wav", webm: "audio/webm" };
  // ===== เพลงไฟล์ใหญ่ (สูงสุด 20 MB): อัปโหลดทีละชิ้น + เล่นแบบดึงทีละช่วง =====
  const CH = 3 * 1024 * 1024, MAXA = 20 * 1024 * 1024, ANAME = /^[0-9a-f]{10}\.(mp3|m4a|aac|ogg|wav|webm)$/;
  const act = new URL(req.url).searchParams.get("a");
  if (pathname === "/api/audio" && m === "POST" && act) {
    if (!valid(req, SEC)) return J({ error: "unauthorized" }, 401);
    const b = (await req.json().catch(() => null)) || {};
    if (act === "init") {
      const size = Number(b.size), ext = String(b.ext || "");
      if (!(size > 0 && size <= MAXA) || !AUD[ext]) return J({ error: "ไฟล์ต้องเป็นไฟล์เสียงและไม่เกิน 20 MB" }, 400);
      const name = crypto.randomBytes(5).toString("hex") + "." + ext;
      await store.setJSON("audp-" + name, { size, n: Math.ceil(size / CH), t: Date.now() });
      return J({ name });
    }
    const name = String(b.name || "");
    if (!ANAME.test(name)) return J({ error: "bad name" }, 400);
    const pend = await store.get("audp-" + name, { type: "json" });
    if (!pend) return J({ error: "ไม่พบการอัปโหลดนี้ ลองใหม่" }, 404);
    if (act === "chunk") {
      const n = Number(b.n), data = String(b.data || "");
      if (!Number.isInteger(n) || n < 0 || n >= pend.n || !/^[A-Za-z0-9+\/=]+$/.test(data)) return J({ error: "ชิ้นส่วนไม่ถูกต้อง" }, 400);
      const expect = n < pend.n - 1 ? CH : pend.size - (pend.n - 1) * CH;
      if (Buffer.from(data, "base64").length !== expect) return J({ error: "ขนาดชิ้นส่วนไม่ตรง ลองใหม่" }, 400);
      await store.set(`audc-${name}-${n}`, data);
      return J({ ok: true });
    }
    if (act === "done") {
      const have = (await store.list({ prefix: `audc-${name}-` })).blobs.length;
      if (have !== pend.n) return J({ error: "อัปโหลดไม่ครบ ลองใหม่" }, 400);
      await store.setJSON("audm-" + name, { size: pend.size, n: pend.n });
      await store.delete("audp-" + name);
      return J({ url: "/api/audio/" + name });
    }
    return J({ error: "bad action" }, 400);
  }
  if (pathname.startsWith("/api/audio/") && m === "GET") {
    const name = pathname.slice(11);
    const man = ANAME.test(name) ? await store.get("audm-" + name, { type: "json" }) : null;
    if (man) {
      const total = man.size;
      let st = 0, en = total - 1, partial = false;
      const rg = /^bytes=(\d*)-(\d*)$/.exec(req.headers.get("range") || "");
      if (rg) {
        partial = true;
        if (!rg[1] && rg[2]) st = Math.max(0, total - +rg[2]);
        else { st = rg[1] ? +rg[1] : 0; if (rg[2]) en = Math.min(+rg[2], total - 1); }
        if (st > en || st >= total) return new Response(null, { status: 416, headers: { "content-range": "bytes */" + total } });
      }
      if (en - st + 1 > CH) { en = st + CH - 1; partial = true; }
      const parts = [];
      for (let c = Math.floor(st / CH); c <= Math.floor(en / CH); c++) {
        const b64 = await store.get(`audc-${name}-${c}`);
        if (!b64) return J({ error: "ไฟล์เสียหาย" }, 500);
        parts.push(Buffer.from(b64, "base64"));
      }
      const off = st - Math.floor(st / CH) * CH, body = Buffer.concat(parts).subarray(off, off + (en - st + 1));
      const hd = { "content-type": AUD[name.split(".")[1]], "accept-ranges": "bytes", "content-length": String(body.length), "cache-control": "public, max-age=31536000, immutable" };
      if (partial) hd["content-range"] = `bytes ${st}-${en}/${total}`;
      return new Response(body, { status: partial ? 206 : 200, headers: hd });
    }
  }
  if (pathname === "/api/audio" && m === "POST") {
    if (!valid(req, SEC)) return J({ error: "unauthorized" }, 401);
    const b = await req.json().catch(() => null);
    const mm = /^data:audio\/(mpeg|mp3|mp4|x-m4a|aac|ogg|wav|x-wav|webm);base64,([A-Za-z0-9+\/=]+)$/.exec((b && b.data) || "");
    if (!mm || mm[2].length > 5.6e6) return J({ error: "ไฟล์เสียงไม่ถูกต้องหรือใหญ่เกิน 4 MB" }, 400);
    const ext = { mpeg: "mp3", mp3: "mp3", mp4: "m4a", "x-m4a": "m4a", aac: "aac", ogg: "ogg", wav: "wav", "x-wav": "wav", webm: "webm" }[mm[1]];
    const name = crypto.randomBytes(5).toString("hex") + "." + ext;
    await store.set("aud-" + name, mm[2]);
    return J({ url: "/api/audio/" + name });
  }
  if (pathname.startsWith("/api/audio/") && m === "GET") {
    const name = pathname.slice(11);
    if (!/^[0-9a-f]{10}\.(mp3|m4a|aac|ogg|wav|webm)$/.test(name)) return J({ error: "not found" }, 404);
    const b64 = await store.get("aud-" + name);
    if (!b64) return J({ error: "not found" }, 404);
    const buf = Buffer.from(b64, "base64"), type = AUD[name.split(".")[1]];
    const h = { "content-type": type, "accept-ranges": "bytes", "cache-control": "public, max-age=31536000, immutable" };
    const rg = /^bytes=(\d*)-(\d*)$/.exec(req.headers.get("range") || "");
    if (rg) {
      let st = rg[1] ? +rg[1] : 0, en = rg[2] ? Math.min(+rg[2], buf.length - 1) : buf.length - 1;
      if (!rg[1] && rg[2]) { st = Math.max(0, buf.length - +rg[2]); en = buf.length - 1; }
      if (st > en || st >= buf.length) return new Response(null, { status: 416, headers: { "content-range": "bytes */" + buf.length } });
      return new Response(buf.subarray(st, en + 1), { status: 206, headers: { ...h, "content-range": `bytes ${st}-${en}/${buf.length}`, "content-length": String(en - st + 1) } });
    }
    return new Response(buf, { headers: { ...h, "content-length": String(buf.length) } });
  }

  // ===== Feedback / ความคิดเห็น =====
  const notify = (embed) => {
    if (/^https:\/\/(discord|discordapp)\.com\/api\/webhooks\//.test(DISCORD_WEBHOOK))
      fetch(DISCORD_WEBHOOK, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ allowed_mentions: { parse: [] }, embeds: [embed] }) }).catch(() => {});
  };
  if (pathname === "/api/feedback" && m === "POST") {
    const b = await req.json().catch(() => null);
    if (!b) return J({ error: "ข้อมูลไม่ถูกต้อง" }, 400);
    if (b.website) return J({ ok: true });
    if (!(await limit(store, "rl-fb-" + ipOf(req), 4, 3600e3))) return J({ error: "ส่งบ่อยเกินไป ลองใหม่ภายหลัง" }, 429);
    const text = clean(b.text, 800);
    if (text.length < 5) return J({ error: "กรอกข้อความอย่างน้อย 5 ตัวอักษร" }, 400);
    const x = { text, rating: Math.max(0, Math.min(5, parseInt(b.rating) || 0)), cat: ["idea", "bug", "praise", "other"].includes(b.cat) ? b.cat : "other", contact: clean(b.contact, 80), page: clean(b.page, 60), ts: Date.now(), read: false };
    x.id = "fb-" + x.ts + "-" + crypto.randomBytes(3).toString("hex");
    await store.setJSON(x.id, x);
    notify({ title: "Feedback: " + x.cat + (x.rating ? " (" + x.rating + "/5)" : ""), description: text.slice(0, 500), fields: [{ name: "ติดต่อ", value: x.contact || "-" }] });
    return J({ ok: true });
  }
  if (pathname === "/api/feedback" && m === "GET") {
    if (!valid(req, SEC)) return J({ error: "unauthorized" }, 401);
    const { blobs } = await store.list({ prefix: "fb-" });
    const items = (await Promise.all(blobs.slice(-300).map((b) => store.get(b.key, { type: "json" })))).filter(Boolean).sort((x, y) => y.ts - x.ts);
    return J({ items });
  }
  if (pathname === "/api/feedbackadm" && m === "POST") {
    if (!valid(req, SEC)) return J({ error: "unauthorized" }, 401);
    const { id = "", action = "" } = (await req.json().catch(() => ({}))) || {};
    if (!/^fb-\d+-[0-9a-f]{6}$/.test(id)) return J({ error: "bad id" }, 400);
    if (action === "delete") { await store.delete(id); return J({ ok: true }); }
    const x = await store.get(id, { type: "json" });
    if (!x) return J({ error: "not found" }, 404);
    x.read = action === "read";
    await store.setJSON(id, x);
    return J({ ok: true });
  }
  // ===== "คำตอบนี้ช่วยได้ไหม" =====
  if (pathname === "/api/helpful" && m === "POST") {
    const { id = "", v = "" } = (await req.json().catch(() => ({}))) || {};
    if (!/^[\w-]{1,30}$/.test(id) || !["y", "n"].includes(v)) return J({ error: "ข้อมูลไม่ถูกต้อง" }, 400);
    if (!(await limit(store, `rl-hp-${id}-${ipOf(req)}`, 1, 86400e3))) return J({ error: "คุณให้คะแนนข้อนี้ไปแล้ว" }, 429);
    const c = (await store.get("hlp-" + id, { type: "json" })) || { y: 0, n: 0 };
    c[v]++;
    await store.setJSON("hlp-" + id, c);
    return J({ ok: true });
  }
  if (pathname === "/api/helpful" && m === "GET") {
    if (!valid(req, SEC)) return J({ error: "unauthorized" }, 401);
    const { blobs } = await store.list({ prefix: "hlp-" });
    const items = await Promise.all(blobs.map(async (b) => ({ id: b.key.slice(4), ...((await store.get(b.key, { type: "json" })) || { y: 0, n: 0 }) })));
    return J({ items });
  }

  // ===== โหวต =====
  if (pathname === "/api/poll") {
    const cfg = (await store.get("config", { type: "json" })) || {};
    const polls = (cfg.polls || []).filter((p) => /^[\w-]{1,30}$/.test(String(p.id))).map((p) => ({ id: String(p.id), n: String(p.o || "").split("\n").map((x) => x.trim()).filter(Boolean).length }));
    if (m === "GET") {
      const counts = {};
      for (const p of polls) { const v = await store.get("votes-" + p.id, { type: "json" }); counts[p.id] = Array.from({ length: p.n }, (_, i) => (v && v.c && v.c[i]) || 0); }
      return J({ counts });
    }
    if (m === "POST") {
      const { id = "", opt = -1 } = (await req.json().catch(() => ({}))) || {};
      const p = polls.find((x) => x.id === id);
      if (!p || !Number.isInteger(opt) || opt < 0 || opt >= p.n) return J({ error: "ข้อมูลโหวตไม่ถูกต้อง" }, 400);
      const v = (await store.get("votes-" + id, { type: "json" })) || { c: [], v: 0 };
      const key = `pv-${id}-${v.v || 0}-${ipOf(req)}`;
      if (await store.get(key, { type: "json" })) return J({ error: "คุณโหวตไปแล้ว" }, 409);
      await store.setJSON(key, { t: Date.now() });
      v.c = Array.from({ length: p.n }, (_, i) => (v.c && v.c[i]) || 0);
      v.c[opt]++;
      await store.setJSON("votes-" + id, v);
      return J({ ok: true });
    }
  }
  if (pathname === "/api/pollreset" && m === "POST") {
    if (!(valid(req, SEC))) return J({ error: "unauthorized" }, 401);
    const { id = "" } = (await req.json().catch(() => ({}))) || {};
    if (!/^[\w-]{1,30}$/.test(id)) return J({ error: "bad id" }, 400);
    const v = (await store.get("votes-" + id, { type: "json" })) || { v: 0 };
    await store.setJSON("votes-" + id, { c: [], v: (v.v || 0) + 1 });
    return J({ ok: true });
  }

  // ===== กระทู้ / สมุดเยี่ยม =====
  if (pathname === "/api/wall") {
    const cfg = (await store.get("config", { type: "json" })) || {};
    if (m === "GET") {
      const all = new URL(req.url).searchParams.get("all") === "1";
      if (all && !(valid(req, SEC))) return J({ error: "unauthorized" }, 401);
      const { blobs } = await store.list({ prefix: "wall-" });
      let items = (await Promise.all(blobs.slice(-300).map((b) => store.get(b.key, { type: "json" })))).filter(Boolean);
      if (!all) items = items.filter((x) => x.ok);
      items.sort((x, y) => y.ts - x.ts);
      return J({ items: items.slice(0, all ? 300 : 60), mod: !!cfg.wallMod });
    }
    if (m === "POST") {
      const b = await req.json().catch(() => null);
      if (!b) return J({ error: "ข้อมูลไม่ถูกต้อง" }, 400);
      if (b.website) return J({ ok: true });
      if (cfg.wallOn === false) return J({ error: "ปิดรับข้อความอยู่" }, 403);
      if (!(await limit(store, "rl-wall-" + ipOf(req), 4, 3600e3))) return J({ error: "ส่งบ่อยเกินไป ลองใหม่ภายหลัง" }, 429);
      const x = { name: clean(b.name, 30), text: clean(b.text, 300) };
      if (x.name.length < 1 || x.text.length < 2) return J({ error: "กรอกชื่อและข้อความให้ครบ" }, 400);
      x.id = "wall-" + Date.now() + "-" + crypto.randomBytes(3).toString("hex");
      x.ts = Date.now(); x.ok = !cfg.wallMod;
      await store.setJSON(x.id, x);
      return J({ ok: true, pending: !x.ok });
    }
  }
  if (pathname === "/api/walladm" && m === "POST") {
    if (!(valid(req, SEC))) return J({ error: "unauthorized" }, 401);
    const { id = "", action = "" } = (await req.json().catch(() => ({}))) || {};
    if (!/^wall-\d+-[0-9a-f]{6}$/.test(id)) return J({ error: "bad id" }, 400);
    if (action === "delete") { await store.delete(id); return J({ ok: true }); }
    const x = await store.get(id, { type: "json" });
    if (!x) return J({ error: "not found" }, 404);
    x.ok = action === "approve";
    await store.setJSON(id, x);
    return J({ ok: true });
  }

  // ===== วิดเจ็ต Discord =====
  if (pathname === "/api/discord" && m === "GET") {
    const cfg = (await store.get("config", { type: "json" })) || {};
    const id = String(cfg.dcId || "").trim();
    if (!/^\d{15,25}$/.test(id)) return J({ online: false });
    if (dcCache.k === id && Date.now() - dcCache.t < 60000) return J(dcCache.v);
    let out = { online: false };
    try {
      const r = await fetch("https://discord.com/api/guilds/" + id + "/widget.json", { signal: AbortSignal.timeout(6000) });
      if (r.ok) { const d = await r.json(); out = { online: true, name: String(d.name || "").slice(0, 80), count: d.presence_count || 0, invite: d.instant_invite || "" }; }
    } catch {}
    dcCache = { t: Date.now(), k: id, v: out };
    return J(out);
  }

  // ===== สถิติ / ประวัติสำรอง (แอดมิน) =====
  if (pathname === "/api/stats" && m === "GET") {
    if (!(valid(req, SEC))) return J({ error: "unauthorized" }, 401);
    const v = (await store.get("visits", { type: "json" })) || { n: 0 };
    const apps = (await Promise.all((await store.list({ prefix: "app-" })).blobs.map((b) => store.get(b.key, { type: "json" })))).filter(Boolean);
    const wall = (await Promise.all((await store.list({ prefix: "wall-" })).blobs.map((b) => store.get(b.key, { type: "json" })))).filter(Boolean);
    const cfg = (await store.get("config", { type: "json" })) || {};
    let pollVotes = 0;
    for (const p of cfg.polls || []) { const x = await store.get("votes-" + p.id, { type: "json" }); pollVotes += ((x && x.c) || []).reduce((a, b) => a + b, 0); }
    const fbs = (await Promise.all((await store.list({ prefix: "fb-" })).blobs.map((x) => store.get(x.key, { type: "json" })))).filter(Boolean);
    const rated = fbs.filter((x) => x.rating > 0);
    const fbInfo = { fbTotal: fbs.length, fbNew: fbs.filter((x) => !x.read).length, fbAvg: rated.length ? Math.round((rated.reduce((a, x) => a + x.rating, 0) / rated.length) * 10) / 10 : 0 };
    return J({ ...fbInfo, visits: v.n, appsTotal: apps.length, appsNew: apps.filter((a) => a.status === "new").length, wallTotal: wall.length, wallPending: wall.filter((x) => !x.ok).length, pollVotes });
  }
  if (pathname === "/api/backups" && m === "GET") {
    if (!(valid(req, SEC))) return J({ error: "unauthorized" }, 401);
    const keys = (await store.list({ prefix: "bak-" })).blobs.map((b) => b.key).filter((k) => /^bak-\d+$/.test(k)).sort().reverse();
    return J({ items: keys.map((k) => ({ key: k, ts: +k.slice(4) })) });
  }
  if (pathname === "/api/restore" && m === "POST") {
    if (!(valid(req, SEC))) return J({ error: "unauthorized" }, 401);
    const { key = "" } = (await req.json().catch(() => ({}))) || {};
    if (!/^bak-\d+$/.test(key)) return J({ error: "bad key" }, 400);
    const b = await store.get(key, { type: "json" });
    if (!b) return J({ error: "not found" }, 404);
    const cur = await store.get("config", { type: "json" });
    if (cur) await store.setJSON("bak-" + Date.now(), cur);
    await store.setJSON("config", b);
    return J({ ok: true, config: b });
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
    if (!(valid(req, SEC))) return J({ error: "unauthorized" }, 401);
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
