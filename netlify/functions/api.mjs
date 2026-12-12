import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

// ===== ตั้งรหัสแอดมินตรงนี้ (แก้ข้อความในเครื่องหมายคำพูด แล้ว commit ขึ้น GitHub) =====
const ADMIN_PASSWORD = "Dev_123456";
// =====================================================================================
const PASS = ADMIN_PASSWORD;
const READY = PASS && PASS !== "เปลี่ยนรหัสตรงนี้";

const J = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const sha = (x) => crypto.createHash("sha256").update(x).digest();
const sign = (e) => `${e}.${crypto.createHmac("sha256", PASS).update(String(e)).digest("hex")}`;
const valid = (t) => {
  if (!t || !READY) return false;
  const [e, s] = t.split(".");
  if (!(+e > Date.now())) return false;
  const x = sign(e).split(".")[1];
  return !!s && s.length === x.length && crypto.timingSafeEqual(Buffer.from(s), Buffer.from(x));
};

export default async (req) => {
  const { pathname } = new URL(req.url);
  const store = getStore("winterfell");

  if (pathname === "/api/config") {
    if (req.method === "GET") return J((await store.get("config", { type: "json" })) || {});
    if (req.method === "POST") {
      const t = (req.headers.get("authorization") || "").replace("Bearer ", "");
      if (!valid(t)) return J({ error: "unauthorized" }, 401);
      const body = await req.text();
      if (body.length > 5e6) return J({ error: "too large" }, 413);
      let d; try { d = JSON.parse(body); } catch { return J({ error: "bad json" }, 400); }
      await store.setJSON("config", d);
      return J({ ok: true });
    }
  }

  if (pathname === "/api/login" && req.method === "POST") {
    if (!READY) return J({ error: "ยังไม่ได้ตั้งรหัส: แก้ ADMIN_PASSWORD ในไฟล์ netlify/functions/api.mjs" }, 500);
    const ip = req.headers.get("x-nf-client-connection-ip") || "x";
    const key = "lock-" + ip.replace(/[^\w]/g, "_");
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
  return J({ error: "not found" }, 404);
};

export const config = { path: ["/api/config", "/api/login"] };
