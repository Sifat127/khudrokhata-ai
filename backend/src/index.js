// KhudroKhata API — Cloudflare Worker, no dependencies.
// Auth: phone (username, mandatory) + password (PBKDF2-SHA256 via WebCrypto).
// Sessions: random token returned once; only its SHA-256 hash is stored.

const ALLOWED_ORIGINS = [
  "https://khudrokhata-ai.vercel.app",
  "https://sifat127.github.io",
];
function corsHeaders(req) {
  const origin = req.headers.get("Origin") || "";
  const ok =
    ALLOWED_ORIGINS.includes(origin) ||
    /^https:\/\/[a-z0-9-]+\.vercel\.app$/.test(origin) ||
    /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
  return {
    "Access-Control-Allow-Origin": ok ? origin : ALLOWED_ORIGINS[0],
    "Access-Control-Allow-Methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
}
function json(req, data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...corsHeaders(req) },
  });
}
const enc = new TextEncoder();
function hex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function randomHex(bytes = 32) {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return hex(a.buffer);
}
async function sha256(text) {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}
async function hashPassword(password, saltHex) {
  const salt = Uint8Array.from(saltHex.match(/../g).map((h) => parseInt(h, 16)));
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
    key,
    256
  );
  return hex(bits);
}
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
const uid = () => crypto.randomUUID();
const normPhone = (p) => String(p || "").replace(/[\s-]/g, "").trim();

async function body(req) {
  try { return await req.json(); } catch { return {}; }
}
async function authUser(req, env) {
  const h = req.headers.get("Authorization") || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : "";
  if (!token) return null;
  const tokenHash = await sha256(token);
  const row = await env.DB.prepare(
    `SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > datetime('now')`
  ).bind(tokenHash).first();
  return row || null;
}
function publicUser(u) {
  let bank=null; try{bank=u.bank_details?JSON.parse(u.bank_details):null}catch(e){bank=u.bank_details}
  return { id: u.id, name: u.name, address: u.address, phone: u.phone, gmail: u.gmail, shop_name: u.shop_name, photo: u.photo||null, bank_details: bank, created_at: u.created_at };
}
async function createSession(env, userId) {
  const token = randomHex(32);
  const expires = new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString().replace("T", " ").slice(0, 19);
  await env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?,?,?)")
    .bind(await sha256(token), userId, expires).run();
  return token;
}

// Generic scoped CRUD for transactions / customers / inventory
const TABLES = {
  transactions: ["type", "amount", "customer_name", "note", "method"],
  customers: ["name", "phone", "due"],
  inventory: ["name", "stock", "unit", "price"],
};
async function crud(req, env, user, table, id) {
  const cols = TABLES[table];
  const method = req.method;
  if (method === "GET" && !id) {
    const { results } = await env.DB.prepare(`SELECT * FROM ${table} WHERE user_id = ? ORDER BY created_at DESC`).bind(user.id).all();
    return json(req, { items: results.map(parseData) });
  }
  if (method === "GET" && id) {
    const row = await env.DB.prepare(`SELECT * FROM ${table} WHERE id = ? AND user_id = ?`).bind(id, user.id).first();
    return row ? json(req, { item: parseData(row) }) : json(req, { error: "not found" }, 404);
  }
  if (method === "POST") {
    const b = await body(req);
    const newId = b.id || uid();
    const values = cols.map((c) => b[c] ?? (c === "amount" || c === "due" || c === "stock" || c === "price" ? 0 : ""));
    await env.DB.prepare(
      `INSERT INTO ${table} (id, user_id, ${cols.join(",")}, data) VALUES (${["?", "?", ...cols.map(() => "?"), "?"].join(",")})
       ON CONFLICT(id) DO UPDATE SET ${cols.map((c) => `${c}=excluded.${c}`).join(",")}, data=excluded.data WHERE ${table}.user_id = excluded.user_id`
    ).bind(newId, user.id, ...values, JSON.stringify(b.data || b)).run();
    const row = await env.DB.prepare(`SELECT * FROM ${table} WHERE id = ? AND user_id = ?`).bind(newId, user.id).first();
    return json(req, { item: parseData(row) }, 201);
  }
  if ((method === "PUT" || method === "PATCH") && id) {
    const b = await body(req);
    const sets = cols.filter((c) => c in b);
    if (sets.length || b.data) {
      const sql = `UPDATE ${table} SET ${[...sets.map((c) => `${c}=?`), "data=?"].join(",")} WHERE id=? AND user_id=?`;
      await env.DB.prepare(sql).bind(...sets.map((c) => b[c]), JSON.stringify(b.data || b), id, user.id).run();
    }
    const row = await env.DB.prepare(`SELECT * FROM ${table} WHERE id = ? AND user_id = ?`).bind(id, user.id).first();
    return row ? json(req, { item: parseData(row) }) : json(req, { error: "not found" }, 404);
  }
  if (method === "DELETE" && id) {
    const r = await env.DB.prepare(`DELETE FROM ${table} WHERE id = ? AND user_id = ?`).bind(id, user.id).run();
    return json(req, { deleted: r.meta?.changes ?? 0 });
  }
  return json(req, { error: "method not allowed" }, 405);
}
function parseData(row) {
  if (!row) return row;
  try { return { ...row, data: JSON.parse(row.data || "{}") }; } catch { return row; }
}
function csvEscape(v) {
  const s = String(v ?? "");
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders(req) });

    try {
      if (path === "/api/health" || path === "/health") {
        let db = "unknown";
        try { await env.DB.prepare("SELECT 1").first(); db = "ok"; } catch { db = "error"; }
        return json(req, { ok: true, service: "khudrokhata-api", db, time: new Date().toISOString() });
      }

      if (path === "/api/register" && req.method === "POST") {
        const b = await body(req);
        const name = String(b.name || "").trim();
        const address = String(b.address || "").trim();
        const phone = normPhone(b.phone);
        const gmail = b.gmail ? String(b.gmail).trim().toLowerCase() : null;
        const shop = String(b.shop_name || b.shopName || "").trim();
        const password = String(b.password || "");
        if (!name || !phone || password.length < 6)
          return json(req, { error: "name, phone and password (min 6 chars) are required" }, 400);
        const existing = await env.DB.prepare("SELECT id FROM users WHERE phone = ?").bind(phone).first();
        if (existing) return json(req, { error: "phone already registered" }, 409);
        if (gmail) {
          const g = await env.DB.prepare("SELECT id FROM users WHERE gmail = ?").bind(gmail).first();
          if (g) return json(req, { error: "gmail already registered" }, 409);
        }
        const salt = randomHex(16);
        const hash = await hashPassword(password, salt);
        const id = uid();
        await env.DB.prepare(
          "INSERT INTO users (id,name,address,phone,gmail,shop_name,password_hash,password_salt) VALUES (?,?,?,?,?,?,?,?)"
        ).bind(id, name, address, phone, gmail, shop, hash, salt).run();
        const token = await createSession(env, id);
        const user = await env.DB.prepare("SELECT * FROM users WHERE id=?").bind(id).first();
        return json(req, { token, user: publicUser(user) }, 201);
      }

      if (path === "/api/login" && req.method === "POST") {
        const b = await body(req);
        const phone = normPhone(b.phone || b.username);
        const password = String(b.password || "");
        const user = await env.DB.prepare("SELECT * FROM users WHERE phone = ?").bind(phone).first();
        if (!user) return json(req, { error: "invalid phone or password" }, 401);
        const hash = await hashPassword(password, user.password_salt);
        if (!timingSafeEqual(hash, user.password_hash))
          return json(req, { error: "invalid phone or password" }, 401);
        const token = await createSession(env, user.id);
        return json(req, { token, user: publicUser(user) });
      }

      // Everything below requires auth
      const user = await authUser(req, env);
      if (!user) return json(req, { error: "unauthorized" }, 401);

      if (path === "/api/me" && req.method === "GET") return json(req, { user: publicUser(user) });
      if (path === "/api/me" && (req.method === "PUT" || req.method === "PATCH")) {
        const b = await body(req);
        const newPhone = b.phone !== undefined ? normPhone(b.phone) : user.phone;
        if (!newPhone || newPhone.length < 6) return json(req, { error: "valid phone required" }, 400);
        if (newPhone !== user.phone) {
          const clash = await env.DB.prepare("SELECT id FROM users WHERE phone=? AND id<>?").bind(newPhone, user.id).first();
          if (clash) return json(req, { error: "phone already registered" }, 409);
        }
        let photo = user.photo || null;
        if (b.photo !== undefined) {
          photo = b.photo || null;
          if (photo && (!/^data:image\/(jpeg|png|webp);base64,/.test(photo) || photo.length > 400000))
            return json(req, { error: "photo too large or invalid" }, 400);
        }
        await env.DB.prepare(
          "UPDATE users SET name=?, address=?, phone=?, gmail=?, shop_name=?, bank_details=?, photo=?, updated_at=datetime('now') WHERE id=?"
        ).bind(
          b.name ?? user.name, b.address ?? user.address, newPhone,
          b.gmail !== undefined ? (b.gmail || null) : user.gmail,
          b.shop_name ?? b.shopName ?? user.shop_name,
          b.bank_details !== undefined ? (typeof b.bank_details === "string" ? b.bank_details : JSON.stringify(b.bank_details)) : user.bank_details,
          photo, user.id
        ).run();
        const u = await env.DB.prepare("SELECT * FROM users WHERE id=?").bind(user.id).first();
        return json(req, { user: publicUser(u) });
      }
      if (path === "/api/logout" && req.method === "POST") {
        const token = (req.headers.get("Authorization") || "").slice(7);
        await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256(token)).run();
        return json(req, { ok: true });
      }

      if (path === "/api/state" && req.method === "GET") {
        const row = await env.DB.prepare("SELECT state, updated_at FROM app_state WHERE user_id=?").bind(user.id).first();
        return json(req, { state: row ? JSON.parse(row.state) : null, updated_at: row?.updated_at || null });
      }
      if (path === "/api/state" && req.method === "PUT") {
        const b = await body(req);
        const state = b.state ?? b;
        await env.DB.prepare(
          `INSERT INTO app_state (user_id, state, updated_at) VALUES (?,?,datetime('now'))
           ON CONFLICT(user_id) DO UPDATE SET state=excluded.state, updated_at=datetime('now')`
        ).bind(user.id, JSON.stringify(state)).run();
        return json(req, { ok: true });
      }

      if (path === "/api/export.csv" && req.method === "GET") {
        const { results } = await env.DB.prepare(
          "SELECT created_at,type,amount,customer_name,method,note FROM transactions WHERE user_id=? ORDER BY created_at"
        ).bind(user.id).all();
        const lines = ["date,type,amount,customer,method,note",
          ...results.map((r) => [r.created_at, r.type, r.amount, r.customer_name, r.method, r.note].map(csvEscape).join(","))];
        return new Response(lines.join("\n"), {
          headers: { "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": 'attachment; filename="khudrokhata-export.csv"', ...corsHeaders(req) },
        });
      }

      const m = path.match(/^\/api\/(transactions|customers|inventory)(?:\/([^/]+))?$/);
      if (m) return crud(req, env, user, m[1], m[2] ? decodeURIComponent(m[2]) : null);

      return json(req, { error: "not found" }, 404);
    } catch (e) {
      return json(req, { error: "server error", detail: String(e?.message || e) }, 500);
    }
  },
};
