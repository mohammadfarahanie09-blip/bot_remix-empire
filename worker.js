const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" }
  });

const enc = new TextEncoder();

function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function unb64url(value) {
  const s = value.replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(s + "=".repeat((4 - s.length % 4) % 4));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}

async function hmac(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(value)));
}

async function sha256(value) {
  return b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(value))));
}

async function makeSession(payload, secret) {
  const body = b64url(enc.encode(JSON.stringify({ ...payload, exp: Date.now() + 8 * 60 * 60 * 1000 })));
  return `${body}.${b64url(await hmac(body, secret))}`;
}

async function readSession(request, secret) {
  const cookie = request.headers.get("Cookie") || "";
  const token = cookie.split(";").map(x => x.trim()).find(x => x.startsWith("re_session="))?.slice(11);
  if (!token) return null;
  const [body, sig] = token.split(".");
  if (!body || !sig) return null;
  const expected = b64url(await hmac(body, secret));
  if (sig !== expected) return null;
  try {
    const payload = JSON.parse(new TextDecoder().decode(unb64url(body)));
    return payload.exp > Date.now() ? payload : null;
  } catch { return null; }
}

function cookie(value, maxAge = 28800) {
  return `re_session=${value}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}

async function requireAuth(request, env) {
  return readSession(request, env.SESSION_SECRET);
}

async function telegram(env, method, body) {
  const response = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/${method}`, {
    method: "POST",
    body
  });
  const result = await response.json();
  if (!result.ok) throw new Error(result.description || "Telegram API error");
  return result.result;
}

async function sendText(env, chatId, text) {
  const body = new FormData();
  body.append("chat_id", String(chatId));
  body.append("text", text);
  body.append("parse_mode", "HTML");
  return telegram(env, "sendMessage", body);
}

async function handleWebhook(request, env) {
  const secret = request.headers.get("X-Telegram-Bot-Api-Secret-Token");
  if (env.WEBHOOK_SECRET && secret !== env.WEBHOOK_SECRET) return new Response("Forbidden", { status: 403 });

  const update = await request.json();
  const message = update.message;
  if (!message?.chat?.id) return json({ ok: true });

  const text = message.text || "";
  if (text.startsWith("/start")) {
    const payload = text.split(/\s+/)[1] || "";
    if (payload.startsWith("m_")) {
      const songId = payload.slice(2);
      const song = await env.DB.prepare(
        "SELECT id, title, artist, file_id FROM songs WHERE id = ?"
      ).bind(songId).first();

      if (!song) {
        await sendText(env, message.chat.id, "این آهنگ پیدا نشد یا لینک آن معتبر نیست.");
      } else {
        const form = new FormData();
        form.append("chat_id", String(message.chat.id));
        form.append("audio", song.file_id);
        form.append("caption", `🎧 <b>${escapeHtml(song.title)}</b>\n🎤 ${escapeHtml(song.artist || "نامشخص")}\n\n👑 Remix Empire`);
        await telegram(env, "sendAudio", form);
        await env.DB.prepare("UPDATE songs SET downloads = downloads + 1 WHERE id = ?").bind(songId).run();
      }
    } else {
      await sendText(env, message.chat.id, "به ربات دانلود آهنگ Remix Empire خوش آمدی! 🎧\nبرای دریافت آهنگ، لینک اختصاصی آن را از کپشن کانال باز کن.");
    }
  }
  return json({ ok: true });
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[c]);
}

async function api(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  if (request.method === "POST" && path === "/api/login") {
    const { telegramId, pin } = await request.json();
    if (!telegramId || !pin) return json({ error: "شناسه تلگرام و رمز لازم است." }, 400);

    let role = null;
    if (String(telegramId) === String(env.MANAGER_ID) && pin === env.MANAGER_PIN) {
      role = "manager";
    } else {
      const admin = await env.DB.prepare("SELECT pin_hash, pin_salt FROM admins WHERE telegram_id = ?")
        .bind(String(telegramId)).first();
      if (admin && await sha256(`${admin.pin_salt}:${pin}`) === admin.pin_hash) role = "admin";
    }
    if (!role) return json({ error: "شناسه یا رمز ورود اشتباه است." }, 401);

    const token = await makeSession({ id: String(telegramId), role }, env.SESSION_SECRET);
    return new Response(JSON.stringify({ ok: true, role }), {
      headers: {
        "content-type": "application/json; charset=utf-8",
        "set-cookie": cookie(token)
      }
    });
  }

  if (request.method === "POST" && path === "/api/logout") {
    return new Response(JSON.stringify({ ok: true }), {
      headers: { "content-type": "application/json", "set-cookie": cookie("", 0) }
    });
  }

  const session = await requireAuth(request, env);
  if (!session) return json({ error: "ابتدا وارد پنل شوید." }, 401);

  if (request.method === "GET" && path === "/api/me") {
    return json({ id: session.id, role: session.role });
  }

  if (request.method === "GET" && path === "/api/songs") {
    const { results } = await env.DB.prepare(
      "SELECT id, title, artist, added_by, downloads, created_at FROM songs ORDER BY created_at DESC LIMIT 200"
    ).all();
    return json({ songs: results });
  }

  if (request.method === "POST" && path === "/api/songs") {
    const form = await request.formData();
    const title = String(form.get("title") || "").trim();
    const artist = String(form.get("artist") || "").trim();
    const file = form.get("audio");
    if (!title || !(file instanceof File) || !file.size) return json({ error: "نام آهنگ و فایل صوتی لازم است." }, 400);
    if (!file.type.startsWith("audio/") && !/\.(mp3|m4a|ogg|wav|flac)$/i.test(file.name)) {
      return json({ error: "فقط فایل صوتی مجاز است." }, 400);
    }
    if (file.size > 45 * 1024 * 1024) return json({ error: "حداکثر حجم فایل ۴۵ مگابایت است." }, 400);

    const songId = crypto.randomUUID().replace(/-/g, "").slice(0, 24);
    const telegramForm = new FormData();
    telegramForm.append("chat_id", env.STORAGE_CHAT_ID);
    telegramForm.append("audio", file, file.name || "audio.mp3");
    telegramForm.append("title", title);
    if (artist) telegramForm.append("performer", artist);
    const sent = await telegram(env, "sendAudio", telegramForm);
    const fileId = sent.audio?.file_id;
    if (!fileId) return json({ error: "تلگرام فایل را به‌عنوان آهنگ نپذیرفت." }, 502);

    await env.DB.prepare(
      "INSERT INTO songs (id, title, artist, file_id, added_by, downloads, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)"
    ).bind(songId, title, artist, fileId, session.id, new Date().toISOString()).run();

    return json({
      ok: true,
      id: songId,
      link: `https://t.me/${env.BOT_USERNAME}?start=m_${songId}`
    });
  }

  if (request.method === "DELETE" && path.startsWith("/api/songs/")) {
    if (session.role !== "manager") return json({ error: "فقط مدیر اصلی می‌تواند آهنگ حذف کند." }, 403);
    const id = path.split("/").pop();
    await env.DB.prepare("DELETE FROM songs WHERE id = ?").bind(id).run();
    return json({ ok: true });
  }

  if (path === "/api/admins" && request.method === "GET") {
    if (session.role !== "manager") return json({ error: "فقط مدیر اصلی دسترسی دارد." }, 403);
    const { results } = await env.DB.prepare("SELECT telegram_id, created_at FROM admins ORDER BY created_at DESC").all();
    return json({ admins: results });
  }

  if (path === "/api/admins" && request.method === "POST") {
    if (session.role !== "manager") return json({ error: "فقط مدیر اصلی می‌تواند ادمین اضافه کند." }, 403);
    const { telegramId, pin } = await request.json();
    if (!/^\d{5,20}$/.test(String(telegramId || "")) || !/^\d{6,}$/.test(String(pin || ""))) {
      return json({ error: "شناسه تلگرام باید عددی و رمز حداقل ۶ رقم باشد." }, 400);
    }
    const salt = b64url(crypto.getRandomValues(new Uint8Array(16)));
    const hash = await sha256(`${salt}:${pin}`);
    await env.DB.prepare(
      "INSERT OR REPLACE INTO admins (telegram_id, pin_hash, pin_salt, created_at) VALUES (?, ?, ?, ?)"
    ).bind(String(telegramId), hash, salt, new Date().toISOString()).run();
    return json({ ok: true });
  }

  if (path.startsWith("/api/admins/") && request.method === "DELETE") {
    if (session.role !== "manager") return json({ error: "فقط مدیر اصلی دسترسی دارد." }, 403);
    await env.DB.prepare("DELETE FROM admins WHERE telegram_id = ?").bind(path.split("/").pop()).run();
    return json({ ok: true });
  }

  return json({ error: "مسیر پیدا نشد." }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/webhook" && request.method === "POST") return await handleWebhook(request, env);
      if (url.pathname.startsWith("/api/")) return await api(request, env);
      return env.ASSETS.fetch(request);
    } catch (error) {
      return json({ error: error.message || "خطای داخلی" }, 500);
    }
  }
};
