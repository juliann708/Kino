const ALLOWED_ORIGIN = "https://juliann708.github.io";
const GENRES = new Set(["Комедии","Мелодрамы","Драмы","Детективы","Приключения","Фантастика","Боевики","Военные","Сказки","Музыка","Документальные","Исторические","Мультфильмы"]);

function cors(origin) {
  const allowed = origin === ALLOWED_ORIGIN ? ALLOWED_ORIGIN : "null";
  return {
    "Access-Control-Allow-Origin": allowed,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };
}
function json(data, status, origin) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...cors(origin) }
  });
}
function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function fromB64url(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), c => c.charCodeAt(0));
}
async function sign(value, password) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value)));
}
async function makeSession(password) {
  const payload = b64url(new TextEncoder().encode(JSON.stringify({ exp: Date.now() + 8 * 60 * 60 * 1000, nonce: crypto.randomUUID() })));
  return payload + "." + await sign(payload, password);
}
async function validSession(request, password) {
  const token = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  const parts = token.split(".");
  if (parts.length !== 2) return false;
  const expected = await sign(parts[0], password);
  if (expected !== parts[1]) return false;
  try {
    const data = JSON.parse(new TextDecoder().decode(fromB64url(parts[0])));
    return data.exp > Date.now();
  } catch { return false; }
}
function allowedVideoUrl(raw) {
  try {
    const u = new URL(raw);
    const h = u.hostname.toLowerCase();
    return u.protocol === "https:" &&
      (h === "vk.com" || h.endsWith(".vk.com") || h === "vkvideo.ru" || h.endsWith(".vkvideo.ru") ||
       h === "rutube.ru" || h.endsWith(".rutube.ru"));
  } catch { return false; }
}
function encodeBase64Utf8(text) {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}
async function githubRequest(url, token, options = {}) {
  return fetch(url, {
    ...options,
    headers: {
      "Authorization": "Bearer " + token,
      "Accept": "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "Kino-Catalog-Publisher",
      ...(options.headers || {})
    }
  });
}
export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors(origin) });
    }
    if (origin !== ALLOWED_ORIGIN) return json({ error: "Недопустимый источник запроса." }, 403, origin);
    if (request.method !== "POST") return json({ error: "Используйте POST." }, 405, origin);

    const url = new URL(request.url);
    if (url.pathname === "/login") {
      let body;
      try { body = await request.json(); } catch { return json({ error: "Некорректный JSON." }, 400, origin); }
      if (!env.ADMIN_PASSWORD || typeof body.password !== "string" || body.password.length > 200 ||
          body.password !== env.ADMIN_PASSWORD) {
        return json({ error: "Неверный пароль." }, 401, origin);
      }
      return json({ token: await makeSession(env.ADMIN_PASSWORD), expiresIn: 28800 }, 200, origin);
    }

    if (url.pathname !== "/publish") return json({ error: "Неизвестный адрес." }, 404, origin);
    if (!env.ADMIN_PASSWORD || !await validSession(request, env.ADMIN_PASSWORD)) {
      return json({ error: "Сеанс истёк. Войдите снова." }, 401, origin);
    }
    const length = Number(request.headers.get("Content-Length") || 0);
    if (length > 20000) return json({ error: "Слишком большой запрос." }, 413, origin);

    let body;
    try { body = await request.json(); } catch { return json({ error: "Некорректный JSON." }, 400, origin); }
    const incoming = Array.isArray(body && body.movies) ? body.movies : (body && body.movie ? [body.movie] : []);
    if (!incoming.length || incoming.length > 30) {
      return json({ error: "Отправьте от 1 до 30 фильмов за раз." }, 400, origin);
    }
    const seen = new Set();
    const movies = [];
    for (const m of incoming) {
      if (!m || typeof m.title !== "string" || !m.title.trim() || m.title.length > 160 ||
          typeof m.year !== "string" || (m.year !== "" && !/^\\d{4}$/.test(m.year)) ||
          !GENRES.has(m.genre) || typeof m.sourceUrl !== "string" || !allowedVideoUrl(m.sourceUrl) ||
          typeof m.embedUrl !== "string" || !allowedVideoUrl(m.embedUrl) ||
          (m.poster && (typeof m.poster !== "string" || m.poster.length > 2000 || !/^https:\\/\\//i.test(m.poster)))) {
        return json({ error: "Проверьте название, год, жанр и ссылки на видео/постер." }, 400, origin);
      }
      if (seen.has(m.sourceUrl)) {
        return json({ error: "В подборке повторяется ссылка: " + m.title + ". Уберите дубликат перед публикацией." }, 409, origin);
      }
      seen.add(m.sourceUrl);
      const source = new URL(m.sourceUrl);
      const host = source.hostname.toLowerCase();
      const isVk = host === "vk.com" || host.endsWith(".vk.com") || host === "vkvideo.ru" || host.endsWith(".vkvideo.ru");
      let embedUrl = m.embedUrl;
      if (isVk) {
        const e = new URL(embedUrl);
        e.searchParams.set("autoplay", "1");
        e.searchParams.set("js_api", "1");
        embedUrl = e.toString();
      }
      movies.push({
        title: m.title.trim(),
        year: m.year,
        genre: m.genre,
        type: isVk ? "vk" : "embed",
        embedUrl,
        sourceUrl: m.sourceUrl,
        ...(m.poster ? { poster: m.poster } : {})
      });
    }

    if (!env.GITHUB_TOKEN || !env.GITHUB_OWNER || !env.GITHUB_REPO || !env.TARGET_BRANCH) {
      return json({ error: "Не настроены параметры GitHub в Worker." }, 500, origin);
    }

    const apiBase = "https://api.github.com/repos/" + encodeURIComponent(env.GITHUB_OWNER) + "/" +
      encodeURIComponent(env.GITHUB_REPO);
    const path = "contents/index.html";
    const get = await githubRequest(apiBase + "/" + path + "?ref=" + encodeURIComponent(env.TARGET_BRANCH), env.GITHUB_TOKEN);
    if (!get.ok) return json({ error: "GitHub не смог прочитать index.html (" + get.status + ")." }, 502, origin);
    const file = await get.json();
    if (!file.content || !file.sha) return json({ error: "GitHub вернул неожиданный ответ." }, 502, origin);
    const html = new TextDecoder().decode(Uint8Array.from(atob(file.content.replace(/\\s/g, "")), c => c.charCodeAt(0)));

    const duplicates = movies.filter(movie => html.includes(JSON.stringify(movie.sourceUrl)));
    if (duplicates.length) {
      return json({
        error: "Некоторые фильмы уже есть в каталоге: " + duplicates.map(x => x.title).join(", ") + ". Ничего не опубликовано.",
        duplicates: duplicates.map(x => x.sourceUrl)
      }, 409, origin);
    }
    const marker = "const MOVIES=[";
    const pos = html.indexOf(marker);
    if (pos < 0) return json({ error: "Не найден массив MOVIES в index.html. Файл не изменён." }, 500, origin);
    const insertAt = pos + marker.length;
    const updated = html.slice(0, insertAt) + "\\n " + movies.map(movie => JSON.stringify(movie)).join(",\\n ") + "," + html.slice(insertAt);

    const put = await githubRequest(apiBase + "/" + path, env.GITHUB_TOKEN, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        message: "Добавлено фильмов: " + movies.length,
        content: encodeBase64Utf8(updated),
        sha: file.sha,
        branch: env.TARGET_BRANCH
      })
    });
    const result = await put.json().catch(() => ({}));
    if (!put.ok) return json({ error: "GitHub не сохранил подборку (" + put.status + ").", details: result.message || "" }, 502, origin);
    return json({
      ok: true,
      count: movies.length,
      titles: movies.map(movie => movie.title),
      branch: env.TARGET_BRANCH,
      commit: result.commit && result.commit.sha ? result.commit.sha : null,
      message: "Подборка добавлена в тестовую ветку. Основной сайт не изменён."
    }, 200, origin);
  }
};