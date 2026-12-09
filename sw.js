// Decrypts the site's files inside the browser. Every request for a file of the site (inicio.html, de/…, ko/…)
// is answered with the encrypted copy in e/<name>.bin, opened with the keys that index.html saved after the password.
// Without those keys nothing is served: the visitor is sent to index.html, which asks for the password.
// (Same scheme as anthropeum-web, with its own names: «idi-vault», «idi:».)
const PUBLIC = new Set(["", "index.html", "404.html", "sw.js", "vault.json", ".nojekyll",
  "icon.svg", "icon-app.svg", "favicon.ico", "favicon-16.png", "favicon-32.png", "apple-touch-icon.png", "icon-192.png", "icon-512.png", "manifest.webmanifest"]);
const TYPES = { html: "text/html; charset=utf-8", js: "text/javascript; charset=utf-8", json: "application/json", txt: "text/plain; charset=utf-8",
  jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", svg: "image/svg+xml", webp: "image/webp", css: "text/css; charset=utf-8",
  woff2: "font/woff2", mp3: "audio/mpeg" };
const SCOPE = new URL(self.registration.scope).pathname;
let KEYS = null;

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("message", e => {
  if (e.data === "keys-changed") KEYS = null;
  if (e.data?.q === "check") { KEYS = null; e.waitUntil(getKeys().then(k => e.ports[0]?.postMessage(!!k), () => e.ports[0]?.postMessage(false))); }
  if (e.data?.q === "precache") e.waitUntil(precache(e.data.lang, e.ports[0]).catch(err => e.ports[0]?.postMessage({ error: String(err && err.message || err) })));
  if (e.data?.q === "offstate") e.waitUntil(offState().then(s => e.ports[0]?.postMessage(s)));
});

/* ---- without a connection (09-12-2026, she asked) ----
   Every file the site serves is also kept, still encrypted, in the cache «idi-off»; when the network fails, that copy is
   used (the page, its data, the public files). Inicio › «Sin conexión» asks for a whole language at once (precache):
   the list of files is offline.json (written by tools/build.mjs, with a short hash per file), so only what changed is
   fetched again. Her progress does not go through here: gh-db.js keeps it on the device and uploads it when back online. */
const OFF = "idi-off";
const OFFLINE_PAGE = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sin conexión</title><body style="font:16px/1.5 system-ui;max-width:34em;margin:12vh auto;padding:0 20px"><h1>Sin conexión</h1><p>Esta parte no está guardada en este dispositivo. Cuando vuelva la conexión, abre Inicio y, en la ventana del idioma, toca «⤓ Sin conexión» para tenerlo entero.</p><p><a href="${SCOPE}inicio.html">Volver a Inicio</a></p></body>`;
const binUrl = async (k, rel) => SCOPE + "e/" + await nameOf(k, rel) + ".bin";
async function netOrCache(url, init) {
  const c = await caches.open(OFF);
  try { const r = await fetch(url, init); if (r.ok) { c.put(url, r.clone()).catch(() => {}); return r; } const old = await c.match(url); return old || r; }
  catch (err) { const old = await c.match(url, { ignoreSearch: true }); if (old) return old; throw err; }
}
async function decryptRel(k, rel, init) {
  const r = await netOrCache(await binUrl(k, rel), init);
  if (!r.ok) return null;
  const b = new Uint8Array(await r.arrayBuffer());
  return crypto.subtle.decrypt({ name: "AES-GCM", iv: b.slice(0, 12) }, k.enc, b.slice(12));
}
const STATE = () => SCOPE + "__offline-state.json";
async function offState() { try { const r = await (await caches.open(OFF)).match(STATE()); return r ? await r.json() : {}; } catch { return {}; } }
async function precache(lang, port) {
  const k = await getKeys(); if (!k) throw new Error("bloqueada");
  const list = JSON.parse(new TextDecoder().decode(await decryptRel(k, "offline.json", { cache: "no-cache" }))).files;
  // the language's folder plus what every page needs (Inicio, gh-db.js, vid.js…: files outside any language folder)
  const langs = new Set(list.map(([rel]) => rel.split("/")[0]).filter(d => list.some(([r]) => r.startsWith(d + "/") && /\/index\.html$/.test(r))));
  const mine = list.filter(([rel]) => rel.startsWith(lang + "/") || !langs.has(rel.split("/")[0]) || !rel.includes("/"));
  const st = await offState(), had = st[lang]?.h || {}, c = await caches.open(OFF);
  const todo = mine.filter(([rel, h]) => had[rel] !== h);
  let done = 0, bytes = 0, fail = 0; const bad = []; const H = { ...had };
  const one = async ([rel, h]) => { try { const url = await binUrl(k, rel); const r = await fetch(url, { cache: "no-cache" }); if (!r.ok) throw new Error("HTTP " + r.status);
      const b = await r.arrayBuffer(); bytes += b.byteLength; await c.put(url, new Response(b, { headers: { "Content-Type": "application/octet-stream" } })); H[rel] = h; } catch (err) { fail++; if (bad.length < 5) bad.push(rel + ": " + (err && err.message || err)); } done++; port?.postMessage({ done, total: todo.length, bytes }); };
  for (let i = 0; i < todo.length; i += 6) await Promise.all(todo.slice(i, i + 6).map(one));
  for (const p of ["", "index.html", "vault.json", "manifest.webmanifest", "icon.svg", "icon-192.png", "apple-touch-icon.png", "favicon.ico"])
    try { const r = await fetch(SCOPE + p, { cache: "no-cache" }); if (r.ok) await c.put(SCOPE + p, r); } catch {}
  const size = mine.reduce((s, [rel, h, n]) => s + (n || 0), 0);
  st[lang] = { h: H, at: Date.now(), files: mine.length, size, fail, bad };
  await c.put(STATE(), new Response(JSON.stringify(st), { headers: { "Content-Type": "application/json" } }));
  port?.postMessage({ end: true, done, total: todo.length, bytes, fail, files: mine.length, size });
}

function idb() {
  return new Promise((res, rej) => { const r = indexedDB.open("idi-vault", 1); r.onupgradeneeded = () => r.result.createObjectStore("k"); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
const read = (db, key) => new Promise(res => { try { const q = db.transaction("k").objectStore("k").get(key); q.onsuccess = () => res(q.result || null); q.onerror = () => res(null); } catch { res(null); } });
async function getKeys() {
  if (KEYS) return KEYS;
  const db = await idb();
  try {
    const k = await read(db, "keys");
    let usable = false;
    if (k?.enc && k?.mac) try { await crypto.subtle.sign("HMAC", k.mac, new Uint8Array(1)); usable = true; } catch {}
    if (usable) KEYS = k;
    else {
      // Safari can't read saved CryptoKeys inside a service worker: index.html then also leaves the raw keys here
      const raw = await read(db, "raw");
      if (raw?.length === 64) KEYS = {
        enc: await crypto.subtle.importKey("raw", raw.slice(0, 32), "AES-GCM", false, ["decrypt"]),
        mac: await crypto.subtle.importKey("raw", raw.slice(32, 64), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
      };
    }
  } finally { db.close(); }
  return KEYS;
}
async function nameOf(k, rel) {
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", k.mac, new TextEncoder().encode("idi:" + rel)));
  return [...h].map(b => b.toString(16).padStart(2, "0")).join("").slice(0, 32);
}

self.addEventListener("fetch", e => {
  const req = e.request, u = new URL(req.url);
  if (req.method !== "GET" || u.origin !== location.origin || !u.pathname.startsWith(SCOPE)) return;
  let rel = decodeURIComponent(u.pathname.slice(SCOPE.length));
  if (rel === "sw.js") return;
  // the public files, icons and encrypted copies: from the network, and from the kept copy when there is none
  if (PUBLIC.has(rel) || rel.startsWith("e/") || rel.startsWith("ico/")) { e.respondWith(netOrCache(req.url).catch(() => new Response("sin conexión", { status: 503 }))); return; }
  if (rel.endsWith("/")) rel += "index.html"; // de/ → de/index.html
  e.respondWith(serve(rel, req, u));
});

async function serve(rel, req, u) {
  const k = await getKeys();
  const toLogin = bad => Response.redirect(SCOPE + "index.html?next=" + encodeURIComponent(rel + u.search) + (bad ? "&bad=1" : "") + u.hash, 302);
  if (!k) return req.mode === "navigate" ? toLogin() : new Response("locked", { status: 403 });
  // a language folder without the slash (…/de) → …/de/, so the page's relative files resolve inside it
  if (req.mode === "navigate" && !/\.[a-z0-9]+$/i.test(rel)) return Response.redirect(SCOPE + rel + "/" + u.search + u.hash, 302);
  // pages ask GitHub each time whether there is a newer version (a quick check), so a change shows at once, not after
  // the 10 minutes GitHub Pages lets browsers keep a file; data files may come from the browser's copy
  let r;
  try { r = await netOrCache(await binUrl(k, rel), { cache: u.search || req.mode === "navigate" || /\.html$/.test(rel) ? "no-cache" : "default" }); }
  catch { return new Response(req.mode === "navigate" ? OFFLINE_PAGE : "sin conexión", { status: 503, headers: { "Content-Type": req.mode === "navigate" ? "text/html; charset=utf-8" : "text/plain; charset=utf-8" } }); }
  if (!r.ok) return new Response("not found", { status: 404 });
  let body;
  try { const b = new Uint8Array(await r.arrayBuffer()); body = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b.slice(0, 12) }, k.enc, b.slice(12)); }
  catch { return req.mode === "navigate" ? toLogin(true) : new Response("wrong key", { status: 403 }); }
  const ext = rel.split(".").pop().toLowerCase();
  return new Response(body, { headers: { "Content-Type": TYPES[ext] || "application/octet-stream", "Cache-Control": "no-store" } });
}
