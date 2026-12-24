/* Serves the private pages of this site: every request inside the scope is looked up in the encrypted index,
   the matching blob is fetched (or taken from the cache), decrypted with the key kept in this browser and
   returned as an ordinary file. Without a key every request falls through to the lock page. */
'use strict';
const BASE = new URL('./', self.location).pathname;
const BLOBS = 'studovna-blobs', SHELL = 'studovna-shell', FONTS = 'studovna-fonts';
const TYPES = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8',
  json: 'application/json; charset=utf-8', svg: 'image/svg+xml', webp: 'image/webp', png: 'image/png', jpg: 'image/jpeg',
  mp3: 'audio/mpeg', woff2: 'font/woff2', md: 'text/plain; charset=utf-8' };
const CSP = "default-src 'self' data: blob:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
  "font-src 'self' data: https://fonts.gstatic.com; connect-src 'self'; form-action 'none'; base-uri 'self'; frame-ancestors 'none'";

let key = null, until = 0, man = null, manAt = 0, loading = null;
const media = new Map();                       // the last decrypted sound files, for range requests

/* ---------- key store ---------- */
function db() {
  return new Promise((res, rej) => {
    const r = indexedDB.open('studovna', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('k');
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  });
}
async function idb(mode, fn) {
  const d = await db();
  try { return await new Promise((res, rej) => { const t = d.transaction('k', mode), q = fn(t.objectStore('k')); t.oncomplete = () => res(q.result); t.onerror = t.onabort = () => rej(t.error); }); }
  finally { d.close(); }
}
async function getKey() {
  if (key && until && Date.now() > until) await lock();
  if (!key) {
    const v = await idb('readonly', s => s.get('key')).catch(() => null);
    if (v && v.key && !(v.until && Date.now() > v.until)) { key = v.key; until = v.until || 0; }
    else if (v) await lock();
  }
  return key;
}
async function lock() { key = null; until = 0; man = null; manAt = 0; media.clear(); await idb('readwrite', s => s.delete('key')).catch(() => {}); }

/* ---------- decryption: 12-byte IV, then AES-256-GCM of the padded (and, for text, gzipped) file ---------- */
async function open(k, buf, name) {
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(buf, 0, 12), additionalData: new TextEncoder().encode(name) }, k, new Uint8Array(buf, 12));
}
const gunzip = bytes => new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();
async function unpack(k, buf, name) {           // the index itself: 4-byte length, gzip, padding
  const p = await open(k, buf, name), n = new DataView(p).getUint32(0);
  return gunzip(new Uint8Array(p, 4, n));
}

/* ---------- index ---------- */
const within = (p, ms) => Promise.race([p, new Promise(r => setTimeout(() => r(null), ms))]);
async function readIndex(k, buf) { return JSON.parse(new TextDecoder().decode(await unpack(k, buf, 'm'))); }
async function index(k, fresh) {
  if (man && (!fresh || Date.now() - manAt < 30000)) return man;
  if (loading) return loading;
  loading = (async () => {
    const cache = await caches.open(BLOBS), url = BASE + 'm', old = await cache.match(url);
    const net = fetch(url, { cache: 'no-cache' }).then(async r => {
      if (!r.ok) return null;
      const copy = r.clone(), m = await readIndex(k, await r.arrayBuffer());   // throws when the password has changed
      await cache.put(url, copy);
      if (!man || man.id !== m.id) prune(cache, m);
      man = m; manAt = Date.now();
      return m;
    });
    if (!old && !man) { const m = await net; if (!m) throw new TypeError('offline'); return m; }
    const have = man || await readIndex(k, await old.arrayBuffer()).catch(() => null);
    if (!have) return net;
    const m = await within(net.catch(e => { if (e && e.name === 'OperationError') throw e; return null; }), 900);
    if (!m && !man) man = have;
    return m || have;
  })();
  try { return await loading; } finally { loading = null; }
}
async function prune(cache, m) {
  const keep = new Set(Object.values(m.f).map(e => BASE + 'b/' + e[0])); keep.add(BASE + 'm');
  for (const r of await cache.keys()) if (!keep.has(new URL(r.url).pathname)) cache.delete(r);
}

/* ---------- files ---------- */
/* a download that fails on the way is tried twice more before the page is told */
async function load(url) {
  for (let i = 0; ; i++) {
    let r = null, err = null;
    try { r = await fetch(url); } catch (x) { err = x; }
    if (r && r.ok) return r;
    if (i > 1 || (r ? r.status < 500 && r.status !== 429 : !self.navigator.onLine)) throw err || new TypeError('blob ' + r.status);
    await new Promise(s => setTimeout(s, 400 * (i + 1)));
  }
}
async function file(k, e) {
  const cache = await caches.open(BLOBS), url = BASE + 'b/' + e[0];
  let r = await cache.match(url);
  if (!r) {
    r = await load(url);
    cache.put(url, r.clone()).catch(() => {});
  }
  const p = await open(k, await r.arrayBuffer(), e[0]), body = new Uint8Array(p, 0, e[1]);
  return e[2] ? gunzip(body) : body;
}
const head = (ext, more) => Object.assign({ 'content-type': TYPES[ext] || 'application/octet-stream', 'cache-control': 'no-store',
  'referrer-policy': 'no-referrer', 'x-content-type-options': 'nosniff', 'x-robots-tag': 'noindex' }, ext === 'html' ? { 'content-security-policy': CSP } : {}, more);

async function sound(k, path, e, req) {
  let b = media.get(path);
  if (!b || b.id !== e[0]) { b = { id: e[0], data: new Uint8Array(await file(k, e)).slice() }; media.set(path, b); while (media.size > 2) media.delete(media.keys().next().value); }
  const n = b.data.byteLength, m = /^bytes=(\d*)-(\d*)$/.exec(req.headers.get('range') || '');
  if (!m || (!m[1] && !m[2])) return new Response(b.data, { headers: head('mp3', { 'accept-ranges': 'bytes', 'content-length': String(n) }) });
  let a = m[1] ? +m[1] : Math.max(0, n - +m[2]), z = m[1] && m[2] ? Math.min(+m[2], n - 1) : n - 1;
  if (a >= n || a > z) return new Response(null, { status: 416, headers: { 'content-range': 'bytes */' + n } });
  return new Response(b.data.slice(a, z + 1), { status: 206, headers: head('mp3', { 'accept-ranges': 'bytes', 'content-length': String(z - a + 1), 'content-range': 'bytes ' + a + '-' + z + '/' + n }) });
}

async function lockPage(req) {
  try { return await fetch(req); }
  catch (err) { return (await caches.match(BASE, { cacheName: SHELL })) || Response.error(); }
}
async function serve(req, path) {
  const nav = req.mode === 'navigate';
  const k = await getKey();
  if (!k) return nav ? lockPage(req) : new Response('', { status: 403 });
  let m;
  try { m = await index(k, nav); }
  catch (err) {
    if (err && err.name === 'OperationError') { await lock(); return nav ? lockPage(req) : new Response('', { status: 403 }); }
    return nav ? lockPage(req) : new Response('', { status: 504 });
  }
  if (path === '~index') return new Response(JSON.stringify(m), { headers: head('json') });
  let p = path;
  if (p === '' || p.endsWith('/')) p += 'index.html';
  let e = m.f[p];
  if (!e && m.f[p + '/index.html']) return Response.redirect(BASE + p + '/', 302);
  if (!e) return nav && m.f['chybi.html'] ? new Response(await file(k, m.f['chybi.html']), { status: 404, headers: head('html') }) : new Response('', { status: 404 });
  const ext = p.slice(p.lastIndexOf('.') + 1);
  try {
    if (ext === 'mp3') return await sound(k, p, e, req);
    return new Response(await file(k, e), { headers: head(ext) });
  } catch (err) {
    if (!nav) return new Response('', { status: 504 });
    return new Response('<!doctype html><html lang="cs"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Bez připojení</title><body style="font:18px/1.5 Georgia,serif;max-width:34em;margin:15vh auto;padding:0 20px"><h1 style="font-size:28px">Tahle část není v prohlížeči uložená</h1><p>Jsi bez připojení. Připoj se a stránku načti znovu, nebo se <a href="' + BASE + '">vrať na začátek</a>.</p>', { status: 503, headers: head('html') });
  }
}

/* the readers' typefaces come from Google Fonts; a copy stays here so the pages look the same offline */
async function font(req) {
  const cache = await caches.open(FONTS), hit = await cache.match(req.url);
  if (hit) return hit;
  const r = await fetch(req.url, { mode: 'cors', credentials: 'omit', referrerPolicy: 'no-referrer' });
  if (r.ok) cache.put(req.url, r.clone()).catch(() => {});
  return r;
}

/* all typefaces of the given style sheets, for pages that were never opened online: Latin with Czech letters, Greek */
async function fonts(list) {
  for (const u of list) {
    if (!/^https:\/\/fonts\.googleapis\.com\//.test(u)) continue;
    const css = await (await font(new Request(u))).text(), want = new Set();
    for (const m of css.matchAll(/\/\* ([\w-]+) \*\/\s*@font-face\s*{[^}]*?url\((https:\/\/fonts\.gstatic\.com\/[^)]+)\)/g)) if (/^(latin|latin-ext|greek|math|symbols)$/.test(m[1])) want.add(m[2]);
    for (const f of want) await font(new Request(f)).catch(() => {});
  }
}

self.addEventListener('install', e => e.waitUntil((async () => {
  await (await caches.open(SHELL)).put(BASE, await fetch(BASE, { cache: 'no-cache' }));
  await self.skipWaiting();
})()));
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('message', e => {
  if (e.data === 'lock') e.waitUntil(lock().then(() => e.ports[0] && e.ports[0].postMessage('ok')));
  if (e.data && e.data.fonts) e.waitUntil(fonts(e.data.fonts).then(() => e.ports[0] && e.ports[0].postMessage('ok'), () => e.ports[0] && e.ports[0].postMessage('failed')));
});
self.addEventListener('fetch', e => {
  const r = e.request, u = new URL(r.url);
  if (r.method !== 'GET') return;
  if (u.origin !== self.location.origin) { if (/^fonts\.(googleapis|gstatic)\.com$/.test(u.hostname)) e.respondWith(font(r)); return; }
  if (!u.pathname.startsWith(BASE)) return;
  const p = decodeURIComponent(u.pathname.slice(BASE.length));
  if (p === 'sw.js' || p === 'm' || p.startsWith('b/')) return;
  if (/^(app\.webmanifest|icon-\d+\.png)$/.test(p)) { e.respondWith(fetch(r).catch(() => caches.match(r.url).then(x => x || Response.error()))); return; }
  e.respondWith(serve(r, p));
});
