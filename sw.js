/* IT-Sicherheitsradar – Service Worker für schnelle Starts.
   Seite (HTML): zuerst Netz, ohne Netz die zuletzt gespeicherte Fassung.
   Versionierte Dateien (app.js?v=…, app.css?v=…, Symbole): aus dem Speicher – neue Versionen haben eine neue Adresse.
   Katalog: sofort aus dem Speicher, im Hintergrund aktualisiert.
   Daten (raw.githubusercontent.com) verwaltet die App selbst. */
const V = 'sr-shell-1';
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(
  caches.keys().then(ks => Promise.all(ks.filter(k => k.startsWith('sr-shell-') && k !== V).map(k => caches.delete(k)))).then(() => self.clients.claim())));
const put = (req, res) => { if (res.ok) { const c = res.clone(); caches.open(V).then(x => x.put(req, c)); } return res; };
self.addEventListener('fetch', e => {
  const r = e.request;
  if (r.method !== 'GET') return;
  const u = new URL(r.url);
  if (u.origin !== location.origin) return;
  if (r.mode === 'navigate') {
    e.respondWith(fetch(r).then(res => put(new Request(u.origin + u.pathname), res)).catch(() => caches.match(u.origin + u.pathname)));
    return;
  }
  if (u.pathname.endsWith('/catalog.json')) {
    e.respondWith(caches.match(r, { ignoreSearch: true }).then(hit => {
      const net = fetch(r).then(res => put(new Request(u.origin + u.pathname), res));
      return hit ?? net;
    }));
    return;
  }
  if (/\.(js|css|png|svg|webmanifest)$/.test(u.pathname) && !u.pathname.endsWith('/sw.js')) {
    e.respondWith(caches.match(r).then(hit => hit ?? fetch(r).then(res => put(r, res))));
  }
});
