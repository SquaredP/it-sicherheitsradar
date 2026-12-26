/* IT-Sicherheitsradar – Prototyp. Reines Frontend; Daten aus dem Branch "data" (feed.json, feed-dev.json, d/NN.json), Katalog aus data/catalog.json. */
'use strict';

const DAY = 86400000;
const LEVEL = {
  1: { name: 'Sofort handeln', short: 'Wird aktiv angegriffen' },
  2: { name: 'Zeitnah aktualisieren', short: 'Kritische Lücke' },
  3: { name: 'Im Blick behalten', short: 'Schwere Lücke' },
};
const $ = (s, r = document) => r.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// ---- Speicher (nur lokal im Browser) ----------------------------------------
// In der iOS-App (mobile/native.js) gesetzt, auf der Website leer
const NATIVE = window.SR_NATIVE ?? null;
const store = {
  get(k, fb) { try { const v = localStorage.getItem('sr.' + k); return v == null ? fb : JSON.parse(v); } catch { return fb; } },
  set(k, v) { try { localStorage.setItem('sr.' + k, JSON.stringify(v)); NATIVE?.changed(); } catch { /* privater Modus */ } },
};
const state = {
  feed: null, catalog: null, byId: new Map(), prod: new Map(),
  sel: new Set(store.get('sel', [])),
  kw: store.get('kw', []),
  lastVisit: store.get('lastVisit', null),
  all: { level: 0, days: 30, q: '', limit: 40, st: 0, kind: 0 },
  homeDays: 30, scamAll: store.get('scamAll', false), scamPick: new Set(store.get('scamPick', [])), srcSort: store.get('srcSort', 'thema'), trMine: store.get('trMine', false), trBy: store.get('trBy', 'level'), trSel: null, appsCtx: 'alle', appsQ: '', grpOpen: new Set(), verOpen: null,
  acc: new Set(store.get('acc', [])), breaches: null, accQ: '', pw: null,
  expert: store.get('expert', false), homeAll: false, homeSort: store.get('homeSort', 'crit'), allSort: store.get('allSort', 'date'),
  ver: store.get('ver', {}), prodRx: new Map(), showNo: false, wiz: null,
  ack: new Set([...store.get('ack', []).filter(k => !k.includes('|')), ...store.get('bSeen', []).map(n => 'b:' + n)]), pin: new Set(store.get('pin', []).filter(k => !k.includes('|'))), showAck: false, confirm: null,
};

// ---- Verständliche Texte ------------------------------------------------------
const EFFECT = {
  rce: 'Angreifer können eigene Programme auf dem Gerät oder Server ausführen – und es im schlimmsten Fall vollständig übernehmen.',
  mem: 'Ein Fehler in der Speicherverwaltung des Programms. Solche Lücken lassen sich häufig nutzen, um Schadsoftware einzuschleusen oder das Programm zum Absturz zu bringen.',
  auth: 'Angreifer können sich Zugang verschaffen, ohne sich richtig anmelden zu müssen, oder auf Bereiche zugreifen, die für sie gesperrt sein sollten.',
  priv: 'Wer bereits einfachen Zugriff auf das System hat, kann sich weitreichende Rechte (zum Beispiel Administrator) verschaffen.',
  sqli: 'Angreifer können Daten aus der Datenbank der Anwendung auslesen, verändern oder löschen.',
  xss: 'Über manipulierte Links, Webseiten oder Nachrichten können Angreifer in deinem Namen handeln oder Daten aus deiner Sitzung abgreifen.',
  path: 'Angreifer können Dateien lesen oder überschreiben, auf die sie keinen Zugriff haben dürften.',
  ssrf: 'Angreifer können das System dazu bringen, in ihrem Auftrag auf interne, eigentlich geschützte Systeme zuzugreifen.',
  info: 'Vertrauliche Informationen können an Unbefugte gelangen.',
  dos: 'Angreifer können das Programm oder Gerät lahmlegen, sodass es nicht mehr erreichbar ist.',
  csrf: 'Eine manipulierte Webseite kann unbemerkt Aktionen in deinem Namen auslösen, während du angemeldet bist.',
  other: 'Die Lücke schwächt die Sicherheit des Produkts. Einzelheiten stehen unten in den technischen Details.',
};
const CWE = {
  rce: [77, 78, 94, 95, 502, 434, 917, 1336, 74, 88], mem: [416, 122, 121, 787, 119, 120, 125, 190, 191, 415, 843, 822, 824, 476, 908],
  auth: [287, 306, 288, 798, 862, 863, 284, 639, 290, 285, 294, 1390, 259, 321], priv: [269, 264, 59, 362, 266, 250, 732, 427, 426],
  sqli: [89], xss: [79, 80], path: [22, 23, 36, 73], ssrf: [918], info: [200, 201, 209, 532, 522, 312, 319], dos: [400, 770, 674, 835], csrf: [352],
};
const CWE_KIND = new Map(Object.entries(CWE).flatMap(([k, ids]) => ids.map(i => ['CWE-' + i, k])));
function effectKind(it) {
  if (it.k) return it.k;
  const d = (it.title + ' ' + it.desc).toLowerCase();
  if (/code execution|execut\w* (arbitrary |remote |malicious )?(code|commands?)|command injection|code injection/.test(d)) return 'rce';
  for (const c of it.cwes) if (CWE_KIND.has(c)) return CWE_KIND.get(c);
  if (/privilege|elevat/.test(d)) return 'priv';
  if (/authentication bypass|bypass|unauthenticated|unauthorized/.test(d)) return 'auth';
  if (/sql injection/.test(d)) return 'sqli';
  if (/cross-site scripting|xss/.test(d)) return 'xss';
  if (/traversal/.test(d)) return 'path';
  if (/denial.of.service/.test(d)) return 'dos';
  if (/disclos|leak|expos/.test(d)) return 'info';
  if (/overflow|use.after.free|memory corruption|out-of-bounds/.test(d)) return 'mem';
  return 'other';
}
// Produktnamen kurz halten: Versionen und „AND …“-Zusätze weg, doppelte zusammenfassen, max. zwei
// @pruefung – dieser Abschnitt läuft auch in der Hintergrundprüfung der iPhone-App (mobile/scripts/build-www.mjs)
function shortProd(p) {
  const out = [];
  for (let x of String(p || '').split(/,\s*/)) {
    x = x.replace(/\s+AND\s+.*$/i, '').replace(/\s+(Version|v)\s*\d.*$/i, '').replace(/\s+\d[\w.\/-]*(\s.*)?$/, '').replace(/\s+\(.*\)$/, '').trim();
    if (!x) continue;
    const lx = x.toLowerCase();
    if (out.some(o => o.toLowerCase().includes(lx) || lx.includes(o.toLowerCase()))) continue;
    out.push(x);
  }
  return out.length > 2 ? out.slice(0, 2).join(', ') + ' u. a.' : out.join(', ');
}
function displayName(it) {
  let v = String(it.vendor || '').replace(/_/g, ' ').replace(/\s+(SE|AG|Inc\.?|Corp\.?|Corporation|Ltd\.?|GmbH|LLC|Co\.?)$/i, '').trim(), p = shortProd((it.product || '').replace(/^multiple products$/i, 'mehrere Produkte'));
  if (v && p.toLowerCase().startsWith(v.toLowerCase())) v = '';
  const n = [v, p].filter(Boolean).join(' ');
  return n || it.title || it.id;
}
// Angriffe nur von VulnCheck gemeldet (nicht von CISA, Behörde oder Hersteller bestätigt)
const reported = it => it.level === 1 && it.why === 'vulncheck';
// @pruefung-ende
const titleDe = it => `${displayName(it)}: ${reported(it) ? 'Angriffe auf Sicherheitslücke gemeldet' : it.level === 1 ? 'Sicherheitslücke wird aktiv angegriffen' : it.level === 2 ? 'kritische Sicherheitslücke' : 'schwere Sicherheitslücke'}`;
const teaser = it => it.level === 1
  ? (it.ransomware ? 'Wird für Erpressungs-Angriffe (Ransomware) genutzt. ' : reported(it) ? 'Es gibt Berichte über Angriffe, noch nicht offiziell bestätigt. ' : 'Angreifer nutzen diese Lücke bereits aus. ') + EFFECT[effectKind(it)]
  : EFFECT[effectKind(it)];

// ---- Angriffswahrscheinlichkeit (EPSS) ---------------------------------------
function risk(it) {
  if (it.epss == null) return null;
  const p = it.epss;
  const lvl = p >= 0.5 ? ['sehr hoch', 4] : p >= 0.1 ? ['hoch', 3] : p >= 0.01 ? ['erhöht', 2] : ['gering', 1];
  const pct = p >= 0.1 ? Math.round(p * 100) + ' %' : p >= 0.01 ? (Math.round(p * 1000) / 10).toLocaleString('de-DE') + ' %' : 'unter 1 %';
  return { word: lvl[0], n: lvl[1], pct, top: Math.max(1, Math.round((1 - (it.epssPct ?? 0)) * 100)) };
}
// @pruefung – dieser Abschnitt läuft auch in der Hintergrundprüfung der iPhone-App (mobile/scripts/build-www.mjs)
const hasXp = it => !!(it.xs?.length || it.xp?.length);
// @pruefung-ende
const xpChip = it => (hasXp(it) ? '<span class="xpchip" title="Öffentlich verfügbarer Angriffs- oder Prüfcode">Angriffscode öffentlich</span>' : '');
const riskChip = it => { const r = risk(it); return r && r.n >= 2 ? `<span class="risk r${r.n}" title="Wahrscheinlichkeit eines Angriffs in den nächsten 30 Tagen">Angriffsrisiko ${r.word}</span>` : ''; };

// ---- Datum -----------------------------------------------------------------
const today = () => new Date().toISOString().slice(0, 10);
const daysAgo = d => Math.round((Date.parse(today()) - Date.parse(d)) / DAY);
function dateDe(d) {
  const n = daysAgo(d);
  if (n <= 0) return 'Heute';
  if (n === 1) return 'Gestern';
  if (n < 7) return `vor ${n} Tagen`;
  return new Date(d + 'T12:00:00').toLocaleDateString('de-DE', { day: '2-digit', month: '2-digit', year: 'numeric' });
}

// ---- Auswahl & Relevanz ------------------------------------------------------
// @pruefung – dieser Abschnitt läuft auch in der Hintergrundprüfung der iPhone-App (mobile/scripts/build-www.mjs)
const kwHit = it => {
  if (!state.kw.length) return null;
  const h = `${it.vendor} ${it.product} ${it.title} ${it.desc}`.toLowerCase();
  return state.kw.find(k => h.includes(k.toLowerCase())) || null;
};
const myProducts = it => it.products.filter(p => state.sel.has(p));
const isMine = it => myProducts(it).length > 0 || !!kwHit(it);
// @pruefung-ende
const isNew = it => !!state.lastVisit && it.seen > state.lastVisit && daysAgo(it.date) <= 14;

/** Fasst viele gleichartige Lücken eines Tages (z. B. Patchday) zu einer Sammelmeldung zusammen.
 *  Markierungen (erledigt/angeheftet) gelten immer für einzelne Lücken; eine Sammelmeldung
 *  ist erledigt, wenn alle ihre Lücken erledigt sind. REG merkt sich, welche Lücken zu welcher Karte gehören. */
const REG = new Map();
const idsOf = key => REG.get(key) ?? (state.byId.has(key) || key.startsWith('b:') || key.startsWith('s:') ? [key] : []);
const allIn = (set, ids) => ids.length > 0 && ids.every(i => set.has(i));
function entries(items, mineOnly, prefix = mineOnly ? 'm' : 'a') {
  const out = [], groups = new Map(); let wpg = null;
  for (const it of items) {
    const pid = (mineOnly ? myProducts(it)[0] : it.products[0]) || null;
    // Angegriffene WordPress-Plugins: eine gemeinsame Karte, kaum jemand nutzt alle
    if (it.level === 1 && pid === 'wpplugins' && mineOnly) {
      if (!wpg) { wpg = { t: 'grp', key: `${prefix}|${it.date}|wpplugins|1`, pid, items: [], date: it.date, level: 1 }; groups.set(wpg.key, wpg); out.push(wpg); }
      wpg.items.push(it); continue;
    }
    if (it.level === 1) { out.push({ t: 'one', it, date: it.date, level: 1 }); continue; }
    const key = `${prefix}|${it.date}|${pid || it.vendor.toLowerCase() || it.id}`;
    let g = groups.get(key);
    if (!g) { g = { t: 'grp', key, pid, items: [], date: it.date, level: 3 }; groups.set(key, g); out.push(g); }
    g.items.push(it); g.level = Math.min(g.level, it.level);
  }
  for (const g of groups.values()) REG.set(g.key, g.items.map(i => i.id));
  return out.map(e => (e.t === 'grp' && e.items.length < 3 ? e.items.map(it => ({ t: 'one', it, date: it.date, level: it.level })) : [e])).flat()
    .sort((a, b) => b.date.localeCompare(a.date) || a.level - b.level || maxEpss(b) - maxEpss(a));
}
const maxEpss = e => (e.t === 'grp' ? Math.max(0, ...e.items.map(i => i.epss ?? 0)) : e.it.epss ?? 0);
const grpName = g => (g.pid && state.prod.get(g.pid)?.name) || g.items[0].vendor || 'Verschiedene Produkte';

// ---- Bausteine -----------------------------------------------------------------
function tagsHtml(it) {
  const mine = myProducts(it).map(p => `<span class="tag mine">${esc(state.prod.get(p).name)}</span>`);
  const k = kwHit(it); if (k) mine.push(`<span class="tag mine">„${esc(k)}“</span>`);
  return mine.length ? `<div class="tags">${mine.join('')}</div>` : '';
}
const TOUCH = matchMedia('(pointer: coarse)').matches;
// Hinweise nur bei den ersten Besuchen (zählt pro Sitzung einmal), danach verschwinden sie
const HINT_SEEN = {};
function hint(id, text) {
  const n = store.get('hint_' + id, 0);
  if (n >= 3 || state.ack.size + state.pin.size > 0 && id === 'swipe') return '';
  if (!HINT_SEEN[id]) { HINT_SEEN[id] = true; store.set('hint_' + id, n + 1); }
  return `<p class="swipehint">${text} <button class="linkbtn" data-act="hintX" data-h="${id}" aria-label="Hinweis ausblenden">✕</button></p>`;
}
const cact = (key, ids) => `<span class="cact"><span role="button" tabindex="0" class="ca${allIn(state.pin, ids) ? ' on' : ''}" data-act="mark" data-kind="pin" data-key="${esc(key)}" title="${allIn(state.pin, ids) ? 'Lösen' : 'Anheften'} (P)" aria-label="${allIn(state.pin, ids) ? 'Lösen' : 'Anheften'}">📌</span><span role="button" tabindex="0" class="ca ok${allIn(state.ack, ids) ? ' on' : ''}" data-act="mark" data-kind="ack" data-key="${esc(key)}" title="${allIn(state.ack, ids) ? 'Wieder offen' : 'Erledigt'} (E)" aria-label="${allIn(state.ack, ids) ? 'Wieder offen' : 'Als erledigt markieren'}">✓</span></span>`;
// ---- Einfache Ansicht: Symbol + Titel + „Was tun?“ ------------------------------------
const ICO = {
  laptop: '<rect x="4" y="5" width="16" height="11" rx="1.5"/><path d="M2 19h20"/>',
  phone: '<rect x="7" y="2.5" width="10" height="19" rx="2.2"/><path d="M11 18.5h2"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3.2 3.6 3.2 14.4 0 18M12 3c-3.2 3.6-3.2 14.4 0 18"/>',
  apps: '<rect x="4" y="4" width="7" height="7" rx="1.5"/><rect x="13" y="4" width="7" height="7" rx="1.5"/><rect x="4" y="13" width="7" height="7" rx="1.5"/><rect x="13" y="13" width="7" height="7" rx="1.5"/>',
  router: '<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 16.5h.01M11 16.5h.01M8.5 9.5a5 5 0 0 1 7 0M6 7a8.5 8.5 0 0 1 12 0"/>',
  server: '<rect x="4" y="4" width="16" height="6.5" rx="1.5"/><rect x="4" y="13.5" width="16" height="6.5" rx="1.5"/><path d="M8 7.2h.01M8 16.8h.01"/>',
  code: '<path d="M8.5 7 3.5 12l5 5M15.5 7l5 5-5 5"/>',
  spark: '<path d="M12 3.5l2 5.5 5.5 2-5.5 2-2 5.5-2-5.5-5.5-2 5.5-2z"/>',
  key: '<circle cx="8" cy="12" r="4"/><path d="M12 12h9M18 12v3.5M21 12v2.5"/>',
  mail: '<rect x="3" y="5.5" width="18" height="13" rx="2"/><path d="m3.5 7 8.5 6 8.5-6"/>',
  check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
  device: '<rect x="3" y="5" width="13" height="9.5" rx="1.3"/><path d="M1.5 17.5h16"/><rect x="17.5" y="8" width="5" height="10" rx="1.2"/>',
  house: '<path d="M3.5 11 12 4l8.5 7"/><path d="M5.5 9.5V20h13V9.5"/><path d="M10 20v-5h4v5"/>',
  work: '<rect x="3" y="7.5" width="18" height="12" rx="2"/><path d="M9 7.5V5.5a1.5 1.5 0 0 1 1.5-1.5h3A1.5 1.5 0 0 1 15 5.5v2M3 13h18"/>',
  shield: '<path d="M12 3 5 5.8v5.4c0 4.2 2.9 7.6 7 8.8 4.1-1.2 7-4.6 7-8.8V5.8z"/>',
  flame: '<path d="M12 3c.8 3.6 5 5 5 10a5 5 0 0 1-10 0c0-2.6 1.6-3.8 2-6.2 1.2 1 2 2.2 2.4 3.6.8-2.4.2-5-.4-7.4z"/>',
};
const svg = (n, cls = '') => `<svg class="${cls}" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICO[n]}</svg>`;
function catIcon(pid) {
  const p = state.prod.get(pid);
  if (!p) return 'shield';
  if (['ios', 'android', 'samsung', 'whatsapp', 'signal', 'telegram'].includes(pid)) return 'phone';
  return { os: 'laptop', browser: 'globe', apps: 'apps', home: 'router', web: 'globe', cloud: 'server', msserver: 'server', net: 'server', platform: 'server', dev: 'code', ai: 'spark' }[p.g] ?? 'shield';
}
// @pruefung – dieser Abschnitt läuft auch in der Hintergrundprüfung der iPhone-App (mobile/scripts/build-www.mjs)
const shortName = it => (myProducts(it)[0] && state.prod.get(myProducts(it)[0]).name.replace(/ \(.*\)$/, '')) || displayName(it).split(', ')[0].slice(0, 48);
// Betroffener Bestandteil, damit gleichlautende Karten unterscheidbar sind (z. B. „Windows · HTTP.sys“, „WordPress · wpDataTables“)
const MS_KIND = /\s+(Remote Code Execution|Elevation of Privilege|Information Disclosure|Security Feature Bypass|Denial of Service|Spoofing|Tampering|Improper .+?)\s+Vulnerability$/i;
function compOf(it, name) {
  const t = it.title ?? '', base = name.toLowerCase().split(/[\s/(]/)[0];
  let c = '';
  if (MS_KIND.test(t)) c = t.replace(MS_KIND, '').replace(/^Microsoft\s+/, '');
  else if (it.product && !it.product.toLowerCase().includes(base)) c = it.product.split(/\s+[–-]\s+|,\s*/)[0];
  else if (it.product && /plugin|theme/i.test(it.product + t)) c = it.product.split(/\s+[–-]\s+|,\s*/)[0];
  c = c.replace(/^(Windows|Microsoft)\s+/i, '').trim();
  const lc = c.toLowerCase();
  return c && !/^multiple /i.test(c) && lc !== base && c.length <= 32 && !lc.startsWith(base) && !name.toLowerCase().includes(lc) ? c : '';
}
// @pruefung-ende
const doWhat = lv => (lv === 1 ? 'Jetzt aktualisieren' : lv === 2 ? 'Zeitnah aktualisieren' : 'Mit dem nächsten Update erledigt');
const flags = (items, fresh) => {
  const hot = items.some(i => i.level > 1 && i.epss >= 0.1), xp = items.some(hasXp);
  return `${fresh ? '<span class="fl new" title="Neu"></span>' : ''}${hot ? `<span class="fl" title="Erhöhtes Angriffsrisiko">${svg('flame')}</span>` : ''}${xp ? `<span class="fl" title="Angriffscode öffentlich">${svg('code')}</span>` : ''}`;
};
function simpleCard(e) {
  let key, ids, href, lv, icon, title, todo, fresh, its = [];
  if (e.t === 'scam') {
    const x = e.s; key = 's:' + x.id; ids = [key]; href = '#s=' + encodeURIComponent(x.id); lv = 3; icon = 'mail';
    title = x.t; todo = 'Nicht auf Links klicken'; fresh = sNew(x);
  } else if (e.t === 'breach') {
    const b = e.b; key = 'b:' + b.n; ids = [key]; href = '#b=' + encodeURIComponent(b.n); lv = bLevel(b); icon = 'key';
    title = `Datenleck bei ${b.t}`; todo = b.dc.includes('Passwords') ? 'Passwort ändern' : 'Auf Phishing-Mails achten'; fresh = bNew(b);
  } else if (e.t === 'grp') {
    its = e.items; key = e.key; ids = its.map(i => i.id); href = '#g=' + encodeURIComponent(key); lv = e.level;
    const pid = e.pid; icon = catIcon(pid ?? its[0].products[0]);
    const name = grpName(e).replace(/ \(.*\)$/, ''); title = `${name}: ${its.length} ${lv === 1 ? 'mit Angriffen' : 'Lücken'}`; todo = lv === 1 ? 'Prüfe, ob du eines davon nutzt' : doWhat(lv, name); fresh = its.some(isNew);
  } else {
    const it = e.it; its = [it]; key = it.id; ids = [key]; href = '#d=' + encodeURIComponent(key); lv = it.level;
    icon = catIcon(myProducts(it)[0] ?? it.products[0]); const name = myProducts(it)[0] === 'wpplugins' ? 'WordPress' : shortName(it);
    const comp = compOf(it, name);
    title = INCIDENT[it.src] ? `${INCIDENT[it.src].name}: ${it.src === 'ionoscra' ? 'Sicherheitsmeldung' : it.src === 'nabu' ? 'Störung (Sicherheit)' : 'Sicherheitsupdate'}` : `${comp ? `${name} · ${comp}` : name}: ${lv === 1 ? (reported(it) ? 'Angriffe gemeldet' : 'wird angegriffen') : lv === 2 ? 'kritische Lücke' : 'Sicherheitslücke'}`;
    todo = it.src === 'nabu' ? 'Statusseite lesen' : it.src === 'ionoscra' ? 'Meldung lesen und Hinweise befolgen' : it.na ? 'Vom Anbieter behoben – nichts zu tun' : doWhat(lv, name); fresh = isNew(it); if (it.na) e.na = true;
  }
  return `<a class="card s l-${lv}${e.na ? ' na' : ''}${allIn(state.pin, ids) ? ' pinned' : ''}${allIn(state.ack, ids) ? ' done' : ''}" data-key="${esc(key)}" href="${href}">${cact(key, ids)}
    <span class="ic">${svg(icon)}</span><span class="tx"><span class="t1">${esc(title)}${flags(its, fresh)}</span><span class="t2">${esc(todo)} · ${e.t === 'breach' ? (daysAgo(e.b.ad) <= 60 ? 'bekannt ' + dateDe(e.b.ad) : 'Leck von ' + e.b.bd.slice(0, 4)) : dateDe(e.date ?? its[0]?.date)}</span></span></a>`;
}
function cardHtml(e) {
  if (!state.expert) return simpleCard(e);
  if (e.t === 'breach') return breachCardHtml(e.b);
  if (e.t === 'scam') return scamCardHtml(e.s);
  if (e.t === 'grp') {
    const crit = e.items.filter(i => i.level === 2).length, hot = e.items.filter(i => i.epss >= 0.1).length, vy = e.items.filter(i => verStatus(i) === 'yes').length;
    const ids = e.items.map(i => i.id);
    return `<a class="card l-${e.level}${allIn(state.pin, ids) ? ' pinned' : ''}${allIn(state.ack, ids) ? ' done' : ''}" data-key="${esc(e.key)}" href="#g=${encodeURIComponent(e.key)}">${cact(e.key, ids)}
      <div class="meta"><span class="badge">${LEVEL[e.level].name}</span><span>${dateDe(e.date)}</span>${e.items.some(isNew) ? '<span class="new">Neu</span>' : ''}</div>
      <h3>${esc(grpName(e))}: ${e.items.length} neue Sicherheitslücken</h3>
      <p>${crit ? `Davon ${crit} dringend. ` : ''}${hot ? `${hot} mit hohem Angriffsrisiko. ` : ''}Mit einem aktuellen Update sind in der Regel alle auf einmal behoben.</p>${vy ? `<span class="vchip yes">${vy} betreffen deine Version</span>` : ''}</a>`;
  }
  const it = e.it;
  return `<a class="card l-${it.level}${it.na ? ' na' : ''}${state.pin.has(it.id) ? ' pinned' : ''}${state.ack.has(it.id) ? ' done' : ''}" data-key="${esc(it.id)}" href="#d=${encodeURIComponent(it.id)}">${cact(it.id, [it.id])}
    <div class="meta"><span class="badge">${it.na ? 'Vom Anbieter behoben' : LEVEL[it.level].name}</span>${reported(it) ? '<span class="repchip" title="Angriffe gemeldet, noch nicht von CISA oder Hersteller bestätigt">gemeldet</span>' : ''}<span>${dateDe(it.date)}</span>${isNew(it) ? '<span class="new">Neu</span>' : ''}${it.level > 1 && !it.na ? riskChip(it) : ''}${xpChip(it)}</div>
    <h3>${esc(titleDe(it))}</h3><p>${esc(teaser(it))}</p>${tagsHtml(it)}${verChip(it)}</a>`;
}
const SHIELD = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5 4 5.6v5.9c0 4.7 3.2 8.6 8 10 4.8-1.4 8-5.3 8-10V5.6z"/><path d="m8.6 12 2.4 2.4 4.4-4.8"/></svg>';
const ALERT = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.5 2.8 19.5h18.4z"/><path d="M12 10v4.5M12 17v.2"/></svg>';

// ---- Ansichten ----------------------------------------------------------------
const sortSeg = (act, cur) => `<span class="sortseg" role="group" aria-label="Sortierung"><button class="linkbtn sort${cur !== 'date' ? ' on' : ''}" data-act="${act}" data-v="crit" aria-pressed="${cur !== 'date'}">Dringlichkeit</button><button class="linkbtn sort${cur === 'date' ? ' on' : ''}" data-act="${act}" data-v="date" aria-pressed="${cur === 'date'}">Datum</button></span>`;
const sortLink = () => sortSeg('homeSort', state.homeSort);
// ---- Mitteilungen (nur iPhone-App) ------------------------------------------------
// Stand: 'offen' (noch nicht gefragt/aus), 'an', 'verweigert' (in iOS abgelehnt)
const notifStand = () => { const s = state.notif; return !s ? null : s.erlaubnis === 'verweigert' ? 'verweigert' : s.erlaubnis === 'erlaubt' && store.get('notif', false) ? 'an' : 'offen'; };
async function loadNotif() {
  if (!NATIVE?.warn) return;
  const alt = JSON.stringify(state.notif); state.notif = await NATIVE.warn.status().catch(() => null);
  if (JSON.stringify(state.notif) !== alt && $('#sheet').hidden) { const y = scrollY; render(); scrollTo(0, y); }
}
const notifCard = () => (notifStand() !== 'offen' || store.get('notifSpaeter', false) ? '' : `<section class="box"><h2>Bei Angriffen Bescheid geben?</h2><p>Du bekommst eine Mitteilung, wenn eine Lücke in deinen Produkten neu angegriffen wird. Deine Auswahl bleibt auf dem iPhone.</p>
  <div class="markrow"><button class="btn" data-act="notifAn">Einschalten</button><button class="btn ghost" data-act="notifSpaeter">Nicht jetzt</button></div></section>`);
function notifBox() {
  const st = notifStand(); if (!st) return '';
  const z = state.notif.zuletzt && new Date(state.notif.zuletzt).toLocaleString('de-DE', { dateStyle: 'medium', timeStyle: 'short' });
  return `<section class="box"><h2>Mitteilungen</h2><p>${st === 'an' ? 'Eingeschaltet: Du bekommst Bescheid, wenn eine Lücke in deinen Produkten neu angegriffen wird.' : st === 'verweigert' ? 'In den iOS-Einstellungen abgeschaltet. Dort kannst du sie für IT-Radar erlauben.' : 'Lass dir Bescheid geben, wenn eine Lücke in deinen Produkten neu angegriffen wird.'}</p>
    <p>Das iPhone prüft dafür selbst im Hintergrund. Wann, entscheidet iOS – eine Warnung kann deshalb einige Stunden später kommen. Deine Auswahl verlässt das Gerät nicht.</p>
    ${st === 'an' && !state.notif.hintergrund ? '<p><b>Hinweis:</b> Die Hintergrundaktualisierung ist aus. Ohne sie kommen keine Mitteilungen (iOS-Einstellungen → Allgemein → Hintergrundaktualisierung).</p>' : ''}
    ${st === 'an' ? `<p class="note">Zuletzt im Hintergrund geprüft: ${z ? z + ' Uhr' : 'noch nicht'}</p>` : ''}
    <div class="markrow">${st === 'an' ? '<button class="btn ghost" data-act="notifAus">Ausschalten</button>' : st === 'verweigert' ? '<button class="btn ghost" data-act="notifIos">iOS-Einstellungen öffnen</button>' : '<button class="btn" data-act="notifAn">Einschalten</button>'}</div></section>`;
}
// Tipp auf eine Mitteilung: Meldung öffnen, vorher bei Bedarf frische Daten holen
async function openTarget(z) {
  if (/^d=[\w-]+$/.test(z) && !state.byId.has(z.slice(2))) await checkData().catch(() => {});
  location.hash = /^d=[\w-]+$/.test(z) && state.byId.has(z.slice(2)) ? z : 'home';
}
function viewHome() {
  const nSel = state.sel.size + state.kw.length;
  if (!nSel && !store.get('wizDone', false)) return viewWizard();
  if (!nSel && !state.acc.size) {
    const hot = state.feed.items.filter(i => i.level === 1).slice(0, 5);
    return `<section class="hero setup">${SHIELD}<div><h1>Was nutzt du?</h1>
      <p>Wähle deine Geräte, Apps und Systeme aus. Dann zeigen wir dir nur die Warnungen, die dich wirklich betreffen – in verständlicher Sprache.</p>
      <a class="btn" href="#apps">Auswahl einrichten</a></div></section>
      <div class="sec"><h2>Aktuell angegriffen</h2><span>weltweit</span></div><div class="list">${hot.map(it => cardHtml({ t: 'one', it })).join('')}</div>
      <a class="btn ghost wide" href="#all">Alle Lücken ansehen</a>`;
  }
  const from = new Date(Date.now() - state.homeDays * DAY).toISOString().slice(0, 10);
  const mineAll = state.feed.items.filter(isMine);
  const mine = mineAll.filter(i => i.date >= from);
  const open = mine.filter(i => !state.ack.has(i.id) && verStatus(i) !== 'no' && !i.na);
  const notMe = mine.filter(i => !state.ack.has(i.id) && !state.pin.has(i.id) && (verStatus(i) === 'no' || i.na));
  const openAll = open.filter(i => !state.pin.has(i.id));
  const newItems = openAll.filter(isNew);
  const openItems = openAll.filter(i => !isNew(i));
  const pinnedItems = mineAll.filter(i => state.pin.has(i.id));
  const ackedItems = mine.filter(i => state.ack.has(i.id) && !state.pin.has(i.id));
  const n1 = open.filter(i => i.level === 1 && daysAgo(i.date) <= 14).length;
  const n2 = open.filter(i => i.level === 2 && daysAgo(i.date) <= 14).length;
  const bAll = myBreaches().filter(b => !state.ack.has('b:' + b.n));
  const nb = new Set(bAll.map(b => b.n)).size, nbPw = new Set(bAll.filter(b => bLevel(b) === 1).map(b => b.n)).size;
  const bTxt = nb ? ` · ${nb} ${nb === 1 ? 'Datenleck' : 'Datenlecks'} bei deinen Konten` : '';
  const hero = n1
    ? `<section class="hero l1">${ALERT}<div><h1>${n1} ${n1 === 1 ? 'Lücke in deinen Produkten wird' : 'Lücken in deinen Produkten werden'} aktiv angegriffen</h1><p>Aus den letzten 14 Tagen${bTxt}. Bitte prüfe die Meldungen unten.</p></div></section>`
    : nbPw
      ? `<section class="hero l1">${ALERT}<div><h1>${nbPw} ${nbPw === 1 ? 'Datenleck mit Passwörtern' : 'Datenlecks mit Passwörtern'} bei deinen Konten</h1><p>Bitte ändere dort dein Passwort und markiere die Meldung danach als erledigt.</p></div></section>`
    : n2
      ? `<section class="hero l2">${ALERT}<div><h1>${n2} kritische ${n2 === 1 ? 'Lücke' : 'Lücken'} in deinen Produkten</h1><p>Noch keine Angriffe bekannt${bTxt}. Bitte aktualisiere zeitnah.</p></div></section>`
    : nb
      ? `<section class="hero l2">${ALERT}<div><h1>${nb} ${nb === 1 ? 'Datenleck' : 'Datenlecks'} bei deinen Konten</h1><p>Bitte prüfe die Empfehlungen unten.</p></div></section>`
      : `<section class="hero">${SHIELD}<div><h1>Alles ruhig</h1><p>Für deine Auswahl gibt es in den letzten 14 Tagen keine dringenden Warnungen.</p></div></section>`;
  // Datenlecks deiner Konten: bleiben in der Liste, bis du sie erledigst (unabhängig vom Zeitraum)
  const myB = [...new Map(myBreaches().map(b => [b.n, b])).values()];
  const bOpen = myB.filter(b => !state.ack.has('b:' + b.n) && !state.pin.has('b:' + b.n));
  const bPinned = myB.filter(b => state.pin.has('b:' + b.n)).map(bEntry);
  const bAcked = myB.filter(b => state.ack.has('b:' + b.n) && !state.pin.has('b:' + b.n)).map(bEntry);
  const myS = myScams();
  const sOpen = myS.filter(x => !state.ack.has('s:' + x.id) && !state.pin.has('s:' + x.id));
  const sPinned = myS.filter(x => state.pin.has('s:' + x.id)).map(sEntry);
  const sAcked = myS.filter(x => state.ack.has('s:' + x.id) && !state.pin.has('s:' + x.id)).map(sEntry);
  const urgent = e => (e.t === 'scam' ? 1 : e.t === 'breach' ? (e.level === 1 ? 0 : 1) : e.level === 1 && daysAgo(e.date) <= 14 ? ((e.t === 'one' ? reported(e.it) : e.t === 'grp' && e.items.every(reported)) ? 0.5 : 0) : 1);
  const byDate = (a, b) => b.date.localeCompare(a.date) || a.level - b.level;
  const byUrg = state.homeSort === 'date' ? byDate : (a, b) => urgent(a) - urgent(b) || a.level - b.level || b.date.localeCompare(a.date);
  const list = [...entries(openItems, true, 'm'), ...bOpen.filter(b => !bNew(b)).map(bEntry), ...sOpen.filter(x => !sNew(x)).map(sEntry)].sort(byUrg);
  const fresh = [...entries(newItems, true, 'n'), ...bOpen.filter(bNew).map(bEntry), ...sOpen.filter(sNew).map(sEntry)].sort(byUrg);
  const nop = entries(notMe, true, 'x');
  const pinned = [...entries(pinnedItems, true, 'p'), ...bPinned, ...sPinned];
  const acked = [...entries(ackedItems, true, 'd'), ...bAcked, ...sAcked];
  const more = mineAll.length > mine.length && state.homeDays < 365;
  if (!state.expert) {
    const todoList = [...fresh, ...list].sort(byUrg);
    const urgentN = todoList.filter(e => e.level <= 2).length, n1x = todoList.filter(e => e.level === 1).length, nRep = todoList.filter(e => e.level === 1 && (e.t === 'one' ? reported(e.it) : e.t === 'grp' && e.items.every(reported))).length;
    const big = urgentN
      ? `<section class="hero ${n1x ? 'l1' : 'l2'} amp"><div><h1>${urgentN === 1 ? '1 Sache zu tun' : `${urgentN} Dinge zu tun`}</h1><p>${n1x ? `${n1x === 1 ? 'Eine davon' : `${n1x} davon`} am besten sofort${nRep ? ` – bei ${nRep === n1x ? (n1x === 1 ? 'dieser' : 'allen') : nRep} sind Angriffe gemeldet, aber noch nicht bestätigt` : ''}.` : 'Nichts davon ist akut gefährlich.'}</p></div></section>`
      : `<section class="hero amp"><div><h1>Alles gut</h1><p>Für deine Auswahl gibt es gerade nichts Dringendes.</p></div></section>`;
    const show = state.homeAll ? todoList : n1x ? todoList.filter(e => e.level === 1) : todoList.filter(e => e.level <= 2).slice(0, 3);
    const rest = todoList.length - show.length;
    return `${big}${notifCard()}${pinned.length ? `<div class="sec"><h2>Angeheftet</h2></div><div class="list">${pinned.map(cardHtml).join('')}</div>` : ''}
      ${show.length ? `<div class="sec"><h2>Zu tun</h2>${sortLink()}</div><div class="list">${show.map(cardHtml).join('')}</div>` : ''}
      ${rest > 0 ? `<button class="btn ghost wide" data-act="homeAll">${rest} weitere anzeigen${urgentN - show.length > 0 ? ` (${urgentN - show.length} davon zeitnah)` : ''}</button>` : state.homeAll && todoList.length > 3 ? '<button class="btn ghost wide" data-act="homeAll">Weniger anzeigen</button>' : ''}
      ${hint('swipe', TOUCH ? 'Tipp: Nach links wischen = erledigt, nach rechts = anheften.' : 'Tipp: Mit ✓ erledigen, mit 📌 anheften.')}
      <p class="foot">${acked.length ? `<button class="linkbtn" data-act="showAck">${state.showAck ? 'Erledigte ausblenden' : `${acked.length} erledigt`}</button>` : ''}${more ? '<button class="linkbtn" data-act="homeMore">Ältere</button>' : ''}<button class="linkbtn" data-act="expert">Mehr Details anzeigen</button></p>
      ${state.showAck && acked.length ? `<div class="acked list">${acked.map(cardHtml).join('')}</div>` : ''}`;
  }
  return `${hero}${notifCard()}${fresh.length ? `<div class="sec"><h2>Neu seit deinem letzten Besuch</h2><span>${newItems.length}</span></div><div class="list">${fresh.map(cardHtml).join('')}</div><button class="btn ghost wide" data-act="seen">Alle als gesehen markieren</button>` : ''}${pinned.length ? `<div class="sec"><h2>Angeheftet</h2><span>${pinned.length}</span></div><div class="list">${pinned.map(cardHtml).join('')}</div>` : ''}
    ${hint('swipe', TOUCH ? 'Tipp: Nach links wischen = erledigt, nach rechts = anheften.' : 'Tipp: Mit ✓ auf einer Karte erledigen, mit 📌 anheften – oder Tasten E und P.')}
    <p class="foot"><button class="linkbtn" data-act="expert">Einfache Ansicht</button></p>
    <div class="sec"><h2>Für dich</h2><span>letzte ${state.homeDays === 365 ? '12 Monate' : state.homeDays + ' Tage'} · ${sortLink()}</span></div>
    ${list.length ? `<div class="list">${list.map(cardHtml).join('')}</div>` : '<p class="empty">Keine Meldungen in diesem Zeitraum.</p>'}
    ${more ? '<button class="btn ghost wide" data-act="homeMore">Ältere Meldungen anzeigen</button>' : ''}
    ${nop.length ? `<button class="btn ghost wide" data-act="showNo">${state.showNo ? 'Ausblenden' : `${notMe.length} vermutlich nicht betroffen (laut deiner Version)`}</button>${state.showNo ? `<div class="acked list">${nop.map(cardHtml).join('')}</div>` : ''}` : ''}
    ${acked.length ? `<button class="btn ghost wide" data-act="showAck">${state.showAck ? 'Erledigte ausblenden' : `${acked.length} erledigte anzeigen`}</button>${state.showAck ? `<div class="acked list">${acked.map(cardHtml).join('')}</div>` : ''}` : ''}`;
}

// ---- Einrichtung beim ersten Start ------------------------------------------------
function detectDevice() {
  const ua = navigator.userAgent, out = [];
  const ipad = /Macintosh/.test(ua) && navigator.maxTouchPoints > 1;
  if (/Windows NT/.test(ua)) out.push('windows');
  else if (/iPhone|iPad|iPod/.test(ua) || ipad) out.push('ios');
  else if (/Android/.test(ua)) { out.push('android'); if (/SM-|Samsung/i.test(ua)) out.push('samsung'); }
  else if (/Mac OS X/.test(ua)) out.push('macos');
  else if (/Linux|CrOS/.test(ua)) out.push('linux');
  if (/Edg\//.test(ua)) out.push('edge');
  else if (/Firefox\/|FxiOS/.test(ua)) out.push('firefox');
  else if (/Chrome\/|CriOS/.test(ua)) out.push('chrome');
  else if (/Safari\//.test(ua)) out.push('safari');
  return out;
}
const WIZ = [
  { n: 'Geräte', ic: 'device', t: 'Welche Geräte und Apps nutzt du?', h: 'Wir haben dein aktuelles Gerät schon vorausgewählt.', ids: ['windows', 'macos', 'ios', 'android', 'samsung', 'linux', 'chrome', 'edge', 'firefox', 'safari', 'office', 'whatsapp', 'signal', 'zoom', 'acrobat', '7zip', 'thunderbird'] },
  { n: 'Zuhause', ic: 'house', t: 'Was steht bei dir zu Hause?', h: 'Router, Speicher und Smart Home sind beliebte Angriffsziele.', ids: ['fritzbox', 'tplink', 'netgear', 'asus', 'dlink', 'synology', 'qnap', 'unifi', 'homeassistant', 'hp', 'plex', 'wordpress', 'nextcloud'] },
  { n: 'Beruflich', ic: 'work', t: 'Nutzt du die App auch beruflich?', h: 'Dann wähle die Systeme, die du nutzt oder betreust.', ask: true, ids: ['exchange', 'sharepoint', 'windowsserver', 'azure', 'aws', 'gcp', 'entra', 'teams', 'vmware', 'cisco', 'fortinet', 'paloalto', 'citrix', 'ivanti', 'sophos', 'sap', 'servicenow', 'atlassian', 'veeam', 'gitlab', 'eco-npm', 'eco-pip'] },
  { n: 'Konten', ic: 'key', t: 'Wo hast du Konten?', h: 'Wir zeigen dir bekannte Datenlecks dieser Dienste – ganz ohne E-Mail-Adresse.', acc: true, ids: ['adobe.com', 'linkedin.com', 'dropbox.com', 'canva.com', 'facebook.com', 'twitter.com', 'deezer.com', 'yahoo.com', 'myfitnesspal.com', 'duolingo.com'] },
];
function viewWizard() {
  const w = (state.wiz ??= { step: 0, pick: new Set(detectDevice()), job: null });
  const s = WIZ[w.step];
  const chips = s.acc
    ? s.ids.map(d => `<button class="chip big" data-act="wizPick" data-id="acc:${d}" aria-pressed="${w.pick.has('acc:' + d)}">${esc(POP_NAME.get(d) ?? d)}</button>`).join('')
    : s.ids.filter(id => state.prod.has(id)).map(id => `<button class="chip big" data-act="wizPick" data-id="${id}" aria-pressed="${w.pick.has(id)}">${esc(state.prod.get(id).name)}</button>`).join('');
  const body = s.ask && w.job === null
    ? `<div class="markrow"><button class="btn" data-act="wizJob" data-v="1">Ja</button><button class="btn ghost" data-act="wizJob" data-v="0">Nein, nur privat</button></div>`
    : `<div class="wchips">${chips}</div>`;
  const steps = WIZ.map((x, i) => `<li class="${i < w.step ? 'done' : i === w.step ? 'on' : ''}">${i < w.step ? `<button data-act="wizGo" data-v="${i}" aria-label="Zurück zu ${x.n}">` : '<span>'}<i>${i < w.step ? svg('check') : svg(x.ic)}</i><small>${x.n}</small>${i < w.step ? '</button>' : '</span>'}</li>`).join('');
  return `<div class="wtop"><ol class="wsteps" aria-label="Schritt ${w.step + 1} von ${WIZ.length}">${steps}</ol><button class="linkbtn" data-act="wizSkip">Überspringen</button></div>
    <section class="hero setup wiz">${SHIELD}<div><h1>${s.t}</h1><p>${s.h}</p></div></section>
    ${body}
    <div class="markrow" style="margin-top:18px">
      ${w.step ? '<button class="btn ghost" data-act="wizBack">Zurück</button>' : ''}
      ${s.ask && w.job === null ? '' : `<button class="btn" data-act="wizNext">${w.step === WIZ.length - 1 ? 'Fertig' : 'Weiter'}</button>`}
    </div>
    ${w.step === 0 ? '<p class="hint" style="margin-top:16px">Alles lässt sich später unter „Meins“ ändern.</p>' : ''}`;
}

const FDEF = { kind: 0, level: 0, days: 30, st: 0 };
function fsel(k, label, opts) {
  const v = state.all[k];
  return `<label class="fsel${v !== FDEF[k] ? ' on' : ''}"><span>${label}</span><select data-f="${k}" aria-label="${label}">${opts.map(([val, t]) => `<option value="${val}"${val === v ? ' selected' : ''}>${t}</option>`).join('')}</select></label>`;
}
// ---- Meine Konten: Datenlecks (Have I Been Pwned) + Passwort-Check -------------------
const POPULAR = [['amazon.com', 'Amazon'], ['paypal.com', 'PayPal'], ['google.com', 'Google'], ['apple.com', 'Apple'], ['microsoft.com', 'Microsoft'], ['sparkasse.de', 'Sparkasse'], ['dhl.de', 'DHL'], ['facebook.com', 'Facebook'], ['instagram.com', 'Instagram'], ['netflix.com', 'Netflix'], ['volksbank.de', 'Volksbank / Raiffeisenbank'], ['ing.de', 'ING'], ['dkb.de', 'DKB'], ['commerzbank.de', 'Commerzbank'], ['deutsche-bank.de', 'Deutsche Bank'], ['postbank.de', 'Postbank'], ['comdirect.de', 'comdirect'], ['n26.com', 'N26'], ['hermesworld.com', 'Hermes'], ['dpd.de', 'DPD'], ['telekom.de', 'Telekom'], ['vodafone.de', 'Vodafone'], ['1und1.de', '1&1'], ['o2online.de', 'O2'], ['whatsapp.com', 'WhatsApp'], ['elster.de', 'ELSTER / Finanzamt'], ['adac.de', 'ADAC'], ['mastercard.com', 'Mastercard'], ['visa.com', 'Visa'], ['adobe.com', 'Adobe'], ['linkedin.com', 'LinkedIn'], ['dropbox.com', 'Dropbox'], ['canva.com', 'Canva'], ['twitter.com', 'X / Twitter'], ['yahoo.com', 'Yahoo'], ['deezer.com', 'Deezer'], ['myfitnesspal.com', 'MyFitnessPal'], ['duolingo.com', 'Duolingo'], ['tumblr.com', 'Tumblr'], ['myspace.com', 'Myspace'], ['last.fm', 'Last.fm'], ['dailymotion.com', 'Dailymotion'], ['imgur.com', 'Imgur'], ['wattpad.com', 'Wattpad'], ['chess.com', 'Chess.com'], ['trello.com', 'Trello'], ['twitch.tv', 'Twitch'], ['discord.com', 'Discord'], ['ebay.com', 'eBay'], ['xing.com', 'XING'], ['tiktok.com', 'TikTok'], ['spotify.com', 'Spotify'], ['zalando.de', 'Zalando'], ['otto.de', 'Otto'], ['mydealz.de', 'mydealz'], ['booking.com', 'Booking.com'], ['airbnb.com', 'Airbnb'], ['lieferando.de', 'Lieferando'], ['gmx.net', 'GMX'], ['web.de', 'WEB.DE'], ['t-online.de', 't-online']];
const POP_NAME = new Map(POPULAR);

// ---- Quellen: einzeln abwählbar (Info) -------------------------------------------
// @pruefung – dieser Abschnitt läuft auch in der Hintergrundprüfung der iPhone-App (mobile/scripts/build-www.mjs)
const SRC_OFF = new Set(store.get('srcOff', []));
// App-Store-Fassung: nur ausdrücklich freigegebene Quellen (mobile/sources.json), alle anderen gelten als abgeschaltet
const ALLOW = NATIVE?.allow ? new Set(NATIVE.allow) : null;
const srcBlocked = k => !!(ALLOW && k && !ALLOW.has(k));
SRC_OFF.has = k => Set.prototype.has.call(SRC_OFF, k) || srcBlocked(k);
const SCAMS = !(srcBlocked('vz') && srcBlocked('wl'));
const XS_SRC = { edb: 'exploitdb', msf: 'metasploit', nuc: 'nuclei', poc: 'vulnrichment' };
const WHY_SRC = { msrc: 'msrc', euvd: 'euvd', cisa: 'vulnrichment', apple: 'apple', chrome: 'chrome', paloalto: 'paloalto', fortinet: 'fortinet', adobe: 'adobe', vulncheck: 'vulncheck', epss: 'epss' };
const ITEM_SRC = { kev: 'kev', ghsa: 'ghsa', moz: 'mozilla', android: 'android', chrome: 'chrome', aws: 'aws', gcp: 'gcp', syno: 'synology', ui: 'ubiquiti', k8s: 'k8s', wf: 'wordfence', stackit: 'stackit', ionos: 'ionos', ionoscra: 'ionos', nabu: 'nabucasa' };
const refSrc = s => (s.startsWith('csaf-') ? 'csaf' : s);
function applySources() {
  const all = state.allItems ?? (state.allItems = state.feed.items);
  for (const i of all) {
    i._o ??= { level: i.level, why: i.why, exploited: i.exploited, xs: i.xs, xp: i.xp, epss: i.epss, epssPct: i.epssPct };
    Object.assign(i, i._o);
    if (!SRC_OFF.size && !ALLOW) continue;
    if (SRC_OFF.has('epss')) { i.epss = undefined; i.epssPct = undefined; }
    if (SRC_OFF.has('exploitdb')) i.xp = undefined;
    if (i.xs) { const xs = i.xs.filter(x => !SRC_OFF.has(XS_SRC[x])); i.xs = xs.length ? xs : undefined; }
    const off = (i.why && SRC_OFF.has(WHY_SRC[i.why])) || (i.why === 'xp' && !hasXp(i));
    // Meldet eine andere, eingeschaltete Quelle den Angriff auch, bleibt die Stufe
    const alt = off && (i.ws ?? []).find(w => !SRC_OFF.has(WHY_SRC[w]));
    if (alt) i.why = alt;
    else if (off) {
      i.level = i.src === 'kev' ? 1 : i.base ?? (i.cvss >= 9 ? 2 : 3); if (i.src !== 'kev') i.exploited = false; i.why = undefined;
      if (i.level === 3 && i.epss >= 0.1) i.level = 2;
      if (i.level === 3 && hasXp(i)) i.level = 2;
    }
  }
  state.feed.items = all.filter(i => !SRC_OFF.has(ITEM_SRC[i.src]));
  if (state._bAll) state.breaches = SRC_OFF.has('hibp') ? [] : state._bAll;
  if (state._sAll) state.scams = state._sAll.filter(x => !SRC_OFF.has(x.src));
}
// @pruefung-ende
const SOURCES = [
  ['Grundlage', [
    ['cve', 'CVE-Programm', 'https://www.cve.org/', 'neue Lücken, Schweregrad, Versionen · CVE Terms of Use', true],
    ['nvd', 'NVD', 'https://nvd.nist.gov/', 'Abgleich älterer CVE-Nummern · not endorsed or certified by the NVD', true]]],
  ['Angriffe und Angriffsrisiko', [
    ['kev', 'CISA KEV-Katalog', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', 'aktiv ausgenutzt · CC0'],
    ['vulnrichment', 'CISA-Bewertung (Vulnrichment)', 'https://github.com/cisagov/vulnrichment', 'ausgenutzt / Machbarkeitsnachweis · CC0'],
    ['euvd', 'EU-Schwachstellendatenbank (ENISA)', 'https://euvd.enisa.europa.eu/', '„wird ausgenutzt“ · nur Fakten'],
    ['vulncheck', 'VulnCheck KEV', 'https://vulncheck.com/kev', 'ausgenutzte Lücken · Daten: VulnCheck KEV'],
    ['epss', 'FIRST EPSS', 'https://www.first.org/epss', 'Angriffsrisiko · See EPSS at first.org/epss']]],
  ['Angriffscode', [
    ['exploitdb', 'Exploit-DB', 'https://www.exploit-db.com/', 'Metadaten · GPL v2'],
    ['metasploit', 'Metasploit', 'https://github.com/rapid7/metasploit-framework', 'BSD-3-Clause · © Rapid7'],
    ['nuclei', 'Nuclei-Vorlagen', 'https://github.com/projectdiscovery/nuclei-templates', 'MIT · © ProjectDiscovery']]],
  ['Hersteller', [
    ['msrc', 'Microsoft (inkl. Azure)', 'https://msrc.microsoft.com/update-guide', 'Einstufung, Angriffe, KB, Cloud-CVEs · nur Fakten'],
    ['aws', 'AWS Security Bulletins', 'https://aws.amazon.com/security/security-bulletins/', 'Cloud-Hinweise, „keine Aktion nötig“ · nur Fakten'],
    ['alas', 'Amazon Linux (ALAS)', 'https://alas.aws.amazon.com/', 'Paket-Updates · nur Fakten'],
    ['gcp', 'Google Cloud Security Bulletins', 'https://docs.cloud.google.com/support/bulletins', 'Einstufung, „keine Aktion nötig“ · nur Fakten'],
    ['apple', 'Apple', 'https://support.apple.com/en-us/100100', 'Updates, „möglicherweise ausgenutzt“ · nur Fakten'],
    ['chrome', 'Google Chrome', 'https://chromereleases.googleblog.com/', 'Einstufung, Angriffe · nur Fakten'],
    ['android', 'Android-Bulletins', 'https://source.android.com/docs/security/bulletin', 'CC BY 4.0 · über OSV'],
    ['samsung', 'Samsung Mobile', 'https://security.samsungmobile.com/', 'Monatsupdates · nur Fakten'],
    ['mozilla', 'Mozilla', 'https://www.mozilla.org/security/advisories/', 'Firefox, Thunderbird · MPL 2.0'],
    ['sap', 'SAP Patch Day', 'https://support.sap.com/en/my-support/knowledge-base/security-notes-news.html', '„Hot News“ · nur Fakten'],
    ['oracle', 'Oracle', 'https://www.oracle.com/security-alerts/', 'Patch-Update je CVE · nur Fakten'],
    ['synology', 'Synology', 'https://www.synology.com/de-de/security/advisory', 'NAS · nur Fakten'],
    ['ubiquiti', 'Ubiquiti / UniFi', 'https://community.ui.com/releases?security-updates', 'Netzwerk · nur Fakten'],
    ['nabucasa', 'Nabu Casa (Home Assistant Cloud)', 'https://status.nabucasa.com/', 'Störungen mit Sicherheitsbezug · nur Titel und Link'],
    ['ionos', 'IONOS', 'https://docs.ionos.com/cloud/security-safeguards/vulnerability-register', 'Schwachstellenregister IONOS Cloud und CRA-Meldeseite · nur Fakten und Link'],
    ['stackit', 'STACKIT', 'https://status.stackit.cloud/', 'Statusseite, nur Einträge mit Sicherheitsbezug · nur Titel und Link'],
    ['k8s', 'Kubernetes (offizieller CVE-Feed)', 'https://kubernetes.io/docs/reference/issues-security/official-cve-feed/', 'CC BY 4.0 · © The Kubernetes Authors'],
    ['wordfence', 'Wordfence Intelligence', 'https://www.wordfence.com/threat-intel/', 'WordPress-Plugins und -Themes · kostenlos mit Quellenangabe'],
    ['paloalto', 'Palo Alto Networks', 'https://security.paloaltonetworks.com/', 'nur Fakten'],
    ['fortinet', 'Fortinet', 'https://www.fortiguard.com/psirt', 'nur Fakten'],
    ['ivanti', 'Ivanti', 'https://www.ivanti.com/blog/topics/security-advisory', 'nur Link'],
    ['cisco', 'Cisco', 'https://sec.cloudapps.cisco.com/security/center/publicationListing.x', 'nur Fakten'],
    ['siemens', 'Siemens ProductCERT', 'https://www.siemens.com/cert', 'nur Fakten'],
    ['redhat', 'Red Hat', 'https://access.redhat.com/security/data', 'CC BY 4.0 · © Red Hat'],
    ['ubuntu', 'Ubuntu', 'https://ubuntu.com/security/notices', 'nur Fakten · CC BY-SA 4.0'],
    ['debian', 'Debian', 'https://security-tracker.debian.org/', 'nur Fakten'],
    ['ghsa', 'GitHub Advisory Database', 'https://github.com/advisories', 'Open-Source-Pakete · CC BY 4.0']]],
  ['Behörden und CERTs', [
    ['bsi', 'BSI / CERT-Bund', 'https://wid.cert-bund.de/', 'nur Risikostufe und Link'],
    ['certeu', 'CERT-EU', 'https://cert.europa.eu/', 'CC BY 4.0'],
    ['certat', 'CERT.at', 'https://www.cert.at/', 'nur Link'],
    ['ncscnl', 'NCSC-NL', 'https://advisories.ncsc.nl/', 'nur Fakten'],
    ['icsa', 'CISA ICS-Advisories', 'https://github.com/cisagov/CSAF', 'Industrie, Medizingeräte · gemeinfrei'],
    ['certcc', 'CERT/CC', 'https://kb.cert.org/vuls/', 'nur Link'],
    ['zdi', 'Zero Day Initiative', 'https://www.zerodayinitiative.com/advisories/published/', 'nur Link']]],
  ['Datenlecks und Betrug', [
    ['hibp', 'Have I Been Pwned', 'https://haveibeenpwned.com/', 'Datenlecks · CC BY 4.0'],
    ['vz', 'Phishing-Radar der Verbraucherzentrale', 'https://www.verbraucherzentrale.de/phishing-radar', 'nur Marke, Datum und Link'],
    ['wl', 'Watchlist Internet', 'https://www.watchlist-internet.at/', 'nur Titel und Link']]],
];
// Lizenzgruppe je Quelle (für die Sortierung „Nach Lizenz“)
const SRC_LIC = { kev: 0, vulnrichment: 0, icsa: 0, nvd: 0,
  cve: 3, epss: 3, vulncheck: 3, bsi: 3,
  exploitdb: 1, metasploit: 1, nuclei: 1, k8s: 1, wordfence: 3, android: 1, mozilla: 1, redhat: 1, ubuntu: 1, ghsa: 1, certeu: 1, hibp: 1 };
const LIC_NAME = ['Gemeinfrei (CC0, US-Behörden)', 'Offene Lizenz (CC BY, CC BY-SA, MIT, BSD, MPL, GPL)', 'Keine Lizenz veröffentlicht – nur Fakten und Link', 'Eigene Nutzungsbedingungen'];
function srcGroups() {
  const list = SOURCES.map(([g, l]) => [g, l.filter(x => !srcBlocked(x[0]))]).filter(g => g[1].length);
  const all = list.flatMap(([, l]) => l), az = (a, b) => a[1].localeCompare(b[1], 'de');
  if (state.srcSort === 'az') return [['Alle Quellen von A bis Z', [...all].sort(az)]];
  if (state.srcSort === 'lizenz') return LIC_NAME.map((n, i) => [n, all.filter(x => (SRC_LIC[x[0]] ?? 2) === i).sort(az)]).filter(g => g[1].length);
  return list.map(([g, l]) => [g, [...l].sort(az)]);
}
function sourcesBox() {
  const off = new Set(state.feed.meta.srcOff ?? []), err = new Set(state.feed.meta.srcErr ?? []);
  const note = k => off.has(k) ? '<small class="srcnote">Noch nicht aktiv – Zugangsschlüssel fehlt</small>' : err.has(k) ? '<small class="srcnote">Beim letzten Abruf nicht erreichbar – letzter Stand bleibt</small>' : '';
  const row = ([k, n, u, l, fixed]) => `<label class="row src"><span>${ext(esc(n), u)}<small>${esc(l)}</small>${note(k)}</span>${fixed ? '<small class="fixed">immer an</small>' : `<input type="checkbox" data-src="${k}" ${SRC_OFF.has(k) ? '' : 'checked'} aria-label="${esc(n)} verwenden">`}</label>`;
  return `<section class="box"><h2>Datenquellen</h2><p>Schalte Quellen ab, denen du nicht folgen willst. Meldungen, Einstufungen und Verweise daraus verschwinden dann – nur auf diesem Gerät.${SRC_OFF.size ? ` <b>${SRC_OFF.size} abgeschaltet.</b> <button class="linkbtn" data-act="srcAll">Alle wieder an</button>` : ''}</p>
    <div class="chips" style="margin-top:12px;padding-bottom:0">${[['thema', 'Nach Thema'], ['lizenz', 'Nach Lizenz'], ['az', 'A bis Z']].map(([v, l]) => `<button class="chip" data-act="srcSort" data-v="${v}" aria-pressed="${state.srcSort === v}">${l}</button>`).join('')}</div></section>
    ${srcGroups().map(([g, list]) => `<details class="grp" data-grp="src-${g}"${state.grpOpen.has('src-' + g) ? ' open' : ''}><summary><h3>${g}</h3><span class="cnt0">${list.filter(x => !x[4] && SRC_OFF.has(x[0])).length ? `${list.filter(x => !x[4] && SRC_OFF.has(x[0])).length} aus` : list.length}</span></summary>${list.map(row).join('')}</details>`).join('')}
    <p class="note">CVE® ist eine Marke der MITRE Corporation. Keine Billigung durch CISA, DHS, NVD oder die genannten Stellen. Datenlecks: Have I Been Pwned (CC BY 4.0). Ausgenutzte Lücken zusätzlich nach VulnCheck KEV. WordPress-Daten: Copyright Defiant, Inc. (Wordfence Intelligence); enthält CVE-Daten © MITRE.</p>`;
}
const DC = { 'Email addresses': 'E-Mail-Adressen', Passwords: 'Passwörter', Names: 'Namen', Usernames: 'Benutzernamen', 'Phone numbers': 'Telefonnummern', 'Physical addresses': 'Anschriften', 'Dates of birth': 'Geburtsdaten', 'IP addresses': 'IP-Adressen', Genders: 'Geschlecht', 'Credit cards': 'Kreditkartendaten', 'Partial credit card data': 'Teile von Kreditkartendaten', 'Bank account numbers': 'Kontonummern', 'Password hints': 'Passwort-Hinweise', 'Security questions and answers': 'Sicherheitsfragen', 'Geographic locations': 'Standorte', 'Job titles': 'Berufsbezeichnungen', Employers: 'Arbeitgeber', 'Social media profiles': 'Social-Media-Profile', 'Website activity': 'Aktivitäten auf der Website', Purchases: 'Einkäufe', 'Device information': 'Geräteinformationen', 'Government issued IDs': 'Ausweisdaten', 'Auth tokens': 'Anmelde-Tokens', 'Private messages': 'Private Nachrichten', 'Spoken languages': 'Sprachen', 'Time zones': 'Zeitzonen', 'Avatars': 'Profilbilder', 'Salutations': 'Anreden', 'Account balances': 'Kontostände', 'Income levels': 'Einkommen', 'Payment histories': 'Zahlungsverläufe', 'Browser user agent details': 'Browser-Angaben', 'Social security numbers': 'Sozialversicherungsnummern', 'Marital statuses': 'Familienstand', 'Nationalities': 'Staatsangehörigkeit', 'Education levels': 'Bildungsabschluss', 'Forum posts': 'Forenbeiträge', 'Customer interactions': 'Kundenkontakte', 'Support tickets': 'Support-Anfragen', 'Chat logs': 'Chatverläufe', 'Licence plates': 'Kennzeichen', 'Vehicle details': 'Fahrzeugdaten', 'Health insurance information': 'Krankenversicherungsdaten', 'Email messages': 'E-Mails', 'Historical passwords': 'Frühere Passwörter', 'Usernames ': 'Benutzernamen' };
const dcDe = c => DC[c] ?? c;
const accKey = b => b.dom || 'name:' + b.n;
const bLabel = k => (POP_NAME.has(k) ? POP_NAME.get(k) : bLabel2(k));
const bLabel2 = k => { const b = state.breaches?.find(x => accKey(x) === k || x.dom === k); return b ? (b.dom ? `${b.t} (${b.dom})` : b.t) : k; };
const breachesFor = k => (state.breaches ?? []).filter(b => k.startsWith('name:') ? 'name:' + b.n === k : b.dom === k || b.dom.endsWith('.' + k));
function myBreaches() { return [...state.acc].flatMap(k => breachesFor(k).map(b => ({ ...b, k }))); }
function loadBreaches() {
  if (state.breaches || state._bLoading) return;
  getJ(DATA_BASE + 'scams.json').then(d => { state._sAll = d.items; applySources(); if ($('#sheet').hidden && ['home', 'all'].includes(tab)) { const y = scrollY; render(); scrollTo(0, y); } }).catch(() => {});
  state._bLoading = getJ(DATA_BASE + 'breaches.json').then(d => { state._bAll = d.items; state.breaches = d.items; applySources(); if ($('#sheet').hidden) { const y = scrollY; render(); scrollTo(0, y); } else route(); }).catch(() => { state._bLoading = null; });
}
// Passwörter im Leck: „sofort“ nur, wenn das Leck im letzten Jahr bekannt wurde; ältere Lecks „zeitnah“
const bLevel = b => (b.dc.includes('Passwords') && daysAgo(b.ad) <= 365 ? 1 : 2);
const bEntry = b => ({ t: 'breach', b, date: b.ad, level: bLevel(b) });
const bNew = b => !!state.lastVisit && b.ad > state.lastVisit.slice(0, 10) && daysAgo(b.ad) <= 14;
const bMine = b => [...state.acc].some(k => breachesFor(k).some(x => x.n === b.n));
// ---- Betrug & Phishing (Verbraucherzentrale, Watchlist Internet) -------------------
const sEntry = x => ({ t: 'scam', s: x, date: x.d, level: sMine(x) && daysAgo(x.d) <= 7 ? 2 : 3 });
const sMine = x => (x.b ?? []).some(k => state.acc.has(k));
const sNew = x => !!state.lastVisit && x.d > state.lastVisit.slice(0, 10);
const myScams = () => (state.scams ?? []).filter(x => (state.scamAll || sMine(x) || state.scamPick.has(x.id)) && daysAgo(x.d) <= 30);
const sSrc = x => (x.src === 'vz' ? 'Verbraucherzentrale' : 'Watchlist Internet');
function scamCardHtml(x) {
  const k = 's:' + x.id;
  return `<a class="card l-3 scam${state.pin.has(k) ? ' pinned' : ''}${state.ack.has(k) ? ' done' : ''}" data-key="${esc(k)}" href="#s=${encodeURIComponent(x.id)}">${cact(k, [k])}
    <div class="meta"><span class="badge">Betrugswarnung</span><span>${dateDe(x.d)}</span>${sNew(x) ? '<span class="new">Neu</span>' : ''}</div>
    <h3>${esc(x.t)}</h3><p>Nicht auf Links oder Anhänge klicken. Quelle: ${sSrc(x)}</p>
    ${sMine(x) ? `<div class="tags">${x.b.filter(b => state.acc.has(b)).map(b => `<span class="tag mine">Dein Konto: ${esc(bLabel(b))}</span>`).join('')}</div>` : ''}</a>`;
}
function scamAddHtml(x) {
  const brands = (x.b ?? []).filter(k => !state.acc.has(k));
  if (state.scamAll || (!brands.length && (sMine(x) || state.scamPick.has(x.id)))) return '';
  return `<div class="addmine"><span>Zu Meins hinzufügen:</span>${brands.map(k => `<button class="btn ghost" data-act="addAcc" data-k="${esc(k)}">+ ${esc(bLabel(k))}</button>`).join('')}${!sMine(x) && !state.scamPick.has(x.id) ? `<button class="btn ghost" data-act="scamPick" data-k="${esc(x.id)}">+ Diese Warnung</button>` : ''}<button class="btn ghost" data-act="scamAll">+ Alle Betrugswarnungen</button></div>`;
}
function scamDetailHtml(x) {
  const k = 's:' + x.id, mine = sMine(x);
  const via = { 'E-Mail': 'per E-Mail', SMS: 'per SMS', 'QR-Code': 'über QR-Codes', Anruf: 'per Anruf', 'Fake-Shop': 'über einen Fake-Shop', Betrug: 'online' }[x.k] ?? 'online';
  return `<button class="back" data-act="back">‹ Zurück</button>
    <div class="l-3 scam"><div class="meta"><span class="badge">Betrugswarnung</span><span>${dateDe(x.d)}</span></div>
    <h1 id="sheetTitle">${esc(x.t)}</h1>${scamAddHtml(x)}
    <p class="lead">Betrüger versuchen ${via}, an Zugangsdaten, Geld oder persönliche Daten zu kommen.${mine ? ' Du hast angegeben, dort ein Konto zu haben.' : ''}</p>
    <section class="box act"><h2>Was soll ich tun?</h2><ul>
      <li>Nicht auf Links, QR-Codes oder Anhänge klicken und nicht antworten.</li>
      <li>Im Zweifel die App oder Website des Anbieters selbst öffnen oder dort anrufen – nie über die Nachricht.</li>
      <li>Schon geklickt oder Daten eingegeben? Passwort sofort ändern, Bank bzw. Anbieter informieren und Konto prüfen.</li>
      <li>Verdächtige E-Mails kannst du an phishing@verbraucherzentrale.nrw weiterleiten.</li></ul></section>
    <section class="box"><h2>Woran erkenne ich so etwas?</h2><p>Typisch sind unpersönliche Anrede, unbekannte Absenderadresse, Zeitdruck oder Drohung mit Sperre und ein Link zur „Bestätigung“ von Daten.</p>
      <p>${lnk(x.u, `Warnung mit Beispiel bei ${sSrc(x)} ansehen`)}</p><p class="note">Externer Link. Keine Verbindung zu ${sSrc(x)}.</p></section>
    ${markBtns(k)}</div>`;
}
function breachCardHtml(b) {
  const k = 'b:' + b.n, lv = bLevel(b);
  return `<a class="card l-${lv}${state.pin.has(k) ? ' pinned' : ''}${state.ack.has(k) ? ' done' : ''}" data-key="${esc(k)}" href="#b=${encodeURIComponent(b.n)}">${cact(k, [k])}
    <div class="meta"><span class="badge">${lv === 1 ? 'Passwort ändern' : 'Datenleck'}</span><span>bekannt ${dateDe(b.ad)}</span>${bNew(b) ? '<span class="new">Neu</span>' : ''}</div>
    <h3>Datenleck bei ${esc(b.t)}</h3><p>${b.c.toLocaleString('de-DE')} Konten betroffen · erbeutet: ${esc(b.dc.slice(0, 4).map(dcDe).join(', '))}${b.dc.length > 4 ? ' u. a.' : ''}</p>
    ${bMine(b) ? `<div class="tags"><span class="tag mine">Dein Konto: ${esc(b.t)}</span></div>` : ''}</a>`;
}
function breachDetailHtml(b) {
  const k = 'b:' + b.n, lv = bLevel(b), mine = bMine(b);
  return `<button class="back" data-act="back">‹ Zurück</button>
    <div class="l-${lv}"><div class="meta"><span class="badge">${lv === 1 ? 'Passwort ändern' : 'Datenleck'}</span><span>Leck vom ${new Date(b.bd + 'T12:00:00').toLocaleDateString('de-DE')} · bekannt seit ${new Date(b.ad + 'T12:00:00').toLocaleDateString('de-DE')}</span></div>
    <h1 id="sheetTitle">Datenleck bei ${esc(b.t)}</h1>${mine ? '' : addAccHtml([accKey(b)])}
    <section class="box"><h2>Was ist passiert?</h2><p>Bei <b>${esc(b.t)}</b>${b.dom ? ` (${esc(b.dom)})` : ''} wurden Daten von <b>${b.c.toLocaleString('de-DE')}</b> Konten erbeutet und sind im Umlauf.</p></section>
    <section class="box"><h2>Welche Daten?</h2><p>${esc(b.dc.map(dcDe).join(', '))}</p></section>
    <section class="box"><h2>Bin ich betroffen?</h2><p>${mine ? 'Möglicherweise: Du hast angegeben, dort ein Konto zu haben.' : 'Nur wenn du dort ein Konto hast oder hattest.'} Ob genau deine E-Mail-Adresse dabei ist, prüfst du kostenlos bei ${ext('Have I Been Pwned', 'https://haveibeenpwned.com/')} oder dem ${ext('HPI Identity Leak Checker', 'https://sec.hpi.de/ilc/')}.</p></section>
    <section class="box act"><h2>Was soll ich tun?</h2><ul>${lv === 1 ? `<li>Ändere dein Passwort bei <b>${esc(b.t)}</b> – und überall, wo du dasselbe Passwort verwendest.</li>` : ''}<li>Aktiviere die Zwei-Faktor-Anmeldung, falls der Dienst sie anbietet.</li>${b.dc.includes('Email addresses') ? '<li>Rechne mit gezielten Phishing-Mails, die sich auf diesen Dienst beziehen.</li>' : ''}${b.dc.some(c => /credit card|Bank account/i.test(c)) ? '<li>Prüfe deine Konto- und Kreditkartenabrechnungen.</li>' : ''}</ul></section>
    <details class="box"><summary>Beschreibung (englisch, Quelle: HIBP)</summary><p class="orig" lang="en">${esc(b.d)}</p><p class="note">${lnk('https://haveibeenpwned.com/Breach/' + encodeURIComponent(b.n), 'Bei Have I Been Pwned ansehen')} · Daten: Have I Been Pwned, CC BY 4.0, übersetzt und gekürzt</p></details>
    ${markBtns(k)}</div>`;
}
const accRow = k => `<label class="row"><span>${esc(bLabel(k))}</span><input type="checkbox" data-acc="${esc(k)}" ${state.acc.has(k) ? 'checked' : ''}></label>`;
function viewAcc() {
  loadBreaches();
  const q = state.accQ.trim().toLowerCase();
  const mine = myBreaches();
  const open = mine.filter(b => !state.ack.has('b:' + b.n));
  const opts = state.breaches ? (q
    ? state.breaches.filter(b => (b.t + ' ' + b.dom).toLowerCase().includes(q)).slice(0, 12).map(b => accKey(b))
    : POPULAR.map(p => p[0])) : [];
  const pickAll = [...new Set(opts)];
  state.pin_acc ??= new Set(state.acc);
  const accShown = state.pin_acc;
  const top10 = new Set(POPULAR.map(p => p[0]).filter(k => !accShown.has(k)).slice(0, 10));
  const accAZ = state.breaches ? [...new Set([...POPULAR.map(p => p[0]), ...state.breaches.map(accKey)])].filter(k => !accShown.has(k) && !top10.has(k)).sort((x, y) => bLabel(x).localeCompare(bLabel(y), 'de')) : [];
  const pw = state.pw;
  return `<section class="hero ${open.some(b => b.dc.includes('Passwords')) ? 'l1' : open.length ? 'l2' : state.acc.size ? '' : 'setup'}">${open.length ? ALERT : SHIELD}<div>
      <h1>${!state.acc.size ? 'Sind deine Daten in Gefahr?' : open.length ? `${open.length} ${open.length === 1 ? 'Datenleck' : 'Datenlecks'} bei deinen Diensten` : 'Keine offenen Datenlecks'}</h1>
      <p>${!state.acc.size ? 'Wähle die Dienste, bei denen du ein Konto hast. Wir zeigen dir bekannte Datenlecks – ohne dass du eine E-Mail-Adresse angeben musst.' : open.length ? 'Bitte prüfe die Hinweise unten und ändere wo nötig dein Passwort.' : 'Für deine ausgewählten Dienste ist kein offenes Datenleck bekannt.'}</p></div></section>
    ${open.length ? `<div class="list">${[...new Map(open.map(b => [b.n, b])).values()].map(breachCardHtml).join('')}</div>` : ''}

    ${!SCAMS ? '' : `<section class="grp"><h3>Betrugswarnungen</h3><label class="row"><span>Alle Warnungen vor Phishing und Fake-Shops in „Für mich“ zeigen<small class="sub">Sonst nur zu deinen Konten und Marken</small></span><input type="checkbox" data-opt="scamAll" ${state.scamAll ? 'checked' : ''}></label></section>`}
    <input class="search" id="accq" type="search" placeholder="Dienst suchen, z. B. Adobe" value="${esc(state.accQ)}" aria-label="Dienst suchen">
    ${!state.breaches ? '<p class="hint">Lädt die Liste bekannter Datenlecks …</p>' : q
      ? grpBox(`${pickAll.length} Treffer`, pickAll.map(accRow).join('')) || '<p class="empty">Kein Treffer – für diesen Dienst ist kein Datenleck bekannt.</p>'
      : `${grpBox('Deine Auswahl', [...accShown].sort((x, y) => bLabel(x).localeCompare(bLabel(y), 'de')).map(accRow).join(''))}
        ${grpBox('Beliebt', POPULAR.map(p => p[0]).filter(k => !accShown.has(k)).slice(0, 10).map(accRow).join(''))}
        ${azBox('az-acc', 'Alle von A bis Z', state.grpOpen.has('az-acc') ? accAZ.map(accRow).join('') : '<p class="hint" style="padding:0 14px 12px">Lädt …</p>', accAZ.length)}`}

    <section class="box"><h2>Ist mein Passwort bekannt?</h2>
      <p>Prüfe, ob ein Passwort schon in einem Datenleck aufgetaucht ist. <b>Dein Passwort verlässt dabei nicht das Gerät:</b> Nur die ersten 5 Zeichen seines Prüfwerts (SHA-1) werden an Have I Been Pwned gesendet, verglichen wird hier im Browser.</p>
      <form id="pwForm" class="kw" style="padding:0;margin-top:10px" autocomplete="off"><input class="search" id="pwIn" type="password" placeholder="Passwort eingeben" autocomplete="off" aria-label="Passwort prüfen"><button class="btn">Prüfen</button></form>
      ${pw ? `<p class="pwres ${pw.n ? 'bad' : pw.err ? '' : 'good'}">${pw.err ? 'Prüfung gerade nicht möglich – bitte später erneut versuchen.' : pw.n ? `<b>Achtung:</b> Dieses Passwort taucht <b>${pw.n.toLocaleString('de-DE')}-mal</b> in Datenlecks auf. Verwende es nirgends mehr und ändere es überall, wo du es nutzt.` : '<b>Nicht gefunden.</b> Gut – das heißt aber nicht automatisch, dass es sicher ist. Am besten ist ein Passwort-Manager mit langen, einzigartigen Passwörtern.'}</p>` : ''}
    </section>

    <section class="box"><h2>Ist meine E-Mail-Adresse betroffen?</h2>
      <p>Das prüfen wir bewusst nicht selbst, damit wir keine E-Mail-Adressen verarbeiten. Nutze dafür diese kostenlosen Dienste:</p>
      <ul><li>${ext('Have I Been Pwned', 'https://haveibeenpwned.com/')} – sofortiges Ergebnis, mit Benachrichtigung bei neuen Lecks</li>
      <li>${ext('HPI Identity Leak Checker', 'https://sec.hpi.de/ilc/')} – Hasso-Plattner-Institut, Ergebnis per E-Mail</li></ul></section>

    ${state.breaches ? `<details class="box"><summary>Die 5 neuesten Datenlecks weltweit</summary><div class="list one" style="margin-top:10px">${state.breaches.slice(0, 5).map(breachCardHtml).join('')}</div></details>` : ''}
    <p class="note">Daten zu Datenlecks: ${ext('Have I Been Pwned', 'https://haveibeenpwned.com/')} (${ext('CC BY 4.0', 'https://creativecommons.org/licenses/by/4.0/')}), übersetzt und gekürzt. Have I Been Pwned® ist eine Marke von Superlative Enterprises; keine Verbindung zu dieser App.</p>`;
}
async function checkPw(pw) {
  try {
    const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(pw));
    const hex = [...new Uint8Array(buf)].map(x => x.toString(16).padStart(2, '0')).join('').toUpperCase();
    const r = await fetch('https://api.pwnedpasswords.com/range/' + hex.slice(0, 5), { headers: { 'Add-Padding': 'true' } });
    if (!r.ok) throw new Error(r.status);
    const line = (await r.text()).split('\n').find(l => l.startsWith(hex.slice(5)));
    state.pw = { n: line ? +line.split(':')[1] : 0 };
  } catch { state.pw = { err: true }; }
  render();
}

function viewAll() {
  const a = state.all, q = a.q.trim().toLowerCase();
  const from = a.days ? new Date(Date.now() - a.days * DAY).toISOString().slice(0, 10) : '';
  const stOk = i => a.st === 0 || (a.st === 1 && !state.ack.has(i.id)) || (a.st === 2 && state.pin.has(i.id)) || (a.st === 3 && state.ack.has(i.id));
  const items = state.feed.items.filter(i => (!a.level || (a.level === 9 ? hasXp(i) : i.level === a.level)) && i.date >= from && stOk(i) &&
    (!q || `${i.id} ${i.vendor} ${i.product} ${i.title}`.toLowerCase().includes(q)));
  const bk = b => 'b:' + b.n;
  const bOk = b => (!a.level || (a.level !== 9 && bLevel(b) === a.level)) && b.ad >= (from || new Date(Date.now() - 365 * DAY).toISOString().slice(0, 10)) &&
    (a.st === 0 || (a.st === 1 && !state.ack.has(bk(b))) || (a.st === 2 && state.pin.has(bk(b))) || (a.st === 3 && state.ack.has(bk(b)))) &&
    (!q || `${b.t} ${b.dom} datenleck`.toLowerCase().includes(q));
  const bsAll = state.breaches ? state.breaches.filter(bOk) : [];
  const sk = x => 's:' + x.id;
  const ssAll = (state.scams ?? []).filter(x => (!a.level || a.level === 3) && x.d >= (from || new Date(Date.now() - 365 * DAY).toISOString().slice(0, 10)) &&
    (a.st === 0 || (a.st === 1 && !state.ack.has(sk(x))) || (a.st === 2 && state.pin.has(sk(x))) || (a.st === 3 && state.ack.has(sk(x)))) &&
    (!q || `${x.t} betrug phishing`.toLowerCase().includes(q)));
  const bs = a.kind === 0 || a.kind === 2 ? bsAll : [];
  const vs = a.kind === 0 || a.kind === 1 ? items : [];
  const ss = a.kind === 0 || a.kind === 3 ? ssAll : [];
  const kLink = (v, n, label) => n ? `<button class="linkbtn sort${a.kind === v ? ' on' : ''}" data-act="kind" data-v="${v}" aria-pressed="${a.kind === v}">${n} ${label}</button>` : '';
  const list = [...entries(vs, false, 'a' + a.st), ...bs.map(bEntry), ...ss.map(sEntry)].sort(state.allSort === 'crit'
    ? (x, y) => x.level - y.level || y.date.localeCompare(x.date)
    : (x, y) => y.date.localeCompare(x.date) || x.level - y.level);
  const chip = (k, v, label) => `<button class="chip" data-act="all" data-k="${k}" data-v="${v}" aria-pressed="${a[k] === v}">${label}</button>`;
  return `<input class="search" id="q" type="search" placeholder="Produkt, Dienst, CVE suchen" value="${esc(a.q)}" aria-label="Meldungen durchsuchen">
    <div class="filters">${fsel('kind', 'Art', [[0, 'Alle'], [1, 'Schwachstellen'], [2, 'Datenlecks'], ...(SCAMS ? [[3, 'Betrug']] : [])])}${fsel('level', 'Stufe', [[0, 'Alle'], [1, 'Sofort'], [2, 'Zeitnah'], [3, 'Im Blick'], [9, 'Angriffscode']])}${fsel('days', 'Zeitraum', [[7, '7 Tage'], [30, '30 Tage'], [90, '90 Tage'], [0, '12 Monate']])}${fsel('st', 'Status', [[0, 'Alle'], [1, 'Offen'], [2, `Angeheftet (${state.pin.size})`], [3, `Erledigt (${state.ack.size})`]])}</div>
    ${a.level || a.days !== 30 || a.st || a.kind ? '<button class="linkbtn" data-act="fReset">Filter zurücksetzen</button>' : ''}
    <div class="sec"><h2>${list.length} ${list.length === 1 ? 'Meldung' : 'Meldungen'}</h2><span>${[kLink(1, items.length, 'Schwachstellen'), kLink(2, bsAll.length, 'Datenlecks'), kLink(3, ssAll.length, 'Betrug')].filter(Boolean).join(' · ')} · ${sortSeg('allSort', state.allSort)}</span></div>
    <div id="list" class="list">${list.slice(0, a.limit).map(cardHtml).join('') || '<p class="empty">Nichts gefunden.</p>'}</div>
    ${list.length > a.limit ? '<button class="btn ghost wide" data-act="allMore">Mehr laden</button>' : ''}
    ${(() => { ALL_OPEN = [...vs.map(i => i.id), ...bs.map(bk), ...ss.map(sk)].filter(i => !state.ack.has(i) && !state.pin.has(i)); return ALL_OPEN.length ? `<p class="foot"><button class="linkbtn" data-act="ackAll">Alle ${ALL_OPEN.length.toLocaleString('de-DE')} angezeigten als erledigt markieren …</button></p>` : ''; })()}`;
}
let ALL_OPEN = [];

const VER_HINT = { windows: '24H2 oder Windows 11', windowsserver: 'Server 2022', macos: '15.2', ios: '18.2', android: '15', chrome: '131.0.6778.86', firefox: '133.0', edge: '131.0', fritzbox: '8.00', servicenow: 'Xanadu', vmware: 'ESXi 8.0', fortinet: '7.4.5', exchange: '2019' };
// ---- Meins: Privat | Beruflich | Konten – je Bereich: Deine Auswahl, Beliebt (Top 10), Alle von A bis Z
const TOP = {
  privat: ['windows', 'macos', 'ios', 'android', 'chrome', 'firefox', 'safari', 'office', 'fritzbox', 'whatsapp'],
  beruf: ['windows', 'office', 'exchange', 'teams', 'windowsserver', 'azure', 'aws', 'vmware', 'fortinet', 'cisco'],
};
const inCtx = (p, ctx) => p.ctx === 'beide' || p.ctx === ctx;
const ctxCount = ctx => state.catalog.products.filter(p => inCtx(p, ctx) && state.sel.has(p.id)).length;
const grpBox = (title, rows, note = '') => rows ? `<section class="grp"><h3>${title}</h3>${note}${rows}</section>` : '';
const azBox = (id, title, rows, n) => rows ? `<details class="grp" data-grp="${id}"${state.grpOpen.has(id) ? ' open' : ''}><summary><h3>${title}</h3><span class="cnt0">${n}</span></summary>${rows}</details>` : '';
function prodRow(p) {
  const on = state.sel.has(p.id), canVer = on && !p.g.startsWith('dev'), v = state.ver[p.id];
  return `<label class="row"><span>${esc(p.name)}</span>${canVer ? `<button type="button" class="verbtn${v ? ' set' : ''}" data-act="verOpen" data-pid="${p.id}" aria-label="Version von ${esc(p.name)} ${v ? 'ändern' : 'angeben'}">${v ? esc(v) : 'Version'}</button>` : ''}<input type="checkbox" data-pid="${p.id}" ${on ? 'checked' : ''}></label>${canVer && state.verOpen === p.id ? `<div class="verrow"><input class="search" data-ver="${p.id}" value="${esc(v ?? '')}" placeholder="z. B. ${esc(VER_HINT[p.id] ?? '1.2.3')} – leer lassen = alle Versionen" maxlength="30" aria-label="Version von ${esc(p.name)}" enterkeyhint="done">${prodAckHtml(p.id)}</div>` : ''}`;
}
const byName = (a, b) => a.name.localeCompare(b.name, 'de');
function viewApps(ctx = 'privat') {
  const q = state.appsQ.trim().toLowerCase();
  const all = state.catalog.products.filter(p => inCtx(p, ctx));
  const search = `<input class="search" id="aq" type="search" placeholder="${ctx === 'beruf' ? 'System suchen, z. B. VMware' : 'Gerät oder App suchen, z. B. FRITZ!Box'}" value="${esc(state.appsQ)}" aria-label="Produkte durchsuchen">`;
  const kw = ctx === 'privat' || ctx === 'beruf' ? `<section class="grp"><h3>Eigene Begriffe</h3>
      <p class="hint" style="padding:0 14px;margin-bottom:10px">Dein Produkt fehlt? Füge den Namen hinzu, wir durchsuchen alle Meldungen danach.</p>
      <form class="kw" id="kwForm"><input class="search" id="kwIn" placeholder="z. B. Bitwarden" maxlength="40" aria-label="Eigener Begriff"><button class="btn">Hinzufügen</button></form>
      <div class="kwl">${state.kw.map((k, i) => `<button data-act="kwDel" data-i="${i}" aria-label="${esc(k)} entfernen">${esc(k)} ✕</button>`).join('')}</div>
    </section>` : '';
  if (q) {
    const hits = state.catalog.products.filter(p => `${p.name} ${p.id}`.toLowerCase().includes(q)).sort(byName);
    return `${search}${grpBox(`${hits.length} Treffer`, hits.map(prodRow).join('')) || '<p class="empty">Kein Produkt gefunden – füge es unten als eigenen Begriff hinzu.</p>'}${kw}`;
  }
  // Auswahl bleibt in der Reihenfolge stabil, solange die Seite offen ist (kein Springen beim Umschalten)
  const key = 'pin_' + ctx;
  state[key] ??= new Set(all.filter(p => state.sel.has(p.id)).map(p => p.id));
  const shown = state[key];
  const top = TOP[ctx].filter(id => state.prod.has(id) && !shown.has(id)).map(id => state.prod.get(id));
  const rest = all.filter(p => !shown.has(p.id) && !TOP[ctx].includes(p.id)).sort(byName);
  return `${hint('apps', 'Schalte ein, was du nutzt oder betreust. Die Auswahl bleibt nur auf diesem Gerät.')}${search}
    ${grpBox('Deine Auswahl', [...shown].map(id => state.prod.get(id)).filter(Boolean).sort(byName).map(prodRow).join(''))}
    ${grpBox('Beliebt', top.map(prodRow).join(''))}
    ${azBox('az-' + ctx, 'Alle von A bis Z', rest.map(prodRow).join(''), rest.length)}
    ${kw}`;
}

const REPO = 'https://github.com/SquaredP/it-sicherheitsradar';
const CHANGELOG = [
  { v: '3.3', d: '2026-12-26', n: ['iPhone-App (in Vorbereitung): Mitteilung, wenn eine Lücke in deinen Produkten neu angegriffen wird, mit Zahl am App-Symbol – geprüft wird auf dem Gerät, ohne Server'] },
  { v: '3.2.2', d: '2026-12-26', n: ['Quelle abgeschaltet: Meldet eine andere eingeschaltete Quelle den Angriff auch, bleibt eine Lücke jetzt auf „Sofort handeln“ (vorher wurde sie herabgestuft)', 'Vorbereitung der iPhone-App: Die Oberfläche läuft jetzt auch als App, dort nur mit ausdrücklich freigegebenen Quellen'] },
  { v: '3.1.2', d: '2026-12-26', n: ['Behoben: Rund 780 Lücken fehlten, die meisten aus dem Dezember. Ihr Schweregrad wurde erst nach der Veröffentlichung nachgetragen und die App hatte sie da schon aussortiert. Sie sind nachgeladen, künftige Nachträge werden übernommen', 'Behoben: Chrome-Updates vom 15. und 17. Dezember fehlten, weil Google die Lückenliste später ergänzt. Chrome-, Apple- und Fortinet-Meldungen werden jetzt drei Wochen lang erneut gelesen', 'Geänderte Schweregrade und Versionsangaben werden übernommen, zurückgezogene Lücken entfernt', 'WordPress: Plugins und Themes sind ein eigener Eintrag unter „Meins“; kritische und angegriffene Lücken werden auch erkannt, wenn „WordPress“ nicht im Namen steht, und Angriffe stehen in einer gemeinsamen Karte', 'Stabiler: Fällt eine Quelle kurz aus, läuft die Aktualisierung mit dem letzten Stand weiter', 'Info: Quellen, die nicht aktiv oder gerade nicht erreichbar sind, sind gekennzeichnet'] },
  { v: '3.0', d: '2026-12-12', n: ['Neue Quellen: IONOS Cloud (Schwachstellenregister), STACKIT (Statusseite, nur Einträge mit Sicherheitsbezug) und die Pflicht-Meldeseite von IONOS nach dem EU Cyber Resilience Act', 'Neu im Katalog: IONOS Cloud und STACKIT (Cloud-Dienste), IONOS für Hosting, E-Mail und Website'] },
  { v: '2.9', d: '2026-12-12', n: ['Sicherheit: Inhaltsrichtlinie (Content Security Policy) – die Seite darf nur noch eigene Skripte und die Statistik von Cloudflare laden und nur mit GitHub, Have I Been Pwned (Passwort-Check) und Cloudflare sprechen', 'Datenschutz: Beim Abruf von Daten wird keine Herkunftsseite (Referrer) mehr mitgeschickt', 'Workflow: verwendete GitHub Actions auf feste Versionen gepinnt, automatische Aktualisierung per Dependabot'] },
  { v: '2.8', d: '2026-12-12', n: ['Rote Zahl an „Für mich“: Anzahl offener „Sofort handeln“-Meldungen der letzten 30 Tage; als Homescreen-App auch am App-Symbol, wo das Gerät es unterstützt'] },
  { v: '2.7', d: '2026-12-12', n: ['Noch schnellerer Start: App-Dateien und Katalog kommen bei späteren Aufrufen aus dem Speicher des Geräts (Service Worker)', 'Funktioniert jetzt auch ohne Netz mit dem zuletzt geladenen Stand'] },
  { v: '2.6', d: '2026-12-12', n: ['Update installiert? In jeder Meldung, jeder Sammelmeldung und unter „Meins“ → „Version“ lassen sich alle offenen Meldungen zu einem Produkt (z. B. UniFi) auf einmal erledigen', 'Lücken: „Alle angezeigten als erledigt markieren“ mit Sicherheitsabfrage – gilt für die aktuellen Filter; angeheftete bleiben offen, rückgängig über den Hinweis', 'Schnellerer Start: Der letzte Datenstand wird im Browser zwischengespeichert und sofort angezeigt, die Aktualisierung folgt im Hintergrund; die erste Datei enthält nur noch die letzten 31 Tage'] },
  { v: '2.5', d: '2026-12-12', n: ['Angriffe „bestätigt“ und „gemeldet“ unterschieden: Meldungen, die nur VulnCheck als angegriffen führt (rund zwei Drittel aller „Sofort handeln“-Meldungen), heißen jetzt „Angriffe gemeldet“ und tragen den Zusatz „gemeldet“; die Startseite nennt, wie viele davon noch nicht offiziell bestätigt sind', 'Desktop: Knöpfe und Links unter den Karten bündig statt mittig, Sortierung einheitlich als Link'] },
  { v: '2.4', d: '2026-12-12', n: ['Rückblick vervollständigt: Die letzten 12 Monate kommen jetzt direkt aus der vollständigen CVE-Liste (vorher fehlten viele Lücken, z. B. große Teile der Microsoft-Patchdays von September bis November)', 'Für mich: alle „Sofort handeln“-Meldungen direkt sichtbar, Zahl oben und Liste passen zusammen', 'Karten nennen den betroffenen Bestandteil, z. B. „Windows · HTTP.sys“ oder „WordPress · wpDataTables“', 'Störungen von Home Assistant Cloud mit eigener, passender Detailansicht', '„Vom Anbieter behoben“ ohne widersprüchliche Hinweise', 'Alte Datenlecks (älter als ein Jahr) als „Zeitnah“ statt „Sofort“', 'Sortierung zeigt beide Optionen, die aktive ist hervorgehoben', 'Kein Zähler mehr an „Meins“ (sah wie eine Benachrichtigung aus)', 'WordPress, Drupal, Joomla, Nextcloud und Plex in eigener Kategorie „Webseiten & selbst betriebene Dienste“', 'Handy quer: flachere Leisten, mehr Platz für Diagramme', 'Info: ältere Versionshinweise zusammengeklappt', 'Schnellerer Start: zuerst die letzten 60 Tage, ältere Meldungen im Hintergrund; automatische Aktualisierungen laden nur noch das Nötige', 'Trends: kein unsinniger Vergleich mehr, wenn der Vorzeitraum außerhalb der Daten liegt'] },
  { v: '2.3', d: '2026-12-11', n: ['Neue Quellen: Synology und Ubiquiti/UniFi (Heimnetz), Nabu Casa (Störungen von Home Assistant Cloud mit Sicherheitsbezug), offizieller Kubernetes-CVE-Feed, Wordfence für WordPress-Plugins', 'Quellen ohne Nutzen entfernt: Adobe (Hinweise nicht mehr maschinell lesbar), FRITZ! (seit 2025 keine Hinweise), CSAF-Suche ohne Treffer'] },
  { v: '2.2', d: '2026-12-09', n: ['Cloud-Dienste: neue Kategorie mit Microsoft Azure, Amazon Web Services (AWS) und Google Cloud; Entra ID & Active Directory jetzt separat', 'Neue Quellen: AWS Security Bulletins, Amazon Linux und Google Cloud Security Bulletins', '„Vom Anbieter behoben“: Cloud-Lücken, bei denen du nichts tun musst, erscheinen grau und nicht mehr unter „Zu tun“'] },
  { v: '2.1', d: '2026-12-09', n: ['VulnCheck KEV aktiv: rund 350 weitere ausgenutzte Lücken stehen unter „Sofort handeln“', 'Betrugswarnungen lassen sich zu „Meins“ hinzufügen – einzeln, über die Marke oder alle auf einmal (auch unter Meins → Konten)', 'Einheitliche Abstände auf allen Seiten', 'Info → Datenquellen: Sortierung direkt im Kasten'] },
  { v: '2.0', d: '2026-12-09', n: ['Betrugswarnungen: Phishing-Radar der Verbraucherzentrale und Watchlist Internet – in „Für mich“, wenn es um deine Konten geht, und unter „Lücken“ (Art „Betrug“)', 'Konten: Banken, Paketdienste und Mobilfunk für passende Phishing-Warnungen', 'Neue Quellen: Adobe, SAP, Oracle, Samsung, FRITZ!, Zero Day Initiative, CERT/CC, weitere Hersteller über CSAF und optional VulnCheck KEV', 'In jeder Meldung direkt unter dem Titel: Gerät, App oder Konto mit einem Tipp zu „Meins“ hinzufügen – auch bei Datenlecks und Betrugswarnungen', 'Info → Datenquellen: jede Quelle einzeln abschaltbar, sortierbar nach Thema, Lizenz oder A bis Z (innerhalb der Gruppen alphabetisch)'] },
  { v: '1.9', d: '2026-12-09', n: ['Ruhigeres Farbschema in Grün, passend zum Logo; Warnstufen-Farben bleiben', 'Detailansicht entschlackt: kurze Zusammenfassung oben, „Was soll ich tun?“ direkt darunter, weitere Quellen aufklappbar', 'Kürzere Produktnamen in Titeln (ohne Versionsangaben und Wiederholungen)'] },
  { v: '1.8', d: '2026-12-09', n: ['„Meins“ neu geordnet: Privat, Beruflich und Konten – jeweils deine Auswahl, die 10 beliebtesten und alle von A bis Z', 'Konten werden wie Geräte und Apps per Schalter gewählt', 'Einrichtung zeigt die vier Schritte als Fortschrittsleiste; „Überspringen“ in jedem Schritt', 'In jeder Meldung: Produkt oder Hersteller mit einem Tipp zu „Meins“ hinzufügen'] },
  { v: '1.7', d: '2026-12-09', n: ['Neue Quellen: Apple, Google Chrome, Palo Alto Networks, Fortinet, Ivanti, CISA ICS-Advisories (Industrie, Medizingeräte) und NCSC-NL', 'Bestätigt Apple, Google, Palo Alto Networks oder Fortinet einen Angriff, steht die Lücke sofort unter „Sofort handeln“ – oft bevor sie im CISA-Katalog steht', 'Chrome-Lücken werden jetzt auch ohne CVSS-Wert gemeldet'] },
  { v: '1.6', d: '2026-12-09', n: ['Trends: Patchdays (Microsoft, SAP, Adobe am 2. Dienstag; Oracle vierteljährlich) als Linien im Diagramm', 'Trends: „Wie schnell werden Lücken angegriffen?“ – Zeit von der Veröffentlichung bis zum ersten bestätigten Angriff'] },
  { v: '1.5', d: '2026-12-09', n: ['Neuer Bereich „Trends“: Lücken je Tag, Woche oder Monat – stufenlos zoombar von einem Tag bis 12 Monate, quer gehalten größer', 'Kennzahlen mit Vergleich zum Vorzeitraum, Hersteller, Art der Lücken, Wochentage und deine Produkte', 'Neue Quellen: Mozilla (Firefox, Thunderbird), Android-Sicherheitsbulletins, EU-Schwachstellendatenbank (ENISA), Ubuntu und Debian', '„Angriffscode öffentlich“ jetzt auch aus Metasploit, Nuclei und der CISA-Bewertung – erscheint damit auch bei neuen Lücken', 'Filter „Stufe → Angriffscode“ unter „Lücken“', 'Lücken, die laut CISA oder ENISA ausgenutzt werden, stehen unter „Sofort handeln“'] },
  { v: '1.4', d: '2026-12-09', n: ['„Meins“: Kategorien lassen sich auf- und zuklappen, die Zahl zeigt deine Auswahl', 'Version nur noch bei Bedarf: kleiner Knopf „Version“ neben dem Produkt', '„Auswahl zurücksetzen“ entfernt auch Konten und Versionen; „Deine Daten“ zählt Datenlecks mit'] },
  { v: '1.3', d: '2026-12-09', n: ['„Lücken“: Sortierung nach Datum oder Dringlichkeit', 'Tipp auf „x Schwachstellen“ bzw. „x Datenlecks“ filtert direkt danach'] },
  { v: '1.2', d: '2026-12-09', n: ['Nach unten ziehen lädt die Daten neu – auch in der Homescreen-App'] },
  { v: '1.1', d: '2026-12-09', n: ['„Für mich“ lässt sich nach Dringlichkeit oder nach Datum sortieren (Link neben „Zu tun“)', 'Info zeigt, ob die anonyme Statistik aktiv oder blockiert ist'] },
  { v: '1.0.2', d: '2026-12-09', n: ['Behoben: „Invalid Date“ bei einzelnen Lücken in Sammelmeldungen'] },
  { v: '1.0.1', d: '2026-12-09', n: ['Behoben: Nach einem Update konnte die Darstellung kaputt aussehen, weil der Browser alte Stildateien verwendete'] },
  { v: '1.0', d: '2026-12-09', n: ['Einfache Ansicht als Standard: pro Meldung nur Symbol, Titel und „Was tun?“; alle Kennzahlen in der Detailansicht oder in der Experten-Ansicht', 'Startseite als Ampel: „Alles gut“ oder „x Dinge zu tun“, die wichtigsten drei zuerst', '„Meine Apps“ und „Meine Konten“ zusammengeführt zu „Meins“', 'Einrichtung mit viertem Schritt „Wo hast du Konten?“', 'Hinweise erscheinen nur bei den ersten Besuchen'] },
  { v: '0.10', d: '2026-12-09', n: ['„Für mich“ zeigt Schwachstellen und Datenlecks deiner Konten in einer Liste – nach Dringlichkeit sortiert', 'Tab „Alle“ heißt jetzt „Lücken“ und enthält auf Wunsch auch Datenlecks (Filter „Art“)', 'Datenlecks haben eine eigene Detailansicht und lassen sich wie Schwachstellen wischen, anheften und erledigen', 'Tab „Konten“ heißt jetzt „Meine Konten“'] },
  { v: '0.9.2', d: '2026-12-09', n: ['Konten: nur die 5 wichtigsten Dienste vorgeschlagen, weitere auf Wunsch', 'Mehr Abstand bei „Anheften / Erledigt“ in Sammelmeldungen'] },
  { v: '0.9.1', d: '2026-12-09', n: ['Anonyme Nutzungsstatistik mit Cloudflare Web Analytics (ohne Cookies, abschaltbar unter Info → Datenschutz; „Do Not Track“ wird beachtet)', 'Neues App-Symbol im Stil der anderen Radare'] },
  { v: '0.9', d: '2026-12-09', n: ['Neuer Bereich „Konten“: Dienste auswählen und bekannte Datenlecks sehen – ohne E-Mail-Adresse', 'Passwort-Check: prüft, ob ein Passwort in Datenlecks auftaucht; das Passwort verlässt das Gerät nicht', 'Kennzeichen „Angriffscode öffentlich“ (Exploit-DB); solche Lücken werden mindestens als „Zeitnah aktualisieren“ eingestuft', 'Datenlecks bei deinen Diensten erscheinen auch in „Für mich“'] },
  { v: '0.8.1', d: '2026-12-09', n: ['Automatische Aktualisierung: neue Daten alle 5 Minuten und beim Zurückkehren in die App, ohne Neuladen; Hinweis bei neuen Meldungen für dich', 'Neue App-Versionen werden automatisch geladen, sobald du die App gerade nicht benutzt'] },
  { v: '0.8', d: '2026-12-09', n: ['Tablet und Desktop: Karten in mehreren Spalten, Navigation oben, Details als Seitenleiste neben der Liste', 'Ohne Wischen: ✓ und 📌 direkt auf jeder Karte, Tastenkürzel E, P, J/K, Esc und /'] },
  { v: '0.7.1', d: '2026-12-09', n: ['Filter unter „Alle“ zu einer Zeile zusammengefasst (Stufe, Zeitraum, Status)'] },
  { v: '0.7', d: '2026-12-09', n: ['Neue Quellen: GitHub Advisory Database (Open-Source-Pakete), Red Hat, Microsoft, Siemens, Cisco, CERT-EU, CERT.at – jeweils 12 Monate', 'Microsoft-bestätigte Angriffe werden als „Sofort handeln“ eingestuft', 'Einrichtung in drei Schritten beim ersten Start, mit Erkennung deines Geräts', '„Neu seit deinem letzten Besuch“ oben in „Für mich“ und als Zahl am Tab', 'Kurze Vorführung der Wischgeste beim ersten Start', 'Optionale Versionsangabe je Produkt: Meldungen, die deine Version nicht betreffen, werden aussortiert', 'Betroffene Versionen in den technischen Details', 'Neue Produktgruppe „Software-Entwicklung“ (npm, PyPI, Maven, Go, NuGet u. a.)'] },
  { v: '0.6', d: '2026-12-09', n: ['Rückschau über 12 Monate für alle Quellen; ältere Meldungen werden automatisch entfernt', 'Filter „Offen / Angeheftet / Erledigt“ unter „Alle“ – versehentlich erledigte Meldungen wiederfinden', 'Markierungen und Produktauswahl zurücksetzen (Info → Deine Daten)', 'Erneuter Tipp auf einen Tab oder auf das Logo springt nach oben bzw. zu „Für mich“', 'Markierungen gelten jetzt je Lücke – auch innerhalb von Sammelmeldungen', 'Versionshinweise'] },
  { v: '0.5', d: '2026-12-09', n: ['Wischen nach links = erledigt, nach rechts = anheften, mit „Rückgängig“', 'Grüner Haken und Pinnnadel auf markierten Meldungen', 'Feed-Aktualisierung beschleunigt und stabilisiert'] },
  { v: '0.4', d: '2026-12-09', n: ['Verweise auf deutsche Sicherheitsmeldungen des BSI (CERT-Bund)', 'ServiceNow, SAP, VMware, Fortinet, Palo Alto u. a.: auch mittlere Lücken, 12 Monate rückwirkend', 'Info-Bereich mit Datenschutz, Quellen und Fehlermeldung über GitHub'] },
  { v: '0.3', d: '2026-12-09', n: ['Genauere Zuordnung zu deinen Produkten', '40 neue Produkte, u. a. Windows Server, .NET, Adobe, HP, MikroTik und KI-Tools'] },
  { v: '0.2', d: '2026-12-08', n: ['Angriffsrisiko (EPSS): Wahrscheinlichkeit eines Angriffs in den nächsten 30 Tagen', 'Neuer Name: IT-Sicherheitsradar'] },
  { v: '0.1', d: '2026-12-08', n: ['Erster Prototyp: aktiv ausgenutzte und kritische Lücken, Produktauswahl, drei Warnstufen, verständliche Erklärungen'] },
];
const ext = (t, u) => `<a href="${u}" target="_blank" rel="noopener noreferrer">${t}</a>`;
function viewInfo() {
  const m = state.feed.meta;
  return `<section class="box" style="margin-top:0"><h2>Was ist das?</h2>
      <p>Eine private, kostenlose und werbefreie Warn-App für IT-Sicherheitslücken. Sie sammelt Meldungen aus offiziellen, frei nutzbaren Quellen, ordnet sie den Produkten aus deiner Auswahl zu und erklärt sie in einfacher Sprache. Ein Hobbyprojekt ohne kommerzielle Absicht, ohne Verbindung zu BSI, CISA, FIRST oder einem Hersteller.</p>
      <p>Der Quelltext ist offen (MIT-Lizenz): ${ext('github.com/SquaredP/it-sicherheitsradar', REPO)}. Dort kannst du ihn prüfen und Fehler melden.</p></section>
    <section class="box"><h2>Die Warnstufen</h2>
      <div class="legend">
        <div class="l-1"><span class="badge">Sofort handeln</span><span>Die Lücke wird bereits von Angreifern ausgenutzt – bestätigt von CISA, einer Behörde oder dem Hersteller. Mit dem Zusatz <span class="repchip">gemeldet</span> gibt es Berichte über Angriffe (VulnCheck), die noch nicht offiziell bestätigt sind.</span></div>
        <div class="l-2"><span class="badge">Zeitnah aktualisieren</span><span>Kritische Lücke (Schweregrad 9–10 von 10) oder hohes Angriffsrisiko (ab 10 %), Angriffe bisher nicht bestätigt.</span></div>
        <div class="l-3"><span class="badge">Im Blick behalten</span><span>Schwere Lücke (7–8,9) in einem Produkt aus dem Katalog. Bei wichtigen Unternehmensplattformen (z. B. ServiceNow, SAP, VMware, Fortinet) auch mittlere Lücken.</span></div>
      </div>
      <p style="margin-top:12px"><b>Angriffsrisiko:</b> Wie wahrscheinlich eine Lücke in den nächsten 30 Tagen angegriffen wird, schätzt das Prognosemodell EPSS täglich neu – von „gering“ (unter 1 %) über „erhöht“ und „hoch“ (ab 10 %) bis „sehr hoch“ (ab 50 %).</p></section>
    <section class="box"><h2>Wie verlässlich ist das?</h2>
      <p>Die verständlichen Erklärungen werden automatisch aus den technischen Angaben abgeleitet und sind bewusst vereinfacht. Die Zuordnung zu deinen Produkten erfolgt über Hersteller- und Produktnamen und kann daneben liegen. Ob deine Version betroffen ist, steht in den Hinweisen des Herstellers – die sind immer maßgeblich.</p>
      <p>Die Daten werden etwa alle 30 Minuten abgeglichen. Es gibt keine Gewähr auf Vollständigkeit oder Aktualität; die App ersetzt keine professionelle Sicherheitsüberwachung.</p></section>
    ${sourcesBox()}
    <section class="box"><h2>Datenschutz</h2>
      <p>Kein Konto, keine Cookies, keine Werbung und kein Tracking über Seiten hinweg. Es gibt keinen eigenen Server, der etwas von dir speichert.</p>
      ${NATIVE ? '' : `<p><b>Anonyme Nutzungsstatistik:</b> Um zu sehen, wie viele Menschen die App nutzen, verwenden wir ${ext('Cloudflare Web Analytics', 'https://www.cloudflare.com/web-analytics/')}. Es setzt keine Cookies, legt keine Profile an und erfasst nur Seitenaufrufe, Herkunftsland, Gerätetyp und Ladezeit – ohne deine Produktauswahl oder sonstige Eingaben. Dabei wird deine IP-Adresse von Cloudflare verarbeitet, aber nicht gespeichert (${ext('Datenschutzhinweise von Cloudflare', 'https://www.cloudflare.com/privacypolicy/')}).</p>
      <p class="note">Status auf diesem Gerät: <b>${!/github\.io$/.test(location.hostname) ? 'nur auf der veröffentlichten Seite aktiv' : !statsOn() ? 'abgeschaltet' + (navigator.doNotTrack === '1' || navigator.globalPrivacyControl ? ' (Browser sendet „Do Not Track“)' : '') : cfStatus === 'blockiert' ? 'blockiert – vermutlich durch einen Werbe- oder Tracking-Blocker' : cfStatus}</b></p>
      <div class="markrow"><button class="btn ghost" data-act="stats">${statsOn() ? 'Statistik für dieses Gerät abschalten' : 'Statistik für dieses Gerät erlauben'}</button></div>`}
      ${NATIVE ? '<p>Mitteilungen: Das iPhone lädt eine Liste aller aktuell angegriffenen Lücken und vergleicht sie selbst mit deiner Auswahl. Alle Geräte laden dieselbe Datei; niemand erfährt, was du nutzt.</p>' : ''}
      <p>Passwort-Check: Dein Passwort wird nicht gesendet und nicht gespeichert. Nur die ersten 5 Zeichen seines SHA-1-Prüfwerts gehen an Have I Been Pwned (k-Anonymität); verglichen wird lokal.</p>
      <p>Nur ${NATIVE ? 'auf deinem Gerät' : 'in deinem Browser'} gespeichert, nie gesendet: deine Produktauswahl, eigene Suchbegriffe und wann du zuletzt reingeschaut hast. Löschen geht ${NATIVE ? 'unten mit „Zurücksetzen“ oder indem du die App entfernst' : 'über die Website-Daten des Browsers'}.</p>
      <p>${NATIVE ? 'Alle Meldungen liefert GitHub aus' : 'Die Seite und alle Meldungen liefert GitHub Pages aus'}; GitHub führt dabei eigene Zugriffsprotokolle. Deine Auswahl verlässt das Gerät nicht – gefiltert wird ${NATIVE ? 'auf dem Gerät' : 'im Browser'}. Externe Links (Hersteller, BSI, CVE) öffnen fremde Seiten mit eigenen Datenschutzregeln.</p></section>
    <section class="box"><h2>Datenstand</h2>
      <dl><dt>Aktualisiert</dt><dd>${new Date(m.generated).toLocaleString('de-DE', { dateStyle: 'medium', timeStyle: 'short' })} Uhr</dd>
        <dt>KEV-Version</dt><dd>${esc(m.kevVersion)}</dd>
        <dt>Meldungen</dt><dd>${m.counts.total} (${m.counts.exploited} aktiv angegriffen, ${m.counts.critical} kritisch, ${m.counts.high} schwer)</dd>
        <dt>Angriffsrisiko</dt><dd>${m.epssDay ? `für ${m.counts.epss ?? 0} Meldungen, Stand ${new Date(m.epssDay + 'T12:00:00').toLocaleDateString('de-DE')}` : 'wird beim nächsten Abgleich ergänzt'}</dd>
        ${srcBlocked('bsi') ? '' : `<dt>BSI-Verweise</dt><dd>${m.counts.wid ?? 0} Meldungen</dd>`}</dl></section>
    ${TOUCH ? '' : `<section class="box"><h2>Tastenkürzel</h2><dl><dt>E</dt><dd>Meldung als erledigt markieren / wieder öffnen</dd><dt>P</dt><dd>Meldung anheften / lösen</dd><dt>J / K</dt><dd>Nächste / vorige Karte</dd><dt>Enter</dt><dd>Karte öffnen</dd><dt>Esc</dt><dd>Detail schließen</dd><dt>/</dt><dd>Suche</dd></dl></section>`}
    ${notifBox()}
    <section class="box"><h2>Ansicht</h2><p>${state.expert ? 'Experten-Ansicht: alle Kennzahlen (Stufe, Angriffsrisiko, Angriffscode, Version) direkt auf den Karten.' : 'Einfache Ansicht: pro Meldung nur Symbol, Titel und was zu tun ist. Details stehen in der Meldung.'}</p>
      <div class="markrow"><button class="btn ghost" data-act="expert">${state.expert ? 'Zur einfachen Ansicht' : 'Zur Experten-Ansicht'}</button></div></section>
    <section class="box"><h2>Deine Daten auf diesem Gerät</h2>
      <p>${(() => { const bA = [...state.ack].filter(k => k.startsWith('b:')).length, bP = [...state.pin].filter(k => k.startsWith('b:')).length;
        return `Ausgewählt: ${state.sel.size} Produkte, ${state.kw.length} eigene Begriffe, ${state.acc.size} Konten · Erledigt: ${state.ack.size - bA} Lücken, ${bA} Datenlecks · Angeheftet: ${state.pin.size - bP} Lücken, ${bP} Datenlecks`; })()}</p>
      <div class="markrow">
        <button class="btn ghost${state.confirm === 'marks' ? ' danger' : ''}" data-act="reset" data-what="marks" ${state.ack.size + state.pin.size ? '' : 'disabled'}>${state.confirm === 'marks' ? 'Wirklich zurücksetzen?' : 'Markierungen zurücksetzen'}</button>
        <button class="btn ghost${state.confirm === 'sel' ? ' danger' : ''}" data-act="reset" data-what="sel" ${state.sel.size + state.kw.length + state.acc.size ? '' : 'disabled'}>${state.confirm === 'sel' ? 'Wirklich zurücksetzen?' : 'Auswahl zurücksetzen'}</button>
      </div></section>
    <section class="box"><h2>Fehler oder Wünsche?</h2>
      <p>Bitte als ${ext('Issue auf GitHub', REPO + '/issues')} melden – zum Beispiel ein fehlendes Produkt, eine falsche Zuordnung oder eine unverständliche Erklärung.</p></section>
    <section class="box"><h2>Versionshinweise</h2>
      ${(() => { const one = (v, i) => `<details${i === 0 ? ' open' : ''}><summary><b>Version ${v.v}</b> · ${new Date(v.d + 'T12:00:00').toLocaleDateString('de-DE')}</summary><ul>${v.n.map(n => `<li>${esc(n)}</li>`).join('')}</ul></details>`;
        return CHANGELOG.slice(0, 3).map(one).join('') + (CHANGELOG.length > 3 ? `<details class="older"><summary>Ältere Versionen (${CHANGELOG.length - 3})</summary>${CHANGELOG.slice(3).map((v, i) => one(v, i + 3)).join('')}</details>` : ''); })()}
      <p class="note">Letzte Änderung: ${new Date(CHANGELOG[0].d + 'T12:00:00').toLocaleDateString('de-DE', { day: 'numeric', month: 'long', year: 'numeric' })} · Version ${CHANGELOG[0].v}</p></section>`;
}

const widUrl = id => `https://wid.cert-bund.de/portal/wid/securityadvisory?name=${encodeURIComponent(id)}`;
function widBox(it) {
  if (!it.wid || SRC_OFF.has('bsi') || !/^WID-SEC-\d{4}-\d+$/.test(it.wid.id)) return '';
  const sev = it.wid.sev ? ` Risikoeinstufung dort: „${esc(it.wid.sev)}“.` : '';
  return `<section class="box"><h2>Auf Deutsch beim BSI</h2>
    <p>Das CERT-Bund des BSI hat zu dieser Lücke eine Sicherheitsmeldung veröffentlicht.${sev}</p>
    <p><a href="${widUrl(it.wid.id)}" target="_blank" rel="noopener noreferrer">${esc(it.wid.id)} im Warn- und Informationsdienst lesen ›</a></p>
    <p class="note">Externer Link. Quelle: BSI / CERT-Bund. Diese App steht in keiner Verbindung zum BSI.</p></section>`;
}
function xpBox(it) {
  if (!hasXp(it)) return '';
  const xs = it.xs ?? ['edb'], xl = it.xl ?? {};
  const src = [
    ...(it.xp ?? []).map(id => lnk(`https://www.exploit-db.com/exploits/${id}`, 'Exploit-DB ' + id)),
    ...(xl.msf ?? []).map(m => lnk(`https://www.rapid7.com/db/modules/${m}/`, 'Metasploit-Modul')),
    xl.nuc ? lnk(`https://github.com/projectdiscovery/nuclei-templates/blob/main/${xl.nuc}`, 'Nuclei-Prüfvorlage') : '',
    xs.includes('poc') ? 'CISA: Machbarkeitsnachweis (PoC) bekannt' : '',
  ].filter(Boolean);
  return `<p style="margin-top:10px"><span class="xpchip">Angriffscode öffentlich</span> Für diese Lücke ist fertiger Angriffs- oder Prüfcode frei im Netz verfügbar. Dadurch können auch weniger geübte Angreifer sie ausnutzen.${it.why === 'xp' ? ' Deshalb stufen wir sie als „Zeitnah aktualisieren“ ein.' : ''}</p>
    ${src.length ? `<p class="note">${src.join(' · ')}</p>` : ''}`;
}
function riskBox(it) {
  const r = risk(it);
  if (!r) return (it.level === 1 && !hasXp(it)) || !/^CVE-/.test(it.id) ? (hasXp(it) ? `<section class="box"><h2>Wie wahrscheinlich ist ein Angriff?</h2>${xpBox(it)}</section>` : '') : `<section class="box"><h2>Wie wahrscheinlich ist ein Angriff?</h2>${it.level === 1 ? '' : '<p>Für diese neue Lücke gibt es noch keine EPSS-Einschätzung. Sie wird meist innerhalb eines Tages ergänzt.</p>'}${xpBox(it)}</section>`;
  const txt = it.level === 1
    ? `${reported(it) ? 'Angriffe auf die Lücke sind gemeldet.' : 'Die Lücke wird bereits angegriffen.'} Zusätzlich schätzt das Prognosemodell EPSS die Wahrscheinlichkeit weiterer Angriffsversuche in den nächsten 30 Tagen auf <b>${r.pct}</b>.`
    : `Das Prognosemodell EPSS schätzt die Wahrscheinlichkeit, dass diese Lücke in den nächsten 30 Tagen angegriffen wird, auf <b>${r.pct}</b>. Damit gehört sie zu den ${r.top <= 50 ? `gefährlichsten ${r.top} %` : 'weniger auffälligen Lücken'} aller bekannten Schwachstellen.`;
  return `<section class="box"><h2>Wie wahrscheinlich ist ein Angriff?</h2>
    <div class="meter r${r.n}" role="img" aria-label="Angriffsrisiko ${r.word}"><i style="width:${Math.max(3, Math.round(Math.sqrt(it.epss) * 100))}%"></i></div>
    <p><b>${r.word[0].toUpperCase() + r.word.slice(1)}.</b> ${txt}</p>
    ${it.why === 'epss' ? '<p class="note">Wegen des hohen Angriffsrisikos stufen wir diese Lücke als „Zeitnah aktualisieren“ ein.</p>' : ''}${xpBox(it)}</section>`;
}

// ---- Detail --------------------------------------------------------------------
// ---- Weitere Quellen je Lücke ----------------------------------------------------
const lnk = (u, t) => { try { const h = new URL(u); return h.protocol === 'https:' ? `<a href="${esc(h.href)}" target="_blank" rel="noopener noreferrer">${t} ›</a>` : ''; } catch { return ''; } };
function refsBox(it) {
  const rows = (it.refs ?? []).filter(r => !SRC_OFF.has(refSrc(r.s))).map(r => {
    const sev = r.sev ? ` · Einstufung „${esc(r.sev)}“` : '';
    switch (r.s) {
      case 'msrc': return `<li><b>Microsoft</b>${sev}${r.ex ? ' · <b>Angriffe von Microsoft bestätigt</b>' : r.likely ? ' · Ausnutzung laut Microsoft wahrscheinlich' : ''}${r.kb?.length ? ` · Update ${r.kb.map(k => 'KB' + esc(k)).join(', ')}` : ''}<br>${lnk(r.u, 'Security Update Guide')}</li>`;
      case 'ghsa': return `<li><b>Open-Source-Paket</b>: ${esc((r.pk ?? []).map(p => p.replace(':', ' · ')).join(', '))}${r.fix?.length ? `<br>Behoben in: ${esc(r.fix.join(', '))}` : '<br>Noch keine behobene Version bekannt'}<br>${lnk(r.u, 'GitHub Advisory Database')}</li>`;
      case 'redhat': return `<li><b>Red Hat</b>${sev}${r.adv?.length ? ` · Updates ${esc(r.adv.join(', '))}` : ''}<br>${lnk(r.u, 'Red Hat CVE-Seite')}</li>`;
      case 'siemens': return `<li><b>Siemens ProductCERT</b>: ${esc(r.id)}${sev}<br>${lnk(r.u, 'Hinweis bei Siemens')}</li>`;
      case 'cisco': return `<li><b>Cisco</b>: ${esc(r.id)}${sev}<br>${lnk(r.u, 'Cisco Security Advisory')}</li>`;
      case 'certeu': return `<li><b>CERT-EU</b>: ${esc(r.t || r.id)}<br>${lnk(r.u, 'Advisory ' + esc(r.id))}</li>`;
      case 'mozilla': return `<li><b>Mozilla</b>: ${esc(r.id)}${sev}${r.fix?.length ? `<br>Behoben in: ${esc(r.fix.join(', '))}` : ''}<br>${lnk(r.u, 'Mozilla Security Advisory')}</li>`;
      case 'android': return `<li><b>Android-Sicherheitsbulletin</b>${sev}${r.av?.length ? ` · Android ${esc(r.av.join(', '))}` : ''}${r.pk?.length ? `<br>Bereich: ${esc(r.pk.join(', '))}` : ''}<br>${lnk(r.u, 'Bulletin bei Google')}</li>`;
      case 'euvd': return `<li><b>EU-Schwachstellendatenbank (ENISA)</b>: ${esc(r.id)}${r.ex ? ' · <b>wird ausgenutzt</b>' : ''}<br>${lnk(r.u, 'Eintrag in der EUVD')}</li>`;
      case 'ubuntu': return `<li><b>Ubuntu</b>: ${esc(r.id)}${r.pk?.length ? ` · Pakete ${esc(r.pk.join(', '))}` : ''}<br>${lnk(r.u, 'Ubuntu Security Notice')}</li>`;
      case 'debian': return `<li><b>Debian</b>: ${esc(r.id)}${r.pk?.length ? ` · Paket ${esc(r.pk.join(', '))}` : ''}${r.fix?.length ? `<br>Behoben in: ${esc(r.fix.join(', '))}` : ''}<br>${lnk(r.u, 'Debian Security Tracker')}</li>`;
      case 'apple': return `<li><b>Apple</b>: ${esc(r.id)}${r.ex ? ' · <b>laut Apple möglicherweise bereits ausgenutzt</b>' : ''}<br>${lnk(r.u, 'Sicherheitsinhalt bei Apple')}</li>`;
      case 'chrome': return `<li><b>Google Chrome</b>: ${esc(r.id)}${sev}${r.ex ? ' · <b>Angriffe von Google bestätigt</b>' : ''}<br>${lnk(r.u, 'Chrome Releases')}</li>`;
      case 'paloalto': return `<li><b>Palo Alto Networks</b>${sev}${r.ex ? ' · <b>wird angegriffen</b>' : ''}<br>${lnk(r.u, 'Security Advisory')}</li>`;
      case 'fortinet': return `<li><b>Fortinet</b>: ${esc(r.id)}${sev}${r.ex ? ' · <b>wird angegriffen</b>' : ''}<br>${lnk(r.u, 'FortiGuard PSIRT')}</li>`;
      case 'ivanti': return `<li><b>Ivanti</b><br>${lnk(r.u, 'Security Advisory')}</li>`;
      case 'icsa': return `<li><b>CISA ICS-Advisory</b>: ${esc(r.t || r.id)}${sev}<br>${lnk(r.u, esc(r.id))}</li>`;
      case 'ncscnl': return `<li><b>NCSC-NL</b> (Niederlande): ${esc(r.id)}${sev}<br>${lnk(r.u, 'Advisory lesen')}</li>`;
      case 'adobe': return `<li><b>Adobe</b>: ${esc(r.id)}${sev}${r.ex ? ' · <b>wird angegriffen</b>' : ''}<br>${lnk(r.u, 'Security Bulletin')}</li>`;
      case 'sap': return `<li><b>SAP</b>: ${esc(r.id)}${r.sev === 'kritisch' ? ' · <b>Hot News</b>' : sev}<br>${lnk(r.u, 'SAP Security Patch Day')}</li>`;
      case 'oracle': return `<li><b>Oracle</b>: ${esc(r.id)}${r.pn?.length ? ` · ${esc(r.pn.join(', '))}` : ''}<br>${lnk(r.u, 'Oracle Security Alerts')}</li>`;
      case 'samsung': return `<li><b>Samsung</b>: behoben im Sicherheitsupdate ${esc(r.id)}<br>${lnk(r.u, 'Samsung Mobile Security')}</li>`;
      case 'zdi': return `<li><b>Zero Day Initiative</b>: ${esc(r.id)}<br>${lnk(r.u, 'Advisory lesen')}</li>`;
      case 'certcc': return `<li><b>CERT/CC</b>: ${esc(r.id)}<br>${lnk(r.u, 'Vulnerability Note')}</li>`;
      case 'vulncheck': return `<li><b>VulnCheck KEV</b>: als ausgenutzt gelistet<br>${lnk(r.u, 'Bei VulnCheck ansehen')}</li>`;
      case 'aws': return `<li><b>AWS</b>: ${esc(r.id)}${r.na ? ' · <b>keine Aktion nötig</b>' : ''}<br>${lnk(r.u, 'AWS Security Bulletin')}</li>`;
      case 'alas': return `<li><b>Amazon Linux</b>: ${esc(r.id)}${sev}${r.pk?.length ? ` · Paket ${esc(r.pk.join(', '))}` : ''}<br>${lnk(r.u, 'Amazon Linux Security Center')}</li>`;
      case 'gcp': return `<li><b>Google Cloud</b>: ${esc(r.id)}${r.pn?.length ? ` · ${esc(r.pn.join(', '))}` : ''}${sev}${r.na ? ' · <b>keine Aktion nötig</b>' : ''}<br>${lnk(r.u, 'Google Cloud Security Bulletin')}</li>`;
      case 'synology': return `<li><b>Synology</b>: ${esc(r.id)}${sev}<br>${lnk(r.u, 'Security Advisory')}</li>`;
      case 'ubiquiti': return `<li><b>Ubiquiti / UniFi</b>: ${esc(r.id)}${sev}<br>${lnk(r.u, 'Security Advisory Bulletin')}</li>`;
      case 'nabucasa': return `<li><b>Nabu Casa</b>: ${esc(r.id)}<br>${lnk(r.u, 'Statusseite')}</li>`;
      case 'ionos': return `<li><b>IONOS Cloud</b>: ${esc(r.id)}${r.note ? `<br><small>${esc(r.note)}</small>` : ''}<br>${lnk(r.u, 'Schwachstellenregister')}</li>`;
      case 'stackit': return `<li><b>STACKIT</b>: ${esc(r.id)}<br>${lnk(r.u, 'Statusseite')}</li>`;
      case 'k8s': return `<li><b>Kubernetes</b>${sev}<br>${lnk(r.u, 'Offizielle Meldung (GitHub)')}</li>`;
      case 'wordfence': return `<li><b>Wordfence</b>: ${esc(r.id)}${r.fix?.length ? `<br>Behoben in: ${esc(r.fix.join(', '))}` : ''}<br>${lnk(r.u, 'Bei Wordfence ansehen')}</li>`;
      case 'certat': return `<li><b>CERT.at</b> (Österreich): Warnung${r.d ? ' vom ' + new Date(r.d + 'T12:00:00').toLocaleDateString('de-DE') : ''}<br>${lnk(r.u, 'Warnung lesen')}</li>`;
      default: return r.s.startsWith('csaf-') ? `<li><b>${esc(r.s.slice(5)[0].toUpperCase() + r.s.slice(6))}</b>: ${esc(r.id)}${sev}<br>${lnk(r.u, 'Hinweis des Herstellers')}</li>` : '';
    }
  }).filter(Boolean);
  return rows.length ? `<details class="box"><summary>Weitere Quellen (${rows.length})</summary><ul class="refs">${rows.join('')}</ul><p class="note">Externe Links. Keine Verbindung zu den genannten Stellen.</p></details>` : '';
}

// ---- Versionsabgleich (optional je Produkt) ------------------------------------
// @pruefung – dieser Abschnitt läuft auch in der Hintergrundprüfung der iPhone-App (mobile/scripts/build-www.mjs)
const vparts = v => String(v).trim().replace(/^v/i, '').split(/[.\-+_ ]/).filter(Boolean);
function vcmp(a, b) {
  const x = vparts(a), y = vparts(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const p = x[i] ?? '0', q = y[i] ?? '0';
    const np = /^\d+$/.test(p), nq = /^\d+$/.test(q);
    const c = np && nq ? (+p) - (+q) : p.localeCompare(q, 'en', { numeric: true });
    if (c) return c < 0 ? -1 : 1;
  }
  return 0;
}
const numVer = v => /^v?\d+(\.\d+)*([.\-][\w]+)?$/i.test(String(v).trim());
function inRange(uv, e) { // e = [name, from, op, to] oder GHSA-Bereich in e[3]
  const [, from, op, to] = e;
  if (!op && /[<>=]/.test(to)) { // GHSA: ">= 1.0, < 1.4.2"
    const conds = [...to.matchAll(/([<>]=?|=)\s*v?([\w.\-]+)/g)];
    if (!conds.length) return null;
    return conds.every(([, o, v]) => { const c = vcmp(uv, v); return o === '<' ? c < 0 : o === '<=' ? c <= 0 : o === '>' ? c > 0 : o === '>=' ? c >= 0 : c === 0; });
  }
  if (!op) return from && numVer(from) ? vcmp(uv, from) === 0 : null;
  if (!numVer(to)) return null;
  if (from && numVer(from) && vcmp(uv, from) < 0) return false;
  return op === '<' ? vcmp(uv, to) < 0 : vcmp(uv, to) <= 0;
}
const norm = s => String(s).toLowerCase().replace(/[\s_\-]+/g, '');
function verStatusFor(it, pid, uv) {
  const rx = state.prodRx.get(pid) ?? [];
  const rel = n => !rx.length || rx.some(r => r.test(n));
  if (numVer(uv)) {
    const res = (it.ver ?? []).filter(e => rel(e[0]) || !e[0]).map(e => inRange(uv, e)).filter(r => r !== null);
    return !res.length ? 'unknown' : res.some(Boolean) ? 'yes' : 'no';
  }
  const names = [...(it.aff ?? []), ...(it.ver ?? []).map(e => e[0])].filter(n => n && rel(n));
  if (!names.length) return 'unknown';
  if (names.some(n => norm(n).includes(norm(uv)))) return 'yes';
  return names.some(n => /\d/.test(n)) ? 'no' : 'unknown';
}
/** 'yes' | 'no' | 'unknown' | null (keine Versionsangabe für passende Produkte) */
function verStatus(it) {
  const mine = myProducts(it);
  if (!mine.length) return null;
  const withV = mine.filter(p => state.ver[p]);
  if (!withV.length) return null;
  if (withV.length < mine.length || kwHit(it)) { // ein Produkt ohne Version passt ebenfalls
    const r = withV.map(p => verStatusFor(it, p, state.ver[p]));
    return r.includes('yes') ? 'yes' : null;
  }
  const r = withV.map(p => verStatusFor(it, p, state.ver[p]));
  return r.includes('yes') ? 'yes' : r.every(x => x === 'no') ? 'no' : 'unknown';
}
// @pruefung-ende
const verChip = it => { const v = verStatus(it); return v === 'yes' ? '<span class="vchip yes">Deine Version betroffen</span>' : v === 'no' ? '<span class="vchip no">Deine Version wohl nicht betroffen</span>' : ''; };
function verList(it) {
  const all = it.ver ?? [], v = all.slice(0, 4);
  if (!v.length) return '';
  const f = ([n, from, op, to]) => `${esc(n)}: ${!op && /[<>=]/.test(to) ? esc(to) : op ? `${from ? `ab ${esc(from)} ` : ''}bis ${op === '<' ? 'vor ' : ''}${esc(to)}` : esc(from)}`;
  return `<dt>Versionen</dt><dd>${v.map(f).join('<br>')}${all.length > 4 ? `<br><span class="muted">… und ${all.length - 4} weitere</span>` : ''}</dd>`;
}

function adviceHtml(it) {
  const li = [];
  const gh = (it.refs ?? []).find(r => r.s === 'ghsa' && r.fix?.length);
  if (gh) li.push(`Aktualisiere das Paket auf <b>${esc(gh.fix.join(', '))}</b> oder neuer.`);
  const ms = (it.refs ?? []).find(r => r.s === 'msrc' && r.kb?.length);
  if (ms) li.push(`Microsoft liefert die Korrektur mit ${ms.kb.map(k => 'KB' + esc(k)).join(', ')} – über Windows Update bzw. Microsoft Update.`);
  const kb = it.links.find(u => /support\.servicenow\.com\/kb/.test(u));
  if (kb && /^https:\/\//.test(kb)) li.push(`ServiceNow beschreibt betroffene Versionen und Patches im <a href="${esc(kb)}" target="_blank" rel="noopener noreferrer">Support-Artikel</a> (Anmeldung im Now Support nötig).`);
  if (it.level === 1) {
    li.push('Installiere <b>jetzt</b> die neuesten Updates. Gibt es noch keins: Hinweise des Herstellers befolgen oder das Produkt vorerst nicht nutzen.');
  } else if (it.level === 2) li.push('Installiere das Update, sobald es verfügbar ist – am besten noch heute.');
  else li.push('Spiele das Update bei nächster Gelegenheit ein.');
  const prods = (myProducts(it).length ? myProducts(it) : it.products).map(p => state.prod.get(p)).filter(Boolean);
  for (const p of prods.filter(p => p.upd).slice(0, 2)) li.push(`<b>${esc(p.name)}:</b> ${esc(p.upd.replace(/^[\wÄÖÜäöü-]+:\s*/, ''))}`);
  if (prods.some(p => p.ctx === 'beruf') || !prods.length) li.push('Im Unternehmen: Gib die Meldung an deine IT-Abteilung weiter, wenn du das System nicht selbst betreust.');
  return `<ul>${li.map(x => `<li>${x}</li>`).join('')}</ul>`;
}
const linkLi = u => { try { const h = new URL(u); return h.protocol === 'https:' ? `<li><a href="${esc(h.href)}" target="_blank" rel="noopener noreferrer">${esc(h.hostname.replace(/^www\./, ''))}${esc(h.pathname.length > 1 ? h.pathname.slice(0, 40) : '')}</a></li>` : ''; } catch { return ''; } };
// „Zu Meins hinzufügen“: Katalogprodukt einschalten oder Hersteller als eigenen Begriff beobachten
function addMineHtml(it) {
  const prods = (it.products ?? []).filter(p => state.prod.has(p) && !state.sel.has(p)).slice(0, 3);
  if (isMine(it) && !prods.length) return '';
  const vendor = String(it.vendor || '').split(',')[0].replace(/_/g, ' ').trim();
  const term = /^(n\/a|unknown|npm|pip|pypi|maven|go|nuget|composer|rubygems|crates\.io|rust|actions|)$/i.test(vendor) ? String(it.product || '').split(',')[0].trim() : vendor;
  const btns = prods.map(p => `<button class="btn ghost" data-act="addProd" data-pid="${p}">+ ${esc(state.prod.get(p).name)}</button>`);
  if (!prods.length && !isMine(it) && term && !state.kw.some(k => k.toLowerCase() === term.toLowerCase())) btns.push(`<button class="btn ghost" data-act="addKw" data-k="${esc(term.slice(0, 40))}">+ „${esc(term.slice(0, 40))}“ beobachten</button>`);
  return btns.length ? `<div class="addmine"><span>Zu Meins hinzufügen:</span>${btns.join('')}</div>` : '';
}
const addAccHtml = keys => { const k = keys.filter(x => !state.acc.has(x)); return k.length ? `<div class="addmine"><span>Zu Meins hinzufügen:</span>${k.map(x => `<button class="btn ghost" data-act="addAcc" data-k="${esc(x)}">+ ${esc(bLabel(x))}</button>`).join('')}</div>` : ''; };
const INCIDENT = {
  nabu: { name: 'Home Assistant Cloud', who: 'Nabu Casa, der Anbieter von Home Assistant Cloud,', kind: 'eine Störung mit Sicherheitsbezug', badge: 'Störung mit Sicherheitsbezug', page: 'Statusseite von Nabu Casa', src: 'Nabu Casa Statusseite · nur Titel, Auszug und Link',
    todo: ['Wird dort eine Mindestversion genannt, aktualisiere Home Assistant (Einstellungen → System → Updates). Danach funktionieren Fernzugriff und Sprachassistenten meist wieder.'] },
  stackit: { name: 'STACKIT', who: 'STACKIT', kind: 'eine Wartung oder Störung mit Sicherheitsbezug', badge: 'Sicherheitsupdate beim Anbieter', page: 'Statusseite von STACKIT', src: 'STACKIT Statusseite · nur Titel, Auszug und Link',
    todo: ['Meist spielt STACKIT das Update selbst ein. Prüfe, ob deine Dienste in dem genannten Zeitraum kurz nicht erreichbar sein können, und plane das ein.'] },
  ionoscra: { name: 'IONOS', who: 'IONOS', kind: 'eine aktiv ausgenutzte Lücke oder einen schweren Sicherheitsvorfall (Pflichtmeldung nach dem EU Cyber Resilience Act)', badge: 'Pflichtmeldung', page: 'Meldeseite von IONOS', src: 'IONOS Meldeseite nach EU Cyber Resilience Act · nur Auszug und Link',
    todo: ['Befolge die dort genannten Schutzmaßnahmen.', 'Achte auf Hinweise im IONOS-Kundenkonto und ändere im Zweifel dein Passwort.'] },
};
function incidentHtml(it) {
  const c = INCIDENT[it.src];
  const orig = it.title.replace(/^[^:]+:\s*/, '');
  return `<button class="back" data-act="back">‹ Zurück</button>
    <div class="l-${it.level}"><div class="meta"><span class="badge">${c.badge}</span><span>${dateDe(it.date)}</span></div>
    <h1 id="sheetTitle">${esc(c.name)}: ${it.src === 'ionoscra' ? 'Sicherheitsmeldung' : it.src === 'stackit' ? 'Sicherheitsupdate beim Anbieter' : 'Störung mit Sicherheitsbezug'}</h1>${tagsHtml(it)}${addMineHtml(it)}
    <p class="lead">${c.who} meldet ${c.kind}${it.src === 'ionoscra' ? '.' : `: <i lang="en">„${esc(orig)}“</i>`}</p>
    <section class="box act"><h2>Was soll ich tun?</h2><ul><li>Lies die Meldung auf der ${lnk(it.links[0], c.page)}.</li>${c.todo.map(t => `<li>${t}</li>`).join('')}</ul></section>
    ${it.desc ? `<details class="box"><summary>Originaltext</summary><p>${esc(it.desc)}</p></details>` : ''}
    <p class="note">Quelle: ${c.src}</p>
    ${markBtns(it.id)}</div>`;
}
function detailHtml(it) {
  if (INCIDENT[it.src]) return incidentHtml(it);
  const mine = isMine(it);
  const links = [...(it.id.startsWith('CVE-') ? [`https://www.cve.org/CVERecord?id=${it.id}`] : []), ...it.links];
  const vs = verStatus(it);
  const verTxt = vs === 'yes' ? 'Ja – deine angegebene Version liegt im betroffenen Bereich.' : vs === 'no' ? 'Vermutlich nicht – deine angegebene Version wird nicht als betroffen genannt. Prüfe es im Zweifel beim Hersteller.' : null;
  return `<button class="back" data-act="back">‹ Zurück</button>
    <div class="l-${it.level}${it.na ? ' na' : ''}"><div class="meta"><span class="badge">${it.na ? 'Vom Anbieter behoben' : LEVEL[it.level].name}</span>${reported(it) ? '<span class="repchip">Angriffe gemeldet</span>' : ''}<span>${dateDe(it.date)}</span></div>
    <h1 id="sheetTitle">${esc(titleDe(it))}</h1>${tagsHtml(it)}${addMineHtml(it)}
    <p class="lead">${it.na ? 'Der Anbieter hat die Lücke in seinem Cloud-Dienst bereits selbst geschlossen – für dich ist nichts zu tun.</p>' : ''}${it.na ? '' : reported(it) ? 'VulnCheck meldet Angriffe auf diese Lücke. Offiziell bestätigt (CISA, Behörde oder Hersteller) ist das noch nicht – handle trotzdem zügig.' : it.level === 1 ? `Angreifer nutzen diese Lücke bereits aus.${it.ransomware ? ' Auch für Erpressungs-Angriffe (Ransomware).' : ''}` : `${it.level === 2 ? 'Kritische' : 'Schwere'} Lücke, bisher keine bestätigten Angriffe.`}${it.na ? '' : ` ${EFFECT[effectKind(it)]}</p>`}
    ${it.na ? '<section class="box act"><h2>Was soll ich tun?</h2><p><b>Nichts.</b> Der Anbieter hat die Lücke in seinem Cloud-Dienst bereits selbst geschlossen. Die Meldung dient nur der Transparenz.</p></section>' : `<section class="box act"><h2>Was soll ich tun?</h2>${adviceHtml(it)}</section>`}
    ${it.na ? '' : `<section class="box"><h2>Bin ich betroffen?</h2>
      <p>${verTxt ?? (mine ? 'Wahrscheinlich ja: Das Produkt gehört zu deiner Auswahl. Ob genau deine Version betroffen ist, steht in den Hinweisen des Herstellers.' + (Object.keys(state.ver).length ? '' : ' Tipp: Unter „Meins“ kannst du deine Version angeben.') : 'Nur wenn du das genannte Produkt nutzt. Es gehört nicht zu deiner Auswahl.')}</p></section>`}
    ${riskBox(it)}
    ${widBox(it)}
    ${refsBox(it)}
    <details class="box"><summary>Technische Details</summary>
      <dl><dt>Kennung</dt><dd>${esc(it.id)}</dd>
        ${it.cvss ? `<dt>Schweregrad</dt><dd>${esc(it.cvss)} von 10 (CVSS)</dd>` : ''}
        ${it.epss != null ? `<dt>EPSS</dt><dd>${(it.epss * 100).toLocaleString('de-DE', { maximumFractionDigits: 2 })} % (Perzentil ${Math.round((it.epssPct ?? 0) * 100)})</dd>` : ''}
        ${it.cwes.length ? `<dt>Art</dt><dd>${esc(it.cwes.join(', '))}</dd>` : ''}
        ${it.due ? `<dt>Frist</dt><dd>${new Date(it.due + 'T12:00:00').toLocaleDateString('de-DE')} (Vorgabe für US-Behörden)</dd>` : ''}
        ${verList(it)}
        <dt>Quelle</dt><dd>${{ kev: 'CISA KEV-Katalog', cve: 'CVE-Programm', ghsa: 'GitHub Advisory Database (CC BY 4.0)', nabu: 'Nabu Casa Statusseite', stackit: 'STACKIT Statusseite', ionos: 'IONOS Cloud Schwachstellenregister', ionoscra: 'IONOS Meldeseite (EU Cyber Resilience Act)', syno: 'Synology Security Advisory', ui: 'Ubiquiti Security Advisory', k8s: 'Kubernetes CVE-Feed (CC BY 4.0)', wf: 'Wordfence Intelligence', aws: 'AWS Security Bulletins', gcp: 'Google Cloud Security Bulletins', moz: 'Mozilla Security Advisories (MPL 2.0)', android: 'Android-Sicherheitsbulletin (CC BY 4.0)', chrome: 'Chrome Releases (Google)' }[it.src] ?? ''}${{ msrc: ' · Angriffe von Microsoft bestätigt', euvd: ' · laut EU-Schwachstellendatenbank (ENISA) ausgenutzt', cisa: ' · laut CISA aktiv ausgenutzt', adobe: ' · Angriffe von Adobe bestätigt', vulncheck: ' · laut VulnCheck KEV ausgenutzt', apple: ' · Angriffe laut Apple möglich', chrome: ' · Angriffe von Google bestätigt', paloalto: ' · Angriffe von Palo Alto Networks bestätigt', fortinet: ' · Angriffe von Fortinet bestätigt' }[it.why] ?? ''}</dd>${it.wid ? `<dt>BSI</dt><dd>${esc(it.wid.id)}</dd>` : ''}</dl>
      <p class="orig" lang="en">${esc(it.title)}${it.title && it.desc ? ' – ' : ''}${esc(it.desc)}</p>
      <ul class="links">${links.map(linkLi).join('')}</ul></details>
    <p class="note">Erklärung automatisch vereinfacht. Maßgeblich sind die Angaben des Herstellers.</p>
    ${markBtns(it.id)}
    ${it.na ? '' : prodAckHtml(myProducts(it)[0])}
    ${NATIVE || navigator.share ? '<button class="btn ghost wide" data-act="share">Meldung teilen</button>' : ''}</div>`;
}
function groupHtml(key) {
  if (!REG.has(key)) { VIEWS.home(); VIEWS.all(); } // z. B. nach Neuladen
  const items = idsOf(key).map(id => state.byId.get(id)).filter(Boolean);
  if (!items.length) return null;
  const [, date, part] = key.split('|');
  const g = { pid: state.prod.has(part) ? part : null, items, level: Math.min(...items.map(i => i.level)) };
  const p = g.pid && state.prod.get(g.pid);
  return `<button class="back" data-act="back">‹ Zurück</button>
    <div class="l-${g.level}"><div class="meta"><span class="badge">${LEVEL[g.level].name}</span><span>${dateDe(date)}</span></div>
    <h1 id="sheetTitle">${esc(grpName(g))}: ${items.length} ${g.level === 1 && g.pid === 'wpplugins' ? 'Lücken mit Angriffen' : 'neue Sicherheitslücken'}</h1>${g.pid && !state.sel.has(g.pid) ? `<div class="addmine"><span>Zu Meins hinzufügen:</span><button class="btn ghost" data-act="addProd" data-pid="${g.pid}">+ ${esc(p.name)}</button></div>` : ''}
    <section class="box act"><h2>Was soll ich tun?</h2><p>${g.pid === 'wpplugins' ? 'Prüfe in der Liste unten, ob du eines der Plugins oder Themes nutzt. Wenn ja: sofort aktualisieren. Alles andere betrifft dich nicht.' : 'Installiere das aktuelle Update – damit sind in der Regel alle diese Lücken auf einmal geschlossen.'}</p>${p?.upd ? `<p><b>So geht’s:</b> ${esc(p.upd)}</p>` : ''}</section>
    ${markBtns(key)}
    ${prodAckHtml(g.pid)}
    <div class="sec"><h2>Einzelne Lücken</h2><span>${g.level === 1 ? items.length : `${items.filter(i => i.level === 2).length} kritisch`}</span></div>
    <div class="list one">${items.sort((a, b) => a.level - b.level || (b.epss ?? 0) - (a.epss ?? 0) || (b.cvss || 0) - (a.cvss || 0)).map(it => cardHtml({ t: 'one', it })).join('')}</div></div>`;
}

// ---- Erledigt / Merken -------------------------------------------------------
let undo = null, toastT;
const saveMarks = () => { store.set('ack', [...state.ack]); store.set('pin', [...state.pin]); };
// Mehrere Meldungen auf einmal erledigen (z. B. nach einem Update). Angeheftete bleiben unberührt; rückgängig über den Hinweis.
function bulkAck(ids, msg) {
  const add = ids.filter(i => !state.ack.has(i) && !state.pin.has(i));
  if (!add.length) return;
  for (const i of add) state.ack.add(i);
  saveMarks();
  undo = () => { for (const i of add) state.ack.delete(i); saveMarks(); render(); route(); };
  const t = $('#toast');
  t.innerHTML = `<span>${esc(msg.replace('{n}', add.length.toLocaleString('de-DE')))}</span><button data-act="undo">Rückgängig</button>`;
  t.hidden = false; clearTimeout(toastT); toastT = setTimeout(() => { t.hidden = true; undo = null; }, 10000);
}
// Offene Meldungen zu einem ausgewählten Produkt (bis heute)
const prodOpenIds = pid => state.feed.items.filter(i => !state.ack.has(i.id) && !state.pin.has(i.id) && myProducts(i).includes(pid)).map(i => i.id);
function prodAckHtml(pid) {
  if (!pid || !state.sel.has(pid)) return '';
  const n = prodOpenIds(pid).length; if (!n) return '';
  const name = state.prod.get(pid).name.replace(/ \(.*\)$/, '');
  return `<div class="bulkack"><p>Update für <b>${esc(name)}</b> installiert?</p><button class="btn ghost" data-act="ackProd" data-pid="${pid}">✓ Alle ${n.toLocaleString('de-DE')} offenen Meldungen erledigen</button></div>`;
}
function mark(kind, key) {
  const set = kind === 'ack' ? state.ack : state.pin, other = kind === 'ack' ? state.pin : state.ack;
  const ids = idsOf(key); if (!ids.length) return;
  const had = allIn(set, ids);
  const before = ids.map(i => [i, set.has(i), other.has(i)]);
  for (const i of ids) { if (had) set.delete(i); else { set.add(i); other.delete(i); } }
  saveMarks();
  undo = () => { for (const [i, a, b] of before) { a ? set.add(i) : set.delete(i); b ? other.add(i) : other.delete(i); } saveMarks(); render(); route(); };
  const t = $('#toast');
  t.innerHTML = `<span>${had ? (kind === 'ack' ? 'Wieder als offen markiert' : 'Nicht mehr angeheftet') : (kind === 'ack' ? 'Als erledigt markiert' : 'Angeheftet – steht jetzt oben')}</span><button data-act="undo">Rückgängig</button>`;
  t.hidden = false; clearTimeout(toastT); toastT = setTimeout(() => { t.hidden = true; undo = null; }, 5000);
}
const markBtns = key => { const ids = idsOf(key); return `<div class="markrow">
  <button class="btn ghost" data-act="mark" data-kind="pin" data-key="${esc(key)}">${allIn(state.pin, ids) ? '📌 Lösen' : '📌 Anheften'}</button>
  <button class="btn ghost" data-act="mark" data-kind="ack" data-key="${esc(key)}">${allIn(state.ack, ids) ? '↺ Wieder offen' : '✓ Erledigt'}</button></div>`; };

// Wischgesten auf Karten (nur Touch/Stift, Maus klickt normal)
let sw = null;
document.addEventListener('pointerdown', e => {
  const c = e.target.closest('#view .card[data-key]');
  if (!c || e.pointerType === 'mouse') return;
  sw = { c, x: e.clientX, y: e.clientY, dx: 0, on: false };
});
document.addEventListener('pointermove', e => {
  if (!sw) return;
  const dx = e.clientX - sw.x, dy = e.clientY - sw.y;
  if (!sw.on) { if (Math.abs(dy) > 12) { sw = null; return; } if (Math.abs(dx) < 14) return; sw.on = true; sw.c.classList.add('swiping'); }
  sw.dx = dx;
  sw.c.style.transform = `translateX(${dx}px)`;
  const dir = dx < 0 ? 'ack' : 'pin', k = sw.c.dataset.key;
  sw.c.dataset.dir = dir;
  const ids = idsOf(k);
  sw.c.dataset.label = dir === 'ack' ? (allIn(state.ack, ids) ? '↺ Wieder offen' : '✓ Erledigt') : (allIn(state.pin, ids) ? 'Lösen' : 'Anheften');
  sw.c.classList.toggle('armed', Math.abs(dx) > 90);
}, { passive: true });
const endSwipe = () => {
  if (!sw) return;
  const { c, dx, on } = sw; sw = null;
  c.classList.remove('swiping', 'armed'); c.style.transform = '';
  if (!on) return;
  c.addEventListener('click', ev => ev.preventDefault(), { once: true, capture: true });
  if (Math.abs(dx) > 90) { mark(dx < 0 ? 'ack' : 'pin', c.dataset.key); render(); }
};
document.addEventListener('pointerup', endSwipe);
document.addEventListener('pointercancel', () => { if (sw) { sw.c.classList.remove('swiping', 'armed'); sw.c.style.transform = ''; sw = null; } });

// Einmalige Vorführung der Wischgeste (nur Touch-Geräte)
function swipeDemo() {
  if (store.get('swipeDemo', false) || !matchMedia('(pointer: coarse)').matches) return;
  const c = document.querySelector('#view .card[data-key]'); if (!c) return;
  store.set('swipeDemo', true);
  const step = (dir, label, x, t) => setTimeout(() => { c.dataset.dir = dir; c.dataset.label = label; c.classList.add('swiping', 'demo'); c.style.transform = `translateX(${x}px)`; }, t);
  const back = t => setTimeout(() => { c.style.transform = ''; }, t);
  step('ack', '✓ Erledigt', -96, 700); back(1500);
  step('pin', 'Anheften', 96, 2200); back(3000);
  setTimeout(() => { c.classList.remove('swiping', 'demo'); delete c.dataset.dir; }, 3500);
}

// ---- Trends -------------------------------------------------------------------------
const KIND_SHORT = { rce: 'Fremdcode ausführen', mem: 'Speicherfehler', auth: 'Zugang ohne Anmeldung', priv: 'Rechteausweitung', sqli: 'Datenbank-Angriff', xss: 'Webseiten-Manipulation', path: 'Dateizugriff', ssrf: 'Interne Anfragen (SSRF)', info: 'Datenabfluss', dos: 'Lahmlegen', csrf: 'Untergeschobene Aktionen', other: 'Sonstiges' };
const TR_SERIES = {
  level: { label: 'Stufe', keys: [1, 2, 3], of: i => i.level, name: k => LEVEL[k].name, col: k => `var(--l${k})` },
  kind: { label: 'Art', keys: ['rce', 'mem', 'auth', 'priv', 'other'], of: i => (['rce', 'mem', 'auth', 'priv'].includes(i.k) ? i.k : 'other'), name: k => (k === 'other' ? 'Sonstige' : KIND_SHORT[k]), col: k => ({ rce: 'var(--l1)', mem: 'var(--l2)', auth: '#8e5bd6', priv: 'var(--l3)', other: 'var(--muted)' }[k]) },
  src: { label: 'Herkunft', keys: ['vendor', 'oss'], of: i => (i.src === 'ghsa' ? 'oss' : 'vendor'), name: k => (k === 'oss' ? 'Open-Source-Pakete' : 'Hersteller-Produkte'), col: k => (k === 'oss' ? '#8e5bd6' : 'var(--accent)') },
};
const dayStart = t => { const d = new Date(t); d.setHours(0, 0, 0, 0); return d.getTime(); };
const trBounds = () => { const max = dayStart(Date.now()) + DAY, min = max - 365 * DAY; return { min, max }; };
function trClamp(from, to) {
  const { min, max } = trBounds();
  let span = Math.min(365 * DAY, Math.max(DAY, to - from));
  from = Math.max(min, Math.min(from, max - span));
  return { from, to: from + span };
}
function trBuckets(from, to) {
  const days = (to - from) / DAY;
  const unit = days <= 45 ? 'day' : days <= 200 ? 'week' : 'month';
  const out = [];
  let t = dayStart(from);
  if (unit === 'week') t -= ((new Date(t).getDay() + 6) % 7) * DAY;
  if (unit === 'month') { const d = new Date(t); d.setDate(1); t = d.getTime(); }
  while (t < to) {
    const d = new Date(t);
    const n = unit === 'day' ? dayStart(t + DAY * 1.5) : unit === 'week' ? dayStart(t + DAY * 7.5) : new Date(d.getFullYear(), d.getMonth() + 1, 1).getTime();
    out.push({ a: t, b: n }); t = n;
  }
  return { unit, out };
}
const isoDay = t => { const d = new Date(t); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; };
function trData() {
  const r = state.tr;
  const all = state.trMine ? state.feed.items.filter(isMine) : state.feed.items;
  const fromS = isoDay(r.from), toS = isoDay(r.to - 1);
  const inR = all.filter(i => i.date >= fromS && i.date <= toS);
  const span = r.to - r.from, pf = isoDay(r.from - span), pt = isoDay(r.from - 1);
  // Vergleich nur, wenn der Vorzeitraum vollständig in den Daten (12 Monate) liegt
  const prev = pf >= isoDay(Date.now() - 364 * DAY) ? all.filter(i => i.date >= pf && i.date <= pt).length : 0;
  const br = (state.breaches ?? []).filter(b => b.ad >= fromS && b.ad <= toS && (!state.trMine || bMine(b)));
  return { all, inR, prev, br, fromS, toS };
}
function trChart(d) {
  const r = state.tr, S = TR_SERIES[state.trBy];
  const { unit, out } = trBuckets(r.from, r.to);
  const idx = new Map();
  out.forEach((b, i) => { b.v = Object.fromEntries(S.keys.map(k => [k, 0])); b.n = 0; for (let t = b.a; t < b.b; t += DAY) idx.set(isoDay(t), i); });
  for (const it of d.all) { const i = idx.get(it.date); if (i == null) continue; const k = S.of(it); if (k in out[i].v) { out[i].v[k]++; out[i].n++; } }
  const W = Math.max(300, $('#view')?.clientWidth || 360), H = innerWidth > innerHeight && innerHeight < 560 ? Math.max(150, innerHeight - 205) : Math.round(Math.min(Math.max(innerHeight * 0.32, 190), 420));
  const pl = 34, pr = 6, pt = 10, pb = 26, cw = W - pl - pr, ch = H - pt - pb;
  const maxV = Math.max(1, ...out.map(b => b.n));
  const step = [1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 5000].find(s => maxV / s <= 4) ?? 10000;
  const top = Math.ceil(maxV / step) * step;
  const x = t => pl + ((t - r.from) / (r.to - r.from)) * cw, y = v => pt + ch - (v / top) * ch;
  let g = '';
  for (let v = 0; v <= top; v += step) g += `<line x1="${pl}" x2="${W - pr}" y1="${y(v)}" y2="${y(v)}" class="gl"/><text x="${pl - 5}" y="${y(v) + 4}" text-anchor="end">${v >= 1000 ? (v / 1000) + 'k' : v}</text>`;
  let bars = '';
  const sel = state.trSel;
  out.forEach((b, i) => {
    const x0 = Math.max(pl, x(b.a)), x1 = Math.min(W - pr, x(b.b)), w = Math.max(1, (x1 - x0) * 0.82), xx = x0 + (x1 - x0 - w) / 2;
    if (x1 <= pl || x0 >= W - pr) return;
    let acc = 0;
    for (const k of S.keys) { const v = b.v[k]; if (!v) continue; bars += `<rect x="${xx.toFixed(1)}" y="${y(acc + v).toFixed(1)}" width="${w.toFixed(1)}" height="${(y(acc) - y(acc + v)).toFixed(1)}" fill="${S.col(k)}"${sel != null && sel !== i ? ' opacity=".35"' : ''}/>`; acc += v; }
    bars += `<rect x="${x0.toFixed(1)}" y="${pt}" width="${Math.max(1, x1 - x0).toFixed(1)}" height="${ch}" fill="transparent" data-bi="${i}"/>`;
  });
  // Achse: Beschriftungen ohne Überlappung
  const fmt = unit === 'month' ? t => new Date(t).toLocaleDateString('de-DE', { month: 'short', year: '2-digit' }) : t => new Date(t).toLocaleDateString('de-DE', { day: 'numeric', month: 'numeric' });
  const every = Math.max(1, Math.ceil(out.length / Math.max(2, Math.floor(cw / 58))));
  let ax = '';
  out.forEach((b, i) => { if (i % every) return; const cx = (Math.max(pl, x(b.a)) + Math.min(W - pr, x(b.b))) / 2; if (cx < pl + 10 || cx > W - pr - 10) return; ax += `<text x="${cx}" y="${H - 8}" text-anchor="middle">${fmt(b.a)}</text>`; });
  // Patchdays: 2. Dienstag im Monat (Microsoft, SAP, Adobe), Oracle am 3. Dienstag
  let pd = '';
  const nthTue = (y, m, n) => { const d = new Date(y, m, 1); const off = (2 - d.getDay() + 7) % 7; return new Date(y, m, 1 + off + (n - 1) * 7).getTime(); };
  const f0 = new Date(r.from), marks = [];
  for (let y = f0.getFullYear(), m = f0.getMonth(); new Date(y, m, 1).getTime() < r.to; m++) {
    if (m > 11) { m = 0; y++; }
    marks.push([nthTue(y, m, 2), 'Patchday']);
    marks.push([nthTue(y, m, 3), 'Oracle']); // Oracle seit 2026 monatlich (Critical Security Patch Update)
  }
  const pxPerDay = cw / ((r.to - r.from) / DAY);
  let lastX = -1e9;
  for (const [t, l] of marks.sort((p, q) => p[0] - q[0])) {
    if (t < r.from || t >= r.to) continue;
    const xx = x(t + DAY / 2), label = l === 'Patchday' ? (pxPerDay > 4 ? 'Patchday' : 'PD') : 'Oracle', wLbl = label.length * 5.6 + 8;
    const show = xx - lastX > wLbl && xx + wLbl < W - pr && (pxPerDay > 1.2 || l === 'Patchday');
    pd += `<line x1="${xx}" x2="${xx}" y1="${pt}" y2="${pt + ch}" class="pd${l === 'Oracle' ? ' or' : ''}"/>${show ? `<text x="${xx + 3}" y="${pt + 9}" class="pdt">${label}</text>` : ''}`;
    if (show) lastX = xx;
  }
  state.trOut = out; state.trUnit = unit;
  const legend = S.keys.map(k => `<span><i style="background:${S.col(k)}"></i>${esc(S.name(k))}</span>`).join('');
  return `<svg id="trsvg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="Schwachstellen je ${{ day: 'Tag', week: 'Woche', month: 'Monat' }[unit]}">${g}${bars}${pd}${ax}</svg><div class="legend">${legend}<span><i class="pdl"></i>Patchday (2. Dienstag)</span></div>`;
}
function trTip() {
  const b = state.trOut?.[state.trSel]; if (!b) return `<p class="note">Tippe auf einen Balken für Details. ${TOUCH ? 'Mit zwei Fingern zoomen, mit einem verschieben.' : 'Mausrad zoomt, Ziehen verschiebt.'}</p>`;
  const S = TR_SERIES[state.trBy], unit = state.trUnit;
  const lbl = unit === 'day' ? new Date(b.a).toLocaleDateString('de-DE', { weekday: 'short', day: 'numeric', month: 'long' }) : unit === 'week' ? `Woche ab ${new Date(b.a).toLocaleDateString('de-DE', { day: 'numeric', month: 'long' })}` : new Date(b.a).toLocaleDateString('de-DE', { month: 'long', year: 'numeric' });
  return `<p class="tip"><b>${lbl}: ${b.n} Lücken</b><br>${S.keys.filter(k => b.v[k]).map(k => `<span><i style="background:${S.col(k)}"></i>${esc(S.name(k))} ${b.v[k]}</span>`).join(' ')}</p>`;
}
function hbars(rows, total) {
  const max = Math.max(1, ...rows.map(r => r[1]));
  return rows.length ? `<div class="hb">${rows.map(([l, v, c]) => `<div><span>${esc(l)}</span><b>${v}</b><i style="width:${(v / max * 100).toFixed(1)}%${c ? ';background:' + c : ''}"></i></div>`).join('')}</div>` : '<p class="note">Keine Daten im Zeitraum.</p>';
}
function ttxBox(d) {
  const kev = d.inR.filter(i => i.src === 'kev' && i.pub);
  if (!kev.length) return '';
  const days = kev.map(i => Math.round((new Date(i.date + 'T12:00:00') - new Date(i.pub + 'T12:00:00')) / DAY)).sort((a, b) => a - b);
  const B = [['am selben Tag oder vorher', v => v <= 0, 'var(--l1)'], ['1–7 Tage', v => v >= 1 && v <= 7, 'var(--l1)'], ['8–30 Tage', v => v > 7 && v <= 30, 'var(--l2)'], ['1–3 Monate', v => v > 30 && v <= 91, 'var(--l2)'], ['3–12 Monate', v => v > 91 && v <= 365, 'var(--l3)'], ['älter als 1 Jahr', v => v > 365, 'var(--muted)']];
  const med = days[Math.floor(days.length / 2)], week = days.filter(v => v <= 7).length;
  const medTxt = med <= 0 ? 'am Tag der Veröffentlichung' : med < 60 ? `${med} ${med === 1 ? 'Tag' : 'Tage'}` : med < 730 ? `${Math.round(med / 30.4)} Monate` : `${Math.round(med / 365)} Jahre`;
  return `<section class="box"><h2>Wie schnell werden Lücken angegriffen?</h2>
    <p>Zeit von der Veröffentlichung einer Lücke bis zur Aufnahme in den CISA-Katalog „wird angegriffen“. Median: <b>${medTxt}</b> · ${Math.round(week / days.length * 100)} % innerhalb einer Woche (${days.length} Lücken).</p>
    ${hbars(B.map(([l, f, c]) => [l, days.filter(f).length, c]), days.length)}
    <p class="note">Viele Angriffe treffen alte, nie eingespielte Updates – deshalb lohnt sich auch das Nachholen älterer Updates.</p></section>`;
}
function trBody() {
  const d = trData(), r = state.tr, n = d.inR.length;
  const weeks = Math.max(1, (r.to - r.from) / (7 * DAY));
  const diff = d.prev ? Math.round((n - d.prev) / d.prev * 100) : null;
  const l1 = d.inR.filter(i => i.level === 1).length, xp = d.inR.filter(hasXp).length;
  const tile = (v, l, cls = '') => `<div class="kpi ${cls}"><b>${v}</b><span>${l}</span></div>`;
  const count = f => { const m = new Map(); for (const i of d.inR) { const k = f(i); if (k) m.set(k, (m.get(k) ?? 0) + 1); } return [...m].sort((a, b) => b[1] - a[1]); };
  const vend = count(i => (i.src === 'ghsa' ? 'Open-Source-Pakete' : (i.vendor || '').split(',')[0].trim().replace(/_/g, ' ').replace(/\s+(SE|AG|Inc\.?|Corp\.?|Corporation|Ltd\.?|GmbH|LLC)$/i, '').replace(/\b\w/g, c => c.toUpperCase()).slice(0, 30)));
  const kinds = count(i => KIND_SHORT[i.k] ?? KIND_SHORT.other);
  const wd = Array(7).fill(0); for (const i of d.inR) wd[(new Date(i.date + 'T12:00:00').getDay() + 6) % 7]++;
  const mineP = state.sel.size ? count(i => myProducts(i).map(p => state.prod.get(p)?.name)[0]) : [];
  const pwn = d.br.reduce((s, b) => s + (b.c || 0), 0);
  const rng = `${new Date(r.from).toLocaleDateString('de-DE')} – ${new Date(r.to - 1).toLocaleDateString('de-DE')}`;
  return `<div class="trhead"><b>${rng}</b><span>${Math.round((r.to - r.from) / DAY) === 1 ? '1 Tag' : Math.round((r.to - r.from) / DAY) + ' Tage'} · je ${{ day: 'Tag', week: 'Woche', month: 'Monat' }[trBuckets(r.from, r.to).unit]}</span></div>
    <div id="trc" class="trc">${trChart(d)}</div><div id="trtip">${trTip()}</div>
    <div class="kpis">${tile(n.toLocaleString('de-DE'), 'Lücken')}${tile(diff == null ? '–' : (diff > 0 ? '+' : '') + diff + ' %', 'ggü. Vorzeitraum', diff > 15 ? 'up' : diff < -15 ? 'down' : '')}${tile(Math.round(n / weeks).toLocaleString('de-DE'), 'pro Woche')}${tile(l1, 'Sofort handeln', 'l1')}${tile(xp, 'mit Angriffscode')}${tile(d.br.length, 'Datenlecks' + (pwn ? ` · ${pwn >= 1e6 ? (pwn / 1e6).toLocaleString('de-DE', { maximumFractionDigits: 1 }) + ' Mio.' : pwn.toLocaleString('de-DE')} Konten` : ''))}</div>
    <div class="trgrid">
      ${mineP.length ? `<section class="box"><h2>Deine Produkte</h2>${hbars(mineP.slice(0, 8), n)}</section>` : ''}
      ${ttxBox(d)}
      <section class="box"><h2>Hersteller mit den meisten Lücken</h2>${hbars(vend.slice(0, 8), n)}</section>
      <section class="box"><h2>Was Angreifer damit tun können</h2>${hbars(kinds.slice(0, 8), n)}</section>
      <section class="box"><h2>Veröffentlicht nach Wochentag</h2>${hbars(['Mo', 'Di', 'Mi', 'Do', 'Fr', 'Sa', 'So'].map((l, i) => [l, wd[i], i === 1 ? 'var(--l2)' : '']), n)}<p class="note">Dienstags veröffentlichen u. a. Microsoft, SAP und Adobe ihre Updates („Patchday“).</p></section>
    </div>`;
}
function viewTrend() {
  if (!state.breaches) loadBreaches();
  state.tr ??= trClamp(dayStart(Date.now()) + DAY - 90 * DAY, dayStart(Date.now()) + DAY);
  const r = state.tr, span = Math.round((r.to - r.from) / DAY);
  const rb = (d, l) => `<button class="chip" data-act="trRange" data-v="${d}" aria-pressed="${span === d && r.to === trBounds().max}">${l}</button>`;
  const ch = (act, v, l, on) => `<button class="chip" data-act="${act}" data-v="${v}" aria-pressed="${on}">${l}</button>`;
  return `<div class="trhint">${hint('trend', 'Zoome mit zwei Fingern in die Zeitachse, verschiebe mit einem Finger. Quer gehalten wird das Diagramm größer.')}</div>
    <div class="trctl"><div class="chips">${rb(1, 'Heute')}${rb(7, '7 T')}${rb(30, '30 T')}${rb(90, '90 T')}${rb(365, '12 M')}</div>
    <div class="chips">${ch('trMine', 0, 'Alle', !state.trMine)}${ch('trMine', 1, 'Meine Auswahl', state.trMine)}<span class="chipsep"></span>${Object.entries(TR_SERIES).map(([k, s]) => ch('trBy', k, s.label, state.trBy === k)).join('')}</div></div>
    <div id="trBody">${trBody()}</div>`;
}
function trRedraw(full) {
  const el = $('#trBody'); if (!el) return;
  if (full) el.innerHTML = trBody(); else { $('#trc').innerHTML = trChart(trData()); $('#trtip').innerHTML = trTip(); }
}
let trRaf = 0, trFull = 0;
const trSchedule = full => { trFull ||= full; if (!trRaf) trRaf = requestAnimationFrame(() => { trRaf = 0; trRedraw(trFull); trFull = 0; }); };
// Gesten: ein Finger/Maus verschiebt, zwei Finger zoomen, Mausrad zoomt
const trPtr = new Map(); let trG = null;
const trTimeAt = clientX => { const svg = $('#trsvg'); if (!svg) return null; const b = svg.getBoundingClientRect(), pl = 34, pr = 6; return state.tr.from + Math.min(1, Math.max(0, (clientX - b.left - pl) / (b.width - pl - pr))) * (state.tr.to - state.tr.from); };
document.addEventListener('pointerdown', e => {
  if (tab !== 'trend' || !e.target.closest('#trc')) return;
  trPtr.set(e.pointerId, { x: e.clientX, y: e.clientY });
  const w = $('#trsvg').getBoundingClientRect().width - 40;
  trG = { r0: { ...state.tr }, pts: new Map([...trPtr].map(([k, v]) => [k, { ...v }])), w, moved: false };
});
addEventListener('pointermove', e => {
  if (!trG || !trPtr.has(e.pointerId)) return;
  trPtr.set(e.pointerId, { x: e.clientX, y: e.clientY });
  const p = [...trPtr.values()], p0 = [...trG.pts.values()], span0 = trG.r0.to - trG.r0.from;
  if (p.length >= 2 && p0.length >= 2) {
    const d0 = Math.abs(p0[0].x - p0[1].x) || 1, d1 = Math.abs(p[0].x - p[1].x) || 1;
    const c0 = (p0[0].x + p0[1].x) / 2, c1 = (p[0].x + p[1].x) / 2;
    const span = span0 * d0 / d1, frac = (c0 - $('#trsvg').getBoundingClientRect().left - 34) / trG.w;
    const anchor = trG.r0.from + frac * span0;
    const from = anchor - frac * span - (c1 - c0) / trG.w * span;
    state.tr = trClamp(from, from + span); trG.moved = true; state.trSel = null; trSchedule(false);
  } else if (p.length === 1) {
    const dx = p[0].x - p0[0].x, dy = p[0].y - p0[0].y;
    if (!trG.moved && Math.abs(dx) < 8) return;
    if (!trG.moved && Math.abs(dy) > Math.abs(dx)) { trG = null; return; } // vertikal: Seite scrollen
    trG.moved = true; state.trSel = null;
    const from = trG.r0.from - dx / trG.w * span0;
    state.tr = trClamp(from, from + span0); trSchedule(false);
  }
}, { passive: true });
const trEnd = e => {
  if (!trPtr.has(e.pointerId)) return;
  trPtr.delete(e.pointerId);
  if (trG && !trG.moved && e.type === 'pointerup') { const bi = e.target.closest?.('[data-bi]')?.dataset.bi; state.trSel = bi == null || +bi === state.trSel ? null : +bi; trSchedule(false); }
  else if (trG?.moved && !trPtr.size) trSchedule(true);
  trG = trPtr.size ? { r0: { ...state.tr }, pts: new Map([...trPtr].map(([k, v]) => [k, { ...v }])), w: trG?.w ?? 300, moved: true } : null;
};
addEventListener('pointerup', trEnd); addEventListener('pointercancel', trEnd);
document.addEventListener('wheel', e => {
  if (tab !== 'trend' || !e.target.closest('#trc')) return;
  e.preventDefault();
  const at = trTimeAt(e.clientX), f = Math.exp(e.deltaY * 0.002), r = state.tr;
  const from = at - (at - r.from) * f, to = at + (r.to - at) * f;
  state.tr = trClamp(from, to); state.trSel = null; trSchedule(true);
}, { passive: false });
addEventListener('resize', () => { if (tab === 'trend') trSchedule(true); });

// ---- Routing & Ereignisse -------------------------------------------------------
const tabKey = t => (t === 'apps' || t === 'job' || t === 'acc' ? 'mine' : t);
const segBar = () => { const c = (n) => n ? ` <b>${n}</b>` : ''; return `<nav class="seg" aria-label="Meins"><a href="#apps" class="${tab === 'apps' ? 'on' : ''}">Privat${c(ctxCount('privat') + state.kw.length)}</a><a href="#job" class="${tab === 'job' ? 'on' : ''}">Beruflich${c(ctxCount('beruf'))}</a><a href="#acc" class="${tab === 'acc' ? 'on' : ''}">Konten${c(state.acc.size)}</a></nav>`; };
const VIEWS = { home: viewHome, all: viewAll, apps: () => segBar() + viewApps('privat'), job: () => segBar() + viewApps('beruf'), acc: () => segBar() + viewAcc(), info: viewInfo, trend: viewTrend };
let tab = 'home', sheetReturn = 0;
function render() {
  $('#view').innerHTML = VIEWS[tab]();
  updBadge();
  if (tab === 'home') swipeDemo();
  document.querySelectorAll('.tabs a').forEach(a => a.classList.toggle('on', a.dataset.tab === tabKey(tab)));
  // Kein Zähler an „Meins“: sah wie eine Benachrichtigung aus; die Anzahl steht in der Leiste Privat/Beruflich/Konten
  $('#selCount').hidden = true;
}
const WIDE = matchMedia('(min-width: 1100px)');
function lockBody(on) {
  document.body.style.overflow = on && !WIDE.matches ? 'hidden' : '';
  document.body.classList.toggle('detail-open', on);
  const h = decodeURIComponent(location.hash.slice(1)), k = h.startsWith('d=') || h.startsWith('g=') ? h.slice(2) : '';
  document.querySelectorAll('#view .card.sel').forEach(c => c.classList.remove('sel'));
  if (on && k) document.querySelectorAll('#view .card[data-key]').forEach(c => { if (c.dataset.key === k) c.classList.add('sel'); });
}
function route() {
  if (!state.feed) return; // noch am Laden – load() ruft route() danach auf
  const h = decodeURIComponent(location.hash.slice(1));
  const sheet = $('#sheet');
  let html = null;
  if (h.startsWith('d=')) {
    const it = state.byId.get(h.slice(2));
    if (it && !it._full) { // Details nachladen
      if (sheet.hidden) sheetReturn = scrollY;
      $('#sheetIn').innerHTML = '<button class="back" data-act="back">‹ Zurück</button><p class="empty">Lädt …</p>'; sheet.hidden = false; lockBody(true);
      loadDetail(it).then(() => { if (location.hash.slice(1) === 'd=' + encodeURIComponent(it.id) || decodeURIComponent(location.hash.slice(1)) === 'd=' + it.id) route(); });
      return;
    }
    html = it && detailHtml(it);
  }
  else if (h.startsWith('g=')) html = groupHtml(h.slice(2));
  else if (h.startsWith('s=')) { const x = state.scams?.find(y => y.id === h.slice(2)); if (x) html = scamDetailHtml(x); else if (!state.scams) { loadBreaches(); return; } }
  else if (h.startsWith('b=')) { const b = state.breaches?.find(x => x.n === h.slice(2)); if (b) html = breachDetailHtml(b); else if (!state.breaches) { loadBreaches(); return; } }
  if (html) {
    if (sheet.hidden) sheetReturn = scrollY;
    $('#sheetIn').innerHTML = html; sheet.hidden = false; sheet.scrollTop = 0; lockBody(true);
    return;
  }
  const wasOpen = !sheet.hidden;
  sheet.hidden = true; lockBody(false);
  const t = VIEWS[h] ? h : (h.startsWith('d=') || h.startsWith('g=')) ? tab : 'home';
  if (t !== tab) { delete state.pin_privat; delete state.pin_beruf; delete state.pin_acc; state.appsQ = ''; state.accQ = ''; }
  if (t !== tab || !wasOpen) { tab = t; render(); if (!wasOpen) scrollTo(0, 0); }
  if (wasOpen && !WIDE.matches) scrollTo(0, sheetReturn);
}
function wizFinish() {
  for (const id of state.wiz.pick) { if (id.startsWith('acc:')) state.acc.add(id.slice(4)); else if (state.prod.has(id)) state.sel.add(id); }
  saveSel(); store.set('acc', [...state.acc]); store.set('wizDone', true); state.wiz = null; render(); scrollTo(0, 0);
}
// @pruefung – dieser Abschnitt läuft auch in der Hintergrundprüfung der iPhone-App (mobile/scripts/build-www.mjs)
// Offene „Sofort handeln“-Meldungen der letzten 30 Tage zu deiner Auswahl
function urgentItems() {
  const from = new Date(Date.now() - 30 * DAY).toISOString().slice(0, 10);
  return state.feed.items.filter(i => i.level === 1 && i.date >= from && !i.na && !state.ack.has(i.id) && isMine(i) && verStatus(i) !== 'no');
}
// WordPress-Plugins stehen in einer gemeinsamen Karte und zählen einmal
const urgentCount = list => { const w = list.filter(i => myProducts(i)[0] === 'wpplugins').length; return list.length - (w >= 3 ? w - 1 : 0); };
// @pruefung-ende
function updBadge() {
  const t = document.querySelector('.tabs a[data-tab=home]'); if (!t || !state.feed) return;
  // Anzahl offener „Sofort handeln“-Meldungen (letzte 30 Tage, nicht erledigt) – auch als Zahl am App-Symbol
  const urgent = urgentItems();
  const konten = new Set(myBreaches().filter(b => bLevel(b) === 1 && !state.ack.has('b:' + b.n)).map(b => b.n)).size;
  const n = urgentCount(urgent) + konten;
  NATIVE?.stand({ anzahl: n, konten, ids: urgent.map(i => i.id) });
  let b = t.querySelector('b'); if (!b) { b = document.createElement('b'); t.append(b); }
  b.hidden = !n; b.textContent = n > 99 ? '99+' : n; b.className = 'urgent';
  t.setAttribute('aria-label', n ? `Für mich, ${n} ${n === 1 ? 'Meldung' : 'Meldungen'} zum sofortigen Handeln` : 'Für mich');
  try { n ? navigator.setAppBadge?.(n)?.catch(() => {}) : navigator.clearAppBadge?.()?.catch(() => {}); } catch { /* nicht unterstützt */ }
}
const saveSel = () => { store.set('sel', [...state.sel]); store.set('kw', state.kw); };

document.addEventListener('click', e => {
  const b = e.target.closest('[data-act]'); if (!b) return;
  const act = b.dataset.act;
  if (act === 'back') { history.length > 1 ? history.back() : (location.hash = '#' + tab); return; }
  if (act === 'share') { const it = state.byId.get(decodeURIComponent(location.hash.slice(3))); const d = { title: titleDe(it), text: teaser(it), url: NATIVE ? 'https://squaredp.github.io/it-sicherheitsradar/' + location.hash : location.href }; (NATIVE ? NATIVE.share(d) : navigator.share(d)).catch(() => {}); return; }
  if (act === 'showAck') state.showAck = !state.showAck;
  if (act === 'showNo') state.showNo = !state.showNo;
  if (act === 'homeAll') state.homeAll = !state.homeAll;
  if (act === 'allSort') { state.allSort = b.dataset.v ?? (state.allSort === 'crit' ? 'date' : 'crit'); store.set('allSort', state.allSort); state.all.limit = 40; }
  if (act === 'kind') { state.all.kind = state.all.kind === +b.dataset.v ? 0 : +b.dataset.v; state.all.limit = 40; }
  if (act === 'homeSort') { state.homeSort = b.dataset.v ?? (state.homeSort === 'date' ? 'crit' : 'date'); store.set('homeSort', state.homeSort); }
  if (act === 'expert') { state.expert = !state.expert; store.set('expert', state.expert); }
  if (act === 'hintX') { store.set('hint_' + b.dataset.h, 99); }
  if (act === 'notifAn') { NATIVE.warn.erlauben().then(r => { if (r.erlaubt) store.set('notif', true); return loadNotif(); }).then(() => showToast(`<span>${notifStand() === 'an' ? 'Mitteilungen eingeschaltet' : 'Mitteilungen sind nicht erlaubt'}</span>`, 3000)).catch(() => {}); return; }
  if (act === 'notifAus') { store.set('notif', false); store.set('notifSpaeter', true); showToast('<span>Mitteilungen ausgeschaltet</span>', 3000); }
  if (act === 'notifSpaeter') { store.set('notifSpaeter', true); showToast('<span>Einschalten geht jederzeit unter „Info“</span>', 3000); }
  if (act === 'notifIos') { NATIVE.warn.einstellungen(); return; }
  if (act === 'reload') { location.reload(); return; }
  if (act === 'stats') { store.set('noStats', statsOn()); if (statsOn()) loadStats(); else showToast('<span>Statistik abgeschaltet – wirkt ab dem nächsten Öffnen</span>', 4000); }
  if (act === 'accAdd') { state.acc.add(b.dataset.k); store.set('acc', [...state.acc]); state.accQ = ''; }
  if (act === 'accMore') state.accMore = !state.accMore;
  if (act === 'accDel') { state.acc.delete(b.dataset.k); store.set('acc', [...state.acc]); }
  if (act === 'reload') { location.reload(); return; }
  if (act === 'toHome') { $('#toast').hidden = true; location.hash = '#home'; scrollTo(0, 0); return; }
  if (act === 'seen') { state.lastVisit = new Date().toISOString(); store.set('lastVisit', state.lastVisit); updBadge(); }
  if (act === 'wizPick') { const w = state.wiz; w.pick.has(b.dataset.id) ? w.pick.delete(b.dataset.id) : w.pick.add(b.dataset.id); }
  if (act === 'wizJob') { state.wiz.job = b.dataset.v === '1'; if (!state.wiz.job) state.wiz.step++; }
  if (act === 'wizGo') { state.wiz.step = +b.dataset.v; if (WIZ[state.wiz.step].ask) state.wiz.job = null; }
  if (act === 'wizBack') { state.wiz.step--; if (WIZ[state.wiz.step].ask) state.wiz.job = null; }
  if (act === 'wizNext') { if (state.wiz.step < WIZ.length - 1) state.wiz.step++; else return wizFinish(); }
  if (act === 'wizSkip') { store.set('wizDone', true); location.hash = '#apps'; return; }
  if (act === 'ackProd') { const name = state.prod.get(b.dataset.pid).name.replace(/ \(.*\)$/, ''); bulkAck(prodOpenIds(b.dataset.pid), `{n} Meldungen zu ${name} erledigt`); const y = scrollY; render(); route(); scrollTo(0, y); return; }
  if (act === 'ackAll') {
    const n = ALL_OPEN.length;
    if (!n || !confirm(`${n.toLocaleString('de-DE')} Meldungen (alle mit den aktuellen Filtern) als erledigt markieren?\n\nAngeheftete bleiben offen, neue Meldungen erscheinen weiter. Du kannst es direkt danach rückgängig machen.`)) return;
    bulkAck(ALL_OPEN, '{n} Meldungen als erledigt markiert'); const y = scrollY; render(); scrollTo(0, y); return;
  }
  if (act === 'undo') { undo?.(); undo = null; $('#toast').hidden = true; }
  if (act === 'mark') { e.preventDefault(); e.stopPropagation(); mark(b.dataset.kind, b.dataset.key); const y = scrollY; render(); route(); scrollTo(0, y); return; }
  if (act === 'reset') {
    const what = b.dataset.what;
    if (state.confirm !== what) { state.confirm = what; render(); return; }
    if (what === 'marks') { state.ack.clear(); state.pin.clear(); saveMarks(); }
    if (what === 'sel') { state.sel.clear(); state.kw = []; state.acc.clear(); state.ver = {}; saveSel(); store.set('acc', []); store.set('ver', {}); }
    state.confirm = null; render(); return;
  }
  if (act !== 'reset') state.confirm = null;
  if (act === 'homeMore') state.homeDays = state.homeDays === 30 ? 90 : 365;
  if (act === 'fReset') { Object.assign(state.all, FDEF, { limit: 40 }); }
  if (act === 'allMore') state.all.limit += 40;
  if (act === 'all') { state.all[b.dataset.k] = +b.dataset.v; state.all.limit = 40; }
  if (act === 'ctx') state.appsCtx = b.dataset.v;
  if (act === 'srcSort') { state.srcSort = b.dataset.v; store.set('srcSort', state.srcSort); }
  if (act === 'srcAll') { SRC_OFF.clear(); store.set('srcOff', []); applySources(); }
  if (act === 'scamPick') { state.scamPick.add(b.dataset.k); store.set('scamPick', [...state.scamPick]); showToast('<span>Warnung steht jetzt in „Für mich“</span>', 3000); const y = scrollY; render(); scrollTo(0, y); route(); return; }
  if (act === 'scamAll') { state.scamAll = !state.scamAll; store.set('scamAll', state.scamAll); if (b.closest('#sheet')) { showToast('<span>Alle Betrugswarnungen stehen jetzt in „Für mich“</span>', 3000); const y = scrollY; render(); scrollTo(0, y); route(); return; } }
  if (act === 'addAcc') { state.acc.add(b.dataset.k); store.set('acc', [...state.acc]); showToast(`<span>${esc(bLabel(b.dataset.k))} gehört jetzt zu Meins</span>`, 3000); const y = scrollY; render(); scrollTo(0, y); route(); return; }
  if (act === 'addProd' || act === 'addKw') {
    if (act === 'addProd') { state.sel.add(b.dataset.pid); saveSel(); } else { state.kw.push(b.dataset.k); saveSel(); }
    showToast(`<span>${esc(act === 'addProd' ? state.prod.get(b.dataset.pid).name : '„' + b.dataset.k + '“')} gehört jetzt zu Meins</span>`, 3000);
    const y = scrollY; render(); scrollTo(0, y); route(); return;
  }
  if (act === 'trRange') { const max = trBounds().max; state.tr = trClamp(max - +b.dataset.v * DAY, max); state.trSel = null; }
  if (act === 'trMine') { state.trMine = !!+b.dataset.v; store.set('trMine', state.trMine); }
  if (act === 'trBy') { state.trBy = b.dataset.v; store.set('trBy', state.trBy); state.trSel = null; }
  if (act === 'verOpen') { e.preventDefault(); state.verOpen = state.verOpen === b.dataset.pid ? null : b.dataset.pid; const y = scrollY; render(); scrollTo(0, y); $(`[data-ver="${b.dataset.pid}"]`)?.focus(); return; }
  if (act === 'kwDel') { state.kw.splice(+b.dataset.i, 1); saveSel(); }
  render();
});
document.addEventListener('change', e => {
  if (e.target.dataset?.ver) { saveVer(e.target); return; }
  const f = e.target.dataset?.f;
  if (f) { state.all[f] = +e.target.value; state.all.limit = 40; render(); return; }
  if (e.target.dataset?.opt === 'scamAll') { state.scamAll = e.target.checked; store.set('scamAll', state.scamAll); const y = scrollY; render(); scrollTo(0, y); return; }
  const sk = e.target.dataset?.src;
  if (sk) { e.target.checked ? SRC_OFF.delete(sk) : SRC_OFF.add(sk); store.set('srcOff', [...SRC_OFF]); applySources(); const y = scrollY; render(); scrollTo(0, y); return; }
  const ak = e.target.dataset?.acc;
  if (ak) { e.target.checked ? state.acc.add(ak) : state.acc.delete(ak); store.set('acc', [...state.acc]); const y = scrollY; render(); scrollTo(0, y); return; }
  const pid = e.target.dataset?.pid; if (!pid) return;
  e.target.checked ? state.sel.add(pid) : (state.sel.delete(pid), delete state.ver[pid], store.set('ver', state.ver));
  saveSel();
  const y = scrollY; render(); scrollTo(0, y);
  $('#selCount').hidden = true;
});
let deb;
let verT;
document.addEventListener('toggle', e => { const g = e.target.dataset?.grp; if (!g) return; const was = state.grpOpen.has(g); e.target.open ? state.grpOpen.add(g) : state.grpOpen.delete(g); if (g === 'az-acc' && e.target.open && !was) { const y = scrollY; render(); scrollTo(0, y); } }, true);
const saveVer = el => { clearTimeout(verT); const v = el.value.trim(), id = el.dataset.ver; if (v) state.ver[id] = v; else delete state.ver[id]; store.set('ver', state.ver); };
document.addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.dataset?.ver) { e.preventDefault(); saveVer(e.target); state.verOpen = null; const y = scrollY; render(); scrollTo(0, y); } });
document.addEventListener('input', e => {
  const vp = e.target.dataset?.ver;
  if (vp) { clearTimeout(verT); verT = setTimeout(() => { const v = e.target.value.trim(); if (v) state.ver[vp] = v; else delete state.ver[vp]; store.set('ver', state.ver); }, 300); return; }
  if (e.target.id === 'accq') { clearTimeout(deb); deb = setTimeout(() => { state.accQ = e.target.value; render(); const el = $('#accq'); el.focus(); el.setSelectionRange(el.value.length, el.value.length); }, 250); return; }
  if (e.target.id !== 'q' && e.target.id !== 'aq') return;
  const id = e.target.id; clearTimeout(deb);
  deb = setTimeout(() => {
    if (id === 'q') { state.all.q = e.target.value; state.all.limit = 40; } else state.appsQ = e.target.value;
    render();
    const el = $('#' + id); el.focus(); el.setSelectionRange(el.value.length, el.value.length);
  }, 250);
});
document.addEventListener('submit', e => {
  if (e.target.id === 'pwForm') { e.preventDefault(); const el = $('#pwIn'); const v = el.value; el.value = ''; if (v) checkPw(v); return; }
  if (e.target.id !== 'kwForm') return;
  e.preventDefault();
  const v = $('#kwIn').value.trim();
  if (v.length >= 3 && !state.kw.some(k => k.toLowerCase() === v.toLowerCase())) { state.kw.push(v); saveSel(); }
  render();
});
// Erneuter Tipp auf den aktiven Tab bzw. Tipp aufs Logo: nach oben
document.addEventListener('click', e => {
  const a = e.target.closest('.tabs a, .brand');
  if (!a) return;
  const t = a.dataset.tab || 'home';
  const sheetOpen = !$('#sheet').hidden;
  if (t === tabKey(tab) && !sheetOpen) { e.preventDefault(); scrollTo({ top: 0, behavior: 'smooth' }); }
  else if (t === tabKey(tab) && sheetOpen) { e.preventDefault(); location.hash = '#' + tab; }
  else if (a.classList.contains('brand')) { e.preventDefault(); location.hash = '#home'; }
});
// Tastatur: E = erledigt, P = anheften (geöffnete oder fokussierte Meldung), J/K = nächste/vorige Karte,
// Esc = Detail schließen, / = Suche
document.addEventListener('keydown', e => {
  if (e.metaKey || e.ctrlKey || e.altKey) return;
  const t = e.target;
  if (t.matches?.('[role=button][data-act]') && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); t.click(); return; }
  if (t.closest?.('input, select, textarea')) { if (e.key === 'Escape') t.blur(); return; }
  const sheetOpen = !$('#sheet').hidden;
  const h = decodeURIComponent(location.hash.slice(1));
  const cardKey = t.closest?.('.card[data-key]')?.dataset.key ?? (sheetOpen && (h.startsWith('d=') || h.startsWith('g=')) ? h.slice(2) : sheetOpen && h.startsWith('b=') ? 'b:' + h.slice(2) : sheetOpen && h.startsWith('s=') ? 's:' + h.slice(2) : null);
  const k = e.key.toLowerCase();
  if (k === 'escape' && sheetOpen) { location.hash = '#' + tab; return; }
  if ((k === 'e' || k === 'p') && cardKey) {
    e.preventDefault();
    const focused = t.closest?.('.card[data-key]') ? cardKey : null;
    mark(k === 'e' ? 'ack' : 'pin', cardKey); const y = scrollY; render(); route(); scrollTo(0, y);
    if (focused) [...document.querySelectorAll('#view .card[data-key]')].find(c => c.dataset.key === focused)?.focus();
    return;
  }
  if (k === 'j' || k === 'k') {
    const cards = [...document.querySelectorAll('#view .card[data-key]')];
    if (!cards.length) return;
    const i = cards.indexOf(t.closest?.('.card'));
    const n = cards[Math.max(0, Math.min(cards.length - 1, i < 0 ? 0 : i + (k === 'j' ? 1 : -1)))];
    n.focus(); n.scrollIntoView({ block: 'nearest' }); e.preventDefault(); return;
  }
  if (k === '/') { e.preventDefault(); if (tab !== 'all') location.hash = '#all'; setTimeout(() => $('#q')?.focus(), 50); }
});
addEventListener('hashchange', route);

// ---- Start -----------------------------------------------------------------
const RAW = 'https://raw.githubusercontent.com/SquaredP/it-sicherheitsradar/data/';
const DATA_BASE = NATIVE || /github\.io$/.test(location.hostname) || new URLSearchParams(location.search).has('raw') ? RAW : 'data/';
// Daten werden zusätzlich im Browser-Cache abgelegt: der nächste Start zeigt sofort den letzten Stand und aktualisiert dann im Hintergrund
const DCACHE = 'sr-data-1';
const getJ = async (u, strict) => {
  let r; try { r = await fetch(u, { cache: 'no-cache' }); } catch (e) { const c = !strict && await cachedJ(u); if (c) return c; throw e; } // ohne Netz: letzter Stand
  if (!r.ok) throw new Error(u + ' ' + r.status);
  if (self.caches) { const copy = r.clone(); caches.open(DCACHE).then(c => c.put(u, copy)).catch(() => {}); }
  return r.json();
};
var cachedJ = async u => { try { const r = self.caches && await (await caches.open(DCACHE)).match(u); return r ? await r.json() : null; } catch { return null; } };
const shardOf = id => { let h = 0; for (const c of id) h = (h * 31 + c.charCodeAt(0)) >>> 0; return String(h % 64).padStart(2, '0'); };
const shardCache = new Map();
async function loadDetail(it) {
  const k = shardOf(it.id);
  if (!shardCache.has(k)) shardCache.set(k, getJ(DATA_BASE + `d/${k}.json`).catch(() => ({})));
  const d = (await shardCache.get(k))[it.id];
  Object.assign(it, { desc: '', links: [], cwes: [], ...(d ?? {}), _full: true });
}
// Weitere Teile (ältere Meldungen, Open-Source-Pakete) im Hintergrund einmischen
function mergeItems(list) {
  let n = 0;
  for (const i of list) { if (!state.byId.has(i.id)) { state.allItems.push(i); state.byId.set(i.id, i); n++; } }
  if (!n) return;
  state.allItems.sort((a, b) => b.date.localeCompare(a.date) || a.level - b.level); applySources();
  if ($('#sheet').hidden) { const y = scrollY; render(); scrollTo(0, y); } else route();
}
// Ältere Meldungen (61 Tage bis 12 Monate) – nur neu holen, wenn sich der Stand geändert hat
async function loadOld(meta) {
  if (!meta.oldHash) return state.oldItems ?? [];
  if (state.oldHash === meta.oldHash && state.oldItems) return state.oldItems;
  const c = store.get('oldHash', null) === meta.oldHash ? await cachedJ(DATA_BASE + 'feed-old.json') : null;
  const d = c ?? await getJ(DATA_BASE + 'feed-old.json');
  state.oldItems = d.items; state.oldHash = meta.oldHash; store.set('oldHash', meta.oldHash);
  return d.items;
}
let fromCache = false;
async function load() {
  const get = async u => { const r = await fetch(u, { cache: 'no-cache' }); if (!r.ok) throw new Error(u + ' ' + r.status); return r.json(); };
  try {
    const cached = await cachedJ(DATA_BASE + 'feed.json'); fromCache = !!cached;
    [state.feed, state.catalog] = await Promise.all([cached ?? getJ(DATA_BASE + 'feed.json'), get('data/catalog.json')]);
    for (const i of state.feed.items) if (i.desc !== undefined) i._full = true; // alter Gesamt-Feed (lokal)
    state.allItems = state.feed.items; applySources();
  } catch (err) {
    $('#view').innerHTML = `<section class="hero l2">${ALERT}<div><h1>Daten konnten nicht geladen werden</h1><p>Bitte prüfe deine Internetverbindung und versuche es erneut.</p><button class="btn" data-act="reload">Erneut versuchen</button></div></section>`;
    return;
  }
  state.byId = new Map(state.feed.items.map(i => [i.id, i]));
  state.prod = new Map(state.catalog.products.map(p => [p.id, p]));
  state.prodRx = new Map(state.catalog.products.map(p => [p.id, p.m.filter(r => r.p).map(r => { try { return new RegExp(r.p, 'i'); } catch { return null; } }).filter(Boolean)]));
  if (state.sel.has('azure') && !store.get('migEntra', false)) { state.sel.add('entra'); store.set('migEntra', true); saveSel(); }
  if (state.sel.has('wordpress') && !store.get('migWp', false)) { state.sel.add('wpplugins'); store.set('migWp', true); saveSel(); }
  state.sel = new Set([...state.sel].filter(p => state.prod.has(p)));
  setStand();
  route();
  store.set('lastVisit', new Date().toISOString());
  // Ältere Meldungen und Open-Source-Pakete im Hintergrund nachladen
  loadOld(state.feed.meta).then(mergeItems).catch(() => {})
    .finally(async () => { const c = fromCache && await cachedJ(DATA_BASE + 'feed-dev.json'); (c ? Promise.resolve(c) : getJ(DATA_BASE + 'feed-dev.json')).then(dev => mergeItems(dev.items)).catch(() => {})
      .finally(() => { if (fromCache) checkData().catch(() => {}); }); });
  autoRefresh();
  loadBreaches();
  if (NATIVE) { loadNotif(); NATIVE.bereit(openTarget); document.addEventListener('visibilitychange', () => { if (!document.hidden) loadNotif(); }); }
}

// ---- Anonyme Statistik (Cloudflare Web Analytics, ohne Cookies) ------------------
// Token aus dem Cloudflare-Dashboard (Web Analytics → Site hinzufügen). Leer = aus.
let cfStatus = 'aus';
const CF_TOKEN = 'be131d4e5c2b41a2ba36a66d88db312d';
const statsOn = () => !store.get('noStats', false) && navigator.doNotTrack !== '1' && navigator.globalPrivacyControl !== true;
function loadStats() {
  if (!CF_TOKEN || !/github\.io$/.test(location.hostname) || document.getElementById('cfwa')) return;
  const sc = document.createElement('script');
  sc.id = 'cfwa'; sc.defer = true; sc.src = 'https://static.cloudflareinsights.com/beacon.min.js';
  sc.setAttribute('data-cf-beacon', JSON.stringify({ token: CF_TOKEN, spa: true }));
  sc.onload = () => { cfStatus = 'aktiv'; }; sc.onerror = () => { cfStatus = 'blockiert'; };
  cfStatus = 'lädt'; document.head.append(sc);
}
if (statsOn()) loadStats();

// ---- Nach unten ziehen = neu laden ----------------------------------------------
// Im Browser übernimmt das der Browser selbst (lädt die Seite neu). Als Homescreen-App
// (ohne eigene Geste) holen wir die Daten frisch und zeigen den Fortschritt oben an.
const STANDALONE = matchMedia('(display-mode: standalone)').matches || navigator.standalone === true || !!NATIVE;
async function pullRefresh() {
  const ptr = $('#ptr'); ptr.classList.add('spin');
  let n = -1;
  try { await checkApp(); if (appUpdate) { location.reload(); return; } n = await checkData(); state._bLoading = null; state.breaches = null; loadBreaches(); } catch { n = -2; }
  ptr.classList.remove('spin', 'show'); ptr.style.transform = '';
  if (n === -2) showToast('<span>Keine Verbindung – bitte später erneut versuchen</span>', 4000);
  else if (n <= 0) showToast(`<span>Alles aktuell · ${$('#stand').textContent}</span>`, 3000);
}
if (STANDALONE || new URLSearchParams(location.search).has('ptr')) {
  let y0 = null, pull = 0;
  addEventListener('touchstart', e => { y0 = scrollY <= 0 && $('#sheet').hidden && !$('#ptr').classList.contains('spin') ? e.touches[0].clientY : null; pull = 0; }, { passive: true });
  addEventListener('touchmove', e => {
    if (y0 === null) return;
    pull = Math.max(0, Math.min(110, (e.touches[0].clientY - y0) * 0.55));
    const ptr = $('#ptr'); ptr.classList.toggle('show', pull > 8); ptr.classList.toggle('ready', pull >= 64);
    ptr.style.transform = `translateY(${pull}px) rotate(${pull * 3}deg)`;
  }, { passive: true });
  addEventListener('touchend', () => {
    if (y0 === null) return; y0 = null;
    const ptr = $('#ptr');
    if (pull >= 64) { ptr.style.transform = 'translateY(64px)'; pullRefresh(); }
    else { ptr.classList.remove('show', 'ready'); ptr.style.transform = ''; }
  });
}

// ---- Automatische Aktualisierung ------------------------------------------------
function setStand() {
  const gen = new Date(state.feed.meta.generated), age = (Date.now() - gen) / 3600000;
  $('#stand').textContent = 'Stand ' + gen.toLocaleString('de-DE', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }) + (age > 6 ? ' · evtl. veraltet' : '');
}
function showToast(html, ms = 6000) {
  const t = $('#toast'); t.innerHTML = html; t.hidden = false;
  clearTimeout(toastT); toastT = setTimeout(() => { t.hidden = true; undo = null; }, ms);
}
let lastCheck = Date.now(), lastInput = Date.now(), appTag = null, appUpdate = false, checking = false;
['pointerdown', 'keydown', 'scroll', 'input'].forEach(ev => addEventListener(ev, () => { lastInput = Date.now(); }, { passive: true }));
const idle = () => $('#sheet').hidden && !document.activeElement?.closest?.('input, select, textarea') && Date.now() - lastInput > 60000;

async function checkApp() { // neue App-Version auf GitHub Pages?
  if (NATIVE) return; // die App wird über den Store aktualisiert
  try {
    const r = await fetch('./', { method: 'HEAD', cache: 'no-cache' });
    const tag = r.headers.get('etag') || r.headers.get('last-modified');
    if (!tag) return;
    if (appTag && tag !== appTag) appUpdate = true;
    appTag ??= tag;
  } catch { /* offline */ }
}
async function checkData() {
  const f = await getJ(DATA_BASE + 'feed.json', true);
  if (f.meta.generated <= state.feed.meta.generated) return -1;
  const dev = await getJ(DATA_BASE + 'feed-dev.json').catch(() => ({ items: state.allItems.filter(i => i.src === 'ghsa') }));
  const known = new Set(state.allItems.map(i => i.id));
  const old = await loadOld(f.meta).catch(() => state.allItems.filter(i => i.date < (f.meta.oldFrom ?? '') && i.src !== 'ghsa'));
  const items = [...f.items, ...old, ...dev.items].sort((a, b) => b.date.localeCompare(a.date) || a.level - b.level);
  state.feed = { meta: f.meta, items }; state.allItems = items; applySources();
  state.byId = new Map(items.map(i => [i.id, i]));
  shardCache.clear();
  const fresh = items.filter(i => !known.has(i.id) && isMine(i) && !state.ack.has(i.id)).length;
  setStand();
  const y = scrollY; render(); scrollTo(0, y); lockBody(!$('#sheet').hidden);
  if (fresh) showToast(`<span>${fresh} neue ${fresh === 1 ? 'Meldung' : 'Meldungen'} für dich</span><button data-act="toHome">Ansehen</button>`, 8000);
  return fresh;
}
async function refresh() {
  if (checking) return; checking = true; lastCheck = Date.now();
  try {
    await checkApp();
    if (appUpdate && (document.hidden || idle())) { location.reload(); return; }
    if (appUpdate) showToast('<span>Neue Version der App verfügbar</span><button data-act="reload">Neu laden</button>', 15000);
    await checkData();
  } catch { /* offline – nächster Versuch später */ }
  finally { checking = false; }
}
function autoRefresh() {
  checkApp();
  setInterval(() => { if (!document.hidden) refresh(); }, 5 * 60000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden && Date.now() - lastCheck > 60000) refresh(); });
  addEventListener('online', refresh);
  setInterval(setStand, 60000);
}
load();
// Schneller Start bei späteren Aufrufen: App-Dateien aus dem Speicher (siehe sw.js)
if (!NATIVE && 'serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) addEventListener('load', () => navigator.serviceWorker.register('sw.js').catch(() => {}));
