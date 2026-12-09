/* IT-Sicherheitsradar – Prototyp. Reines Frontend, liest data/feed.json und data/catalog.json. */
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
const store = {
  get(k, fb) { try { const v = localStorage.getItem('sr.' + k); return v == null ? fb : JSON.parse(v); } catch { return fb; } },
  set(k, v) { try { localStorage.setItem('sr.' + k, JSON.stringify(v)); } catch { /* privater Modus */ } },
};
const state = {
  feed: null, catalog: null, byId: new Map(), prod: new Map(),
  sel: new Set(store.get('sel', [])),
  kw: store.get('kw', []),
  lastVisit: store.get('lastVisit', null),
  all: { level: 0, days: 30, q: '', limit: 40, st: 0 },
  homeDays: 30, appsCtx: 'alle', appsQ: '',
  ack: new Set(store.get('ack', []).filter(k => !k.includes('|'))), pin: new Set(store.get('pin', []).filter(k => !k.includes('|'))), showAck: false, confirm: null,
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
function displayName(it) {
  let v = it.vendor || '', p = (it.product || '').replace(/^multiple products$/i, 'mehrere Produkte');
  if (v && p.toLowerCase().startsWith(v.toLowerCase())) v = '';
  const n = [v, p].filter(Boolean).join(' ');
  return n || it.title || it.id;
}
const titleDe = it => `${displayName(it)}: ${it.level === 1 ? 'Sicherheitslücke wird aktiv angegriffen' : it.level === 2 ? 'kritische Sicherheitslücke' : 'schwere Sicherheitslücke'}`;
const teaser = it => it.level === 1
  ? (it.ransomware ? 'Wird für Erpressungs-Angriffe (Ransomware) genutzt. ' : 'Angreifer nutzen diese Lücke bereits aus. ') + EFFECT[effectKind(it)]
  : EFFECT[effectKind(it)];

// ---- Angriffswahrscheinlichkeit (EPSS) ---------------------------------------
function risk(it) {
  if (it.epss == null) return null;
  const p = it.epss;
  const lvl = p >= 0.5 ? ['sehr hoch', 4] : p >= 0.1 ? ['hoch', 3] : p >= 0.01 ? ['erhöht', 2] : ['gering', 1];
  const pct = p >= 0.1 ? Math.round(p * 100) + ' %' : p >= 0.01 ? (Math.round(p * 1000) / 10).toLocaleString('de-DE') + ' %' : 'unter 1 %';
  return { word: lvl[0], n: lvl[1], pct, top: Math.max(1, Math.round((1 - (it.epssPct ?? 0)) * 100)) };
}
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
const kwHit = it => {
  if (!state.kw.length) return null;
  const h = `${it.vendor} ${it.product} ${it.title} ${it.desc}`.toLowerCase();
  return state.kw.find(k => h.includes(k.toLowerCase())) || null;
};
const myProducts = it => it.products.filter(p => state.sel.has(p));
const isMine = it => myProducts(it).length > 0 || !!kwHit(it);
const isNew = it => state.lastVisit && it.seen > state.lastVisit;

/** Fasst viele gleichartige Lücken eines Tages (z. B. Patchday) zu einer Sammelmeldung zusammen.
 *  Markierungen (erledigt/angeheftet) gelten immer für einzelne Lücken; eine Sammelmeldung
 *  ist erledigt, wenn alle ihre Lücken erledigt sind. REG merkt sich, welche Lücken zu welcher Karte gehören. */
const REG = new Map();
const idsOf = key => REG.get(key) ?? (state.byId.has(key) ? [key] : []);
const allIn = (set, ids) => ids.length > 0 && ids.every(i => set.has(i));
function entries(items, mineOnly, prefix = mineOnly ? 'm' : 'a') {
  const out = [], groups = new Map();
  for (const it of items) {
    if (it.level === 1) { out.push({ t: 'one', it, date: it.date, level: 1 }); continue; }
    const pid = (mineOnly ? myProducts(it)[0] : it.products[0]) || null;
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
function cardHtml(e) {
  if (e.t === 'grp') {
    const crit = e.items.filter(i => i.level === 2).length, hot = e.items.filter(i => i.epss >= 0.1).length;
    const ids = e.items.map(i => i.id);
    return `<a class="card l-${e.level}${allIn(state.pin, ids) ? ' pinned' : ''}${allIn(state.ack, ids) ? ' done' : ''}" data-key="${esc(e.key)}" href="#g=${encodeURIComponent(e.key)}">
      <div class="meta"><span class="badge">${LEVEL[e.level].name}</span><span>${dateDe(e.date)}</span>${e.items.some(isNew) ? '<span class="new">Neu</span>' : ''}</div>
      <h3>${esc(grpName(e))}: ${e.items.length} neue Sicherheitslücken</h3>
      <p>${crit ? `Davon ${crit} dringend. ` : ''}${hot ? `${hot} mit hohem Angriffsrisiko. ` : ''}Mit einem aktuellen Update sind in der Regel alle auf einmal behoben.</p></a>`;
  }
  const it = e.it;
  return `<a class="card l-${it.level}${state.pin.has(it.id) ? ' pinned' : ''}${state.ack.has(it.id) ? ' done' : ''}" data-key="${esc(it.id)}" href="#d=${encodeURIComponent(it.id)}">
    <div class="meta"><span class="badge">${LEVEL[it.level].name}</span><span>${dateDe(it.date)}</span>${isNew(it) ? '<span class="new">Neu</span>' : ''}${it.level > 1 ? riskChip(it) : ''}</div>
    <h3>${esc(titleDe(it))}</h3><p>${esc(teaser(it))}</p>${tagsHtml(it)}</a>`;
}
const SHIELD = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5 4 5.6v5.9c0 4.7 3.2 8.6 8 10 4.8-1.4 8-5.3 8-10V5.6z"/><path d="m8.6 12 2.4 2.4 4.4-4.8"/></svg>';
const ALERT = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.5 2.8 19.5h18.4z"/><path d="M12 10v4.5M12 17v.2"/></svg>';

// ---- Ansichten ----------------------------------------------------------------
function viewHome() {
  const nSel = state.sel.size + state.kw.length;
  if (!nSel) {
    const hot = state.feed.items.filter(i => i.level === 1).slice(0, 5);
    return `<section class="hero setup">${SHIELD}<div><h1>Was nutzt du?</h1>
      <p>Wähle deine Geräte, Apps und Systeme aus. Dann zeigen wir dir nur die Warnungen, die dich wirklich betreffen – in verständlicher Sprache.</p>
      <a class="btn" href="#apps">Auswahl einrichten</a></div></section>
      <div class="sec"><h2>Aktuell angegriffen</h2><span>weltweit</span></div>${hot.map(it => cardHtml({ t: 'one', it })).join('')}
      <a class="btn ghost wide" href="#all">Alle Meldungen ansehen</a>`;
  }
  const from = new Date(Date.now() - state.homeDays * DAY).toISOString().slice(0, 10);
  const mineAll = state.feed.items.filter(isMine);
  const mine = mineAll.filter(i => i.date >= from);
  const open = mine.filter(i => !state.ack.has(i.id));
  const openItems = open.filter(i => !state.pin.has(i.id));
  const pinnedItems = mineAll.filter(i => state.pin.has(i.id));
  const ackedItems = mine.filter(i => state.ack.has(i.id) && !state.pin.has(i.id));
  const n1 = open.filter(i => i.level === 1 && daysAgo(i.date) <= 14).length;
  const n2 = open.filter(i => i.level === 2 && daysAgo(i.date) <= 14).length;
  const hero = n1
    ? `<section class="hero l1">${ALERT}<div><h1>${n1} ${n1 === 1 ? 'Lücke in deinen Produkten wird' : 'Lücken in deinen Produkten werden'} aktiv angegriffen</h1><p>Aus den letzten 14 Tagen. Bitte prüfe die Meldungen und installiere die Updates.</p></div></section>`
    : n2
      ? `<section class="hero l2">${ALERT}<div><h1>${n2} kritische ${n2 === 1 ? 'Lücke' : 'Lücken'} in deinen Produkten</h1><p>Noch keine Angriffe bekannt. Bitte aktualisiere zeitnah.</p></div></section>`
      : `<section class="hero">${SHIELD}<div><h1>Alles ruhig</h1><p>Für deine Auswahl gibt es in den letzten 14 Tagen keine dringenden Warnungen.</p></div></section>`;
  const urgent = e => (e.level === 1 && daysAgo(e.date) <= 14 ? 0 : 1);
  const list = entries(openItems, true, 'm').sort((a, b) => urgent(a) - urgent(b));
  const pinned = entries(pinnedItems, true, 'p');
  const acked = entries(ackedItems, true, 'd');
  const more = mineAll.length > mine.length && state.homeDays < 365;
  return `${hero}${pinned.length ? `<div class="sec"><h2>Angeheftet</h2><span>${pinned.length}</span></div>${pinned.map(cardHtml).join('')}` : ''}
    ${state.ack.size + state.pin.size ? "" : `<p class="swipehint">Tipp: Nach links wischen = erledigt, nach rechts = anheften.</p>`}
    <div class="sec"><h2>Meldungen für dich</h2><span>letzte ${state.homeDays === 365 ? '12 Monate' : state.homeDays + ' Tage'}</span></div>
    ${list.length ? list.map(cardHtml).join('') : '<p class="empty">Keine Meldungen in diesem Zeitraum.</p>'}
    ${more ? '<button class="btn ghost wide" data-act="homeMore">Ältere Meldungen anzeigen</button>' : ''}
    ${acked.length ? `<button class="btn ghost wide" data-act="showAck">${state.showAck ? 'Erledigte ausblenden' : `${acked.length} erledigte anzeigen`}</button>${state.showAck ? `<div class="acked">${acked.map(cardHtml).join('')}</div>` : ''}` : ''}`;
}

function viewAll() {
  const a = state.all, q = a.q.trim().toLowerCase();
  const from = a.days ? new Date(Date.now() - a.days * DAY).toISOString().slice(0, 10) : '';
  const stOk = i => a.st === 0 || (a.st === 1 && !state.ack.has(i.id)) || (a.st === 2 && state.pin.has(i.id)) || (a.st === 3 && state.ack.has(i.id));
  const items = state.feed.items.filter(i => (!a.level || i.level === a.level) && i.date >= from && stOk(i) &&
    (!q || `${i.id} ${i.vendor} ${i.product} ${i.title}`.toLowerCase().includes(q)));
  const list = entries(items, false, 'a' + a.st);
  const chip = (k, v, label) => `<button class="chip" data-act="all" data-k="${k}" data-v="${v}" aria-pressed="${a[k] === v}">${label}</button>`;
  return `<input class="search" id="q" type="search" placeholder="Produkt, Hersteller oder CVE-Nummer suchen" value="${esc(a.q)}" aria-label="Meldungen durchsuchen">
    <div class="chips">${chip('level', 0, 'Alle Stufen')}${chip('level', 1, 'Sofort handeln')}${chip('level', 2, 'Zeitnah aktualisieren')}${chip('level', 3, 'Im Blick behalten')}</div>
    <div class="chips">${chip('days', 7, '7 Tage')}${chip('days', 30, '30 Tage')}${chip('days', 90, '90 Tage')}${chip('days', 0, '12 Monate')}</div>
    <div class="chips">${chip('st', 0, 'Alle')}${chip('st', 1, 'Offen')}${chip('st', 2, `📌 Angeheftet (${state.pin.size})`)}${chip('st', 3, `✓ Erledigt (${state.ack.size})`)}</div>
    <div class="sec"><h2>${list.length} ${list.length === 1 ? 'Meldung' : 'Meldungen'}</h2><span>${items.length} Lücken</span></div>
    <div id="list">${list.slice(0, a.limit).map(cardHtml).join('') || '<p class="empty">Nichts gefunden.</p>'}</div>
    ${list.length > a.limit ? '<button class="btn ghost wide" data-act="allMore">Mehr laden</button>' : ''}`;
}

function viewApps() {
  const q = state.appsQ.trim().toLowerCase(), ctx = state.appsCtx;
  const chip = (v, label) => `<button class="chip" data-act="ctx" data-v="${v}" aria-pressed="${ctx === v}">${label}</button>`;
  const groups = state.catalog.groups.map(g => {
    const rows = state.catalog.products.filter(p => p.g === g.id && (!q || p.name.toLowerCase().includes(q)) &&
      (ctx === 'alle' || p.ctx === 'beide' || p.ctx === ctx || state.sel.has(p.id)));
    return rows.length ? `<section class="grp"><h3>${esc(g.name)}</h3>${rows.map(p =>
      `<label class="row"><span>${esc(p.name)}</span><input type="checkbox" data-pid="${p.id}" ${state.sel.has(p.id) ? 'checked' : ''}></label>`).join('')}</section>` : '';
  }).join('');
  return `<p class="hint">Schalte ein, was du nutzt oder betreust. Die Auswahl bleibt nur auf diesem Gerät gespeichert.</p>
    <input class="search" id="aq" type="search" placeholder="Produkt suchen" value="${esc(state.appsQ)}" aria-label="Produkte durchsuchen">
    <div class="chips">${chip('alle', 'Alle')}${chip('privat', 'Privat')}${chip('beruf', 'Beruflich')}</div>
    ${groups || '<p class="empty">Kein Produkt gefunden – füge es unten als eigenen Begriff hinzu.</p>'}
    <section class="grp"><h3>Eigene Begriffe</h3>
      <p class="hint" style="padding:0 14px;margin-bottom:10px">Dein Produkt fehlt? Füge den Namen hinzu, wir durchsuchen alle Meldungen danach.</p>
      <form class="kw" id="kwForm"><input class="search" id="kwIn" placeholder="z. B. Bitwarden" maxlength="40" aria-label="Eigener Begriff"><button class="btn">Hinzufügen</button></form>
      <div class="kwl">${state.kw.map((k, i) => `<button data-act="kwDel" data-i="${i}" aria-label="${esc(k)} entfernen">${esc(k)} ✕</button>`).join('')}</div>
    </section>`;
}

const REPO = 'https://github.com/SquaredP/it-sicherheitsradar';
const CHANGELOG = [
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
        <div class="l-1"><span class="badge">Sofort handeln</span><span>Die Lücke wird nachweislich bereits von Angreifern ausgenutzt.</span></div>
        <div class="l-2"><span class="badge">Zeitnah aktualisieren</span><span>Kritische Lücke (Schweregrad 9–10 von 10) oder hohes Angriffsrisiko (ab 10 %), Angriffe bisher nicht bestätigt.</span></div>
        <div class="l-3"><span class="badge">Im Blick behalten</span><span>Schwere Lücke (7–8,9) in einem Produkt aus dem Katalog. Bei wichtigen Unternehmensplattformen (z. B. ServiceNow, SAP, VMware, Fortinet) auch mittlere Lücken.</span></div>
      </div>
      <p style="margin-top:12px"><b>Angriffsrisiko:</b> Wie wahrscheinlich eine Lücke in den nächsten 30 Tagen angegriffen wird, schätzt das Prognosemodell EPSS täglich neu – von „gering“ (unter 1 %) über „erhöht“ und „hoch“ (ab 10 %) bis „sehr hoch“ (ab 50 %).</p></section>
    <section class="box"><h2>Wie verlässlich ist das?</h2>
      <p>Die verständlichen Erklärungen werden automatisch aus den technischen Angaben abgeleitet und sind bewusst vereinfacht. Die Zuordnung zu deinen Produkten erfolgt über Hersteller- und Produktnamen und kann daneben liegen. Ob deine Version betroffen ist, steht in den Hinweisen des Herstellers – die sind immer maßgeblich.</p>
      <p>Die Daten werden etwa alle 30 Minuten abgeglichen. Es gibt keine Gewähr auf Vollständigkeit oder Aktualität; die App ersetzt keine professionelle Sicherheitsüberwachung.</p></section>
    <section class="box"><h2>Datenquellen</h2>
      <ul>
        <li>${ext('CISA KEV-Katalog', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog')}: aktiv ausgenutzte Lücken (CC0 1.0). Keine Billigung durch CISA oder DHS.</li>
        <li>${ext('CVE-Programm', 'https://www.cve.org/')}: neue Lücken und Schweregrad. CVE® ist eine Marke der MITRE Corporation; Nutzung gemäß den ${ext('CVE Terms of Use', 'https://www.cve.org/Legal/TermsOfUse')}.</li>
        <li>${ext('FIRST EPSS', 'https://www.first.org/epss')}: Angriffsrisiko. See EPSS at https://www.first.org/epss.</li>
        <li>${ext('NVD', 'https://nvd.nist.gov/')}: Abgleich von CVE-Nummern für ältere Herstellermeldungen. This product uses the NVD API but is not endorsed or certified by the NVD.</li>
        <li>${ext('ServiceNow', 'https://support.servicenow.com/')}: Lücken aus der CVE-Liste; Support-Artikel werden nur verlinkt.</li>
        <li>${ext('BSI / CERT-Bund', 'https://wid.cert-bund.de/')}: nur Verweise auf deutsche Sicherheitsmeldungen und deren Risikostufe. Die Texte selbst werden nicht übernommen.</li>
      </ul></section>
    <section class="box"><h2>Datenschutz</h2>
      <p>Kein Konto, keine Cookies, keine Werbung, keine Statistik und kein Tracking. Es gibt keinen eigenen Server, der etwas von dir speichert.</p>
      <p>Nur in deinem Browser gespeichert, nie gesendet: deine Produktauswahl, eigene Suchbegriffe und wann du zuletzt reingeschaut hast. Löschen geht über die Website-Daten des Browsers.</p>
      <p>Die Seite und alle Meldungen liefert GitHub Pages aus; GitHub führt dabei eigene Zugriffsprotokolle. Deine Auswahl verlässt das Gerät nicht – gefiltert wird im Browser. Externe Links (Hersteller, BSI, CVE) öffnen fremde Seiten mit eigenen Datenschutzregeln.</p></section>
    <section class="box"><h2>Datenstand</h2>
      <dl><dt>Aktualisiert</dt><dd>${new Date(m.generated).toLocaleString('de-DE', { dateStyle: 'medium', timeStyle: 'short' })} Uhr</dd>
        <dt>KEV-Version</dt><dd>${esc(m.kevVersion)}</dd>
        <dt>Meldungen</dt><dd>${m.counts.total} (${m.counts.exploited} aktiv angegriffen, ${m.counts.critical} kritisch, ${m.counts.high} schwer)</dd>
        <dt>Angriffsrisiko</dt><dd>${m.epssDay ? `für ${m.counts.epss ?? 0} Meldungen, Stand ${new Date(m.epssDay + 'T12:00:00').toLocaleDateString('de-DE')}` : 'wird beim nächsten Abgleich ergänzt'}</dd>
        <dt>BSI-Verweise</dt><dd>${m.counts.wid ?? 0} Meldungen</dd></dl></section>
    <section class="box"><h2>Deine Daten auf diesem Gerät</h2>
      <p>${state.sel.size} Produkte und ${state.kw.length} eigene Begriffe ausgewählt · ${state.ack.size} Lücken erledigt · ${state.pin.size} angeheftet</p>
      <div class="markrow">
        <button class="btn ghost${state.confirm === 'marks' ? ' danger' : ''}" data-act="reset" data-what="marks" ${state.ack.size + state.pin.size ? '' : 'disabled'}>${state.confirm === 'marks' ? 'Wirklich zurücksetzen?' : 'Markierungen zurücksetzen'}</button>
        <button class="btn ghost${state.confirm === 'sel' ? ' danger' : ''}" data-act="reset" data-what="sel" ${state.sel.size + state.kw.length ? '' : 'disabled'}>${state.confirm === 'sel' ? 'Wirklich zurücksetzen?' : 'Auswahl zurücksetzen'}</button>
      </div></section>
    <section class="box"><h2>Fehler oder Wünsche?</h2>
      <p>Bitte als ${ext('Issue auf GitHub', REPO + '/issues')} melden – zum Beispiel ein fehlendes Produkt, eine falsche Zuordnung oder eine unverständliche Erklärung.</p></section>
    <section class="box"><h2>Versionshinweise</h2>
      ${CHANGELOG.map((v, i) => `<details${i === 0 ? ' open' : ''}><summary><b>Version ${v.v}</b> · ${new Date(v.d + 'T12:00:00').toLocaleDateString('de-DE')}</summary><ul>${v.n.map(n => `<li>${esc(n)}</li>`).join('')}</ul></details>`).join('')}
      <p class="note">Letzte Änderung: ${new Date(CHANGELOG[0].d + 'T12:00:00').toLocaleDateString('de-DE', { day: 'numeric', month: 'long', year: 'numeric' })} · Version ${CHANGELOG[0].v}</p></section>`;
}

const widUrl = id => `https://wid.cert-bund.de/portal/wid/securityadvisory?name=${encodeURIComponent(id)}`;
function widBox(it) {
  if (!it.wid || !/^WID-SEC-\d{4}-\d+$/.test(it.wid.id)) return '';
  const sev = it.wid.sev ? ` Risikoeinstufung dort: „${esc(it.wid.sev)}“.` : '';
  return `<section class="box"><h2>Auf Deutsch beim BSI</h2>
    <p>Das CERT-Bund des BSI hat zu dieser Lücke eine Sicherheitsmeldung veröffentlicht.${sev}</p>
    <p><a href="${widUrl(it.wid.id)}" target="_blank" rel="noopener noreferrer">${esc(it.wid.id)} im Warn- und Informationsdienst lesen ›</a></p>
    <p class="note">Externer Link. Quelle: BSI / CERT-Bund. Diese App steht in keiner Verbindung zum BSI.</p></section>`;
}
function riskBox(it) {
  const r = risk(it);
  if (!r) return it.level === 1 ? '' : `<section class="box"><h2>Wie wahrscheinlich ist ein Angriff?</h2><p>Für diese neue Lücke gibt es noch keine Einschätzung. Sie wird meist innerhalb eines Tages ergänzt.</p></section>`;
  const txt = it.level === 1
    ? `Die Lücke wird bereits angegriffen. Zusätzlich schätzt das Prognosemodell EPSS die Wahrscheinlichkeit weiterer Angriffsversuche in den nächsten 30 Tagen auf <b>${r.pct}</b>.`
    : `Das Prognosemodell EPSS schätzt die Wahrscheinlichkeit, dass diese Lücke in den nächsten 30 Tagen angegriffen wird, auf <b>${r.pct}</b>. Damit gehört sie zu den ${r.top <= 50 ? `gefährlichsten ${r.top} %` : 'weniger auffälligen Lücken'} aller bekannten Schwachstellen.`;
  return `<section class="box"><h2>Wie wahrscheinlich ist ein Angriff?</h2>
    <div class="meter r${r.n}" role="img" aria-label="Angriffsrisiko ${r.word}"><i style="width:${Math.max(3, Math.round(Math.sqrt(it.epss) * 100))}%"></i></div>
    <p><b>${r.word[0].toUpperCase() + r.word.slice(1)}.</b> ${txt}</p>
    ${it.why === 'epss' ? '<p class="note">Wegen des hohen Angriffsrisikos stufen wir diese Lücke als „Zeitnah aktualisieren“ ein.</p>' : ''}</section>`;
}

// ---- Detail --------------------------------------------------------------------
function adviceHtml(it) {
  const li = [];
  const kb = it.links.find(u => /support\.servicenow\.com\/kb/.test(u));
  if (kb) li.push(`ServiceNow beschreibt betroffene Versionen und Patches im <a href="${esc(kb)}" target="_blank" rel="noopener noreferrer">Support-Artikel</a> (Anmeldung im Now Support nötig).`);
  if (it.level === 1) {
    li.push('Installiere <b>jetzt</b> die neuesten Updates des Herstellers.');
    li.push('Gibt es noch kein Update: Befolge die Hinweise des Herstellers oder nutze das Produkt vorerst nicht.');
  } else if (it.level === 2) li.push('Installiere das Update, sobald es verfügbar ist – am besten noch heute.');
  else li.push('Spiele das Update bei nächster Gelegenheit ein.');
  const prods = [...myProducts(it), ...it.products.filter(p => !state.sel.has(p))].map(p => state.prod.get(p)).filter(Boolean);
  for (const p of prods.filter(p => p.upd).slice(0, 2)) li.push(`<b>${esc(p.name)}:</b> ${esc(p.upd)}`);
  if (prods.some(p => p.ctx === 'beruf') || !prods.length) li.push('Im Unternehmen: Gib die Meldung an deine IT-Abteilung weiter, wenn du das System nicht selbst betreust.');
  return `<ul>${li.map(x => `<li>${x}</li>`).join('')}</ul>`;
}
const linkLi = u => { try { const h = new URL(u); return h.protocol === 'https:' ? `<li><a href="${esc(h.href)}" target="_blank" rel="noopener noreferrer">${esc(h.hostname.replace(/^www\./, ''))}${esc(h.pathname.length > 1 ? h.pathname.slice(0, 40) : '')}</a></li>` : ''; } catch { return ''; } };
function detailHtml(it) {
  const mine = isMine(it);
  const links = [`https://www.cve.org/CVERecord?id=${it.id}`, ...it.links];
  return `<button class="back" data-act="back">‹ Zurück</button>
    <div class="l-${it.level}"><div class="meta"><span class="badge">${LEVEL[it.level].name}</span><span>${dateDe(it.date)}</span></div>
    <h1 id="sheetTitle">${esc(titleDe(it))}</h1>${tagsHtml(it)}
    <section class="box"><h2>Was ist passiert?</h2>
      <p>${it.level === 1 ? `In <b>${esc(displayName(it))}</b> gibt es eine Sicherheitslücke, die Angreifer bereits für echte Angriffe nutzen.${it.ransomware ? ' Sie wird auch für Erpressungs-Angriffe (Ransomware) eingesetzt.' : ''}`
        : `In <b>${esc(displayName(it))}</b> wurde eine ${it.level === 2 ? 'kritische' : 'schwere'} Sicherheitslücke bekannt. Bestätigte Angriffe sind bisher nicht gemeldet.`}</p></section>
    <section class="box"><h2>Was kann passieren?</h2><p>${EFFECT[effectKind(it)]}</p></section>
    ${riskBox(it)}
    <section class="box"><h2>Bin ich betroffen?</h2>
      <p>${mine ? 'Wahrscheinlich ja: Das Produkt gehört zu deiner Auswahl. Ob genau deine Version betroffen ist, steht in den Hinweisen des Herstellers.' : 'Nur wenn du das genannte Produkt nutzt. Es gehört nicht zu deiner Auswahl.'}</p></section>
    <section class="box act"><h2>Was soll ich tun?</h2>${adviceHtml(it)}</section>
    ${widBox(it)}
    <details class="box"><summary>Technische Details</summary>
      <dl><dt>Kennung</dt><dd>${esc(it.id)}</dd>
        ${it.cvss ? `<dt>Schweregrad</dt><dd>${esc(it.cvss)} von 10 (CVSS)</dd>` : ''}
        ${it.epss != null ? `<dt>EPSS</dt><dd>${(it.epss * 100).toLocaleString('de-DE', { maximumFractionDigits: 2 })} % (Perzentil ${Math.round((it.epssPct ?? 0) * 100)})</dd>` : ''}
        ${it.cwes.length ? `<dt>Art</dt><dd>${esc(it.cwes.join(', '))}</dd>` : ''}
        ${it.due ? `<dt>Frist</dt><dd>${new Date(it.due + 'T12:00:00').toLocaleDateString('de-DE')} (Vorgabe für US-Behörden)</dd>` : ''}
        <dt>Quelle</dt><dd>${it.src === 'kev' ? 'CISA KEV-Katalog' : 'CVE-Programm'}</dd>${it.wid ? `<dt>BSI</dt><dd>${esc(it.wid.id)}</dd>` : ''}</dl>
      <p class="orig" lang="en">${esc(it.title)}${it.title && it.desc ? ' – ' : ''}${esc(it.desc)}</p>
      <ul class="links">${links.map(linkLi).join('')}</ul></details>
    <p class="note">Erklärung automatisch vereinfacht. Maßgeblich sind die Angaben des Herstellers.</p>
    ${markBtns(it.id)}
    ${navigator.share ? '<button class="btn ghost wide" data-act="share">Meldung teilen</button>' : ''}</div>`;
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
    <h1 id="sheetTitle">${esc(grpName(g))}: ${items.length} neue Sicherheitslücken</h1>
    <section class="box act"><h2>Was soll ich tun?</h2><p>Installiere das aktuelle Update – damit sind in der Regel alle diese Lücken auf einmal geschlossen.</p>${p?.upd ? `<p><b>So geht’s:</b> ${esc(p.upd)}</p>` : ''}</section>
    <div class="sec"><h2>Einzelne Lücken</h2><span>${items.filter(i => i.level === 2).length} kritisch</span></div>
    ${markBtns(key)}
    ${items.sort((a, b) => a.level - b.level || (b.epss ?? 0) - (a.epss ?? 0) || (b.cvss || 0) - (a.cvss || 0)).map(it => cardHtml({ t: 'one', it })).join('')}</div>`;
}

// ---- Erledigt / Merken -------------------------------------------------------
let undo = null, toastT;
const saveMarks = () => { store.set('ack', [...state.ack]); store.set('pin', [...state.pin]); };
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

// ---- Routing & Ereignisse -------------------------------------------------------
const VIEWS = { home: viewHome, all: viewAll, apps: viewApps, info: viewInfo };
let tab = 'home', sheetReturn = 0;
function render() {
  $('#view').innerHTML = VIEWS[tab]();
  document.querySelectorAll('.tabs a').forEach(a => a.classList.toggle('on', a.dataset.tab === tab));
  const n = state.sel.size + state.kw.length, b = $('#selCount');
  b.hidden = !n; b.textContent = n;
}
function route() {
  const h = decodeURIComponent(location.hash.slice(1));
  const sheet = $('#sheet');
  let html = null;
  if (h.startsWith('d=')) { const it = state.byId.get(h.slice(2)); html = it && detailHtml(it); }
  else if (h.startsWith('g=')) html = groupHtml(h.slice(2));
  if (html) {
    if (sheet.hidden) sheetReturn = scrollY;
    $('#sheetIn').innerHTML = html; sheet.hidden = false; sheet.scrollTop = 0; document.body.style.overflow = 'hidden';
    return;
  }
  const wasOpen = !sheet.hidden;
  sheet.hidden = true; document.body.style.overflow = '';
  const t = VIEWS[h] ? h : (h.startsWith('d=') || h.startsWith('g=')) ? tab : 'home';
  if (t !== tab || !wasOpen) { tab = t; render(); if (!wasOpen) scrollTo(0, 0); }
  if (wasOpen) scrollTo(0, sheetReturn);
}
const saveSel = () => { store.set('sel', [...state.sel]); store.set('kw', state.kw); };

document.addEventListener('click', e => {
  const b = e.target.closest('[data-act]'); if (!b) return;
  const act = b.dataset.act;
  if (act === 'back') { history.length > 1 ? history.back() : (location.hash = '#' + tab); return; }
  if (act === 'share') { const it = state.byId.get(decodeURIComponent(location.hash.slice(3))); navigator.share({ title: titleDe(it), text: teaser(it), url: location.href }).catch(() => {}); return; }
  if (act === 'showAck') state.showAck = !state.showAck;
  if (act === 'undo') { undo?.(); undo = null; $('#toast').hidden = true; }
  if (act === 'mark') { mark(b.dataset.kind, b.dataset.key); render(); route(); return; }
  if (act === 'reset') {
    const what = b.dataset.what;
    if (state.confirm !== what) { state.confirm = what; render(); return; }
    if (what === 'marks') { state.ack.clear(); state.pin.clear(); saveMarks(); }
    if (what === 'sel') { state.sel.clear(); state.kw = []; saveSel(); }
    state.confirm = null; render(); return;
  }
  if (act !== 'reset') state.confirm = null;
  if (act === 'homeMore') state.homeDays = state.homeDays === 30 ? 90 : 365;
  if (act === 'allMore') state.all.limit += 40;
  if (act === 'all') { state.all[b.dataset.k] = +b.dataset.v; state.all.limit = 40; }
  if (act === 'ctx') state.appsCtx = b.dataset.v;
  if (act === 'kwDel') { state.kw.splice(+b.dataset.i, 1); saveSel(); }
  render();
});
document.addEventListener('change', e => {
  const pid = e.target.dataset?.pid; if (!pid) return;
  e.target.checked ? state.sel.add(pid) : state.sel.delete(pid);
  saveSel();
  const n = state.sel.size + state.kw.length, b = $('#selCount'); b.hidden = !n; b.textContent = n;
});
let deb;
document.addEventListener('input', e => {
  if (e.target.id !== 'q' && e.target.id !== 'aq') return;
  const id = e.target.id; clearTimeout(deb);
  deb = setTimeout(() => {
    if (id === 'q') { state.all.q = e.target.value; state.all.limit = 40; } else state.appsQ = e.target.value;
    render();
    const el = $('#' + id); el.focus(); el.setSelectionRange(el.value.length, el.value.length);
  }, 250);
});
document.addEventListener('submit', e => {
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
  if (t === tab && !sheetOpen) { e.preventDefault(); scrollTo({ top: 0, behavior: 'smooth' }); }
  else if (t === tab && sheetOpen) { e.preventDefault(); location.hash = '#' + t; }
  else if (a.classList.contains('brand')) { e.preventDefault(); location.hash = '#home'; }
});
addEventListener('hashchange', route);

// ---- Start -----------------------------------------------------------------
async function load() {
  const get = async u => { const r = await fetch(u, { cache: 'no-cache' }); if (!r.ok) throw new Error(u + ' ' + r.status); return r.json(); };
  try {
    [state.feed, state.catalog] = await Promise.all([get('data/feed.json'), get('data/catalog.json')]);
  } catch (err) {
    $('#view').innerHTML = `<section class="hero l2">${ALERT}<div><h1>Daten konnten nicht geladen werden</h1><p>Bitte prüfe deine Internetverbindung und versuche es erneut.</p><button class="btn" onclick="location.reload()">Erneut versuchen</button></div></section>`;
    return;
  }
  state.byId = new Map(state.feed.items.map(i => [i.id, i]));
  state.prod = new Map(state.catalog.products.map(p => [p.id, p]));
  state.sel = new Set([...state.sel].filter(p => state.prod.has(p)));
  const gen = new Date(state.feed.meta.generated), age = (Date.now() - gen) / 3600000;
  $('#stand').textContent = 'Stand ' + gen.toLocaleString('de-DE', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }) + (age > 6 ? ' · evtl. veraltet' : '');
  route();
  store.set('lastVisit', new Date().toISOString());
}
load();
