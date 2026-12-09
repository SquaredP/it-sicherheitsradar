// Baut data/feed.json aus frei lizenzierten Quellen (siehe README):
//  - CISA Known Exploited Vulnerabilities (CC0)   -> "wird aktiv angegriffen"
//  - CVE-Liste des CVE-Programms (CVE Terms of Use) -> neue kritische Lücken
// Läuft ohne Abhängigkeiten mit Node 20+.
import { readFile, writeFile } from 'node:fs/promises';

const ROOT = new URL('../', import.meta.url);
const KEV_URL = 'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json';
const DELTA_URL = 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json';
const DAY = 86400000;
const KEV_DAYS = 365;      // KEV-Einträge der letzten 12 Monate
const FIRST_RUN_DAYS = 3;  // Rückblick beim allerersten Lauf
const now = new Date();

const readJson = async (p, fb) => { try { return JSON.parse(await readFile(new URL(p, ROOT), 'utf8')); } catch { return fb; } };
const getJson = async (url, tries = 3) => {
  for (let i = 0; ; i++) {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(120000) });
      if (!r.ok) throw new Error(`${r.status} ${url}`);
      return await r.json();
    } catch (e) { if (i >= tries - 1) throw e; await new Promise(r => setTimeout(r, 1500 * (i + 1))); }
  }
};

const catalog = await readJson('data/catalog.json');
const rules = catalog.products.map(p => ({
  id: p.id,
  m: p.m.map(r => ({ v: r.v && new RegExp(r.v, 'i'), p: r.p && new RegExp(r.p, 'i') })),
}));
// Jede Regel prüft den Hersteller und jeden betroffenen Produktnamen einzeln (nicht zusammengeklebt),
// damit z. B. ".NET installed on Windows" nicht als Windows-Lücke zählt.
const ALL_SEV = new Set(catalog.products.filter(p => p.allSev).map(p => p.id));
const matchProducts = (vendor, names) => {
  const list = names.filter(Boolean);
  return rules.filter(r => r.m.some(x => (!x.v || x.v.test(vendor)) && (!x.p || list.some(n => x.p.test(n))))).map(r => r.id);
};
const GENERIC = /^(multiple products|n\/a|unknown|)$/i;
const matchItem = it => {
  const names = it.aff?.length ? it.aff : [it.product];
  return matchProducts(it.vendor, names.every(n => GENERIC.test(n)) ? [it.title] : names.concat(it.src === 'kev' && /multiple/i.test(it.product) ? [it.title] : []));
};

const clean = (s, max = 1200) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, max);
const urlsFrom = text => [...new Set((String(text ?? '').match(/https:\/\/[^\s;,)]+/g) ?? [])
  .map(u => u.replace(/[?&]utm_[^&]*/g, '').replace(/[.?&]+$/, '')))].slice(0, 6);

const old = await readJson('data/feed.json', { meta: {}, items: [] });
const oldById = new Map(old.items.map(i => [i.id, i]));
const items = new Map();
const put = it => { it.seen = oldById.get(it.id)?.seen ?? now.toISOString(); items.set(it.id, it); };

// ---- 1) CISA KEV -----------------------------------------------------------
const kev = await getJson(KEV_URL);
const kevFrom = new Date(now - KEV_DAYS * DAY).toISOString().slice(0, 10);
for (const v of kev.vulnerabilities) {
  if (v.dateAdded < kevFrom) continue;
  const vendor = clean(v.vendorProject, 80), product = clean(v.product, 120);
  put({
    id: v.cveID, src: 'kev', level: 1, date: v.dateAdded,
    vendor, product, title: clean(v.vulnerabilityName, 240), desc: clean(v.shortDescription),
    exploited: true, ransomware: v.knownRansomwareCampaignUse === 'Known',
    due: v.dueDate || null, cwes: (v.cwes ?? []).slice(0, 4), cvss: null,
    links: urlsFrom(v.notes),
    aff: [product], products: [],
  });
}

// ---- 2) Neue kritische CVEs --------------------------------------------------
// Aufbewahrung: alle Quellen 365 Tage, Älteres fällt weg
const keepFrom = new Date(now - KEV_DAYS * DAY).toISOString().slice(0, 10);
for (const i of old.items) if (i.src === 'cve' && !items.has(i.id) && i.date >= keepFrom) items.set(i.id, i);

let since = old.meta.cveSince ?? new Date(now - FIRST_RUN_DAYS * DAY).toISOString();
let newest = since, scanned = 0, failed = 0;
try {
  const log = await getJson(DELTA_URL);
  const todo = new Map();
  for (const d of log) {
    if (d.fetchTime <= since) continue;
    if (d.fetchTime > newest) newest = d.fetchTime;
    for (const n of d.new ?? []) if (!items.has(n.cveId) && /^https:\/\/raw\.githubusercontent\.com\/CVEProject\/cvelistV5\//.test(n.githubLink)) todo.set(n.cveId, n.githubLink);
  }
  const queue = [...todo.entries()];
  scanned = queue.length;
  const worker = async () => {
    for (let e; (e = queue.pop());) {
      try { const it = fromCve(await getJson(e[1], 2)); if (it) put(it); } catch { failed++; }
    }
  };
  await Promise.all(Array.from({ length: 12 }, worker));
  if (failed > scanned / 4) newest = since; // zu viele Fehler: beim nächsten Lauf wiederholen
} catch (e) {
  console.warn('CVE-Liste nicht verarbeitet:', e.message);
  newest = since;
}

// ---- Einmaliger Rückblick (12 Monate) für Produkte mit allSev+nvdKeyword, z. B. ServiceNow
// Die NVD liefert nur die CVE-Nummern; Inhalte kommen aus der CVE-Liste.
// "This product uses the NVD API but is not endorsed or certified by the NVD."
const backfilled = new Set(old.meta.backfillVersion === 2 ? old.meta.backfilled ?? [] : []);
for (const p of catalog.products.filter(p => p.allSev && p.nvdKeyword && !backfilled.has(p.id))) {
  try {
    const ids = new Set();
    for (let k = 0; k < 4; k++) {
      const end = new Date(now - k * 100 * DAY), start = new Date(end - 100 * DAY);
      const q = `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(p.nvdKeyword)}&pubStartDate=${start.toISOString()}&pubEndDate=${end.toISOString()}`;
      const r = await getJson(q, 3);
      for (const v of r.vulnerabilities ?? []) ids.add(v.cve?.id);
      await new Promise(r => setTimeout(r, 6500)); // NVD-Ratenlimit ohne Schlüssel
      if (Date.now() - now > 18 * 60000) throw new Error('Zeitbudget erschöpft, nächster Lauf');
    }
    let added = 0;
    const queue = [...ids].filter(id => /^CVE-\d{4}-\d+$/.test(id ?? '') && !items.has(id));
    const worker = async () => {
      for (let id; (id = queue.pop());) {
        const [, y, n] = id.split('-');
        try { const it = fromCve(await getJson(`https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${y}/${Math.floor(+n / 1000)}xxx/${id}.json`, 2)); if (it && it.products.includes(p.id)) { put(it); added++; } } catch { /* */ }
      }
    };
    await Promise.all(Array.from({ length: 12 }, worker));
    backfilled.add(p.id);
    console.log(`Rückblick ${p.name}: ${ids.size} CVEs bei der NVD, ${added} übernommen`);
  } catch (e) { console.warn(`Rückblick ${p.name} fehlgeschlagen:`, e.message); }
}

// ---- Nachlauf 12 Monate für alle Quellen (fortsetzbar über mehrere Läufe) ----------
// NVD liefert nur CVE-Nummern mit Schweregrad kritisch/hoch; Inhalte kommen aus der CVE-Liste.
{
  const bf = await readJson('data/backfill.json', null);
  const st = bf?.version === 1 ? bf : { version: 1, todo: [], queue: [], done: false };
  if (!st.done && !st.todo.length && !st.queue.length) {
    for (let k = 0; k < 4; k++) for (const sev of ['cvssV3Severity=CRITICAL', 'cvssV4Severity=CRITICAL', 'cvssV3Severity=HIGH', 'cvssV4Severity=HIGH'])
      st.todo.push({ sev, end: new Date(now - k * 92 * DAY).toISOString(), start: new Date(now - (k + 1) * 92 * DAY).toISOString(), idx: 0 });
  }
  const t0 = Date.now();
  // Phase 1: CVE-Nummern bei der NVD sammeln (Ratenlimit: ~5 Anfragen / 30 s)
  while (st.todo.length && Date.now() - t0 < 4 * 60000) {
    const w = st.todo[0];
    try {
      const r = await getJson(`https://services.nvd.nist.gov/rest/json/cves/2.0?${w.sev}&pubStartDate=${w.start}&pubEndDate=${w.end}&resultsPerPage=2000&startIndex=${w.idx}`, 3);
      for (const v of r.vulnerabilities ?? []) { const id = v.cve?.id; if (/^CVE-\d{4}-\d+$/.test(id ?? '')) st.queue.push(id); }
      w.idx += r.resultsPerPage || 2000;
      if (w.idx >= (r.totalResults ?? 0)) st.todo.shift();
    } catch (e) { console.warn('NVD-Nachlauf:', e.message); break; }
    await new Promise(r => setTimeout(r, 6500));
  }
  st.queue = [...new Set(st.queue)].filter(id => !items.has(id));
  // Phase 2: Datensätze aus der CVE-Liste holen (max. 3000 je Lauf)
  const batch = st.queue.splice(0, 3000);
  let added = 0;
  const worker = async () => {
    for (let id; (id = batch.pop());) {
      const [, y, n] = id.split('-');
      try { const it = fromCve(await getJson(`https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${y}/${Math.floor(+n / 1000)}xxx/${id}.json`, 2)); if (it && it.date >= new Date(now - KEV_DAYS * DAY).toISOString().slice(0, 10)) { put(it); added++; } } catch { /* nächster Lauf? nein: ignorieren */ }
    }
  };
  await Promise.all(Array.from({ length: 16 }, worker));
  if (!st.todo.length && !st.queue.length) st.done = true;
  await writeFile(new URL('data/backfill.json', ROOT), JSON.stringify(st));
  console.log(`Nachlauf 12 Monate: ${added} übernommen, noch ${st.queue.length} zu prüfen, ${st.todo.length} NVD-Abfragen offen${st.done ? ' – abgeschlossen' : ''}`);
}

function fromCve(rec) {
  if (rec?.cveMetadata?.state !== 'PUBLISHED') return null;
  const cna = rec.containers?.cna ?? {}, adp = rec.containers?.adp ?? [];
  let cvss = 0;
  for (const c of [cna, ...adp]) for (const m of c.metrics ?? [])
    for (const k of ['cvssV4_0', 'cvssV3_1', 'cvssV3_0']) if (m[k]?.baseScore > cvss) cvss = m[k].baseScore;
  const aff = (cna.affected ?? []).filter(a => a.product || a.vendor);
  const na = s => (!s || /^(n\/a|unknown|unspecified)$/i.test(s) ? '' : clean(s, 80));
  const vendor = na(aff[0]?.vendor), product = [...new Set(aff.map(a => na(a.product)).filter(Boolean))].slice(0, 3).join(', ');
  const desc = clean((cna.descriptions ?? []).find(d => /^en/i.test(d.lang))?.value);
  if (!desc || /^rejected|\*\* ?reject/i.test(desc)) return null;
  const affAll = [...new Set(aff.map(a => na(a.product)).filter(Boolean))].slice(0, 15);
  const products = matchItem({ vendor, product, aff: affAll, title: clean(cna.title, 240), src: 'cve' });
  // Produkte mit allSev (z. B. ServiceNow): alle Lücken, auch mittlere – sonst ab CVSS 7
  const allSev = products.some(p => ALL_SEV.has(p));
  if (cvss < 7 && !allSev) return null;
  if (cvss < 9 && !products.length) return null;
  const cwes = [...new Set([cna, ...adp].flatMap(c => c.problemTypes ?? []).flatMap(p => p.descriptions ?? []).map(d => d.cweId).filter(Boolean))].slice(0, 4);
  return {
    id: rec.cveMetadata.cveId, src: 'cve', level: cvss >= 9 ? 2 : 3, cvss: cvss || null,
    date: (rec.cveMetadata.datePublished ?? now.toISOString()).slice(0, 10),
    vendor, product, title: clean(cna.title, 200), desc: desc.slice(0, 450),
    exploited: false, ransomware: false, due: null, cwes,
    links: (cna.references ?? []).map(r => r.url).filter(u => /^https:\/\//.test(u)).slice(0, 4),
    aff: affAll, products,
  };
}

// ---- Ältere Meldungen ohne vollständige Produktliste einmalig nachladen
{
  const cveUrl = id => { const [, y, n] = id.split('-'); return `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${y}/${Math.floor(+n / 1000)}xxx/${id}.json`; };
  const queue = [...items.values()].filter(i => i.src === 'cve' && !i.aff);
  let done = 0;
  const worker = async () => {
    for (let it; (it = queue.pop());) {
      try {
        const rec = await getJson(cveUrl(it.id), 2);
        const names = (rec.containers?.cna?.affected ?? []).map(a => a.product).filter(p => p && !/^(n\/a|unknown|unspecified)$/i.test(p));
        it.aff = [...new Set(names.map(p => clean(p, 80)))].slice(0, 15); done++;
      } catch { /* nächster Lauf */ }
    }
  };
  await Promise.all(Array.from({ length: 12 }, worker));
  if (done) console.log(`Produktlisten nachgeladen: ${done}`);
}

// ---- Zuordnung bei jedem Lauf neu berechnen (Katalog kann sich geändert haben)
for (const it of items.values()) it.products = matchItem(it);

// ---- BSI/CERT-Bund (WID): nur Verweis + Risikostufe, keine Texte -----------------
// Quelle: CSAF-Provider von CERT-Bund (TLP:CLEAR). Laut BSI-Nutzungsbedingungen ist Verlinken
// frei; Texte werden ohne Zustimmung des BSI NICHT übernommen.
const CSAF_META = 'https://cert-bund.de/.well-known/csaf/provider-metadata.json';
const WID_DAYS = 60;
const widMap = await readJson('data/wid.json', { since: null, cves: {} });
let widNew = 0, widErr = 0;
try {
  const meta = await getJson(CSAF_META, 2);
  const since = widMap.since ?? new Date(now - WID_DAYS * DAY).toISOString();
  let newest = since;
  // Dokument-URLs sammeln: ROLIE-Feeds (CERT-Bund) oder Verzeichnis mit changes.csv
  const urls = [];
  for (const dist of meta.distributions ?? []) {
    for (const f of dist.rolie?.feeds ?? []) {
      if (!/^https:\/\//.test(f.url ?? '') || !/white|clear/i.test(f.tlp_label ?? 'CLEAR')) continue;
      const feed = (await getJson(f.url, 2)).feed ?? {};
      for (const en of feed.entry ?? []) {
        const upd = String(en.updated ?? en.published ?? '');
        const src = en.content?.src ?? (en.link ?? []).find(l => l.rel === 'self')?.href;
        if (upd > since && /^https:\/\//.test(src ?? '')) { urls.push(src); if (upd > newest) newest = upd; }
      }
    }
    const dir = dist.directory_url;
    if (/^https:\/\//.test(dir ?? '') && !dist.rolie) {
      const base = dir.replace(/\/?$/, '/');
      const r = await fetch(base + 'changes.csv', { signal: AbortSignal.timeout(60000) });
      if (!r.ok) throw new Error(`changes.csv ${r.status}`);
      for (const x of (await r.text()).split('\n').map(l => l.split(',').map(t => t.replace(/^"|"$/g, '').trim())))
        if (x[0] && x[1] > since) { urls.push(base + x[0]); if (x[1] > newest) newest = x[1]; }
    }
  }
  console.log(`CERT-Bund CSAF: ${urls.length} neue/geänderte Dokumente seit ${since.slice(0, 10)}`);
  {
    const queue = [...new Set(urls)];
    const worker = async () => {
      for (let u; (u = queue.pop());) {
        try {
          const d = await getJson(u, 2);
          const doc = d.document ?? {};
          const id = String(doc.tracking?.id ?? '').replace(/^WID-SEC-W-/, 'WID-SEC-');
          if (!/^WID-SEC-\d{4}-\d+$/.test(id)) continue;
          const sev = String(doc.aggregate_severity?.text ?? '').toLowerCase().slice(0, 20);
          const date = String(doc.tracking?.current_release_date ?? doc.tracking?.initial_release_date ?? '').slice(0, 10);
          for (const v of d.vulnerabilities ?? []) {
            if (!/^CVE-\d{4}-\d+$/.test(v.cve ?? '')) continue;
            const prev = widMap.cves[v.cve];
            if (!prev || prev.date <= date) { widMap.cves[v.cve] = { id, sev, date }; widNew++; }
          }
        } catch { widErr++; }
      }
    };
    await Promise.all(Array.from({ length: 8 }, worker));
  }
  if (widErr <= 5) widMap.since = newest;
} catch (e) { console.warn('CERT-Bund CSAF nicht verarbeitet:', e.message); }
// BSI-Zuordnungen 365 Tage behalten (auch für Lücken, die erst später in den Feed kommen)
const widKeep = new Date(now - KEV_DAYS * DAY).toISOString().slice(0, 10);
widMap.cves = Object.fromEntries(Object.entries(widMap.cves).filter(([, w]) => (w.date || '9999') >= widKeep));
await writeFile(new URL('data/wid.json', ROOT), JSON.stringify(widMap));
for (const it of items.values()) { const w = widMap.cves[it.id]; if (w) it.wid = { id: w.id, sev: w.sev }; else delete it.wid; }

// ---- 3) EPSS (FIRST): Wahrscheinlichkeit eines Angriffs in den nächsten 30 Tagen --
// Frei nutzbar, Quellenangabe erbeten: "See EPSS at https://www.first.org/epss".
// Scores ändern sich täglich -> einmal pro Tag komplett, sonst nur fehlende nachladen.
const EPSS_URL = process.env.EPSS_URL ?? 'https://api.first.org/data/v1/epss';
const epssDay = now.toISOString().slice(0, 10);
const fullEpss = old.meta.epssDay !== epssDay;
let epssOk = 0, epssFail = 0;
{
  const all = [...items.values()];
  for (const it of all) {               // alte Werte übernehmen, falls dieser Lauf nichts liefert
    const o = oldById.get(it.id);
    if (o?.epss != null && it.epss == null) { it.epss = o.epss; it.epssPct = o.epssPct; }
  }
  const ids = all.filter(i => fullEpss || i.epss == null).map(i => i.id);
  const chunks = [];
  for (let i = 0; i < ids.length; i += 80) chunks.push(ids.slice(i, i + 80));
  for (const c of chunks) {
    try {
      const r = await getJson(`${EPSS_URL}?cve=${c.join(',')}&limit=${c.length}`, 2);
      for (const d of r.data ?? []) {
        const it = items.get(d.cve);
        if (!it) continue;
        it.epss = Math.round(parseFloat(d.epss) * 10000) / 10000;
        it.epssPct = Math.round(parseFloat(d.percentile) * 1000) / 1000;
        epssOk++;
      }
    } catch (e) { epssFail++; if (epssFail === 1) console.warn('EPSS nicht erreichbar:', e.message); }
  }
  // Hohe Angriffswahrscheinlichkeit hebt eine Lücke auf "Zeitnah aktualisieren"
  for (const it of all) {
    if (it.level === 3 && it.epss >= 0.1) { it.level = 2; it.why = 'epss'; }
    else if (it.why === 'epss' && !(it.epss >= 0.1)) { it.level = it.cvss >= 9 ? 2 : 3; delete it.why; }
  }
}

// ---- 4) Schreiben ------------------------------------------------------------
const list = [...items.values()].sort((a, b) => b.date.localeCompare(a.date) || a.level - b.level || b.id.localeCompare(a.id));
const feed = {
  meta: {
    generated: now.toISOString(), cveSince: newest, backfilled: [...backfilled], backfillVersion: 2,
    epssDay: epssOk && epssFail === 0 ? epssDay : (fullEpss ? old.meta.epssDay ?? null : epssDay),
    kevVersion: kev.catalogVersion, kevReleased: kev.dateReleased,
    counts: { total: list.length, exploited: list.filter(i => i.level === 1).length, critical: list.filter(i => i.level === 2).length, high: list.filter(i => i.level === 3).length, epss: list.filter(i => i.epss != null).length, wid: list.filter(i => i.wid).length },
  },
  items: list,
};
const same = JSON.stringify(old.items) === JSON.stringify(feed.items) && old.meta.cveSince === newest;
const fresh = old.meta.generated && now - new Date(old.meta.generated) < 3 * 3600000; // spätestens alle 3 h neuer Zeitstempel
if (same && fresh && !process.argv.includes('--force')) console.log('Keine Änderungen.');
else await writeFile(new URL('data/feed.json', ROOT), JSON.stringify(feed));
console.log(`Feed: ${list.length} Meldungen (${feed.meta.counts.exploited} aktiv angegriffen, ${feed.meta.counts.critical} kritisch, ${feed.meta.counts.high} hoch) · ${scanned} neue CVEs geprüft, ${failed} Fehler · EPSS: ${epssOk} Werte, ${epssFail} Fehler · WID: ${widNew} Zuordnungen, ${widErr} Fehler, ${list.filter(i => i.wid).length} Meldungen verknüpft`);
