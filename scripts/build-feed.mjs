// Baut data/feed.json aus frei lizenzierten Quellen (siehe README):
//  - CISA Known Exploited Vulnerabilities (CC0)   -> "wird aktiv angegriffen"
//  - CVE-Liste des CVE-Programms (CVE Terms of Use) -> neue kritische Lücken
// Läuft ohne Abhängigkeiten mit Node 20+.
import { readFile, writeFile } from 'node:fs/promises';

const ROOT = new URL('../', import.meta.url);
// Daten liegen im Branch "data" (Checkout nach DATA_DIR); main enthält nur Code + Katalog.
const DATA = new URL((process.env.DATA_DIR ?? 'data').replace(/\/?$/, '/'), ROOT);
import { mkdir } from 'node:fs/promises';
await mkdir(new URL('d/', DATA), { recursive: true });
const readData = async (p, fb) => { try { return JSON.parse(await readFile(new URL(p, DATA), 'utf8')); } catch { return fb; } };
const writeData = (p, v) => writeFile(new URL(p, DATA), typeof v === 'string' ? v : JSON.stringify(v));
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
  m: p.m.map(r => ({ v: r.v && new RegExp(r.v, 'i'), p: r.p && new RegExp(r.p, 'i'), e: r.e })),
}));
// Jede Regel prüft den Hersteller und jeden betroffenen Produktnamen einzeln (nicht zusammengeklebt),
// damit z. B. ".NET installed on Windows" nicht als Windows-Lücke zählt.
const ALL_SEV = new Set(catalog.products.filter(p => p.allSev).map(p => p.id));
const matchProducts = (vendor, names, eco = []) => {
  const list = names.filter(Boolean);
  return rules.filter(r => r.m.some(x => x.e ? eco.includes(x.e) : (!x.v || x.v.test(vendor)) && (!x.p || list.some(n => x.p.test(n))))).map(r => r.id);
};
const GENERIC = /^(multiple products|n\/a|unknown|)$/i;
const matchItem = it => {
  const names = it.aff?.length ? it.aff : [it.product];
  const ids = matchProducts(it.vendor, names.every(n => GENERIC.test(n)) ? [it.title] : names.concat(it.src === 'kev' && /multiple/i.test(it.product) ? [it.title] : []), it.eco ?? []);
  // Plugins und Themes: eigener Katalogeintrag. Viele nennen „WordPress“ nicht -> Zuordnung über die Meldestelle, dann nur kritische und angegriffene
  const core = /^(wordpress( core)?|n\/a|)$/i.test(String(it.product ?? '').trim()) && !/plugin|theme/i.test(it.title ?? '');
  if (core || !(it.wp || ids.includes('wordpress'))) return ids;
  const out = ids.filter(p => p !== 'wordpress');
  if (ids.includes('wordpress') || it.cvss >= 9 || it.level === 1) out.push('wpplugins');
  return out;
};

const clean = (s, max = 1200) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, max);
const urlsFrom = text => [...new Set((String(text ?? '').match(/https:\/\/[^\s;,)]+/g) ?? [])
  .map(u => u.replace(/[?&]utm_[^&]*/g, '').replace(/[.?&]+$/, '')))].slice(0, 6);

const oldMeta = (await readData('feed.json', null))?.meta ?? (await readJson('data/feed.json', { meta: {} })).meta;
const old = { meta: oldMeta, items: (await readData('items.json', null)) ?? (await readJson('data/feed.json', { items: [] })).items };
const oldById = new Map(old.items.map(i => [i.id, i]));
const items = new Map();
// Nachgeladene ältere Meldungen nicht als „neu“ markieren
const put = it => { it.seen = oldById.get(it.id)?.seen ?? (it.date < new Date(now - 3 * DAY).toISOString().slice(0, 10) ? it.date + 'T00:00:00.000Z' : now.toISOString()); items.set(it.id, it); };

// ---- 1) CISA KEV -----------------------------------------------------------
// Antwortet GitHub nicht, bleiben die bekannten KEV-Einträge stehen – der Lauf bricht nicht ab
let kev;
try { kev = await getJson(KEV_URL, 4); }
catch (e) {
  console.warn('CISA KEV nicht geladen, vorheriger Stand bleibt:', e.message);
  kev = { vulnerabilities: [], catalogVersion: oldMeta.kevVersion, dateReleased: oldMeta.kevReleased };
  for (const i of old.items) if (i.src === 'kev' && i.date >= new Date(now - KEV_DAYS * DAY).toISOString().slice(0, 10)) items.set(i.id, i);
}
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
for (const i of old.items) if (['cve', 'ghsa', 'moz', 'android', 'chrome', 'aws', 'gcp', 'syno', 'ui', 'k8s', 'wf', 'nabu', 'stackit', 'ionoscra'].includes(i.src) && !items.has(i.id) && i.date >= keepFrom) {
  if (i.src === 'aws' || i.src === 'gcp') i.title = i.title.replace(/^(CVE-\d{4}-\d+(\s*(,|and)\s*CVE-\d{4}-\d+)*)\s*[-–:]\s*/i, '').replace(/^\s*Description\s+/, '');
  items.set(i.id, i);
}
// Grundstufe ohne Aufwertungen (EPSS, Angriffscode, Herstellerangaben)
const EX_WHY = ['msrc', 'apple', 'chrome', 'paloalto', 'fortinet', 'adobe', 'vulncheck', 'euvd'];
const baseLevel = it => it.base ?? (it.cvss >= 9 ? 2 : 3);

let since = old.meta.cveSince ?? new Date(now - FIRST_RUN_DAYS * DAY).toISOString();
let newest = since, scanned = 0, failed = 0;
const retry = [];
// Bekannte Lücke mit dem geänderten CVE-Datensatz abgleichen (Schweregrad, Versionen, Rücknahme)
function refresh(known, rec) {
  if (rec?.cveMetadata?.state === 'REJECTED') { items.delete(known.id); return; }
  known.ssvc = ssvcOf(rec); known.na = naOf(rec);
  const it = fromCve(rec, true); if (!it) return;
  if (it.wp) known.wp = it.wp;
  if (known.src !== 'cve') { if (known.cvss == null && it.cvss) known.cvss = it.cvss; return; }
  for (const k of ['cvss', 'vendor', 'product', 'title', 'desc', 'cwes', 'links', 'aff', 'ver']) known[k] = it[k];
  known.products = matchItem(known);
  // Grundstufe neu; Aufwertungen (Angriffe, EPSS, Angriffscode) setzen die späteren Schritte wieder
  if (known.level !== 1) { known.level = baseLevel(known); delete known.why; }
  if (it.cvss && it.cvss < 7 && !known.products.some(p => ALL_SEV.has(p))) known.low = 1; else delete known.low;
}
try {
  const log = await getJson(DELTA_URL);
  const todo = new Map();
  for (const d of log) {
    if (d.fetchTime <= since) continue;
    if (d.fetchTime > newest) newest = d.fetchTime;
    for (const n of d.new ?? []) if (!items.has(n.cveId) && /^https:\/\/raw\.githubusercontent\.com\/CVEProject\/cvelistV5\//.test(n.githubLink)) todo.set(n.cveId, n.githubLink);
    // Auch unbekannte: der CVSS-Wert wird oft erst Stunden oder Tage später nachgetragen
    for (const n of d.updated ?? []) if ((items.has(n.cveId) || +n.cveId.slice(4, 8) >= +keepFrom.slice(0, 4)) && /^https:\/\/raw\.githubusercontent\.com\/CVEProject\/cvelistV5\//.test(n.githubLink)) todo.set(n.cveId, n.githubLink);
  }
  for (const [id, u] of old.meta.cveRetry ?? []) if (!todo.has(id)) todo.set(id, u);
  const queue = [...todo.entries()];
  scanned = queue.length;
  const worker = async () => {
    for (let e; (e = queue.pop());) {
      try {
        const rec = await getJson(e[1], 2), known = items.get(e[0]);
        if (known) { refresh(known, rec); continue; }
        const it = fromCve(rec); if (it && it.date >= keepFrom) put(it);
      } catch { failed++; retry.push(e); }
    }
  };
  await Promise.all(Array.from({ length: 12 }, worker));
  if (failed > scanned / 4) newest = since; // zu viele Fehler: beim nächsten Lauf wiederholen
} catch (e) {
  console.warn('CVE-Liste nicht verarbeitet:', e.message);
  newest = since;
}

// ---- Einmaliger Nachlauf aus der vollständigen CVE-Liste (12 Monate) ---------------
// Der frühere Nachlauf über die NVD war lückenhaft (NVD-Rückstau). Der Workflow klont dafür
// einmalig cves/2025 und cves/2026 aus cvelistV5 und setzt CVE_DIR.
let cveBase = old.meta.cveBase ?? 0;
if (process.env.CVE_DIR && cveBase < 2) {
  const { readdirSync, readFileSync } = await import('node:fs');
  const from = new Date(now - KEV_DAYS * DAY).toISOString().slice(0, 10);
  let files = 0, added = 0, upd = 0;
  const walk = dir => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = dir + '/' + e.name;
      if (e.isDirectory()) { walk(p); continue; }
      if (!e.name.endsWith('.json')) continue;
      files++;
      const id = e.name.slice(0, -5);
      const s = readFileSync(p, 'utf8');
      if (items.has(id)) { try { refresh(items.get(id), JSON.parse(s)); upd++; } catch { /* defekter Datensatz */ } continue; }
      const dp = (s.match(/"datePublished":\s*"([^"]+)"/) ?? [])[1];
      if (!dp || dp.slice(0, 10) < from) continue;
      try { const it = fromCve(JSON.parse(s)); if (it) { put(it); added++; } } catch { /* defekter Datensatz */ }
    }
  };
  try { for (const y of readdirSync(process.env.CVE_DIR).filter(y => /^\d{4}$/.test(y))) walk(process.env.CVE_DIR + '/' + y); if (files > 100000) cveBase = 2; } catch (e) { console.warn('CVE-Nachlauf:', e.message); }
  console.log(`CVE-Nachlauf aus der CVE-Liste: ${files} Datensätze geprüft, ${added} übernommen, ${upd} abgeglichen`);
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
  const bf = (await readData('backfill.json', null)) ?? (await readJson('data/backfill.json', null));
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
  await writeData('backfill.json', st);
  console.log(`Nachlauf 12 Monate: ${added} übernommen, noch ${st.queue.length} zu prüfen, ${st.todo.length} NVD-Abfragen offen${st.done ? ' – abgeschlossen' : ''}`);
}

function fromCve(rec, exploited = false) {
  const _na = naOf(rec);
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
  const ver = verOf(cna);
  const wp = (/^(WPScan|Wordfence|Patchstack)$/i.test(rec.cveMetadata.assignerShortName ?? '') && /wordpress|wp-content|wpscan|\bplugin\b/i.test(desc + ' ' + (cna.title ?? ''))) || undefined;
  const products = matchItem({ vendor, product, aff: affAll, title: clean(cna.title, 240), src: 'cve', wp, cvss, level: exploited ? 1 : 0 });
  // Produkte mit allSev (z. B. ServiceNow): alle Lücken, auch mittlere – sonst ab CVSS 7
  const allSev = products.some(p => ALL_SEV.has(p));
  if (!exploited && cvss < 7 && !allSev) return null;
  if (!exploited && cvss < 9 && !products.length) return null;
  const cwes = [...new Set([cna, ...adp].flatMap(c => c.problemTypes ?? []).flatMap(p => p.descriptions ?? []).map(d => d.cweId).filter(Boolean))].slice(0, 4);
  return {
    id: rec.cveMetadata.cveId, src: 'cve', level: cvss >= 9 ? 2 : 3, cvss: cvss || null,
    date: (rec.cveMetadata.datePublished ?? now.toISOString()).slice(0, 10),
    vendor, product, title: clean(cna.title, 200), desc: desc.slice(0, 450),
    exploited: false, ransomware: false, due: null, cwes,
    links: (cna.references ?? []).map(r => r.url).filter(u => /^https:\/\//.test(u)).slice(0, 4),
    aff: affAll, ver, products, wp, ssvc: ssvcOf(rec), na: _na, naChk: 1,
  };
}
// CISA-Bewertung (Vulnrichment, CC0) im CVE-Datensatz: Ausnutzung none | poc | active
// Vom Anbieter bereits behoben, Kunden müssen nichts tun (CVE-Tag „exclusively-hosted-service“)
function naOf(rec) { return [rec?.containers?.cna, ...(rec?.containers?.adp ?? [])].some(c => (c?.tags ?? []).includes('exclusively-hosted-service')) || undefined; }
function ssvcOf(rec) {
  for (const a of rec?.containers?.adp ?? []) for (const m of a.metrics ?? []) {
    if (m.other?.type !== 'ssvc') continue;
    const ex = (m.other.content?.options ?? []).find(o => o.Exploitation)?.Exploitation;
    if (ex) return String(ex).toLowerCase();
  }
  return 'none';
}
// Betroffene Versionen kompakt: [Produkt, ab Version, '<' | '<=' | '', bis Version]
function verOf(cna) {
  const out = [];
  for (const a of cna.affected ?? []) for (const v of a.versions ?? []) {
    if (v.status && v.status !== 'affected') continue;
    const op = v.lessThan ? '<' : v.lessThanOrEqual ? '<=' : '';
    const to = clean(v.lessThan ?? v.lessThanOrEqual ?? '', 40);
    const from = clean(v.version ?? '', 40);
    if (!from && !to) continue;
    out.push([clean(a.product ?? '', 60), from === '0' && to ? '' : from, op, to === '*' ? '' : to]);
    if (out.length >= 12) return out;
  }
  return out;
}

// ---- Ältere Meldungen ohne vollständige Produktliste einmalig nachladen
{
  const cveUrl = id => { const [, y, n] = id.split('-'); return `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${y}/${Math.floor(+n / 1000)}xxx/${id}.json`; };
  for (const it of items.values()) if (it.src === 'kev') { const o = oldById.get(it.id); if (o?.ver) { it.ver = o.ver; it.aff = o.aff; } if (o?.ssvc) it.ssvc = o.ssvc; if (o?.pub) it.pub = o.pub; if (o?.naChk) { it.naChk = 1; it.na = o.na; } }
  const queue = [...items.values()].filter(i => (i.src === 'cve' && (!i.aff || !i.ver)) || (i.src === 'kev' && !i.ver));
  let done = 0;
  const worker = async () => {
    for (let it; (it = queue.pop());) {
      try {
        const rec = await getJson(cveUrl(it.id), 2);
        const names = (rec.containers?.cna?.affected ?? []).map(a => a.product).filter(p => p && !/^(n\/a|unknown|unspecified)$/i.test(p));
        const n = [...new Set(names.map(p => clean(p, 80)))];
        it.aff = (it.src === 'kev' ? [...new Set([it.product, ...n])] : n).slice(0, 15);
        it.ver = verOf(rec.containers?.cna ?? {}); done++;
      } catch { /* nächster Lauf */ }
    }
  };
  await Promise.all(Array.from({ length: 12 }, worker));
  if (done) console.log(`Produktlisten nachgeladen: ${done}`);
  // CISA-Bewertung für ältere Meldungen einmalig nachladen (max. 2500 je Lauf)
  const sq = [...items.values()].filter(i => ((i.src === 'cve' || i.src === 'kev') && (!i.ssvc || !i.naChk)) || (i.src === 'kev' && !i.pub)).slice(0, 2500);
  let sd = 0; const t0 = Date.now();
  const sw = async () => { for (let it; (it = sq.pop()) && Date.now() - t0 < 4 * 60000;) { try { const rec = await getJson(cveUrl(it.id), 2); it.ssvc = ssvcOf(rec); it.na = naOf(rec); it.naChk = 1; if (it.src === 'kev') it.pub = String(rec.cveMetadata?.datePublished ?? '').slice(0, 10) || '-'; sd++; } catch { /* nächster Lauf */ } } };
  await Promise.all(Array.from({ length: 16 }, sw));
  if (sd) console.log(`CISA-Bewertung nachgeladen: ${sd}, offen ${[...items.values()].filter(i => (i.src === 'cve' || i.src === 'kev') && (!i.ssvc || !i.naChk)).length}`);
}

// ---- Zuordnung bei jedem Lauf neu berechnen (Katalog kann sich geändert haben)
for (const it of items.values()) it.products = matchItem(it);

// ---- BSI/CERT-Bund (WID): nur Verweis + Risikostufe, keine Texte -----------------
// Quelle: CSAF-Provider von CERT-Bund (TLP:CLEAR). Laut BSI-Nutzungsbedingungen ist Verlinken
// frei; Texte werden ohne Zustimmung des BSI NICHT übernommen.
const CSAF_META = 'https://cert-bund.de/.well-known/csaf/provider-metadata.json';
const WID_DAYS = 60;
const widMap = (await readData('wid.json', null)) ?? (await readJson('data/wid.json', { since: null, cves: {} }));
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
      for (const x of (await r.text()).split('\n').map(l => l.split(',').map(t => t.trim().replace(/^"|"$/g, ''))))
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
await writeData('wid.json', widMap);
for (const it of items.values()) { const w = widMap.cves[it.id]; if (w) it.wid = { id: w.id, sev: w.sev }; else delete it.wid; }

// ---- Weitere Quellen: GitHub Advisory DB, Red Hat, Siemens, Cisco, Microsoft, CERT-EU, CERT.at ----
// Pro Lücke werden kurze Verweise (refs) gesammelt. Texte nur, wo die Lizenz es erlaubt (CC BY 4.0).
const T_START = Date.now(), BUDGET = 16 * 60000;
const timeLeft = () => Date.now() - T_START < BUDGET;
const R = (await readData('refs.json', null)) ?? (await readJson('data/refs.json', { src: {}, cves: {} }));
const S = name => (R.src[name] ??= {});
const addRef = (cve, ref) => {
  if (!/^(CVE-\d{4}-\d+|GHSA-[\w-]+)$/.test(cve ?? '')) return;
  const list = (R.cves[cve] ??= []);
  const i = list.findIndex(r => r.s === ref.s && r.id === ref.id);
  if (i >= 0) list[i] = ref; else list.push(ref);
};
const yearAgo = new Date(now - KEV_DAYS * DAY);
const sevDe = s => ({ critical: 'kritisch', important: 'hoch', high: 'hoch', moderate: 'mittel', medium: 'mittel', low: 'niedrig' }[String(s).toLowerCase()] ?? '');
const stat = {};
const getText = async (url, opt = {}) => { const r = await fetch(url, { ...opt, signal: AbortSignal.timeout(120000) }); if (!r.ok) throw new Error(`${r.status} ${url}`); return r.text(); };

// a) GitHub Advisory Database (CC BY 4.0): Open-Source-Pakete
try {
  const st = S('ghsa'); let n = 0, created = 0;
  const hdr = { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', ...(process.env.GITHUB_TOKEN ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}) };
  for (const sev of ['critical', 'high']) {
    const key = 'since_' + sev;
    let url = `https://api.github.com/advisories?type=reviewed&severity=${sev}&per_page=100&sort=updated&direction=asc&updated=%3E%3D${(st[key] ?? yearAgo.toISOString()).slice(0, 10)}`;
    while (url && timeLeft()) {
      const r = await fetch(url, { headers: hdr, signal: AbortSignal.timeout(60000) });
      if (!r.ok) throw new Error(`GHSA ${r.status}`);
      const arr = await r.json();
      for (const a of arr) {
        n++; st[key] = a.updated_at;
        if (a.withdrawn_at) continue;
        const pk = (a.vulnerabilities ?? []).filter(v => v.package?.name);
        const ecos = [...new Set(pk.map(v => v.package.ecosystem))];
        const fix = pk.filter(v => v.first_patched_version).map(v => `${v.package.name} ${typeof v.first_patched_version === 'string' ? v.first_patched_version : v.first_patched_version.identifier}`).slice(0, 4);
        const id = a.cve_id || a.ghsa_id, date = (a.published_at ?? '').slice(0, 10);
        addRef(id, { s: 'ghsa', id: a.ghsa_id, u: a.html_url, pk: pk.map(v => `${v.package.ecosystem}:${v.package.name}`).slice(0, 4), fix, d: date });
        if (!items.has(id) && date >= yearAgo.toISOString().slice(0, 10)) {
          const score = a.cvss_severities?.cvss_v4?.score || a.cvss_severities?.cvss_v3?.score || a.cvss?.score || null;
          const it = {
            id, src: 'ghsa', level: sev === 'critical' ? 2 : 3, cvss: score, date,
            vendor: ecos.join(', '), product: [...new Set(pk.map(v => v.package.name))].slice(0, 3).join(', '),
            title: clean(a.summary, 200), desc: clean(String(a.description ?? '').replace(/[#*`>_\[\]]/g, ' '), 450),
            exploited: false, ransomware: false, due: null, cwes: (a.cwes ?? []).map(c => c.cwe_id).slice(0, 4),
            links: [a.html_url], eco: ecos, aff: [...new Set(pk.map(v => v.package.name))].slice(0, 15),
            ver: pk.slice(0, 12).map(v => [v.package.name, '', '', String(v.vulnerable_version_range ?? '')]),
          };
          it.products = matchItem(it);
          if (it.products.length || it.level === 2) { put(it); created++; }
        }
      }
      const next = (r.headers.get('link') ?? '').match(/<([^>]+)>;\s*rel="next"/);
      url = next ? next[1] : null;
    }
  }
  stat.ghsa = `${n} geprüft, ${created} neu`;
} catch (e) { stat.ghsa = 'Fehler: ' + e.message; }

// b) Red Hat Security Data API (CC BY 4.0): Einstufung + Errata
try {
  const st = S('redhat'); let n = 0;
  const after = st.backfilled ? new Date(now - 21 * DAY).toISOString().slice(0, 10) : yearAgo.toISOString().slice(0, 10);
  for (let page = st.backfilled ? 1 : (st.page ?? 1); timeLeft(); page++) {
    const arr = await getJson(`https://access.redhat.com/hydra/rest/securitydata/cve.json?after=${after}&per_page=1000&page=${page}`, 2);
    if (!Array.isArray(arr) || !arr.length) { st.backfilled = true; delete st.page; break; }
    for (const c of arr) {
      n++;
      if (!(c.advisories?.length) && !items.has(c.CVE)) continue;
      addRef(c.CVE, { s: 'redhat', id: c.CVE, u: `https://access.redhat.com/security/cve/${c.CVE}`, sev: sevDe(c.severity), adv: (c.advisories ?? []).slice(0, 3), d: String(c.public_date ?? '').slice(0, 10) });
    }
    if (!st.backfilled) st.page = page + 1;
  }
  stat.redhat = `${n} geprüft${st.backfilled ? '' : ', Nachlauf läuft'}`;
} catch (e) { stat.redhat = 'Fehler: ' + e.message; }

// c) CSAF: Siemens, CISA ICS, NCSC-NL – nur Kennung, Einstufung, Link
async function csafSource(name, metaUrl, opt = {}) {
  const st = S(name); let n = 0;
  if (st.since) st.since = String(st.since).replace(/["\s]/g, '');
  const since = st.since ?? yearAgo.toISOString();
  let newest = since;
  let meta;
  try { meta = metaUrl.endsWith('/') ? { distributions: [{ directory_url: metaUrl }] } : await getJson(metaUrl, 2); }
  catch (e) { if (!opt.dir) throw e; meta = { distributions: [{ directory_url: opt.dir }] }; }
  const urls = [];
  for (const dist of meta.distributions ?? []) {
    for (const f of dist.rolie?.feeds ?? []) {
      if (!/^https:\/\//.test(f.url ?? '') || !/white|clear/i.test(f.tlp_label ?? 'CLEAR')) continue;
      const feed = (await getJson(f.url, 2)).feed ?? {};
      for (const en of feed.entry ?? []) {
        const upd = String(en.updated ?? en.published ?? '');
        const src = en.content?.src ?? (en.link ?? []).find(l => l.rel === 'self')?.href;
        if (upd > since && /^https:\/\//.test(src ?? '')) { urls.push([upd, src]); }
      }
    }
    if (/^https:\/\//.test(dist.directory_url ?? '') && !dist.rolie) {
      const base = dist.directory_url.replace(/\/?$/, '/');
      for (const x of (await getText(base + 'changes.csv')).split('\n').map(l => l.split(',').map(t => t.replace(/^"|"$/g, '').trim())))
        if (x[0] && x[1] > since) urls.push([x[1], base + x[0]]);
    }
  }
  urls.sort((a, b) => a[0].localeCompare(b[0]));
  const queue = urls.slice(0, 1500);
  const worker = async () => {
    for (let e; (e = queue.shift()) && timeLeft();) {
      try {
        const d = await getJson(e[1], 2), doc = d.document ?? {};
        const id = String(doc.tracking?.id ?? '').slice(0, 60);
        const refs = doc.references ?? [];
        const u = (opt.pick && refs.find(r => opt.pick.test(r.url ?? ''))) ?.url ?? (refs.find(r => r.category === 'self' && /\.html?$|\/content\/|\/productcert\/html\//.test(r.url ?? '')) ?? refs.find(r => r.category === 'self' && !/\.json$/.test(r.url ?? '')) ?? {}).url ?? opt.link?.(id);
        const rank = { critical: 4, high: 3, medium: 2, moderate: 2, low: 1 };
        let top = String(doc.aggregate_severity?.text ?? '').toLowerCase();
        if (!rank[top]) for (const v of d.vulnerabilities ?? []) for (const sc of v.scores ?? []) { const b = String(sc.cvss_v3?.baseSeverity ?? sc.cvss_v4?.baseSeverity ?? '').toLowerCase(); if ((rank[b] ?? 0) > (rank[top] ?? 0)) top = b; }
        const sev = sevDe(top);
        const date = String(doc.tracking?.current_release_date ?? '').slice(0, 10);
        for (const v of d.vulnerabilities ?? []) if (v.cve && /^https:\/\//.test(u ?? '')) addRef(v.cve, { s: name, id, u, sev, d: date, ...(opt.title ? { t: clean(doc.title, 140) } : {}) });
        n++; if (e[0] > newest) newest = e[0];
      } catch { /* einzelnes Dokument überspringen */ }
    }
  };
  await Promise.all(Array.from({ length: 6 }, worker));
  st.since = newest;
  return `${n} Dokumente${urls.length > n ? `, ${urls.length - n} offen` : ''}`;
}
for (const [name, url, opt] of [
  ['siemens', 'https://cert-portal.siemens.com/productcert/csaf/provider-metadata.json'],
  // CISA ICS-Advisories (Industrie, Gebäudetechnik, Medizingeräte) – Werk der US-Regierung, gemeinfrei
  ['icsa', 'https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/', { pick: /cisa\.gov\/news-events\/ics-(medical-)?advisories/, title: true }],
  // NCSC-NL (Niederlande): nur Kennung, Einstufung, Link
  ['ncscnl', 'https://advisories.ncsc.nl/.well-known/csaf/provider-metadata.json', { dir: 'https://advisories.ncsc.nl/csaf/v2/', link: id => `https://advisories.ncsc.nl/advisory?id=${encodeURIComponent(id)}` }],
]) {
  try { stat[name] = timeLeft() ? await csafSource(name, url, opt) : 'übersprungen (Zeit)'; } catch (e) { stat[name] = 'Fehler: ' + e.message; }
}

// d) Microsoft Security Update Guide (CVRF-API): Einstufung, „wird angegriffen“, KB-Nummer
try {
  const st = S('msrc'); st.months ??= {}; let n = 0;
  const hdr = { headers: { Accept: 'application/json' } };
  const upd = JSON.parse(await getText('https://api.msrc.microsoft.com/cvrf/v3.0/updates', hdr)).value ?? [];
  const months = upd.filter(m => new Date(m.InitialReleaseDate) >= yearAgo && st.months[m.ID] !== m.CurrentReleaseDate);
  for (const m of months) {
    if (!timeLeft()) break;
    const doc = JSON.parse(await getText(m.CvrfUrl, hdr));
    const names = new Map();
    const walk = b => { for (const p of b?.FullProductName ?? []) names.set(p.ProductID, p.Value); for (const c of b?.Branch ?? []) walk(c); };
    walk(doc.ProductTree); for (const p of doc.ProductTree?.FullProductName ?? []) names.set(p.ProductID, p.Value);
    const rank = { critical: 4, important: 3, moderate: 2, low: 1 };
    for (const v of doc.Vulnerability ?? []) {
      if (!/^CVE-/.test(v.CVE ?? '')) continue;
      let sev = '', ex = false, likely = false;
      for (const t of v.Threats ?? []) {
        const val = String(t.Description?.Value ?? '');
        if (t.Type === 3 && (rank[val.toLowerCase()] ?? 0) > (rank[sev] ?? 0)) sev = val.toLowerCase();
        if (t.Type === 1) { if (/Exploited:Yes/i.test(val)) ex = true; if (/Exploitation More Likely|Exploitation Detected/i.test(val)) likely = true; }
      }
      const kb = [...new Set((v.Remediations ?? []).filter(r => r.Type === 2).map(r => String(r.Description?.Value ?? '')).filter(x => /^\d{6,8}$/.test(x)))].slice(0, 3);
      const pid = [...new Set((v.ProductStatuses ?? []).flatMap(s => s.ProductID ?? []))];
      const pn = [...new Set(pid.map(i => String(names.get(i) ?? '').replace(/ for (x64|x86|ARM64|32-bit|64-bit)[^,]*$/i, '').replace(/ \(.*\)$/, '')).filter(Boolean))].slice(0, 12);
      addRef(v.CVE, { s: 'msrc', id: v.CVE, u: `https://msrc.microsoft.com/update-guide/vulnerability/${v.CVE}`, sev: sevDe(sev), ex, likely, kb, pn, d: String(m.InitialReleaseDate).slice(0, 10) });
      n++;
    }
    st.months[m.ID] = m.CurrentReleaseDate;
  }
  stat.msrc = `${months.length} Monate, ${n} CVEs`;
} catch (e) { stat.msrc = 'Fehler: ' + e.message; }

// e) CERT-EU (CC BY 4.0): Titel + Link
try {
  const st = S('certeu'); st.max ??= {}; let n = 0;
  const y0 = now.getUTCFullYear();
  for (const y of [y0 - 1, y0]) {
    let miss = 0;
    for (let k = (st.max[y] ?? 0) + 1; miss < 3 && timeLeft(); k++) {
      const id = `${y}-${String(k).padStart(3, '0')}`, u = `https://cert.europa.eu/publications/security-advisories/${id}/`;
      let j;
      try { j = await getJson(u + 'json', 1); } catch { miss++; continue; }
      miss = 0; st.max[y] = k; n++;
      const txt = JSON.stringify(j);
      const date = (String(j.publish_date ?? '').match(/(\d{2})-(\d{2})-(\d{4})/) ?? []).slice(1).reverse().join('-') || `${y}-01-01`;
      for (const cve of new Set(txt.match(/CVE-\d{4}-\d{4,}/g) ?? [])) addRef(cve, { s: 'certeu', id, u, t: clean(j.title, 140), d: date });
    }
  }
  stat.certeu = `${n} neue Advisories`;
} catch (e) { stat.certeu = 'Fehler: ' + e.message; }

// f) CERT.at: nur Link (keine Lizenz für Texte)
try {
  const xml = await getText('https://www.cert.at/cert-at.de.warnings.rss_2.0.xml');
  let n = 0;
  for (const m of xml.matchAll(/<item>([\s\S]*?)<\/item>/g)) {
    const link = (m[1].match(/<link>\s*(https:\/\/www\.cert\.at\/[^<\s]+)\s*<\/link>/) ?? [])[1];
    const pd = (m[1].match(/<pubDate>([^<]+)<\/pubDate>/) ?? [])[1];
    if (!link) continue;
    const d = pd ? new Date(pd.replace(/GMT([+-]\d{4})/, '$1')).toISOString().slice(0, 10) : '';
    for (const cve of new Set(m[1].match(/CVE-\d{4}-\d{4,}/g) ?? [])) { addRef(cve, { s: 'certat', id: link.split('/').pop().slice(0, 60), u: link, d }); n++; }
  }
  stat.certat = `${n} Verweise`;
} catch (e) { stat.certat = 'Fehler: ' + e.message; }

// e) Mozilla Security Advisories (MPL 2.0): Firefox/Thunderbird – auch Lücken ohne CVSS-Wert
try {
  const st = S('mozilla'); st.next ??= {}; let n = 0, created = 0;
  const MON = { january: 0, february: 1, march: 2, april: 3, may: 4, june: 5, july: 6, august: 7, september: 8, october: 9, november: 10, december: 11 };
  const deDate = t => { const m = String(t).trim().match(/^(\w+)\s+(\d+),\s*(\d{4})/); return m && MON[m[1].toLowerCase()] != null ? new Date(Date.UTC(+m[3], MON[m[1].toLowerCase()], +m[2])).toISOString().slice(0, 10) : ''; };
  for (const y of [now.getUTCFullYear() - 1, now.getUTCFullYear()]) {
    let k = st.next[y] ?? 1, miss = 0;
    while (timeLeft() && miss < 3) {
      const id = `mfsa${y}-${String(k + miss).padStart(2, '0')}`;
      const r = await fetch(`https://raw.githubusercontent.com/mozilla/foundation-security-advisories/master/announce/${y}/${id}.yml`, { signal: AbortSignal.timeout(30000) });
      if (r.status === 404) { miss++; continue; }
      if (!r.ok) throw new Error(`${r.status} ${id}`);
      const txt = await r.text(); k += miss + 1; miss = 0; st.next[y] = k; n++;
      const d = deDate(txt.match(/^announced:\s*(.+)$/m)?.[1]);
      if (!d || d < yearAgo.toISOString().slice(0, 10)) continue;
      const fixed = [...(txt.match(/^fixed_in:\s*\n((?:\s*-\s*.+\n)+)/m)?.[1] ?? '').matchAll(/-\s*(.+)/g)].map(m => m[1].trim()).slice(0, 4);
      const prods = fixed.map(f => { const m = f.match(/^(.*?)\s+([\d.]+(?:esr)?)$/i); return m ? [m[1], m[2]] : [f, '']; });
      const u = `https://www.mozilla.org/en-US/security/advisories/${id}/`;
      const lines = txt.split('\n');
      for (let i = 0; i < lines.length; i++) {
        const cve = lines[i].match(/^\s{2}(CVE-\d{4}-\d+):\s*$/)?.[1];
        if (!cve) continue;
        let title = '', imp = '';
        for (let j = i + 1; j < lines.length && /^\s{4}/.test(lines[j]); j++) {
          const t = lines[j].match(/^\s{4}title:\s*(.+)$/)?.[1]; if (t) title = t.replace(/^['"]|['"]$/g, '');
          const p = lines[j].match(/^\s{4}impact:\s*(\w+)/)?.[1]; if (p) imp = p.toLowerCase();
        }
        addRef(cve, { s: 'mozilla', id: `MFSA ${y}-${String(k - 1).padStart(2, '0')}`, u, sev: sevDe(imp), fix: fixed, d });
        const ex = items.get(cve);
        if (ex?.src === 'moz') {
          ex.aff = [...new Set([...ex.aff, ...prods.map(p => p[0])])]; ex.product = ex.aff.join(', ');
          ex.ver = [...ex.ver, ...prods.filter(p => p[1]).map(p => [p[0], '', '<', p[1]])].slice(0, 12); ex.products = matchItem(ex);
          if (imp === 'critical' && ex.base === 3) ex.level = ex.base = 2;
        } else if ((imp === 'critical' || imp === 'high') && !ex) {
          const it = {
            id: cve, src: 'moz', level: imp === 'critical' ? 2 : 3, base: imp === 'critical' ? 2 : 3, cvss: null, date: d,
            vendor: 'Mozilla', product: [...new Set(prods.map(p => p[0]))].join(', '), title: clean(title, 200), desc: '',
            exploited: false, ransomware: false, due: null, cwes: [], links: [u],
            aff: [...new Set(prods.map(p => p[0]))], ver: prods.filter(p => p[1]).map(p => [p[0], '', '<', p[1]]),
          };
          it.products = matchItem(it);
          if (it.products.length) { put(it); created++; }
        }
      }
    }
  }
  stat.mozilla = `${n} Advisories, ${created} neu`;
} catch (e) { stat.mozilla = 'Fehler: ' + e.message; }

// f) Android-Sicherheitsbulletins (CC BY 4.0) über OSV, 1× täglich
try {
  const st = S('android'), day = now.toISOString().slice(0, 10);
  if (st.day !== day) {
    const { execSync } = await import('node:child_process');
    const dir = '/tmp/osv-android';
    execSync(`rm -rf ${dir} && mkdir -p ${dir} && curl -sSfL --max-time 180 -o ${dir}/all.zip https://osv-vulnerabilities.storage.googleapis.com/Android/all.zip && unzip -qo ${dir}/all.zip -d ${dir}/x`);
    const { readdir } = await import('node:fs/promises');
    const rank = { critical: 4, high: 3, moderate: 2, medium: 2, low: 1 };
    let n = 0, created = 0;
    for (const f of await readdir(`${dir}/x`)) {
      if (!f.endsWith('.json')) continue;
      const v = JSON.parse(await readFile(`${dir}/x/${f}`, 'utf8'));
      const d = String(v.published ?? '').slice(0, 10);
      if (!d || d < yearAgo.toISOString().slice(0, 10) || v.withdrawn) continue;
      const cve = (v.aliases ?? []).find(a => /^CVE-/.test(a)) ?? (/^CVE-/.test(v.id) ? v.id : null);
      if (!cve) continue;
      let sev = '';
      for (const a of v.affected ?? []) for (const s of [a.ecosystem_specific?.severity, a.database_specific?.severity, v.database_specific?.severity]) if (s && (rank[String(s).toLowerCase()] ?? 0) > (rank[sev] ?? 0)) sev = String(s).toLowerCase();
      const pk = [...new Set((v.affected ?? []).map(a => a.package?.name).filter(Boolean))].slice(0, 3);
      const av = [...new Set((v.affected ?? []).flatMap(a => a.versions ?? []))].slice(0, 8);
      const u = (v.references ?? []).find(r => /source\.android\.com/.test(r.url ?? ''))?.url ?? 'https://source.android.com/docs/security/bulletin';
      addRef(cve, { s: 'android', id: v.id, u, sev: sevDe(sev), pk, av, d }); n++;
      if ((sev === 'critical' || sev === 'high') && !items.has(cve)) {
        const pixel = pk.some(p => /pixel/i.test(p)) || /pixel/i.test(u);
        const it = {
          id: cve, src: 'android', level: sev === 'critical' ? 2 : 3, base: sev === 'critical' ? 2 : 3, cvss: null, date: d,
          vendor: 'Google', product: pixel ? 'Pixel' : 'Android', title: `${pixel ? 'Pixel' : 'Android'}: Lücke in ${pk.join(', ') || 'System'}`, desc: '',
          exploited: false, ransomware: false, due: null, cwes: [], links: [u],
          aff: [pixel ? 'Pixel' : 'Android'], ver: av.map(x => ['Android', x, '', '']),
        };
        it.products = matchItem(it);
        if (it.products.length) { put(it); created++; }
      }
    }
    st.day = day;
    stat.android = `${n} Einträge, ${created} neu`;
  } else stat.android = 'heute schon geladen';
} catch (e) { stat.android = 'Fehler: ' + e.message; }

// g) EU-Schwachstellendatenbank EUVD (ENISA): nur Kennung, Link und „wird ausgenutzt“, 1× täglich
try {
  const st = S('euvd'), day = now.toISOString().slice(0, 10);
  if (st.day !== day) {
    let n = 0, page = 0, total = Infinity, base = null;
    const exp = [];
    while (page * 100 < total && page < 60 && timeLeft()) {
      let j = null;
      for (const ep of base ? [base] : ['search', 'vulnerabilities']) {
        const r = await fetch(`https://euvdservices.enisa.europa.eu/api/${ep}?exploited=true&size=100&page=${page}`, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(60000) });
        if (r.ok) { j = await r.json(); base = ep; break; }
      }
      if (!j) throw new Error('API nicht erreichbar');
      total = j.total ?? 0;
      for (const v of j.items ?? []) {
        const cves = [...new Set(String(v.aliases ?? '').match(/CVE-\d{4}-\d+/g) ?? [])];
        for (const cve of cves) {
          const prev = (R.cves[cve] ?? []).find(r => r.s === 'euvd');
          addRef(cve, { s: 'euvd', id: v.id, u: `https://euvd.enisa.europa.eu/vulnerability/${v.id}`, ex: true, d: prev?.d ?? day });
          const pub = new Date(v.datePublished ?? v.dateUpdated ?? 0);
          if (!items.has(cve) && !isNaN(pub) && pub >= yearAgo) exp.push(cve);
          n++;
        }
      }
      page++;
    }
    // Ausgenutzte Lücken, die wir noch nicht kennen: Datensatz aus der CVE-Liste holen
    let created = 0;
    for (const cve of [...new Set(exp)].slice(0, 300)) {
      const [, y, num] = cve.split('-');
      try {
        const it = fromCve(await getJson(`https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${y}/${Math.floor(+num / 1000)}xxx/${cve}.json`, 2), true);
        if (it) { put(it); created++; }
      } catch { /* */ }
    }
    st.day = day;
    stat.euvd = `${n} ausgenutzte Lücken, ${created} neu`;
  } else stat.euvd = 'heute schon geladen';
} catch (e) { stat.euvd = 'Fehler: ' + e.message; }

// h) Ubuntu Security Notices: nur Kennung, Pakete und Link (Fakten, CC BY-SA 4.0)
try {
  const st = S('ubuntu'); let n = 0;
  const since = st.since ?? yearAgo.toISOString();
  let newest = since;
  for (let off = 0; off < 3000 && timeLeft(); off += 20) {
    const j = await getJson(`https://ubuntu.com/security/notices.json?limit=20&offset=${off}`, 2);
    const arr = j.notices ?? [];
    if (!arr.length) break;
    let older = false;
    for (const x of arr) {
      const pub = String(x.published ?? '');
      if (pub && pub <= since) { older = true; continue; }
      if (pub > newest) newest = pub;
      const cves = [...new Set([...(x.cves_ids ?? []), ...(x.cves ?? []).map(c => typeof c === 'string' ? c : c.id)].filter(c => /^CVE-/.test(c ?? '')))];
      const pk = [...new Set(Object.values(x.release_packages ?? {}).flat().map(p => p?.name).filter(Boolean))].slice(0, 4);
      for (const cve of cves) addRef(cve, { s: 'ubuntu', id: x.id, u: `https://ubuntu.com/security/notices/${x.id}`, pk, d: pub.slice(0, 10) });
      n++;
    }
    if (older) break;
  }
  st.since = newest;
  stat.ubuntu = `${n} Hinweise`;
} catch (e) { stat.ubuntu = 'Fehler: ' + e.message; }

// i) Debian Security Advisories (DSA): nur Kennung, Paket, behobene Version und Link, 1× täglich
try {
  const st = S('debian'), day = now.toISOString().slice(0, 10);
  if (st.day !== day) {
    const txt = await getText('https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DSA/list');
    let n = 0, cur = null;
    const keep = yearAgo.toISOString().slice(0, 10);
    const flush = () => { if (cur && cur.d >= keep) { for (const cve of cur.cves) addRef(cve, { s: 'debian', id: cur.id, u: `https://security-tracker.debian.org/tracker/${cur.id}`, pk: [cur.pk], fix: cur.fix.slice(0, 3), d: cur.d }); n++; } };
    for (const line of txt.split('\n')) {
      const h = line.match(/^\[(\d{1,2} \w{3} \d{4})\]\s+(DSA-[\d-]+)\s+(\S+)/);
      if (h) { flush(); const dt = new Date(h[1] + ' UTC'); cur = { d: isNaN(dt) ? '' : dt.toISOString().slice(0, 10), id: h[2], pk: h[3], cves: [], fix: [] }; if (cur.d && cur.d < keep) { cur = null; break; } continue; }
      if (!cur) continue;
      const c = line.match(/^\s+\{(.+)\}/); if (c) cur.cves.push(...(c[1].match(/CVE-\d{4}-\d+/g) ?? []));
      const f = line.match(/^\s+\[(\w+)\]\s+-\s+(\S+)\s+(\S+)/); if (f) cur.fix.push(`${f[1]}: ${f[2]} ${f[3]}`);
    }
    flush();
    st.day = day;
    stat.debian = `${n} DSA`;
  } else stat.debian = 'heute schon geladen';
} catch (e) { stat.debian = 'Fehler: ' + e.message; }

// ---- Herstellerhinweise mit Angaben zu bestätigten Angriffen (nur Fakten + Link) ----
const forceCves = new Set(); // ausgenutzte Lücken, die wir noch nicht kennen
const strip = h => String(h ?? '').replace(/<[^>]+>/g, ' ').replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;|&rsquo;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/\s+/g, ' ');
const rssItems = xml => [...String(xml).matchAll(/<(item|entry)[\s>][\s\S]*?<\/\1>/g)].map(m => {
  const x = m[0], tag = t => strip((x.match(new RegExp(`<${t}[^>]*>([\\s\\S]*?)<\\/${t}>`)) ?? [])[1]?.replace(/<!\[CDATA\[|\]\]>/g, '') ?? '').trim();
  return { title: tag('title'), link: tag('link') || (x.match(/<link[^>]*href="([^"]+)"/) ?? [])[1] || '', desc: tag('description') || tag('summary') || tag('content'), raw: x, date: tag('pubDate') || tag('published') || tag('updated') };
});
const isoOf = t => { const d = new Date(t); return isNaN(d) ? '' : d.toISOString().slice(0, 10); };

// j) Apple-Sicherheitsupdates: Liste der Updates + je Update die CVEs und „may have been exploited“
try {
  const st = S('apple'); st.seen ??= {}; let n = 0, ex = 0;
  const todayD = now.toISOString().slice(0, 10), recent = new Date(now - 21 * DAY).toISOString().slice(0, 10);
  const UA = { headers: { 'User-Agent': 'Mozilla/5.0 (IT-Sicherheitsradar; +https://github.com/SquaredP/it-sicherheitsradar)', 'Accept-Language': 'en-US' } };
  const html = await getText('https://support.apple.com/en-us/100100', UA);
  const rows = [...html.matchAll(/<tr>([\s\S]*?)<\/tr>/g)].map(m => m[1]);
  for (const r of rows) {
    if (!timeLeft()) break;
    const a = r.match(/<a href="((?:https:\/\/support\.apple\.com)?\/[^"]*?\/(\d{5,7}))"[^>]*>([\s\S]*?)<\/a>/);
    const tds = [...r.matchAll(/<td[^>]*>([\s\S]*?)<\/td>/g)].map(m => strip(m[1]).trim());
    if (!a || tds.length < 3) continue;
    const d = isoOf(tds[2] + ' UTC'); if (!d || d < yearAgo.toISOString().slice(0, 10)) continue;
    const id = a[2]; if (st.seen[id] && !(st.day !== todayD && d >= recent)) continue; // letzte 21 Tage 1× täglich neu (nachgetragene Lücken/Angriffe)
    const name = strip(a[3]).trim().slice(0, 80), u = `https://support.apple.com/en-us/${id}`;
    const page = await getText(u, UA);
    // Abschnitte je Lücke: Text bis zur nächsten CVE-Nummer
    const txt = strip(page);
    const parts = txt.split(/(?=CVE-\d{4}-\d{4,})/);
    for (let i = 0; i < parts.length; i++) {
      const cve = parts[i].match(/^CVE-\d{4}-\d{4,}/)?.[0]; if (!cve) continue;
      const ctx = (parts[i - 1] ?? '').slice(-900) + parts[i].slice(0, 200);
      const exp = /may have been exploited|exploited in an extremely sophisticated attack/i.test(ctx);
      addRef(cve, { s: 'apple', id: name, u, ex: exp || undefined, d });
      if (exp) { ex++; forceCves.add(cve); }
    }
    st.seen[id] = d; n++;
  }
  for (const [k, d] of Object.entries(st.seen)) if (d < yearAgo.toISOString().slice(0, 10)) delete st.seen[k];
  if (n || rows.length) st.day = todayD;
  stat.apple = `${n} Updates, ${ex} ausgenutzte Lücken`;
} catch (e) { stat.apple = 'Fehler: ' + e.message; }

// k) Chrome Releases (Google): Stable-Updates mit Einstufung und „exploit … exists in the wild“
try {
  const st = S('chrome'); let n = 0, created = 0, ex = 0;
  // Google veröffentlicht den Beitrag oft zuerst ohne Lückenliste -> die letzten 21 Tage immer neu lesen
  if (st.v !== 3) { st.v = 3; delete st.since; }
  const back = new Date(now - 21 * DAY).toISOString(), last = st.since ?? yearAgo.toISOString();
  const since = last < back ? last : back; let newest = last;
  const entries = [], empty = [], seenPosts = [];
  for (let start = 1; start < 3000; start += 150) {
    const j = await getJson(`https://chromereleases.googleblog.com/feeds/posts/default/-/Desktop%20Update?alt=json&max-results=150&start-index=${start}`, 2);
    const arr = j.feed?.entry ?? []; entries.push(...arr);
    if (arr.length < 150 || arr.some(e => (e.published?.$t ?? '') <= since)) break;
  }
  for (const e of entries) {
    const title = e.title?.$t ?? '', pub = e.published?.$t ?? '';
    if (!/stable channel update for desktop/i.test(title) || pub <= since) continue;
    if (pub > newest) newest = pub;
    const html = e.content?.$t ?? '', d = pub.slice(0, 10); let txt = strip(html);
    const u = (e.link ?? []).find(l => l.rel === 'alternate')?.href ?? 'https://chromereleases.googleblog.com/';
    const ver = txt.match(/\b(\d{3}\.0\.\d{4}\.\d+)/)?.[1] ?? '';
    // Der Feed liefert manchmal eine alte Fassung ohne Lückenliste -> dann die Beitragsseite lesen
    const LIST = /\b(Critical|High|Medium|Low)\s*:?\s*CVE-\d{4}-\d+\s*[:\-–]?\s*[^.\[]{3}/;
    if (!LIST.test(txt) && pub >= back) { try { txt = strip(await getText(u, { headers: { 'User-Agent': 'Mozilla/5.0 (IT-Sicherheitsradar; +https://github.com/SquaredP/it-sicherheitsradar)' } })); } catch { /* nächster Lauf */ } if (!LIST.test(txt)) { empty.push(d); console.log('Chrome ohne Lückenliste:', d, title, u, txt.length, '|', txt.slice(Math.max(0, txt.search(/CVE-|security fix/i) - 80)).slice(0, 260)); } }
    if (pub >= back) seenPosts.push(`${d}=${(txt.match(/CVE-\d{4}-\d+/g) ?? []).length}`);
    const inWild = new Set(txt.match(/exploit for (CVE-\d{4}-\d+)[^.]{0,40}exists in the wild/gi)?.map(x => x.match(/CVE-\d{4}-\d+/)[0]) ?? []);
    for (const m of txt.matchAll(/\b(Critical|High|Medium|Low)\s*:?\s*(CVE-\d{4}-\d+)\s*[:\-–]?\s*([^.\[]{3,120})/g)) {
      const [, sv, cve, what] = m, imp = sv.toLowerCase(), exp = inWild.has(cve);
      addRef(cve, { s: 'chrome', id: ver ? `Chrome ${ver}` : 'Chrome', u, sev: sevDe(imp), ex: exp || undefined, d }); n++;
      if (exp) { ex++; forceCves.add(cve); }
      if ((imp === 'critical' || imp === 'high') && !items.has(cve)) {
        const it = { id: cve, src: 'chrome', level: imp === 'critical' ? 2 : 3, base: imp === 'critical' ? 2 : 3, cvss: null, date: d,
          vendor: 'Google', product: 'Chrome', title: `Chrome: ${clean(what, 160)}`, desc: '', exploited: false, ransomware: false, due: null, cwes: [],
          links: [u], aff: ['Chrome'], ver: ver ? [['Chrome', '', '<', ver]] : [] };
        it.products = matchItem(it); if (it.products.length) { put(it); created++; }
      }
    }
  }
  st.since = newest;
  stat.chrome = `${n} Lücken, ${created} neu, ${ex} ausgenutzt (${seenPosts.join(' ')})${empty.length ? `, ohne Lückenliste: ${empty.join(', ')}` : ''}`;
} catch (e) { stat.chrome = 'Fehler: ' + e.message; }

// l) Palo Alto Networks (RSS): Einstufung und „Exploit Maturity: ATTACKED“
try {
  let n = 0;
  for (const it of rssItems(await getText('https://security.paloaltonetworks.com/rss.xml'))) {
    const d = isoOf(it.date); if (d && d < yearAgo.toISOString().slice(0, 10)) continue;
    const cves = [...new Set(`${it.title} ${it.desc}`.match(/CVE-\d{4}-\d+/g) ?? [])];
    const sev = sevDe((`${it.title} ${it.desc}`.match(/Severity:\s*(\w+)/i) ?? [])[1] ?? '');
    const exp = /Exploit Maturity\s*:?\s*ATTACKED/i.test(it.desc);
    for (const cve of cves) { addRef(cve, { s: 'paloalto', id: cve, u: it.link || `https://security.paloaltonetworks.com/${cve}`, sev, ex: exp || undefined, d: d || now.toISOString().slice(0, 10) }); n++; if (exp) forceCves.add(cve); }
  }
  stat.paloalto = `${n} Verweise`;
} catch (e) { stat.paloalto = 'Fehler: ' + e.message; }

// m) Fortinet PSIRT (RSS + Advisory-Seite): CVE, Einstufung, „exploited in the wild“
try {
  const st = S('fortinet'); st.seen ??= {}; let n = 0;
  const todayF = now.toISOString().slice(0, 10), recentF = new Date(now - 21 * DAY).toISOString().slice(0, 10);
  for (const it of rssItems(await getText('https://www.fortiguard.com/rss/ir.xml'))) {
    const id = (it.link.match(/FG-IR-\d{2}-\d+/) ?? [])[0], d = isoOf(it.date) || now.toISOString().slice(0, 10);
    if (!id || !timeLeft() || (st.seen[id] && !(st.day !== todayF && d >= recentF))) continue; // letzte 21 Tage 1× täglich neu
    if (d < yearAgo.toISOString().slice(0, 10)) continue;
    let txt = `${it.title} ${it.desc}`;
    try { txt += ' ' + strip(await getText(`https://www.fortiguard.com/psirt/${id}`)); } catch { /* nur RSS */ }
    const sev = sevDe((txt.match(/Severity\s*:?\s*(Critical|High|Medium|Low)/i) ?? [])[1] ?? '');
    const exp = /exploited in the wild|observed this to be exploited|has observed an instance of this vulnerability being exploited/i.test(txt);
    for (const cve of new Set(txt.match(/CVE-\d{4}-\d+/g) ?? [])) { addRef(cve, { s: 'fortinet', id, u: `https://www.fortiguard.com/psirt/${id}`, sev, ex: exp || undefined, d }); if (exp) forceCves.add(cve); }
    st.seen[id] = d; n++;
  }
  for (const [k, d] of Object.entries(st.seen)) if (d < yearAgo.toISOString().slice(0, 10)) delete st.seen[k];
  st.day = todayF;
  stat.fortinet = `${n} gelesene Advisories`;
} catch (e) { stat.fortinet = 'Fehler: ' + e.message; }

// n) Ivanti (Security-Advisory-Blog, RSS): Verweise auf die Advisories je CVE
try {
  let n = 0;
  for (const it of rssItems(await getText('https://www.ivanti.com/blog/topics/security-advisory/rss'))) {
    const d = isoOf(it.date); if (d && d < yearAgo.toISOString().slice(0, 10)) continue;
    const body = it.raw.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&');
    for (const m of body.matchAll(/href="(https:\/\/forums\.ivanti\.com\/[^"]+)"/g)) for (const cve of new Set(m[1].match(/CVE-\d{4}-\d+/gi) ?? [])) { addRef(cve.toUpperCase(), { s: 'ivanti', id: cve.toUpperCase(), u: m[1], d: d || now.toISOString().slice(0, 10) }); n++; }
    for (const cve of new Set(strip(body).match(/CVE-\d{4}-\d+/g) ?? [])) if (!(R.cves[cve] ?? []).some(r => r.s === 'ivanti')) { addRef(cve, { s: 'ivanti', id: cve, u: it.link, d: d || now.toISOString().slice(0, 10) }); n++; }
  }
  stat.ivanti = `${n} Verweise`;
} catch (e) { stat.ivanti = 'Fehler: ' + e.message; }

// o) Cisco (RSS): Test, ob Abrufe von GitHub inzwischen erlaubt sind (früher 403)
try {
  let n = 0;
  for (const it of rssItems(await getText('https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml'))) {
    const d = isoOf(it.date); if (d && d < yearAgo.toISOString().slice(0, 10)) continue;
    const sev = sevDe((it.desc.match(/Security Impact Rating:\s*(\w+)/i) ?? [])[1] ?? '');
    for (const cve of new Set(`${it.title} ${it.desc}`.match(/CVE-\d{4}-\d+/g) ?? [])) { addRef(cve, { s: 'cisco', id: (it.link.match(/cisco-sa-[\w-]+/) ?? [it.title.slice(0, 60)])[0], u: it.link, sev, d: d || now.toISOString().slice(0, 10) }); n++; }
  }
  stat.cisco = `${n} Verweise`;
} catch (e) { stat.cisco = 'Fehler: ' + e.message; }

// ---- Weitere Herstellerhinweise (Fakten + Link) ---------------------------------
const UAH = { headers: { 'User-Agent': 'Mozilla/5.0 (IT-Sicherheitsradar; +https://github.com/SquaredP/it-sicherheitsradar)', 'Accept-Language': 'de,en;q=0.8' } };
const ago = yearAgo.toISOString().slice(0, 10), todayIso = now.toISOString().slice(0, 10);
const PRIO = t => /hot news|critical|kritisch|priority 1/i.test(t) ? 'kritisch' : /\bhigh\b|hoch|priority 2/i.test(t) ? 'hoch' : /medium|moderate|mittel|priority 3/i.test(t) ? 'mittel' : '';

// q) SAP Security Patch Day: monatliche Übersicht mit „Hot News“
try {
  const st = S('sap'); st.seen ??= {}; let n = 0;
  const MON = ['january', 'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november', 'december'];
  for (let k = 0; k < 12 && timeLeft(); k++) {
    const dt = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - k, 1)), key = `${MON[dt.getUTCMonth()]}-${dt.getUTCFullYear()}`;
    if (st.seen[key] && k > 0) continue;
    const u = `https://support.sap.com/en/my-support/knowledge-base/security-notes-news/${key}.html`;
    let html; try { html = await getText(u, UAH); } catch { continue; }
    const rows = [...html.matchAll(/<tr[\s\S]*?<\/tr>/g)].map(m => strip(m[0]));
    const d = new Date(Date.UTC(dt.getUTCFullYear(), dt.getUTCMonth(), 8)).toISOString().slice(0, 10);
    for (const r of rows) for (const cve of new Set(r.match(/CVE-\d{4}-\d+/g) ?? [])) { addRef(cve, { s: 'sap', id: (r.match(/\b(\d{7})\b/) ?? [])[1] ? 'SAP-Hinweis ' + r.match(/\b(\d{7})\b/)[1] : 'SAP Patch Day', u, sev: PRIO(r), d }); n++; }
    st.seen[key] = d;
  }
  stat.sap = `${n} Verweise`;
} catch (e) { stat.sap = 'Fehler: ' + e.message; }

// r) Oracle: Zuordnung CVE -> Patch-Update (1× täglich)
try {
  const st = S('oracle');
  if (st.day !== todayIso) {
    const html = await getText('https://www.oracle.com/security-alerts/public-vuln-to-advisory-mapping.html', UAH);
    let n = 0;
    for (const m of html.matchAll(/<tr[\s\S]*?<\/tr>/g)) {
      const row = m[0], cve = (row.match(/CVE-\d{4}-\d+/) ?? [])[0]; if (!cve || !items.has(cve)) continue;
      const cells = [...row.matchAll(/<td[^>]*>([\s\S]*?)<\/td>/g)].map(c => c[1]);
      const adv = cells.at(-1) ?? '', href = (adv.match(/href="([^"]+)"/) ?? [])[1];
      const u = href ? new URL(href, 'https://www.oracle.com/security-alerts/').href : 'https://www.oracle.com/security-alerts/';
      addRef(cve, { s: 'oracle', id: strip(adv).trim().slice(0, 80), u, pn: [strip(cells[1] ?? '').trim().slice(0, 80)].filter(Boolean), d: todayIso }); n++;
    }
    st.day = todayIso; stat.oracle = `${n} Verweise`;
  } else stat.oracle = 'heute schon geladen';
} catch (e) { stat.oracle = 'Fehler: ' + e.message; }

// s) Samsung Mobile Security (monatliche SMR): CVE -> Monatsupdate
try {
  const st = S('samsung');
  if (st.day !== todayIso) {
    let n = 0;
    for (const y of [now.getUTCFullYear() - 1, now.getUTCFullYear()]) {
      const u = `https://security.samsungmobile.com/securityUpdate.smsb?year=${y}`;
      const txt = strip(await getText(u, UAH));
      const parts = txt.split(/(?=SMR[ -](?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*[ -]\d{4})/i);
      for (const p of parts) {
        const h = p.match(/^SMR[ -](\w{3})[a-z]*[ -](\d{4})/i); if (!h) continue;
        const d = isoOf(`1 ${h[1]} ${h[2]} UTC`); if (!d || d < ago.slice(0, 8) + '01') continue;
        for (const cve of new Set(p.match(/CVE-\d{4}-\d+/g) ?? [])) { addRef(cve, { s: 'samsung', id: `SMR ${h[1]} ${h[2]}`, u, d }); n++; }
      }
    }
    st.day = todayIso; stat.samsung = `${n} Verweise`;
  } else stat.samsung = 'heute schon geladen';
} catch (e) { stat.samsung = 'Fehler: ' + e.message; }

// t) Heimnetz: Synology (RSS) und Ubiquiti/UniFi (RSS) – nur Kennung, CVE, Link
for (const [name, url, vendor, product, pid] of [
  ['synology', 'https://www.synology.com/api/rssfeed/security/de-de', 'Synology', 'Synology', 'synology'],
  ['ubiquiti', 'https://community.ui.com/rss/releases/Security/f3f45fa2-1784-4594-b48d-28baf317b208', 'Ubiquiti', 'UniFi / Ubiquiti', 'unifi'],
]) {
  try {
    let n = 0, created = 0;
    for (const it of rssItems(await getText(url, UAH))) {
      const d = isoOf(it.date); if (!d || d < ago) continue;
      const text = `${it.title} ${it.desc}`;
      if (/none of synology's products are affected|not affected/i.test(text)) continue;
      const id = (it.title.match(/Synology-SA-\d+:\d+|Security Advisory Bulletin \d+/i) ?? [it.title.slice(0, 60)])[0];
      const cves = [...new Set(text.match(/CVE-\d{4}-\d+/g) ?? [])];
      const sev = PRIO(text);
      for (const cve of cves) { addRef(cve, { s: name, id, u: it.link, sev, d }); n++; }
      // Ohne bekannte Meldung (z. B. CVE noch nicht veröffentlicht): eigener Eintrag
      if (!cves.some(c => items.has(c))) {
        const iid = cves[0] ?? id.replace(/\s+/g, '-').toUpperCase();
        if (!items.has(iid)) {
          const lv = sev === 'kritisch' ? 2 : 3;
          const x = { id: iid, src: name === 'synology' ? 'syno' : 'ui', level: lv, base: lv, cvss: null, date: d, vendor, product, title: `${product}: ${clean(it.title.replace(/^Synology-SA-\d+:\d+\s*/, '').replace(/^Security Advisory Bulletin \d+\s*/i, 'Sicherheitsupdate'), 140)}`, desc: '',
            exploited: false, ransomware: false, due: null, cwes: [], links: [it.link], aff: [product], ver: [], products: [pid] };
          put(x); created++;
        }
      }
    }
    stat[name] = `${n} Verweise, ${created} eigene Meldungen`;
  } catch (e) { stat[name] = 'Fehler: ' + e.message; }
}

// t2) Nabu Casa (Home Assistant Cloud/Link): Störungsmeldungen mit Sicherheitsbezug
try {
  let n = 0;
  for (const it of rssItems(await getText('https://status.nabucasa.com/history.rss', UAH))) {
    const d = isoOf(it.date); if (!d || d < ago) continue;
    const text = `${it.title} ${it.desc}`;
    if (!/vulnerab|security|sicherheit|exploit|compromis|credential|disconnect(ed)? (all )?(users|customers)|forced? (re-?)?log ?out|token/i.test(text)) continue;
    const id = 'NABU-' + ((it.link.match(/incidents\/(\w+)/) ?? [, d])[1]).toUpperCase();
    const cves = [...new Set(text.match(/CVE-\d{4}-\d+/g) ?? [])];
    for (const cve of cves) addRef(cve, { s: 'nabucasa', id: it.title.slice(0, 90), u: it.link, d });
    if (!items.has(id)) put({ id, src: 'nabu', level: 2, base: 2, cvss: null, date: d, vendor: 'Nabu Casa', product: 'Home Assistant Cloud', title: `Home Assistant Cloud: ${clean(it.title, 140)}`, desc: clean(strip(it.desc), 400),
      exploited: false, ransomware: false, due: null, cwes: [], links: [it.link], aff: ['Home Assistant Cloud'], ver: [], products: ['homeassistant'] });
    n++;
  }
  stat.nabucasa = `${n} Meldungen mit Sicherheitsbezug`;
} catch (e) { stat.nabucasa = 'Fehler: ' + e.message; }

// t3) STACKIT: Statusseite (Atlassian Statuspage) – nur Einträge mit Sicherheitsbezug, meist vom Anbieter selbst eingespielt
try {
  let n = 0;
  for (const it of rssItems(await getText('https://status.stackit.cloud/history.rss', UAH))) {
    const d = isoOf(it.date); if (!d || d < ago) continue;
    const text = `${it.title} ${it.desc}`;
    if (!/security|sicherheit|vulnerab|exploit|cve-\d|emergency patch/i.test(it.title) && !/vulnerab|cve-\d{4}/i.test(text)) continue;
    const id = 'STACKIT-' + ((it.link.match(/incidents\/(\w+)/) ?? [, d])[1]).toUpperCase();
    for (const cve of new Set(text.match(/CVE-\d{4}-\d+/g) ?? [])) addRef(cve, { s: 'stackit', id: it.title.slice(0, 90), u: it.link, d });
    if (!items.has(id)) put({ id, src: 'stackit', level: 2, base: 2, cvss: null, date: d, vendor: 'STACKIT', product: 'STACKIT Cloud', title: `STACKIT: ${clean(it.title, 140)}`, desc: clean(strip(it.desc), 400),
      exploited: false, ransomware: false, due: null, cwes: [], links: [it.link], aff: ['STACKIT'], ver: [], products: ['stackit'], na: true });
    n++;
  }
  stat.stackit = `${n} Einträge mit Sicherheitsbezug`;
} catch (e) { stat.stackit = 'Fehler: ' + e.message; }

// t4) IONOS Cloud: Schwachstellenregister (Markdown-Fassung der Doku) – nur Fakten und Link
try {
  const md = await getText('https://docs.ionos.com/cloud/security-safeguards/vulnerability-register.md', UAH);
  const st = S('ionos'); if (st.v !== 3) { if (st.v !== 2) st.first = {}; st.v = 3; for (const [c, l] of Object.entries(R.cves)) R.cves[c] = l.filter(r => r.s !== 'ionos'); }
  const cell = t => { const x = strip(t ?? '').replace(/space\.vars\.ionos\\*_cloud/g, 'IONOS Cloud').replace(/\s+/g, ' ').trim(); return /^not applicable$/i.test(x) ? '' : x; };
  let n = 0, created = 0;
  for (const line of md.split('\n')) {
    if (!/^\s*\|/.test(line) || !line.includes('](')) continue;
    const c = line.split('|').slice(1, -1).map(x => x.trim());
    if (c.length < 5) continue;
    const name = strip((c[0].match(/<mark[^>]*>(.*?)<\/mark>/) ?? c[0].match(/\[([^\]]+)\]/) ?? [, ''])[1]).trim();
    let u = (c[0].match(/\]\(([^)\s]+)\)/) ?? [])[1]; if (!name || !u) continue;
    if (u.startsWith('/')) u = 'https://docs.ionos.com' + u;
    u = u.replace(/\.md$/, '');
    const score = parseFloat(c[1]) || null;
    const status = cell(c[4]), resp = cell(c[5]);
    const key = u.split('/').pop();
    const dm = status.match(/([A-Z][a-z]+ \d{1,2}, \d{4})/);
    // Datum: aus „Patch Deployed on“; sonst Monat + Jahr aus der Adresse; sonst (laufendes Jahr) erstes Auftauchen
    const yr = u.match(/\/(20\d\d)\//)?.[1], thisYr = new Date(now).toISOString().slice(0, 4);
    const MON = ['january', 'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november', 'december'];
    const mo = MON.findIndex(m => status.toLowerCase().includes(m));
    let d = dm ? new Date(dm[1] + ' 12:00 UTC').toISOString().slice(0, 10)
      : yr && mo >= 0 ? `${yr}-${String(mo + 1).padStart(2, '0')}-01`
      : yr && yr < thisYr ? `${yr}-01-01`
      : (st.first[key] ??= await (async () => { // Datum aus der Detailseite („On October 21, 2026, …“)
          try { const m = (await getText(u + '.md', UAH)).match(/\b((?:January|February|March|April|May|June|July|August|September|October|November|December) \d{1,2}, 20\d\d)/); if (m) return new Date(m[1] + ' 12:00 UTC').toISOString().slice(0, 10); } catch { /* egal */ }
          return new Date(now).toISOString().slice(0, 10); })());
    if (yr && d.slice(0, 4) < yr) d = `${yr}-01-01`;
    if (d < ago) continue;
    n++;
    const cves = [...new Set(name.match(/CVE-\d{4}-\d+/g) ?? [])];
    for (const cve of cves) addRef(cve, { s: 'ionos', id: name.slice(0, 90), u, d, note: [status, resp].filter(Boolean).join(' · ') });
    const id = cves.length === 1 ? cves[0] : 'IONOS-' + key.toUpperCase();
    if (items.has(id) || (score ?? 0) < 7) continue;
    const vendorOnly = /done|erledigt|abgeschlossen/i.test(status) && !/customer|kunde/i.test(resp);
    put({ id, src: 'ionos', level: score >= 9 ? 2 : 3, base: score >= 9 ? 2 : 3, cvss: score, date: d, vendor: 'IONOS', product: 'IONOS Cloud',
      title: `IONOS Cloud: ${clean(name.replace(/^Advisory on\s+/i, ''), 140)}`, desc: clean([status && `Patch: ${status}`, resp && `Zuständig: ${resp}`].filter(Boolean).join('. '), 400),
      exploited: false, ransomware: false, due: null, cwes: [], links: [u], aff: ['IONOS Cloud'], ver: [], products: ['ionoscloud'], na: vendorOnly || undefined });
    created++;
  }
  stat.ionos = `${n} Einträge, ${created} eigene Meldungen`;
} catch (e) { stat.ionos = 'Fehler: ' + e.message; }

// t5) IONOS Endkundenprodukte: Meldeseite nach EU Cyber Resilience Act (aktiv ausgenutzte Lücken, schwere Vorfälle).
// Kein Feed – die Seite wird auf Einträge geprüft; bisher „No entries“.
try {
  const url = 'https://www.ionos.com/help/web-security/eu-cyber-resilience-act/publication-log/';
  const txt = strip(await getText(url, UAH)).replace(/\s+/g, ' ');
  const i = txt.search(/\bEntries\b/);
  if (i < 0) stat.ionoscra = 'Seitenaufbau geändert – bitte prüfen';
  else {
    const sec = txt.slice(i + 7, i + 1200);
    if (/^\s*No entries/i.test(sec)) stat.ionoscra = 'keine Einträge';
    else {
      const body = sec.split(/Was this article helpful|Related articles|Contact|©/)[0].trim().slice(0, 600);
      const { createHash } = await import('node:crypto');
      const id = 'IONOS-CRA-' + createHash('sha1').update(body).digest('hex').slice(0, 10).toUpperCase();
      const st = S('ionoscra'); st.first ??= {}; const d = (st.first[id] ??= new Date(now).toISOString().slice(0, 10));
      if (!items.has(id)) put({ id, src: 'ionoscra', level: 1, base: 1, cvss: null, date: d, vendor: 'IONOS', product: 'IONOS (Hosting, E-Mail, Website)', title: 'IONOS: Sicherheitsmeldung nach EU Cyber Resilience Act', desc: clean(body, 600),
        exploited: true, ransomware: false, due: null, cwes: [], links: [url], aff: ['IONOS'], ver: [], products: ['ionos'], why: 'ionos' });
      stat.ionoscra = 'Eintrag gefunden: ' + id;
    }
  }
} catch (e) { stat.ionoscra = 'Fehler: ' + e.message; }

// u) Kubernetes: offizieller CVE-Feed (JSON Feed, CC BY 4.0)
try {
  const j = await getJson('https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json', 2);
  let n = 0, created = 0;
  for (const x of j.items ?? []) {
    const cve = (String(x.id ?? '') + ' ' + (x.title ?? '')).match(/CVE-\d{4}-\d+/)?.[0]; if (!cve) continue;
    const d = String(x.date_published ?? '').slice(0, 10); if (!d || d < ago) continue;
    const m = String(x.content_text ?? '').match(/CVSS Rating:\s*([A-Za-z]+)\s*\(([\d.]+)\)/);
    const score = m ? +m[2] : null;
    addRef(cve, { s: 'k8s', id: cve, u: x.url, sev: sevDe((m?.[1] ?? '').toLowerCase()), d }); n++;
    if (!items.has(cve) && score >= 7) {
      put({ id: cve, src: 'k8s', level: score >= 9 ? 2 : 3, base: score >= 9 ? 2 : 3, cvss: score, date: d, vendor: 'Kubernetes', product: 'Kubernetes', title: clean(x.summary ?? x.title ?? cve, 160), desc: '',
        exploited: false, ransomware: false, due: null, cwes: [], links: [x.url], aff: ['Kubernetes'], ver: [], products: ['kubernetes'] });
      created++;
    }
  }
  stat.k8s = `${n} CVEs, ${created} neu`;
} catch (e) { stat.k8s = 'Fehler: ' + e.message; }

// u2) WordPress: Wordfence Intelligence (kostenlos, Quellenangabe Pflicht; braucht WORDFENCE_TOKEN), 1× täglich
if (process.env.WORDFENCE_TOKEN) {
  try {
    const st = S('wordfence');
    if (st.day !== todayIso) {
      const j = JSON.parse(await getText('https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production', { headers: { Authorization: `Bearer ${process.env.WORDFENCE_TOKEN}`, Accept: 'application/json' } }));
      let n = 0, created = 0;
      for (const v of Object.values(j)) {
        const d = String(v.published ?? '').slice(0, 10); if (!d || d < ago || v.informational) continue;
        const sw = v.software ?? [], core = sw.some(x => x.type === 'core'), score = v.cvss?.score ?? 0;
        const u = v.references?.find(r => /wordfence\.com/.test(r)) ?? `https://www.wordfence.com/threat-intel/vulnerabilities/id/${v.id}`;
        const what = sw.map(x => `${x.name}${x.type === 'plugin' ? ' (Plugin)' : x.type === 'theme' ? ' (Theme)' : ''}`).slice(0, 2).join(', ');
        const fix = sw.flatMap(x => (x.patched_versions ?? []).map(p => `${x.name} ${p}`)).slice(0, 3);
        if (v.cve) { addRef(v.cve, { s: 'wordfence', id: v.title?.slice(0, 90) ?? v.cve, u, fix, d }); n++; }
        const id = v.cve ?? 'WF-' + String(v.id).slice(0, 8).toUpperCase();
        if (!items.has(id) && (core ? score >= 7 : score >= 9)) {
          put({ id, src: 'wf', level: score >= 9 ? 2 : 3, base: score >= 9 ? 2 : 3, cvss: score, date: d, vendor: 'WordPress', product: what || 'WordPress', title: clean(v.title ?? what, 160), desc: '',
            exploited: false, ransomware: false, due: null, cwes: [], links: [u], aff: sw.map(x => x.name).slice(0, 5), ver: sw.flatMap(x => (x.patched_versions ?? []).slice(0, 1).map(p => [x.name, '', '<', p])).slice(0, 4), products: [core ? 'wordpress' : 'wpplugins'] });
          created++;
        }
      }
      st.day = todayIso; stat.wordfence = `${n} Verweise, ${created} neu`;
    } else stat.wordfence = 'heute schon geladen';
  } catch (e) { stat.wordfence = 'Fehler: ' + e.message; }
} else stat.wordfence = 'aus (kein Schlüssel)';

// v) Zero Day Initiative (veröffentlichte Advisories, RSS): Verweis je CVE
try {
  let n = 0;
  for (const y of [now.getUTCFullYear() - 1, now.getUTCFullYear()]) for (const it of rssItems(await getText(`https://www.zerodayinitiative.com/rss/published/${y}/`, UAH))) {
    const d = isoOf(it.date); if (!d || d < ago) continue;
    const id = (it.title.match(/ZDI-\d{2}-\d+/) ?? [])[0]; if (!id) continue;
    for (const cve of new Set(`${it.desc} ${it.raw}`.match(/CVE-\d{4}-\d+/g) ?? [])) { addRef(cve, { s: 'zdi', id, u: it.link.replace(/^http:/, 'https:'), d }); n++; }
  }
  stat.zdi = `${n} Verweise`;
} catch (e) { stat.zdi = 'Fehler: ' + e.message; }

// w) CERT/CC Vulnerability Notes (Atom)
try {
  let n = 0, xml = null;
  for (const u of ['https://kb.cert.org/vuls/atomfeed/', 'https://www.kb.cert.org/vulfeed']) { try { xml = await getText(u, UAH); break; } catch { /* */ } }
  if (!xml) throw new Error('Feed nicht erreichbar');
  for (const it of rssItems(xml)) {
    const d = isoOf(it.date); if (d && d < ago) continue;
    const id = (it.link.match(/\/vuls\/id\/(\d+)/) ?? [])[1]; if (!id) continue;
    for (const cve of new Set(`${it.title} ${it.desc}`.match(/CVE-\d{4}-\d+/g) ?? [])) { addRef(cve, { s: 'certcc', id: 'VU#' + id, u: `https://kb.cert.org/vuls/id/${id}`, d: d || todayIso }); n++; }
  }
  stat.certcc = `${n} Verweise`;
} catch (e) { stat.certcc = 'Fehler: ' + e.message; }

// x) VulnCheck KEV (optional, braucht kostenlosen Schlüssel VULNCHECK_TOKEN; Quellenangabe Pflicht)
if (process.env.VULNCHECK_TOKEN) {
  try {
    const st = S('vulncheck');
    if (st.day !== todayIso) {
      const hdr = { headers: { Accept: 'application/json', Authorization: `Bearer ${process.env.VULNCHECK_TOKEN}` } };
      let n = 0, cursor = null;
      for (let page = 0; page < 40 && timeLeft(); page++) {
        const j = JSON.parse(await getText(`https://api.vulncheck.com/v3/index/vulncheck-kev?limit=500${cursor ? '&cursor=' + encodeURIComponent(cursor) : '&start_cursor=true'}`, hdr));
        for (const v of j.data ?? []) {
          const d = String(v.date_added ?? '').slice(0, 10);
          for (const cve of v.cve ?? []) { addRef(cve, { s: 'vulncheck', id: cve, u: `https://vulncheck.com/browse/cve/${cve}`, ex: true, d: d && d >= ago ? d : todayIso }); n++; if (d >= ago) forceCves.add(cve); }
        }
        cursor = j._meta?.next_cursor; if (!cursor) break;
      }
      st.day = todayIso; stat.vulncheck = `${n} ausgenutzte Lücken`;
    } else stat.vulncheck = 'heute schon geladen';
  } catch (e) { stat.vulncheck = 'Fehler: ' + e.message; }
} else stat.vulncheck = 'aus (kein Schlüssel)';

// ---- Betrug & Phishing: Verbraucherzentrale (Phishing-Radar über Mastodon) + Watchlist Internet
// Nur Titel/Marke, Datum und Link – keine Texte.
try {
  const BRANDS = { 'paypal.com': /paypal/i, 'amazon.com': /amazon/i, 'sparkasse.de': /sparkasse/i, 'volksbank.de': /volksbank|raiffeisen|vr[- ]?bank/i, 'ing.de': /\bING\b|ing-diba/, 'dkb.de': /\bDKB\b/, 'commerzbank.de': /commerzbank/i, 'deutsche-bank.de': /deutsche bank/i, 'postbank.de': /postbank/i, 'comdirect.de': /comdirect/i, 'n26.com': /\bN26\b/, 'dhl.de': /\bDHL\b/, 'hermesworld.com': /hermes/i, 'dpd.de': /\bDPD\b/, 'telekom.de': /telekom|t-online/i, 'vodafone.de': /vodafone/i, '1und1.de': /1\s?&\s?1|1und1/i, 'o2online.de': /\bo2\b/i, 'netflix.com': /netflix/i, 'apple.com': /apple|icloud/i, 'microsoft.com': /microsoft|outlook|office ?365/i, 'google.com': /google|gmail/i, 'facebook.com': /facebook|meta\b/i, 'instagram.com': /instagram/i, 'whatsapp.com': /whatsapp/i, 'ebay.com': /\bebay\b/i, 'spotify.com': /spotify/i, 'gmx.net': /\bGMX\b/, 'web.de': /web\.de/i, 'elster.de': /elster|finanzamt/i, 'adac.de': /\bADAC\b/, 'mastercard.com': /mastercard/i, 'visa.com': /\bvisa\b/i };
  const NAME = { 'paypal.com': 'PayPal', 'amazon.com': 'Amazon', 'sparkasse.de': 'Sparkasse', 'volksbank.de': 'Volksbank', 'ing.de': 'ING', 'dkb.de': 'DKB', 'commerzbank.de': 'Commerzbank', 'deutsche-bank.de': 'Deutsche Bank', 'postbank.de': 'Postbank', 'comdirect.de': 'comdirect', 'n26.com': 'N26', 'dhl.de': 'DHL', 'hermesworld.com': 'Hermes', 'dpd.de': 'DPD', 'telekom.de': 'Telekom', 'vodafone.de': 'Vodafone', '1und1.de': '1&1', 'o2online.de': 'O2', 'netflix.com': 'Netflix', 'apple.com': 'Apple', 'microsoft.com': 'Microsoft', 'google.com': 'Google', 'facebook.com': 'Facebook', 'instagram.com': 'Instagram', 'whatsapp.com': 'WhatsApp', 'ebay.com': 'eBay', 'spotify.com': 'Spotify', 'gmx.net': 'GMX', 'web.de': 'WEB.DE', 'elster.de': 'ELSTER / Finanzamt', 'adac.de': 'ADAC', 'mastercard.com': 'Mastercard', 'visa.com': 'Visa' };
  const old = (await readData('scams.json', null))?.items ?? [];
  const byId = new Map(old.filter(x => x.d >= new Date(now - 180 * DAY).toISOString().slice(0, 10)).map(x => [x.id, x]));
  const brandsOf = t => Object.entries(BRANDS).filter(([, rx]) => rx.test(t)).map(([k]) => k).slice(0, 3);
  let vz = 0, wl = 0;
  try {
    for (const it of rssItems(await getText('https://verbraucherzentrale.social/@phishing_radar.rss', UAH))) {
      const text = `${it.title} ${it.desc}`, br = brandsOf(text), d = isoOf(it.date) || todayIso;
      const kind = /sms|smishing/i.test(text) ? 'SMS' : /qr/i.test(text) ? 'QR-Code' : /anruf|telefon/i.test(text) ? 'Anruf' : 'E-Mail';
      const id = 'vz:' + (it.link.match(/\/(\d+)$/) ?? [, it.link])[1];
      byId.set(id, { id, src: 'vz', d, u: it.link, b: br, k: kind, t: br.length ? `Phishing-${kind === 'E-Mail' ? 'Mail' : kind} im Namen von ${br.map(b => NAME[b]).join(', ')}` : `Phishing-${kind === 'E-Mail' ? 'Mail' : kind} im Umlauf` }); vz++;
    }
  } catch (e) { stat.phishing = 'VZ-Fehler: ' + e.message; }
  try {
    let xml = null;
    for (const u of ['https://www.watchlist-internet.at/rss/', 'https://www.watchlist-internet.at/feed/', 'https://www.watchlist-internet.at/index.xml']) { try { xml = await getText(u, UAH); if (/<(rss|feed)/.test(xml)) break; xml = null; } catch { /* */ } }
    if (xml) for (const it of rssItems(xml)) {
      const d = isoOf(it.date) || todayIso, id = 'wl:' + it.link.replace(/^https?:\/\/[^/]+/, '').replace(/\/$/, '');
      byId.set(id, { id, src: 'wl', d, u: it.link, b: brandsOf(it.title), k: /shop/i.test(it.title) ? 'Fake-Shop' : 'Betrug', t: clean(it.title, 120) }); wl++;
    }
  } catch { /* */ }
  const out = [...byId.values()].sort((a, b) => b.d.localeCompare(a.d)).slice(0, 400);
  await writeData('scams.json', { generated: now.toISOString(), names: NAME, items: out });
  stat.betrug = `${vz} Phishing-Radar, ${wl} Watchlist Internet, gesamt ${out.length}`;
} catch (e) { stat.betrug = 'Fehler: ' + e.message; }

// ---- Cloud-Anbieter: AWS Security Bulletins, Amazon Linux (ALAS), Google Cloud Security Bulletins
const cloudItem = (id, src, vendor, product, title, d, level, u, na, cves) => {
  const it = { id, src, level, base: level, cvss: null, date: d, vendor, product, title: clean(title, 200), desc: '', exploited: false, ransomware: false, due: null, cwes: [], links: [u], aff: [product], ver: [], na: na || undefined, naChk: 1, cves };
  it.products = matchItem(it); return it;
};
try {
  let n = 0, created = 0;
  for (const it of rssItems(await getText('https://aws.amazon.com/security/security-bulletins/rss/feed/', UAH))) {
    const d = isoOf(it.date); if (!d || d < ago) continue;
    const text = `${it.title} ${it.desc}`, cves = [...new Set(text.match(/CVE-\d{4}-\d+/g) ?? [])];
    const na = /no (customer )?action (is )?(required|needed)|no action is required/i.test(text);
    const u = it.link || 'https://aws.amazon.com/security/security-bulletins/';
    for (const cve of cves) addRef(cve, { s: 'aws', id: it.title.slice(0, 90), u, na: na || undefined, d });
    n++;
    // Bulletins ohne bekannte Meldung werden eigene Einträge (Stufe „Im Blick“, Cloud)
    if (!cves.some(c => items.has(c))) {
      const id = cves[0] ?? 'AWS-' + (it.link.match(/\/([^/]+)\/?$/) ?? [, d])[1].toUpperCase().slice(0, 40);
      if (!items.has(id)) { put(cloudItem(id, 'aws', 'AWS', 'AWS', it.title.replace(/^(CVE-\d{4}-\d+(\s*(,|and)\s*CVE-\d{4}-\d+)*)\s*[-–:]\s*/i, ''), d, 3, u, na, cves)); created++; }
    }
  }
  stat.aws = `${n} Bulletins, ${created} neu`;
} catch (e) { stat.aws = 'Fehler: ' + e.message; }
try {
  let n = 0;
  for (const it of rssItems(await getText('https://alas.aws.amazon.com/AL2023/alas.rss', UAH))) {
    const d = isoOf(it.date); if (!d || d < ago) continue;
    const id = (it.title.match(/ALAS2023-\d{4}-\d+/) ?? [])[0]; if (!id) continue;
    const pk = (it.title.match(/\):\s*(\S+)/) ?? [])[1];
    for (const cve of new Set(it.desc.match(/CVE-\d{4}-\d+/g) ?? [])) { addRef(cve, { s: 'alas', id, u: it.link || `https://alas.aws.amazon.com/AL2023/${id}.html`, pk: pk ? [pk] : [], sev: sevDe((it.title.match(/\((\w+)\)/) ?? [])[1] ?? ''), d }); n++; }
  }
  stat.alas = `${n} Verweise`;
} catch (e) { stat.alas = 'Fehler: ' + e.message; }
try {
  let n = 0, created = 0;
  const xml = await getText('https://docs.cloud.google.com/feeds/google-cloud-security-bulletins.xml', UAH);
  for (const m of xml.matchAll(/<entry>([\s\S]*?)<\/entry>/g)) {
    const e = m[1], id = strip((e.match(/<title>([\s\S]*?)<\/title>/) ?? [])[1] ?? '').trim();
    if (!/^GCP-\d{4}-\d+$/.test(id)) continue;
    const html = (e.match(/<content[^>]*>([\s\S]*?)<\/content>/) ?? [])[1]?.replace(/<!\[CDATA\[|\]\]>/g, '') ?? '';
    const txt = strip(html), d = (txt.match(/Published:\s*(\d{4}-\d{2}-\d{2})/) ?? [])[1] ?? isoOf((e.match(/<updated>([^<]+)/) ?? [])[1] ?? '');
    if (!d || d < ago) continue;
    const sev = (txt.match(/\b(Critical|High|Moderate to High|Medium|Moderate|Low)\b/) ?? [])[1] ?? '';
    const cves = [...new Set(txt.match(/CVE-\d{4}-\d+/g) ?? [])];
    const na = /no customer action|no action is (required|needed)|customers do not need to take any action/i.test(txt);
    const u = (e.match(/<link rel="alternate" href="([^"]+)"/) ?? [])[1] ?? `https://docs.cloud.google.com/support/bulletins#${id.toLowerCase()}`;
    const prod = (txt.match(/see the ([A-Z][\w ]+?) security bulletin/) ?? [])[1] ?? 'Google Cloud';
    for (const cve of cves) addRef(cve, { s: 'gcp', id, u, sev: sevDe(sev.replace('Moderate to High', 'high')), na: na || undefined, pn: [prod], d });
    n++;
    if (!cves.some(c => items.has(c)) && /critical|high/i.test(sev)) {
      const first = txt.replace(/Published:\s*\S+/, '').replace(/(Updated:\s*\S+)/g, '').replace(/Description Severity Notes/g, '').replace(/^\s*Description\s+/, '').trim().split(/(?<=\.)\s/)[0];
      put(cloudItem(id, 'gcp', 'Google', `Google Cloud ${prod === 'Google Cloud' ? '' : prod}`.trim(), first || `${prod}: Sicherheitslücke`, d, /critical/i.test(sev) ? 2 : 3, u, na, cves)); if (!oldById.has(id)) created++;
    }
  }
  stat.gcp = `${n} Bulletins, ${created} neu`;
} catch (e) { stat.gcp = 'Fehler: ' + e.message; }

// Ausgenutzte, noch unbekannte Lücken aus der CVE-Liste holen
{
  let created = 0;
  for (const cve of [...forceCves].filter(c => !items.has(c)).slice(0, 200)) {
    const [, y, num] = cve.split('-');
    try { const it = fromCve(await getJson(`https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${y}/${Math.floor(+num / 1000)}xxx/${cve}.json`, 2), true); if (it && it.date >= yearAgo.toISOString().slice(0, 10)) { put(it); created++; } } catch { /* noch nicht veröffentlicht */ }
  }
  if (created) stat.ausgenutzt = `${created} neu aufgenommen`;
}

// Aufräumen (365 Tage) und an Meldungen hängen
{
  const keep = yearAgo.toISOString().slice(0, 10);
  for (const [c, list] of Object.entries(R.cves)) {
    // Distributions-Hinweise nur für Lücken behalten, die wir anzeigen (sonst wächst der Stand stark), max. 3 je Quelle
    const shown = items.has(c), per = {};
    const l = list.filter(r => (!r.d || r.d >= keep) && (shown || !['ubuntu', 'debian', 'alas'].includes(r.s)) && (!['ubuntu', 'debian', 'alas'].includes(r.s) || (per[r.s] = (per[r.s] ?? 0) + 1) <= 3));
    if (l.length) R.cves[c] = l; else delete R.cves[c];
  }
  for (const it of items.values()) {
    const refs = R.cves[it.id];
    if (!refs) { delete it.refs; if (EX_WHY.includes(it.why)) { it.level = baseLevel(it); it.exploited = false; delete it.why; } continue; }
    it.refs = refs;
    const ms = refs.find(r => r.s === 'msrc');
    if (ms?.pn?.length) it.aff = [...new Set([...(it.aff ?? []), ...ms.pn])].slice(0, 25);
    // Bestätigte Angriffe laut Hersteller oder ENISA -> „Sofort handeln“
    if (refs.some(r => r.na && (r.s === 'aws' || r.s === 'gcp'))) it.na = true;
    const exr = ['msrc', 'apple', 'chrome', 'paloalto', 'fortinet', 'adobe', 'euvd', 'vulncheck'].map(k => refs.find(r => r.s === k && r.ex)).find(Boolean);
    if (exr && it.level !== 1) { it.level = 1; it.exploited = true; it.why = exr.s; }
    if (EX_WHY.includes(it.why) && !exr) { it.level = baseLevel(it); it.exploited = false; delete it.why; }
  }
  await writeData('refs.json', R);
  console.log('Quellen:', Object.entries(stat).map(([k, v]) => `${k}: ${v}`).join(' · '));
}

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
  const epssWorker = async () => { for (let c; (c = chunks.pop());) {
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
  } };
  await Promise.all(Array.from({ length: 4 }, epssWorker));
  // Hohe Angriffswahrscheinlichkeit hebt eine Lücke auf "Zeitnah aktualisieren"
  for (const it of all) {
    if (it.level === 3 && it.epss >= 0.1) { it.level = 2; it.why = 'epss'; }
    else if (it.why === 'epss' && !(it.epss >= 0.1)) { it.level = baseLevel(it); delete it.why; }
  }
}

// ---- Öffentlicher Angriffscode (Exploit-DB, GPL v2): nur Kennung + CVE-Bezug, 1× täglich
{
  let xp = await readData('xp.json', null);
  const day = now.toISOString().slice(0, 10);
  if (!xp || xp.day !== day || !xp.msf || !xp.nuc) {
    try {
      const csv = await getText('https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv');
      const map = {};
      for (const line of csv.split('\n').slice(1)) {
        const id = line.match(/^(\d+),/)?.[1];
        if (!id) continue;
        for (const cve of new Set(line.match(/CVE-\d{4}-\d{4,}/g) ?? [])) (map[cve] ??= []).push(+id);
      }
      xp = { ...(xp ?? {}), day, cves: map };
      console.log(`Exploit-DB: ${Object.keys(map).length} CVEs mit öffentlichem Angriffscode`);
    } catch (e) { console.warn('Exploit-DB nicht geladen:', e.message); }
    // Metasploit (BSD-3-Clause): Modulnamen je CVE
    try {
      const mods = await getJson('https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json', 2);
      const msf = {};
      for (const m of Object.values(mods)) {
        if (!['exploit', 'auxiliary'].includes(m.type)) continue;
        for (const ref of m.references ?? []) { const c = String(ref).match(/^CVE-(\d{4}-\d+)$/i); if (c) (msf['CVE-' + c[1]] ??= []).push(m.fullname); }
      }
      xp = { ...(xp ?? {}), day, msf };
      console.log(`Metasploit: ${Object.keys(msf).length} CVEs`);
    } catch (e) { console.warn('Metasploit nicht geladen:', e.message); }
    // Nuclei-Vorlagen (MIT): Prüfvorlage je CVE
    try {
      const txt = await getText('https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json');
      const nuc = {};
      for (const line of txt.split('\n')) { try { const j = JSON.parse(line); if (/^CVE-/.test(j.ID ?? '')) nuc[j.ID.toUpperCase()] = j.file_path; } catch { /* */ } }
      xp = { ...(xp ?? {}), day, nuc };
      console.log(`Nuclei: ${Object.keys(nuc).length} CVEs`);
    } catch (e) { console.warn('Nuclei nicht geladen:', e.message); }
    if (xp) await writeData('xp.json', xp);
  }
  for (const it of items.values()) {
    const ids = xp?.cves?.[it.id], msf = xp?.msf?.[it.id], nuc = xp?.nuc?.[it.id];
    if (ids?.length) it.xp = [...new Set(ids)].sort((a, b) => b - a).slice(0, 3); else delete it.xp;
    const xs = [ids?.length && 'edb', msf?.length && 'msf', nuc && 'nuc', it.ssvc === 'poc' && 'poc'].filter(Boolean);
    if (xs.length) { it.xs = xs; it.xl = { msf: msf?.slice(0, 2), nuc }; } else { delete it.xs; delete it.xl; }
    // Laut CISA aktiv ausgenutzt (noch nicht im KEV-Katalog) -> "Sofort handeln"
    if (it.ssvc === 'active' && it.level !== 1) { it.level = 1; it.exploited = true; it.why = 'cisa'; }
    else if (it.why === 'cisa' && it.ssvc !== 'active') { it.level = baseLevel(it); it.exploited = false; delete it.why; }
    // Öffentlicher Angriffscode hebt eine schwere Lücke auf "Zeitnah aktualisieren"
    if (it.level === 3 && it.xs) { it.level = 2; it.why = 'xp'; }
    else if (it.why === 'xp' && !it.xs) { it.level = baseLevel(it) === 2 || it.epss >= 0.1 ? 2 : 3; delete it.why; }
  }
}

// ---- Datenlecks (Have I Been Pwned, Katalog CC BY 4.0) – für „Meine Konten“
try {
  const arr = JSON.parse(await getText('https://haveibeenpwned.com/api/v3/breaches', { headers: { 'User-Agent': 'IT-Sicherheitsradar (github.com/SquaredP/it-sicherheitsradar)' } }));
  const strip = h => String(h ?? '').replace(/<[^>]+>/g, '').replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/&#39;/g, "'").replace(/\s+/g, ' ').trim();
  const out = arr.filter(x => !x.IsSensitive && !x.IsSpamList && !x.IsFabricated && !x.IsRetired && !x.IsMalware).map(x => ({
    n: x.Name, t: x.Title, dom: String(x.Domain ?? '').toLowerCase(), bd: x.BreachDate, ad: String(x.AddedDate ?? '').slice(0, 10),
    c: x.PwnCount, dc: x.DataClasses ?? [], v: !!x.IsVerified, d: strip(x.Description).slice(0, 500),
  })).sort((a, b) => b.ad.localeCompare(a.ad));
  await writeData('breaches.json', { generated: now.toISOString(), items: out });
  console.log(`HIBP: ${out.length} Datenlecks`);
} catch (e) { console.warn('HIBP nicht geladen:', e.message); }

// ---- 4) Schreiben ------------------------------------------------------------
for (const it of items.values()) {
  if (it.wp && it.level === 1) it.products = matchItem(it);
  if (it.low && it.level !== 1) items.delete(it.id); // nachträglich unter CVSS 7 eingestuft
}
// Schutz vor Datenverlust: bricht der Bestand plötzlich ein, nichts veröffentlichen
if (old.items.length > 5000 && items.size < old.items.length * 0.7) throw new Error(`Bestand bricht ein: ${old.items.length} -> ${items.size}, Abbruch ohne Veröffentlichung`);
const list = [...items.values()].sort((a, b) => b.date.localeCompare(a.date) || a.level - b.level || b.id.localeCompare(a.id));
const feed = {
  meta: {
    generated: now.toISOString(), cveSince: newest, cveBase, cveRetry: retry.length ? retry.slice(0, 300) : undefined, srcOff: Object.entries(stat).filter(([, v]) => String(v).startsWith('aus (')).map(([k]) => k), srcErr: Object.entries(stat).filter(([, v]) => String(v).startsWith('Fehler')).map(([k]) => k), backfilled: [...backfilled], backfillVersion: 2,
    epssDay: epssOk && epssFail === 0 ? epssDay : (fullEpss ? old.meta.epssDay ?? null : epssDay),
    kevVersion: kev.catalogVersion, kevReleased: kev.dateReleased,
    counts: { total: list.length, exploited: list.filter(i => i.level === 1).length, critical: list.filter(i => i.level === 2).length, high: list.filter(i => i.level === 3).length, epss: list.filter(i => i.epss != null).length, wid: list.filter(i => i.wid).length, dev: list.filter(i => i.src === 'ghsa').length, xp: list.filter(i => i.xs).length, moz: list.filter(i => i.src === 'moz').length, chrome: list.filter(i => i.src === 'chrome').length, cloud: list.filter(i => i.src === 'aws' || i.src === 'gcp').length, na: list.filter(i => i.na).length, android: list.filter(i => i.src === 'android').length },
  },
  items: list,
};
// Ausgabe: schlanke Liste (feed.json, feed-dev.json) + Details in 64 Teilen (d/NN.json) + voller Stand (items.json)
const shard = id => { let h = 0; for (const c of id) h = (h * 31 + c.charCodeAt(0)) >>> 0; return String(h % 64).padStart(2, '0'); };
const slim = it => {
  const o = { id: it.id, src: it.src, level: it.level, date: it.date, vendor: it.vendor, product: it.product, title: it.title.slice(0, 140),
    cvss: it.cvss ?? null, products: it.products, seen: it.seen, k: effectKind(it) };
  for (const f of ['epss', 'epssPct', 'why', 'eco', 'xp', 'xs']) if (it[f] != null) o[f] = it[f];
  if (it.src === 'kev' && it.pub && it.pub !== '-') o.pub = it.pub;
  if (it.na) o.na = 1;
  if (it.level === 1 && it.src !== 'kev' && it.why) { // weitere Quellen für den Angriff, bestätigte zuerst (für abgeschaltete Quellen)
    const ws = [it.ssvc === 'active' && 'cisa', ...EX_WHY.filter(k => k !== 'vulncheck'), 'vulncheck'].filter(k => k && k !== it.why && (k === 'cisa' || it.refs?.some(r => r.s === k && r.ex)));
    if (ws.length) o.ws = ws;
  }
  if (it.exploited) o.exploited = true; if (it.ransomware) o.ransomware = true;
  if (it.products.length) { // kompakt: doppelte Namen und Varianten mit gleichem Bereich weglassen
    const ver = (it.ver ?? []).filter((e, i, all) => !all.some((f, j) => j !== i && f[0] && e[0] !== f[0] && e[0].startsWith(f[0]) && f[1] === e[1] && f[2] === e[2] && f[3] === e[3]));
    const vn = new Set(ver.map(e => e[0])), aff = (it.aff ?? []).filter(n => !vn.has(n) && !ver.some(e => e[0] && n.startsWith(e[0])));
    if (aff.length) o.aff = aff; if (ver.length) o.ver = ver;
  }
  if (o.seen?.startsWith(it.date + 'T00:00:00')) delete o.seen; // nachgeladen = nie „neu“
  if (it.wid) o.w = 1; if (it.refs?.length) o.r = it.refs.length;
  return o;
};
const shards = {};
for (const it of list) (shards[shard(it.id)] ??= {})[it.id] = { desc: it.desc, links: it.links, cwes: it.cwes, due: it.due, wid: it.wid, refs: it.refs, xl: it.xl };
await writeData('items.json', list);
// Aufgeteilt: feed.json (letzte 31 Tage, schnell und klein) + feed-old.json (älter, bis 12 Monate).
// Die App holt feed-old.json im Hintergrund und bei Aktualisierungen nur, wenn sich oldHash geändert hat.
{
  const cut = new Date(now - 31 * DAY).toISOString().slice(0, 10), main = list.filter(i => i.src !== 'ghsa');
  const oldPart = { items: main.filter(i => i.date < cut).map(slim) };
  const { createHash } = await import('node:crypto');
  feed.meta.oldHash = createHash('sha1').update(JSON.stringify(oldPart.items)).digest('hex').slice(0, 12);
  feed.meta.oldFrom = cut;
  await writeData('feed-old.json', oldPart);
  await writeData('feed.json', { meta: feed.meta, items: main.filter(i => i.date >= cut).map(slim) });
}
// Kleine Datei für die Hintergrundprüfung der iPhone-App: angegriffene Lücken der letzten 30 Tage, für alle Geräte gleich
{
  const from = new Date(now - 30 * DAY).toISOString().slice(0, 10);
  await writeData('alert.json', { v: 1, generated: feed.meta.generated, items: list.filter(i => i.level === 1 && !i.na && i.date >= from).map(slim) });
}
await writeData('feed-dev.json', { items: list.filter(i => i.src === 'ghsa').map(slim) });
for (const [k, v] of Object.entries(shards)) await writeData(`d/${k}.json`, v);

// Art der Lücke (für die verständliche Erklärung) – gleiche Logik wie früher im Browser
function effectKind(it) {
  const CWE = { rce: [77, 78, 94, 95, 502, 434, 917, 1336, 74, 88], mem: [416, 122, 121, 787, 119, 120, 125, 190, 191, 415, 843, 822, 824, 476, 908],
    auth: [287, 306, 288, 798, 862, 863, 284, 639, 290, 285, 294, 1390, 259, 321], priv: [269, 264, 59, 362, 266, 250, 732, 427, 426],
    sqli: [89], xss: [79, 80], path: [22, 23, 36, 73], ssrf: [918], info: [200, 201, 209, 532, 522, 312, 319], dos: [400, 770, 674, 835], csrf: [352] };
  const d = `${it.title} ${it.desc}`.toLowerCase();
  if (/code execution|execut\w* (arbitrary |remote |malicious )?(code|commands?)|command injection|code injection/.test(d)) return 'rce';
  for (const c of it.cwes ?? []) for (const [k, ids] of Object.entries(CWE)) if (ids.includes(+String(c).replace('CWE-', ''))) return k;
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
console.log(`Feed: ${list.length} Meldungen (${feed.meta.counts.exploited} aktiv angegriffen, ${feed.meta.counts.critical} kritisch, ${feed.meta.counts.high} hoch) · ${scanned} neue CVEs geprüft, ${failed} Fehler · EPSS: ${epssOk} Werte, ${epssFail} Fehler · WID: ${widNew} Zuordnungen, ${widErr} Fehler, ${list.filter(i => i.wid).length} Meldungen verknüpft`);
