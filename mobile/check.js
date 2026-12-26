/* Hintergrundprüfung der iPhone-App. Läuft ohne Oberfläche (JavaScriptCore, siehe Warnungen.swift).
   Der Build setzt bei __REGELN__ die mit @pruefung markierten Abschnitte aus app.js ein: dieselben Regeln wie in „Für mich“. */
function pruefung(alertText, prefsText, bekanntText) {
  'use strict';
  const prefs = JSON.parse(prefsText || '{}'), alert = JSON.parse(alertText);
  if (alert.v !== 1 || !Array.isArray(alert.items)) throw new Error('Unbekanntes Format');
  const DAY = 86400000, NATIVE = { allow: __ALLOW__ };
  const store = { get(k, fb) { try { const v = prefs['sr.' + k]; return v == null ? fb : JSON.parse(v); } catch { return fb; } } };
  const KATALOG = __KATALOG__;
  const state = {
    feed: { items: alert.items }, sel: new Set(store.get('sel', []).filter(p => KATALOG[p])), kw: store.get('kw', []), ack: new Set(store.get('ack', [])), ver: store.get('ver', {}),
    prod: new Map(Object.entries(KATALOG).map(([id, p]) => [id, { name: p[0] }])),
    prodRx: new Map(Object.entries(KATALOG).map(([id, p]) => [id, p[1].map(r => { try { return new RegExp(r, 'i'); } catch { return null; } }).filter(Boolean)])),
  };
__REGELN__
  applySources();
  const offen = urgentItems(), bekannt = new Set(JSON.parse(bekanntText || '[]'));
  const neu = store.get('notif', false) ? offen.filter(i => !bekannt.has(i.id)) : [];
  const wp = neu.filter(i => myProducts(i)[0] === 'wpplugins'), rest = neu.filter(i => !wp.includes(i));
  const name = i => { const n = shortName(i), c = compOf(i, n); return c ? `${n} · ${c}` : n; };
  let m = rest.map(i => ({ id: i.id, ziel: 'd=' + i.id, titel: `${name(i)}: ${reported(i) ? 'Angriffe gemeldet' : 'wird angegriffen'}`, text: reported(i) ? 'Noch nicht offiziell bestätigt. Prüfe, ob es ein Update gibt.' : 'Jetzt aktualisieren. Tippe für Details.' }));
  if (wp.length) m.push({ id: 'wp-' + wp[0].id, ziel: 'home', titel: `WordPress-Plugins: ${wp.length === 1 ? '1 neuer Angriff' : wp.length + ' neue Angriffe'}`, text: 'Prüfe, ob du eines davon nutzt.' });
  if (m.length > 3) { // nicht mit Mitteilungen überschütten
    const namen = [...new Set(rest.map(shortName).concat(wp.length ? ['WordPress-Plugins'] : []))];
    m = [{ id: 'sammel-' + neu[0].id, ziel: 'home', titel: `${neu.length} neue Angriffe auf deine Produkte`, text: namen.slice(0, 4).join(', ') + (namen.length > 4 ? ' und weitere' : '') }];
  }
  const da = new Set(alert.items.map(i => i.id));
  return JSON.stringify({ mitteilungen: m, anzahl: urgentCount(offen), bekannt: [...new Set([...[...bekannt].filter(i => da.has(i)), ...offen.map(i => i.id)])] });
}
