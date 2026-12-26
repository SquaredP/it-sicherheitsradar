/* IT-Sicherheitsradar – Verbindung zwischen Web-Oberfläche und iOS-App.
   Läuft vor app.js: stellt gesicherte Einstellungen wieder her und lädt dann die Oberfläche. */
(async () => {
  const P = window.Capacitor?.Plugins ?? {};
  document.documentElement.classList.add('native');
  const KEY = 'sr';
  const own = () => Object.keys(localStorage).filter(k => k.startsWith('sr.'));
  let timer, standT;
  const save = () => {
    const all = {}; for (const k of own()) all[k] = localStorage.getItem(k);
    return P.Preferences?.set({ key: KEY, value: JSON.stringify(all) });
  };
  window.SR_NATIVE = {
    allow: __ALLOW__,
    // iOS kann den Web-Speicher bei Platzmangel leeren: Auswahl und Markierungen zusätzlich in der App sichern
    changed() { clearTimeout(timer); timer = setTimeout(() => save()?.catch?.(() => {}), 400); },
    share: d => P.Share.share(d),
    // Mitteilungen (Warnungen.swift): Zahl am App-Symbol setzen und gezeigte Meldungen als bekannt merken
    warn: P.Warnungen,
    stand(d) { clearTimeout(standT); standT = setTimeout(() => P.Warnungen?.stand(d)?.catch?.(() => {}), 500); },
    // Tipp auf eine Mitteilung: Ziel abholen, auch wenn die App dadurch erst gestartet wurde
    bereit(oeffne) {
      const hole = () => P.Warnungen?.ziel().then(r => { if (r.ziel) oeffne(r.ziel); }).catch(() => {});
      window.SR_ZIEL = hole; hole();
    },
  };
  try {
    if (!own().length && P.Preferences) {
      const r = await Promise.race([P.Preferences.get({ key: KEY }), new Promise(ok => setTimeout(ok, 2000))]);
      for (const [k, v] of Object.entries(JSON.parse(r?.value ?? '{}'))) if (k.startsWith('sr.')) localStorage.setItem(k, v);
    }
  } catch { /* leer beginnen */ }
  P.SystemBars?.setStyle?.({ style: 'DARK' })?.catch?.(() => {}); // helle Schrift auf dunkler Kopfzeile
  const s = document.createElement('script'); s.src = 'app.js'; document.body.append(s);
})();
