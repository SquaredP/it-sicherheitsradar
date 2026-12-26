/* Nur im Testbau (npm run test-www): füllt eine Beispielauswahl, prüft die Funktionen im Simulator und blättert durch die Ansichten. */
localStorage.setItem('sr.sel', '["windows","ios","chrome","homeassistant","wordpress","firefox"]');
localStorage.setItem('sr.acc', '["linkedin.com"]'); localStorage.setItem('sr.wizDone', 'true');
const zeit = ms => new Promise(r => setTimeout(r, ms));
addEventListener('error', e => console.log('SR-FEHLER ' + e.message));
(async () => {
  await zeit(20000);
  const P = window.Capacitor?.Plugins ?? {}, out = { secure: isSecureContext, caches: !!self.caches, subtle: !!crypto.subtle, plugins: Object.keys(P).join() };
  try { out.meldungen = state.allItems.length; out.sichtbar = state.feed.items.length; out.stufe1 = state.feed.items.filter(i => i.level === 1).length; } catch (e) { out.daten = e.message; }
  try { out.gesichert = ((await P.Preferences.get({ key: 'sr' })).value ?? '').length; } catch (e) { out.gesichert = e.message; }
  try { await checkPw('passwort123'); await zeit(3000); out.passwort = JSON.stringify(state.pw); } catch (e) { out.passwort = e.message; }
  console.log('SR-TEST ' + JSON.stringify(out));
  await zeit(8000);
  for (const h of ['all', 'trend', 'apps', 'info']) { location.hash = h; console.log('SR-ANSICHT ' + h); await zeit(10000); }
  const it = state.feed.items.find(i => i.level === 1); location.hash = 'd=' + it.id; console.log('SR-ANSICHT detail'); await zeit(10000);
  console.log('SR-ENDE');
})();
