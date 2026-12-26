// Stellt aus der Website (Hauptordner) die Dateien für die App zusammen: mobile/www
import { cp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
const test = process.argv.includes('--test');
const root = new URL('../../', import.meta.url), here = new URL('../', import.meta.url), www = new URL('www/', here);
const swap = (s, a, b) => { if (!(a instanceof RegExp ? a.test(s) : s.includes(a))) throw new Error('Nicht gefunden: ' + a); return s.replace(a, b); };

await rm(www, { recursive: true, force: true }); await mkdir(new URL('data/', www), { recursive: true });
for (const f of ['app.js', 'app.css', 'data/catalog.json']) await cp(new URL(f, root), new URL(f, www));

let html = await readFile(new URL('index.html', root), 'utf8');
// Ohne Statistik-Skript: nur eigene Dateien, Daten von GitHub, Passwort-Check bei Have I Been Pwned
html = swap(html, /script-src [^;]+;/, "script-src 'self';");
html = swap(html, /connect-src [^;]+;/, "connect-src 'self' https://raw.githubusercontent.com https://api.pwnedpasswords.com;");
html = html.replace(/^<link rel="(manifest|icon|apple-touch-icon)"[^\n]*\n/gm, '');
html = swap(html, /app\.css\?v=[\d.]+/, 'app.css');
html = swap(html, /<script src="app\.js\?v=[\d.]+" defer><\/script>/, `${test ? '<script src="test.js"></script>\n' : ''}<script src="native.js" defer></script>`);
html = swap(html, 'viewport-fit=cover', 'viewport-fit=cover, maximum-scale=5');
await writeFile(new URL('index.html', www), html);

const { allow } = JSON.parse(await readFile(new URL('sources.json', here), 'utf8'));
const app = await readFile(new URL('app.js', root), 'utf8');
for (const k of Object.keys(allow)) if (!app.includes(`['${k}', '`)) throw new Error('Unbekannte Quelle in sources.json: ' + k);
await writeFile(new URL('native.js', www), swap(await readFile(new URL('native.js', here), 'utf8'), '__ALLOW__', JSON.stringify(Object.keys(allow))));
if (test) await cp(new URL('test.js', here), new URL('test.js', www));
console.log(`www fertig · ${Object.keys(allow).length} freigegebene Quellen${test ? ' · Testbau' : ''}`);
