# IT-Sicherheitsradar (Prototyp)

Mobile Website, die über Sicherheitslücken und aktiv ausgenutzte Schwachstellen informiert –
zugeschnitten auf die Produkte, die man nutzt oder betreibt, und in verständlicher Sprache.

## Aufbau

| Teil | Aufgabe |
|---|---|
| `index.html`, `app.css`, `app.js` | Oberfläche (reines Frontend, keine Abhängigkeiten) |
| `data/catalog.json` | Produktkatalog mit Zuordnungsregeln (Hersteller/Produkt als Regex) und Update-Hinweisen |
| Branch `data` | Aufbereitete Meldungen (feed.json, feed-dev.json, d/NN.json) – jeder Lauf ersetzt ihn ohne Verlauf |
| `scripts/build-feed.mjs` | Holt die Quellen, ordnet Produkte zu, schreibt den Feed (`node scripts/build-feed.mjs`) |
| `.github/workflows/feed.yml` | Aktualisiert den Feed alle 30 Minuten |

Die Auswahl der Nutzer liegt nur im `localStorage` des Browsers.

## Warnstufen

1. **Sofort handeln** – Lücke steht im CISA-KEV-Katalog (wird nachweislich ausgenutzt)
2. **Zeitnah aktualisieren** – CVSS 9,0–10 oder EPSS ≥ 10 %, keine bestätigten Angriffe
3. **Im Blick behalten** – CVSS 7,0–8,9 in einem Katalogprodukt

## Datenquellen und Lizenzen

| Quelle | Lizenz | Status |
|---|---|---|
| [CISA KEV](https://github.com/cisagov/kev-data) | CC0 1.0; kein CISA-/DHS-Logo, keine Billigung suggerieren | eingebunden |
| [CVE-Liste](https://github.com/CVEProject/cvelistV5) | CVE Terms of Use (Weitergabe auch kommerziell, MITRE-Copyright-Hinweis nötig) | eingebunden |
| [FIRST EPSS](https://www.first.org/epss) | frei nutzbar, Quellenangabe erbeten („See EPSS at https://www.first.org/epss“) | eingebunden |
| NVD API | Public Domain, Pflichthinweis „not endorsed or certified by the NVD“ | nur CVE-Nummern für einmaligen Rückblick |
| [GitHub Advisory Database](https://github.com/github/advisory-database) | CC BY 4.0 | eingebunden (Open-Source-Pakete) |
| [Red Hat Security Data](https://access.redhat.com/security/data) | CC BY 4.0 | eingebunden (Einstufung, Errata) |
| Microsoft Security Update Guide (CVRF-API) | keine Lizenz veröffentlicht – nur Fakten + Link | eingebunden |
| Siemens ProductCERT (CSAF) | Siemens-Sonderbedingungen, Link zum Original Pflicht | eingebunden (Kennung, Einstufung, Link) |
| Cisco PSIRT (CSAF) | nur Fakten + Link | eingebunden |
| CERT-EU | CC BY 4.0 | eingebunden (Titel, Link) |
| CERT.at | keine Lizenz – nur Link | eingebunden |
| ServiceNow Support-KB | ServiceNow Terms of Use (proprietär) | nur Verlinkung |
| ENISA EUVD | Nutzungsbedingungen vor Einbindung klären | offen |
| BSI / CERT-Bund (CSAF) | BSI-Nutzungsbedingungen: Verlinken frei, Texte nur nach Zustimmung | nur Verweis + Risikostufe |

Vor einer Veröffentlichung im App Store bzw. Play Store alle Bedingungen erneut gegen die Originaltexte prüfen.

## Veröffentlichen

Live: https://squaredp.github.io/it-sicherheitsradar/

Settings → Pages → „Deploy from a branch“ → `main` / root.
Settings → Actions → General → Workflow permissions → „Read and write“.

## Mitmachen

Fehler, fehlende Produkte oder Wünsche bitte als [Issue](https://github.com/SquaredP/it-sicherheitsradar/issues) melden.

## Lizenz

Quelltext unter MIT-Lizenz. Die Daten unterliegen den Bedingungen der jeweiligen Quelle (siehe oben).
