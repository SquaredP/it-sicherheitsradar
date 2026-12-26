# IT-Sicherheitsradar

Verständliche Warnungen zu IT-Sicherheitslücken, aktiven Angriffen und Datenlecks – zugeschnitten auf die Geräte, Apps und Dienste, die man selbst nutzt.

**Live:** https://squaredp.github.io/it-sicherheitsradar/ · Prototyp, ohne Gewähr

## Funktionen

- **Für mich** – nur Meldungen zu den eigenen Produkten und Konten, mit Ampel und Handlungsempfehlung; rote Zahl am Tab (und als Homescreen-App am App-Symbol) = offene „Sofort handeln“-Meldungen; alle „Sofort handeln“-Meldungen stehen direkt sichtbar oben, Karten nennen den betroffenen Bestandteil (z. B. „Windows · HTTP.sys“, „WordPress · wpDataTables“)
- **Drei Warnstufen**
  1. *Sofort handeln* – wird angegriffen: bestätigt (CISA KEV, CISA-Bewertung, ENISA EUVD oder vom Hersteller: Microsoft, Apple, Google, Palo Alto Networks, Fortinet) oder nur gemeldet (VulnCheck KEV, Zusatz „gemeldet“ / „Angriffe gemeldet“)
  2. *Zeitnah aktualisieren* – CVSS ≥ 9 bzw. Herstellereinstufung „kritisch“, EPSS ≥ 10 % oder öffentlicher Angriffscode
  3. *Im Blick behalten* – CVSS 7–8,9 bzw. „hoch“ (bei wichtigen Unternehmensplattformen auch mittlere Lücken)
- **Cloud-Dienste** – Microsoft Azure, AWS und Google Cloud; Lücken, die der Anbieter selbst geschlossen hat (CVE-Tag `exclusively-hosted-service` bzw. „no customer action“), erscheinen grau als „Vom Anbieter behoben“ und nicht unter „Zu tun“
- **Lücken** – alle Meldungen mit Filtern (Art, Stufe inkl. „Angriffscode“, Zeitraum, Status), Sortierung nach Dringlichkeit oder Datum (aktive Sortierung hervorgehoben); Hersteller oder Produkt direkt aus einer Meldung zu „Meins“ hinzufügen
- **Trends** – Balkendiagramm je Tag/Woche/Monat, stufenlos zoombar (1 Tag bis 12 Monate), Patchday-Linien, Kennzahlen, Zeit bis zur Ausnutzung
- **Meins** – Privat / Beruflich / Konten, je Bereich: deine Auswahl, Top 10, alle von A bis Z; optionale Version je Produkt; eigene Suchbegriffe
- **Konten** – bekannte Datenlecks bei genutzten Diensten, Passwort-Check (k-Anonymität)
- **Betrugswarnungen** – Phishing-Mails/-SMS und Fake-Shops; in „Für mich“, wenn eine deiner Marken (Bank, Paketdienst, Shop) betroffen ist, sonst unter „Lücken“ → Art „Betrug“
- **Datenquellen einzeln abschaltbar** (Info) – Meldungen, Einstufungen und Verweise der Quelle verschwinden, nur auf diesem Gerät; Liste sortierbar nach Thema, Lizenz oder A bis Z
- Einrichtung in 4 Schritten mit Fortschrittsanzeige (jederzeit überspringbar); Erledigt/Anheften (Wischen, Knöpfe, Tastatur); 12 Monate Rückschau
- **Mehrere auf einmal erledigen** – nach einem Update alle offenen Meldungen zu einem Produkt (Knopf in jeder Meldung und unter „Meins“ → „Version“) oder unter „Lücken“ alle angezeigten (mit Sicherheitsabfrage, rückgängig machbar)
- **Schneller Start, auch ohne Netz** – App-Dateien per Service Worker (`sw.js`) und letzter Datenstand aus dem Browser-Speicher, Aktualisierung im Hintergrund
- Kein Konto, keine Cookies – Auswahl und Markierungen bleiben im Browser; anonyme Statistik per Cloudflare Web Analytics (abschaltbar)


## Verlässlichkeit der Daten

- **Nachträge:** Hersteller ergänzen Meldungen oft später. Geänderte CVE-Datensätze werden immer neu bewertet; Chrome wird 21 Tage lang bei jedem Lauf, Apple und Fortinet 21 Tage lang täglich neu gelesen.
- **WordPress-Plugins und -Themes** (eigener Katalogeintrag, Angriffe in einer gemeinsamen Karte) werden über die Meldestelle (WPScan, Wordfence, Patchstack) erkannt; zugeordnet werden nur kritische (CVSS ab 9) und angegriffene Lücken.
- **Ausfälle:** Ist eine Quelle nicht erreichbar, bleibt ihr letzter Stand. Unter „Info → Datenquellen“ sind solche und noch nicht aktivierte Quellen gekennzeichnet.
- **Schutz vor Datenverlust:** Kann der Branch `data` nicht geladen werden oder bricht der Bestand um mehr als 30 % ein, wird nichts veröffentlicht.

## Sicherheit & Datenschutz

- **Keine Nutzerdaten auf Servern:** Auswahl, Markierungen und Suchbegriffe bleiben im Browser (localStorage). Alle Geräte laden dieselben Dateien, daraus lässt sich nicht ablesen, wer was nutzt.
- **Passwort-Check mit k-Anonymität:** nur die ersten 5 Zeichen des SHA-1-Werts gehen an Have I Been Pwned, mit Padding.
- **Content Security Policy** (im `<meta>`-Tag): nur eigene Skripte plus Cloudflare-Statistik; Verbindungen nur zu GitHub, Have I Been Pwned und Cloudflare. Kein Referrer.
- **Fremdtexte** werden immer maskiert ausgegeben, externe Links nur mit `https:` und `rel="noopener noreferrer"`.
- **Workflow:** Website und Datenabruf ohne npm-Abhängigkeiten (nur die iPhone-App nutzt Capacitor); GitHub Actions auf Commit-Kennungen gepinnt, Dependabot hält sie aktuell; API-Schlüssel nur als Repository-Secrets; Secret Scanning mit Push-Schutz ist aktiv.

## Aufbau

| Teil | Aufgabe |
|---|---|
| `index.html`, `app.js`, `app.css` | Oberfläche, ohne Abhängigkeiten |
| `sw.js` | Service Worker: App-Dateien und Katalog aus dem Speicher, Seite zuerst aus dem Netz |
| `data/catalog.json` | Produktkatalog: Zuordnungsregeln und Update-Hinweise |
| `scripts/build-feed.mjs` | Holt alle Quellen, ordnet zu, schreibt die Daten |
| `scripts/bump.sh` | Versionsnummer an CSS/JS erhöhen (nach jeder Änderung an der Oberfläche) |
| `.github/workflows/feed.yml` | Läuft etwa alle 15 Minuten (stößt sich selbst an; `FEED_CHAIN=off` stoppt das). Secrets `VULNCHECK_TOKEN` (VulnCheck KEV) und `WORDFENCE_TOKEN` (Wordfence Intelligence), beide kostenlos; ohne Secret wird die Quelle übersprungen |
| `mobile/` | iPhone-App: Capacitor-Hülle um dieselbe Oberfläche (siehe „iPhone-App“) |
| `.github/workflows/ios.yml` | Baut die iPhone-App und prüft sie im Simulator (Bilder als Artefakt) |
| Branch `data` | Erzeugte Daten, wird bei jedem Lauf ohne Verlauf ersetzt: `feed.json` (Liste der letzten 31 Tage, für den schnellen Start), `feed-old.json` (älter, bis 12 Monate, im Hintergrund und nur bei Änderung neu geladen), `feed-dev.json` (Open-Source-Pakete), `alert.json` (nur aktuell angegriffene Lücken, für die iPhone-App), `d/NN.json` (Details), `breaches.json` (Datenlecks) |

## iPhone-App (in Vorbereitung)

Noch nicht im App Store; offene Schritte stehen in [Issue #4](https://github.com/SquaredP/it-sicherheitsradar/issues/4).

- Oberfläche wie auf der Website, die Dateien liegen aber in der App. Meldungen kommen weiter aus dem Branch `data`. Dessen Format darf sich deshalb nur so ändern, dass ältere App-Versionen es noch lesen können.
- **Nur freigegebene Quellen:** `mobile/sources.json` listet die Quellen der Store-Fassung. Was dort nicht steht, erscheint in der App nicht (Freigaben: [Issue #14](https://github.com/SquaredP/it-sicherheitsradar/issues/14)). Die Website zeigt weiter alle.
- **Mitteilungen ohne Server:** Der Datenlauf schreibt `alert.json` (alle angegriffenen Lücken der letzten 30 Tage, für alle Geräte gleich). Das iPhone lädt die Datei im Hintergrund (`Warnungen.swift`) und vergleicht sie selbst mit der Auswahl (`mobile/check.js`). Die Regeln kommen beim Bauen aus den mit `@pruefung` markierten Abschnitten in `app.js`, sind also dieselben wie in „Für mich“. Den Zeitpunkt der Prüfung bestimmt iOS.
- Ohne Cloudflare-Statistik. Auswahl und Markierungen werden zusätzlich im App-Speicher gesichert, weil iOS den Web-Speicher leeren kann.
- Bauen (Node 24, für den letzten Schritt Mac mit Xcode 26): `cd mobile && npm ci && npm run sync && npx cap open ios`

## Datenquellen

| Quelle | Lizenz / Bedingungen | Verwendung |
|---|---|---|
| [CISA KEV](https://github.com/cisagov/kev-data) | CC0 1.0 | aktiv ausgenutzte Lücken |
| [CVE-Liste](https://github.com/CVEProject/cvelistV5) | [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse) | Lücken, Schweregrad, Versionen; Änderungen (nachgetragener CVSS-Wert, Rücknahme) werden laufend übernommen; 12-Monats-Rückblick einmalig aus der vollständigen Liste (der Workflow klont dafür `cves/2025` und `cves/2026`) |
| [FIRST EPSS](https://www.first.org/epss) | frei, Quellenangabe | Angriffswahrscheinlichkeit |
| [GitHub Advisory Database](https://github.com/github/advisory-database) | CC BY 4.0 | Open-Source-Pakete |
| [Red Hat Security Data](https://access.redhat.com/security/data) | CC BY 4.0 | Einstufung, Errata |
| [CERT-EU](https://cert.europa.eu/) | CC BY 4.0 | Titel, Link |
| [Have I Been Pwned](https://haveibeenpwned.com/) | CC BY 4.0 | Datenlecks, Passwort-Check |
| [Exploit-DB](https://gitlab.com/exploit-database/exploitdb) | GPL v2 | nur Kennung „Angriffscode öffentlich“ |
| [Metasploit](https://github.com/rapid7/metasploit-framework) | BSD-3-Clause | Modulname → „Angriffscode öffentlich“ |
| [Nuclei-Vorlagen](https://github.com/projectdiscovery/nuclei-templates) | MIT | Vorlagenpfad → „Angriffscode öffentlich“ |
| [CISA Vulnrichment](https://github.com/cisagov/vulnrichment) | CC0 1.0 | Bewertung „PoC“ / „aktiv ausgenutzt“ |
| [Mozilla Security Advisories](https://github.com/mozilla/foundation-security-advisories) | MPL 2.0 | Firefox/Thunderbird: Einstufung, behobene Version, Titel |
| [Android-Sicherheitsbulletins](https://source.android.com/docs/security/bulletin) über [OSV](https://osv.dev/) | CC BY 4.0 | Einstufung, Android-Versionen, Link |
| [EUVD (ENISA)](https://euvd.enisa.europa.eu/) | keine Datenlizenz veröffentlicht | nur Kennung „wird ausgenutzt“ + Link |
| [Apple-Sicherheitsupdates](https://support.apple.com/en-us/100100) | keine Lizenz veröffentlicht | nur CVE, Update-Name, „möglicherweise ausgenutzt“, Link |
| [Chrome Releases](https://chromereleases.googleblog.com/) | keine Lizenz veröffentlicht | nur CVE, Einstufung, Version, „exploit in the wild“, Link |
| [Palo Alto Networks](https://security.paloaltonetworks.com/) (RSS) | keine Lizenz veröffentlicht | nur CVE, Einstufung, „ATTACKED“, Link |
| [Fortinet PSIRT](https://www.fortiguard.com/psirt) (RSS) | keine Lizenz veröffentlicht | nur CVE, Einstufung, „exploited“, Link |
| [Ivanti](https://www.ivanti.com/blog/topics/security-advisory) (RSS) | keine Lizenz veröffentlicht | nur CVE + Link |
| [Cisco](https://sec.cloudapps.cisco.com/security/center/publicationListing.x) (RSS) | keine Lizenz veröffentlicht | nur CVE, Einstufung, Link (Abruf war zeitweise gesperrt) |
| [CISA ICS-Advisories](https://github.com/cisagov/CSAF) (CSAF) | gemeinfrei (US-Regierung) | Kennung, Titel, Einstufung, Link |
| [NCSC-NL](https://advisories.ncsc.nl/) (CSAF) | Nutzungsbedingungen im Dokument | nur Kennung, Einstufung, Link |
| [SAP Security Patch Day](https://support.sap.com/en/my-support/knowledge-base/security-notes-news.html) | keine Lizenz veröffentlicht | nur CVE, Priorität („Hot News“), Link |
| [Oracle Security Alerts](https://www.oracle.com/security-alerts/) | keine Lizenz veröffentlicht | nur CVE → Patch-Update, Link |
| [Samsung Mobile Security](https://security.samsungmobile.com/) | keine Lizenz veröffentlicht | nur CVE → Monatsupdate, Link |
| [Zero Day Initiative](https://www.zerodayinitiative.com/advisories/published/) (RSS) | © Trend Micro | nur Kennung + Link |
| [CERT/CC Vulnerability Notes](https://kb.cert.org/vuls/) | keine Lizenz veröffentlicht | nur Kennung + Link |
| [VulnCheck KEV](https://vulncheck.com/kev) | frei mit deutlicher Quellenangabe | „ausgenutzt“, 1× täglich; braucht das Secret `VULNCHECK_TOKEN` (ohne wird die Quelle übersprungen) |
| [Phishing-Radar der Verbraucherzentrale](https://www.verbraucherzentrale.de/phishing-radar) (über Mastodon-RSS) | keine Lizenz veröffentlicht | nur erkannte Marke, Datum, Link |
| [Watchlist Internet](https://www.watchlist-internet.at/) (RSS) | keine Lizenz veröffentlicht | nur Titel, Datum, Link |
| [AWS Security Bulletins](https://aws.amazon.com/security/security-bulletins/) (RSS) | keine Lizenz veröffentlicht | nur Titel/CVE, „keine Aktion nötig“, Link |
| [Amazon Linux Security Center (ALAS)](https://alas.aws.amazon.com/) (RSS) | keine Lizenz veröffentlicht | nur Kennung, Paket, Einstufung, Link |
| [Google Cloud Security Bulletins](https://docs.cloud.google.com/support/bulletins) (Atom) | keine Lizenz veröffentlicht | nur Kennung, Dienst, Einstufung, „keine Aktion nötig“, Link |
| [Synology Security Advisory](https://www.synology.com/de-de/security/advisory) (RSS) | keine Lizenz veröffentlicht | nur Kennung, CVE, Einstufung, Link |
| [Ubiquiti/UniFi Security Advisory Bulletins](https://community.ui.com/releases?security-updates) (RSS) | © Ubiquiti, alle Rechte vorbehalten | nur Kennung, CVE, Einstufung, Link |
| [Nabu Casa Status](https://status.nabucasa.com/) (RSS) | keine Lizenz veröffentlicht | nur Störungen mit Sicherheitsbezug: Titel, Datum, Link → Home Assistant |
| [STACKIT Status](https://status.stackit.cloud/) (RSS) | keine Lizenz veröffentlicht | nur Einträge mit Sicherheitsbezug (z. B. „Urgent Security Update“): Titel, Datum, Link → STACKIT; als „Vom Anbieter behoben“ |
| [IONOS Cloud Vulnerability Register](https://docs.ionos.com/cloud/security-safeguards/vulnerability-register) (Markdown) | keine Lizenz veröffentlicht | nur Fakten: Lücke, CVSS, Patch-Status, Zuständigkeit, Link → IONOS Cloud |
| [IONOS CRA-Meldeseite](https://www.ionos.com/help/web-security/eu-cyber-resilience-act/publication-log/) | keine Lizenz veröffentlicht | Pflichtmeldungen nach EU Cyber Resilience Act (aktiv ausgenutzte Lücken, schwere Vorfälle) → IONOS (Hosting, E-Mail, Website), Stufe „Sofort handeln“; die Seite wird auf neue Einträge geprüft |
| [Kubernetes Official CVE Feed](https://kubernetes.io/docs/reference/issues-security/official-cve-feed/) (JSON) | CC BY 4.0 | CVE, CVSS, Kurzbeschreibung, Link |
| [Wordfence Intelligence](https://www.wordfence.com/threat-intel/) (API v3) | kostenlos auch kommerziell, Quellenangabe Wordfence und MITRE | WordPress-Kern, kritische Plugins/Themes; braucht Secret `WORDFENCE_TOKEN` |
| [Ubuntu Security Notices](https://ubuntu.com/security/notices) | CC BY-SA 4.0 | nur Kennung, Paketname, Link |
| [Debian Security Tracker](https://security-tracker.debian.org/) | keine Lizenz veröffentlicht | nur Kennung, Paket, behobene Version, Link |
| [Microsoft Security Update Guide](https://msrc.microsoft.com/update-guide) | keine Lizenz veröffentlicht | nur Fakten + Link |
| [Siemens ProductCERT](https://www.siemens.com/cert) | Siemens-Bedingungen, Link Pflicht | Kennung, Einstufung, Link |
| [BSI / CERT-Bund](https://wid.cert-bund.de/) | Texte nur mit Zustimmung | nur Risikostufe + Link |
| [CERT.at](https://www.cert.at/) | keine Lizenz veröffentlicht | nur Link |
| [NVD](https://nvd.nist.gov/) | Public Domain | nur noch für Produkte mit allen Schweregraden (z. B. ServiceNow) – *not endorsed or certified by the NVD* |


## Mitmachen

Fehler, fehlende Produkte oder Wünsche bitte als [Issue](https://github.com/SquaredP/it-sicherheitsradar/issues) melden.

## Lizenz

Quelltext: [MIT](LICENSE). Die Daten unterliegen den Bedingungen der jeweiligen Quelle (siehe oben).
