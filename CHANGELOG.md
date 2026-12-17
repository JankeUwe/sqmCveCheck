# sqmCveCheck - Changelog

## [0.4.0.0] - 2026-12-17

### Doku

- Englisches Handbuch (en-US): `docs/AdminGuide.md` und `docs/sqmCveCheck-AdminGuide.pdf`.

### Geaendert

- `Get-sqmCveData` und `Test-sqmCveExposure` oeffnen den HTML-Report automatisch, wie in sqmSQLTool.
  Mit `-NoOpen` nicht (fuer geplante Laeufe). Bei mehreren Monaten wird nur der neueste geoeffnet.

## [0.3.0.0] - 2026-12-17

### Neu

- Spalten "SQL Server" (betroffene Versionen) und "Component" in beiden HTML-Reports; in der
  Monats-CSV die Spalten `Versions` und `Feature`.
- Component nennt ein Feature (Replication, Database Mail, Integration Services, CLR, ...) nur, wenn
  Microsofts Text es erwaehnt. "Engine" heisst: kein Feature genannt.

## [0.2.0.0] - 2026-12-17

### Neu

- Details je CVE in beiden HTML-Reports: Beschreibung, Voraussetzungen des Angriffs (aus dem
  CVSS-Vektor in Worten), Schwachstellenklasse (CWE), Microsofts FAQ zum Angriffsweg und die
  betroffenen Produkte mit behobenem Build und KB.
- Monatsreport: aufklappbar unter dem Titel. Bewertungsreport: Abschnitt "CVE details" je CVE einmal,
  mit den betroffenen Servern, verlinkt aus der Tabelle je Server.
- Die Fixdaten haben die neuen Spalten `Description`, `Weakness`, `Faq`. Aeltere Dateien werden weiter
  gelesen, die Texte bleiben dann leer (Monat neu laden, um sie zu bekommen).

## [0.1.0.0] - 2026-12-16

### Neu

- Erste Version, abgeleitet aus sqlserver-CVE-report (Louis Tochon, MIT).
- `Get-sqmCveData`: laedt die SQL-Server-CVEs eines oder mehrerer Patch-Tuesday-Releases
  (`-Month`, `-GetLatest`, `-Last n`) und schreibt je Monat `sqmCve_Fixes_<Monat>.csv` (CVE, Zweig,
  KB, behobener Build), einen HTML-Report im sqmSQLTool-Stil ohne JavaScript, eine CSV und ein Log.
  Mit Proxy-Unterstuetzung, TLS 1.2 und Retry-After.
- `Get-sqmSqlInventory`: liest Version und Update-Stand der Instanzen per System.Data.SqlClient
  (keine Modulabhaengigkeit). Nicht erreichbare Instanzen bleiben als Zeile mit Fehlertext erhalten.
- `Test-sqmCveExposure`: Bewertung komplett offline. Vergleicht den installierten Build mit dem
  behobenen Build des eigenen Zweigs (GDR oder CU), liefert je Server Status, benoetigte KB, neueste
  bekannte KB, je Server und CVE ein Detail-CSV und einen HTML-Report. Warnt, wenn die Daten aelter
  sind als der letzte Patch Tuesday.
- Install.cmd und Install.ps1 wie bei den anderen Modulen (immer fuer alle Benutzer, UAC, lokales Staging).
