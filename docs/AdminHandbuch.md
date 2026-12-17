# sqmCveCheck - Handbuch

Stand: 2026-12-17, sqmCveCheck 0.4.0.0.

## 1. Zweck

Welche SQL-Server der Landschaft sind von den Sicherheitsluecken eines Patch Tuesday betroffen?
Die Server haben keine Verbindung zum Internet, deshalb arbeitet das Modul in zwei getrennten
Teilen, die nur ueber CSV-Dateien verbunden sind:

| Teil | Wo | Internet | Befehl |
|---|---|---|---|
| Fixdaten laden | beliebiger Rechner | ja | `Get-sqmCveData` |
| Bestand lesen | Landschaft | nein | `Get-sqmSqlInventory` |
| Bewerten | Landschaft | nein | `Test-sqmCveExposure` |

## 2. Installation

`Install.cmd` ausfuehren (immer fuer alle Benutzer, fordert UAC an, funktioniert auch von einer
UNC-Freigabe). Ohne Installation: `Import-Module .\sqmCveCheck.psd1`.

Voraussetzungen: Windows PowerShell 5.1 oder PowerShell 7. Keine weiteren Module.

## 3. Schritt 1: Fixdaten laden (mit Internet)

```powershell
Get-sqmCveData -Last 6 -OutputPath C:\Temp\cve
```

| Parameter | Bedeutung |
|---|---|
| `-Month 2026-Nov,2026-Dec` | bestimmte Monate |
| `-GetLatest` | neuestes veroeffentlichtes Release |
| `-Last n` | neuestes Release und die Monate davor, insgesamt n |
| `-Proxy`, `-ProxyUseDefaultCredentials` | Firmenproxy |
| `-CsvDelimiter` | `;` (Standard, deutsches Excel), `,` oder Tab |

Je Monat entstehen:

- `sqmCve_Fixes_<Monat>.csv`: Fixdaten, **diese Dateien in die Landschaft mitnehmen**
- `sqmCve_Report_<Monat>.html` und `.csv`: lesbarer Bericht des Monats
- `sqmCve_<Monat>.log`: Protokoll

Wie viele Monate? Soweit zurueck, wie der aelteste Build der Landschaft reicht. Ein Server, der
aelter ist als das Datenfenster, wird nur gegen die geladenen Monate bewertet.

Eine Zeile der Fixdaten ist ein CVE, ein Produktzweig und eine KB, z. B. CVE-2026-66813, SQL
Server 2022 CU27, KB5129300, behoben in 16.0.4315.2.

## 4. Schritt 2: Bestand lesen (in der Landschaft)

```powershell
Get-sqmSqlInventory -ListPath .\servers.txt -OutputPath C:\Temp\cve
```

`servers.txt`: eine Instanz je Zeile, `#` beginnt einen Kommentar. Standard ist Windows-Authentifizierung,
mit `-SqlCredential` SQL-Authentifizierung. Gelesen werden `ProductVersion`, `ProductLevel`,
`ProductUpdateLevel` (CU-Stand ab SQL Server 2017), `ProductUpdateReference`, `Edition` und `EngineEdition`.

Nicht erreichbare Instanzen stehen mit Fehlertext in der CSV und erscheinen in der Bewertung als
`NotAssessed`, sie fallen also nicht stillschweigend weg.

Wer schon ein Inventar aus einem anderen Werkzeug hat, braucht nur eine CSV mit den Spalten
`Instance`, `ProductVersion` und `ProductUpdateLevel`.

## 5. Schritt 3: Bewerten (offline)

```powershell
Test-sqmCveExposure -InventoryPath .\sqmCve_Inventory_20261216.csv -DataPath .\data -OutputPath .\result
```

`-DataPath` ist der Ordner mit den `sqmCve_Fixes_*.csv` (oder einzelne Dateien). Mit `-MinScore 7`
zaehlen nur CVEs ab CVSS 7. Ergebnis im Ordner:

- `sqmCve_Exposure_<Datum>.csv`: eine Zeile je Server
- `sqmCve_ExposureDetails_<Datum>.csv`: je Server und CVE
- `sqmCve_Exposure_<Datum>.html`: Bericht (kein JavaScript)

### Details je CVE

Im Monatsreport steht unter jedem Titel "Details", im Bewertungsreport gibt es den Abschnitt
"CVE details" (Link "details" unter der CVE-Nummer). Inhalt, soweit Microsoft ihn liefert:

| Feld | Bedeutung |
|---|---|
| Vulnerable servers | geprüfte Server, die von dieser CVE betroffen sind (nur Bewertungsreport) |
| What it is | Kurzbeschreibung der Schwachstelle |
| Preconditions | CVSS-Vektor in Worten: Netzwerk oder lokal, nötige Rechte, Benutzeraktion, Auswirkung |
| Weakness | Schwachstellenklasse (CWE) |
| FAQ | Microsofts Antworten, z. B. Angriffsweg oder nötige Features wie Replikation |
| Affected product | Version und Zweig mit behobenem Build und KB |

Die Texte sind englisch und unverändert von Microsoft. Fixdaten der Version 0.1.0.0 enthalten sie
nicht; dafür den Monat mit `Get-sqmCveData` neu laden. Ob eine genannte Voraussetzung (etwa ein
Feature) auf einem Server erfüllt ist, prüft das Werkzeug nicht.

### Spalten SQL Server und Component

**SQL Server** nennt die betroffenen Hauptversionen. **Component** nennt ein Feature (zum Beispiel
Replication, Database Mail, Integration Services, CLR), wenn Microsofts Text es erwähnt; bei Treibern
steht der Treiber. "Engine" heißt nur, dass kein Feature genannt ist. Ein Server ohne das genannte
Feature bleibt im Status "Vulnerable" und sollte trotzdem gepatcht werden.

### Report automatisch öffnen

`Get-sqmCveData` und `Test-sqmCveExposure` (mit `-OutputPath`) öffnen den HTML-Report nach dem Lauf.
Bei mehreren Monaten wird nur der neueste geöffnet. Für geplante oder unbeaufsichtigte Läufe
`-NoOpen` angeben.

### Status je Server

| Status | Bedeutung |
|---|---|
| Vulnerable | Build liegt unter dem behobenen Build des eigenen Zweigs |
| Check | SQL Server 2016 und aelter melden ihren CU nicht; die Build-Nummer allein entscheidet nicht |
| UpToDate | alle CVEs des Datenfensters sind behoben |
| NoData | die Daten enthalten keinen Fix fuer diese Hauptversion (z. B. ausser Support) |
| NotAssessed | nicht erreichbar, Azure SQL oder Version nicht lesbar |

Spalten: `RequiredKb`/`RequiredBuild` ist das kleinste Update, das alle gelisteten CVEs schliesst.
`LatestKnownKb`/`LatestKnownBuild` ist das neueste Update der Linie des Servers laut Daten, im
Regelfall die bessere Wahl.

### Wie die Zuordnung funktioniert

Microsoft nennt je CVE und Produktzweig einen behobenen Build: den GDR-Zweig (nur Sicherheitsfixes)
und je Cumulative Update einen eigenen Build. Der Server wird seinem Zweig zugeordnet:

- `ProductUpdateLevel` leer: GDR-Zweig. Gibt es fuer das CVE keine GDR-Zeile, gilt der Server als
  nicht betroffen (`NotListed`, in der Zusammenfassung nicht gezaehlt).
- `ProductUpdateLevel` = `CU27`: Vergleich mit der Zeile von CU27. Fehlt sie, gilt: aelter als alle
  gelisteten CUs bedeutet betroffen, neuer als alle bedeutet behoben.

### Aktualitaet der Daten

Ist der neueste Monat in den Daten aelter als der zuletzt erschienene Patch Tuesday, warnt das Modul
(Konsole und Bericht). Dann auf dem Rechner mit Internet `Get-sqmCveData` erneut ausfuehren.

## 6. Grenzen

- Bewertet wird nur die SQL-Server-Engine. Treiber und Clientbibliotheken (JDBC, ODBC, OLE DB,
  Microsoft.Data.SqlClient) stehen im Monatsbericht, werden aber nicht gegen Rechner geprueft.
- Die Bewertung beruht auf Build-Nummern und dem Zweig laut `ProductUpdateLevel`. Einzelne
  Hotfix-Builds ausserhalb der GDR- und CU-Zweige koennen falsch eingeordnet werden; bei
  auffaelligen Ergebnissen den Build gegen die KB-Seite von Microsoft pruefen.
- Dienste wie Azure SQL werden von Microsoft gepatcht und nicht bewertet.

## 7. Fehlerbehebung

| Meldung | Ursache |
|---|---|
| `No month given` | `Get-sqmCveData` ohne `-Month`, `-GetLatest` oder `-Last` |
| `No sqmCve_Fixes_*.csv found` | `-DataPath` zeigt auf einen Ordner ohne Fixdaten |
| `The inventory needs a ProductVersion column` | eigene Inventar-CSV ohne diese Spalte |
| `The newest release in the data is ...` | Fixdaten veraltet, neu laden |
| Datei wird blockiert | Dateien von einer Freigabe tragen eine Internet-Markierung: `Unblock-File` oder `Install.cmd` benutzen |
