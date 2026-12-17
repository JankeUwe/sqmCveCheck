# sqmCveCheck

Part of the [powershelldba.de](https://www.powershelldba.de) SQL Server toolset by [Uwe Janke](https://www.powershelldba.de).

Judges which SQL Server instances are affected by the CVEs of a Patch Tuesday, **for landscapes
without internet access**. The servers never talk to Microsoft: the fixed builds are downloaded once
on a machine with internet access into CSV files, carried into the landscape, and compared with the
installed builds there.

No dbatools or other module dependency. Works in Windows PowerShell 5.1 and PowerShell 7.

Administrator guide: [English (PDF)](docs/sqmCveCheck-AdminGuide.pdf) · [German (PDF)](docs/sqmCveCheck-Handbuch.pdf)

Product page: <https://www.powershelldba.de/sqmcvecheck/> · [sample report](https://www.powershelldba.de/sqmcvecheck/sample/sqmCve_Report_2026-Dec.html)

## How it works

```
 machine WITH internet                  disconnected SQL Server landscape
 ---------------------                  ---------------------------------
 Get-sqmCveData  --> sqmCve_Fixes_*.csv --copy-->  Test-sqmCveExposure  --> servers, KBs, HTML report
                                                          ^
                                        Get-sqmSqlInventory  (installed builds)
```

1. **Fix data** (internet): `Get-sqmCveData -Last 6 -OutputPath C:\Temp\cve`
   writes, per release month, `sqmCve_Fixes_<Month>.csv` (the file you carry over), plus a readable
   `sqmCve_Report_<Month>.html` and `.csv`. Use enough months to reach back to the oldest build you run.
2. **Inventory** (inside the landscape): `Get-sqmSqlInventory -ListPath .\servers.txt -OutputPath C:\Temp\cve`
   reads `ProductVersion` and `ProductUpdateLevel` of every instance. An unreachable instance is kept as a
   row with its error. Any CSV with the columns `Instance`, `ProductVersion` and `ProductUpdateLevel` works too.
3. **Assessment** (offline): `Test-sqmCveExposure -InventoryPath .\sqmCve_Inventory_<date>.csv -DataPath .\data -OutputPath .\result`

Both commands open their HTML report when they are done (`Get-sqmCveData` with several months only the
newest one). Add `-NoOpen` for scheduled or unattended runs.

## The verdict

Per server, the installed build is compared with the fixed build Microsoft lists for the server's own
branch (GDR or cumulative update):

| Status | Meaning |
|---|---|
| Vulnerable | the build is below the fix of its branch; `RequiredKb` is the smallest update that closes every listed CVE, `LatestKnownKb` the newest update of its line |
| Check | SQL Server 2016 and older do not report their CU; the build number alone cannot decide |
| UpToDate | every CVE of the data window is fixed |
| NoData | the data has no fix for this major version (for example out of support) |
| NotAssessed | instance not reachable, Azure SQL, or unreadable version |

Both HTML reports explain each CVE: what it is, the preconditions of an attack (the CVSS vector in
words), the weakness (CWE), Microsoft's FAQ on how it could be exploited, and the affected products
with fixed build and KB. The assessment report also names the checked servers that are vulnerable to
it. The texts are Microsoft's; nothing is interpreted. Fix data created with version 0.1.0.0 has no
texts, so download those months again.

The CVE tables show the affected SQL Server versions and the component. Microsoft has no structured
field for features, so one (replication, Database Mail, SSIS, ...) is named only where the text
mentions it; "Engine" means none is named, not that the CVE applies without any feature.

The result is a CSV per server, a CSV per server and CVE, and an HTML report in the sqmSQLTool dark
theme. The report contains no JavaScript, so it also opens in mail previews and locked-down browsers.
If the newest month in the data is older than the last Patch Tuesday, a warning says so.

## Install

```powershell
.\Install.cmd        # always for all users, asks for UAC; also works from a UNC share
```

Without installing: `Import-Module .\sqmCveCheck.psd1`.

## Limits

- Only the SQL Server engine is judged. Drivers and client libraries (JDBC, ODBC, OLE DB,
  Microsoft.Data.SqlClient) are listed in the report but not matched against hosts.
- The fix data covers the months you downloaded. A server that is older than the data window is judged
  only against those months.
- Proxy: `-Proxy http://proxy:8080 -ProxyUseDefaultCredentials`.

## Origin

Derived from [sqlserver-CVE-report](https://github.com/Ltochon/sqlserver-CVE-report) by Louis Tochon (MIT).
