# sqmCveCheck - Administrator Guide

As of: 2026-12-17, sqmCveCheck 0.4.0.0.

## 1. Purpose

Which SQL Servers in your landscape are affected by the security vulnerabilities of a Patch Tuesday?
Because the servers have no internet access, the module works in two separate parts that are
connected only by CSV files:

| Part | Where | Internet | Command |
|---|---|---|---|
| Download fix data | any computer | yes | `Get-sqmCveData` |
| Read the inventory | server landscape | no | `Get-sqmSqlInventory` |
| Assess | server landscape | no | `Test-sqmCveExposure` |

## 2. Installation

Run `Install.cmd`. It always installs for all users, asks for UAC elevation, and also works from a
UNC share. To use the module without installing it: `Import-Module .\sqmCveCheck.psd1`.

Requirements: Windows PowerShell 5.1 or PowerShell 7. No other modules.

## 3. Step 1: Download the fix data (with internet)

```powershell
Get-sqmCveData -Last 6 -OutputPath C:\Temp\cve
```

| Parameter | Meaning |
|---|---|
| `-Month 2026-Nov,2026-Dec` | specific months |
| `-GetLatest` | the latest published release |
| `-Last n` | the latest release and the months before it, n in total |
| `-Proxy`, `-ProxyUseDefaultCredentials` | corporate proxy |
| `-CsvDelimiter` | `;` (default, suits German Excel), `,` or tab. Use `,` for US Excel |
| `-NoOpen` | do not open the HTML report |

Each month produces:

- `sqmCve_Fixes_<Month>.csv`: the fix data, **these are the files you carry into the landscape**
- `sqmCve_Report_<Month>.html` and `.csv`: the readable report of the month
- `sqmCve_<Month>.log`: the log

How many months? Go back as far as the oldest build in your landscape. A server that is older than
the data window is assessed only against the months you downloaded.

One row of the fix data is one CVE, one product branch and one KB, for example CVE-2026-66813,
SQL Server 2022 CU27, KB5129300, fixed in 16.0.4315.2.

## 4. Step 2: Read the inventory (inside the landscape)

```powershell
Get-sqmSqlInventory -ListPath .\servers.txt -OutputPath C:\Temp\cve
```

`servers.txt` holds one instance per line; `#` starts a comment. Windows authentication is the
default, `-SqlCredential` uses SQL authentication. The command reads `ProductVersion`,
`ProductLevel`, `ProductUpdateLevel` (CU level, SQL Server 2017 and later), `ProductUpdateReference`,
`Edition` and `EngineEdition`.

Unreachable instances are written to the CSV with the error text and show up in the assessment as
`NotAssessed`, so they do not silently disappear.

If you already have an inventory from another tool, a CSV with the columns `Instance`,
`ProductVersion` and `ProductUpdateLevel` is enough.

## 5. Step 3: Assess (offline)

```powershell
Test-sqmCveExposure -InventoryPath .\sqmCve_Inventory_20261216.csv -DataPath .\data -OutputPath .\result
```

`-DataPath` is the folder with the `sqmCve_Fixes_*.csv` files (or single files). `-MinScore 7` counts
only CVEs with CVSS 7 or higher. The result folder contains:

- `sqmCve_Exposure_<Date>.csv`: one row per server
- `sqmCve_ExposureDetails_<Date>.csv`: one row per server and CVE
- `sqmCve_Exposure_<Date>.html`: the report (no JavaScript)

### Status per server

| Status | Meaning |
|---|---|
| Vulnerable | the build is below the fixed build of the server's own branch |
| Check | SQL Server 2016 and older do not report their CU; the build number alone cannot decide |
| UpToDate | every CVE of the data window is fixed |
| NoData | the data has no fix for this major version (for example out of support) |
| NotAssessed | not reachable, Azure SQL, or unreadable version |

`RequiredKb`/`RequiredBuild` is the smallest update that closes every listed CVE.
`LatestKnownKb`/`LatestKnownBuild` is the newest update of the server's line according to the data,
which is usually the better choice.

### Details for each CVE

In the monthly report there is a "Details" section under each title. The assessment report has a
"CVE details" section (link "details" under the CVE number). Contents, as far as Microsoft provides
them:

| Field | Meaning |
|---|---|
| Vulnerable servers | checked servers affected by this CVE (assessment report only) |
| What it is | short description of the vulnerability |
| Preconditions | the CVSS vector in words: network or local, required privileges, user interaction, impact |
| Weakness | weakness class (CWE) |
| FAQ | Microsoft's answers, for example the attack path or required features such as replication |
| Affected product | version and branch with fixed build and KB |

The texts are Microsoft's, unchanged. Fix data from version 0.1.0.0 does not contain them; download
the month again with `Get-sqmCveData`. The tool does not check whether a stated precondition, such as
a feature, is met on a server.

### Columns SQL Server and Component

**SQL Server** lists the affected major versions. **Component** names a feature (for example
Replication, Database Mail, Integration Services, CLR) when Microsoft's text mentions it; for drivers
it shows the driver. "Engine" only means that no feature is named. A server without the named feature
stays "Vulnerable" and should still be patched.

### Reports open automatically

`Get-sqmCveData` and `Test-sqmCveExposure` (with `-OutputPath`) open the HTML report when they are
done. With several months only the newest one is opened. Use `-NoOpen` for scheduled or unattended
runs.

### How the matching works

For each CVE and product branch Microsoft names a fixed build: the GDR branch (security fixes only)
and a separate build for each cumulative update. A server is assigned to its branch:

- `ProductUpdateLevel` empty: GDR branch. If the CVE has no GDR row, the server counts as not
  affected (`NotListed`, not counted in the summary).
- `ProductUpdateLevel` = `CU27`: compared with the row for CU27. If there is none: older than all
  listed CUs means affected, newer than all of them means fixed.

### How current the data is

If the newest month in the data is older than the last Patch Tuesday, the module warns (console and
report). Run `Get-sqmCveData` again on the computer with internet access.

## 6. Limits

- Only the SQL Server engine is assessed. Drivers and client libraries (JDBC, ODBC, OLE DB,
  Microsoft.Data.SqlClient) appear in the monthly report but are not checked against computers.
- The assessment is based on build numbers and the branch according to `ProductUpdateLevel`. Single
  hotfix builds outside the GDR and CU branches can be classified wrongly; if a result looks odd,
  check the build against Microsoft's KB page.
- Services such as Azure SQL are patched by Microsoft and are not assessed.

## 7. Troubleshooting

| Message | Cause |
|---|---|
| `No month given` | `Get-sqmCveData` without `-Month`, `-GetLatest` or `-Last` |
| `No sqmCve_Fixes_*.csv found` | `-DataPath` points to a folder without fix data |
| `The inventory needs a ProductVersion column` | your own inventory CSV lacks this column |
| `The newest release in the data is ...` | fix data is outdated, download it again |
| A file is blocked | files from a share carry an internet mark: use `Unblock-File` or `Install.cmd` |
