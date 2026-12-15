<#
.SYNOPSIS
    Installs the sqmCveCheck module system-wide (all users).

.DESCRIPTION
    Always installs to the system-wide module path
    ($env:ProgramFiles\WindowsPowerShell\Modules). Requires Administrator rights; Install.cmd elevates automatically via UAC.
    An older per-user copy (CurrentUser) is removed to avoid version conflicts.

    No external dependencies (uses System.Data.SqlClient directly, no dbatools needed).
    No Start menu entry: the module has no GUI.

.PARAMETER Source
    Source directory of the module. Defaults to the script's own directory.

.PARAMETER Destination
    Explicit destination path. Overrides the default module path when specified.

.EXAMPLE
    .\Install.cmd
    Recommended: handles execution policy (cross-domain shares) and elevates via UAC.

.EXAMPLE
    .\Install.ps1
    From an elevated PowerShell.

.NOTES
    Uses robocopy /COPY:DAT to copy the module data. Note: /COPY:DAT does NOT strip
    the Zone.Identifier ADS (Mark-of-the-Web) - the subsequent Unblock-File pass on all
    destination files is what removes it.
#>
param(
    [string]$Source      = $PSScriptRoot,
    [string]$Destination = ''
)

# ---------------------------------------------------------------------------
# 0. Immer AllUsers - Adminrechte erforderlich
# ---------------------------------------------------------------------------
$Scope   = 'AllUsers'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
             [Security.Principal.WindowsBuiltInRole]'Administrator')
if (-not $isAdmin) {
    Write-Warning "sqmCveCheck is always installed for all users and requires Administrator rights."
    Write-Warning "Run Install.cmd (it asks for elevation via UAC) or start Install.ps1 from an elevated PowerShell."
    exit 1
}

# ---------------------------------------------------------------------------
# 1. Zielpfad bestimmen
# ---------------------------------------------------------------------------
if (-not $Destination) {
    $Destination = "$env:ProgramFiles\WindowsPowerShell\Modules\sqmCveCheck"
}

# ---------------------------------------------------------------------------
# 2. Alte CurrentUser-Installation entfernen (wuerde sonst die AllUsers-Version verdecken)
# ---------------------------------------------------------------------------
$pathUser = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WindowsPowerShell\Modules\sqmCveCheck'
if (Test-Path $pathUser) {
    Write-Host "CurrentUser installation detected. Removing to avoid conflicts..." -ForegroundColor Yellow
    Write-Host "  $pathUser" -ForegroundColor Gray
    Remove-Item $pathUser -Recurse -Force
    Write-Host "CurrentUser installation removed." -ForegroundColor Green
    Write-Host ""
}

# ---------------------------------------------------------------------------
# 4. Modul kopieren
#    /COPY:DAT  -> Data, Attributes, Timestamps (KEIN Zone.Identifier-Strip!
#                  das erledigt der Unblock-File-Schritt 5)
#    /IS        -> "Include Same": kopiert auch Dateien, die robocopy per Timestamp+Groesse
#                  als bereits identisch einstuft - reine Vorsichtsmassnahme (per Repro
#                  bestaetigt: eine reine Timestamp-Uebereinstimmung bei UNTERSCHIEDLICHER
#                  Groesse fuehrt bei robocopy schon ohne dieses Flag zuverlaessig zum
#                  Kopieren; /IS deckt zusaetzlich den unwahrscheinlicheren Fall ab, dass
#                  Groesse UND Timestamp zufaellig gleich sind).
#    /XD .git   -> exclude git directory
#    /XF        -> exclude meta files
# ---------------------------------------------------------------------------
Write-Host "Installing sqmCveCheck to: $Destination" -ForegroundColor Cyan
robocopy $Source $Destination /E /PURGE /NJH /NJS /NDL /COPY:DAT /IS `
    /XD .git tests Tests bin `
    /XF .gitignore README.md LICENSE `
          Install.cmd Install.ps1 `
          "*.TempPoint.*" "*.RestorePoint.*" "*.psproj" "*.psproj.psbuild" "*.psprojs" `
          "desktop.ini" "PSScriptAnalyzerSettings.psd1" "Tester.ps1" "Test-Module*.ps1" `
          "coverage.xml" "testresults.xml"

# ---------------------------------------------------------------------------
# 5. Zone.Identifier auf dem Ziel entfernen
# ---------------------------------------------------------------------------
Write-Host "Unblocking files..." -ForegroundColor Cyan
Get-ChildItem -Path $Destination -Recurse -File | ForEach-Object {
    Unblock-File -Path $_.FullName -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------
# 6. Import testen
# ---------------------------------------------------------------------------
Write-Host "Testing module import..." -ForegroundColor Cyan
$importOk = $false
try {
    # Expliziter Pfad zur .psd1 verhindert dass eine alte Version aus PSModulePath geladen wird
    $psd1Path = Join-Path $Destination "sqmCveCheck.psd1"
    Import-Module $psd1Path -Force -WarningAction SilentlyContinue -ErrorAction Stop
    $version = (Get-Module sqmCveCheck).Version
    Write-Host "sqmCveCheck v$version successfully loaded." -ForegroundColor Green
    Write-Host "Scope: $Scope  |  Path: $Destination" -ForegroundColor Gray
    $importOk = $true
} catch {
    Write-Warning "Import failed: $_"
}

# ---------------------------------------------------------------------------
# 7. Naechste Schritte
# ---------------------------------------------------------------------------
if ($importOk) {
    Write-Host ""
    Write-Host "Next steps:" -ForegroundColor Cyan
    Write-Host "  Get-sqmCveData -Last 6 -OutputPath C:\Temp\cve                # on a machine WITH internet: fix data" -ForegroundColor Gray
    Write-Host "  Get-sqmSqlInventory -ListPath .\servers.txt -OutputPath C:\Temp\cve   # inside the landscape: installed builds" -ForegroundColor Gray
    Write-Host "  Test-sqmCveExposure -InventoryPath <inventory.csv> -DataPath <folder with sqmCve_Fixes_*.csv> -OutputPath <folder>" -ForegroundColor Gray
    Write-Host "  Get-Help Test-sqmCveExposure -Full" -ForegroundColor Gray
}
