# One release month: query MSRC and write the report (HTML + CSV), the fix data file and a log.
function Invoke-CveMonth {
    param(
        [Parameter(Mandatory)]$Resolved,
        [Parameter(Mandatory)][string]$OutputPath,
        [string]$CsvDelimiter = ';'
    )
    $Month = $Resolved.Month
    $logPath = Join-Path $OutputPath "sqmCve_$Month.log"
    Remove-Item -LiteralPath $logPath -ErrorAction SilentlyContinue   # one log per run
    $log = New-ReportLogger -Path $logPath
    & $log "Start: Month=$Month PowerShell=$($PSVersionTable.PSVersion)"

    # ---- 1. SQL Server rows from the Security Update Guide for this release ----
    $affected = @(Get-SqlServerAffectedProducts -Month $Month -FirstDay $Resolved.FirstDay)
    & $log "Security Update Guide: $($affected.Count) SQL Server product rows in release $Month"

    $byCve = @{}
    foreach ($row in $affected) {
        if (-not $byCve[$row.cveNumber]) { $byCve[$row.cveNumber] = [Collections.Generic.List[object]]::new() }
        $byCve[$row.cveNumber].Add($row)
    }
    $selected = @(Select-CveByKb -ByCve $byCve -Kb '')
    & $log "CVEs selected: $($selected.Count)"
    if (-not $selected) { & $log "No SQL Server CVE in release $Month. The files will be empty." WARN }

    # ---- 2. Vulnerability details (title, impact, exploitability) ----
    $vulnerabilities = Get-VulnerabilityDetails -Cves $selected -Month $Month -Log $log
    & $log "Vulnerability details available for release ${Month}: $($vulnerabilities.Count)"

    # ---- 3. Other CVEs of the month whose title mentions SQL Server (listed, not counted) ----
    $otherComponents = @(Get-OtherSqlServerComponents -Month $Month -KnownCves @($byCve.Keys) -Log $log)
    $model = Get-ReportModel -Month $Month -ByCve $byCve -Selected $selected `
        -Vulnerabilities $vulnerabilities -OtherComponents $otherComponents -Kb ''
    & $log "Kept: $($model.EngineCves) engine CVEs, $($model.OtherCves) other SQL Server components"

    # ---- 4. Fix data: the file that travels into the disconnected landscape ----
    $fixRows = @(ConvertTo-FixRow -ByCve $byCve -Selected $selected -Vulnerabilities $vulnerabilities -Month $Month)
    $cvesWithoutFix = @($selected | Where-Object { $cve = $_; -not ($fixRows | Where-Object CVE -eq $cve) })
    if ($cvesWithoutFix.Count) {
        & $log "CVEs without a fixed build for an engine product (drivers or no build number): $($cvesWithoutFix -join ', ')" WARN
    }
    $fixPath = Export-FixCsv -Rows $fixRows -Path (Join-Path $OutputPath "sqmCve_Fixes_$Month.csv") -Delimiter $CsvDelimiter
    & $log "Fix data written: $(Split-Path -Leaf $fixPath) ($($fixRows.Count) rows)"

    $csvPath = Export-CveCsv -Rows $model.Rows -Path (Join-Path $OutputPath "sqmCve_Report_$Month.csv") -Delimiter $CsvDelimiter
    $htmlPath = Export-CveHtmlReport -Model $model -Path (Join-Path $OutputPath "sqmCve_Report_$Month.html")
    & $log "Report written: $(Split-Path -Leaf $htmlPath), $(Split-Path -Leaf $csvPath)"

    [pscustomobject]@{
        Status     = 'Done'
        Month      = $Month
        EngineCves = $model.EngineCves
        OtherCves  = $model.OtherCves
        FixRows    = $fixRows.Count
        FixCsvPath = $fixPath
        HtmlPath   = $htmlPath
        CsvPath    = $csvPath
        LogPath    = $logPath
    }
}
