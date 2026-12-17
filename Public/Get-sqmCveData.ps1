function Get-sqmCveData {
    <#
    .SYNOPSIS
        Downloads the SQL Server CVE data of one or more Patch Tuesday releases (needs internet).

    .DESCRIPTION
        Run this on a machine WITH internet access. It queries the Microsoft Security Update Guide
        and writes, per release month:
          sqmCve_Fixes_<Month>.csv   fixed builds per CVE and branch; the input for Test-sqmCveExposure
          sqmCve_Report_<Month>.html human readable report (no JavaScript)
          sqmCve_Report_<Month>.csv  the same as a table
          sqmCve_<Month>.log         log
        Copy the sqmCve_Fixes_*.csv files into the disconnected landscape.

    .PARAMETER Month
        One or more release months as yyyy-MMM, e.g. 2026-Dec.

    .PARAMETER GetLatest
        The latest published release.

    .PARAMETER Last
        The latest published release and the months before it, n months in total. Use enough
        months to reach back to the oldest build in the landscape.

    .PARAMETER OutputPath
        Target folder. Default: current directory.

    .PARAMETER Proxy
        Corporate proxy, e.g. http://proxy.example.local:8080

    .PARAMETER CsvDelimiter
        ';' (default, German Excel), ',' or tab.

    .PARAMETER NoOpen
        Do not open the HTML report. By default the report is opened after the run; with several
        months only the newest one. Use it for scheduled runs.

    .EXAMPLE
        Get-sqmCveData -Last 6 -OutputPath C:\Temp\cve
    #>
    [CmdletBinding()]
    param(
        [string[]]$Month = @(),
        [switch]$GetLatest,
        [ValidateRange(0, 36)]
        [int]$Last = 0,
        [string]$OutputPath = (Get-Location).Path,
        [string]$Proxy = '',
        [switch]$ProxyUseDefaultCredentials,
        [ValidateSet(',', ';', "`t")]
        [string]$CsvDelimiter = ';',
        [switch]$NoOpen
    )

    $usage = Get-CveUsage
    $modes = @([bool]$Month.Count, [bool]$GetLatest, [bool]$Last) | Where-Object { $_ }
    if (-not $modes) { throw "No month given. $usage" }
    if (@($modes).Count -gt 1) { throw "Use only one of -Month, -GetLatest or -Last. $usage" }

    $script:MsrcRequestOptions = @{}
    if ($Proxy) { $script:MsrcRequestOptions['Proxy'] = $Proxy }
    if ($ProxyUseDefaultCredentials) { $script:MsrcRequestOptions['ProxyUseDefaultCredentials'] = $true }

    $oldProgress = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'   # the 5.1 progress bar slows web requests down a lot
    try {
        $OutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
        [void][System.IO.Directory]::CreateDirectory($OutputPath)

        # Resolve the months to process
        $resolved = [Collections.Generic.List[object]]::new()
        if ($Month.Count) {
            foreach ($item in $Month) { $resolved.Add((Resolve-ReportMonth -Month $item)) }
        } else {
            $latest = Resolve-ReportMonth -GetLatest
            $resolved.Add($latest)
            for ($i = 1; $i -lt $Last; $i++) {
                $first = $latest.FirstDay.AddMonths(-$i)
                try { $resolved.Add((Resolve-ReportMonth -Month $first.ToString('yyyy-MMM', [cultureinfo]'en-US'))) }
                catch { Write-Warning "Skipping $($first.ToString('yyyy-MMM', [cultureinfo]'en-US')): $($_.Exception.Message)" }
            }
        }

        $newest = $null   # the one report to open, also with -Last or several months
        foreach ($item in $resolved) {
            if ($item.Status -eq 'NotPublished') {
                # A status object (instead of nothing) lets scheduled runs tell "not out yet" from "done".
                [pscustomobject]@{ Status = 'NotPublished'; Month = $item.Month; EngineCves = 0; OtherCves = 0; FixRows = 0; FixCsvPath = $null; HtmlPath = $null; CsvPath = $null; LogPath = $null }
                continue
            }
            $result = Invoke-CveMonth -Resolved $item -OutputPath $OutputPath -CsvDelimiter $CsvDelimiter
            if (-not $newest -or $item.FirstDay -gt $newest.FirstDay) { $newest = @{ FirstDay = $item.FirstDay; Path = $result.HtmlPath } }
            $result
        }
        if ($newest) { Open-CveReport -Path $newest.Path -NoOpen:$NoOpen }
    } finally {
        $ProgressPreference = $oldProgress
        $script:MsrcRequestOptions = @{}
    }
}
