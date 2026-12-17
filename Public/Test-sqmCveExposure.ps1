function Test-sqmCveExposure {
    <#
    .SYNOPSIS
        Judges which SQL Server instances are affected by the CVEs of the fix data (offline).

    .DESCRIPTION
        Needs no internet connection. It compares the installed build of every instance in the
        inventory with the fixed builds in the sqmCve_Fixes_*.csv files (created by Get-sqmCveData)
        and returns one row per server:

          Vulnerable    the build is below the fix of the server's own branch (GDR or CU)
          Check         the build number alone cannot decide (SQL Server 2016 and older)
          UpToDate      every CVE of the data window is fixed
          NoData        the data has no fix for this major version (e.g. out of support)
          NotAssessed   instance not reachable, Azure SQL, or unreadable version

        RequiredBuild/RequiredKb is the smallest update that closes every listed CVE,
        LatestKnownBuild/LatestKnownKb the newest update of the server's line in the data.

        Writes sqmCve_Exposure_<date>.csv (servers), sqmCve_ExposureDetails_<date>.csv
        (server x CVE) and sqmCve_Exposure_<date>.html into -OutputPath when given.

    .PARAMETER InventoryPath
        CSV from Get-sqmSqlInventory (or any CSV with Instance, ProductVersion, ProductUpdateLevel).

    .PARAMETER Inventory
        Inventory objects instead of a file, e.g. straight from Get-sqmSqlInventory.

    .PARAMETER DataPath
        Folder with sqmCve_Fixes_*.csv, or single files.

    .PARAMETER MinScore
        Count only CVEs with this CVSS score or higher.

    .PARAMETER NoOpen
        Do not open the HTML report written to -OutputPath. Use it for scheduled runs.

    .EXAMPLE
        Test-sqmCveExposure -InventoryPath .\sqmCve_Inventory_20261216.csv -DataPath .\data -OutputPath .\result
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    param(
        [Parameter(ParameterSetName = 'Path', Mandatory)]
        [string]$InventoryPath,
        [Parameter(ParameterSetName = 'Object', Mandatory)]
        [object[]]$Inventory,
        [Parameter(Mandatory)]
        [string[]]$DataPath,
        [ValidateRange(0, 10)]
        [double]$MinScore = 0,
        [string]$OutputPath = '',
        [ValidateSet(',', ';', "`t")]
        [string]$CsvDelimiter = ';',
        [switch]$NoOpen
    )

    if ($PSCmdlet.ParameterSetName -eq 'Path') { $Inventory = @(Import-CsvAuto $InventoryPath) }
    if (-not @($Inventory).Count) { throw 'The inventory is empty.' }
    foreach ($server in $Inventory) {
        if (-not ($server.PSObject.Properties.Name -contains 'ProductVersion')) {
            throw "The inventory needs a ProductVersion column (found: $($server.PSObject.Properties.Name -join ', '))."
        }
    }

    $fixRows = @(Import-FixData -Path $DataPath)
    $result = Get-CveExposure -Inventory @($Inventory) -FixRows $fixRows -MinScore $MinScore
    $warning = Get-DataFreshnessWarning -Releases $result.Releases
    if ($warning) { Write-Warning $warning }

    if ($OutputPath) {
        $OutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
        [void][System.IO.Directory]::CreateDirectory($OutputPath)
        $stamp = Get-Date -Format 'yyyyMMdd'
        $options = @{ Encoding = 'UTF8'; Delimiter = $CsvDelimiter }
        if ($PSVersionTable.PSVersion.Major -lt 6) { $options['NoTypeInformation'] = $true }
        $result.Summary | Export-Csv -LiteralPath (Join-Path $OutputPath "sqmCve_Exposure_$stamp.csv") @options
        if ($result.Details.Count) {
            $result.Details | Export-Csv -LiteralPath (Join-Path $OutputPath "sqmCve_ExposureDetails_$stamp.csv") @options
        }
        $html = Export-ExposureHtmlReport -Result $result -Path (Join-Path $OutputPath "sqmCve_Exposure_$stamp.html") -Warning $warning -MinScore $MinScore
        Write-Verbose "Report written: $html"
        Open-CveReport -Path $html -NoOpen:$NoOpen
    }
    $result.Summary
}
