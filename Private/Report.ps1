# CVEs fixed by the given KB (accepts 5136058 or KB5136058), sorted.
function Select-CveByKb {
    param([hashtable]$ByCve, [string]$Kb)
    # Numeric parts are padded so CVE-2026-999 sorts before CVE-2026-1000
    $cves = @($ByCve.Keys | Sort-Object { [regex]::Replace($_, '\d+', { param($m) $m.Value.PadLeft(10, '0') }) })
    if ($Kb) {
        $number = $Kb -replace '^KB', ''
        $cves = @($cves | Where-Object {
            @($ByCve[$_] | ForEach-Object { $_.kbArticles } | ForEach-Object { [string]$_.articleName }) -contains $number
        })
    }
    $cves
}

# A missing score stays $null; [double]$null would turn it into 0.0 ("Low").
function ConvertTo-CveScore {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    [double]$Value
}

# One report row per CVE. CVE-level score wins; product rows are the fallback.
function ConvertTo-CveRow {
    param($ProductRows, $Vulnerability, [string]$Month)

    $best  = $ProductRows | Sort-Object { [double]$_.baseScore } -Descending | Select-Object -First 1
    $names = ($ProductRows | ForEach-Object { $_.product } | Sort-Object -Unique) -join ' | '
    $title = if ($Vulnerability) { $Vulnerability.cveTitle } else { '' }
    $kbs   = @($ProductRows | ForEach-Object { $_.kbArticles } | ForEach-Object { [string]$_.articleName } |
               Where-Object { $_ -match '^\d+$' } | Sort-Object -Unique | Sort-Object { [int64]$_ })

    $detail = Get-CveDetailText $Vulnerability
    $affected = @(Get-AffectedFromProductRows $ProductRows)

    [pscustomobject]@{
        CVE            = $ProductRows[0].cveNumber
        # Engine = the CVE affects at least one 'Microsoft SQL Server 20xx' product (Fabric, Power BI Report Server... are not)
        Component      = if ("$title $($Vulnerability.tag)" -match 'Driver|OLE DB|ODBC|JDBC') { 'Driver' }
                         elseif ($names -match 'Microsoft SQL Server 20\d\d') { 'Engine' } else { 'Other' }
        Impact         = if ($Vulnerability) { $Vulnerability.impact } else { $best.impact }
        Score          = if ($Vulnerability -and $Vulnerability.baseScore) { ConvertTo-CveScore $Vulnerability.baseScore } else { ConvertTo-CveScore $best.baseScore }
        Exploited      = ($Vulnerability.exploited -eq 'Yes')
        Disclosed      = ($Vulnerability.publiclyDisclosed -eq 'Yes')
        Exploitability = if ($Vulnerability -and $Vulnerability.latestSoftwareRelease -and $Vulnerability.latestSoftwareRelease -ne 'N/A') { $Vulnerability.latestSoftwareRelease } else { '' }
        Published      = $Month
        Vector         = if ($Vulnerability -and $Vulnerability.vectorString) { $Vulnerability.vectorString } else { $best.vectorString }
        Title          = $title
        Tag            = $Vulnerability.tag
        KBs            = $kbs -join ','
        Products       = $names
        Description    = $detail.Description
        Weakness       = $detail.Weakness
        Faq            = $detail.Faq
        Affected       = $affected
        Versions       = Get-CveVersionList $affected
        Feature        = Get-CveFeature $title, $detail.Description, $detail.Faq
    }
}

# Rows kept in the report, plus a component outside the product family (same shape for the CSV).
function Get-ReportModel {
    param(
        [string]$Month,
        [hashtable]$ByCve,
        [string[]]$Selected,
        [hashtable]$Vulnerabilities,
        [array]$OtherComponents,
        [string]$Kb
    )
    $rows = @(foreach ($cve in $Selected) {
        ConvertTo-CveRow -ProductRows $ByCve[$cve] -Vulnerability $Vulnerabilities[$cve] -Month $Month
    })

    $others = @(foreach ($item in $OtherComponents) {
        $detail = Get-CveDetailText $item
        [pscustomobject]@{
            CVE            = $item.cveNumber
            Component      = 'Other'
            Impact         = $item.impact
            Score          = ConvertTo-CveScore $item.baseScore
            Exploited      = ($item.exploited -eq 'Yes')
            Disclosed      = ($item.publiclyDisclosed -eq 'Yes')
            Exploitability = if ($item.latestSoftwareRelease -and $item.latestSoftwareRelease -ne 'N/A') { $item.latestSoftwareRelease } else { '' }
            Published      = $Month
            Vector         = $item.vectorString
            Title          = $item.cveTitle
            Tag            = $item.tag
            KBs            = ''
            Products       = $item.tag
            Description    = $detail.Description
            Weakness       = $detail.Weakness
            Faq            = $detail.Faq
            Affected       = @()
            Versions       = ''
            Feature        = Get-CveFeature $item.cveTitle, $detail.Description, $detail.Faq
        }
    })

    $all = @($rows) + @($others)
    [pscustomobject]@{
        Month      = $Month
        Scope      = if ($Kb) { "$Month, KB$Kb" } else { $Month }
        Rows       = $all
        EngineCves = @($all | Where-Object Component -eq 'Engine').Count
        OtherCves  = @($all | Where-Object Component -ne 'Engine').Count
    }
}
