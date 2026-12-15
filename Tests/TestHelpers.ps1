# Loads the source files into the test scope. Unit tests need no module import.
$moduleDir = Join-Path $PSScriptRoot '..'

$script:MsrcBase = 'https://api.msrc.microsoft.com/sug/v2.0/en-US'
$script:Assets = @{
    'Templates/report.html' = Get-Content -Raw -LiteralPath (Join-Path $moduleDir 'Templates/report.html')
    'Assets/report.css'     = Get-Content -Raw -LiteralPath (Join-Path $moduleDir 'Assets/report.css')
}

foreach ($file in (Get-ChildItem -LiteralPath (Join-Path $moduleDir 'Private') -Filter *.ps1)) { . $file.FullName }
foreach ($file in (Get-ChildItem -LiteralPath (Join-Path $moduleDir 'Public') -Filter *.ps1)) { . $file.FullName }

function New-ProductRow {
    param(
        $Cve = 'CVE-2026-0001',
        $Product = 'Microsoft SQL Server 2022 (GDR)',
        $Score = 7.8,
        [string[]]$Kbs = @('5136058'),
        $Impact = 'Remote Code Execution',
        $FixedBuild = '16.0.1175.1'
    )
    [pscustomobject]@{
        cveNumber  = $Cve
        product    = $Product
        baseScore  = $Score
        impact     = $Impact
        kbArticles = @($Kbs | ForEach-Object { [pscustomobject]@{ articleName = $_; fixedBuildNumber = $FixedBuild } })
    }
}

function New-Vulnerability {
    param(
        $Cve = 'CVE-2026-0001',
        $Title = 'SQL Server Remote Code Execution Vulnerability',
        $Tag = 'SQL Server',
        $Score = 8.8,
        $Impact = 'Remote Code Execution',
        $Exploited = 'No',
        $Disclosed = 'No',
        $Assessment = 'Exploitation Less Likely',
        $Vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
    )
    [pscustomobject]@{
        cveNumber             = $Cve
        cveTitle              = $Title
        tag                   = $Tag
        baseScore             = $Score
        impact                = $Impact
        exploited             = $Exploited
        publiclyDisclosed     = $Disclosed
        latestSoftwareRelease = $Assessment
        vectorString          = $Vector
    }
}

# Fix row as Import-FixData returns it
function New-FixRow {
    param($Cve = 'CVE-2026-0001', $Major = 16, $Branch = 'GDR', $CU = $null, $Build = '16.0.1175.1', $Kb = '5136059', $Score = 8.8, [bool]$Exploited = $false, $Release = '2026-Dec')
    [pscustomobject]@{
        Release = $Release; CVE = $Cve; Title = 'T'; Impact = 'Remote Code Execution'; Score = $Score; Exploited = $Exploited
        Disclosed = $false; Exploitability = ''; Vector = ''; Product = 'P'; Major = $Major; Branch = $Branch; CU = $CU
        Kb = $Kb; FixedBuild = [version]$Build; Source = 'x.csv'
    }
}
