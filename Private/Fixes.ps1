# Columns of the fix data file that travels from the internet-connected machine to the
# disconnected SQL Server landscape. One row per CVE, product branch and KB.
$script:FixColumns = 'Release', 'CVE', 'Title', 'Impact', 'Score', 'Exploited', 'Disclosed', 'Exploitability',
    'Vector', 'Product', 'Major', 'Branch', 'CU', 'Kb', 'FixedBuild', 'Description', 'Weakness', 'Faq'

# "Microsoft SQL Server 2022 for x64-based Systems (CU27)" -> Branch CU, CU 27.
# Drivers, SqlClient and other non-engine products return $null.
function ConvertFrom-MsrcProductName {
    param([string]$Product)
    if ($Product -notmatch 'Microsoft SQL Server\s+20\d\d') { return $null }
    $branch = 'Other'
    $cu = $null
    if ($Product -match '\bGDR\b') { $branch = 'GDR' }
    elseif ($Product -match '\bCU\s*(\d+)') { $branch = 'CU'; $cu = [int]$Matches[1] }
    [pscustomobject]@{ Branch = $branch; CU = $cu }
}

# Fix rows for the selected CVEs. Needs the product rows of the Security Update Guide
# (kbArticles[].fixedBuildNumber) and the CVE details (title, score, exploitability).
function ConvertTo-FixRow {
    param([hashtable]$ByCve, [string[]]$Selected, [hashtable]$Vulnerabilities, [string]$Month)
    foreach ($cve in $Selected) {
        $vulnerability = $Vulnerabilities[$cve]
        $detail = Get-CveDetailText $vulnerability
        foreach ($product in $ByCve[$cve]) {
            $parsed = ConvertFrom-MsrcProductName $product.product
            if (-not $parsed) { continue }
            foreach ($article in @($product.kbArticles)) {
                $build = [string]$article.fixedBuildNumber
                if ($build -notmatch '^\d+(\.\d+){2,3}$') { continue }   # no usable build number
                $score = if ($vulnerability -and $vulnerability.baseScore) { ConvertTo-CveScore $vulnerability.baseScore } else { ConvertTo-CveScore $product.baseScore }
                [pscustomobject][ordered]@{
                    Release        = $Month
                    CVE            = $cve
                    Title          = if ($vulnerability) { [string]$vulnerability.cveTitle } else { '' }
                    Impact         = if ($vulnerability) { [string]$vulnerability.impact } else { [string]$product.impact }
                    Score          = $score
                    Exploited      = [bool]($vulnerability -and $vulnerability.exploited -eq 'Yes')
                    Disclosed      = [bool]($vulnerability -and $vulnerability.publiclyDisclosed -eq 'Yes')
                    Exploitability = if ($vulnerability -and $vulnerability.latestSoftwareRelease -and $vulnerability.latestSoftwareRelease -ne 'N/A') { [string]$vulnerability.latestSoftwareRelease } else { '' }
                    Vector         = if ($vulnerability -and $vulnerability.vectorString) { [string]$vulnerability.vectorString } else { [string]$product.vectorString }
                    Product        = [string]$product.product
                    Major          = [int]($build -split '\.')[0]
                    Branch         = $parsed.Branch
                    CU             = $parsed.CU
                    Kb             = [string]$article.articleName
                    FixedBuild     = $build
                    Description    = $detail.Description
                    Weakness       = $detail.Weakness
                    Faq            = $detail.Faq
                }
            }
        }
    }
}

function Export-FixCsv {
    param([array]$Rows, [string]$Path, [string]$Delimiter = ';')
    if (@($Rows).Count) {
        $safe = foreach ($row in $Rows) {
            $copy = [ordered]@{}
            foreach ($column in $script:FixColumns) { $copy[$column] = Protect-CsvText $row.$column }
            # Invariant score text: the file is read on other machines with other regional settings.
            if ($null -ne $row.Score) { $copy['Score'] = ([double]$row.Score).ToString('0.0', [cultureinfo]::InvariantCulture) }
            [pscustomobject]$copy
        }
        $options = @{ LiteralPath = $Path; Encoding = 'UTF8'; Delimiter = $Delimiter }
        if ($PSVersionTable.PSVersion.Major -lt 6) { $options['NoTypeInformation'] = $true }
        $safe | Export-Csv @options
    } else {
        (($script:FixColumns | ForEach-Object { '"{0}"' -f $_ }) -join $Delimiter) | Set-Content -LiteralPath $Path -Encoding UTF8
    }
    $Path
}

# Reads a CSV with either ';' or ',' as delimiter (decided from the header line).
function Import-CsvAuto {
    param([string]$Path)
    $header = Get-Content -LiteralPath $Path -TotalCount 1
    $delimiter = if ((($header -split ';').Count) -gt (($header -split ',').Count)) { ';' } else { ',' }
    Import-Csv -LiteralPath $Path -Delimiter $delimiter
}

# Fix rows from one or more files or folders (sqmCve_Fixes_*.csv).
function Import-FixData {
    param([string[]]$Path)
    $files = foreach ($item in $Path) {
        if (Test-Path -LiteralPath $item -PathType Container) { Get-ChildItem -LiteralPath $item -Filter 'sqmCve_Fixes_*.csv' -File }
        elseif (Test-Path -LiteralPath $item -PathType Leaf) { Get-Item -LiteralPath $item }
        else { throw "Fix data not found: $item" }
    }
    $files = @($files)
    if (-not $files.Count) { throw "No sqmCve_Fixes_*.csv found in: $($Path -join ', ')" }
    foreach ($file in $files) {
        foreach ($row in (Import-CsvAuto $file.FullName)) {
            if (-not $row.CVE -or -not $row.FixedBuild) { continue }
            [pscustomobject]@{
                Release        = $row.Release
                CVE            = $row.CVE
                Title          = $row.Title
                Impact         = $row.Impact
                Score          = if ($row.Score -ne '') { [double]::Parse(([string]$row.Score).Replace(',', '.'), [cultureinfo]::InvariantCulture) } else { $null }
                Exploited      = ($row.Exploited -eq 'True')
                Disclosed      = ($row.Disclosed -eq 'True')
                Exploitability = $row.Exploitability
                Vector         = $row.Vector
                Product        = $row.Product
                Major          = [int]$row.Major
                Branch         = $row.Branch
                CU             = if ($row.CU -ne '') { [int]$row.CU } else { $null }
                Kb             = $row.Kb
                FixedBuild     = [version]$row.FixedBuild
                Description    = [string]$row.Description   # empty in files of version 0.1.0.0
                Weakness       = [string]$row.Weakness
                Faq            = [string]$row.Faq
                Source         = $file.Name
            }
        }
    }
}
