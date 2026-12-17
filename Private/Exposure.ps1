# Offline assessment: installed build of a server against the fixed builds of the CVE data.
# Nothing here needs a network connection.

# Wide enough for every SQL Server version string; $null when it is not one.
function ConvertTo-BuildVersion {
    param([string]$Text)
    $version = $null
    if ($Text -and [version]::TryParse($Text.Trim(), [ref]$version)) { return $version }
    $null
}

# Servers that are not assessable by build number (Azure SQL Database / Managed Instance).
function Test-ManagedEngine {
    param($Server)
    "$($Server.EngineEdition)" -in @('5', '8', '11')
}

# Branch of an installed server: CUn from ProductUpdateLevel (SQL Server 2017 and later),
# otherwise GDR (RTM or security-only line). Older versions do not report their CU.
function Get-ServerBranch {
    param($Server)
    $version = ConvertTo-BuildVersion $Server.ProductVersion
    if (-not $version) { return $null }
    $branch = 'GDR'
    $cu = $null
    if ($version.Major -lt 14) { $branch = 'Unknown' }
    elseif ("$($Server.ProductUpdateLevel)" -match '^CU\s*(\d+)') { $branch = 'CU'; $cu = [int]$Matches[1] }
    [pscustomobject]@{ Version = $version; Major = $version.Major; Branch = $branch; CU = $cu }
}

# Verdict for one CVE on one server. $Rows = fix rows of that CVE for the server's major version.
#   Vulnerable   the installed build is below the fixed build of the server's own branch
#   Fixed        the build contains the fix
#   NotListed    Microsoft lists no fix for the server's branch, so it is not affected
#   Check        build number alone cannot decide (SQL Server 2016 and older); decide by hand
function Resolve-CveVerdict {
    param($Branch, [object[]]$Rows)
    $build = $Branch.Version
    $verdict = { param($status, $row) [pscustomobject]@{ Status = $status; FixedBuild = $row.FixedBuild; Kb = $row.Kb; Row = $row } }

    if ($Branch.Branch -eq 'Unknown') {
        $sorted = @($Rows | Sort-Object FixedBuild)
        if ($build -ge $sorted[-1].FixedBuild) { return (& $verdict 'Fixed' $sorted[-1]) }
        if ($build -lt $sorted[0].FixedBuild) { return (& $verdict 'Vulnerable' $sorted[0]) }
        return (& $verdict 'Check' $sorted[0])
    }

    if ($Branch.Branch -eq 'GDR') {
        $own = @($Rows | Where-Object Branch -eq 'GDR' | Sort-Object FixedBuild)
        if (-not $own.Count) { return (& $verdict 'NotListed' $Rows[0]) }
        $row = $own[0]
        if ($build -lt $row.FixedBuild) { return (& $verdict 'Vulnerable' $row) }
        return (& $verdict 'Fixed' $row)
    }

    $cuRows = @($Rows | Where-Object Branch -eq 'CU')
    if (-not $cuRows.Count) { return (& $verdict 'NotListed' $Rows[0]) }
    $same = @($cuRows | Where-Object CU -eq $Branch.CU | Sort-Object FixedBuild)
    if ($same.Count) {
        $row = $same[0]
        if ($build -lt $row.FixedBuild) { return (& $verdict 'Vulnerable' $row) }
        return (& $verdict 'Fixed' $row)
    }
    $newer = @($cuRows | Where-Object CU -gt $Branch.CU | Sort-Object CU, FixedBuild)
    if ($newer.Count) { return (& $verdict 'Vulnerable' $newer[0]) }   # older CU than every listed one
    & $verdict 'Fixed' ($cuRows | Sort-Object CU, FixedBuild | Select-Object -Last 1)   # newer CU than every listed one
}

# Newest fix the data knows for the server's line (what to install to be current).
function Get-LatestKnownFix {
    param($Branch, [object[]]$AllRowsOfMajor)
    $rows = @($AllRowsOfMajor | Where-Object { $_.Branch -eq $(if ($Branch.Branch -eq 'CU') { 'CU' } else { 'GDR' }) })
    if ($Branch.Branch -eq 'Unknown' -or -not $rows.Count) { $rows = @($AllRowsOfMajor) }
    $rows | Sort-Object FixedBuild | Select-Object -Last 1
}

# Merges two ordered dictionaries into one (OrderedDictionary has no + operator).
function Join-Ordered {
    param($First, $Second)
    $merged = [ordered]@{}
    foreach ($key in $First.Keys) { $merged[$key] = $First[$key] }
    foreach ($key in $Second.Keys) { $merged[$key] = $Second[$key] }
    $merged
}

$script:StatusRank = @{ Vulnerable = 0; Check = 1; NoData = 2; NotAssessed = 3; UpToDate = 4 }

# Assessment of the whole inventory. Returns Summary (one row per server), Details (server x CVE)
# and the data window used.
function Get-CveExposure {
    param([object[]]$Inventory, [object[]]$FixRows, [double]$MinScore = 0)

    $FixRows = @($FixRows)
    $fixByMajor = @{}
    if ($FixRows.Count) { $fixByMajor = $FixRows | Group-Object Major -AsHashTable -AsString }
    $releases = @($FixRows | ForEach-Object Release | Sort-Object -Unique)
    $summary = [Collections.Generic.List[object]]::new()
    $details = [Collections.Generic.List[object]]::new()

    foreach ($server in $Inventory) {
        $instance = if ($server.Instance) { [string]$server.Instance } else { [string]$server.ServerName }
        $base = [ordered]@{
            Instance = $instance; ProductVersion = [string]$server.ProductVersion; ProductLevel = [string]$server.ProductLevel
            ProductUpdateLevel = [string]$server.ProductUpdateLevel; Edition = [string]$server.Edition
        }
        $empty = { param($status, $note) [pscustomobject](Join-Ordered $base ([ordered]@{
            Status = $status; CveCount = 0; ExploitedCount = 0; MaxScore = $null; RequiredBuild = ''; RequiredKb = ''
            LatestKnownBuild = ''; LatestKnownKb = ''; Cves = ''; Note = $note })) }

        if ($server.Error) { $summary.Add((& $empty 'NotAssessed' "Not collected: $($server.Error)")); continue }
        if (Test-ManagedEngine $server) { $summary.Add((& $empty 'NotAssessed' 'Managed service (Azure SQL), patched by Microsoft')); continue }
        $branch = Get-ServerBranch $server
        if (-not $branch) { $summary.Add((& $empty 'NotAssessed' "Unreadable ProductVersion '$($server.ProductVersion)'")); continue }
        $majorRows = @($fixByMajor["$($branch.Major)"])
        if (-not $majorRows.Count -or -not $majorRows[0]) {
            $summary.Add((& $empty 'NoData' "No fix data for SQL Server major version $($branch.Major) (out of support, or no CVE in the data window)"))
            continue
        }

        $vulnerable = [Collections.Generic.List[object]]::new()
        $checks = 0
        foreach ($group in ($majorRows | Where-Object { $null -eq $_.Score -or $_.Score -ge $MinScore } | Group-Object CVE)) {
            $verdict = Resolve-CveVerdict -Branch $branch -Rows @($group.Group)
            $row = $verdict.Row
            if ($verdict.Status -eq 'Check') { $checks++ }
            if ($verdict.Status -in 'Vulnerable', 'Check', 'Fixed') {
                $details.Add([pscustomobject][ordered]@{
                    Instance = $instance; CVE = $group.Name; Release = $row.Release; Status = $verdict.Status
                    Score = $row.Score; Exploited = $row.Exploited; Impact = $row.Impact; Title = $row.Title
                    CurrentBuild = [string]$branch.Version; FixedBuild = [string]$verdict.FixedBuild; Kb = $verdict.Kb
                })
            }
            if ($verdict.Status -eq 'Vulnerable') { $vulnerable.Add([pscustomobject]@{ CVE = $group.Name; Row = $row; Verdict = $verdict }) }
        }

        $latest = Get-LatestKnownFix -Branch $branch -AllRowsOfMajor $majorRows
        $status = if ($vulnerable.Count) { 'Vulnerable' } elseif ($checks) { 'Check' } else { 'UpToDate' }
        $required = $vulnerable | Sort-Object { $_.Verdict.FixedBuild } | Select-Object -Last 1
        $scores = @($vulnerable | Where-Object { $null -ne $_.Row.Score } | ForEach-Object { $_.Row.Score })
        $note = if ($status -eq 'Check') { 'Build number alone cannot decide for this version; verify the listed CVEs by hand' } else { '' }
        $summary.Add([pscustomobject](Join-Ordered $base ([ordered]@{
            Status           = $status
            CveCount         = $vulnerable.Count
            ExploitedCount   = @($vulnerable | Where-Object { $_.Row.Exploited }).Count
            MaxScore         = if ($scores.Count) { ($scores | Measure-Object -Maximum).Maximum } else { $null }
            RequiredBuild    = if ($required) { [string]$required.Verdict.FixedBuild } else { '' }
            RequiredKb       = if ($required) { "KB$($required.Verdict.Kb)" } else { '' }
            LatestKnownBuild = [string]$latest.FixedBuild
            LatestKnownKb    = "KB$($latest.Kb)"
            Cves             = (($vulnerable | Sort-Object { if ($null -eq $_.Row.Score) { -1 } else { $_.Row.Score } } -Descending |
                                  Select-Object -First 5 | ForEach-Object CVE) -join ', ')
            Note             = $note
        })))
    }

    # What each listed CVE is about, once per CVE (not repeated per server).
    $listed = @($details | ForEach-Object CVE | Sort-Object -Unique)
    $info = @{}
    foreach ($group in ($FixRows | Where-Object { $listed -contains $_.CVE } | Group-Object CVE)) {
        # The newest release that carries a text wins (re-released CVEs, older data files)
        $text = $group.Group | Sort-Object @{ Expression = { [bool]$_.Description } } | Select-Object -Last 1
        $info[$group.Name] = [pscustomobject]@{
            CVE = $group.Name; Title = $text.Title; Vector = $text.Vector
            Description = $text.Description; Weakness = $text.Weakness; Faq = $text.Faq
            Affected = @(Get-AffectedFromFixRows $group.Group)
            Versions = Get-CveVersionList $group.Group
            Feature = Get-CveFeature $text.Title, $text.Description, $text.Faq
        }
    }

    [pscustomobject]@{
        CveInfo  = $info
        Summary  = @($summary | Sort-Object { $script:StatusRank[$_.Status] }, @{ Expression = 'ExploitedCount'; Descending = $true }, @{ Expression = 'CveCount'; Descending = $true }, Instance)
        Details  = @($details)
        Releases = $releases
    }
}

# Is the newest release in the data older than the last Patch Tuesday that should be out?
function Get-DataFreshnessWarning {
    param([string[]]$Releases, [datetime]$Now = (Get-Date))
    $culture = [cultureinfo]'en-US'
    $parsed = @($Releases | ForEach-Object {
        $date = [datetime]::MinValue
        if ([datetime]::TryParseExact($_, 'yyyy-MMM', $culture, 'None', [ref]$date)) { $date }
    })
    if (-not $parsed.Count) { return 'The fix data has no readable release months.' }
    $newest = ($parsed | Measure-Object -Maximum).Maximum
    # The release of this month counts as expected from the day after its Patch Tuesday.
    $expected = $Now.Date
    if ($expected -le (Get-PatchTuesday $expected)) { $expected = $expected.AddMonths(-1) }
    $expected = [datetime]::new($expected.Year, $expected.Month, 1)
    if ($newest -lt $expected) {
        return "The newest release in the data is $($newest.ToString('yyyy-MMM', $culture)), but $($expected.ToString('yyyy-MMM', $culture)) should already be out. Create fresh data with Get-sqmCveData on a machine with internet access."
    }
    $null
}
