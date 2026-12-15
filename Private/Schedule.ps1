function Get-CveUsage {
    'Usage: Get-sqmCveData -GetLatest | -Last <n> | -Month yyyy-MMM[,yyyy-MMM] (e.g. 2026-Dec)'
}

# Second Tuesday of a month: Microsoft's Patch Tuesday, published around 10:00 Pacific time.
function Get-PatchTuesday([datetime]$anyDayOfMonth) {
    $d1 = Get-Date -Year $anyDayOfMonth.Year -Month $anyDayOfMonth.Month -Day 1 -Hour 0 -Minute 0 -Second 0
    $d1.AddDays(((2 - [int]$d1.DayOfWeek + 7) % 7) + 7).Date
}

# Normalizes/validates the month and decides whether that release is published.
# Returns Status = 'Ready' or 'NotPublished' (a future month whose Patch Tuesday is not out yet).
function Resolve-ReportMonth {
    param(
        [string]$Month,
        [switch]$GetLatest,
        [datetime]$Now = (Get-Date)
    )
    $culture = [cultureinfo]'en-US'
    $usage = Get-CveUsage

    if ($GetLatest) {
        # Latest published Patch Tuesday: this month if it is already out, otherwise the previous month
        $candidate = $Now.Date
        if ($candidate -lt (Get-PatchTuesday $candidate)) { $candidate = $candidate.AddMonths(-1) }
        $Month = $candidate.ToString('yyyy-MMM', $culture)
        if (-not (Test-MsrcRelease $Month)) {
            $pt = Get-PatchTuesday $candidate
            $previous = $candidate.AddMonths(-1).ToString('yyyy-MMM', $culture)
            Write-Warning "Release $Month is not published yet. Its Patch Tuesday is $($pt.ToString('d MMMM yyyy', $culture)), around 19:00 Central European time. Using $previous."
            $Month = $previous
        }
    }

    try { $first = [datetime]::ParseExact($Month, 'yyyy-MMM', $culture) }
    catch { throw "Invalid month '$Month'. $usage" }
    $Month = $first.ToString('yyyy-MMM', $culture)   # normalizes the case, e.g. 2026-DEc -> 2026-Dec

    if (-not $GetLatest -and -not (Test-MsrcRelease $Month)) {
        $pt = Get-PatchTuesday $first
        if ($pt -ge $Now.Date.AddDays(-1)) {
            Write-Warning "Release $Month is not published yet. Its Patch Tuesday is $($pt.ToString('dddd d MMMM yyyy', $culture)), around 19:00 Central European time."
            return [pscustomobject]@{ Status = 'NotPublished'; Month = $Month; FirstDay = $first }
        }
        throw "Microsoft has no security release for $Month."
    }

    [pscustomobject]@{ Status = 'Ready'; Month = $Month; FirstDay = $first }
}
