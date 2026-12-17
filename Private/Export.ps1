# Timestamped logger written to the console and to one log file. The closure keeps
# the stopwatch and path without polluting the caller's scope.
function New-ReportLogger {
    param([string]$Path)
    $logPath = $Path
    $timer = [Diagnostics.Stopwatch]::StartNew()
    return {
        param([string]$Message, [string]$Level = 'INFO')
        $line = '{0:yyyy-MM-dd HH:mm:ss}  {1,6:0.0}s  {2,-5}  {3}' -f (Get-Date), $timer.Elapsed.TotalSeconds, $Level, $Message
        $color = @{ INFO = 'Gray'; WARN = 'Yellow'; ERROR = 'Red' }[$Level]
        if (-not $color) { $color = 'Gray' }
        Write-Host $line -ForegroundColor $color
        Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
    }.GetNewClosure()
}

# In the module the assets come from disk; the single-file build fills $script:Assets instead.
function Get-ReportAsset {
    param([string]$Name)
    if ($script:Assets.ContainsKey($Name)) { return $script:Assets[$Name] }
    $moduleRoot = Split-Path -Parent $PSScriptRoot
    Get-Content -Raw -LiteralPath (Join-Path $moduleRoot $Name)
}

function ConvertTo-HtmlText {
    param($Value)
    [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

# Spreadsheet programs run text that starts with = + - @ as a formula.
function Protect-CsvText {
    param($Value)
    if ($Value -is [string] -and $Value -match '^[=+\-@]') { return "'$Value" }
    $Value
}

function Export-CveCsv {
    param([array]$Rows, [string]$Path, [string]$Delimiter = ',')
    $columns = 'CVE', 'Component', 'Impact', 'Score', 'Exploited', 'Disclosed', 'Exploitability', 'Published', 'Vector', 'Title', 'Tag', 'KBs', 'Products', 'Versions', 'Feature'
    if (@($Rows).Count) {
        $safe = foreach ($row in $Rows) {
            $copy = [ordered]@{}
            foreach ($column in $columns) { $copy[$column] = Protect-CsvText $row.$column }
            [pscustomobject]$copy
        }
        # -NoTypeInformation is obsolete (and warns) in PowerShell 6+, but required in Windows PowerShell 5.1.
        $csvOptions = @{ LiteralPath = $Path; Encoding = 'UTF8'; Delimiter = $Delimiter }
        if ($PSVersionTable.PSVersion.Major -lt 6) { $csvOptions['NoTypeInformation'] = $true }
        $safe | Export-Csv @csvOptions
    } else {
        # An empty pipeline writes no file, so write the header ourselves.
        (($columns | ForEach-Object { '"{0}"' -f $_ }) -join $Delimiter) | Set-Content -LiteralPath $Path -Encoding UTF8
    }
    $Path
}

# ---------------------------------------------------------------------------
# HTML report: plain HTML and CSS, no JavaScript. Everything is rendered here,
# so the file also works in mail previews, viewers and locked-down browsers.
# ---------------------------------------------------------------------------

# Exploitability levels, most worrying first. Unknown assessments are placed before "Not assessed".
function Get-CveLevelOrder {
    param([string[]]$Present)
    $known = @('Exploitation Detected', 'Exploitation More Likely', 'Exploitation Less Likely', 'Exploitation Unlikely')
    $unknown = @($Present | Where-Object { $_ -and $_ -notin $known -and $_ -ne 'Not assessed' } | Sort-Object -Unique)
    @($known) + $unknown + @('Not assessed')
}

function Get-CveLevelName {
    param($Row)
    if ($Row.Exploited) { return 'Exploitation Detected' }
    if ($Row.Exploitability) { return [string]$Row.Exploitability }
    'Not assessed'
}

function Get-CveLevelLabel {
    param([string]$Level)
    $Level -replace '^Exploitation ', ''
}

function Get-CveLevelClass {
    param([string]$Level)
    if ($Level -eq 'Exploitation Detected') { return 'crit' }
    if ($Level -eq 'Exploitation More Likely') { return 'warn' }
    ''
}

# CVSS v3 severity bands, also used for the score color
function Format-CvssBadge {
    param($Score)
    if ($null -eq $Score -or "$Score" -eq '') { return '<span class="muted">n/a</span>' }
    $value = [double]$Score
    $band = if ($value -ge 9) { 'c', 'Critical' } elseif ($value -ge 7) { 'h', 'High' } elseif ($value -ge 4) { 'm', 'Medium' } else { 'l', 'Low' }
    '<span class="cvss {0}" title="{1}">{2}</span>' -f $band[0], $band[1], $value.ToString('0.0', [cultureinfo]::InvariantCulture)
}

function Format-CveLink {
    param([string]$Cve)
    $text = ConvertTo-HtmlText $Cve
    '<a class="cve" href="https://msrc.microsoft.com/update-guide/vulnerability/{0}" target="_blank" rel="noopener">{1}</a>' -f [uri]::EscapeDataString($Cve), $text
}

# Collapsible detail block under the title of a CVE (no script).
function Format-CveRowDetails {
    param($Row)
    $html = Format-CveDetailHtml -Description $Row.Description -Weakness $Row.Weakness -Faq $Row.Faq -Vector $Row.Vector -Affected $Row.Affected
    if (-not $html) { return '' }
    "<details class=`"cvedetail`"><summary>Details</summary>$html</details>"
}

function Format-KbList {
    param([string]$Kbs)
    if (-not $Kbs) { return '' }
    (ConvertTo-HtmlText (($Kbs -split ',' | ForEach-Object { "KB$_" }) -join ', '))
}

function New-CveHtmlBody {
    param($Model)
    $engine = @($Model.Rows | Where-Object Component -eq 'Engine' | ForEach-Object { [pscustomobject]@{ Row = $_; Level = Get-CveLevelName $_ } })
    $others = @($Model.Rows | Where-Object Component -ne 'Engine' | ForEach-Object { [pscustomobject]@{ Row = $_; Level = Get-CveLevelName $_ } })

    $present = @($engine | ForEach-Object Level) + @('Exploitation Detected', 'Exploitation More Likely')
    $levels = @(Get-CveLevelOrder -Present $present | Where-Object { $_ -in $present })
    $total = $engine.Count

    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.AppendLine('<div class="nav"><a href="#summary">Summary</a><a href="#matrix">By type</a><a href="#allcves">All CVEs</a>' +
        $(if ($others) { '<a href="#others">Other components</a>' } else { '' }) + '</div>')

    # Headline numbers
    $count = { param($level) @($engine | Where-Object Level -eq $level).Count }
    $disclosed = @($engine | Where-Object { $_.Row.Disclosed }).Count
    $stats = @(
        @('', $total, 'engine CVEs'),
        @('crit', (& $count 'Exploitation Detected'), 'exploited'),
        @('warn', (& $count 'Exploitation More Likely'), 'exploitation more likely'),
        @('warn', $disclosed, 'publicly disclosed'),
        @('', (& $count 'Exploitation Less Likely'), 'exploitation less likely')
    )
    $null = $sb.AppendLine('<div class="stats">')
    foreach ($stat in $stats) { $null = $sb.AppendLine("<div class=`"stat $($stat[0])`"><b>$($stat[1])</b><span>$($stat[2])</span></div>") }
    $null = $sb.AppendLine('</div>')

    if (-not $total) {
        $null = $sb.AppendLine('<p class="note">No SQL Server engine CVE in this selection.</p>')
    }

    # Summary by exploitability
    $null = $sb.AppendLine('<h2 id="summary">Microsoft''s exploitability assessment</h2>')
    $null = $sb.AppendLine('<table><tr><th>Assessment</th><th class="barcell"></th><th class="num">CVEs</th><th class="num">%</th><th class="num">RCE</th><th class="num">Max CVSS</th></tr>')
    foreach ($level in $levels) {
        $group = @($engine | Where-Object Level -eq $level)
        $scores = @($group | Where-Object { $null -ne $_.Row.Score } | ForEach-Object { $_.Row.Score })
        $max = if ($scores.Count) { Format-CvssBadge (($scores | Measure-Object -Maximum).Maximum) } else { '' }
        $rce = @($group | Where-Object { $_.Row.Impact -eq 'Remote Code Execution' }).Count
        $pct = if ($total) { 100 * $group.Count / $total } else { 0 }
        $class = Get-CveLevelClass $level
        $width = $pct.ToString('0.#', [cultureinfo]::InvariantCulture)
        $null = $sb.AppendLine("<tr><td>$(ConvertTo-HtmlText (Get-CveLevelLabel $level))</td><td class=`"barcell`"><div class=`"bar $class`" style=`"width:$width%`"></div></td><td class=`"num`">$($group.Count)</td><td class=`"num`">$([math]::Round($pct))</td><td class=`"num`">$rce</td><td class=`"num`">$max</td></tr>")
    }
    $null = $sb.AppendLine('</table>')

    # Impact x exploitability. The column headers jump to the matching group below.
    $null = $sb.AppendLine('<h2 id="matrix">Vulnerability type by exploitability</h2>')
    $null = $sb.AppendLine('<p class="note">Click a column heading to jump to that group in the list.</p>')
    $impacts = @($engine | ForEach-Object { $_.Row.Impact } | Sort-Object -Unique)
    $maxCell = 1
    foreach ($impact in $impacts) { foreach ($level in $levels) {
        $n = @($engine | Where-Object { $_.Row.Impact -eq $impact -and $_.Level -eq $level }).Count
        if ($n -gt $maxCell) { $maxCell = $n }
    } }
    $head = '<table><tr><th>Type</th>'
    for ($i = 0; $i -lt $levels.Count; $i++) {
        $head += "<th class=`"num`"><a href=`"#lvl$i`">$(ConvertTo-HtmlText (Get-CveLevelLabel $levels[$i]))</a></th>"
    }
    $null = $sb.AppendLine($head + '<th class="num">Total</th></tr>')
    foreach ($impact in $impacts) {
        $line = "<tr><td>$(ConvertTo-HtmlText $impact)</td>"
        foreach ($level in $levels) {
            $n = @($engine | Where-Object { $_.Row.Impact -eq $impact -and $_.Level -eq $level }).Count
            if ($n) {
                $alpha = (0.08 + 0.35 * $n / $maxCell).ToString('0.00', [cultureinfo]::InvariantCulture)
                $line += "<td class=`"num`" style=`"background:rgba(93,173,226,$alpha)`">$n</td>"
            } else { $line += '<td class="num"></td>' }
        }
        $rowTotal = @($engine | Where-Object { $_.Row.Impact -eq $impact }).Count
        $null = $sb.AppendLine($line + "<td class=`"num`"><b>$rowTotal</b></td></tr>")
    }
    $line = '<tr><th>Total</th>'
    foreach ($level in $levels) { $line += "<th class=`"num`">$(& $count $level)</th>" }
    $null = $sb.AppendLine($line + "<th class=`"num`">$total</th></tr></table>")

    # All CVEs, grouped by assessment, highest CVSS first
    $null = $sb.AppendLine('<h2 id="allcves">All CVEs</h2>')
    $null = $sb.AppendLine('<p class="note">Grouped by Microsoft''s assessment, most worrying first, then by CVSS. Each CVE number opens its page in the Microsoft Security Update Guide. Component names a feature only where Microsoft''s text mentions it; "Engine" means no feature is named.</p>')
    for ($i = 0; $i -lt $levels.Count; $i++) {
        $group = @($engine | Where-Object Level -eq $levels[$i] |
            Sort-Object @{ Expression = { if ($null -eq $_.Row.Score) { -1 } else { $_.Row.Score } }; Descending = $true }, @{ Expression = { $_.Row.CVE } })
        if (-not $group.Count) { continue }
        $class = Get-CveLevelClass $levels[$i]
        $null = $sb.AppendLine("<h3 id=`"lvl$i`" class=`"$class`">$(ConvertTo-HtmlText (Get-CveLevelLabel $levels[$i])) <span class=`"muted`">($($group.Count))</span></h3>")
        $null = $sb.AppendLine('<table class="list"><tr><th>CVE</th><th>Title</th><th>SQL Server</th><th>Component</th><th>Type</th><th class="num">CVSS</th><th>Disclosed</th><th>KB</th></tr>')
        foreach ($item in $group) {
            $row = $item.Row
            $rowClass = if ($class) { $class } elseif ($row.Disclosed) { 'warn' } else { '' }
            $vector = if ($row.Vector) { "<div><code>$(ConvertTo-HtmlText $row.Vector)</code></div>" } else { '' }
            $null = $sb.AppendLine("<tr class=`"$rowClass`"><td class=`"nowrap`">$(Format-CveLink $row.CVE)</td><td>$(ConvertTo-HtmlText $row.Title)$vector$(Format-CveRowDetails $row)</td><td>$(ConvertTo-HtmlText $row.Versions)</td><td>$(Format-CveComponentCell $row.Feature $(if ($row.Component -eq 'Engine') { 'Engine' } else { $row.Tag }))</td><td>$(ConvertTo-HtmlText $row.Impact)</td><td class=`"num`">$(Format-CvssBadge $row.Score)</td><td>$(if ($row.Disclosed) { 'Yes' })</td><td>$(Format-KbList $row.KBs)</td></tr>")
        }
        $null = $sb.AppendLine('</table>')
    }

    # Other SQL Server components, kept out of the counts above
    if ($others) {
        $null = $sb.AppendLine('<h2 id="others">Other SQL Server components (not counted above)</h2>')
        $null = $sb.AppendLine('<p class="note">CVEs of the month outside the SQL Server product family whose title mentions SQL Server: drivers, Azure Arc extension, tools.</p>')
        $null = $sb.AppendLine('<table class="list"><tr><th>CVE</th><th>Component</th><th>Title</th><th>MS assessment</th><th>Type</th><th class="num">CVSS</th></tr>')
        foreach ($item in ($others | Sort-Object @{ Expression = { $_.Row.CVE } })) {
            $row = $item.Row
            $rowClass = Get-CveLevelClass $item.Level
            $component = if ($row.Tag) { $row.Tag } else { $row.Component }
            $null = $sb.AppendLine("<tr class=`"$rowClass`"><td class=`"nowrap`">$(Format-CveLink $row.CVE)</td><td>$(ConvertTo-HtmlText $component)</td><td>$(ConvertTo-HtmlText $row.Title)$(Format-CveRowDetails $row)</td><td>$(ConvertTo-HtmlText (Get-CveLevelLabel $item.Level))</td><td>$(ConvertTo-HtmlText $row.Impact)</td><td class=`"num`">$(Format-CvssBadge $row.Score)</td></tr>")
        }
        $null = $sb.AppendLine('</table>')
    }
    $sb.ToString()
}

# Opens the finished HTML report in the default browser, like Invoke-sqmOpenReport in sqmSQLTool.
function Open-CveReport {
    param([string]$Path, [switch]$NoOpen)
    if ($NoOpen -or -not $Path -or -not (Test-Path -LiteralPath $Path)) { return }
    try { Invoke-Item -LiteralPath $Path }
    catch { Write-Verbose "Report could not be opened: $($_.Exception.Message)" }
}

# Wraps a rendered body in the page template (sqmSQLTool dark theme, no JavaScript).
function Write-HtmlPage {
    param([string]$Path, [string]$Title, [string]$Subtitle, [string]$Reference, [string]$Body)
    $html = Get-ReportAsset 'Templates/report.html'
    # The body goes in last so report text can never be mistaken for a placeholder.
    $html = $html.Replace('__CSS__', (Get-ReportAsset 'Assets/report.css'))
    $html = $html.Replace('__TITLE__', (ConvertTo-HtmlText $Title))
    $html = $html.Replace('__SUBTITLE__', (ConvertTo-HtmlText $Subtitle))
    $html = $html.Replace('__REFERENCE__', (ConvertTo-HtmlText $Reference))
    $html = $html.Replace('__TIMESTAMP__', (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
    $html = $html.Replace('__BODY__', $Body)
    Set-Content -LiteralPath $Path -Value $html -Encoding UTF8
    $Path
}

function Export-CveHtmlReport {
    param($Model, [string]$Path)
    Write-HtmlPage -Path $Path -Title "SQL Server CVEs, $($Model.Scope)" `
        -Subtitle "Classified by Microsoft's Exploitability Index, as published by MSRC." `
        -Reference "Microsoft Security Update Guide (MSRC), release $($Model.Month)" `
        -Body (New-CveHtmlBody -Model $Model)
}
