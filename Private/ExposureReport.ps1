# HTML for the exposure assessment: plain HTML and CSS, no JavaScript.

function Get-StatusClass {
    param([string]$Status)
    switch ($Status) { 'Vulnerable' { 'crit' } 'Check' { 'warn' } default { '' } }
}

function New-ExposureHtmlBody {
    param($Result, [string]$Warning, [double]$MinScore)
    $summary = @($Result.Summary)
    $details = @($Result.Details)
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.AppendLine('<div class="nav"><a href="#servers">Servers</a><a href="#updates">Required updates</a><a href="#cves">CVEs per server</a><a href="#details">CVE details</a></div>')

    if ($Warning) { $null = $sb.AppendLine("<p class=`"banner warn`">$(ConvertTo-HtmlText $Warning)</p>") }

    $count = { param($status) @($summary | Where-Object Status -eq $status).Count }
    $stats = @(
        @('', $summary.Count, 'servers checked'),
        @('crit', (& $count 'Vulnerable'), 'vulnerable'),
        @('warn', (& $count 'Check'), 'check by hand'),
        @('', (& $count 'UpToDate'), 'up to date'),
        @('', ((& $count 'NoData') + (& $count 'NotAssessed')), 'not assessed')
    )
    $null = $sb.AppendLine('<div class="stats">')
    foreach ($stat in $stats) { $null = $sb.AppendLine("<div class=`"stat $($stat[0])`"><b>$($stat[1])</b><span>$($stat[2])</span></div>") }
    $null = $sb.AppendLine('</div>')
    $window = @($Result.Releases)
    $minText = if ($MinScore -gt 0) { " Only CVEs with CVSS $MinScore or higher are counted." } else { '' }
    $null = $sb.AppendLine("<p class=`"note`">Data window: $(ConvertTo-HtmlText ($window -join ', ')).$minText Verdicts compare the installed build with the fixed build Microsoft lists for the server's branch (GDR or CU).</p>")

    # Servers
    $null = $sb.AppendLine('<h2 id="servers">Servers</h2>')
    $null = $sb.AppendLine('<table class="list"><tr><th>Instance</th><th>Status</th><th>Build</th><th>Update level</th><th class="num">CVEs</th><th class="num">Exploited</th><th class="num">Max CVSS</th><th>Needs at least</th><th>Newest known</th></tr>')
    foreach ($row in $summary) {
        $class = Get-StatusClass $row.Status
        $required = if ($row.RequiredBuild) { "$(ConvertTo-HtmlText $row.RequiredKb)<div class=`"muted`">$(ConvertTo-HtmlText $row.RequiredBuild)</div>" } else { '' }
        $latest = if ($row.LatestKnownBuild) { "$(ConvertTo-HtmlText $row.LatestKnownKb)<div class=`"muted`">$(ConvertTo-HtmlText $row.LatestKnownBuild)</div>" } else { '' }
        $note = if ($row.Note) { "<div class=`"muted`">$(ConvertTo-HtmlText $row.Note)</div>" } else { '' }
        $null = $sb.AppendLine("<tr class=`"$class`"><td class=`"nowrap`">$(ConvertTo-HtmlText $row.Instance)$note</td><td>$(ConvertTo-HtmlText $row.Status)</td><td>$(ConvertTo-HtmlText $row.ProductVersion)</td><td>$(ConvertTo-HtmlText ($row.ProductLevel + ' ' + $row.ProductUpdateLevel).Trim())</td><td class=`"num`">$(if ($row.Status -eq 'Vulnerable') { $row.CveCount })</td><td class=`"num`">$(if ($row.ExploitedCount) { $row.ExploitedCount })</td><td class=`"num`">$(if ($row.Status -eq 'Vulnerable') { Format-CvssBadge $row.MaxScore })</td><td>$required</td><td>$latest</td></tr>")
    }
    $null = $sb.AppendLine('</table>')

    # Required updates: one line per KB, with the servers that need it
    $vulnerable = @($summary | Where-Object Status -eq 'Vulnerable')
    $null = $sb.AppendLine('<h2 id="updates">Required updates</h2>')
    if ($vulnerable.Count) {
        $null = $sb.AppendLine('<p class="note">Smallest update per server that closes every listed CVE. Installing the newest known update of the server''s line is normally the better choice.</p>')
        $null = $sb.AppendLine('<table class="list"><tr><th>Update</th><th>Build</th><th class="num">Servers</th><th>Instances</th></tr>')
        foreach ($group in ($vulnerable | Group-Object RequiredKb | Sort-Object Count -Descending)) {
            $build = $group.Group[0].RequiredBuild
            $null = $sb.AppendLine("<tr><td class=`"nowrap`">$(ConvertTo-HtmlText $group.Name)</td><td>$(ConvertTo-HtmlText $build)</td><td class=`"num`">$($group.Count)</td><td>$(ConvertTo-HtmlText (($group.Group | ForEach-Object Instance) -join ', '))</td></tr>")
        }
        $null = $sb.AppendLine('</table>')
    } else {
        $null = $sb.AppendLine('<p class="note">No vulnerable server.</p>')
    }

    # CVEs per vulnerable server (collapsible with <details>, no script)
    $null = $sb.AppendLine('<h2 id="cves">CVEs per server</h2>')
    foreach ($row in $vulnerable) {
        $rows = @($details | Where-Object { $_.Instance -eq $row.Instance -and $_.Status -eq 'Vulnerable' } |
            Sort-Object @{ Expression = { if ($null -eq $_.Score) { -1 } else { $_.Score } }; Descending = $true }, CVE)
        $null = $sb.AppendLine("<details><summary>$(ConvertTo-HtmlText $row.Instance) <span class=`"muted`">($($rows.Count) CVEs, build $(ConvertTo-HtmlText $row.ProductVersion))</span></summary>")
        $null = $sb.AppendLine('<table class="list"><tr><th>CVE</th><th>Title</th><th>SQL Server</th><th>Component</th><th>Type</th><th class="num">CVSS</th><th>Exploited</th><th>Fixed in</th></tr>')
        foreach ($item in $rows) {
            $class = if ($item.Exploited) { 'crit' } else { '' }
            $null = $sb.AppendLine("<tr class=`"$class`"><td class=`"nowrap`">$(Format-CveLink $item.CVE)<div><a href=`"#d-$(ConvertTo-HtmlText $item.CVE)`">details</a></div></td><td>$(ConvertTo-HtmlText $item.Title)</td><td>$(ConvertTo-HtmlText $Result.CveInfo[$item.CVE].Versions)</td><td>$(Format-CveComponentCell $Result.CveInfo[$item.CVE].Feature)</td><td>$(ConvertTo-HtmlText $item.Impact)</td><td class=`"num`">$(Format-CvssBadge $item.Score)</td><td>$(if ($item.Exploited) { 'Yes' })</td><td>KB$(ConvertTo-HtmlText $item.Kb)<div class=`"muted`">$(ConvertTo-HtmlText $item.FixedBuild)</div></td></tr>")
        }
        $null = $sb.AppendLine('</table></details>')
    }
    if (-not $vulnerable.Count) { $null = $sb.AppendLine('<p class="note">Nothing to list.</p>') }

    # One block per CVE: what it is, what is affected, which of the checked servers
    $open = @($details | Where-Object Status -eq 'Vulnerable')
    if ($open.Count -and $Result.CveInfo) {
        $null = $sb.AppendLine('<h2 id="details">CVE details</h2>')
        foreach ($group in ($open | Group-Object CVE | Sort-Object Name)) {
            $info = $Result.CveInfo[$group.Name]
            if (-not $info) { continue }
            $servers = (@($group.Group | ForEach-Object Instance | Sort-Object -Unique)) -join ', '
            $null = $sb.AppendLine("<div class=`"cveblock`" id=`"d-$(ConvertTo-HtmlText $group.Name)`"><h3>$(Format-CveLink $group.Name) $(ConvertTo-HtmlText $info.Title)</h3>")
            $null = $sb.AppendLine("<p><b>Vulnerable servers:</b> $(ConvertTo-HtmlText $servers)</p>")
            $null = $sb.AppendLine((Format-CveDetailHtml -Description $info.Description -Weakness $info.Weakness -Faq $info.Faq -Vector $info.Vector -Affected $info.Affected))
            $null = $sb.AppendLine('</div>')
        }
    }
    $sb.ToString()
}

function Export-ExposureHtmlReport {
    param($Result, [string]$Path, [string]$Warning, [double]$MinScore = 0)
    Write-HtmlPage -Path $Path -Title 'SQL Server CVE exposure' `
        -Subtitle 'Installed builds compared with the fixed builds of the Microsoft Security Update Guide, offline.' `
        -Reference "Data window: $(@($Result.Releases) -join ', ')" `
        -Body (New-ExposureHtmlBody -Result $Result -Warning $Warning -MinScore $MinScore)
}
