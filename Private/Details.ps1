# What a CVE is about: description, weakness, attack preconditions, Microsoft's FAQ and the
# affected builds. Everything comes from the MSRC data; nothing is interpreted.

function ConvertFrom-MsrcHtml {
    param([string]$Html)
    if (-not $Html) { return '' }
    $text = $Html -replace '(?i)<\s*(br|/p|/li|/ul|/ol|/div)\s*/?>', "`n" -replace '<[^>]+>', ''
    $text = [System.Net.WebUtility]::HtmlDecode($text) -replace [char]0x00A0, ' '
    (($text -split "`n" | ForEach-Object { ($_ -replace '\s+', ' ').Trim() } | Where-Object { $_ }) -join "`n")
}

# Description, CWE and FAQ of one vulnerability record as plain text. FAQ entries with a table
# are the "which update do I install" matrices; the report has its own build information.
# FAQ format: blocks separated by an empty line, first line of a block = question.
function Get-CveDetailText {
    param($Vulnerability)
    $description = ''
    $weakness = ''
    $faq = [Collections.Generic.List[string]]::new()
    if ($Vulnerability) {
        $description = ConvertFrom-MsrcHtml ([string]$Vulnerability.description)
        $weakness = (@($Vulnerability.cweList) | Where-Object { $_ }) -join '; '
        foreach ($article in @($Vulnerability.articles)) {
            if (-not $article -or $article.articleType -ne 'FAQ' -or $article.description -match '(?i)<table') { continue }
            $block = ConvertFrom-MsrcHtml ([string]$article.description)
            if ($block -and -not $faq.Contains($block)) { $faq.Add($block) }
        }
    }
    [pscustomobject]@{ Description = $description; Weakness = $weakness; Faq = ($faq -join "`n`n") }
}

# "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/..." in words.
function ConvertFrom-CvssVector {
    param([string]$Vector)
    if (-not $Vector) { return '' }
    $metric = @{}
    foreach ($part in $Vector -split '/') {
        $pair = $part -split ':', 2
        if ($pair.Count -eq 2) { $metric[$pair[0]] = $pair[1] }
    }
    $texts = @{
        AV = @{ N = 'reachable over the network'; A = 'needs access to the adjacent network'; L = 'needs local access'; P = 'needs physical access' }
        AC = @{ L = 'low attack complexity'; H = 'high attack complexity' }
        PR = @{ N = 'no login required'; L = 'needs a login with low privileges'; H = 'needs high privileges' }
        UI = @{ N = 'no user interaction'; R = 'needs user interaction' }
    }
    $words = @(foreach ($name in 'AV', 'AC', 'PR', 'UI') {
        if ($metric[$name] -and $texts[$name][$metric[$name]]) { $texts[$name][$metric[$name]] }
    })
    $level = @{ H = 'high'; L = 'low'; N = 'none' }
    $effects = @(foreach ($pair in @(@('C', 'confidentiality'), @('I', 'integrity'), @('A', 'availability'))) {
        $value = $metric[$pair[0]]
        if ($value -and $level[$value]) { "$($pair[1]) $($level[$value])" }
    })
    $result = $words -join ', '
    if ($effects.Count) { $result = (@($result, "impact: $($effects -join ', ')") | Where-Object { $_ }) -join '; ' }
    $result
}

# One affected entry per product and fixed build, from fix rows.
function Get-AffectedFromFixRows {
    param([object[]]$Rows)
    @($Rows | Where-Object { $_ } |
        ForEach-Object { [pscustomobject]@{ Product = [string]$_.Product; FixedBuild = [string]$_.FixedBuild; Kb = [string]$_.Kb } } |
        Sort-Object Product, FixedBuild, Kb -Unique)
}

# Same from the product rows of the Security Update Guide (includes drivers without a build).
function Get-AffectedFromProductRows {
    param([object[]]$ProductRows)
    @($ProductRows | ForEach-Object {
        $product = [string]$_.product
        $articles = @($_.kbArticles | Where-Object { $_ })
        if (-not $articles.Count) { [pscustomobject]@{ Product = $product; FixedBuild = ''; Kb = '' } }
        foreach ($article in $articles) {
            $kb = [string]$article.articleName
            [pscustomobject]@{ Product = $product; FixedBuild = [string]$article.fixedBuildNumber; Kb = $(if ($kb -match '^\d+$') { $kb } else { '' }) }
        }
    } | Sort-Object Product, FixedBuild, Kb -Unique)
}

# Major versions named by the affected products, e.g. "2019, 2022, 2025".
function Get-CveVersionList {
    param([object[]]$Affected)
    (@($Affected | Where-Object { $_ -and $_.Product -match 'SQL Server\s+(20\d\d)' } |
        ForEach-Object { [regex]::Match($_.Product, 'SQL Server\s+(20\d\d)').Groups[1].Value } | Sort-Object -Unique)) -join ', '
}

# Features that Microsoft's text names. There is no structured field for this, so an empty result
# means "not named", not "no feature needed".
$script:CveFeaturePatterns = [ordered]@{
    'Replication'          = '\breplication\b'
    'Database Mail'        = '\bDatabase Mail\b'
    'Integration Services' = '\bSSIS\b|\bIntegration Services\b'
    'Analysis Services'    = '\bSSAS\b|\bAnalysis Services\b'
    'Reporting Services'   = '\bSSRS\b|\bReporting Services\b'
    'CLR'                  = '\bCLR\b'
    'PolyBase'             = '\bPolyBase\b'
    'Linked server'        = '\blinked servers?\b'
    'Service Broker'       = '\bService Broker\b'
    'Full-Text Search'     = '\bfull.text\b'
    'Backup/Restore'       = '\bbackup file\b|\bdatabase restore\b|\brestore (a )?database\b'
    'XML'                  = '\bXXE\b|\bXML external entity\b'
    'Management Studio'    = '\bManagement Studio\b'
}

function Get-CveFeature {
    param([string[]]$Text)
    $all = $Text -join ' '
    (@($script:CveFeaturePatterns.Keys | Where-Object { $all -match $script:CveFeaturePatterns[$_] })) -join ', '
}

# Table cell: the named feature stands out, plain "Engine" stays quiet.
function Format-CveComponentCell {
    param([string]$Feature, [string]$Fallback = 'Engine')
    if ($Feature) { return "<b>$(ConvertTo-HtmlText $Feature)</b>" }
    "<span class=`"muted`">$(ConvertTo-HtmlText $Fallback)</span>"
}

# HTML of the detail block. All text is encoded here.
function Format-CveDetailHtml {
    param([string]$Description, [string]$Weakness, [string]$Faq, [string]$Vector, [object[]]$Affected)
    $sb = [System.Text.StringBuilder]::new()
    $line = { param($label, $value) if ($value) { $null = $sb.Append("<p><b>$label</b> $(ConvertTo-HtmlText $value)</p>") } }
    & $line 'What it is:' ($Description -replace '\r?\n', ' ')
    & $line 'Preconditions:' (ConvertFrom-CvssVector $Vector)
    & $line 'Weakness:' $Weakness
    if ($Faq) {
        foreach ($block in ($Faq -split '(?:\r?\n){2,}')) {
            $lines = @($block -split '\r?\n' | Where-Object { $_ })
            if (-not $lines.Count) { continue }
            if ($lines.Count -eq 1) { $null = $sb.Append("<p>$(ConvertTo-HtmlText $lines[0])</p>"); continue }
            $answer = ($lines[1..($lines.Count - 1)] | ForEach-Object { ConvertTo-HtmlText $_ }) -join '<br>'
            $null = $sb.Append("<p><b>$(ConvertTo-HtmlText $lines[0])</b><br>$answer</p>")
        }
    }
    $items = @($Affected | Where-Object { $_ })
    if ($items.Count) {
        $null = $sb.Append('<table class="sub"><tr><th>Affected product</th><th>Fixed in build</th><th>KB</th></tr>')
        foreach ($item in $items) {
            $kb = if ($item.Kb) { "KB$(ConvertTo-HtmlText $item.Kb)" } else { '' }
            $null = $sb.Append("<tr><td>$(ConvertTo-HtmlText $item.Product)</td><td>$(ConvertTo-HtmlText $item.FixedBuild)</td><td>$kb</td></tr>")
        }
        $null = $sb.Append('</table>')
    }
    $sb.ToString()
}
