BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
}

Describe 'ConvertTo-CveRow' {
    It 'classifies an engine CVE and prefers the CVE score' {
        $row = ConvertTo-CveRow -ProductRows @(New-ProductRow -Score 7.8 -Kbs '5136058', '5136059') `
            -Vulnerability (New-Vulnerability -Score 8.8) -Month '2026-Dec'
        $row.Component | Should -Be 'Engine'
        $row.Score | Should -Be 8.8
        $row.Exploitability | Should -Be 'Exploitation Less Likely'
        $row.KBs | Should -Be '5136058,5136059'
        $row.Published | Should -Be '2026-Dec'
    }

    It 'classifies drivers by title' {
        $row = ConvertTo-CveRow -ProductRows @(New-ProductRow -Product 'SQL Server ODBC Driver') `
            -Vulnerability (New-Vulnerability -Title 'SQL Server ODBC Driver Remote Code Execution Vulnerability') -Month '2026-Dec'
        $row.Component | Should -Be 'Driver'
    }

    It 'classifies non-SQL Server products as Other' {
        $row = ConvertTo-CveRow -ProductRows @(New-ProductRow -Product 'Microsoft Power BI Report Server') `
            -Vulnerability (New-Vulnerability -Title 'Power BI Report Server Remote Code Execution Vulnerability') -Month '2026-Dec'
        $row.Component | Should -Be 'Other'
    }

    It 'uses the highest product score when the CVE has none' {
        $row = ConvertTo-CveRow -ProductRows @(New-ProductRow -Score 7.2), @(New-ProductRow -Score 9.1) `
            -Vulnerability (New-Vulnerability -Score $null) -Month '2026-Dec'
        $row.Score | Should -Be 9.1
    }

    It 'sorts and dedupes KBs numerically' {
        $row = ConvertTo-CveRow -ProductRows @(
            (New-ProductRow -Kbs '5136059'), (New-ProductRow -Kbs '5136058'), (New-ProductRow -Kbs '5136058')
        ) -Vulnerability (New-Vulnerability) -Month '2026-Dec'
        $row.KBs | Should -Be '5136058,5136059'
    }

    It 'handles missing vulnerability details' {
        $row = ConvertTo-CveRow -ProductRows @(New-ProductRow -Score 7.5) -Vulnerability $null -Month '2026-Dec'
        $row.Title | Should -Be ''
        $row.Tag | Should -BeNullOrEmpty
        $row.Score | Should -Be 7.5
        $row.Impact | Should -Be 'Remote Code Execution'
    }

    It 'marks exploited and disclosed CVEs' {
        $row = ConvertTo-CveRow -ProductRows @(New-ProductRow) `
            -Vulnerability (New-Vulnerability -Exploited 'Yes' -Disclosed 'Yes') -Month '2026-Dec'
        $row.Exploited | Should -BeTrue
        $row.Disclosed | Should -BeTrue
    }
}

Describe 'Select-CveByKb' {
    BeforeEach {
        $script:byCve = @{
            'CVE-B' = @(New-ProductRow -Cve 'CVE-B' -Kbs '5136058')
            'CVE-A' = @(New-ProductRow -Cve 'CVE-A' -Kbs '5136058')
            'CVE-C' = @(New-ProductRow -Cve 'CVE-C' -Kbs '5136059')
        }
    }

    It 'selects the CVEs fixed by the KB' {
        (Select-CveByKb -ByCve $script:byCve -Kb '5136058') -join ',' | Should -Be 'CVE-A,CVE-B'
    }

    It 'accepts the KB prefix' {
        (Select-CveByKb -ByCve $script:byCve -Kb 'KB5136058') -join ',' | Should -Be 'CVE-A,CVE-B'
    }

    It 'returns every CVE without a KB filter' {
        (Select-CveByKb -ByCve $script:byCve) -join ',' | Should -Be 'CVE-A,CVE-B,CVE-C'
    }
}

Describe 'Get-ReportModel' {
    BeforeEach {
        $script:byCve = @{ 'CVE-A' = @(New-ProductRow -Cve 'CVE-A') }
        $script:vulnerabilities = @{ 'CVE-A' = New-Vulnerability -Cve 'CVE-A' }
        $script:other = @(New-Vulnerability -Cve 'CVE-X' -Title 'Azure Arc extension' -Tag 'Azure Arc')
    }

    It 'combines engine and other components' {
        $model = Get-ReportModel -Month '2026-Dec' -ByCve $script:byCve -Selected @('CVE-A') `
            -Vulnerabilities $script:vulnerabilities -OtherComponents $script:other -Kb ''
        $model.EngineCves | Should -Be 1
        $model.OtherCves | Should -Be 1
        $model.Rows.Count | Should -Be 2
        $model.Rows[1].Component | Should -Be 'Other'
        $model.Rows[1].KBs | Should -Be ''
        $model.Scope | Should -Be '2026-Dec'
    }

    It 'includes the KB in the scope' {
        $model = Get-ReportModel -Month '2026-Dec' -ByCve $script:byCve -Selected @('CVE-A') `
            -Vulnerabilities $script:vulnerabilities -OtherComponents @() -Kb '5136058'
        $model.Scope | Should -Be '2026-Dec, KB5136058'
    }
}

Describe 'Export-CveCsv' {
    It 'writes the documented columns' {
        $row = ConvertTo-CveRow -ProductRows @(New-ProductRow) -Vulnerability (New-Vulnerability) -Month '2026-Dec'
        $path = Join-Path $TestDrive 'report.csv'
        Export-CveCsv -Rows @($row) -Path $path | Should -Be $path
        $csv = Import-Csv $path
        $csv.CVE | Should -Be 'CVE-2026-0001'
        ($csv.PSObject.Properties.Name -join ',') | Should -Be 'CVE,Component,Impact,Score,Exploited,Disclosed,Exploitability,Published,Vector,Title,Tag,KBs,Products,Versions,Feature'
    }

    It 'writes the header when there are no rows' {
        $path = Join-Path $TestDrive 'empty.csv'
        Export-CveCsv -Rows @() -Path $path
        (Get-Content $path -Raw).Trim() | Should -Be '"CVE","Component","Impact","Score","Exploited","Disclosed","Exploitability","Published","Vector","Title","Tag","KBs","Products","Versions","Feature"'
    }
}

Describe 'Export-CveHtmlReport' {
    BeforeAll {
        $script:rows = @(
            (ConvertTo-CveRow -ProductRows @(New-ProductRow -Cve 'CVE-2026-0001') `
                -Vulnerability (New-Vulnerability -Cve 'CVE-2026-0001' -Title '</td><script>alert(1)</script>' -Exploited 'Yes') -Month '2026-Dec'),
            (ConvertTo-CveRow -ProductRows @(New-ProductRow -Cve 'CVE-2026-0002' -Score $null) `
                -Vulnerability (New-Vulnerability -Cve 'CVE-2026-0002' -Score $null -Assessment 'Exploitation More Likely') -Month '2026-Dec')
        )
        $script:model = [pscustomobject]@{ Month = '2026-Dec'; Scope = '2026-Dec, KB<b>1'; Rows = $script:rows; EngineCves = 2; OtherCves = 0 }
        $script:path = Join-Path $TestDrive 'report[1].html'
        Export-CveHtmlReport -Model $script:model -Path $script:path | Should -Be $script:path
        $script:html = Get-Content -LiteralPath $script:path -Raw
    }

    It 'replaces every placeholder' {
        foreach ($token in '__CSS__', '__SCOPE__', '__BODY__', '__REFERENCE__', '__TIMESTAMP__') { $script:html.Contains($token) | Should -BeFalse }
    }

    It 'opens and closes every table' {
        ([regex]::Matches($script:html, '<table')).Count | Should -Be ([regex]::Matches($script:html, '</table>')).Count
    }

    It 'contains no JavaScript' {
        $script:html | Should -Not -Match '(?i)<script'
        $script:html | Should -Not -Match '(?i)\son\w+\s*='
    }

    It 'encodes report text and the scope' {
        $script:html.Contains('<script>alert(1)') | Should -BeFalse
        $script:html.Contains('KB<b>1') | Should -BeFalse
        $script:html.Contains('&lt;/td&gt;&lt;script&gt;') | Should -BeTrue
    }

    It 'groups CVEs by assessment with the exploited one first' {
        $script:html.IndexOf('id="lvl0"') | Should -BeGreaterThan -1
        $script:html.IndexOf('CVE-2026-0001') | Should -BeLessThan $script:html.IndexOf('CVE-2026-0002', $script:html.IndexOf('id="lvl0"') + 1)
    }

    It 'shows a missing score as n/a, not 0.0' {
        $script:html.Contains('n/a') | Should -BeTrue
        $script:html.Contains('0.0</span>') | Should -BeFalse
    }
}

Describe 'Format-CvssBadge' {
    It 'maps the score bands' -TestCases @(
        @{ Score = 9.8; Class = 'c' }, @{ Score = 7.0; Class = 'h' }, @{ Score = 5.5; Class = 'm' }, @{ Score = 3.1; Class = 'l' }
    ) {
        param($Score, $Class)
        Format-CvssBadge $Score | Should -Match "cvss $Class"
    }
}

Describe 'Score handling' {
    It 'keeps a missing score as null' {
        $row = ConvertTo-CveRow -ProductRows @(New-ProductRow -Score $null) -Vulnerability (New-Vulnerability -Score $null) -Month '2026-Dec'
        $row.Score | Should -BeNullOrEmpty
    }

    It 'sorts CVE numbers numerically' {
        $byCve = @{ 'CVE-2026-1000' = @(New-ProductRow -Cve 'CVE-2026-1000'); 'CVE-2026-999' = @(New-ProductRow -Cve 'CVE-2026-999') }
        (Select-CveByKb -ByCve $byCve) -join ',' | Should -Be 'CVE-2026-999,CVE-2026-1000'
    }
}

Describe 'Export-CveCsv options' {
    It 'uses the delimiter and neutralizes formulas' {
        $row = ConvertTo-CveRow -ProductRows @(New-ProductRow) -Vulnerability (New-Vulnerability -Title '=HYPERLINK("x")') -Month '2026-Dec'
        $path = Join-Path $TestDrive 'semi[1].csv'
        Export-CveCsv -Rows @($row) -Path $path -Delimiter ';' | Out-Null
        $csv = Import-Csv -LiteralPath $path -Delimiter ';'
        $csv.CVE | Should -Be 'CVE-2026-0001'
        $csv.Title | Should -Be "'=HYPERLINK(`"x`")"
    }
}

Describe 'New-ReportLogger' {
    It 'writes a timestamped line to the log file' {
        $path = Join-Path $TestDrive 'run.log'
        $log = New-ReportLogger -Path $path
        & $log 'hello world' WARN
        Get-Content $path | Should -Match 'WARN\s+hello world'
    }
}

Describe 'CVE details' {
    BeforeAll {
        $script:vulnerability = New-Vulnerability
        $script:vulnerability | Add-Member description '<p>Heap overflow in SQL Server &amp; friends.</p>'
        $script:vulnerability | Add-Member cweList @('CWE-122: Heap-based Buffer Overflow')
        $script:vulnerability | Add-Member articles @(
            [pscustomobject]@{ articleType = 'FAQ'; description = '<p><strong>How could an attacker exploit this?</strong></p><p>Via a <script>x</script> call.</p>' }
            [pscustomobject]@{ articleType = 'FAQ'; description = '<p><strong>What do I need to do?</strong></p><table><tr><td>KB</td></tr></table>' }
        )
    }

    It 'turns the MSRC HTML into text and skips update tables' {
        $detail = Get-CveDetailText $script:vulnerability
        $detail.Description | Should -Be 'Heap overflow in SQL Server & friends.'
        $detail.Weakness | Should -Be 'CWE-122: Heap-based Buffer Overflow'
        $detail.Faq | Should -Be "How could an attacker exploit this?`nVia a x call."
    }

    It 'lists the affected versions once each' {
        $affected = 'Microsoft SQL Server 2022 (GDR)', 'Microsoft SQL Server 2019 (CU32)', 'Microsoft SQL Server 2022 (CU27)' |
            ForEach-Object { [pscustomobject]@{ Product = $_ } }
        Get-CveVersionList $affected | Should -Be '2019, 2022'
    }

    It 'names a feature only when the text does' {
        Get-CveFeature 'requires the replication feature', 'via an SSIS job' | Should -Be 'Replication, Integration Services'
        Get-CveFeature 'Heap overflow in SQL Server' | Should -Be ''
    }

    It 'explains the CVSS vector' {
        ConvertFrom-CvssVector 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N' |
            Should -Be 'reachable over the network, low attack complexity, needs a login with low privileges, no user interaction; impact: confidentiality high, integrity none, availability none'
    }

    It 'keeps the text through the fix data file and shows affected builds per CVE' {
        $byCve = @{ 'CVE-2026-0001' = @(New-ProductRow) }
        $rows = @(ConvertTo-FixRow -ByCve $byCve -Selected 'CVE-2026-0001' -Vulnerabilities @{ 'CVE-2026-0001' = $script:vulnerability } -Month '2026-Dec')
        $path = Join-Path $TestDrive 'sqmCve_Fixes_2026-Dec.csv'
        Export-FixCsv -Rows $rows -Path $path | Out-Null
        $server = [pscustomobject]@{ Instance = 'SQL01'; ProductVersion = '16.0.1000.6'; ProductUpdateLevel = '' }
        $result = Get-CveExposure -Inventory @($server) -FixRows @(Import-FixData -Path $path)
        $result.CveInfo['CVE-2026-0001'].Affected[0].FixedBuild | Should -Be '16.0.1175.1'
        $body = New-ExposureHtmlBody -Result $result -MinScore 0
        $body | Should -Match 'id="d-CVE-2026-0001"'
        $body | Should -Match 'Heap overflow in SQL Server &amp; friends\.'
        $body | Should -Match 'Vulnerable servers:</b> SQL01'
    }

    It 'still reads fix data without the text columns' {
        $path = Join-Path $TestDrive 'sqmCve_Fixes_old.csv'
        'Release;CVE;Score;Major;CU;FixedBuild', '2026-Dec;CVE-2026-0001;8.8;16;;16.0.1175.1' | Set-Content -LiteralPath $path
        (Import-FixData -Path $path).Description | Should -Be ''
    }
}

Describe 'Open-CveReport' {
    BeforeAll {
        $script:report = Join-Path $TestDrive 'open[1].html'
        Set-Content -LiteralPath $script:report -Value 'x'
    }
    BeforeEach { Mock Invoke-Item {} }

    It 'opens the report' {
        Open-CveReport -Path $script:report
        Should -Invoke Invoke-Item -Times 1 -Exactly
    }

    It 'does nothing with -NoOpen or without a file' {
        Open-CveReport -Path $script:report -NoOpen
        Open-CveReport -Path (Join-Path $TestDrive 'missing.html')
        Should -Invoke Invoke-Item -Times 0 -Exactly
    }
}
