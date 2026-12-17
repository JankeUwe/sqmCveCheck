BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
}

Describe 'ConvertFrom-MsrcProductName' {
    It 'parses <Product>' -TestCases @(
        @{ Product = 'Microsoft SQL Server 2022 for x64-based Systems (GDR)'; Branch = 'GDR'; CU = $null }
        @{ Product = 'Microsoft SQL Server 2022 for x64-based Systems (CU27)'; Branch = 'CU'; CU = 27 }
        @{ Product = 'Microsoft SQL Server 2025 for x64-based Systems CU10'; Branch = 'CU'; CU = 10 }
        @{ Product = 'Microsoft SQL Server 2016 for x64-based Systems Service Pack 3'; Branch = 'Other'; CU = $null }
    ) {
        param($Product, $Branch, $CU)
        $parsed = ConvertFrom-MsrcProductName $Product
        $parsed.Branch | Should -Be $Branch
        $parsed.CU | Should -Be $CU
    }

    It 'ignores drivers and client libraries' {
        ConvertFrom-MsrcProductName 'Microsoft JDBC Driver 13.4 for SQL Server' | Should -BeNullOrEmpty
        ConvertFrom-MsrcProductName 'Microsoft.Data.SqlClient 6.1' | Should -BeNullOrEmpty
    }
}

Describe 'ConvertTo-FixRow' {
    It 'creates one row per KB with major version and branch' {
        $byCve = @{ 'CVE-1' = @(
            (New-ProductRow -Cve 'CVE-1' -Product 'Microsoft SQL Server 2022 for x64-based Systems (CU27)' -FixedBuild '16.0.4315.2' -Kbs '5129300'),
            (New-ProductRow -Cve 'CVE-1' -Product 'Microsoft JDBC Driver 13.4 for SQL Server' -FixedBuild '13.4.1.0' -Kbs '1'),
            (New-ProductRow -Cve 'CVE-1' -Product 'Microsoft SQL Server 2019 for x64-based Systems (GDR)' -FixedBuild '' -Kbs '2')
        ) }
        $rows = @(ConvertTo-FixRow -ByCve $byCve -Selected @('CVE-1') -Vulnerabilities @{ 'CVE-1' = New-Vulnerability -Cve 'CVE-1' -Exploited 'Yes' } -Month '2026-Dec')
        $rows.Count | Should -Be 1
        $rows[0].Major | Should -Be 16
        $rows[0].Branch | Should -Be 'CU'
        $rows[0].CU | Should -Be 27
        $rows[0].FixedBuild | Should -Be '16.0.4315.2'
        $rows[0].Exploited | Should -BeTrue
        $rows[0].Score | Should -Be 8.8
    }
}

Describe 'Fix data round trip' {
    It 'writes with invariant scores and reads back with either delimiter' -TestCases @(@{ Delimiter = ';' }, @{ Delimiter = ',' }) {
        param($Delimiter)
        $row = [pscustomobject]@{ Release = '2026-Dec'; CVE = 'CVE-1'; Title = '=cmd'; Impact = 'RCE'; Score = 8.1; Exploited = $true; Disclosed = $false
            Exploitability = ''; Vector = 'v'; Product = 'p'; Major = 16; Branch = 'CU'; CU = 27; Kb = '5129300'; FixedBuild = '16.0.4315.2' }
        $dir = Join-Path $TestDrive "data$Delimiter"
        New-Item -ItemType Directory -Path $dir | Out-Null
        Export-FixCsv -Rows @($row) -Path (Join-Path $dir 'sqmCve_Fixes_2026-Dec.csv') -Delimiter $Delimiter | Out-Null
        (Get-Content (Join-Path $dir 'sqmCve_Fixes_2026-Dec.csv') -Raw) | Should -Match '8\.1'
        $read = @(Import-FixData -Path $dir)
        $read.Count | Should -Be 1
        $read[0].Score | Should -Be 8.1
        $read[0].Exploited | Should -BeTrue
        $read[0].CU | Should -Be 27
        $read[0].FixedBuild | Should -Be ([version]'16.0.4315.2')
        $read[0].Title | Should -Be "'=cmd"
    }

    It 'fails clearly without data' {
        { Import-FixData -Path $TestDrive } | Should -Throw '*No sqmCve_Fixes_*'
        { Import-FixData -Path (Join-Path $TestDrive 'nothing.csv') } | Should -Throw '*not found*'
    }
}

Describe 'Resolve-CveVerdict' {
    BeforeAll {
        $script:rows = @(
            (New-FixRow -Branch GDR -Build '16.0.1175.1' -Kb 'GDRKB'),
            (New-FixRow -Branch CU -CU 27 -Build '16.0.4315.2' -Kb 'CU27KB'),
            (New-FixRow -Branch CU -CU 28 -Build '16.0.4335.5' -Kb 'CU28KB')
        )
        function script:Server($Version, $Update = '') { Get-ServerBranch ([pscustomobject]@{ ProductVersion = $Version; ProductUpdateLevel = $Update }) }
    }

    It 'GDR branch: below the fix is vulnerable' {
        $v = Resolve-CveVerdict -Branch (Server '16.0.1000.6') -Rows $script:rows
        $v.Status | Should -Be 'Vulnerable'; $v.Kb | Should -Be 'GDRKB'
    }
    It 'GDR branch: at the fix is fixed' {
        (Resolve-CveVerdict -Branch (Server '16.0.1175.1') -Rows $script:rows).Status | Should -Be 'Fixed'
    }
    It 'GDR branch without a GDR row is not listed (not affected)' {
        (Resolve-CveVerdict -Branch (Server '16.0.1000.6') -Rows @($script:rows[1], $script:rows[2])).Status | Should -Be 'NotListed'
    }
    It 'CU branch: same CU below its fix is vulnerable' {
        $v = Resolve-CveVerdict -Branch (Server '16.0.4300.1' 'CU27') -Rows $script:rows
        $v.Status | Should -Be 'Vulnerable'; $v.Kb | Should -Be 'CU27KB'
    }
    It 'CU branch: same CU at its fix is fixed' {
        (Resolve-CveVerdict -Branch (Server '16.0.4315.2' 'CU27') -Rows $script:rows).Status | Should -Be 'Fixed'
    }
    It 'CU branch: a CU older than every listed one needs the lowest listed one' {
        $v = Resolve-CveVerdict -Branch (Server '16.0.4200.1' 'CU20') -Rows $script:rows
        $v.Status | Should -Be 'Vulnerable'; $v.Kb | Should -Be 'CU27KB'
    }
    It 'CU branch: a CU newer than every listed one is fixed' {
        (Resolve-CveVerdict -Branch (Server '16.0.4400.1' 'CU30') -Rows $script:rows).Status | Should -Be 'Fixed'
    }
    It 'old versions: decides only when the build is clearly below or above every fix' {
        $rows = @((New-FixRow -Major 13 -Branch Other -Build '13.0.6500.1'), (New-FixRow -Major 13 -Branch Other -Build '13.0.7000.1'))
        (Resolve-CveVerdict -Branch (Server '13.0.6000.1') -Rows $rows).Status | Should -Be 'Vulnerable'
        (Resolve-CveVerdict -Branch (Server '13.0.7100.1') -Rows $rows).Status | Should -Be 'Fixed'
        (Resolve-CveVerdict -Branch (Server '13.0.6800.1') -Rows $rows).Status | Should -Be 'Check'
    }
}

Describe 'Get-CveExposure' {
    BeforeAll {
        $script:fix = @(
            (New-FixRow -Cve 'CVE-A' -Branch GDR -Build '16.0.1175.1' -Kb '1' -Score 9.8),
            (New-FixRow -Cve 'CVE-B' -Branch GDR -Build '16.0.1200.1' -Kb '2' -Score 5.0 -Exploited $true),
            (New-FixRow -Cve 'CVE-A' -Major 15 -Branch GDR -Build '15.0.2100.1' -Kb '3' -Score 9.8)
        )
        function script:Inv($Name, $Version, $Update = '', $Extra = @{}) {
            $props = @{ Instance = $Name; ProductVersion = $Version; ProductLevel = 'RTM'; ProductUpdateLevel = $Update; Edition = 'Standard'; EngineEdition = '2' }
            foreach ($key in $Extra.Keys) { $props[$key] = $Extra[$key] }
            [pscustomobject]$props
        }
    }

    It 'classifies servers and takes the highest required build' {
        $r = Get-CveExposure -FixRows $script:fix -Inventory @(
            (Inv 'old' '16.0.1000.6'), (Inv 'mid' '16.0.1180.1'), (Inv 'ok' '16.0.1200.1'),
            (Inv 'dead' '12.0.6000.1'), (Inv 'down' '' '' @{ Error = 'timeout' }), (Inv 'azure' '12.0.2000.8' '' @{ EngineEdition = '5' }))
        $by = @{}; foreach ($s in $r.Summary) { $by[$s.Instance] = $s }
        $by['old'].Status | Should -Be 'Vulnerable'
        $by['old'].CveCount | Should -Be 2
        $by['old'].RequiredBuild | Should -Be '16.0.1200.1'
        $by['old'].MaxScore | Should -Be 9.8
        $by['old'].ExploitedCount | Should -Be 1
        $by['mid'].CveCount | Should -Be 1
        $by['mid'].RequiredKb | Should -Be 'KB2'
        $by['ok'].Status | Should -Be 'UpToDate'
        $by['dead'].Status | Should -Be 'NoData'
        $by['down'].Status | Should -Be 'NotAssessed'
        $by['azure'].Status | Should -Be 'NotAssessed'
    }

    It 'lists vulnerable servers first' {
        $r = Get-CveExposure -FixRows $script:fix -Inventory @((Inv 'ok' '16.0.1200.1'), (Inv 'old' '16.0.1000.6'))
        $r.Summary[0].Instance | Should -Be 'old'
    }

    It 'honours MinScore' {
        $r = Get-CveExposure -FixRows $script:fix -Inventory @((Inv 'old' '16.0.1000.6')) -MinScore 9
        $r.Summary[0].CveCount | Should -Be 1
        $r.Summary[0].RequiredKb | Should -Be 'KB1'
    }

    It 'keeps the detail rows per server and CVE' {
        $r = Get-CveExposure -FixRows $script:fix -Inventory @((Inv 'old' '16.0.1000.6'))
        @($r.Details | Where-Object Status -eq 'Vulnerable').Count | Should -Be 2
    }
}

Describe 'Get-DataFreshnessWarning' {
    It 'warns when the data lacks the latest Patch Tuesday release' {
        Get-DataFreshnessWarning -Releases @('2026-Sep') -Now ([datetime]'2026-12-16') | Should -Match 'but 2026-Dec should'
    }
    It 'stays quiet when the data is current' {
        Get-DataFreshnessWarning -Releases @('2026-Dec', '2026-Nov') -Now ([datetime]'2026-12-16') | Should -BeNullOrEmpty
    }
    It 'does not expect a release before its Patch Tuesday' {
        Get-DataFreshnessWarning -Releases @('2026-Nov') -Now ([datetime]'2026-12-03') | Should -BeNullOrEmpty
    }
}

Describe 'Get-sqmSqlInventory' {
    It 'keeps an unreachable instance as a row with the error' {
        $result = @(Get-sqmSqlInventory -SqlInstance 'localhost,1' -TimeoutSec 2 -WarningAction SilentlyContinue)
        $result.Count | Should -Be 1
        $result[0].Instance | Should -Be 'localhost,1'
        $result[0].Error | Should -Not -BeNullOrEmpty
    }
    It 'needs an instance' {
        { Get-sqmSqlInventory } | Should -Throw '*No instance*'
    }
    It 'reads a list file and ignores comments' {
        $list = Join-Path $TestDrive 'servers.txt'
        Set-Content $list "# comment`nlocalhost,1`n`nlocalhost,1"
        @(Get-sqmSqlInventory -ListPath $list -TimeoutSec 2 -WarningAction SilentlyContinue).Count | Should -Be 1
    }
}

Describe 'Test-sqmCveExposure' {
    It 'writes the files and a script-free, encoded report' {
        $dir = Join-Path $TestDrive 'data'
        New-Item -ItemType Directory -Path $dir | Out-Null
        $row = New-FixRow -Cve 'CVE-X' -Build '16.0.1175.1' -Release '2026-Dec'
        $row.Title = '<script>alert(1)</script>'
        $csvRow = [pscustomobject]@{ Release = $row.Release; CVE = $row.CVE; Title = $row.Title; Impact = 'RCE'; Score = 8.8; Exploited = $false; Disclosed = $false
            Exploitability = ''; Vector = ''; Product = 'p'; Major = 16; Branch = 'GDR'; CU = $null; Kb = '5136059'; FixedBuild = '16.0.1175.1' }
        Export-FixCsv -Rows @($csvRow) -Path (Join-Path $dir 'sqmCve_Fixes_2026-Dec.csv') | Out-Null
        $inv = Join-Path $TestDrive 'inv[1].csv'
        "Instance;ProductVersion;ProductUpdateLevel`nSQL01;16.0.1000.6;" | Set-Content -LiteralPath $inv
        $out = Join-Path $TestDrive 'out'

        $summary = @(Test-sqmCveExposure -InventoryPath $inv -DataPath $dir -OutputPath $out -NoOpen -WarningAction SilentlyContinue)
        $summary[0].Status | Should -Be 'Vulnerable'
        $html = Get-Content (Get-ChildItem $out -Filter *.html).FullName -Raw
        $html | Should -Not -Match '(?i)<script'
        $html.Contains('&lt;script&gt;alert(1)') | Should -BeTrue
        ([regex]::Matches($html, '<table')).Count | Should -Be ([regex]::Matches($html, '</table>')).Count
        @(Get-ChildItem $out -Filter *.csv).Count | Should -Be 2
    }

    It 'rejects an inventory without ProductVersion' {
        $inv = Join-Path $TestDrive 'bad.csv'
        "Instance;Version`nSQL01;16.0.1000.6" | Set-Content $inv
        { Test-sqmCveExposure -InventoryPath $inv -DataPath $TestDrive } | Should -Throw '*ProductVersion*'
    }
}

Describe 'Get-sqmCveData parameters' {
    It 'needs exactly one way to choose months' {
        { Get-sqmCveData } | Should -Throw '*No month given*'
        { Get-sqmCveData -GetLatest -Last 3 } | Should -Throw '*only one of*'
    }
}
