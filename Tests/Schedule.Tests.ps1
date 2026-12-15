BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
}

Describe 'Get-PatchTuesday' {
    It 'returns the second Tuesday of <Month>' -TestCases @(
        @{ Month = '2026-12-24'; Expected = '2026-12-08' }   # month starts on a Tuesday
        @{ Month = '2026-11-15'; Expected = '2026-11-10' }
        @{ Month = '2026-02-01'; Expected = '2026-02-10' }
        @{ Month = '2027-01-01'; Expected = '2027-01-12' }   # year boundary
    ) {
        param($Month, $Expected)
        (Get-PatchTuesday ([datetime]$Month)).ToString('yyyy-MM-dd') | Should -Be $Expected
    }
}

Describe 'Resolve-ReportMonth' {
    BeforeEach { Mock Test-MsrcRelease { $true } }

    It 'normalizes an explicit month' {
        $result = Resolve-ReportMonth -Month '2026-dec' -Now ([datetime]'2026-12-12')
        $result.Status | Should -Be 'Ready'
        $result.Month | Should -Be '2026-Dec'
    }

    It 'throws on an invalid month' {
        { Resolve-ReportMonth -Month '2026-13' } | Should -Throw '*Invalid month*'
    }

    It 'uses the current month once Patch Tuesday has passed' {
        (Resolve-ReportMonth -GetLatest -Now ([datetime]'2026-12-12')).Month | Should -Be '2026-Dec'
    }

    It 'uses the current month on Patch Tuesday evening, once it is published' {
        (Resolve-ReportMonth -GetLatest -Now ([datetime]'2026-12-08T20:00:00')).Month | Should -Be '2026-Dec'
    }

    It 'uses the previous month before Patch Tuesday' {
        (Resolve-ReportMonth -GetLatest -Now ([datetime]'2026-12-07')).Month | Should -Be '2026-Nov'
    }

    It 'falls back to the previous month when the release is still not published after its Patch Tuesday' {
        Mock Test-MsrcRelease { $ReleaseNumber -eq '2026-Nov' }
        $out = & { Resolve-ReportMonth -GetLatest -Now ([datetime]'2026-12-08T20:00:00') } 3>&1
        $warning = @($out | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
        $result = @($out | Where-Object { $_ -isnot [System.Management.Automation.WarningRecord] })[0]
        $result.Month | Should -Be '2026-Nov'
        $warning.Message | Should -Match 'Patch Tuesday is 8 December 2026'
    }

    It 'reports a future month as not published' {
        Mock Test-MsrcRelease { $false }
        $result = Resolve-ReportMonth -Month '2027-Jan' -Now ([datetime]'2026-12-12') -WarningAction SilentlyContinue
        $result.Status | Should -Be 'NotPublished'
    }

    It 'throws when a past month has no release' {
        Mock Test-MsrcRelease { $false }
        { Resolve-ReportMonth -Month '2020-Jan' -Now ([datetime]'2026-12-12') } | Should -Throw '*Microsoft has no security release*'
    }
}
