BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
}

Describe 'Invoke-MsrcApi' {
    BeforeEach {
        $script:attempts = 0
        Mock Start-Sleep { }
    }

    It 'retries transient failures and then returns' {
        Mock Invoke-RestMethod {
            $script:attempts++
            if ($script:attempts -lt 3) { throw [System.Net.WebException]::new('temporary failure') }
            [pscustomobject]@{ value = @('ok') }
        }
        (Invoke-MsrcApi 'https://example.test').value | Should -Be 'ok'
        $script:attempts | Should -Be 3
    }

    It 'gives up after MaxAttempts' {
        Mock Invoke-RestMethod { $script:attempts++; throw [System.Net.WebException]::new('temporary failure') }
        { Invoke-MsrcApi 'https://example.test' -MaxAttempts 2 } | Should -Throw '*temporary failure*'
        $script:attempts | Should -Be 2
    }
}

Describe 'Invoke-MsrcApi error handling' {
    BeforeEach {
        $script:attempts = 0
        Mock Start-Sleep { }
    }

    It 'does not retry errors that cannot go away' {
        Mock Invoke-RestMethod { $script:attempts++; throw 'bad request build' }
        { Invoke-MsrcApi 'https://example.test' } | Should -Throw '*bad request build*'
        $script:attempts | Should -Be 1
    }

    It 'passes proxy options on to the request' {
        $script:MsrcRequestOptions = @{ Proxy = 'http://proxy.test:8080' }
        Mock Invoke-RestMethod { [pscustomobject]@{ value = @() } } -ParameterFilter { $Proxy -eq 'http://proxy.test:8080' }
        Invoke-MsrcApi 'https://example.test' | Out-Null
        Should -Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter { $Proxy -eq 'http://proxy.test:8080' }
        $script:MsrcRequestOptions = @{}
    }
}

Describe 'Get-RetryDelaySeconds' {
    It 'reads delta seconds from a PowerShell 7 response' {
        $response = [System.Net.Http.HttpResponseMessage]::new(429)
        $response.Headers.RetryAfter = [System.Net.Http.Headers.RetryConditionHeaderValue]::new([timespan]::FromSeconds(7))
        Get-RetryDelaySeconds $response | Should -Be 7
    }

    It 'caps an excessive wait' {
        $response = [System.Net.Http.HttpResponseMessage]::new(429)
        $response.Headers.RetryAfter = [System.Net.Http.Headers.RetryConditionHeaderValue]::new([timespan]::FromSeconds(3600))
        Get-RetryDelaySeconds $response -MaxSeconds 30 | Should -Be 30
    }

    It 'returns 0 without a header or response' {
        Get-RetryDelaySeconds $null | Should -Be 0
        Get-RetryDelaySeconds ([System.Net.Http.HttpResponseMessage]::new(503)) | Should -Be 0
    }
}

Describe 'Get-MsrcPage' {
    It 'stops on a repeated nextLink' {
        Mock Invoke-MsrcApi { [pscustomobject]@{ value = @('a'); '@odata.nextLink' = 'https://example.test/1' } }
        (@(Get-MsrcPage 'https://example.test/1' -WarningAction SilentlyContinue) -join ',') | Should -Be 'a'
        Should -Invoke Invoke-MsrcApi -Times 1 -Exactly
    }

    It 'follows @odata.nextLink and emits every item' {
        $script:pages = @{
            'https://example.test/1' = [pscustomobject]@{ value = @('a', 'b'); '@odata.nextLink' = 'https://example.test/2' }
            'https://example.test/2' = [pscustomobject]@{ value = @('c'); '@odata.nextLink' = $null }
        }
        Mock Invoke-MsrcApi { $script:pages[$Uri] }
        (@(Get-MsrcPage 'https://example.test/1') -join ',') | Should -Be 'a,b,c'
        Should -Invoke Invoke-MsrcApi -Times 2 -Exactly
    }
}

Describe 'Test-MsrcRelease' {
    It 'returns true when the release has rows' {
        Mock Invoke-MsrcApi { [pscustomobject]@{ value = @([pscustomobject]@{ cveNumber = 'CVE-1' }) } }
        Test-MsrcRelease '2026-Dec' | Should -BeTrue
    }

    It 'returns false when the release is empty' {
        Mock Invoke-MsrcApi { [pscustomobject]@{ value = @() } }
        Test-MsrcRelease '2027-Jan' | Should -BeFalse
    }
}

Describe 'Test-MsrcRelease fallback' {
    It 'falls back to the full query only on HTTP 400' {
        $script:calls = 0
        Mock Invoke-MsrcApi {
            $script:calls++
            if ($script:calls -eq 1) {
                $ex = [System.Exception]::new('bad')
                $ex | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = 400 })
                throw $ex
            }
            [pscustomobject]@{ value = @('x') }
        }
        Test-MsrcRelease '2026-Dec' | Should -BeTrue
        $script:calls | Should -Be 2
    }

    It 'does not repeat the request on a network error' {
        Mock Invoke-MsrcApi { throw [System.Net.WebException]::new('offline') }
        { Test-MsrcRelease '2026-Dec' } | Should -Throw '*offline*'
        Should -Invoke Invoke-MsrcApi -Times 1 -Exactly
    }
}

Describe 'Get-VulnerabilityDetails' {
    It 'returns early without CVEs' {
        Mock Get-MsrcPage { throw 'must not be called' }
        (Get-VulnerabilityDetails -Cves @() -Month '2026-Dec').Count | Should -Be 0
    }

    It 'looks up CVEs outside the SQL Server tag in one batch' {
        Mock Get-MsrcPage {
            if ($Uri -like '*tag eq*') { return @([pscustomobject]@{ cveNumber = 'CVE-1'; tag = 'SQL Server' }) }
            @([pscustomobject]@{ cveNumber = 'CVE-2'; tag = 'ODBC' }, [pscustomobject]@{ cveNumber = 'CVE-3'; tag = 'ODBC' })
        }
        $result = Get-VulnerabilityDetails -Cves @('CVE-1', 'CVE-2', 'CVE-3') -Month '2026-Dec'
        $result.Keys.Count | Should -Be 3
        Should -Invoke Get-MsrcPage -Times 2 -Exactly
    }
}

Describe 'Get-OtherSqlServerComponents' {
    It 'keeps SQL Server titles, drops Mariner and known CVEs' {
        Mock Get-MsrcPage {
            @(
                [pscustomobject]@{ cveNumber = 'CVE-1'; tag = 'SQL Server' }
                [pscustomobject]@{ cveNumber = 'CVE-2'; tag = 'Mariner' }
                [pscustomobject]@{ cveNumber = 'CVE-3'; tag = 'SQL Server' }
            )
        }
        @(Get-OtherSqlServerComponents -Month '2026-Dec' -KnownCves @('CVE-1')).cveNumber | Should -Be 'CVE-3'
    }
}
