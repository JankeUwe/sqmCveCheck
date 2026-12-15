# HTTP status code of a failed web request (0 = no HTTP response, e.g. DNS or connection error).
# Works with the WebException of Windows PowerShell 5.1 and the HttpResponseMessage of PowerShell 7.
function Get-HttpStatusCode {
    param($ErrorRecord)
    $response = $ErrorRecord.Exception.Response
    if ($response -and $response.StatusCode) { return [int]$response.StatusCode }
    0
}

# Seconds to wait according to the Retry-After header (seconds or HTTP date), capped.
# Windows PowerShell exposes the header as a string indexer, PowerShell 7 as a typed property.
function Get-RetryDelaySeconds {
    param($Response, [int]$MaxSeconds = 60)
    if (-not $Response -or -not $Response.Headers) { return 0 }
    $seconds = 0
    try {
        $raw = $null
        if ($Response.Headers -is [System.Net.WebHeaderCollection]) {
            $raw = $Response.Headers['Retry-After']
        } elseif ($Response.Headers.RetryAfter) {
            $retryAfter = $Response.Headers.RetryAfter
            if ($retryAfter.Delta) { $raw = [string][int]$retryAfter.Delta.TotalSeconds }
            elseif ($retryAfter.Date) { $raw = $retryAfter.Date.UtcDateTime.ToString('r') }
        }
        if ($raw -and -not [int]::TryParse([string]$raw, [ref]$seconds)) {
            $date = [datetime]::MinValue
            $styles = [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal'
            if ([datetime]::TryParse([string]$raw, [cultureinfo]::InvariantCulture, $styles, [ref]$date)) {
                $seconds = [int][math]::Ceiling(($date - [datetime]::UtcNow).TotalSeconds)
            }
        }
    } catch { $seconds = 0 }
    [math]::Max(0, [math]::Min($seconds, $MaxSeconds))
}

# Only failures that can go away by themselves are worth another attempt.
function Test-TransientMsrcError {
    param($ErrorRecord)
    $status = Get-HttpStatusCode $ErrorRecord
    if ($status) { return $status -in @(408, 429, 500, 502, 503, 504) }
    $exception = $ErrorRecord.Exception
    if ($exception -is [System.Net.WebException]) {
        return $exception.Status -notin @([System.Net.WebExceptionStatus]::TrustFailure, [System.Net.WebExceptionStatus]::RequestCanceled)
    }
    ($exception -is [System.Net.Http.HttpRequestException]) -or ($exception -is [TimeoutException]) -or
        ($exception -is [System.Threading.Tasks.TaskCanceledException]) -or ($exception -is [System.IO.IOException])
}

# Single entry point for the MSRC API: TLS 1.2, proxy, timeout, user agent and retry with backoff.
# $script:MsrcRequestOptions (Proxy, ProxyUseDefaultCredentials) is filled by Get-sqmCveData.
function Invoke-MsrcApi {
    param(
        [string]$Uri,
        [int]$MaxAttempts = 4
    )
    # Windows PowerShell 5.1 on older servers negotiates TLS 1.0 by default; MSRC requires 1.2.
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { Write-Verbose 'TLS 1.2 could not be enabled explicitly.' }
    $options = @{}
    if ($script:MsrcRequestOptions) { $options = $script:MsrcRequestOptions }

    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        try {
            return Invoke-RestMethod -Uri $Uri -UserAgent 'sqmCveCheck' -TimeoutSec 60 @options
        } catch {
            $errorRecord = $_
            if ($attempt -eq $MaxAttempts -or -not (Test-TransientMsrcError $errorRecord)) { throw }

            # Retry-After when Microsoft sends it, exponential backoff otherwise
            $delay = Get-RetryDelaySeconds $errorRecord.Exception.Response
            if ($delay -gt 0) { Start-Sleep -Seconds $delay }
            else { Start-Sleep -Milliseconds ([int]([math]::Pow(2, $attempt - 1) * 500)) }
        }
    }
}

# Reads every OData page and emits the items one by one. A repeated or endless
# nextLink chain is cut off instead of looping forever.
function Get-MsrcPage {
    param([string]$Uri, [int]$MaxPages = 500)
    $seen = [Collections.Generic.HashSet[string]]::new()
    $pages = 0
    while ($Uri) {
        if (-not $seen.Add($Uri) -or ++$pages -gt $MaxPages) {
            Write-Warning "MSRC paging stopped after $pages pages (repeated link or page limit)."
            break
        }
        $response = Invoke-MsrcApi $Uri
        foreach ($item in $response.value) { $item }
        $Uri = $response.'@odata.nextLink'
    }
}

# Does Microsoft have any release (all products) for this month? One small request.
# Only an HTTP 400 on $top falls back to the full query; network errors surface immediately.
function Test-MsrcRelease {
    param([string]$ReleaseNumber)
    $uri = "$script:MsrcBase/vulnerability?`$filter=releaseNumber eq '$ReleaseNumber'"
    try {
        $response = Invoke-MsrcApi "$uri&`$top=1"
    } catch {
        if ((Get-HttpStatusCode $_) -ne 400) { throw }
        $response = Invoke-MsrcApi $uri
    }
    @($response.value).Count -gt 0
}

# SQL Server product rows for the release month.
function Get-SqlServerAffectedProducts {
    param([string]$Month, [datetime]$FirstDay)
    $from = $FirstDay.ToString('yyyy-MM-dd')
    $to = $FirstDay.AddMonths(1).ToString('yyyy-MM-dd')
    $uri = "$script:MsrcBase/affectedProduct?`$filter=productFamily eq 'SQL Server' and releaseDate ge ${from}T00:00:00Z and releaseDate lt ${to}T00:00:00Z"
    @(Get-MsrcPage $uri | Where-Object { $_.releaseNumber -eq $Month })
}

# Vulnerability details by CVE. The SQL Server tag covers most of them in one call;
# CVEs tagged differently (drivers, tools) are fetched in batches, and one by one
# if a batch fails.
function Get-VulnerabilityDetails {
    param([string[]]$Cves, [string]$Month, [scriptblock]$Log, [int]$BatchSize = 10)
    $vulnerabilities = @{}
    if (-not @($Cves).Count) { return $vulnerabilities }

    foreach ($item in (Get-MsrcPage "$script:MsrcBase/vulnerability?`$filter=tag eq 'SQL Server' and releaseNumber eq '$Month'")) {
        $vulnerabilities[$item.cveNumber] = $item
    }

    $missing = @($Cves | Where-Object { -not $vulnerabilities.ContainsKey($_) })
    for ($i = 0; $i -lt $missing.Count; $i += $BatchSize) {
        $batch = @($missing[$i..([math]::Min($i + $BatchSize, $missing.Count) - 1)])
        $filter = ($batch | ForEach-Object { "cveNumber eq '$_'" }) -join ' or '
        try {
            foreach ($item in (Get-MsrcPage "$script:MsrcBase/vulnerability?`$filter=$filter")) {
                if (-not $vulnerabilities.ContainsKey($item.cveNumber)) { $vulnerabilities[$item.cveNumber] = $item }
            }
        } catch {
            if ($Log) { & $Log "Batch lookup failed, fetching one by one: $($_.Exception.Message)" WARN }
        }
    }

    foreach ($cve in @($Cves | Where-Object { -not $vulnerabilities.ContainsKey($_) })) {
        $item = (Get-MsrcPage "$script:MsrcBase/vulnerability?`$filter=cveNumber eq '$cve'") | Select-Object -First 1
        if ($item) { $vulnerabilities[$cve] = $item }
        elseif ($Log) { & $Log "No vulnerability details for $cve" WARN }
    }
    foreach ($cve in $missing | Where-Object { $vulnerabilities.ContainsKey($_) }) {
        if ($Log) { & $Log "Fetched $cve separately (tag: $($vulnerabilities[$cve].tag))" }
    }
    $vulnerabilities
}

# CVEs of the month outside the SQL Server product family whose title mentions SQL Server.
function Get-OtherSqlServerComponents {
    param([string]$Month, [string[]]$KnownCves, [scriptblock]$Log)
    try {
        @(Get-MsrcPage "$script:MsrcBase/vulnerability?`$filter=releaseNumber eq '$Month' and contains(cveTitle,'SQL Server')" |
            Where-Object { $_.tag -ne 'Mariner' -and $KnownCves -notcontains $_.cveNumber })
    } catch {
        if ($Log) { & $Log "Could not search other SQL Server components: $($_.Exception.Message)" WARN }
        @()
    }
}
