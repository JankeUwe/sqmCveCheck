function Get-sqmSqlInventory {
    <#
    .SYNOPSIS
        Reads version and update level from SQL Server instances (no internet needed).

    .DESCRIPTION
        Connects to each instance with System.Data.SqlClient (no dbatools, no other module) and reads
        SERVERPROPERTY values. The result goes into a CSV that Test-sqmCveExposure reads. An
        unreachable instance gets a row with the error text, so it shows up in the assessment as
        "NotAssessed" instead of silently missing.

        If you already have an inventory from another tool, a CSV with the columns
        Instance, ProductVersion and (SQL Server 2017+) ProductUpdateLevel is enough.

    .PARAMETER SqlInstance
        One or more instances (SERVER, SERVER\INSTANCE, SERVER,PORT, listener name).

    .PARAMETER ListPath
        Text file with one instance per line. Empty lines and lines starting with # are ignored.

    .PARAMETER SqlCredential
        SQL authentication. Default is Windows authentication.

    .PARAMETER OutputPath
        Folder for sqmCve_Inventory_<yyyyMMdd>.csv. Without it nothing is written.

    .EXAMPLE
        Get-sqmSqlInventory -ListPath .\servers.txt -OutputPath C:\Temp\cve
    #>
    [CmdletBinding()]
    param(
        [string[]]$SqlInstance = @(),
        [string]$ListPath = '',
        [System.Management.Automation.PSCredential]$SqlCredential,
        [string]$OutputPath = '',
        [ValidateRange(1, 300)]
        [int]$TimeoutSec = 15,
        [ValidateSet(',', ';', "`t")]
        [string]$CsvDelimiter = ';'
    )

    $instances = [Collections.Generic.List[string]]::new()
    foreach ($item in $SqlInstance) { if ($item) { $instances.Add($item.Trim()) } }
    if ($ListPath) {
        foreach ($line in (Get-Content -LiteralPath $ListPath)) {
            $text = $line.Trim()
            if ($text -and -not $text.StartsWith('#')) { $instances.Add($text) }
        }
    }
    if (-not $instances.Count) { throw 'No instance given. Use -SqlInstance or -ListPath.' }

    $query = @"
SELECT CAST(SERVERPROPERTY('ServerName') AS nvarchar(256))            AS ServerName,
       CAST(SERVERPROPERTY('MachineName') AS nvarchar(256))           AS MachineName,
       CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(64))         AS ProductVersion,
       CAST(SERVERPROPERTY('ProductLevel') AS nvarchar(64))           AS ProductLevel,
       CAST(SERVERPROPERTY('ProductUpdateLevel') AS nvarchar(64))     AS ProductUpdateLevel,
       CAST(SERVERPROPERTY('ProductUpdateReference') AS nvarchar(64)) AS ProductUpdateReference,
       CAST(SERVERPROPERTY('Edition') AS nvarchar(128))               AS Edition,
       CAST(SERVERPROPERTY('EngineEdition') AS int)                   AS EngineEdition
"@

    $collectedAt = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $result = foreach ($instance in ($instances | Select-Object -Unique)) {
        $row = [ordered]@{
            Instance = $instance; ServerName = ''; MachineName = ''; ProductVersion = ''; ProductLevel = ''
            ProductUpdateLevel = ''; ProductUpdateReference = ''; Edition = ''; EngineEdition = ''
            CollectedAt = $collectedAt; Error = ''
        }
        $connection = $null
        try {
            $builder = New-Object System.Data.SqlClient.SqlConnectionStringBuilder
            $builder['Data Source'] = $instance
            $builder['Initial Catalog'] = 'master'
            $builder['Connect Timeout'] = $TimeoutSec
            $builder['Application Name'] = 'sqmCveCheck'
            $builder['TrustServerCertificate'] = $true
            if ($SqlCredential) {
                $builder['User ID'] = $SqlCredential.UserName
                $builder['Password'] = $SqlCredential.GetNetworkCredential().Password
            } else {
                $builder['Integrated Security'] = $true
            }
            $connection = New-Object System.Data.SqlClient.SqlConnection($builder.ConnectionString)
            $connection.Open()
            $command = $connection.CreateCommand()
            $command.CommandText = $query
            $command.CommandTimeout = $TimeoutSec
            $reader = $command.ExecuteReader()
            try {
                if ($reader.Read()) {
                    foreach ($name in 'ServerName', 'MachineName', 'ProductVersion', 'ProductLevel', 'ProductUpdateLevel', 'ProductUpdateReference', 'Edition', 'EngineEdition') {
                        $value = $reader[$name]
                        $row[$name] = if ($value -is [System.DBNull]) { '' } else { [string]$value }
                    }
                }
            } finally { $reader.Dispose() }
        } catch {
            $row['Error'] = ($_.Exception.Message -replace '\s+', ' ').Trim()
            Write-Warning "$instance : $($row['Error'])"
        } finally {
            if ($connection) { $connection.Dispose() }
        }
        [pscustomobject]$row
    }

    if ($OutputPath) {
        $OutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
        [void][System.IO.Directory]::CreateDirectory($OutputPath)
        $file = Join-Path $OutputPath ("sqmCve_Inventory_{0:yyyyMMdd}.csv" -f (Get-Date))
        $options = @{ LiteralPath = $file; Encoding = 'UTF8'; Delimiter = $CsvDelimiter }
        if ($PSVersionTable.PSVersion.Major -lt 6) { $options['NoTypeInformation'] = $true }
        $result | Export-Csv @options
        Write-Verbose "Inventory written: $file"
    }
    $result
}
