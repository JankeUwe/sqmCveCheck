<#
	===========================================================================
	 Module Name: sqmCveCheck
	===========================================================================
#>

$script:MsrcBase = 'https://api.msrc.microsoft.com/sug/v2.0/en-US'
$script:Assets = @{}
$script:MsrcRequestOptions = @{}

$PublicPath  = Join-Path $PSScriptRoot 'Public'
$PrivatePath = Join-Path $PSScriptRoot 'Private'

Get-ChildItem -Path $PrivatePath -Filter *.ps1 -ErrorAction SilentlyContinue | ForEach-Object { . $_.FullName }
Get-ChildItem -Path $PublicPath -Filter *.ps1 -ErrorAction SilentlyContinue | ForEach-Object { . $_.FullName }

# Export is controlled solely by FunctionsToExport in sqmCveCheck.psd1.
