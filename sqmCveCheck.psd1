<#
	===========================================================================
	 Module Manifest
	-------------------------------------------------------------------------
	 Module Name: sqmCveCheck
	===========================================================================
#>

@{
	RootModule			   = 'sqmCveCheck.psm1'
	ModuleVersion		   = '0.4.0.0'
	GUID				   = '9d0f2f0a-6c0e-4f55-9b0c-3b3a1d1a7c21'
	Author				   = 'Uwe Janke'
	CompanyName		       = 'dtcSoftware'
	Copyright			   = '(c) 2026 Uwe Janke. MIT License. Derived from sqlserver-CVE-report, (c) 2026 Louis Tochon, MIT License, found a similar project.'
	Description		       = 'Judges which SQL Server instances are affected by the CVEs of a Patch Tuesday, for landscapes without internet access: Get-sqmCveData downloads the fixed builds from the Microsoft Security Update Guide into CSV files, Get-sqmSqlInventory reads the installed builds, Test-sqmCveExposure compares both offline.'
	PowerShellVersion	   = '5.1'
	CompatiblePSEditions   = @('Desktop', 'Core')

	FunctionsToExport	   = @(
		'Get-sqmCveData'
		'Get-sqmSqlInventory'
		'Test-sqmCveExposure'
	)
	CmdletsToExport	       = @()
	VariablesToExport	   = @()
	AliasesToExport	       = @()

	PrivateData		       = @{
		PSData = @{
			Tags	   = @('SQLServer', 'CVE', 'Security', 'MSRC', 'PatchTuesday', 'Offline')
			LicenseUri = 'https://github.com/JankeUwe/sqmCveCheck/blob/main/LICENSE'
			ProjectUri = 'https://github.com/JankeUwe/sqmCveCheck'
		}
	}
}
