<#!
.SYNOPSIS
    Export metadata-only gMSA inventory for gmsa-guard.

.DESCRIPTION
    Uses the ActiveDirectory PowerShell module to export account metadata and
    password-retrieval principals. This script intentionally does not call
    Get-ADServiceAccount -Properties msDS-ManagedPassword, does not read a KDS
    root key, and does not access NTDS.DIT or any password-derived value.

    Run only on an authorized administrative workstation and handle the output
    as sensitive directory metadata.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutputPath,

    [string]$Server
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$common = @{
    Filter     = 'ObjectClass -eq "msDS-GroupManagedServiceAccount"'
    Properties = @(
        'Enabled',
        'Description',
        'DistinguishedName',
        'SamAccountName',
        'ServicePrincipalNames',
        'PrincipalsAllowedToRetrieveManagedPassword',
        'msDS-ManagedPasswordInterval'
    )
}
if ($Server) { $common.Server = $Server }

$accounts = Get-ADServiceAccount @common | ForEach-Object {
    $principals = @($_.PrincipalsAllowedToRetrieveManagedPassword) | ForEach-Object {
        [ordered]@{
            name = if ($_.SamAccountName) { $_.SamAccountName } elseif ($_.Name) { $_.Name } else { [string]$_ }
            type = if ($_.ObjectClass) { $_.ObjectClass } else { 'directory-principal' }
        }
    }

    [ordered]@{
        sam_account_name       = $_.SamAccountName
        distinguished_name     = $_.DistinguishedName
        enabled                = [bool]$_.Enabled
        description            = $_.Description
        service_principal_names = @($_.ServicePrincipalNames)
        principals_allowed     = @($principals)
        password_rotation_days = if ($null -ne $_.'msDS-ManagedPasswordInterval') { [int]$_.'msDS-ManagedPasswordInterval' } else { $null }
        owner                  = $null
        collection_note        = 'Metadata-only export; no password, KDS root key, NTDS.DIT, or password-derived material collected.'
    }
}

$domainArgs = @{}
if ($Server) { $domainArgs.Server = $Server }
$document = [ordered]@{
    domain = (Get-ADDomain @domainArgs).DNSRoot
    generated_from = 'authorized-ActiveDirectory-PowerShell-metadata-export'
    collection_notes = 'Metadata-only export. Review and protect according to directory metadata handling policy.'
    accounts = @($accounts)
}

$document | ConvertTo-Json -Depth 8 | Set-Content -Path $OutputPath -Encoding UTF8
Write-Host "Wrote metadata-only gMSA inventory to $OutputPath"
