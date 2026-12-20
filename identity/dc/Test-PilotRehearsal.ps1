#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Inspect','CheckOnly')][string]$Mode = 'Inspect',
    [string]$DefinitionBase64,
    [string]$ExpectedComputerSha256,
    [string]$ExpectedDomainSha256,
    [string]$ExpectedObjectBindingsSha256,
    [string]$ExpectedPreservationSha256
)

$ErrorActionPreference = 'Stop'

function Assert-LeafRehearsalContainer {
    param([object[]]$Children, [string]$ExpectedClass, [string]$ExpectedId)
    if ($Children.Count -ne 1 -or [string]$Children[0].ObjectClass -cne $ExpectedClass -or [string]$Children[0].ObjectGUID -ine $ExpectedId) { throw 'A pilot container contains missing, extra or different native objects.' }
}

if ($Mode -ceq 'CheckOnly') {
    $child = [pscustomobject]@{ ObjectClass = 'user'; ObjectGUID = 'NON_CREDENTIAL_OWNED_OBJECT' }
    Assert-LeafRehearsalContainer @($child) 'user' 'NON_CREDENTIAL_OWNED_OBJECT'
    foreach ($children in @(@(),@($child,$child),@([pscustomobject]@{ ObjectClass = 'group'; ObjectGUID = $child.ObjectGUID }),@([pscustomobject]@{ ObjectClass = 'user'; ObjectGUID = 'NON_CREDENTIAL_OTHER_OBJECT' }))) {
        $rejected = $false; try { Assert-LeafRehearsalContainer $children 'user' 'NON_CREDENTIAL_OWNED_OBJECT' } catch { $rejected = $true }
        if (-not $rejected) { throw 'A missing, extra or unowned rehearsal object escaped the container guard.' }
    }
    [pscustomobject]@{ OfflineChecksPassed = $true; ExactSingleObjectContainersRequired = $true; DirectoryOrCloudAccess = $false }
    return
}

try {
    foreach ($hash in @($ExpectedComputerSha256,$ExpectedDomainSha256,$ExpectedObjectBindingsSha256,$ExpectedPreservationSha256)) { if ($hash -cnotmatch '^[A-F0-9]{64}$') { throw 'Exact target and original preservation bindings are required.' } }
    $parsed = Read-LeafCanaryDefinition $DefinitionBase64
    $system = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if (-not $system.PartOfDomain -or $system.DomainRole -lt 4 -or (Get-LeafCanaryHash $env:COMPUTERNAME.Trim().ToLowerInvariant()) -cne $ExpectedComputerSha256 -or (Get-LeafCanaryHash $system.Domain.Trim().ToLowerInvariant()) -cne $ExpectedDomainSha256 -or (Get-LeafCanaryHash $parsed.Definition.domainName.Trim().ToLowerInvariant()) -cne $ExpectedDomainSha256) { throw 'The exact reviewed DC and domain were not verified.' }
    $null = Import-Module ActiveDirectory -ErrorAction Stop -WarningAction SilentlyContinue
    $domain = Get-ADDomain -Server localhost -ErrorAction Stop
    if ($domain.DistinguishedName -ine $parsed.DomainDn) { throw 'The original domain differs.' }
    $snapshot = Get-LeafCanaryNativeSnapshot $parsed.Definition $parsed.DomainDn ('LeafIT disabled pilot canary; definition=' + $parsed.Hash)
    if (-not $snapshot.User) { throw 'The owned existing canary is absent.' }
    $user = Get-ADUser -Server localhost -Identity $snapshot.User.id -Properties Description,DisplayName,EmailAddress,proxyAddresses,Company,adminCount,PrimaryGroupId,MemberOf,PasswordNeverExpires,pwdLastSet,userAccountControl,'mS-DS-ConsistencyGuid' -ErrorAction Stop
    if (-not $user.Enabled -or (Get-LeafEnablePreservationHash $user) -cne $ExpectedPreservationSha256) { throw 'The enabled user, native identity, password timestamp, addresses, anchor or policy changed.' }
    $snapshot.User.valid = $true
    if ((Get-LeafCanaryReadbackHash $snapshot) -cne $ExpectedObjectBindingsSha256) { throw 'The original object, SID or membership bindings changed.' }
    foreach ($pair in @(@('userOuName','user','User'),@('groupOuName','group','Group'))) {
        $ouDn = 'OU=' + $parsed.Definition.($pair[0]) + ',' + $parsed.DomainDn
        $children = @(Get-ADObject -Server localhost -SearchBase $ouDn -SearchScope Subtree -Filter * -ErrorAction Stop | Where-Object { $_.DistinguishedName -ine $ouDn })
        Assert-LeafRehearsalContainer $children $pair[1] $snapshot[$pair[2]].id
    }
    'LEAFIT_REHEARSAL_DIRECTORY=' + (@{ status = 'ExactEnabledSingleCanaryDirectoryVerified'; objectBindingsSha256 = $ExpectedObjectBindingsSha256; preservationSha256 = $ExpectedPreservationSha256; pilotUsers = 1; pilotGroups = 1; excludedPersonasPresent = $false; mutationRequests = 0 } | ConvertTo-Json -Compress)
} catch {
    'LEAFIT_REHEARSAL_DIRECTORY=' + (@{ status = 'Stopped'; errorType = $_.Exception.GetType().Name; errorLine = $_.InvocationInfo.ScriptLineNumber; mutationRequests = 0; rawErrorNotReturned = $true } | ConvertTo-Json -Compress)
    exit 1
}