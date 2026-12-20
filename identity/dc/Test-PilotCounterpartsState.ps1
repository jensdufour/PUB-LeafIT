#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Inspect','CheckOnly')][string]$Mode = 'Inspect',
    [string]$DefinitionBase64,
    [string]$ExpectedDefinitionSha256,
    [string]$ExpectedComputerSha256,
    [string]$ExpectedDomainSha256,
    [string]$ExpectedSubmittedSourceSha256
)

$ErrorActionPreference = 'Stop'

function Get-LeafPairStateHash {
    param([string]$Text)
    $hash = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-','') } finally { $hash.Dispose() }
}

if ($Mode -ceq 'CheckOnly') {
    $containers = @(@{ name = 'Users'; ids = @('NON_CREDENTIAL_FIRST','NON_CREDENTIAL_SECOND') },@{ name = 'Groups'; ids = @('NON_CREDENTIAL_GROUP') })
    if (@($containers[0].ids).Count -ne 2 -or @($containers[1].ids).Count -ne 1) { throw 'Explicit owned-object sets did not preserve their cardinality.' }
    [pscustomobject]@{ OfflineChecksPassed = $true; ExplicitObjectSetsRetainCardinality = $true; DirectoryOrCredentialAccess = $false }
    return
}

try {
    foreach ($hash in @($ExpectedDefinitionSha256,$ExpectedComputerSha256,$ExpectedDomainSha256,$ExpectedSubmittedSourceSha256)) { if ($hash -cnotmatch '^[A-F0-9]{64}$') { throw 'Exact original submitted source/definition/DC/domain bindings are required.' } }
    if (-not $DefinitionBase64 -or $DefinitionBase64.Length -gt 65536) { throw 'A bounded original pair definition is required.' }
    $text = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($DefinitionBase64))
    if ((Get-LeafPairStateHash $text) -cne $ExpectedDefinitionSha256) { throw 'The exact original pair definition differs.' }
    $definition = $text | ConvertFrom-Json -ErrorAction Stop
    $first = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($definition.OriginalCanaryDefinitionBase64)) | ConvertFrom-Json -ErrorAction Stop
    $system = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if (-not $system.PartOfDomain -or $system.DomainRole -lt 4 -or (Get-LeafPairStateHash $env:COMPUTERNAME.ToLowerInvariant()) -cne $ExpectedComputerSha256 -or (Get-LeafPairStateHash $system.Domain.ToLowerInvariant()) -cne $ExpectedDomainSha256) { throw 'The exact reviewed writable DC/domain differs.' }
    $null = Import-Module ActiveDirectory -ErrorAction Stop -WarningAction SilentlyContinue
    $root = Get-LeafPairPendingJournalRoot
    $statePath = Join-Path $root ($ExpectedDefinitionSha256 + '.json')
    if (-not [IO.File]::Exists($statePath) -or (Get-Item -LiteralPath $statePath -Force).Length -gt 32768 -or ((Get-Item -LiteralPath $statePath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'The exact original native pair pending journal is required.' }
    $state = [IO.File]::ReadAllText($statePath) | ConvertFrom-Json -ErrorAction Stop
    if ($state.definitionSha256 -cne $ExpectedDefinitionSha256 -or $state.sourceSha256 -cne $ExpectedSubmittedSourceSha256) { throw 'The retained native pair journal source/definition differs.' }
    $domain = Get-ADDomain -Server localhost -ErrorAction Stop
    $rows = @(foreach ($alias in @('BabakS','AndreL')) {
        $users = @(Get-ADUser -Server localhost -LDAPFilter ('(sAMAccountName=' + $alias + ')') -Properties Description,DisplayName,GivenName,Surname,Company,EmailAddress,proxyAddresses,MemberOf,pwdLastSet,adminCount,PrimaryGroupId,PasswordNeverExpires,'mS-DS-ConsistencyGuid',whenCreated -ErrorAction Stop)
        if ($users.Count -gt 1) { throw 'A selected AD alias is ambiguous.' }
        if (-not $users.Count) { @{ logicalAlias = $alias; exists = $false }; continue }
        $user = $users[0]
        $expected = if ($alias -ceq 'BabakS') { $first.user } else { $definition.SecondUser }
        $marker = if ($alias -ceq 'BabakS') { 'LeafIT disabled pilot canary; definition=' + (Get-LeafPairStateHash ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($definition.OriginalCanaryDefinitionBase64)))) } else { 'LeafIT pilot AD counterpart; alias=AndreL; definition=' + $ExpectedDefinitionSha256 }
        $attributesEqual = $true
        foreach ($field in @('Name','SamAccountName','UserPrincipalName','DisplayName','GivenName','Surname','Company','EmailAddress')) { if ([string]$user.$field -cne [string]$expected.$field) { $attributesEqual = $false } }
        @{ logicalAlias = $alias; exists = $true; enabled = [bool]$user.Enabled; expectedOwnershipMarkerMatches = [string]$user.Description -ceq $marker; exactIdentityFieldsMatch = $attributesEqual; exactFullAddressSetMatches = @($user.proxyAddresses).Count -eq @($expected.OtherAttributes.proxyAddresses).Count -and @(Compare-Object @($expected.OtherAttributes.proxyAddresses) @($user.proxyAddresses) -CaseSensitive).Count -eq 0; expectedPilotPathMatches = $user.DistinguishedName -ieq ('CN=' + $alias + ',' + $expected.Path); unprivilegedNormalPolicy = $user.adminCount -ne 1 -and $user.PrimaryGroupId -eq 513 -and -not $user.PasswordNeverExpires; consistencyGuidUnset = $null -eq $user.'mS-DS-ConsistencyGuid' -or @($user.'mS-DS-ConsistencyGuid').Count -eq 0; nativeObjectGuidSha256 = Get-LeafPairStateHash $user.ObjectGUID.ToString('D').ToLowerInvariant(); nativeSidSha256 = Get-LeafPairStateHash ([string]$user.SID.Value); passwordSetTimestampPresent = [long]$user.pwdLastSet -gt 0; originalFirstPasswordTimestampChanged = $alias -ceq 'BabakS' -and [long]$user.pwdLastSet -ne [long]$state.originalFirstPasswordSet; directGroupCount = @($user.MemberOf).Count; createdAfterPendingIntent = [DateTimeOffset]$user.whenCreated.ToUniversalTime() -ge [DateTimeOffset](Get-Item -LiteralPath $statePath -Force).LastWriteTimeUtc }
    })
    $groupDn = 'CN=' + $first.securityGroupName + ',OU=' + $first.groupOuName + ',' + $domain.DistinguishedName
    $group = Get-ADGroup -Server localhost -Identity $groupDn -Properties Members -ErrorAction Stop
    'LEAFIT_PAIR_STATE=' + (@{ status = 'ReadOnlyExactPairPendingState'; checkedUtc = [DateTimeOffset]::UtcNow.ToString('o'); nativePhase = $state.phase; pendingOperation = $state.pendingOperation; completedOperations = @($state.completedOperations); secondIdAlreadyRecorded = -not [string]::IsNullOrWhiteSpace([string]$state.secondId); nativeJournalLastWriteUtc = (Get-Item -LiteralPath $statePath -Force).LastWriteTimeUtc.ToString('o'); selectedUsers = $rows; pilotGroupMemberCount = @($group.Members).Count; directoryWrites = 0; passwordValueReadOrReturned = $false } | ConvertTo-Json -Depth 6 -Compress)
} catch {
    'LEAFIT_PAIR_STATE=' + (@{ status = 'Stopped'; errorType = $_.Exception.GetType().Name; errorLine = $_.InvocationInfo.ScriptLineNumber; directoryWrites = 0; rawErrorOrSecretReturned = $false } | ConvertTo-Json -Compress)
    exit 1
}