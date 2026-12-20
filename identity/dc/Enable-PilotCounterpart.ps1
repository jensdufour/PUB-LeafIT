#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Preview','Apply','Verify','CheckOnly')][string]$Mode = 'Preview',
    [string]$DefinitionBase64,
    [string]$ApprovalBase64,
    [string]$ExpectedComputerSha256,
    [string]$ExpectedDomainSha256,
    [string]$ExpectedCreationSourceSha256,
    [string]$ExpectedEnableSourceSha256,
    [string]$ExpectedObjectBindingsSha256,
    [string]$ExpectedPreservationSha256
)

$ErrorActionPreference = 'Stop'

function Get-LeafEnableHash {
    param([string]$Text)
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-','') }
    finally { $algorithm.Dispose() }
}

function Get-LeafEnablePreservationHash {
    param($User)
    if ($User.ObjectGUID -isnot [guid] -or $User.SID -isnot [Security.Principal.SecurityIdentifier] -or $User.Enabled -isnot [bool] -or [long]$User.pwdLastSet -le 0 -or $User.PasswordNeverExpires -or $User.adminCount -eq 1 -or $User.PrimaryGroupId -ne 513 -or ($null -ne $User.'mS-DS-ConsistencyGuid' -and @($User.'mS-DS-ConsistencyGuid').Count -gt 0)) { throw 'The exact unprivileged native user/password-policy/anchor state is required.' }
    if (([int]$User.userAccountControl -band 2) -ne $(if ($User.Enabled) { 0 } else { 2 })) { throw 'Native enablement and account-control metadata disagree.' }
    $value = [ordered]@{}
    foreach ($field in @('Name','SamAccountName','UserPrincipalName','DisplayName','GivenName','Surname','Company','EmailAddress','DistinguishedName','Description')) { $value[$field] = [string]$User.$field }
    $value.ObjectGuid = $User.ObjectGUID.ToString('D')
    $value.Sid = [string]$User.SID.Value
    $value.ProxyAddresses = @($User.proxyAddresses | Sort-Object -CaseSensitive)
    $value.MemberOf = @($User.MemberOf | Sort-Object -CaseSensitive)
    $value.PasswordLastSet = [long]$User.pwdLastSet
    $value.PasswordNeverExpires = [bool]$User.PasswordNeverExpires
    $value.AdminCount = $User.adminCount
    $value.PrimaryGroupId = [int]$User.PrimaryGroupId
    $value.OtherAccountControlFlags = [int]$User.userAccountControl -band (-bnot 2)
    return Get-LeafEnableHash ($value | ConvertTo-Json -Depth 5 -Compress)
}

function Invoke-LeafEnableOperation {
    param([string]$OperationMode, $State, [scriptblock]$Read, [scriptblock]$Write, [scriptblock]$Save, [scriptblock]$Check)
    $snapshot = & $Read
    if ($snapshot.objectBindingsSha256 -cne $State.objectBindingsSha256 -or $snapshot.preservationSha256 -cne $State.preservationSha256) { throw 'The exact native objects, password timestamp, attributes or memberships changed.' }
    if ($State.phase -ceq 'SubmissionPending') { throw 'An uncertain enablement must be inspected without replay.' }
    if ($snapshot.enabled) {
        if ($State.phase -cne 'Complete') { throw 'An enabled user without this completed enablement journal cannot be adopted.' }
        return @{ status = 'NoChange'; enabled = $true; mutationRequests = 0; objectBindingsSha256 = $snapshot.objectBindingsSha256; preservationSha256 = $snapshot.preservationSha256 }
    }
    if ($State.phase -cne 'Prepared') { throw 'A previously enabled user became disabled; no implicit re-enable is allowed.' }
    if ($OperationMode -cne 'Apply') { if ($OperationMode -ceq 'Verify') { throw 'The approved enablement is not complete.' }; return @{ status = 'Preview'; enabled = $false; proposedOperations = 1; mutationRequests = 0; objectBindingsSha256 = $snapshot.objectBindingsSha256; preservationSha256 = $snapshot.preservationSha256 } }
    $null = & $Check
    $snapshot = & $Read
    if ($snapshot.enabled -or $snapshot.objectBindingsSha256 -cne $State.objectBindingsSha256 -or $snapshot.preservationSha256 -cne $State.preservationSha256) { throw 'The enable-only target changed before submission.' }
    $State.phase = 'SubmissionPending'
    $null = & $Save $State
    $null = & $Check
    $null = & $Write
    $snapshot = & $Read
    if (-not $snapshot.enabled -or $snapshot.objectBindingsSha256 -cne $State.objectBindingsSha256 -or $snapshot.preservationSha256 -cne $State.preservationSha256) { throw 'The enabled user did not pass exact preservation readback; retain pending intent.' }
    $State.phase = 'Complete'
    $null = & $Save $State
    return @{ status = 'EnabledExistingCanary'; enabled = $true; mutationRequests = 1; objectBindingsSha256 = $snapshot.objectBindingsSha256; preservationSha256 = $snapshot.preservationSha256 }
}

if ($Mode -ceq 'CheckOnly') {
    $binding = Get-LeafEnableHash 'NON_CREDENTIAL_ENABLE_BINDING'
    $fixture = @{ enabled = $false; drift = $false; writes = 0; saves = 0; revoked = $false; fail = $false }
    $state = @{ phase = 'Prepared'; objectBindingsSha256 = $binding; preservationSha256 = $binding }
    $read = { return @{ enabled = $fixture.enabled; objectBindingsSha256 = $binding; preservationSha256 = if ($fixture.drift) { 'NON_CREDENTIAL_DRIFT' } else { $binding } } }
    $write = { $fixture.writes++; if ($fixture.fail) { throw 'NON_CREDENTIAL_UNKNOWN_ENABLEMENT' }; $fixture.enabled = $true }
    $save = { param($Value) $fixture.saves++; if ($fixture.revokeAtSave) { $fixture.revoked = $true } }
    $check = { if ($fixture.revoked) { throw 'NON_CREDENTIAL_REVOKED' } }
    $preview = Invoke-LeafEnableOperation 'Preview' $state $read $write $save $check
    if ($preview.proposedOperations -ne 1 -or $fixture.writes -ne 0 -or $fixture.saves -ne 0) { throw 'Enablement preview mutated state.' }
    $applied = Invoke-LeafEnableOperation 'Apply' $state $read $write $save $check
    $repeat = Invoke-LeafEnableOperation 'Apply' $state $read $write $save $check
    if ($applied.mutationRequests -ne 1 -or $repeat.status -cne 'NoChange' -or $repeat.mutationRequests -ne 0 -or $fixture.writes -ne 1) { throw 'Enablement or its zero-write repeat failed.' }
    foreach ($kind in @('Drift','Revoked','RevokedAfterIntent','UnknownWrite','UnownedEnabled')) {
        $state.phase = 'Prepared'; $fixture.enabled = $kind -ceq 'UnownedEnabled'; $fixture.drift = $kind -ceq 'Drift'; $fixture.revoked = $kind -ceq 'Revoked'; $fixture.revokeAtSave = $kind -ceq 'RevokedAfterIntent'; $fixture.fail = $kind -ceq 'UnknownWrite'
        $writes = $fixture.writes; $rejected = $false
        try { $null = Invoke-LeafEnableOperation 'Apply' $state $read $write $save $check } catch { $rejected = $true }
        if (-not $rejected -or ($kind -cne 'UnknownWrite' -and $fixture.writes -ne $writes)) { throw 'An unreviewed enablement write was accepted.' }
        if ($kind -cin @('UnknownWrite','RevokedAfterIntent')) { $attempts = $fixture.writes; try { $null = Invoke-LeafEnableOperation 'Apply' $state $read $write $save $check } catch { }; if ($state.phase -cne 'SubmissionPending' -or $fixture.writes -ne $attempts) { throw 'An uncertain enablement was replayed.' } }
    }
    $user = [pscustomobject]@{ ObjectGUID = [guid]::NewGuid(); SID = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-101-202-303-1001'); Enabled = $false; userAccountControl = 514; pwdLastSet = [long]123; PasswordNeverExpires = $false; adminCount = $null; PrimaryGroupId = 513; 'mS-DS-ConsistencyGuid' = $null; proxyAddresses = @('SMTP:pilot@example.invalid'); MemberOf = @('CN=NON-CREDENTIAL-GROUP'); Name = 'BabakS' }
    $before = Get-LeafEnablePreservationHash $user
    $user.Enabled = $true; $user.userAccountControl = 512
    if ((Get-LeafEnablePreservationHash $user) -cne $before) { throw 'The allowed account-disable bit transition changed preservation metadata.' }
    $user.pwdLastSet++
    if ((Get-LeafEnablePreservationHash $user) -ceq $before) { throw 'A changed password-set timestamp escaped preservation checks.' }
    [pscustomobject]@{ OfflineChecksPassed = $true; OneEnableOnlyWriteAndNoChangeRepeatVerified = $true; OnlyAccountDisableBitExcludedFromPreservation = $true; RevocationDriftUnownedAndPendingWritesBlocked = $true; DirectoryOrCloudAccess = $false }
    return
}

$lock = $null
try {
    foreach ($hash in @($ExpectedComputerSha256,$ExpectedDomainSha256,$ExpectedCreationSourceSha256,$ExpectedEnableSourceSha256,$ExpectedObjectBindingsSha256)) { if ($hash -cnotmatch '^[A-F0-9]{64}$') { throw 'Exact reviewed source, native object and target hashes are required.' } }
    if ((Get-LeafEnableHash ([IO.File]::ReadAllText($PSCommandPath).Replace("`r`n","`n"))) -cne $ExpectedEnableSourceSha256) { throw 'The exact enable-only source text was not preserved.' }
    $parsed = Read-LeafCanaryDefinition $DefinitionBase64
    $system = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if (-not $system.PartOfDomain -or $system.DomainRole -lt 4 -or (Get-LeafEnableHash $env:COMPUTERNAME.Trim().ToLowerInvariant()) -cne $ExpectedComputerSha256 -or (Get-LeafEnableHash $system.Domain.Trim().ToLowerInvariant()) -cne $ExpectedDomainSha256) { throw 'The exact reviewed DC target was not verified.' }
    $null = Import-Module ActiveDirectory -ErrorAction Stop -WarningAction SilentlyContinue
    $domain = Get-ADDomain -Server localhost -ErrorAction Stop
    $controller = Get-ADDomainController -Server localhost -Identity $env:COMPUTERNAME -ErrorAction Stop
    if ($domain.DistinguishedName -ine $parsed.DomainDn -or $controller.IsReadOnly) { throw 'The exact writable domain target was not verified.' }
    $root = Get-LeafCanaryJournalRoot
    $lockPath = Join-Path $root 'canary.lock'
    if ([IO.File]::Exists($lockPath)) { $lock = [IO.File]::Open($lockPath,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None) }
    elseif ($Mode -ceq 'Apply' -or ($Mode -ceq 'Preview' -and [string]::IsNullOrWhiteSpace($ExpectedPreservationSha256))) { throw 'The existing owned creation lock is required for this operation.' }
    $creationPath = Join-Path $root ($parsed.Hash + '.json')
    $enablePath = Join-Path $root ($parsed.Hash + '-enable.json')
    foreach ($path in @($creationPath,$enablePath)) { if ([IO.File]::Exists($path) -and ((Get-Item -LiteralPath $path -Force).Length -gt 16384 -or ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint))) { throw 'A native journal is oversized or a reparse point.' } }
    $creation = if ([IO.File]::Exists($creationPath)) { [IO.File]::ReadAllText($creationPath) | ConvertFrom-Json -ErrorAction Stop } else { $null }
    $creationRequired = $Mode -ceq 'Apply' -or ($Mode -ceq 'Preview' -and [string]::IsNullOrWhiteSpace($ExpectedPreservationSha256))
    if ($creationRequired -and (-not $creation -or $creation.phase -cne 'Complete' -or $creation.pendingOperation -or $creation.definitionSha256 -cne $parsed.Hash -or $creation.sourceSha256 -cne $ExpectedCreationSourceSha256 -or $creation.computerSha256 -cne $ExpectedComputerSha256 -or $creation.domainSha256 -cne $ExpectedDomainSha256 -or @($creation.ids.PSObject.Properties).Count -ne 5)) { throw 'The original complete owned creation journal is required; no adoption or creation is permitted.' }
    $marker = 'LeafIT disabled pilot canary; definition=' + $parsed.Hash
    $enableState = if ([IO.File]::Exists($enablePath)) { [IO.File]::ReadAllText($enablePath) | ConvertFrom-Json -ErrorAction Stop } else { $null }
    $state = @{ schemaVersion = 1; phase = 'Prepared'; definitionSha256 = $parsed.Hash; sourceSha256 = $ExpectedEnableSourceSha256; computerSha256 = $ExpectedComputerSha256; domainSha256 = $ExpectedDomainSha256; objectBindingsSha256 = $ExpectedObjectBindingsSha256; preservationSha256 = $ExpectedPreservationSha256 }
    if ($enableState) { foreach ($field in @('schemaVersion','definitionSha256','sourceSha256','computerSha256','domainSha256','objectBindingsSha256')) { if ($enableState.$field -cne $state[$field]) { throw 'The enable-only journal is bound to different inputs.' } }; $state.phase = [string]$enableState.phase; $state.preservationSha256 = [string]$enableState.preservationSha256 }
    $approval = if ($ApprovalBase64) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($ApprovalBase64)) | ConvertFrom-Json -ErrorAction Stop } else { $null }
    $check = {
        if (-not $approval -or $approval.executionApproved -isnot [bool] -or -not $approval.executionApproved -or $approval.scope -cne 'EnableExistingBabakSAdOnly' -or $approval.approvalLifetime -cne 'UntilRevoked' -or $approval.definitionSha256 -cne $parsed.Hash -or $approval.enableGuestSha256 -cne $ExpectedEnableSourceSha256 -or $approval.creationGuestSha256 -cne $ExpectedCreationSourceSha256 -or $approval.computerSha256 -cne $ExpectedComputerSha256 -or $approval.domainSha256 -cne $ExpectedDomainSha256 -or $approval.objectBindingsSha256 -cne $ExpectedObjectBindingsSha256 -or $approval.preservationSha256 -cne $state.preservationSha256) { throw 'Exact standing approval for only this existing-account enablement is required.' }
    }
    $read = {
        $snapshot = Get-LeafCanaryNativeSnapshot $parsed.Definition $parsed.DomainDn $marker
        if (-not $snapshot.User) { throw 'The existing native user is missing.' }
        $user = Get-ADUser -Server localhost -Identity $snapshot.User.id -Properties Description,DisplayName,EmailAddress,proxyAddresses,Company,adminCount,PrimaryGroupId,MemberOf,PasswordNeverExpires,pwdLastSet,userAccountControl,'mS-DS-ConsistencyGuid' -ErrorAction Stop
        $preservation = Get-LeafEnablePreservationHash $user
        if ($user.Enabled) { if ($preservation -cne $state.preservationSha256) { throw 'The enabled user differs from its exact disabled baseline.' }; $snapshot.User.valid = $true }
        elseif (-not $snapshot.User.valid) { throw 'The disabled native user differs from the original reviewed definition.' }
        if ($creation) { foreach ($step in @('UserOu','GroupOu','Group','User','Membership')) { if ([string]$snapshot[$step].id -cne [string]$creation.ids.$step) { throw 'An original native object or membership binding changed.' } } }
        $objectHash = Get-LeafCanaryReadbackHash $snapshot
        if ($objectHash -cne $ExpectedObjectBindingsSha256) { throw 'The original native object/SID/membership fingerprint changed.' }
        return @{ enabled = [bool]$user.Enabled; objectBindingsSha256 = $objectHash; preservationSha256 = $preservation; nativeGuid = $user.ObjectGUID }
    }
    $initial = & $read
    if ([string]::IsNullOrWhiteSpace($state.preservationSha256)) { if ($initial.enabled) { throw 'An already-enabled account needs its original preservation baseline.' }; $state.preservationSha256 = $initial.preservationSha256 }
    if ($Mode -ceq 'Verify') { if (-not $initial.enabled -or $initial.preservationSha256 -cne $state.preservationSha256) { throw 'The exact enabled readback is not established.' }; $result = @{ status = 'NoChange'; enabled = $true; mutationRequests = 0; objectBindingsSha256 = $initial.objectBindingsSha256; preservationSha256 = $initial.preservationSha256 } }
    else {
        $write = { $native = & $read; if ($native.enabled -or $native.preservationSha256 -cne $state.preservationSha256 -or $native.objectBindingsSha256 -cne $state.objectBindingsSha256) { throw 'The enable-only target drifted after intent; retain the pending marker.' }; $null = Enable-ADAccount -Server localhost -Identity $native.nativeGuid -ErrorAction Stop }
        $save = { param($Value) Save-LeafCanaryJournal $Value $enablePath }
        $result = Invoke-LeafEnableOperation $Mode $state $read $write $save $check
    }
    'LEAFIT_ENABLE_RESULT=' + ($result | ConvertTo-Json -Compress)
} catch {
    'LEAFIT_ENABLE_RESULT=' + (@{ status = 'Stopped'; errorType = $_.Exception.GetType().Name; errorLine = $_.InvocationInfo.ScriptLineNumber; directoryChangesMayHaveOccurred = $Mode -ceq 'Apply'; passwordReadOrWritten = $false } | ConvertTo-Json -Compress)
    exit 1
} finally { if ($lock) { $lock.Dispose() }; $ApprovalBase64 = $null }