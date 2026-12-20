#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Preview','Apply','Verify','ReconcileReadback','CheckOnly')][string]$Mode = 'Preview',
    [string]$DefinitionBase64,
    [string]$ApprovalBase64,
    [string]$ExpectedComputerSha256,
    [string]$ExpectedDomainSha256,
    [string]$ExpectedSourceSha256,
    [string]$ExpectedOriginalSourceSha256,
    [string]$ExpectedSecondGuidSha256,
    [string]$ExpectedSecondSidSha256,
    [string]$InvocationId,
    [string]$CanaryPassword
)

$ErrorActionPreference = 'Stop'

function Read-LeafPairDefinition {
    param([string]$Encoded)
    if (-not $Encoded -or $Encoded.Length -gt 65536) { throw 'A bounded exact two-persona definition is required.' }
    $text = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Encoded))
    $definition = $text | ConvertFrom-Json -ErrorAction Stop
    $fields = @('schemaVersion','OriginalCanaryDefinitionBase64','SecondUser','OriginalPreservationSha256','PeerComputerName','PeerComputerSha256')
    if (@($definition.PSObject.Properties.Name).Count -ne $fields.Count -or @($definition.PSObject.Properties.Name | Where-Object { $_ -cnotin $fields }).Count -or $definition.schemaVersion -ne 1 -or $definition.OriginalPreservationSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'The exact two-user definition schema differs.' }
    $first = Read-LeafCanaryDefinition ([string]$definition.OriginalCanaryDefinitionBase64)
    if ($definition.PeerComputerName -cnotmatch '^[A-Za-z0-9][A-Za-z0-9-]{0,14}$' -or $definition.PeerComputerSha256 -cnotmatch '^[A-F0-9]{64}$' -or (Get-LeafCanaryHash $definition.PeerComputerName.ToLowerInvariant()) -cne $definition.PeerComputerSha256) { throw 'The exact already-reviewed peer DC binding is required.' }
    $second = $definition.SecondUser
    $userFields = @('Name','SamAccountName','UserPrincipalName','DisplayName','GivenName','Surname','Company','EmailAddress','Path','OtherAttributes')
    if (@($second.PSObject.Properties.Name).Count -ne $userFields.Count -or @($second.PSObject.Properties.Name | Where-Object { $_ -cnotin $userFields }).Count -or $second.Name -cne 'AndreL' -or $second.SamAccountName -cne 'AndreL' -or $second.Path -cne $first.Definition.user.Path) { throw 'Only AndreL in the original isolated pilot user OU is permitted.' }
    foreach ($field in @('UserPrincipalName','DisplayName','GivenName','Surname','Company','EmailAddress','Path')) { if ($second.$field -isnot [string] -or $second.$field.Length -gt 1024 -or $second.$field -match '[\x00-\x1f]') { throw 'A second-persona identity field is malformed.' } }
    if ($second.UserPrincipalName -notmatch '^[^\s@]+@[^\s@]+\.[^\s@]+$' -or $second.EmailAddress -ine $second.UserPrincipalName -or $second.UserPrincipalName -ieq $first.Definition.user.UserPrincipalName -or ([string]$second.UserPrincipalName -split '@')[1] -ine ([string]$first.Definition.user.UserPrincipalName -split '@')[1]) { throw 'The exact distinct second-persona verified sign-in address is required.' }
    $addresses = @($second.OtherAttributes.proxyAddresses)
    if (@($second.OtherAttributes.PSObject.Properties.Name).Count -ne 1 -or $second.OtherAttributes.PSObject.Properties.Name -cne 'proxyAddresses' -or -not $addresses.Count -or $addresses.Count -gt 100 -or @($addresses | Where-Object { $_ -isnot [string] -or $_ -notmatch '^[A-Za-z0-9]+:[^\r\n]+$' }).Count -or @($addresses | Where-Object { $_ -cmatch '^SMTP:' }).Count -ne 1 -or ('SMTP:' + $second.EmailAddress) -cnotin $addresses -or @($addresses | Sort-Object -Unique).Count -ne $addresses.Count) { throw 'The complete second-persona unique primary/address set is invalid.' }
    return @{ Definition = $definition; First = $first; Hash = Get-LeafCanaryHash $text }
}

function Invoke-LeafPairStep {
    param([string]$Step, $State, [scriptblock]$Check, [scriptblock]$Write, [scriptblock]$Readback, [scriptblock]$Save)
    if ($State.pendingOperation) { throw 'An uncertain pair operation must be read back without replay.' }
    $null = & $Check
    if ($Step -cin @($State.completedOperations)) { $null = & $Readback; return @{ status = 'NoChange'; writes = 0 } }
    $State.pendingOperation = $Step; $null = & $Save $State
    $null = & $Check
    $null = & $Write
    $observed = & $Readback
    $State.completedOperations = @($State.completedOperations) + @($Step); $State.pendingOperation = ''
    $null = & $Save $State
    return @{ status = 'PairOperationVerified'; writes = 1; readback = $observed }
}

function Get-LeafPairFirstPreservationHash {
    param($User, [long]$OriginalPasswordSet)
    $copy = [ordered]@{}
    foreach ($field in @('Name','SamAccountName','UserPrincipalName','DisplayName','GivenName','Surname','Company','EmailAddress','DistinguishedName','Description','ObjectGUID','SID','proxyAddresses','MemberOf','pwdLastSet','PasswordNeverExpires','adminCount','PrimaryGroupId','userAccountControl','Enabled','mS-DS-ConsistencyGuid')) { $copy[$field] = $User.$field }
    $copy.pwdLastSet = $OriginalPasswordSet
    return Get-LeafEnablePreservationHash ([pscustomobject]$copy)
}

function Test-LeafPairCredential {
    param([string]$Server, [string]$Account, [string]$Password)
    $null = Add-Type -AssemblyName System.DirectoryServices.AccountManagement -ErrorAction Stop
    $options = [DirectoryServices.AccountManagement.ContextOptions]::Negotiate -bor [DirectoryServices.AccountManagement.ContextOptions]::Signing -bor [DirectoryServices.AccountManagement.ContextOptions]::Sealing
    $context = [DirectoryServices.AccountManagement.PrincipalContext]::new([DirectoryServices.AccountManagement.ContextType]::Domain,$Server,$null,$options)
    try { return $context.ValidateCredentials($Account,$Password,$options) } finally { $context.Dispose() }
}

if ($Mode -ceq 'CheckOnly') {
    $containerFixture = @(@{ name = 'Users'; kind = 'user'; ids = @('NON_CREDENTIAL_FIRST','NON_CREDENTIAL_SECOND') },@{ name = 'Groups'; kind = 'group'; ids = @('NON_CREDENTIAL_GROUP') })
    if (@($containerFixture[0].ids).Count -ne 2 -or @($containerFixture[1].ids).Count -ne 1) { throw 'The explicit pair OU ID sets lost cardinality.' }
    $state = @{ pendingOperation = ''; completedOperations = @() }
    $script:leafPairFixtureWrites = 0
    $write = { $script:leafPairFixtureWrites++ }; $check = { }; $read = { @{ valid = $true } }; $save = { param($Value) }
    $first = Invoke-LeafPairStep 'CreateAndreL' $state $check $write $read $save
    $repeat = Invoke-LeafPairStep 'CreateAndreL' $state $check $write $read $save
    if ($first.writes -ne 1 -or $repeat.writes -ne 0 -or $script:leafPairFixtureWrites -ne 1) { throw 'The pair lifecycle repeated a native write.' }
    $uncertain = @{ pendingOperation = ''; completedOperations = @() }
    try { $null = Invoke-LeafPairStep 'CreateAndreL' $uncertain $check { throw 'NON_CREDENTIAL_UNKNOWN_SUBMISSION' } $read $save } catch { }
    $rejected = $false; try { $null = Invoke-LeafPairStep 'CreateAndreL' $uncertain $check $write $read $save } catch { $rejected = $true }
    if (-not $rejected -or $uncertain.pendingOperation -cne 'CreateAndreL' -or $script:leafPairFixtureWrites -ne 1) { throw 'The pair lifecycle replayed an uncertain write.' }
    [pscustomobject]@{ OfflineChecksPassed = $true; PairKnownProgressAndUncertaintyGuardsVerified = $true; PasswordOrDirectoryAccess = $false }
    return
}

$lock = $null; $securePassword = $null
try {
    foreach ($hash in @($ExpectedComputerSha256,$ExpectedDomainSha256,$ExpectedSourceSha256)) { if ($hash -cnotmatch '^[A-F0-9]{64}$') { throw 'Exact reviewed DC, domain and source digests are required.' } }
    if ((Get-LeafCanaryHash ([IO.File]::ReadAllText($PSCommandPath).Replace("`r`n","`n"))) -cne $ExpectedSourceSha256) { throw 'The exact protected guest source differs.' }
    $parsed = Read-LeafPairDefinition $DefinitionBase64
    $first = $parsed.First
    $definition = $parsed.Definition
    $system = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if (-not $system.PartOfDomain -or $system.DomainRole -lt 4 -or (Get-LeafCanaryHash $env:COMPUTERNAME.Trim().ToLowerInvariant()) -cne $ExpectedComputerSha256 -or (Get-LeafCanaryHash $system.Domain.Trim().ToLowerInvariant()) -cne $ExpectedDomainSha256) { throw 'The exact writable DC/domain target was not verified.' }
    $null = Import-Module ActiveDirectory -ErrorAction Stop -WarningAction SilentlyContinue
    $domain = Get-ADDomain -Server localhost -ErrorAction Stop
    if ($domain.DistinguishedName -ine $first.DomainDn) { throw 'The original AD domain differs.' }
    $peerController = Get-ADDomainController -Server localhost -Identity $definition.PeerComputerName -ErrorAction Stop
    if ($peerController.IsReadOnly -or (Get-LeafCanaryHash ([string]$peerController.Name).ToLowerInvariant()) -cne $definition.PeerComputerSha256 -or $peerController.Domain -ine $first.Definition.domainName) { throw 'The exact writable peer domain controller differs.' }
    $peerServer = [string]$peerController.HostName
    $originalRoot = Get-LeafOriginalCanaryJournalRoot
    $creationPath = Join-Path $originalRoot ($first.Hash + '.json')
    $creation = [IO.File]::ReadAllText($creationPath) | ConvertFrom-Json -ErrorAction Stop
    if ($creation.phase -cne 'Complete' -or $creation.pendingOperation -or $creation.definitionSha256 -cne $first.Hash) { throw 'The exact original completed canary ownership journal is required.' }
    $originalMarker = 'LeafIT disabled pilot canary; definition=' + $first.Hash
    $newMarker = 'LeafIT pilot AD counterpart; alias=AndreL; definition=' + $parsed.Hash
    $userProperties = @('Description','DisplayName','EmailAddress','proxyAddresses','Company','adminCount','PrimaryGroupId','MemberOf','PasswordNeverExpires','pwdLastSet','userAccountControl','mS-DS-ConsistencyGuid','LockedOut')
    $firstUser = Get-ADUser -Server localhost -Identity $creation.ids.User -Properties $userProperties -ErrorAction Stop
    if (-not $firstUser.Enabled -or $firstUser.LockedOut) { throw 'The original first persona must be enabled and unlocked.' }
    $group = Get-ADGroup -Server localhost -Identity $creation.ids.Group -Properties Description,Members,MemberOf,adminCount -ErrorAction Stop
    $groupDn = 'CN=' + $first.Definition.securityGroupName + ',OU=' + $first.Definition.groupOuName + ',' + $first.DomainDn
    if ($group.Description -cne $originalMarker -or $group.DistinguishedName -ine $groupDn -or [string]$group.GroupCategory -cne 'Security' -or [string]$group.GroupScope -cne 'Global' -or @($group.MemberOf).Count -or $group.adminCount -eq 1) { throw 'The exact original unprivileged security group is not verified.' }
    $journalRoot = Get-LeafPairJournalRoot -Create:($Mode -ceq 'Apply')
    $statePath = Join-Path $journalRoot ($parsed.Hash + '.json')
    $state = @{ schemaVersion = 1; phase = 'Prepared'; pendingOperation = ''; completedOperations = @(); definitionSha256 = $parsed.Hash; sourceSha256 = $ExpectedSourceSha256; originalFirstPasswordSet = [long]$firstUser.pwdLastSet; secondId = ''; secondSidSha256 = ''; secondPasswordSet = 0 }
    if ([IO.File]::Exists($statePath)) {
        if ((Get-Item -LiteralPath $statePath -Force).Length -gt 32768 -or ((Get-Item -LiteralPath $statePath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'The native pair journal is unsafe.' }
        $saved = [IO.File]::ReadAllText($statePath) | ConvertFrom-Json -ErrorAction Stop
        $originalRecovery = $Mode -ceq 'ReconcileReadback' -and $ExpectedOriginalSourceSha256 -cmatch '^[A-F0-9]{64}$' -and $saved.sourceSha256 -ceq $ExpectedOriginalSourceSha256
        if (($saved.sourceSha256 -cne $ExpectedSourceSha256 -and -not $originalRecovery) -or $saved.definitionSha256 -cne $parsed.Hash) { throw 'The native pair journal belongs to different exact sources/definition.' }
        foreach ($field in @('phase','pendingOperation','completedOperations','originalFirstPasswordSet','secondId','secondSidSha256','secondPasswordSet')) { $state[$field] = $saved.$field }
    }
    if ((Get-LeafPairFirstPreservationHash $firstUser $state.originalFirstPasswordSet) -cne $definition.OriginalPreservationSha256) { throw 'The original first persona differs beyond its explicitly authorized password timestamp.' }
    $recoveryOriginalState = $null
    if ($Mode -ceq 'ReconcileReadback') {
        foreach ($hash in @($ExpectedSecondGuidSha256,$ExpectedSecondSidSha256,$ExpectedOriginalSourceSha256)) { if ($hash -cnotmatch '^[A-F0-9]{64}$') { throw 'Exact observed owned-object and original source digests are required for readback reconciliation.' } }
        if ($state.pendingOperation -cne 'CreateAndreL' -or @($state.completedOperations).Count -ne 0 -or $state.secondId -or [long]$firstUser.pwdLastSet -ne [long]$state.originalFirstPasswordSet) { throw 'Only the exact known-created second user with unchanged first password and no recorded ID can be reconciled.' }
        $recoveryOriginalState = [IO.File]::ReadAllText($statePath)
        $existingSecond = Get-ADUser -Server localhost -Identity 'AndreL' -Properties Description,pwdLastSet,whenCreated -ErrorAction Stop
        $intentSecond = ([DateTimeOffset](Get-Item -LiteralPath $statePath -Force).LastWriteTimeUtc).ToUnixTimeSeconds()
        if ((Get-LeafCanaryHash $existingSecond.ObjectGUID.ToString('D').ToLowerInvariant()) -cne $ExpectedSecondGuidSha256 -or (Get-LeafCanaryHash ([string]$existingSecond.SID.Value)) -cne $ExpectedSecondSidSha256 -or $existingSecond.Description -cne $newMarker -or ([DateTimeOffset]$existingSecond.whenCreated.ToUniversalTime()).ToUnixTimeSeconds() -lt $intentSecond) { throw 'The existing second user does not match the exact observed ownership, native ID or server-side creation intent.' }
        $state.secondId = $existingSecond.ObjectGUID.ToString('D'); $state.secondSidSha256 = Get-LeafCanaryHash ([string]$existingSecond.SID.Value); $state.secondPasswordSet = [long]$existingSecond.pwdLastSet
    }
    $read = {
        param([string]$Server = 'localhost')
        $objects = @(Get-ADObject -Server $Server -SearchBase $first.DomainDn -LDAPFilter '(&(|(objectClass=user)(objectClass=group)(objectClass=contact))(!(objectClass=computer)))' -IncludeDeletedObjects -Properties isDeleted,sAMAccountName,userPrincipalName,mail,proxyAddresses -ErrorAction Stop)
        if (@($objects | Where-Object { $_.isDeleted -eq $true }).Count) { throw 'Deleted-object collision uncertainty blocks pair creation.' }
        $second = $definition.SecondUser
        $candidates = @($objects | Where-Object { $_.sAMAccountName -ieq 'AndreL' -or $_.userPrincipalName -ieq $second.UserPrincipalName -or $_.mail -ieq $second.EmailAddress -or @($_.proxyAddresses | Where-Object { $_ -iin @($second.OtherAttributes.proxyAddresses) }).Count })
        if ($candidates.Count -gt 1 -or @($candidates | Where-Object { $_.ObjectClass -cne 'user' }).Count) { throw 'The second-persona alias/address collides with another AD object.' }
        $secondUser = if ($candidates.Count) { Get-ADUser -Server $Server -Identity $candidates[0].ObjectGUID -Properties $userProperties -ErrorAction Stop } else { $null }
        if ($secondUser) {
            if (-not $state.secondId -or $secondUser.ObjectGUID.ToString('D') -ine $state.secondId -or $secondUser.Description -cne $newMarker -or -not $secondUser.Enabled -or $secondUser.PasswordNeverExpires -or $secondUser.LockedOut -or $secondUser.adminCount -eq 1 -or $secondUser.PrimaryGroupId -ne 513 -or ($null -ne $secondUser.'mS-DS-ConsistencyGuid' -and @($secondUser.'mS-DS-ConsistencyGuid').Count)) { throw 'An existing second persona is unowned, privileged, disabled or differs from the new native identity.' }
            foreach ($field in @('Name','SamAccountName','UserPrincipalName','DisplayName','GivenName','Surname','Company','EmailAddress')) { if ([string]$secondUser.$field -cne [string]$second.$field) { throw 'A second-persona identity field differs from its reviewed original cloud baseline.' } }
            if ($secondUser.DistinguishedName -ine ('CN=AndreL,' + $second.Path) -or @($secondUser.proxyAddresses).Count -ne @($second.OtherAttributes.proxyAddresses).Count -or @(Compare-Object @($second.OtherAttributes.proxyAddresses) @($secondUser.proxyAddresses) -CaseSensitive).Count -or @($secondUser.MemberOf | Where-Object { $_ -ine $groupDn }).Count) { throw 'The second-persona full address/path/membership state differs.' }
            if ($state.secondSidSha256 -and (Get-LeafCanaryHash ([string]$secondUser.SID.Value)) -cne $state.secondSidSha256) { throw 'The owned second-persona SID changed.' }
        }
        $currentFirst = Get-ADUser -Server $Server -Identity $creation.ids.User -Properties $userProperties -ErrorAction Stop
        if (-not $currentFirst.Enabled -or $currentFirst.LockedOut -or (Get-LeafPairFirstPreservationHash $currentFirst $state.originalFirstPasswordSet) -cne $definition.OriginalPreservationSha256) { throw 'The original first persona identity/address/policy/membership drifted.' }
        $currentGroup = Get-ADGroup -Server $Server -Identity $creation.ids.Group -Properties Members -ErrorAction Stop
        $allowedDns = @([string]$currentFirst.DistinguishedName) + $(if ($secondUser) { @([string]$secondUser.DistinguishedName) } else { @() })
        if (@($currentGroup.Members | Where-Object { $_ -inotin $allowedDns }).Count) { throw 'An unrelated member entered the scoped pilot group.' }
        $containers = @(@{ name = $first.Definition.userOuName; kind = 'user'; ids = @($currentFirst.ObjectGUID.ToString('D')) + $(if ($secondUser) { @($secondUser.ObjectGUID.ToString('D')) } else { @() }) },@{ name = $first.Definition.groupOuName; kind = 'group'; ids = @($group.ObjectGUID.ToString('D')) })
        foreach ($pair in $containers) {
            $ouDn = 'OU=' + $pair.name + ',' + $first.DomainDn
            $children = @(Get-ADObject -Server $Server -SearchBase $ouDn -SearchScope Subtree -Filter * -ErrorAction Stop | Where-Object { $_.DistinguishedName -ine $ouDn })
            if ($children.Count -ne @($pair.ids).Count -or @($children | Where-Object { [string]$_.ObjectClass -cne $pair.kind -or $_.ObjectGUID.ToString('D') -inotin @($pair.ids) }).Count) { throw 'A pilot OU contains unrelated or missing objects.' }
        }
        return @{ first = $currentFirst; second = $secondUser; group = $currentGroup; secondInGroup = $secondUser -and [string]$secondUser.DistinguishedName -iin @($currentGroup.Members) }
    }
    $initial = & $read
    $peerInitial = & $read $peerServer
    if (($null -ne $initial.second) -ne ($null -ne $peerInitial.second) -or [bool]$initial.secondInGroup -ne [bool]$peerInitial.secondInGroup) {
        if ($Mode -ceq 'Verify' -and $state.phase -ceq 'PrimaryConfigured' -and $initial.second -and $initial.secondInGroup) { 'LEAFIT_PILOT_PAIR=' + (@{status='PeerReplicationPending';directoryWrites=0;passwordsReturnedOrLogged=$false;invocationId=$InvocationId}|ConvertTo-Json -Compress); return }
        throw 'The current scoped user/group baseline differs across DCs.'
    }
    if ($Mode -ceq 'ReconcileReadback') {
        if (-not $initial.second -or -not $peerInitial.second -or $initial.secondInGroup -or $peerInitial.secondInGroup -or -not $ApprovalBase64) { throw 'Both exact existing second-user readbacks and metadata-only recovery approval are required.' }
        $recoveryApproval = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($ApprovalBase64)) | ConvertFrom-Json -ErrorAction Stop
        if ($recoveryApproval.scope -cne 'ReconcileKnownCreatedAndreLReadbackOnly' -or $recoveryApproval.executionApproved -ne $true -or $recoveryApproval.definitionSha256 -cne $parsed.Hash -or $recoveryApproval.guestSourceSha256 -cne $ExpectedSourceSha256 -or $recoveryApproval.originalGuestSourceSha256 -cne $ExpectedOriginalSourceSha256 -or $recoveryApproval.secondGuidSha256 -cne $ExpectedSecondGuidSha256 -or $recoveryApproval.secondSidSha256 -cne $ExpectedSecondSidSha256) { throw 'The exact metadata-only created-user recovery receipt differs.' }
        $lock = [IO.File]::Open((Join-Path $journalRoot 'pair.lock'),[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        if ([IO.File]::ReadAllText($statePath) -cne $recoveryOriginalState) { throw 'The original pending native state changed during readback.' }
        $history = Join-Path $journalRoot ($parsed.Hash + '-created-readback-' + (Get-LeafCanaryHash $recoveryOriginalState) + '.json')
        if ([IO.File]::Exists($history)) { throw 'A prior created-user recovery requires verification, not replay.' }
        Save-LeafCanaryJournal @{ originalState = ($recoveryOriginalState | ConvertFrom-Json); sourceSha256 = $ExpectedSourceSha256; directoryWrites = 0 } $history
        $state.sourceSha256 = $ExpectedSourceSha256; $state.pendingOperation = ''; $state.completedOperations = @('CreateAndreL'); $state.phase = 'KnownProgress'; $state.createdReadbackRecovery = @{ originalSourceSha256 = $ExpectedOriginalSourceSha256; secondGuidSha256 = $ExpectedSecondGuidSha256; secondSidSha256 = $ExpectedSecondSidSha256; directoryWrites = 0 }
        Save-LeafCanaryJournal $state $statePath
        'LEAFIT_PILOT_PAIR=' + (@{ status = 'KnownCreatedAndreLReadbackReconciled'; directoryWrites = 0; bothDcsExactOwnedSecondUserVerified = $true; secondNativeGuidSha256 = $ExpectedSecondGuidSha256; secondNativeSidSha256 = $ExpectedSecondSidSha256; definitionSha256 = $parsed.Hash; invocationId = $InvocationId; passwordsReturnedOrLogged = $false } | ConvertTo-Json -Compress)
        return
    }
    if ($Mode -ceq 'Preview') { 'LEAFIT_PILOT_PAIR=' + (@{ status = 'ExactPilotPairPreview'; firstEnabled = $true; secondExists = $null -ne $initial.second; secondInGroup = [bool]$initial.secondInGroup; originalFirstPreserved = $true; bothDcBaselinesVerified = $true; directoryWrites = 0; passwordReadOrUsed = $false; definitionSha256 = $parsed.Hash; invocationId = $InvocationId } | ConvertTo-Json -Compress); return }
    if (-not $CanaryPassword) { throw 'The approved private shared password is required only through protected guest parameters.' }
    $approvalText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($ApprovalBase64))
    $approval = $approvalText | ConvertFrom-Json -ErrorAction Stop
    $check = {
        if ($approval.scope -cne 'CreateAndreLAndAlignSelectedAdCredentialsOnly' -or $approval.executionApproved -isnot [bool] -or -not $approval.executionApproved -or $approval.approvalLifetime -cne 'UntilRevoked' -or $approval.definitionSha256 -cne $parsed.Hash -or $approval.guestSourceSha256 -cne $ExpectedSourceSha256 -or $approval.computerSha256 -cne $ExpectedComputerSha256 -or $approval.domainSha256 -cne $ExpectedDomainSha256) { throw 'The exact standing two-user AD-only receipt is required.' }
        $clock = [TimeZoneInfo]::ConvertTimeBySystemTimeZoneId([DateTimeOffset]::UtcNow,'Romance Standard Time')
        if ($clock.DayOfWeek -in @([DayOfWeek]::Saturday,[DayOfWeek]::Sunday) -or $clock.Hour -lt 6 -or $clock.TimeOfDay -ge [TimeSpan]::Parse('17:55:00')) { throw 'The unchanged weekday operating window is closed.' }
    }
    $null = & $check
    if ($state.pendingOperation) { throw 'A prior pair mutation is uncertain; no password reset or account create may replay.' }
    $null = Get-LeafPairJournalRoot -Create
    $lock = [IO.File]::Open((Join-Path $journalRoot 'pair.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $server = $env:COMPUTERNAME + '.' + $first.Definition.domainName
    $firstMatches = Test-LeafPairCredential $server 'BabakS' $CanaryPassword
    if ($Mode -ceq 'Verify') {
        if ($state.phase -cnotin @('PrimaryConfigured','Complete') -or -not $initial.second -or -not $initial.secondInGroup -or -not $firstMatches -or -not (Test-LeafPairCredential $server 'AndreL' $CanaryPassword)) { throw 'The exact primary configured pair and shared credentials are not verified.' }
        if (-not (Test-LeafPairCredential $peerServer 'BabakS' $CanaryPassword) -or -not (Test-LeafPairCredential $peerServer 'AndreL' $CanaryPassword)) {
            if ($state.phase -ceq 'PrimaryConfigured') { 'LEAFIT_PILOT_PAIR=' + (@{status='PeerReplicationPending';directoryWrites=0;passwordsReturnedOrLogged=$false;invocationId=$InvocationId}|ConvertTo-Json -Compress); return }
            throw 'The completed shared credential changed on the peer; no reset is permitted.'
        }
        if ($state.phase -ceq 'PrimaryConfigured') { $state.phase = 'Complete'; Save-LeafCanaryJournal $state $statePath }
        'LEAFIT_PILOT_PAIR=' + (@{ status = 'NoChange'; twoUsersEnabled = $true; sharedCredentialsVerified = $true; bothDcReadbacksAndCredentialsVerified = $true; originalFirstPreservedExceptApprovedPasswordTimestamp = $true; directoryWrites = 0; passwordsReturnedOrLogged = $false; definitionSha256 = $parsed.Hash; invocationId = $InvocationId } | ConvertTo-Json -Compress)
        return
    }
    $securePassword = ConvertTo-SecureString $CanaryPassword -AsPlainText -Force
    $save = { param($Value) Save-LeafCanaryJournal $Value $statePath }
    $writeCount = 0
    if (-not $firstMatches) {
        if ('AlignBabakSCredential' -cin @($state.completedOperations) -or $state.phase -ceq 'Complete') { throw 'A completed shared-credential baseline changed; no implicit password reset.' }
        $write = { $null = Set-ADAccountPassword -Server localhost -Identity $creation.ids.User -Reset -NewPassword $securePassword -ErrorAction Stop }
        $proof = { if (-not (Test-LeafPairCredential $server 'BabakS' $CanaryPassword)) { throw 'The explicitly selected first-persona credential did not verify.' }; $null = & $read }
        $operation = Invoke-LeafPairStep 'AlignBabakSCredential' $state $check $write $proof $save; $writeCount += $operation.writes
    }
    if (-not $initial.second) {
        if ($state.phase -ceq 'Complete') { throw 'A completed second persona disappeared; no implicit recreation.' }
        $write = {
            $parameters = @{ Server = 'localhost'; Description = $newMarker; AccountPassword = $securePassword; Enabled = $true; PasswordNeverExpires = $false; ChangePasswordAtLogon = $false; ErrorAction = 'Stop' }
            foreach ($property in $definition.SecondUser.PSObject.Properties) { if ($property.Name -cne 'OtherAttributes') { $parameters[$property.Name] = $property.Value } }
            $parameters.OtherAttributes = @{ proxyAddresses = [string[]]@($definition.SecondUser.OtherAttributes.proxyAddresses) }
            try { $null = New-ADUser @parameters } finally { $parameters.AccountPassword = $null }
            $createdUser = Get-ADUser -Server localhost -Identity 'AndreL' -Properties pwdLastSet -ErrorAction Stop
            $state.secondId = $createdUser.ObjectGUID.ToString('D'); $state.secondSidSha256 = Get-LeafCanaryHash ([string]$createdUser.SID.Value); $state.secondPasswordSet = [long]$createdUser.pwdLastSet
        }
        $operation = Invoke-LeafPairStep 'CreateAndreL' $state $check $write { $null = & $read } $save; $writeCount += $operation.writes
    }
    $current = & $read
    if (-not $current.secondInGroup) {
        $write = { $null = Add-ADGroupMember -Server localhost -Identity $creation.ids.Group -Members $state.secondId -ErrorAction Stop }
        $proof = { $observed = & $read; if (-not $observed.secondInGroup) { throw 'The exact second-persona membership did not converge.' } }
        $operation = Invoke-LeafPairStep 'AddAndreLToPilotGroup' $state $check $write $proof $save; $writeCount += $operation.writes
    }
    $final = & $read
    if (-not $final.second -or -not $final.secondInGroup -or -not (Test-LeafPairCredential $server 'BabakS' $CanaryPassword) -or -not (Test-LeafPairCredential $server 'AndreL' $CanaryPassword)) { throw 'The exact primary user identities/group/shared credentials did not verify; do not replay.' }
    if ($state.phase -cne 'Complete') { $state.phase = 'PrimaryConfigured'; $null = & $save $state }
    'LEAFIT_PILOT_PAIR=' + (@{ status = if ($state.phase -ceq 'Complete') { 'NoChange' } else { 'SelectedAdPairConfiguredPrimary' }; twoUsersEnabled = $true; sharedCredentialsVerified = $true; bothDcReadbacksAndCredentialsVerified = $state.phase -ceq 'Complete'; originalFirstPreservedExceptApprovedPasswordTimestamp = $true; directoryWrites = $writeCount; firstPasswordAlreadyMatched = $firstMatches; secondNativeGuidSha256 = Get-LeafCanaryHash $state.secondId.ToLowerInvariant(); secondNativeSidSha256 = $state.secondSidSha256; definitionSha256 = $parsed.Hash; invocationId = $InvocationId; passwordsReturnedOrLogged = $false } | ConvertTo-Json -Compress)
} catch {
    'LEAFIT_PILOT_PAIR=' + (@{ status = 'Stopped'; errorType = $_.Exception.GetType().Name; errorLine = $_.InvocationInfo.ScriptLineNumber; directoryChangesMayHaveOccurred = $Mode -ceq 'Apply'; secretValuesOrRawErrorsReturned = $false } | ConvertTo-Json -Compress)
    exit 1
} finally { if ($securePassword) { $securePassword.Dispose() }; if ($lock) { $lock.Dispose() }; $CanaryPassword = $null; $ApprovalBase64 = $null }