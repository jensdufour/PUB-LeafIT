#requires -Version 5.1
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'CanaryPassword', Justification = 'Only the secure ARM protectedParameters boundary binds this guest input; it is converted in RAM and never journaled or returned.')]
[CmdletBinding()]
param(
    [ValidateSet('Preview','Apply','Verify','CheckOnly')][string]$Mode = 'Preview',
    [string]$DefinitionBase64,
    [string]$ApprovalBase64,
    [string]$ExpectedComputerSha256,
    [string]$ExpectedDomainSha256,
    [string]$ExpectedReadbackSha256,
    [string]$CanaryPassword
)

$ErrorActionPreference = 'Stop'

function Get-LeafCanaryHash {
    param([string]$Text)
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-','') }
    finally { $algorithm.Dispose() }
}

function Read-LeafCanaryDefinition {
    param([string]$Encoded)
    if ([string]::IsNullOrWhiteSpace($Encoded) -or $Encoded.Length -gt 32768) { throw 'A bounded reviewed canary definition is required.' }
    $text = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Encoded))
    $definition = $text | ConvertFrom-Json -ErrorAction Stop
    $required = @('domainName','computerOuName','userOuName','groupOuName','securityGroupName','user')
    if (@($definition.PSObject.Properties.Name).Count -ne $required.Count -or @($definition.PSObject.Properties.Name | Where-Object { $_ -cnotin $required }).Count) { throw 'The canary definition contains unexpected fields.' }
    if ([string]$definition.domainName -notmatch '^(?=.{1,253}$)[A-Za-z0-9][A-Za-z0-9.-]+\.[A-Za-z]{2,}$') { throw 'The reviewed AD domain is invalid.' }
    foreach ($name in @($definition.computerOuName,$definition.userOuName,$definition.groupOuName,$definition.securityGroupName)) { if ([string]$name -notmatch '^[A-Za-z][A-Za-z0-9-]{1,62}$') { throw 'A reviewed OU/group name is invalid.' } }
    if ($definition.userOuName -ieq $definition.groupOuName -or $definition.userOuName -ieq $definition.computerOuName -or $definition.groupOuName -ieq $definition.computerOuName -or $definition.securityGroupName.Length -gt 20) { throw 'The pilot user/group scope must be separate from the computer OU.' }
    $user = $definition.user
    $fields = @('Name','SamAccountName','UserPrincipalName','DisplayName','GivenName','Surname','Company','EmailAddress','Path','Enabled','PasswordNeverExpires','ChangePasswordAtLogon','OtherAttributes')
    if (@($user.PSObject.Properties.Name).Count -ne $fields.Count -or @($user.PSObject.Properties.Name | Where-Object { $_ -cnotin $fields }).Count -or $user.Name -cne 'BabakS' -or $user.SamAccountName -cne 'BabakS') { throw 'Only the exact disabled first-canary attribute map is allowed.' }
    foreach ($field in @('Enabled','PasswordNeverExpires','ChangePasswordAtLogon')) { if ($user.$field -isnot [bool] -or $user.$field) { throw 'The canary must remain disabled with normal expiry and no implicit password reset.' } }
    foreach ($field in @('UserPrincipalName','DisplayName','GivenName','Surname','Company','EmailAddress','Path')) { if ($user.$field -isnot [string] -or $user.$field.Length -gt 1024 -or $user.$field -match '[\x00-\x1f]') { throw 'A reviewed identity field is malformed.' } }
    if ($user.UserPrincipalName -notmatch '^[^\s@]+@[^\s@]+\.[^\s@]+$' -or $user.EmailAddress -ine $user.UserPrincipalName -or [string]::IsNullOrWhiteSpace($user.DisplayName)) { throw 'The reviewed UPN and primary mailbox address must match.' }
    $domainDn = (($definition.domainName -split '\.' | ForEach-Object { 'DC=' + $_ }) -join ',')
    if ($user.Path -ine ('OU=' + $definition.userOuName + ',' + $domainDn)) { throw 'The canary user path differs from the separate domain-root pilot OU.' }
    if (@($user.OtherAttributes.PSObject.Properties.Name).Count -ne 1 -or $user.OtherAttributes.PSObject.Properties.Name -cne 'proxyAddresses') { throw 'Only the supported complete proxy-address attribute may be supplied.' }
    $addresses = @($user.OtherAttributes.proxyAddresses)
    if (-not $addresses.Count -or $addresses.Count -gt 100 -or @($addresses | Where-Object { $_ -isnot [string] -or $_ -notmatch '^[A-Za-z0-9]+:[^\r\n]+$' }).Count -or @($addresses | Sort-Object -Unique).Count -ne $addresses.Count -or @($addresses | Where-Object { $_ -cmatch '^SMTP:' }).Count -ne 1 -or ('SMTP:' + $user.EmailAddress) -cnotin $addresses) { throw 'The complete unique primary/alias address set is invalid.' }
    return [pscustomobject]@{ Definition = $definition; Hash = Get-LeafCanaryHash $text; DomainDn = $domainDn }
}

function Get-LeafCanaryReadbackHash {
    param($Snapshot)
    $bindings = [ordered]@{}
    foreach ($step in @('UserOu','GroupOu','Group','User','Membership')) {
        if ($null -eq $Snapshot[$step] -or -not $Snapshot[$step].valid -or [string]::IsNullOrWhiteSpace([string]$Snapshot[$step].id)) { throw 'A complete exact owned native snapshot is required for replication readback.' }
        $bindings[$step] = [string]$Snapshot[$step].id
    }
    if ([string]$Snapshot.User.sidSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'The native-generated user SID readback is missing.' }
    $bindings.UserSidSha256 = [string]$Snapshot.User.sidSha256
    return Get-LeafCanaryHash ($bindings | ConvertTo-Json -Compress)
}
function Get-LeafCanaryNativeSnapshot {
    param($Definition, [string]$DomainDn, [string]$Marker)
    $expected = $Definition.user
    $objects = @(Get-ADObject -Server localhost -SearchBase $DomainDn -LDAPFilter '(&(|(objectClass=user)(objectClass=group)(objectClass=contact))(!(objectClass=computer)))' -IncludeDeletedObjects -Properties isDeleted,sAMAccountName,userPrincipalName,mail,proxyAddresses -ErrorAction Stop)
    if (@($objects | Where-Object { $_.isDeleted -eq $true }).Count) { throw 'Deleted directory objects require a fresh independent collision review.' }
    $candidates = @($objects | Where-Object { $_.sAMAccountName -ieq 'BabakS' -or $_.userPrincipalName -ieq $expected.UserPrincipalName -or $_.mail -ieq $expected.EmailAddress -or @($_.proxyAddresses | Where-Object { $_ -iin @($expected.OtherAttributes.proxyAddresses) }).Count -gt 0 })
    if ($candidates.Count -gt 1 -or @($candidates | Where-Object { $_.ObjectClass -cne 'user' }).Count) { throw 'The canary alias or address matches another directory object.' }
    $user = if ($candidates.Count) { Get-ADUser -Server localhost -Identity $candidates[0].ObjectGUID -Properties Description,DisplayName,EmailAddress,proxyAddresses,Company,adminCount,PrimaryGroupId,MemberOf,PasswordNeverExpires,pwdLastSet,'mS-DS-ConsistencyGuid' -ErrorAction Stop } else { $null }
    $snapshot = [ordered]@{ UserOu = $null; GroupOu = $null; Group = $null; User = $null; Membership = $null }
    foreach ($step in @('UserOu','GroupOu')) {
        $name = if ($step -ceq 'UserOu') { $Definition.userOuName } else { $Definition.groupOuName }
        $ouDn = 'OU=' + $name + ',' + $DomainDn
        $found = @(Get-ADOrganizationalUnit -Server localhost -Filter { DistinguishedName -eq $ouDn } -Properties Description,ProtectedFromAccidentalDeletion -ErrorAction Stop)
        if ($found.Count -gt 1) { throw 'The exact pilot OU lookup is ambiguous.' }
        if ($found.Count) { $snapshot[$step] = @{ id = $found[0].ObjectGUID.ToString(); valid = $found[0].Description -ceq $Marker -and $found[0].ProtectedFromAccidentalDeletion -eq $true } }
    }
    $groupName = [string]$Definition.securityGroupName
    $groups = @(Get-ADGroup -Server localhost -Filter { SamAccountName -eq $groupName -or Name -eq $groupName } -Properties Description,Members,MemberOf,adminCount -ErrorAction Stop)
    if ($groups.Count -gt 1) { throw 'The canary group name is ambiguous.' }
    if ($groups.Count) {
        $group = $groups[0]
        $members = @($group.Members)
        $expectedUserDn = if ($user) { [string]$user.DistinguishedName } else { '' }
        $validMembers = $members.Count -eq 0 -or ($user -and $members.Count -eq 1 -and $members[0] -ieq $expectedUserDn)
        $snapshot.Group = @{ id = $group.ObjectGUID.ToString(); valid = $group.Description -ceq $Marker -and [string]$group.GroupCategory -ceq 'Security' -and [string]$group.GroupScope -ceq 'Global' -and $group.DistinguishedName -ieq ('CN=' + $groupName + ',OU=' + $Definition.groupOuName + ',' + $DomainDn) -and @($group.MemberOf).Count -eq 0 -and $group.adminCount -ne 1 -and $validMembers }
        if ($user -and $members.Count -eq 1 -and $members[0] -ieq $expectedUserDn) { $snapshot.Membership = @{ id = $group.ObjectGUID.ToString() + ':' + $user.ObjectGUID.ToString(); valid = $snapshot.Group.valid } }
    }
    if ($user) {
        $valid = $user.Description -ceq $Marker -and -not $user.Enabled -and -not $user.PasswordNeverExpires -and $user.adminCount -ne 1 -and $user.PrimaryGroupId -eq 513 -and [long]$user.pwdLastSet -gt 0 -and ($null -eq $user.'mS-DS-ConsistencyGuid' -or @($user.'mS-DS-ConsistencyGuid').Count -eq 0)
        if ($user.SID -isnot [Security.Principal.SecurityIdentifier]) { $valid = $false }
        foreach ($pair in @(@('Name','Name'),@('SamAccountName','SamAccountName'),@('UserPrincipalName','UserPrincipalName'),@('DisplayName','DisplayName'),@('GivenName','GivenName'),@('Surname','Surname'),@('Company','Company'),@('EmailAddress','EmailAddress'))) { if ([string]$user.($pair[0]) -cne [string]$expected.($pair[1])) { $valid = $false } }
        if ($user.DistinguishedName -ine ('CN=BabakS,' + $expected.Path) -or @($user.proxyAddresses).Count -ne @($expected.OtherAttributes.proxyAddresses).Count -or @(Compare-Object -ReferenceObject @($expected.OtherAttributes.proxyAddresses) -DifferenceObject @($user.proxyAddresses) -CaseSensitive).Count) { $valid = $false }
        $allowedGroupDn = 'CN=' + $groupName + ',OU=' + $Definition.groupOuName + ',' + $DomainDn
        if (@($user.MemberOf | Where-Object { $_ -ine $allowedGroupDn }).Count) { $valid = $false }
        $snapshot.User = @{ id = $user.ObjectGUID.ToString(); sidSha256 = Get-LeafCanaryHash ([string]$user.SID.Value); valid = $valid }
    }
    return $snapshot
}

function Invoke-LeafCanaryNativeWrite {
    param([string]$Step, [string]$Marker, $Definition, [string]$DomainDn, [securestring]$Password)
    switch -CaseSensitive ($Step) {
        'UserOu' { $null = New-ADOrganizationalUnit -Server localhost -Name $Definition.userOuName -Path $DomainDn -Description $Marker -ProtectedFromAccidentalDeletion $true -ErrorAction Stop }
        'GroupOu' { $null = New-ADOrganizationalUnit -Server localhost -Name $Definition.groupOuName -Path $DomainDn -Description $Marker -ProtectedFromAccidentalDeletion $true -ErrorAction Stop }
        'Group' { $null = New-ADGroup -Server localhost -Name $Definition.securityGroupName -SamAccountName $Definition.securityGroupName -GroupCategory Security -GroupScope Global -Path ('OU=' + $Definition.groupOuName + ',' + $DomainDn) -Description $Marker -ErrorAction Stop }
        'User' {
            if (-not $Password -or $Password.Length -eq 0) { throw 'The separately approved protected canary credential is required only for initial creation.' }
            $parameters = @{ Server = 'localhost'; Description = $Marker; AccountPassword = $Password; ErrorAction = 'Stop' }
            foreach ($property in $Definition.user.PSObject.Properties) { if ($property.Name -cne 'OtherAttributes') { $parameters[$property.Name] = $property.Value } }
            $parameters.OtherAttributes = @{ proxyAddresses = [string[]]@($Definition.user.OtherAttributes.proxyAddresses) }
            try { $null = New-ADUser @parameters } finally { $parameters.AccountPassword = $null }
        }
        'Membership' { $null = Add-ADGroupMember -Server localhost -Identity ('CN=' + $Definition.securityGroupName + ',OU=' + $Definition.groupOuName + ',' + $DomainDn) -Members ('CN=BabakS,' + $Definition.user.Path) -ErrorAction Stop }
        default { throw 'An unreviewed canary operation was requested.' }
    }
}

function Save-LeafCanaryJournal {
    param($State, [string]$Path)
    $temporary = $Path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    $stream = $null
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes(($State | ConvertTo-Json -Depth 12 -Compress))
        $stream = [IO.File]::Open($temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        $stream.Write($bytes,0,$bytes.Length)
        $stream.Flush($true)
        $stream.Dispose(); $stream = $null
        if ([IO.File]::Exists($Path)) { [IO.File]::Replace($temporary,$Path,[System.Management.Automation.Language.NullString]::Value) } else { [IO.File]::Move($temporary,$Path) }
    } finally {
        if ($stream) { $stream.Dispose() }
        if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
    }
}

function Get-LeafCanaryJournalRoot {
    param([switch]$Create)
    $path = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'LeafIT-PilotCanary'
    if (-not [IO.Directory]::Exists($path) -and -not $Create) { return $path }
    if ([IO.Directory]::Exists($path)) {
        if (((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'The private guest journal root is a reparse point.' }
    } else {
        $directory = [IO.Directory]::CreateDirectory($path)
        $security = [Security.AccessControl.DirectorySecurity]::new()
        $security.SetAccessRuleProtection($true,$false)
        $security.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-18'))
        foreach ($sid in @('S-1-5-18','S-1-5-32-544')) { $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow')) }
        $null = Set-Acl -LiteralPath $directory.FullName -AclObject $security -ErrorAction Stop
    }
    $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $rules = @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    if ($owner -cnotin @('S-1-5-18','S-1-5-32-544') -or -not $acl.AreAccessRulesProtected -or @($rules | Where-Object { $_.AccessControlType -ne 'Allow' -or $_.IdentityReference.Value -cnotin @('S-1-5-18','S-1-5-32-544') }).Count) { throw 'The private journal root is not restricted to SYSTEM and administrators.' }
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) { if (@($rules | Where-Object { $_.IdentityReference.Value -ceq $sid -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl }).Count -eq 0) { throw 'A required private journal owner access rule is missing.' } }
    return $path
}

function Assert-LeafCanaryApproval {
    param($Approval, [string]$DefinitionHash, [string]$SourceHash, [string]$ComputerHash, [string]$DomainHash)
    if (-not $Approval -or $Approval.executionApproved -isnot [bool] -or -not $Approval.executionApproved -or $Approval.firstLogonDecisionApproved -isnot [bool] -or -not $Approval.firstLogonDecisionApproved -or $Approval.scope -cne 'CreateDisabledBabakSOnly' -or $Approval.definitionSha256 -cne $DefinitionHash -or $Approval.guestSourceSha256 -cne $SourceHash -or $Approval.computerSha256 -cne $ComputerHash -or $Approval.domainSha256 -cne $DomainHash) { throw 'Exact operation, target, source, definition and first-logon execution approval is required.' }
    if ($Approval.approvalLifetime -cne 'UntilRevoked' -or 'expiresUtc' -cin @($Approval.PSObject.Properties.Name)) { throw 'Explicit standing execution approval without a legacy expiry is required.' }
}

function Assert-LeafCanarySnapshot {
    param($Snapshot, $State)
    foreach ($step in @('UserOu','GroupOu','Group','User','Membership')) {
        if (-not $Snapshot.Contains($step)) { throw 'A complete native canary snapshot is required.' }
        $item = $Snapshot[$step]
        if ($null -eq $item) {
            if ($State.ids.Contains($step)) { throw 'A previously recorded object or membership is missing.' }
            continue
        }
        if (-not $item.valid -or [string]::IsNullOrWhiteSpace([string]$item.id)) { throw 'An existing object is ambiguous, unowned, privileged or differs from the canary definition.' }
        if (-not $State.ids.Contains($step) -or [string]$State.ids[$step] -cne [string]$item.id) { throw 'An existing object cannot be adopted without its exact completed journal binding.' }
    }
}

function Invoke-LeafCanaryOperations {
    param([string]$OperationMode, $State, [scriptblock]$ReadSnapshot, [scriptblock]$WriteOperation, [scriptblock]$SaveState, [scriptblock]$CheckApproval)
    if ($State.pendingOperation) { throw 'A prior submission has an uncertain outcome; review it without replay.' }
    $snapshot = & $ReadSnapshot
    Assert-LeafCanarySnapshot $snapshot $State
    $missing = @(@('UserOu','GroupOu','Group','User','Membership') | Where-Object { $null -eq $snapshot[$_] })
    if ($OperationMode -ceq 'Verify' -and $missing.Count) { throw 'The complete owned canary does not exist.' }
    if ($OperationMode -cne 'Apply') { return [ordered]@{ status = if ($missing.Count) { 'Preview' } else { 'NoChange' }; proposedOperations = $missing.Count; mutationRequests = 0; passwordWritten = $false; canaryEnabled = $false; matchingOrSyncChanged = $false } }
    $count = 0
    $passwordWritten = $false
    foreach ($step in $missing) {
        $null = & $CheckApproval
        $snapshot = & $ReadSnapshot
        Assert-LeafCanarySnapshot $snapshot $State
        if ($null -ne $snapshot[$step]) { throw 'A target appeared after planning; it was not adopted.' }
        $State.pendingOperation = $step
        $null = & $SaveState $State
        $null = & $CheckApproval
        $null = & $WriteOperation $step $State.marker
        $count++
        $snapshot = & $ReadSnapshot
        $item = $snapshot[$step]
        if ($null -eq $item -or -not $item.valid -or [string]::IsNullOrWhiteSpace([string]$item.id)) { throw 'The submitted operation did not pass exact native readback.' }
        $State.ids[$step] = [string]$item.id
        Assert-LeafCanarySnapshot $snapshot $State
        $State.pendingOperation = $null
        $State.phase = if ($State.ids.Count -eq 5) { 'Complete' } else { 'Partial' }
        $null = & $SaveState $State
        if ($step -ceq 'User') { $passwordWritten = $true }
    }
    $snapshot = & $ReadSnapshot
    Assert-LeafCanarySnapshot $snapshot $State
    if (@(@('UserOu','GroupOu','Group','User','Membership') | Where-Object { $null -eq $snapshot[$_] }).Count) { throw 'The final owned canary is incomplete.' }
    return [ordered]@{ status = if ($count) { 'AppliedDisabledCanary' } else { 'NoChange' }; proposedOperations = 0; mutationRequests = $count; passwordWritten = $passwordWritten; canaryEnabled = $false; matchingOrSyncChanged = $false }
}

if ($Mode -ceq 'CheckOnly') {
    $sourceHash = Get-LeafCanaryHash ([IO.File]::ReadAllText($PSCommandPath).Replace("`r`n","`n"))
    $binding = Get-LeafCanaryHash 'NON_CREDENTIAL_FIXTURE_BINDING'
    $approval = [pscustomobject]@{ executionApproved = $true; firstLogonDecisionApproved = $true; scope = 'CreateDisabledBabakSOnly'; definitionSha256 = $binding; guestSourceSha256 = $sourceHash; computerSha256 = $binding; domainSha256 = $binding; approvalLifetime = 'UntilRevoked' }
    $check = { Assert-LeafCanaryApproval $approval $binding $sourceHash $binding $binding }
    $fixture = @{ snapshot = [ordered]@{ UserOu = $null; GroupOu = $null; Group = $null; User = $null; Membership = $null }; writes = 0; passwordWrites = 0; saves = 0; failStep = ''; revokeAfter = 0 }
    $state = [ordered]@{ ids = [ordered]@{}; pendingOperation = $null; phase = 'Prepared'; marker = 'NON_CREDENTIAL_FIXTURE_MARKER' }
    $read = { return $fixture.snapshot }
    $save = { param($Value) $fixture.saves++; if ($fixture.revokeAfter -gt 0 -and $fixture.saves -ge $fixture.revokeAfter) { $approval.executionApproved = $false } }
    $write = { param($Step,$Marker) $fixture.writes++; if ($Step -ceq $fixture.failStep) { throw 'NON_CREDENTIAL_FIXTURE_UNCERTAIN_WRITE' }; $fixture.snapshot[$Step] = @{ valid = $true; id = $Step }; if ($Step -ceq 'User') { $fixture.passwordWrites++ } }
    $preview = Invoke-LeafCanaryOperations 'Preview' $state $read $write $save $check
    if ($preview.proposedOperations -ne 5 -or $fixture.writes -ne 0 -or $fixture.saves -ne 0) { throw 'Preview performed work or omitted a planned operation.' }
    $first = Invoke-LeafCanaryOperations 'Apply' $state $read $write $save $check
    $repeat = Invoke-LeafCanaryOperations 'Apply' $state $read $write $save $check
    if ($first.mutationRequests -ne 5 -or $repeat.status -cne 'NoChange' -or $repeat.mutationRequests -ne 0 -or $fixture.passwordWrites -ne 1 -or $state.phase -cne 'Complete') { throw 'Canary create or password-preserving repeat verification failed.' }
    foreach ($kind in @('NoApproval','WrongLifetime','LegacyExpiry','WrongTarget','WrongDefinition','WrongSource','MissingFirstLogonDecision')) {
        $invalid = $approval | ConvertTo-Json | ConvertFrom-Json
        switch ($kind) {
            'NoApproval' { $invalid.executionApproved = $false }
            'WrongLifetime' { $invalid.approvalLifetime = 'Implicit' }
            'LegacyExpiry' { $invalid | Add-Member -NotePropertyName expiresUtc -NotePropertyValue '2000-01-01T00:00:00Z' }
            'WrongTarget' { $invalid.domainSha256 = 'NON_CREDENTIAL_INVALID_BINDING' }
            'WrongDefinition' { $invalid.definitionSha256 = 'NON_CREDENTIAL_INVALID_BINDING' }
            'WrongSource' { $invalid.guestSourceSha256 = 'NON_CREDENTIAL_INVALID_BINDING' }
            'MissingFirstLogonDecision' { $invalid.firstLogonDecisionApproved = $false }
        }
        $rejected = $false
        try { Assert-LeafCanaryApproval $invalid $binding $sourceHash $binding $binding } catch { $rejected = $true }
        if (-not $rejected) { throw 'An invalid execution approval passed.' }
    }
    $state.pendingOperation = 'User'
    $writesBefore = $fixture.writes
    $rejected = $false
    try { $null = Invoke-LeafCanaryOperations 'Apply' $state $read $write $save $check } catch { $rejected = $true }
    if (-not $rejected -or $fixture.writes -ne $writesBefore) { throw 'An uncertain submission was replayed.' }
    $state.pendingOperation = $null
    $state.ids.Remove('User')
    $rejected = $false
    try { $null = Invoke-LeafCanaryOperations 'Apply' $state $read $write $save $check } catch { $rejected = $true }
    if (-not $rejected -or $fixture.writes -ne $writesBefore) { throw 'An unrecorded object was adopted.' }
    $fixture.snapshot.User = $null
    $fixture.snapshot.Membership = $null
    $state.ids.Remove('Membership')
    $fixture.revokeAfter = 1
    $rejected = $false
    try { $null = Invoke-LeafCanaryOperations 'Apply' $state $read $write $save $check } catch { $rejected = $true }
    if (-not $rejected -or $fixture.writes -ne $writesBefore -or $state.pendingOperation -cne 'User') { throw 'Approval revocation before submission did not fail closed.' }
    $domain = 'example.invalid'
    $nativeUser = [ordered]@{ Name = 'BabakS'; SamAccountName = 'BabakS'; UserPrincipalName = 'pilot@example.invalid'; DisplayName = 'NON_CREDENTIAL_FIXTURE'; GivenName = 'Pilot'; Surname = 'One'; Company = 'Example'; EmailAddress = 'pilot@example.invalid'; Path = 'OU=PilotUsers,DC=example,DC=invalid'; Enabled = $false; PasswordNeverExpires = $false; ChangePasswordAtLogon = $false; OtherAttributes = @{ proxyAddresses = @('SMTP:pilot@example.invalid','smtp:old@example.invalid') } }
    $definition = @{ domainName = $domain; computerOuName = 'Computers'; userOuName = 'PilotUsers'; groupOuName = 'PilotGroups'; securityGroupName = 'SG-Pilot'; user = $nativeUser }
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($definition | ConvertTo-Json -Depth 8 -Compress)))
    $parsed = Read-LeafCanaryDefinition $encoded
    if ($parsed.Definition.user.Enabled -ne $false -or $parsed.DomainDn -cne 'DC=example,DC=invalid') { throw 'The native definition fixture differs.' }
    foreach ($kind in @('Enabled','OtherPilot','PasswordField','AnchorField','ComputerOu','MissingAddress')) {
        $invalid = $definition | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        switch ($kind) {
            'Enabled' { $invalid.user.Enabled = $true }
            'OtherPilot' { $invalid.user.SamAccountName = 'AndreL' }
            'PasswordField' { $invalid.user | Add-Member -NotePropertyName AccountPassword -NotePropertyValue 'NON_CREDENTIAL_FIXTURE' }
            'AnchorField' { $invalid.user.OtherAttributes | Add-Member -NotePropertyName 'mS-DS-ConsistencyGuid' -NotePropertyValue 'NON_CREDENTIAL_FIXTURE' }
            'ComputerOu' { $invalid.userOuName = 'Computers' }
            'MissingAddress' { $invalid.user.OtherAttributes.proxyAddresses = @() }
        }
        $rejected = $false
        try { $null = Read-LeafCanaryDefinition ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($invalid | ConvertTo-Json -Depth 8 -Compress)))) } catch { $rejected = $true }
        if (-not $rejected) { throw 'A dangerous native canary definition passed.' }
    }
    $testRoot = Join-Path ([IO.Path]::GetTempPath()) ('leafit-canary-check-' + [guid]::NewGuid().ToString('N'))
    $null = [IO.Directory]::CreateDirectory($testRoot)
    try {
        $journal = Join-Path $testRoot 'state.json'
        Save-LeafCanaryJournal $state $journal
        $saved = [IO.File]::ReadAllText($journal) | ConvertFrom-Json
        if ($saved.pendingOperation -cne 'User') { throw 'The write-ahead journal round trip failed.' }
        $state.pendingOperation = $null
        Save-LeafCanaryJournal $state $journal
        if (([IO.File]::ReadAllText($journal) | ConvertFrom-Json).pendingOperation -or @([IO.Directory]::GetFiles($testRoot)).Count -ne 1) { throw 'The atomic journal replacement left incorrect state or temporary files.' }
    } finally { if ([IO.File]::Exists($journal)) { [IO.File]::Delete($journal) }; [IO.Directory]::Delete($testRoot) }
    $nativeMarker = 'NON_CREDENTIAL_FIXTURE_MARKER'
    $nativeUser = $nativeUser | ConvertTo-Json -Depth 8 | ConvertFrom-Json
    foreach ($entry in @(@('Description',$nativeMarker),@('ObjectGUID',[guid]::NewGuid()),@('ObjectClass','user'),@('DistinguishedName','CN=BabakS,OU=PilotUsers,DC=example,DC=invalid'),@('adminCount',0),@('PrimaryGroupId',513),@('MemberOf',@('CN=SG-Pilot,OU=PilotGroups,DC=example,DC=invalid')),@('pwdLastSet',1),@('proxyAddresses',@('SMTP:pilot@example.invalid','smtp:old@example.invalid')),@('mS-DS-ConsistencyGuid',$null))) { $nativeUser | Add-Member -NotePropertyName $entry[0] -NotePropertyValue $entry[1] }
    $nativeUser | Add-Member -NotePropertyName SID -NotePropertyValue ([Security.Principal.SecurityIdentifier]::new('S-1-5-21-1000-1000-1000-1001'))
    $native = @{ user = $nativeUser; group = [pscustomobject]@{ ObjectGUID = [guid]::NewGuid(); Description = $nativeMarker; GroupCategory = 'Security'; GroupScope = 'Global'; DistinguishedName = 'CN=SG-Pilot,OU=PilotGroups,DC=example,DC=invalid'; Members = @($nativeUser.DistinguishedName); MemberOf = @(); adminCount = 0 }; ous = @([pscustomobject]@{ ObjectGUID = [guid]::NewGuid(); DistinguishedName = 'OU=PilotUsers,DC=example,DC=invalid'; Description = $nativeMarker; ProtectedFromAccidentalDeletion = $true },[pscustomobject]@{ ObjectGUID = [guid]::NewGuid(); DistinguishedName = 'OU=PilotGroups,DC=example,DC=invalid'; Description = $nativeMarker; ProtectedFromAccidentalDeletion = $true }) }
    function Get-ADObject { param($Server,$SearchBase,$LDAPFilter,[switch]$IncludeDeletedObjects,$Properties) return $native.user }
    function Get-ADUser { param($Server,$Identity,$Properties) if ('DisplayName' -notin $Properties -or 'EmailAddress' -notin $Properties) { throw 'The native readback omitted required explicit AD properties.' }; return $native.user }
    function Get-ADGroup { param($Server,$Filter,$Properties) return $native.group }
    function Get-ADOrganizationalUnit { param($Server,$Filter,$Properties) return @($native.ous | Where-Object { $_.DistinguishedName -ieq $ouDn }) }
    $nativeSnapshot = Get-LeafCanaryNativeSnapshot $parsed.Definition $parsed.DomainDn $nativeMarker
    if (@($nativeSnapshot.Values | Where-Object { $null -eq $_ -or -not $_.valid }).Count) { throw 'The actual native snapshot adapter rejected the complete disabled fixture.' }
    $replicationHash = Get-LeafCanaryReadbackHash $nativeSnapshot
    $nativeSnapshot.User.id = [guid]::NewGuid().ToString()
    if ((Get-LeafCanaryReadbackHash $nativeSnapshot) -ceq $replicationHash) { throw 'Different native object identities passed replication readback.' }
    $native.user.SID = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-1000-1000-1000-1002')
    if ((Get-LeafCanaryReadbackHash (Get-LeafCanaryNativeSnapshot $parsed.Definition $parsed.DomainDn $nativeMarker)) -ceq $replicationHash) { throw 'Different native user SIDs passed replication readback.' }
    $native.user.SID = $null
    if ((Get-LeafCanaryNativeSnapshot $parsed.Definition $parsed.DomainDn $nativeMarker).User.valid) { throw 'A missing native SID passed readback.' }
    $native.user.SID = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-1000-1000-1000-1001')
    $native.user.Enabled = $true
    if ((Get-LeafCanaryNativeSnapshot $parsed.Definition $parsed.DomainDn $nativeMarker).User.valid) { throw 'An enabled canary was accepted by native readback.' }
    $native.user.Enabled = $false
    $native.group.Members = @($native.user.DistinguishedName,'CN=Other,DC=example,DC=invalid')
    if ((Get-LeafCanaryNativeSnapshot $parsed.Definition $parsed.DomainDn $nativeMarker).Group.valid) { throw 'An extra group member was accepted by native readback.' }
    $parseTokens = $null; $parseErrors = $null
    $syntax = [Management.Automation.Language.Parser]::ParseFile($PSCommandPath,[ref]$parseTokens,[ref]$parseErrors)
    if (@($parseErrors).Count) { throw 'The canary guest source has parser errors.' }
    $fixtureBranch = @($syntax.FindAll({ param($node) $node -is [Management.Automation.Language.IfStatementAst] -and $node.Clauses[0].Item1.Extent.Text -ceq "`$Mode -ceq 'CheckOnly'" },$true))
    $peerBranch = @($syntax.FindAll({ param($node) $node -is [Management.Automation.Language.IfStatementAst] -and $node.Clauses[0].Item1.Extent.Text -ceq "`$Mode -ceq 'Verify' -and `$ExpectedReadbackSha256" },$true))
    if ($fixtureBranch.Count -ne 1 -or $peerBranch.Count -ne 1 -or $peerBranch[0].Extent.StartOffset -le $fixtureBranch[0].Extent.EndOffset) { throw 'The secondary-DC verifier is not in the real runtime path.' }
    [pscustomobject]@{ OfflineChecksPassed = $true; FiveOperationPreviewAndCreateChecked = $true; RepeatDoesNotRewritePassword = $true; ExactStandingExecutionApprovalRequired = $true; PendingAndUnownedObjectsBlocked = $true; RevocationBeforeSubmitBlocked = $true; DangerousNativeDefinitionsRejected = $true; AtomicMetadataJournalRoundTripVerified = $true; ActualNativeSnapshotAdapterMockVerified = $true; NativeGuidSidAndMembershipReplicationHashVerified = $true; DirectoryOrCloudAccess = $false }
    return
}

$lock = $null
$securePassword = $null
$metrics = @{ attempts = 0 }
try {
    foreach ($hash in @($ExpectedComputerSha256,$ExpectedDomainSha256)) { if ($hash -cnotmatch '^[A-F0-9]{64}$') { throw 'Exact reviewed DC and domain hashes are required.' } }
    $parsed = Read-LeafCanaryDefinition $DefinitionBase64
    $definition = $parsed.Definition
    $sourceHash = Get-LeafCanaryHash ([IO.File]::ReadAllText($PSCommandPath).Replace("`r`n","`n"))
    $system = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if (-not $system.PartOfDomain -or $system.DomainRole -lt 4 -or (Get-LeafCanaryHash $env:COMPUTERNAME.Trim().ToLowerInvariant()) -cne $ExpectedComputerSha256 -or (Get-LeafCanaryHash $system.Domain.Trim().ToLowerInvariant()) -cne $ExpectedDomainSha256 -or (Get-LeafCanaryHash $definition.domainName.Trim().ToLowerInvariant()) -cne $ExpectedDomainSha256) { throw 'The exact reviewed domain controller binding failed.' }
    $null = Import-Module ActiveDirectory -ErrorAction Stop -WarningAction SilentlyContinue
    $domain = Get-ADDomain -Server localhost -ErrorAction Stop
    $forest = Get-ADForest -Server localhost -ErrorAction Stop
    $controller = Get-ADDomainController -Server localhost -Identity $env:COMPUTERNAME -ErrorAction Stop
    if ($domain.DistinguishedName -ine $parsed.DomainDn -or $domain.DNSRoot -ine $definition.domainName -or @($forest.Domains).Count -ne 1 -or $controller.IsReadOnly -ne $false) { throw 'The writable single-domain target was not verified.' }
    $suffix = ([string]$definition.user.UserPrincipalName -split '@')[1]
    if ($suffix -notin @($forest.UPNSuffixes) -and $suffix -ine $domain.DNSRoot) { throw 'The reviewed public UPN suffix is unavailable.' }
    $schema = Get-ADRootDSE -Server localhost -ErrorAction Stop
    foreach ($attribute in @('mail','proxyAddresses','mS-DS-ConsistencyGuid')) { if (@(Get-ADObject -Server localhost -SearchBase $schema.schemaNamingContext -LDAPFilter ('(lDAPDisplayName=' + $attribute + ')') -ErrorAction Stop).Count -ne 1) { throw 'A supported native canary attribute is unavailable.' } }
    $root = Get-LeafCanaryJournalRoot -Create:($Mode -ceq 'Apply')
    $statePath = Join-Path $root ($parsed.Hash + '.json')
    $lockPath = Join-Path $root 'canary.lock'
    foreach ($path in @($statePath,$lockPath)) { if ([IO.File]::Exists($path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'A private guest journal path is a reparse point.' } }
    if ($Mode -ceq 'Apply') { $lock = [IO.File]::Open($lockPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None) }
    elseif ([IO.File]::Exists($lockPath)) { $lock = [IO.File]::Open($lockPath,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None) }
    elseif ([IO.File]::Exists($statePath)) { throw 'A retained journal without its owned lock requires review.' }
    $marker = 'LeafIT disabled pilot canary; definition=' + $parsed.Hash
    $state = [ordered]@{ schemaVersion = 1; definitionSha256 = $parsed.Hash; sourceSha256 = $sourceHash; computerSha256 = $ExpectedComputerSha256; domainSha256 = $ExpectedDomainSha256; marker = $marker; ids = [ordered]@{}; pendingOperation = $null; phase = 'Prepared' }
    if ([IO.File]::Exists($statePath)) {
        if ((Get-Item -LiteralPath $statePath).Length -gt 16384) { throw 'The private journal exceeds its bounded metadata size.' }
        $stored = [IO.File]::ReadAllText($statePath) | ConvertFrom-Json -ErrorAction Stop
        foreach ($property in @('definitionSha256','sourceSha256','computerSha256','domainSha256','marker')) { if ([string]$stored.$property -cne [string]$state[$property]) { throw 'The existing guest journal is bound to another definition, source or target.' } }
        if ($stored.schemaVersion -ne 1 -or $stored.phase -cnotin @('Prepared','Partial','Complete')) { throw 'The retained guest journal schema differs.' }
        foreach ($property in $stored.ids.PSObject.Properties) { if ($property.Name -cnotin @('UserOu','GroupOu','Group','User','Membership') -or [string]$property.Value -notmatch '^[a-fA-F0-9-]{36}(?::[a-fA-F0-9-]{36})?$') { throw 'A retained native object identity is malformed.' }; $state.ids[$property.Name] = [string]$property.Value }
        $state.pendingOperation = $stored.pendingOperation
        $state.phase = [string]$stored.phase
        if ($state.phase -ceq 'Complete' -and $state.ids.Count -ne 5) { throw 'A completed journal is missing an object binding.' }
    }
    $approval = $null
    if ($Mode -ceq 'Apply') {
        if ([string]::IsNullOrWhiteSpace($ApprovalBase64) -or $ApprovalBase64.Length -gt 16384) { throw 'A separately approved bounded execution receipt is required.' }
        $approval = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($ApprovalBase64)) | ConvertFrom-Json -ErrorAction Stop
    }
    $read = { Get-LeafCanaryNativeSnapshot $definition $parsed.DomainDn $marker }
    $check = { Assert-LeafCanaryApproval $approval $parsed.Hash $sourceHash $ExpectedComputerSha256 $ExpectedDomainSha256 }
    $save = { param($Value) Save-LeafCanaryJournal $Value $statePath }
    $write = { param($Step,$Marker) $metrics.attempts++; Invoke-LeafCanaryNativeWrite $Step $Marker $definition $parsed.DomainDn $securePassword }
    if ($Mode -ceq 'Verify' -and $ExpectedReadbackSha256) {
        if ($ExpectedReadbackSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'The separately verified native object readback hash is malformed.' }
        $snapshot = & $read
        $readbackHash = Get-LeafCanaryReadbackHash $snapshot
        if ($readbackHash -cne $ExpectedReadbackSha256) { throw 'The second DC has not converged to the exact owned object identities, SID and membership.' }
        'LEAFIT_PILOT_CANARY_RESULT=' + (@{ status = 'NoChange'; proposedOperations = 0; mutationRequests = 0; canaryEnabled = $false; matchingOrSyncChanged = $false; objectBindingsSha256 = $readbackHash } | ConvertTo-Json -Compress)
        return
    }
    if ($Mode -ceq 'Apply') {
        $null = & $check
        if ($state.pendingOperation) { throw 'An uncertain guest submission must not be replayed.' }
        $snapshot = & $read
        Assert-LeafCanarySnapshot $snapshot $state
        if ($null -eq $snapshot.User) { if ([string]::IsNullOrEmpty($CanaryPassword)) { throw 'Initial canary creation requires the separately approved protected input.' }; $securePassword = ConvertTo-SecureString $CanaryPassword -AsPlainText -Force }
    }
    $CanaryPassword = $null
    $result = Invoke-LeafCanaryOperations $Mode $state $read $write $save $check
    if ($result.status -cne 'Preview') { $result.objectBindingsSha256 = Get-LeafCanaryReadbackHash (& $read) }
    'LEAFIT_PILOT_CANARY_RESULT=' + ($result | ConvertTo-Json -Depth 5 -Compress)
} catch {
    'LEAFIT_PILOT_CANARY_RESULT=' + (@{ status = 'Stopped'; errorType = $_.Exception.GetType().Name; errorCommand = [string]$_.InvocationInfo.MyCommand.Name; errorLine = $_.InvocationInfo.ScriptLineNumber; attemptedDirectoryWrites = $metrics.attempts; directoryChangesMayHaveOccurred = $metrics.attempts -gt 0; passwordReturned = $false } | ConvertTo-Json -Compress)
    exit 1
} finally {
    if ($securePassword) { $securePassword.Dispose() }
    if ($lock) { $lock.Dispose() }
    $CanaryPassword = $null
    $ApprovalBase64 = $null
    $DefinitionBase64 = $null
    $approval = $null
    $definition = $null
}