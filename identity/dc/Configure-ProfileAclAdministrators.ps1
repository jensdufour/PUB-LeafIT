#requires -Version 5.1
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$Mode = 'Preview',
    [string]$MetadataBase64,
    [string]$ApprovalBase64
)

$ErrorActionPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $WarningPreference = $InformationPreference = 'SilentlyContinue'

function Get-LeafAclAdminHash {
    param([string]$Text, [switch]$Exact)
    $algorithm = [Security.Cryptography.SHA256]::Create()
    if (-not $Exact) { $Text = $Text.Trim().ToLowerInvariant() }
    try { ([BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-', '') } finally { $algorithm.Dispose() }
}

function Get-LeafAclAdminCanonicalSourceHash {
    param([string]$Text)
    Get-LeafAclAdminHash ($Text.Replace("`r`n", "`n").TrimEnd([char[]]"`r`n") + "`n") -Exact
}

function Get-LeafAclAdminSnapshotHash {
    param($Snapshot)
    Get-LeafAclAdminHash (ConvertTo-Json -InputObject $Snapshot -Depth 6 -Compress) -Exact
}

function Assert-LeafAclAdminApproval {
    param($Approval, [string]$MetadataHash, [string]$SourceHash, $Snapshot)
    $fields = @('scope', 'operatorApproved', 'metadataSha256', 'guestSourceSha256', 'snapshotSha256', 'expectedAdministratorGuidSha256', 'expectedAdministratorSidSha256')
    if ($Approval -isnot [pscustomobject] -or @($Approval.PSObject.Properties).Count -ne $fields.Count -or @($Approval.PSObject.Properties | Where-Object { $_.Name -cnotin $fields }).Count -or $Approval.scope -isnot [string] -or $Approval.scope -cne 'CreateProfileAclAdministratorsOnly' -or $Approval.operatorApproved -isnot [bool] -or -not $Approval.operatorApproved) { throw 'ExactAdministratorGroupApprovalRequired' }
    foreach ($field in $fields[2..6]) { if ($Approval.$field -isnot [string] -or $Approval.$field -cnotmatch '^[A-F0-9]{64}$') { throw 'ExactApprovalDigestsRequired' } }
    if ($Approval.metadataSha256 -cne $MetadataHash -or $Approval.guestSourceSha256 -cne $SourceHash) { throw 'ApprovalSourceOrMetadataChanged' }
    if ($null -ne $Snapshot -and ($Approval.snapshotSha256 -cne (Get-LeafAclAdminSnapshotHash $Snapshot) -or $Approval.expectedAdministratorGuidSha256 -cne $Snapshot.administratorGuidSha256 -or $Approval.expectedAdministratorSidSha256 -cne $Snapshot.administratorSidSha256)) { throw 'ApprovalSnapshotOrAdministratorChanged' }
}

function Assert-LeafAclAdminMetadata {
    param($Metadata)
    $fields = @('nonce', 'administratorSam', 'groupName', 'groupSam', 'original')
    if ($Metadata -isnot [pscustomobject] -or @($Metadata.PSObject.Properties).Count -ne $fields.Count -or @($Metadata.PSObject.Properties | Where-Object { $_.Name -cnotin $fields }).Count -or $Metadata.nonce -isnot [string] -or $Metadata.administratorSam -isnot [string] -or $Metadata.groupName -isnot [string] -or $Metadata.groupSam -isnot [string] -or $Metadata.original -isnot [pscustomobject] -or $Metadata.nonce -cnotmatch '^[a-f0-9]{32}$' -or $Metadata.administratorSam -cnotmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,19}$' -or $Metadata.administratorSam -in @('BabakS', 'AndreL', 'AadiK') -or $Metadata.groupName -cne 'Profile ACL Administrators' -or $Metadata.groupSam -cne 'ProfileAclAdmins') { throw 'ExactAdministratorGroupMetadataRequired' }
    foreach ($field in @('definitionSha256', 'originalGuestSourceSha256', 'computerSha256', 'domainSha256', 'groupDnSha256', 'domainSidSha256', 'cloudGroupSidSha256')) { if ([string]$Metadata.original.$field -cnotmatch '^[A-F0-9]{64}$') { throw 'OriginalGroupProofBindingsRequired' } }
}

function Assert-LeafAclAdminSnapshot {
    param($Snapshot, [int]$ExpectedCollisions = 0)
    foreach ($field in @('originalGroupOwned', 'groupOuOwned', 'groupOuProtected', 'administratorEnabled', 'administratorDomainSidMatches', 'administratorHasDomainAdminMembership', 'pilotMembersUnchanged')) { if ($Snapshot.$field -isnot [bool] -or -not $Snapshot.$field) { throw 'ExactNativeAdministratorAndGroupOuRequired' } }
    foreach ($field in @('administratorGuidSha256', 'administratorSidSha256', 'groupOuGuidSha256', 'groupOuDnSha256', 'pilotGroupGuidSha256', 'pilotGroupSidSha256')) { if ([string]$Snapshot.$field -cnotmatch '^[A-F0-9]{64}$') { throw 'NativeAdministratorIdentityDigestsRequired' } }
    if (($Snapshot.collisionCount -isnot [int] -and $Snapshot.collisionCount -isnot [long]) -or $Snapshot.collisionCount -ne $ExpectedCollisions) { throw 'AdministratorGroupNameCollision' }
}

function Copy-LeafAclAdminSnapshot {
    param($Snapshot)
    $copy = [ordered]@{}
    foreach ($field in @('originalGroupOwned', 'groupOuOwned', 'groupOuProtected', 'administratorEnabled', 'administratorDomainSidMatches', 'administratorHasDomainAdminMembership', 'pilotMembersUnchanged', 'administratorGuidSha256', 'administratorSidSha256', 'groupOuGuidSha256', 'groupOuDnSha256', 'pilotGroupGuidSha256', 'pilotGroupSidSha256', 'collisionCount')) { $copy[$field] = $Snapshot.$field }
    return $copy
}

function Read-LeafAclAdminJson {
    param([string]$Base64)
    if (-not $Base64 -or $Base64.Length -gt 16384) { throw 'BoundedAdministratorJsonRequired' }
    $text = [Text.UTF8Encoding]::new($false, $true).GetString([Convert]::FromBase64String($Base64))
    if (-not $text.TrimStart().StartsWith('{', [StringComparison]::Ordinal)) { throw 'AdministratorJsonObjectRequired' }
    $value = ConvertFrom-Json -InputObject $text -ErrorAction Stop
    if ($value -isnot [pscustomobject]) { throw 'AdministratorJsonObjectRequired' }
    return @{ text = $text; value = $value; hash = Get-LeafAclAdminHash $text -Exact }
}

function Assert-LeafAclAdminGuid {
    param([string]$Value)
    $parsed = [guid]::Empty
    if (-not [guid]::TryParseExact($Value, 'D', [ref]$parsed) -or $parsed -eq [guid]::Empty) { throw 'ExactNativeObjectGuidRequired' }
}

function Assert-LeafAclAdminJournalProtection {
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'AdministratorJournalReparsePointRejected' }
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    Assert-LeafAclAdminJournalAcl $acl
}

function Assert-LeafAclAdminJournalAcl {
    param($Acl)
    $rules = @($Acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    if ($Acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cnotin @('S-1-5-18', 'S-1-5-32-544') -or -not $Acl.AreAccessRulesProtected -or @($rules | Where-Object { $_.AccessControlType -ne 'Allow' -or $_.IdentityReference.Value -cnotin @('S-1-5-18', 'S-1-5-32-544') }).Count) { throw 'AdministratorJournalProtectionRequired' }
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) { if (-not @($rules | Where-Object { $_.IdentityReference.Value -ceq $sid -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl }).Count) { throw 'AdministratorJournalOwnerAccessRequired' } }
}

function Set-LeafAclAdminNewJournalProtection {
    param([string]$Path, [switch]$Directory)
    if ((Get-Item -LiteralPath $Path -Force -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'AdministratorJournalReparsePointRejected' }
    $security = if ($Directory) { [Security.AccessControl.DirectorySecurity]::new() } else { [Security.AccessControl.FileSecurity]::new() }
    $security.SetAccessRuleProtection($true, $false)
    $security.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-18'))
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $identity = [Security.Principal.SecurityIdentifier]::new($sid)
        $rule = if ($Directory) { [Security.AccessControl.FileSystemAccessRule]::new($identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow') } else { [Security.AccessControl.FileSystemAccessRule]::new($identity, 'FullControl', 'Allow') }
        $null = $security.AddAccessRule($rule)
    }
    $null = Set-Acl -LiteralPath $Path -AclObject $security -ErrorAction Stop
    Assert-LeafAclAdminJournalProtection $Path
}

function Get-LeafAclAdminJournalRoot {
    param([switch]$Create)
    $parent = [Environment]::GetFolderPath('CommonApplicationData')
    for ($ancestor = $parent; $ancestor; $ancestor = [IO.Path]::GetDirectoryName($ancestor)) { if ((Get-Item -LiteralPath $ancestor -Force -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'AdministratorJournalAncestorReparsePointRejected' } }
    $path = Join-Path $parent 'LeafIT-ProfileAclAdministrators'
    if ([IO.File]::Exists($path)) { throw 'AdministratorJournalDirectoryRequired' }
    if (-not [IO.Directory]::Exists($path)) {
        if (-not $Create) { return $path }
        $null = [IO.Directory]::CreateDirectory($path)
        Set-LeafAclAdminNewJournalProtection $path -Directory
    }
    Assert-LeafAclAdminJournalProtection $path
    return $path
}

function Open-LeafAclAdminJournalLock {
    $root = Get-LeafAclAdminJournalRoot -Create
    $path = Join-Path $root 'profile-acl-administrators.lock'
    if (-not [IO.File]::Exists($path)) {
        $created = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $created.Dispose()
        Set-LeafAclAdminNewJournalProtection $path
    }
    Assert-LeafAclAdminJournalProtection $path
    if ((Get-Item -LiteralPath $path -Force).Length -ne 0) { throw 'EmptyAdministratorJournalLockRequired' }
    return [IO.FileStream]::new($path, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
}

function Read-LeafAclAdminJournal {
    param([string]$MetadataHash)
    $root = Get-LeafAclAdminJournalRoot
    $path = Join-Path $root ($MetadataHash + '.json')
    if (-not [IO.File]::Exists($path)) { return $null }
    Assert-LeafAclAdminJournalProtection $path
    if ((Get-Item -LiteralPath $path -Force).Length -gt 16384) { throw 'BoundedAdministratorJournalRequired' }
    return (ConvertFrom-LeafAclAdminJournalText ([IO.File]::ReadAllText($path, [Text.UTF8Encoding]::new($false, $true))))
}

function ConvertFrom-LeafAclAdminJournalText {
    param([string]$Text)
    if (-not $Text.TrimStart().StartsWith('{', [StringComparison]::Ordinal)) { throw 'ExistingAdministratorJournalObjectRequired' }
    $state = ConvertFrom-Json -InputObject $Text -ErrorAction Stop
    if ($state -isnot [pscustomobject]) { throw 'ExistingAdministratorJournalObjectRequired' }
    return $state
}

function Save-LeafAclAdminJournal {
    param($State, [string]$MetadataHash)
    $root = Get-LeafAclAdminJournalRoot
    Assert-LeafAclAdminJournalProtection $root
    $path = Join-Path $root ($MetadataHash + '.json')
    if ([IO.File]::Exists($path)) { Assert-LeafAclAdminJournalProtection $path }
    $temporary = $path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    $stream = $null
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $State -Depth 10 -Compress))
        if ($bytes.Length -gt 16384) { throw 'BoundedAdministratorJournalRequired' }
        $stream = [IO.File]::Open($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $stream.Dispose(); $stream = $null
        Set-LeafAclAdminNewJournalProtection $temporary
        $stream = [IO.File]::Open($temporary, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
        $stream.Dispose(); $stream = $null
        Assert-LeafAclAdminJournalProtection $root
        if ([IO.File]::Exists($path)) {
            Assert-LeafAclAdminJournalProtection $path
            [IO.File]::Replace($temporary, $path, [System.Management.Automation.Language.NullString]::Value)
        } else { [IO.File]::Move($temporary, $path) }
        Assert-LeafAclAdminJournalProtection $path
    } finally {
        if ($stream) { $stream.Dispose() }
        if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
    }
}

function Assert-LeafAclAdminJournal {
    param($State, $Metadata, [string]$MetadataHash, [string]$SourceHash, [string]$ExpectedPending)
    if ($null -eq $State) { return }
    $fields = @('schemaVersion', 'metadataSha256', 'guestSourceSha256', 'nonce', 'marker', 'originalSnapshot', 'originalSnapshotSha256', 'administratorGuid', 'administratorSidSha256', 'groupOuGuid', 'administratorStateSha256', 'pilotMembersSha256', 'groupGuid', 'groupSidSha256', 'phase', 'pendingOperation')
    $names = if ($State -is [Collections.IDictionary]) { @($State.Keys) } else { @($State.PSObject.Properties.Name) }
    $snapshotNames = if ($State.originalSnapshot -is [Collections.IDictionary]) { @($State.originalSnapshot.Keys) } else { @($State.originalSnapshot.PSObject.Properties.Name) }
    $original = Copy-LeafAclAdminSnapshot $State.originalSnapshot
    if ($names.Count -ne $fields.Count -or @($names | Where-Object { $_ -cnotin $fields }).Count -or $snapshotNames.Count -ne $original.Count -or @($snapshotNames | Where-Object { $_ -cnotin @($original.Keys) }).Count) { throw 'ExactAdministratorJournalSchemaRequired' }
    if ($State.schemaVersion -ne 1 -or $State.metadataSha256 -cne $MetadataHash -or $State.guestSourceSha256 -cne $SourceHash -or $State.nonce -cne $Metadata.nonce -or $State.marker -cne ('LeafIT Profile ACL Administrators; metadata=' + $MetadataHash + '; nonce=' + $Metadata.nonce) -or $State.phase -cnotin @('Prepared', 'GroupCreated', 'Complete')) { throw 'ExactOwnedAdministratorJournalRequired' }
    if (($ExpectedPending -and $State.pendingOperation -cne $ExpectedPending) -or (-not $ExpectedPending -and $null -ne $State.pendingOperation) -or ($ExpectedPending -and $ExpectedPending -cnotin @('Group', 'Membership'))) { throw 'UncertainAdministratorWriteMustNotReplay' }
    if (($ExpectedPending -ceq 'Group' -and $State.phase -cne 'Prepared') -or ($ExpectedPending -ceq 'Membership' -and $State.phase -cne 'GroupCreated')) { throw 'ExactAdministratorIntentPhaseRequired' }
    Assert-LeafAclAdminGuid $State.administratorGuid
    Assert-LeafAclAdminGuid $State.groupOuGuid
    Assert-LeafAclAdminSnapshot $original
    if ($State.originalSnapshotSha256 -cne (Get-LeafAclAdminSnapshotHash $original) -or (Get-LeafAclAdminHash $State.administratorGuid) -cne $original.administratorGuidSha256 -or $State.administratorSidSha256 -cne $original.administratorSidSha256 -or (Get-LeafAclAdminHash $State.groupOuGuid) -cne $original.groupOuGuidSha256) { throw 'OriginalAdministratorJournalBindingsChanged' }
    foreach ($field in @('administratorStateSha256', 'pilotMembersSha256')) { if ([string]$State.$field -cnotmatch '^[A-F0-9]{64}$') { throw 'AdministratorPreservationDigestsRequired' } }
    if ($State.phase -ceq 'Prepared') { if ($null -ne $State.groupGuid -or $null -ne $State.groupSidSha256) { throw 'UnrecordedAdministratorGroupRequired' } }
    else {
        Assert-LeafAclAdminGuid $State.groupGuid
        if ([string]$State.groupSidSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'OwnedAdministratorGroupSidRequired' }
    }
}

function Assert-LeafAclAdminContext {
    param($Context, $Metadata, $State, [string]$CreatedGuid, [switch]$MembershipWritten)
    Assert-LeafAclAdminGuid ([string]$Context.administratorGuid)
    Assert-LeafAclAdminGuid ([string]$Context.groupOuGuid)
    $group = $Context.group
    Assert-LeafAclAdminSnapshot $Context.snapshot -ExpectedCollisions $(if ($null -eq $group) { 0 } else { 1 })
    if ((Get-LeafAclAdminHash ([string]$Context.administratorGuid)) -cne $Context.snapshot.administratorGuidSha256 -or (Get-LeafAclAdminHash $Context.administratorSid) -cne $Context.snapshot.administratorSidSha256 -or (Get-LeafAclAdminHash ([string]$Context.groupOuGuid)) -cne $Context.snapshot.groupOuGuidSha256 -or (Get-LeafAclAdminHash $Context.groupOuDn) -cne $Context.snapshot.groupOuDnSha256 -or @($Context.collisions).Count -ne $Context.snapshot.collisionCount) { throw 'NativeAdministratorContextChanged' }
    foreach ($field in @('administratorStateSha256', 'pilotMembersSha256')) { if ([string]$Context.$field -cnotmatch '^[A-F0-9]{64}$') { throw 'CurrentAdministratorPreservationDigestsRequired' } }
    if ($null -ne $State) {
        $original = Copy-LeafAclAdminSnapshot $State.originalSnapshot
        foreach ($entry in $original.GetEnumerator()) { if ($entry.Key -cne 'collisionCount' -and $Context.snapshot.($entry.Key) -cne $entry.Value) { throw 'OriginalAdministratorPreflightChanged' } }
        if ($Context.administratorStateSha256 -cne $State.administratorStateSha256 -or $Context.pilotMembersSha256 -cne $State.pilotMembersSha256) { throw 'AdministratorOrPilotSettingsChanged' }
    }
    if ($null -eq $group) {
        if ($CreatedGuid -or ($null -ne $State -and $State.groupGuid)) { throw 'OwnedAdministratorGroupMissing' }
        return
    }
    if ($null -eq $State) { throw 'UnownedAdministratorGroupCollision' }
    $expectedGuid = [string]$State.groupGuid
    if (-not $expectedGuid) {
        if ($State.pendingOperation -cne 'Group' -or $State.phase -cne 'Prepared' -or -not $CreatedGuid) { throw 'AdministratorGroupNameAdoptionRejected' }
        Assert-LeafAclAdminGuid $CreatedGuid
        $expectedGuid = $CreatedGuid
    }
    $collision = @($Context.collisions)[0]
    $expectedDn = 'CN=' + $Metadata.groupName + ',' + $Context.groupOuDn
    if ([string]$group.ObjectGUID -ine $expectedGuid -or [string]$collision.ObjectGUID -ine $expectedGuid -or $collision.isDeleted -eq $true -or [string]$collision.ObjectClass -cne 'group' -or $group.Name -cne $Metadata.groupName -or $group.SamAccountName -cne $Metadata.groupSam -or $group.Description -cne $State.marker -or [string]$group.GroupCategory -cne 'Security' -or [string]$group.GroupScope -cne 'Global' -or [string]$group.DistinguishedName -ine $expectedDn -or $group.adminCount -eq 1 -or $group.isCriticalSystemObject -eq $true -or @($group.MemberOf).Count) { throw 'ExactUnprivilegedOwnedAdministratorGroupRequired' }
    $sid = [string]$group.SID.Value
    if ($sid -cnotmatch ('^' + [regex]::Escape($Context.domainSid) + '-([0-9]+)$') -or [long]$Matches[1] -lt 1000 -or (Get-LeafAclAdminHash ([string]$group.ObjectGUID)) -ceq $Context.snapshot.administratorGuidSha256 -or (Get-LeafAclAdminHash ([string]$group.ObjectGUID)) -ceq $Context.snapshot.pilotGroupGuidSha256 -or (Get-LeafAclAdminHash $sid) -ceq $Context.snapshot.pilotGroupSidSha256 -or ($State.groupSidSha256 -and (Get-LeafAclAdminHash $sid) -cne $State.groupSidSha256)) { throw 'UnprivilegedOwnedAdministratorGroupIdentityRequired' }
    $expectedMembers = if ($State.phase -ceq 'Complete' -or $MembershipWritten) { 1 } else { 0 }
    $members = @($Context.groupMembers)
    $backlinks = @($Context.administratorMemberOf | Where-Object { [string]$_ -ieq $expectedDn })
    if (@($group.Members).Count -ne $expectedMembers -or $members.Count -ne $expectedMembers -or $backlinks.Count -ne $expectedMembers) { throw 'ExactAdministratorOnlyMembershipRequired' }
    if ($expectedMembers -and ([string]$group.Members[0] -ine $Context.administratorDn -or [string]$members[0].ObjectGUID -ine [string]$Context.administratorGuid -or [string]$members[0].SID.Value -cne $Context.administratorSid -or [string]$members[0].ObjectClass -cne 'user')) { throw 'ExactNativeAdministratorMemberRequired' }
}

function New-LeafAclAdminResult {
    param([string]$Status, $Metadata, $Context, $State, $Counter)
    $snapshot = Copy-LeafAclAdminSnapshot $Context.snapshot
    if ($null -ne $State -and $State.phase -ceq 'Complete') { $snapshot.ownedGroup = [ordered]@{ guidSha256 = Get-LeafAclAdminHash ([string]$Context.group.ObjectGUID); sidSha256 = Get-LeafAclAdminHash ([string]$Context.group.SID.Value); memberCount = 1; ownerMarkerVerified = $true; placementVerified = $true } }
    return [ordered]@{ schemaVersion = 1; status = $Status; nonce = $Metadata.nonce; snapshot = $snapshot; directoryWrites = $Counter.directoryWrites; credentialsRead = $false }
}

function Invoke-LeafAclAdminLifecycle {
    param([string]$OperationMode, $Metadata, [string]$MetadataHash, [string]$SourceHash, $Counter, [scriptblock]$ReadContext, [scriptblock]$ReadState, [scriptblock]$SaveState, [scriptblock]$OpenLock, [scriptblock]$WriteOperation, [scriptblock]$CheckApproval)
    if ($OperationMode -cnotin @('Preview', 'Apply', 'Verify')) { throw 'AdministratorLifecycleModeRequired' }
    Assert-LeafAclAdminMetadata $Metadata
    if ($OperationMode -ceq 'Apply') { $null = & $CheckApproval $null }
    $state = & $ReadState
    Assert-LeafAclAdminJournal $state $Metadata $MetadataHash $SourceHash
    $context = & $ReadContext $state $null
    Assert-LeafAclAdminContext $context $Metadata $state
    $baseline = if ($null -eq $state) { $context.snapshot } else { Copy-LeafAclAdminSnapshot $state.originalSnapshot }
    if ($OperationMode -ceq 'Apply') { $null = & $CheckApproval $baseline }
    if ($OperationMode -ceq 'Preview') { return (New-LeafAclAdminResult 'PreviewVerified' $Metadata $context $state $Counter) }
    if ($null -ne $state -and $state.phase -ceq 'Complete') { return (New-LeafAclAdminResult 'VerifiedNoChange' $Metadata $context $state $Counter) }
    if ($OperationMode -ceq 'Verify') { throw 'CompletedOwnedAdministratorGroupRequired' }
    $lock = $null
    try {
        $lock = & $OpenLock
        if ($null -eq $lock) { throw 'ExclusiveAdministratorJournalLockRequired' }
        $state = & $ReadState
        Assert-LeafAclAdminJournal $state $Metadata $MetadataHash $SourceHash
        $context = & $ReadContext $state $null
        Assert-LeafAclAdminContext $context $Metadata $state
        $baseline = if ($null -eq $state) { $context.snapshot } else { Copy-LeafAclAdminSnapshot $state.originalSnapshot }
        $null = & $CheckApproval $baseline
        if ($null -ne $state -and $state.phase -ceq 'Complete') { return (New-LeafAclAdminResult 'VerifiedNoChange' $Metadata $context $state $Counter) }
        if ($null -eq $state) {
            $state = [ordered]@{ schemaVersion = 1; metadataSha256 = $MetadataHash; guestSourceSha256 = $SourceHash; nonce = $Metadata.nonce; marker = 'LeafIT Profile ACL Administrators; metadata=' + $MetadataHash + '; nonce=' + $Metadata.nonce; originalSnapshot = Copy-LeafAclAdminSnapshot $context.snapshot; originalSnapshotSha256 = Get-LeafAclAdminSnapshotHash $context.snapshot; administratorGuid = [string]$context.administratorGuid; administratorSidSha256 = $context.snapshot.administratorSidSha256; groupOuGuid = [string]$context.groupOuGuid; administratorStateSha256 = $context.administratorStateSha256; pilotMembersSha256 = $context.pilotMembersSha256; groupGuid = $null; groupSidSha256 = $null; phase = 'Prepared'; pendingOperation = $null }
        }
        foreach ($step in @('Group', 'Membership')) {
            if ($step -ceq 'Group' -and $state.phase -cne 'Prepared') { continue }
            $null = & $CheckApproval $baseline
            $context = & $ReadContext $state $null
            Assert-LeafAclAdminContext $context $Metadata $state
            $state.pendingOperation = $step
            $null = & $SaveState $state
            $saved = & $ReadState
            Assert-LeafAclAdminJournal $saved $Metadata $MetadataHash $SourceHash -ExpectedPending $step
            if ((ConvertTo-Json -InputObject $saved -Depth 10 -Compress) -cne (ConvertTo-Json -InputObject $state -Depth 10 -Compress)) { throw 'FlushedAdministratorIntentReadbackRequired' }
            $null = & $CheckApproval $baseline
            $context = & $ReadContext $state $null
            Assert-LeafAclAdminContext $context $Metadata $state
            $createdGuid = & $WriteOperation $step $context $state
            if ($step -ceq 'Group') { Assert-LeafAclAdminGuid ([string]$createdGuid) }
            $context = & $ReadContext $state $(if ($step -ceq 'Group') { [string]$createdGuid } else { $null })
            Assert-LeafAclAdminContext $context $Metadata $state -CreatedGuid $(if ($step -ceq 'Group') { [string]$createdGuid } else { $null }) -MembershipWritten:($step -ceq 'Membership')
            $null = & $CheckApproval $baseline
            if ($step -ceq 'Group') { $state.groupGuid = ([guid]$context.group.ObjectGUID).ToString('D'); $state.groupSidSha256 = Get-LeafAclAdminHash ([string]$context.group.SID.Value) }
            $state.phase = if ($step -ceq 'Group') { 'GroupCreated' } else { 'Complete' }
            $state.pendingOperation = $null
            $null = & $SaveState $state
            $saved = & $ReadState
            Assert-LeafAclAdminJournal $saved $Metadata $MetadataHash $SourceHash
            if ((ConvertTo-Json -InputObject $saved -Depth 10 -Compress) -cne (ConvertTo-Json -InputObject $state -Depth 10 -Compress)) { throw 'CompletedAdministratorCheckpointReadbackRequired' }
        }
        $context = & $ReadContext $state $null
        Assert-LeafAclAdminContext $context $Metadata $state
        return (New-LeafAclAdminResult 'AppliedGroupAndMembership' $Metadata $context $state $Counter)
    } finally { if ($null -ne $lock) { $lock.Dispose() } }
}

function Read-LeafAclAdminOriginalGroup {
    param($Original)
    $journalRoot = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'LeafIT-PilotCanary'
    $statePath = Join-Path $journalRoot ($Original.definitionSha256 + '.json')
    foreach ($path in @($journalRoot, $statePath)) { $item = Get-Item -LiteralPath $path -Force; if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'OriginalPilotJournalReparsePointRejected' } }
    if ((Get-Item -LiteralPath $statePath).Length -gt 16384) { throw 'OriginalPilotJournalBoundRequired' }
    $acl = Get-Acl -LiteralPath $journalRoot
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    if ($owner -cnotin @('S-1-5-18', 'S-1-5-32-544') -or -not $acl.AreAccessRulesProtected -or @($rules | Where-Object { $_.AccessControlType -ne 'Allow' -or $_.IdentityReference.Value -cnotin @('S-1-5-18', 'S-1-5-32-544') }).Count) { throw 'OriginalPilotJournalProtectionRequired' }
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) { if (-not @($rules | Where-Object { $_.IdentityReference.Value -ceq $sid -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl }).Count) { throw 'OriginalPilotJournalOwnerAccessRequired' } }
    $state = [IO.File]::ReadAllText($statePath) | ConvertFrom-Json
    if ($state.schemaVersion -ne 1 -or $state.phase -cne 'Complete' -or $state.pendingOperation -or $state.definitionSha256 -cne $Original.definitionSha256 -or $state.sourceSha256 -cne $Original.originalGuestSourceSha256 -or $state.computerSha256 -cne $Original.computerSha256 -or $state.domainSha256 -cne $Original.domainSha256 -or $state.marker -cne ('LeafIT disabled pilot canary; definition=' + $Original.definitionSha256)) { throw 'OriginalCompletedPilotJournalRequired' }
    $guid = [guid]::Empty
    if (-not [guid]::TryParse([string]$state.ids.Group, [ref]$guid) -or $guid -eq [guid]::Empty) { throw 'OriginalPilotGroupGuidRequired' }
    $group = Get-ADGroup -Server localhost -Identity $guid -Properties Description, Members, MemberOf, adminCount
    if ($group.Description -cne $state.marker -or [string]$group.GroupCategory -cne 'Security' -or [string]$group.GroupScope -cne 'Global' -or $group.adminCount -eq 1 -or @($group.MemberOf).Count -or (Get-LeafAclAdminHash $group.DistinguishedName) -cne $Original.groupDnSha256 -or (Get-LeafAclAdminHash $group.SID.Value) -cne $Original.cloudGroupSidSha256) { throw 'OriginalOwnedPilotGroupRequired' }
    $expectedMembers = @()
    foreach ($alias in @('BabakS', 'AndreL')) {
        $expected = @($Original.users | Where-Object { $_.logicalAlias -ceq $alias })
        $user = Get-ADUser -Server localhost -Identity $alias
        if ($expected.Count -ne 1 -or (Get-LeafAclAdminHash ([string]$user.ObjectGUID)) -cne $expected[0].guidSha256 -or (Get-LeafAclAdminHash $user.SID.Value) -cne $expected[0].sidSha256) { throw 'OriginalPilotIdentityChanged' }
        $expectedMembers += [string]$user.DistinguishedName
    }
    if (@($group.Members).Count -ne 2 -or @(Compare-Object @($expectedMembers | Sort-Object) @($group.Members | Sort-Object)).Count) { throw 'OriginalPilotMembershipChanged' }
    return @{ group = $group; marker = $state.marker; membersSha256 = Get-LeafAclAdminHash (ConvertTo-Json -InputObject @($group.Members | ForEach-Object { ([string]$_).ToLowerInvariant() } | Sort-Object -CaseSensitive) -Compress) -Exact }
}

function Get-LeafAclAdminNativeSnapshot {
    param($Metadata, $State, [string]$CreatedGuid)
    $system = Get-CimInstance Win32_ComputerSystem
    if (-not $system.PartOfDomain -or $system.DomainRole -lt 4 -or (Get-LeafAclAdminHash $env:COMPUTERNAME) -cne $Metadata.original.computerSha256 -or (Get-LeafAclAdminHash $system.Domain) -cne $Metadata.original.domainSha256) { throw 'ExactOriginalDomainControllerRequired' }
    $null = Import-Module ActiveDirectory -ErrorAction Stop
    $domain = Get-ADDomain -Server localhost
    if ((Get-LeafAclAdminHash $domain.DomainSID.Value) -cne $Metadata.original.domainSidSha256) { throw 'ExactOriginalDomainSidRequired' }
    $original = Read-LeafAclAdminOriginalGroup $Metadata.original
    $pilotGroup = $original.group
    $parentDn = $pilotGroup.DistinguishedName.Substring($pilotGroup.DistinguishedName.IndexOf(',') + 1)
    $groupOu = Get-ADOrganizationalUnit -Server localhost -Identity $parentDn -Properties Description, ProtectedFromAccidentalDeletion
    $administratorSam = [string]$Metadata.administratorSam
    $properties = @('Enabled', 'MemberOf', 'adminCount', 'userAccountControl', 'accountExpires', 'primaryGroupID', 'pwdLastSet', 'Name', 'SamAccountName', 'DistinguishedName', 'ObjectGUID', 'SID', 'UserPrincipalName', 'DisplayName', 'GivenName', 'Surname', 'Description', 'mail', 'proxyAddresses', 'mS-DS-ConsistencyGuid', 'msDS-SupportedEncryptionTypes', 'msDS-AllowedToDelegateTo', 'ServicePrincipalNames', 'SIDHistory', 'logonHours', 'userWorkstations', 'ScriptPath', 'ProfilePath', 'HomeDirectory', 'HomeDrive', 'Organization', 'Company', 'Department', 'Title', 'Manager', 'Office', 'OfficePhone', 'MobilePhone', 'StreetAddress', 'City', 'State', 'PostalCode', 'Country')
    $administrators = @(Get-ADUser -Server localhost -Filter { SamAccountName -eq $administratorSam } -Properties $properties)
    if ($administrators.Count -ne 1) { throw 'OneConfiguredNativeAdministratorRequired' }
    $administrator = $administrators[0]
    $authorizationGroups = @(Get-ADAccountAuthorizationGroup -Server localhost -Identity $administrator.ObjectGUID)
    $escapedSam = $Metadata.groupSam.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29')
    $escapedName = $Metadata.groupName.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29')
    $collisions = @(Get-ADObject -Server localhost -SearchBase $domain.DistinguishedName -IncludeDeletedObjects -LDAPFilter ('(|(sAMAccountName=' + $escapedSam + ')(name=' + $escapedName + ')(displayName=' + $escapedName + ')(name=' + $escapedSam + ')(displayName=' + $escapedSam + ')(msDS-LastKnownRDN=' + $escapedName + ')(msDS-LastKnownRDN=' + $escapedSam + ')(name=' + $escapedName + '\0ADEL:*)(name=' + $escapedSam + '\0ADEL:*))') -Properties isDeleted)
    $snapshot = [ordered]@{
        originalGroupOwned = $true; groupOuOwned = ($groupOu.Description -ceq $original.marker); groupOuProtected = [bool]$groupOu.ProtectedFromAccidentalDeletion
        administratorEnabled = [bool]$administrator.Enabled; administratorDomainSidMatches = ($administrator.SID.Value -cmatch ('^' + [regex]::Escape($domain.DomainSID.Value) + '-\d+$'))
        administratorHasDomainAdminMembership = (@($authorizationGroups | Where-Object { $_.SID.Value -ceq ($domain.DomainSID.Value + '-512') }).Count -eq 1)
        pilotMembersUnchanged = $true; administratorGuidSha256 = Get-LeafAclAdminHash ([string]$administrator.ObjectGUID); administratorSidSha256 = Get-LeafAclAdminHash $administrator.SID.Value
        groupOuGuidSha256 = Get-LeafAclAdminHash ([string]$groupOu.ObjectGUID); groupOuDnSha256 = Get-LeafAclAdminHash $groupOu.DistinguishedName
        pilotGroupGuidSha256 = Get-LeafAclAdminHash ([string]$pilotGroup.ObjectGUID); pilotGroupSidSha256 = Get-LeafAclAdminHash $pilotGroup.SID.Value; collisionCount = $collisions.Count
    }
    $ownedGuid = if ($null -ne $State -and $State.groupGuid) { [string]$State.groupGuid } else { $CreatedGuid }
    $group = $null
    $members = @()
    if ($ownedGuid) {
        Assert-LeafAclAdminGuid $ownedGuid
        $group = Get-ADGroup -Server localhost -Identity ([guid]$ownedGuid) -Properties Description, Members, MemberOf, adminCount, isCriticalSystemObject
        $members = @(Get-ADGroupMember -Server localhost -Identity ([guid]$ownedGuid))
    }
    $settingsHash = Get-LeafAclAdminAdministratorSettingsHash $administrator $properties $(if ($null -ne $group) { [string]$group.DistinguishedName } else { $null })
    return [pscustomobject]@{ snapshot = $snapshot; administratorGuid = ([guid]$administrator.ObjectGUID).ToString('D'); administratorSid = [string]$administrator.SID.Value; administratorDn = [string]$administrator.DistinguishedName; administratorMemberOf = @($administrator.MemberOf); groupOuGuid = ([guid]$groupOu.ObjectGUID).ToString('D'); groupOuDn = [string]$groupOu.DistinguishedName; domainSid = [string]$domain.DomainSID.Value; administratorStateSha256 = $settingsHash; pilotMembersSha256 = $original.membersSha256; group = $group; groupMembers = $members; collisions = $collisions }
}

function Get-LeafAclAdminAdministratorSettingsHash {
    param($Administrator, [string[]]$Properties, [string]$OwnedGroupDn)
    $settings = [ordered]@{}
    foreach ($property in $Properties) {
        $value = $Administrator.$property
        $settings[$property] = if ($property -ceq 'MemberOf') { @($value | Where-Object { -not $OwnedGroupDn -or [string]$_ -ine $OwnedGroupDn } | ForEach-Object { ([string]$_).ToLowerInvariant() } | Sort-Object -CaseSensitive) }
        elseif ($null -eq $value) { $null }
        elseif ($value -is [byte[]]) { [Convert]::ToBase64String($value) }
        else { @($value | ForEach-Object { if ($_ -is [datetime]) { $_.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture) } else { [string]$_ } } | Sort-Object -CaseSensitive) }
    }
    return (Get-LeafAclAdminHash (ConvertTo-Json -InputObject $settings -Depth 6 -Compress) -Exact)
}

function Invoke-LeafAclAdminNativeWrite {
    param([string]$Step, $Context, $State, $Metadata, $Counter)
    switch -CaseSensitive ($Step) {
        'Group' {
            $Counter.directoryWrites++
            $created = New-ADGroup -Server localhost -Name $Metadata.groupName -SamAccountName $Metadata.groupSam -GroupCategory Security -GroupScope Global -Path $Context.groupOuDn -Description $State.marker -PassThru -ErrorAction Stop
            return ([guid]$created.ObjectGUID).ToString('D')
        }
        'Membership' {
            $Counter.directoryWrites++
            $null = Add-ADGroupMember -Server localhost -Identity ([guid]$State.groupGuid) -Members ([guid]$Context.administratorGuid) -ErrorAction Stop
        }
        default { throw 'UnapprovedAdministratorDirectoryWriteRejected' }
    }
}

function New-LeafAclAdminStoppedResult {
    param($Failure, $Metadata, $Counter)
    return [ordered]@{ schemaVersion = 1; status = 'Stopped'; nonce = $(if ($Metadata -and $Metadata.nonce -is [string] -and $Metadata.nonce -cmatch '^[a-f0-9]{32}$') { $Metadata.nonce } else { $null }); errorType = $Failure.Exception.GetType().Name; errorLine = $Failure.InvocationInfo.ScriptLineNumber; directoryWrites = $Counter.directoryWrites; credentialsRead = $false; rawErrorReturned = $false }
}

function Test-LeafAclAdminOffline {
    $digest = 'A' * 64
    $original = [pscustomobject]@{ definitionSha256 = $digest; originalGuestSourceSha256 = $digest; computerSha256 = $digest; domainSha256 = $digest; groupDnSha256 = $digest; domainSidSha256 = $digest; cloudGroupSidSha256 = $digest }
    $metadata = [pscustomobject]@{ nonce = 'a' * 32; administratorSam = 'fixtureadmin'; groupName = 'Profile ACL Administrators'; groupSam = 'ProfileAclAdmins'; original = $original }
    Assert-LeafAclAdminMetadata $metadata
    $snapshot = [ordered]@{ originalGroupOwned = $true; groupOuOwned = $true; groupOuProtected = $true; administratorEnabled = $true; administratorDomainSidMatches = $true; administratorHasDomainAdminMembership = $true; pilotMembersUnchanged = $true; administratorGuidSha256 = $digest; administratorSidSha256 = $digest; groupOuGuidSha256 = $digest; groupOuDnSha256 = $digest; pilotGroupGuidSha256 = $digest; pilotGroupSidSha256 = $digest; collisionCount = 0 }
    Assert-LeafAclAdminSnapshot $snapshot
    $checks = 2
    foreach ($case in @('Disabled', 'WrongDomain', 'NotAdministrator', 'UnownedOu', 'PilotChanged', 'Collision', 'StringFlag', 'WrongGuid')) {
        $fixture = @{}; foreach ($entry in $snapshot.GetEnumerator()) { $fixture[$entry.Key] = $entry.Value }
        switch ($case) { Disabled { $fixture.administratorEnabled = $false }; WrongDomain { $fixture.administratorDomainSidMatches = $false }; NotAdministrator { $fixture.administratorHasDomainAdminMembership = $false }; UnownedOu { $fixture.groupOuOwned = $false }; PilotChanged { $fixture.pilotMembersUnchanged = $false }; Collision { $fixture.collisionCount = 1 }; StringFlag { $fixture.originalGroupOwned = 'true' }; WrongGuid { $fixture.administratorGuidSha256 = 'invalid' } }
        $rejected = $false; try { Assert-LeafAclAdminSnapshot $fixture } catch { $rejected = $true }; if (-not $rejected) { throw 'InvalidNativeAdministratorSnapshotAccepted' }; $checks++
    }
    foreach ($case in @('PilotMember', 'PilotMemberCase', 'WrongGroup', 'WrongSource', 'ExtraField')) {
        $fixture = ($metadata | ConvertTo-Json -Depth 6 -Compress) | ConvertFrom-Json
        switch ($case) { PilotMember { $fixture.administratorSam = 'BabakS' }; PilotMemberCase { $fixture.administratorSam = 'babaks' }; WrongGroup { $fixture.groupSam = 'Other' }; WrongSource { $fixture.original.definitionSha256 = 'invalid' }; ExtraField { $fixture | Add-Member -NotePropertyName Extra -NotePropertyValue 'fixture' } }
        $rejected = $false; try { Assert-LeafAclAdminMetadata $fixture } catch { $rejected = $true }; if (-not $rejected) { throw 'InvalidAdministratorMetadataAccepted' }; $checks++
    }
    $approval = [pscustomobject]@{ scope = 'CreateProfileAclAdministratorsOnly'; operatorApproved = $true; metadataSha256 = $digest; guestSourceSha256 = $digest; snapshotSha256 = Get-LeafAclAdminSnapshotHash $snapshot; expectedAdministratorGuidSha256 = $digest; expectedAdministratorSidSha256 = $digest }
    foreach ($case in @('Valid', 'Missing', 'WrongScope', 'ArrayScope', 'StringFlag', 'WrongMetadata', 'WrongSource', 'WrongSnapshot', 'WrongAdministrator', 'ExtraField')) {
        $fixture = ($approval | ConvertTo-Json -Compress) | ConvertFrom-Json
        switch ($case) { Missing { $fixture = $null }; WrongScope { $fixture.scope = 'Other' }; ArrayScope { $fixture.scope = @('CreateProfileAclAdministratorsOnly') }; StringFlag { $fixture.operatorApproved = 'true' }; WrongMetadata { $fixture.metadataSha256 = 'B' * 64 }; WrongSource { $fixture.guestSourceSha256 = 'B' * 64 }; WrongSnapshot { $fixture.snapshotSha256 = 'B' * 64 }; WrongAdministrator { $fixture.expectedAdministratorSidSha256 = 'B' * 64 }; ExtraField { $fixture | Add-Member -NotePropertyName Extra -NotePropertyValue 'fixture' } }
        $rejected = $false; try { Assert-LeafAclAdminApproval $fixture $digest $digest $snapshot } catch { $rejected = $true }
        if (($case -ceq 'Valid') -eq $rejected) { throw 'InvalidApprovalContractAccepted' }; $checks++
    }
    if ((Get-LeafAclAdminHash 'Fixture' -Exact) -ceq (Get-LeafAclAdminHash 'fixture' -Exact) -or (Get-LeafAclAdminHash 'fixture ' -Exact) -ceq (Get-LeafAclAdminHash 'fixture' -Exact) -or (Get-LeafAclAdminCanonicalSourceHash "fixture`r`n`r`n") -cne (Get-LeafAclAdminCanonicalSourceHash "fixture`n")) { throw 'ExactHashCanonicalizationFailed' }; $checks++
    foreach ($case in @('Valid', 'Unprotected', 'WrongOwner', 'ExtraTrustee', 'Deny', 'MissingSystem', 'MissingAdministrators')) {
        $security = [Security.AccessControl.DirectorySecurity]::new()
        $security.SetOwner([Security.Principal.SecurityIdentifier]::new($(if ($case -ceq 'WrongOwner') { 'S-1-5-32-545' } else { 'S-1-5-18' })))
        $security.SetAccessRuleProtection(($case -cne 'Unprotected'), $false)
        foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
            if (($case -ceq 'MissingSystem' -and $sid -ceq 'S-1-5-18') -or ($case -ceq 'MissingAdministrators' -and $sid -ceq 'S-1-5-32-544')) { continue }
            $null = $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'Allow'))
        }
        if ($case -ceq 'ExtraTrustee') { $null = $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'), 'Read', 'Allow')) }
        if ($case -ceq 'Deny') { $null = $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-18'), 'Delete', 'Deny')) }
        $rejected = $false; try { Assert-LeafAclAdminJournalAcl $security } catch { $rejected = $true }
        if (($case -ceq 'Valid') -eq $rejected) { throw 'InvalidAdministratorJournalAclAccepted' }; $checks++
    }
    $account = [pscustomobject]@{ Enabled = $true; userAccountControl = 512; MemberOf = @('CN=FixtureExisting,DC=example,DC=invalid'); proxyAddresses = @('SMTP:fixture@example.invalid', 'smtp:alias@example.invalid'); 'mS-DS-ConsistencyGuid' = [byte[]]@(1, 2, 3) }
    $properties = @('Enabled', 'userAccountControl', 'MemberOf', 'proxyAddresses', 'mS-DS-ConsistencyGuid')
    $ownedDn = 'CN=Profile ACL Administrators,OU=FixtureGroups,DC=example,DC=invalid'
    $preservationHash = Get-LeafAclAdminAdministratorSettingsHash $account $properties $ownedDn
    $account.MemberOf += $ownedDn
    if ((Get-LeafAclAdminAdministratorSettingsHash $account $properties $ownedDn) -cne $preservationHash) { throw 'ExactOwnedBacklinkNormalizationFailed' }; $checks++
    foreach ($case in @('Enabled', 'AccountControl', 'OtherMembership', 'Address', 'Anchor')) {
        $changed = [pscustomobject]@{ Enabled = $account.Enabled; userAccountControl = $account.userAccountControl; MemberOf = @($account.MemberOf); proxyAddresses = @($account.proxyAddresses); 'mS-DS-ConsistencyGuid' = [byte[]]@(1, 2, 3) }
        switch ($case) { Enabled { $changed.Enabled = $false }; AccountControl { $changed.userAccountControl = 514 }; OtherMembership { $changed.MemberOf += 'CN=Other,DC=example,DC=invalid' }; Address { $changed.proxyAddresses += 'smtp:other@example.invalid' }; Anchor { $changed.'mS-DS-ConsistencyGuid' = [byte[]]@(1, 2, 4) } }
        if ((Get-LeafAclAdminAdministratorSettingsHash $changed $properties $ownedDn) -ceq $preservationHash) { throw 'AdministratorSettingsDriftNotDetected' }; $checks++
    }
    foreach ($text in @('null', '[]', '1', '"NON_CREDENTIAL_FIXTURE"', '')) {
        $rejected = $false; try { $null = ConvertFrom-LeafAclAdminJournalText $text } catch { $rejected = $true }
        if (-not $rejected) { throw 'InvalidExistingJournalAcceptedAsAbsent' }; $checks++
    }
    $checks += Test-LeafAclAdminLifecycleOffline $metadata $snapshot
    [pscustomobject]@{ Status = 'OfflineChecksPassed'; ChecksPassed = $checks; DirectoryWrites = 0; CredentialsRead = $false; DirectoryOrCloudAccess = $false; PowerShellVersion = $PSVersionTable.PSVersion.ToString() }
}

function Test-LeafAclAdminLifecycleOffline {
    param($Metadata, $Snapshot)
    $snapshot = Copy-LeafAclAdminSnapshot $Snapshot
    $administratorGuid = '00000000-0000-0000-0000-000000000001'
    $groupOuGuid = '00000000-0000-0000-0000-000000000002'
    $groupGuid = '00000000-0000-0000-0000-000000000006'
    $domainSid = 'S-1-5-21-1-2-3'
    $groupOuDn = 'OU=FixtureGroups,DC=example,DC=invalid'
    $administratorDn = 'CN=FixtureAdmin,DC=example,DC=invalid'
    $groupDn = 'CN=Profile ACL Administrators,' + $groupOuDn
    $snapshot.administratorGuidSha256 = Get-LeafAclAdminHash $administratorGuid
    $snapshot.administratorSidSha256 = Get-LeafAclAdminHash ($domainSid + '-1001')
    $snapshot.groupOuGuidSha256 = Get-LeafAclAdminHash $groupOuGuid
    $snapshot.groupOuDnSha256 = Get-LeafAclAdminHash $groupOuDn
    $metadataText = ConvertTo-Json -InputObject $Metadata -Depth 6 -Compress
    $metadataHash = Get-LeafAclAdminHash $metadataText -Exact
    $sourceHash = Get-LeafAclAdminCanonicalSourceHash 'NON_CREDENTIAL_FIXTURE_SOURCE'
    $approval = [pscustomobject]@{ scope = 'CreateProfileAclAdministratorsOnly'; operatorApproved = $true; metadataSha256 = $metadataHash; guestSourceSha256 = $sourceHash; snapshotSha256 = Get-LeafAclAdminSnapshotHash $snapshot; expectedAdministratorGuidSha256 = $snapshot.administratorGuidSha256; expectedAdministratorSidSha256 = $snapshot.administratorSidSha256 }
    $groupTemplate = [pscustomobject]@{ ObjectGUID = $groupGuid; SID = [pscustomobject]@{ Value = $domainSid + '-1006' }; Name = $Metadata.groupName; SamAccountName = $Metadata.groupSam; GroupCategory = 'Security'; GroupScope = 'Global'; DistinguishedName = $groupDn; Description = ''; Members = @(); MemberOf = @(); adminCount = $null; isCriticalSystemObject = $false }
    $seed = ConvertTo-Json -InputObject @{ state = $null; group = $null; members = @(); administratorMemberOf = @(); collision = $null; saves = 0; locks = 0; fault = ''; metadataText = $metadataText; sourceHash = $sourceHash; approval = $approval; administratorStateSha256 = 'C' * 64; pilotMembersSha256 = 'D' * 64; snapshot = $snapshot } -Depth 10 -Compress
    function New-ADGroup {
        [CmdletBinding()]param($Server, $Name, $SamAccountName, $GroupCategory, $GroupScope, $Path, $Description, [switch]$PassThru)
        if ($Server -cne 'localhost' -or $Name -cne $Metadata.groupName -or $SamAccountName -cne $Metadata.groupSam -or $GroupCategory -cne 'Security' -or $GroupScope -cne 'Global' -or $Path -cne $groupOuDn -or $Description -cne $fixture.state.marker -or -not $PassThru -or $fixture.state.pendingOperation -cne 'Group' -or -not $fixture.lock.CanWrite) { throw 'FixtureExactGroupIntentRequired' }
        $fixture.group = (ConvertTo-Json -InputObject $groupTemplate -Depth 6 -Compress) | ConvertFrom-Json
        $fixture.group.Description = $Description
        switch ($fixture.fault) {
            UnknownGroup { throw 'NON_CREDENTIAL_FIXTURE_UNKNOWN_GROUP' }
            MissingGroupReadback { $fixture.group = $null }
            GroupMarker { $fixture.group.Description = 'NON_CREDENTIAL_UNOWNED_MARKER' }
            GroupGuid { $fixture.group.ObjectGUID = '00000000-0000-0000-0000-000000000009' }
            GroupOu { $fixture.group.DistinguishedName = 'CN=Profile ACL Administrators,OU=Other,DC=example,DC=invalid' }
            GroupScope { $fixture.group.GroupScope = 'Universal' }
            GroupCategory { $fixture.group.GroupCategory = 'Distribution' }
            GroupParent { $fixture.group.MemberOf = @('CN=Other,DC=example,DC=invalid') }
            GroupAdminCount { $fixture.group.adminCount = 1 }
            GroupCritical { $fixture.group.isCriticalSystemObject = $true }
            GroupPrivilegedSid { $fixture.group.SID.Value = $domainSid + '-512' }
            GroupExtraMember { $fixture.group.Members = @($administratorDn) }
            GroupAdministratorDrift { $fixture.administratorStateSha256 = 'E' * 64 }
            GroupPilotDrift { $fixture.pilotMembersSha256 = 'E' * 64 }
        }
        return [pscustomobject]@{ ObjectGUID = $groupGuid }
    }
    function Add-ADGroupMember {
        [CmdletBinding()]param($Server, [guid]$Identity, [guid[]]$Members)
        if ($Server -cne 'localhost' -or $Identity.ToString('D') -cne $groupGuid -or $Members.Count -ne 1 -or $Members[0].ToString('D') -cne $administratorGuid -or $fixture.state.pendingOperation -cne 'Membership' -or -not $fixture.lock.CanWrite) { throw 'FixtureExactAdministratorIntentRequired' }
        $fixture.group.Members = @($administratorDn)
        $fixture.members = @([pscustomobject]@{ ObjectGUID = $administratorGuid; SID = [pscustomobject]@{ Value = $domainSid + '-1001' }; ObjectClass = 'user' })
        $fixture.administratorMemberOf = @($groupDn)
        switch ($fixture.fault) {
            UnknownMembership { throw 'NON_CREDENTIAL_FIXTURE_UNKNOWN_MEMBERSHIP' }
            MembershipMissing { $fixture.group.Members = @(); $fixture.members = @(); $fixture.administratorMemberOf = @() }
            MembershipExtra { $fixture.group.Members += 'CN=Other,DC=example,DC=invalid' }
            MembershipGuid { $fixture.members[0].ObjectGUID = '00000000-0000-0000-0000-000000000009' }
            MembershipSid { $fixture.members[0].SID.Value = $domainSid + '-1009' }
            MembershipType { $fixture.members[0].ObjectClass = 'group' }
            MembershipAdministratorDrift { $fixture.administratorStateSha256 = 'E' * 64 }
            MembershipPilotDrift { $fixture.pilotMembersSha256 = 'E' * 64 }
        }
    }
    $readContext = {
        param($State, $CreatedGuid)
        $current = Copy-LeafAclAdminSnapshot $fixture.snapshot
        $collisions = @()
        if ($null -ne $fixture.group) { $collisions += [pscustomobject]@{ ObjectGUID = $fixture.group.ObjectGUID; ObjectClass = 'group'; isDeleted = $false } }
        if ($null -ne $fixture.collision) { $collisions += $fixture.collision }
        $current.collisionCount = $collisions.Count
        if ($fixture.fault -ceq 'IdentityBeforeGroupWrite' -and $fixture.state -and $fixture.state.pendingOperation -ceq 'Group') { $current.administratorGuidSha256 = 'E' * 64 }
        if ($fixture.fault -ceq 'OuBeforeMembershipWrite' -and $fixture.state -and $fixture.state.pendingOperation -ceq 'Membership') { $current.groupOuGuidSha256 = 'E' * 64 }
        $ownedGroup = if (($State -and $State.groupGuid) -or $CreatedGuid) { $fixture.group } else { $null }
        [pscustomobject]@{ snapshot = $current; administratorGuid = $administratorGuid; administratorSid = $domainSid + '-1001'; administratorDn = $administratorDn; administratorMemberOf = @($fixture.administratorMemberOf); groupOuGuid = $groupOuGuid; groupOuDn = $groupOuDn; domainSid = $domainSid; administratorStateSha256 = $fixture.administratorStateSha256; pilotMembersSha256 = $fixture.pilotMembersSha256; group = $ownedGroup; groupMembers = @($fixture.members); collisions = $collisions }
    }
    $readState = { if ($null -ne $fixture.state) { (ConvertTo-Json -InputObject $fixture.state -Depth 10 -Compress) | ConvertFrom-Json } }
    $saveState = {
        param($State)
        if (-not $fixture.lock.CanWrite) { throw 'FixtureHeldLockRequired' }
        if ($fixture.fault -ceq 'SaveFailure') { throw 'NON_CREDENTIAL_FIXTURE_SAVE_FAILURE' }
        $fixture.saves++
        $fixture.state = (ConvertTo-Json -InputObject $State -Depth 10 -Compress) | ConvertFrom-Json
    }
    $openLock = { $fixture.locks++; $fixture | Add-Member -NotePropertyName lock -NotePropertyValue ([IO.MemoryStream]::new()) -Force; return $fixture.lock }
    $writeOperation = { param($Step, $Context, $State); Invoke-LeafAclAdminNativeWrite $Step $Context $State $Metadata $counter }
    $checkApproval = {
        param($OriginalSnapshot)
        $currentSource = $fixture.sourceHash
        $currentApproval = $fixture.approval
        if (($fixture.fault -ceq 'BeforeIntent' -and $fixture.locks) -or ($fixture.fault -ceq 'BeforeMembershipIntent' -and $fixture.state -and $fixture.state.phase -ceq 'GroupCreated' -and $null -eq $fixture.state.pendingOperation) -or ($fixture.fault -ceq 'BeforeGroupWrite' -and $fixture.state -and $fixture.state.pendingOperation -ceq 'Group') -or ($fixture.fault -ceq 'BeforeMembershipWrite' -and $fixture.state -and $fixture.state.pendingOperation -ceq 'Membership')) { $currentApproval = $null }
        if (($fixture.fault -ceq 'SourceBeforeGroupWrite' -and $fixture.state -and $fixture.state.pendingOperation -ceq 'Group') -or ($fixture.fault -ceq 'SourceBeforeMembershipWrite' -and $fixture.state -and $fixture.state.pendingOperation -ceq 'Membership')) { $currentSource = 'E' * 64 }
        Assert-LeafAclAdminApproval $currentApproval (Get-LeafAclAdminHash $fixture.metadataText -Exact) $currentSource $OriginalSnapshot
    }
    $counter = @{ directoryWrites = 0 }
    $parameters = @{ Metadata = $Metadata; MetadataHash = $metadataHash; SourceHash = $sourceHash; Counter = $counter; ReadContext = $readContext; ReadState = $readState; SaveState = $saveState; OpenLock = $openLock; WriteOperation = $writeOperation; CheckApproval = $checkApproval }
    $fixture = $seed | ConvertFrom-Json
    $result = Invoke-LeafAclAdminLifecycle -OperationMode Preview @parameters
    if ($result.status -cne 'PreviewVerified' -or $counter.directoryWrites -or $fixture.saves -or $fixture.locks -or $result.snapshot.Contains('ownedGroup')) { throw 'FixtureReadOnlyPreviewFailed' }
    $checks = 1
    $result = Invoke-LeafAclAdminLifecycle -OperationMode Apply @parameters
    if ($result.status -cne 'AppliedGroupAndMembership' -or $counter.directoryWrites -ne 2 -or $fixture.saves -ne 4 -or $fixture.state.phase -cne 'Complete' -or $null -ne $fixture.state.pendingOperation -or $fixture.lock.CanWrite -or $result.snapshot.ownedGroup.memberCount -ne 1 -or $result.snapshot.collisionCount -ne 1) { throw 'FixtureTwoWriteLifecycleFailed' }; $checks++
    foreach ($operation in @('Verify', 'Apply', 'Preview')) {
        $counter.directoryWrites = 0
        $result = Invoke-LeafAclAdminLifecycle -OperationMode $operation @parameters
        if ($result.status -cne $(if ($operation -ceq 'Preview') { 'PreviewVerified' } else { 'VerifiedNoChange' }) -or $counter.directoryWrites -or $fixture.saves -ne 4 -or $fixture.locks -ne 1 -or $result.snapshot.ownedGroup.memberCount -ne 1) { throw 'FixtureRepeatedNoChangeFailed' }; $checks++
    }
    $resultJson = ConvertTo-Json -InputObject $result -Depth 6 -Compress
    foreach ($raw in @($administratorGuid, $groupGuid, $groupOuGuid, $domainSid, $administratorDn, $groupOuDn, $Metadata.administratorSam, 'NON_CREDENTIAL')) { if ($resultJson.Contains($raw)) { throw 'FixtureHashOnlyOutputFailed' } }; $checks++
    $completed = ConvertTo-Json -InputObject $fixture -Depth 10 -Compress
    $cases = @('MissingApproval', 'WrongApproval', 'WrongApprovalMetadata', 'WrongApprovalSource', 'WrongApprovalSnapshot', 'WrongApprovalAdministrator', 'MetadataDrift', 'SourceDrift', 'Preexisting', 'DeletedCollision', 'OuPreflight', 'PilotPreflight', 'VerifyMissing', 'BeforeIntent', 'BeforeGroupWrite', 'BeforeMembershipIntent', 'BeforeMembershipWrite', 'SourceBeforeGroupWrite', 'SourceBeforeMembershipWrite', 'IdentityBeforeGroupWrite', 'OuBeforeMembershipWrite', 'SaveFailure', 'UnknownGroup', 'UnknownMembership', 'MissingGroupReadback', 'GroupMarker', 'GroupGuid', 'GroupOu', 'GroupScope', 'GroupCategory', 'GroupParent', 'GroupAdminCount', 'GroupCritical', 'GroupPrivilegedSid', 'GroupExtraMember', 'GroupAdministratorDrift', 'GroupPilotDrift', 'MembershipMissing', 'MembershipExtra', 'MembershipGuid', 'MembershipSid', 'MembershipType', 'MembershipAdministratorDrift', 'MembershipPilotDrift')
    foreach ($case in $cases) {
        $fixture = $seed | ConvertFrom-Json
        $fixture.fault = $case
        $counter.directoryWrites = 0
        $operation = 'Apply'
        switch ($case) {
            MissingApproval { $fixture.approval = $null }
            WrongApproval { $fixture.approval.scope = 'Other' }
            WrongApprovalMetadata { $fixture.approval.metadataSha256 = 'E' * 64 }
            WrongApprovalSource { $fixture.approval.guestSourceSha256 = 'E' * 64 }
            WrongApprovalSnapshot { $fixture.approval.snapshotSha256 = 'E' * 64 }
            WrongApprovalAdministrator { $fixture.approval.expectedAdministratorGuidSha256 = 'E' * 64 }
            MetadataDrift { $fixture.metadataText += ' ' }
            SourceDrift { $fixture.sourceHash = 'E' * 64 }
            Preexisting { $fixture.group = (ConvertTo-Json -InputObject $groupTemplate -Depth 6 -Compress) | ConvertFrom-Json }
            DeletedCollision { $fixture.collision = [pscustomobject]@{ ObjectGUID = $groupGuid; ObjectClass = 'group'; isDeleted = $true } }
            OuPreflight { $fixture.snapshot.groupOuProtected = $false }
            PilotPreflight { $fixture.snapshot.pilotMembersUnchanged = $false }
            VerifyMissing { $operation = 'Verify' }
        }
        $failure = $null
        try { $null = Invoke-LeafAclAdminLifecycle -OperationMode $operation @parameters } catch { $failure = $_ }
        $expectedWrites = if ($case -cin @('BeforeMembershipIntent', 'BeforeMembershipWrite', 'SourceBeforeMembershipWrite', 'OuBeforeMembershipWrite', 'UnknownGroup', 'MissingGroupReadback') -or $case.StartsWith('Group', [StringComparison]::Ordinal)) { 1 } elseif ($case -ceq 'UnknownMembership' -or $case.StartsWith('Membership', [StringComparison]::Ordinal)) { 2 } else { 0 }
        if ($null -eq $failure -or $counter.directoryWrites -ne $expectedWrites -or ($fixture.locks -and $fixture.lock.CanWrite)) { throw 'FixtureUnsafeLifecycleAccepted' }
        $stopped = New-LeafAclAdminStoppedResult $failure $Metadata $counter
        $stoppedJson = ConvertTo-Json -InputObject $stopped -Compress
        if ($stopped.Count -ne 8 -or $stopped.status -cne 'Stopped' -or $stopped.rawErrorReturned -ne $false -or $stopped.credentialsRead -ne $false -or $stopped.directoryWrites -ne $expectedWrites -or $stoppedJson.Contains('NON_CREDENTIAL') -or $stoppedJson.Contains($domainSid) -or $stoppedJson.Contains($administratorDn)) { throw 'FixtureStoppedBoundaryFailed' }
        if ($expectedWrites -eq 0 -and $case -cin @('MissingApproval', 'WrongApproval', 'WrongApprovalMetadata', 'WrongApprovalSource', 'WrongApprovalSnapshot', 'WrongApprovalAdministrator', 'MetadataDrift', 'SourceDrift', 'Preexisting', 'DeletedCollision', 'OuPreflight', 'PilotPreflight') -and ($fixture.saves -or $fixture.locks)) { throw 'FixtureApprovalBeforeFilesystemMutationFailed' }
        $checks++
        if ($fixture.state -and $null -ne $fixture.state.pendingOperation) {
            $savedState = ConvertTo-Json -InputObject $fixture.state -Depth 10 -Compress
            $savedCount = $fixture.saves
            $fixture.fault = ''
            foreach ($replayMode in @('Apply', 'Verify')) {
                $counter.directoryWrites = 0
                $rejected = $false; try { $null = Invoke-LeafAclAdminLifecycle -OperationMode $replayMode @parameters } catch { $rejected = $true }
                if (-not $rejected -or $counter.directoryWrites -or $fixture.saves -ne $savedCount -or (ConvertTo-Json -InputObject $fixture.state -Depth 10 -Compress) -cne $savedState) { throw 'FixturePendingWriteReplayed' }; $checks++
            }
        }
    }
    foreach ($case in @('OwnedGuid', 'OwnedSid', 'OwnedMarker', 'OwnedOu', 'OwnedExtraMember', 'OwnedParent', 'OwnedAdminCount', 'AdministratorSettings', 'PilotSettings', 'AdministratorIdentity', 'OuIdentity', 'JournalSource', 'JournalMetadata', 'JournalNonce', 'JournalOwner', 'JournalGuid', 'UnknownPending', 'PendingGroup', 'PendingMembership')) {
        $fixture = $completed | ConvertFrom-Json
        $counter.directoryWrites = 0
        switch ($case) {
            OwnedGuid { $fixture.group.ObjectGUID = '00000000-0000-0000-0000-000000000009' }
            OwnedSid { $fixture.group.SID.Value = $domainSid + '-1009' }
            OwnedMarker { $fixture.group.Description = 'NON_CREDENTIAL_UNOWNED_MARKER' }
            OwnedOu { $fixture.group.DistinguishedName = 'CN=Other,DC=example,DC=invalid' }
            OwnedExtraMember { $fixture.group.Members += 'CN=Other,DC=example,DC=invalid' }
            OwnedParent { $fixture.group.MemberOf = @('CN=Other,DC=example,DC=invalid') }
            OwnedAdminCount { $fixture.group.adminCount = 1 }
            AdministratorSettings { $fixture.administratorStateSha256 = 'E' * 64 }
            PilotSettings { $fixture.pilotMembersSha256 = 'E' * 64 }
            AdministratorIdentity { $fixture.snapshot.administratorGuidSha256 = 'E' * 64 }
            OuIdentity { $fixture.snapshot.groupOuGuidSha256 = 'E' * 64 }
            JournalSource { $fixture.state.guestSourceSha256 = 'E' * 64 }
            JournalMetadata { $fixture.state.metadataSha256 = 'E' * 64 }
            JournalNonce { $fixture.state.nonce = 'b' * 32 }
            JournalOwner { $fixture.state.marker = 'NON_CREDENTIAL_UNOWNED_MARKER' }
            JournalGuid { $fixture.state.groupGuid = '00000000-0000-0000-0000-000000000009' }
            UnknownPending { $fixture.state.pendingOperation = 'Other' }
            PendingGroup { $fixture.state.pendingOperation = 'Group' }
            PendingMembership { $fixture.state.pendingOperation = 'Membership' }
        }
        foreach ($operation in @('Verify', 'Apply')) {
            $rejected = $false; try { $null = Invoke-LeafAclAdminLifecycle -OperationMode $operation @parameters } catch { $rejected = $true }
            if (-not $rejected -or $counter.directoryWrites -or $fixture.saves -ne 4 -or $fixture.locks -ne 1) { throw 'FixtureOwnedDriftAccepted' }; $checks++
        }
    }
    $fixture = $seed | ConvertFrom-Json
    $fixture.fault = 'BeforeMembershipIntent'
    $counter.directoryWrites = 0
    try { $null = Invoke-LeafAclAdminLifecycle -OperationMode Apply @parameters } catch { }
    if ($fixture.state.phase -cne 'GroupCreated' -or $null -ne $fixture.state.pendingOperation -or $counter.directoryWrites -ne 1) { throw 'FixtureKnownGroupCheckpointRequired' }
    $fixture.fault = ''
    $counter.directoryWrites = 0
    $result = Invoke-LeafAclAdminLifecycle -OperationMode Apply @parameters
    if ($result.status -cne 'AppliedGroupAndMembership' -or $counter.directoryWrites -ne 1 -or $fixture.state.phase -cne 'Complete') { throw 'FixtureKnownCheckpointResumeFailed' }; $checks++
    $tokens = $null; $errors = $null
    $source = [Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$tokens, [ref]$errors)
    $writers = @($source.FindAll({ param($Node); $Node -is [Management.Automation.Language.CommandAst] -and $Node.GetCommandName() -cmatch '^(New|Add|Set|Remove|Enable|Disable|Move|Restore|Rename)-AD' }, $true) | ForEach-Object { $_.GetCommandName() })
    if ($errors.Count -or $writers.Count -ne 2 -or @($writers | Where-Object { $_ -ceq 'New-ADGroup' }).Count -ne 1 -or @($writers | Where-Object { $_ -ceq 'Add-ADGroupMember' }).Count -ne 1) { throw 'FixtureTwoNativeMutationRoutesRequired' }; $checks++
    return $checks
}

$metadata = $null
$counter = @{ directoryWrites = 0 }
try {
    if ($Mode -cnotin @('Preview', 'Apply', 'Verify', 'CheckOnly')) { throw 'ExactAdministratorModeRequired' }
    if ($PSBoundParameters.ContainsKey('ApprovalBase64') -and $Mode -cne 'Apply') { throw 'ApprovalIsApplyOnly' }
    if ($Mode -ceq 'CheckOnly') { Test-LeafAclAdminOffline; return }
    $parsed = Read-LeafAclAdminJson $MetadataBase64
    $metadata = $parsed.value
    Assert-LeafAclAdminMetadata $metadata
    $sourcePath = $PSCommandPath
    $sourceHash = Get-LeafAclAdminCanonicalSourceHash ([IO.File]::ReadAllText($sourcePath, [Text.UTF8Encoding]::new($false, $true)))
    $checkApproval = {
        param($OriginalSnapshot)
        $currentMetadata = Read-LeafAclAdminJson $MetadataBase64
        Assert-LeafAclAdminMetadata $currentMetadata.value
        $approval = Read-LeafAclAdminJson $ApprovalBase64
        $currentSourceHash = Get-LeafAclAdminCanonicalSourceHash ([IO.File]::ReadAllText($sourcePath, [Text.UTF8Encoding]::new($false, $true)))
        if ($currentMetadata.hash -cne $parsed.hash -or $currentSourceHash -cne $sourceHash) { throw 'AdministratorInputOrSourceChanged' }
        Assert-LeafAclAdminApproval $approval.value $currentMetadata.hash $currentSourceHash $OriginalSnapshot
    }
    $result = Invoke-LeafAclAdminLifecycle -OperationMode $Mode -Metadata $metadata -MetadataHash $parsed.hash -SourceHash $sourceHash -Counter $counter -ReadContext { param($State, $CreatedGuid); Get-LeafAclAdminNativeSnapshot $metadata $State $CreatedGuid } -ReadState { Read-LeafAclAdminJournal $parsed.hash } -SaveState { param($State); Save-LeafAclAdminJournal $State $parsed.hash } -OpenLock { Open-LeafAclAdminJournalLock } -WriteOperation { param($Step, $Context, $State); Invoke-LeafAclAdminNativeWrite $Step $Context $State $metadata $counter } -CheckApproval $checkApproval
    'LEAFIT_PROFILE_ACL_ADMIN=' + (ConvertTo-Json -InputObject $result -Depth 6 -Compress)
} catch {
    'LEAFIT_PROFILE_ACL_ADMIN=' + (ConvertTo-Json -InputObject (New-LeafAclAdminStoppedResult $_ $metadata $counter) -Compress)
    exit 1
}