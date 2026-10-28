#requires -Version 5.1
[CmdletBinding(PositionalBinding = $false)]
param(
    [ValidateSet('Inspect', 'CheckOnly')][string]$Mode = 'Inspect',
    [string]$InspectionMetadataBase64
)

$ErrorActionPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = 'SilentlyContinue'

function Get-LeafPilotGroupHash {
    param([string]$Text)
    $hash = [Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text.Trim().ToLowerInvariant())))).Replace('-', '') } finally { $hash.Dispose() }
}

function Get-LeafPilotGroupOriginalGuid {
    param($Metadata, $State)
    if ($State.schemaVersion -ne 1 -or $State.phase -cne 'Complete' -or $State.pendingOperation -or $State.definitionSha256 -cne $Metadata.definitionSha256 -or $State.sourceSha256 -cne $Metadata.originalGuestSourceSha256 -or $State.computerSha256 -cne $Metadata.computerSha256 -or $State.domainSha256 -cne $Metadata.domainSha256 -or $State.marker -cne ('LeafIT disabled pilot canary; definition=' + $Metadata.definitionSha256)) { throw 'OriginalCompletedJournalRequired' }
    $originalGuid = [guid]::Empty
    if (-not [guid]::TryParse([string]$State.ids.Group, [ref]$originalGuid) -or $originalGuid -eq [guid]::Empty) { throw 'OriginalJournalGroupGuidRequired' }
    return $originalGuid
}

function Assert-LeafPilotGroupIdentity {
    param($Metadata, $State, $Group, $Users, [string]$DomainSid)
    $originalGuid = Get-LeafPilotGroupOriginalGuid $Metadata $State
    if ([string]$Group.ObjectGUID -ine $originalGuid.ToString('D') -or $Group.Description -cne $State.marker -or [string]$Group.GroupCategory -cne 'Security' -or [string]$Group.GroupScope -cne 'Global' -or $Group.adminCount -eq 1 -or @($Group.MemberOf).Count -ne 0 -or (Get-LeafPilotGroupHash $Group.DistinguishedName) -cne $Metadata.groupDnSha256 -or (Get-LeafPilotGroupHash $DomainSid) -cne $Metadata.domainSidSha256 -or [string]$Group.SID.Value -cnotmatch ('^' + [regex]::Escape($DomainSid) + '-\d+$') -or (Get-LeafPilotGroupHash ([string]$Group.SID.Value)) -cne $Metadata.cloudGroupSidSha256) { throw 'OriginalUnprivilegedGroupRequired' }
    if (@($Users).Count -ne 2 -or @($Metadata.users).Count -ne 2 -or @($Group.Members).Count -ne 2) { throw 'ExactTwoMembersRequired' }
    $memberDns = @()
    foreach ($alias in @('BabakS', 'AndreL')) {
        $expected = @($Metadata.users | Where-Object { $_.logicalAlias -ceq $alias })
        $actual = @($Users | Where-Object { $_.SamAccountName -ceq $alias })
        if ($expected.Count -ne 1 -or $actual.Count -ne 1 -or (Get-LeafPilotGroupHash ([string]$actual[0].SID.Value)) -cne $expected[0].sidSha256 -or (Get-LeafPilotGroupHash ([string]$actual[0].ObjectGUID)) -cne $expected[0].guidSha256) { throw 'OriginalPilotUserRequired' }
        $memberDns += [string]$actual[0].DistinguishedName
    }
    if (@(Compare-Object @($memberDns | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object) @($Group.Members | ForEach-Object { ([string]$_).ToLowerInvariant() } | Sort-Object)).Count) { throw 'ExactDirectMembershipRequired' }
    [ordered]@{ schemaVersion = 1; nonce = $Metadata.nonce; status = 'Verified'; originalJournalGroupGuidMatches = $true; ownershipMarkerMatches = $true; exactPilotMembershipVerified = $true; nativeGroupGuidSha256 = Get-LeafPilotGroupHash ([string]$Group.ObjectGUID); nativeGroupSidSha256 = Get-LeafPilotGroupHash ([string]$Group.SID.Value); originalDefinitionSha256 = $Metadata.definitionSha256; originalGuestSourceSha256 = $Metadata.originalGuestSourceSha256; computerSha256 = $Metadata.computerSha256; domainSha256 = $Metadata.domainSha256; groupDnSha256 = $Metadata.groupDnSha256; domainSidSha256 = $Metadata.domainSidSha256; groupMemberCount = 2; directoryWrites = 0; credentialsRetrieved = $false }
}

function Test-LeafPilotGroupIdentityOffline {
    $digest = 'A' * 64
    $domainSid = 'S-1-5-21-1-2-3'
    $groupDn = 'CN=PilotGroup,OU=PilotGroups,DC=example,DC=invalid'
    $metadata = [pscustomobject]@{ nonce = 'a' * 32; definitionSha256 = $digest; originalGuestSourceSha256 = $digest; computerSha256 = $digest; domainSha256 = $digest; groupDnSha256 = Get-LeafPilotGroupHash $groupDn; domainSidSha256 = Get-LeafPilotGroupHash $domainSid; cloudGroupSidSha256 = Get-LeafPilotGroupHash ($domainSid + '-1000'); users = @() }
    $state = [pscustomobject]@{ schemaVersion = 1; phase = 'Complete'; pendingOperation = $null; definitionSha256 = $digest; sourceSha256 = $digest; computerSha256 = $digest; domainSha256 = $digest; marker = 'LeafIT disabled pilot canary; definition=' + $digest; ids = [pscustomobject]@{ Group = '00000000-0000-0000-0000-000000000003' } }
    $users = @()
    foreach ($alias in @('BabakS', 'AndreL')) {
        $suffix = if ($alias -ceq 'BabakS') { 4 } else { 5 }
        $user = [pscustomobject]@{ SamAccountName = $alias; SID = [pscustomobject]@{ Value = $domainSid + '-100' + $suffix }; ObjectGUID = '00000000-0000-0000-0000-00000000000' + $suffix; DistinguishedName = 'CN=' + $alias + ',OU=PilotUsers,DC=example,DC=invalid' }
        $users += $user
        $metadata.users += [pscustomobject]@{ logicalAlias = $alias; sidSha256 = Get-LeafPilotGroupHash $user.SID.Value; guidSha256 = Get-LeafPilotGroupHash $user.ObjectGUID }
    }
    $group = [pscustomobject]@{ ObjectGUID = $state.ids.Group; Description = $state.marker; GroupCategory = 'Security'; GroupScope = 'Global'; adminCount = $null; MemberOf = @(); DistinguishedName = $groupDn; SID = [pscustomobject]@{ Value = $domainSid + '-1000' }; Members = @($users | ForEach-Object { $_.DistinguishedName }) }
    $baseline = [pscustomobject]@{ metadata = $metadata; state = $state; group = $group; users = $users }
    $checks = 0
    foreach ($case in @('Valid', 'WrongGuid', 'PendingJournal', 'WrongSource', 'WrongDomain', 'WrongMarker', 'WrongOu', 'WrongCloudSid', 'PrivilegedGroup', 'ParentGroup', 'ExtraMember', 'WrongMember', 'WrongUserSid')) {
        $fixture = ($baseline | ConvertTo-Json -Depth 10 -Compress) | ConvertFrom-Json
        switch ($case) {
            WrongGuid { $fixture.group.ObjectGUID = '00000000-0000-0000-0000-000000000009' }
            PendingJournal { $fixture.state.pendingOperation = 'Group' }
            WrongSource { $fixture.state.sourceSha256 = 'B' * 64 }
            WrongDomain { $fixture.metadata.domainSidSha256 = 'B' * 64 }
            WrongMarker { $fixture.group.Description = 'unreviewed' }
            WrongOu { $fixture.group.DistinguishedName = 'CN=PilotGroup,OU=Other,DC=example,DC=invalid' }
            WrongCloudSid { $fixture.metadata.cloudGroupSidSha256 = 'B' * 64 }
            PrivilegedGroup { $fixture.group.adminCount = 1 }
            ParentGroup { $fixture.group.MemberOf = @('CN=Other,DC=example,DC=invalid') }
            ExtraMember { $fixture.group.Members += 'CN=Other,DC=example,DC=invalid' }
            WrongMember { $fixture.group.Members[0] = 'CN=Other,DC=example,DC=invalid' }
            WrongUserSid { $fixture.users[0].SID.Value = $domainSid + '-9999' }
        }
        $rejected = $false
        try { $result = Assert-LeafPilotGroupIdentity $fixture.metadata $fixture.state $fixture.group $fixture.users $domainSid } catch { $rejected = $true }
        if (($case -ceq 'Valid') -eq $rejected) { throw 'GroupIdentityFixtureRejected' }
        if ($case -ceq 'Valid' -and ($result.directoryWrites -ne 0 -or $result.credentialsRetrieved -or $result.originalJournalGroupGuidMatches -ne $true)) { throw 'GroupIdentityBoundaryRejected' }
        $checks++
    }
    [pscustomobject]@{ Status = 'OfflineChecksPassed'; ChecksPassed = $checks; DirectoryWrites = 0; CredentialsRetrieved = $false; DirectoryOrCloudAccess = $false }
}

if ($Mode -ceq 'CheckOnly') { Test-LeafPilotGroupIdentityOffline; return }

$lock = $null
try {
    if (-not $InspectionMetadataBase64 -or $InspectionMetadataBase64.Length -gt 16384) { throw 'BoundedMetadataRequired' }
    $metadata = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($InspectionMetadataBase64)) | ConvertFrom-Json
    if ($metadata.nonce -cnotmatch '^[a-f0-9]{32}$') { throw 'InspectionNonceRequired' }
    foreach ($digest in @($metadata.definitionSha256, $metadata.originalGuestSourceSha256, $metadata.computerSha256, $metadata.domainSha256, $metadata.groupDnSha256, $metadata.domainSidSha256, $metadata.cloudGroupSidSha256)) { if ($digest -cnotmatch '^[A-F0-9]{64}$') { throw 'ExactBindingDigestsRequired' } }
    $system = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if (-not $system.PartOfDomain -or $system.DomainRole -lt 4 -or (Get-LeafPilotGroupHash $env:COMPUTERNAME) -cne $metadata.computerSha256 -or (Get-LeafPilotGroupHash $system.Domain) -cne $metadata.domainSha256) { throw 'ExactDomainControllerRequired' }
    $journalRoot = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'LeafIT-PilotCanary'
    $statePath = Join-Path $journalRoot ($metadata.definitionSha256 + '.json')
    $lockPath = Join-Path $journalRoot 'canary.lock'
    foreach ($path in @($journalRoot, $statePath, $lockPath)) { $item = Get-Item -LiteralPath $path -Force; if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'OriginalJournalReparsePointRejected' } }
    if ((Get-Item -LiteralPath $statePath -Force).Length -gt 16384) { throw 'OriginalJournalSizeRejected' }
    $acl = Get-Acl -LiteralPath $journalRoot -ErrorAction Stop
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    if ($owner -cnotin @('S-1-5-18', 'S-1-5-32-544') -or -not $acl.AreAccessRulesProtected -or @($rules | Where-Object { $_.AccessControlType -ne 'Allow' -or $_.IdentityReference.Value -cnotin @('S-1-5-18', 'S-1-5-32-544') }).Count) { throw 'OriginalJournalProtectionRequired' }
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) { if (@($rules | Where-Object { $_.IdentityReference.Value -ceq $sid -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl }).Count -eq 0) { throw 'OriginalJournalOwnerAccessRequired' } }
    $lock = [IO.File]::Open($lockPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
    $state = [IO.File]::ReadAllText($statePath) | ConvertFrom-Json
    $originalGuid = Get-LeafPilotGroupOriginalGuid $metadata $state
    $null = Import-Module ActiveDirectory -ErrorAction Stop -WarningAction SilentlyContinue
    $domain = Get-ADDomain -Server localhost -ErrorAction Stop
    $group = Get-ADGroup -Server localhost -Identity $originalGuid -Properties Description, Members, MemberOf, adminCount -ErrorAction Stop
    $users = @(foreach ($alias in @('BabakS', 'AndreL')) { Get-ADUser -Server localhost -Identity $alias -ErrorAction Stop })
    $result = Assert-LeafPilotGroupIdentity $metadata $state $group $users ([string]$domain.DomainSID.Value)
    'LEAFIT_PILOT_GROUP_IDENTITY=' + (ConvertTo-Json -InputObject $result -Depth 6 -Compress)
} catch {
    'LEAFIT_PILOT_GROUP_IDENTITY=' + (@{ status = 'Stopped'; nonce = $(if ($metadata -and $metadata.nonce -cmatch '^[a-f0-9]{32}$') { $metadata.nonce } else { $null }); errorType = $_.Exception.GetType().Name; errorLine = $_.InvocationInfo.ScriptLineNumber; directoryWrites = 0; credentialsRetrieved = $false; rawErrorReturned = $false } | ConvertTo-Json -Compress)
    exit 1
} finally {
    if ($lock) { $lock.Dispose() }
}