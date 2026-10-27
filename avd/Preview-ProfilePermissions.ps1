#requires -Version 7.6
<#
.SYNOPSIS
Previews exact pilot share access and isolated FSLogix ACLs without changing permissions.
.DESCRIPTION
This stage never mounts SMB, reads profile data, grants roles, changes ACLs or retrieves
credentials. An ACL administrator and current root ACL inspection remain separate gates.
-CheckOnly uses public sources and synthetic identities only.
No arguments revalidates the authentication handoff, reads directory/share metadata with
the existing Azure CLI session, and saves a separate ignored preview. It never signs in.
An unresolved original group SID/GUID proof is recorded as a blocker, not inferred from
the group's name or current SID. Repeating an unchanged preview returns NoChange.
.EXAMPLE
./avd/Preview-ProfilePermissions.ps1 -CheckOnly
.EXAMPLE
./avd/Preview-ProfilePermissions.ps1
#>
[CmdletBinding(PositionalBinding = $false)]
param([switch]$CheckOnly)

$ErrorActionPreference = $WarningPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $InformationPreference = 'SilentlyContinue'
$root = Split-Path $PSScriptRoot -Parent
$contributorId = '0c867c2a-1d8c-454a-a3db-ab2ea1bdc8bb'
$runtime = @{ Gate = 'PublicHelpers'; ReadRequests = 0 }
$sourcePaths = @('avd/Preview-ProfilePermissions.ps1', 'avd/Test-ProfileAuthentication.ps1', 'avd/Deploy-ProfileStorage.ps1', 'avd/Test-ProfileNetwork.ps1', 'avd/Preview-ProfileAuthentication.ps1', 'identity/Deploy-PilotCounterpart.ps1')
$inputPaths = @('.env', 'private/avd/profile-authentication-handoff.json', 'private/avd/profile-storage-cli-preview.json', 'private/identity/sync/pilot-account-matching-approval.json', 'private/identity/sync/pilot-account-matching-approval.json.definition.json', 'private/identity/sync/pilot-account-matching-baseline.json', 'private/identity/sync/pilot-account-matching-state.json', 'private/identity/sync/pilot-account-matching-final-verification.json')

function Assert-LeafProfilePermissionPaths {
    param($Data)
    foreach ($relative in @('.env', 'private/', 'private/avd/', 'private/identity/sync/', $Data.output, ($Data.output + '.placeholder.tmp')) + $inputPaths) {
        $reply = Invoke-LeafProfileProcess 'git' @('-C', $Data.root, 'check-ignore', '--quiet', '--', $relative)
        if ($reply.exitCode -ne 0) { throw 'PrivatePathNotIgnored' }
        $path = Join-Path $Data.root $relative
        do {
            $item = Get-Item -LiteralPath $path -Force -ErrorAction Ignore
            if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'PrivatePathReparsePointRejected' }
            $path = Split-Path $path -Parent
        } while ($path)
    }
    $tracked = Invoke-LeafProfileProcess 'git' @('-C', $Data.root, 'ls-files', '--', '.env', 'private')
    if ($tracked.exitCode -ne 0 -or -not [string]::IsNullOrWhiteSpace($tracked.stdout)) { throw 'PrivateEvidenceTrackedOrUnknown' }
}

function Add-LeafProfilePermissionFrozenFile {
    param($Data, [string]$Relative)
    if ($Data.frozen.Contains($Relative)) { return }
    if ($Relative -cnotin $inputPaths -or -not $Relative.StartsWith('private/identity/sync/')) { Add-LeafProfileProbeFrozenFile $Data $Relative; return }
    $path = Join-Path $Data.root $Relative
    $item = Get-Item -LiteralPath $path -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -le 0 -or $item.Length -gt 8MB) { throw 'OriginalPilotEvidenceFileRejected' }
    $Data.handles.Add([IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read))
    $Data.frozen[$Relative] = Get-LeafProfileFileHash $path
}

function Read-LeafProfilePermissionMetadata {
    param([string[]]$Arguments)
    $runtime.ReadRequests++
    return ,(Invoke-LeafProfileAzRead $Arguments)
}

function Read-LeafProfilePermissionGraph {
    param([string]$Path, [string[]]$Parameters)
    if ($Path -cnotmatch '^/(?:groups|users)(?:/[a-fA-F0-9-]{36})?(?:/members)?$') { throw 'GraphReadPathRejected' }
    $arguments = @('rest', '--method', 'get', '--url', ('https://graph.microsoft.com/v1.0' + $Path), '--resource', 'https://graph.microsoft.com')
    if ($Parameters.Count) { $arguments += @('--url-parameters') + $Parameters }
    $reply = Read-LeafProfilePermissionMetadata $arguments
    if ($reply -isnot [Collections.IDictionary] -or $reply['@odata.nextLink']) { throw 'CompleteBoundedGraphReadRequired' }
    return $reply
}

function Get-LeafProfilePermissionGroupQuery {
    param([string]$Name)
    @(('$filter=displayName eq ' + "'" + $Name.Replace("'", "''") + "'"), '$select=id,displayName,securityEnabled,mailEnabled,groupTypes,isAssignableToRole,onPremisesSyncEnabled,onPremisesSecurityIdentifier,onPremisesSamAccountName', '$top=2')
}

function Read-LeafProfilePermissionModel {
    param($Data)
    foreach ($path in $sourcePaths + $inputPaths) { Add-LeafProfilePermissionFrozenFile $Data $path }
    foreach ($path in $sourcePaths) { if ($Data.loaded[$path] -cne $Data.frozen[$path]) { throw 'LoadedPublicSourceChanged' } }
    $handoff = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/avd/profile-authentication-handoff.json')
    if ($handoff.owner -cne 'avd.profile-authentication.handoff' -or $handoff.status -cne 'Verified') { throw 'VerifiedAuthenticationHandoffRequired' }
    foreach ($bindings in @($handoff.binding.inputs, $handoff.binding.sources)) {
        foreach ($path in $bindings.Keys) { Add-LeafProfilePermissionFrozenFile $Data $path; if ($Data.frozen[$path] -cne $bindings[$path]) { throw 'AuthenticationHandoffBindingChanged' } }
    }
    $runtime.Gate = 'FreshAuthenticationReadback'
    $check = & (Join-Path $Data.root 'avd/Test-ProfileAuthentication.ps1')
    if ($check.Status -cne 'Verified' -or $check.Mode -cne 'NoChange' -or $check.ConfigurationMutationRequests -ne 0 -or $check.PrivateEvidenceWrites -ne 0) { throw 'FreshReadOnlyAuthenticationRequired' }
    $runtime.Gate = 'OriginalPilotEvidence'
    $approval = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/identity/sync/pilot-account-matching-approval.json')
    $frame = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/identity/sync/pilot-account-matching-approval.json.definition.json')
    $text = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($frame.definitionBase64))
    if ((Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($text))) -cne $approval.definitionSha256) { throw 'OriginalApprovedDefinitionChanged' }
    $definition = ConvertFrom-Json -InputObject $text -AsHashtable -DateKind String
    $baseline = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/identity/sync/pilot-account-matching-baseline.json')
    $state = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/identity/sync/pilot-account-matching-state.json')
    $verified = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/identity/sync/pilot-account-matching-final-verification.json')
    if ($state.phase -cne 'Complete' -or $state.pendingOperation -or $state.definitionSha256 -cne $approval.definitionSha256 -or $baseline.definitionSha256 -cne $approval.definitionSha256 -or $verified.bothOriginalAccountsMatched -isnot [bool] -or -not $verified.bothOriginalAccountsMatched -or $verified.completeOriginalIdentityMailboxAddressLicenseAndMfaPreserved -isnot [bool] -or -not $verified.completeOriginalIdentityMailboxAddressLicenseAndMfaPreserved) { throw 'CompletedExactPilotMatchingRequired' }
    $pilot = @{ groupSidSha256 = $null; users = @() }
    foreach ($alias in @('BabakS', 'AndreL')) {
        $original = @($baseline.snapshot.Users | Where-Object { $_.Alias -ceq $alias })
        $defined = @($definition.Users | Where-Object { $_.Alias -ceq $alias })
        if ($original.Count -ne 1 -or $defined.Count -ne 1 -or [string]$state.expectedNativeIdentities[$alias].sidSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'OriginalTwoPilotBindingsRequired' }
        $pilot.users += @{ logicalAlias = $alias; cloudObjectId = $original[0].CloudObjectId; nativeSidSha256 = $state.expectedNativeIdentities[$alias].sidSha256 }
    }
    $first = @($definition.Users | Where-Object { $_.Alias -ceq 'BabakS' })[0]
    $groupName = [string]$first.NativeDefinition.securityGroupName
    if ([string]::IsNullOrWhiteSpace($groupName) -or $groupName.Length -gt 256 -or $groupName -match '[\x00-\x1f]') { throw 'ReviewedPilotGroupNameRequired' }
    $runtime.Gate = 'TargetContext'
    $plan = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/avd/profile-storage-cli-preview.json')
    $context = Read-LeafProfilePermissionMetadata @('account', 'show', '--query', '{id:id,tenantId:tenantId,environmentName:environmentName,state:state}')
    Assert-LeafProfileContext $plan $context
    if ($context.environmentName -cne 'AzureCloud' -or $context.state -cne 'Enabled' -or -not (Test-LeafProfileEqual $plan.target $handoff.binding.target)) { throw 'CurrentTargetContextRejected' }
    $runtime.Gate = 'GroupMetadata'
    $groups = Read-LeafProfilePermissionGraph '/groups' (Get-LeafProfilePermissionGroupQuery $groupName)
    if ($groups.value -isnot [array] -or $groups.value.Count -ne 1 -or $groups.value[0].displayName -cne $groupName -or $groups.value[0].onPremisesSamAccountName -cne $groupName) { throw 'OneExactSyncedGroupCandidateRequired' }
    $group = $groups.value[0]
    $members = Read-LeafProfilePermissionGraph ('/groups/' + $group.id + '/members') @('$select=id', '$top=3')
    $users = @(foreach ($user in $pilot.users) { Read-LeafProfilePermissionGraph ('/users/' + $user.cloudObjectId) @('$select=id,accountEnabled,onPremisesSyncEnabled,onPremisesSecurityIdentifier') })
    $runtime.Gate = 'ShareRoleMetadata'
    $roles = Read-LeafProfilePermissionMetadata (Get-LeafAuthenticationReadArguments 'Roles' $plan)
    $roleDefinitions = Read-LeafProfilePermissionMetadata @('role', 'definition', 'list', '--name', $contributorId, '--subscription', $plan.target.subscriptionId, '--query', '[].{name:name,roleName:roleName,roleType:roleType}')
    if ($roleDefinitions -isnot [array] -or $roleDefinitions.Count -ne 1) { throw 'OneBuiltInRoleDefinitionRequired' }
    return @{ binding = $handoff.binding; pilot = $pilot; group = $group; members = $members.value; users = $users; roles = $roles; role = $roleDefinitions[0] }
}

function Save-LeafProfilePermissionPreview {
    param($Data, $Preview)
    $json = ConvertTo-Json -InputObject $Preview -Depth 12 -Compress -WarningAction Stop
    if (-not (Test-LeafProfileEqual $Preview (ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -DateKind String))) { throw 'PermissionPreviewDepthRejected' }
    Assert-LeafProfilePermissionPaths $Data; Assert-LeafProfileProbeFrozenFiles $Data
    $output = Join-Path $Data.root $Data.output
    if (Get-Item -LiteralPath $output -Force -ErrorAction Ignore) {
        if (-not (Test-LeafProfileEqual (Read-LeafProfileProbeDocument $output) $Preview)) { throw 'ExistingPermissionPreviewChanged' }
        return 'NoChange'
    }
    $relative = $Data.output + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    $temporary = Join-Path $Data.root $relative
    $ignored = Invoke-LeafProfileProcess 'git' @('-C', $Data.root, 'check-ignore', '--quiet', '--', $relative)
    if ($ignored.exitCode -ne 0 -or (Get-Item -LiteralPath $temporary -Force -ErrorAction Ignore)) { throw 'PrivateTemporaryPathRejected' }
    try {
        Save-LeafCanaryHostJournal $Preview $temporary
        if ((Get-LeafProfileFileHash $temporary) -cne (Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($json)))) { throw 'PermissionPreviewDurabilityRejected' }
        [IO.File]::Move($temporary, $output, $false)
    } finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
    return 'PreviewSaved'
}

function Get-LeafPermissionIdentityHash {
    param([string]$Value)
    Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($Value.Trim().ToLowerInvariant()))
}

function New-LeafProfilePermissionPreview {
    param($Binding, $Pilot, $Group, $Members, $Users, $Roles, $RoleDefinition)
    if ($Binding.directoryServiceOptions -cne 'AD' -or $Binding.accountType -cne 'Computer' -or $Binding.configurationMutationRequests -ne 0 -or $Binding.fullWorkloadAcceptance -ne $false -or [string]$Binding.shareId -ine ($Binding.accountId + '/fileServices/default/shares/profiles')) { throw 'VerifiedAdHandoffRequired' }
    $originalGroupBound = -not [string]::IsNullOrWhiteSpace([string]$Pilot.groupSidSha256)
    $groupGuid = [guid]::Empty
    if (-not [guid]::TryParse([string]$Group.id, [ref]$groupGuid) -or $groupGuid -eq [guid]::Empty -or $Group.securityEnabled -isnot [bool] -or -not $Group.securityEnabled -or $Group.mailEnabled -isnot [bool] -or $Group.mailEnabled -or $Group.onPremisesSyncEnabled -isnot [bool] -or -not $Group.onPremisesSyncEnabled -or $Group.groupTypes -isnot [array] -or $Group.groupTypes.Count -or $Group.isAssignableToRole -eq $true -or [string]$Group.onPremisesSecurityIdentifier -cnotmatch ('^' + [regex]::Escape([string]$Binding.nativeAdProperties.domainSid) + '-\d+$') -or ($originalGroupBound -and (Get-LeafPermissionIdentityHash $Group.onPremisesSecurityIdentifier) -cne $Pilot.groupSidSha256)) { throw 'ExactSyncedPilotSecurityGroupRequired' }
    if ($Pilot.users -isnot [array] -or $Pilot.users.Count -ne 2 -or -not (Test-LeafProfileEqual @($Pilot.users.logicalAlias | Sort-Object -CaseSensitive) @('AndreL', 'BabakS')) -or $Members -isnot [array] -or $Members.Count -ne 2 -or $Users -isnot [array] -or $Users.Count -ne 2) { throw 'ExactTwoPilotUsersRequired' }
    $expectedIds = @($Pilot.users | ForEach-Object { [string]$_.cloudObjectId } | Sort-Object -CaseSensitive)
    if (@($expectedIds | Sort-Object -Unique).Count -ne 2 -or -not (Test-LeafProfileEqual $expectedIds @($Members | ForEach-Object { [string]$_.id } | Sort-Object -CaseSensitive)) -or @($Members | Where-Object { $_.'@odata.type' -cne '#microsoft.graph.user' }).Count) { throw 'ExactDirectPilotMembershipRequired' }
    foreach ($pilotUser in $Pilot.users) {
        $userMatches = @($Users | Where-Object { $_.id -ieq $pilotUser.cloudObjectId })
        if ($userMatches.Count -ne 1 -or $userMatches[0].onPremisesSyncEnabled -isnot [bool] -or -not $userMatches[0].onPremisesSyncEnabled -or $userMatches[0].accountEnabled -isnot [bool] -or -not $userMatches[0].accountEnabled -or (Get-LeafPermissionIdentityHash ([string]$userMatches[0].onPremisesSecurityIdentifier)) -cne $pilotUser.nativeSidSha256) { throw 'OriginalSyncedPilotIdentityRequired' }
    }
    if ($RoleDefinition.name -cne $contributorId -or $RoleDefinition.roleName -cne 'Storage File Data SMB Share Contributor' -or $RoleDefinition.roleType -cne 'BuiltInRole' -or $Roles -isnot [array]) { throw 'ExactBuiltInContributorRequired' }
    $existing = @($Roles | Where-Object { $_.principalId -ieq $Group.id -and $_.scope -ieq $Binding.shareId -and ([string]$_.roleDefinitionId).Split('/')[-1] -ieq $contributorId })
    if ($existing.Count -gt 1) { throw 'DuplicateShareContributorAssignments' }
    return [ordered]@{
        schemaVersion = 1; owner = 'avd.profile-permissions.preview'; mode = 'Preview'
        target = $Binding.target; accountId = $Binding.accountId; shareId = $Binding.shareId
        pilot = @{ groupId = $Group.id; groupSid = $Group.onPremisesSecurityIdentifier; originalGroupSidSha256 = $Pilot.groupSidSha256; originalGroupIdentityIndependentlyVerified = $originalGroupBound; originalUsers = $Pilot.users; exactDirectMembershipVerified = $true; synchronizedSecurityGroupVerified = $true; roleAssignableMetadata = $Group.isAssignableToRole; privilegedGroupEligibilityClearanceEstablished = $false }
        proposedShareRole = @{ action = $(if (-not $originalGroupBound) { 'BlockedOriginalGroupIdentityRequired' } elseif ($existing.Count) { 'NoChange' } else { 'CreateAfterSeparateApproval' }); principalId = $Group.id; principalType = 'Group'; roleDefinitionId = '/subscriptions/' + $Binding.target.subscriptionId + '/providers/Microsoft.Authorization/roleDefinitions/' + $contributorId; roleName = 'Storage File Data SMB Share Contributor'; scope = $Binding.shareId; assignmentMade = $false; pilotElevatedOrAdminRoleAllowed = $false; defaultSharePermission = 'None' }
        proposedRootAcl = @(
            @{ principal = 'CREATOR OWNER'; sid = 'S-1-3-0'; rights = 'Modify'; inheritance = @('ObjectInherit', 'ContainerInherit'); propagation = 'InheritOnly'; appliesTo = 'SubfoldersAndFilesOnly' },
            @{ principal = 'ExactPilotSecurityGroup'; sid = $Group.onPremisesSecurityIdentifier; rights = 'Modify'; inheritance = @(); propagation = 'None'; appliesTo = 'ThisFolderOnly' },
            @{ principal = 'SeparatelyReviewedAclAdministratorGroup'; sid = $null; rights = 'FullControl'; inheritance = @('ObjectInherit', 'ContainerInherit'); propagation = 'None'; appliesTo = 'ThisFolderSubfoldersAndFiles'; identityResolved = $false }
        )
        currentRoleMetadata = $Roles; currentRootAcl = @{ status = 'NotInspected'; sddl = $null }
        administration = @{ method = 'IdentityBasedSmbFromReviewedDomainMember'; credentialOrKeyFallbackAllowed = $false; administratorIdentity = $null; temporaryRole = 'Storage File Data SMB Admin'; roleGranted = $false; separateScopeAndRemovalProofRequired = $true }
        gates = @('SeparateExactRoleApplyApprovalAndExecutor', 'CurrentRootAclReadbackAndExplicitDiff', 'ReviewedAclAdministratorIdentityAndBoundedPrivilege', 'EffectiveInheritedAndGroupMediatedAccessReview', 'PositiveNegativeKerberosSmbAndProfileIsolationTests') + $(if (-not $originalGroupBound) { @('IndependentOriginalPilotGroupSidOrGuidProofRequired') } else { @() })
        readyForApply = $false; applyImplemented = $false; configurationMutationRequests = 0; roleAssignmentsMade = 0; aclWrites = 0; smbMounted = $false; shareDataReadOrWritten = $false; credentialsRetrieved = $false; effectivePermissionsEstablished = $false; fullWorkloadAcceptance = $false
        references = @('https://learn.microsoft.com/azure/storage/files/storage-files-identity-assign-share-level-permissions', 'https://learn.microsoft.com/azure/storage/files/storage-files-identity-configure-file-level-permissions', 'https://learn.microsoft.com/fslogix/how-to-configure-storage-permissions')
    }
}

function Test-LeafProfilePermissionPreview {
    $domainSid = 'S-1-5-21-1-2-3'
    $accountId = '/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-avd-swc-999/providers/Microsoft.Storage/storageAccounts/stavdprofilesswc999'
    $binding = @{ directoryServiceOptions = 'AD'; accountType = 'Computer'; configurationMutationRequests = 0; fullWorkloadAcceptance = $false; accountId = $accountId; shareId = $accountId + '/fileServices/default/shares/profiles'; target = @{ tenantId = '00000000-0000-0000-0000-000000000001'; subscriptionId = '00000000-0000-0000-0000-000000000002' }; nativeAdProperties = @{ domainSid = $domainSid } }
    $group = @{ id = '00000000-0000-0000-0000-000000000003'; securityEnabled = $true; mailEnabled = $false; onPremisesSyncEnabled = $true; groupTypes = @(); isAssignableToRole = $false; onPremisesSecurityIdentifier = $domainSid + '-1000' }
    $pilot = @{ groupSidSha256 = Get-LeafPermissionIdentityHash $group.onPremisesSecurityIdentifier; users = @() }
    $users = @(); $members = @()
    foreach ($alias in @('BabakS', 'AndreL')) {
        $suffix = if ($alias -ceq 'BabakS') { 4 } else { 5 }
        $identifier = '00000000-0000-0000-0000-00000000000' + $suffix
        $sid = $domainSid + '-100' + $suffix
        $pilot.users += @{ logicalAlias = $alias; cloudObjectId = $identifier; nativeSidSha256 = Get-LeafPermissionIdentityHash $sid }
        $users += @{ id = $identifier; onPremisesSyncEnabled = $true; accountEnabled = $true; onPremisesSecurityIdentifier = $sid }
        $members += @{ id = $identifier; '@odata.type' = '#microsoft.graph.user' }
    }
    $base = @{ binding = $binding; pilot = $pilot; group = $group; users = $users; members = $members; roles = @(); role = @{ name = $contributorId; roleName = 'Storage File Data SMB Share Contributor'; roleType = 'BuiltInRole' } }
    $checks = 0
    foreach ($case in @('Valid', 'Existing', 'UnboundGroup', 'AdDisabled', 'WrongScope', 'WrongGroupSid', 'CloudOnlyGroup', 'MailGroup', 'DynamicGroup', 'PrivilegedGroup', 'ExtraMember', 'NestedGroup', 'WrongUser', 'NotSyncedUser', 'WrongUserSid', 'ElevatedRole', 'RoleShape', 'DuplicateAssignment')) {
        $fixture = Copy-LeafProfileValue $base
        $assignment = @{ principalId = $group.id; scope = $binding.shareId; roleDefinitionId = '/subscriptions/' + $binding.target.subscriptionId + '/providers/Microsoft.Authorization/roleDefinitions/' + $contributorId }
        switch ($case) {
            Existing { $fixture.roles = @($assignment) }
            UnboundGroup { $fixture.pilot.groupSidSha256 = $null }
            AdDisabled { $fixture.binding.directoryServiceOptions = 'None' }
            WrongScope { $fixture.binding.shareId = $accountId }
            WrongGroupSid { $fixture.group.onPremisesSecurityIdentifier = $domainSid + '-9999' }
            CloudOnlyGroup { $fixture.group.onPremisesSyncEnabled = $false }
            MailGroup { $fixture.group.mailEnabled = $true }
            DynamicGroup { $fixture.group.groupTypes = @('DynamicMembership') }
            PrivilegedGroup { $fixture.group.isAssignableToRole = $true }
            ExtraMember { $fixture.members += @{ id = '00000000-0000-0000-0000-000000000009'; '@odata.type' = '#microsoft.graph.user' } }
            NestedGroup { $fixture.members[0]['@odata.type'] = '#microsoft.graph.group' }
            WrongUser { $fixture.members[0].id = '00000000-0000-0000-0000-000000000009' }
            NotSyncedUser { $fixture.users[0].onPremisesSyncEnabled = $false }
            WrongUserSid { $fixture.users[0].onPremisesSecurityIdentifier = $domainSid + '-9999' }
            ElevatedRole { $fixture.role.roleName = 'Storage File Data SMB Share Elevated Contributor' }
            RoleShape { $fixture.roles = @{ value = @() } }
            DuplicateAssignment { $fixture.roles = @($assignment, $assignment) }
        }
        $rejected = $false
        try { $preview = New-LeafProfilePermissionPreview $fixture.binding $fixture.pilot $fixture.group $fixture.members $fixture.users $fixture.roles $fixture.role } catch { $rejected = $true }
        if ($case -cin @('Valid', 'Existing', 'UnboundGroup')) {
            if ($rejected -or $preview.readyForApply -or $preview.applyImplemented -or $preview.configurationMutationRequests -ne 0 -or $preview.roleAssignmentsMade -ne 0 -or $preview.aclWrites -ne 0 -or $preview.credentialsRetrieved -or $preview.fullWorkloadAcceptance -or $preview.proposedRootAcl[1].inheritance.Count -ne 0 -or $preview.proposedRootAcl[0].propagation -cne 'InheritOnly' -or $preview.proposedRootAcl[2].identityResolved -ne $false -or ($case -ceq 'Existing' -and $preview.proposedShareRole.action -cne 'NoChange') -or ($case -ceq 'UnboundGroup' -and ($preview.pilot.originalGroupIdentityIndependentlyVerified -ne $false -or $preview.proposedShareRole.action -cne 'BlockedOriginalGroupIdentityRequired'))) { throw 'PermissionPreviewFixtureRejected' }
        } elseif (-not $rejected) { throw 'PermissionPreviewDriftAccepted' }
        $checks++
    }
    foreach ($name in @('Fixture Group', "Fixture 'Group")) {
        $query = @(Get-LeafProfilePermissionGroupQuery $name)
        if ($query.Count -ne 3 -or $query[0] -cne ('$filter=displayName eq ' + "'" + $name.Replace("'", "''") + "'") -or -not $query[1].StartsWith('$select=') -or $query[2] -cne '$top=2') { throw 'SeparateGraphQueryArgumentsRequired' }
        $checks++
    }
    [pscustomobject]@{ Status = 'OfflineChecksPassed'; ChecksPassed = $checks; PrivateInputsRead = $false; NativeCommandsInvoked = 0; ConfigurationMutationRequests = 0; RoleAssignmentsMade = 0; AclWrites = 0; ReadyForApply = $false }
}

$data = $null
try {
    $loaded = [ordered]@{}; foreach ($path in $sourcePaths) { $loaded[$path] = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes((Join-Path $root $path)))) }
    $tokens = $null; $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'avd/Test-ProfileNetwork.ps1'), [ref]$tokens, [ref]$parseErrors)
    $loader = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-LeafProfileProbeFunctions' }, $false))
    if ($parseErrors.Count -or $loader.Count -ne 1) { throw 'PublicHelperLoaderRejected' }
    . ([scriptblock]::Create($loader[0].Extent.Text))
    foreach ($import in @(
        @{ path = 'avd/Deploy-ProfileStorage.ps1'; names = @('Get-LeafProfileHash', 'Get-LeafProfileFileHash', 'Copy-LeafProfileValue', 'Test-LeafProfileEqual', 'Assert-LeafProfileContext', 'Invoke-LeafProfileProcess', 'Invoke-LeafProfileAzRead') },
        @{ path = 'avd/Test-ProfileNetwork.ps1'; names = @('Read-LeafProfileProbeDocument', 'Add-LeafProfileProbeFrozenFile', 'Assert-LeafProfileProbeFrozenFiles') },
        @{ path = 'avd/Preview-ProfileAuthentication.ps1'; names = @('Get-LeafAuthenticationReadArguments') },
        @{ path = 'identity/Deploy-PilotCounterpart.ps1'; names = @('Save-LeafCanaryHostJournal') }
    )) { . ([scriptblock]::Create(((Get-LeafProfileProbeFunctions (Join-Path $root $import.path) $import.names) -join "`n"))) }
    foreach ($path in $sourcePaths) { if ((Get-LeafProfileFileHash (Join-Path $root $path)) -cne $loaded[$path]) { throw 'PublicHelperSourceChanged' } }
    if ($CheckOnly) { Test-LeafProfilePermissionPreview; return }
    $data = @{ root = $root; loaded = $loaded; frozen = [ordered]@{}; handles = [Collections.Generic.List[IO.FileStream]]::new(); output = 'private/avd/profile-permissions-preview.json' }
    $runtime.Gate = 'PrivatePaths'; Assert-LeafProfilePermissionPaths $data
    $model = Read-LeafProfilePermissionModel $data
    $runtime.Gate = 'PreviewContract'
    $preview = New-LeafProfilePermissionPreview $model.binding $model.pilot $model.group $model.members $model.users $model.roles $model.role
    $preview.inputsAndSourcesSha256 = $data.frozen
    $runtime.Gate = 'SavePreview'; $mode = Save-LeafProfilePermissionPreview $data $preview
    [pscustomobject]@{ Status = 'PreviewVerified'; Mode = $mode; MetadataReadCount = $runtime.ReadRequests; ExactPilotUsersAndCurrentMembershipVerified = $true; OriginalGroupIdentityIndependentlyVerified = $preview.pilot.originalGroupIdentityIndependentlyVerified; IndependentOriginalGroupProofStillRequired = -not $preview.pilot.originalGroupIdentityIndependentlyVerified; CurrentRootAclInspected = $false; ReadyForApply = $false; ConfigurationMutationRequests = 0; RoleAssignmentsMade = 0; AclWrites = 0; CredentialsRetrieved = $false; FullWorkloadAcceptance = $false }
} catch {
    $reasons = @('NativeManagementReadFailed', 'OriginalApprovedDefinitionChanged', 'CompletedExactPilotMatchingRequired', 'OriginalTwoPilotBindingsRequired', 'OneExactSyncedGroupCandidateRequired', 'CompleteBoundedGraphReadRequired', 'ExactSyncedPilotSecurityGroupRequired', 'ExactTwoPilotUsersRequired', 'ExactDirectPilotMembershipRequired', 'OriginalSyncedPilotIdentityRequired', 'ExactBuiltInContributorRequired', 'OneBuiltInRoleDefinitionRequired', 'ExistingPermissionPreviewChanged', 'CurrentCliTargetMismatch', 'AuthenticationHandoffBindingChanged', 'FrozenDiagnosticInputChanged')
    $reason = if ($_.Exception.Message -cin $reasons) { $_.Exception.Message } else { 'PermissionPreviewValidationFailed' }
    $frames = @([regex]::Matches([string]$_.ScriptStackTrace, 'at (?<function>(?:Assert|Read|Invoke|Get|Add|New|Save)-Leaf[A-Za-z0-9-]+),[^\r\n]*?: line (?<line>\d+)') | ForEach-Object { @{ Function = $_.Groups['function'].Value; Line = [int]$_.Groups['line'].Value } })
    [pscustomobject]@{ Status = 'Blocked'; Gate = $runtime.Gate; Reason = $reason; PublicFrames = $frames; MetadataReadCount = $runtime.ReadRequests; ReadyForApply = $false; ConfigurationMutationRequests = 0; RoleAssignmentsMade = 0; AclWrites = 0 }
    throw 'ProfilePermissionPreviewStopped'
} finally {
    if ($data -and $data.handles) { foreach ($handle in $data.handles) { $handle.Dispose() } }
}