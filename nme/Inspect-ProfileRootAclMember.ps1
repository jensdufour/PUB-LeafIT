#requires -Version 7.6
<#
.SYNOPSIS
Audits root ACL metadata using a temporary identity on the reviewed running member.
.DESCRIPTION
Default previews only. -Run requires -OperatorApproved and the sealed preview hash.
Only an originally identity-free member and one share-scoped Privileged Reader are
eligible. Owned role removal precedes identity removal. Pending writes never replay.
No peering, endpoint, VM start, ACL writer, file-content read or permanent admin exists.
FileREST data roles use fileshares in their RBAC scope, not the management shares ID.
-FileRestScopeRecovery requires the terminal original failure, verified cleanup and
byte-exact original controller archive; it keeps a separate immutable evidence namespace.
-AuthorizationDiagnostic additionally requires the closed corrected-scope attempt and
returns only fixed HTTP status/error-code metadata in a fresh one-attempt namespace.
-SupervisedReadiness uses a fresh closed-diagnostic lineage. -Run -Stage Grant
returns Settling; -Run -Stage Inspect inspects once after ten minutes, then cleans up.
Fifteen minutes is a cleanup target, not automatic expiry. -Remove is the recovery path.
-HandoffRetry requires the closed no-inspection abort and preserves it in a separate
one-attempt namespace. The live handoff is an explicit chat response, not a popup.
#>
[CmdletBinding(PositionalBinding = $false)]
param([switch]$Run, [switch]$OperatorApproved, [string]$PreviewSha256, [switch]$CheckOnly, [switch]$Remove, [switch]$Verify, [switch]$FileRestScopeRecovery, [switch]$AuthorizationDiagnostic, [switch]$SupervisedReadiness, [ValidateSet('Grant', 'Inspect')][string]$Stage, [switch]$HandoffRetry)

$ErrorActionPreference = $WarningPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $InformationPreference = 'SilentlyContinue'
$root = Split-Path $PSScriptRoot -Parent
$readerRole = 'b8eda974-7b85-4f76-af95-65846b26df6d'
$description = 'LeafIT temporary member-local root ACL metadata read; remove after inspection.'
$assignmentFields = @('id', 'principalId', 'roleDefinitionId', 'scope', 'principalType', 'condition', 'conditionVersion', 'description')
$projection = '[].{id:id,principalId:principalId,roleDefinitionId:roleDefinitionId,scope:scope,principalType:principalType,condition:condition,conditionVersion:conditionVersion,description:description}'
$runtime = @{ Gate = 'PublicHelpers'; IdentityWrites = 0; GrantRequests = 0; DeleteRequests = 0; GuestRequests = 0 }
$sourcePaths = @('nme/Inspect-ProfileRootAclMember.ps1', 'nme/Test-ProfileRootAclMember.ps1', 'nme/Test-ProfileRootAcl.ps1', 'nme/Set-ProfileDiagnosticRead.ps1', 'avd/Deploy-ProfileStorage.ps1', 'avd/Test-ProfileNetwork.ps1', 'avd/Preview-VerifiedProfilePermissions.ps1', 'identity/Target.ps1', 'identity/Deploy-PilotCounterpart.ps1')
$inputPaths = @('.env', 'private/avd/profile-permissions-proven-preview.json', 'private/avd/profile-authentication-handoff.json', 'private/avd/profile-network-preview.json')
$paths = @{ Preview = 'private/avd/profile-root-acl-member-preview.json'; State = 'private/avd/profile-root-acl-member-state.json'; RoleState = 'private/avd/profile-root-acl-member-role-state.json'; RoleVerification = 'private/avd/profile-root-acl-member-role-verification.json'; RoleRemoval = 'private/avd/profile-root-acl-member-role-removal.json'; Preflight = 'private/avd/profile-root-acl-member-preflight.json'; PreflightIntent = 'private/avd/profile-root-acl-member-preflight-intent.json'; InspectionIntent = 'private/avd/profile-root-acl-member-inspection-intent.json'; Result = 'private/avd/profile-root-acl-member-result.json'; Lock = 'private/avd/profile-root-acl-member.lock' }
if ($FileRestScopeRecovery) {
    foreach ($kind in @($paths.Keys)) { $paths[$kind] = $paths[$kind].Replace('profile-root-acl-member', 'profile-root-acl-member-filerest') }
    $inputPaths += @('private/avd/profile-root-acl-member-preview.json', 'private/avd/profile-root-acl-member-state.json', 'private/avd/profile-root-acl-member-role-state.json', 'private/avd/profile-root-acl-member-role-removal.json', 'private/avd/profile-root-acl-member-result.json', 'private/avd/profile-root-acl-member-inspection-intent.json', 'private/avd/profile-root-acl-member-controller-before-filerest.ps1')
}
if ($AuthorizationDiagnostic) {
    foreach ($kind in @($paths.Keys)) { $paths[$kind] = $paths[$kind].Replace('profile-root-acl-member-filerest', 'profile-root-acl-member-authorization') }
    $sourcePaths += 'nme/Test-ProfileRootAclAuthorization.ps1'
    $inputPaths += @('private/avd/profile-root-acl-member-filerest-preview.json', 'private/avd/profile-root-acl-member-filerest-state.json', 'private/avd/profile-root-acl-member-filerest-role-state.json', 'private/avd/profile-root-acl-member-filerest-role-removal.json', 'private/avd/profile-root-acl-member-filerest-result.json', 'private/avd/profile-root-acl-member-filerest-inspection-intent.json', 'private/avd/profile-root-acl-member-controller-before-authorization.ps1')
}
if ($SupervisedReadiness) {
    foreach ($kind in @($paths.Keys)) { $paths[$kind] = $paths[$kind].Replace('profile-root-acl-member-authorization', 'profile-root-acl-member-supervised') }
    $inputPaths += @('private/avd/profile-root-acl-member-authorization-preview.json', 'private/avd/profile-root-acl-member-authorization-state.json', 'private/avd/profile-root-acl-member-authorization-role-state.json', 'private/avd/profile-root-acl-member-authorization-role-removal.json', 'private/avd/profile-root-acl-member-authorization-result.json', 'private/avd/profile-root-acl-member-authorization-inspection-intent.json', 'private/avd/profile-root-acl-member-controller-before-supervised.ps1')
}
if ($HandoffRetry) {
    foreach ($kind in @($paths.Keys)) { $paths[$kind] = $paths[$kind].Replace('profile-root-acl-member-supervised', 'profile-root-acl-member-handoff') }
    $inputPaths += @('private/avd/profile-root-acl-member-supervised-preview.json', 'private/avd/profile-root-acl-member-supervised-state.json', 'private/avd/profile-root-acl-member-supervised-role-state.json', 'private/avd/profile-root-acl-member-supervised-role-removal.json', 'private/avd/profile-root-acl-member-supervised-abort.json', 'private/avd/profile-root-acl-member-supervised-preflight.json', 'private/avd/profile-root-acl-member-supervised-preflight-intent.json', 'private/avd/profile-root-acl-member-controller-before-handoff.ps1')
}
$data = $lock = $null

function Get-LeafMemberFileRestScope {
    param([string]$ManagementShareId)
    if ($ManagementShareId -cnotmatch '^/subscriptions/[a-fA-F0-9-]{36}/resourceGroups/[A-Za-z0-9_.-]+/providers/Microsoft.Storage/storageAccounts/[a-z0-9]{3,24}/fileServices/default/shares/profiles$') { throw 'ExactManagementShareIdRequired' }
    return $ManagementShareId.Substring(0, $ManagementShareId.Length - 'shares/profiles'.Length) + 'fileshares/profiles'
}

function Assert-LeafMemberScopeRecovery {
    param($Data, [switch]$CorrectedAttempt, [switch]$AuthorizationAttempt)
    $stem = if ($AuthorizationAttempt) { 'private/avd/profile-root-acl-member-authorization' } elseif ($CorrectedAttempt) { 'private/avd/profile-root-acl-member-filerest' } else { 'private/avd/profile-root-acl-member' }
    $prior = Read-LeafProfileProbeDocument (Join-Path $Data.root ($stem + '-preview.json'))
    $result = Read-LeafProfileProbeDocument (Join-Path $Data.root ($stem + '-result.json'))
    $state = Read-LeafProfileProbeDocument (Join-Path $Data.root ($stem + '-state.json'))
    $roleState = Read-LeafProfileProbeDocument (Join-Path $Data.root ($stem + '-role-state.json'))
    $removal = Read-LeafProfileProbeDocument (Join-Path $Data.root ($stem + '-role-removal.json'))
    Assert-LeafMemberScopeRecoveryDocuments $prior $result $state $roleState $removal $Data.frozen -CorrectedAttempt:$CorrectedAttempt -AuthorizationAttempt:$AuthorizationAttempt
    return $prior
}

function Assert-LeafMemberScopeRecoveryDocuments {
    param($Prior, $Result, $State, $RoleState, $Removal, $Frozen, [switch]$CorrectedAttempt, [switch]$AuthorizationAttempt)
    $stem = if ($AuthorizationAttempt) { 'private/avd/profile-root-acl-member-authorization' } elseif ($CorrectedAttempt) { 'private/avd/profile-root-acl-member-filerest' } else { 'private/avd/profile-root-acl-member' }
    $archive = if ($AuthorizationAttempt) { 'private/avd/profile-root-acl-member-controller-before-supervised.ps1' } elseif ($CorrectedAttempt) { 'private/avd/profile-root-acl-member-controller-before-authorization.ps1' } else { 'private/avd/profile-root-acl-member-controller-before-filerest.ps1' }
    $expectedScope = if ($CorrectedAttempt -or $AuthorizationAttempt) { Get-LeafMemberFileRestScope $Prior.binding.shareId } else { $Prior.binding.shareId }
    $priorHash = $Frozen[$stem + '-preview.json']
    if ($Prior.owner -cne 'nme.profile-root-acl-member' -or $Prior.scope -ine $expectedScope -or $Result.owner -cne $Prior.owner -or $Result.previewSha256 -cne $priorHash -or $Result.status -cne 'InspectionStoppedAllOwnedChangesRemoved' -or $Result.inspection.Status -cne 'Stopped' -or $Result.inspection.Reason -cne 'RootMetadataReadFailed' -or $Result.inspection.FileMetadataRequests -ne 1 -or $State.phase -cne 'Restored' -or $State.nonce -cne $Prior.nonce -or $State.previewSha256 -cne $priorHash -or $RoleState.phase -cne 'Removed' -or $RoleState.nonce -cne $Prior.nonce -or $RoleState.previewSha256 -cne $priorHash -or $RoleState.assignmentId -cne $Prior.assignmentId -or $Removal.nonce -cne $Prior.nonce -or $Removal.previewSha256 -cne $priorHash -or $Removal.assignmentId -cne $Prior.assignmentId -or $Removal.ownedAbsent -isnot [bool] -or -not $Removal.ownedAbsent -or $Removal.nativeAbsenceVerified -isnot [bool] -or -not $Removal.nativeAbsenceVerified -or $Result.roleRemovalSha256 -cne $Frozen[$stem + '-role-removal.json']) { throw 'CompletedWrongScopeFailureAndCleanupRequired' }
    foreach ($value in @($Result.roleBaselineRestored, $Result.originalIdentityAbsentRestored, $Result.allOtherVmPropertiesPreserved)) { if ($value -isnot [bool] -or -not $value) { throw 'OriginalAuditRestorationProofRequired' } }
    if ($AuthorizationAttempt -and ($Prior.authorizationDiagnostic -isnot [bool] -or -not $Prior.authorizationDiagnostic -or $Result.inspection.HttpStatus -ne 403 -or $Result.inspection.StorageErrorCode -cne 'AuthorizationPermissionMismatch')) { throw 'ClosedAuthorizationDiagnosticRequired' }
    if ($Frozen[$archive] -cne $Prior.sources['nme/Inspect-ProfileRootAclMember.ps1']) { throw 'ExactOriginalControllerArchiveRequired' }
    foreach ($path in $Prior.sources.Keys) { if ($path -cne 'nme/Inspect-ProfileRootAclMember.ps1' -and $Frozen[$path] -cne $Prior.sources[$path]) { throw 'UnchangedRecoveryGuestAndDependenciesRequired' } }
    foreach ($path in $Prior.inputs.Keys) { if ($Frozen[$path] -cne $Prior.inputs[$path]) { throw 'OriginalRecoveryInputsChanged' } }
}

function Get-LeafMemberReadinessWindow {
    param($Plan, $State, [string]$PreviewHash, [datetimeoffset]$Now = [datetimeoffset]::UtcNow)
    if ($State.phase -cne 'Settling' -or $State.owner -cne $Plan.owner -or $State.nonce -cne $Plan.nonce -or $State.previewSha256 -cne $PreviewHash -or $State.operatorApproved -isnot [bool] -or -not $State.operatorApproved) { throw 'ExactSupervisedSettlingStateRequired' }
    $times = @{}
    foreach ($field in @('auditStartedUtc', 'grantConfirmedUtc', 'inspectionNotBeforeUtc', 'cleanupTargetUtc')) {
        $time = [datetimeoffset]::MinValue
        if ($State[$field] -isnot [string] -or $State[$field] -cnotmatch '(?:Z|\+00:00)$' -or -not [datetimeoffset]::TryParse($State[$field], [ref]$time)) { throw 'ExplicitSupervisedUtcTimesRequired' }
        $times[$field] = $time
    }
    if ($times.auditStartedUtc -gt $times.grantConfirmedUtc -or $times.grantConfirmedUtc -gt $Now -or $times.inspectionNotBeforeUtc -ne $times.grantConfirmedUtc.AddMinutes(10) -or $times.cleanupTargetUtc -ne $times.auditStartedUtc.AddMinutes(15)) { throw 'ExactSupervisedTimingRequired' }
    $status = if ($Now -ge $times.cleanupTargetUtc) { 'CleanupRequired' } elseif ($Now -lt $times.inspectionNotBeforeUtc) { 'Settling' } else { 'Ready' }
    return @{ Status = $status; InspectionNotBeforeUtc = $times.inspectionNotBeforeUtc.ToString('o'); CleanupTargetUtc = $times.cleanupTargetUtc.ToString('o') }
}

function Assert-LeafMemberHandoffAbortDocuments {
    param($Prior, $Abort, $State, $RoleState, $Removal, $Frozen)
    $stem = 'private/avd/profile-root-acl-member-supervised'
    $priorHash = $Frozen[$stem + '-preview.json']
    if ($Prior.owner -cne 'nme.profile-root-acl-member' -or $Prior.supervisedReadiness -isnot [bool] -or -not $Prior.supervisedReadiness -or $Prior.scope -cne (Get-LeafMemberFileRestScope $Prior.binding.shareId) -or $Abort.owner -cne 'nme.profile-root-acl-member.supervised-abort' -or $Abort.status -cne 'AbortedBeforeInspectionAllOwnedChangesRemoved' -or $Abort.reason -cne 'SupervisedHandoffUnavailable' -or $Abort.previewSha256 -cne $priorHash -or $Abort.stateSha256 -cne $Frozen[$stem + '-state.json'] -or $Abort.roleRemovalSha256 -cne $Frozen[$stem + '-role-removal.json'] -or $Abort.independentVerification -cne 'VerifiedNoChange') { throw 'ExactClosedHandoffAbortRequired' }
    foreach ($value in @($Abort.nativeIdentityRestored, $Abort.nativeRoleBaselineRestored, $Removal.ownedAbsent, $Removal.nativeAbsenceVerified, $State.operatorApproved, $RoleState.operatorApproved)) { if ($value -isnot [bool] -or -not $value) { throw 'HandoffAbortRestorationProofRequired' } }
    if ($Abort.inspectionAttempted -isnot [bool] -or $Abort.inspectionAttempted -or ($Abort.storageMetadataRequests -isnot [int] -and $Abort.storageMetadataRequests -isnot [long]) -or $Abort.storageMetadataRequests -ne 0 -or $State.phase -cne 'Restored' -or $State.owner -cne $Prior.owner -or $State.nonce -cne $Prior.nonce -or $State.previewSha256 -cne $priorHash -or $RoleState.phase -cne 'Removed' -or $RoleState.nonce -cne $Prior.nonce -or $RoleState.previewSha256 -cne $priorHash -or $RoleState.assignmentId -cne $Prior.assignmentId -or $Removal.nonce -cne $Prior.nonce -or $Removal.previewSha256 -cne $priorHash -or $Removal.assignmentId -cne $Prior.assignmentId) { throw 'ConsumedNoInspectionHandoffRequired' }
    if ($Frozen['private/avd/profile-root-acl-member-controller-before-handoff.ps1'] -cne $Prior.sources['nme/Inspect-ProfileRootAclMember.ps1']) { throw 'ExactPreHandoffControllerArchiveRequired' }
    foreach ($path in $Prior.sources.Keys) { if ($path -cne 'nme/Inspect-ProfileRootAclMember.ps1' -and $Frozen[$path] -cne $Prior.sources[$path]) { throw 'HandoffGuestOrDependencyChanged' } }
    foreach ($path in $Prior.inputs.Keys) { if ($Frozen[$path] -cne $Prior.inputs[$path]) { throw 'HandoffOriginalInputChanged' } }
}

function Read-LeafMemberHandoffAbort {
    param($Data)
    $stem = 'private/avd/profile-root-acl-member-supervised'
    if ([IO.File]::Exists((Join-Path $Data.root ($stem + '-inspection-intent.json')))) { throw 'HandoffRetryMustNotReplayInspection' }
    $prior = Read-LeafProfileProbeDocument (Join-Path $Data.root ($stem + '-preview.json'))
    $abort = Read-LeafProfileProbeDocument (Join-Path $Data.root ($stem + '-abort.json'))
    $state = Read-LeafProfileProbeDocument (Join-Path $Data.root ($stem + '-state.json'))
    $roleState = Read-LeafProfileProbeDocument (Join-Path $Data.root ($stem + '-role-state.json'))
    $removal = Read-LeafProfileProbeDocument (Join-Path $Data.root ($stem + '-role-removal.json'))
    Assert-LeafMemberHandoffAbortDocuments $prior $abort $state $roleState $removal $Data.frozen
    return $prior
}

function Get-LeafMemberRestorationSummary {
    param($Runtime)
    [pscustomobject]@{ Status = 'Verified'; Mode = $(if ($Runtime.IdentityWrites -or $Runtime.GrantRequests -or $Runtime.DeleteRequests) { 'Removed' } else { 'NoChange' }); IdentityRestored = $true; RoleBaselineRestored = $true; IdentityWrites = $Runtime.IdentityWrites; GrantRequests = $Runtime.GrantRequests; DeleteRequests = $Runtime.DeleteRequests; GuestRequests = $Runtime.GuestRequests }
}

function Assert-LeafMemberAuditPaths {
    param($Data)
    foreach ($relative in @('.env', 'private/', 'private/avd/') + $inputPaths + @($paths.Values) + @($paths.Values | ForEach-Object { $_ + '.placeholder.tmp' })) {
        Assert-LeafDiagnosticPath (Join-Path $Data.root $relative)
        $reply = Invoke-LeafProfileProcess git @('-C', $Data.root, 'check-ignore', '--quiet', '--', $relative)
        if ($reply.exitCode -ne 0) { throw 'PrivateMemberAuditPathNotIgnored' }
    }
    $tracked = Invoke-LeafProfileProcess git @('-C', $Data.root, 'ls-files', '--', '.env', 'private')
    if ($tracked.exitCode -ne 0 -or -not [string]::IsNullOrWhiteSpace($tracked.stdout)) { throw 'PrivateAuditEvidenceTrackedOrUnknown' }
}

function Add-LeafMemberAuditFrozenFile {
    param($Data, [string]$Relative)
    if ($Data.frozen.Contains($Relative)) { return }
    if ($Relative -cnotmatch '^(?:\.env|(?:avd|nme|identity|private/avd)/[A-Za-z0-9_.-]+|identity/dc/Test-PilotGroupIdentity\.ps1|private/identity/sync/[A-Za-z0-9_.-]+\.json)$') { throw 'MemberAuditFrozenPathRejected' }
    $path = Join-Path $Data.root $Relative; Assert-LeafDiagnosticPath $path
    $item = Get-Item -LiteralPath $path -Force
    if ($item.PSIsContainer -or $item.Length -le 0 -or $item.Length -gt 8MB) { throw 'BoundedMemberAuditInputRequired' }
    $Data.handles.Add([IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read))
    $Data.frozen[$Relative] = Get-LeafProfileFileHash $path
}

function Save-LeafMemberAuditEvidence {
    param($Data, [string]$Kind, $Value)
    & $Data.Guard
    if ($Kind -cnotin @('State', 'RoleState', 'RoleVerification', 'RoleRemoval') -and $Data.expected[$Kind]) { throw 'OriginalMemberAuditEvidenceMustRemainImmutable' }
    $json = ConvertTo-Json -InputObject $Value -Depth 12 -Compress -WarningAction Stop
    if (-not (Test-LeafProfileEqual $Value (ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -DateKind String))) { throw 'MemberAuditEvidenceDepthRejected' }
    Save-LeafCanaryHostJournal $Value (Join-Path $Data.root $paths[$Kind])
    $Data.expected[$Kind] = Get-LeafProfileFileHash (Join-Path $Data.root $paths[$Kind])
}

function Read-LeafMemberAuditVm {
    param($Plan)
    Assert-LeafProfileContext $Plan (Invoke-LeafProfileAzRead @('account', 'show', '--query', '{id:id,tenantId:tenantId}'))
    Invoke-LeafProfileAzRead @('rest', '--method', 'get', '--url', ('https://management.azure.com' + $Plan.vm.id + '?api-version=2024-07-01'), '--subscription', $Plan.target.subscriptionId)
}

function Get-LeafMemberAuditGuestSource {
    $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput((Get-LeafProfileRootAclWorkerSource), [ref]$tokens, [ref]$errors)
    $projectionFunction = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'ConvertTo-LeafProfileRootAclProjection' }, $false))
    if ($errors.Count -or $projectionFunction.Count -ne 1) { throw 'OriginalRootAclProjectionRequired' }
    $source = Get-LeafRootAclMemberSource $projectionFunction[0].Extent.Text
    if ($AuthorizationDiagnostic) { Get-LeafRootAclAuthorizationSource $source } else { $source }
}

function Invoke-LeafMemberAuditGuest {
    param($Plan, $Data, [ValidateSet('Preflight', 'Inspect')][string]$Mode, [string]$PrincipalId, [string]$ExpiresUtc)
    $kind = if ($Mode -ceq 'Preflight') { 'PreflightIntent' } else { 'InspectionIntent' }
    if ($Data.expected[$kind]) { throw 'OriginalGuestIntentMustNotReplay' }
    $nonce = [guid]::NewGuid().ToString('N')
    $packet = @{ Mode = $Mode; ComputerSha256 = $Plan.binding.computerSha256; DomainSha256 = $Plan.binding.domainSha256; AccountName = $Plan.binding.accountName; ShareName = 'profiles'; PrivateIp = $Plan.binding.privateIp; DomainSid = $Plan.binding.domainSid; PilotSidSha256 = $Plan.binding.pilotSidSha256; PrincipalId = $PrincipalId; Nonce = $nonce; ExpiresUtc = $(if ($ExpiresUtc) { $ExpiresUtc } else { [datetimeoffset]::UtcNow.AddMinutes(9).ToString('o') }) }
    $source = Get-LeafMemberAuditGuestSource
    if ((Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($source))) -cne $Plan.guestSourceSha256) { throw 'ComposedMemberGuestSourceChanged' }
    Save-LeafMemberAuditEvidence $Data $kind @{ owner = $Plan.owner; nonce = $nonce; previewSha256 = $Data.expected.Preview; sourceSha256 = $Plan.guestSourceSha256; vmId = $Plan.vm.id; vmInstanceId = $Plan.vm.properties.vmId; mode = $Mode; unknownOutcomeMustNotReplay = $true }
    Assert-LeafTargetContext $Data.settings (Get-AzContext)
    $runtime.GuestRequests++
    $reply = Invoke-AzVMRunCommand -ResourceGroupName $Plan.binding.memberGroup -VMName $Plan.vm.name -CommandId RunPowerShellScript -ScriptString $source -Parameter @{ InspectionMetadataBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $packet -Depth 5 -Compress))) } -DefaultProfile $Data.context -ErrorAction Stop
    $text = @($reply.Value | ForEach-Object { $_.Message }) -join "`n"
    if ([Text.Encoding]::UTF8.GetByteCount($text) -gt 32768) { throw 'BoundedMemberGuestResponseRequired' }
    $markers = [regex]::Matches($text, '(?m)^LEAFIT_MEMBER_ROOT_ACL=(?<json>\{[^\r\n]*\})\s*$')
    if ($markers.Count -ne 1) { throw 'OneExactMemberAclMarkerRequired' }
    $result = ConvertFrom-Json -InputObject $markers[0].Groups['json'].Value -AsHashtable -DateKind String
    $fields = @('schemaVersion', 'Status', 'Nonce', 'Reason', 'ExactMemberDomainVerified', 'PrivateDnsVerified', 'PrivateHttpsVerified', 'FileMetadataRequests', 'RootAcl', 'CredentialsReturned', 'FileContentsRead', 'ConfigurationWrites')
    if ($AuthorizationDiagnostic) { $fields += @('HttpStatus', 'StorageErrorCode') }
    Assert-LeafProfileProbeKeys $result $fields
    if ($result.schemaVersion -ne 1 -or $result.Nonce -cne $nonce -or $result.CredentialsReturned -isnot [bool] -or $result.CredentialsReturned -or $result.FileContentsRead -isnot [bool] -or $result.FileContentsRead -or $result.ConfigurationWrites -ne 0 -or $result.Status -cnotin @('PreflightReady', 'Inspected', 'Stopped')) { throw 'ExactMemberAclProjectionRequired' }
    if ($AuthorizationDiagnostic) {
        $allowedCodes = @('NotReturned', 'Unknown', 'AuthenticationFailed', 'AuthorizationFailure', 'AuthorizationPermissionMismatch', 'InvalidAuthenticationInfo', 'InvalidHeaderValue', 'InvalidUri', 'ResourceNotFound', 'ShareNotFound', 'PathNotFound', 'UnsupportedHttpVerb', 'InvalidQueryParameterValue', 'MissingRequiredHeader', 'InsufficientAccountPermissions', 'PublicAccessNotPermitted', 'AccountIsDisabled', 'InvalidResourceName', 'ConditionNotMet', 'ServerBusy', 'OperationNotAllowedOnShare')
        if (($result.HttpStatus -isnot [int] -and $result.HttpStatus -isnot [long]) -or ($result.HttpStatus -ne 0 -and ($result.HttpStatus -lt 200 -or $result.HttpStatus -gt 599)) -or $result.StorageErrorCode -cnotin $allowedCodes) { throw 'FixedHttpDiagnosticMetadataRequired' }
    }
    return $result
}

function Set-LeafMemberAuditIdentity {
    param($Plan, $Data, $Current, [ValidateSet('SystemAssigned', 'None')][string]$Type)
    & $Data.Guard; Assert-LeafMemberVmPreserved $Plan $Current
    if ([string]::IsNullOrWhiteSpace([string]$Current.etag) -or ([string]$Current.etag).Length -gt 256 -or [string]$Current.etag -match '[\r\n]') { throw 'NativeVmEtagRequired' }
    Assert-LeafTargetContext $Data.settings (Get-AzContext)
    $access = Get-AzAccessToken -ResourceUrl 'https://management.azure.com/' -TenantId $Plan.target.tenantId -DefaultProfile $Data.context -ErrorAction Stop
    if ($access.Token -isnot [securestring] -or $access.TenantId -ine $Plan.target.tenantId) { throw 'VerifiedNativeArmTokenRequired' }
    $headers = @{ Authorization = 'Bearer ' + [Net.NetworkCredential]::new('', $access.Token).Password; 'If-Match' = [string]$Current.etag; 'x-ms-client-request-id' = $Plan.nonce }
    try {
        $runtime.IdentityWrites++
        $response = Invoke-WebRequest -Uri ('https://management.azure.com' + $Plan.vm.id + '?api-version=2024-07-01') -Method PATCH -Headers $headers -ContentType 'application/json' -Body (ConvertTo-Json -InputObject @{ identity = @{ type = $Type } } -Compress) -MaximumRedirection 0 -TimeoutSec 90 -ErrorAction Stop
        if ($response.StatusCode -notin @(200, 201, 202)) { throw 'NativeIdentityPatchUnconfirmed' }
        $value = if (-not [string]::IsNullOrWhiteSpace($response.Content)) { ConvertFrom-Json -InputObject $response.Content -AsHashtable -DateKind String } else { $null }
        return $value
    } finally { $headers.Clear(); $access = $null }
}

function New-LeafMemberRolePlan {
    param($Plan, [string]$PrincipalId)
    $copy = Copy-LeafProfileValue $Plan
    $copy.principal = @{ principalId = $PrincipalId; tenantId = $Plan.target.tenantId; type = 'SystemAssigned' }
    return $copy
}

function Read-LeafMemberRoleModel {
    param($Plan)
    $account = Invoke-LeafProfileAzRead @('account', 'show', '--query', '{id:id,tenantId:tenantId}')
    Assert-LeafProfileContext $Plan $account
    $vm = Read-LeafMemberAuditVm $Plan
    $role = Invoke-LeafProfileAzRead @('role', 'definition', 'list', '--name', $readerRole, '--scope', $Plan.scope, '--subscription', $Plan.target.subscriptionId, '--query', '[].{id:id,roleName:roleName,roleType:roleType,permissions:permissions}')
    if ($role -isnot [array] -or $role.Count -ne 1) { throw 'ExactFileReaderDefinitionRequired' }
    $rows = Invoke-LeafProfileAzRead (Get-LeafMemberRoleArguments List $Plan)
    return @{ account = $account; vm = $vm; role = $role[0]; assignments = $rows }
}

function New-LeafMemberRoleIo {
    param($Plan, $Data)
    return @{ Guard = $Data.Guard; Read = { Read-LeafMemberRoleModel $rolePlan }; Save = { param($Kind, $Value) $mapped = switch ($Kind) { State { 'RoleState' }; Verification { 'RoleVerification' }; Removal { 'RoleRemoval' }; default { throw 'UnknownMemberRoleEvidence' } }; Save-LeafMemberAuditEvidence $data $mapped $Value }; Submit = { param($Operation, $Plan) & $data.Guard; Assert-LeafProfileContext $Plan (Invoke-LeafProfileAzRead @('account', 'show', '--query', '{id:id,tenantId:tenantId}')); if ($Operation -ceq 'Create') { $runtime.GrantRequests++ } else { $runtime.DeleteRequests++ }; $reply = Invoke-LeafProfileProcess az ((Get-LeafMemberRoleArguments $Operation $Plan) + @('--output', 'json', '--only-show-errors')); if ($reply.exitCode -ne 0) { throw 'MemberRoleNativeOutcomeUnconfirmed' } } }
}

function Remove-LeafMemberAuditChanges {
    param($Plan, $Data)
    if (-not $Data.expected.State) { return }
    $memberState = Read-LeafProfileProbeDocument (Join-Path $root $paths.State)
    if ($memberState.phase -ceq 'Restored') { return }
    if ([string]$memberState.principalId -cnotmatch '^[a-fA-F0-9-]{36}$') { throw 'OwnedIdentityReadbackRequiredBeforeRemoval' }
    $rolePlan = New-LeafMemberRolePlan $Plan $memberState.principalId
    $io = New-LeafMemberRoleIo $rolePlan $Data
    if ($Data.expected.RoleState) {
        $roleState = Read-LeafProfileProbeDocument (Join-Path $root $paths.RoleState)
        if ($roleState.phase -cin @('GrantPending', 'RemovePending')) { $null = Invoke-LeafDiagnosticLifecycle Verify $rolePlan $roleState $false '' $Data.expected.Preview $io; $roleState = Read-LeafProfileProbeDocument (Join-Path $root $paths.RoleState) }
        if ($roleState.phase -ceq 'Complete') { $null = Invoke-LeafDiagnosticLifecycle Remove $rolePlan $roleState $false '' $Data.expected.Preview $io }
        $repeat = Invoke-LeafDiagnosticLifecycle Remove $rolePlan (Read-LeafProfileProbeDocument (Join-Path $root $paths.RoleState)) $false '' $Data.expected.Preview $io
        if ($repeat -cne 'NoChange') { throw 'MemberRoleRemovalRepeatRequired' }
    }
    $rows = Invoke-LeafProfileAzRead (Get-LeafMemberRoleArguments List $rolePlan)
    $null = Assert-LeafDiagnosticSet $rolePlan $rows $false
    $current = Read-LeafMemberAuditVm $Plan
    Assert-LeafMemberVmPreserved $Plan $current
    if (Test-LeafMemberIdentityAbsent $current) {
        if ($memberState.phase -cne 'IdentityRemovePending') { throw 'UnexpectedOwnedIdentityDisappearance' }
    } else {
        if ($memberState.phase -ceq 'IdentityRemovePending') { throw 'PendingIdentityRemovalMustNotReplay' }
        if ($current.identity.type -cne 'SystemAssigned' -or $current.identity.principalId -ine $memberState.principalId -or $current.identity.tenantId -ine $Plan.target.tenantId -or @($current.identity.userAssignedIdentities.Keys).Where({ $null -ne $_ }).Count) { throw 'OnlyOwnedTemporaryIdentityCanBeRemoved' }
        $memberState.phase = 'IdentityRemovePending'; Save-LeafMemberAuditEvidence $Data State $memberState
        $null = Set-LeafMemberAuditIdentity $Plan $Data $current None
        $current = Read-LeafMemberAuditVm $Plan
        Assert-LeafMemberVmPreserved $Plan $current
        if (-not (Test-LeafMemberIdentityAbsent $current)) { throw 'MemberIdentityRemovalNotVerified' }
    }
    $memberState.phase = 'Restored'; $memberState.restoredUtc = [datetimeoffset]::UtcNow.ToString('o')
    Save-LeafMemberAuditEvidence $Data State $memberState
}

function Test-LeafMemberIdentityAbsent {
    param($Vm)
    return ($null -eq $Vm.identity -or ($Vm.identity.type -ceq 'None' -and [string]::IsNullOrWhiteSpace([string]$Vm.identity.principalId) -and @($Vm.identity.userAssignedIdentities.Keys).Where({ $null -ne $_ }).Count -eq 0))
}

function Get-LeafMemberVmPreservation {
    param($Vm)
    $copy = Copy-LeafProfileValue $Vm
    foreach ($field in @('identity', 'etag')) { [void]$copy.Remove($field) }
    [void]$copy.properties.Remove('provisioningState')
    foreach ($resource in @($copy.resources | Where-Object { $null -ne $_ })) { [void]$resource.Remove('etag'); if ($resource.properties -is [Collections.IDictionary]) { [void]$resource.properties.Remove('provisioningState') } }
    return ,$copy
}

function Assert-LeafMemberVmPreserved {
    param($Plan, $Vm)
    if ($Vm.id -ine $Plan.vm.id -or $Vm.properties.vmId -ine $Plan.vm.properties.vmId -or $Vm.location -cne 'swedencentral' -or $Vm.tags['managed-by'] -cne 'bicep' -or $Vm.tags.workload -cne 'identity' -or -not (Test-LeafProfileEqual (Get-LeafMemberVmPreservation $Plan.vm) (Get-LeafMemberVmPreservation $Vm))) { throw 'OriginalMemberDefinitionChanged' }
}

function Assert-LeafDiagnosticCurrent {
    param($Plan, $Model)
    Assert-LeafProfileContext $Plan $Model.account
    Assert-LeafMemberVmPreserved $Plan $Model.vm
    $prefix = '/subscriptions/' + $Plan.target.subscriptionId
    if ($Plan.scope -cne (Get-LeafMemberFileRestScope $Plan.binding.shareId) -or $Plan.scope -inotmatch ('^' + [regex]::Escape($prefix) + '/resourceGroups/[A-Za-z0-9_.-]+/providers/Microsoft.Storage/storageAccounts/[a-z0-9]{3,24}/fileServices/default/fileshares/profiles$') -or $Plan.assignmentId -cne ($Plan.scope + '/providers/Microsoft.Authorization/roleAssignments/' + $Plan.assignmentName) -or $Plan.roleDefinitionId -cne ($prefix + '/providers/Microsoft.Authorization/roleDefinitions/' + $readerRole)) { throw 'ExactMemberShareReaderScopeRequired' }
    $guid = [guid]::Empty
    if (-not [guid]::TryParseExact([string]$Plan.principal.principalId, 'D', [ref]$guid) -or $guid -eq [guid]::Empty -or $Model.vm.identity.type -cne 'SystemAssigned' -or $Model.vm.identity.principalId -ine $Plan.principal.principalId -or $Model.vm.identity.tenantId -ine $Plan.target.tenantId -or @($Model.vm.identity.userAssignedIdentities.Keys).Where({ $null -ne $_ }).Count) { throw 'ExactOwnedMemberIdentityRequired' }
    $permissions = Copy-LeafProfileValue $Model.role.permissions
    foreach ($permission in $permissions) { foreach ($field in @('condition', 'conditionVersion')) { if ($permission.Contains($field)) { if ($null -ne $permission[$field]) { throw 'UnconditionedReaderRequired' }; [void]$permission.Remove($field) } } }
    $expected = @(@{ actions = @(); notActions = @(); dataActions = @('Microsoft.Storage/storageAccounts/fileServices/fileshares/files/read', 'Microsoft.Storage/storageAccounts/fileServices/readFileBackupSemantics/action'); notDataActions = @() })
    if ($Model.role.id -ine $Plan.roleDefinitionId -or $Model.role.roleName -cne 'Storage File Data Privileged Reader' -or $Model.role.roleType -cne 'BuiltInRole' -or -not (Test-LeafProfileEqual $permissions $expected) -or -not (Test-LeafProfileEqual $Plan.role $Model.role)) { throw 'ExactReadOnlyMemberRoleRequired' }
}

function Get-LeafMemberRoleArguments {
    param([string]$Operation, $Plan)
    $arguments = switch ($Operation) {
        List { @('role', 'assignment', 'list', '--scope', $Plan.scope, '--include-inherited', '--fill-principal-name', 'false', '--fill-role-definition-name', 'false', '--query', $projection) }
        Create { @('role', 'assignment', 'create', '--name', $Plan.assignmentName, '--assignee-object-id', $Plan.principal.principalId, '--assignee-principal-type', 'ServicePrincipal', '--role', $readerRole, '--scope', $Plan.scope, '--description', $description, '--query', $projection.Substring(3)) }
        Delete { @('role', 'assignment', 'delete', '--ids', $Plan.assignmentId) }
        default { throw 'MemberRoleOperationRejected' }
    }
    return @($arguments) + @('--subscription', $Plan.target.subscriptionId)
}

function Test-LeafMemberSupervisedFlow {
    param($Base, [string]$Digest)
    $tokens = $syntax = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'nme/Inspect-ProfileRootAclMember.ps1'), [ref]$tokens, [ref]$syntax)
    $main = @($ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.TryStatementAst] })
    if ($syntax.Count -or $main.Count -ne 1) { throw 'ActualSupervisedMainRequired' }
    $statements = @($main[0].Body.Statements)
    $start = @($statements | Where-Object { $_ -is [Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -ceq '$inspectSettled' })
    if ($start.Count -ne 1) { throw 'ActualSupervisedStagesRequired' }
    $runner = [scriptblock]::Create((@($statements | Where-Object { $_.Extent.StartOffset -ge $start[0].Extent.StartOffset } | ForEach-Object { $_.Extent.Text }) -join "`n"))
    $closeStart = @($statements | Where-Object { $_ -is [Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text -ceq '$Remove' })
    $closeEnd = @($statements | Where-Object { $_ -is [Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text -ceq '$data.expected.State' })
    if ($closeStart.Count -ne 1 -or $closeEnd.Count -ne 1) { throw 'ActualDirectCleanupStagesRequired' }
    $closeRunner = [scriptblock]::Create((@($statements | Where-Object { $_.Extent.StartOffset -ge $closeStart[0].Extent.StartOffset -and $_.Extent.EndOffset -le $closeEnd[0].Extent.EndOffset } | ForEach-Object { $_.Extent.Text }) -join "`n"))
    foreach ($case in @('Grant', 'Early', 'Success', 'ReadFailure', 'Late', 'CleanupFailure', 'CleanupOnly', 'VerifyRemoved')) {
        $check = & {
            $plan = Copy-LeafProfileValue $Base.plan
            $plan.owner = 'nme.profile-root-acl-member'; $plan.supervisedReadiness = $true
            $data = @{ root = $root; Guard = { }; expected = @{ Preview = $Digest } }
            $runtime = @{ Gate = 'Fixture'; IdentityWrites = 0; GrantRequests = 0; DeleteRequests = 0; GuestRequests = 0 }
            $fixture = @{ vm = Copy-LeafProfileValue $plan.vm; rows = @(); documents = @{}; events = [Collections.Generic.List[string]]::new() }
            $SupervisedReadiness = $true; $Stage = if ($case -ceq 'Grant') { 'Grant' } else { 'Inspect' }
            $Remove = $case -ceq 'CleanupOnly'
            $OperatorApproved = $true; $PreviewSha256 = $Digest
            if ($case -cne 'Grant') {
                $fixture.vm.identity = Copy-LeafProfileValue $plan.principal
                $fixture.rows = @((Get-LeafDiagnosticOwned $plan))
                $now = [datetimeoffset]::UtcNow
                $started = if ($case -ceq 'Early') { $now.AddMinutes(-1) } elseif ($case -ceq 'Late') { $now.AddMinutes(-16) } else { $now.AddMinutes(-11) }
                $state = @{ owner = $plan.owner; nonce = $plan.nonce; previewSha256 = $Digest; operatorApproved = $true; phase = 'Settling'; principalId = $plan.principal.principalId; auditStartedUtc = $started.ToString('o'); grantConfirmedUtc = $started.AddSeconds(10).ToString('o'); inspectionNotBeforeUtc = $started.AddMinutes(10).AddSeconds(10).ToString('o'); cleanupTargetUtc = $started.AddMinutes(15).ToString('o') }
                $fixture.documents.State = Copy-LeafProfileValue $state
                $fixture.documents.RoleState = @{ phase = 'Complete'; owner = $plan.owner; nonce = $plan.nonce; previewSha256 = $Digest; assignmentId = $plan.assignmentId; operatorApproved = $true; owned = Get-LeafDiagnosticOwned $plan }
                $data.expected.State = 'FIXTURE_STATE'; $data.expected.RoleState = 'FIXTURE_ROLE_STATE'; $data.expected.PreflightIntent = 'FIXTURE_PREFLIGHT'
                if ($case -ceq 'VerifyRemoved') { $state.phase = 'Restored'; $fixture.documents.State.phase = 'Restored'; $fixture.documents.RoleState.phase = 'Removed'; $fixture.rows = @(); [void]$fixture.vm.Remove('identity') }
            }
            function Read-LeafMemberAuditVm { param($Plan) Copy-LeafProfileValue $fixture.vm }
            function Read-LeafMemberRoleModel {
                param($Plan)
                if ($Plan.assignmentId -cne $plan.assignmentId) { throw 'FlowCallbackPlanLost' }
                return @{ account = $Base.model.account; vm = Copy-LeafProfileValue $fixture.vm; role = $plan.role; assignments = @($fixture.rows) }
            }
            function Save-LeafMemberAuditEvidence {
                param($Data, $Kind, $Value)
                $fixture.documents[$Kind] = Copy-LeafProfileValue $Value
                $Data.expected[$Kind] = 'FIXTURE_' + $Kind
            }
            function Read-LeafProfileProbeDocument {
                param([string]$Path)
                foreach ($kind in @('State', 'RoleState')) { if ([IO.Path]::GetFileName($Path) -ceq [IO.Path]::GetFileName($paths[$kind])) { return (Copy-LeafProfileValue $fixture.documents[$kind]) } }
                throw 'UnexpectedFixtureDocumentRead'
            }
            function Invoke-LeafProfileAzRead {
                param($Arguments)
                if ($Arguments[0] -ceq 'account' -and $Arguments[1] -ceq 'show') { return $Base.model.account }
                if ($Arguments[0] -ceq 'role' -and $Arguments[1] -ceq 'assignment' -and $Arguments[2] -ceq 'list') { return ,@($fixture.rows) }
                throw 'UnexpectedFixtureNativeRead'
            }
            function Invoke-LeafProfileProcess {
                param($Program, $Arguments)
                if ($Program -cne 'az' -or $Arguments[0] -cne 'role' -or $Arguments[1] -cne 'assignment') { throw 'UnexpectedFixtureNativeMutation' }
                if ($Arguments[2] -ceq 'create') {
                    if ($fixture.documents.RoleState.phase -cne 'GrantPending') { throw 'FlowGrantIntentMissing' }
                    $fixture.events.Add('CreateReader'); $fixture.rows = @((Get-LeafDiagnosticOwned $rolePlan))
                } elseif ($Arguments[2] -ceq 'delete') {
                    if ($fixture.documents.RoleState.phase -cne 'RemovePending') { throw 'FlowDeleteIntentMissing' }
                    $fixture.events.Add('DeleteReader')
                    if ($case -ceq 'CleanupFailure') { throw 'FixtureCleanupStopped' }
                    $fixture.rows = @()
                } else { throw 'UnexpectedFixtureRoleMutation' }
                return @{ exitCode = 0; stdout = ''; stderr = '' }
            }
            function Set-LeafMemberAuditIdentity {
                param($Plan, $Data, $Current, $Type)
                $runtime.IdentityWrites++
                if ($Type -ceq 'SystemAssigned') {
                    if ($fixture.documents.State.phase -cne 'IdentityEnablePending') { throw 'FlowIdentityIntentMissing' }
                    $fixture.events.Add('EnableIdentity'); $fixture.vm.identity = Copy-LeafProfileValue $plan.principal
                } elseif ($Type -ceq 'None') {
                    if ($fixture.documents.State.phase -cne 'IdentityRemovePending' -or $fixture.rows.Count) { throw 'FlowRoleBeforeIdentityRemovalRequired' }
                    $fixture.events.Add('DisableIdentity'); [void]$fixture.vm.Remove('identity')
                } else { throw 'UnexpectedFixtureIdentityMutation' }
                return (Copy-LeafProfileValue $fixture.vm)
            }
            function Invoke-LeafMemberAuditGuest {
                param($Plan, $Data, $Mode, $PrincipalId, $ExpiresUtc)
                $runtime.GuestRequests++
                if ($Mode -ceq 'Preflight') { $fixture.events.Add('Preflight'); return @{ Status = 'PreflightReady'; ExactMemberDomainVerified = $true; PrivateDnsVerified = $true; PrivateHttpsVerified = $true; FileMetadataRequests = 0 } }
                if ($Mode -cne 'Inspect' -or $ExpiresUtc -cne $fixture.documents.State.cleanupTargetUtc) { throw 'FlowInspectionDeadlineChanged' }
                $fixture.events.Add('Inspect')
                if ($case -ceq 'ReadFailure') { throw 'FixtureReadStopped' }
                return @{ Status = 'Inspected'; FileMetadataRequests = 2; RootAcl = @{ schemaVersion = 1 } }
            }
            $failed = $false
            try { $output = if ($case -cin @('CleanupOnly', 'VerifyRemoved')) { @(& $closeRunner) } else { @(& $runner) } } catch { $failed = $true; $output = @() }
            $events = @($fixture.events) -join ','
            if ($case -ceq 'Grant') {
                if ($failed -or $output.Count -ne 1 -or $output[0].Status -cne 'Settling' -or $events -cne 'Preflight,EnableIdentity,CreateReader' -or $fixture.documents.State.phase -cne 'Settling' -or $fixture.documents.RoleState.phase -cne 'Complete') { throw 'ActualSupervisedGrantFlowRejected' }
            } elseif ($case -ceq 'Early') {
                if ($failed -or $output.Count -ne 1 -or $output[0].Status -cne 'Settling' -or $events -or $runtime.IdentityWrites -or $runtime.GrantRequests -or $runtime.DeleteRequests -or $runtime.GuestRequests) { throw 'ActualEarlyInspectionMutatedOrRead' }
            } elseif ($case -ceq 'CleanupFailure') {
                if (-not $failed -or $events -cne 'Inspect,DeleteReader' -or $fixture.documents.RoleState.phase -cne 'RemovePending' -or $fixture.documents.State.phase -ceq 'Restored' -or (Test-LeafMemberIdentityAbsent $fixture.vm) -or $fixture.documents.ContainsKey('Result')) { throw 'UncertainCleanupMustRemainPending' }
            } elseif ($case -cin @('CleanupOnly', 'VerifyRemoved')) {
                $expectedMode = if ($case -ceq 'CleanupOnly') { 'Removed' } else { 'NoChange' }
                $expectedCount = if ($case -ceq 'CleanupOnly') { 1 } else { 0 }
                $expectedEvents = if ($case -ceq 'CleanupOnly') { 'DeleteReader,DisableIdentity' } else { '' }
                if ($failed -or $output.Count -ne 1 -or $output[0].Status -cne 'Verified' -or $output[0].Mode -cne $expectedMode -or $output[0].IdentityWrites -ne $expectedCount -or $output[0].DeleteRequests -ne $expectedCount -or $output[0].GrantRequests -or $output[0].GuestRequests -or $events -cne $expectedEvents -or $fixture.documents.State.phase -cne 'Restored' -or -not (Test-LeafMemberIdentityAbsent $fixture.vm)) { throw 'ActualDirectCleanupSummaryRejected' }
            } else {
                $expectedEvents = if ($case -ceq 'Late') { 'DeleteReader,DisableIdentity' } else { 'Inspect,DeleteReader,DisableIdentity' }
                $expectedStatus = if ($case -ceq 'Success') { 'RootAclInspectedAllOwnedChangesRemoved' } else { 'InspectionStoppedAllOwnedChangesRemoved' }
                if ($failed -or $output.Count -ne 1 -or $output[0].Status -cne $expectedStatus -or $events -cne $expectedEvents -or $fixture.documents.State.phase -cne 'Restored' -or $fixture.documents.RoleState.phase -cne 'Removed' -or -not (Test-LeafMemberIdentityAbsent $fixture.vm) -or $runtime.GrantRequests) { throw 'ActualSupervisedCleanupFlowRejected' }
            }
            return $true
        }
        if ($check -isnot [bool] -or -not $check) { throw 'OneSupervisedFlowResultRequired' }
    }
    return 8
}

function Test-LeafMemberAclCore {
    $tenant = '00000000-0000-0000-0000-000000000001'; $subscription = '00000000-0000-0000-0000-000000000002'
    $vm = @{ id = '/subscriptions/' + $subscription + '/resourceGroups/rg-fixture/providers/Microsoft.Compute/virtualMachines/vm-fixture'; location = 'swedencentral'; tags = @{ 'managed-by' = 'bicep'; workload = 'identity' }; properties = @{ vmId = '00000000-0000-0000-0000-000000000003'; provisioningState = 'Succeeded'; osProfile = @{ computerName = 'fixture' } }; etag = 'fixture-original' }
    $managementScope = '/subscriptions/' + $subscription + '/resourceGroups/rg-fixture/providers/Microsoft.Storage/storageAccounts/stfixture/fileServices/default/shares/profiles'
    $scope = Get-LeafMemberFileRestScope $managementScope
    $plan = @{ vm = $vm; target = @{ tenantId = $tenant; subscriptionId = $subscription }; scope = $scope; binding = @{ shareId = $managementScope }; principal = @{ principalId = '00000000-0000-0000-0000-000000000004'; tenantId = $tenant; type = 'SystemAssigned' }; assignmentName = '00000000-0000-0000-0000-000000000005'; roleDefinitionId = '/subscriptions/' + $subscription + '/providers/Microsoft.Authorization/roleDefinitions/' + $readerRole; nonce = 'a' * 32; baseline = @(); status = 'Ready' }
    $plan.assignmentId = $scope + '/providers/Microsoft.Authorization/roleAssignments/' + $plan.assignmentName
    $plan.role = @{ id = $plan.roleDefinitionId; roleName = 'Storage File Data Privileged Reader'; roleType = 'BuiltInRole'; permissions = @(@{ actions = @(); notActions = @(); dataActions = @('Microsoft.Storage/storageAccounts/fileServices/fileshares/files/read', 'Microsoft.Storage/storageAccounts/fileServices/readFileBackupSemantics/action'); notDataActions = @() }) }
    $vm.resources = @(@{ id = 'NON_CREDENTIAL_EXTENSION_REFERENCE'; etag = 'fixture-old'; properties = @{ provisioningState = 'Succeeded'; settings = @{ retained = 'fixture' } } })
    $current = Copy-LeafProfileValue $vm; $current.identity = $plan.principal; $current.etag = 'fixture-new'; $current.resources[0].etag = 'fixture-provider-rotated'
    $base = @{ plan = $plan; model = @{ account = @{ id = $subscription; tenantId = $tenant }; vm = $current; role = $plan.role; assignments = @() } }
    $checks = 0
    foreach ($case in @('Valid', 'VmInstance', 'VmProperty', 'ExtensionSetting', 'WrongIdentity', 'UserAssigned', 'WideScope', 'ManagementScope', 'WriteRole', 'RoleChanged')) {
        $fixture = Copy-LeafProfileValue $base
        switch ($case) { VmInstance { $fixture.model.vm.properties.vmId = $tenant }; VmProperty { $fixture.model.vm.properties.osProfile.computerName = 'changed' }; ExtensionSetting { $fixture.model.vm.resources[0].properties.settings.retained = 'changed' }; WrongIdentity { $fixture.model.vm.identity.principalId = $tenant }; UserAssigned { $fixture.model.vm.identity.userAssignedIdentities = @{ fixture = @{} } }; WideScope { $fixture.plan.scope = '/subscriptions/' + $subscription }; ManagementScope { $fixture.plan.scope = $managementScope }; WriteRole { $fixture.model.role.permissions[0].dataActions += 'Microsoft.Storage/storageAccounts/fileServices/fileshares/files/write' }; RoleChanged { $fixture.model.role.roleName = 'Contributor' } }
        $rejected = $false; try { Assert-LeafDiagnosticCurrent $fixture.plan $fixture.model } catch { $rejected = $true }
        if (($case -ceq 'Valid') -eq $rejected) { throw 'MemberAclCoreFixtureRejected' }; $checks++
    }
    if (-not (Test-LeafMemberIdentityAbsent $vm) -or (Test-LeafMemberIdentityAbsent $current)) { throw 'OriginalIdentityAbsenceFixtureFailed' }; $checks++
    $fixture = @{ model = $base.model; state = $null; grants = 0; deletes = 0 }
    $io = @{ Guard = { }; Read = { $fixture.model }; Save = { param($Kind, $Value) if ($Kind -ceq 'State') { $fixture.state = Copy-LeafProfileValue $Value } }; Submit = { param($Operation, $Plan) $null = Get-LeafMemberRoleArguments $Operation $Plan; if ($Operation -ceq 'Create') { if ($fixture.state.phase -cne 'GrantPending') { throw 'MissingRoleIntent' }; $fixture.grants++; $fixture.model.assignments = @((Get-LeafDiagnosticOwned $Plan)) } else { if ($fixture.state.phase -cne 'RemovePending') { throw 'MissingRemoveIntent' }; $fixture.deletes++; $fixture.model.assignments = @() } } }
    $digest = 'A' * 64
    if ((Invoke-LeafDiagnosticLifecycle Apply $plan $null $true $digest $digest $io) -cne 'GrantVerified' -or $fixture.grants -ne 1) { throw 'MemberGrantFixtureFailed' }
    if ((Invoke-LeafDiagnosticLifecycle Remove $plan (Copy-LeafProfileValue $fixture.state) $false '' $digest $io) -cne 'Removed' -or (Invoke-LeafDiagnosticLifecycle Remove $plan (Copy-LeafProfileValue $fixture.state) $false '' $digest $io) -cne 'NoChange' -or $fixture.deletes -ne 1) { throw 'MemberRemovalFixtureFailed' }; $checks += 2
    $rolePlan = $plan; $data = @{ Guard = { } }
    $fixture = @{ model = Copy-LeafProfileValue $base.model; state = $null; nativeCalls = 0 }
    function Read-LeafMemberRoleModel { param($Plan) if ($Plan.assignmentId -cne $rolePlan.assignmentId) { throw 'FactoryPlanScopeLost' }; return $fixture.model }
    function Save-LeafMemberAuditEvidence { param($Data, $Kind, $Value) if ($Kind -ceq 'RoleState') { $fixture.state = Copy-LeafProfileValue $Value } }
    function Invoke-LeafProfileAzRead { param($Arguments) if ($Arguments[0] -cne 'account' -or $Arguments[1] -cne 'show') { throw 'FactoryReadRouteChanged' }; return $fixture.model.account }
    function Invoke-LeafProfileProcess { param($Program, $Arguments) if ($Program -cne 'az' -or $Arguments[0] -cne 'role' -or $Arguments[1] -cne 'assignment') { throw 'FactoryNativeRouteChanged' }; $fixture.nativeCalls++; if ($Arguments[2] -ceq 'create') { if ($fixture.state.phase -cne 'GrantPending') { throw 'FactoryGrantIntentMissing' }; $fixture.model.assignments = @((Get-LeafDiagnosticOwned $rolePlan)) } elseif ($Arguments[2] -ceq 'delete') { if ($fixture.state.phase -cne 'RemovePending') { throw 'FactoryRemoveIntentMissing' }; $fixture.model.assignments = @() } else { throw 'FactoryUnexpectedMutation' }; return @{ exitCode = 0; stdout = ''; stderr = '' } }
    $factoryIo = New-LeafMemberRoleIo $rolePlan $data
    $created = @(Invoke-LeafDiagnosticLifecycle Apply $rolePlan $null $true $digest $digest $factoryIo)
    $removed = @(Invoke-LeafDiagnosticLifecycle Remove $rolePlan (Copy-LeafProfileValue $fixture.state) $false '' $digest $factoryIo)
    $repeated = @(Invoke-LeafDiagnosticLifecycle Remove $rolePlan (Copy-LeafProfileValue $fixture.state) $false '' $digest $factoryIo)
    if ($created.Count -ne 1 -or $created[0] -cne 'GrantVerified' -or $removed.Count -ne 1 -or $removed[0] -cne 'Removed' -or $repeated.Count -ne 1 -or $repeated[0] -cne 'NoChange' -or $fixture.nativeCalls -ne 2) { throw 'ActualCallbackFactoryScopeOrOutputRejected' }; $checks++
    $prior = @{ owner = 'nme.profile-root-acl-member'; scope = $managementScope; binding = @{ shareId = $managementScope }; nonce = 'b' * 32; assignmentId = 'NON_CREDENTIAL_ORIGINAL_ASSIGNMENT'; sources = @{ 'nme/Inspect-ProfileRootAclMember.ps1' = $digest; 'nme/Test-ProfileRootAclMember.ps1' = $digest }; inputs = @{ '.env' = $digest } }
    $recovery = @{ prior = $prior; result = @{ owner = $prior.owner; previewSha256 = $digest; status = 'InspectionStoppedAllOwnedChangesRemoved'; inspection = @{ Status = 'Stopped'; Reason = 'RootMetadataReadFailed'; FileMetadataRequests = 1 }; roleRemovalSha256 = $digest; roleBaselineRestored = $true; originalIdentityAbsentRestored = $true; allOtherVmPropertiesPreserved = $true }; state = @{ phase = 'Restored'; nonce = $prior.nonce; previewSha256 = $digest }; roleState = @{ phase = 'Removed'; nonce = $prior.nonce; previewSha256 = $digest; assignmentId = $prior.assignmentId }; removal = @{ nonce = $prior.nonce; previewSha256 = $digest; assignmentId = $prior.assignmentId; ownedAbsent = $true; nativeAbsenceVerified = $true }; frozen = @{ 'private/avd/profile-root-acl-member-preview.json' = $digest; 'private/avd/profile-root-acl-member-role-removal.json' = $digest; 'private/avd/profile-root-acl-member-controller-before-filerest.ps1' = $digest; 'nme/Test-ProfileRootAclMember.ps1' = $digest; '.env' = $digest } }
    foreach ($case in @('Valid', 'Nonce', 'Cleanup', 'Archive', 'Guest', 'Input', 'StringRestored')) {
        $frame = Copy-LeafProfileValue $recovery
        switch ($case) { Nonce { $frame.roleState.nonce = 'c' * 32 }; Cleanup { $frame.removal.nativeAbsenceVerified = $false }; Archive { $frame.frozen['private/avd/profile-root-acl-member-controller-before-filerest.ps1'] = 'B' * 64 }; Guest { $frame.frozen['nme/Test-ProfileRootAclMember.ps1'] = 'B' * 64 }; Input { $frame.frozen['.env'] = 'B' * 64 }; StringRestored { $frame.result.originalIdentityAbsentRestored = 'true' } }
        $rejected = $false; try { Assert-LeafMemberScopeRecoveryDocuments $frame.prior $frame.result $frame.state $frame.roleState $frame.removal $frame.frozen } catch { $rejected = $true }; if (($case -ceq 'Valid') -eq $rejected) { throw 'ScopeRecoveryLineageFixtureRejected' }; $checks++
    }
    foreach ($case in @('CorrectedValid', 'CorrectedScope', 'CorrectedArchive')) {
        $frame = Copy-LeafProfileValue $recovery
        $frame.prior.scope = Get-LeafMemberFileRestScope $frame.prior.binding.shareId
        $frame.frozen['private/avd/profile-root-acl-member-filerest-preview.json'] = $digest
        $frame.frozen['private/avd/profile-root-acl-member-filerest-role-removal.json'] = $digest
        $frame.frozen['private/avd/profile-root-acl-member-controller-before-authorization.ps1'] = $digest
        if ($case -ceq 'CorrectedScope') { $frame.prior.scope = $frame.prior.binding.shareId }
        if ($case -ceq 'CorrectedArchive') { [void]$frame.frozen.Remove('private/avd/profile-root-acl-member-controller-before-authorization.ps1') }
        $rejected = $false; try { Assert-LeafMemberScopeRecoveryDocuments $frame.prior $frame.result $frame.state $frame.roleState $frame.removal $frame.frozen -CorrectedAttempt } catch { $rejected = $true }; if (($case -ceq 'CorrectedValid') -eq $rejected) { throw 'AuthorizationLineageFixtureRejected' }; $checks++
    }
    foreach ($case in @('SupervisedValid', 'SupervisedCode', 'SupervisedArchive')) {
        $frame = Copy-LeafProfileValue $recovery
        $frame.prior.scope = Get-LeafMemberFileRestScope $frame.prior.binding.shareId
        $frame.prior.authorizationDiagnostic = $true
        $frame.result.inspection.HttpStatus = 403; $frame.result.inspection.StorageErrorCode = 'AuthorizationPermissionMismatch'
        $frame.frozen['private/avd/profile-root-acl-member-authorization-preview.json'] = $digest
        $frame.frozen['private/avd/profile-root-acl-member-authorization-role-removal.json'] = $digest
        $frame.frozen['private/avd/profile-root-acl-member-controller-before-supervised.ps1'] = $digest
        if ($case -ceq 'SupervisedCode') { $frame.result.inspection.StorageErrorCode = 'Unknown' }
        if ($case -ceq 'SupervisedArchive') { [void]$frame.frozen.Remove('private/avd/profile-root-acl-member-controller-before-supervised.ps1') }
        $rejected = $false; try { Assert-LeafMemberScopeRecoveryDocuments $frame.prior $frame.result $frame.state $frame.roleState $frame.removal $frame.frozen -AuthorizationAttempt } catch { $rejected = $true }; if (($case -ceq 'SupervisedValid') -eq $rejected) { throw 'SupervisedLineageFixtureRejected' }; $checks++
    }
    foreach ($case in @('HandoffValid', 'HandoffNonce', 'HandoffArchive', 'HandoffInspection', 'HandoffStringCount', 'HandoffRestore', 'HandoffSource')) {
        $frame = Copy-LeafProfileValue $recovery
        $frame.prior.scope = Get-LeafMemberFileRestScope $frame.prior.binding.shareId; $frame.prior.supervisedReadiness = $true
        $frame.state.operatorApproved = $true; $frame.state.owner = $frame.prior.owner; $frame.roleState.operatorApproved = $true
        $frame.frozen['private/avd/profile-root-acl-member-supervised-preview.json'] = $digest; $frame.frozen['private/avd/profile-root-acl-member-supervised-state.json'] = $digest; $frame.frozen['private/avd/profile-root-acl-member-supervised-role-removal.json'] = $digest; $frame.frozen['private/avd/profile-root-acl-member-controller-before-handoff.ps1'] = $digest
        $frame.abort = @{ owner = 'nme.profile-root-acl-member.supervised-abort'; status = 'AbortedBeforeInspectionAllOwnedChangesRemoved'; reason = 'SupervisedHandoffUnavailable'; previewSha256 = $digest; stateSha256 = $digest; roleRemovalSha256 = $digest; independentVerification = 'VerifiedNoChange'; nativeIdentityRestored = $true; nativeRoleBaselineRestored = $true; inspectionAttempted = $false; storageMetadataRequests = 0 }
        switch ($case) { HandoffNonce { $frame.state.nonce = 'c' * 32 }; HandoffArchive { $frame.frozen['private/avd/profile-root-acl-member-controller-before-handoff.ps1'] = 'B' * 64 }; HandoffInspection { $frame.abort.inspectionAttempted = $true }; HandoffStringCount { $frame.abort.storageMetadataRequests = '0' }; HandoffRestore { $frame.abort.nativeIdentityRestored = 'true' }; HandoffSource { $frame.frozen['nme/Test-ProfileRootAclMember.ps1'] = 'B' * 64 } }
        $rejected = $false; try { Assert-LeafMemberHandoffAbortDocuments $frame.prior $frame.abort $frame.state $frame.roleState $frame.removal $frame.frozen } catch { $rejected = $true }; if (($case -ceq 'HandoffValid') -eq $rejected) { throw 'HandoffAbortFixtureRejected' }; $checks++
    }
    $started = [datetimeoffset]::Parse('2026-01-01T10:00:00Z')
    $timingPlan = @{ owner = 'nme.profile-root-acl-member'; nonce = 'a' * 32 }
    $settling = @{ owner = $timingPlan.owner; nonce = $timingPlan.nonce; previewSha256 = $digest; operatorApproved = $true; phase = 'Settling'; auditStartedUtc = $started.ToString('o'); grantConfirmedUtc = $started.AddSeconds(30).ToString('o'); inspectionNotBeforeUtc = $started.AddMinutes(10).AddSeconds(30).ToString('o'); cleanupTargetUtc = $started.AddMinutes(15).ToString('o') }
    foreach ($case in @(@{ minutes = 1; status = 'Settling' }, @{ minutes = 10.5; status = 'Ready' }, @{ minutes = 15; status = 'CleanupRequired' })) {
        $window = Get-LeafMemberReadinessWindow $timingPlan $settling $digest $started.AddMinutes($case.minutes)
        if ($window.Status -cne $case.status -or $window.CleanupTargetUtc -cne $started.AddMinutes(15).ToString('o')) { throw 'SupervisedWindowFixtureRejected' }; $checks++
    }
    foreach ($case in @('WrongNonce', 'WrongPreview', 'Pending', 'EarlyGrant', 'ChangedTarget', 'StringApproval')) {
        $frame = Copy-LeafProfileValue $settling
        switch ($case) { WrongNonce { $frame.nonce = 'b' * 32 }; WrongPreview { $frame.previewSha256 = 'B' * 64 }; Pending { $frame.phase = 'IdentityEnabled' }; EarlyGrant { $frame.grantConfirmedUtc = $started.AddMinutes(-1).ToString('o') }; ChangedTarget { $frame.cleanupTargetUtc = $started.AddMinutes(19).ToString('o') }; StringApproval { $frame.operatorApproved = 'true' } }
        $rejected = $false; try { $null = Get-LeafMemberReadinessWindow $timingPlan $frame $digest $started.AddMinutes(11) } catch { $rejected = $true }; if (-not $rejected) { throw 'InvalidSupervisedWindowAccepted' }; $checks++
    }
    $checks += Test-LeafMemberSupervisedFlow $base $digest
    $guest = & (Join-Path $root 'nme/Test-ProfileRootAclMember.ps1') -CheckOnly
    if ($guest.Status -cne 'OfflineChecksPassed') { throw 'MemberGuestChecksRequired' }
    $authorizationChecks = if ($AuthorizationDiagnostic) { & (Join-Path $root 'nme/Test-ProfileRootAclAuthorization.ps1') -CheckOnly } else { $null }
    if ($AuthorizationDiagnostic -and $authorizationChecks.Status -cne 'OfflineChecksPassed') { throw 'AuthorizationProjectionChecksRequired' }
    [pscustomobject]@{ Status = 'OfflineChecksPassed'; ChecksPassed = ($checks + $guest.ChecksPassed + $(if ($authorizationChecks) { $authorizationChecks.ChecksPassed } else { 0 })); PrivateInputsRead = $false; IdentityWrites = 0; RoleWrites = 0; GuestRequests = 0 }
}

$data = $lock = $null
try {
    if ($AuthorizationDiagnostic -and -not $FileRestScopeRecovery) { throw 'AuthorizationDiagnosticRequiresCorrectedScopeLineage' }
    if ($SupervisedReadiness -and (-not $FileRestScopeRecovery -or -not $AuthorizationDiagnostic)) { throw 'SupervisedReadinessRequiresClosedDiagnosticLineage' }
    if ($HandoffRetry -and -not $SupervisedReadiness) { throw 'HandoffRetryRequiresSupervisedReadiness' }
    if (($PSBoundParameters.ContainsKey('Stage') -and (-not $Run -or -not $SupervisedReadiness)) -or ($Run -and $SupervisedReadiness -and -not $PSBoundParameters.ContainsKey('Stage'))) { throw 'ExplicitSupervisedRunStageRequired' }
    if (@($Run, $CheckOnly, $Remove, $Verify | Where-Object { $_ }).Count -gt 1 -or (($OperatorApproved -or $PSBoundParameters.ContainsKey('PreviewSha256')) -and -not $Run)) { throw 'ExclusiveMemberAuditModesRequired' }
    $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'avd/Test-ProfileNetwork.ps1'), [ref]$tokens, [ref]$errors)
    $loader = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-LeafProfileProbeFunctions' }, $false))
    if ($errors.Count -or $loader.Count -ne 1) { throw 'PublicLoaderRequired' }; . ([scriptblock]::Create($loader[0].Extent.Text))
    foreach ($import in @(
        @{ path = 'identity/Target.ps1'; names = @('Read-LeafTargetSettings', 'Read-LeafPrivateTarget', 'Assert-LeafTargetContext') },
        @{ path = 'avd/Deploy-ProfileStorage.ps1'; names = @('Get-LeafProfileHash', 'Get-LeafProfileFileHash', 'Copy-LeafProfileValue', 'Test-LeafProfileEqual', 'Read-LeafProfileTarget', 'Assert-LeafProfileContext', 'Invoke-LeafProfileProcess', 'Invoke-LeafProfileAzRead') },
        @{ path = 'avd/Test-ProfileNetwork.ps1'; names = @('Assert-LeafProfileProbeKeys', 'Read-LeafProfileProbeDocument', 'Assert-LeafProfileProbeFrozenFiles') },
        @{ path = 'nme/Set-ProfileDiagnosticRead.ps1'; names = @('Assert-LeafDiagnosticPath', 'Get-LeafDiagnosticOwned', 'Assert-LeafDiagnosticSet', 'Invoke-LeafDiagnosticLifecycle') },
        @{ path = 'nme/Test-ProfileRootAcl.ps1'; names = @('Get-LeafProfileRootAclWorkerSource') },
        @{ path = 'nme/Test-ProfileRootAclMember.ps1'; names = @('Get-LeafRootAclMemberSource') },
        @{ path = 'identity/Deploy-PilotCounterpart.ps1'; names = @('Save-LeafCanaryHostJournal') }
    )) { . ([scriptblock]::Create(((Get-LeafProfileProbeFunctions (Join-Path $root $import.path) $import.names) -join "`n"))) }
    if ($AuthorizationDiagnostic) { . ([scriptblock]::Create(((Get-LeafProfileProbeFunctions (Join-Path $root 'nme/Test-ProfileRootAclAuthorization.ps1') @('Get-LeafMemberHttpFailureSource', 'Get-LeafRootAclAuthorizationSource')) -join "`n"))) }
    if ($CheckOnly) { Test-LeafMemberAclCore; return }
    $data = @{ root = $root; frozen = [ordered]@{}; handles = [Collections.Generic.List[IO.FileStream]]::new(); expected = @{} }
    Assert-LeafMemberAuditPaths $data
    $lock = [IO.FileStream]::new((Join-Path $root $paths.Lock), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
    foreach ($kind in @($paths.Keys | Where-Object { $_ -cne 'Lock' })) { $path = Join-Path $root $paths[$kind]; $data.expected[$kind] = if ([IO.File]::Exists($path)) { Get-LeafProfileFileHash $path } else { $null } }
    $data.Guard = { Assert-LeafMemberAuditPaths $data; Assert-LeafProfileProbeFrozenFiles $data; foreach ($kind in $data.expected.Keys) { $path = Join-Path $root $paths[$kind]; if ([IO.File]::Exists($path)) { if ((Get-LeafProfileFileHash $path) -cne $data.expected[$kind]) { throw 'MemberAuditJournalChanged' } } elseif ($data.expected[$kind]) { throw 'MemberAuditJournalDisappeared' } } }
    foreach ($path in $sourcePaths + $inputPaths) { Add-LeafMemberAuditFrozenFile $data $path }
    $runtime.Gate = 'ProvenScopeAndOriginalSources'
    $permission = Read-LeafProfileProbeDocument (Join-Path $root 'private/avd/profile-permissions-proven-preview.json')
    foreach ($path in $permission.inputsAndSourcesSha256.Keys) { Add-LeafMemberAuditFrozenFile $data $path; if ($data.frozen[$path] -cne $permission.inputsAndSourcesSha256[$path]) { throw 'OriginalProvenPermissionSourceChanged' } }
    $priorAttempt = if ($FileRestScopeRecovery) { Assert-LeafMemberScopeRecovery $data } else { $null }
    $correctedAttempt = if ($AuthorizationDiagnostic) { Assert-LeafMemberScopeRecovery $data -CorrectedAttempt } else { $null }
    $diagnosticAttempt = if ($SupervisedReadiness) { Assert-LeafMemberScopeRecovery $data -AuthorizationAttempt } else { $null }
    $handoffAttempt = if ($HandoffRetry) { Read-LeafMemberHandoffAbort $data } else { $null }
    $settings = Read-LeafProfileTarget $root; $data.settings = $settings; $data.context = Get-AzContext; Assert-LeafTargetContext $settings $data.context
    if ($permission.owner -cne 'avd.profile-permissions.proven-preview' -or $permission.pilot.originalGroupIdentityIndependentlyVerified -ne $true -or -not (Test-LeafProfileEqual $permission.target @{ tenantId = $settings.TARGET_TENANT_ID; subscriptionId = $settings.TARGET_SUBSCRIPTION_ID })) { throw 'ExactOriginalPilotPermissionScopeRequired' }
    $selectors = @{}
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $root '.env'))) { $entry = [regex]::Match($line, '^\s*(?<key>TARGET_CONNECT_SCHEDULE_VM_NAME|TARGET_REGION_CODE|TARGET_INSTANCE)\s*=\s*(?<value>.*)$'); if ($entry.Success) { $key = $entry.Groups['key'].Value; if ($selectors.ContainsKey($key)) { throw 'DuplicateMemberAuditSelector' }; $selectors[$key] = $entry.Groups['value'].Value.Trim().Trim([char]34, [char]39) } }
    if ($selectors.TARGET_REGION_CODE -cne 'swc' -or $selectors.TARGET_INSTANCE -cnotmatch '^\d{1,3}$' -or $selectors.TARGET_CONNECT_SCHEDULE_VM_NAME -cnotmatch '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$') { throw 'ExactSwedenCentralMemberRequired' }
    $memberGroup = 'rg-identity-' + $selectors.TARGET_REGION_CODE + '-' + $selectors.TARGET_INSTANCE
    $vmId = '/subscriptions/' + $permission.target.subscriptionId + '/resourceGroups/' + $memberGroup + '/providers/Microsoft.Compute/virtualMachines/' + $selectors.TARGET_CONNECT_SCHEDULE_VM_NAME
    $plan = if ($data.expected.Preview) { Read-LeafProfileProbeDocument (Join-Path $root $paths.Preview) } else { @{ vm = @{ id = $vmId }; target = $permission.target } }
    if ($plan.vm.id -ine $vmId -or -not (Test-LeafProfileEqual $plan.target $permission.target)) { throw 'SealedMemberTargetChanged' }
    $current = Read-LeafMemberAuditVm $plan
    $power = Invoke-LeafProfileAzRead @('vm', 'get-instance-view', '--ids', $vmId, '--subscription', $plan.target.subscriptionId, '--query', 'instanceView.statuses[].code')
    if (-not $data.expected.State -and 'PowerState/running' -cnotin $power) { throw 'MemberMustAlreadyBeRunningNoStartAllowed' }
    $runtime.Gate = 'OriginalMemberNetwork'
    $network = Read-LeafProfileProbeDocument (Join-Path $root 'private/avd/profile-network-preview.json')
    $handoff = Read-LeafProfileProbeDocument (Join-Path $root 'private/avd/profile-authentication-handoff.json')
    $nicRefs = @($current.properties.networkProfile.networkInterfaces)
    if ($nicRefs.Count -ne 1 -or $network.binding.shareId -ine $permission.shareId) { throw 'OneOriginalWorkloadNicRequired' }
    $clientNic = Invoke-LeafProfileAzRead @('network', 'nic', 'show', '--ids', $nicRefs[0].id, '--subscription', $plan.target.subscriptionId, '--query', '{id:id,vmId:virtualMachine.id,subnets:ipConfigurations[].subnet.id}')
    if ($clientNic.vmId -ine $vmId -or @($clientNic.subnets).Count -ne 1 -or [string]$clientNic.subnets[0] -inotlike ($network.binding.workloadNetworkId + '/subnets/*')) { throw 'OriginalMemberMustRemainInFileVnet' }
    $fileNic = Invoke-LeafProfileAzRead @('network', 'nic', 'show', '--ids', $network.binding.nicId, '--subscription', $plan.target.subscriptionId, '--query', '{id:id,endpointId:privateEndpoint.id,addresses:ipConfigurations[].privateIPAddress}')
    if ($fileNic.endpointId -ine $network.binding.endpointId -or $fileNic.addresses -isnot [array] -or $fileNic.addresses.Count -ne 1) { throw 'OriginalFilePrivateEndpointRequired' }
    $binding = @{ memberGroup = $memberGroup; shareId = $permission.shareId; accountId = $permission.accountId; accountName = $network.binding.storageAccountName; privateIp = $fileNic.addresses[0]; domainSid = $handoff.binding.nativeAdProperties.domainSid; pilotSidSha256 = $permission.pilot.originalGroupSidSha256; computerSha256 = Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes(([string]$current.properties.osProfile.computerName).Trim().ToLowerInvariant())); domainSha256 = Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes(([string]$handoff.binding.nativeAdProperties.domainName).Trim().ToLowerInvariant())) }
    if (-not $data.expected.Preview) {
        if (-not (Test-LeafMemberIdentityAbsent $current) -or $current.properties.provisioningState -cne 'Succeeded') { throw 'OriginalIdentityMustBeAbsentAndVmStable' }
        $check = & (Join-Path $root 'avd/Preview-VerifiedProfilePermissions.ps1'); if ($check.Status -cne 'PreviewVerified' -or $check.Mode -cne 'NoChange') { throw 'FreshProvenPermissionReadbackRequired' }
        $dataScope = Get-LeafMemberFileRestScope $permission.shareId
        $roles = Invoke-LeafProfileAzRead @('role', 'definition', 'list', '--name', $readerRole, '--scope', $dataScope, '--subscription', $plan.target.subscriptionId, '--query', '[].{id:id,roleName:roleName,roleType:roleType,permissions:permissions}')
        if ($roles -isnot [array] -or $roles.Count -ne 1) { throw 'OneExactReadOnlyRoleRequired' }
        if ($priorAttempt -and ($priorAttempt.vm.id -ine $current.id -or $priorAttempt.vm.properties.vmId -ine $current.properties.vmId -or $priorAttempt.binding.shareId -ine $permission.shareId)) { throw 'RecoveryMustUseSameVmAndPhysicalShare' }
        if ($correctedAttempt -and ($correctedAttempt.vm.id -ine $current.id -or $correctedAttempt.vm.properties.vmId -ine $current.properties.vmId -or $correctedAttempt.binding.shareId -ine $permission.shareId -or $correctedAttempt.scope -cne $dataScope)) { throw 'DiagnosticMustRetainCorrectedPhysicalShareAndVm' }
        if ($diagnosticAttempt -and ($diagnosticAttempt.vm.id -ine $current.id -or $diagnosticAttempt.vm.properties.vmId -ine $current.properties.vmId -or $diagnosticAttempt.binding.shareId -ine $permission.shareId -or $diagnosticAttempt.scope -cne $dataScope)) { throw 'SupervisedAuditMustRetainOriginalShareAndVm' }
        if ($handoffAttempt -and ($handoffAttempt.vm.id -ine $current.id -or $handoffAttempt.vm.properties.vmId -ine $current.properties.vmId -or $handoffAttempt.binding.shareId -ine $permission.shareId -or $handoffAttempt.scope -cne $dataScope)) { throw 'HandoffRetryMustRetainOriginalShareAndVm' }
        $plan = @{ schemaVersion = 1; owner = 'nme.profile-root-acl-member'; nonce = [guid]::NewGuid().ToString('N'); target = $permission.target; vm = $current; binding = $binding; role = $roles[0]; roleDefinitionId = '/subscriptions/' + $permission.target.subscriptionId + '/providers/Microsoft.Authorization/roleDefinitions/' + $readerRole; scope = $dataScope; assignmentName = [guid]::NewGuid().ToString(); baseline = @(); status = 'Ready'; sources = [ordered]@{}; inputs = [ordered]@{}; guestSourceSha256 = Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes((Get-LeafMemberAuditGuestSource))); configurationScope = 'TemporaryIdentityAndShareReaderOnly'; noVmStarts = $true; noNetworkChanges = $true; fileRestScopeRecovery = [bool]$FileRestScopeRecovery }
        $plan.assignmentId = $plan.scope + '/providers/Microsoft.Authorization/roleAssignments/' + $plan.assignmentName
        $plan.authorizationDiagnostic = [bool]$AuthorizationDiagnostic
        $plan.supervisedReadiness = [bool]$SupervisedReadiness
        $plan.handoffRetry = [bool]$HandoffRetry
        $assignmentRows = Invoke-LeafProfileAzRead (Get-LeafMemberRoleArguments List $plan)
        if ($assignmentRows -isnot [array]) { throw 'CompleteMemberShareAssignmentArrayRequired' }
        $plan.baseline = @($assignmentRows | Sort-Object id)
        $null = Assert-LeafDiagnosticSet $plan $plan.baseline $false
        foreach ($path in $sourcePaths) { $plan.sources[$path] = $data.frozen[$path] }; foreach ($path in $data.frozen.Keys | Where-Object { $_ -cnotin $sourcePaths }) { $plan.inputs[$path] = $data.frozen[$path] }
        Save-LeafMemberAuditEvidence $data Preview $plan
    } else {
        foreach ($bindings in @($plan.sources, $plan.inputs)) { foreach ($path in $bindings.Keys) { if ($data.frozen[$path] -cne $bindings[$path]) { throw 'SealedMemberAuditSourceOrInputChanged' } } }
        if (-not (Test-LeafProfileEqual $binding $plan.binding)) { throw 'SealedMemberNetworkBindingChanged' }
    }
    Assert-LeafMemberVmPreserved $plan $current
    if ($Remove) { Remove-LeafMemberAuditChanges $plan $data }
    if ($data.expected.State) {
        $state = Read-LeafProfileProbeDocument (Join-Path $root $paths.State)
        if ($state.phase -ceq 'Restored') { $vm = Read-LeafMemberAuditVm $plan; Assert-LeafMemberVmPreserved $plan $vm; if (-not (Test-LeafMemberIdentityAbsent $vm)) { throw 'RestoredMemberIdentityChanged' }; $rows = Invoke-LeafProfileAzRead (Get-LeafMemberRoleArguments List $plan); $null = Assert-LeafDiagnosticSet $plan $rows $false; Get-LeafMemberRestorationSummary $runtime; return }
        if (-not $Remove -and -not ($SupervisedReadiness -and $Run -and $Stage -ceq 'Inspect' -and $state.phase -ceq 'Settling')) { throw 'IncompleteMemberAuditRequiresExplicitReadbackOrRemoval' }
    }
    if ($Verify -or $Remove) { throw 'CompletedOwnedMemberAuditRequired' }
    if (-not $Run) { [pscustomobject]@{ Status = 'PreviewReady'; IdentityOriginallyAbsent = $true; MemberAlreadyRunning = $true; SamePrivateVnetVerified = $true; IdentityWrites = 0; GrantRequests = 0; GuestRequests = 0 }; return }
    $inspectSettled = $SupervisedReadiness -and $Stage -ceq 'Inspect'
    if (-not $OperatorApproved -or $PreviewSha256 -ine $data.expected.Preview -or $data.expected.InspectionIntent -or (-not $inspectSettled -and ($data.expected.State -or $data.expected.PreflightIntent))) { throw 'ExactUnusedMemberAuditApprovalRequired' }
    if ($inspectSettled) {
        $runtime.Gate = 'SupervisedSettlingGate'
        $window = Get-LeafMemberReadinessWindow $plan $state $data.expected.Preview
        if ($window.Status -ceq 'Settling') { [pscustomobject]@{ Status = 'Settling'; InspectionNotBeforeUtc = $window.InspectionNotBeforeUtc; CleanupTargetUtc = $window.CleanupTargetUtc; AutomaticExpiry = $false; IdentityWrites = 0; GrantRequests = 0; GuestRequests = 0 }; return }
    } else {
        $runtime.Gate = 'MemberConnectivityPreflight'
        $preflight = Invoke-LeafMemberAuditGuest $plan $data Preflight 'PendingIdentityCreation'
        Save-LeafMemberAuditEvidence $data Preflight $preflight
        if ($preflight.Status -cne 'PreflightReady' -or $preflight.ExactMemberDomainVerified -ne $true -or $preflight.PrivateDnsVerified -ne $true -or $preflight.PrivateHttpsVerified -ne $true -or $preflight.FileMetadataRequests -ne 0) { throw 'MemberPrivateHttpsPreflightFailedNoIdentityOrGrant' }
    }
    $inspection = $null; $inspectionFailed = $false; $retainForSettlement = $false
    try {
        if (-not $inspectSettled) {
        $runtime.Gate = 'CreateTemporaryMemberIdentity'
        $current = Read-LeafMemberAuditVm $plan; Assert-LeafMemberVmPreserved $plan $current
        if (-not (Test-LeafMemberIdentityAbsent $current)) { throw 'ExistingIdentityMustNotBeAdopted' }
        $state = @{ owner = $plan.owner; nonce = $plan.nonce; previewSha256 = $data.expected.Preview; phase = 'IdentityEnablePending'; principalId = $null; originalIdentityAbsent = $true; operatorApproved = $true; auditStartedUtc = [datetimeoffset]::UtcNow.ToString('o') }
        Save-LeafMemberAuditEvidence $data State $state
        $enabled = Set-LeafMemberAuditIdentity $plan $data $current SystemAssigned
        $native = if ($enabled.identity.principalId) { $enabled } else { Read-LeafMemberAuditVm $plan }
        $principalGuid = [guid]::Empty
        if ($native.identity.type -cne 'SystemAssigned' -or $native.identity.tenantId -ine $plan.target.tenantId -or -not [guid]::TryParse([string]$native.identity.principalId, [ref]$principalGuid) -or $principalGuid -eq [guid]::Empty) { throw 'TemporaryMemberIdentityReadbackRequired' }
        $state.principalId = [string]$native.identity.principalId; $state.phase = 'IdentityEnabled'; Save-LeafMemberAuditEvidence $data State $state
        $rolePlan = New-LeafMemberRolePlan $plan $state.principalId; $io = New-LeafMemberRoleIo $rolePlan $data
        $runtime.Gate = 'CreateTemporaryMemberShareReader'
        $null = Invoke-LeafDiagnosticLifecycle Apply $rolePlan $null $true $PreviewSha256 $data.expected.Preview $io
        if ($SupervisedReadiness) {
            $state.grantConfirmedUtc = [datetimeoffset]::UtcNow.ToString('o')
            $state.inspectionNotBeforeUtc = [datetimeoffset]::Parse($state.grantConfirmedUtc).AddMinutes(10).ToString('o')
            $state.cleanupTargetUtc = [datetimeoffset]::Parse($state.auditStartedUtc).AddMinutes(15).ToString('o')
            $state.phase = 'Settling'; Save-LeafMemberAuditEvidence $data State $state
            $window = Get-LeafMemberReadinessWindow $plan $state $data.expected.Preview
            if ([datetimeoffset]::Parse($window.InspectionNotBeforeUtc) -ge [datetimeoffset]::Parse($window.CleanupTargetUtc)) { throw 'InsufficientSupervisedInspectionWindow' }
            $retainForSettlement = $true
            [pscustomobject]@{ Status = 'Settling'; InspectionNotBeforeUtc = $window.InspectionNotBeforeUtc; CleanupTargetUtc = $window.CleanupTargetUtc; AutomaticExpiry = $false; IdentityWrites = $runtime.IdentityWrites; GrantRequests = $runtime.GrantRequests; GuestRequests = $runtime.GuestRequests }
            return
        }
        } else {
            $rolePlan = New-LeafMemberRolePlan $plan $state.principalId
            $model = Read-LeafMemberRoleModel $rolePlan
            Assert-LeafDiagnosticCurrent $rolePlan $model
            $null = Assert-LeafDiagnosticSet $rolePlan $model.assignments $true
            $roleState = Read-LeafProfileProbeDocument (Join-Path $root $paths.RoleState)
            if ($roleState.phase -cne 'Complete' -or $roleState.nonce -cne $plan.nonce -or $roleState.assignmentId -cne $plan.assignmentId) { throw 'ExactSettledReaderGrantRequired' }
            $window = Get-LeafMemberReadinessWindow $plan $state $data.expected.Preview
            if ($window.Status -cne 'Ready') { throw 'SupervisedInspectionWindowClosedCleanupRequired' }
        }
        $runtime.Gate = 'InspectMemberRootAcl'
        $inspection = if ($inspectSettled) { Invoke-LeafMemberAuditGuest $plan $data Inspect $state.principalId -ExpiresUtc $window.CleanupTargetUtc } else { Invoke-LeafMemberAuditGuest $plan $data Inspect $state.principalId }
        if ($inspection.Status -cne 'Inspected' -or $inspection.FileMetadataRequests -ne 2 -or $null -eq $inspection.RootAcl) { $inspectionFailed = $true }
    } catch { $inspectionFailed = $true }
    finally { if (-not $retainForSettlement) { $runtime.Gate = 'RemoveOwnedRoleThenIdentity'; Remove-LeafMemberAuditChanges $plan $data } }
    $current = Read-LeafMemberAuditVm $plan; Assert-LeafMemberVmPreserved $plan $current
    if (-not (Test-LeafMemberIdentityAbsent $current)) { throw 'MemberIdentityNotRestored' }
    $rows = Invoke-LeafProfileAzRead (Get-LeafMemberRoleArguments List $plan); $null = Assert-LeafDiagnosticSet $plan $rows $false
    Save-LeafMemberAuditEvidence $data Result @{ schemaVersion = 1; owner = $plan.owner; status = $(if ($inspectionFailed) { 'InspectionStoppedAllOwnedChangesRemoved' } else { 'RootAclInspectedAllOwnedChangesRemoved' }); target = $plan.target; shareId = $plan.scope; previewSha256 = $data.expected.Preview; inspection = $inspection; roleRemovalSha256 = $data.expected.RoleRemoval; roleBaselineRestored = $true; originalIdentityAbsentRestored = $true; allOtherVmPropertiesPreserved = $true; originalEvidencePreserved = $true; networkChanges = 0; vmPowerChanges = 0; aclWrites = 0; fileContentsRead = $false; pilotAccessGranted = $false; permanentAdministratorSelected = $false; fullWorkloadAcceptance = $false }
    [pscustomobject]@{ Status = $(if ($inspectionFailed) { 'InspectionStoppedAllOwnedChangesRemoved' } else { 'RootAclInspectedAllOwnedChangesRemoved' }); RootAclInspected = (-not $inspectionFailed); RoleBaselineRestored = $true; IdentityRestored = $true; OtherVmPropertiesPreserved = $true; IdentityWrites = $runtime.IdentityWrites; GrantRequests = $runtime.GrantRequests; DeleteRequests = $runtime.DeleteRequests; GuestRequests = $runtime.GuestRequests; AclWrites = 0; FileContentsRead = $false; NetworkChanges = 0; VmPowerChanges = 0 }
} catch {
    $known = @('OriginalMemberDefinitionChanged', 'ExactMemberShareReaderScopeRequired', 'ExactOwnedMemberIdentityRequired', 'ExactReadOnlyMemberRoleRequired', 'MemberMustAlreadyBeRunningNoStartAllowed', 'OriginalMemberMustRemainInFileVnet', 'OriginalIdentityMustBeAbsentAndVmStable', 'SealedMemberAuditSourceOrInputChanged', 'SealedMemberNetworkBindingChanged', 'ExactUnusedMemberAuditApprovalRequired', 'OriginalGuestIntentMustNotReplay', 'MemberPrivateHttpsPreflightFailedNoIdentityOrGrant', 'OwnedIdentityReadbackRequiredBeforeRemoval', 'PendingIdentityRemovalMustNotReplay', 'MemberIdentityRemovalNotVerified', 'IncompleteMemberAuditRequiresExplicitReadbackOrRemoval', 'NativeManagementReadFailed', 'OnlyOwnedTemporaryIdentityCanBeRemoved')
    $reason = if ($_.Exception.Message -cin $known) { $_.Exception.Message } else { 'MemberAuditGuardOrNativeOperationStopped' }
    $frames = @([regex]::Matches([string]$_.ScriptStackTrace, 'at (?<function>(?:Assert|Read|Invoke|Get|Add|New|Save|Set|Remove)-Leaf[A-Za-z0-9-]+),[^\r\n]*?: line (?<line>\d+)') | ForEach-Object { @{ Function = $_.Groups['function'].Value; Line = [int]$_.Groups['line'].Value } })
    [pscustomobject]@{ Status = 'Blocked'; Gate = $runtime.Gate; Reason = $reason; PublicFrames = $frames; IdentityWrites = $runtime.IdentityWrites; GrantRequests = $runtime.GrantRequests; DeleteRequests = $runtime.DeleteRequests; GuestRequests = $runtime.GuestRequests }
    throw 'MemberLocalRootAclAuditStopped'
} finally {
    if ($lock) { $lock.Dispose() }
    if ($data -and $data.handles) { foreach ($handle in $data.handles) { $handle.Dispose() } }
}