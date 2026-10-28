#requires -Version 7.6
<#
.SYNOPSIS
Consumes the retained native pilot-group proof without repeating the guest inspection.
.DESCRIPTION
The original permission preview, inspection preview, intent and proof remain immutable.
Only a separate apply-disabled permission preview may be produced. ACL inspection,
administrator selection, permission changes and user acceptance remain separate gates.
-CheckOnly uses synthetic metadata and public sources only.
No arguments revalidates the completed authentication handoff and original pilot users,
reads current directory/share metadata, and saves a separate proof-bound preview.
There is no guest, permission-write, sign-in or VM-power route. Unchanged repeats return
NoChange; original evidence is never edited to clear historical blockers.
.EXAMPLE
./avd/Preview-VerifiedProfilePermissions.ps1 -CheckOnly
.EXAMPLE
./avd/Preview-VerifiedProfilePermissions.ps1
#>
[CmdletBinding(PositionalBinding = $false)]
param([switch]$CheckOnly)

$ErrorActionPreference = $WarningPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $InformationPreference = 'SilentlyContinue'
$root = Split-Path $PSScriptRoot -Parent
$contributorId = '0c867c2a-1d8c-454a-a3db-ab2ea1bdc8bb'
$runtime = @{ Gate = 'PublicHelpers'; ReadRequests = 0 }
$sourcePaths = @('avd/Preview-VerifiedProfilePermissions.ps1', 'avd/Preview-ProfilePermissions.ps1', 'avd/Test-ProfileAuthentication.ps1', 'avd/Deploy-ProfileStorage.ps1', 'avd/Test-ProfileNetwork.ps1', 'avd/Preview-ProfileAuthentication.ps1', 'identity/Deploy-PilotCounterpart.ps1', 'identity/Test-PilotGroupIdentity.ps1')
$inputPaths = @('.env', 'private/avd/profile-authentication-handoff.json', 'private/avd/profile-storage-cli-preview.json', 'private/avd/profile-permissions-preview.json', 'private/avd/profile-pilot-group-preview.json', 'private/avd/profile-pilot-group-intent.json', 'private/avd/profile-pilot-group-verification.json', 'private/identity/sync/canary-execution-approval.json', 'private/identity/sync/pilot-account-matching-approval.json', 'private/identity/sync/pilot-account-matching-approval.json.definition.json', 'private/identity/sync/pilot-account-matching-baseline.json', 'private/identity/sync/pilot-account-matching-state.json', 'private/identity/sync/pilot-account-matching-final-verification.json')

function Get-LeafVerifiedProfileGroupSidHash {
    param($Original, $Plan, $Intent, $Proof, $Current, $Frozen)
    $previewPath = 'private/avd/profile-pilot-group-preview.json'
    $intentPath = 'private/avd/profile-pilot-group-intent.json'
    $originalPath = 'private/avd/profile-permissions-preview.json'
    foreach ($value in @($Frozen[$previewPath], $Frozen[$intentPath], $Frozen[$originalPath])) { if ([string]$value -cnotmatch '^[A-F0-9]{64}$') { throw 'ExactFrozenGroupEvidenceRequired' } }
    if ($Original.owner -cne 'avd.profile-permissions.preview' -or $Original.mode -cne 'Preview' -or $Original.readyForApply -isnot [bool] -or $Original.readyForApply -or $Original.configurationMutationRequests -ne 0 -or $Plan.schemaVersion -ne 1 -or $Plan.owner -cne 'identity.pilot-group-proof' -or $Plan.scope -cne 'OriginalJournalGuidToNativeSidReadOnly' -or $Plan.permissionPreviewSha256 -cne $Frozen[$originalPath] -or -not (Test-LeafProfileEqual $Plan.target $Original.target) -or [string]$Plan.nonce -cnotmatch '^[a-f0-9]{32}$' -or $Plan.metadata.nonce -cne $Plan.nonce) { throw 'OriginalGroupInspectionBindingRequired' }
    if ($Proof.schemaVersion -ne 1 -or $Proof.owner -cne $Plan.owner -or $Proof.status -cne 'Verified' -or $Proof.previewSha256 -cne $Frozen[$previewPath] -or $Proof.intentSha256 -cne $Frozen[$intentPath] -or -not (Test-LeafProfileEqual $Proof.target $Plan.target) -or $Proof.permissionChanges -ne 0 -or $Proof.directoryWrites -ne 0 -or $Proof.fullWorkloadAcceptance -isnot [bool] -or $Proof.fullWorkloadAcceptance) { throw 'RetainedCompletedGroupProofRequired' }
    if ($Intent.schemaVersion -ne 1 -or $Intent.owner -cne $Plan.owner -or $Intent.nonce -cne $Plan.nonce -or $Intent.previewSha256 -cne $Frozen[$previewPath] -or $Intent.guestSourceSha256 -cne $Plan.guestSourceSha256 -or $Intent.vmId -ine $Plan.vm.id -or $Intent.vmInstanceId -ine $Plan.vm.vmInstanceId -or $Intent.guestRequestLimit -ne 1 -or $Intent.status -cne 'SubmittedAwaitingSeparateProof' -or $Intent.unknownOutcomeMustNotReplay -isnot [bool] -or -not $Intent.unknownOutcomeMustNotReplay) { throw 'OriginalOneShotIntentRequired' }
    if ($Plan.inputsAndSourcesSha256 -isnot [Collections.IDictionary] -or $Original.inputsAndSourcesSha256 -isnot [Collections.IDictionary]) { throw 'OriginalFrozenBindingMapsRequired' }
    foreach ($bindings in @($Plan.inputsAndSourcesSha256, $Original.inputsAndSourcesSha256)) {
        foreach ($path in $bindings.Keys) { if ([string]$bindings[$path] -cnotmatch '^[A-F0-9]{64}$' -or $Frozen[$path] -cne $bindings[$path]) { throw 'OriginalGroupEvidenceOrSourceChanged' } }
    }
    if ($Plan.inputsAndSourcesSha256['identity/dc/Test-PilotGroupIdentity.ps1'] -cne $Plan.guestSourceSha256) { throw 'OriginalInspectionGuestSourceRequired' }
    Assert-LeafGroupProofResult $Proof.result $Plan.metadata
    if (-not (Test-LeafProfileEqual $Current.binding.target $Original.target) -or $Current.binding.accountId -ine $Original.accountId -or $Current.binding.shareId -ine $Original.shareId -or $Current.group.id -ine $Original.pilot.groupId -or -not (Test-LeafProfileEqual $Current.pilot.users $Original.pilot.originalUsers) -or (Get-LeafPermissionIdentityHash $Current.group.onPremisesSecurityIdentifier) -cne $Proof.result.nativeGroupSidSha256 -or (Get-LeafPermissionIdentityHash $Current.binding.nativeAdProperties.domainSid) -cne $Proof.result.domainSidSha256) { throw 'FreshCloudAndOriginalNativeGroupDiffer' }
    return $Proof.result.nativeGroupSidSha256
}

function Invoke-LeafVerifiedProfilePreview {
    param($Data)
    $runtime.Gate = 'PrivatePaths'; Assert-LeafProfilePermissionPaths $Data
    foreach ($path in $sourcePaths + $inputPaths) { Add-LeafGroupProofFrozenFile $Data $path }
    foreach ($path in $sourcePaths) { if ($Data.loaded[$path] -cne $Data.frozen[$path]) { throw 'LoadedConsumerSourceChanged' } }
    $runtime.Gate = 'RetainedOriginalProof'
    $original = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/avd/profile-permissions-preview.json')
    $plan = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/avd/profile-pilot-group-preview.json')
    $intent = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/avd/profile-pilot-group-intent.json')
    $proof = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/avd/profile-pilot-group-verification.json')
    foreach ($bindings in @($plan.inputsAndSourcesSha256, $original.inputsAndSourcesSha256)) {
        if ($bindings -isnot [Collections.IDictionary]) { throw 'OriginalFrozenBindingMapsRequired' }
        foreach ($path in $bindings.Keys) { Add-LeafGroupProofFrozenFile $Data $path; if ($Data.frozen[$path] -cne $bindings[$path]) { throw 'OriginalGroupEvidenceOrSourceChanged' } }
    }
    $runtime.Gate = 'FreshPermissionMetadata'
    $model = Read-LeafProfilePermissionModel $Data
    $runtime.Gate = 'OriginalProofToFreshCloud'
    $model.pilot.groupSidSha256 = Get-LeafVerifiedProfileGroupSidHash $original $plan $intent $proof $model $Data.frozen
    $preview = New-LeafProfilePermissionPreview $model.binding $model.pilot $model.group $model.members $model.users $model.roles $model.role
    if ($preview.pilot.originalGroupIdentityIndependentlyVerified -ne $true -or $preview.readyForApply -or $preview.applyImplemented -or $preview.configurationMutationRequests -ne 0) { throw 'ProofBoundPreviewBoundaryRejected' }
    $preview.owner = 'avd.profile-permissions.proven-preview'
    $preview.nativeGroupProof = @{ proofSha256 = $Data.frozen['private/avd/profile-pilot-group-verification.json']; inspectionPreviewSha256 = $Data.frozen['private/avd/profile-pilot-group-preview.json']; originalIntentSha256 = $Data.frozen['private/avd/profile-pilot-group-intent.json']; originalPermissionPreviewSha256 = $Data.frozen['private/avd/profile-permissions-preview.json']; originalJournalGuidVerified = $true; nativeGroupGuidSha256 = $proof.result.nativeGroupGuidSha256; originalEvidenceUnchanged = $true; guestRequestsDuringThisPreview = 0 }
    $preview.inputsAndSourcesSha256 = $Data.frozen
    $runtime.Gate = 'SaveSeparatePreview'
    $mode = Save-LeafProfilePermissionPreview $Data $preview
    [pscustomobject]@{ Status = 'PreviewVerified'; Mode = $mode; MetadataReadCount = $runtime.ReadRequests; OriginalGroupIdentityIndependentlyVerified = $true; FreshOriginalPilotMembershipVerified = $true; HistoricalPreviewAndIntentPreserved = $true; GuestRequests = 0; ConfigurationMutationRequests = 0; RoleAssignmentsMade = 0; AclWrites = 0; CurrentRootAclInspected = $false; AdministratorIdentityReviewed = $false; ReadyForApply = $false; FullWorkloadAcceptance = $false }
}

function Test-LeafVerifiedProfileGroup {
    $digest = 'A' * 64
    $nonce = 'a' * 32
    $target = @{ tenantId = '00000000-0000-0000-0000-000000000001'; subscriptionId = '00000000-0000-0000-0000-000000000002' }
    $domainSid = 'S-1-5-21-1-2-3'; $groupSid = $domainSid + '-1000'
    $accountId = '/subscriptions/' + $target.subscriptionId + '/resourceGroups/rg-avd-swc-999/providers/Microsoft.Storage/storageAccounts/stavdprofilesswc999'
    $original = @{ owner = 'avd.profile-permissions.preview'; mode = 'Preview'; target = $target; accountId = $accountId; shareId = $accountId + '/fileServices/default/shares/profiles'; readyForApply = $false; configurationMutationRequests = 0; pilot = @{ groupId = '00000000-0000-0000-0000-000000000003'; originalUsers = @(@{ logicalAlias = 'BabakS' }, @{ logicalAlias = 'AndreL' }) }; inputsAndSourcesSha256 = @{ '.env' = $digest } }
    $metadata = @{ nonce = $nonce; definitionSha256 = $digest; originalGuestSourceSha256 = $digest; computerSha256 = $digest; domainSha256 = $digest; groupDnSha256 = $digest; domainSidSha256 = Get-LeafPermissionIdentityHash $domainSid; cloudGroupSidSha256 = Get-LeafPermissionIdentityHash $groupSid }
    $plan = @{ schemaVersion = 1; owner = 'identity.pilot-group-proof'; scope = 'OriginalJournalGuidToNativeSidReadOnly'; permissionPreviewSha256 = $digest; target = $target; nonce = $nonce; metadata = $metadata; guestSourceSha256 = $digest; vm = @{ id = 'NON_CREDENTIAL_VM_REFERENCE'; vmInstanceId = '00000000-0000-0000-0000-000000000004' }; inputsAndSourcesSha256 = @{ '.env' = $digest; 'identity/dc/Test-PilotGroupIdentity.ps1' = $digest } }
    $intent = @{ schemaVersion = 1; owner = $plan.owner; nonce = $nonce; previewSha256 = $digest; guestSourceSha256 = $digest; vmId = $plan.vm.id; vmInstanceId = $plan.vm.vmInstanceId; guestRequestLimit = 1; status = 'SubmittedAwaitingSeparateProof'; unknownOutcomeMustNotReplay = $true }
    $result = @{ schemaVersion = 1; nonce = $nonce; status = 'Verified'; originalJournalGroupGuidMatches = $true; ownershipMarkerMatches = $true; exactPilotMembershipVerified = $true; nativeGroupGuidSha256 = $digest; nativeGroupSidSha256 = $metadata.cloudGroupSidSha256; originalDefinitionSha256 = $digest; originalGuestSourceSha256 = $digest; computerSha256 = $digest; domainSha256 = $digest; groupDnSha256 = $digest; domainSidSha256 = $metadata.domainSidSha256; groupMemberCount = 2; directoryWrites = 0; credentialsRetrieved = $false }
    $proof = @{ schemaVersion = 1; owner = $plan.owner; status = 'Verified'; target = $target; previewSha256 = $digest; intentSha256 = $digest; permissionChanges = 0; directoryWrites = 0; fullWorkloadAcceptance = $false; result = $result }
    $current = @{ binding = @{ target = $target; accountId = $original.accountId; shareId = $original.shareId; nativeAdProperties = @{ domainSid = $domainSid } }; group = @{ id = $original.pilot.groupId; onPremisesSecurityIdentifier = $groupSid }; pilot = @{ users = $original.pilot.originalUsers } }
    $frozen = @{ '.env' = $digest; 'private/avd/profile-pilot-group-preview.json' = $digest; 'private/avd/profile-pilot-group-intent.json' = $digest; 'private/avd/profile-permissions-preview.json' = $digest; 'identity/dc/Test-PilotGroupIdentity.ps1' = $digest }
    $baseline = @{ original = $original; plan = $plan; intent = $intent; proof = $proof; current = $current; frozen = $frozen }
    $checks = 0
    foreach ($case in @('Valid', 'MissingProofHash', 'WrongPlan', 'FailedProof', 'WrongIntentHash', 'WrongNonce', 'ChangedSource', 'ChangedGuestSource', 'FalseGuidMatch', 'StringMarker', 'WrongCloudGroup', 'ChangedCloudSid', 'ChangedPilotUsers', 'PermissionWrites', 'ClearedOriginalIntent', 'WrongVmInstance')) {
        $fixture = Copy-LeafProfileValue $baseline
        switch ($case) {
            MissingProofHash { [void]$fixture.frozen.Remove('private/avd/profile-pilot-group-intent.json') }
            WrongPlan { $fixture.proof.previewSha256 = 'B' * 64 }
            FailedProof { $fixture.proof.status = 'Failed' }
            WrongIntentHash { $fixture.proof.intentSha256 = 'B' * 64 }
            WrongNonce { $fixture.intent.nonce = 'b' * 32 }
            ChangedSource { $fixture.frozen['.env'] = 'B' * 64 }
            ChangedGuestSource { $fixture.frozen['identity/dc/Test-PilotGroupIdentity.ps1'] = 'B' * 64 }
            FalseGuidMatch { $fixture.proof.result.originalJournalGroupGuidMatches = $false }
            StringMarker { $fixture.proof.result.ownershipMarkerMatches = 'true' }
            WrongCloudGroup { $fixture.current.group.id = '00000000-0000-0000-0000-000000000009' }
            ChangedCloudSid { $fixture.current.group.onPremisesSecurityIdentifier = $groupSid + '9' }
            ChangedPilotUsers { $fixture.current.pilot.users[0].logicalAlias = 'Unrelated' }
            PermissionWrites { $fixture.proof.permissionChanges = 1 }
            ClearedOriginalIntent { $fixture.intent.unknownOutcomeMustNotReplay = $false }
            WrongVmInstance { $fixture.intent.vmInstanceId = '00000000-0000-0000-0000-000000000009' }
        }
        $rejected = $false
        try { $sidHash = Get-LeafVerifiedProfileGroupSidHash $fixture.original $fixture.plan $fixture.intent $fixture.proof $fixture.current $fixture.frozen } catch { $rejected = $true }
        if (($case -ceq 'Valid') -eq $rejected -or ($case -ceq 'Valid' -and $sidHash -cne $metadata.cloudGroupSidSha256)) { throw 'RetainedGroupConsumerFixtureRejected' }
        $checks++
    }
    $permissionChecks = & (Join-Path $root 'avd/Preview-ProfilePermissions.ps1') -CheckOnly
    if ($permissionChecks.Status -cne 'OfflineChecksPassed' -or $permissionChecks.ConfigurationMutationRequests -ne 0 -or $permissionChecks.ReadyForApply) { throw 'UnderlyingPermissionContractChecksRequired' }
    [pscustomobject]@{ Status = 'OfflineChecksPassed'; ChecksPassed = ($checks + $permissionChecks.ChecksPassed); PrivateInputsRead = $false; GuestRequests = 0; ConfigurationMutationRequests = 0; ReadyForApply = $false }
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
        @{ path = 'avd/Preview-ProfilePermissions.ps1'; names = @('Get-LeafPermissionIdentityHash', 'New-LeafProfilePermissionPreview', 'Assert-LeafProfilePermissionPaths', 'Add-LeafProfilePermissionFrozenFile', 'Read-LeafProfilePermissionMetadata', 'Read-LeafProfilePermissionGraph', 'Get-LeafProfilePermissionGroupQuery', 'Read-LeafProfilePermissionModel', 'Save-LeafProfilePermissionPreview') },
        @{ path = 'avd/Preview-ProfileAuthentication.ps1'; names = @('Get-LeafAuthenticationReadArguments') },
        @{ path = 'avd/Test-ProfileNetwork.ps1'; names = @('Assert-LeafProfileProbeKeys', 'Read-LeafProfileProbeDocument', 'Add-LeafProfileProbeFrozenFile', 'Assert-LeafProfileProbeFrozenFiles') },
        @{ path = 'identity/Test-PilotGroupIdentity.ps1'; names = @('Assert-LeafGroupProofResult', 'Add-LeafGroupProofFrozenFile') },
        @{ path = 'identity/Deploy-PilotCounterpart.ps1'; names = @('Save-LeafCanaryHostJournal') }
    )) { . ([scriptblock]::Create(((Get-LeafProfileProbeFunctions (Join-Path $root $import.path) $import.names) -join "`n"))) }
    foreach ($path in $sourcePaths) { if ((Get-LeafProfileFileHash (Join-Path $root $path)) -cne $loaded[$path]) { throw 'LoadedConsumerSourceChanged' } }
    if ($CheckOnly) { Test-LeafVerifiedProfileGroup; return }
    $data = @{ root = $root; loaded = $loaded; frozen = [ordered]@{}; handles = [Collections.Generic.List[IO.FileStream]]::new(); output = 'private/avd/profile-permissions-proven-preview.json' }
    Invoke-LeafVerifiedProfilePreview $data
} catch {
    $known = @('ExactFrozenGroupEvidenceRequired', 'OriginalGroupInspectionBindingRequired', 'RetainedCompletedGroupProofRequired', 'OriginalOneShotIntentRequired', 'OriginalFrozenBindingMapsRequired', 'OriginalGroupEvidenceOrSourceChanged', 'OriginalInspectionGuestSourceRequired', 'FreshCloudAndOriginalNativeGroupDiffer', 'NativeManagementReadFailed', 'OriginalGroupProofBindingChanged', 'ExistingPermissionPreviewChanged', 'OriginalSyncedPilotIdentityRequired', 'ExactDirectPilotMembershipRequired', 'ExactSyncedPilotSecurityGroupRequired', 'FrozenDiagnosticInputChanged')
    $reason = if ($_.Exception.Message -cin $known) { $_.Exception.Message } else { 'VerifiedPermissionPreviewValidationFailed' }
    $frames = @([regex]::Matches([string]$_.ScriptStackTrace, 'at (?<function>(?:Assert|Read|Invoke|Get|Add|New|Save)-Leaf[A-Za-z0-9-]+),[^\r\n]*?: line (?<line>\d+)') | ForEach-Object { @{ Function = $_.Groups['function'].Value; Line = [int]$_.Groups['line'].Value } })
    [pscustomobject]@{ Status = 'Blocked'; Gate = $runtime.Gate; Reason = $reason; PublicFrames = $frames; MetadataReadCount = $runtime.ReadRequests; GuestRequests = 0; ConfigurationMutationRequests = 0; ReadyForApply = $false }
    throw 'VerifiedProfilePermissionPreviewStopped'
} finally {
    if ($data -and $data.handles) { foreach ($handle in $data.handles) { $handle.Dispose() } }
}