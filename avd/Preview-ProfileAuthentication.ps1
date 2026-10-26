#requires -Version 7.6
<#
.SYNOPSIS
Previews the separate AD DS authentication handoff for the original owned profile share.
.DESCRIPTION
No arguments performs four metadata reads using the existing Azure CLI session and saves
one new private preview. Existing previews are never replaced. No authentication, guest,
directory, permission, credential or configuration operations are implemented.
-CheckOnly exercises the same lifecycle with synthetic in-memory IO and public sources only.
#>
[CmdletBinding(PositionalBinding = $false)]
param([switch]$CheckOnly)

$ErrorActionPreference = $WarningPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $InformationPreference = 'SilentlyContinue'
$root = Split-Path $PSScriptRoot -Parent
$runtime = @{ Gate = 'PublicContracts'; ReadRequests = 0 }
$inputPaths = @('.env', 'private/avd/profile-storage-cli-preview.json', 'private/avd/profile-storage-cli-state.json', 'private/avd/profile-storage-cli-verification.json', 'private/avd/profile-storage-state.json', 'private/avd/profile-storage-cli-handoff.json', 'private/avd/desktop-images-g2-plan.json', 'private/avd/profile-network-preview.json', 'private/avd/profile-network-completion.json', 'private/avd/profile-network-state.json', 'private/avd/profile-network-verification.json', 'private/avd/profile-network-probe-completion.json', 'private/avd/profile-network-probe-conflict-reconciliation.json', 'private/avd/profile-network-probe-preview.json', 'private/avd/profile-network-probe-state.json', 'private/avd/profile-network-probe-transport-handoff.json')

function Assert-LeafAuthenticationPrivatePaths {
    param($Data)
    foreach ($relative in @('.env', 'private/', 'private/avd/', $Data.output, ($Data.output + '.placeholder.tmp')) + $Data.inputPaths) {
        $reply = Invoke-LeafProfileProcess 'git' @('-C', $Data.root, 'check-ignore', '--quiet', '--', $relative)
        if ($reply.exitCode -ne 0) { throw 'PrivatePathNotIgnored' }
        $path = Join-Path $Data.root $relative
        do {
            $item = Get-Item -LiteralPath $path -Force -ErrorAction Ignore
            if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'ReparsePointRejected' }
            $path = Split-Path $path -Parent
        } while ($path)
    }
    $tracked = Invoke-LeafProfileProcess 'git' @('-C', $Data.root, 'ls-files', '--', '.env', 'private')
    if ($tracked.exitCode -ne 0 -or -not [string]::IsNullOrWhiteSpace($tracked.stdout)) { throw 'PrivatePathsTrackedOrUnknown' }
    if (Get-Item -LiteralPath (Join-Path $Data.root $Data.output) -Force -ErrorAction Ignore) { throw 'ExistingPreviewMustNotBeOverwritten' }
}

function Read-LeafAuthenticationInputs {
    param($Data)
    foreach ($path in $Data.sourcePaths + $Data.inputPaths) { Add-LeafProfileProbeFrozenFile $Data $path }
    foreach ($path in $Data.sourcePaths) { if ($Data.frozen[$path] -cne $Data.loaded[$path]) { throw 'LoadedPublicSourceChanged' } }
    $completion = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/avd/profile-network-probe-completion.json')
    if ([string]$completion.freshAttemptId -cnotmatch '^[a-f0-9]{32}$') { throw 'NamespacedCompletedProbeRequired' }
    $stem = 'private/avd/profile-network-probe-' + $completion.freshAttemptId
    foreach ($kind in @('preview', 'state', 'verification')) { $Data.inputPaths += $stem + '-' + $kind + '.json' }
    Assert-LeafAuthenticationPrivatePaths $Data
    foreach ($path in $Data.inputPaths) { Add-LeafProfileProbeFrozenFile $Data $path }
    $settings = Read-LeafProfileTarget $Data.root
    $context = @{ target = $settings; envSha256 = $Data.frozen['.env']; sources = Get-LeafProfileSources $Data.root
        definition = Read-LeafProfileProbeDocument (Join-Path $Data.root 'avd/profile-storage.json')
        legacy = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/avd/profile-storage-state.json'); legacySha256 = $Data.frozen['private/avd/profile-storage-state.json'] }
    $evidence = @{ context = $context; completion = $completion; inputs = [ordered]@{}; sources = [ordered]@{} }
    $documents = @{ plan = 'profile-storage-cli-preview'; state = 'profile-storage-cli-state'; verification = 'profile-storage-cli-verification'; network = 'profile-network-preview'; probe = ('profile-network-probe-' + $completion.freshAttemptId + '-preview'); probeState = ('profile-network-probe-' + $completion.freshAttemptId + '-state'); probeVerification = ('profile-network-probe-' + $completion.freshAttemptId + '-verification') }
    foreach ($entry in $documents.GetEnumerator()) { $evidence[$entry.Key] = Read-LeafProfileProbeDocument (Join-Path $Data.root ('private/avd/' + $entry.Value + '.json')) }
    foreach ($path in $Data.inputPaths) { $evidence.inputs[$path] = $Data.frozen[$path] }
    foreach ($path in $Data.sourcePaths) { $evidence.sources[$path] = $Data.frozen[$path] }
    return $evidence
}

function Assert-LeafAuthenticationEvidence {
    param($Evidence)
    $plan = $Evidence.plan; $state = $Evidence.state; $verified = $Evidence.verification; $inputs = $Evidence.inputs
    if ($inputs -isnot [Collections.IDictionary] -or $Evidence.sources -isnot [Collections.IDictionary]) { throw 'FrozenMetadataMapsRequired' }
    foreach ($digest in @($inputs.Values) + @($Evidence.sources.Values)) { if ([string]$digest -cnotmatch '^[A-F0-9]{64}$') { throw 'FrozenDigestRejected' } }
    $planHash = $inputs['private/avd/profile-storage-cli-preview.json']
    Assert-LeafProfileBinding $plan $Evidence.context $planHash $planHash $plan
    Assert-LeafProfileState $state $plan $planHash
    if ($state.phase -cne 'Verified' -or $state.accountCallCompleted -isnot [bool] -or -not $state.accountCallCompleted -or $verified.schemaVersion -ne 1 -or $verified.owner -cne $plan.owner -or $verified.nonce -cne $plan.nonce -or $verified.previewSha256 -cne $planHash -or $verified.accountId -cne $plan.storageAccountId -or $verified.shareId -cne $plan.shareId -or $state.verificationSha256 -cne (Get-LeafProfileJsonHash $verified) -or $state.accountReadbackSha256 -cne $verified.accountReadbackSha256 -or $verified.envSha256 -cne $Evidence.context.envSha256 -or $verified.legacyIntentSha256 -cne $plan.legacyIntentSha256 -or $verified.originalGroupSha256 -cne (Get-LeafProfileJsonHash $plan.originalGroup) -or -not (Test-LeafProfileEqual $verified.sourceSet $Evidence.context.sources)) { throw 'OriginalVerifiedCreatorRequired' }
    foreach ($field in @('originalGroupPreserved', 'legacyIntentPreserved')) { if ($verified[$field] -isnot [bool] -or -not $verified[$field]) { throw 'CreatorPreservationRequired' } }
    foreach ($field in @('fullWorkloadAcceptance', 'nmeLinkPerformed')) { if ($verified[$field] -isnot [bool] -or $verified[$field]) { throw 'CreatorAcceptanceBoundaryChanged' } }
    $completion = $Evidence.completion; $probe = $Evidence.probe; $probeState = $Evidence.probeState; $probeVerification = $Evidence.probeVerification
    if ($completion.schemaVersion -ne 1 -or $completion.status -cne 'DefaultDnsAndPrivateTcp445VerifiedFromExistingMember' -or [string]$completion.freshAttemptId -cnotmatch '^[a-f0-9]{32}$' -or $completion.result.status -cne 'Verified' -or $completion.completedRepeat.Mode -cne 'NoChange') { throw 'ExplicitMemberCompletionRequired' }
    foreach ($value in @($completion.result.dnsMatchesExpectedPrivateEndpoint, $completion.result.tcp445Reachable)) { if ($value -isnot [bool] -or -not $value) { throw 'PositiveMemberReachabilityRequired' } }
    foreach ($value in @($completion.configurationMutationRequests, $completion.completedRepeat.GuestProbeRequests)) { if (($value -isnot [int] -and $value -isnot [long]) -or $value -ne 0) { throw 'ZeroWriteCompletedRepeatRequired' } }
    $stem = 'private/avd/profile-network-probe-' + $completion.freshAttemptId
    foreach ($kind in @('Preview', 'State', 'Verification')) { if ($completion['fresh' + $kind + 'Sha256'] -cne $inputs[$stem + '-' + $kind.ToLowerInvariant() + '.json']) { throw 'PinnedMemberReceiptChanged' } }
    $target = [ordered]@{ tenantId = $Evidence.context.target.TARGET_TENANT_ID; subscriptionId = $Evidence.context.target.TARGET_SUBSCRIPTION_ID }
    $network = $Evidence.network
    if ($network.schemaVersion -ne 1 -or $network.owner -cne 'avd.profile-storage.network' -or $network.storageOwner.owner -cne $plan.owner -or -not (Test-LeafProfileEqual $network.storageOwner.target $plan.target) -or -not (Test-LeafProfileEqual $network.target $plan.target) -or $network.inputs['.env'] -cne $Evidence.context.envSha256 -or $network.binding.storageAccountId -cne $plan.storageAccountId -or $network.binding.storageAccountName -cne $plan.storageAccountName -or $network.binding.shareId -cne $plan.shareId -or $probe.networkPreviewSha256 -cne $inputs['private/avd/profile-network-preview.json'] -or $probe.targetSha256 -cne (Get-LeafProfileProbeDigest $target) -or $probe.bindingSha256 -cne (Get-LeafProfileProbeDigest $network.binding)) { throw 'ExactNetworkStorageTargetRequired' }
    if ($probe.schemaVersion -ne 1 -or $probe.owner -cne 'avd.profile-network.probe' -or $probe.nonce -cne $completion.freshAttemptId -or $probe.configurationMutationRequests -ne 0 -or $probe.guestProbeRequestLimit -ne 1 -or $probe.fullWorkloadAcceptance -isnot [bool] -or $probe.fullWorkloadAcceptance -or [string]$probe.candidateSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'MemberPreviewBoundaryRejected' }
    Assert-LeafProfileProbeKeys $network.inputs @('.env', 'private/avd/profile-storage-cli-preview.json', 'private/avd/profile-storage-cli-state.json', 'private/avd/profile-storage-cli-verification.json', 'private/avd/profile-storage-cli-handoff.json', 'private/avd/desktop-images-g2-plan.json')
    Assert-LeafProfileProbeKeys $probe.inputs @($inputPaths | Where-Object { $_ -cne 'private/avd/profile-network-probe-completion.json' })
    Assert-LeafProfileProbeKeys $probe.sources @($Evidence.sources.Keys | Where-Object { $_ -cne 'avd/Preview-ProfileAuthentication.ps1' })
    Assert-LeafProfileProbeKeys $network.sources (@($probe.sources.Keys | Where-Object { $_ -cnotin @('avd/Test-ProfileNetwork.ps1', 'avd/Test-ProfileNetworkGuest.ps1') }) + @('compiler', 'atomicWriter'))
    foreach ($pair in @(@($plan.schemaVersion, 1), @($state.schemaVersion, 1), @($verified.schemaVersion, 1), @($completion.schemaVersion, 1), @($network.schemaVersion, 1), @($probe.schemaVersion, 1), @($probe.configurationMutationRequests, 0), @($probe.guestProbeRequestLimit, 1), @($probeState.schemaVersion, 1), @($probeState.guestProbeRequests, 1), @($probeVerification.schemaVersion, 1), @($probeVerification.nativeVMRunCommandCount, 1), @($probeVerification.configurationMutationRequests, 0))) {
        if (($pair[0] -isnot [int] -and $pair[0] -isnot [long]) -or $pair[0] -ne $pair[1]) { throw 'ReceiptIntegerControlRequired' }
    }
    foreach ($bindings in @($probe.inputs, $network.inputs)) {
        if ($bindings -isnot [Collections.IDictionary] -or -not $bindings.Contains('.env') -or -not $bindings.Contains('private/avd/profile-storage-cli-preview.json')) { throw 'OriginalInputBindingsRequired' }
        foreach ($path in $bindings.Keys) { if ([string]$bindings[$path] -cnotmatch '^[A-F0-9]{64}$' -or $bindings[$path] -cne $inputs[$path]) { throw 'AcceptedInputChanged' } }
    }
    foreach ($bindings in @($probe.sources, $network.sources)) {
        if ($bindings -isnot [Collections.IDictionary] -or -not $bindings.Contains('avd/Deploy-ProfileStorage.ps1')) { throw 'OriginalSourceBindingsRequired' }
        foreach ($path in $bindings.Keys) {
            if ([string]$bindings[$path] -cnotmatch '^[A-F0-9]{64}$') { throw 'SourceDigestRejected' }
            if ($path -ceq 'compiler') { continue }
            $expected = if ($path -ceq 'atomicWriter') { $Evidence.context.sources.journalFunction } else { $Evidence.sources[$path] }
            if ($bindings[$path] -cne $expected) { throw 'AcceptedSourceChanged' }
        }
    }
    if ($probeState.schemaVersion -ne 1 -or $probeState.owner -cne $probe.owner -or $probeState.nonce -cne $probe.nonce -or $probeState.phase -cne 'Complete' -or $probeState.guestProbeRequests -ne 1 -or $probeState.previewSha256 -cne $completion.freshPreviewSha256 -or $probeState.verificationSha256 -cne $completion.freshVerificationSha256 -or $probeVerification.schemaVersion -ne 1 -or $probeVerification.owner -cne $probe.owner -or $probeVerification.nonce -cne $probe.nonce -or $probeVerification.previewSha256 -cne $completion.freshPreviewSha256 -or $probeVerification.nativeVMRunCommandCount -ne 1 -or $probeVerification.configurationMutationRequests -ne 0 -or -not (Test-LeafProfileEqual $probeVerification.bindings $probe)) { throw 'CompletedMemberReceiptRequired' }
    foreach ($field in @('originalNetworkAndNmeRecordsPreserved', 'guestSourcePreserved')) { if ($probeVerification[$field] -isnot [bool] -or -not $probeVerification[$field]) { throw 'MemberPreservationRequired' } }
    if ($probeVerification.fullWorkloadAcceptance -isnot [bool] -or $probeVerification.fullWorkloadAcceptance) { throw 'MemberAcceptanceBoundaryChanged' }
    $result = Read-LeafProfileProbeMarker @{ value = @(@{ code = 'ComponentStatus/StdOut/succeeded'; message = 'LEAFIT_PROFILE_NETWORK_PROBE=' + (Get-LeafProfileProbeJson $probeVerification.result) }) } $probe.nonce
    if ($result.status -cne 'Verified') { throw 'VerifiedMemberResultRequired' }
}

function Get-LeafAuthenticationReadArguments {
    param([string]$Kind, $Plan)
    $common = @('--resource-group', $Plan.resourceGroupName, '--subscription', $Plan.target.subscriptionId)
    switch -CaseSensitive ($Kind) {
        Context { return @('account', 'show', '--query', '{id:id,tenantId:tenantId,environmentName:environmentName,state:state}') }
        Account { return @('storage', 'account', 'show', '--name', $Plan.storageAccountName) + $common }
        Share { return @('storage', 'share-rm', 'show', '--storage-account', $Plan.storageAccountName, '--name', 'profiles') + $common }
        Roles { return @('role', 'assignment', 'list', '--scope', $Plan.shareId, '--include-inherited', '--fill-principal-name', 'false', '--fill-role-definition-name', 'false', '--subscription', $Plan.target.subscriptionId, '--query', '[].{id:id,principalId:principalId,roleDefinitionId:roleDefinitionId,scope:scope}') }
        default { throw 'ReadKindRejected' }
    }
}

function New-LeafAuthenticationPreview {
    param($Evidence, $Current, $Account, $Share, $Roles)
    $plan = $Evidence.plan
    Assert-LeafProfileContext $plan $Current
    if ($Current.environmentName -cne 'AzureCloud' -or $Current.state -cne 'Enabled') { throw 'ActivePublicCloudContextRequired' }
    $accountProof = Get-LeafProfileAccountProof $plan $Account; $shareProof = Get-LeafProfileShareProof $plan $Share
    if ((Get-LeafProfileJsonHash $accountProof) -cne $Evidence.verification.accountReadbackSha256 -or (Get-LeafProfileJsonHash $shareProof) -cne $Evidence.verification.shareReadbackSha256) { throw 'OriginalOwnedReadbackChanged' }
    if ($Roles -isnot [array]) { throw 'CompleteRoleMetadataArrayRequired' }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $unverifiedManagementGroupAssignments = 0
    foreach ($role in $Roles) {
        Assert-LeafProfileProbeKeys $role @('id', 'principalId', 'roleDefinitionId', 'scope')
        foreach ($identifier in @($role.principalId, ([string]$role.id).Split('/')[-1], ([string]$role.roleDefinitionId).Split('/')[-1])) { $guid = [guid]::Empty; if (-not [guid]::TryParseExact([string]$identifier, 'D', [ref]$guid) -or $guid -eq [guid]::Empty) { throw 'RoleGuidRequired' } }
        $scope = [string]$role.scope
        $ancestor = $scope -ieq ('/subscriptions/' + $plan.target.subscriptionId) -or $scope -ieq $plan.resourceGroupId -or $scope -ieq $plan.storageAccountId -or $scope -ieq ($plan.storageAccountId + '/fileServices/default') -or $scope -ieq $plan.shareId
        $managementGroup = $scope -imatch '^/providers/Microsoft.Management/managementGroups/[A-Za-z0-9_().-]{1,90}$'
        if ((-not $ancestor -and -not $managementGroup) -or $role.id -ine ($scope + '/providers/Microsoft.Authorization/roleAssignments/' + ([string]$role.id).Split('/')[-1]) -or [string]$role.roleDefinitionId -inotmatch ('^/subscriptions/' + [regex]::Escape($plan.target.subscriptionId) + '/providers/Microsoft.Authorization/roleDefinitions/[a-f0-9-]{36}$') -or -not $seen.Add($role.id)) { throw 'ExactShareAncestorMetadataRequired' }
        if ($managementGroup) { $unverifiedManagementGroupAssignments++ }
    }
    return [ordered]@{ schemaVersion = 1; owner = 'avd.profile-authentication.preview'; mode = 'Preview'; target = $plan.target; inputs = $Evidence.inputs; sources = $Evidence.sources; creatorSources = $Evidence.context.sources; networkAcceptance = @{ completionPath = 'private/avd/profile-network-probe-completion.json'; completionSha256 = $Evidence.inputs['private/avd/profile-network-probe-completion.json']; attemptId = $Evidence.completion.freshAttemptId; previewSha256 = $Evidence.completion.freshPreviewSha256; stateSha256 = $Evidence.completion.freshStateSha256; verificationSha256 = $Evidence.completion.freshVerificationSha256; defaultDnsAndPrivateTcp445Verified = $true; completedRepeat = 'NoChange' }; account = $accountProof; share = $shareProof; roleMetadata = $Roles; metadataReadCount = 4
        currentADConfigured = $false; readyForApply = $false; configurationMutationRequests = 0; keysOrCredentialsRetrieved = $false; effectivePermissionsEstablished = $false; fullWorkloadAcceptance = $false
        roleMetadataReview = @{ managementGroupAncestryIndependentlyVerified = $false; managementGroupAssignmentsRequiringReview = $unverifiedManagementGroupAssignments; effectivePermissionsEstablished = $false }
        gates = @('AuthenticationOwnerHandoffRequired', 'AzureSideBootstrapAndTemporaryVmApprovalRequired', 'ExactSyncedPilotGroupProofRequired', 'ShareRoleAndNtfsReviewRequired', 'EffectiveAndInheritedAccessReviewRequired')
        plannedPermission = @{ role = 'Storage File Data SMB Share Contributor'; scope = $plan.shareId; syncedPilotGroupProof = 'Unresolved'; grantMade = $false; grantReady = $false; pilotElevatedContributorAllowed = $false; defaultSharePermission = 'None' }
        references = @('https://learn.microsoft.com/azure/storage/files/storage-files-identity-ad-ds-enable', 'https://learn.microsoft.com/azure/storage/files/storage-files-identity-assign-share-level-permissions', 'https://learn.microsoft.com/azure/storage/files/storage-files-identity-configure-file-level-permissions') }
}

function Invoke-LeafAuthenticationPreview {
    param($Io, $Runtime)
    $Runtime.Gate = 'PrivatePaths'; $null = & $Io.Guard $Io.Data
    $Runtime.Gate = 'OriginalEvidence'; $evidence = & $Io.Load $Io.Data; Assert-LeafAuthenticationEvidence $evidence
    $model = @{}
    foreach ($kind in @('Context', 'Account', 'Share', 'Roles')) {
        $Runtime.Gate = $kind; $Runtime.ReadRequests++
        $model[$kind] = & $Io.Read (Get-LeafAuthenticationReadArguments $kind $evidence.plan) $kind $Io.Data
        if ($kind -ceq 'Context') { Assert-LeafProfileContext $evidence.plan $model.Context; if ($model.Context.environmentName -cne 'AzureCloud' -or $model.Context.state -cne 'Enabled') { throw 'ActiveContextRequired' } }
        if ($kind -ceq 'Account') { $null = Get-LeafProfileAccountProof $evidence.plan $model.Account }
        if ($kind -ceq 'Share') { $null = Get-LeafProfileShareProof $evidence.plan $model.Share }
    }
    $preview = New-LeafAuthenticationPreview $evidence $model.Context $model.Account $model.Share $model.Roles
    $json = ConvertTo-Json -InputObject $preview -Depth 12 -Compress -WarningAction Stop
    if (-not (Test-LeafProfileEqual $preview (ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -DateKind String))) { throw 'PreviewDepthRejected' }
    $Runtime.Gate = 'FrozenInputs'; $null = & $Io.Check $Io.Data
    $Runtime.Gate = 'SaveNewPreview'; $null = & $Io.Save $preview $json $Io.Data
    [pscustomobject]@{ Status = 'PreviewSaved'; Mode = 'Preview'; PreviewSaved = $true; MetadataReadCount = $Runtime.ReadRequests; currentADConfigured = $false; ReadyForApply = $false; ConfigurationMutationRequests = 0; KeysOrCredentialsRetrieved = $false; AuthenticationOwnerHandoffRequired = $true; AzureSideBootstrapAndTemporaryVmApprovalRequired = $true; ExactSyncedPilotGroupProofRequired = $true; ShareRoleAndNtfsReviewRequired = $true }
}

function Test-LeafAuthenticationOffline {
    param($Definition, $Sources, $PublicSources, $Runtime)
    $target = Read-LeafTargetSettings "TARGET_TENANT_ID=00000000-0000-0000-0000-000000000001`nTARGET_SUBSCRIPTION_ID=00000000-0000-0000-0000-000000000002`nTARGET_DNS_ZONE_NAME=example.invalid"
    $group = '/subscriptions/' + $target.TARGET_SUBSCRIPTION_ID + '/resourceGroups/rg-avd-swc-999'; $nonce = 'a' * 32; $digest = 'A' * 64
    $context = @{ definition = $Definition; target = $target; sources = $Sources; envSha256 = $digest; legacySha256 = $digest; legacy = @{ phase = 'SubmissionPending'; unknownOutcomeMustNotReplay = $true; resourceGroupId = $group; storageAccountName = 'stavdprofilesswc998' } }
    $plan = [ordered]@{ schemaVersion = 1; owner = 'avd.profile-storage.cli'; nonce = $nonce; target = [ordered]@{ tenantId = $target.TARGET_TENANT_ID; subscriptionId = $target.TARGET_SUBSCRIPTION_ID }; resourceGroupId = $group; resourceGroupName = 'rg-avd-swc-999'; originalGroup = @{ id = $group }; storageAccountName = 'stavdprofilesswc999'; storageAccountId = $group + '/providers/Microsoft.Storage/storageAccounts/stavdprofilesswc999'; shareId = $group + '/providers/Microsoft.Storage/storageAccounts/stavdprofilesswc999/fileServices/default/shares/profiles'; definition = $Definition; envSha256 = $digest; legacyIntentSha256 = $digest; legacyStorageAccountName = 'stavdprofilesswc998'; sources = $Sources; nativePreflight = @{ nameAvailable = $true; sku = @{ name = 'PremiumV2_LRS'; kind = 'FileStorage'; tier = 'Premium'; locations = @('swedencentral'); restrictions = @() } }; operations = @('StorageAccountCreate', 'FileShareCreate') }
    $account = @{ id = $plan.storageAccountId; name = $plan.storageAccountName; type = 'Microsoft.Storage/storageAccounts'; location = 'swedencentral'; kind = 'FileStorage'; sku = @{ name = 'PremiumV2_LRS'; tier = 'Premium' }; provisioningState = 'Succeeded'; networkRuleSet = @{ defaultAction = 'Deny'; bypass = 'None'; ipRules = @(); virtualNetworkRules = @() }; azureFilesIdentityBasedAuthentication = @{ directoryServiceOptions = 'None'; defaultSharePermission = 'None' }; tags = Copy-LeafProfileValue $Definition.tags }
    foreach ($field in @('publicNetworkAccess', 'allowSharedKeyAccess', 'allowBlobPublicAccess', 'enableHttpsTrafficOnly', 'minimumTlsVersion')) { $account[$field] = $Definition.account[$field] }; $account.tags['operation-id'] = $nonce
    $share = Copy-LeafProfileValue $Definition.share; $share.id = $plan.shareId; $share.type = 'Microsoft.Storage/storageAccounts/fileServices/shares'
    $verified = @{ schemaVersion = 1; owner = $plan.owner; nonce = $nonce; previewSha256 = $digest; accountId = $plan.storageAccountId; shareId = $plan.shareId; sourceSet = $Sources; envSha256 = $digest; legacyIntentSha256 = $digest; originalGroupSha256 = Get-LeafProfileJsonHash $plan.originalGroup; accountReadbackSha256 = Get-LeafProfileJsonHash (Get-LeafProfileAccountProof $plan $account); shareReadbackSha256 = Get-LeafProfileJsonHash (Get-LeafProfileShareProof $plan $share); originalGroupPreserved = $true; legacyIntentPreserved = $true; fullWorkloadAcceptance = $false; nmeLinkPerformed = $false }
    $state = @{ schemaVersion = 1; owner = $plan.owner; nonce = $nonce; previewSha256 = $digest; phase = 'Verified'; accountCallCompleted = $true; accountReadbackSha256 = $verified.accountReadbackSha256; verificationSha256 = Get-LeafProfileJsonHash $verified }
    $inputs = [ordered]@{}; foreach ($path in $inputPaths) { $inputs[$path] = $digest }
    $binding = @{ storageAccountId = $plan.storageAccountId; storageAccountName = $plan.storageAccountName; shareId = $plan.shareId }
    $networkInputs = [ordered]@{}; foreach ($path in @('.env', 'private/avd/profile-storage-cli-preview.json', 'private/avd/profile-storage-cli-state.json', 'private/avd/profile-storage-cli-verification.json', 'private/avd/profile-storage-cli-handoff.json', 'private/avd/desktop-images-g2-plan.json')) { $networkInputs[$path] = $digest }
    $probeInputs = Copy-LeafProfileValue $inputs; $null = $probeInputs.Remove('private/avd/profile-network-probe-completion.json')
    $probeSources = Copy-LeafProfileValue $PublicSources; $null = $probeSources.Remove('avd/Preview-ProfileAuthentication.ps1')
    $networkSources = Copy-LeafProfileValue $probeSources; foreach ($path in @('avd/Test-ProfileNetwork.ps1', 'avd/Test-ProfileNetworkGuest.ps1')) { $null = $networkSources.Remove($path) }; $networkSources.compiler = $digest; $networkSources.atomicWriter = $Sources.journalFunction
    $network = @{ schemaVersion = 1; owner = 'avd.profile-storage.network'; storageOwner = @{ owner = $plan.owner; target = $plan.target }; target = $plan.target; binding = $binding; inputs = $networkInputs; sources = $networkSources }
    $probe = @{ schemaVersion = 1; owner = 'avd.profile-network.probe'; nonce = $nonce; inputs = $probeInputs; sources = $probeSources; networkPreviewSha256 = $digest; targetSha256 = Get-LeafProfileProbeDigest $plan.target; bindingSha256 = Get-LeafProfileProbeDigest $binding; candidateSha256 = $digest; configurationMutationRequests = 0; guestProbeRequestLimit = 1; fullWorkloadAcceptance = $false }
    $result = @{ nonce = $nonce; status = 'Verified'; stage = 'Complete'; reason = 'Passed'; errorType = 'None'; dnsQuerySucceeded = $true; dnsAddressCount = 1; dnsMatchesExpectedPrivateEndpoint = $true; tcp445Attempted = $true; tcp445Reachable = $true; exactMemberAndDomainVerified = $true; port = 445; guestConfigurationWrites = 0; credentialsRetrieved = $false; shareMounted = $false; shareDataReadOrWritten = $false; fullWorkloadAcceptance = $false }
    $completion = @{ schemaVersion = 1; status = 'DefaultDnsAndPrivateTcp445VerifiedFromExistingMember'; freshAttemptId = $nonce; freshPreviewSha256 = $digest; freshStateSha256 = $digest; freshVerificationSha256 = $digest; result = $result; completedRepeat = @{ Mode = 'NoChange'; GuestProbeRequests = 0 }; configurationMutationRequests = 0 }
    foreach ($kind in @('preview', 'state', 'verification')) { $inputs['private/avd/profile-network-probe-' + $nonce + '-' + $kind + '.json'] = $digest }
    $evidence = @{ context = $context; plan = $plan; state = $state; verification = $verified; network = $network; completion = $completion; probe = $probe; probeState = @{ schemaVersion = 1; owner = $probe.owner; nonce = $nonce; phase = 'Complete'; guestProbeRequests = 1; previewSha256 = $digest; verificationSha256 = $digest }; probeVerification = @{ schemaVersion = 1; owner = $probe.owner; nonce = $nonce; previewSha256 = $digest; bindings = $probe; result = $result; nativeVMRunCommandCount = 1; configurationMutationRequests = 0; originalNetworkAndNmeRecordsPreserved = $true; guestSourcePreserved = $true; fullWorkloadAcceptance = $false }; inputs = $inputs; sources = $PublicSources }
    $roles = @($plan.shareId, $group, ('/subscriptions/' + $target.TARGET_SUBSCRIPTION_ID)) | ForEach-Object { @{ id = $_ + '/providers/Microsoft.Authorization/roleAssignments/' + [guid]::NewGuid().ToString(); principalId = '00000000-0000-0000-0000-000000000003'; roleDefinitionId = '/subscriptions/' + $target.TARGET_SUBSCRIPTION_ID + '/providers/Microsoft.Authorization/roleDefinitions/00000000-0000-0000-0000-000000000004'; scope = $_ } }
    $baseline = @{ evidence = $evidence; model = @{ Context = @{ id = $target.TARGET_SUBSCRIPTION_ID; tenantId = $target.TARGET_TENANT_ID; environmentName = 'AzureCloud'; state = 'Enabled' }; Account = $account; Share = $share; Roles = @($roles) }; exists = $false; drift = $false; saved = 0; reads = 0 }
    $checks = 0
    foreach ($case in @('Valid', 'ManagementGroupReview', 'Sources', 'Target', 'AccountOwner', 'AlreadyAD', 'Share', 'RoleShape', 'RoleAncestor', 'MissingReachability', 'FalseReachability', 'WrongReceipt', 'ExistingPreview', 'FrozenDrift')) {
        $fixture = Copy-LeafProfileValue $baseline; $Runtime.ReadRequests = 0
        switch ($case) {
            ManagementGroupReview { $scope = '/providers/Microsoft.Management/managementGroups/fixture'; $fixture.model.Roles[0].scope = $scope; $fixture.model.Roles[0].id = $scope + '/providers/Microsoft.Authorization/roleAssignments/' + [guid]::NewGuid().ToString() }
            Sources { $fixture.evidence.plan.sources.controller = 'B' * 64 }
            Target { $fixture.model.Context.tenantId = $target.TARGET_SUBSCRIPTION_ID }
            AccountOwner { $fixture.model.Account.tags['operation-id'] = 'b' * 32 }
            AlreadyAD { $fixture.model.Account.azureFilesIdentityBasedAuthentication.directoryServiceOptions = 'AD' }
            Share { $fixture.model.Share.id += '-other' }
            RoleShape { $fixture.model.Roles = @{ value = @() } }
            RoleAncestor { $fixture.model.Roles[0].scope += '-other' }
            MissingReachability { $null = $fixture.evidence.completion.result.Remove('tcp445Reachable') }
            FalseReachability { $fixture.evidence.completion.result.dnsMatchesExpectedPrivateEndpoint = $false }
            WrongReceipt { $fixture.evidence.completion.freshVerificationSha256 = 'B' * 64 }
            ExistingPreview { $fixture.exists = $true }
            FrozenDrift { $fixture.drift = $true }
        }
        $io = @{ Data = $fixture; Guard = { param($Data) if ($Data.exists) { throw 'SyntheticExistingPreview' } }; Load = { param($Data) $Data.evidence }; Read = { param($Arguments, $Kind, $Data) if ('--all' -cin $Arguments -or 'create' -cin $Arguments) { throw 'SyntheticReadBoundary' }; $Data.reads++; return ,$Data.model[$Kind] }; Check = { param($Data) if ($Data.drift) { throw 'SyntheticFrozenDrift' } }; Save = { param($Preview, $Json, $Data) if ($Data.exists) { throw 'SyntheticOverwrite' }; $Data.saved++; $Data.exists = $true; $Data.preview = $Preview } }
        $rejected = $false; $Runtime.Gate = $case
        try { $output = Invoke-LeafAuthenticationPreview $io $Runtime } catch { $rejected = $true }
        if ($case -cin @('Valid', 'ManagementGroupReview')) {
            if ($rejected -or $fixture.saved -ne 1 -or $fixture.reads -ne 4 -or -not $output.PreviewSaved -or $output.ReadyForApply -or $fixture.preview.plannedPermission.grantMade -or $fixture.preview.plannedPermission.grantReady -or $fixture.preview.effectivePermissionsEstablished -or $output.ConfigurationMutationRequests -ne 0 -or $output.KeysOrCredentialsRetrieved) { $Runtime.Gate = 'ValidFixture'; throw 'SyntheticLifecycleRejected' }
            if ($case -ceq 'ManagementGroupReview' -and ($fixture.preview.roleMetadataReview.managementGroupAssignmentsRequiringReview -ne 1 -or $fixture.preview.roleMetadataReview.managementGroupAncestryIndependentlyVerified -ne $false -or $fixture.preview.roleMetadataReview.effectivePermissionsEstablished -ne $false)) { throw 'ManagementGroupReviewMustRemainUnverified' }
        } elseif (-not $rejected -or $fixture.saved -ne 0) { $Runtime.Gate = $case; throw 'SyntheticRejectionFailed' }
        $checks++
    }
    $tokens = $null; $errors = $null; $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'avd/Preview-ProfileAuthentication.ps1'), [ref]$tokens, [ref]$errors)
    if ($errors.Count -or $ast.ParamBlock.Parameters.Count -ne 1 -or $ast.ParamBlock.Parameters[0].Name.VariablePath.UserPath -cne 'CheckOnly') { throw 'PreviewOnlyPublicContractRejected' }
    [pscustomobject]@{ Status = 'OfflineChecksPassed'; Mode = 'CheckOnly'; ChecksPassed = ($checks + 1); PrivateInputsRead = $false; NativeCommandsInvoked = 0; ConfigurationMutationRequests = 0; KeysOrCredentialsRetrieved = $false; ReadyForApply = $false }
}

$data = $null
try {
    $sourcePaths = @('avd/Preview-ProfileAuthentication.ps1', 'avd/Test-ProfileNetwork.ps1', 'avd/Test-ProfileNetworkGuest.ps1', 'avd/Deploy-ProfileNetwork.ps1', 'avd/profile-network.bicep', 'avd/profile-dns-link.bicep', 'avd/Deploy-ProfileStorage.ps1', 'avd/profile-storage.json', 'identity/Target.ps1', 'identity/Deploy-PilotCounterpart.ps1', 'nme/Deploy-TaskAutomationBlobNetwork.ps1', 'nme/Deploy-DesktopImages.ps1', 'nme/desktop-images.json')
    $loaded = [ordered]@{}; foreach ($path in $sourcePaths) { $loaded[$path] = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes((Join-Path $root $path)))) }
    $tokens = $null; $errors = $null; $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'avd/Test-ProfileNetwork.ps1'), [ref]$tokens, [ref]$errors)
    $loader = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-LeafProfileProbeFunctions' }, $false))
    if ($errors.Count -or $loader.Count -ne 1) { throw 'PublicLoaderRejected' }; . ([scriptblock]::Create($loader[0].Extent.Text))
    $imports = @(
        @{ path = 'avd/Deploy-ProfileStorage.ps1'; names = @('Get-LeafProfileHash', 'Get-LeafProfileFileHash', 'Get-LeafProfileJsonHash', 'Copy-LeafProfileValue', 'Test-LeafProfileEqual', 'Assert-LeafProfileDefinition', 'Get-LeafProfileWriterSource', 'Get-LeafProfileSources', 'Assert-LeafProfileInputs', 'Assert-LeafProfileBinding', 'Get-LeafProfileSku', 'Assert-LeafProfileContext', 'Get-LeafProfileAccountProof', 'Get-LeafProfileShareProof', 'Assert-LeafProfileState', 'Invoke-LeafProfileProcess', 'Invoke-LeafProfileAzRead', 'Read-LeafProfileTarget') },
        @{ path = 'identity/Target.ps1'; names = @('Read-LeafTargetSettings', 'Read-LeafPrivateTarget') },
        @{ path = 'identity/Deploy-PilotCounterpart.ps1'; names = @('Save-LeafCanaryHostJournal') },
        @{ path = 'avd/Test-ProfileNetwork.ps1'; names = @('Get-LeafProfileProbeJson', 'Get-LeafProfileProbeDigest', 'Assert-LeafProfileProbeKeys', 'Read-LeafProfileProbeDocument', 'Add-LeafProfileProbeFrozenFile', 'Assert-LeafProfileProbeFrozenFiles', 'Read-LeafProfileProbeMarker') }
    )
    foreach ($import in $imports) { . ([scriptblock]::Create(((Get-LeafProfileProbeFunctions (Join-Path $root $import.path) $import.names) -join "`n"))) }
    foreach ($path in $sourcePaths) { if ((Get-LeafProfileFileHash (Join-Path $root $path)) -cne $loaded[$path]) { throw 'PublicSourceChangedDuringLoad' } }
    if ($CheckOnly) { Test-LeafAuthenticationOffline (Read-LeafProfileProbeDocument (Join-Path $root 'avd/profile-storage.json')) (Get-LeafProfileSources $root) $loaded $runtime; return }
    $data = @{ root = $root; sourcePaths = $sourcePaths; loaded = $loaded; frozen = [ordered]@{}; handles = [Collections.Generic.List[IO.FileStream]]::new(); output = 'private/avd/profile-authentication-preview.json'; inputPaths = $inputPaths }
    $io = @{ Data = $data
        Guard = { param($Data) Assert-LeafAuthenticationPrivatePaths $Data }
        Load = { param($Data) Read-LeafAuthenticationInputs $Data }
        Read = { param($Arguments, $Kind, $Data) return ,(Invoke-LeafProfileAzRead $Arguments) }
        Check = { param($Data) Assert-LeafAuthenticationPrivatePaths $Data; Assert-LeafProfileProbeFrozenFiles $Data }
        Save = { param($Preview, $Json, $Data)
            $relative = $Data.output + '.' + [guid]::NewGuid().ToString('N') + '.tmp'; $temporary = Join-Path $Data.root $relative
            $ignored = Invoke-LeafProfileProcess 'git' @('-C', $Data.root, 'check-ignore', '--quiet', '--', $relative)
            if ($ignored.exitCode -ne 0 -or (Get-Item -LiteralPath $temporary -Force -ErrorAction Ignore)) { throw 'PrivateTemporaryPathRejected' }
            Assert-LeafAuthenticationPrivatePaths $Data; Assert-LeafProfileProbeFrozenFiles $Data
            try {
                Save-LeafCanaryHostJournal $Preview $temporary
                if ((Get-LeafProfileFileHash $temporary) -cne (Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($Json)))) { throw 'PreviewDurabilityRejected' }
                [IO.File]::Move($temporary, (Join-Path $Data.root $Data.output), $false)
            } finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
        }
    }
    Invoke-LeafAuthenticationPreview $io $runtime
} catch {
    $reason = if ($_.Exception.Message -cin @('NativeManagementReadFailed', 'OriginalOwnedReadbackChanged', 'CompleteRoleMetadataArrayRequired', 'MetadataShapeRejected', 'RoleGuidRequired', 'ExactShareAncestorMetadataRequired', 'PreviewDepthRejected', 'ExistingPreviewMustNotBeOverwritten')) { $_.Exception.Message } else { 'ReadinessValidationFailed' }
    [pscustomobject]@{ Status = 'Blocked'; Mode = $(if ($CheckOnly) { 'CheckOnly' } else { 'Preview' }); Gate = $runtime.Gate; Reason = $reason; PreviewSaved = $false; MetadataReadCount = $runtime.ReadRequests; ReadyForApply = $false; ConfigurationMutationRequests = 0; KeysOrCredentialsRetrieved = $false }
    throw 'ProfileAuthenticationPreviewStopped'
} finally {
    if ($data) { foreach ($handle in $data.handles) { $handle.Dispose() } }
}