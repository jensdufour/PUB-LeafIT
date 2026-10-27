#requires -Version 7.6
<#
.SYNOPSIS
Verifies the separate post-join profile-storage ownership contract without cloud writes.
.DESCRIPTION
The original resource creator keeps its AD=None contract. This successor accepts only
the completed, source-bound Nerdio computer-account join and its exact metadata delta.
-CheckOnly uses public sources and synthetic metadata, without private inputs or Azure.
No arguments performs four management-plane reads and saves a separate private handoff.
An existing exact Defender storage-scanner rule requires one additional ownership GET;
the rule stays Defender-owned, unchanged, and is not Azure Files malware-scan acceptance.
Repeating that command verifies the same bindings and returns NoChange without a write.
Do not use the original creator to undo AD. Share grants, NTFS, credential maintenance,
user Kerberos/SMB, backup and FSLogix acceptance remain separate stages.
.EXAMPLE
./avd/Test-ProfileAuthentication.ps1 -CheckOnly
.EXAMPLE
./avd/Test-ProfileAuthentication.ps1
#>
[CmdletBinding(PositionalBinding = $false)]
param([switch]$CheckOnly)

$ErrorActionPreference = $WarningPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $InformationPreference = 'SilentlyContinue'
$root = Split-Path $PSScriptRoot -Parent
$runtime = @{ Gate = 'PublicHelpers'; ReadRequests = 0 }
$priorPaths = @('private/avd/profile-clean-retry-preview.json', 'private/avd/profile-clean-retry-approval.json', 'private/avd/profile-clean-retry-state.json', 'private/avd/profile-clean-retry-submission.json', 'private/avd/profile-clean-retry-helper.json', 'private/avd/profile-clean-retry-owner-cleanup-verification.json')
$joinSourcePaths = @('nme/Stage-ProfileAdJoin.mjs', 'nme/Stage-ProfileAdJoinCleanRetry.mjs', 'nme/README.md')
$inputPaths = @('.env', 'private/avd/profile-clean-retry-result.json', 'private/avd/profile-storage-cli-preview.json', 'private/avd/profile-storage-cli-state.json', 'private/avd/profile-storage-cli-verification.json', 'private/avd/profile-storage-state.json') + $priorPaths
$sourcePaths = @('avd/Test-ProfileAuthentication.ps1', 'avd/Deploy-ProfileStorage.ps1', 'avd/profile-storage.json', 'avd/Test-ProfileNetwork.ps1', 'avd/Preview-ProfileAuthentication.ps1', 'identity/Target.ps1', 'identity/Deploy-PilotCounterpart.ps1') + $joinSourcePaths

function Get-LeafJoinedCreatorAccountProof {
    param($Plan, $Account)
    $copy = Copy-LeafProfileValue $Account
    $rules = @($copy.networkRuleSet.resourceAccessRules | Where-Object { $null -ne $_ })
    if ($rules.Count) {
        if ($copy.networkRuleSet.resourceAccessRules -isnot [array] -or $rules.Count -ne 1) { throw 'UnreviewedResourceInstanceRules' }
        Assert-LeafProfileProbeKeys $rules[0] @('resourceId', 'tenantId')
        if ($rules[0].tenantId -ine $Plan.target.tenantId -or $rules[0].resourceId -ine ('/subscriptions/' + $Plan.target.subscriptionId + '/providers/Microsoft.Security/dataScanners/storageDataScanner')) { throw 'ExactExistingDefenderRuleRequired' }
        $copy.networkRuleSet.resourceAccessRules = @()
    }
    Get-LeafProfileAccountProof $Plan $copy
}

function Get-LeafJoinedReadArguments {
    param([string]$Kind, $Plan)
    if ($Kind -ceq 'Defender') {
        return @('rest', '--method', 'get', '--url', ('https://management.azure.com' + $Plan.storageAccountId + '/providers/Microsoft.Security/defenderForStorageSettings/current?api-version=2025-06-01'), '--subscription', $Plan.target.subscriptionId, '--query', '{id:id,type:type,enabled:properties.isEnabled}')
    }
    Get-LeafAuthenticationReadArguments $Kind $Plan
}

function Assert-LeafJoinedProfileEvidence {
    param($Evidence)
    $plan = $Evidence.plan; $verified = $Evidence.verification; $state = $Evidence.state
    $planHash = $Evidence.inputs['private/avd/profile-storage-cli-preview.json']
    foreach ($digest in @($Evidence.inputs.Values) + @($Evidence.sources.Values)) { if ([string]$digest -cnotmatch '^[A-F0-9]{64}$') { throw 'FrozenDigestRejected' } }
    Assert-LeafProfileBinding $plan $Evidence.context $planHash $planHash $plan
    Assert-LeafProfileState $state $plan $planHash
    if ($state.phase -cne 'Verified' -or -not $state.accountCallCompleted -or $state.verificationSha256 -cne (Get-LeafProfileJsonHash $verified) -or $state.accountReadbackSha256 -cne $verified.accountReadbackSha256 -or $verified.owner -cne $plan.owner -or $verified.nonce -cne $plan.nonce -or $verified.previewSha256 -cne $planHash -or $verified.accountId -ine $plan.storageAccountId -or $verified.shareId -ine $plan.shareId -or -not (Test-LeafProfileEqual $verified.sourceSet $Evidence.context.sources)) { throw 'OriginalVerifiedCreatorRequired' }
    $join = $Evidence.join; $preview = $Evidence.preview
    Assert-LeafProfileProbeKeys $join.priorEvidenceSha256 $priorPaths
    Assert-LeafProfileProbeKeys $join.currentSourceSha256 $joinSourcePaths
    foreach ($path in $priorPaths) { if ($join.priorEvidenceSha256[$path] -cne $Evidence.inputs[$path]) { throw 'CompletedJoinEvidenceChanged' } }
    foreach ($path in $joinSourcePaths) { if ($join.currentSourceSha256[$path] -cne $Evidence.sources[$path]) { throw 'CompletedJoinSourceChanged' } }
    if ($join.owner -cne 'nme.profile-ad-join.clean-retry' -or $join.status -cne 'CompletedAndNativeVerified' -or $join.nativeTask.status -cne 'Completed' -or [string]$join.nonce -cnotmatch '^[a-f0-9]{32}$' -or $preview.owner -cne $join.owner -or $preview.nonce -cne $join.nonce -or $preview.scope -cne $join.scope -or -not (Test-LeafProfileEqual $preview.target $plan.target) -or -not (Test-LeafProfileEqual $join.target $plan.target) -or $preview.accountId -ine $plan.storageAccountId -or $join.accountId -ine $plan.storageAccountId -or $preview.shareId -ine $plan.shareId -or $join.shareId -ine $plan.shareId -or $preview.operatorApprovedCleanHelperRetry -isnot [bool] -or -not $preview.operatorApprovedCleanHelperRetry -or ($preview.requestLimit -isnot [int] -and $preview.requestLimit -isnot [long]) -or $preview.requestLimit -ne 1) { throw 'ExactCompletedCleanPreviewRequired' }
    if ((Get-LeafProfileJsonHash (Get-LeafJoinedCreatorAccountProof $plan $preview.baseline.account)) -cne $verified.accountReadbackSha256 -or (Get-LeafProfileJsonHash (Get-LeafProfileShareProof $plan $preview.baseline.share)) -cne $verified.shareReadbackSha256) { throw 'OriginalResourceProofChanged' }
    if (-not (Test-LeafProfileEqual $preview.baseline.share $join.preservation.share) -or -not (Test-LeafProfileEqual @($preview.baseline.roles | Sort-Object id) @($join.preservation.roleAssignments | Sort-Object id))) { throw 'CompletedJoinBaselineChanged' }
}

function Invoke-LeafJoinedProfileVerification {
    param($Io, $Runtime)
    $Runtime.Gate = 'PrivatePaths'; $null = & $Io.Guard $Io.Data
    $Runtime.Gate = 'FrozenEvidence'; $evidence = & $Io.Load $Io.Data
    $Runtime.Gate = 'EvidenceBindings'
    Assert-LeafJoinedProfileEvidence $evidence
    $model = @{}
    $kinds = @('Context', 'Account', 'Share', 'Roles')
    $hasDefenderRule = @($evidence.preview.baseline.account.networkRuleSet.resourceAccessRules | Where-Object { $null -ne $_ }).Count -eq 1
    if ($hasDefenderRule) { $kinds += 'Defender' }
    foreach ($kind in $kinds) {
        $Runtime.Gate = $kind; $Runtime.ReadRequests++
        $model[$kind] = & $Io.Read (Get-LeafJoinedReadArguments $kind $evidence.plan) $kind $Io.Data
        if ($kind -ceq 'Context') {
            Assert-LeafProfileContext $evidence.plan $model.Context
            if ($model.Context.environmentName -cne 'AzureCloud' -or $model.Context.state -cne 'Enabled') { throw 'ActiveTargetContextRequired' }
        }
    }
    $Runtime.Gate = 'JoinedPreservation'
    Assert-LeafJoinedProfile $evidence.plan $evidence.join $evidence.preview.baseline $model.Account $model.Share $model.Roles $evidence.domain $model.Defender
    $binding = [ordered]@{ target = $evidence.plan.target; accountId = $evidence.plan.storageAccountId; shareId = $evidence.plan.shareId; inputs = $evidence.inputs; sources = $evidence.sources; directoryServiceOptions = 'AD'; accountType = 'Computer'; nativeAdProperties = $model.Account.azureFilesIdentityBasedAuthentication.activeDirectoryProperties; computerTypeMetadata = $evidence.join.preservation.reviewedNmeComputerAccountTypeTagAdded
        owners = @{ capacityAndSecurity = 'AzureCLI'; privateEndpointAndDns = 'Bicep'; directoryBootstrapAndComputerTypeMetadata = 'NMe'; protectionResourceInstanceRule = $(if ($hasDefenderRule) { 'MicrosoftDefenderForStorage' } else { 'NotPresent' }); autoscale = 'Off' }; defenderOwnerReadback = $model.Defender; azureFilesMalwareScanAcceptance = $false; originalCreatorRetainsAdNoneContract = $true; configurationMutationRequests = 0; keysOrCredentialsRetrieved = $false; effectivePermissionsEstablished = $false; fullWorkloadAcceptance = $false }
    $receipt = [ordered]@{ schemaVersion = 1; owner = 'avd.profile-authentication.handoff'; status = 'Verified'; verifiedUtc = [DateTimeOffset]::UtcNow.ToString('o'); binding = $binding }
    $json = ConvertTo-Json -InputObject $receipt -Depth 12 -Compress -WarningAction Stop
    if (-not (Test-LeafProfileEqual $receipt (ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -DateKind String))) { throw 'HandoffDepthRejected' }
    $Runtime.Gate = 'FrozenReadback'; $null = & $Io.Check $Io.Data
    $writes = 0
    if ($null -ne $evidence.existing) {
        Assert-LeafProfileProbeKeys $evidence.existing @('schemaVersion', 'owner', 'status', 'verifiedUtc', 'binding')
        if ($evidence.existing.schemaVersion -ne 1 -or $evidence.existing.owner -cne $receipt.owner -or $evidence.existing.status -cne 'Verified' -or -not (Test-LeafProfileEqual $evidence.existing.binding $binding)) { throw 'ExistingHandoffChanged' }
    } else {
        $Runtime.Gate = 'SaveNewHandoff'; $null = & $Io.Save $receipt $json $Io.Data; $writes = 1
    }
    [pscustomobject]@{ Status = 'Verified'; Mode = $(if ($writes) { 'HandoffRecorded' } else { 'NoChange' }); MetadataReadCount = $Runtime.ReadRequests; PrivateEvidenceWrites = $writes; ConfigurationMutationRequests = 0; AdComputerIdentityVerified = $true; OriginalCapacitySecurityShareAndRolesPreserved = $true; ExistingDefenderRulePreserved = $hasDefenderRule; OriginalCreatorUnchanged = $true; ShareAndNtfsReviewReady = $true; EffectivePermissionsEstablished = $false; KeysOrCredentialsRetrieved = $false; FullWorkloadAcceptance = $false }
}

function Assert-LeafJoinedProfilePaths {
    param($Data)
    foreach ($relative in @('.env', 'private/', 'private/avd/', $Data.output, ($Data.output + '.placeholder.tmp')) + $inputPaths) {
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
    if ($tracked.exitCode -ne 0 -or -not [string]::IsNullOrWhiteSpace($tracked.stdout)) { throw 'PrivateInputTrackedOrUnknown' }
}

function Read-LeafJoinedProfileEvidence {
    param($Data)
    foreach ($path in $sourcePaths + $inputPaths) { Add-LeafProfileProbeFrozenFile $Data $path }
    foreach ($path in $sourcePaths) { if ($Data.loaded[$path] -cne $Data.frozen[$path]) { throw 'PublicSourceChangedDuringLoad' } }
    $target = Read-LeafProfileTarget $Data.root
    $domainEntries = @(foreach ($line in [IO.File]::ReadAllLines((Join-Path $Data.root '.env'))) {
        $entry = [regex]::Match($line, '^\s*TARGET_AD_DOMAIN_NAME\s*=\s*(?<value>.*)$')
        if ($entry.Success) { $entry.Groups['value'].Value.Trim().Trim([char]34, [char]39) }
    })
    if ($domainEntries.Count -ne 1 -or $domainEntries[0] -cnotmatch '^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$') { throw 'OnePrivateAdDomainRequired' }
    $evidence = @{ domain = $domainEntries[0]; inputs = [ordered]@{}; sources = [ordered]@{}; existing = $null }
    foreach ($path in $inputPaths) { $evidence.inputs[$path] = $Data.frozen[$path] }
    foreach ($path in $sourcePaths) { $evidence.sources[$path] = $Data.frozen[$path] }
    foreach ($entry in @{ plan = 'profile-storage-cli-preview'; state = 'profile-storage-cli-state'; verification = 'profile-storage-cli-verification'; join = 'profile-clean-retry-result'; preview = 'profile-clean-retry-preview' }.GetEnumerator()) { $evidence[$entry.Key] = Read-LeafProfileProbeDocument (Join-Path $Data.root ('private/avd/' + $entry.Value + '.json')) }
    $evidence.context = @{ target = $target; envSha256 = $Data.frozen['.env']; sources = Get-LeafProfileSources $Data.root; definition = Read-LeafProfileProbeDocument (Join-Path $Data.root 'avd/profile-storage.json'); legacy = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/avd/profile-storage-state.json'); legacySha256 = $Data.frozen['private/avd/profile-storage-state.json'] }
    if (Get-Item -LiteralPath (Join-Path $Data.root $Data.output) -Force -ErrorAction Ignore) { Add-LeafProfileProbeFrozenFile $Data $Data.output; $evidence.existing = Read-LeafProfileProbeDocument (Join-Path $Data.root $Data.output) }
    return $evidence
}

function Assert-LeafJoinedProfile {
    param($Plan, $Join, $Before, $Account, $Share, $Roles, [string]$Domain, $Defender)
    Assert-LeafProfileDefinition $Plan.definition
    if ($Join.schemaVersion -ne 1 -or $Join.owner -cne 'nme.profile-ad-join.clean-retry' -or $Join.scope -cne 'OneCleanHelperAdJoinAfterKnownTerminalBootstrapFailure' -or $Join.status -cne 'CompletedAndNativeVerified' -or $Join.nativeTask.status -cne 'Completed' -or -not (Test-LeafProfileEqual $Join.target $Plan.target) -or $Join.accountId -ine $Plan.storageAccountId -or $Join.shareId -ine $Plan.shareId) { throw 'CompletedExactJoinRequired' }
    foreach ($value in @($Join.authentication.expectedDomainMatches, $Join.cleanup.nativeArtifactAbsenceVerified, $Join.preservation.protectedAccountExceptReviewedAdMetadataPreserved, $Join.preservation.allOriginalCliTagsPreserved, $Join.preservation.shareExactMetadataPreserved, $Join.preservation.roleAssignmentsPreserved)) {
        if ($value -isnot [bool] -or -not $value) { throw 'CompletedJoinPreservationRequired' }
    }
    if ($Join.acceptance.fullWorkloadAcceptance -isnot [bool] -or $Join.acceptance.fullWorkloadAcceptance -or $Join.cleanup.remainingArtifacts -isnot [array] -or $Join.cleanup.remainingArtifacts.Count) { throw 'JoinAcceptanceBoundaryRejected' }
    $delta = $Join.preservation.reviewedNmeComputerAccountTypeTagAdded
    if ($delta -isnot [Collections.IDictionary] -or $delta.Count -ne 1) { throw 'ExactComputerTypeTagRequired' }
    $tagName = [string]@($delta.Keys)[0]
    if ($tagName -cnotmatch '^NMW_.*AD.*' -or $tagName -notmatch 'ACCOUNT.?TYPE|OBJECT.?TYPE|JOIN.?TYPE' -or $tagName -match 'PASSWORD|SECRET|TOKEN|CREDENTIAL|EXCEPTION|BYPASS|OVERRIDE|PERMIT' -or $delta[$tagName] -cnotin @('Computer', 'ComputerAccount', 'Computer Account') -or $Before.account.tags.Contains($tagName) -or $Account.tags[$tagName] -cne $delta[$tagName]) { throw 'ComputerTypeTagBindingRejected' }
    $directory = $Account.azureFilesIdentityBasedAuthentication
    $ad = $directory.activeDirectoryProperties
    Assert-LeafProfileProbeKeys $ad @('accountType', 'azureStorageSid', 'domainGuid', 'domainName', 'domainSid', 'forestName', 'netBiosDomainName', 'samAccountName')
    $domainGuid = [guid]::Empty
    if ($directory.directoryServiceOptions -cne 'AD' -or $directory.defaultSharePermission -cne 'None' -or $ad.accountType -cne 'Computer' -or $ad.domainName -ine $Domain -or -not [guid]::TryParse([string]$ad.domainGuid, [ref]$domainGuid) -or $domainGuid -eq [guid]::Empty -or [string]$ad.domainSid -cnotmatch '^S-1-5-21-\d+-\d+-\d+$' -or [string]$ad.azureStorageSid -cnotmatch ('^' + [regex]::Escape([string]$ad.domainSid) + '-\d+$') -or -not $ad.samAccountName -or -not $ad.forestName -or -not $ad.netBiosDomainName -or -not (Test-LeafProfileEqual $ad $Join.authentication.nativeProperties)) { throw 'ExpectedJoinedComputerIdentityRequired' }
    $beforeAuth = Copy-LeafProfileValue $Before.account.azureFilesIdentityBasedAuthentication
    $afterAuth = Copy-LeafProfileValue $directory
    foreach ($field in @('directoryServiceOptions', 'activeDirectoryProperties')) { [void]$beforeAuth.Remove($field); [void]$afterAuth.Remove($field) }
    if (-not (Test-LeafProfileEqual $beforeAuth $afterAuth)) { throw 'UnapprovedAuthenticationMetadataChanged' }
    $beforeAccount = Copy-LeafProfileValue $Before.account
    $afterAccount = Copy-LeafProfileValue $Account
    $afterAccount.azureFilesIdentityBasedAuthentication = Copy-LeafProfileValue $Before.account.azureFilesIdentityBasedAuthentication
    [void]$afterAccount.tags.Remove($tagName)
    $null = Get-LeafJoinedCreatorAccountProof $Plan $afterAccount
    if (@($Before.account.networkRuleSet.resourceAccessRules | Where-Object { $null -ne $_ }).Count) {
        Assert-LeafProfileProbeKeys $Defender @('id', 'type', 'enabled')
        if ($Defender.id -ine ($Plan.storageAccountId + '/providers/Microsoft.Security/defenderForStorageSettings/current') -or $Defender.type -ine 'Microsoft.Security/defenderForStorageSettings' -or $Defender.enabled -isnot [bool] -or -not $Defender.enabled) { throw 'ExistingDefenderOwnerNotVerified' }
    }
    $null = Get-LeafProfileShareProof $Plan $Share
    foreach ($field in @('etag', 'provisioningState')) { [void]$beforeAccount.Remove($field); [void]$afterAccount.Remove($field) }
    if (-not (Test-LeafProfileEqual $beforeAccount $afterAccount)) { throw 'ProtectedStorageAccountChanged' }
    if (-not (Test-LeafProfileEqual $Before.share $Share)) { throw 'ProtectedShareChanged' }
    if ($Roles -isnot [array] -or $Before.roles -isnot [array] -or -not (Test-LeafProfileEqual @($Before.roles | Sort-Object id) @($Roles | Sort-Object id))) { throw 'ProtectedRoleAssignmentsChanged' }
}

function New-LeafJoinedProfileFixture {
    $definition = Read-LeafProfileProbeDocument (Join-Path $root 'avd/profile-storage.json')
    $group = '/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-avd-swc-999'
    $plan = @{ definition = $definition; nonce = 'a' * 32; storageAccountName = 'stavdprofilesswc999'; storageAccountId = $group + '/providers/Microsoft.Storage/storageAccounts/stavdprofilesswc999'; target = @{ tenantId = '00000000-0000-0000-0000-000000000001'; subscriptionId = '00000000-0000-0000-0000-000000000002' } }
    $plan.shareId = $plan.storageAccountId + '/fileServices/default/shares/profiles'
    $account = @{ id = $plan.storageAccountId; name = $plan.storageAccountName; type = 'Microsoft.Storage/storageAccounts'; location = 'swedencentral'; kind = 'FileStorage'; sku = @{ name = 'PremiumV2_LRS'; tier = 'Premium' }; provisioningState = 'Succeeded'; networkRuleSet = @{ defaultAction = 'Deny'; bypass = 'None'; ipRules = @(); virtualNetworkRules = @() }; azureFilesIdentityBasedAuthentication = @{ directoryServiceOptions = 'None'; defaultSharePermission = 'None' }; tags = Copy-LeafProfileValue $definition.tags }
    foreach ($field in @('publicNetworkAccess', 'allowSharedKeyAccess', 'allowBlobPublicAccess', 'enableHttpsTrafficOnly', 'minimumTlsVersion')) { $account[$field] = $definition.account[$field] }
    $account.tags['operation-id'] = $plan.nonce
    $share = Copy-LeafProfileValue $definition.share
    $share.id = $plan.shareId; $share.type = 'Microsoft.Storage/storageAccounts/fileServices/shares'
    $before = @{ account = Copy-LeafProfileValue $account; share = Copy-LeafProfileValue $share; roles = @() }
    $ad = @{ accountType = 'Computer'; azureStorageSid = 'S-1-5-21-1-2-3-1000'; domainGuid = '00000000-0000-0000-0000-000000000003'; domainName = 'ad.example.invalid'; domainSid = 'S-1-5-21-1-2-3'; forestName = 'ad.example.invalid'; netBiosDomainName = 'EXAMPLE'; samAccountName = 'profilefixture$' }
    $account.azureFilesIdentityBasedAuthentication = @{ directoryServiceOptions = 'AD'; defaultSharePermission = 'None'; activeDirectoryProperties = Copy-LeafProfileValue $ad }
    $account.tags['NMW_AD_ACCOUNT_TYPE'] = 'ComputerAccount'
    $join = @{ schemaVersion = 1; owner = 'nme.profile-ad-join.clean-retry'; scope = 'OneCleanHelperAdJoinAfterKnownTerminalBootstrapFailure'; status = 'CompletedAndNativeVerified'; nativeTask = @{ status = 'Completed' }; target = $plan.target; accountId = $plan.storageAccountId; shareId = $plan.shareId; authentication = @{ expectedDomainMatches = $true; nativeProperties = $ad }; cleanup = @{ nativeArtifactAbsenceVerified = $true; remainingArtifacts = @() }; preservation = @{ protectedAccountExceptReviewedAdMetadataPreserved = $true; allOriginalCliTagsPreserved = $true; shareExactMetadataPreserved = $true; roleAssignmentsPreserved = $true; reviewedNmeComputerAccountTypeTagAdded = @{ NMW_AD_ACCOUNT_TYPE = 'ComputerAccount' }; share = Copy-LeafProfileValue $share; roleAssignments = @() }; acceptance = @{ fullWorkloadAcceptance = $false } }
    $baseline = @{ plan = $plan; join = $join; before = $before; account = $account; share = $share; roles = @(); domain = 'ad.example.invalid'; defender = @{ id = $plan.storageAccountId + '/providers/Microsoft.Security/defenderForStorageSettings/current'; type = 'Microsoft.Security/defenderForStorageSettings'; enabled = $true } }
    return $baseline
}

function Test-LeafJoinedProfileOffline {
    $baseline = New-LeafJoinedProfileFixture
    $checks = 0
    foreach ($case in @('Valid', 'ValidDefender', 'DisabledDefender', 'WrongDefender', 'UnknownResourceRule', 'WrongRuleTenant', 'ExtraResourceRule', 'FailedTask', 'WrongTarget', 'FalsePreservation', 'StringPreservation', 'FullAcceptance', 'HelperRemains', 'AdDisabled', 'WrongDomain', 'WrongSid', 'IdentityChanged', 'DefaultPermission', 'SharedKey', 'PublicAccess', 'Network', 'OriginalTag', 'ExtraTag', 'JoinTag', 'ExtraAuthMetadata', 'ShareCapacity', 'ShareMetadata', 'Roles', 'RoleShape')) {
        $fixture = Copy-LeafProfileValue $baseline
        if ($case -cin @('ValidDefender', 'DisabledDefender', 'WrongDefender', 'UnknownResourceRule', 'WrongRuleTenant', 'ExtraResourceRule')) {
            $rules = @(@{ resourceId = '/subscriptions/' + $fixture.plan.target.subscriptionId + '/providers/Microsoft.Security/dataScanners/storageDataScanner'; tenantId = $fixture.plan.target.tenantId })
            if ($case -ceq 'UnknownResourceRule') { $rules[0].resourceId += '-other' }
            if ($case -ceq 'WrongRuleTenant') { $rules[0].tenantId = $fixture.plan.target.subscriptionId }
            if ($case -ceq 'ExtraResourceRule') { $rules += Copy-LeafProfileValue $rules[0] }
            $fixture.before.account.networkRuleSet.resourceAccessRules = Copy-LeafProfileValue $rules
            $fixture.account.networkRuleSet.resourceAccessRules = Copy-LeafProfileValue $rules
        }
        switch ($case) {
            DisabledDefender { $fixture.defender.enabled = $false }
            WrongDefender { $fixture.defender.id += '-other' }
            FailedTask { $fixture.join.nativeTask.status = 'Failed' }
            WrongTarget { $fixture.join.target.subscriptionId = $fixture.plan.target.tenantId }
            FalsePreservation { $fixture.join.preservation.roleAssignmentsPreserved = $false }
            StringPreservation { $fixture.join.cleanup.nativeArtifactAbsenceVerified = 'true' }
            FullAcceptance { $fixture.join.acceptance.fullWorkloadAcceptance = $true }
            HelperRemains { $fixture.join.cleanup.remainingArtifacts = @('fixture') }
            AdDisabled { $fixture.account.azureFilesIdentityBasedAuthentication.directoryServiceOptions = 'None' }
            WrongDomain { $fixture.domain = 'other.example.invalid' }
            WrongSid { $fixture.account.azureFilesIdentityBasedAuthentication.activeDirectoryProperties.azureStorageSid = 'S-1-5-21-4-5-6-1000' }
            IdentityChanged { $fixture.account.azureFilesIdentityBasedAuthentication.activeDirectoryProperties.samAccountName = 'otherfixture$' }
            DefaultPermission { $fixture.account.azureFilesIdentityBasedAuthentication.defaultSharePermission = 'StorageFileDataSmbShareContributor' }
            SharedKey { $fixture.account.allowSharedKeyAccess = $true }
            PublicAccess { $fixture.account.publicNetworkAccess = 'Enabled' }
            Network { $fixture.account.networkRuleSet.defaultAction = 'Allow' }
            OriginalTag { $fixture.account.tags['managed-by'] = 'other' }
            ExtraTag { $fixture.account.tags['unreviewed'] = 'fixture' }
            JoinTag { $fixture.account.tags['NMW_AD_ACCOUNT_TYPE'] = 'UserAccount' }
            ExtraAuthMetadata { $fixture.account.azureFilesIdentityBasedAuthentication.unreviewed = 'fixture' }
            ShareCapacity { $fixture.share.shareQuota++ }
            ShareMetadata { $fixture.share.metadata = @{ unreviewed = 'fixture' } }
            Roles { $fixture.roles = @(@{ id = 'unreviewed' }) }
            RoleShape { $fixture.roles = @{ value = @() } }
        }
        $rejected = $false
        try { Assert-LeafJoinedProfile $fixture.plan $fixture.join $fixture.before $fixture.account $fixture.share $fixture.roles $fixture.domain $fixture.defender } catch { $rejected = $true }
        if (($case -cin @('Valid', 'ValidDefender')) -eq $rejected) { $runtime.Gate = $case; throw 'PostJoinFixtureRejected' }
        $checks++
    }
    $fixture = New-LeafJoinedProfileFixture
    $digest = 'A' * 64
    $sources = Get-LeafProfileSources $root
    $plan = $fixture.plan
    $plan.schemaVersion = 1; $plan.owner = 'avd.profile-storage.cli'; $plan.resourceGroupId = $plan.storageAccountId.Split('/providers/')[0]; $plan.resourceGroupName = 'rg-avd-swc-999'; $plan.originalGroup = @{ id = $plan.resourceGroupId }; $plan.envSha256 = $digest; $plan.legacyIntentSha256 = $digest; $plan.legacyStorageAccountName = 'stavdprofilesswc998'; $plan.sources = $sources; $plan.nativePreflight = @{ nameAvailable = $true; sku = @{ name = 'PremiumV2_LRS'; kind = 'FileStorage'; tier = 'Premium'; locations = @('swedencentral'); restrictions = @() } }; $plan.operations = @('StorageAccountCreate', 'FileShareCreate')
    $verification = @{ schemaVersion = 1; owner = $plan.owner; nonce = $plan.nonce; previewSha256 = $digest; accountId = $plan.storageAccountId; shareId = $plan.shareId; sourceSet = $sources; accountReadbackSha256 = Get-LeafProfileJsonHash (Get-LeafProfileAccountProof $plan $fixture.before.account); shareReadbackSha256 = Get-LeafProfileJsonHash (Get-LeafProfileShareProof $plan $fixture.share) }
    $evidence = @{ plan = $plan; state = @{ schemaVersion = 1; owner = $plan.owner; nonce = $plan.nonce; phase = 'Verified'; accountCallCompleted = $true; previewSha256 = $digest; verificationSha256 = Get-LeafProfileJsonHash $verification; accountReadbackSha256 = $verification.accountReadbackSha256 }; verification = $verification; join = $fixture.join; domain = $fixture.domain; existing = $null; inputs = [ordered]@{}; sources = [ordered]@{}; context = @{ target = @{ TARGET_TENANT_ID = $plan.target.tenantId; TARGET_SUBSCRIPTION_ID = $plan.target.subscriptionId }; definition = $plan.definition; envSha256 = $digest; legacySha256 = $digest; sources = $sources; legacy = @{ phase = 'SubmissionPending'; unknownOutcomeMustNotReplay = $true; resourceGroupId = $plan.resourceGroupId; storageAccountName = 'stavdprofilesswc998' } } }
    foreach ($path in $inputPaths) { $evidence.inputs[$path] = $digest }
    foreach ($path in $sourcePaths) { $evidence.sources[$path] = Get-LeafProfileFileHash (Join-Path $root $path) }
    $evidence.join.nonce = 'b' * 32
    $evidence.join.priorEvidenceSha256 = [ordered]@{}; foreach ($path in $priorPaths) { $evidence.join.priorEvidenceSha256[$path] = $digest }
    $evidence.join.currentSourceSha256 = [ordered]@{}; foreach ($path in $joinSourcePaths) { $evidence.join.currentSourceSha256[$path] = $evidence.sources[$path] }
    $evidence.preview = @{ owner = $evidence.join.owner; nonce = $evidence.join.nonce; scope = $evidence.join.scope; target = $plan.target; accountId = $plan.storageAccountId; shareId = $plan.shareId; operatorApprovedCleanHelperRetry = $true; requestLimit = 1; baseline = $fixture.before }
    $baseData = @{ evidence = $evidence; model = @{ Context = @{ tenantId = $plan.target.tenantId; id = $plan.target.subscriptionId; state = 'Enabled'; environmentName = 'AzureCloud' }; Account = $fixture.account; Share = $fixture.share; Roles = @(); Defender = $fixture.defender }; reads = 0; saves = 0; changed = $false }
    $recorded = $null; $defenderRecorded = $null
    foreach ($case in @('Record', 'Repeat', 'DefenderRecord', 'DefenderRepeat', 'DefenderDisabled', 'DefenderUnknownRule', 'ChangedEvidence', 'ChangedJoinSource', 'WrongNonce', 'UnfinishedCreator', 'WrongContext', 'WrongCloud', 'FrozenChange', 'ExistingBinding', 'ExistingStatus')) {
        $data = Copy-LeafProfileValue $baseData
        if ($case -cin @('Repeat', 'ExistingBinding', 'ExistingStatus')) { $data.evidence.existing = Copy-LeafProfileValue $recorded }
        if ($case -cin @('DefenderRecord', 'DefenderRepeat', 'DefenderDisabled', 'DefenderUnknownRule')) {
            $rules = @(@{ resourceId = '/subscriptions/' + $plan.target.subscriptionId + '/providers/Microsoft.Security/dataScanners/storageDataScanner'; tenantId = $plan.target.tenantId })
            if ($case -ceq 'DefenderUnknownRule') { $rules[0].resourceId += '-other' }
            $data.evidence.preview.baseline.account.networkRuleSet.resourceAccessRules = Copy-LeafProfileValue $rules
            $data.model.Account.networkRuleSet.resourceAccessRules = Copy-LeafProfileValue $rules
            if ($case -ceq 'DefenderDisabled') { $data.model.Defender.enabled = $false }
            if ($case -ceq 'DefenderRepeat') { $data.evidence.existing = Copy-LeafProfileValue $defenderRecorded }
        }
        switch ($case) {
            ChangedEvidence { $data.evidence.inputs[$priorPaths[0]] = 'B' * 64 }
            ChangedJoinSource { $data.evidence.sources[$joinSourcePaths[0]] = 'B' * 64 }
            WrongNonce { $data.evidence.preview.nonce = 'c' * 32 }
            UnfinishedCreator { $data.evidence.state.phase = 'ShareSubmissionPending' }
            WrongContext { $data.model.Context.tenantId = $plan.target.subscriptionId }
            WrongCloud { $data.model.Context.environmentName = 'OtherCloud' }
            FrozenChange { $data.changed = $true }
            ExistingBinding { $data.evidence.existing.binding.accountType = 'User' }
            ExistingStatus { $data.evidence.existing.status = 'Pending' }
        }
        $io = @{ Data = $data; Guard = { param($Data) }; Load = { param($Data) $Data.evidence }; Read = { param($Arguments, $Kind, $Data) if ($Kind -ceq 'Defender') { if (-not (Test-LeafProfileEqual $Arguments (Get-LeafJoinedReadArguments 'Defender' $Data.evidence.plan))) { throw 'DefenderGetBoundaryRejected' } } elseif ($Arguments[0] -cnotin @('account', 'storage', 'role') -or @($Arguments | Where-Object { $_ -cin @('create', 'update', 'delete', 'keys', 'generate-sas', 'rest') }).Count) { throw 'ReadOnlyBoundaryRejected' }; $Data.reads++; return ,$Data.model[$Kind] }; Check = { param($Data) if ($Data.changed) { throw 'SyntheticFrozenChange' } }; Save = { param($Receipt, $Json, $Data) $Data.saves++; $Data.receipt = Copy-LeafProfileValue $Receipt } }
        $runtime.ReadRequests = 0; $rejected = $false
        try { $output = Invoke-LeafJoinedProfileVerification $io $runtime } catch { $rejected = $true }
        if ($case -cin @('Record', 'Repeat', 'DefenderRecord', 'DefenderRepeat')) {
            $isRecord = $case -cin @('Record', 'DefenderRecord')
            $expectedReads = if ($case -cin @('DefenderRecord', 'DefenderRepeat')) { 5 } else { 4 }
            if ($rejected -or $data.reads -ne $expectedReads -or $output.ConfigurationMutationRequests -ne 0 -or $output.KeysOrCredentialsRetrieved -or $output.FullWorkloadAcceptance -or $data.saves -ne $(if ($isRecord) { 1 } else { 0 }) -or (-not $isRecord -and $output.Mode -cne 'NoChange')) { $runtime.Gate = $case; throw 'ReadOnlyLifecycleFixtureRejected' }
            if ($case -ceq 'Record') { $recorded = $data.receipt }
            if ($case -ceq 'DefenderRecord') { $defenderRecorded = $data.receipt }
        } elseif (-not $rejected -or $data.saves) { $runtime.Gate = $case; throw 'ReadOnlyRejectionFixtureFailed' }
        $checks++
    }
    [pscustomobject]@{ Status = 'OfflineChecksPassed'; ChecksPassed = $checks; PrivateInputsRead = $false; NativeCommandsInvoked = 0; ConfigurationMutationRequests = 0; KeysOrCredentialsRetrieved = $false }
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
        @{ path = 'avd/Deploy-ProfileStorage.ps1'; names = @('Get-LeafProfileHash', 'Get-LeafProfileFileHash', 'Get-LeafProfileJsonHash', 'Copy-LeafProfileValue', 'Test-LeafProfileEqual', 'Assert-LeafProfileDefinition', 'Get-LeafProfileWriterSource', 'Get-LeafProfileSources', 'Assert-LeafProfileInputs', 'Assert-LeafProfileBinding', 'Assert-LeafProfileContext', 'Get-LeafProfileSku', 'Get-LeafProfileAccountProof', 'Get-LeafProfileShareProof', 'Assert-LeafProfileState', 'Invoke-LeafProfileProcess', 'Invoke-LeafProfileAzRead', 'Read-LeafProfileTarget') },
        @{ path = 'identity/Target.ps1'; names = @('Read-LeafTargetSettings', 'Read-LeafPrivateTarget') },
        @{ path = 'identity/Deploy-PilotCounterpart.ps1'; names = @('Save-LeafCanaryHostJournal') },
        @{ path = 'avd/Preview-ProfileAuthentication.ps1'; names = @('Get-LeafAuthenticationReadArguments') },
        @{ path = 'avd/Test-ProfileNetwork.ps1'; names = @('Assert-LeafProfileProbeKeys', 'Read-LeafProfileProbeDocument', 'Add-LeafProfileProbeFrozenFile', 'Assert-LeafProfileProbeFrozenFiles') }
    )) { . ([scriptblock]::Create(((Get-LeafProfileProbeFunctions (Join-Path $root $import.path) $import.names) -join "`n"))) }
    foreach ($path in $sourcePaths) { if ((Get-LeafProfileFileHash (Join-Path $root $path)) -cne $loaded[$path]) { throw 'LoadedPublicSourceChanged' } }
    if ($CheckOnly) { Test-LeafJoinedProfileOffline; return }
    $data = @{ root = $root; loaded = $loaded; frozen = [ordered]@{}; handles = [Collections.Generic.List[IO.FileStream]]::new(); output = 'private/avd/profile-authentication-handoff.json' }
    $io = @{ Data = $data
        Guard = { param($Data) Assert-LeafJoinedProfilePaths $Data }
        Load = { param($Data) Read-LeafJoinedProfileEvidence $Data }
        Read = { param($Arguments, $Kind, $Data) return ,(Invoke-LeafProfileAzRead $Arguments) }
        Check = { param($Data) Assert-LeafJoinedProfilePaths $Data; Assert-LeafProfileProbeFrozenFiles $Data }
        Save = { param($Receipt, $Json, $Data)
            $relative = $Data.output + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
            $temporary = Join-Path $Data.root $relative
            $ignored = Invoke-LeafProfileProcess 'git' @('-C', $Data.root, 'check-ignore', '--quiet', '--', $relative)
            if ($ignored.exitCode -ne 0 -or (Get-Item -LiteralPath $temporary -Force -ErrorAction Ignore)) { throw 'PrivateTemporaryPathRejected' }
            Assert-LeafJoinedProfilePaths $Data; Assert-LeafProfileProbeFrozenFiles $Data
            try {
                Save-LeafCanaryHostJournal $Receipt $temporary
                if ((Get-LeafProfileFileHash $temporary) -cne (Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($Json)))) { throw 'HandoffDurabilityRejected' }
                [IO.File]::Move($temporary, (Join-Path $Data.root $Data.output), $false)
            } finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
        }
    }
    Invoke-LeafJoinedProfileVerification $io $runtime
} catch {
    $knownReasons = @('FrozenDigestRejected', 'PreviewSourcesOrInputsChanged', 'PreviewTargetChanged', 'OwnerReceiptRejected', 'CompletedReceiptRejected', 'OriginalVerifiedCreatorRequired', 'CompletedJoinEvidenceChanged', 'CompletedJoinSourceChanged', 'ExactCompletedCleanPreviewRequired', 'OriginalResourceProofChanged', 'CompletedJoinBaselineChanged', 'CurrentCliTargetMismatch', 'ActiveTargetContextRequired', 'CompletedExactJoinRequired', 'CompletedJoinPreservationRequired', 'JoinAcceptanceBoundaryRejected', 'ExactComputerTypeTagRequired', 'ComputerTypeTagBindingRejected', 'ExpectedJoinedComputerIdentityRequired', 'UnapprovedAuthenticationMetadataChanged', 'ProtectedStorageAccountChanged', 'ProtectedShareChanged', 'ProtectedRoleAssignmentsChanged', 'UnreviewedResourceInstanceRules', 'ExactExistingDefenderRuleRequired', 'ExistingDefenderOwnerNotVerified', 'AccountIdentityOrSkuRejected', 'AccountSecurityRejected', 'AccountNetworkRejected', 'AccountDirectoryRejected', 'AccountOwnershipRejected', 'AccountNonceRejected', 'MetadataShapeRejected', 'FrozenDiagnosticInputChanged', 'ExistingHandoffChanged', 'NativeManagementReadFailed')
    $reason = if ($_.Exception.Message -cin $knownReasons) { $_.Exception.Message } else { 'EvidenceOrReadValidationFailed' }
    $publicFrames = @([regex]::Matches([string]$_.ScriptStackTrace, 'at (?<function>(?:Assert|Read|Invoke|Get|Add)-Leaf[A-Za-z0-9-]+),[^\r\n]*?: line (?<line>\d+)') | ForEach-Object { @{ Function = $_.Groups['function'].Value; Line = [int]$_.Groups['line'].Value } })
    [pscustomobject]@{ Status = 'Blocked'; Gate = $runtime.Gate; Reason = $reason; ErrorType = $_.Exception.GetType().FullName; PublicFrames = $publicFrames; MetadataReadCount = $runtime.ReadRequests; ConfigurationMutationRequests = 0; KeysOrCredentialsRetrieved = $false }
    throw 'ProfileAuthenticationHandoffStopped'
} finally {
    if ($data -and $data.handles) { foreach ($handle in $data.handles) { $handle.Dispose() } }
}