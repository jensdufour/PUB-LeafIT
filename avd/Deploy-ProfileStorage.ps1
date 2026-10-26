#requires -Version 7.6
<#
.SYNOPSIS
Creates only a separately named, private-network-only Premium Azure Files account and share.
.DESCRIPTION
Preview requires -StorageAccountName. Initial creation requires -Apply -OperatorApproved
-PreviewSha256 with the hash of the saved preview bytes. -Verify reads and records only.
-CheckOnly uses synthetic in-memory callbacks without private inputs or native commands.
AccountSubmissionPending, AccountVerified and ShareSubmissionPending never resume Apply.
Only complete owned readback can reconcile them through Verify. No rollback is attempted.
-RecoverRejectedShare requires the original preview/rejection hashes, -OperatorApproved,
frozen originals and an exact repaired-source review; it permits one corrected Share only.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$StorageAccountName,
    [switch]$Apply,
    [switch]$OperatorApproved,
    [string]$PreviewSha256,
    [switch]$Verify,
    [switch]$CheckOnly,
    [switch]$RecoverRejectedShare,
    [string]$RejectionSha256
)

$ErrorActionPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = 'SilentlyContinue'
$root = Split-Path $PSScriptRoot -Parent
$runtime = @{ Phase = 'NotStarted'; MutationRequests = 0; IntentRecorded = $false; FailedCheck = '' }

function Get-LeafProfileHash {
    param([byte[]]$Bytes)
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes))
}

function Get-LeafProfileFileHash {
    param([string]$Path)
    Get-LeafProfileHash ([IO.File]::ReadAllBytes($Path))
}

function Get-LeafProfileJsonHash {
    param($Value)
    Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Value -Depth 24 -Compress)))
}

function Copy-LeafProfileValue {
    param($Value)
    return ,(ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $Value -Depth 24 -Compress) -AsHashtable -NoEnumerate -DateKind String)
}

function Test-LeafProfileEqual {
    param($Left, $Right)
    [Text.Json.Nodes.JsonNode]::DeepEquals(
        [Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $Left -Depth 24 -Compress)),
        [Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $Right -Depth 24 -Compress)))
}

function Assert-LeafProfileDefinition {
    param($Definition)
    $expected = @{
        schemaVersion = 1; managementOwner = 'AzureCLI'; scope = 'ResourcesOnly'; location = 'swedencentral'
        account = @{
            sku = 'PremiumV2_LRS'; kind = 'FileStorage'; publicNetworkAccess = 'Disabled'
            allowSharedKeyAccess = $false; allowBlobPublicAccess = $false; enableHttpsTrafficOnly = $true
            minimumTlsVersion = 'TLS1_2'; defaultAction = 'Deny'; bypass = 'None'
            directoryServiceOptions = 'None'; defaultSharePermission = 'None'
        }
        share = @{ name = 'profiles'; enabledProtocols = 'SMB'; shareQuota = 100; provisionedIops = 3000; provisionedBandwidthMibps = 100 }
        tags = @{ project = 'LeafIT'; workload = 'avd'; owner = 'cloud-endpoint'; 'managed-by' = 'azure-cli'; 'source-key' = 'avd.profile-storage.cli' }
        nmeOwnership = 'LinkingMetadataOnly'; fullWorkloadAcceptance = $false
    }
    if (-not (Test-LeafProfileEqual $Definition $expected)) { throw 'ResourceDefinitionRejected' }
}

function Get-LeafProfileWriterSource {
    param([string]$Path)
    $tokens = $null; $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$parseErrors)
    $functions = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Save-LeafCanaryHostJournal' }, $false))
    if ($parseErrors.Count -or $functions.Count -ne 1) { throw 'BorrowedAtomicWriterRejected' }
    return $functions[0].Extent.Text
}

function Get-LeafProfileSources {
    param([string]$Root)
    $writerPath = Join-Path $Root 'identity/Deploy-PilotCounterpart.ps1'
    [ordered]@{
        controller = Get-LeafProfileFileHash (Join-Path $Root 'avd/Deploy-ProfileStorage.ps1')
        definition = Get-LeafProfileFileHash (Join-Path $Root 'avd/profile-storage.json')
        targetParser = Get-LeafProfileFileHash (Join-Path $Root 'identity/Target.ps1')
        journalSource = Get-LeafProfileFileHash $writerPath
        journalFunction = Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes((Get-LeafProfileWriterSource $writerPath)))
    }
}

function Assert-LeafProfileInputs {
    param($Context, [string]$Name)
    Assert-LeafProfileDefinition $Context.definition
    foreach ($field in @('TARGET_TENANT_ID', 'TARGET_SUBSCRIPTION_ID')) {
        $parsed = [guid]::Empty
        if (-not [guid]::TryParse([string]$Context.target[$field], [ref]$parsed) -or $parsed -eq [guid]::Empty) { throw 'TargetIdentityRejected' }
    }
    $prefix = '/subscriptions/' + $Context.target.TARGET_SUBSCRIPTION_ID + '/resourceGroups/'
    if ($Context.legacy.phase -cne 'SubmissionPending' -or $Context.legacy.unknownOutcomeMustNotReplay -isnot [bool] -or -not $Context.legacy.unknownOutcomeMustNotReplay -or [string]$Context.legacy.resourceGroupId -cnotmatch ('^' + [regex]::Escape($prefix) + 'rg-avd-swc-[0-9]{1,3}$')) { throw 'OriginalPendingIntentRejected' }
    if ([string]$Context.legacy.storageAccountName -cnotmatch '^stavdprofilesswc[0-9]{1,3}$' -or $Name -cnotmatch '^stavdprofilesswc[0-9]{1,3}$' -or $Name -ceq $Context.legacy.storageAccountName) { throw 'DistinctExplicitCafNameRequired' }
    foreach ($digest in @($Context.envSha256, $Context.legacySha256) + @($Context.sources.Values)) {
        if ([string]$digest -cnotmatch '^[A-F0-9]{64}$') { throw 'InputDigestRejected' }
    }
}

function Assert-LeafProfileContext {
    param($Plan, $Current)
    if ($Current -isnot [Collections.IDictionary] -or $Current.id -ine $Plan.target.subscriptionId -or $Current.tenantId -ine $Plan.target.tenantId) { throw 'CurrentCliTargetMismatch' }
}

function Get-LeafProfileSku {
    param($Catalog)
    if ($Catalog -isnot [Collections.IDictionary] -or $Catalog.value -isnot [array] -or $Catalog.nextLink) { throw 'IncompleteSkuCatalog' }
    $skuMatches = @($Catalog.value | Where-Object { $_.name -ceq 'PremiumV2_LRS' -and $_.kind -ceq 'FileStorage' -and $_.locations -is [array] -and 'swedencentral' -cin $_.locations })
    if ($skuMatches.Count -ne 1 -or $skuMatches[0].tier -cne 'Premium' -or $skuMatches[0].restrictions -isnot [array]) { throw 'RegionalSkuRejected' }
    foreach ($restriction in $skuMatches[0].restrictions) {
        if ($restriction.type -cnotin @('Location', 'Zone') -or $restriction.values -isnot [array] -or -not $restriction.values.Count -or 'swedencentral' -cin $restriction.values -or 'swedencentral' -cin @($restriction.restrictionInfo.locations)) { throw 'RegionalSkuRestricted' }
    }
    return $skuMatches[0]
}

function Assert-LeafProfileBinding {
    param($Plan, $Context, [string]$ExpectedHash, [string]$ActualHash, $SavedPlan)
    Assert-LeafProfileInputs $Context ([string]$Plan.storageAccountName)
    $groupId = [string]$Context.legacy.resourceGroupId
    $groupName = $groupId.Split('/')[-1]
    $accountId = $groupId + '/providers/Microsoft.Storage/storageAccounts/' + $Plan.storageAccountName
    $keys = @('schemaVersion', 'owner', 'nonce', 'target', 'resourceGroupId', 'resourceGroupName', 'originalGroup', 'storageAccountName', 'storageAccountId', 'shareId', 'definition', 'envSha256', 'legacyIntentSha256', 'legacyStorageAccountName', 'sources', 'nativePreflight', 'operations')
    if ($Plan -isnot [Collections.IDictionary] -or $Plan.Count -ne $keys.Count -or @($Plan.Keys | Where-Object { $_ -cnotin $keys }).Count -or $Plan.schemaVersion -ne 1 -or $Plan.owner -cne 'avd.profile-storage.cli' -or [string]$Plan.nonce -cnotmatch '^[a-f0-9]{32}$') { throw 'PreviewOwnerRejected' }
    if ($ExpectedHash -cnotmatch '^[A-F0-9]{64}$' -or $ExpectedHash -cne $ActualHash -or -not (Test-LeafProfileEqual $Plan $SavedPlan)) { throw 'PreviewBytesChanged' }
    if (-not (Test-LeafProfileEqual $Plan.target @{ tenantId = $Context.target.TARGET_TENANT_ID; subscriptionId = $Context.target.TARGET_SUBSCRIPTION_ID }) -or $Plan.resourceGroupId -cne $groupId -or $Plan.resourceGroupName -cne $groupName -or $Plan.storageAccountId -cne $accountId -or $Plan.shareId -cne ($accountId + '/fileServices/default/shares/profiles')) { throw 'PreviewTargetChanged' }
    if ($Plan.envSha256 -cne $Context.envSha256 -or $Plan.legacyIntentSha256 -cne $Context.legacySha256 -or $Plan.legacyStorageAccountName -cne $Context.legacy.storageAccountName -or -not (Test-LeafProfileEqual $Plan.sources $Context.sources) -or -not (Test-LeafProfileEqual $Plan.definition $Context.definition)) { throw 'PreviewSourcesOrInputsChanged' }
    if (-not (Test-LeafProfileEqual $Plan.operations @('StorageAccountCreate', 'FileShareCreate')) -or $Plan.nativePreflight.nameAvailable -isnot [bool] -or -not $Plan.nativePreflight.nameAvailable) { throw 'PreviewOperationsRejected' }
    $null = Get-LeafProfileSku @{ value = @($Plan.nativePreflight.sku) }
}

function Get-LeafProfileAccountProof {
    param($Plan, $Account)
    if ($Account -isnot [Collections.IDictionary] -or $Account.id -ine $Plan.storageAccountId -or $Account.name -cne $Plan.storageAccountName -or $Account.type -ine 'Microsoft.Storage/storageAccounts' -or $Account.location -cne 'swedencentral' -or $Account.kind -cne 'FileStorage' -or $Account.sku.name -cne 'PremiumV2_LRS' -or $Account.sku.tier -cne 'Premium' -or $Account.provisioningState -cne 'Succeeded') { throw 'AccountIdentityOrSkuRejected' }
    foreach ($field in @('publicNetworkAccess', 'allowSharedKeyAccess', 'allowBlobPublicAccess', 'enableHttpsTrafficOnly', 'minimumTlsVersion')) {
        if (-not (Test-LeafProfileEqual $Account[$field] $Plan.definition.account[$field])) { throw 'AccountSecurityRejected' }
    }
    $network = $Account.networkRuleSet
    if ($network -isnot [Collections.IDictionary] -or $network.defaultAction -cne 'Deny' -or $network.bypass -cne 'None' -or $network.ipRules -isnot [array] -or $network.virtualNetworkRules -isnot [array] -or @($network.ipRules).Count -or @($network.virtualNetworkRules).Count -or @($network.resourceAccessRules | Where-Object { $null -ne $_ }).Count) { throw 'AccountNetworkRejected' }
    $directory = $Account.azureFilesIdentityBasedAuthentication
    if ($directory -isnot [Collections.IDictionary] -or $directory.directoryServiceOptions -cne 'None' -or $directory.defaultSharePermission -cne 'None' -or ($null -ne $directory.activeDirectoryProperties -and $directory.activeDirectoryProperties.Count -ne 0)) { throw 'AccountDirectoryRejected' }
    $ownedTags = [ordered]@{}
    foreach ($entry in $Plan.definition.tags.GetEnumerator()) {
        if ($Account.tags -isnot [Collections.IDictionary] -or $Account.tags[$entry.Key] -cne $entry.Value) { throw 'AccountOwnershipRejected' }
        $ownedTags[$entry.Key] = $entry.Value
    }
    if ($Account.tags['operation-id'] -cne $Plan.nonce) { throw 'AccountNonceRejected' }
    $ownedTags['operation-id'] = $Plan.nonce
    return [ordered]@{ id = $Account.id; location = $Account.location; kind = $Account.kind; sku = $Account.sku.name; security = $Plan.definition.account; tags = $ownedTags }
}

function Get-LeafProfileShareProof {
    param($Plan, $Share)
    if ($Share -isnot [Collections.IDictionary] -or $Share.id -ine $Plan.shareId -or $Share.name -cne 'profiles' -or $Share.type -ine 'Microsoft.Storage/storageAccounts/fileServices/shares' -or $Share.snapshotTime -or $Share.deletedTime -or $Share.deleted -eq $true -or $Share.isDeleted -eq $true) { throw 'ShareIdentityRejected' }
    if ($null -ne $Share.accessTier -and $Share.accessTier -cne 'Premium') { throw 'ShareMediaTierRejected' }
    foreach ($entry in $Plan.definition.share.GetEnumerator()) {
        if (-not (Test-LeafProfileEqual $Share[$entry.Key] $entry.Value)) { throw 'ShareProvisioningRejected' }
    }
    return [ordered]@{ id = $Share.id; provisioning = $Plan.definition.share }
}

function Assert-LeafProfileModel {
    param($Plan, $Model, [string]$Stage)
    Assert-LeafProfileContext $Plan $Model.context
    $group = $Model.group
    if ($group -isnot [Collections.IDictionary] -or $group.id -ine $Plan.resourceGroupId -or $group.name -cne $Plan.resourceGroupName -or $group.tags.project -cne 'LeafIT' -or $group.tags.workload -cne 'avd' -or $group.tags['managed-by'] -cne 'bicep' -or -not (Test-LeafProfileEqual $group $Plan.originalGroup)) { throw 'OriginalGroupChanged' }
    if ($Model.accounts -isnot [array] -or $Model.shares -isnot [array]) { throw 'IncompleteManagementCollection' }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $accountMatches = @()
    foreach ($account in $Model.accounts) {
        if ($account -isnot [Collections.IDictionary] -or [string]$account.name -cnotmatch '^[a-z0-9]{3,24}$' -or $account.type -ine 'Microsoft.Storage/storageAccounts' -or $account.id -ine ($Plan.resourceGroupId + '/providers/Microsoft.Storage/storageAccounts/' + $account.name) -or -not $seen.Add([string]$account.id)) { throw 'IncompleteAccountEnumeration' }
        if ($account.id -ieq $Plan.storageAccountId) { $accountMatches += ,$account }
    }
    if ($Stage -ceq 'Absent') {
        if ($accountMatches.Count -or $null -ne $Model.account -or $Model.shares.Count -or $null -ne $Model.share) { throw 'ExistingAccountCannotBeAdopted' }
        return
    }
    if ($accountMatches.Count -ne 1) { throw 'OwnedAccountNotProven' }
    $accountProof = Get-LeafProfileAccountProof $Plan $Model.account
    if (-not (Test-LeafProfileEqual $accountProof (Get-LeafProfileAccountProof $Plan $accountMatches[0]))) { throw 'AccountReadbacksDiffer' }
    if ($Stage -ceq 'Account') {
        if ($Model.shares.Count -or $null -ne $Model.share) { throw 'UnexpectedSharesBeforeSubmission' }
        return $accountProof
    }
    if ($Stage -cne 'Complete' -or $Model.shares.Count -ne 1) { throw 'ExactlyOneOwnedShareRequired' }
    $shareProof = Get-LeafProfileShareProof $Plan $Model.share
    if (-not (Test-LeafProfileEqual $shareProof (Get-LeafProfileShareProof $Plan $Model.shares[0]))) { throw 'ShareReadbacksDiffer' }
    return @{ account = $accountProof; share = $shareProof }
}

function New-LeafProfilePreview {
    param($Context, [string]$Name, $Io)
    Assert-LeafProfileInputs $Context $Name
    $groupId = [string]$Context.legacy.resourceGroupId
    $accountId = $groupId + '/providers/Microsoft.Storage/storageAccounts/' + $Name
    $plan = [ordered]@{
        schemaVersion = 1; owner = 'avd.profile-storage.cli'; nonce = [guid]::NewGuid().ToString('N')
        target = @{ tenantId = $Context.target.TARGET_TENANT_ID; subscriptionId = $Context.target.TARGET_SUBSCRIPTION_ID }
        resourceGroupId = $groupId; resourceGroupName = $groupId.Split('/')[-1]; originalGroup = $null
        storageAccountName = $Name; storageAccountId = $accountId; shareId = $accountId + '/fileServices/default/shares/profiles'
        definition = Copy-LeafProfileValue $Context.definition; envSha256 = $Context.envSha256
        legacyIntentSha256 = $Context.legacySha256; legacyStorageAccountName = $Context.legacy.storageAccountName
        sources = Copy-LeafProfileValue $Context.sources; nativePreflight = $null
        operations = @('StorageAccountCreate', 'FileShareCreate')
    }
    $model = & $Io.Read $plan $Io.Data
    $plan.originalGroup = Copy-LeafProfileValue $model.group
    $null = Assert-LeafProfileModel $plan $model 'Absent'
    $preflight = & $Io.Preflight $plan $Io.Data
    if ($preflight.nameAvailable -isnot [bool] -or -not $preflight.nameAvailable) { throw 'ExplicitNameUnavailable' }
    $plan.nativePreflight = @{ nameAvailable = $true; sku = Copy-LeafProfileValue (Get-LeafProfileSku $preflight.catalog) }
    return $plan
}

function Assert-LeafProfileState {
    param($State, $Plan, [string]$Hash)
    if ($null -eq $State) { return }
    if ($State -isnot [Collections.IDictionary] -or $State.schemaVersion -ne 1 -or $State.owner -cne $Plan.owner -or $State.nonce -cne $Plan.nonce -or $State.previewSha256 -cne $Hash -or $State.phase -cnotin @('AccountSubmissionPending', 'AccountVerified', 'ShareSubmissionPending', 'Verified') -or $State.accountCallCompleted -isnot [bool]) { throw 'OwnerReceiptRejected' }
    if ($State.phase -cin @('AccountVerified', 'ShareSubmissionPending') -and (-not $State.accountCallCompleted -or [string]$State.accountReadbackSha256 -cnotmatch '^[A-F0-9]{64}$')) { throw 'AccountCheckpointRejected' }
    if ($State.phase -ceq 'Verified' -and ([string]$State.verificationSha256 -cnotmatch '^[A-F0-9]{64}$' -or [string]$State.accountReadbackSha256 -cnotmatch '^[A-F0-9]{64}$')) { throw 'CompletedReceiptRejected' }
}

function Invoke-LeafProfileLifecycle {
    param([string]$Mode, $Plan, $State, [string]$Hash, $Io, $Runtime)
    Assert-LeafProfileState $State $Plan $Hash
    if ($State) { $Runtime.Phase = $State.phase; $Runtime.IntentRecorded = $true }
    $null = & $Io.Check $Plan $Hash $Io.Data
    $model = & $Io.Read $Plan $Io.Data
    if ($Mode -ceq 'Apply' -and $State -and $State.phase -cne 'Verified') { throw 'PendingSubmissionMustNotReplay' }
    if ($Mode -ceq 'Verify' -and -not $State) { throw 'OwnedSubmissionReceiptRequired' }
    if ($Mode -cnotin @('Apply', 'Verify')) { throw 'LifecycleModeRejected' }
    $reconciled = $false
    if (-not $State) {
        $null = Assert-LeafProfileModel $Plan $model 'Absent'
        $preflight = & $Io.Preflight $Plan $Io.Data
        if ($preflight.nameAvailable -isnot [bool] -or -not $preflight.nameAvailable -or -not (Test-LeafProfileEqual (Get-LeafProfileSku $preflight.catalog) $Plan.nativePreflight.sku)) { throw 'NativePreflightChanged' }
        $null = & $Io.Check $Plan $Hash $Io.Data
        $state = @{ schemaVersion = 1; owner = $Plan.owner; nonce = $Plan.nonce; previewSha256 = $Hash; phase = 'AccountSubmissionPending'; accountCallCompleted = $false; accountReadbackSha256 = ''; verificationSha256 = '' }
        $Runtime.Phase = $state.phase; $Runtime.IntentRecorded = $true
        $null = & $Io.Save 'State' $state $Io.Data
        $null = & $Io.Check $Plan $Hash $Io.Data
        $null = Assert-LeafProfileModel $Plan (& $Io.Read $Plan $Io.Data) 'Absent'
        $null = & $Io.Check $Plan $Hash $Io.Data
        $Runtime.MutationRequests++
        $null = & $Io.Submit 'Account' $Plan $Io.Data
        $model = & $Io.Read $Plan $Io.Data
        $accountProof = Assert-LeafProfileModel $Plan $model 'Account'
        $null = & $Io.Check $Plan $Hash $Io.Data
        $state.accountCallCompleted = $true; $state.accountReadbackSha256 = Get-LeafProfileJsonHash $accountProof
        $state.phase = 'AccountVerified'; $Runtime.Phase = $state.phase
        $null = & $Io.Save 'State' $state $Io.Data
        $null = & $Io.Check $Plan $Hash $Io.Data
        $state.phase = 'ShareSubmissionPending'; $Runtime.Phase = $state.phase
        $null = & $Io.Save 'State' $state $Io.Data
        $null = & $Io.Check $Plan $Hash $Io.Data
        $currentAccountProof = Assert-LeafProfileModel $Plan (& $Io.Read $Plan $Io.Data) 'Account'
        if ((Get-LeafProfileJsonHash $currentAccountProof) -cne $state.accountReadbackSha256) { throw 'VerifiedAccountCheckpointChanged' }
        $null = & $Io.Check $Plan $Hash $Io.Data
        $Runtime.MutationRequests++
        $null = & $Io.Submit 'Share' $Plan $Io.Data
        $model = & $Io.Read $Plan $Io.Data
    } else { $reconciled = $State.phase -cne 'Verified' }
    $proof = Assert-LeafProfileModel $Plan $model 'Complete'
    $null = & $Io.Check $Plan $Hash $Io.Data
    $verification = [ordered]@{
        schemaVersion = 1; owner = $Plan.owner; nonce = $Plan.nonce; previewSha256 = $Hash
        verifiedAtUtc = [DateTimeOffset]::UtcNow.ToString('O'); accountId = $Plan.storageAccountId; shareId = $Plan.shareId
        accountReadbackSha256 = Get-LeafProfileJsonHash $proof.account; shareReadbackSha256 = Get-LeafProfileJsonHash $proof.share
        originalGroupSha256 = Get-LeafProfileJsonHash $Plan.originalGroup; originalGroupPreserved = $true
        legacyIntentSha256 = $Plan.legacyIntentSha256; legacyIntentPreserved = $true
        sourceSet = $Plan.sources; envSha256 = $Plan.envSha256; fullWorkloadAcceptance = $false; nmeLinkPerformed = $false
    }
    $null = & $Io.Save 'Verification' $verification $Io.Data
    $null = & $Io.Check $Plan $Hash $Io.Data
    $state.accountReadbackSha256 = $verification.accountReadbackSha256
    $state.verificationSha256 = Get-LeafProfileJsonHash $verification
    $state.phase = 'Verified'
    $null = & $Io.Save 'State' $state $Io.Data
    $Runtime.Phase = 'Verified'
    [pscustomobject]@{ Succeeded = $true; Mode = $(if ($Runtime.MutationRequests) { 'Verified' } else { 'NoChange' }); Phase = 'Verified'; AzureChangesMade = $Runtime.MutationRequests; MutationRequests = $Runtime.MutationRequests; ReconciledPending = $reconciled; OriginalGroupPreserved = $true; LegacyIntentPreserved = $true; FullWorkloadAcceptance = $false; NmeLinkPerformed = $false }
}

function Get-LeafProfileJournalBytes {
    param($Value)
    return ,([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Value -Depth 12 -Compress -WarningAction Stop)))
}

function Read-LeafProfileJsonBytes {
    param([byte[]]$Bytes)
    return ,(ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString($Bytes).TrimStart([char]0xFEFF)) -AsHashtable -NoEnumerate -DateKind String)
}

function Assert-LeafProfileRecoveryJournalUpdate {
    param($Current, $Next)
    Assert-LeafProfileRecoveryKeys $Next @('schemaVersion', 'owner', 'nonce', 'phase', 'rejectionSha256', 'reviewSha256', 'archiveSha256', 'originalPreviewSha256', 'originalStateSha256', 'correctedPreviewSha256', 'migratedStateSha256', 'accountReadbackSha256', 'rejectedEventSha256', 'finalStateSha256', 'verificationFileSha256')
    if ($null -eq $Current) {
        if ($Next.schemaVersion -ne 1 -or $Next.owner -cne 'avd.profile-storage.cli' -or [string]$Next.nonce -cnotmatch '^[a-f0-9]{32}$' -or $Next.phase -cne 'RecoveryIntentRecorded' -or $Next.finalStateSha256 -cne '' -or $Next.verificationFileSha256 -cne '') { throw 'NewRecoveryIntentRequired' }
        Assert-LeafProfileRecoveryKeys $Next.archiveSha256 @('controller', 'definition', 'preview', 'state', 'approval')
        foreach ($digest in @($Next.rejectionSha256, $Next.reviewSha256, $Next.originalPreviewSha256, $Next.originalStateSha256, $Next.correctedPreviewSha256, $Next.migratedStateSha256, $Next.accountReadbackSha256, $Next.rejectedEventSha256) + @($Next.archiveSha256.Values)) {
            if ([string]$digest -cnotmatch '^[A-F0-9]{64}$') { throw 'RecoveryIntentDigestRejected' }
        }
        return
    }
    if (($Current.phase -cne 'RecoveryIntentRecorded' -or $Next.phase -cne 'CorrectedShareSubmissionPending') -and ($Current.phase -cne 'CorrectedShareSubmissionPending' -or $Next.phase -cne 'Verified')) { throw 'RecoveryJournalCannotReplay' }
    $before = Copy-LeafProfileValue $Current; $after = Copy-LeafProfileValue $Next
    $null = $before.Remove('phase'); $null = $after.Remove('phase')
    if ($Next.phase -ceq 'Verified') {
        foreach ($field in @('finalStateSha256', 'verificationFileSha256')) {
            if ([string]$Next[$field] -cnotmatch '^[A-F0-9]{64}$' -or $Current[$field] -cne '') { throw 'DurableRecoveryCompletionHashesRequired' }
            $null = $before.Remove($field); $null = $after.Remove($field)
        }
    }
    if (-not (Test-LeafProfileEqual $before $after)) { throw 'ImmutableRecoveryIntentChanged' }
}

function Assert-LeafProfileRecoveryKeys {
    param($Value, [string[]]$Keys)
    if ($Value -isnot [Collections.IDictionary] -or $Value.Count -ne $Keys.Count -or @($Value.Keys | Where-Object { $_ -cnotin $Keys }).Count) { throw 'RecoveryEvidenceFrameRejected' }
}

function Assert-LeafProfileActivityFrame {
    param($Plan, $ActivityEvent)
    $required = @('resourceId', 'eventTimestamp', 'operationName', 'status', 'subStatus', 'correlationId')
    $optional = @('category', 'id', 'resourceGroup', 'submissionTimestamp')
    if ($ActivityEvent -isnot [Collections.IDictionary] -or @($required | Where-Object { -not $ActivityEvent.Contains($_) }).Count -or @($ActivityEvent.Keys | Where-Object { $_ -cnotin ($required + $optional) }).Count) { throw 'SelectedActivityMetadataRequired' }
    if ($ActivityEvent.Contains('resourceGroup') -and $ActivityEvent.resourceGroup -cne $Plan.resourceGroupName) { throw 'ActivityGroupMetadataRejected' }
    if ($ActivityEvent.Contains('id') -and ($ActivityEvent.id -isnot [string] -or -not $ActivityEvent.id.StartsWith(('/subscriptions/' + $Plan.target.subscriptionId + '/'), [StringComparison]::OrdinalIgnoreCase) -or $ActivityEvent.id.Contains('?') -or $ActivityEvent.id.Contains('#'))) { throw 'ActivityIdentifierMetadataRejected' }
    if ($ActivityEvent.Contains('category') -and ($ActivityEvent.category -isnot [Collections.IDictionary] -or $ActivityEvent.category.value -cne 'Administrative' -or @($ActivityEvent.category.Keys | Where-Object { $_ -cnotin @('value', 'localizedValue') }).Count)) { throw 'ActivityCategoryMetadataRejected' }
    if ($ActivityEvent.Contains('submissionTimestamp')) {
        $submittedAt = [DateTimeOffset]::MinValue
        if ($ActivityEvent.submissionTimestamp -cne '0001-01-01T00:00:00' -and -not [DateTimeOffset]::TryParse([string]$ActivityEvent.submissionTimestamp, [ref]$submittedAt)) { throw 'ActivityTimestampMetadataRejected' }
    }
}

function Assert-LeafProfileRejectedEvent {
    param($Plan, $FailureEvent)
    Assert-LeafProfileActivityFrame $Plan $FailureEvent
    foreach ($field in @('operationName', 'status', 'subStatus')) {
        if ($FailureEvent[$field] -isnot [Collections.IDictionary] -or @($FailureEvent[$field].Keys | Where-Object { $_ -cnotin @('value', 'localizedValue') }).Count) { throw 'RejectedEventShapeRequired' }
    }
    $timestamp = [DateTimeOffset]::MinValue; $correlation = [guid]::Empty
    if ($FailureEvent.resourceId -cne $Plan.shareId -or $FailureEvent.operationName.value -cne 'Microsoft.Storage/storageAccounts/fileServices/shares/write' -or $FailureEvent.status.value -cne 'Failed' -or $FailureEvent.subStatus.value -cne 'BadRequest' -or -not [DateTimeOffset]::TryParse([string]$FailureEvent.eventTimestamp, [ref]$timestamp) -or -not [guid]::TryParse([string]$FailureEvent.correlationId, [ref]$correlation) -or $correlation -eq [guid]::Empty) { throw 'ExactTerminalRejectedShareRequired' }
}

function Assert-LeafProfileRejectedActivity {
    param($Plan, $RecordedEvent, $Events)
    Assert-LeafProfileRejectedEvent $Plan $RecordedEvent
    if ($Events -isnot [array] -or $Events.Count -eq 0 -or $Events.Count -ge 10) { throw 'CompleteSelectedActivityRequired' }
    $failures = 0
    foreach ($activityEvent in $Events) {
        Assert-LeafProfileActivityFrame $Plan $activityEvent
        if ($activityEvent.resourceId -cne $Plan.shareId -or $activityEvent.operationName.value -cne $RecordedEvent.operationName.value -or $activityEvent.correlationId -cne $RecordedEvent.correlationId -or $activityEvent.status.value -cnotin @('Started', 'Accepted', 'InProgress', 'Failed')) { throw 'AmbiguousOrSuccessfulShareActivity' }
        if ($activityEvent.status.value -ceq 'Failed') {
            Assert-LeafProfileRejectedEvent $Plan $activityEvent
            if (-not (Test-LeafProfileEqual $activityEvent $RecordedEvent)) { throw 'OriginalRejectedEventChanged' }
            $failures++
        }
    }
    if ($failures -ne 1) { throw 'OneOriginalTerminalFailureRequired' }
}

function Get-LeafProfileRecoveryBinding {
    param($Bundle, $Context, [string]$OriginalPreviewHash, [string]$RejectionHash)
    foreach ($kind in @('Preview', 'State', 'Approval', 'Rejection', 'Review')) {
        if ($null -eq $Bundle[$kind]) { throw 'OriginalRecoveryEvidenceMissing' }
    }
    if ($null -ne $Bundle.Verification -or $OriginalPreviewHash -cnotmatch '^[A-F0-9]{64}$' -or $RejectionHash -cnotmatch '^[A-F0-9]{64}$' -or (Get-LeafProfileHash ([byte[]]$Bundle.Rejection)) -cne $RejectionHash -or (Get-LeafProfileHash ([byte[]]$Bundle.Preview)) -cne $OriginalPreviewHash) { throw 'OriginalRecoveryBytesChanged' }
    $rejection = Read-LeafProfileJsonBytes ([byte[]]$Bundle.Rejection)
    Assert-LeafProfileRecoveryKeys $rejection @('schemaVersion', 'status', 'scope', 'owner', 'nonce', 'previewSha256', 'stateSha256', 'nativeFailure', 'nativeErrorCode', 'archives', 'oldNmeIntentSha256', 'envSha256', 'correctiveResourceScope', 'additionalAccountOrOtherResourceApproved', 'sourceCommit')
    if ($rejection.schemaVersion -ne 1 -or $rejection.status -cne 'NativeShareCreateTerminalBadRequest' -or $rejection.scope -cne 'CorrectUnsupportedProvisionedV2AccessTierOnly' -or $rejection.owner -cne 'avd.profile-storage.cli' -or $rejection.nativeErrorCode -cne 'AccessTierNotSupported' -or $rejection.previewSha256 -cne $OriginalPreviewHash -or $rejection.correctiveResourceScope -cne 'SameOwnedAccountSameShareSameQuotaIopsBandwidthNoAccountRecreate' -or $rejection.additionalAccountOrOtherResourceApproved -isnot [bool] -or $rejection.additionalAccountOrOtherResourceApproved -or $rejection.sourceCommit -cne '45d4cff') { throw 'RejectedShareScopeNotProven' }
    Assert-LeafProfileRecoveryKeys $rejection.archives @('controller', 'definition', 'preview', 'state', 'approval')
    $decoded = @{}; $archiveHashes = [ordered]@{}
    foreach ($kind in @('controller', 'definition', 'preview', 'state', 'approval')) {
        $archive = $rejection.archives[$kind]
        Assert-LeafProfileRecoveryKeys $archive @('sha256', 'base64')
        if ([string]$archive.sha256 -cnotmatch '^[A-F0-9]{64}$' -or $archive.base64 -isnot [string]) { throw 'FrozenArchiveDigestRejected' }
        $bytes = [Convert]::FromBase64String($archive.base64)
        if ((Get-LeafProfileHash $bytes) -cne $archive.sha256) { throw 'FrozenArchiveBytesChanged' }
        $archiveHashes[$kind] = $archive.sha256
        if ($kind -cne 'controller') { $decoded[$kind] = Read-LeafProfileJsonBytes $bytes }
        if ($kind -cin @('preview', 'state', 'approval')) {
            $frame = switch ($kind) { 'preview' { 'Preview' } 'state' { 'State' } 'approval' { 'Approval' } }
            if ([Convert]::ToBase64String([byte[]]$Bundle[$frame]) -cne $archive.base64 -or -not (Test-LeafProfileEqual $decoded[$kind] (Read-LeafProfileJsonBytes ([byte[]]$Bundle[$frame])))) { throw 'OriginalSavedFrameNotFrozenArchive' }
        }
    }
    $original = $decoded.preview; $state = $decoded.state; $approval = $decoded.approval
    if ($archiveHashes.preview -cne $OriginalPreviewHash -or $archiveHashes.state -cne $rejection.stateSha256 -or $archiveHashes.controller -cne $original.sources.controller -or $archiveHashes.definition -cne $original.sources.definition -or $original.nonce -cne $rejection.nonce -or -not (Test-LeafProfileEqual $original.definition $decoded.definition)) { throw 'FrozenSourcesOrFramesNotBound' }
    Assert-LeafProfileState $state $original $OriginalPreviewHash
    if ($null -eq $state -or $state.phase -cne 'ShareSubmissionPending' -or -not $state.accountCallCompleted -or $state.verificationSha256 -cne '') { throw 'OriginalVerifiedAccountCheckpointRequired' }
    if ($approval.status -cne 'ExplicitlyApprovedSeparateCliAccountAndShare' -or $approval.separateAccountRiskExplicitlyAccepted -isnot [bool] -or -not $approval.separateAccountRiskExplicitlyAccepted -or $approval.approvedCloudCreates -ne 2 -or $approval.previewSha256 -cne $OriginalPreviewHash -or $approval.nonce -cne $original.nonce -or ($approval.Contains('storageAccountName') -and $approval.storageAccountName -cne $original.storageAccountName) -or $approval.storageAccountId -cne $original.storageAccountId -or $approval.shareId -cne $original.shareId -or -not (Test-LeafProfileEqual $approval.target $original.target)) { throw 'OriginalSeparateResourceApprovalRequired' }
    $correctedDefinition = Copy-LeafProfileValue $decoded.definition
    if ($correctedDefinition.share -isnot [Collections.IDictionary] -or -not $correctedDefinition.share.Contains('accessTier') -or $correctedDefinition.share.accessTier -cne 'Premium') { throw 'OnlyOriginalPremiumTierRemovalAllowed' }
    $null = $correctedDefinition.share.Remove('accessTier')
    Assert-LeafProfileDefinition $correctedDefinition
    if (-not (Test-LeafProfileEqual $correctedDefinition $Context.definition) -or $rejection.envSha256 -cne $Context.envSha256 -or $rejection.oldNmeIntentSha256 -cne $Context.legacySha256) { throw 'CorrectiveDefinitionOrPrivateInputsChanged' }
    Assert-LeafProfileRecoveryKeys $original.sources @('controller', 'definition', 'targetParser', 'journalSource', 'journalFunction')
    foreach ($dependency in @('targetParser', 'journalSource', 'journalFunction')) {
        if ($original.sources[$dependency] -cne $Context.sources[$dependency]) { throw 'OriginalSourceDependencyChanged' }
    }
    $review = Read-LeafProfileJsonBytes ([byte[]]$Bundle.Review)
    Assert-LeafProfileRecoveryKeys $review @('schemaVersion', 'status', 'rejectionSha256', 'originalPreviewSha256', 'nonce', 'sources', 'definition', 'originalSameResourceScopeApproved', 'protectedAccountWriterUnchanged', 'nativeProcessUnchanged', 'targetPreservationReviewed')
    if ($review.schemaVersion -ne 1 -or $review.status -cne 'ExplicitlyReviewedSameShareCorrection' -or $review.rejectionSha256 -cne $RejectionHash -or $review.originalPreviewSha256 -cne $OriginalPreviewHash -or $review.nonce -cne $original.nonce -or -not (Test-LeafProfileEqual $review.sources $Context.sources) -or -not (Test-LeafProfileEqual $review.definition $Context.definition)) { throw 'ExactRepairedSourcesReviewRequired' }
    foreach ($flag in @('originalSameResourceScopeApproved', 'protectedAccountWriterUnchanged', 'nativeProcessUnchanged', 'targetPreservationReviewed')) {
        if ($review[$flag] -isnot [bool] -or -not $review[$flag]) { throw 'ProtectedSourceAndScopeReviewRequired' }
    }
    $plan = Copy-LeafProfileValue $original
    $plan.sources = Copy-LeafProfileValue $Context.sources; $plan.definition = $correctedDefinition
    $hash = Get-LeafProfileHash (Get-LeafProfileJournalBytes $plan)
    Assert-LeafProfileBinding $plan $Context $hash $hash $plan
    Assert-LeafProfileRejectedEvent $plan $rejection.nativeFailure
    $newState = Copy-LeafProfileValue $state; $newState.previewSha256 = $hash
    return @{ plan = $plan; state = $newState; hash = $hash; stateHash = Get-LeafProfileHash (Get-LeafProfileJournalBytes $newState); originalState = $state; rejection = $rejection; reviewHash = Get-LeafProfileHash ([byte[]]$Bundle.Review); archiveHashes = $archiveHashes }
}

function Invoke-LeafProfileRejectedShareRecovery {
    param([string]$OriginalPreviewHash, [string]$RejectionHash, $Io, $Runtime)
    $bundle = & $Io.LoadRecovery $Io.Data
    if ($null -ne $bundle.Recovery) {
        $used = Read-LeafProfileJsonBytes ([byte[]]$bundle.Recovery)
        if ($used.phase -ceq 'Verified') { throw 'CompletedRecoveryUseOrdinaryVerify' }
        throw 'RecoveryAlreadyUsedMustNotReplay'
    }
    $null = & $Io.Check $null '' $Io.Data
    $binding = Get-LeafProfileRecoveryBinding $bundle $Io.Data.context $OriginalPreviewHash $RejectionHash
    $plan = $binding.plan; $hash = $binding.hash; $state = $binding.state
    $checkpoint = $binding.originalState.accountReadbackSha256
    $proof = Assert-LeafProfileModel $plan (& $Io.Read $plan $Io.Data) 'Account'
    if ((Get-LeafProfileJsonHash $proof) -cne $checkpoint) { throw 'OriginalAccountCheckpointChanged' }
    $null = Assert-LeafProfileRejectedActivity $plan $binding.rejection.nativeFailure (& $Io.ReadFailure $plan $Io.Data)
    $null = & $Io.Check $null '' $Io.Data
    $fresh = Get-LeafProfileRecoveryBinding (& $Io.LoadRecovery $Io.Data) $Io.Data.context $OriginalPreviewHash $RejectionHash
    if (-not (Test-LeafProfileEqual $binding $fresh)) { throw 'RecoveryEvidenceChangedBeforeIntent' }
    $journal = [ordered]@{
        schemaVersion = 1; owner = $plan.owner; nonce = $plan.nonce; phase = 'RecoveryIntentRecorded'
        rejectionSha256 = $RejectionHash; reviewSha256 = $binding.reviewHash; archiveSha256 = $binding.archiveHashes
        originalPreviewSha256 = $OriginalPreviewHash; originalStateSha256 = $binding.rejection.stateSha256
        correctedPreviewSha256 = $hash; migratedStateSha256 = $binding.stateHash
        accountReadbackSha256 = $checkpoint; rejectedEventSha256 = Get-LeafProfileJsonHash $binding.rejection.nativeFailure
        finalStateSha256 = ''; verificationFileSha256 = ''
    }
    $Runtime.Phase = $journal.phase; $Runtime.IntentRecorded = $true
    $null = & $Io.Save 'Recovery' $journal $Io.Data
    $null = & $Io.Check $null '' $Io.Data
    $null = & $Io.Save 'Preview' $plan $Io.Data
    if ($Io.Data.expected.Preview -cne $hash) { throw 'CorrectivePreviewBytesNotDurable' }
    $Io.Data.savedPlan = Copy-LeafProfileValue $plan; $Io.Data.previewHash = $hash
    $null = & $Io.Check $null '' $Io.Data
    $null = & $Io.Save 'State' $state $Io.Data
    if ($Io.Data.expected.State -cne $binding.stateHash) { throw 'MigratedOwnerStateBytesNotDurable' }
    $null = & $Io.Check $plan $hash $Io.Data
    $null = Assert-LeafProfileRejectedActivity $plan $binding.rejection.nativeFailure (& $Io.ReadFailure $plan $Io.Data)
    $journal.phase = 'CorrectedShareSubmissionPending'; $Runtime.Phase = $journal.phase
    $null = & $Io.Save 'Recovery' $journal $Io.Data
    $null = & $Io.Check $plan $hash $Io.Data
    $proof = Assert-LeafProfileModel $plan (& $Io.Read $plan $Io.Data) 'Account'
    if ((Get-LeafProfileJsonHash $proof) -cne $checkpoint) { throw 'OriginalAccountCheckpointChanged' }
    $null = & $Io.Check $plan $hash $Io.Data
    $Runtime.MutationRequests++
    $null = & $Io.Submit 'Share' $plan $Io.Data
    $proof = Assert-LeafProfileModel $plan (& $Io.Read $plan $Io.Data) 'Complete'
    if ((Get-LeafProfileJsonHash $proof.account) -cne $checkpoint) { throw 'OriginalAccountCheckpointChanged' }
    $result = Invoke-LeafProfileLifecycle 'Verify' $plan $state $hash $Io $Runtime
    $Runtime.Phase = 'CorrectedShareSubmissionPending'
    $null = & $Io.Check $plan $hash $Io.Data
    $durable = & $Io.LoadRecovery $Io.Data
    $finalState = Read-LeafProfileJsonBytes ([byte[]]$durable.State)
    $verification = Read-LeafProfileJsonBytes ([byte[]]$durable.Verification)
    Assert-LeafProfileState $finalState $plan $hash
    if ($finalState.phase -cne 'Verified' -or -not $finalState.accountCallCompleted -or $finalState.accountReadbackSha256 -cne $checkpoint -or $verification.accountReadbackSha256 -cne $checkpoint -or $verification.previewSha256 -cne $hash -or $finalState.verificationSha256 -cne (Get-LeafProfileJsonHash $verification) -or (Get-LeafProfileHash ([byte[]]$durable.State)) -cne $Io.Data.expected.State -or (Get-LeafProfileHash ([byte[]]$durable.Verification)) -cne $Io.Data.expected.Verification) { throw 'DurableCorrectedVerificationRequired' }
    $journal.finalStateSha256 = $Io.Data.expected.State; $journal.verificationFileSha256 = $Io.Data.expected.Verification
    $journal.phase = 'Verified'
    $null = & $Io.Save 'Recovery' $journal $Io.Data
    $Runtime.Phase = 'Verified'
    $result | Add-Member -NotePropertyName PreviewSha256 -NotePropertyValue $hash
    return $result
}

function Get-LeafProfileCreateArguments {
    param([string]$Operation, $Plan)
    $common = @('--resource-group', $Plan.resourceGroupName, '--subscription', $Plan.target.subscriptionId)
    if ($Operation -ceq 'Account') {
        $tags = @($Plan.definition.tags.GetEnumerator() | ForEach-Object { $_.Key + '=' + $_.Value }) + @('operation-id=' + $Plan.nonce)
        return @('storage', 'account', 'create', '--name', $Plan.storageAccountName) + $common + @(
            '--location', $Plan.definition.location, '--sku', $Plan.definition.account.sku, '--kind', $Plan.definition.account.kind,
            '--public-network-access', 'Disabled', '--allow-shared-key-access', 'false', '--allow-blob-public-access', 'false',
            '--https-only', 'true', '--min-tls-version', 'TLS1_2', '--default-action', 'Deny', '--bypass', 'None',
            '--enable-files-aadds', 'false', '--enable-files-adds', 'false', '--enable-files-aadkerb', 'false',
            '--default-share-permission', 'None', '--tags') + $tags + @('--output', 'none', '--only-show-errors')
    }
    if ($Operation -cne 'Share') { throw 'CreateOperationRejected' }
    return @('storage', 'share-rm', 'create', '--storage-account', $Plan.storageAccountName, '--name', 'profiles') + $common + @(
        '--enabled-protocols', 'SMB', '--quota', '100', '--provisioned-iops', '3000', '--provisioned-bandwidth-mibps', '100',
        '--output', 'none', '--only-show-errors')
}

function Invoke-LeafProfileProcess {
    param([string]$Program, [string[]]$Arguments)
    if ($Program -cnotin @('az', 'git')) { throw 'NativeProgramRejected' }
    $command = Get-Command $Program -CommandType Application -ErrorAction Stop | Select-Object -First 1
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.UseShellExecute = $false; $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true; $start.RedirectStandardError = $true; $start.RedirectStandardInput = $true
    $start.StandardOutputEncoding = $start.StandardErrorEncoding = [Text.Encoding]::UTF8
    $start.Environment['AZURE_CORE_COLLECT_TELEMETRY'] = 'false'
    $start.Environment['AZURE_CORE_ONLY_SHOW_ERRORS'] = 'true'
    $start.Environment['AZURE_CORE_NO_COLOR'] = 'true'
    $start.Environment['AZURE_EXTENSION_USE_DYNAMIC_INSTALL'] = 'no'
    if ([IO.Path]::GetExtension($command.Source) -iin @('.cmd', '.bat')) {
        foreach ($argument in @($command.Source) + $Arguments) {
            if ($argument -match '["%!^&|<>\r\n]') { throw 'NativeArgumentRejected' }
        }
        $start.FileName = $env:ComSpec
        $quoted = @($Arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
        $start.Arguments = '/d /s /c ""' + $command.Source + '" ' + $quoted + '"'
    } else {
        $start.FileName = $command.Source
        foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    }
    $process = [Diagnostics.Process]::new(); $process.StartInfo = $start
    try {
        if (-not $process.Start()) { throw 'NativeStartFailed' }
        $process.StandardInput.Close()
        $stdout = $process.StandardOutput.ReadToEndAsync(); $stderr = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        return @{ exitCode = $process.ExitCode; stdout = $stdout.GetAwaiter().GetResult(); stderr = $stderr.GetAwaiter().GetResult() }
    } finally { $process.Dispose() }
}

function Invoke-LeafProfileAzRead {
    param([string[]]$Arguments)
    $reply = Invoke-LeafProfileProcess 'az' ($Arguments + @('--output', 'json', '--only-show-errors'))
    if ($reply.exitCode -ne 0) { throw 'NativeManagementReadFailed' }
    return ,(ConvertFrom-Json -InputObject $reply.stdout -AsHashtable -NoEnumerate -DateKind String)
}

function Assert-LeafProfilePrivatePaths {
    param([string]$Root)
    $paths = @('.env', 'private/', 'private/avd/', 'private/avd/profile-storage-state.json', 'private/avd/profile-storage-cli-preview.json', 'private/avd/profile-storage-cli-state.json', 'private/avd/profile-storage-cli-verification.json', 'private/avd/profile-storage-cli.lock', 'private/avd/profile-storage-cli-state.json.placeholder.tmp', 'private/avd/profile-storage-cli-approval.json', 'private/avd/profile-storage-cli-share-rejection.json', 'private/avd/profile-storage-cli-share-recovery-review.json', 'private/avd/profile-storage-cli-share-recovery.json')
    foreach ($relative in $paths) {
        $reply = Invoke-LeafProfileProcess 'git' @('-C', $Root, 'check-ignore', '--quiet', '--', $relative)
        if ($reply.exitCode -ne 0) { throw 'PrivatePathNotIgnored' }
        $path = Join-Path $Root $relative
        if ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'PrivateReparsePointRejected' }
    }
    $tracked = Invoke-LeafProfileProcess 'git' @('-C', $Root, 'ls-files', '--', '.env', 'private')
    if ($tracked.exitCode -ne 0 -or -not [string]::IsNullOrWhiteSpace($tracked.stdout)) { throw 'PrivatePathTrackedOrUnknown' }
}

function Read-LeafProfileTarget {
    param([string]$Root)
    function git {
        $forwarded = @($args)
        if ($forwarded.Count -ne 5 -or $forwarded[0] -cne '-C' -or $forwarded[1] -cne $Root) { throw 'SharedParserGitCommandRejected' }
        if ($forwarded[2] -ceq 'check-ignore' -and $forwarded[3] -ceq '--quiet' -and $forwarded[4] -cin @('.env', 'private/')) { $forwarded = $forwarded[0..3] + @('--', $forwarded[4]) }
        elseif ($forwarded[2] -ceq 'ls-files' -and $forwarded[3] -ceq '.env' -and $forwarded[4] -ceq 'private') { $forwarded = $forwarded[0..2] + @('--') + $forwarded[3..4] }
        else { throw 'SharedParserGitCommandRejected' }
        $reply = Invoke-LeafProfileProcess -Program 'git' -Arguments $forwarded
        $global:LASTEXITCODE = $reply.exitCode
        if ($reply.exitCode -eq 0 -and $reply.stdout) { $reply.stdout.TrimEnd() -split '\r?\n' }
    }
    Read-LeafPrivateTarget $Root
}

function Read-LeafProfileNativeModel {
    param($Plan, $Data)
    $current = Invoke-LeafProfileAzRead @('account', 'show')
    Assert-LeafProfileContext $Plan $current
    $common = @('--resource-group', $Plan.resourceGroupName, '--subscription', $Plan.target.subscriptionId)
    $group = Invoke-LeafProfileAzRead (@('group', 'show') + $common)
    $accounts = Invoke-LeafProfileAzRead (@('storage', 'account', 'list') + $common)
    if ($accounts -isnot [array]) { throw 'CompleteAccountListRequired' }
    $accountMatches = @($accounts | Where-Object { $_.id -ieq $Plan.storageAccountId -or $_.name -ceq $Plan.storageAccountName })
    if ($accountMatches.Count -gt 1) { throw 'AmbiguousAccountList' }
    $account = $null; $share = $null; $shares = @()
    if ($accountMatches.Count) {
        if ($accountMatches[0].id -ine $Plan.storageAccountId) { throw 'AccountListBindingRejected' }
        $account = Invoke-LeafProfileAzRead (@('storage', 'account', 'show', '--name', $Plan.storageAccountName) + $common)
        $shares = Invoke-LeafProfileAzRead (@('storage', 'share-rm', 'list', '--storage-account', $Plan.storageAccountName, '--include-deleted', 'true', '--include-snapshot', 'true') + $common)
        if ($shares -isnot [array]) { throw 'CompleteShareListRequired' }
        if (@($shares | Where-Object { $_.id -ieq $Plan.shareId -and -not $_.snapshotTime }).Count -eq 1) {
            $share = Invoke-LeafProfileAzRead (@('storage', 'share-rm', 'show', '--storage-account', $Plan.storageAccountName, '--name', 'profiles') + $common)
        }
    }
    return @{ context = $current; group = $group; accounts = $accounts; account = $account; shares = $shares; share = $share }
}

function Read-LeafProfileNativePreflight {
    param($Plan, $Data)
    $availability = Invoke-LeafProfileAzRead @('storage', 'account', 'check-name', '--name', $Plan.storageAccountName, '--subscription', $Plan.target.subscriptionId)
    $url = 'https://management.azure.com/subscriptions/' + $Plan.target.subscriptionId + '/providers/Microsoft.Storage/skus?api-version=2023-05-01'
    $catalog = Invoke-LeafProfileAzRead @('rest', '--method', 'get', '--url', $url, '--subscription', $Plan.target.subscriptionId)
    return @{ nameAvailable = $availability.nameAvailable; catalog = $catalog }
}

function Read-LeafProfileNativeRejectedActivity {
    param($Plan, $Data)
    return ,(Invoke-LeafProfileAzRead @('monitor', 'activity-log', 'list', '--resource-id', $Plan.shareId, '--subscription', $Plan.target.subscriptionId, '--offset', '6h', '--select', 'resourceId', 'eventTimestamp', 'operationName', 'status', 'subStatus', 'correlationId', '--max-events', '10'))
}

function Test-LeafProfileStorage {
    param($Definition, $Sources, $Runtime)
    $checks = @{ count = 0 }
    function Confirm-Check {
        param([string]$Label, [scriptblock]$Body, [switch]$Reject)
        $Runtime.FailedCheck = $Label
        $rejected = $false
        try { $null = & $Body } catch { if (-not $Reject) { throw }; $rejected = $true }
        if ($Reject -and -not $rejected) { throw 'ExpectedOfflineRejection' }
        $checks.count++
    }
    $io = @{
        Data = $null
        Read = { param($Plan, $Data) Copy-LeafProfileValue $Data.model }
        Preflight = { param($Plan, $Data) $Data.preflightCalls++; Copy-LeafProfileValue $Data.preflight }
        Check = {
            param($Plan, $Hash, $Data)
            if ($Data.recoveryActive) {
                foreach ($kind in $Data.expected.Keys) {
                    $actual = if ($null -ne $Data.bytes[$kind]) { Get-LeafProfileHash ([byte[]]$Data.bytes[$kind]) } else { '' }
                    if ($actual -cne $Data.expected[$kind]) { throw 'SyntheticConcurrentDocumentChanged' }
                }
            }
            if ($Plan) { Assert-LeafProfileBinding $Plan $Data.context $Hash $Data.previewHash $Data.savedPlan }
        }
        Save = {
            param($Kind, $Value, $Data)
            if ($Data.recoveryActive -and $Kind -ceq 'Recovery') {
                $current = if ($null -ne $Data.bytes.Recovery) { Read-LeafProfileJsonBytes ([byte[]]$Data.bytes.Recovery) } else { $null }
                Assert-LeafProfileRecoveryJournalUpdate $current $Value
            }
            $Data.saved[$Kind] = Copy-LeafProfileValue $Value
            $Data.phases += $(if ($Data.recoveryActive) { $Kind + ':' + $Value.phase } elseif ($Kind -ceq 'State') { $Value.phase } else { 'Verification' })
            if ($Data.recoveryActive) {
                $Data.bytes[$Kind] = Get-LeafProfileJournalBytes $Value
                $Data.expected[$Kind] = Get-LeafProfileHash ([byte[]]$Data.bytes[$Kind])
            }
            if ($Data.injectPhase -and $Data.injectPhase -ceq $Value.phase) { $Data.model = Copy-LeafProfileValue $Data.injectedModel }
            if (($Data.failSave -and $Data.failSave -ceq $Value.phase) -or $Data.failSaveKind -ceq $Kind) { throw 'SyntheticSaveInterruptedAfterDurability' }
        }
        LoadRecovery = {
            param($Data)
            $Data.recoveryLoads++
            if ($Data.failRecoveryLoad -eq $Data.recoveryLoads) { throw 'SyntheticDurableReceiptReadFailed' }
            Copy-LeafProfileValue $Data.bytes
        }
        ReadFailure = {
            param($Plan, $Data)
            $Data.activityReads++
            if ($Data.failActivityRead -eq $Data.activityReads) { throw 'SyntheticActivityReadDenied' }
            Copy-LeafProfileValue $Data.events
        }
        Submit = {
            param($Operation, $Plan, $Data)
            $Data.writes++; $Data.operations += $Operation
            if ($Data.failSubmit -ceq $Operation) { throw 'SyntheticNativeOutcomeUnknown' }
            if ($Operation -ceq 'Account') {
                $tags = Copy-LeafProfileValue $Plan.definition.tags; $tags['operation-id'] = $Plan.nonce
                $account = @{
                    id = $Plan.storageAccountId; name = $Plan.storageAccountName; type = 'Microsoft.Storage/storageAccounts'
                    location = 'swedencentral'; kind = 'FileStorage'; sku = @{ name = 'PremiumV2_LRS'; tier = 'Premium' }; provisioningState = 'Succeeded'
                    publicNetworkAccess = 'Disabled'; allowSharedKeyAccess = $false; allowBlobPublicAccess = $false; enableHttpsTrafficOnly = $true; minimumTlsVersion = 'TLS1_2'
                    networkRuleSet = @{ defaultAction = 'Deny'; bypass = 'None'; ipRules = @(); virtualNetworkRules = @(); resourceAccessRules = @() }
                    azureFilesIdentityBasedAuthentication = @{ directoryServiceOptions = 'None'; defaultSharePermission = 'None'; activeDirectoryProperties = $null }; tags = $tags
                }
                $Data.model.account = $account; $Data.model.accounts = @($account)
            } else {
                $share = Copy-LeafProfileValue $Plan.definition.share
                $share.id = $Plan.shareId; $share.type = 'Microsoft.Storage/storageAccounts/fileServices/shares'
                $Data.model.share = $share; $Data.model.shares = @($share)
            }
        }
    }
    function New-Fixture {
        $target = Read-LeafTargetSettings "TARGET_TENANT_ID=00000000-0000-0000-0000-000000000001`nTARGET_SUBSCRIPTION_ID=00000000-0000-0000-0000-000000000002`nTARGET_DNS_ZONE_NAME=example.invalid"
        $groupId = '/subscriptions/' + $target.TARGET_SUBSCRIPTION_ID + '/resourceGroups/rg-avd-swc-001'
        $context = @{
            target = $target; definition = Copy-LeafProfileValue $Definition; sources = Copy-LeafProfileValue $Sources
            envSha256 = Get-LeafProfileJsonHash 'synthetic-input'; legacySha256 = Get-LeafProfileJsonHash 'synthetic-pending-intent'
            legacy = @{ phase = 'SubmissionPending'; unknownOutcomeMustNotReplay = $true; resourceGroupId = $groupId; storageAccountName = 'stavdprofilesswc001' }
        }
        $data = @{
            context = $context; previewHash = ''; savedPlan = $null; writes = 0; preflightCalls = 0; failSubmit = ''; failSave = ''
            injectPhase = ''; injectedModel = $null
            saved = @{}; phases = @(); operations = @()
            preflight = @{ nameAvailable = $true; catalog = @{ value = @(@{ name = 'PremiumV2_LRS'; kind = 'FileStorage'; tier = 'Premium'; locations = @('swedencentral'); restrictions = @() }) } }
            model = @{
                context = @{ tenantId = $target.TARGET_TENANT_ID; id = $target.TARGET_SUBSCRIPTION_ID }
                group = @{ id = $groupId; name = 'rg-avd-swc-001'; location = 'swedencentral'; managedBy = $null; tags = @{ project = 'LeafIT'; workload = 'avd'; 'managed-by' = 'bicep'; preserved = 'synthetic' }; properties = @{ provisioningState = 'Succeeded' } }
                accounts = @(); account = $null; shares = @(); share = $null
            }
        }
        $io.Data = $data
        $plan = New-LeafProfilePreview $context 'stavdprofilesswc002' $io
        $data.savedPlan = Copy-LeafProfileValue $plan; $data.previewHash = Get-LeafProfileJsonHash $plan
        return @{ data = $data; plan = $plan; runtime = @{ Phase = 'NotStarted'; MutationRequests = 0; IntentRecorded = $false } }
    }
    $fixture = New-Fixture
    Confirm-Check 'SyntheticTargetAndModel' { Assert-LeafProfileBinding $fixture.plan $fixture.data.context $fixture.data.previewHash $fixture.data.previewHash $fixture.data.savedPlan; Assert-LeafProfileModel $fixture.plan $fixture.data.model 'Absent' }
    Confirm-Check 'SuccessfulLifecycleExactlyTwoCreates' {
        $result = Invoke-LeafProfileLifecycle 'Apply' $fixture.plan $null $fixture.data.previewHash $io $fixture.runtime
        if ($result.Mode -cne 'Verified' -or $fixture.data.writes -ne 2 -or $result.MutationRequests -ne 2 -or -not (Test-LeafProfileEqual $fixture.data.phases @('AccountSubmissionPending', 'AccountVerified', 'ShareSubmissionPending', 'Verification', 'Verified'))) { throw 'LifecycleOrderRejected' }
    }
    $complete = Copy-LeafProfileValue $fixture
    foreach ($mode in @('Apply', 'Verify')) {
        Confirm-Check ('VerifiedRepeat' + $mode) {
            $before = $fixture.data.writes; $preflightBefore = $fixture.data.preflightCalls
            $result = Invoke-LeafProfileLifecycle $mode $fixture.plan $fixture.data.saved.State $fixture.data.previewHash $io @{ Phase = 'NotStarted'; MutationRequests = 0; IntentRecorded = $false }
            if ($result.Mode -cne 'NoChange' -or $result.MutationRequests -ne 0 -or $result.AzureChangesMade -ne 0 -or $fixture.data.writes -ne $before -or $fixture.data.preflightCalls -ne $preflightBefore) { throw 'RepeatReplayedCreate' }
        }
    }
    Confirm-Check 'GroupAndLegacyPreservationProof' {
        if (-not $fixture.data.saved.Verification.originalGroupPreserved -or -not $fixture.data.saved.Verification.legacyIntentPreserved -or $fixture.data.saved.Verification.originalGroupSha256 -cne (Get-LeafProfileJsonHash $fixture.plan.originalGroup) -or $fixture.data.saved.Verification.legacyIntentSha256 -cne $fixture.data.context.legacySha256) { throw 'PreservationProofRejected' }
    }
    foreach ($mutation in @('Subscription', 'Region', 'Name', 'OldName', 'Public', 'SharedKey', 'Tier', 'Capacity', 'Iops', 'Throughput', 'ExtraShare', 'Snapshot', 'Nonce', 'Directory', 'DefaultPermission', 'Group')) {
        $fixture = Copy-LeafProfileValue $complete; $io.Data = $fixture.data
        switch ($mutation) {
            'Subscription' { $fixture.data.model.context.id = '00000000-0000-0000-0000-000000000003' }
            'Region' { $fixture.data.model.account.location = 'germanywestcentral' }
            'Name' { $fixture.plan.storageAccountName = 'invalid' }
            'OldName' { $fixture.plan.storageAccountName = $fixture.data.context.legacy.storageAccountName }
            'Public' { $fixture.data.model.account.publicNetworkAccess = 'Enabled' }
            'SharedKey' { $fixture.data.model.account.allowSharedKeyAccess = $true }
            'Tier' { $fixture.data.model.share.accessTier = 'TransactionOptimized' }
            'Capacity' { $fixture.data.model.share.shareQuota = 101 }
            'Iops' { $fixture.data.model.share.provisionedIops = 3001 }
            'Throughput' { $fixture.data.model.share.provisionedBandwidthMibps = 101 }
            'ExtraShare' { $fixture.data.model.shares += ,(Copy-LeafProfileValue $fixture.data.model.share) }
            'Snapshot' { $fixture.data.model.shares[0].snapshotTime = '2000-01-01T00:00:00Z' }
            'Nonce' { $fixture.data.model.account.tags['operation-id'] = [guid]::NewGuid().ToString('N') }
            'Directory' { $fixture.data.model.account.azureFilesIdentityBasedAuthentication.directoryServiceOptions = 'AD' }
            'DefaultPermission' { $fixture.data.model.account.azureFilesIdentityBasedAuthentication.defaultSharePermission = 'StorageFileDataSmbShareReader' }
            'Group' { $fixture.data.model.group.tags.preserved = 'changed' }
        }
        Confirm-Check ('Reject' + $mutation) { $null = Invoke-LeafProfileLifecycle 'Verify' $fixture.plan $fixture.data.saved.State $fixture.data.previewHash $io $fixture.runtime } -Reject
    }
    foreach ($drift in @('Source', 'Preview', 'Environment', 'Legacy', 'Definition')) {
        $fixture = New-Fixture
        switch ($drift) {
            'Source' { $fixture.data.context.sources.controller = 'A' * 64 }
            'Preview' { $fixture.data.previewHash = 'B' * 64 }
            'Environment' { $fixture.data.context.envSha256 = 'C' * 64 }
            'Legacy' { $fixture.data.context.legacySha256 = 'D' * 64 }
            'Definition' { $fixture.data.context.definition.share.shareQuota = 101 }
        }
        Confirm-Check ('BindingDrift' + $drift) { $null = Invoke-LeafProfileLifecycle 'Apply' $fixture.plan $null (Get-LeafProfileJsonHash $fixture.plan) $io $fixture.runtime } -Reject
        if ($fixture.data.writes -ne 0) { throw 'BindingFailureSubmittedCreate' }
    }
    $fixture = Copy-LeafProfileValue $complete; $io.Data = $fixture.data; $fixture.data.writes = 0; $fixture.data.saved = @{}
    Confirm-Check 'UnownedExistingAccount' { $null = Invoke-LeafProfileLifecycle 'Apply' $fixture.plan $null $fixture.data.previewHash $io $fixture.runtime } -Reject
    if ($fixture.data.writes -or $fixture.data.saved.Count) { throw 'UnownedAccountWasAdoptedOrMutated' }
    foreach ($phase in @('AccountSubmissionPending', 'ShareSubmissionPending')) {
        $fixture = New-Fixture
        $fixture.data.injectPhase = $phase; $fixture.data.injectedModel = Copy-LeafProfileValue $complete.data.model
        $fixture.data.injectedModel.account.tags['operation-id'] = $fixture.plan.nonce
        $fixture.data.injectedModel.accounts[0].tags['operation-id'] = $fixture.plan.nonce
        Confirm-Check ('ResourceAppearsAfterIntent' + $phase) { $null = Invoke-LeafProfileLifecycle 'Apply' $fixture.plan $null $fixture.data.previewHash $io $fixture.runtime } -Reject
        $expectedWrites = if ($phase -ceq 'AccountSubmissionPending') { 0 } else { 1 }
        if ($fixture.data.writes -ne $expectedWrites -or $fixture.data.saved.State.phase -cne $phase) { throw 'FreshInventoryDidNotBlockUpsert' }
    }
    foreach ($phase in @('AccountSubmissionPending', 'AccountVerified', 'ShareSubmissionPending')) {
        $fixture = New-Fixture
        $state = @{ schemaVersion = 1; owner = $fixture.plan.owner; nonce = $fixture.plan.nonce; previewSha256 = $fixture.data.previewHash; phase = $phase; accountCallCompleted = ($phase -cne 'AccountSubmissionPending'); accountReadbackSha256 = 'A' * 64; verificationSha256 = '' }
        Confirm-Check ('AbsentPendingNeverReplays' + $phase) { $null = Invoke-LeafProfileLifecycle 'Apply' $fixture.plan $state $fixture.data.previewHash $io $fixture.runtime } -Reject
        Confirm-Check ('AbsentPendingVerifyDoesNotClear' + $phase) { $null = Invoke-LeafProfileLifecycle 'Verify' $fixture.plan $state $fixture.data.previewHash $io $fixture.runtime } -Reject
        if ($fixture.data.writes -or $fixture.data.saved.Count) { throw 'PendingStateReplayedOrCleared' }
    }
    foreach ($operation in @('Account', 'Share')) {
        $fixture = New-Fixture; $fixture.data.failSubmit = $operation
        Confirm-Check ('NativeFailureAfterIntent' + $operation) { $null = Invoke-LeafProfileLifecycle 'Apply' $fixture.plan $null $fixture.data.previewHash $io $fixture.runtime } -Reject
        $expectedPhase = if ($operation -ceq 'Account') { 'AccountSubmissionPending' } else { 'ShareSubmissionPending' }
        if ($fixture.data.saved.State.phase -cne $expectedPhase -or -not $fixture.runtime.IntentRecorded) { throw 'UncertainIntentLost' }
        $before = $fixture.data.writes
        Confirm-Check ('FailureCannotReplay' + $operation) { $null = Invoke-LeafProfileLifecycle 'Apply' $fixture.plan $fixture.data.saved.State $fixture.data.previewHash $io $fixture.runtime } -Reject
        if ($fixture.data.writes -ne $before) { throw 'FailedCreateReplayed' }
    }
    $fixture = New-Fixture; $fixture.data.failSave = 'AccountSubmissionPending'
    Confirm-Check 'SaverThrowsAfterDurableIntent' { $null = Invoke-LeafProfileLifecycle 'Apply' $fixture.plan $null $fixture.data.previewHash $io $fixture.runtime } -Reject
    if ($fixture.data.writes -or $fixture.data.saved.State.phase -cne 'AccountSubmissionPending') { throw 'SaveUncertaintyRejected' }
    $fixture = Copy-LeafProfileValue $complete; $io.Data = $fixture.data; $fixture.data.writes = 0
    $fixture.data.saved.State.phase = 'ShareSubmissionPending'
    $fixture.data.model.shares = @(); $fixture.data.model.share = $null
    Confirm-Check 'PartialReadbackRemainsPending' { $null = Invoke-LeafProfileLifecycle 'Verify' $fixture.plan $fixture.data.saved.State $fixture.data.previewHash $io $fixture.runtime } -Reject
    if ($fixture.data.saved.State.phase -cne 'ShareSubmissionPending' -or $fixture.data.writes) { throw 'PartialReadbackClearedIntent' }
    $fixture = Copy-LeafProfileValue $complete; $io.Data = $fixture.data; $fixture.data.writes = 0
    $fixture.data.saved.State.phase = 'AccountSubmissionPending'; $fixture.data.saved.State.accountCallCompleted = $false
    Confirm-Check 'FullOwnedVerifyReconciliation' {
        $result = Invoke-LeafProfileLifecycle 'Verify' $fixture.plan $fixture.data.saved.State $fixture.data.previewHash $io @{ Phase = 'NotStarted'; MutationRequests = 0; IntentRecorded = $false }
        if ($result.Mode -cne 'NoChange' -or -not $result.ReconciledPending -or $result.MutationRequests -or $fixture.data.writes -or $fixture.data.saved.State.accountCallCompleted) { throw 'ReadbackReconciliationReplayedOrInventedCompletion' }
    }
    $fixture = New-Fixture; $fixture.data.preflight.nameAvailable = $false
    Confirm-Check 'UnavailableBeforeIntentZeroWrites' { $null = Invoke-LeafProfileLifecycle 'Apply' $fixture.plan $null $fixture.data.previewHash $io $fixture.runtime } -Reject
    if ($fixture.data.saved.Count -or $fixture.data.writes) { throw 'PreIntentFailureWrote' }
    foreach ($catalogMutation in @('Pagination', 'Restriction', 'Duplicate', 'MissingRegion')) {
        $fixture = New-Fixture
        switch ($catalogMutation) {
            'Pagination' { $fixture.data.preflight.catalog.nextLink = 'https://example.invalid/next' }
            'Restriction' { $fixture.data.preflight.catalog.value[0].restrictions = @(@{ type = 'Location'; values = @('swedencentral') }) }
            'Duplicate' { $fixture.data.preflight.catalog.value += ,(Copy-LeafProfileValue $fixture.data.preflight.catalog.value[0]) }
            'MissingRegion' { $fixture.data.preflight.catalog.value[0].locations = @('germanywestcentral') }
        }
        Confirm-Check ('Sku' + $catalogMutation) { $null = Invoke-LeafProfileLifecycle 'Apply' $fixture.plan $null $fixture.data.previewHash $io $fixture.runtime } -Reject
        if ($fixture.data.saved.Count -or $fixture.data.writes) { throw 'SkuFailureWrote' }
    }
    Confirm-Check 'NativeCreateArgumentBoundary' {
        foreach ($operation in @('Account', 'Share')) {
            $arguments = @(Get-LeafProfileCreateArguments $operation $fixture.plan)
            if ('--paid-bursting-enabled' -cin $arguments -or '--subscription' -cnotin $arguments -or '--only-show-errors' -cnotin $arguments -or $arguments[$arguments.IndexOf('--output') + 1] -cne 'none' -or @($arguments | Where-Object { $_ -match '^(?:list-keys|generate-sas|update|delete|--debug|--verbose)$' }).Count) { throw 'NativeMutationBoundaryRejected' }
        }
    }
    $fixture = New-Fixture
    Confirm-Check 'CapturedGitArgumentsReachSharedParser' {
        & {
            $observed = @{ calls = 0 }
            function Invoke-LeafProfileProcess {
                param([string]$Program, [string[]]$Arguments)
                $expected = switch ($observed.calls) {
                    0 { @('-C', 'synthetic-root', 'check-ignore', '--quiet', '--', '.env') }
                    1 { @('-C', 'synthetic-root', 'check-ignore', '--quiet', '--', 'private/') }
                    2 { @('-C', 'synthetic-root', 'ls-files', '--', '.env', 'private') }
                }
                if ($Program -cne 'git' -or -not (Test-LeafProfileEqual $Arguments $expected)) { throw 'SharedParserNativeArgumentsDiffer' }
                $observed.calls++
                return @{ exitCode = 0; stdout = ''; stderr = '' }
            }
            function Read-LeafPrivateTarget {
                param([string]$RepositoryRoot)
                git -C $RepositoryRoot check-ignore --quiet -- .env
                if ($LASTEXITCODE -ne 0) { throw 'SharedParserExitCodeLost' }
                git -C $RepositoryRoot check-ignore --quiet -- private/
                if ($LASTEXITCODE -ne 0) { throw 'SharedParserExitCodeLost' }
                $tracked = @(git -C $RepositoryRoot ls-files -- .env private)
                if ($LASTEXITCODE -ne 0 -or $tracked.Count) { throw 'SharedParserTrackedGuardLost' }
                return @{ synthetic = $true }
            }
            $reply = Read-LeafProfileTarget 'synthetic-root'
            if ($observed.calls -ne 3 -or -not $reply.synthetic) { throw 'SharedParserCaptureFailed' }
        }
    }
    Confirm-Check 'NativeManagementAdapterCompleteAbsenceAndReadFailure' {
        & {
            $observed = @{ calls = 0; denyList = $false }
            function Invoke-LeafProfileAzRead {
                param([string[]]$Arguments)
                $observed.calls++
                if (($Arguments -join ' ') -ceq 'account show') { return $fixture.data.model.context }
                if ($Arguments[-2] -cne '--subscription' -or $Arguments[-1] -cne $fixture.plan.target.subscriptionId) { throw 'ExplicitSubscriptionLost' }
                if (($Arguments[0..1] -join ' ') -ceq 'group show') { return $fixture.data.model.group }
                if (($Arguments[0..2] -join ' ') -cne 'storage account list' -or $observed.denyList) { throw 'SyntheticDeniedListNotAbsence' }
                return ,@()
            }
            $model = Read-LeafProfileNativeModel $fixture.plan $null
            $null = Assert-LeafProfileModel $fixture.plan $model 'Absent'
            if ($observed.calls -ne 3) { throw 'UnexpectedManagementRead' }
            $observed.denyList = $true; $rejected = $false
            try { $null = Read-LeafProfileNativeModel $fixture.plan $null } catch { $rejected = $true }
            if (-not $rejected) { throw 'DeniedListTreatedAsAbsence' }
        }
    }
    Confirm-Check 'NativeJsonArrayAndFailureBoundary' {
        & {
            $native = @{ exitCode = 0; stdout = '[]'; stderr = 'SYNTHETIC_DIAGNOSTIC_NOT_RETURNED' }
            function Invoke-LeafProfileProcess { param($Program, $Arguments) return $native }
            $reply = Invoke-LeafProfileAzRead @('storage', 'account', 'list')
            if ($reply -isnot [array] -or $reply.Count) { throw 'EmptyCollectionShapeLost' }
            $native.exitCode = 1; $rejected = $false
            try { $null = Invoke-LeafProfileAzRead @('storage', 'account', 'list') } catch { $rejected = $_.Exception.Message -ceq 'NativeManagementReadFailed' }
            if (-not $rejected) { throw 'NativeFailureWasNotSanitized' }
        }
    }
    Confirm-Check 'ProvisionedV2TierIsDerivedOnly' {
        $fixture = Copy-LeafProfileValue $complete; $io.Data = $fixture.data
        foreach ($tier in @($null, 'Premium')) {
            $fixture.data.model.share.accessTier = $tier; $fixture.data.model.shares[0].accessTier = $tier
            $null = Assert-LeafProfileModel $fixture.plan $fixture.data.model 'Complete'
        }
        if ($Definition.share.Contains('accessTier') -or '--access-tier' -cin @(Get-LeafProfileCreateArguments 'Share' $fixture.plan)) { throw 'UnsupportedTierStillSubmitted' }
    }
    function Update-RecoveryFixture {
        param($Fixture)
        $previous = $Fixture.rejectionHash
        $Fixture.data.bytes.Rejection = Get-LeafProfileJournalBytes $Fixture.rejection
        $Fixture.rejectionHash = Get-LeafProfileHash ([byte[]]$Fixture.data.bytes.Rejection)
        if ($Fixture.review.rejectionSha256 -ceq $previous) { $Fixture.review.rejectionSha256 = $Fixture.rejectionHash }
        $Fixture.data.bytes.Review = Get-LeafProfileJournalBytes $Fixture.review
        foreach ($kind in $Fixture.data.bytes.Keys) {
            $Fixture.data.expected[$kind] = if ($null -ne $Fixture.data.bytes[$kind]) { Get-LeafProfileHash ([byte[]]$Fixture.data.bytes[$kind]) } else { '' }
        }
    }
    function New-RecoveryFixture {
        param([string]$OldDefinitionMutation)
        $fixture = New-Fixture
        $oldDefinition = Copy-LeafProfileValue $Definition; $oldDefinition.share.accessTier = 'Premium'
        switch ($OldDefinitionMutation) {
            'Extra' { $oldDefinition.share.extra = 'not-approved' }
            'Quota' { $oldDefinition.share.shareQuota = 101 }
            'Iops' { $oldDefinition.share.provisionedIops = 3001 }
            'Throughput' { $oldDefinition.share.provisionedBandwidthMibps = 101 }
            'Account' { $oldDefinition.account.allowSharedKeyAccess = $true }
            'MissingTier' { $null = $oldDefinition.share.Remove('accessTier') }
            'WrongTier' { $oldDefinition.share.accessTier = 'Hot' }
        }
        $original = Copy-LeafProfileValue $fixture.plan; $original.definition = $oldDefinition
        $controllerBytes = [Text.Encoding]::UTF8.GetBytes('SYNTHETIC_FROZEN_CONTROLLER')
        $definitionBytes = Get-LeafProfileJournalBytes $oldDefinition
        $original.sources.controller = Get-LeafProfileHash $controllerBytes
        $original.sources.definition = Get-LeafProfileHash $definitionBytes
        $previewBytes = Get-LeafProfileJournalBytes $original; $originalHash = Get-LeafProfileHash $previewBytes
        $null = & $io.Submit 'Account' $fixture.plan $fixture.data
        $checkpoint = Get-LeafProfileJsonHash (Assert-LeafProfileModel $fixture.plan $fixture.data.model 'Account')
        $state = @{ schemaVersion = 1; owner = $original.owner; nonce = $original.nonce; previewSha256 = $originalHash; phase = 'ShareSubmissionPending'; accountCallCompleted = $true; accountReadbackSha256 = $checkpoint; verificationSha256 = '' }
        $approval = @{ status = 'ExplicitlyApprovedSeparateCliAccountAndShare'; separateAccountRiskExplicitlyAccepted = $true; approvedCloudCreates = 2; previewSha256 = $originalHash; nonce = $original.nonce; target = Copy-LeafProfileValue $original.target; storageAccountName = $original.storageAccountName; storageAccountId = $original.storageAccountId; shareId = $original.shareId }
        $stateBytes = Get-LeafProfileJournalBytes $state; $approvalBytes = Get-LeafProfileJournalBytes $approval
        $archives = [ordered]@{}
        foreach ($entry in @(@{ key = 'controller'; bytes = $controllerBytes }, @{ key = 'definition'; bytes = $definitionBytes }, @{ key = 'preview'; bytes = $previewBytes }, @{ key = 'state'; bytes = $stateBytes }, @{ key = 'approval'; bytes = $approvalBytes })) {
            $archives[$entry.key] = @{ sha256 = Get-LeafProfileHash $entry.bytes; base64 = [Convert]::ToBase64String($entry.bytes) }
        }
        $failureEvent = @{ resourceId = $original.shareId; eventTimestamp = '2000-01-01T00:00:00Z'; operationName = @{ value = 'Microsoft.Storage/storageAccounts/fileServices/shares/write' }; status = @{ value = 'Failed' }; subStatus = @{ value = 'BadRequest' }; correlationId = '00000000-0000-0000-0000-000000000004' }
        $rejection = @{ schemaVersion = 1; status = 'NativeShareCreateTerminalBadRequest'; scope = 'CorrectUnsupportedProvisionedV2AccessTierOnly'; owner = $original.owner; nonce = $original.nonce; previewSha256 = $originalHash; stateSha256 = Get-LeafProfileHash $stateBytes; nativeFailure = $failureEvent; nativeErrorCode = 'AccessTierNotSupported'; archives = $archives; oldNmeIntentSha256 = $original.legacyIntentSha256; envSha256 = $original.envSha256; correctiveResourceScope = 'SameOwnedAccountSameShareSameQuotaIopsBandwidthNoAccountRecreate'; additionalAccountOrOtherResourceApproved = $false; sourceCommit = '45d4cff' }
        $rejectionHash = Get-LeafProfileHash (Get-LeafProfileJournalBytes $rejection)
        $review = @{ schemaVersion = 1; status = 'ExplicitlyReviewedSameShareCorrection'; rejectionSha256 = $rejectionHash; originalPreviewSha256 = $originalHash; nonce = $original.nonce; sources = Copy-LeafProfileValue $Sources; definition = Copy-LeafProfileValue $Definition; originalSameResourceScopeApproved = $true; protectedAccountWriterUnchanged = $true; nativeProcessUnchanged = $true; targetPreservationReviewed = $true }
        $fixture.plan = $original; $fixture.originalPreviewHash = $originalHash; $fixture.rejectionHash = $rejectionHash
        $fixture.rejection = $rejection; $fixture.review = $review
        $fixture.data.recoveryActive = $true; $fixture.data.activityReads = 0; $fixture.data.failActivityRead = 0; $fixture.data.recoveryLoads = 0
        $fixture.data.events = @((Copy-LeafProfileValue $failureEvent))
        $fixture.data.bytes = @{ Preview = $previewBytes; State = $stateBytes; Approval = $approvalBytes; Rejection = $null; Review = $null; Recovery = $null; Verification = $null }
        $fixture.data.expected = @{}; $fixture.data.savedPlan = Copy-LeafProfileValue $original; $fixture.data.previewHash = $originalHash
        $fixture.data.writes = 0; $fixture.data.operations = @()
        Update-RecoveryFixture $fixture
        return $fixture
    }
    $fixture = New-RecoveryFixture
    $metadataEvent = Copy-LeafProfileValue $fixture.rejection.nativeFailure
    $metadataEvent.category = @{ value = 'Administrative'; localizedValue = 'Administrative' }
    $metadataEvent.id = '/subscriptions/' + $fixture.plan.target.subscriptionId + '/providers/Microsoft.Insights/eventtypes/management/values/synthetic'
    $metadataEvent.resourceGroup = $fixture.plan.resourceGroupName
    $metadataEvent.submissionTimestamp = '2000-01-01T00:00:01Z'
    Confirm-Check 'SelectedAdministrativeActivityMetadataAccepted' { Assert-LeafProfileRejectedEvent $fixture.plan $metadataEvent }
    $metadataEvent.submissionTimestamp = '0001-01-01T00:00:00'
    Confirm-Check 'OptionalCliSdkMinimumTimestampAccepted' { Assert-LeafProfileRejectedEvent $fixture.plan $metadataEvent }
    $metadataEvent.properties = @{}
    Confirm-Check 'ActivityResponsePropertiesRejected' { Assert-LeafProfileRejectedEvent $fixture.plan $metadataEvent } -Reject
    foreach ($nameVariant in @('MissingRedundantName', 'ConflictingName')) {
        $fixture = New-RecoveryFixture
        $approval = Read-LeafProfileJsonBytes ([byte[]]$fixture.data.bytes.Approval)
        if ($nameVariant -ceq 'MissingRedundantName') { $null = $approval.Remove('storageAccountName') }
        else { $approval.storageAccountName = 'stavdprofilesswc998' }
        $approvalBytes = Get-LeafProfileJournalBytes $approval
        $fixture.data.bytes.Approval = $approvalBytes
        $fixture.rejection.archives.approval = @{ sha256 = Get-LeafProfileHash $approvalBytes; base64 = [Convert]::ToBase64String($approvalBytes) }
        Update-RecoveryFixture $fixture
        if ($nameVariant -ceq 'MissingRedundantName') {
            Confirm-Check 'OriginalIdBoundApprovalWithoutRedundantName' {
                $result = Invoke-LeafProfileRejectedShareRecovery $fixture.originalPreviewHash $fixture.rejectionHash $io $fixture.runtime
                if ($result.MutationRequests -ne 1 -or -not (Test-LeafProfileEqual $fixture.data.operations @('Share'))) { throw 'IdBoundApprovalRecoveryScopeChanged' }
            }
        } else {
            Confirm-Check 'ConflictingExplicitApprovalNameRejected' { $null = Invoke-LeafProfileRejectedShareRecovery $fixture.originalPreviewHash $fixture.rejectionHash $io $fixture.runtime } -Reject
            if ($fixture.data.writes -or $fixture.data.saved.Count) { throw 'ConflictingApprovalNamePassedIntent' }
        }
    }
    $fixture = New-RecoveryFixture
    Confirm-Check 'BoundRejectedShareRecoveryWritesShareOnly' {
        $beforePreflight = $fixture.data.preflightCalls
        $result = Invoke-LeafProfileRejectedShareRecovery $fixture.originalPreviewHash $fixture.rejectionHash $io $fixture.runtime
        $journal = $fixture.data.saved.Recovery
        if ($result.MutationRequests -ne 1 -or $result.AzureChangesMade -ne 1 -or $result.FullWorkloadAcceptance -or $result.NmeLinkPerformed -or -not (Test-LeafProfileEqual $fixture.data.operations @('Share')) -or $fixture.data.writes -ne 1 -or $fixture.data.preflightCalls -ne $beforePreflight -or $fixture.data.activityReads -ne 2 -or $journal.phase -cne 'Verified' -or $journal.correctedPreviewSha256 -cne $result.PreviewSha256 -or $journal.finalStateSha256 -cne $fixture.data.expected.State -or $journal.verificationFileSha256 -cne $fixture.data.expected.Verification -or $fixture.data.saved.State.accountReadbackSha256 -cne $journal.accountReadbackSha256 -or -not $fixture.data.saved.State.accountCallCompleted -or $fixture.data.expected.Approval -cne $journal.archiveSha256.approval -or $fixture.data.expected.Rejection -cne $fixture.rejectionHash -or -not (Test-LeafProfileEqual $fixture.data.phases @('Recovery:RecoveryIntentRecorded', 'Preview:', 'State:ShareSubmissionPending', 'Recovery:CorrectedShareSubmissionPending', 'Verification:', 'State:Verified', 'Recovery:Verified'))) { throw 'ShareOnlyRecoveryContractFailed' }
    }
    $recoveryComplete = Copy-LeafProfileValue $fixture
    foreach ($mode in @('Verify', 'Apply')) {
        Confirm-Check ('RecoveredOrdinaryNoChange' + $mode) {
            $before = $fixture.data.writes; $preflightBefore = $fixture.data.preflightCalls
            $result = Invoke-LeafProfileLifecycle $mode $fixture.data.savedPlan $fixture.data.saved.State $fixture.data.previewHash $io @{ Phase = 'NotStarted'; MutationRequests = 0; IntentRecorded = $false }
            if ($result.Mode -cne 'NoChange' -or $result.MutationRequests -or $result.AzureChangesMade -or $fixture.data.writes -ne $before -or $fixture.data.preflightCalls -ne $preflightBefore) { throw 'RecoveredOrdinaryModeReplayed' }
        }
    }
    Confirm-Check 'CompletedRecoveryNeverResubmits' { $null = Invoke-LeafProfileRejectedShareRecovery $fixture.originalPreviewHash $fixture.rejectionHash $io $fixture.runtime } -Reject
    if ($fixture.data.writes -ne 1) { throw 'CompletedRecoveryReplayed' }
    foreach ($drift in @('Extra', 'Quota', 'Iops', 'Throughput', 'Account', 'MissingTier', 'WrongTier')) {
        $fixture = New-RecoveryFixture $drift
        Confirm-Check ('RecoveryDefinitionDelta' + $drift) { $null = Invoke-LeafProfileRejectedShareRecovery $fixture.originalPreviewHash $fixture.rejectionHash $io $fixture.runtime } -Reject
        if ($fixture.data.writes -or $fixture.data.saved.Count) { throw 'DefinitionDeltaPassedRecoveryIntent' }
    }
    foreach ($drift in @('Correlation', 'Resource', 'Operation', 'FailureStatus', 'SubStatus', 'Timestamp', 'Success', 'DuplicateFailure', 'Truncated', 'Absence', 'Denied', 'Nonce', 'Approval', 'MissingApproval', 'ArchiveBytes', 'PreviewBytes', 'StateBytes', 'ReviewSources', 'ReviewDefinition', 'ReviewRejection', 'ReviewNonce', 'ReviewFlag', 'ReviewStringFlag', 'Environment', 'Legacy', 'TargetParser', 'JournalSource', 'JournalFunction', 'Group', 'AccountProof', 'AccountSecurity', 'ExistingShare', 'PreviewArgument', 'RejectionArgument', 'RejectionStatus', 'AdditionalScope', 'SourceCommit')) {
        $fixture = New-RecoveryFixture
        switch ($drift) {
            'Correlation' { $fixture.data.events = @((Copy-LeafProfileValue $fixture.rejection.nativeFailure)); $fixture.data.events[0].correlationId = '00000000-0000-0000-0000-000000000005' }
            'Resource' { $fixture.data.events = @((Copy-LeafProfileValue $fixture.rejection.nativeFailure)); $fixture.data.events[0].resourceId += '-other' }
            'Operation' { $fixture.data.events = @((Copy-LeafProfileValue $fixture.rejection.nativeFailure)); $fixture.data.events[0].operationName.value = 'Microsoft.Storage/storageAccounts/write' }
            'FailureStatus' { $fixture.data.events = @((Copy-LeafProfileValue $fixture.rejection.nativeFailure)); $fixture.data.events[0].status.value = 'Started' }
            'SubStatus' { $fixture.data.events = @((Copy-LeafProfileValue $fixture.rejection.nativeFailure)); $fixture.data.events[0].subStatus.value = 'Conflict' }
            'Timestamp' { $fixture.data.events = @((Copy-LeafProfileValue $fixture.rejection.nativeFailure)); $fixture.data.events[0].eventTimestamp = '2000-01-01T00:01:00Z' }
            'Success' { $success = Copy-LeafProfileValue $fixture.rejection.nativeFailure; $success.status.value = 'Succeeded'; $fixture.data.events = @($fixture.rejection.nativeFailure, $success) }
            'DuplicateFailure' { $fixture.data.events = @($fixture.rejection.nativeFailure, $fixture.rejection.nativeFailure) }
            'Truncated' { $fixture.data.events = @(1..10 | ForEach-Object { Copy-LeafProfileValue $fixture.rejection.nativeFailure }) }
            'Absence' { $fixture.data.events = @() }
            'Denied' { $fixture.data.failActivityRead = 1 }
            'Nonce' { $fixture.rejection.nonce = 'a' * 32 }
            'Approval' { $approval = Read-LeafProfileJsonBytes ([byte[]]$fixture.data.bytes.Approval); $approval.separateAccountRiskExplicitlyAccepted = $false; $fixture.data.bytes.Approval = Get-LeafProfileJournalBytes $approval }
            'MissingApproval' { $fixture.data.bytes.Approval = $null }
            'ArchiveBytes' { $fixture.rejection.archives.controller.base64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('SYNTHETIC_CHANGED_CONTROLLER')) }
            'PreviewBytes' { $fixture.data.bytes.Preview = [byte[]](@($fixture.data.bytes.Preview) + @(32)) }
            'StateBytes' { $fixture.data.bytes.State = [byte[]](@($fixture.data.bytes.State) + @(32)) }
            'ReviewSources' { $fixture.review.sources.controller = 'A' * 64 }
            'ReviewDefinition' { $fixture.review.definition.share.provisionedIops = 3001 }
            'ReviewRejection' { $fixture.review.rejectionSha256 = 'A' * 64 }
            'ReviewNonce' { $fixture.review.nonce = 'a' * 32 }
            'ReviewFlag' { $fixture.review.protectedAccountWriterUnchanged = $false }
            'ReviewStringFlag' { $fixture.review.nativeProcessUnchanged = 'true' }
            'Environment' { $fixture.data.context.envSha256 = 'A' * 64 }
            'Legacy' { $fixture.data.context.legacySha256 = 'A' * 64 }
            'TargetParser' { $fixture.data.context.sources.targetParser = 'A' * 64; $fixture.review.sources.targetParser = 'A' * 64 }
            'JournalSource' { $fixture.data.context.sources.journalSource = 'A' * 64; $fixture.review.sources.journalSource = 'A' * 64 }
            'JournalFunction' { $fixture.data.context.sources.journalFunction = 'A' * 64; $fixture.review.sources.journalFunction = 'A' * 64 }
            'Group' { $fixture.data.model.group.tags.preserved = 'changed' }
            'AccountProof' { $fixture.data.model.account.id = $fixture.data.model.account.id.ToUpperInvariant(); $fixture.data.model.accounts[0].id = $fixture.data.model.account.id }
            'AccountSecurity' { $fixture.data.model.account.allowSharedKeyAccess = $true }
            'ExistingShare' { $share = Copy-LeafProfileValue $Definition.share; $share.id = $fixture.plan.shareId; $share.type = 'Microsoft.Storage/storageAccounts/fileServices/shares'; $fixture.data.model.share = $share; $fixture.data.model.shares = @($share) }
            'RejectionStatus' { $fixture.rejection.status = 'ClientDidNotSubmit' }
            'AdditionalScope' { $fixture.rejection.additionalAccountOrOtherResourceApproved = $true }
            'SourceCommit' { $fixture.rejection.sourceCommit = 'not-the-frozen-owner' }
        }
        if (-not $fixture.data.ContainsKey('events')) { $fixture.data.events = @((Copy-LeafProfileValue $fixture.rejection.nativeFailure)) }
        Update-RecoveryFixture $fixture
        if ($drift -ceq 'PreviewArgument') { $fixture.originalPreviewHash = 'A' * 64 }
        if ($drift -ceq 'RejectionArgument') { $fixture.rejectionHash = 'A' * 64 }
        Confirm-Check ('RejectRecovery' + $drift) { $null = Invoke-LeafProfileRejectedShareRecovery $fixture.originalPreviewHash $fixture.rejectionHash $io $fixture.runtime } -Reject
        if ($fixture.data.writes -or $fixture.data.saved.Count) { throw 'InvalidRecoveryEvidencePassedIntent' }
    }
    foreach ($failure in @('IntentSave', 'PreviewSave', 'StateSave', 'PendingSave', 'SecondActivityRead', 'Submit', 'VerificationSave')) {
        $fixture = New-RecoveryFixture
        switch ($failure) {
            'IntentSave' { $fixture.data.failSave = 'RecoveryIntentRecorded' }
            'PreviewSave' { $fixture.data.failSaveKind = 'Preview' }
            'StateSave' { $fixture.data.failSaveKind = 'State' }
            'PendingSave' { $fixture.data.failSave = 'CorrectedShareSubmissionPending' }
            'SecondActivityRead' { $fixture.data.failActivityRead = 2 }
            'Submit' { $fixture.data.failSubmit = 'Share' }
            'VerificationSave' { $fixture.data.failSaveKind = 'Verification' }
        }
        Confirm-Check ('InterruptedRecovery' + $failure) { $null = Invoke-LeafProfileRejectedShareRecovery $fixture.originalPreviewHash $fixture.rejectionHash $io $fixture.runtime } -Reject
        $journal = Read-LeafProfileJsonBytes ([byte[]]$fixture.data.bytes.Recovery)
        $before = $fixture.data.writes
        if (-not $fixture.runtime.IntentRecorded -or $journal.phase -cnotin @('RecoveryIntentRecorded', 'CorrectedShareSubmissionPending') -or $fixture.data.operations -contains 'Account' -or $before -ne $(if ($failure -cin @('Submit', 'VerificationSave')) { 1 } else { 0 })) { throw 'InterruptedRecoveryDidNotRemainPending' }
        Confirm-Check ('InterruptedRecoveryCannotReplay' + $failure) { $null = Invoke-LeafProfileRejectedShareRecovery $fixture.originalPreviewHash $fixture.rejectionHash $io $fixture.runtime } -Reject
        if ($fixture.data.writes -ne $before) { throw 'InterruptedRecoveryReplayed' }
        Confirm-Check ('InterruptedOrdinaryApplyCannotReplay' + $failure) { $null = Invoke-LeafProfileLifecycle 'Apply' $fixture.data.savedPlan (Read-LeafProfileJsonBytes ([byte[]]$fixture.data.bytes.State)) $fixture.data.previewHash $io @{ Phase = 'NotStarted'; MutationRequests = 0; IntentRecorded = $false } } -Reject
        if ($fixture.data.writes -ne $before) { throw 'InterruptedOrdinaryApplyReplayed' }
    }
    $fixture = New-RecoveryFixture; $fixture.data.failRecoveryLoad = 3
    Confirm-Check 'LateDurableReadFailureLeavesRecoveryPending' { $null = Invoke-LeafProfileRejectedShareRecovery $fixture.originalPreviewHash $fixture.rejectionHash $io $fixture.runtime } -Reject
    if ($fixture.runtime.Phase -cne 'CorrectedShareSubmissionPending' -or $fixture.data.saved.Recovery.phase -cne 'CorrectedShareSubmissionPending' -or $fixture.data.writes -ne 1 -or $fixture.data.saved.State.phase -cne 'Verified') { throw 'LateFailureClaimedCompletedRecovery' }
    Confirm-Check 'LateDurableReadFailureCannotReplay' { $null = Invoke-LeafProfileRejectedShareRecovery $fixture.originalPreviewHash $fixture.rejectionHash $io $fixture.runtime } -Reject
    if ($fixture.data.writes -ne 1) { throw 'LateFailureReplayedCorrection' }
    $fixture = Copy-LeafProfileValue $recoveryComplete; $io.Data = $fixture.data
    Confirm-Check 'ImmutableRecoveryJournalCannotChangeOrRestart' {
        $completed = $fixture.data.saved.Recovery
        $intent = Copy-LeafProfileValue $completed; $intent.phase = 'RecoveryIntentRecorded'; $intent.finalStateSha256 = ''; $intent.verificationFileSha256 = ''
        $pending = Copy-LeafProfileValue $intent; $pending.phase = 'CorrectedShareSubmissionPending'
        Assert-LeafProfileRecoveryJournalUpdate $null $intent
        Assert-LeafProfileRecoveryJournalUpdate $intent $pending
        Assert-LeafProfileRecoveryJournalUpdate $pending $completed
        foreach ($field in @('nonce', 'rejectionSha256', 'correctedPreviewSha256', 'accountReadbackSha256')) {
            $changed = Copy-LeafProfileValue $pending; $changed[$field] = 'not-the-frozen-value'
            $rejected = $false
            try { Assert-LeafProfileRecoveryJournalUpdate $intent $changed } catch { $rejected = $true }
            if (-not $rejected) { throw 'RecoveryIdentityWasMutable' }
        }
        $rejected = $false
        try { Assert-LeafProfileRecoveryJournalUpdate $completed $intent } catch { $rejected = $true }
        if (-not $rejected) { throw 'CompletedRecoveryJournalReused' }
    }
    Confirm-Check 'SelectedActivityAdapterExactArguments' {
        & {
            $observed = @{ calls = 0 }
            function Invoke-LeafProfileProcess {
                param([string]$Program, [string[]]$Arguments)
                $expected = @('monitor', 'activity-log', 'list', '--resource-id', $fixture.plan.shareId, '--subscription', $fixture.plan.target.subscriptionId, '--offset', '6h', '--select', 'resourceId', 'eventTimestamp', 'operationName', 'status', 'subStatus', 'correlationId', '--max-events', '10', '--output', 'json', '--only-show-errors')
                if ($Program -cne 'az' -or -not (Test-LeafProfileEqual $Arguments $expected)) { throw 'ActivitySelectionBoundaryChanged' }
                $observed.calls++
                return @{ exitCode = 0; stdout = ConvertTo-Json -InputObject @($fixture.rejection.nativeFailure) -Depth 12 -Compress; stderr = '' }
            }
            $events = Read-LeafProfileNativeRejectedActivity $fixture.plan $null
            Assert-LeafProfileRejectedActivity $fixture.plan $fixture.rejection.nativeFailure $events
            if ($observed.calls -ne 1) { throw 'ActivityAdapterRepeatedNativeRead' }
        }
    }
    $Runtime.FailedCheck = ''
    [pscustomobject]@{ Succeeded = $true; Mode = 'CheckOnly'; Status = 'OfflineChecksPassed'; ChecksPassed = $checks.count; AzureChangesMade = 0; MutationRequests = 0; PrivateInputsRead = $false; NativeCommandsInvoked = 0; CloudAccess = $false; FullWorkloadAcceptance = $false; NmeLinkPerformed = $false }
}

$lock = $null
try {
    $modeCount = [int]$Apply.IsPresent + [int]$Verify.IsPresent + [int]$CheckOnly.IsPresent + [int]$RecoverRejectedShare.IsPresent
    $mode = if ($Apply) { 'Apply' } elseif ($Verify) { 'Verify' } elseif ($CheckOnly) { 'CheckOnly' } elseif ($RecoverRejectedShare) { 'RecoverRejectedShare' } else { 'Preview' }
    $allowed = switch ($mode) { 'Preview' { @('StorageAccountName') } 'Apply' { @('Apply', 'OperatorApproved', 'PreviewSha256') } 'Verify' { @('Verify') } 'CheckOnly' { @('CheckOnly') } 'RecoverRejectedShare' { @('RecoverRejectedShare', 'OperatorApproved', 'PreviewSha256', 'RejectionSha256') } }
    if ($modeCount -gt 1 -or @($PSBoundParameters.Keys | Where-Object { $_ -cnotin $allowed }).Count -or ($mode -ceq 'Preview' -and -not $PSBoundParameters.ContainsKey('StorageAccountName')) -or ($mode -cin @('Apply', 'RecoverRejectedShare') -and (-not $OperatorApproved -or $PreviewSha256 -cnotmatch '^[A-Fa-f0-9]{64}$')) -or ($mode -ceq 'RecoverRejectedShare' -and $RejectionSha256 -cnotmatch '^[A-Fa-f0-9]{64}$')) { throw 'ExplicitModeArgumentsRequired' }
    $sources = Get-LeafProfileSources $root
    . (Join-Path $root 'identity/Target.ps1')
    $writerText = Get-LeafProfileWriterSource (Join-Path $root 'identity/Deploy-PilotCounterpart.ps1')
    . ([scriptblock]::Create($writerText))
    $definition = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'profile-storage.json'))) -AsHashtable -DateKind String
    Assert-LeafProfileDefinition $definition
    if (-not (Test-LeafProfileEqual $sources (Get-LeafProfileSources $root)) -or $sources.journalFunction -cne (Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($writerText)))) { throw 'LoadedPublicSourceChanged' }
    if ($CheckOnly) { Test-LeafProfileStorage $definition $sources $runtime; return }
    Assert-LeafProfilePrivatePaths $root
    $envPath = Join-Path $root '.env'
    $legacyPath = Join-Path $root 'private/avd/profile-storage-state.json'
    $envHash = Get-LeafProfileFileHash $envPath; $legacyHash = Get-LeafProfileFileHash $legacyPath
    $target = Read-LeafProfileTarget $root
    $context = @{ target = $target; definition = $definition; sources = $sources; envSha256 = $envHash; legacySha256 = $legacyHash; legacy = (ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($legacyPath)) -AsHashtable -DateKind String) }
    $paths = @{ Preview = Join-Path $root 'private/avd/profile-storage-cli-preview.json'; State = Join-Path $root 'private/avd/profile-storage-cli-state.json'; Verification = Join-Path $root 'private/avd/profile-storage-cli-verification.json'; Approval = Join-Path $root 'private/avd/profile-storage-cli-approval.json'; Rejection = Join-Path $root 'private/avd/profile-storage-cli-share-rejection.json'; Review = Join-Path $root 'private/avd/profile-storage-cli-share-recovery-review.json'; Recovery = Join-Path $root 'private/avd/profile-storage-cli-share-recovery.json' }
    $current = Invoke-LeafProfileAzRead @('account', 'show')
    Assert-LeafProfileContext @{ target = @{ tenantId = $target.TARGET_TENANT_ID; subscriptionId = $target.TARGET_SUBSCRIPTION_ID } } $current
    $lockPath = Join-Path $root 'private/avd/profile-storage-cli.lock'
    if ([IO.File]::Exists($lockPath) -and ([IO.FileInfo]::new($lockPath)).Length -ne 0) { throw 'UnownedLockRejected' }
    $lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $data = @{ root = $root; context = $context; envPath = $envPath; legacyPath = $legacyPath; paths = $paths; expected = @{}; previewHash = ''; savedPlan = $null; recoveryActive = ($mode -ceq 'RecoverRejectedShare') }
    foreach ($kind in @('Preview', 'State', 'Verification')) { $data.expected[$kind] = if ([IO.File]::Exists($paths[$kind])) { Get-LeafProfileFileHash $paths[$kind] } else { '' } }
    if ($data.recoveryActive) {
        foreach ($kind in @('Approval', 'Rejection', 'Review', 'Recovery')) { $data.expected[$kind] = if ([IO.File]::Exists($paths[$kind])) { Get-LeafProfileFileHash $paths[$kind] } else { '' } }
    }
    $io = @{
        Data = $data; Read = ${function:Read-LeafProfileNativeModel}; Preflight = ${function:Read-LeafProfileNativePreflight}
        ReadFailure = ${function:Read-LeafProfileNativeRejectedActivity}
        LoadRecovery = {
            param($Data)
            $bundle = @{}
            foreach ($kind in @('Preview', 'State', 'Verification', 'Approval', 'Rejection', 'Review', 'Recovery')) {
                $bundle[$kind] = if ([IO.File]::Exists($Data.paths[$kind])) { [IO.File]::ReadAllBytes($Data.paths[$kind]) } else { $null }
            }
            return $bundle
        }
        Check = {
            param($Plan, $Hash, $Data)
            if ((Get-LeafProfileFileHash $Data.envPath) -cne $Data.context.envSha256 -or (Get-LeafProfileFileHash $Data.legacyPath) -cne $Data.context.legacySha256 -or -not (Test-LeafProfileEqual (Get-LeafProfileSources $Data.root) $Data.context.sources)) { throw 'CurrentInputOrSourceChanged' }
            $checked = @('State', 'Verification')
            if ($Data.recoveryActive) { $checked += @('Preview', 'Approval', 'Rejection', 'Review', 'Recovery') }
            foreach ($kind in $checked) {
                $expected = $Data.expected[$kind]; $exists = [IO.File]::Exists($Data.paths[$kind])
                if (($exists -and (-not $expected -or (Get-LeafProfileFileHash $Data.paths[$kind]) -cne $expected)) -or (-not $exists -and $expected)) { throw 'ConcurrentOwnerDocumentChanged' }
            }
            if ($Plan) {
                $actualHash = Get-LeafProfileFileHash $Data.paths.Preview
                $savedPlan = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($Data.paths.Preview)) -AsHashtable -DateKind String
                Assert-LeafProfileBinding $Plan $Data.context $Hash $actualHash $savedPlan
            }
        }
        Submit = {
            param($Operation, $Plan, $Data)
            Assert-LeafProfileContext $Plan (Invoke-LeafProfileAzRead @('account', 'show'))
            $reply = Invoke-LeafProfileProcess 'az' @(Get-LeafProfileCreateArguments $Operation $Plan)
            if ($reply.exitCode -ne 0) { throw 'CreateOutcomeRequiresReadbackOnlyRecovery' }
        }
        Save = {
            param($Kind, $Value, $Data)
            $allowedKinds = @('State', 'Verification')
            if ($Data.recoveryActive) { $allowedKinds += @('Preview', 'Recovery') }
            if ($Kind -cnotin $allowedKinds) { throw 'OwnerDocumentRejected' }
            Assert-LeafProfilePrivatePaths $Data.root
            $path = $Data.paths[$Kind]; $expected = $Data.expected[$Kind]
            if ([IO.File]::Exists($path)) {
                if (-not $expected -or (Get-LeafProfileFileHash $path) -cne $expected) { throw 'OwnerDocumentChanged' }
            } elseif ($expected) { throw 'OwnerDocumentDisappeared' }
            if ($Kind -ceq 'Recovery') {
                $current = if ($expected) { Read-LeafProfileJsonBytes ([IO.File]::ReadAllBytes($path)) } else { $null }
                Assert-LeafProfileRecoveryJournalUpdate $current $Value
            }
            if ($Kind -ceq 'Recovery' -and -not $expected) {
                $stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
                try { $bytes = Get-LeafProfileJournalBytes $Value; $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
            } else { Save-LeafCanaryHostJournal $Value $path }
            if (-not (Test-LeafProfileEqual $Value (ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($path)) -AsHashtable -DateKind String))) { throw 'OwnerDocumentDurabilityNotProven' }
            if ($Data.recoveryActive -and (Get-LeafProfileFileHash $path) -cne (Get-LeafProfileHash (Get-LeafProfileJournalBytes $Value))) { throw 'RecoveryDocumentBytesNotDurable' }
            $Data.expected[$Kind] = Get-LeafProfileFileHash $path
        }
    }
    $null = & $io.Check $null '' $data
    if ($mode -ceq 'RecoverRejectedShare') {
        Invoke-LeafProfileRejectedShareRecovery $PreviewSha256.ToUpperInvariant() $RejectionSha256.ToUpperInvariant() $io $runtime
        return
    }
    if ($mode -ceq 'Preview') {
        if (@($data.expected.Values | Where-Object { $_ }).Count) { throw 'ExistingOwnerDocumentsRequireReview' }
        $plan = New-LeafProfilePreview $context $StorageAccountName $io
        $null = & $io.Check $null '' $data
        Assert-LeafProfilePrivatePaths $root
        if ([IO.File]::Exists($paths.Preview) -or [IO.File]::Exists($paths.State) -or [IO.File]::Exists($paths.Verification)) { throw 'ConcurrentOwnerDocumentAppeared' }
        Save-LeafCanaryHostJournal $plan $paths.Preview
        $hash = Get-LeafProfileFileHash $paths.Preview
        $null = & $io.Check $plan $hash $data
        [pscustomobject]@{ Succeeded = $true; Mode = 'Preview'; Phase = 'Preview'; PreviewSha256 = $hash; ProposedCreateOperations = 2; AzureChangesMade = 0; MutationRequests = 0; NameAvailable = $true; RegionalSkuCatalogVerified = $true; CapacityAvailabilityProven = $false; FullWorkloadAcceptance = $false; NmeLinkPerformed = $false }
        return
    }
    if (-not $data.expected.Preview) { throw 'StoredPreviewRequired' }
    $plan = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($paths.Preview)) -AsHashtable -DateKind String
    $hash = if ($mode -ceq 'Apply') { $PreviewSha256.ToUpperInvariant() } else { $data.expected.Preview }
    $null = & $io.Check $plan $hash $data
    $state = if ($data.expected.State) { ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($paths.State)) -AsHashtable -DateKind String } else { $null }
    Assert-LeafProfileState $state $plan $hash
    if ($data.expected.Verification) {
        $existingProof = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($paths.Verification)) -AsHashtable -DateKind String
        if (-not $state -or $existingProof.owner -cne $plan.owner -or $existingProof.nonce -cne $plan.nonce -or $existingProof.previewSha256 -cne $hash -or ($state.phase -ceq 'Verified' -and (Get-LeafProfileJsonHash $existingProof) -cne $state.verificationSha256)) { throw 'UnownedVerificationDocumentRejected' }
    } elseif ($state -and $state.phase -ceq 'Verified') { throw 'CompletedVerificationDocumentMissing' }
    Invoke-LeafProfileLifecycle $mode $plan $state $hash $io $runtime
} catch {
    $global:LASTEXITCODE = 1
    [pscustomobject]@{ Succeeded = $false; Mode = 'Stopped'; Phase = $runtime.Phase; Status = $(if ($runtime.IntentRecorded) { 'PendingOrOwnedReadbackRequiresReview' } else { 'GuardOrReadbackStopped' }); MutationRequests = $runtime.MutationRequests; OutcomeUnknown = [bool]$runtime.IntentRecorded; FailedOfflineCheck = $runtime.FailedCheck; FullWorkloadAcceptance = $false; NmeLinkPerformed = $false }
} finally { if ($lock) { $lock.Dispose() } }