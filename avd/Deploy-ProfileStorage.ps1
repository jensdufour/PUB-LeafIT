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
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$StorageAccountName,
    [switch]$Apply,
    [switch]$OperatorApproved,
    [string]$PreviewSha256,
    [switch]$Verify,
    [switch]$CheckOnly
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
        share = @{ name = 'profiles'; enabledProtocols = 'SMB'; accessTier = 'Premium'; shareQuota = 100; provisionedIops = 3000; provisionedBandwidthMibps = 100 }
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
        '--access-tier', 'Premium', '--output', 'none', '--only-show-errors')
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
    $paths = @('.env', 'private/', 'private/avd/', 'private/avd/profile-storage-state.json', 'private/avd/profile-storage-cli-preview.json', 'private/avd/profile-storage-cli-state.json', 'private/avd/profile-storage-cli-verification.json', 'private/avd/profile-storage-cli.lock', 'private/avd/profile-storage-cli-state.json.placeholder.tmp')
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
            Assert-LeafProfileBinding $Plan $Data.context $Hash $Data.previewHash $Data.savedPlan
        }
        Save = {
            param($Kind, $Value, $Data)
            $Data.saved[$Kind] = Copy-LeafProfileValue $Value
            $Data.phases += $(if ($Kind -ceq 'State') { $Value.phase } else { 'Verification' })
            if ($Data.injectPhase -and $Data.injectPhase -ceq $Value.phase) { $Data.model = Copy-LeafProfileValue $Data.injectedModel }
            if ($Data.failSave -ceq $Value.phase) { throw 'SyntheticSaveInterruptedAfterDurability' }
        }
        Submit = {
            param($Operation, $Plan, $Data)
            $Data.writes++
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
            saved = @{}; phases = @()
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
    $Runtime.FailedCheck = ''
    [pscustomobject]@{ Succeeded = $true; Mode = 'CheckOnly'; Status = 'OfflineChecksPassed'; ChecksPassed = $checks.count; AzureChangesMade = 0; MutationRequests = 0; PrivateInputsRead = $false; NativeCommandsInvoked = 0; CloudAccess = $false; FullWorkloadAcceptance = $false; NmeLinkPerformed = $false }
}

$lock = $null
try {
    $modeCount = [int]$Apply.IsPresent + [int]$Verify.IsPresent + [int]$CheckOnly.IsPresent
    $mode = if ($Apply) { 'Apply' } elseif ($Verify) { 'Verify' } elseif ($CheckOnly) { 'CheckOnly' } else { 'Preview' }
    $allowed = switch ($mode) { 'Preview' { @('StorageAccountName') } 'Apply' { @('Apply', 'OperatorApproved', 'PreviewSha256') } 'Verify' { @('Verify') } 'CheckOnly' { @('CheckOnly') } }
    if ($modeCount -gt 1 -or @($PSBoundParameters.Keys | Where-Object { $_ -cnotin $allowed }).Count -or ($mode -ceq 'Preview' -and -not $PSBoundParameters.ContainsKey('StorageAccountName')) -or ($mode -ceq 'Apply' -and (-not $OperatorApproved -or $PreviewSha256 -cnotmatch '^[A-Fa-f0-9]{64}$'))) { throw 'ExplicitModeArgumentsRequired' }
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
    $paths = @{ Preview = Join-Path $root 'private/avd/profile-storage-cli-preview.json'; State = Join-Path $root 'private/avd/profile-storage-cli-state.json'; Verification = Join-Path $root 'private/avd/profile-storage-cli-verification.json' }
    $current = Invoke-LeafProfileAzRead @('account', 'show')
    Assert-LeafProfileContext @{ target = @{ tenantId = $target.TARGET_TENANT_ID; subscriptionId = $target.TARGET_SUBSCRIPTION_ID } } $current
    $lockPath = Join-Path $root 'private/avd/profile-storage-cli.lock'
    if ([IO.File]::Exists($lockPath) -and ([IO.FileInfo]::new($lockPath)).Length -ne 0) { throw 'UnownedLockRejected' }
    $lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $data = @{ root = $root; context = $context; envPath = $envPath; legacyPath = $legacyPath; paths = $paths; expected = @{}; previewHash = ''; savedPlan = $null }
    foreach ($kind in @('Preview', 'State', 'Verification')) { $data.expected[$kind] = if ([IO.File]::Exists($paths[$kind])) { Get-LeafProfileFileHash $paths[$kind] } else { '' } }
    $io = @{
        Data = $data; Read = ${function:Read-LeafProfileNativeModel}; Preflight = ${function:Read-LeafProfileNativePreflight}
        Check = {
            param($Plan, $Hash, $Data)
            if ((Get-LeafProfileFileHash $Data.envPath) -cne $Data.context.envSha256 -or (Get-LeafProfileFileHash $Data.legacyPath) -cne $Data.context.legacySha256 -or -not (Test-LeafProfileEqual (Get-LeafProfileSources $Data.root) $Data.context.sources)) { throw 'CurrentInputOrSourceChanged' }
            foreach ($kind in @('State', 'Verification')) {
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
            if ($Kind -cnotin @('State', 'Verification')) { throw 'OwnerDocumentRejected' }
            Assert-LeafProfilePrivatePaths $Data.root
            $path = $Data.paths[$Kind]; $expected = $Data.expected[$Kind]
            if ([IO.File]::Exists($path)) {
                if (-not $expected -or (Get-LeafProfileFileHash $path) -cne $expected) { throw 'OwnerDocumentChanged' }
            } elseif ($expected) { throw 'OwnerDocumentDisappeared' }
            Save-LeafCanaryHostJournal $Value $path
            if (-not (Test-LeafProfileEqual $Value (ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($path)) -AsHashtable -DateKind String))) { throw 'OwnerDocumentDurabilityNotProven' }
            $Data.expected[$Kind] = Get-LeafProfileFileHash $path
        }
    }
    $null = & $io.Check $null '' $data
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