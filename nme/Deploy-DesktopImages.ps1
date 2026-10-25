#requires -Version 7.6
<#
.SYNOPSIS
Previews and verifies the selected Nerdio-owned desktop images with guarded apply stages.
.DESCRIPTION
Uses the image definition for existing Bicep-owned group checks. Verification never
replays creation or capture. Native authentication metadata and Graph GETs validate
the target and caller without decoding service access tokens.
.EXAMPLE
./nme/Deploy-DesktopImages.ps1 -CheckOnly
.EXAMPLE
./nme/Deploy-DesktopImages.ps1 -ImageGeneration 2 -Verify
#>
[CmdletBinding()]
param([switch]$CheckOnly, [switch]$Apply, [switch]$Verify, [switch]$ConnectGraph, [switch]$Interactive, [switch]$AcceptExistingGraphPermissions, [switch]$GalleryOnly, [switch]$ArtifactNetworkOnly, [ValidateSet(1,2)][int]$ImageGeneration = 1, [ValidateSet('base','m365')][string]$CaptureFailedImage, [ValidateSet('base','m365')][string]$CapturePreparedSource, [switch]$ReconcileCatalogSource, [switch]$ReconcileMissingGallery, [switch]$ReconcileSourceOnlyGallery, [switch]$ConfirmNerdioImageJobAbsence)

$ErrorActionPreference = 'Stop'
if (($CheckOnly -and ($Apply -or $Verify -or $ConnectGraph)) -or ($Apply -and $Verify)) { throw 'Run offline checks, preview, apply and verification separately.' }
if ($Interactive -and (-not $ConnectGraph -or $CheckOnly)) { throw 'Native Graph sign-in requires explicit -ConnectGraph -Interactive outside offline checks.' }
if ($AcceptExistingGraphPermissions -and (-not $ConnectGraph -or -not $Interactive -or $CheckOnly)) { throw 'Existing-permission acknowledgement requires explicit -ConnectGraph -Interactive outside offline checks.' }
if ($ArtifactNetworkOnly -and ($GalleryOnly -or $ReconcileCatalogSource -or $ReconcileMissingGallery -or $ReconcileSourceOnlyGallery -or $ConfirmNerdioImageJobAbsence)) { throw 'Artifact-network provisioning is a separate explicit stage.' }
if ($CaptureFailedImage -and (-not $Apply -or $Verify -or $CheckOnly -or $GalleryOnly -or $ArtifactNetworkOnly -or $ReconcileCatalogSource -or $ReconcileMissingGallery -or $ConfirmNerdioImageJobAbsence)) { throw 'Capture recovery requires its own explicit apply stage and selected owned image.' }
if ($ImageGeneration -eq 2 -and ($CaptureFailedImage -or $ReconcileCatalogSource -or $ReconcileMissingGallery -or ($ConfirmNerdioImageJobAbsence -and -not $ReconcileSourceOnlyGallery))) { throw 'The clean generation uses source preparation before capture, not legacy failed-job recovery.' }
if ($CapturePreparedSource -and ($ImageGeneration -ne 2 -or -not $Apply -or $CheckOnly -or $Verify -or $GalleryOnly -or $ArtifactNetworkOnly -or $CaptureFailedImage)) { throw 'Prepared-source capture requires its own explicit apply in the clean generation.' }
if ($ReconcileCatalogSource -and (-not $Apply -or $CheckOnly -or $Verify -or $GalleryOnly -or -not $ConfirmNerdioImageJobAbsence)) { throw 'Catalog-source reconciliation requires explicit apply and fresh complete hidden-image-job absence confirmation.' }
if ($ReconcileMissingGallery -and (-not $Apply -or $CheckOnly -or $Verify -or $GalleryOnly -or $ReconcileCatalogSource -or -not $ConfirmNerdioImageJobAbsence)) { throw 'Missing-gallery reconciliation requires explicit apply and fresh complete hidden-image-job absence confirmation.' }
if ($ReconcileSourceOnlyGallery -and ($ImageGeneration -ne 2 -or -not $Apply -or $CheckOnly -or $Verify -or $GalleryOnly -or $ArtifactNetworkOnly -or $CapturePreparedSource -or $CaptureFailedImage -or $ReconcileCatalogSource -or $ReconcileMissingGallery -or -not $ConfirmNerdioImageJobAbsence)) { throw 'Source-only gallery rejection reconciliation requires its exact separate clean-generation apply and fresh complete hidden-job absence confirmation.' }
if ($ConfirmNerdioImageJobAbsence -and -not ($ReconcileCatalogSource -or $ReconcileMissingGallery -or $ReconcileSourceOnlyGallery)) { throw 'Job-absence confirmation is only valid for an explicit pre-job rejection reconciliation.' }
$repo = Split-Path $PSScriptRoot -Parent
. (Join-Path $repo 'identity/Target.ps1')
. (Join-Path $PSScriptRoot 'RestApi.ps1')
$definitionPath = Join-Path $PSScriptRoot 'desktop-images.json'
$definition = Get-Content -LiteralPath $definitionPath -Raw | ConvertFrom-Json -AsHashtable

function New-LeafDesktopImagePlan {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions','',Justification='Returns only an in-memory plan; no external state is changed.')]
    param($Definition, [string]$SubscriptionId, [string]$Location, [string]$RegionCode, [string]$Instance, [string]$NetworkId, [string]$Subnet, $Sources, [ValidateSet(1,2)][int]$Generation = 1)
    $parsed = [guid]::Empty
    if (-not [guid]::TryParse($SubscriptionId, [ref]$parsed) -or $parsed -eq [guid]::Empty -or $Location -cne 'swedencentral' -or $RegionCode -cne 'swc' -or $Instance -notmatch '^[0-9]{1,3}$') { throw 'Explicit target identity and Sweden Central placement are required.' }
    if ($Definition.schemaVersion -ne 1 -or $Definition.logicalKey -cne 'avd.demo.desktop-images' -or $Definition.location -cne $Location -or $Definition.regionCode -cne $RegionCode -or $Definition.workload -cne 'avd' -or $Definition.vmSize -cne 'Standard_D2s_v5' -or $Definition.diskSizeGiB -ne 128 -or $Definition.storageType -cne 'StandardSSD_LRS' -or $Definition.images.Count -ne 2) { throw 'The definition differs from the selected two small demo images.' }
    if ($Definition.joinToAd -cne $false -or $Definition.createImageObject -cne $true -or $Definition.powerOnAfterCapture -cne $false -or $Definition.galleryReplicaCount -ne 1 -or $Definition.securityProfile.securityType -cne 'TrustedLaunch' -or $Definition.securityProfile.secureBootEnabled -cne $true -or $Definition.securityProfile.vTpmEnabled -cne $true) { throw 'Domain join, running build VMs or weaker image security are outside this operation.' }
    $subscription = $parsed.ToString()
    $networkPrefix = '/subscriptions/' + $subscription + '/resourceGroups/'
    if (-not $NetworkId.StartsWith($networkPrefix, [StringComparison]::OrdinalIgnoreCase) -or $NetworkId -notmatch '/providers/Microsoft.Network/virtualNetworks/[a-zA-Z0-9_.-]+$' -or $Subnet -cne 'snet-avd') { throw 'Use the existing target workload network and subnet.' }
    $group = 'rg-avd-' + $RegionCode + '-' + $Instance
    $groupId = '/subscriptions/' + $subscription + '/resourceGroups/' + $group
    $galleryId = $groupId + '/providers/Microsoft.Compute/galleries/gal_avd_' + $RegionCode + '_' + $Instance
    $vmInstance = if ($Generation -eq 1) { $Instance } else { ([int]$Instance + 1).ToString(('0' * $Instance.Length)) }
    if ($vmInstance.Length -gt 3) { throw 'The explicit clean image generation exceeds the reviewed CAF instance width.' }
    $imageTags = [ordered]@{}
    foreach ($key in $Definition.tags.PSBase.Keys) { $imageTags[$key] = $Definition.tags[$key] }
    if ($Generation -eq 2) { $imageTags['source-key'] = $Definition.tags['source-key'] + '.g2' }
    $images = @(foreach ($specification in $Definition.images) {
        if ($specification.logicalKey -cnotin @('base','m365') -or $specification.nameComponent -cne $specification.logicalKey -or $specification.publisher -cne 'MicrosoftWindowsDesktop') { throw 'An unselected image source or name was requested.' }
        $expectedOffer = if ($specification.logicalKey -ceq 'base') { 'windows-11' } else { 'office-365' }
        $expectedSku = if ($specification.logicalKey -ceq 'base') { 'win11-25h2-avd' } else { 'win11-25h2-avd-m365' }
        if ($specification.offer -ine $expectedOffer -or $specification.sku -cne $expectedSku) { throw 'Only the selected Windows 11 25H2 Microsoft sources are allowed.' }
        $source = [string]$Sources[$specification.logicalKey]
        $parts = $source.Split('/')
        if ($parts.Count -ne 4 -or $parts[0] -ine $specification.publisher -or $parts[1] -ine $specification.offer -or $parts[2] -cne $specification.sku -or $parts[3] -notmatch '^\d+\.\d+\.\d+$') { throw 'Each source must be pinned to its exact Microsoft Marketplace version.' }
        $name = 'vm-' + $specification.nameComponent + '-' + $RegionCode + '-' + $vmInstance
        if ($name.Length -gt 15) { throw 'The Windows VM name exceeds its resource-specific limit.' }
        $payload = [ordered]@{
            imageId = [ordered]@{ subscriptionId = $subscription; resourceGroup = $group; name = $name }
            sourceImageId = ($parts[0..2] -join '/') + '/latest'
            vmSize = $Definition.vmSize
            storageType = $Definition.storageType
            diskSize = $Definition.diskSizeGiB
            networkId = $NetworkId
            subnet = $Subnet
            adConfigId = $null
            localAdminCredentials = $null
            description = $specification.description
            noImageObjectRequired = $Generation -eq 2
            enableTimezoneRedirection = $true
            scriptedActions = @()
            skipRemoveProfiles = $false
            uninstallFSLogix = $true
            tags = $imageTags
            securityProfile = $Definition.securityProfile
            galleryImage = [ordered]@{ galleryId = $galleryId; targetRegions = @($Location); setInactive = $false; replicaCount = 1; hibernationSupported = $false; imageSecurityType = 'TrustedLaunch'; osState = 'Generalized'; versionIncrementType = 'Revision' }
            installCertificates = $false
            enableAppvClientService = $false
            applicationsTarget = 'Source'
            scriptedActionTarget = 'Source'
        }
        $captureGallery = $payload.galleryImage
        if ($Generation -eq 2) { $payload.galleryImage = $null }
        $imagePlan = [ordered]@{ logicalKey = $specification.logicalKey; name = $name; vmId = $groupId + '/providers/Microsoft.Compute/virtualMachines/' + $name; pinnedSourceImageId = $source; requiredSourceVersion = $parts[3]; body = [ordered]@{ jobPayload = $payload; failurePolicy = [ordered]@{ restart = $false; cleanup = $false } } }
        if ($Generation -eq 2) { $imagePlan.captureGalleryImage = $captureGallery }
        $imagePlan
    })
    if (@($images | ForEach-Object { $_.logicalKey } | Sort-Object -Unique).Count -ne 2) { throw 'Duplicate image logical keys are not allowed.' }
    return [ordered]@{ subscriptionId = $subscription; resourceGroupName = $group; galleryId = $galleryId; location = $Location; networkId = $NetworkId; subnet = $Subnet; images = $images }
}

function Assert-LeafDesktopImageGroupOwnership {
    param($Group, $Definition)
    if ([string]::IsNullOrWhiteSpace([string]$Definition.tags.project) -or [string]$Definition.tags.workload -cne 'avd' -or $Group.Tags['project'] -cne $Definition.tags.project -or $Group.Tags['workload'] -cne $Definition.tags.workload -or $Group.Tags['managed-by'] -cne 'bicep') { throw 'The existing disposable workload group has not passed ownership checks.' }
}

function Get-LeafDesktopImageAction {
    param([bool]$Exists, $Entry, [switch]$Reconciled)
    if ($Entry -and ($Entry.jobId -is [int] -or $Entry.jobId -is [long]) -and $Entry.jobId -gt 0) { return 'ObserveJob' }
    if (-not $Exists -and $Reconciled -and $Entry.phase -cin @('RejectedCatalogSourceReconciled','RejectedMissingGalleryReconciled','RejectedSourceOnlyGalleryReconciled')) { return 'Create' }
    if ($Exists -or $Entry) { throw 'An unowned image, unresolved request or missing owned job must be reviewed; creates are never replayed.' }
    return 'Create'
}

function Assert-LeafDesktopImageCaptureRecovery {
    param($Entry, $Specification, $Job, $Diagnostic, $NetworkEvidence, [string]$Binding)
    if (-not $Entry -or $Entry.captureJobId -or $Entry.captureIntendedUtc -or $Job.id -ne $Entry.jobId -or $Job.jobStatus -cne 'Failed' -or $Job.jobType -cne 'CreateDesktopImage' -or $Entry.vmId -ine $Specification.vmId -or $Entry.requiredSourceVersion -cne $Specification.requiredSourceVersion) { throw 'Only the exact failed owned create with no previous capture attempt can enter capture recovery.' }
    if ($Diagnostic.bindingSha256 -cne $Binding -or $Diagnostic.jobId -ne $Entry.jobId -or $Diagnostic.rawTaskResultReceivedOnDevice -cne $false -or $Diagnostic.diagnostic.ArtifactDownloadMentioned -cne $true -or $Diagnostic.diagnostic.HttpForbiddenMentioned -cne $true -or $NetworkEvidence.bindingSha256 -cne $Binding -or $NetworkEvidence.complete -cne $true -or $NetworkEvidence.privateDnsAndApprovedWorkloadEndpointVerified -cne $true -or $NetworkEvidence.managementEndpointsAndStorageSecurityPreserved -cne $true) { throw 'Capture recovery requires the exact sanitized download-403 proof and completed private artifact-path repair.' }
}

function Get-LeafDesktopImageCaptureBody {
    param($Specification)
    $gallery = if ($Specification.captureGalleryImage) { $Specification.captureGalleryImage } else { $Specification.body.jobPayload.galleryImage }
    return [ordered]@{
        jobPayload = [ordered]@{ changelog = 'Demo image capture after verified private artifact connectivity repair and source preparation.'; powerOnVm = $false; scriptedActions = @(); galleryImage = $gallery; skipRemoveProfiles = $false; tags = $Specification.body.jobPayload.tags; installCertificates = $false; enableAppvClientService = $false; retainOldImage = $true; applicationsTarget = 'Source'; scriptedActionTarget = 'Source' }
        failurePolicy = [ordered]@{ restart = $false; cleanup = $false }
    }
}

function Assert-LeafPreparedSourceCapture {
    param($Receipt, $Entry, $Specification, [string]$Binding, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    if ($Entry.sourceOnlyRequested -cne $true -or $Entry.captureIntendedUtc -or $Entry.captureJobId -or $Receipt.bindingSha256 -cne $Binding -or $Receipt.nativeJobId -ne $Entry.jobId -or $Receipt.cloneId -ine $Specification.vmId -or $Receipt.sourceImagePreparation -cne $true -or $Receipt.lastResult.FullyDecrypted -cne $true -or $Receipt.lastResult.OriginalProtectionStatus -ne 0 -or $Receipt.lastResult.DomainJoined -cne $false -or $Receipt.lastResult.EntraJoined -cne $false -or $Receipt.lastResult.FvePolicyCount -ne 0 -or $Receipt.lastResult.RecoveryKeyRead -cne $false -or $Receipt.lastResult.EncryptionPolicyChanged -cne $false) { throw 'Capture requires the exact unprotected workgroup source-only image and its complete preparation proof, with no prior capture request.' }
    $checked = [DateTimeOffset]::Parse($Receipt.checkedUtc,[Globalization.CultureInfo]::InvariantCulture)
    if ($checked -lt $Now.AddMinutes(-5) -or $checked -gt $Now.AddMinutes(1)) { throw 'Refresh the exact source volume preparation readback before capture.' }
}

function Assert-LeafDesktopImageDnsAvailability {
    param([object[]]$DnsServers, [object[]]$Controllers)
    if ($DnsServers.Count -eq 0) { return }
    if ($Controllers.Count -ne 2 -or @($Controllers | Where-Object { @($_.Statuses | Where-Object { $_.Code -ceq 'PowerState/running' }).Count -eq 1 }).Count -ne 2) { throw 'The custom DNS dependency is not currently available. Use the existing DC operating window or separately approve temporary power; this controller never starts DCs or changes DNS.' }
}

function Assert-LeafDesktopImageRejectedHttpStatus {
    param($Entry, [int]$ExpectedStatus)
    if (-not $Entry -or ($Entry.lastHttpStatus -isnot [int] -and $Entry.lastHttpStatus -isnot [long]) -or $Entry.lastHttpStatus -ne $ExpectedStatus) { throw 'Recovery requires the actual retained HTTP rejection; unknown responses and transport failures cannot be reclassified.' }
}

function Assert-LeafSourceOnlyGalleryRejection {
    param($OriginalPlan, $ExpectedPlan, $Entry)
    Assert-LeafDesktopImageRejectedHttpStatus $Entry 400
    if ($Entry.jobId -or $Entry.sourceOnlyRequested -cne $true -or $Entry.phase -cne 'CreatePending') { throw 'Only the exact retained source-only pre-job validation rejection can be reconciled.' }
    $originalExpected = $ExpectedPlan | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
    foreach ($image in $originalExpected.images) { $image.body.jobPayload.galleryImage = $image.captureGalleryImage; $null = $image.Remove('captureGalleryImage') }
    if (($OriginalPlan | ConvertTo-Json -Depth 30 -Compress) -cne ($originalExpected | ConvertTo-Json -Depth 30 -Compress)) { throw 'The rejected source-only request differs by more than the diagnosed gallery field combination.' }
}

function Assert-LeafDesktopImageGraphScopeSet {
    param([string[]]$Granted, [switch]$AcceptExistingPermissions)
    $required = @('Application.Read.All','Organization.Read.All')
    $allowed = $required + @('User.Read','openid','profile','email','offline_access')
    if (@($required | Where-Object { $_ -notin $Granted }).Count -or (-not $AcceptExistingPermissions -and @($Granted | Where-Object { $_ -notin $allowed }).Count)) { throw 'The native image-preflight Graph session lacks the selected reads or includes unacknowledged existing permissions; no deployment was attempted.' }
}

function Assert-LeafDesktopImageNativeAuthenticationMetadata {
    param($Result, [string]$TenantId, [string]$CallerAccount, [switch]$AcceptExistingPermissions)
    if (-not $Result -or $Result.TenantId -ine $TenantId -or [string]::IsNullOrWhiteSpace($CallerAccount) -or $Result.Account.Username -ine $CallerAccount -or $Result.ExpiresOn -isnot [DateTimeOffset] -or $Result.ExpiresOn -le [DateTimeOffset]::UtcNow.AddMinutes(2)) { throw 'The native authentication metadata does not match the target, existing Azure caller or required token lifetime.' }
    $scopes = @($Result.Scopes | ForEach-Object { ([string]$_) -creplace '^https://graph\.microsoft\.com/', '' })
    Assert-LeafDesktopImageGraphScopeSet $scopes -AcceptExistingPermissions:$AcceptExistingPermissions
    if ('User.Read' -cnotin $scopes) { throw 'The native device flow requires the explicit caller read for authoritative identity verification.' }
}

function New-LeafDesktopImageDeviceCodeCallback {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions','',Justification='Creates a cached in-memory callback only; no external resource is changed.')]
    param([type]$DeviceCodeType)
    $displayType = 'LeafDesktopImageDeviceCodeDisplay' -as [type]
    if (-not $displayType) {
        Add-Type -TypeDefinition @'
using System;
using System.Threading.Tasks;
public static class LeafDesktopImageDeviceCodeDisplay {
    public static Task Show<TDeviceCode>(TDeviceCode result) {
        Console.WriteLine(typeof(TDeviceCode).GetProperty("Message").GetValue(result));
        return Task.CompletedTask;
    }
}
'@ -ErrorAction Stop
        $displayType = 'LeafDesktopImageDeviceCodeDisplay' -as [type]
    }
    $callbackType = [Func``2].MakeGenericType([type[]]@($DeviceCodeType,[Threading.Tasks.Task]))
    $method = $displayType.GetMethod('Show').MakeGenericMethod([type[]]@($DeviceCodeType))
    return $method.CreateDelegate($callbackType)
}

function Save-LeafDesktopImageDocument {
    param([string]$Path, $Document)
    $temporary = $Path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try { [IO.File]::WriteAllText($temporary, ($Document | ConvertTo-Json -Depth 35), [Text.UTF8Encoding]::new($false)); [IO.File]::Move($temporary, $Path, $true) }
    finally { if (Test-Path -LiteralPath $temporary) { [IO.File]::Delete($temporary) } }
}

function Assert-LeafDesktopGalleryWhatIf {
    param($Result, [string]$GalleryId)
    $changes = @($Result.Changes | Where-Object { $_.ChangeType -notin @('NoChange','Ignore') })
    if ($Result.Status -ne 'Succeeded' -or $changes.Count -ne 1 -or $changes[0].ChangeType -ne 'Create' -or $changes[0].FullyQualifiedResourceId -ine $GalleryId) { throw 'The gallery preview is not the exact single expected create.' }
}

function Assert-LeafImageArtifactNetworkWhatIf {
    param($Result, [string[]]$ExpectedIds)
    $changes = @($Result.Changes | Where-Object { $_.ChangeType -notin @('NoChange','Ignore') })
    if ($Result.Status -ne 'Succeeded' -or $ExpectedIds.Count -ne 4 -or $changes.Count -ne 4 -or @($changes | Where-Object { $_.ChangeType -ne 'Create' -or $_.FullyQualifiedResourceId -notin $ExpectedIds }).Count) { throw 'The artifact-network preview is not the exact four reviewed creates.' }
}

function Assert-LeafImageStorageSecurityPreserved {
    param($Actual, $Original)
    foreach ($key in @('publicNetworkAccess','allowBlobPublicAccess','supportsHttpsTrafficOnly','minimumTlsVersion','allowSharedKeyAccess')) {
        if ($null -eq $Actual.$key -or $null -eq $Original.$key -or $Actual.$key -cne $Original.$key) { throw 'An unrelated storage security/authentication property changed or could not be read.' }
    }
}

function Initialize-LeafImageArtifactNetwork {
    param($Plan, $Definition, [string]$Binding, [switch]$Apply)
    $installation = Get-Content -LiteralPath (Join-Path $repo 'private/nme/installation-plan.json') -Raw | ConvertFrom-Json -AsHashtable
    $accounts = @(Get-AzResource -ResourceGroupName $installation.resourceGroupName -ResourceType 'Microsoft.Storage/storageAccounts' -ExpandProperties -ErrorAction Stop | Where-Object { $_.Tags['NMW_OBJECT_TYPE'] -ceq 'CUSTOM_SCRIPTS_STORAGE_ACCOUNT' -or $_.Tags['role'] -ceq 'CUSTOM_SCRIPTS_STORAGE_ACCOUNT' })
    if ($accounts.Count -ne 1 -or $accounts[0].Properties.publicNetworkAccess -cne 'Disabled' -or $accounts[0].Properties.allowBlobPublicAccess -cne $false -or $accounts[0].Properties.supportsHttpsTrafficOnly -cne $true) { throw 'The exact private vendor Scripted Actions storage account is unverified.' }
    $storage = $accounts[0]
    $groupId = '/subscriptions/' + $Plan.subscriptionId + '/resourceGroups/' + $Plan.resourceGroupName
    $instance = $Plan.resourceGroupName.Split('-')[-1]
    if ($instance -notmatch '^[0-9]{1,3}$' -or -not ([string]$storage.ResourceId).StartsWith('/subscriptions/' + $Plan.subscriptionId + '/', [StringComparison]::OrdinalIgnoreCase)) { throw 'The artifact network must remain in the exact target subscription and reviewed workload group.' }
    $suffix = [string](Get-AzContext).Environment.StorageEndpointSuffix
    if ($suffix -notmatch '^[a-z0-9.]+$') { throw 'The current Azure storage DNS suffix is unverified.' }
    $zoneName = 'privatelink.blob.' + $suffix
    $zoneId = $groupId + '/providers/Microsoft.Network/privateDnsZones/' + $zoneName
    $endpointId = $groupId + '/providers/Microsoft.Network/privateEndpoints/pep-avd-artifacts-swc-' + $instance
    $linkId = $zoneId + '/virtualNetworkLinks/link-avd-artifacts-swc-' + $instance
    $zoneGroupId = $endpointId + '/privateDnsZoneGroups/blob'
    $expectedIds = @($zoneId,$linkId,$endpointId,$zoneGroupId)
    $tags = [ordered]@{}
    foreach ($key in $Definition.tags.PSBase.Keys) { $tags[$key] = $Definition.tags[$key] }
    $tags['managed-by'] = 'bicep'
    $tags['source-key'] = 'avd.demo.desktop-images.artifact-network'
    $existing = @($expectedIds | ForEach-Object { $version = if ($_ -like '*/Microsoft.Network/privateDnsZones/*') { '2024-06-01' } else { '2024-05-01' }; Read-LeafDesktopImageArm ($_ + '?api-version=' + $version) -AllowNotFound } | Where-Object { $null -ne $_ })
    if ($existing.Count -notin @(0,4)) { throw 'Artifact-network provisioning is partial; inspect the retained deployment before another apply.' }
    $evidencePath = Join-Path $repo 'private/avd/desktop-artifact-network-verification.json'
    $evidence = if (Test-Path -LiteralPath $evidencePath) { Get-Content -LiteralPath $evidencePath -Raw | ConvertFrom-Json -AsHashtable -Depth 45 -DateKind String } else { @{ bindingSha256 = $Binding; resourceIds = $expectedIds; storageId = $storage.ResourceId; originalStorageProperties = $storage.Properties; originalStorageTags = $storage.Tags } }
    if ($evidence.bindingSha256 -cne $Binding -or $evidence.storageId -ine $storage.ResourceId -or @(Compare-Object @($evidence.resourceIds | Sort-Object) @($expectedIds | Sort-Object)).Count) { throw 'The artifact-network receipt belongs to another target or definition.' }
    $module = Join-Path $repo 'avd/image-artifact-network.bicep'
    $evidence.definitionSha256 = (Get-FileHash -LiteralPath $module -Algorithm SHA256).Hash
    $changed = $false
    if (-not $existing.Count) {
        $compiled = & az bicep build --file $module --stdout
        if ($LASTEXITCODE -ne 0) { throw 'The artifact-network definition did not compile.' }
        $template = ($compiled -join [Environment]::NewLine) | ConvertFrom-Json -AsHashtable -Depth 60
        $parameters = @{ location = $Plan.location; instance = $instance; workloadNetworkId = $Plan.networkId; storageAccountId = $storage.ResourceId; tags = $tags }
        $preview = Get-AzResourceGroupDeploymentWhatIfResult -ResourceGroupName $Plan.resourceGroupName -TemplateObject $template -TemplateParameterObject $parameters -ErrorAction Stop
        Assert-LeafImageArtifactNetworkWhatIf $preview $expectedIds
        $evidence.exactFourCreatePreviewVerified = $true
        if (-not $Apply) { $evidence.complete = $false; Save-LeafDesktopImageDocument $evidencePath $evidence; return [pscustomobject]@{ Mode = 'Preview'; ArtifactNetworkOnly = $true; ExactFourCreatesVerified = $true; CloudDeploymentRequests = 0; ImageRequests = 0 } }
        $evidence.phase = 'DeploymentPending'
        Save-LeafDesktopImageDocument $evidencePath $evidence
        Assert-LeafTargetContext $settings (Get-AzContext)
        try { $deployment = New-AzResourceGroupDeployment -Name ('avd-image-artifacts-' + $instance) -ResourceGroupName $Plan.resourceGroupName -TemplateObject $template -TemplateParameterObject $parameters -ErrorAction Stop }
        catch { throw 'The artifact-network deployment stopped; inspect the exact retained deployment. No raw service response was displayed.' }
        if ($deployment.ProvisioningState -ne 'Succeeded') { throw 'The artifact-network deployment has not completed successfully.' }
        $changed = $true
    }
    $zone = Read-LeafDesktopImageArm ($zoneId + '?api-version=2024-06-01')
    $link = Read-LeafDesktopImageArm ($linkId + '?api-version=2024-06-01')
    $endpoint = Read-LeafDesktopImageArm ($endpointId + '?api-version=2024-05-01')
    $zoneGroup = Read-LeafDesktopImageArm ($zoneGroupId + '?api-version=2024-05-01')
    foreach ($resource in @($zone,$link,$endpoint)) { foreach ($key in $tags.PSBase.Keys) { if ($resource.tags[$key] -cne $tags[$key]) { throw 'An artifact-network resource has conflicting or missing ownership tags.' } } }
    if ($link.properties.virtualNetwork.id -ine $Plan.networkId -or $link.properties.registrationEnabled -cne $false -or $link.properties.virtualNetworkLinkState -cne 'Completed' -or $endpoint.properties.subnet.id -ine ($Plan.networkId + '/subnets/' + $Plan.subnet) -or $endpoint.properties.provisioningState -cne 'Succeeded') { throw 'The artifact network is not converged in the selected workload subnet.' }
    $connections = @($endpoint.properties.privateLinkServiceConnections)
    if ($connections.Count -ne 1 -or $connections[0].properties.privateLinkServiceId -ine $storage.ResourceId -or @($connections[0].properties.groupIds).Count -ne 1 -or $connections[0].properties.groupIds[0] -cne 'blob' -or $connections[0].properties.privateLinkServiceConnectionState.status -cne 'Approved') { throw 'The artifact endpoint does not match its exact approved blob-storage target.' }
    $configs = @($zoneGroup.properties.privateDnsZoneConfigs)
    if ($configs.Count -ne 1 -or $configs[0].properties.privateDnsZoneId -ine $zoneId) { throw 'The artifact endpoint does not use only its isolated private DNS zone.' }
    $record = Read-LeafDesktopImageArm ($zoneId + '/A/' + $storage.Name + '?api-version=2024-06-01')
    $nic = Read-LeafDesktopImageArm ($endpoint.properties.networkInterfaces[0].id + '?api-version=2024-05-01')
    $address = [string]$nic.properties.ipConfigurations[0].properties.privateIPAddress
    if (@($record.properties.aRecords).Count -ne 1 -or $record.properties.aRecords[0].ipv4Address -cne $address) { throw 'The artifact DNS record does not match the actual endpoint private address.' }
    $after = Get-AzResource -ResourceId $storage.ResourceId -ExpandProperties -ErrorAction Stop
    Assert-LeafImageStorageSecurityPreserved $after.Properties $evidence.originalStorageProperties
    if (($after.Properties.networkAcls | ConvertTo-Json -Depth 20 -Compress) -cne ($evidence.originalStorageProperties.networkAcls | ConvertTo-Json -Depth 20 -Compress)) { throw 'Storage network ACLs changed outside the private endpoint addition.' }
    foreach ($key in $evidence.originalStorageTags.PSBase.Keys) { if ($after.Tags[$key] -cne $evidence.originalStorageTags[$key]) { throw 'An existing storage tag changed.' } }
    foreach ($connection in @($evidence.originalStorageProperties.privateEndpointConnections)) { if (@($after.Properties.privateEndpointConnections | Where-Object { $_.id -ieq $connection.id -and $_.properties.privateLinkServiceConnectionState.status -ceq $connection.properties.privateLinkServiceConnectionState.status }).Count -ne 1) { throw 'An existing management private endpoint changed or disappeared.' } }
    $evidence.phase = 'Verified'
    $evidence.complete = $true
    $evidence.noChange = -not $changed
    $evidence.checkedUtc = [DateTimeOffset]::UtcNow.ToString('o')
    $evidence.privateDnsAndApprovedWorkloadEndpointVerified = $true
    $evidence.managementEndpointsAndStorageSecurityPreserved = $true
    $evidence.cloudDeploymentRequests = [int]$changed
    Save-LeafDesktopImageDocument $evidencePath $evidence
    return [pscustomobject]@{ Mode = if ($changed) { 'Applied' } else { 'NoChange' }; ArtifactNetworkOnly = $true; PrivateEndpointAndIsolatedDnsVerified = $true; ManagementPathAndStorageSecurityPreserved = $true; CloudDeploymentRequests = [int]$changed; ImageRequests = 0 }
}

function Initialize-LeafDesktopImageGallery {
    param($Plan, $Definition, [string]$Binding, [switch]$Apply)
    $galleryPath = $Plan.galleryId + '?api-version=2024-03-03'
    $before = Read-LeafDesktopImageArm $galleryPath -AllowNotFound
    $tags = [ordered]@{}
    foreach ($key in $Definition.tags.PSBase.Keys) { $tags[$key] = $Definition.tags[$key] }
    $tags['managed-by'] = 'bicep'
    $tags['source-key'] = 'avd.demo.desktop-images.gallery'
    $evidencePath = Join-Path $repo 'private/avd/desktop-gallery-verification.json'
    $evidence = if (Test-Path -LiteralPath $evidencePath) { Get-Content -LiteralPath $evidencePath -Raw | ConvertFrom-Json -AsHashtable -DateKind String } else { @{ bindingSha256 = $Binding; galleryId = $Plan.galleryId; originallyAbsent = -not [bool]$before; createdByThisWorkflow = $false } }
    if ($evidence.bindingSha256 -cne $Binding -or $evidence.galleryId -ine $Plan.galleryId) { throw 'The gallery evidence belongs to another target or definition.' }
    $module = Join-Path $repo 'avd/image-gallery.bicep'
    $evidence.definitionSha256 = (Get-FileHash -LiteralPath $module -Algorithm SHA256).Hash
    $changed = $false
    if (-not $before) {
        $compiled = & az bicep build --file $module --stdout
        if ($LASTEXITCODE -ne 0) { throw 'The private gallery definition did not compile.' }
        $template = ($compiled -join [Environment]::NewLine) | ConvertFrom-Json -AsHashtable -Depth 50
        $parameters = @{ galleryName = $Plan.galleryId.Split('/')[-1]; location = $Plan.location; tags = $tags }
        $preview = Get-AzResourceGroupDeploymentWhatIfResult -ResourceGroupName $Plan.resourceGroupName -TemplateObject $template -TemplateParameterObject $parameters -ErrorAction Stop
        Assert-LeafDesktopGalleryWhatIf $preview $Plan.galleryId
        $evidence.exactSingleResourceWhatIfVerified = $true
        $evidence.checkedUtc = [DateTimeOffset]::UtcNow.ToString('o')
        if (-not $Apply) {
            $evidence.complete = $false
            Save-LeafDesktopImageDocument $evidencePath $evidence
            return [pscustomobject]@{ Mode = 'Preview'; GalleryOnly = $true; ExactSingleCreate = $true; CloudDeploymentRequests = 0; NerdioImageRequests = 0 }
        }
        $evidence.phase = 'CreatePending'
        Save-LeafDesktopImageDocument $evidencePath $evidence
        Assert-LeafTargetContext $settings (Get-AzContext)
        try { $deployment = New-AzResourceGroupDeployment -Name ('avd-image-gallery-' + $Plan.galleryId.Split('_')[-1]) -ResourceGroupName $Plan.resourceGroupName -TemplateObject $template -TemplateParameterObject $parameters -ErrorAction Stop }
        catch { $evidence.phase = 'DeploymentReadbackRequired'; Save-LeafDesktopImageDocument $evidencePath $evidence; throw 'The private gallery deployment stopped; inspect its exact retained deployment before another apply. No raw service error was displayed.' }
        if ($deployment.ProvisioningState -ne 'Succeeded') { throw 'The gallery deployment has not completed successfully; inspect readback before another apply.' }
        $evidence.createdByThisWorkflow = $true
        $changed = $true
    }
    $gallery = Read-LeafDesktopImageArm $galleryPath
    foreach ($key in $tags.PSBase.Keys) { if ($gallery.tags[$key] -cne $tags[$key]) { throw 'The existing gallery has missing or conflicting ownership tags; it was not adopted.' } }
    $sharing = $gallery.properties.sharingProfile
    if ($gallery.location.Replace(' ','').ToLowerInvariant() -cne $Plan.location -or ($sharing.permissions -and $sharing.permissions -cne 'Private') -or $sharing.communityGalleryInfo -or $gallery.properties.provisioningState -cne 'Succeeded') { throw 'The gallery does not match its RBAC-private regional definition.' }
    $evidence.phase = 'Verified'
    $evidence.complete = $true
    $evidence.checkedUtc = [DateTimeOffset]::UtcNow.ToString('o')
    $evidence.privateSharingVerified = $true
    $evidence.galleryParentOwner = 'Bicep'
    $evidence.imageAndVersionOwner = 'Nerdio'
    $evidence.cloudDeploymentRequests = [int]$changed
    $evidence.noChange = -not $changed
    Save-LeafDesktopImageDocument $evidencePath $evidence
    return [pscustomobject]@{ Mode = if ($changed) { 'Applied' } else { 'NoChange' }; GalleryOnly = $true; PrivateSharingAndParentOwnershipVerified = $true; CloudDeploymentRequests = [int]$changed; NerdioImageRequests = 0 }
}

function Invoke-LeafDesktopImageApi {
    param($Connection, [string]$Method, [string]$Path, $Body)
    $allowed = ($Method -ceq 'GET' -and ($Path -cin @('/api/v1/desktop-image','/api/v1/image?imageType=MarketplaceImage','/api/v1/networks') -or $Path -cmatch '^/api/v1/job/[1-9][0-9]*$')) -or ($Method -ceq 'POST' -and ($Path -ceq '/api/v1/desktop-image/create-from-library' -or $Path -cmatch '^/api/v1/desktop-image/[a-fA-F0-9-]{36}/rg-avd-swc-[0-9]{1,3}/vm-(?:base|m365)-swc-[0-9]{1,3}/set-as-image$'))
    if (-not $allowed -or $Connection.TenantClientAudienceAndRoleVerified -ne $true) { throw 'Only the selected documented image-create and metadata-read routes are permitted.' }
    if ($Method -ceq 'GET' -and $Path -cmatch '^/api/v1/job/[1-9][0-9]*$') { return Get-LeafNmeImageJob -RepositoryRoot $repo -Connection $Connection -JobId ([int]$Path.Split('/')[-1]) }
    $uri = [uri]::new($Connection.BaseUri, $Path)
    if ($uri.Scheme -cne 'https' -or $uri.Host -cne $Connection.BaseUri.Host -or $uri.Port -ne 443 -or $Connection.ExpiresUtc -le [DateTimeOffset]::UtcNow.AddMinutes(2)) { throw 'The verified API origin or certificate token needs recovery.' }
    $parameters = @{ Method = $Method; Uri = $uri; Authentication = 'Bearer'; Token = $Connection.AccessToken; MaximumRedirection = 0; SkipHttpErrorCheck = $true; ErrorAction = 'Stop' }
    if ($Body) { $parameters.ContentType = 'application/json'; $parameters.Body = $Body | ConvertTo-Json -Depth 25 -Compress }
    try { $response = Invoke-WebRequest @parameters }
    catch { throw 'The image API transport stopped; no credential, signed URL or raw response was displayed. Inspect the journal before retrying.' }
    if ($response.StatusCode -ne 200) {
        $failure = [InvalidOperationException]::new('The image API returned HTTP ' + [int]$response.StatusCode + '; the saved request must be reconciled before another create.')
        $failure.Data['LeafNmeHttpStatus'] = [int]$response.StatusCode
        throw $failure
    }
    try { return $response.Content | ConvertFrom-Json -AsHashtable -Depth 45 -DateKind String }
    catch { throw 'The image API did not return documented JSON; request replay is prohibited.' }
}

function Read-LeafDesktopImageArm {
    param([string]$Path, [switch]$AllowNotFound)
    try { $response = Invoke-AzRestMethod -Method GET -Path $Path -ErrorAction Stop }
    catch { if ($AllowNotFound -and $_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 404) { return $null }; throw 'The image ARM metadata read failed; no raw response was displayed.' }
    if ($AllowNotFound -and $response.StatusCode -eq 404) { return $null }
    if ($response.StatusCode -ne 200) { throw 'The image ARM metadata read was not accepted; absence is not assumed.' }
    return $response.Content | ConvertFrom-Json -AsHashtable -Depth 45 -DateKind String
}

function Assert-LeafDesktopImageReadback {
    param($Plan, $Specification, $DesktopImages)
    $found = @($DesktopImages | Where-Object { $_.id -ieq $Specification.vmId })
    if ($found.Count -ne 1) { return $false }
    $vm = Read-LeafDesktopImageArm ($Specification.vmId + '?api-version=2024-07-01&$expand=instanceView')
    foreach ($key in $Specification.body.jobPayload.tags.PSBase.Keys) { if ($vm.tags[$key] -cne $Specification.body.jobPayload.tags[$key]) { throw 'An image VM has conflicting or missing ownership tags.' } }
    $properties = $vm.properties
    $diskId = [string]$properties.storageProfile.osDisk.managedDisk.id
    if (-not $diskId.StartsWith('/subscriptions/' + $Plan.subscriptionId + '/', [StringComparison]::OrdinalIgnoreCase)) { throw 'The actual attached image disk is outside the verified target.' }
    $disk = Read-LeafDesktopImageArm ($diskId + '?api-version=2024-03-02')
    if ($vm.location -cne $Plan.location -or $properties.hardwareProfile.vmSize -cne $definition.vmSize -or $disk.properties.diskSizeGB -ne $definition.diskSizeGiB -or $properties.securityProfile.securityType -cne 'TrustedLaunch' -or $properties.securityProfile.uefiSettings.secureBootEnabled -cne $true -or $properties.securityProfile.uefiSettings.vTpmEnabled -cne $true) { throw 'Image VM sizing, location or Trusted Launch readback differs from the selected definition.' }
    $source = $Specification.pinnedSourceImageId.Split('/')
    $reference = $properties.storageProfile.imageReference
    $actualVersion = if ($reference.exactVersion) { [string]$reference.exactVersion } else { [string]$reference.version }
    if ($reference.publisher -ine $source[0] -or $reference.offer -ine $source[1] -or $reference.sku -cne $source[2] -or $actualVersion -cne $Specification.requiredSourceVersion) { throw 'The actual image VM source does not match the saved immutable Marketplace version.' }
    $interfaces = @($properties.networkProfile.networkInterfaces)
    if ($interfaces.Count -ne 1) { throw 'The image VM must have exactly one verified private network interface.' }
    foreach ($reference in $interfaces) {
        if (-not ([string]$reference.id).StartsWith('/subscriptions/' + $Plan.subscriptionId + '/', [StringComparison]::OrdinalIgnoreCase)) { throw 'The image network interface is outside the verified target.' }
        $nic = Read-LeafDesktopImageArm ($reference.id + '?api-version=2024-05-01')
        $configurations = @($nic.properties.ipConfigurations)
        if ($configurations.Count -ne 1) { throw 'The image NIC must have exactly one verified private IP configuration.' }
        foreach ($configuration in $configurations) { if ($configuration.properties.publicIPAddress -or $configuration.properties.subnet.id -ine ($Plan.networkId + '/subnets/' + $Plan.subnet)) { throw 'An image NIC has public access or is outside the selected workload subnet.' } }
    }
    $versions = @($found[0].desktopImageInfo.galleryImageVersions | Where-Object { $_.type -ceq 'Active' })
    if ($versions.Count -ne 1 -or $versions[0].imageVersion.imageVersionId -notlike ($Plan.galleryId + '/images/*/versions/*')) { return $false }
    $version = Read-LeafDesktopImageArm ($versions[0].imageVersion.imageVersionId + '?api-version=2024-03-03')
    $regions = @($version.properties.publishingProfile.targetRegions)
    if ($version.properties.provisioningState -cne 'Succeeded' -or $regions.Count -ne 1 -or $regions[0].name.Replace(' ','').ToLowerInvariant() -cne $Plan.location -or $version.properties.publishingProfile.replicaCount -ne 1) { return $false }
    $imageId = $versions[0].imageVersion.imageVersionId -replace '/versions/[^/]+$', ''
    $galleryImage = Read-LeafDesktopImageArm ($imageId + '?api-version=2024-03-03')
    if ($galleryImage.properties.osState -cne 'Generalized' -or $galleryImage.properties.hyperVGeneration -cne 'V2' -or @($galleryImage.properties.features | Where-Object { $_.name -ceq 'SecurityType' -and $_.value -ceq 'TrustedLaunch' }).Count -ne 1) { throw 'The captured gallery image is not generalized Gen2 Trusted Launch.' }
    return @($properties.instanceView.statuses | Where-Object { $_.code -ceq 'PowerState/deallocated' }).Count -eq 1
}

if ($CheckOnly) {
    $authenticationFixture = [pscustomobject]@{ TenantId = '00000000-0000-0000-0000-000000000001'; Account = [pscustomobject]@{ Username = 'operator@example.invalid' }; ExpiresOn = [DateTimeOffset]::UtcNow.AddHours(1); Scopes = @('https://graph.microsoft.com/Application.Read.All','https://graph.microsoft.com/Organization.Read.All','https://graph.microsoft.com/User.Read'); AccessToken = 'NON_CREDENTIAL_OPAQUE_VALUE_NOT_A_JWT' }
    Assert-LeafDesktopImageNativeAuthenticationMetadata $authenticationFixture $authenticationFixture.TenantId $authenticationFixture.Account.Username
    foreach ($case in @('WrongTenant','WrongCaller','Expired','WrongExpiryType','MissingRequiredRead','UnapprovedWriteScope','MissingCallerRead')) {
        $invalid = [pscustomobject]@{ TenantId = $authenticationFixture.TenantId; Account = [pscustomobject]@{ Username = $authenticationFixture.Account.Username }; ExpiresOn = $authenticationFixture.ExpiresOn; Scopes = @($authenticationFixture.Scopes); AccessToken = $authenticationFixture.AccessToken }
        switch ($case) {
            WrongTenant { $invalid.TenantId = '00000000-0000-0000-0000-000000000002' }
            WrongCaller { $invalid.Account.Username = 'other@example.invalid' }
            Expired { $invalid.ExpiresOn = [DateTimeOffset]::UtcNow.AddMinutes(-1) }
            WrongExpiryType { $invalid.ExpiresOn = 'NON_CREDENTIAL_EXPIRY_FIXTURE' }
            MissingRequiredRead { $invalid.Scopes = @('User.Read','Organization.Read.All') }
            UnapprovedWriteScope { $invalid.Scopes += 'Application.ReadWrite.All' }
            MissingCallerRead { $invalid.Scopes = @('Application.Read.All','Organization.Read.All') }
        }
        $rejected = $false
        try { Assert-LeafDesktopImageNativeAuthenticationMetadata $invalid $authenticationFixture.TenantId $authenticationFixture.Account.Username } catch { $rejected = $true }
        if (-not $rejected) { throw 'An invalid or over-permissioned native authentication metadata fixture was accepted.' }
    }
    $groupFixture = @{ Tags = @{ project = 'NON_CREDENTIAL_PROJECT_FIXTURE'; workload = 'avd'; 'managed-by' = 'bicep' } }
    $groupDefinition = @{ tags = @{ project = 'NON_CREDENTIAL_PROJECT_FIXTURE'; workload = 'avd' } }
    Assert-LeafDesktopImageGroupOwnership $groupFixture $groupDefinition
    foreach ($case in @('WrongProject','WrongWorkload','WrongOwner','MissingProject','WrongDefinitionWorkload')) {
        $invalidGroup = $groupFixture | ConvertTo-Json -Depth 5 | ConvertFrom-Json -AsHashtable
        $invalidDefinition = $groupDefinition | ConvertTo-Json -Depth 5 | ConvertFrom-Json -AsHashtable
        switch ($case) {
            WrongProject { $invalidGroup.Tags.project = 'OTHER_PROJECT_FIXTURE' }
            WrongWorkload { $invalidGroup.Tags.workload = 'other' }
            WrongOwner { $invalidGroup.Tags['managed-by'] = 'nerdio' }
            MissingProject { $invalidDefinition.tags.project = '' }
            WrongDefinitionWorkload { $invalidDefinition.tags.workload = 'other' }
        }
        $rejected = $false
        try { Assert-LeafDesktopImageGroupOwnership $invalidGroup $invalidDefinition } catch { $rejected = $true }
        if (-not $rejected) { throw 'An unowned or incompletely defined image resource group was accepted.' }
    }
    $subscription = [guid]::NewGuid().ToString()
    $network = '/subscriptions/' + $subscription + '/resourceGroups/fixture/providers/Microsoft.Network/virtualNetworks/vnet-fixture'
    $sources = @{ base = 'MicrosoftWindowsDesktop/windows-11/win11-25h2-avd/1.2.3'; m365 = 'MicrosoftWindowsDesktop/Office-365/win11-25h2-avd-m365/1.2.3' }
    $plan = New-LeafDesktopImagePlan $definition $subscription 'swedencentral' 'swc' '001' $network 'snet-avd' $sources
    $cleanPlan = New-LeafDesktopImagePlan $definition $subscription 'swedencentral' 'swc' '001' $network 'snet-avd' $sources -Generation 2
    if ($cleanPlan.resourceGroupName -cne $plan.resourceGroupName -or $cleanPlan.galleryId -cne $plan.galleryId -or $cleanPlan.images[0].name -cne 'vm-base-swc-002' -or @($cleanPlan.images | Where-Object { $_.body.jobPayload.noImageObjectRequired -cne $true -or $_.body.jobPayload.galleryImage -or $_.captureGalleryImage.galleryId -cne $plan.galleryId -or $_.body.jobPayload.tags['source-key'] -cne 'avd.demo.desktop-images.g2' }).Count) { throw 'The clean generation must use isolated source-only VMs without gallery creation, retaining the unchanged owned gallery only for later capture.' }
    $cleanCapture = Get-LeafDesktopImageCaptureBody $cleanPlan.images[0]
    if ($cleanCapture.jobPayload.galleryImage.galleryId -cne $plan.galleryId -or $cleanCapture.jobPayload.galleryImage.imageSecurityType -cne 'TrustedLaunch' -or $cleanCapture.jobPayload.galleryImage.osState -cne 'Generalized') { throw 'The source-only plan lost its explicit later gallery capture security and destination.' }
    $rejectedSourcePlan = $cleanPlan | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
    foreach ($image in $rejectedSourcePlan.images) { $image.body.jobPayload.galleryImage = $image.captureGalleryImage; $null = $image.Remove('captureGalleryImage') }
    $sourceRejectionEntry = @{ lastHttpStatus = 400; sourceOnlyRequested = $true; phase = 'CreatePending' }
    Assert-LeafSourceOnlyGalleryRejection $rejectedSourcePlan $cleanPlan $sourceRejectionEntry
    foreach ($kind in @('UnknownStatus','KnownJob','WrongPlan','NotSourceOnly')) {
        $invalidEntry = $sourceRejectionEntry.Clone()
        $invalidPlan = $rejectedSourcePlan | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
        switch ($kind) {
            UnknownStatus { $invalidEntry.lastHttpStatus = 500 }
            KnownJob { $invalidEntry.jobId = 1 }
            WrongPlan { $invalidPlan.images[0].body.jobPayload.diskSize = 256 }
            NotSourceOnly { $invalidEntry.sourceOnlyRequested = $false }
        }
        $rejected = $false
        try { Assert-LeafSourceOnlyGalleryRejection $invalidPlan $cleanPlan $invalidEntry } catch { $rejected = $true }
        if (-not $rejected) { throw 'An uncertain, submitted, unrelated or non-source request entered source-only gallery reconciliation.' }
    }
    if ($plan.images.Count -ne 2 -or @($plan.images | Where-Object { $_.name.Length -gt 15 -or $_.body.jobPayload.adConfigId -or $_.body.jobPayload.scriptedActions.Count -or $_.body.jobPayload.localAdminCredentials -or -not $_.body.jobPayload.sourceImageId.EndsWith('/latest') -or $_.requiredSourceVersion -cne '1.2.3' -or -not $_.pinnedSourceImageId.EndsWith('/1.2.3') }).Count -or $plan.galleryId -notmatch '/gal_avd_swc_001$') { throw 'The scoped, credential-free image plan fixture failed.' }
    foreach ($kind in @('DomainJoin','PublicRegion','UnpinnedSource','WeakerSecurity','DuplicateSource','OversizedVm')) {
        $invalid = $definition | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable
        $invalidSources = $sources.Clone()
        $location = 'swedencentral'
        switch ($kind) {
            DomainJoin { $invalid.joinToAd = $true }
            PublicRegion { $location = 'westeurope' }
            UnpinnedSource { $invalidSources.base = $invalidSources.base.Replace('1.2.3','latest') }
            WeakerSecurity { $invalid.securityProfile.secureBootEnabled = $false }
            DuplicateSource { $invalid.images[1] = $invalid.images[0] }
            OversizedVm { $invalid.vmSize = 'Standard_D8s_v5' }
        }
        $rejected = $false
        try { $null = New-LeafDesktopImagePlan $invalid $subscription $location 'swc' '001' $network 'snet-avd' $invalidSources } catch { $rejected = $true }
        if (-not $rejected) { throw 'An unsafe image definition fixture was accepted.' }
    }
    foreach ($entry in @(@{ phase = 'CreatePending' }, @{ phase = 'Verified' }, @{ phase = 'RejectedCatalogSourceReconciled' }, @{ phase = 'RejectedMissingGalleryReconciled' })) {
        $rejected = $false
        try { $null = Get-LeafDesktopImageAction $false $entry } catch { $rejected = $true }
        if (-not $rejected) { throw 'An uncertain image create could replay.' }
    }
    $nativeEntry = '{"jobId":1}' | ConvertFrom-Json -AsHashtable
    if ((Get-LeafDesktopImageAction $false $null) -cne 'Create' -or (Get-LeafDesktopImageAction $true @{ jobId = 1 }) -cne 'ObserveJob' -or (Get-LeafDesktopImageAction $false $nativeEntry) -cne 'ObserveJob' -or (Get-LeafDesktopImageAction $false @{ phase = 'RejectedCatalogSourceReconciled' } -Reconciled) -cne 'Create') { throw 'The image request/resume contract is invalid.' }
    $captureEntry = @{ jobId = 1; vmId = $plan.images[0].vmId; requiredSourceVersion = '1.2.3' }
    $failedJob = @{ id = 1; jobStatus = 'Failed'; jobType = 'CreateDesktopImage' }
    $captureDiagnostic = @{ bindingSha256 = 'SyntheticBinding'; jobId = 1; rawTaskResultReceivedOnDevice = $false; diagnostic = @{ ArtifactDownloadMentioned = $true; HttpForbiddenMentioned = $true } }
    $captureNetwork = @{ bindingSha256 = 'SyntheticBinding'; complete = $true; privateDnsAndApprovedWorkloadEndpointVerified = $true; managementEndpointsAndStorageSecurityPreserved = $true }
    Assert-LeafDesktopImageCaptureRecovery $captureEntry $plan.images[0] $failedJob $captureDiagnostic $captureNetwork 'SyntheticBinding'
    $captureBody = Get-LeafDesktopImageCaptureBody $plan.images[0]
    if ($captureBody.jobPayload.powerOnVm -cne $false -or $captureBody.jobPayload.retainOldImage -cne $true -or $captureBody.jobPayload.scriptedActions.Count -or $captureBody.failurePolicy.restart -cne $false) { throw 'The selected capture recovery would power on, delete retained versions or restart failed work.' }
    foreach ($kind in @('PriorCapture','UncertainCapture','WrongJob','WrongTarget','NoPrivatePath','NoDownloadProof')) {
        $invalidEntry = $captureEntry | ConvertTo-Json | ConvertFrom-Json -AsHashtable
        $invalidNetwork = $captureNetwork.Clone()
        $invalidDiagnostic = $captureDiagnostic | ConvertTo-Json -Depth 5 | ConvertFrom-Json -AsHashtable
        switch ($kind) {
            PriorCapture { $invalidEntry.captureJobId = 2 }
            UncertainCapture { $invalidEntry.captureIntendedUtc = [DateTimeOffset]::UtcNow.ToString('o') }
            WrongJob { $invalidEntry.jobId = 2 }
            WrongTarget { $invalidEntry.vmId += '-other' }
            NoPrivatePath { $invalidNetwork.complete = $false }
            NoDownloadProof { $invalidDiagnostic.diagnostic.HttpForbiddenMentioned = $false }
        }
        $rejected = $false
        try { Assert-LeafDesktopImageCaptureRecovery $invalidEntry $plan.images[0] $failedJob $invalidDiagnostic $invalidNetwork 'SyntheticBinding' } catch { $rejected = $true }
        if (-not $rejected) { throw 'An unsafe or repeat capture recovery was accepted.' }
    }
    $sourceNow = [DateTimeOffset]::UtcNow
    $sourceEntry = @{ sourceOnlyRequested = $true; jobId = 1 }
    $sourceReceipt = @{ bindingSha256 = 'SyntheticBinding'; nativeJobId = 1; cloneId = $cleanPlan.images[0].vmId; sourceImagePreparation = $true; checkedUtc = $sourceNow.ToString('o'); lastResult = @{ FullyDecrypted = $true; OriginalProtectionStatus = 0; DomainJoined = $false; EntraJoined = $false; FvePolicyCount = 0; RecoveryKeyRead = $false; EncryptionPolicyChanged = $false } }
    Assert-LeafPreparedSourceCapture $sourceReceipt $sourceEntry $cleanPlan.images[0] 'SyntheticBinding' $sourceNow
    foreach ($kind in @('Stale','Encrypted','Protected','WrongSource','PriorCapture')) {
        $invalid = $sourceReceipt | ConvertTo-Json -Depth 10 | ConvertFrom-Json -AsHashtable
        $invalidEntry = $sourceEntry.Clone()
        switch ($kind) {
            Stale { $invalid.checkedUtc = $sourceNow.AddMinutes(-6).ToString('o') }
            Encrypted { $invalid.lastResult.FullyDecrypted = $false }
            Protected { $invalid.lastResult.OriginalProtectionStatus = 1 }
            WrongSource { $invalid.cloneId += '-other' }
            PriorCapture { $invalidEntry.captureIntendedUtc = $sourceNow.ToString('o') }
        }
        $rejected = $false
        try { Assert-LeafPreparedSourceCapture $invalid $invalidEntry $cleanPlan.images[0] 'SyntheticBinding' $sourceNow } catch { $rejected = $true }
        if (-not $rejected) { throw 'An unprepared, stale, protected, wrong-source or repeated capture was accepted.' }
    }
    Assert-LeafDesktopImageRejectedHttpStatus ('{"lastHttpStatus":404}' | ConvertFrom-Json -AsHashtable) 404
    foreach ($entry in @($null, @{}, @{ lastHttpStatus = 500 }, @{ lastHttpStatus = $true }, @{ lastHttpStatus = '404' })) {
        $rejected = $false
        try { Assert-LeafDesktopImageRejectedHttpStatus $entry 404 } catch { $rejected = $true }
        if (-not $rejected) { throw 'An unknown, conflicting or malformed HTTP rejection was accepted.' }
    }
    Assert-LeafDesktopImageGraphScopeSet @('Application.Read.All','Organization.Read.All','User.Read','openid','profile','offline_access')
    foreach ($scopes in @(@('Organization.Read.All'), @('Application.Read.All','Organization.Read.All','Application.ReadWrite.All'), @('Application.Read.All','Organization.Read.All','Directory.Read.All'))) {
        $rejected = $false
        try { Assert-LeafDesktopImageGraphScopeSet $scopes } catch { $rejected = $true }
        if (-not $rejected) { throw 'An incomplete or broader-than-requested native Graph session was accepted.' }
    }
    Assert-LeafDesktopImageGraphScopeSet @('Application.Read.All','Organization.Read.All','Application.ReadWrite.All') -AcceptExistingPermissions
    $rejected = $false
    try { Assert-LeafDesktopImageGraphScopeSet @('Organization.Read.All','Application.ReadWrite.All') -AcceptExistingPermissions } catch { $rejected = $true }
    if (-not $rejected) { throw 'Existing-permission acknowledgement must not bypass the required metadata reads.' }
    $deviceCallback = New-LeafDesktopImageDeviceCodeCallback ([InvalidOperationException])
    $callbackTask = $deviceCallback.Invoke([InvalidOperationException]::new('PASS: native device-code callback uses no PowerShell runspace.'))
    if (-not $callbackTask.IsCompletedSuccessfully) { throw 'The native device-code callback fixture did not complete.' }
    $running = @{ Statuses = @(@{ Code = 'PowerState/running' }) }
    $stopped = @{ Statuses = @(@{ Code = 'PowerState/deallocated' }) }
    Assert-LeafDesktopImageDnsAvailability @() @()
    Assert-LeafDesktopImageDnsAvailability @('192.0.2.4','192.0.2.5') @($running,$running)
    foreach ($controllers in @(@($running,$stopped), @($running), @())) {
        $rejected = $false
        try { Assert-LeafDesktopImageDnsAvailability @('192.0.2.4','192.0.2.5') $controllers } catch { $rejected = $true }
        if (-not $rejected) { throw 'An unavailable or unknown custom-DNS dependency was accepted.' }
    }
    $galleryPreview = [pscustomobject]@{ Status = 'Succeeded'; Changes = @([pscustomobject]@{ ChangeType = 'Create'; FullyQualifiedResourceId = $plan.galleryId }) }
    Assert-LeafDesktopGalleryWhatIf $galleryPreview $plan.galleryId
    foreach ($kind in @('WrongTarget','Delete','Modify','ExtraCreate')) {
        $invalid = $galleryPreview | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        switch ($kind) {
            WrongTarget { $invalid.Changes[0].FullyQualifiedResourceId += '-other' }
            Delete { $invalid.Changes[0].ChangeType = 'Delete' }
            Modify { $invalid.Changes[0].ChangeType = 'Modify' }
            ExtraCreate { $invalid.Changes += [pscustomobject]@{ ChangeType = 'Create'; FullyQualifiedResourceId = $plan.galleryId + '-other' } }
        }
        $rejected = $false
        try { Assert-LeafDesktopGalleryWhatIf $invalid $plan.galleryId } catch { $rejected = $true }
        if (-not $rejected) { throw 'An unselected gallery change was accepted.' }
    }
    $artifactIds = @(1..4 | ForEach-Object { '/subscriptions/' + $subscription + '/resourceGroups/fixture/providers/Microsoft.Network/fixture' + $_ })
    $artifactPreview = [pscustomobject]@{ Status = 'Succeeded'; Changes = @($artifactIds | ForEach-Object { [pscustomobject]@{ ChangeType = 'Create'; FullyQualifiedResourceId = $_ } }) }
    Assert-LeafImageArtifactNetworkWhatIf $artifactPreview $artifactIds
    foreach ($kind in @('WrongTarget','Delete','ExtraCreate','Partial')) {
        $invalid = $artifactPreview | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        switch ($kind) {
            WrongTarget { $invalid.Changes[0].FullyQualifiedResourceId += '-other' }
            Delete { $invalid.Changes[0].ChangeType = 'Delete' }
            ExtraCreate { $invalid.Changes += [pscustomobject]@{ ChangeType = 'Create'; FullyQualifiedResourceId = $artifactIds[0] + '-other' } }
            Partial { $invalid.Changes = @($invalid.Changes | Select-Object -First 3) }
        }
        $rejected = $false
        try { Assert-LeafImageArtifactNetworkWhatIf $invalid $artifactIds } catch { $rejected = $true }
        if (-not $rejected) { throw 'An unexpected artifact-network change was accepted.' }
    }
    $savedSecurity = [ordered]@{ publicNetworkAccess = 'Disabled'; allowBlobPublicAccess = $false; supportsHttpsTrafficOnly = $true; minimumTlsVersion = 'TLS1_2'; allowSharedKeyAccess = $true }
    $nativeSecurity = $savedSecurity | ConvertTo-Json | ConvertFrom-Json
    Assert-LeafImageStorageSecurityPreserved $nativeSecurity $savedSecurity
    foreach ($kind in @('PublicAccess','SharedKeyDrift','MissingProperty')) {
        $invalid = $savedSecurity | ConvertTo-Json | ConvertFrom-Json
        switch ($kind) {
            PublicAccess { $invalid.publicNetworkAccess = 'Enabled' }
            SharedKeyDrift { $invalid.allowSharedKeyAccess = $false }
            MissingProperty { $invalid.PSObject.Properties.Remove('minimumTlsVersion') }
        }
        $rejected = $false
        try { Assert-LeafImageStorageSecurityPreserved $invalid $savedSecurity } catch { $rejected = $true }
        if (-not $rejected) { throw 'Changed or unreadable native storage security was accepted.' }
    }
    & {
        param($FixturePlan, $FixtureDefinition)
        $specification = $FixturePlan.images[0]
        $groupId = '/subscriptions/' + $FixturePlan.subscriptionId + '/resourceGroups/fixture'
        $diskId = $groupId + '/providers/Microsoft.Compute/disks/fixture-disk'
        $nicId = $groupId + '/providers/Microsoft.Network/networkInterfaces/fixture-nic'
        $imageId = $FixturePlan.galleryId + '/images/fixture-image'
        $versionId = $imageId + '/versions/1.0.0'
        $baseline = @{
            vm = @{ location = 'swedencentral'; tags = $FixtureDefinition.tags; properties = @{ hardwareProfile = @{ vmSize = $FixtureDefinition.vmSize }; storageProfile = @{ osDisk = @{ managedDisk = @{ id = $diskId } }; imageReference = @{ publisher = 'MicrosoftWindowsDesktop'; offer = 'windows-11'; sku = 'win11-25h2-avd'; version = 'latest'; exactVersion = '1.2.3' } }; securityProfile = @{ securityType = 'TrustedLaunch'; uefiSettings = @{ secureBootEnabled = $true; vTpmEnabled = $true } }; networkProfile = @{ networkInterfaces = @(@{ id = $nicId }) }; instanceView = @{ statuses = @(@{ code = 'PowerState/deallocated' }) } } }
            disk = @{ properties = @{ diskSizeGB = 128 } }
            nic = @{ properties = @{ ipConfigurations = @(@{ properties = @{ subnet = @{ id = $FixturePlan.networkId + '/subnets/' + $FixturePlan.subnet } } }) } }
            image = @{ properties = @{ osState = 'Generalized'; hyperVGeneration = 'V2'; features = @(@{ name = 'SecurityType'; value = 'TrustedLaunch' }) } }
            version = @{ properties = @{ provisioningState = 'Succeeded'; publishingProfile = @{ replicaCount = 1; targetRegions = @(@{ name = 'Sweden Central' }) } } }
            inventory = @(@{ id = $specification.vmId; desktopImageInfo = @{ galleryImageVersions = @(@{ type = 'Active'; imageVersion = @{ imageVersionId = $versionId } }) } })
        }
        function Read-LeafDesktopImageArm {
            param([string]$Path, [switch]$AllowNotFound)
            $null = $AllowNotFound
            switch ($Path.Split('?')[0]) {
                $specification.vmId { return $fixture.vm }
                $diskId { return $fixture.disk }
                $nicId { return $fixture.nic }
                $imageId { return $fixture.image }
                $versionId { return $fixture.version }
                default { throw 'The readback fixture attempted an unselected route.' }
            }
        }
        foreach ($kind in @('Valid','MissingNic','MissingIp','PublicIp','WrongSubnet','SourceVersion','WeakBoot','Specialized','Running','ReplicaPending')) {
            $fixture = $baseline | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
            switch ($kind) {
                MissingNic { $fixture.vm.properties.networkProfile.networkInterfaces = @() }
                MissingIp { $fixture.nic.properties.ipConfigurations = @() }
                PublicIp { $fixture.nic.properties.ipConfigurations[0].properties.publicIPAddress = @{ id = 'NotAnAllowedPublicAddress' } }
                WrongSubnet { $fixture.nic.properties.ipConfigurations[0].properties.subnet.id += '-other' }
                SourceVersion { $fixture.vm.properties.storageProfile.imageReference.exactVersion = '1.2.4' }
                WeakBoot { $fixture.vm.properties.securityProfile.uefiSettings.secureBootEnabled = $false }
                Specialized { $fixture.image.properties.osState = 'Specialized' }
                Running { $fixture.vm.properties.instanceView.statuses[0].code = 'PowerState/running' }
                ReplicaPending { $fixture.version.properties.provisioningState = 'Creating' }
            }
            $accepted = $false
            try { $accepted = Assert-LeafDesktopImageReadback $FixturePlan $specification $fixture.inventory } catch { if ($kind -ceq 'Valid') { throw } }
            if ($accepted -ne ($kind -ceq 'Valid')) { throw 'An incomplete, public, unsafe or running image readback passed, or the valid attached-disk fixture failed.' }
        }
    } $plan $definition
    [pscustomobject]@{ OfflineChecksPassed = $true; ExactTwoImageScopeVerified = $true; PinnedSourcesAndTrustedLaunchRequired = $true; CatalogReferenceSeparatedFromRequiredVersion = $true; ExactGalleryCreateScopeVerified = $true; ExactFourArtifactNetworkCreatesVerified = $true; NativeObjectAndSavedStorageSecurityCompared = $true; FailedCreateCaptureRequiresOwnedRepairProof = $true; UncertainAndRepeatedCaptureBlocked = $true; WrongRegionAndDuplicateSourcesRejected = $true; UnresolvedCreateReplayBlocked = $true; NativeJsonJobIdsAccepted = $true; TenNativeReadbackCasesPassed = $true; CustomDnsAvailabilityRequired = $true; ActualHttpRejectionRequiredForRecovery = $true; NativeGraphReadScopeBoundariesVerified = $true; NativeDeviceCodeCallbackVerified = $true; CredentialsAndCloudAccessUsed = $false }
    return
}

$settings = Read-LeafPrivateTarget $repo
Assert-LeafTargetContext $settings (Get-AzContext)
$inputs = @{}
foreach ($line in [IO.File]::ReadAllLines((Join-Path $repo '.env'))) {
    $entry = [regex]::Match($line, '^\s*(?<key>TARGET_(?:LOCATION|REGION_CODE|INSTANCE|NME_IMAGE_(?:BASE|M365)(?:_G2)?_ADMIN_PASSWORD_DPAPI))\s*=\s*(?<value>.*)$')
    if (-not $entry.Success) { continue }
    $key = $entry.Groups['key'].Value
    if ($inputs.ContainsKey($key)) { throw 'Duplicate private image input.' }
    $inputs[$key] = $entry.Groups['value'].Value.Trim().Trim([char]34,[char]39)
}
$privateRoot = Join-Path $repo 'private/avd'
$documentPrefix = if ($ImageGeneration -eq 1) { 'desktop-images' } else { 'desktop-images-g2' }
$planPath = Join-Path $privateRoot ($documentPrefix + '-plan.json')
$statePath = Join-Path $privateRoot ($documentPrefix + '-state.json')
$definitionHash = (Get-FileHash -LiteralPath $definitionPath -Algorithm SHA256).Hash
$foundationBinding = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($settings.TARGET_TENANT_ID + "`n" + $settings.TARGET_SUBSCRIPTION_ID + "`n" + $definitionHash))))
$binding = if ($ImageGeneration -eq 1) { $foundationBinding } else { [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($foundationBinding + "`nImageGeneration=2")))) }
$lock = $null
$session = $null
$connection = $null
try {
    $lock = [IO.File]::Open((Join-Path $privateRoot 'desktop-images.lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    if ($ConnectGraph -and $Interactive) {
        Import-Module Microsoft.Graph.Authentication -MinimumVersion 2.37.0 -ErrorAction Stop
        $existingGraph = Get-MgContext
        if ($existingGraph -and $existingGraph.TenantId -ine $settings.TARGET_TENANT_ID) { throw 'An unrelated Graph context exists; it was not disconnected or replaced.' }
        $nativeReady = $false
        $nativeTokenCallerVerified = $false
        if ($existingGraph -and $existingGraph.AuthType -ceq 'Delegated' -and $existingGraph.Account -ieq (Get-AzContext).Account.Id) {
            try {
                Assert-LeafDesktopImageGraphScopeSet @($existingGraph.Scopes) -AcceptExistingPermissions:$AcceptExistingGraphPermissions
                $organization = Invoke-LeafTargetGraph -Settings $settings -Path '/v1.0/organization?$select=id'
                $nativeReady = @($organization.value).Count -eq 1 -and $organization.value[0].id -ieq $settings.TARGET_TENANT_ID
            } catch { $nativeReady = $false }
        }
        if (-not $nativeReady) {
            $parsedClient = [guid]::Empty
            if (-not $existingGraph -or -not [guid]::TryParse([string]$existingGraph.ClientId,[ref]$parsedClient)) { throw 'The existing native Graph client identity is required; do not invent another application or consent.' }
            $assemblies = @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -eq 'Microsoft.Identity.Client' -and $_.GetType('Microsoft.Identity.Client.PublicClientApplicationBuilder',$false) })
            if (-not $assemblies.Count) { throw 'The installed native Microsoft identity client must already be loaded.' }
            $builderType = $assemblies[0].GetType('Microsoft.Identity.Client.PublicClientApplicationBuilder',$true)
            $deviceType = $assemblies[0].GetType('Microsoft.Identity.Client.DeviceCodeResult',$true)
            $callback = New-LeafDesktopImageDeviceCodeCallback $deviceType
            $nativeResult = $null
            $protected = $null
            try {
                $callerAccount = [string](Get-AzContext).Account.Id
                $builder = $builderType.GetMethod('Create',[type[]]@([string])).Invoke($null,[object[]]@($parsedClient.ToString()))
                $nativeClient = $builder.WithAuthority('https://login.microsoftonline.com/' + $settings.TARGET_TENANT_ID).WithDefaultRedirectUri().Build()
                try { $nativeResult = $nativeClient.AcquireTokenWithDeviceCode([string[]]@('https://graph.microsoft.com/Application.Read.All','https://graph.microsoft.com/Organization.Read.All','https://graph.microsoft.com/User.Read'),$callback).ExecuteAsync().GetAwaiter().GetResult() }
                catch { throw 'The supported native Graph device flow stopped; no token or raw identity error was displayed.' }
                Assert-LeafDesktopImageNativeAuthenticationMetadata $nativeResult $settings.TARGET_TENANT_ID $callerAccount -AcceptExistingPermissions:$AcceptExistingGraphPermissions
                $protected = [Net.NetworkCredential]::new('', $nativeResult.AccessToken).SecurePassword
                $direct = Invoke-WebRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/organization?$select=id' -Authentication Bearer -Token $protected -MaximumRedirection 0 -SkipHttpErrorCheck -ErrorAction Stop
                $organization = if ($direct.StatusCode -eq 200) { $direct.Content | ConvertFrom-Json -AsHashtable } else { $null }
                if ($direct.StatusCode -ne 200 -or @($organization.value).Count -ne 1 -or $organization.value[0].id -ine $settings.TARGET_TENANT_ID) { throw 'The native token did not pass the authoritative target organization read.' }
                $callerRead = Invoke-WebRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/me?$select=id,userPrincipalName,userType,accountEnabled' -Authentication Bearer -Token $protected -MaximumRedirection 0 -SkipHttpErrorCheck -ErrorAction Stop
                $caller = if ($callerRead.StatusCode -eq 200) { $callerRead.Content | ConvertFrom-Json -AsHashtable } else { $null }
                $callerId = [guid]::Empty
                if ($callerRead.StatusCode -ne 200 -or -not [guid]::TryParse([string]$caller.id,[ref]$callerId) -or $caller.userPrincipalName -ine $callerAccount -or $caller.userType -cne 'Member' -or $caller.accountEnabled -ne $true) { throw 'The native token did not pass the authoritative enabled target-caller read.' }
                if ($existingGraph) { $null = Disconnect-MgGraph -ErrorAction Stop }
                $null = Connect-MgGraph -AccessToken $protected -NoWelcome -ErrorAction Stop
                $nativeTokenCallerVerified = $true
            } finally { $nativeResult = $null; $protected = $null; $nativeClient = $null; $callerRead = $null; $caller = $null }
        }
        $nativeGraph = Get-MgContext
        if (-not $nativeGraph -or $nativeGraph.TenantId -ine $settings.TARGET_TENANT_ID -or (-not $nativeTokenCallerVerified -and ($nativeGraph.AuthType -cne 'Delegated' -or $nativeGraph.ContextScope -cnotin @('Process','CurrentUser') -or $nativeGraph.Account -ine (Get-AzContext).Account.Id))) { throw 'The native Graph session does not match the exact Azure operator and target process.' }
        if (-not $nativeTokenCallerVerified) { Assert-LeafDesktopImageGraphScopeSet @($nativeGraph.Scopes) -AcceptExistingPermissions:$AcceptExistingGraphPermissions }
        $organization = Invoke-LeafTargetGraph -Settings $settings -Path '/v1.0/organization?$select=id'
        if (@($organization.value).Count -ne 1 -or $organization.value[0].id -ine $settings.TARGET_TENANT_ID) { throw 'The native Graph organization read does not match the configured target.' }
    } elseif ($ConnectGraph) { $session = Connect-LeafTargetGraph -Settings $settings }
    $connection = Get-LeafNmeRestConnection -RepositoryRoot $repo
    $schema = Invoke-LeafNmeRestRead -Connection $connection -Path '/swagger/v1/swagger.json'
    if ($schema.paths['/api/v1/desktop-image/create-from-library'].post.requestBody.content['application/json'].schema['$ref'] -cne '#/components/schemas/ImageFromLibraryCreate' -or -not $schema.paths['/api/v1/desktop-image'].get -or -not $schema.paths['/api/v1/job/{jobId}'].get) { throw 'The installed API no longer declares the reviewed image and job contract.' }
    $journal = if (Test-Path -LiteralPath $statePath) { Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json -AsHashtable -Depth 40 -DateKind String } else { @{ bindingSha256 = $binding; images = @{} } }
    if ($journal.bindingSha256 -cne $binding) { throw 'The image journal belongs to another target or definition.' }
    if (Test-Path -LiteralPath $planPath) {
        $saved = Get-Content -LiteralPath $planPath -Raw | ConvertFrom-Json -AsHashtable -Depth 40 -DateKind String
        if ($saved.bindingSha256 -cne $binding) {
            $previousBinding = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($settings.TARGET_TENANT_ID + "`n" + $settings.TARGET_SUBSCRIPTION_ID + "`n" + $saved.definitionSha256))))
            if ($journal.images.Count -or $saved.bindingSha256 -cne $previousBinding -or $saved.plan.subscriptionId -ne $settings.TARGET_SUBSCRIPTION_ID) { throw 'Only a same-target unapplied preview can be refreshed after a definition change.' }
            $pinnedSources = @{}
            foreach ($image in $saved.plan.images) { $pinnedSources[$image.logicalKey] = if ($image.pinnedSourceImageId) { $image.pinnedSourceImageId } else { $image.body.jobPayload.sourceImageId } }
            $saved.plan = New-LeafDesktopImagePlan $definition $settings.TARGET_SUBSCRIPTION_ID $inputs.TARGET_LOCATION $inputs.TARGET_REGION_CODE $inputs.TARGET_INSTANCE $saved.plan.networkId $saved.plan.subnet $pinnedSources -Generation $ImageGeneration
            $saved.bindingSha256 = $binding
            $saved.definitionSha256 = $definitionHash
            Save-LeafDesktopImageDocument $planPath $saved
        }
        $plan = $saved.plan
    } else {
        if ($Verify -or $journal.images.Count) { throw 'Existing image progress requires its original pinned plan.' }
        $networks = @(Invoke-LeafDesktopImageApi $connection 'GET' '/api/v1/networks')
        $networks = @($networks | Where-Object { $_.subscriptionId -eq $settings.TARGET_SUBSCRIPTION_ID -and $_.region.Replace(' ','').ToLowerInvariant() -ceq $inputs.TARGET_LOCATION -and $_.subnet -ceq 'snet-avd' })
        if ($networks.Count -ne 1) { throw 'The target workload network is missing or ambiguous.' }
        $network = $networks[0]
        $networkId = '/subscriptions/' + $network.subscriptionId + '/resourceGroups/' + $network.resourceGroupName + '/providers/Microsoft.Network/virtualNetworks/' + $network.name
        $catalog = @(Invoke-LeafDesktopImageApi $connection 'GET' '/api/v1/image?imageType=MarketplaceImage')
        $sources = @{}
        foreach ($specification in $definition.images) {
            $candidates = @($catalog | Where-Object { $_.marketplaceImageInfo.publisher -ieq $specification.publisher -and $_.marketplaceImageInfo.offer -ieq $specification.offer -and $_.marketplaceImageInfo.sku -ceq $specification.sku -and $_.hyperVGeneration -ceq 'V2' -and 'TrustedLaunch' -in $_.allowedSecurityTypes })
            if ($candidates.Count -ne 1) { throw 'The exact Gen2 Trusted Launch source is missing or ambiguous.' }
            $source = $candidates[0].marketplaceImageInfo
            $image = Get-AzVMImage -Location $inputs.TARGET_LOCATION -PublisherName $source.publisher -Offer $source.offer -Skus $source.sku -Version latest -ErrorAction Stop
            if ($image.Version -notmatch '^\d+\.\d+\.\d+$') { throw 'The native source version was not resolved.' }
            $sourcePath = '/subscriptions/' + $settings.TARGET_SUBSCRIPTION_ID + '/providers/Microsoft.Compute/locations/' + $inputs.TARGET_LOCATION + '/publishers/' + $source.publisher + '/artifacttypes/vmimage/offers/' + $source.offer + '/skus/' + $source.sku + '/versions/' + $image.Version + '?api-version=2024-03-01'
            $metadata = Read-LeafDesktopImageArm $sourcePath
            if ($metadata.properties.hyperVGeneration -cne 'V2' -or $metadata.plan) { throw 'The exact Microsoft source did not pass native Gen2 verification.' }
            $sources[$specification.logicalKey] = $source.publisher + '/' + $source.offer + '/' + $source.sku + '/' + $image.Version
        }
        $plan = New-LeafDesktopImagePlan $definition $settings.TARGET_SUBSCRIPTION_ID $inputs.TARGET_LOCATION $inputs.TARGET_REGION_CODE $inputs.TARGET_INSTANCE $networkId $network.subnet $sources -Generation $ImageGeneration
        Save-LeafDesktopImageDocument $planPath @{ bindingSha256 = $binding; definitionSha256 = $definitionHash; plan = $plan }
    }
    $sources = @{}
    foreach ($image in $plan.images) { $sources[$image.logicalKey] = if ($image.pinnedSourceImageId) { $image.pinnedSourceImageId } else { $image.body.jobPayload.sourceImageId } }
    $expected = New-LeafDesktopImagePlan $definition $settings.TARGET_SUBSCRIPTION_ID $inputs.TARGET_LOCATION $inputs.TARGET_REGION_CODE $inputs.TARGET_INSTANCE $plan.networkId $plan.subnet $sources -Generation $ImageGeneration
    $reconciledKeys = @()
    if ($ReconcileCatalogSource) {
        $legacy = $expected | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
        foreach ($image in $legacy.images) { $image.body.jobPayload.sourceImageId = $image.pinnedSourceImageId; $null = $image.Remove('pinnedSourceImageId'); $null = $image.Remove('requiredSourceVersion') }
        if (($plan | ConvertTo-Json -Depth 30 -Compress) -cne ($legacy | ConvertTo-Json -Depth 30 -Compress)) { throw 'Only the exact legacy version-specific catalog request can be reconciled.' }
        $pending = @($plan.images | Where-Object { $journal.images[$_.logicalKey] -and $journal.images[$_.logicalKey].phase -ceq 'CreatePending' -and -not $journal.images[$_.logicalKey].jobId })
        if ($pending.Count -ne 1 -or $journal.images.Count -ne 1) { throw 'Catalog recovery requires exactly one unresolved original pre-job request.' }
        $failed = $pending[0]
        $entry = $journal.images[$failed.logicalKey]
        Assert-LeafDesktopImageRejectedHttpStatus $entry 500
        if ($entry.vmId -ine $failed.vmId -or $entry.sourceImageId -cne $failed.body.jobPayload.sourceImageId -or [DateTimeOffset]::Parse($entry.intendedUtc) -lt [DateTimeOffset]::UtcNow.AddDays(-1)) { throw 'The rejected request does not match this recent target and source.' }
        $actualImages = @(Invoke-LeafDesktopImageApi $connection 'GET' '/api/v1/desktop-image')
        $catalog = @(Invoke-LeafDesktopImageApi $connection 'GET' '/api/v1/image?imageType=MarketplaceImage')
        foreach ($image in $plan.images) {
            if (@($actualImages | Where-Object { $_.id -ieq $image.vmId }).Count -or (Read-LeafDesktopImageArm ($image.vmId + '?api-version=2024-07-01') -AllowNotFound)) { throw 'An expected image or VM exists; catalog rejection recovery cannot resubmit it.' }
        }
        if (@($catalog | Where-Object { $_.id -ceq $failed.body.jobPayload.sourceImageId }).Count -ne 0 -or @($catalog | Where-Object { $_.id -ceq $expected.images[0].body.jobPayload.sourceImageId }).Count -ne 1) { throw 'The old source is not the exact unsupported reference with an available native catalog replacement.' }
        $journal.rejectedCatalogRequest = @{ intendedUtc = $entry.intendedUtc; observedHttpStatus = 500; plannedNonCredentialBody = $failed.body; originalPlanSha256 = (Get-FileHash -LiteralPath $planPath -Algorithm SHA256).Hash; reconciledUtc = [DateTimeOffset]::UtcNow.ToString('o'); completeHiddenImageJobAbsenceConfirmedByCaller = $true; currentExpectedVmAndImageAbsenceVerified = $true; originalRequestReplayed = $false }
        $entry.phase = 'RejectedCatalogSourceReconciled'
        $reconciledKeys = @($failed.logicalKey)
        Save-LeafDesktopImageDocument $statePath $journal
        $plan = $expected
        Save-LeafDesktopImageDocument $planPath @{ bindingSha256 = $binding; definitionSha256 = $definitionHash; plan = $plan }
    }
    if ($ReconcileSourceOnlyGallery) {
        $pending = @($plan.images | Where-Object { $journal.images[$_.logicalKey] -and $journal.images[$_.logicalKey].phase -cin @('CreatePending','RejectedSourceOnlyGalleryReconciled') -and -not $journal.images[$_.logicalKey].jobId })
        if ($pending.Count -ne 1 -or $journal.images.Count -ne 1) { throw 'Source-only gallery reconciliation requires one exact rejected original request.' }
        $failed = $pending[0]
        $entry = $journal.images[$failed.logicalKey]
        $resumeBeforeSubmission = $journal.rejectedSourceOnlyGalleryRequest -and $entry.phase -ceq 'RejectedSourceOnlyGalleryReconciled' -and $entry.intendedUtc -ceq $journal.rejectedSourceOnlyGalleryRequest.intendedUtc -and ($plan | ConvertTo-Json -Depth 30 -Compress) -ceq ($expected | ConvertTo-Json -Depth 30 -Compress)
        if (-not $resumeBeforeSubmission) {
            if ($journal.rejectedSourceOnlyGalleryRequest) { throw 'A corrected source-only request was already submitted or is uncertain; no further reconciliation is permitted.' }
            Assert-LeafSourceOnlyGalleryRejection $plan $expected $entry
        }
        if ($entry.vmId -ine $failed.vmId -or $entry.sourceImageId -cne $failed.body.jobPayload.sourceImageId -or $entry.requiredSourceVersion -cne $failed.requiredSourceVersion -or [DateTimeOffset]::Parse($entry.intendedUtc) -lt [DateTimeOffset]::UtcNow.AddDays(-1)) { throw 'The source-only validation rejection is not the exact recent owned request.' }
        $actualImages = @(Invoke-LeafDesktopImageApi $connection 'GET' '/api/v1/desktop-image')
        foreach ($image in $plan.images) {
            if (@($actualImages | Where-Object { $_.id -ieq $image.vmId }).Count -or (Read-LeafDesktopImageArm ($image.vmId + '?api-version=2024-07-01') -AllowNotFound)) { throw 'An expected image or VM exists; the source-only create cannot be resubmitted.' }
        }
        if (-not $resumeBeforeSubmission) { $journal.rejectedSourceOnlyGalleryRequest = @{ intendedUtc = $entry.intendedUtc; observedHttpStatus = 400; plannedNonCredentialBody = $failed.body; originalPlanSha256 = (Get-FileHash -LiteralPath $planPath -Algorithm SHA256).Hash; serverValidationKind = 'GalleryImageForbiddenForSourceOnlyCreation'; completeHiddenImageJobAbsenceConfirmedByCaller = $true; currentExpectedVmAndImageAbsenceVerified = $true; reconciledUtc = [DateTimeOffset]::UtcNow.ToString('o'); originalRequestReplayed = $false } }
        $entry.phase = 'RejectedSourceOnlyGalleryReconciled'
        $reconciledKeys = @($failed.logicalKey)
        Save-LeafDesktopImageDocument $statePath $journal
        $plan = $expected
        Save-LeafDesktopImageDocument $planPath @{ bindingSha256 = $binding; definitionSha256 = $definitionHash; plan = $plan }
    }
    if (($plan | ConvertTo-Json -Depth 30 -Compress) -cne ($expected | ConvertTo-Json -Depth 30 -Compress)) { throw 'The pinned image preview was changed outside its current desired state.' }
    $group = Get-AzResourceGroup -Name $plan.resourceGroupName -ErrorAction Stop
    Assert-LeafDesktopImageGroupOwnership $group $definition
    $vnet = Read-LeafDesktopImageArm ($plan.networkId + '?api-version=2024-05-01')
    $subnets = @($vnet.properties.subnets | Where-Object { $_.name -ceq $plan.subnet })
    if ($subnets.Count -ne 1 -or -not $subnets[0].properties.natGateway -or @($subnets[0].properties.delegations).Count -ne 0) { throw 'The existing private workload subnet needs its approved NAT path and no service delegation.' }
    if ($ArtifactNetworkOnly) { Initialize-LeafImageArtifactNetwork $plan $definition $foundationBinding -Apply:$Apply; return }
    if ($GalleryOnly) { Initialize-LeafDesktopImageGallery $plan $definition $foundationBinding -Apply:$Apply; return }
    $gallery = Read-LeafDesktopImageArm ($plan.galleryId + '?api-version=2024-03-03') -AllowNotFound
    if (-not $gallery) { throw 'Create and verify the private gallery prerequisite with -GalleryOnly before submitting an image job.' }
    $desktopImages = @(Invoke-LeafDesktopImageApi $connection 'GET' '/api/v1/desktop-image')
    if ($ReconcileMissingGallery) {
        $galleryEvidence = Get-Content -LiteralPath (Join-Path $privateRoot 'desktop-gallery-verification.json') -Raw | ConvertFrom-Json -AsHashtable -DateKind String
        if ($galleryEvidence.bindingSha256 -cne $binding -or $galleryEvidence.galleryId -ine $plan.galleryId -or $galleryEvidence.originallyAbsent -ne $true -or $galleryEvidence.createdByThisWorkflow -ne $true -or $galleryEvidence.complete -ne $true) { throw 'The originally missing gallery has not been created and verified by this exact workflow.' }
        $pending = @($plan.images | Where-Object { $journal.images[$_.logicalKey] -and $journal.images[$_.logicalKey].phase -cin @('CreatePending','RejectedMissingGalleryReconciled') -and -not $journal.images[$_.logicalKey].jobId })
        $resumeBeforeSubmission = $pending.Count -eq 1 -and $journal.images[$pending[0].logicalKey].phase -ceq 'RejectedMissingGalleryReconciled' -and $journal.rejectedMissingGalleryRequest -and $journal.images[$pending[0].logicalKey].intendedUtc -ceq $journal.rejectedMissingGalleryRequest.intendedUtc
        if ($pending.Count -ne 1 -or $journal.images.Count -ne 1 -or ($journal.rejectedMissingGalleryRequest -and -not $resumeBeforeSubmission)) { throw 'Gallery recovery requires its single original rejection or a proven pre-submit preflight interruption; another submitted request cannot replay.' }
        foreach ($image in $plan.images) {
            if (@($desktopImages | Where-Object { $_.id -ieq $image.vmId }).Count -or (Read-LeafDesktopImageArm ($image.vmId + '?api-version=2024-07-01') -AllowNotFound)) { throw 'An expected image or VM exists; a new create is prohibited.' }
        }
        $failed = $pending[0]
        $entry = $journal.images[$failed.logicalKey]
        Assert-LeafDesktopImageRejectedHttpStatus $entry 404
        if ($entry.vmId -ine $failed.vmId -or $entry.sourceImageId -cne $failed.body.jobPayload.sourceImageId -or $entry.requiredSourceVersion -cne $failed.requiredSourceVersion -or [DateTimeOffset]::Parse($entry.intendedUtc) -lt [DateTimeOffset]::UtcNow.AddDays(-1)) { throw 'The missing-gallery rejection is not the exact recent owned request.' }
        if (-not $resumeBeforeSubmission) { $journal.rejectedMissingGalleryRequest = @{ intendedUtc = $entry.intendedUtc; observedHttpStatus = 404; plannedNonCredentialBody = $failed.body; prerequisiteGalleryCreatedAndVerified = $true; completeHiddenImageJobAbsenceConfirmedByCaller = $true; currentExpectedVmAndImageAbsenceVerified = $true; reconciledUtc = [DateTimeOffset]::UtcNow.ToString('o') } }
        $entry.phase = 'RejectedMissingGalleryReconciled'
        $reconciledKeys = @($failed.logicalKey)
        Save-LeafDesktopImageDocument $statePath $journal
    }
    $mutations = 0
    $results = @()
    foreach ($specification in $plan.images) {
        $entry = $journal.images[$specification.logicalKey]
        if ($CapturePreparedSource -and $CapturePreparedSource -cne $specification.logicalKey -and -not $entry) { $results += @{ logicalKey = $specification.logicalKey; status = 'WaitingForPriorImage' }; continue }
        $exists = @($desktopImages | Where-Object { $_.id -ieq $specification.vmId }).Count -gt 0
        $vm = Read-LeafDesktopImageArm ($specification.vmId + '?api-version=2024-07-01') -AllowNotFound
        $action = Get-LeafDesktopImageAction ($exists -or [bool]$vm) $entry -Reconciled:($specification.logicalKey -in $reconciledKeys)
        if ($action -ceq 'ObserveJob') {
            if ($entry.captureIntendedUtc -and -not $entry.captureJobId) { throw 'The capture request has no known job; inspect it instead of replaying it.' }
            $observedJobId = if ($entry.captureJobId) { $entry.captureJobId } else { $entry.jobId }
            $observedIntent = if ($entry.captureJobId) { $entry.captureIntendedUtc } else { $entry.intendedUtc }
            $job = Invoke-LeafDesktopImageApi $connection 'GET' ('/api/v1/job/' + $observedJobId)
            if ($job.id -ne $observedJobId -or $entry.vmId -ine $specification.vmId -or $entry.sourceImageId -cne $specification.body.jobPayload.sourceImageId -or $entry.requiredSourceVersion -cne $specification.requiredSourceVersion -or [Math]::Abs(([DateTimeOffset]::Parse($job.creationDateUtc) - [DateTimeOffset]::Parse($observedIntent)).TotalMinutes) -gt 10) { throw 'The saved image job did not match its exact owned request and creation interval.' }
            $entry.lastObservedJobStatus = $job.jobStatus
            if ($CaptureFailedImage -ceq $specification.logicalKey -and $job.jobStatus -ceq 'Failed') {
                $diagnostic = Get-Content -LiteralPath (Join-Path $privateRoot 'desktop-image-task-diagnostic.json') -Raw | ConvertFrom-Json -AsHashtable -Depth 20 -DateKind String
                $networkEvidence = Get-Content -LiteralPath (Join-Path $privateRoot 'desktop-artifact-network-verification.json') -Raw | ConvertFrom-Json -AsHashtable -Depth 45 -DateKind String
                Assert-LeafDesktopImageCaptureRecovery $entry $specification $job $diagnostic $networkEvidence $binding
                $networkResult = Initialize-LeafImageArtifactNetwork $plan $definition $binding
                if ($networkResult.Mode -cne 'NoChange' -or $networkResult.PrivateEndpointAndIsolatedDnsVerified -ne $true -or @($desktopImages | Where-Object { $_.id -ieq $specification.vmId }).Count -ne 1 -or -not $vm -or $vm.properties.provisioningState -cne 'Succeeded') { throw 'Capture recovery requires the existing registered owned VM and a verified no-change private path.' }
                $null = Assert-LeafDesktopImageReadback $plan $specification $desktopImages
                $captureRoute = '/api/v1/desktop-image/{subscriptionId}/{resourceGroup}/{name}/set-as-image'
                if ($schema.paths[$captureRoute].post.requestBody.content['application/json'].schema['$ref'] -cne '#/components/schemas/SetAsImage') { throw 'The installed API does not declare the exact supported capture operation.' }
                $captureBody = Get-LeafDesktopImageCaptureBody $specification
                foreach ($key in $captureBody.jobPayload.PSBase.Keys) { if (-not $schema.components.schemas.SetAsImageParams.properties.ContainsKey($key)) { throw 'The capture body contains an undocumented property.' } }
                $capturePath = '/api/v1/desktop-image/' + $plan.subscriptionId + '/' + $plan.resourceGroupName + '/' + $specification.name + '/set-as-image'
                $entry.failedCreateJobRetained = @{ jobId = $entry.jobId; status = 'Failed'; failureKind = 'AgentUninstallArtifactDownload403'; noOriginalCreateReplay = $true }
                $entry.captureIntendedUtc = [DateTimeOffset]::UtcNow.ToString('o')
                $entry.phase = 'CapturePending'
                Save-LeafDesktopImageDocument $statePath $journal
                Assert-LeafTargetContext $settings (Get-AzContext)
                $capture = Invoke-LeafDesktopImageApi $connection 'POST' $capturePath $captureBody
                if (($capture.job.id -isnot [int] -and $capture.job.id -isnot [long]) -or $capture.job.id -le 0) { throw 'The capture response has no known job; do not replay it.' }
                $entry.captureJobId = $capture.job.id
                $entry.phase = 'CaptureJobPending'
                Save-LeafDesktopImageDocument $statePath $journal
                $mutations++
                $results += @{ logicalKey = $specification.logicalKey; status = 'Pending' }
                continue
            }
            if ($job.jobStatus -in @('Failed','Cancelled')) { $entry.phase = 'ReviewRequired'; Save-LeafDesktopImageDocument $statePath $journal; throw 'The owned image job stopped; inspect safe job metadata and current resources before any recovery.' }
            if ($job.jobStatus -cne 'Completed') { $results += @{ logicalKey = $specification.logicalKey; status = 'Pending' }; continue }
            if ($entry.sourceOnlyRequested -eq $true -and -not $entry.captureJobId) {
                if (-not $vm -or $vm.properties.provisioningState -cne 'Succeeded' -or @($desktopImages | Where-Object { $_.id -ieq $specification.vmId }).Count -ne 1) { throw 'The completed source-only job has no exact registered source VM.' }
                $null = Assert-LeafDesktopImageReadback $plan $specification $desktopImages
                $entry.phase = 'SourceReadyForPreparation'
                if ($CapturePreparedSource -ceq $specification.logicalKey) {
                    $preparationPath = Join-Path $privateRoot ('desktop-image-preparation-g2-' + $specification.logicalKey + '.json')
                    $preparation = Get-Content -LiteralPath $preparationPath -Raw | ConvertFrom-Json -AsHashtable -Depth 25 -DateKind String
                    Assert-LeafPreparedSourceCapture $preparation $entry $specification $binding
                    $networkResult = Initialize-LeafImageArtifactNetwork $plan $definition $foundationBinding
                    if ($networkResult.Mode -cne 'NoChange' -or $networkResult.PrivateEndpointAndIsolatedDnsVerified -ne $true) { throw 'The prepared-source capture requires the verified unchanged private artifact path.' }
                    $captureRoute = '/api/v1/desktop-image/{subscriptionId}/{resourceGroup}/{name}/set-as-image'
                    if ($schema.paths[$captureRoute].post.requestBody.content['application/json'].schema['$ref'] -cne '#/components/schemas/SetAsImage') { throw 'The installed capture contract changed.' }
                    $captureBody = Get-LeafDesktopImageCaptureBody $specification
                    $entry.captureIntendedUtc = [DateTimeOffset]::UtcNow.ToString('o')
                    $entry.phase = 'CapturePending'
                    $entry.preparedSourceProofSha256 = (Get-FileHash -LiteralPath $preparationPath -Algorithm SHA256).Hash
                    Save-LeafDesktopImageDocument $statePath $journal
                    Assert-LeafTargetContext $settings (Get-AzContext)
                    $capturePath = '/api/v1/desktop-image/' + $plan.subscriptionId + '/' + $plan.resourceGroupName + '/' + $specification.name + '/set-as-image'
                    $capture = Invoke-LeafDesktopImageApi $connection 'POST' $capturePath $captureBody
                    if (($capture.job.id -isnot [int] -and $capture.job.id -isnot [long]) -or $capture.job.id -le 0) { throw 'The prepared-source capture returned no known job; do not replay it.' }
                    $entry.captureJobId = $capture.job.id
                    $entry.phase = 'CaptureJobPending'
                    Save-LeafDesktopImageDocument $statePath $journal
                    $mutations++
                    $results += @{ logicalKey = $specification.logicalKey; status = 'Pending' }
                } else { $results += @{ logicalKey = $specification.logicalKey; status = 'SourceReadyForPreparation' } }
                continue
            }
            $verified = Assert-LeafDesktopImageReadback $plan $specification $desktopImages
            if ($verified) { $entry.phase = 'Verified'; $results += @{ logicalKey = $specification.logicalKey; status = 'VerifiedDeallocatedImage' } }
            else { $results += @{ logicalKey = $specification.logicalKey; status = 'ReadbackPending' } }
            continue
        }
        if (-not $Apply) { $results += @{ logicalKey = $specification.logicalKey; status = 'WouldCreate' }; continue }
        if (@($results | Where-Object { $_.status -in @('Pending','ReadbackPending','SourceReadyForPreparation') }).Count) { $results += @{ logicalKey = $specification.logicalKey; status = 'WaitingForPriorImage' }; continue }
        $controllers = @()
        if (@($vnet.properties.dhcpOptions.dnsServers).Count) {
            $networkGroup = $plan.networkId.Split('/')[4]
            $controllerNames = @(Get-AzVM -ResourceGroupName $networkGroup -ErrorAction Stop | Where-Object { $_.Name -match '-dc[12]$' })
            if ($controllerNames.Count -ne 2 -or @($controllerNames | Where-Object { $_.Name -match '-dc1$' }).Count -ne 1 -or @($controllerNames | Where-Object { $_.Name -match '-dc2$' }).Count -ne 1) { throw 'The custom DNS controllers are missing or ambiguous; no power or DNS change was made.' }
            $controllers = @($controllerNames | ForEach-Object { Get-AzVM -ResourceGroupName $networkGroup -Name $_.Name -Status -ErrorAction Stop })
        }
        Assert-LeafDesktopImageDnsAvailability @($vnet.properties.dhcpOptions.dnsServers) $controllers
        $usage = @(Get-AzVMUsage -Location $plan.location -ErrorAction Stop)
        $skus = @(Get-AzComputeResourceSku -Location $plan.location -ErrorAction Stop | Where-Object { $_.ResourceType -ceq 'virtualMachines' -and $_.Name -ceq $definition.vmSize })
        if ($skus.Count -ne 1 -or @($skus[0].Restrictions | Where-Object { $_.Type -eq 'Location' }).Count) { throw 'The selected VM size is not available for the target region and subscription.' }
        foreach ($quotaName in @('cores', [string]$skus[0].Family)) { $quota = @($usage | Where-Object { $_.Name.Value -ieq $quotaName }); if ($quota.Count -ne 1 -or ($quota[0].Limit - $quota[0].CurrentValue) -lt 4) { throw 'The serial two-vCPU build lacks regional or VM-family headroom for its capture clone.' } }
        $budgets = Read-LeafDesktopImageArm ('/subscriptions/' + $settings.TARGET_SUBSCRIPTION_ID + '/providers/Microsoft.Consumption/budgets?api-version=2024-08-01')
        if ($budgets.nextLink) { throw 'A complete covering-budget review is required before image creation.' }
        $budgetReady = $false
        foreach ($budget in @($budgets.value)) {
            $properties = $budget.properties
            if (($properties.filter -and @($properties.filter.PSBase.Keys).Count) -or [DateTimeOffset]::Parse($properties.timePeriod.startDate) -gt [DateTimeOffset]::UtcNow -or ($properties.timePeriod.endDate -and [DateTimeOffset]::Parse($properties.timePeriod.endDate) -le [DateTimeOffset]::UtcNow)) { continue }
            foreach ($notification in $properties.notifications.Values) { if ($notification.enabled -eq $true -and (@($notification.contactEmails).Count -or @($notification.contactGroups).Count -or @($notification.contactRoles).Count)) { $budgetReady = $true } }
        }
        if (-not $budgetReady) { throw 'An active unfiltered subscription budget with notifications is required; no financial values were recorded.' }
        $licenses = @(Get-LeafTargetGraphCollection -Settings $settings -Path '/v1.0/subscribedSkus?$select=capabilityStatus,servicePlans')
        foreach ($planNames in @(@('WIN10_PRO_ENT_SUB','WIN10_VDA_E3','WIN10_VDA_E5'), @('OFFICESUBSCRIPTION'))) {
            if (-not @($licenses | Where-Object { $_.capabilityStatus -eq 'Enabled' -and @($_.servicePlans | Where-Object { $_.servicePlanName -in $planNames -and $_.provisioningStatus -eq 'Success' }).Count }).Count) { throw 'The selected Windows or Microsoft 365 Apps entitlement is not verified; no license was assigned.' }
        }
        foreach ($key in $schema.components.schemas.ImageFromLibraryCreateParams.required) { if (-not $specification.body.jobPayload.Contains($key)) { throw 'The installed image-create contract requires an unprovided field.' } }
        foreach ($key in $specification.body.jobPayload.PSBase.Keys) { if (-not $schema.components.schemas.ImageFromLibraryCreateParams.properties.ContainsKey($key)) { throw 'The image payload contains an undocumented property.' } }
        $source = $specification.pinnedSourceImageId.Split('/')
        $currentSource = Get-AzVMImage -Location $plan.location -PublisherName $source[0] -Offer $source[1] -Skus $source[2] -Version latest -ErrorAction Stop
        if ($currentSource.Version -cne $specification.requiredSourceVersion) { throw 'The native catalog latest reference no longer resolves to the approved immutable source version.' }
        $credentialKey = 'TARGET_NME_IMAGE_' + $specification.logicalKey.ToUpperInvariant() + $(if ($ImageGeneration -eq 2) { '_G2' } else { '' }) + '_ADMIN_PASSWORD_DPAPI'
        $password = $null
        $secure = $null
        try {
            if ($inputs.ContainsKey($credentialKey)) { $secure = ConvertTo-SecureString $inputs[$credentialKey] }
            else {
                $password = 'Aa1!' + [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(30))
                $secure = [Net.NetworkCredential]::new('imageadmin', $password).SecurePassword
                $protected = ConvertFrom-SecureString $secure
                [IO.File]::AppendAllText((Join-Path $repo '.env'), ([Environment]::NewLine + $credentialKey + '=' + $protected + [Environment]::NewLine), [Text.UTF8Encoding]::new($false))
                $inputs[$credentialKey] = $protected
            }
            $password = [Net.NetworkCredential]::new('', $secure).Password
            $body = $specification.body | ConvertTo-Json -Depth 25 | ConvertFrom-Json -AsHashtable
            $body.jobPayload.localAdminCredentials = @{ userName = 'imageadmin'; password = $password; disableAccount = $false }
            Assert-LeafTargetContext $settings (Get-AzContext)
            $journal.images[$specification.logicalKey] = @{ phase = 'CreatePending'; vmId = $specification.vmId; intendedUtc = [DateTimeOffset]::UtcNow.ToString('o'); sourceImageId = $specification.body.jobPayload.sourceImageId; requiredSourceVersion = $specification.requiredSourceVersion; sourceOnlyRequested = $ImageGeneration -eq 2 }
            Save-LeafDesktopImageDocument $statePath $journal
            try { $response = Invoke-LeafDesktopImageApi $connection 'POST' '/api/v1/desktop-image/create-from-library' $body }
            catch {
                if ($_.Exception.Data.Contains('LeafNmeHttpStatus')) {
                    $journal.images[$specification.logicalKey].lastHttpStatus = [int]$_.Exception.Data['LeafNmeHttpStatus']
                    $journal.images[$specification.logicalKey].lastHttpStatusObservedUtc = [DateTimeOffset]::UtcNow.ToString('o')
                    Save-LeafDesktopImageDocument $statePath $journal
                }
                throw
            }
            if (($response.job.id -isnot [int] -and $response.job.id -isnot [long]) -or $response.job.id -le 0) { throw 'The native create did not return a known job; do not replay it.' }
            $journal.images[$specification.logicalKey].jobId = $response.job.id
            $journal.images[$specification.logicalKey].phase = 'JobPending'
            Save-LeafDesktopImageDocument $statePath $journal
            $mutations++
            $results += @{ logicalKey = $specification.logicalKey; status = 'Pending' }
        } finally { if ($body) { $body.jobPayload.localAdminCredentials = $null }; $password = $null; if ($secure) { $secure.Dispose() } }
    }
    if ($journal.images.Count) { Save-LeafDesktopImageDocument $statePath $journal }
    $complete = @($results | Where-Object { $_.status -ceq 'VerifiedDeallocatedImage' }).Count -eq 2
    $evidence = [ordered]@{ bindingSha256 = $binding; checkedUtc = [DateTimeOffset]::UtcNow.ToString('o'); sourceSha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash; results = $results; complete = $complete; mutationRequests = $mutations; noChange = ($complete -and $mutations -eq 0); storageCredentialsRetrieved = $false; domainControllerPowerOrScheduleChanged = $false; userOrHostPoolAssignmentsChanged = $false; actualDesktopOrCleanTenantAcceptanceClaimed = $false }
    Save-LeafDesktopImageDocument (Join-Path $privateRoot ($documentPrefix + '-verification.json')) $evidence
    [pscustomobject]@{ Mode = if ($mutations) { 'Submitted' } elseif ($complete) { 'NoChange' } else { 'PreviewOrPending' }; ImageResults = $results; BothImagesVerifiedAndDeallocated = $complete; MutationRequests = $mutations; StorageKeysOrSasRetrieved = $false; DomainControllerPowerAndSchedulePreserved = $true; UserAndHostPoolAssignmentsUnchanged = $true }
} finally {
    if ($connection -and $connection.AccessToken -is [securestring]) { $connection.AccessToken.Dispose() }
    Disconnect-LeafTargetGraph $session
    if ($lock) { $lock.Dispose() }
}