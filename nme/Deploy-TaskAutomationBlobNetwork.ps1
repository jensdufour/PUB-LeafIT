<#
.SYNOPSIS
Previews only the Task Automation Blob private endpoint and its DNS-zone group.
.DESCRIPTION
Preview is the default. CheckOnly is offline and writes no fixtures. Runtime modes
reuse the existing target Azure context, installed Bicep compiler and private NMe
installation/finite storage exception. No Graph authentication or credential API
is used. Apply requires separate operator approval and the exact saved preview
file SHA-256. An uncertain intent blocks every subsequent runtime mode for review.
ReconcileVerifierReadback requires a separately hashed, audited completed-source
review. It performs native reads and local binding reconciliation, never deployment.
Verified control-plane connectivity does not establish worker execution or recovery.
.EXAMPLE
./nme/Deploy-TaskAutomationBlobNetwork.ps1 -CheckOnly
.EXAMPLE
./nme/Deploy-TaskAutomationBlobNetwork.ps1 -Preview
.EXAMPLE
./nme/Deploy-TaskAutomationBlobNetwork.ps1 -Apply -OperatorApproved -PreviewSha256 <reviewed-64-hex-preview-hash>
.EXAMPLE
./nme/Deploy-TaskAutomationBlobNetwork.ps1 -Verify
.EXAMPLE
./nme/Deploy-TaskAutomationBlobNetwork.ps1 -ReconcileVerifierReadback -OperatorApproved -VerifierReviewSha256 <reviewed-64-hex-review-hash>
#>
#requires -Version 7.6
[CmdletBinding()]
param([switch]$Preview, [switch]$CheckOnly, [switch]$Apply, [switch]$Verify, [switch]$OperatorApproved, [string]$PreviewSha256, [switch]$ReconcileVerifierReadback, [string]$VerifierReviewSha256)

$ErrorActionPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $InformationPreference = 'SilentlyContinue'
$WarningPreference = 'Stop'
$stage = 'Arguments'; $mutex = $null; $locked = $false; $submitted = 0; $frozenHandles = [Collections.Generic.List[IO.Stream]]::new()
function Get-TaskBlobHash($Value, [switch]$ProviderMetadata) {
    function ConvertTo-TaskBlobOrdered($Item, [string]$Parent) {
        if ($Item -is [Collections.IDictionary]) {
            $ordered = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal); [string[]]$keys = @($Item.PSBase.Keys); [Array]::Sort($keys, [StringComparer]::Ordinal)
            foreach ($key in $keys) {
                if ($ProviderMetadata -and ($key -ceq 'etag' -or ($Parent -ceq 'systemData' -and $key -cin @('createdAt','lastModifiedAt')))) { continue }
                $ordered[$key] = ConvertTo-TaskBlobOrdered $Item[$key] $key
            }
            return $ordered
        }
        if ($Item -is [array]) { $items = [Collections.Generic.List[object]]::new(); foreach ($element in $Item) { $items.Add((ConvertTo-TaskBlobOrdered $element $Parent)) }; return ,$items.ToArray() }
        return $Item
    }
    $json = ConvertTo-Json -InputObject (ConvertTo-TaskBlobOrdered $Value '') -Depth 90 -Compress -WarningAction Stop
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($json)))
}
function Copy-TaskBlobValue($Value) { return ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $Value -Depth 90 -Compress -WarningAction Stop) -AsHashtable -Depth 100 -DateKind String }
function Test-TaskBlobComputedWhatIf($Change, $Expected) {
    if ([string]$Change.ChangeType -cne 'Modify' -or @($Change.Delta).Count -ne 1 -or $null -eq $Change.Delta[0]) { return $false }
    $delta = $Change.Delta[0]
    if ($Change.FullyQualifiedResourceId -ieq $Expected.EndpointId) {
        $before = $delta.Before
        if ($null -ne $before -and $before.GetType().FullName -ceq 'Newtonsoft.Json.Linq.JValue') {
            if ($before.Type.ToString() -cne 'Boolean') { return $false }; $before = $before.Value
        }
        return $delta.Path -ceq 'properties.isIPv6EnabledPrivateEndpoint' -and [string]$delta.PropertyChangeType -ceq 'Delete' -and $before -is [bool] -and -not $before -and $null -eq $delta.After -and ($null -eq $delta.Children -or @($delta.Children).Count -eq 0)
    }
    if ($Change.FullyQualifiedResourceId -ine $Expected.ZoneGroupId -or $delta.Path -cne 'properties.privateDnsZoneConfigs' -or [string]$delta.PropertyChangeType -cne 'Array' -or @($delta.Children).Count -ne 1 -or $null -eq $delta.Children[0]) { return $false }
    $item = $delta.Children[0]; $paths = @('etag','id','properties.provisioningState','type')
    if ([string]$item.PropertyChangeType -cne 'Modify' -or $item.Path -isnot [string] -or [string]::IsNullOrWhiteSpace($item.Path) -or @($item.Children).Count -ne 4) { return $false }
    foreach ($leaf in $item.Children) {
        if ($null -eq $leaf -or $leaf.Path -cnotin $paths -or [string]$leaf.PropertyChangeType -cne 'Delete' -or $null -ne $leaf.After -or ($null -ne $leaf.Children -and @($leaf.Children).Count)) { return $false }
        $paths = @($paths | Where-Object { $_ -cne $leaf.Path })
    }
    return $paths.Count -eq 0
}
function Assert-TaskBlobWhatIf($Result, $Expected, [switch]$Converged) {
    if ($Result.Status -cne 'Succeeded' -or $null -eq $Result.Changes -or @($Result.Changes).Count -gt 1024) { throw 'WhatIfNotComplete' }
    $creates = @(); $summary = @(); $allowed = @($Expected.EndpointId, $Expected.ZoneGroupId) + @($Expected.References)
    foreach ($change in $Result.Changes) {
        $id = [string]$change.FullyQualifiedResourceId; $kind = [string]$change.ChangeType
        if ($kind -ceq 'Ignore' -and @($change.Delta | Where-Object { $null -ne $_ }).Count) { throw 'UnexpectedIgnoredDelta' }
        if ($kind -ceq 'NoChange' -and @($change.Delta | Where-Object { $null -ne $_ }).Count) { throw 'ContradictoryNoChangeDelta' }
        if ($Converged -and (Test-TaskBlobComputedWhatIf $change $Expected)) { $kind = 'NoChange' }
        $scopedIgnore = $kind -ceq 'Ignore' -and $Expected.IgnorePrefix -and $id.StartsWith([string]$Expected.IgnorePrefix, [StringComparison]::OrdinalIgnoreCase) -and @($change.Delta | Where-Object { $null -ne $_ }).Count -eq 0
        if (-not $id -or ($id -inotin $allowed -and -not $scopedIgnore) -or $kind -cnotin @('Create','NoChange','Ignore')) { throw 'UnexpectedWhatIfWrite' }
        if ($kind -ceq 'Create') { if ($id -inotin @($Expected.EndpointId,$Expected.ZoneGroupId)) { throw 'UnexpectedCreate' }; $creates += $id.ToLowerInvariant() }
        $summary += @{ idSha256 = Get-TaskBlobHash $id.ToLowerInvariant(); changeType = $kind }
    }
    if (($Converged -and $creates.Count) -or (-not $Converged -and ($creates.Count -ne 2 -or @($creates | Sort-Object -Unique).Count -ne 2))) { throw 'NotExactTwoCreates' }
    return Get-TaskBlobHash @($summary | Sort-Object idSha256,changeType)
}
function Assert-TaskBlobShape($Inventory, $Expected) {
    $endpoint = $Inventory.Endpoint; $zoneGroup = $Inventory.ZoneGroup; $nic = $Inventory.Nic
    $connections = @($endpoint.properties.privateLinkServiceConnections); $configs = @($zoneGroup.properties.privateDnsZoneConfigs)
    if ($endpoint.id -ine $Expected.EndpointId -or $endpoint.name -cne $Expected.EndpointName -or $endpoint.type -ine 'Microsoft.Network/privateEndpoints' -or ($endpoint.location -replace ' ','').ToLowerInvariant() -cne 'swedencentral' -or (Get-TaskBlobHash $endpoint.tags) -cne (Get-TaskBlobHash $Expected.Tags)) { throw 'EndpointIdentityOrTags' }
    if ($endpoint.properties.subnet.id -ine $Expected.SubnetId -or $endpoint.properties.customNetworkInterfaceName -cne $Expected.NicName -or @($endpoint.properties.manualPrivateLinkServiceConnections | Where-Object { $null -ne $_ }).Count -or @($endpoint.properties.ipConfigurations | Where-Object { $null -ne $_ }).Count) { throw 'EndpointNetworkShape' }
    if ($connections.Count -ne 1 -or $connections[0].name -cne 'blob' -or $connections[0].properties.privateLinkServiceId -ine $Expected.StorageId -or @($connections[0].properties.groupIds).Count -ne 1 -or $connections[0].properties.groupIds[0] -cne 'blob' -or $connections[0].properties.privateLinkServiceConnectionState.status -cne 'Approved') { throw 'EndpointBlobApproval' }
    if ($zoneGroup.id -ine $Expected.ZoneGroupId -or $zoneGroup.name -cne 'blob' -or $zoneGroup.type -ine 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups' -or $configs.Count -ne 1 -or $configs[0].name -cne 'blob' -or $configs[0].properties.privateDnsZoneId -ine $Expected.ZoneId) { throw 'EndpointZoneShape' }
    if ($endpoint.properties.provisioningState -cne 'Succeeded' -or $zoneGroup.properties.provisioningState -cne 'Succeeded' -or @($endpoint.properties.networkInterfaces).Count -ne 1 -or $endpoint.properties.networkInterfaces[0].id -ine $Expected.NicId -or $nic.id -ine $Expected.NicId -or $nic.name -cne $Expected.NicName -or $nic.properties.privateEndpoint.id -ine $Expected.EndpointId -or $nic.properties.provisioningState -cne 'Succeeded') { throw 'EndpointNicNotConverged' }
    $ipConfigs = @($nic.properties.ipConfigurations); $address = [Net.IPAddress]::None
    if ($ipConfigs.Count -ne 1 -or $ipConfigs[0].properties.subnet.id -ine $Expected.SubnetId -or $ipConfigs[0].properties.publicIPAddress -or -not [Net.IPAddress]::TryParse([string]$ipConfigs[0].properties.privateIPAddress, [ref]$address) -or $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { throw 'EndpointPrivateAddressUnknown' }
    $octets = $address.GetAddressBytes()
    if (-not ($octets[0] -eq 10 -or ($octets[0] -eq 172 -and $octets[1] -ge 16 -and $octets[1] -le 31) -or ($octets[0] -eq 192 -and $octets[1] -eq 168))) { throw 'EndpointAddressNotPrivate' }
    $records = @($Inventory.Records | Where-Object { $_.id -ieq $Expected.RecordId }); $storageConnections = @($Inventory.Storage.properties.privateEndpointConnections)
    if ($records.Count -ne 1 -or @($records[0].properties.aRecords).Count -ne 1 -or $records[0].properties.aRecords[0].ipv4Address -cne $address.ToString() -or [int]$records[0].properties.ttl -le 0 -or $storageConnections.Count -ne 1 -or $storageConnections[0].properties.privateEndpoint.id -ine $Expected.EndpointId -or $storageConnections[0].properties.privateLinkServiceConnectionState.status -cne 'Approved') { throw 'BlobDnsOrStorageConnectionNotConverged' }
}
function Assert-TaskBlobApproval($Saved, [string]$Binding, [string]$Given, [string]$Actual, [bool]$Approved) {
    if (-not $Approved -or $Given -cnotmatch '^[A-Fa-f0-9]{64}$' -or $Given -ine $Actual -or $Saved.schema -ne 1 -or $Saved.expectedCreates -ne 2 -or $Saved.bindingSha256 -cne $Binding -or (Get-TaskBlobHash $Saved.binding) -cne $Binding -or $Saved.nonce -cnotmatch '^[a-f0-9]{32}$' -or $Saved.baselineSha256 -cnotmatch '^[A-F0-9]{64}$' -or $Saved.whatIfSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'ExactPreviewApprovalRequired' }
}
function Assert-TaskBlobJournal($State, $Saved, [string]$Binding, [bool]$Exists, [string]$PreviewHash) {
    if ($null -eq $State) { if ($Exists) { throw 'UnownedEndpoint' }; return }
    if ($State.phase -cne 'Verified' -or -not $Exists) { throw 'UnresolvedIntentOrMissingOwnedEndpoint' }
    if ($State.bindingSha256 -cne $Binding -or (Get-TaskBlobHash $State.binding) -cne $Binding -or $PreviewHash -cnotmatch '^[A-F0-9]{64}$' -or $State.previewSha256 -cne $PreviewHash -or $State.nonce -cnotmatch '^[a-f0-9]{32}$' -or $State.nonce -cne $Saved.nonce -or $State.baselineSha256 -cne $Saved.baselineSha256 -or $Saved.bindingSha256 -cne $Binding -or (Get-TaskBlobHash $Saved.binding) -cne $Binding) { throw 'JournalOwnershipMismatch' }
}
function Get-TaskBlobBaseline($Inventory, $Expected) {
    $storage = Copy-TaskBlobValue $Inventory.Storage; $network = Copy-TaskBlobValue $Inventory.Network; $zone = Copy-TaskBlobValue $Inventory.Zone
    $storage.properties.privateEndpointConnections = @($storage.properties.privateEndpointConnections | Where-Object { $null -ne $_ -and $_.properties.privateEndpoint.id -ine $Expected.EndpointId })
    foreach ($subnet in $network.properties.subnets) {
        if ($subnet.id -ine $Expected.SubnetId) { continue }
        $subnet.properties.privateEndpoints = @($subnet.properties.privateEndpoints | Where-Object { $null -ne $_ -and $_.id -ine $Expected.EndpointId })
        $subnet.properties.ipConfigurations = @($subnet.properties.ipConfigurations | Where-Object { $null -ne $_ -and $_.id -inotlike ($Expected.NicId + '/ipConfigurations/*') })
    }
    if ($null -eq $zone.properties.numberOfRecordSets) { throw 'ZoneRecordCountUnknown' }
    $zone.properties.numberOfRecordSets = [long]$zone.properties.numberOfRecordSets - @($Inventory.Records | Where-Object { $_.id -ieq $Expected.RecordId }).Count
    return Get-TaskBlobHash @{ storage = $storage; network = $network; app = $Inventory.App; zone = $zone; links = @($Inventory.Links | Sort-Object id); records = @($Inventory.Records | Where-Object { $_.id -ine $Expected.RecordId } | Sort-Object id); endpoints = @($Inventory.Endpoints | Where-Object { $_.id -ine $Expected.EndpointId } | Sort-Object id) } -ProviderMetadata
}
function Read-TaskBlobArm([string]$Path, [string]$Api = '2024-05-01', [switch]$AllowMissing) {
    Assert-LeafTargetContext $settings (Get-AzContext)
    if ($Path -notlike ('/subscriptions/' + $settings.TARGET_SUBSCRIPTION_ID + '/resourceGroups/*') -or $Path -match '[?#\s]' -or $Path.Contains('..')) { throw 'UnexpectedArmReadScope' }
    try { $reply = Invoke-AzRestMethod -Method GET -Path ($Path + '?api-version=' + $Api) -DefaultProfile $context -ErrorAction Stop }
    catch { if ($AllowMissing -and [int]$_.Exception.Response.StatusCode -eq 404) { return $null }; throw 'ArmMetadataReadFailed' }
    if ($AllowMissing -and [int]$reply.StatusCode -eq 404) { return $null }
    if ([int]$reply.StatusCode -ne 200) { throw 'ArmMetadataReadIncomplete' }
    $document = ConvertFrom-Json -InputObject $reply.Content -AsHashtable -Depth 100 -DateKind String
    if (-not $document -or $document.nextLink) { throw 'ArmMetadataIncompleteOrPaged' }; return $document
}
function Read-TaskBlobInventory($Expected) {
    $accounts = Read-TaskBlobArm ($groupId + '/providers/Microsoft.Storage/storageAccounts') '2025-01-01'
    $selectedAccounts = @($accounts.value | Where-Object { $_.tags.NMW_OBJECT_TYPE -ceq 'TASK_RUNNER_DEPLOYMENT_RESOURCE' })
    if ($selectedAccounts.Count -ne 1 -or $selectedAccounts[0].id -ine $Expected.StorageId) { throw 'UniqueTaskStorageChanged' }
    $storage = Read-TaskBlobArm $Expected.StorageId '2025-01-01'; $app = Read-TaskBlobArm $Expected.AppId '2024-04-01'; $network = Read-TaskBlobArm $Expected.VnetId
    if ($storage.properties.privateEndpointConnections -isnot [array]) { throw 'StorageConnectionInventoryUnknown' }
    if ($storage.id -ine $Expected.StorageId -or $storage.type -ine 'Microsoft.Storage/storageAccounts' -or $storage.tags.NMW_OBJECT_TYPE -cne 'TASK_RUNNER_DEPLOYMENT_RESOURCE' -or $storage.tags[$exception.TAG_NAME] -cne $exception.TAG_VALUE -or $storage.properties.publicNetworkAccess -cne 'Disabled' -or $storage.properties.allowBlobPublicAccess -cne $false -or $storage.properties.supportsHttpsTrafficOnly -cne $true -or $storage.properties.allowSharedKeyAccess -cne $true) { throw 'StorageSecurityOrExceptionChanged' }
    if ($app.id -ine $Expected.AppId -or $app.properties.virtualNetworkSubnetId -ine $Expected.AppSubnetId -or $network.id -ine $Expected.VnetId -or $network.properties.provisioningState -cne 'Succeeded') { throw 'InstalledAppNetworkChanged' }
    $subnets = @($network.properties.subnets | Where-Object { $_.id -ieq $Expected.SubnetId -and $_.name -ceq 'snet-nme-private-endpoints' })
    if ($subnets.Count -ne 1 -or @($subnets[0].properties.delegations | Where-Object { $null -ne $_ }).Count -or $subnets[0].properties.provisioningState -cne 'Succeeded' -or @($network.properties.subnets | Where-Object { $_.id -ieq $Expected.AppSubnetId }).Count -ne 1 -or $Expected.SubnetId -ieq $Expected.AppSubnetId) { throw 'ExistingEndpointSubnetUnverified' }
    $zone = Read-TaskBlobArm $Expected.ZoneId '2024-06-01'; $links = Read-TaskBlobArm ($Expected.ZoneId + '/virtualNetworkLinks') '2024-06-01'
    $records = Read-TaskBlobArm ($Expected.ZoneId + '/ALL') '2024-06-01'; $endpoints = Read-TaskBlobArm ($groupId + '/providers/Microsoft.Network/privateEndpoints')
    foreach ($collection in @($links,$records,$endpoints)) { if (-not $collection.Contains('value') -or $null -eq $collection.value) { throw 'MissingInventoryCollection' } }
    $matchingLinks = @($links.value | Where-Object { $_.properties.virtualNetwork.id -ieq $Expected.VnetId -and $_.properties.provisioningState -ceq 'Succeeded' -and $_.properties.virtualNetworkLinkState -ceq 'Completed' -and $_.properties.registrationEnabled -ceq $false })
    if ($zone.id -ine $Expected.ZoneId -or $zone.properties.provisioningState -cne 'Succeeded' -or $matchingLinks.Count -ne 1 -or @($records.value | Where-Object { $_.name -ceq $Expected.StorageName -and $_.id -ine $Expected.RecordId }).Count) { throw 'ManagementBlobDnsUnverified' }
    $owned = @($endpoints.value | Where-Object { $_.id -ieq $Expected.EndpointId }); if ($owned.Count -gt 1) { throw 'AmbiguousEndpoint' }
    return @{ Storage = $storage; App = $app; Network = $network; Zone = $zone; Links = @($links.value); Records = @($records.value); Endpoints = @($endpoints.value); Endpoint = if ($owned.Count) { $owned[0] } else { $null }; ZoneGroup = if ($owned.Count) { Read-TaskBlobArm $Expected.ZoneGroupId }; Nic = Read-TaskBlobArm $Expected.NicId -AllowMissing }
}
function Save-TaskBlobDocument([string]$Path, $Document, [switch]$CreateOnly) {
    $temporary = $Path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'; $stream = $null
    try {
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $Document -Depth 20 -WarningAction Stop))
        $stream = [IO.File]::Open($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $stream.Write($bytes); $stream.Flush($true); $stream.Dispose(); $stream = $null; [IO.File]::Move($temporary, $Path, -not $CreateOnly)
    } finally { if ($stream) { $stream.Dispose() }; if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
}
function Assert-TaskBlobFiles($Sources, $Inputs, $Binding) {
    if ((Get-TaskBlobHash @($Sources | ForEach-Object { (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash })) -cne $Binding.sourceSha256 -or (Get-TaskBlobHash @($Inputs | ForEach-Object { (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash })) -cne $Binding.inputsSha256) { throw 'SourceOrInputsChanged' }
}
function Assert-TaskBlobModes($Modes) {
    if (@(@('Preview','CheckOnly','Apply','Verify','ReconcileVerifierReadback') | Where-Object { $Modes[$_] }).Count -gt 1 -or
        (-not ($Modes.Apply -or $Modes.ReconcileVerifierReadback) -and $Modes.OperatorApproved) -or
        (-not $Modes.Apply -and $Modes.ContainsKey('PreviewSha256')) -or ($Modes.Apply -and (-not $Modes.OperatorApproved -or $Modes.PreviewSha256 -cnotmatch '^[A-Fa-f0-9]{64}$')) -or
        (-not $Modes.ReconcileVerifierReadback -and $Modes.ContainsKey('VerifierReviewSha256')) -or
        ($Modes.ReconcileVerifierReadback -and (-not $Modes.OperatorApproved -or $Modes.VerifierReviewSha256 -cnotmatch '^[A-Fa-f0-9]{64}$' -or @(@('Preview','CheckOnly','Apply','Verify') | Where-Object { $Modes.ContainsKey($_) }).Count))) { throw 'ExclusiveModesAndApprovalRequired' }
}
function Get-TaskBlobRawHash([byte[]]$Bytes) { return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)) }
function New-TaskBlobVerifierReconciliation($Review, [byte[]]$StateBytes, [byte[]]$PreviewBytes, $Binding, [string[]]$SourceHashes, [string]$TargetBinding, [bool]$Approved, [bool]$EndpointExists) {
    if (-not $Approved -or $Review -isnot [Collections.IDictionary] -or ($Review.schemaVersion -isnot [int] -and $Review.schemaVersion -isnot [long]) -or $Review.schemaVersion -ne 1 -or $Review.scope -cne 'CompletedVerifierSourceOnlyReadback' -or $Review.status -cne 'ReviewedExactProviderMetadataVerifierRepair' -or ($Review.successfulDeploymentCount -isnot [int] -and $Review.successfulDeploymentCount -isnot [long]) -or $Review.successfulDeploymentCount -ne 1) { throw 'ExactCompletedVerifierReviewRequired' }
    foreach ($flag in @('sourceTokenAuditPassed','nativeReadbackAndMetadataOnlyReconciliationApproved','noNewCloudResourceDeploymentOrSettingsAllowed')) {
        if ($Review[$flag] -isnot [bool] -or $Review[$flag] -cne $true) { throw 'VerifierReviewApprovalRequired' }
    }
    foreach ($field in @('originalControllerSha256','originalStateSha256','originalPreviewSha256','originalVerifiedBindingSha256','originalVerifiedSourceSetSha256','originalBaselineSha256','newControllerSourceSha256','targetBindingSha256')) {
        if ($Review[$field] -isnot [string] -or $Review[$field] -cnotmatch '^[A-F0-9]{64}$') { throw 'VerifierReviewDigestRequired' }
    }
    if ($Review.targetBindingSha256 -cne $TargetBinding -or $Review.originalNonce -cnotmatch '^[a-f0-9]{32}$' -or -not $SourceHashes.Count -or $Review.newControllerSourceSha256 -cne $SourceHashes[0] -or $Review.originalControllerSha256 -ceq $SourceHashes[0]) { throw 'VerifierReviewTargetOrSourceMismatch' }
    $archives = @{}
    foreach ($name in @('Controller','State','Preview')) {
        $encoded = $Review['original' + $name + 'Base64']
        if ($encoded -isnot [string] -or -not $encoded.Length) { throw 'VerifierArchiveRequired' }
        $bytes = [Convert]::FromBase64String($encoded)
        if (-not $bytes.Length -or (Get-TaskBlobRawHash $bytes) -cne $Review['original' + $name + 'Sha256']) { throw 'VerifierArchiveHashMismatch' }
        $archives[$name] = $bytes
    }
    if (-not $StateBytes.Length -or -not $PreviewBytes.Length -or (Get-TaskBlobRawHash $StateBytes) -cne $Review.originalStateSha256 -or (Get-TaskBlobRawHash $PreviewBytes) -cne $Review.originalPreviewSha256) { throw 'OriginalVerifierDocumentsChanged' }
    $originalState = ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString($archives.State)) -AsHashtable -Depth 100 -DateKind String
    $originalPreview = ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString($archives.Preview)) -AsHashtable -Depth 100 -DateKind String
    if ($originalState -isnot [Collections.IDictionary] -or $originalPreview -isnot [Collections.IDictionary] -or $originalState.binding -isnot [Collections.IDictionary] -or $Binding -isnot [Collections.IDictionary] -or $originalState.binding.Count -ne 5 -or $Binding.Count -ne 5) { throw 'OriginalVerifierBindingsRequired' }
    foreach ($field in @('sourceSha256','templateSha256','targetSha256','parametersSha256','inputsSha256')) {
        if ($Binding[$field] -cnotmatch '^[A-F0-9]{64}$' -or $originalState.binding[$field] -cnotmatch '^[A-F0-9]{64}$' -or ($field -cne 'sourceSha256' -and $Binding[$field] -cne $originalState.binding[$field])) { throw 'VerifierNonSourceBindingChanged' }
    }
    foreach ($hash in $SourceHashes) { if ($hash -cnotmatch '^[A-F0-9]{64}$') { throw 'VerifierSourceDigestRequired' } }
    $originalSourceHashes = @($SourceHashes); $originalSourceHashes[0] = $Review.originalControllerSha256
    if ((Get-TaskBlobHash $SourceHashes) -cne $Binding.sourceSha256 -or (Get-TaskBlobHash $originalSourceHashes) -cne $originalState.binding.sourceSha256 -or $originalState.binding.sourceSha256 -cne $Review.originalVerifiedSourceSetSha256 -or $originalState.bindingSha256 -cne $Review.originalVerifiedBindingSha256 -or $originalState.baselineSha256 -cne $Review.originalBaselineSha256 -or $originalState.nonce -cne $Review.originalNonce) { throw 'OriginalVerifierBindingMismatch' }
    Assert-TaskBlobApproval $originalPreview $Review.originalVerifiedBindingSha256 $Review.originalPreviewSha256 $Review.originalPreviewSha256 $Approved
    Assert-TaskBlobJournal $originalState $originalPreview $Review.originalVerifiedBindingSha256 $EndpointExists $Review.originalPreviewSha256
    $nextBindingHash = Get-TaskBlobHash $Binding; $nextPreview = Copy-TaskBlobValue $originalPreview; $nextState = Copy-TaskBlobValue $originalState
    $nextPreview.binding = Copy-TaskBlobValue $Binding; $nextPreview.bindingSha256 = $nextBindingHash
    $nextPreviewHash = Get-TaskBlobRawHash ([Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $nextPreview -Depth 20 -WarningAction Stop)))
    $nextState.binding = Copy-TaskBlobValue $Binding; $nextState.bindingSha256 = $nextBindingHash; $nextState.previewSha256 = $nextPreviewHash
    $nextStateHash = Get-TaskBlobRawHash ([Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $nextState -Depth 20 -WarningAction Stop)))
    return @{ Preview = $nextPreview; State = $nextState; Note = @{ schemaVersion = 1; scope = 'CompletedVerifierSourceOnlyReadback'; phase = 'Intent'; originalControllerSha256 = $Review.originalControllerSha256; newControllerSourceSha256 = $SourceHashes[0]; originalStateSha256 = $Review.originalStateSha256; newStateSha256 = $nextStateHash; originalPreviewSha256 = $Review.originalPreviewSha256; newPreviewSha256 = $nextPreviewHash; originalBindingSha256 = $Review.originalVerifiedBindingSha256; newBindingSha256 = $nextBindingHash; originalSourceSetSha256 = $Review.originalVerifiedSourceSetSha256; newSourceSetSha256 = $Binding.sourceSha256; baselineSha256 = $Review.originalBaselineSha256; cloudDeploymentRequests = 0 } }
}
function Assert-TaskBlobReconciliationComplete($Note, [string]$StateHash, [string]$PreviewHash, [string]$BindingHash, [string]$ControllerHash) {
    if ($Note -isnot [Collections.IDictionary] -or $Note.schemaVersion -ne 1 -or $Note.scope -cne 'CompletedVerifierSourceOnlyReadback' -or $Note.phase -cne 'Verified' -or $Note.cloudDeploymentRequests -cne 0 -or $StateHash -cnotmatch '^[A-F0-9]{64}$' -or $PreviewHash -cnotmatch '^[A-F0-9]{64}$' -or $Note.newStateSha256 -cne $StateHash -or $Note.newPreviewSha256 -cne $PreviewHash -or $Note.newBindingSha256 -cne $BindingHash -or $Note.newControllerSourceSha256 -cne $ControllerHash) { throw 'VerifierReconciliationIncompleteOrChanged' }
}
try {
    Assert-TaskBlobModes $PSBoundParameters
    if ($CheckOnly) {
        $stage = 'OfflineChecks'; $checks = 0
        $fixture = @{ EndpointId = '/fixture/privateEndpoints/pep'; EndpointName = 'pep'; ZoneGroupId = '/fixture/privateEndpoints/pep/privateDnsZoneGroups/blob'; StorageId = '/fixture/storage/task'; StorageName = 'task'; SubnetId = '/fixture/vnet/subnets/pe'; ZoneId = '/fixture/privateDnsZones/blob'; NicId = '/fixture/networkInterfaces/nic'; NicName = 'nic'; RecordId = '/fixture/privateDnsZones/blob/A/task'; Tags = @{ 'source-key' = 'nme.task-automation.blob-network'; 'managed-by' = 'bicep'; project = 'Example'; workload = 'nme' }; References = @('/fixture/vnet'); IgnorePrefix = '/fixture/' }
        $changes = @{ Status = 'Succeeded'; Changes = @(@{ FullyQualifiedResourceId = $fixture.EndpointId; ChangeType = 'Create' }, @{ FullyQualifiedResourceId = $fixture.ZoneGroupId; ChangeType = 'Create' }) }
        $whatIfHash = Assert-TaskBlobWhatIf $changes $fixture; $checks++
        $ignored = Copy-TaskBlobValue $changes; $ignored.Changes += @{ FullyQualifiedResourceId = '/fixture/unrelated'; ChangeType = 'Ignore'; Delta = @() }
        $null = Assert-TaskBlobWhatIf $ignored $fixture; $checks++
        foreach ($case in @('Modify','Delete','Extra','Name','Duplicate','Missing','Unknown','UnexpectedIgnore','IgnoredDelta','KnownReferenceIgnoredDelta')) {
            $invalid = Copy-TaskBlobValue $changes
            switch ($case) {
                Modify { $invalid.Changes[0].ChangeType = 'Modify' } Delete { $invalid.Changes[0].ChangeType = 'Delete' }
                Extra { $invalid.Changes += @{ FullyQualifiedResourceId = '/fixture/extra'; ChangeType = 'Create' } } Name { $invalid.Changes[0].FullyQualifiedResourceId += '-other' }
                Duplicate { $invalid.Changes[1].FullyQualifiedResourceId = $fixture.EndpointId } Missing { $invalid.Changes = @($invalid.Changes[0]) }
                Unknown { $invalid.Changes[0].ChangeType = 'Unsupported' } UnexpectedIgnore { $invalid.Changes += @{ FullyQualifiedResourceId = '/outside/extra'; ChangeType = 'Ignore' } }
                IgnoredDelta { $invalid.Changes += @{ FullyQualifiedResourceId = '/fixture/unrelated'; ChangeType = 'Ignore'; Delta = @(@{ PropertyChangeType = 'Modify' }) } }
                KnownReferenceIgnoredDelta { $invalid.Changes += @{ FullyQualifiedResourceId = '/fixture/vnet'; ChangeType = 'Ignore'; Delta = @(@{ PropertyChangeType = 'Modify' }) } }
            }
            $rejected = $false; try { $null = Assert-TaskBlobWhatIf $invalid $fixture } catch { $rejected = $true }; if (-not $rejected) { throw 'UnsafeWhatIfFixtureAccepted' }; $checks++
        }
        $probe = @{ Endpoint = @{ id = $fixture.EndpointId; name = 'pep'; type = 'Microsoft.Network/privateEndpoints'; location = 'swedencentral'; tags = $fixture.Tags; properties = @{ provisioningState = 'Succeeded'; subnet = @{ id = $fixture.SubnetId }; customNetworkInterfaceName = 'nic'; networkInterfaces = @(@{ id = $fixture.NicId }); privateLinkServiceConnections = @(@{ name = 'blob'; properties = @{ privateLinkServiceId = $fixture.StorageId; groupIds = @('blob'); privateLinkServiceConnectionState = @{ status = 'Approved' } } }) } }; ZoneGroup = @{ id = $fixture.ZoneGroupId; name = 'blob'; type = 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups'; properties = @{ provisioningState = 'Succeeded'; privateDnsZoneConfigs = @(@{ name = 'blob'; properties = @{ privateDnsZoneId = $fixture.ZoneId } }) } }; Nic = @{ id = $fixture.NicId; name = 'nic'; properties = @{ provisioningState = 'Succeeded'; privateEndpoint = @{ id = $fixture.EndpointId }; ipConfigurations = @(@{ properties = @{ subnet = @{ id = $fixture.SubnetId }; privateIPAddress = '10.0.0.7' } }) } }; Records = @(@{ id = $fixture.RecordId; properties = @{ ttl = 10; aRecords = @(@{ ipv4Address = '10.0.0.7' }) } }); Storage = @{ properties = @{ privateEndpointConnections = @(@{ properties = @{ privateEndpoint = @{ id = $fixture.EndpointId }; privateLinkServiceConnectionState = @{ status = 'Approved' } } }) } } }
        Assert-TaskBlobShape $probe $fixture; $checks++
        foreach ($case in @('Target','Subnet','Blob','Zone','Name','Nic','Tags','Address','Dns','PendingApproval')) {
            $invalid = Copy-TaskBlobValue $probe
            switch ($case) {
                Target { $invalid.Endpoint.properties.privateLinkServiceConnections[0].properties.privateLinkServiceId += '-other' } Subnet { $invalid.Endpoint.properties.subnet.id += '-other' }
                Blob { $invalid.Endpoint.properties.privateLinkServiceConnections[0].properties.groupIds = @('file') } Zone { $invalid.ZoneGroup.properties.privateDnsZoneConfigs[0].properties.privateDnsZoneId += '-other' }
                Name { $invalid.Endpoint.name = 'other' } Nic { $invalid.Endpoint.properties.customNetworkInterfaceName = 'other' } Tags { $invalid.Endpoint.tags['extra'] = 'unowned' }
                Address { $invalid.Nic.properties.ipConfigurations[0].properties.privateIPAddress = '203.0.113.7' } Dns { $invalid.Records[0].properties.aRecords[0].ipv4Address = '10.0.0.8' }
                PendingApproval { $invalid.Endpoint.properties.privateLinkServiceConnections[0].properties.privateLinkServiceConnectionState.status = 'Pending' }
            }
            $rejected = $false; try { Assert-TaskBlobShape $invalid $fixture } catch { $rejected = $true }; if (-not $rejected) { throw 'UnsafeEndpointFixtureAccepted' }; $checks++
        }
        $binding = @{ source = 'fixture-source'; target = 'fixture-target'; parameters = 'fixture-parameters'; template = 'fixture-template' }; $bindingHash = Get-TaskBlobHash $binding; $previewHash = 'A' * 64
        $saved = @{ schema = 1; expectedCreates = 2; binding = $binding; bindingSha256 = $bindingHash; baselineSha256 = 'B' * 64; nonce = 'c' * 32; whatIfSha256 = $whatIfHash }
        Assert-TaskBlobApproval $saved $bindingHash $previewHash $previewHash $true; Assert-TaskBlobJournal $null $saved $bindingHash $false $previewHash; $checks += 2
        foreach ($case in @('Source','Target','Parameters','Template','Preview','Approval')) {
            $current = Copy-TaskBlobValue $binding; $given = $previewHash; $approved = $true
            if ($case -in @('Source','Target','Parameters','Template')) { $current[$case.ToLowerInvariant()] = 'changed' } elseif ($case -ceq 'Preview') { $given = 'D' * 64 } else { $approved = $false }
            $rejected = $false; try { Assert-TaskBlobApproval $saved (Get-TaskBlobHash $current) $given $previewHash $approved } catch { $rejected = $true }; if (-not $rejected) { throw 'UnsafeApprovalFixtureAccepted' }; $checks++
        }
        $journal = @{ phase = 'Verified'; binding = $binding; bindingSha256 = $bindingHash; previewSha256 = $previewHash; nonce = $saved.nonce; baselineSha256 = $saved.baselineSha256 }
        Assert-TaskBlobJournal $journal $saved $bindingHash $true $previewHash; $checks++
        foreach ($case in @('Pending','Unowned','Missing','WrongJournal')) {
            $stateProbe = Copy-TaskBlobValue $journal; $exists = $true
            switch ($case) { Pending { $stateProbe.phase = 'Intent' } Unowned { $stateProbe = $null } Missing { $exists = $false } WrongJournal { $stateProbe.nonce = 'd' * 32 } }
            $rejected = $false; try { Assert-TaskBlobJournal $stateProbe $saved $bindingHash $exists $previewHash } catch { $rejected = $true }; if (-not $rejected) { throw 'UnsafeJournalFixtureAccepted' }; $checks++
        }
        $converged = Copy-TaskBlobValue $changes; foreach ($change in $converged.Changes) { $change.ChangeType = 'NoChange' }
        $null = Assert-TaskBlobWhatIf $converged $fixture -Converged; $checks++
        $rejected = $false; try { $null = Assert-TaskBlobWhatIf $changes $fixture -Converged } catch { $rejected = $true }; if (-not $rejected) { throw 'ConvergedCreateAccepted' }; $checks++
        $computed = Copy-TaskBlobValue $converged
        $computed.Changes[0].ChangeType = 'Modify'; $computed.Changes[0].Delta = @(@{ Path = 'properties.isIPv6EnabledPrivateEndpoint'; PropertyChangeType = 'Delete'; Before = $false; After = $null; Children = @() })
        $computed.Changes[1].ChangeType = 'Modify'; $computed.Changes[1].Delta = @(@{ Path = 'properties.privateDnsZoneConfigs'; PropertyChangeType = 'Array'; Children = @(@{ Path = '[fixture-item]'; PropertyChangeType = 'Modify'; Children = @(@('etag','id','properties.provisioningState','type') | ForEach-Object { @{ Path = $_; PropertyChangeType = 'Delete'; Before = 'computed'; After = $null; Children = @() } }) }) })
        if ((Assert-TaskBlobWhatIf $computed $fixture -Converged) -cne (Assert-TaskBlobWhatIf $converged $fixture -Converged)) { throw 'ComputedMetadataNotNoChange' }; $checks++
        $jValueType = 'Newtonsoft.Json.Linq.JValue' -as [type]
        if ($jValueType) {
            $nativeComputed = Copy-TaskBlobValue $computed; $nativeComputed.Changes[0].Delta[0].Before = $jValueType::new([bool]$false)
            $null = Assert-TaskBlobWhatIf $nativeComputed $fixture -Converged; $checks++
            $nativeComputed.Changes[0].Delta[0].Before = $jValueType::new('false')
            $rejected = $false; try { $null = Assert-TaskBlobWhatIf $nativeComputed $fixture -Converged } catch { $rejected = $true }; if (-not $rejected) { throw 'ComputedStringTokenAccepted' }; $checks++
        }
        foreach ($case in @('Initial','True','String','Number','EndpointAfter','EndpointPath','EndpointType','EndpointChild','ExtraDelta','WrongId','ArrayPath','ArrayType','ExtraItem','ItemType','LeafPath','LeafType','LeafAfter','LeafChild','ExtraLeaf','DuplicateLeaf','Configuration','NoChangeDelta','OutsideIgnore')) {
            $invalid = Copy-TaskBlobValue $computed; $isConverged = $true
            switch ($case) {
                Initial { $isConverged = $false } True { $invalid.Changes[0].Delta[0].Before = $true } String { $invalid.Changes[0].Delta[0].Before = 'false' } Number { $invalid.Changes[0].Delta[0].Before = 0 }
                EndpointAfter { $invalid.Changes[0].Delta[0].After = $false } EndpointPath { $invalid.Changes[0].Delta[0].Path = 'properties.enableIPv6' } EndpointType { $invalid.Changes[0].Delta[0].PropertyChangeType = 'Modify' }
                EndpointChild { $invalid.Changes[0].Delta[0].Children = @(@{ Path = 'extra' }) } ExtraDelta { $invalid.Changes[0].Delta += $invalid.Changes[0].Delta[0] } WrongId { $invalid.Changes[0].FullyQualifiedResourceId = '/fixture/other' }
                ArrayPath { $invalid.Changes[1].Delta[0].Path = 'properties.other' } ArrayType { $invalid.Changes[1].Delta[0].PropertyChangeType = 'Modify' }
                ExtraItem { $invalid.Changes[1].Delta[0].Children += $invalid.Changes[1].Delta[0].Children[0] } ItemType { $invalid.Changes[1].Delta[0].Children[0].PropertyChangeType = 'Delete' }
                LeafPath { $invalid.Changes[1].Delta[0].Children[0].Children[0].Path = 'properties.etag' } LeafType { $invalid.Changes[1].Delta[0].Children[0].Children[0].PropertyChangeType = 'Modify' }
                LeafAfter { $invalid.Changes[1].Delta[0].Children[0].Children[0].After = 'changed' } LeafChild { $invalid.Changes[1].Delta[0].Children[0].Children[0].Children = @(@{ Path = 'extra' }) }
                ExtraLeaf { $invalid.Changes[1].Delta[0].Children[0].Children += @{ Path = 'extra'; PropertyChangeType = 'Delete'; After = $null; Children = @() } }
                DuplicateLeaf { $invalid.Changes[1].Delta[0].Children[0].Children[0].Path = 'id' } Configuration { $invalid.Changes[1].Delta[0].Children[0].Children[0].Path = 'properties.privateDnsZoneId' }
                NoChangeDelta { $invalid.Changes[0].ChangeType = 'NoChange' } OutsideIgnore { $invalid.Changes += @{ FullyQualifiedResourceId = '/outside/extra'; ChangeType = 'Ignore'; Delta = @() } }
            }
            $rejected = $false; try { $null = Assert-TaskBlobWhatIf $invalid $fixture -Converged:$isConverged } catch { $rejected = $true }; if (-not $rejected) { throw 'UnsafeComputedMetadataAccepted' }; $checks++
        }
        $before = Copy-TaskBlobValue $probe; $before.Storage.properties.privateEndpointConnections = @(); $before.Storage.tags = @{ preserve = 'original' }; $before.Storage.properties.publicNetworkAccess = 'Disabled'
        $before.App = @{ id = '/fixture/app'; properties = @{ virtualNetworkSubnetId = '/fixture/vnet/subnets/app' } }
        $before.Network = @{ properties = @{ subnets = @(@{ id = $fixture.SubnetId; properties = @{ addressPrefix = '10.0.0.0/24'; privateEndpoints = @(); ipConfigurations = @() } }) } }
        $before.Zone = @{ properties = @{ numberOfRecordSets = 1 } }; $before.Records = @(@{ id = '/fixture/record/original'; properties = @{ ttl = 60 } })
        $before.Links = @(@{ id = '/fixture/link'; properties = @{ registrationEnabled = $false } }); $before.Endpoints = @(@{ id = '/fixture/endpoint/original'; properties = @{ preserve = 'original' } })
        $after = Copy-TaskBlobValue $before; $after.Storage.properties.privateEndpointConnections = $probe.Storage.properties.privateEndpointConnections; $after.Records += $probe.Records; $after.Zone.properties.numberOfRecordSets++
        $after.Endpoints += $probe.Endpoint; $after.Network.properties.subnets[0].properties.privateEndpoints += @{ id = $fixture.EndpointId }; $after.Network.properties.subnets[0].properties.ipConfigurations += @{ id = $fixture.NicId + '/ipConfigurations/private' }
        $originalHash = Get-TaskBlobBaseline $before $fixture; if ((Get-TaskBlobBaseline $after $fixture) -cne $originalHash) { throw 'OwnedAdditionPreservationFailed' }; $checks++
        foreach ($case in @('StorageSecurity','StorageTag','ExistingDns','ExistingLink','ExistingEndpoint','SubnetSecurity','UnrelatedTimestamp')) {
            $invalid = Copy-TaskBlobValue $after
            switch ($case) {
                StorageSecurity { $invalid.Storage.properties.publicNetworkAccess = 'Enabled' } StorageTag { $invalid.Storage.tags.preserve = 'changed' }
                ExistingDns { $invalid.Records[0].properties.ttl = 120 } ExistingLink { $invalid.Links[0].properties.registrationEnabled = $true }
                ExistingEndpoint { $invalid.Endpoints[0].properties.preserve = 'changed' } SubnetSecurity { $invalid.Network.properties.subnets[0].properties.addressPrefix = '10.0.1.0/24' }
                UnrelatedTimestamp { $invalid.Storage.properties['timestamp'] = 'changed' }
            }
            if ((Get-TaskBlobBaseline $invalid $fixture) -ceq $originalHash) { throw 'PreservationDriftAccepted' }; $checks++
        }
        $metadataOnly = Copy-TaskBlobValue $after; $metadataOnly.Storage.etag = 'provider-version'
        if ((Get-TaskBlobBaseline $metadataOnly $fixture) -cne $originalHash -or (Get-TaskBlobHash @(1,$null,2)) -ceq (Get-TaskBlobHash @(1,2)) -or (Get-TaskBlobHash @{ second = 2; first = 1 }) -cne (Get-TaskBlobHash @{ first = 1; second = 2 })) { throw 'CanonicalMetadataGuardFailed' }; $checks++
        foreach ($mode in @(@{},@{ CheckOnly = $true },@{ Apply = $true; OperatorApproved = $true; PreviewSha256 = 'A' * 64 },@{ ReconcileVerifierReadback = $true; OperatorApproved = $true; VerifierReviewSha256 = 'A' * 64 })) { Assert-TaskBlobModes $mode; $checks++ }
        foreach ($case in @('Preview','CheckOnly','Apply','Verify','FalseSwitch','PreviewHash','MissingApproval','MissingHash','BadHash','OrphanHash','ApplyReviewHash','VerifyApproval')) {
            $mode = @{ ReconcileVerifierReadback = $true; OperatorApproved = $true; VerifierReviewSha256 = 'A' * 64 }
            switch ($case) {
                { $_ -cin @('Preview','CheckOnly','Apply','Verify') } { $mode[$case] = $true }
                FalseSwitch { $mode.Verify = $false } PreviewHash { $mode.PreviewSha256 = 'A' * 64 }
                MissingApproval { $mode.Remove('OperatorApproved') } MissingHash { $mode.Remove('VerifierReviewSha256') } BadHash { $mode.VerifierReviewSha256 = 'not-a-digest' }
                OrphanHash { $mode.Remove('ReconcileVerifierReadback'); $mode.Remove('OperatorApproved') }
                ApplyReviewHash { $mode.Remove('ReconcileVerifierReadback'); $mode.Apply = $true; $mode.PreviewSha256 = 'A' * 64 }
                VerifyApproval { $mode = @{ Verify = $true; OperatorApproved = $true } }
            }
            $rejected = $false; try { Assert-TaskBlobModes $mode } catch { $rejected = $true }; if (-not $rejected) { throw 'UnsafeVerifierModeAccepted' }; $checks++
        }
        $oldControllerBytes = [Text.Encoding]::UTF8.GetBytes('fixture original controller'); $newControllerHash = Get-TaskBlobRawHash ([Text.Encoding]::UTF8.GetBytes('fixture reviewed controller'))
        $reviewSources = @($newControllerHash,(Get-TaskBlobHash 'fixture target source'),(Get-TaskBlobHash 'fixture template source'),(Get-TaskBlobHash 'fixture definition source'),(Get-TaskBlobHash 'fixture brand source'))
        $oldSources = @($reviewSources); $oldSources[0] = Get-TaskBlobRawHash $oldControllerBytes
        $reviewBinding = @{ sourceSha256 = Get-TaskBlobHash $reviewSources; templateSha256 = Get-TaskBlobHash 'fixture template'; targetSha256 = Get-TaskBlobHash 'fixture target'; parametersSha256 = Get-TaskBlobHash 'fixture parameters'; inputsSha256 = Get-TaskBlobHash 'fixture inputs' }
        $oldBinding = Copy-TaskBlobValue $reviewBinding; $oldBinding.sourceSha256 = Get-TaskBlobHash $oldSources; $oldBindingHash = Get-TaskBlobHash $oldBinding
        $reviewPreview = @{ schema = 1; expectedCreates = 2; binding = $oldBinding; bindingSha256 = $oldBindingHash; baselineSha256 = 'B' * 64; nonce = 'c' * 32; whatIfSha256 = $whatIfHash; preserved = @('original',@{ value = $false }) }
        $reviewPreviewBytes = [Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $reviewPreview -Depth 20 -WarningAction Stop))
        $reviewState = @{ phase = 'Verified'; binding = $oldBinding; bindingSha256 = $oldBindingHash; previewSha256 = Get-TaskBlobRawHash $reviewPreviewBytes; baselineSha256 = $reviewPreview.baselineSha256; nonce = $reviewPreview.nonce; preserved = @('original',@{ value = $false }) }
        $reviewStateBytes = [Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $reviewState -Depth 20 -WarningAction Stop)); $reviewTarget = Get-TaskBlobHash 'fixture target identity'
        $reviewProbe = @{ schemaVersion = 1; scope = 'CompletedVerifierSourceOnlyReadback'; status = 'ReviewedExactProviderMetadataVerifierRepair'; sourceTokenAuditPassed = $true; nativeReadbackAndMetadataOnlyReconciliationApproved = $true; noNewCloudResourceDeploymentOrSettingsAllowed = $true; successfulDeploymentCount = 1; newControllerSourceSha256 = $newControllerHash; targetBindingSha256 = $reviewTarget; originalControllerSha256 = $oldSources[0]; originalControllerBase64 = [Convert]::ToBase64String($oldControllerBytes); originalStateSha256 = Get-TaskBlobRawHash $reviewStateBytes; originalStateBase64 = [Convert]::ToBase64String($reviewStateBytes); originalPreviewSha256 = Get-TaskBlobRawHash $reviewPreviewBytes; originalPreviewBase64 = [Convert]::ToBase64String($reviewPreviewBytes); originalVerifiedBindingSha256 = $oldBindingHash; originalVerifiedSourceSetSha256 = $oldBinding.sourceSha256; originalBaselineSha256 = $reviewState.baselineSha256; originalNonce = $reviewState.nonce }
        $proposal = New-TaskBlobVerifierReconciliation $reviewProbe $reviewStateBytes $reviewPreviewBytes $reviewBinding $reviewSources $reviewTarget $true $true; $checks++
        $preservedPreview = Copy-TaskBlobValue $proposal.Preview; $preservedPreview.binding = $oldBinding; $preservedPreview.bindingSha256 = $oldBindingHash
        $preservedState = Copy-TaskBlobValue $proposal.State; $preservedState.binding = $oldBinding; $preservedState.bindingSha256 = $oldBindingHash; $preservedState.previewSha256 = $reviewState.previewSha256
        if ((Get-TaskBlobHash $preservedPreview) -cne (Get-TaskBlobHash $reviewPreview) -or (Get-TaskBlobHash $preservedState) -cne (Get-TaskBlobHash $reviewState) -or $proposal.State.previewSha256 -cne $proposal.Note.newPreviewSha256 -or $proposal.Note.phase -cne 'Intent') { throw 'VerifierMetadataFieldsNotPreserved' }; $checks++
        Assert-TaskBlobJournal $proposal.State $proposal.Preview (Get-TaskBlobHash $reviewBinding) $true $proposal.Note.newPreviewSha256; $checks++
        $rejected = $false; try { Assert-TaskBlobJournal $reviewState $reviewPreview (Get-TaskBlobHash $reviewBinding) $true $reviewState.previewSha256 } catch { $rejected = $true }; if (-not $rejected) { throw 'OrdinarySourceDriftAccepted' }; $checks++
        foreach ($case in @('OldSource','OtherSource','Template','Target','Parameters','Inputs','MissingApproval','Pending','MissingState','Unowned','CurrentState','CurrentPreview','ArchiveController','ArchiveState','ArchivePreview','ReviewTarget','Status','Audit','StringApproval','ReadbackApproval','NoWrites','Count','BooleanCount','Source','Nonce','Baseline','Binding','SourceSet','JournalPreview','ExtraBinding')) {
            $candidate = Copy-TaskBlobValue $reviewProbe; $candidateBinding = Copy-TaskBlobValue $reviewBinding; $candidateSources = @($reviewSources); $candidateState = $reviewStateBytes; $candidatePreview = $reviewPreviewBytes; $approved = $true; $exists = $true
            switch ($case) {
                OldSource { $bytes = [Text.Encoding]::UTF8.GetBytes('fixture different original'); $candidate.originalControllerBase64 = [Convert]::ToBase64String($bytes); $candidate.originalControllerSha256 = Get-TaskBlobRawHash $bytes }
                OtherSource { $candidateSources[1] = Get-TaskBlobHash 'fixture changed source'; $candidateBinding.sourceSha256 = Get-TaskBlobHash $candidateSources }
                { $_ -cin @('Template','Target','Parameters','Inputs') } { $candidateBinding[$case.ToLowerInvariant() + 'Sha256'] = Get-TaskBlobHash 'fixture drift' }
                MissingApproval { $approved = $false }
                Pending { $pendingState = Copy-TaskBlobValue $reviewState; $pendingState.phase = 'Intent'; $candidateState = [Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $pendingState -Depth 20 -WarningAction Stop)); $candidate.originalStateBase64 = [Convert]::ToBase64String($candidateState); $candidate.originalStateSha256 = Get-TaskBlobRawHash $candidateState }
                MissingState { $candidateState = [byte[]]::new(0) } Unowned { $exists = $false }
                CurrentState { $candidateState = [Text.Encoding]::UTF8.GetBytes('fixture changed state') } CurrentPreview { $candidatePreview = [Text.Encoding]::UTF8.GetBytes('fixture changed preview') }
                { $_ -cin @('ArchiveController','ArchiveState','ArchivePreview') } { $candidate['original' + $case.Substring(7) + 'Base64'] = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('fixture changed archive')) }
                ReviewTarget { $candidate.targetBindingSha256 = Get-TaskBlobHash 'fixture other target' } Status { $candidate.status = 'Unreviewed' } Audit { $candidate.sourceTokenAuditPassed = $false }
                StringApproval { $candidate.sourceTokenAuditPassed = 'True' } ReadbackApproval { $candidate.nativeReadbackAndMetadataOnlyReconciliationApproved = $false } NoWrites { $candidate.noNewCloudResourceDeploymentOrSettingsAllowed = $false }
                Count { $candidate.successfulDeploymentCount = 2 } BooleanCount { $candidate.successfulDeploymentCount = $true } Source { $candidate.newControllerSourceSha256 = Get-TaskBlobHash 'fixture other controller' }
                Nonce { $candidate.originalNonce = 'd' * 32 } Baseline { $candidate.originalBaselineSha256 = 'D' * 64 } Binding { $candidate.originalVerifiedBindingSha256 = 'D' * 64 } SourceSet { $candidate.originalVerifiedSourceSetSha256 = 'D' * 64 }
                JournalPreview { $inconsistentState = Copy-TaskBlobValue $reviewState; $inconsistentState.previewSha256 = 'D' * 64; $candidateState = [Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $inconsistentState -Depth 20 -WarningAction Stop)); $candidate.originalStateBase64 = [Convert]::ToBase64String($candidateState); $candidate.originalStateSha256 = Get-TaskBlobRawHash $candidateState }
                ExtraBinding { $candidateBinding.extra = 'unowned' }
            }
            $rejected = $false; try { $null = New-TaskBlobVerifierReconciliation $candidate $candidateState $candidatePreview $candidateBinding $candidateSources $reviewTarget $approved $exists } catch { $rejected = $true }; if (-not $rejected) { throw 'UnsafeVerifierReviewAccepted' }; $checks++
        }
        $completedNote = Copy-TaskBlobValue $proposal.Note; $completedNote.phase = 'Verified'
        Assert-TaskBlobReconciliationComplete $completedNote $completedNote.newStateSha256 $completedNote.newPreviewSha256 $completedNote.newBindingSha256 $newControllerHash; $checks++
        foreach ($case in @('Missing','Pending','State','Preview','Binding','Controller','Deployment')) {
            $note = Copy-TaskBlobValue $completedNote
            switch ($case) { Missing { $note = $null } Pending { $note.phase = 'Intent' } State { $note.newStateSha256 = 'D' * 64 } Preview { $note.newPreviewSha256 = 'D' * 64 } Binding { $note.newBindingSha256 = 'D' * 64 } Controller { $note.newControllerSourceSha256 = 'D' * 64 } Deployment { $note.cloudDeploymentRequests = 1 } }
            $rejected = $false; try { Assert-TaskBlobReconciliationComplete $note $completedNote.newStateSha256 $completedNote.newPreviewSha256 $completedNote.newBindingSha256 $newControllerHash } catch { $rejected = $true }; if (-not $rejected) { throw 'IncompleteVerifierReconciliationAccepted' }; $checks++
        }
        [pscustomobject]@{ Mode = 'CheckOnly'; OfflineChecksPassed = $true; Checks = $checks; PrivateInputsRead = $false; FixtureFilesWritten = 0; AzureCallsMade = 0 }; return
    }
    $stage = 'PrivateTarget'; $repo = Split-Path $PSScriptRoot -Parent; $privateRoot = Join-Path $repo 'private/nme'
    . (Join-Path $repo 'identity/Target.ps1'); $settings = Read-LeafPrivateTarget $repo
    foreach ($path in @((Join-Path $repo 'private'),$privateRoot)) { if (-not [IO.Directory]::Exists($path) -or ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint)) { throw 'PrivateDirectoryMustBeLocal' } }
    $paths = @{}; foreach ($name in @('preview','state','verification')) { $paths[$name] = Join-Path $privateRoot ('task-automation-blob-network-' + $name + '.json'); if ([IO.File]::Exists($paths[$name]) -and ([IO.File]::GetAttributes($paths[$name]) -band [IO.FileAttributes]::ReparsePoint)) { throw 'PrivateJournalMustBeLocal' } }
    $mutex = [Threading.Mutex]::new($false, ('Local\LeafTaskBlobNetwork-' + (Get-TaskBlobHash $repo.ToUpperInvariant()))); $locked = $mutex.WaitOne(0); if (-not $locked) { throw 'ConcurrentController' }
    $state = if ([IO.File]::Exists($paths.state)) { ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($paths.state)) -AsHashtable -DateKind String; }
    if ([IO.File]::Exists($paths.state) -and ($state -isnot [Collections.IDictionary] -or $state.phase -cne 'Verified')) { $stage = 'PendingIntentReview'; throw 'UnresolvedIntentRequiresSeparateReview' }
    $verifierReviewPath = Join-Path $privateRoot 'task-automation-blob-network-verifier-review.json'; $reconciliationPath = Join-Path $privateRoot 'task-automation-blob-network-verifier-reconciliation.json'
    $verifierReview = $null; $reconciliationNote = $null; $stateReadHandle = $null
    if ($ReconcileVerifierReadback) {
        $stage = 'VerifierReview'
        if (-not $state -or -not [IO.File]::Exists($paths.preview) -or [IO.File]::Exists($reconciliationPath) -or [IO.Directory]::Exists($reconciliationPath)) { throw 'OriginalCompletedVerifierStateRequired' }
        foreach ($path in @($verifierReviewPath,$reconciliationPath)) {
            git -C $repo check-ignore --quiet -- $path 2>$null; if ($LASTEXITCODE -ne 0) { throw 'VerifierEvidenceMustBeIgnored' }
            $tracked = @(git -C $repo ls-files -- $path 2>$null); if ($LASTEXITCODE -ne 0 -or $tracked.Count) { throw 'VerifierEvidenceMustBeUntracked' }
        }
        if (-not [IO.File]::Exists($verifierReviewPath) -or ([IO.File]::GetAttributes($verifierReviewPath) -band [IO.FileAttributes]::ReparsePoint)) { throw 'VerifierReviewMustBeLocal' }
        $verifierReviewHandle = [IO.File]::Open($verifierReviewPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read); $frozenHandles.Add($verifierReviewHandle)
        if ($verifierReviewHandle.Length -lt 1 -or $verifierReviewHandle.Length -gt 512KB) { throw 'VerifierReviewSizeInvalid' }
        $verifierReviewBytes = [byte[]]::new([int]$verifierReviewHandle.Length); $verifierReviewHandle.ReadExactly($verifierReviewBytes); $verifierReviewHash = Get-TaskBlobRawHash $verifierReviewBytes
        if ($verifierReviewHash -ine $VerifierReviewSha256) { throw 'ExactVerifierReviewHashRequired' }
        $verifierReview = ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString($verifierReviewBytes)) -AsHashtable -Depth 100 -DateKind String
        $stateReadHandle = [IO.File]::Open($paths.state, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read); $frozenHandles.Add($stateReadHandle)
        if ($stateReadHandle.Length -lt 1 -or $stateReadHandle.Length -gt 512KB) { throw 'VerifierStateSizeInvalid' }
        $stateBytes = [byte[]]::new([int]$stateReadHandle.Length); $stateReadHandle.ReadExactly($stateBytes)
        if ((Get-TaskBlobRawHash $stateBytes) -cne $verifierReview.originalStateSha256) { throw 'OriginalVerifierStateChanged' }
        $state = ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString($stateBytes)) -AsHashtable -Depth 100 -DateKind String
    } elseif ([IO.File]::Exists($reconciliationPath) -or [IO.Directory]::Exists($reconciliationPath)) {
        $stage = 'VerifierReconciliationReview'
        if (-not [IO.File]::Exists($reconciliationPath) -or ([IO.File]::GetAttributes($reconciliationPath) -band [IO.FileAttributes]::ReparsePoint)) { throw 'VerifierReconciliationMustBeLocal' }
        $noteHandle = [IO.File]::Open($reconciliationPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read); $frozenHandles.Add($noteHandle)
        if ($noteHandle.Length -lt 1 -or $noteHandle.Length -gt 512KB) { throw 'VerifierReconciliationSizeInvalid' }
        $noteBytes = [byte[]]::new([int]$noteHandle.Length); $noteHandle.ReadExactly($noteBytes)
        $reconciliationNote = ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString($noteBytes)) -AsHashtable -Depth 100 -DateKind String
        if ($reconciliationNote -isnot [Collections.IDictionary] -or $reconciliationNote.phase -cne 'Verified' -or -not $state -or -not [IO.File]::Exists($paths.preview)) { throw 'VerifierReconciliationRequiresSeparateReview' }
    }
    Import-Module Az.Accounts -MinimumVersion 5.3.3 -ErrorAction Stop; Import-Module Az.Resources -ErrorAction Stop
    $context = Get-AzContext; Assert-LeafTargetContext $settings $context
    if ($context.Environment.Name -cne 'AzureCloud' -or $context.Environment.StorageEndpointSuffix -cne 'core.windows.net') { throw 'AzureEnvironmentMismatch' }
    $definitionPath = Join-Path $PSScriptRoot 'desired.json'; $brandPath = Join-Path $repo 'branding/brand.json'; $planPath = Join-Path $privateRoot 'installation-plan.json'; $guidePath = Join-Path $repo 'private/nme-governance.json'
    $definition = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($definitionPath)) -AsHashtable; $brand = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($brandPath)) -AsHashtable
    $installation = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($planPath)) -AsHashtable; $guide = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($guidePath)) -AsHashtable
    if ($definition.location -cne 'swedencentral' -or $definition.workload -cne 'nme' -or -not $brand.name -or $installation.deploymentSucceeded -cne $true -or $installation.vendorTemplateVerified -cne $true -or $installation.vendorTemplateSha256 -cne $definition.installation.templateSha256 -or $installation.location -cne 'swedencentral' -or $installation.resourceGroupName -cnotmatch '^rg-nme-swc-[0-9]{1,3}$') { throw 'InstalledVendorOrRegionUnverified' }
    $instance = $installation.resourceGroupName.Substring('rg-nme-swc-'.Length); $groupId = '/subscriptions/' + $settings.TARGET_SUBSCRIPTION_ID + '/resourceGroups/' + $installation.resourceGroupName
    $exception = @{}
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $repo '.env'))) { $entry = [regex]::Match($line, '^\s*TARGET_NME_TASK_AUTOMATION_STORAGE_EXCEPTION_(TAG_NAME|TAG_VALUE|APPROVED_UTC|EXPIRES_UTC)\s*=\s*(.*)$'); if ($entry.Success) { $key = $entry.Groups[1].Value; if ($exception.ContainsKey($key)) { throw 'DuplicateExceptionInput' }; $exception[$key] = $entry.Groups[2].Value.Trim().Trim([char]34,[char]39) } }
    if ($exception.Count -ne 4 -or $exception.TAG_NAME -cne $guide.tagDefinitions.security.name -or $exception.TAG_VALUE -cne $guide.tagDefinitions.security.value -or $guide.scope.individualResourceSupported -cne $true -or $guide.validity.reapplicationResetsFullWindow -cne $false -or $guide.validity.fullWindowsPerTrackedResourceOrGroup -ne 1 -or [int]$guide.validity.fullWindowDays -lt 1) { throw 'FiniteStorageExceptionUnverified' }
    $approvedAt = [DateTimeOffset]::Parse($exception.APPROVED_UTC); $expiresAt = [DateTimeOffset]::Parse($exception.EXPIRES_UTC)
    if ($exception.APPROVED_UTC -notmatch '(Z|[+]00:00)$' -or $exception.EXPIRES_UTC -notmatch '(Z|[+]00:00)$' -or $approvedAt -gt [DateTimeOffset]::UtcNow -or $expiresAt -le [DateTimeOffset]::UtcNow -or $expiresAt -le $approvedAt -or $expiresAt -gt $approvedAt.AddDays([int]$guide.validity.fullWindowDays)) { throw 'StorageExceptionExpiredOrInvalid' }
    $stage = 'Inventory'; $group = Read-TaskBlobArm $groupId '2022-09-01'; if ($group.id -ine $groupId -or ($group.location -replace ' ','').ToLowerInvariant() -cne 'swedencentral') { throw 'ExistingGroupUnverified' }
    $accounts = Read-TaskBlobArm ($groupId + '/providers/Microsoft.Storage/storageAccounts') '2025-01-01'; $selected = @($accounts.value | Where-Object { $_.tags.NMW_OBJECT_TYPE -ceq 'TASK_RUNNER_DEPLOYMENT_RESOURCE' })
    if ($selected.Count -ne 1 -or $selected[0].name -cnotmatch '^[a-z0-9]{3,24}$' -or $selected[0].id -ine ($groupId + '/providers/Microsoft.Storage/storageAccounts/' + $selected[0].name)) { throw 'UniqueTaskStorageUnverified' }
    $evidenceFiles = @(Get-ChildItem -LiteralPath $privateRoot -Filter 'task-automation-storage-exception-*.json' -File | Sort-Object Name -Descending); if (-not $evidenceFiles.Count) { throw 'CompletedStorageExceptionRequired' }
    $evidencePath = $evidenceFiles[0].FullName; $evidence = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($evidencePath)) -AsHashtable -DateKind String
    $targetBinding = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($settings.TARGET_TENANT_ID + '|' + $settings.TARGET_SUBSCRIPTION_ID)))
    if ($evidence.phase -cne 'Complete' -or $evidence.storageRole -cne 'TaskAutomation' -or $evidence.targetBindingSha256 -cne $targetBinding -or $evidence.targetResourceId -ine $selected[0].id) { throw 'CompletedExceptionTargetMismatch' }
    $origin = [uri]$installation.appUrl; if ($origin.Scheme -cne 'https' -or $origin.Port -ne 443 -or $origin.UserInfo -or $origin.Query -or $origin.Fragment -or $origin.Host -cnotmatch '^[a-z0-9-]{2,60}\.azurewebsites\.net$') { throw 'InstalledAppReferenceInvalid' }
    $appId = $groupId + '/providers/Microsoft.Web/sites/' + $origin.Host.Split('.')[0]; $app = Read-TaskBlobArm $appId '2024-04-01'; $appSubnetId = [string]$app.properties.virtualNetworkSubnetId
    if ($appSubnetId -notmatch ('^/subscriptions/' + [regex]::Escape($settings.TARGET_SUBSCRIPTION_ID) + '/resourceGroups/[a-zA-Z0-9_.()-]+/providers/Microsoft.Network/virtualNetworks/[a-zA-Z0-9_.-]+/subnets/[a-zA-Z0-9_.-]+$')) { throw 'InstalledAppIntegrationUnverified' }
    $vnetId = $appSubnetId.Substring(0,$appSubnetId.LastIndexOf('/subnets/')); $endpointName = 'pep-nme-tasks-blob-swc-' + $instance; $nicName = 'nic-nme-tasks-blob-swc-' + $instance
    $expected = @{ EndpointName = $endpointName; EndpointId = $groupId + '/providers/Microsoft.Network/privateEndpoints/' + $endpointName; NicName = $nicName; NicId = $groupId + '/providers/Microsoft.Network/networkInterfaces/' + $nicName; StorageId = $selected[0].id; StorageName = $selected[0].name; AppId = $appId; AppSubnetId = $appSubnetId; VnetId = $vnetId; SubnetId = $vnetId + '/subnets/snet-nme-private-endpoints'; ZoneId = $groupId + '/providers/Microsoft.Network/privateDnsZones/privatelink.blob.core.windows.net'; Tags = @{ 'source-key' = 'nme.task-automation.blob-network'; 'managed-by' = 'bicep'; project = $brand.name; workload = 'nme' } }
    $expected.ZoneGroupId = $expected.EndpointId + '/privateDnsZoneGroups/blob'; $expected.RecordId = $expected.ZoneId + '/A/' + $expected.StorageName; $expected.References = @($groupId,$expected.StorageId,$vnetId,$appSubnetId,$expected.SubnetId,$expected.ZoneId); $expected.IgnorePrefix = $groupId + '/providers/'
    $inventory = Read-TaskBlobInventory $expected; $baselineHash = Get-TaskBlobBaseline $inventory $expected
    $module = Join-Path $PSScriptRoot 'task-automation-blob-network.bicep'; $sources = @($PSCommandPath,(Join-Path $repo 'identity/Target.ps1'),$module,$definitionPath,$brandPath); $inputs = @((Join-Path $repo '.env'),$planPath,$guidePath,$evidencePath)
    foreach ($path in ($sources + $inputs)) { if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) { throw 'BoundFileMustBeLocal' }; $frozenHandles.Add([IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)) }
    $sourceHashes = @($sources | ForEach-Object { (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash }); $inputHashes = @($inputs | ForEach-Object { (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash })
    $compiler = Get-Command bicep -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; $compilerPath = if ($compiler) { $compiler.Source } else { Join-Path $HOME '.azure/bin/bicep.exe' }; if (-not [IO.File]::Exists($compilerPath)) { throw 'InstalledBicepCompilerRequired' }
    $compiled = @(& $compilerPath build $module --stdout 2>$null); if ($LASTEXITCODE -ne 0) { throw 'BicepCompilationFailed' }; $template = ConvertFrom-Json -InputObject ($compiled -join [Environment]::NewLine) -AsHashtable -Depth 100
    $resources = @(if ($template.resources -is [Collections.IDictionary]) { $template.resources.Values } else { $template.resources }) | Where-Object { $_.existing -cne $true }
    if (@($resources).Count -ne 2 -or @($resources | Where-Object { $_.type -cnotin @('Microsoft.Network/privateEndpoints','Microsoft.Network/privateEndpoints/privateDnsZoneGroups') }).Count) { throw 'CompiledTemplateWriteScopeChanged' }
    $parameters = @{ target = @{ location = 'swedencentral'; instance = $instance; privateEndpointSubnetId = $expected.SubnetId; storageAccountId = $expected.StorageId }; tags = $expected.Tags }
    $binding = @{ sourceSha256 = Get-TaskBlobHash $sourceHashes; templateSha256 = Get-TaskBlobHash $template; targetSha256 = Get-TaskBlobHash @($targetBinding,$expected); parametersSha256 = Get-TaskBlobHash $parameters; inputsSha256 = Get-TaskBlobHash $inputHashes }; $bindingHash = Get-TaskBlobHash $binding
    $previewReadHandle = $null
    if (($Apply -or $state) -and [IO.File]::Exists($paths.preview)) { $previewReadHandle = [IO.File]::Open($paths.preview, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read); $frozenHandles.Add($previewReadHandle) }
    $saved = if ([IO.File]::Exists($paths.preview)) { ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($paths.preview)) -AsHashtable }; $previewHash = if ($saved) { (Get-FileHash -LiteralPath $paths.preview -Algorithm SHA256).Hash }
    $reconciliation = $null
    if ($ReconcileVerifierReadback) {
        $stage = 'VerifierOriginalBindings'
        if (-not $previewReadHandle -or $previewReadHandle.Length -lt 1 -or $previewReadHandle.Length -gt 512KB) { throw 'VerifierPreviewSizeInvalid' }
        $previewBytes = [byte[]]::new([int]$previewReadHandle.Length); $previewReadHandle.ReadExactly($previewBytes)
        $reconciliation = New-TaskBlobVerifierReconciliation $verifierReview $stateBytes $previewBytes $binding $sourceHashes $targetBinding $OperatorApproved.IsPresent ($null -ne $inventory.Endpoint)
    } else {
        if ($reconciliationNote) { Assert-TaskBlobReconciliationComplete $reconciliationNote (Get-FileHash -LiteralPath $paths.state -Algorithm SHA256).Hash $previewHash $bindingHash $sourceHashes[0] }
        Assert-TaskBlobJournal $state $saved $bindingHash ($null -ne $inventory.Endpoint) $previewHash
    }
    if ($Apply) { Assert-TaskBlobApproval $saved $bindingHash $PreviewSha256 $previewHash $OperatorApproved.IsPresent }
    if ($state) { Assert-TaskBlobShape $inventory $expected; if ($baselineHash -cne $state.baselineSha256) { throw 'PreservationBaselineChanged' } }
    elseif ($Verify -or $inventory.Nic -or @($inventory.Records | Where-Object { $_.id -ieq $expected.RecordId }).Count -or @($inventory.Storage.properties.privateEndpointConnections | Where-Object { $null -ne $_ }).Count) { throw 'UnownedOrIncompleteNetworkState' }
    $stage = 'WhatIf'; $arguments = @{ ResourceGroupName = $installation.resourceGroupName; TemplateObject = $template; TemplateParameterObject = $parameters; Mode = 'Incremental'; DefaultProfile = $context; SkipTemplateParameterPrompt = $true; ErrorAction = 'Stop' }
    $result = Get-AzResourceGroupDeploymentWhatIfResult @arguments -ResultFormat FullResourcePayloads; $whatIfHash = Assert-TaskBlobWhatIf $result $expected -Converged:([bool]$state)
    Assert-TaskBlobFiles $sources $inputs $binding
    if ($ReconcileVerifierReadback) {
        $stage = 'VerifierNativeReadback'; $readback = Read-TaskBlobInventory $expected; Assert-TaskBlobShape $readback $expected
        if ((Get-TaskBlobBaseline $readback $expected) -cne $verifierReview.originalBaselineSha256 -or $expiresAt -le [DateTimeOffset]::UtcNow) { throw 'VerifierPreservationOrExceptionFailed' }
        if ((Get-TaskBlobHash (Read-LeafPrivateTarget $repo)) -cne (Get-TaskBlobHash $settings)) { throw 'PrivateTargetChanged' }; Assert-LeafTargetContext $settings (Get-AzContext); Assert-TaskBlobFiles $sources $inputs $binding
        $stage = 'VerifierMetadataIntent'; $note = $reconciliation.Note; $note.reviewSha256 = $verifierReviewHash; $note.checkedUtc = [DateTimeOffset]::UtcNow.ToString('o')
        Save-TaskBlobDocument $reconciliationPath $note -CreateOnly
        if ((Get-FileHash -LiteralPath $paths.state -Algorithm SHA256).Hash -cne $verifierReview.originalStateSha256 -or (Get-FileHash -LiteralPath $paths.preview -Algorithm SHA256).Hash -cne $verifierReview.originalPreviewSha256 -or (Get-FileHash -LiteralPath $verifierReviewPath -Algorithm SHA256).Hash -cne $verifierReviewHash -or $expiresAt -le [DateTimeOffset]::UtcNow) { throw 'OriginalVerifierEvidenceChanged' }
        $previewReadHandle.Dispose(); $null = $frozenHandles.Remove($previewReadHandle); $previewReadHandle = $null
        if ((Get-FileHash -LiteralPath $paths.preview -Algorithm SHA256).Hash -cne $verifierReview.originalPreviewSha256) { throw 'OriginalVerifierPreviewChanged' }
        Save-TaskBlobDocument $paths.preview $reconciliation.Preview
        $previewReadHandle = [IO.File]::Open($paths.preview, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read); $frozenHandles.Add($previewReadHandle)
        if ((Get-FileHash -LiteralPath $paths.preview -Algorithm SHA256).Hash -cne $note.newPreviewSha256 -or (Get-FileHash -LiteralPath $paths.state -Algorithm SHA256).Hash -cne $verifierReview.originalStateSha256 -or (Get-FileHash -LiteralPath $verifierReviewPath -Algorithm SHA256).Hash -cne $verifierReviewHash -or $expiresAt -le [DateTimeOffset]::UtcNow) { throw 'VerifierMetadataReplacementIncomplete' }
        $stateReadHandle.Dispose(); $null = $frozenHandles.Remove($stateReadHandle); $stateReadHandle = $null
        if ((Get-FileHash -LiteralPath $paths.state -Algorithm SHA256).Hash -cne $verifierReview.originalStateSha256) { throw 'OriginalVerifierStateChanged' }
        Save-TaskBlobDocument $paths.state $reconciliation.State
        $stateReadHandle = [IO.File]::Open($paths.state, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read); $frozenHandles.Add($stateReadHandle)
        if ((Get-FileHash -LiteralPath $paths.state -Algorithm SHA256).Hash -cne $note.newStateSha256 -or (Get-FileHash -LiteralPath $paths.preview -Algorithm SHA256).Hash -cne $note.newPreviewSha256 -or $expiresAt -le [DateTimeOffset]::UtcNow) { throw 'VerifierMetadataReadbackIncomplete' }
        Assert-TaskBlobJournal $reconciliation.State $reconciliation.Preview $bindingHash $true $note.newPreviewSha256; Assert-TaskBlobFiles $sources $inputs $binding
        $note.phase = 'Verified'; Save-TaskBlobDocument $reconciliationPath $note
        $writtenNote = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($reconciliationPath)) -AsHashtable -DateKind String
        if ((Get-TaskBlobHash $writtenNote) -cne (Get-TaskBlobHash $note)) { throw 'VerifierReconciliationNoteChanged' }
        Assert-TaskBlobReconciliationComplete $writtenNote (Get-FileHash -LiteralPath $paths.state -Algorithm SHA256).Hash (Get-FileHash -LiteralPath $paths.preview -Algorithm SHA256).Hash $bindingHash $sourceHashes[0]
        [pscustomobject]@{ Mode = 'VerifierReadbackReconciled'; ControlPlaneVerified = $true; PreservationVerified = $true; CloudDeploymentRequests = 0; WorkerExecutionVerified = $false }; return
    }
    if (-not $state -and -not $Apply) {
        $saved = @{ schema = 1; nonce = [guid]::NewGuid().ToString('N'); binding = $binding; bindingSha256 = $bindingHash; baselineSha256 = $baselineHash; whatIfSha256 = $whatIfHash; expectedCreates = 2 }
        Save-TaskBlobDocument $paths.preview $saved; [pscustomobject]@{ Mode = 'Preview'; ExactCreates = 2; PreviewSha256 = (Get-FileHash -LiteralPath $paths.preview -Algorithm SHA256).Hash; CloudDeploymentRequests = 0; OperatorApprovalRecorded = $false }; return
    }
    if (-not $state) {
        if ($saved.whatIfSha256 -cne $whatIfHash -or $saved.baselineSha256 -cne $baselineHash -or (Get-FileHash -LiteralPath $paths.preview -Algorithm SHA256).Hash -cne $previewHash -or $expiresAt -le [DateTimeOffset]::UtcNow) { throw 'ApprovedPreviewOrExceptionChanged' }
        $fresh = Read-TaskBlobInventory $expected
        if ($fresh.Endpoint -or $fresh.Nic -or @($fresh.Records | Where-Object { $_.id -ieq $expected.RecordId }).Count -or @($fresh.Storage.properties.privateEndpointConnections).Count -or (Get-TaskBlobBaseline $fresh $expected) -cne $baselineHash) { throw 'PreSubmissionInventoryChanged' }
        if ((Get-TaskBlobHash (Read-LeafPrivateTarget $repo)) -cne (Get-TaskBlobHash $settings)) { throw 'PrivateTargetChanged' }; Assert-TaskBlobFiles $sources $inputs $binding
        Assert-LeafTargetContext $settings (Get-AzContext)
        $state = @{ phase = 'Intent'; nonce = $saved.nonce; binding = $binding; bindingSha256 = $bindingHash; previewSha256 = $previewHash; baselineSha256 = $baselineHash }
        Save-TaskBlobDocument $paths.state $state -CreateOnly; $intentHash = (Get-FileHash -LiteralPath $paths.state -Algorithm SHA256).Hash; $stage = 'IntentRetainedCompletionUnknown'
        Assert-TaskBlobFiles $sources $inputs $binding
        if ($expiresAt -le [DateTimeOffset]::UtcNow) { throw 'StorageExceptionExpiredBeforeSubmission' }
        $deployment = New-AzResourceGroupDeployment @arguments -Name ('nme-task-blob-' + $saved.nonce); $submitted = 1
        if ($deployment.ProvisioningState -cne 'Succeeded') { throw 'ProviderCompletionUnknown' }
    }
    $inventory = Read-TaskBlobInventory $expected; Assert-TaskBlobShape $inventory $expected
    if ((Get-TaskBlobBaseline $inventory $expected) -cne $state.baselineSha256 -or $expiresAt -le [DateTimeOffset]::UtcNow) { throw 'PostDeploymentPreservationOrExceptionFailed' }
    if ($submitted) { if ((Get-FileHash -LiteralPath $paths.state -Algorithm SHA256).Hash -cne $intentHash) { throw 'IntentChanged' }; $state.phase = 'Verified'; Save-TaskBlobDocument $paths.state $state }
    Save-TaskBlobDocument $paths.verification @{ bindingSha256 = $bindingHash; previewSha256 = $previewHash; nonce = $state.nonce; baselineSha256 = $state.baselineSha256; checkedUtc = [DateTimeOffset]::UtcNow.ToString('o'); controlPlaneVerified = $true; cloudDeploymentRequests = $submitted }
    [pscustomobject]@{ Mode = if ($submitted) { 'Applied' } else { 'NoChange' }; ControlPlaneVerified = $true; PreservationVerified = $true; CloudDeploymentRequests = $submitted; WorkerExecutionVerified = $false }
} catch { throw [InvalidOperationException]::new(('TaskAutomationBlobNetworkStopped (' + $stage + '); no automatic retry or replay.')) }
finally { foreach ($handle in $frozenHandles) { $handle.Dispose() }; if ($locked) { $mutex.ReleaseMutex() }; if ($mutex) { $mutex.Dispose() } }