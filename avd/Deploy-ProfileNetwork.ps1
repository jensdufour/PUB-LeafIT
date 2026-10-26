#requires -Version 7.6
<#
.SYNOPSIS
Previews the private Azure Files endpoint and one existing-zone VNet link.
.DESCRIPTION
Default Preview is read-only in Azure. Apply requires OperatorApproved and the
exact saved PreviewSha256. CheckOnly compiles locally and uses in-memory fixtures;
it never reads private inputs or invokes az, git, Az, authentication or networking.
Only profile-network-preview.json, profile-network-state.json,
profile-network-verification.json and profile-network.lock may be written at runtime.
Pending submissions require operator review; there is no replay, adoption or rollback.
Verified repeat Apply and Verify perform native reads only, without journal writes.
The handoff is frozen metadata, not evidence of SMB, DNS-forwarder or NMe acceptance.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [switch]$Preview,
    [switch]$CheckOnly,
    [switch]$Apply,
    [switch]$OperatorApproved,
    [string]$PreviewSha256,
    [switch]$Verify
)

$ErrorActionPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $InformationPreference = 'SilentlyContinue'
$WarningPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$runtime = @{ Phase = 'Arguments'; MutationRequests = 0; IntentRecorded = $false; FailedCheck = '' }

function Get-LeafNetworkFunction {
    param([string]$Path, [string[]]$Names)
    $tokens = $null; $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw 'BorrowedSourceParseRejected' }
    foreach ($name in $Names) {
        $found = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name }.GetNewClosure(), $false))
        if ($found.Count -ne 1) { throw 'BorrowedFunctionNotUnique' }
        $found[0].Extent.Text
    }
}

function Get-LeafNetworkHash {
    param($Value, [switch]$Provider)
    Get-TaskBlobHash $Value -ProviderMetadata:$Provider
}

function Assert-LeafNetworkKeys {
    param($Value, [string[]]$Keys)
    if ($Value -isnot [Collections.IDictionary] -or $Value.Count -ne $Keys.Count -or @($Value.Keys | Where-Object { $_ -cnotin $Keys }).Count) { throw 'DocumentShapeRejected' }
}

function Get-LeafNetworkJson {
    param($Value)
    ConvertTo-Json -InputObject $Value -Depth 12 -Compress -WarningAction Stop
}

function Assert-LeafNetworkContext {
    param($Target, $Current)
    if ($Current -isnot [Collections.IDictionary] -or $Current.id -ine $Target.subscriptionId -or $Current.tenantId -ine $Target.tenantId -or $Current.environmentName -cne 'AzureCloud' -or $Current.state -cne 'Enabled') { throw 'RetainedCliTargetMismatch' }
}

function New-LeafNetworkBinding {
    param($Target, $Storage, $Image, [string]$ZoneId)
    foreach ($field in @('tenantId', 'subscriptionId')) {
        $parsed = [guid]::Empty
        if (-not [guid]::TryParse([string]$Target[$field], [ref]$parsed) -or $parsed -eq [guid]::Empty) { throw 'TargetIdentityRejected' }
    }
    $prefix = '/subscriptions/' + $Target.subscriptionId + '/resourceGroups/'
    $name = [string]$Storage.storageAccountName
    if ($Storage.owner -cne 'avd.profile-storage.cli' -or $name -cnotmatch '^stavdprofilesswc([0-9]{1,3})$' -or [string]$Storage.nonce -cnotmatch '^[a-f0-9]{32}$') { throw 'VerifiedCliStorageRequired' }
    $instance = [regex]::Match($name, '^stavdprofilesswc([0-9]{1,3})$').Groups[1].Value
    $storageId = [string]$Storage.storageAccountId
    if (-not (Test-LeafProfileEqual $Storage.target $Target) -or $Storage.resourceGroupId -cne ($prefix + $Storage.resourceGroupName) -or $storageId -cne ($Storage.resourceGroupId + '/providers/Microsoft.Storage/storageAccounts/' + $name) -or $Storage.shareId -cne ($storageId + '/fileServices/default/shares/profiles')) { throw 'StorageTargetRejected' }
    $plan = $Image.plan
    if ($plan -isnot [Collections.IDictionary] -or $plan.subscriptionId -ine $Target.subscriptionId -or $plan.location -cne 'swedencentral' -or $plan.subnet -cne 'snet-avd' -or $plan.images -isnot [array] -or $plan.images.Count -ne 2 -or [string]$plan.resourceGroupName -cnotmatch '^rg-avd-swc-[0-9]{1,3}$' -or [string]$plan.galleryId -cnotmatch ('^' + [regex]::Escape($prefix + $plan.resourceGroupName) + '/providers/Microsoft.Compute/galleries/gal_avd_swc_[0-9]{1,3}$')) { throw 'CurrentImagePlanRejected' }
    if ([string]$plan.networkId -cnotmatch ('^' + [regex]::Escape($prefix) + '[A-Za-z0-9_.-]+/providers/Microsoft.Network/virtualNetworks/[A-Za-z0-9_.-]+$') -or $ZoneId -cnotmatch ('^' + [regex]::Escape($prefix) + '[A-Za-z0-9_.-]+' + [regex]::Escape('/providers/Microsoft.Network/privateDnsZones/privatelink.file.core.windows.net') + '$')) { throw 'NetworkOrFileZoneTargetRejected' }
    foreach ($imageEntry in $plan.images) {
        if ($imageEntry.body.jobPayload.networkId -cne $plan.networkId -or $imageEntry.body.jobPayload.subnet -cne $plan.subnet) { throw 'ImageNetworkReferencesDiffer' }
    }
    $groupId = [string]$Storage.resourceGroupId
    $endpointName = 'pep-avd-profiles-swc-' + $instance
    $nicName = 'nic-avd-profiles-swc-' + $instance
    $linkName = 'link-avd-profiles-swc-' + $instance
    return [ordered]@{
        location = 'swedencentral'; instance = $instance; storageAccountId = $storageId; storageAccountName = $name
        shareId = $Storage.shareId; storageGroupId = $groupId; storageGroupName = $Storage.resourceGroupName
        workloadNetworkId = $plan.networkId; subnetName = $plan.subnet; subnetId = $plan.networkId + '/subnets/' + $plan.subnet
        fileDnsZoneId = $ZoneId; dnsGroupId = ($ZoneId -split '/providers/')[0]; dnsGroupName = $ZoneId.Split('/')[4]
        endpointName = $endpointName; endpointId = $groupId + '/providers/Microsoft.Network/privateEndpoints/' + $endpointName
        nicName = $nicName; nicId = $groupId + '/providers/Microsoft.Network/networkInterfaces/' + $nicName
        zoneGroupId = $groupId + '/providers/Microsoft.Network/privateEndpoints/' + $endpointName + '/privateDnsZoneGroups/file'
        linkName = $linkName; linkId = $ZoneId + '/virtualNetworkLinks/' + $linkName; recordId = $ZoneId + '/A/' + $name
    }
}

function Get-LeafNetworkParameters {
    param($Binding, [string]$Nonce)
    if ($Nonce -cnotmatch '^[a-f0-9]{32}$') { throw 'NetworkNonceRejected' }
    $tags = @{ project = 'LeafIT'; workload = 'avd'; owner = 'cloud-endpoint'; 'managed-by' = 'bicep'; 'source-key' = 'avd.profile-storage.network'; 'operation-id' = $Nonce }
    $parameters = @{ binding = @{ value = @{} }; tags = @{ value = $tags } }
    foreach ($field in @('location', 'instance', 'storageAccountId', 'workloadNetworkId', 'subnetName', 'fileDnsZoneId')) { $parameters.binding.value[$field] = $Binding[$field] }
    return $parameters
}

function Assert-LeafNetworkLink {
    param($Plan, $Link)
    $binding = $Plan.binding
    if ($Link -isnot [Collections.IDictionary] -or $Link.id -ine $binding.linkId -or $Link.name -cne $binding.linkName -or $Link.type -ine 'Microsoft.Network/privateDnsZones/virtualNetworkLinks' -or $Link.location -cne 'global' -or -not (Test-LeafProfileEqual $Link.tags $Plan.parameters.tags.value)) { throw 'OwnedDnsLinkIdentityRejected' }
    $properties = $Link.properties
    if ($properties.provisioningState -cne 'Succeeded' -or $properties.virtualNetworkLinkState -cne 'Completed' -or $properties.registrationEnabled -isnot [bool] -or $properties.registrationEnabled -or $properties.resolutionPolicy -cne 'Default' -or $properties.virtualNetwork.id -ine $binding.workloadNetworkId) { throw 'DnsLinkNotVerified' }
}

function Assert-LeafNetworkEndpoint {
    param($Plan, $Model)
    $binding = $Plan.binding; $endpoint = $Model.endpoint; $nic = $Model.nic; $zoneGroup = $Model.zoneGroup
    if ($endpoint -isnot [Collections.IDictionary] -or $endpoint.id -ine $binding.endpointId -or $endpoint.name -cne $binding.endpointName -or $endpoint.type -ine 'Microsoft.Network/privateEndpoints' -or $endpoint.location -cne 'swedencentral' -or -not (Test-LeafProfileEqual $endpoint.tags $Plan.parameters.tags.value)) { throw 'OwnedEndpointIdentityRejected' }
    $properties = $endpoint.properties
    if ($properties.provisioningState -cne 'Succeeded' -or $properties.customNetworkInterfaceName -cne $binding.nicName -or $properties.subnet.id -ine $binding.subnetId -or @($properties.manualPrivateLinkServiceConnections | Where-Object { $null -ne $_ }).Count -or @($properties.ipConfigurations | Where-Object { $null -ne $_ }).Count -or $properties.privateLinkServiceConnections -isnot [array] -or $properties.privateLinkServiceConnections.Count -ne 1) { throw 'EndpointNetworkRejected' }
    $connection = $properties.privateLinkServiceConnections[0]
    if ($connection.name -cne 'file' -or $connection.properties.privateLinkServiceId -ine $binding.storageAccountId -or -not (Test-LeafProfileEqual $connection.properties.groupIds @('file')) -or $connection.properties.privateLinkServiceConnectionState.status -cne 'Approved') { throw 'FileEndpointApprovalRequired' }
    if ($properties.networkInterfaces -isnot [array] -or $properties.networkInterfaces.Count -ne 1 -or $properties.networkInterfaces[0].id -ine $binding.nicId -or $nic.id -ine $binding.nicId -or $nic.name -cne $binding.nicName -or $nic.type -ine 'Microsoft.Network/networkInterfaces' -or $nic.location -cne 'swedencentral' -or $nic.properties.privateEndpoint.id -ine $binding.endpointId -or $nic.properties.provisioningState -cne 'Succeeded' -or $nic.properties.ipConfigurations -isnot [array] -or $nic.properties.ipConfigurations.Count -ne 1) { throw 'EndpointNicNotVerified' }
    $ip = $nic.properties.ipConfigurations[0]
    $address = [Net.IPAddress]::None
    if ($ip.id -inotlike ($binding.nicId + '/ipConfigurations/*') -or $ip.properties.subnet.id -ine $binding.subnetId -or $ip.properties.publicIPAddress -or $ip.properties.privateIPAddressVersion -cne 'IPv4' -or -not [Net.IPAddress]::TryParse([string]$ip.properties.privateIPAddress, [ref]$address) -or $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { throw 'PrivateNicAddressUnknown' }
    $octets = $address.GetAddressBytes()
    if (-not ($octets[0] -eq 10 -or ($octets[0] -eq 172 -and $octets[1] -ge 16 -and $octets[1] -le 31) -or ($octets[0] -eq 192 -and $octets[1] -eq 168))) { throw 'Rfc1918AddressRequired' }
    $subnets = @($Model.network.subnets | Where-Object { $_.id -ieq $binding.subnetId })
    if ($subnets.Count -ne 1) { throw 'NicSubnetInventoryUnknown' }
    $prefixes = @($subnets[0].addressPrefix | Where-Object { $_ }) + @($subnets[0].addressPrefixes | Where-Object { $_ })
    $inSubnet = $false
    foreach ($prefix in $prefixes) {
        $parts = [string]$prefix -split '/'; $subnetAddress = [Net.IPAddress]::None; $bits = 0
        if ($parts.Count -ne 2 -or -not [Net.IPAddress]::TryParse($parts[0], [ref]$subnetAddress) -or -not [int]::TryParse($parts[1], [ref]$bits)) { throw 'SubnetPrefixUnknown' }
        if ($subnetAddress.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { continue }
        if ($bits -lt 0 -or $bits -gt 32) { throw 'SubnetPrefixUnknown' }
        $subnetBytes = $subnetAddress.GetAddressBytes(); $matchesPrefix = $true
        foreach ($index in 0..3) {
            $mask = [int](256 - [Math]::Pow(2, (8 - [Math]::Clamp(($bits - 8 * $index), 0, 8))))
            if (($octets[$index] -band $mask) -ne ($subnetBytes[$index] -band $mask)) { $matchesPrefix = $false }
        }
        if ($matchesPrefix) { $inSubnet = $true }
    }
    if (-not $inSubnet) { throw 'NicAddressOutsideSelectedSubnet' }
    $configs = $zoneGroup.properties.privateDnsZoneConfigs
    if ($zoneGroup.id -ine $binding.zoneGroupId -or $zoneGroup.name -cne 'file' -or $zoneGroup.type -ine 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups' -or $zoneGroup.properties.provisioningState -cne 'Succeeded' -or $configs -isnot [array] -or $configs.Count -ne 1 -or $configs[0].name -cne 'file' -or $configs[0].properties.privateDnsZoneId -ine $binding.fileDnsZoneId) { throw 'FileZoneGroupRejected' }
    $records = @($Model.records | Where-Object { $_.id -ieq $binding.recordId })
    $connections = $Model.account.privateEndpointConnections
    if ($records.Count -ne 1 -or $records[0].name -cne $binding.storageAccountName -or $records[0].type -ine 'Microsoft.Network/privateDnsZones/A' -or $records[0].properties.aRecords -isnot [array] -or $records[0].properties.aRecords.Count -ne 1 -or $records[0].properties.aRecords[0].ipv4Address -cne $address.ToString() -or $records[0].properties.ttl -isnot [ValueType] -or $records[0].properties.ttl -le 0 -or $connections -isnot [array] -or $connections.Count -ne 1 -or $connections[0].privateEndpoint.id -ine $binding.endpointId -or $connections[0].privateLinkServiceConnectionState.status -cne 'Approved' -or $connections[0].provisioningState -cne 'Succeeded') { throw 'FileDnsOrAccountConnectionUnverified' }
    return @{ nicAddress = $address.ToString(); ipConfigurationId = $ip.id }
}

function Assert-LeafNetworkWhatIf {
    param($Plan, [string]$Stage, $Result)
    $binding = $Plan.binding
    $expected = if ($Stage -ceq 'DnsLink') { @($binding.linkId) } elseif ($Stage -ceq 'Endpoint') { @($binding.endpointId, $binding.zoneGroupId) } else { throw 'DeploymentStageRejected' }
    $group = if ($Stage -ceq 'DnsLink') { $binding.dnsGroupId } else { $binding.storageGroupId }
    $references = @($binding.storageAccountId, $binding.workloadNetworkId, $binding.subnetId, $binding.fileDnsZoneId)
    if ($Result -isnot [Collections.IDictionary] -or $Result.status -cne 'Succeeded' -or $Result.error -or $Result.nextLink -or $Result.changes -isnot [array] -or $Result.changes.Count -gt 1024) { throw 'CompleteSucceededWhatIfRequired' }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $creates = 0; $summary = @()
    foreach ($change in $Result.changes) {
        $id = [string]$change.resourceId; $kind = [string]$change.changeType
        if (-not $id -or -not $seen.Add($id) -or @($change.delta | Where-Object { $null -ne $_ }).Count) { throw 'ContradictoryOrDuplicateWhatIfRejected' }
        if ($kind -ceq 'Ignore' -and ($id -iin $references -or $id.StartsWith($group + '/providers/', [StringComparison]::OrdinalIgnoreCase)) -and $id -inotin $expected) {
            if ($change.before -and $change.after -and -not (Test-LeafProfileEqual $change.before $change.after)) { throw 'IgnoredPayloadContradiction' }
            continue
        }
        if ($kind -ceq 'NoChange' -and $id -iin $references -and (Test-LeafProfileEqual $change.before $change.after)) { continue }
        if ($kind -cne 'Create' -or $id -inotin $expected -or $null -ne $change.before -or $change.after -isnot [Collections.IDictionary]) { throw 'ExactCreatesOnlyRequired' }
        $after = $change.after; $properties = $after.properties
        $api = if ($id -ieq $binding.linkId) { '2024-06-01' } else { '2024-05-01' }
        if ($after.id -ine $id -or ($after.apiVersion -and $after.apiVersion -cne $api) -or $after.condition -or $after.copy) { throw 'WhatIfResourceIdentityRejected' }
        if ($id -ieq $binding.linkId) {
            if ($after.type -ine 'Microsoft.Network/privateDnsZones/virtualNetworkLinks' -or $after.name -cnotin @($binding.linkName, ('privatelink.file.core.windows.net/' + $binding.linkName)) -or $after.location -cne 'global' -or -not (Test-LeafProfileEqual $after.tags $Plan.parameters.tags.value) -or $properties.registrationEnabled -isnot [bool] -or $properties.registrationEnabled -or $properties.resolutionPolicy -cne 'Default' -or $properties.virtualNetwork.id -ine $binding.workloadNetworkId) { throw 'WhatIfDnsLinkBindingRejected' }
            Assert-LeafNetworkKeys $properties @('registrationEnabled', 'resolutionPolicy', 'virtualNetwork')
        } elseif ($id -ieq $binding.endpointId) {
            if ($after.type -ine 'Microsoft.Network/privateEndpoints' -or $after.name -cne $binding.endpointName -or $after.location -cne 'swedencentral' -or -not (Test-LeafProfileEqual $after.tags $Plan.parameters.tags.value) -or $properties.customNetworkInterfaceName -cne $binding.nicName -or $properties.subnet.id -ine $binding.subnetId -or $properties.privateLinkServiceConnections -isnot [array] -or $properties.privateLinkServiceConnections.Count -ne 1) { throw 'WhatIfEndpointBindingRejected' }
            Assert-LeafNetworkKeys $properties @('customNetworkInterfaceName', 'subnet', 'privateLinkServiceConnections')
            $connection = $properties.privateLinkServiceConnections[0]
            Assert-LeafNetworkKeys $connection @('name', 'properties')
            Assert-LeafNetworkKeys $connection.properties @('privateLinkServiceId', 'groupIds')
            if ($connection.name -cne 'file' -or $connection.properties.privateLinkServiceId -ine $binding.storageAccountId -or -not (Test-LeafProfileEqual $connection.properties.groupIds @('file'))) { throw 'WhatIfFileTargetRejected' }
        } else {
            if ($after.type -ine 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups' -or $after.name -cnotin @('file', ($binding.endpointName + '/file')) -or $after.tags -or $properties.privateDnsZoneConfigs -isnot [array] -or $properties.privateDnsZoneConfigs.Count -ne 1) { throw 'WhatIfZoneGroupRejected' }
            Assert-LeafNetworkKeys $properties @('privateDnsZoneConfigs')
            $config = $properties.privateDnsZoneConfigs[0]
            Assert-LeafNetworkKeys $config @('name', 'properties')
            Assert-LeafNetworkKeys $config.properties @('privateDnsZoneId')
            if ($config.name -cne 'file' -or $config.properties.privateDnsZoneId -ine $binding.fileDnsZoneId) { throw 'WhatIfZoneReferenceRejected' }
        }
        $creates++; $summary += @{ resourceId = $id; changeType = 'Create'; payloadSha256 = Get-LeafNetworkHash $after }
    }
    if ($creates -ne $expected.Count) { throw 'ExactThreeCreatesRequired' }
    return @{ creates = $creates; resources = @($summary | Sort-Object resourceId) }
}

function Get-LeafNetworkCompiler {
    $path = Join-Path $HOME '.azure/bin/bicep.exe'
    if (-not [IO.File]::Exists($path)) { $path = (Get-Command bicep -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source }
    if (-not [IO.File]::Exists($path) -or [IO.Path]::GetExtension($path) -iin @('.cmd', '.bat')) { throw 'InstalledBicepCompilerRequired' }
    return $path
}

function Build-LeafNetworkTemplates {
    param([string]$Root, [string]$Compiler)
    $templates = @{}
    foreach ($stage in @('DnsLink', 'Endpoint')) {
        $file = if ($stage -ceq 'DnsLink') { 'avd/profile-dns-link.bicep' } else { 'avd/profile-network.bicep' }
        $start = [Diagnostics.ProcessStartInfo]::new()
        $start.FileName = $Compiler; $start.UseShellExecute = $false; $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true; $start.RedirectStandardError = $true
        foreach ($argument in @('build', (Join-Path $Root $file), '--stdout', '--no-restore')) { $start.ArgumentList.Add($argument) }
        $process = [Diagnostics.Process]::new(); $process.StartInfo = $start
        try {
            if (-not $process.Start()) { throw 'LocalCompilerStartFailed' }
            $stdout = $process.StandardOutput.ReadToEndAsync(); $stderr = $process.StandardError.ReadToEndAsync()
            $process.WaitForExit(); $text = $stdout.GetAwaiter().GetResult(); $diagnostics = $stderr.GetAwaiter().GetResult()
            if ($process.ExitCode -ne 0 -or $diagnostics) { throw 'LocalCompilationRejected' }
            $templates[$stage] = ConvertFrom-Json -InputObject $text -AsHashtable -NoEnumerate -DateKind String
        } finally { $process.Dispose() }
    }
    Assert-LeafNetworkTemplates $templates
    return $templates
}

function Assert-LeafNetworkTemplates {
    param($Templates)
    foreach ($stage in @('DnsLink', 'Endpoint')) {
        $template = $Templates[$stage]
        if ($template.languageVersion -cne '2.0' -or $template.outputs -or $template.resources -isnot [Collections.IDictionary]) { throw 'CompiledTemplateShapeRejected' }
        Assert-LeafNetworkKeys $template.parameters @('binding', 'tags')
        $type = $template.definitions[($template.parameters.binding.'$ref' -split '/')[-1]]
        Assert-LeafNetworkKeys $type.properties @('location', 'instance', 'storageAccountId', 'workloadNetworkId', 'subnetName', 'fileDnsZoneId')
        if (-not (Test-LeafProfileEqual $type.properties.location.allowedValues @('swedencentral')) -or $type.properties.instance.minLength -ne 1 -or $type.properties.instance.maxLength -ne 3) { throw 'CompiledBindingTypeRejected' }
        $resources = $template.resources
        $keys = if ($stage -ceq 'DnsLink') { @('network', 'fileDns', 'networkLink') } else { @('storage', 'network', 'subnet', 'fileDns', 'endpoint', 'zoneGroup') }
        Assert-LeafNetworkKeys $resources $keys
        foreach ($key in @('network', 'fileDns') + $(if ($stage -ceq 'Endpoint') { @('storage', 'subnet') } else { @() })) {
            if ($resources[$key].existing -isnot [bool] -or -not $resources[$key].existing -or $resources[$key].properties -or $resources[$key].condition -or $resources[$key].copy) { throw 'CompiledExistingParentRejected' }
        }
        $network = $resources.network
        if ($network.type -cne 'Microsoft.Network/virtualNetworks' -or $network.apiVersion -cne '2024-05-01' -or $network.subscriptionId -cne "[variables('networkParts')[2]]" -or $network.resourceGroup -cne "[variables('networkParts')[4]]" -or $network.name -cne "[last(variables('networkParts'))]" -or $template.variables.networkParts -cne "[split(parameters('binding').workloadNetworkId, '/')]") { throw 'CompiledNetworkReferenceRejected' }
        $zone = $resources.fileDns
        if ($zone.type -cne 'Microsoft.Network/privateDnsZones' -or $zone.apiVersion -cne '2024-06-01') { throw 'CompiledFileZoneTypeRejected' }
        if ($stage -ceq 'DnsLink') {
            if ($zone.name -cne "[last(split(parameters('binding').fileDnsZoneId, '/'))]" -or $zone.resourceGroup -or $zone.subscriptionId) { throw 'CompiledDnsScopeRejected' }
            $expected = @{ type = 'Microsoft.Network/privateDnsZones/virtualNetworkLinks'; apiVersion = '2024-06-01'; name = "[format('{0}/{1}', last(split(parameters('binding').fileDnsZoneId, '/')), format('link-avd-profiles-swc-{0}', parameters('binding').instance))]"; location = 'global'; tags = "[parameters('tags')]"; properties = @{ registrationEnabled = $false; resolutionPolicy = 'Default'; virtualNetwork = @{ id = "[extensionResourceId(format('/subscriptions/{0}/resourceGroups/{1}', variables('networkParts')[2], variables('networkParts')[4]), 'Microsoft.Network/virtualNetworks', last(variables('networkParts')))]" } } }
            if (-not (Test-LeafProfileEqual $resources.networkLink $expected)) { throw 'CompiledDnsLinkContractRejected' }
        } else {
            if ($template.variables.storageParts -cne "[split(parameters('binding').storageAccountId, '/')]" -or $template.variables.zoneParts -cne "[split(parameters('binding').fileDnsZoneId, '/')]" -or $zone.subscriptionId -cne "[variables('zoneParts')[2]]" -or $zone.resourceGroup -cne "[variables('zoneParts')[4]]" -or $zone.name -cne "[last(variables('zoneParts'))]") { throw 'CompiledZoneReferenceRejected' }
            $storage = $resources.storage; $subnet = $resources.subnet
            if ($storage.type -cne 'Microsoft.Storage/storageAccounts' -or $storage.apiVersion -cne '2025-01-01' -or $storage.subscriptionId -cne "[variables('storageParts')[2]]" -or $storage.resourceGroup -cne "[variables('storageParts')[4]]" -or $storage.name -cne "[last(variables('storageParts'))]" -or $subnet.type -cne 'Microsoft.Network/virtualNetworks/subnets' -or $subnet.apiVersion -cne '2024-05-01' -or $subnet.subscriptionId -cne $network.subscriptionId -or $subnet.resourceGroup -cne $network.resourceGroup -or $subnet.name -cne "[format('{0}/{1}', last(variables('networkParts')), parameters('binding').subnetName)]") { throw 'CompiledStorageOrSubnetReferenceRejected' }
            $expected = @{ type = 'Microsoft.Network/privateEndpoints'; apiVersion = '2024-05-01'; name = "[format('pep-avd-profiles-swc-{0}', parameters('binding').instance)]"; location = "[parameters('binding').location]"; tags = "[parameters('tags')]"; properties = @{ customNetworkInterfaceName = "[format('nic-avd-profiles-swc-{0}', parameters('binding').instance)]"; subnet = @{ id = "[extensionResourceId(format('/subscriptions/{0}/resourceGroups/{1}', variables('networkParts')[2], variables('networkParts')[4]), 'Microsoft.Network/virtualNetworks/subnets', last(variables('networkParts')), parameters('binding').subnetName)]" }; privateLinkServiceConnections = @(@{ name = 'file'; properties = @{ privateLinkServiceId = "[extensionResourceId(format('/subscriptions/{0}/resourceGroups/{1}', variables('storageParts')[2], variables('storageParts')[4]), 'Microsoft.Storage/storageAccounts', last(variables('storageParts')))]"; groupIds = @('file') } }) } }
            if (-not (Test-LeafProfileEqual $resources.endpoint $expected)) { throw 'CompiledEndpointContractRejected' }
            $expected = @{ type = 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups'; apiVersion = '2024-05-01'; name = "[format('{0}/{1}', format('pep-avd-profiles-swc-{0}', parameters('binding').instance), 'file')]"; properties = @{ privateDnsZoneConfigs = @(@{ name = 'file'; properties = @{ privateDnsZoneId = "[extensionResourceId(format('/subscriptions/{0}/resourceGroups/{1}', variables('zoneParts')[2], variables('zoneParts')[4]), 'Microsoft.Network/privateDnsZones', last(variables('zoneParts')))]" } }) }; dependsOn = @('endpoint') }
            if (-not (Test-LeafProfileEqual $resources.zoneGroup $expected)) { throw 'CompiledZoneGroupContractRejected' }
        }
    }
}

function Get-LeafNetworkListShape {
    param($Value, [string]$Field)
    if (-not $Value.Contains($Field)) { return 'Missing' }
    if ($null -eq $Value[$Field]) { return 'Null' }
    if ($Value[$Field] -isnot [array]) { throw 'InlineAssociationShapeUnknown' }
    return 'Array'
}

function Set-LeafNetworkListShape {
    param($Value, [string]$Field, [string]$Shape, [array]$Items)
    if ($Shape -cnotin @('Missing', 'Null', 'Array') -or ($Shape -cne 'Array' -and $Items.Count)) { throw 'OriginalAssociationShapeChanged' }
    if ($Shape -ceq 'Missing') { $null = $Value.Remove($Field) }
    elseif ($Shape -ceq 'Null') { $Value[$Field] = $null }
    else { $Value[$Field] = $Items }
}

function Get-LeafNetworkBaseline {
    param($Plan, $Model, [string]$Stage)
    $binding = $Plan.binding
    $account = Copy-LeafProfileValue $Model.account; $network = Copy-LeafProfileValue $Model.network; $zone = Copy-LeafProfileValue $Model.zone
    $subnet = @($network.subnets | Where-Object { $_.id -ieq $binding.subnetId })[0]
    $shapes = if ($Plan.baseline) { $Plan.baseline.shapes } else { @{ privateEndpoints = Get-LeafNetworkListShape $subnet 'privateEndpoints'; ipConfigurations = Get-LeafNetworkListShape $subnet 'ipConfigurations' } }
    if ($Stage -cin @('DnsLink', 'Complete')) { $zone.properties.numberOfVirtualNetworkLinks = [long]$zone.properties.numberOfVirtualNetworkLinks - 1 }
    if ($Stage -ceq 'Complete') {
        $proof = Assert-LeafNetworkEndpoint $Plan $Model
        $account.privateEndpointConnections = @()
        Set-LeafNetworkListShape $subnet 'privateEndpoints' $shapes.privateEndpoints @($subnet.privateEndpoints | Where-Object { $null -ne $_ -and $_.id -ine $binding.endpointId })
        Set-LeafNetworkListShape $subnet 'ipConfigurations' $shapes.ipConfigurations @($subnet.ipConfigurations | Where-Object { $null -ne $_ -and $_.id -ine $proof.ipConfigurationId })
        $zone.properties.numberOfRecordSets = [long]$zone.properties.numberOfRecordSets - 1
    }
    $values = @{
        account = $account; share = $Model.share; shares = $Model.shares; network = $network; zone = $zone; groups = @($Model.groups | Sort-Object id)
        links = @($Model.links | Where-Object { $_.id -ine $binding.linkId } | Sort-Object id)
        records = @($Model.records | Where-Object { $_.id -ine $binding.recordId } | Sort-Object id)
        endpoints = @($Model.endpoints | Where-Object { $_.id -ine $binding.endpointId } | Sort-Object id)
        nics = @($Model.nics | Where-Object { $_.id -ine $binding.nicId } | Sort-Object id)
    }
    $result = @{ shapes = Copy-LeafProfileValue $shapes }
    foreach ($key in $values.Keys) { $result[$key] = Get-LeafNetworkHash $values[$key] -Provider }
    return $result
}

function Assert-LeafNetworkModel {
    param($Plan, $Model, [string]$Stage)
    if ($Stage -cnotin @('Absent', 'DnsLink', 'Complete') -or $Model.complete -isnot [bool] -or -not $Model.complete) { throw 'CompleteNativeInventoryRequired' }
    Assert-LeafNetworkContext $Plan.target $Model.context
    $binding = $Plan.binding
    foreach ($key in @('shares', 'links', 'records', 'endpoints', 'nics', 'zones', 'groups')) {
        if ($Model[$key] -isnot [array]) { throw 'NativeCollectionUnknown' }
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($item in $Model[$key]) {
            if ($item -isnot [Collections.IDictionary] -or [string]$item.id -cnotmatch ('^/subscriptions/' + [regex]::Escape($Plan.target.subscriptionId) + '/resourceGroups/[A-Za-z0-9_.-]+(?:/providers/[^\s?#]+)?$') -or -not $seen.Add([string]$item.id)) { throw 'MalformedOrDuplicateNativeCollection' }
        }
    }
    $null = Get-LeafProfileAccountProof $Plan.storageOwner $Model.account
    $null = Get-LeafProfileShareProof $Plan.storageOwner $Model.share
    if ($Model.shares.Count -ne 1 -or -not (Test-LeafProfileEqual (Get-LeafProfileShareProof $Plan.storageOwner $Model.share) (Get-LeafProfileShareProof $Plan.storageOwner $Model.shares[0])) -or $Model.account.privateEndpointConnections -isnot [array]) { throw 'StorageShareInventoryRejected' }
    $network = $Model.network
    if ($network.id -ine $binding.workloadNetworkId -or $network.type -ine 'Microsoft.Network/virtualNetworks' -or $network.location -cne 'swedencentral' -or $network.provisioningState -cne 'Succeeded' -or $network.subnets -isnot [array] -or $network.dhcpOptions.dnsServers -isnot [array] -or $network.dhcpOptions.dnsServers.Count -ne 2) { throw 'ExistingWorkloadNetworkRejected' }
    $selected = @($network.subnets | Where-Object { $_.id -ieq $binding.subnetId })
    if ($selected.Count -ne 1 -or $selected[0].name -cne $binding.subnetName -or $selected[0].provisioningState -cne 'Succeeded' -or $selected[0].delegations -isnot [array] -or $selected[0].delegations.Count) { throw 'ExistingNondelegatedSubnetRequired' }
    $zoneMatches = @($Model.zones | Where-Object { $_.name -ceq 'privatelink.file.core.windows.net' })
    $zone = $Model.zone
    if ($zoneMatches.Count -ne 1 -or $zoneMatches[0].id -ine $binding.fileDnsZoneId -or $zone.id -ine $binding.fileDnsZoneId -or $zone.name -cne 'privatelink.file.core.windows.net' -or $zone.type -ine 'Microsoft.Network/privateDnsZones' -or $zone.location -cne 'global' -or $zone.properties.provisioningState -cne 'Succeeded') { throw 'UniqueExistingFileZoneRequired' }
    foreach ($field in @('numberOfRecordSets', 'numberOfVirtualNetworkLinks', 'numberOfVirtualNetworkLinksWithRegistration')) {
        if ($zone.properties[$field] -isnot [ValueType] -or $zone.properties[$field] -is [bool] -or $zone.properties[$field] -lt 0) { throw 'ZoneCountsUnknown' }
    }
    if ($zone.properties.numberOfRecordSets -ne $Model.records.Count -or $zone.properties.numberOfVirtualNetworkLinks -ne $Model.links.Count -or $zone.properties.numberOfVirtualNetworkLinksWithRegistration -ne @($Model.links | Where-Object { $_.properties.registrationEnabled -eq $true }).Count) { throw 'ZoneInventoryIncomplete' }
    foreach ($link in $Model.links) { if ($link.id -ine ($binding.fileDnsZoneId + '/virtualNetworkLinks/' + $link.name) -or $link.type -ine 'Microsoft.Network/privateDnsZones/virtualNetworkLinks' -or -not $link.properties.virtualNetwork.id) { throw 'LinkInventoryUnknown' } }
    foreach ($record in $Model.records) { if (-not $record.id.StartsWith($binding.fileDnsZoneId + '/', [StringComparison]::OrdinalIgnoreCase) -or -not $record.name -or -not $record.type) { throw 'RecordInventoryUnknown' } }
    foreach ($endpoint in $Model.endpoints) {
        if ($endpoint.type -ine 'Microsoft.Network/privateEndpoints' -or $endpoint.properties.privateLinkServiceConnections -isnot [array]) { throw 'EndpointInventoryUnknown' }
        foreach ($connection in @($endpoint.properties.privateLinkServiceConnections) + @($endpoint.properties.manualPrivateLinkServiceConnections)) {
            if ($connection -and $connection.properties.privateLinkServiceId -ieq $binding.storageAccountId -and $endpoint.id -ine $binding.endpointId) { throw 'UnownedAccountEndpointCannotBeAdopted' }
        }
    }
    foreach ($nic in $Model.nics) { if ($nic.type -ine 'Microsoft.Network/networkInterfaces' -or -not $nic.id.StartsWith($binding.storageGroupId + '/', [StringComparison]::OrdinalIgnoreCase)) { throw 'NicInventoryUnknown' } }
    $links = @($Model.links | Where-Object { $_.id -ieq $binding.linkId -or $_.properties.virtualNetwork.id -ieq $binding.workloadNetworkId })
    $endpoints = @($Model.endpoints | Where-Object { $_.id -ieq $binding.endpointId })
    $nics = @($Model.nics | Where-Object { $_.id -ieq $binding.nicId })
    $records = @($Model.records | Where-Object { $_.id -ieq $binding.recordId -or $_.name -ceq $binding.storageAccountName })
    if ($Stage -ceq 'Absent') {
        if ($links.Count -or $endpoints.Count -or $nics.Count -or $records.Count -or $Model.account.privateEndpointConnections.Count -or $Model.endpoint -or $Model.zoneGroup -or $Model.nic) { throw 'ExistingResourcesCannotBeAdopted' }
    } else {
        if ($links.Count -ne 1 -or $links[0].id -ine $binding.linkId) { throw 'ExactlyOneOwnedWorkloadLinkRequired' }
        Assert-LeafNetworkLink $Plan $links[0]
        if ($Stage -ceq 'DnsLink') {
            if ($endpoints.Count -or $nics.Count -or $records.Count -or $Model.account.privateEndpointConnections.Count -or $Model.endpoint -or $Model.zoneGroup -or $Model.nic) { throw 'EndpointAppearedBeforeSubmission' }
        } else {
            if ($endpoints.Count -ne 1 -or $nics.Count -ne 1 -or $records.Count -ne 1 -or -not (Test-LeafProfileEqual $Model.endpoint $endpoints[0]) -or -not (Test-LeafProfileEqual $Model.nic $nics[0])) { throw 'OwnedEndpointInventoryMismatch' }
            $proof = Assert-LeafNetworkEndpoint $Plan $Model
            if (@($selected[0].privateEndpoints | Where-Object { $_.id -ieq $binding.endpointId }).Count -ne 1 -or @($selected[0].ipConfigurations | Where-Object { $_.id -ieq $proof.ipConfigurationId }).Count -ne 1) { throw 'SubnetEndpointAssociationsUnverified' }
        }
    }
    $baseline = Get-LeafNetworkBaseline $Plan $Model $Stage
    if ($Plan.baseline -and -not (Test-LeafProfileEqual $Plan.baseline $baseline)) { throw 'UnrelatedNativeMetadataChanged' }
    return $baseline
}

function Get-LeafNetworkProof {
    param($Plan, $Model)
    $null = Assert-LeafNetworkModel $Plan $Model 'Complete'
    $binding = $Plan.binding
    return Get-LeafNetworkHash @{
        endpoint = $Model.endpoint; nic = $Model.nic; zoneGroup = $Model.zoneGroup
        link = @($Model.links | Where-Object { $_.id -ieq $binding.linkId })[0]
        record = @($Model.records | Where-Object { $_.id -ieq $binding.recordId })[0]
        accountConnection = $Model.account.privateEndpointConnections[0]
    } -Provider
}

function Assert-LeafNetworkState {
    param($Plan, $State, [string]$Hash)
    if ($null -eq $State) { return }
    Assert-LeafNetworkKeys $State @('schemaVersion', 'owner', 'nonce', 'previewSha256', 'phase', 'dnsLinkCallCompleted', 'endpointCallCompleted', 'verificationSha256')
    if ($State.schemaVersion -ne 1 -or $State.owner -cne $Plan.owner -or $State.nonce -cne $Plan.nonce -or $State.previewSha256 -cne $Hash -or $State.phase -cnotin @('DNSLinkSubmissionPending', 'DNSLinkVerified', 'EndpointSubmissionPending', 'Verified') -or $State.dnsLinkCallCompleted -isnot [bool] -or $State.endpointCallCompleted -isnot [bool]) { throw 'NetworkJournalOwnershipRejected' }
    if (($State.phase -ceq 'DNSLinkSubmissionPending' -and ($State.dnsLinkCallCompleted -or $State.endpointCallCompleted)) -or ($State.phase -cin @('DNSLinkVerified', 'EndpointSubmissionPending') -and (-not $State.dnsLinkCallCompleted -or $State.endpointCallCompleted)) -or ($State.phase -ceq 'Verified' -and (-not $State.dnsLinkCallCompleted -or -not $State.endpointCallCompleted -or $State.verificationSha256 -cnotmatch '^[A-F0-9]{64}$'))) { throw 'NetworkCheckpointRejected' }
}

function Invoke-LeafNetworkLifecycle {
    param([string]$Mode, $Plan, $State, [string]$Hash, $Io, $Runtime)
    if ($Mode -cnotin @('Apply', 'Verify')) { throw 'LifecycleModeRejected' }
    Assert-LeafNetworkState $Plan $State $Hash
    if ($State) {
        $Runtime.Phase = $State.phase; $Runtime.IntentRecorded = $true
        if ($State.phase -cne 'Verified') { throw 'PartialIntentMustNeverReplay' }
    } elseif ($Mode -ceq 'Verify') { throw 'OwnedVerifiedJournalRequired' }
    $null = & $Io.Check $Plan $Hash $Io.Data
    $model = & $Io.Read $Plan $Io.Data
    if ($State) {
        $proofHash = Get-LeafNetworkProof $Plan $model
        $null = & $Io.CheckVerification $Plan $State $proofHash $Io.Data
    } else {
        $null = Assert-LeafNetworkModel $Plan $model 'Absent'
        foreach ($stage in @('DnsLink', 'Endpoint')) {
            $whatIf = Assert-LeafNetworkWhatIf $Plan $stage (& $Io.WhatIf $stage $Plan $Io.Data)
            if (-not (Test-LeafProfileEqual $whatIf $Plan.whatIf[$stage])) { throw 'ReviewedWhatIfChanged' }
        }
        $state = @{ schemaVersion = 1; owner = $Plan.owner; nonce = $Plan.nonce; previewSha256 = $Hash; phase = 'DNSLinkSubmissionPending'; dnsLinkCallCompleted = $false; endpointCallCompleted = $false; verificationSha256 = '' }
        foreach ($stage in @('DnsLink', 'Endpoint')) {
            $expectedStage = if ($stage -ceq 'DnsLink') { 'Absent' } else { 'DnsLink' }
            $null = & $Io.Check $Plan $Hash $Io.Data
            $null = Assert-LeafNetworkModel $Plan (& $Io.Read $Plan $Io.Data) $expectedStage
            $state.phase = if ($stage -ceq 'DnsLink') { 'DNSLinkSubmissionPending' } else { 'EndpointSubmissionPending' }
            $Runtime.Phase = $state.phase; $Runtime.IntentRecorded = $true
            $null = & $Io.Save 'State' $state $Io.Data
            $null = & $Io.Check $Plan $Hash $Io.Data
            $Runtime.MutationRequests++
            $null = & $Io.Submit $stage $Plan $Io.Data
            $model = & $Io.Read $Plan $Io.Data
            $null = Assert-LeafNetworkModel $Plan $model $(if ($stage -ceq 'DnsLink') { 'DnsLink' } else { 'Complete' })
            if ($stage -ceq 'DnsLink') {
                $state.dnsLinkCallCompleted = $true; $state.phase = 'DNSLinkVerified'
                $null = & $Io.Check $Plan $Hash $Io.Data
                $null = & $Io.Save 'State' $state $Io.Data
                $Runtime.Phase = $state.phase
            }
        }
        $proofHash = Get-LeafNetworkProof $Plan $model
        $verification = @{ schemaVersion = 1; owner = $Plan.owner; nonce = $Plan.nonce; previewSha256 = $Hash; nativeProofSha256 = $proofHash; baselineSha256 = Get-LeafNetworkHash $Plan.baseline; resourceCount = 3; deploymentRequests = 2; publicNetworkDisabled = $true; sharedKeyDisabled = $true; shareCapacityPreserved = $true; unrelatedMetadataPreserved = $true; smbClientAcceptance = $false; customDnsForwardersVerified = $false; identityAuthenticationVerified = $false; fullWorkloadAcceptance = $false }
        $null = & $Io.Check $Plan $Hash $Io.Data
        $state.verificationSha256 = & $Io.Save 'Verification' $verification $Io.Data
        $state.endpointCallCompleted = $true; $state.phase = 'Verified'
        $null = & $Io.Check $Plan $Hash $Io.Data
        $null = & $Io.Save 'State' $state $Io.Data
        $null = & $Io.CheckVerification $Plan $state $proofHash $Io.Data
    }
    $null = & $Io.Check $Plan $Hash $Io.Data
    $Runtime.Phase = 'Verified'
    return [pscustomobject]@{ Succeeded = $true; Mode = $(if ($Runtime.MutationRequests) { 'Verified' } else { 'NoChange' }); Phase = 'Verified'; AzureChangesMade = $Runtime.MutationRequests; MutationRequests = $Runtime.MutationRequests; ResourcesVerified = 3; PublicNetworkDisabled = $true; SharedKeyDisabled = $true; ShareCapacityPreserved = $true; UnrelatedMetadataPreserved = $true; SmbClientAcceptance = $false; CustomDnsForwardersVerified = $false; IdentityAuthenticationVerified = $false; FullWorkloadAcceptance = $false; NmeLinkChanged = $false; AdOrPermissionsChanged = $false; VmOrAutoscaleChanged = $false }
}

function Get-LeafNetworkSources {
    param([string]$Root, [string]$Compiler)
    $sources = @{}
    foreach ($relative in @('avd/Deploy-ProfileNetwork.ps1', 'avd/profile-network.bicep', 'avd/profile-dns-link.bicep', 'avd/Deploy-ProfileStorage.ps1', 'avd/profile-storage.json', 'identity/Target.ps1', 'identity/Deploy-PilotCounterpart.ps1', 'nme/Deploy-TaskAutomationBlobNetwork.ps1', 'nme/Deploy-DesktopImages.ps1', 'nme/desktop-images.json')) { $sources[$relative] = Get-LeafProfileFileHash (Join-Path $Root $relative) }
    $sources['compiler'] = Get-LeafProfileFileHash $Compiler
    $sources['atomicWriter'] = Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes((Get-LeafProfileWriterSource (Join-Path $Root 'identity/Deploy-PilotCounterpart.ps1'))))
    return $sources
}

function Assert-LeafNetworkPlan {
    param($Plan, $Current, [string]$ExpectedHash, [string]$ActualHash)
    Assert-LeafNetworkKeys $Plan @('schemaVersion', 'owner', 'nonce', 'target', 'storageOwner', 'binding', 'parameters', 'deploymentNames', 'sources', 'compiledTemplates', 'inputs', 'baseline', 'whatIf', 'expectedCreates', 'managementContext', 'fullWorkloadAcceptance')
    if ($Plan.schemaVersion -ne 1 -or $Plan.owner -cne 'avd.profile-storage.network' -or [string]$Plan.nonce -cnotmatch '^[a-f0-9]{32}$' -or $ExpectedHash -cnotmatch '^[A-F0-9]{64}$' -or $ExpectedHash -cne $ActualHash -or $Plan.expectedCreates -ne 3 -or $Plan.fullWorkloadAcceptance -isnot [bool] -or $Plan.fullWorkloadAcceptance) { throw 'ExactNetworkPreviewRequired' }
    $binding = New-LeafNetworkBinding $Current.target $Current.storageOwner $Current.image $Plan.binding.fileDnsZoneId
    if (-not (Test-LeafProfileEqual $Plan.target $Current.target) -or -not (Test-LeafProfileEqual $Plan.storageOwner $Current.storageOwner) -or -not (Test-LeafProfileEqual $Plan.binding $binding) -or -not (Test-LeafProfileEqual $Plan.parameters (Get-LeafNetworkParameters $binding $Plan.nonce))) { throw 'PreviewTargetOrParametersChanged' }
    foreach ($field in @('sources', 'compiledTemplates', 'inputs')) { if (-not (Test-LeafProfileEqual $Plan[$field] $Current[$field])) { throw 'FrozenSourceOrPrivateInputChanged' } }
    if (-not (Test-LeafProfileEqual $Plan.deploymentNames @{ DnsLink = 'avd-profiles-dns-' + $Plan.nonce; Endpoint = 'avd-profiles-pe-' + $Plan.nonce }) -or -not (Test-LeafProfileEqual $Plan.managementContext @{ environmentName = 'AzureCloud'; tenantId = $Plan.target.tenantId; subscriptionId = $Plan.target.subscriptionId; state = 'Enabled' })) { throw 'DeploymentContextChanged' }
    Assert-LeafNetworkKeys $Plan.baseline @('shapes', 'account', 'share', 'shares', 'network', 'zone', 'groups', 'links', 'records', 'endpoints', 'nics')
    foreach ($field in @('account', 'share', 'shares', 'network', 'zone', 'groups', 'links', 'records', 'endpoints', 'nics')) { if ([string]$Plan.baseline[$field] -cnotmatch '^[A-F0-9]{64}$') { throw 'BaselineDigestRejected' } }
    Assert-LeafNetworkKeys $Plan.baseline.shapes @('privateEndpoints', 'ipConfigurations')
    foreach ($shape in $Plan.baseline.shapes.Values) { if ($shape -cnotin @('Missing', 'Null', 'Array')) { throw 'BaselineShapeRejected' } }
    Assert-LeafNetworkKeys $Plan.whatIf @('DnsLink', 'Endpoint')
    foreach ($stage in @('DnsLink', 'Endpoint')) {
        $ids = if ($stage -ceq 'DnsLink') { @($binding.linkId) } else { @($binding.endpointId, $binding.zoneGroupId) }
        $receipt = $Plan.whatIf[$stage]
        if ($receipt.creates -ne $ids.Count -or $receipt.resources -isnot [array] -or $receipt.resources.Count -ne $ids.Count) { throw 'ReviewedCreateSetRejected' }
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($resource in $receipt.resources) { if ($resource.resourceId -inotin $ids -or -not $seen.Add([string]$resource.resourceId) -or $resource.changeType -cne 'Create' -or [string]$resource.payloadSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'ReviewedPayloadDigestRejected' } }
    }
    $null = Get-LeafNetworkJson $Plan
}

function Assert-LeafNetworkPrivatePaths {
    param([string]$Root)
    foreach ($relative in @('.env', 'private/', 'private/avd/', 'private/avd/profile-network-preview.json', 'private/avd/profile-network-state.json', 'private/avd/profile-network-verification.json', 'private/avd/profile-network.lock', 'private/avd/profile-network-state.json.placeholder.tmp')) {
        $reply = Invoke-LeafProfileProcess 'git' @('-C', $Root, 'check-ignore', '--quiet', '--', $relative)
        if ($reply.exitCode -ne 0) { throw 'PrivatePathNotIgnored' }
        $path = Join-Path $Root $relative
        if ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'PrivateReparsePointRejected' }
    }
    $tracked = Invoke-LeafProfileProcess 'git' @('-C', $Root, 'ls-files', '--', '.env', 'private')
    if ($tracked.exitCode -ne 0 -or -not [string]::IsNullOrWhiteSpace($tracked.stdout)) { throw 'PrivateFilesTrackedOrUnknown' }
}

function Read-LeafNetworkTarget {
    param([string]$Root)
    function git {
        $forwarded = @($args)
        if ($forwarded.Count -ne 5 -or $forwarded[0] -cne '-C' -or $forwarded[1] -cne $Root) { throw 'TargetParserCommandRejected' }
        if ($forwarded[2] -ceq 'check-ignore' -and $forwarded[3] -ceq '--quiet' -and $forwarded[4] -cin @('.env', 'private/')) { $forwarded = $forwarded[0..3] + @('--', $forwarded[4]) }
        elseif ($forwarded[2] -ceq 'ls-files' -and $forwarded[3] -ceq '.env' -and $forwarded[4] -ceq 'private') { $forwarded = $forwarded[0..2] + @('--') + $forwarded[3..4] }
        else { throw 'TargetParserCommandRejected' }
        $reply = Invoke-LeafProfileProcess 'git' $forwarded
        $global:LASTEXITCODE = $reply.exitCode
        if ($reply.exitCode -eq 0 -and $reply.stdout) { $reply.stdout.TrimEnd() -split '\r?\n' }
    }
    Read-LeafPrivateTarget $Root
}

function Read-LeafNetworkDocument {
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -le 0 -or $item.Length -gt 8MB) { throw 'PrivateMetadataDocumentRejected' }
    $value = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($Path)) -AsHashtable -NoEnumerate -DateKind String
    if ($value -isnot [Collections.IDictionary] -or -not $value.Count) { throw 'PrivateMetadataObjectRequired' }
    return $value
}

function Read-LeafNetworkInputs {
    param([string]$Root, $Sources, $Templates)
    $digests = @{}
    $relativePaths = @('.env', 'private/avd/profile-storage-cli-preview.json', 'private/avd/profile-storage-cli-state.json', 'private/avd/profile-storage-cli-verification.json', 'private/avd/profile-storage-cli-handoff.json', 'private/avd/desktop-images-g2-plan.json')
    foreach ($relative in $relativePaths) { $digests[$relative] = Get-LeafProfileFileHash (Join-Path $Root $relative) }
    $settings = Read-LeafNetworkTarget $Root
    $target = @{ tenantId = $settings.TARGET_TENANT_ID; subscriptionId = $settings.TARGET_SUBSCRIPTION_ID }
    $storage = Read-LeafNetworkDocument (Join-Path $Root $relativePaths[1])
    $state = Read-LeafNetworkDocument (Join-Path $Root $relativePaths[2])
    $verification = Read-LeafNetworkDocument (Join-Path $Root $relativePaths[3])
    $null = Read-LeafNetworkDocument (Join-Path $Root $relativePaths[4])
    $image = Read-LeafNetworkDocument (Join-Path $Root $relativePaths[5])
    Assert-LeafProfileDefinition $storage.definition
    Assert-LeafProfileState $state $storage $digests[$relativePaths[1]]
    $currentStorageSources = Get-LeafProfileSources $Root
    if ($state.phase -cne 'Verified' -or $storage.owner -cne 'avd.profile-storage.cli' -or -not (Test-LeafProfileEqual $storage.target $target) -or $storage.envSha256 -cne $digests['.env'] -or -not (Test-LeafProfileEqual $storage.sources $currentStorageSources) -or $verification.owner -cne $storage.owner -or $verification.nonce -cne $storage.nonce -or $verification.previewSha256 -cne $digests[$relativePaths[1]] -or $state.verificationSha256 -cne (Get-LeafProfileJsonHash $verification) -or -not (Test-LeafProfileEqual $verification.sourceSet $storage.sources) -or $verification.envSha256 -cne $storage.envSha256 -or $verification.accountId -ine $storage.storageAccountId -or $verification.shareId -ine $storage.shareId) { throw 'CurrentVerifiedStorageOwnerRequired' }
    $definition = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path $Root 'avd/profile-storage.json'))) -AsHashtable -NoEnumerate
    Assert-LeafProfileDefinition $definition
    if (-not (Test-LeafProfileEqual $definition $storage.definition) -or $image.definitionSha256 -cne $Sources['nme/desktop-images.json']) { throw 'CurrentDefinitionsRequired' }
    $foundation = Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes(($target.tenantId + "`n" + $target.subscriptionId + "`n" + $image.definitionSha256)))
    if ($image.bindingSha256 -cne (Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes(($foundation + "`nImageGeneration=2"))))) { throw 'CurrentImageTargetBindingRejected' }
    foreach ($relative in $relativePaths) { if ((Get-LeafProfileFileHash (Join-Path $Root $relative)) -cne $digests[$relative]) { throw 'PrivateInputsChangedDuringRead' } }
    $owner = @{}
    foreach ($field in @('owner', 'nonce', 'target', 'definition', 'storageAccountId', 'storageAccountName', 'shareId', 'resourceGroupId', 'resourceGroupName')) { $owner[$field] = Copy-LeafProfileValue $storage[$field] }
    return @{ target = $target; storageOwner = $owner; storageVerification = $verification; image = $image; inputs = $digests; sources = $Sources; compiledTemplates = @{ DnsLink = Get-LeafNetworkHash $Templates.DnsLink; Endpoint = Get-LeafNetworkHash $Templates.Endpoint } }
}

function Invoke-LeafNetworkAz {
    param([string[]]$Arguments)
    $reply = Invoke-LeafProfileProcess 'az' ($Arguments + @('--output', 'json', '--only-show-errors'))
    if ($reply.exitCode -ne 0) { throw 'NativeManagementOutcomeUnknown' }
    return ,(ConvertFrom-Json -InputObject $reply.stdout -AsHashtable -NoEnumerate -DateKind String)
}

function Read-LeafNetworkArm {
    param($Target, [string]$Path, [string]$Api, [switch]$Collection)
    $prefix = '/subscriptions/' + $Target.subscriptionId + '/'
    if (-not $Path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -or $Path -match '[?#\s]' -or $Path.Contains('..') -or $Api -cnotin @('2024-05-01', '2024-06-01')) { throw 'ArmMetadataPathRejected' }
    $document = Invoke-LeafNetworkAz @('rest', '--method', 'get', '--url', ('https://management.azure.com' + $Path + '?api-version=' + $Api), '--subscription', $Target.subscriptionId)
    if ($document -isnot [Collections.IDictionary] -or $document.error -or $document.nextLink) { throw 'ArmMetadataIncompleteOrDenied' }
    if ($Collection) {
        if ($document.value -isnot [array]) { throw 'CompleteArmCollectionRequired' }
        return ,$document.value
    }
    return $document
}

function Read-LeafNetworkModel {
    param($Plan, $Data)
    $target = $Plan.target; $binding = $Plan.binding
    $current = Invoke-LeafNetworkAz @('account', 'show')
    Assert-LeafNetworkContext $target $current
    $common = @('--subscription', $target.subscriptionId)
    $account = Invoke-LeafNetworkAz (@('storage', 'account', 'show', '--ids', $binding.storageAccountId) + $common)
    $shareArgs = @('--resource-group', $binding.storageGroupName, '--storage-account', $binding.storageAccountName) + $common
    $share = Invoke-LeafNetworkAz (@('storage', 'share-rm', 'show', '--name', 'profiles') + $shareArgs)
    $shares = Invoke-LeafNetworkAz (@('storage', 'share-rm', 'list', '--include-deleted', 'true', '--include-snapshot', 'true') + $shareArgs)
    if ($shares -isnot [array]) { throw 'CompleteShareCollectionRequired' }
    if ((Get-LeafProfileJsonHash (Get-LeafProfileAccountProof $Plan.storageOwner $account)) -cne $Data.current.storageVerification.accountReadbackSha256 -or (Get-LeafProfileJsonHash (Get-LeafProfileShareProof $Plan.storageOwner $share)) -cne $Data.current.storageVerification.shareReadbackSha256) { throw 'VerifiedStorageReadbackChanged' }
    $network = Invoke-LeafNetworkAz (@('network', 'vnet', 'show', '--ids', $binding.workloadNetworkId) + $common)
    $zones = Read-LeafNetworkArm $target ('/subscriptions/' + $target.subscriptionId + '/providers/Microsoft.Network/privateDnsZones') '2024-06-01' -Collection
    $zone = Read-LeafNetworkArm $target $binding.fileDnsZoneId '2024-06-01'
    $links = Read-LeafNetworkArm $target ($binding.fileDnsZoneId + '/virtualNetworkLinks') '2024-06-01' -Collection
    $records = Read-LeafNetworkArm $target ($binding.fileDnsZoneId + '/ALL') '2024-06-01' -Collection
    $endpoints = Read-LeafNetworkArm $target ('/subscriptions/' + $target.subscriptionId + '/providers/Microsoft.Network/privateEndpoints') '2024-05-01' -Collection
    $nics = Read-LeafNetworkArm $target ($binding.storageGroupId + '/providers/Microsoft.Network/networkInterfaces') '2024-05-01' -Collection
    $selected = @($endpoints | Where-Object { $_.id -ieq $binding.endpointId })
    $selectedNics = @($nics | Where-Object { $_.id -ieq $binding.nicId })
    if ($selected.Count -gt 1 -or $selectedNics.Count -gt 1) { throw 'AmbiguousOwnedNetworkResources' }
    $zoneGroup = $null
    if ($selected.Count) {
        $zoneGroups = Read-LeafNetworkArm $target ($binding.endpointId + '/privateDnsZoneGroups') '2024-05-01' -Collection
        if ($zoneGroups.Count -ne 1 -or $zoneGroups[0].id -ine $binding.zoneGroupId) { throw 'ExactlyOneOwnedZoneGroupRequired' }
        $zoneGroup = $zoneGroups[0]
    }
    $groups = @()
    foreach ($id in @($binding.storageGroupId, $binding.dnsGroupId, ($binding.workloadNetworkId -split '/providers/')[0]) | Sort-Object -Unique) {
        $group = Invoke-LeafNetworkAz (@('group', 'show', '--name', $id.Split('/')[4]) + $common)
        if ($group.id -ine $id -or $group.properties.provisioningState -cne 'Succeeded') { throw 'ExistingResourceGroupUnverified' }
        $groups += $group
    }
    return @{ complete = $true; context = $current; account = $account; share = $share; shares = $shares; network = $network; zone = $zone; zones = $zones; links = $links; records = $records; endpoints = $endpoints; nics = $nics; groups = $groups; endpoint = $(if ($selected.Count) { $selected[0] }); nic = $(if ($selectedNics.Count) { $selectedNics[0] }); zoneGroup = $zoneGroup }
}

function Get-LeafNetworkDeploymentArguments {
    param([string]$Stage, [string]$Operation, $Plan, [string]$Root)
    if ($Stage -cnotin @('DnsLink', 'Endpoint') -or $Operation -cnotin @('what-if', 'create')) { throw 'NativeDeploymentOperationRejected' }
    foreach ($parameter in $Plan.parameters.Values) {
        if ($parameter.value -isnot [Collections.IDictionary]) { throw 'InlineParameterShapeRejected' }
        foreach ($value in $parameter.value.Values) { if ($value -isnot [string] -or $value -cnotmatch '^[A-Za-z0-9_.:/-]+$') { throw 'InlineParameterValueRejected' } }
    }
    $parameters = (Get-LeafNetworkJson $Plan.parameters).Replace('"', "'")
    $group = if ($Stage -ceq 'DnsLink') { $Plan.binding.dnsGroupName } else { $Plan.binding.storageGroupName }
    $template = if ($Stage -ceq 'DnsLink') { 'avd/profile-dns-link.bicep' } else { 'avd/profile-network.bicep' }
    $arguments = @('deployment', 'group', $Operation, '--resource-group', $group, '--name', $Plan.deploymentNames[$Stage], '--subscription', $Plan.target.subscriptionId, '--mode', 'Incremental', '--template-file', (Join-Path $Root $template), '--parameters', $parameters)
    if ($Operation -ceq 'what-if') { $arguments += @('--result-format', 'FullResourcePayloads', '--no-pretty-print') }
    return ,$arguments
}

function Invoke-LeafNetworkDeployment {
    param([string]$Stage, [string]$Operation, $Plan, $Data)
    Assert-LeafNetworkContext $Plan.target (Invoke-LeafNetworkAz @('account', 'show'))
    $environment = @{ AZURE_BICEP_USE_BINARY_FROM_PATH = 'true'; AZURE_BICEP_CHECK_VERSION = 'false'; PATH = (Split-Path $Data.compiler -Parent) + [IO.Path]::PathSeparator + $env:PATH }
    $original = @{}
    try {
        foreach ($key in $environment.Keys) { $original[$key] = [Environment]::GetEnvironmentVariable($key, 'Process'); [Environment]::SetEnvironmentVariable($key, $environment[$key], 'Process') }
        $result = Invoke-LeafNetworkAz (Get-LeafNetworkDeploymentArguments $Stage $Operation $Plan $Data.root)
    } finally { foreach ($key in $original.Keys) { [Environment]::SetEnvironmentVariable($key, $original[$key], 'Process') } }
    if ($Operation -ceq 'create') {
        $groupId = if ($Stage -ceq 'DnsLink') { $Plan.binding.dnsGroupId } else { $Plan.binding.storageGroupId }
        if ($result.name -cne $Plan.deploymentNames[$Stage] -or $result.id -ine ($groupId + '/providers/Microsoft.Resources/deployments/' + $Plan.deploymentNames[$Stage]) -or $result.properties.provisioningState -cne 'Succeeded') { throw 'DeploymentOutcomeRequiresOperatorReview' }
        return
    }
    return $result
}

function Assert-LeafNetworkFiles {
    param($Plan, [string]$Hash, $Data)
    if (-not (Test-LeafProfileEqual (Get-LeafNetworkSources $Data.root $Data.compiler) $Data.current.sources)) { throw 'PublicSourcesChanged' }
    foreach ($relative in $Data.current.inputs.Keys) { if ((Get-LeafProfileFileHash (Join-Path $Data.root $relative)) -cne $Data.current.inputs[$relative]) { throw 'PrivateInputBytesChanged' } }
    foreach ($kind in @('Preview', 'State', 'Verification')) {
        $exists = [IO.File]::Exists($Data.paths[$kind]); $expected = $Data.expected[$kind]
        if (($exists -and (-not $expected -or (Get-LeafProfileFileHash $Data.paths[$kind]) -cne $expected)) -or (-not $exists -and $expected)) { throw 'ConcurrentNetworkDocumentChanged' }
    }
    if ($Plan) {
        $actual = Get-LeafProfileFileHash $Data.paths.Preview
        if (-not (Test-LeafProfileEqual $Plan (Read-LeafNetworkDocument $Data.paths.Preview))) { throw 'PreviewDocumentChanged' }
        Assert-LeafNetworkPlan $Plan $Data.current $Hash $actual
    }
}

function Save-LeafNetworkDocument {
    param([string]$Kind, $Value, $Data)
    if ($Kind -cnotin @('Preview', 'State', 'Verification') -or ($Kind -cin @('Preview', 'Verification') -and $Data.expected[$Kind])) { throw 'ImmutableNetworkDocumentAlreadyExists' }
    Assert-LeafNetworkPrivatePaths $Data.root
    $json = Get-LeafNetworkJson $Value
    if (-not (Test-LeafProfileEqual $Value (ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -DateKind String))) { throw 'JournalDepthOrSerializationRejected' }
    $expected = $Data.expected[$Kind]; $path = $Data.paths[$Kind]
    if ($expected) {
        if (-not [IO.File]::Exists($path) -or (Get-LeafProfileFileHash $path) -cne $expected) { throw 'OwnedJournalChangedBeforeWrite' }
    } else {
        $claim = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $claim.Flush($true) } finally { $claim.Dispose() }
    }
    Save-LeafCanaryHostJournal $Value $path
    $hash = Get-LeafProfileFileHash $path
    if ($hash -cne (Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($json)))) { throw 'JournalBytesNotDurable' }
    $Data.expected[$Kind] = $hash
    return $hash
}

function Assert-LeafNetworkVerification {
    param($Plan, $State, [string]$Proof, $Data)
    $path = $Data.paths.Verification
    if (-not $Data.expected.Verification -or -not [IO.File]::Exists($path) -or (Get-LeafProfileFileHash $path) -cne $State.verificationSha256) { throw 'OwnedVerificationBytesRequired' }
    $document = Read-LeafNetworkDocument $path
    if ($document.owner -cne $Plan.owner -or $document.nonce -cne $Plan.nonce -or $document.previewSha256 -cne $State.previewSha256 -or $document.nativeProofSha256 -cne $Proof -or $document.baselineSha256 -cne (Get-LeafNetworkHash $Plan.baseline) -or $document.resourceCount -ne 3 -or $document.deploymentRequests -ne 2) { throw 'OwnedVerificationBindingRejected' }
    foreach ($field in @('publicNetworkDisabled', 'sharedKeyDisabled', 'shareCapacityPreserved', 'unrelatedMetadataPreserved')) { if ($document[$field] -isnot [bool] -or -not $document[$field]) { throw 'NativePreservationReceiptRequired' } }
    foreach ($field in @('smbClientAcceptance', 'customDnsForwardersVerified', 'identityAuthenticationVerified', 'fullWorkloadAcceptance')) { if ($document[$field] -isnot [bool] -or $document[$field]) { throw 'UnprovenAcceptanceClaimRejected' } }
}

function New-LeafNetworkFixture {
    $target = @{ tenantId = '00000000-0000-0000-0000-000000000001'; subscriptionId = '00000000-0000-0000-0000-000000000002' }
    $prefix = '/subscriptions/' + $target.subscriptionId + '/resourceGroups/'
    $definition = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path $root 'avd/profile-storage.json'))) -AsHashtable
    Assert-LeafProfileDefinition $definition
    $storage = @{ owner = 'avd.profile-storage.cli'; target = $target; nonce = 'a' * 32; definition = $definition; storageAccountName = 'stavdprofilesswc999'; resourceGroupName = 'rg-avd-swc-999'; resourceGroupId = $prefix + 'rg-avd-swc-999' }
    $storage.storageAccountId = $storage.resourceGroupId + '/providers/Microsoft.Storage/storageAccounts/' + $storage.storageAccountName
    $storage.shareId = $storage.storageAccountId + '/fileServices/default/shares/profiles'
    $networkId = $prefix + 'rg-network-swc-999/providers/Microsoft.Network/virtualNetworks/vnet-avd-swc-999'
    $image = @{ plan = @{ subscriptionId = $target.subscriptionId; resourceGroupName = 'rg-avd-swc-999'; galleryId = $prefix + 'rg-avd-swc-999/providers/Microsoft.Compute/galleries/gal_avd_swc_999'; location = 'swedencentral'; networkId = $networkId; subnet = 'snet-avd'; images = @(@{ body = @{ jobPayload = @{ networkId = $networkId; subnet = 'snet-avd' } } }, @{ body = @{ jobPayload = @{ networkId = $networkId; subnet = 'snet-avd' } } }) } }
    $binding = New-LeafNetworkBinding $target $storage $image ($prefix + 'rg-infra-swc-999/providers/Microsoft.Network/privateDnsZones/privatelink.file.core.windows.net')
    $nonce = 'b' * 32
    $plan = @{ schemaVersion = 1; owner = 'avd.profile-storage.network'; target = $target; storageOwner = $storage; binding = $binding; nonce = $nonce; parameters = Get-LeafNetworkParameters $binding $nonce; baseline = $null; whatIf = @{}; sources = @{ fixture = 'F' * 64 }; inputs = @{ '.env' = 'E' * 64 }; compiledTemplates = @{ DnsLink = 'A' * 64; Endpoint = 'B' * 64 }; deploymentNames = @{ DnsLink = 'avd-profiles-dns-' + $nonce; Endpoint = 'avd-profiles-pe-' + $nonce }; expectedCreates = 3; managementContext = @{ environmentName = 'AzureCloud'; tenantId = $target.tenantId; subscriptionId = $target.subscriptionId; state = 'Enabled' }; fullWorkloadAcceptance = $false }
    $account = @{ id = $storage.storageAccountId; name = $storage.storageAccountName; type = 'Microsoft.Storage/storageAccounts'; location = 'swedencentral'; kind = 'FileStorage'; sku = @{ name = 'PremiumV2_LRS'; tier = 'Premium' }; provisioningState = 'Succeeded'; privateEndpointConnections = @(); tags = Copy-LeafProfileValue $definition.tags; networkRuleSet = @{ defaultAction = 'Deny'; bypass = 'None'; ipRules = @(); virtualNetworkRules = @(); resourceAccessRules = @() }; azureFilesIdentityBasedAuthentication = @{ directoryServiceOptions = 'None'; defaultSharePermission = 'None' } }
    $account.tags['operation-id'] = $storage.nonce; $account.tags['NMe-manual-link-metadata'] = 'synthetic-preserve'
    foreach ($field in @('publicNetworkAccess', 'allowSharedKeyAccess', 'allowBlobPublicAccess', 'enableHttpsTrafficOnly', 'minimumTlsVersion')) { $account[$field] = $definition.account[$field] }
    $share = Copy-LeafProfileValue $definition.share
    $share.id = $storage.shareId; $share.type = 'Microsoft.Storage/storageAccounts/fileServices/shares'; $share.accessTier = 'Premium'
    $zone = @{ id = $binding.fileDnsZoneId; name = 'privatelink.file.core.windows.net'; type = 'Microsoft.Network/privateDnsZones'; location = 'global'; tags = @{ preserve = 'shared' }; properties = @{ provisioningState = 'Succeeded'; numberOfRecordSets = 1; numberOfVirtualNetworkLinks = 0; numberOfVirtualNetworkLinksWithRegistration = 0 } }
    $model = @{ complete = $true; context = @{ id = $target.subscriptionId; tenantId = $target.tenantId; environmentName = 'AzureCloud'; state = 'Enabled' }; account = $account; share = $share; shares = @($share); network = @{ id = $networkId; type = 'Microsoft.Network/virtualNetworks'; location = 'swedencentral'; provisioningState = 'Succeeded'; dhcpOptions = @{ dnsServers = @('10.99.0.4', '10.99.0.5') }; subnets = @(@{ id = $binding.subnetId; name = 'snet-avd'; addressPrefix = '10.99.0.0/24'; provisioningState = 'Succeeded'; delegations = @(); privateEndpoints = @(); ipConfigurations = @(); networkSecurityGroup = @{ id = $prefix + 'rg-network-swc-999/providers/Microsoft.Network/networkSecurityGroups/nsg-avd-swc-999' } }) }; zone = $zone; zones = @($zone); links = @(); records = @(@{ id = $binding.fileDnsZoneId + '/SOA/@'; name = '@'; type = 'Microsoft.Network/privateDnsZones/SOA'; properties = @{ ttl = 3600; soaRecord = @{ serialNumber = 1 } } }); endpoints = @(); nics = @(); groups = @(@{ id = $binding.storageGroupId; name = $binding.storageGroupName; tags = @{ preserve = 'storage' } }, @{ id = $binding.dnsGroupId; name = $binding.dnsGroupName; tags = @{ preserve = 'dns' } }); endpoint = $null; zoneGroup = $null; nic = $null }
    $link = @{ id = $binding.linkId; name = $binding.linkName; type = 'Microsoft.Network/privateDnsZones/virtualNetworkLinks'; location = 'global'; tags = $plan.parameters.tags.value; properties = @{ registrationEnabled = $false; resolutionPolicy = 'Default'; virtualNetwork = @{ id = $networkId } } }
    $endpoint = @{ id = $binding.endpointId; name = $binding.endpointName; type = 'Microsoft.Network/privateEndpoints'; location = 'swedencentral'; tags = $plan.parameters.tags.value; properties = @{ customNetworkInterfaceName = $binding.nicName; subnet = @{ id = $binding.subnetId }; privateLinkServiceConnections = @(@{ name = 'file'; properties = @{ privateLinkServiceId = $storage.storageAccountId; groupIds = @('file') } }) } }
    $zoneGroup = @{ id = $binding.zoneGroupId; name = 'file'; type = 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups'; properties = @{ privateDnsZoneConfigs = @(@{ name = 'file'; properties = @{ privateDnsZoneId = $binding.fileDnsZoneId } }) } }
    $whatIf = @{ DnsLink = @{ status = 'Succeeded'; changes = @(@{ resourceId = $binding.linkId; changeType = 'Create'; after = Copy-LeafProfileValue $link }) }; Endpoint = @{ status = 'Succeeded'; changes = @(@{ resourceId = $binding.endpointId; changeType = 'Create'; after = Copy-LeafProfileValue $endpoint }, @{ resourceId = $binding.zoneGroupId; changeType = 'Create'; after = Copy-LeafProfileValue $zoneGroup }) } }
    $plan.baseline = Assert-LeafNetworkModel $plan $model 'Absent'
    foreach ($stage in @('DnsLink', 'Endpoint')) { $plan.whatIf[$stage] = Assert-LeafNetworkWhatIf $plan $stage $whatIf[$stage] }
    $dnsModel = Copy-LeafProfileValue $model
    $link.properties.provisioningState = 'Succeeded'; $link.properties.virtualNetworkLinkState = 'Completed'
    $dnsModel.links = @($link); $dnsModel.zone.properties.numberOfVirtualNetworkLinks = 1
    $complete = Copy-LeafProfileValue $dnsModel
    $endpoint.properties.provisioningState = 'Succeeded'; $endpoint.properties.networkInterfaces = @(@{ id = $binding.nicId }); $endpoint.properties.privateLinkServiceConnections[0].properties.privateLinkServiceConnectionState = @{ status = 'Approved' }
    $zoneGroup.properties.provisioningState = 'Succeeded'
    $nic = @{ id = $binding.nicId; name = $binding.nicName; type = 'Microsoft.Network/networkInterfaces'; location = 'swedencentral'; properties = @{ provisioningState = 'Succeeded'; privateEndpoint = @{ id = $binding.endpointId }; ipConfigurations = @(@{ id = $binding.nicId + '/ipConfigurations/privateEndpoint'; properties = @{ subnet = @{ id = $binding.subnetId }; privateIPAddress = '10.99.0.7'; privateIPAddressVersion = 'IPv4' } }) } }
    $complete.endpoint = $endpoint; $complete.endpoints = @($endpoint); $complete.nic = $nic; $complete.nics = @($nic); $complete.zoneGroup = $zoneGroup
    $complete.records += @{ id = $binding.recordId; name = $binding.storageAccountName; type = 'Microsoft.Network/privateDnsZones/A'; properties = @{ ttl = 10; aRecords = @(@{ ipv4Address = '10.99.0.7' }) } }
    $complete.zone.properties.numberOfRecordSets = 2
    $complete.network.subnets[0].privateEndpoints = @(@{ id = $binding.endpointId }); $complete.network.subnets[0].ipConfigurations = @(@{ id = $nic.properties.ipConfigurations[0].id })
    $complete.account.privateEndpointConnections = @(@{ id = $storage.storageAccountId + '/privateEndpointConnections/synthetic'; provisioningState = 'Succeeded'; privateEndpoint = @{ id = $binding.endpointId }; privateLinkServiceConnectionState = @{ status = 'Approved' } })
    return @{ plan = $plan; model = $model; dnsModel = $dnsModel; complete = $complete; whatIf = $whatIf; image = $image; storage = $storage; target = $target }
}

function Test-LeafNetworkOffline {
    param($Templates, $Runtime)
    $checks = 0
    $Runtime.FailedCheck = 'CompiledContracts'
    Assert-LeafNetworkTemplates $Templates; $checks++
    foreach ($case in @('Network', 'Subnet', 'Storage', 'Zone', 'FileGroup', 'ExtraResource')) {
        $Runtime.FailedCheck = 'Compiled' + $case
        $invalid = Copy-LeafProfileValue $Templates
        switch ($case) {
            Network { $invalid.Endpoint.resources.network.resourceGroup = 'other' }
            Subnet { $invalid.Endpoint.resources.endpoint.properties.subnet.id = 'other' }
            Storage { $invalid.Endpoint.resources.endpoint.properties.privateLinkServiceConnections[0].properties.privateLinkServiceId = 'other' }
            Zone { $invalid.Endpoint.resources.zoneGroup.properties.privateDnsZoneConfigs[0].properties.privateDnsZoneId = 'other' }
            FileGroup { $invalid.Endpoint.resources.endpoint.properties.privateLinkServiceConnections[0].properties.groupIds = @('blob') }
            ExtraResource { $invalid.Endpoint.resources.extra = @{ type = 'Microsoft.Resources/deployments' } }
        }
        $rejected = $false; try { Assert-LeafNetworkTemplates $invalid } catch { $rejected = $true }
        if (-not $rejected) { throw 'UnsafeCompiledFixtureAccepted' }; $checks++
    }
    $Runtime.FailedCheck = 'NativeShapeFixtures'
    $fixture = New-LeafNetworkFixture
    $null = Assert-LeafNetworkModel $fixture.plan $fixture.dnsModel 'DnsLink'
    $null = Get-LeafNetworkProof $fixture.plan $fixture.complete; $checks += 3
    foreach ($case in @('Target', 'Public', 'Key', 'StorageNonce', 'Storage', 'Network', 'Subnet', 'Delegation', 'Zone', 'Link', 'FileGroup', 'Name', 'Nonce', 'Address', 'WrongSubnetAddress', 'PublicIp', 'Record', 'AccountConnection', 'Tags', 'DnsServers', 'OtherRecord', 'Incomplete', 'UnownedEndpoint')) {
        $Runtime.FailedCheck = 'Native' + $case
        $invalid = Copy-LeafProfileValue $fixture.complete
        switch ($case) {
            Target { $invalid.context.tenantId = '00000000-0000-0000-0000-000000000003' }
            Public { $invalid.account.publicNetworkAccess = 'Enabled' }
            Key { $invalid.account.allowSharedKeyAccess = $true }
            StorageNonce { $invalid.account.tags['operation-id'] = 'c' * 32 }
            Storage { $invalid.endpoint.properties.privateLinkServiceConnections[0].properties.privateLinkServiceId += '-other' }
            Network { $invalid.network.id += '-other' }
            Subnet { $invalid.endpoint.properties.subnet.id += '-other' }
            Delegation { $invalid.network.subnets[0].delegations = @(@{ name = 'unowned' }) }
            Zone { $invalid.zoneGroup.properties.privateDnsZoneConfigs[0].properties.privateDnsZoneId += '-other' }
            Link { $invalid.links[0].properties.registrationEnabled = $true }
            FileGroup { $invalid.endpoint.properties.privateLinkServiceConnections[0].properties.groupIds = @('blob') }
            Name { $invalid.endpoint.name = 'other' }
            Nonce { $invalid.endpoint.tags['operation-id'] = 'c' * 32 }
            Address { $invalid.nic.properties.ipConfigurations[0].properties.privateIPAddress = '203.0.113.7' }
            WrongSubnetAddress { $invalid.nic.properties.ipConfigurations[0].properties.privateIPAddress = '10.98.0.7' }
            PublicIp { $invalid.nic.properties.ipConfigurations[0].properties.publicIPAddress = @{ id = '/synthetic/publicIp' } }
            Record { $invalid.records[1].properties.aRecords[0].ipv4Address = '10.99.0.8' }
            AccountConnection { $invalid.account.privateEndpointConnections[0].privateLinkServiceConnectionState.status = 'Pending' }
            Tags { $invalid.account.tags['NMe-manual-link-metadata'] = 'changed' }
            DnsServers { $invalid.network.dhcpOptions.dnsServers[0] = '10.99.0.6' }
            OtherRecord { $invalid.records[0].properties.ttl = 42 }
            Incomplete { $invalid.complete = $false }
            UnownedEndpoint { $extra = Copy-LeafProfileValue $invalid.endpoints[0]; $extra.id += '-other'; $invalid.endpoints += $extra }
        }
        $rejected = $false; try { $null = Get-LeafNetworkProof $fixture.plan $invalid } catch { $rejected = $true }
        if (-not $rejected) { throw 'UnsafeNativeFixtureAccepted' }; $checks++
    }
    foreach ($stage in @('DnsLink', 'Endpoint')) {
        foreach ($case in @('Modify', 'Delete', 'ExtraCreate', 'Missing', 'Duplicate', 'Failed', 'Paged', 'Delta', 'NoChange', 'WrongTarget')) {
            $Runtime.FailedCheck = 'WhatIf' + $stage + $case
            $invalid = Copy-LeafProfileValue $fixture.whatIf[$stage]
            switch ($case) {
                Modify { $invalid.changes[0].changeType = 'Modify' } Delete { $invalid.changes[0].changeType = 'Delete' }
                ExtraCreate { $extra = Copy-LeafProfileValue $invalid.changes[0]; $extra.resourceId += '-other'; $invalid.changes += $extra }
                Missing { $invalid.changes = @() } Duplicate { $invalid.changes += $invalid.changes[0] }
                Failed { $invalid.status = 'Running' } Paged { $invalid.nextLink = 'synthetic-incomplete' }
                Delta { $invalid.changes[0].delta = @(@{ path = 'tags'; propertyChangeType = 'Modify' }) }
                NoChange { $invalid.changes[0].changeType = 'NoChange' } WrongTarget { $invalid.changes[0].after.id += '-other' }
            }
            $rejected = $false; try { $null = Assert-LeafNetworkWhatIf $fixture.plan $stage $invalid } catch { $rejected = $true }
            if (-not $rejected) { throw 'UnsafeWhatIfFixtureAccepted' }; $checks++
        }
    }
    $Runtime.FailedCheck = 'LifecycleCallbacks'
    $data = @{ fixture = $fixture; index = 0; state = $null; verification = $null; events = [Collections.Generic.List[string]]::new(); whatIfCalls = 0; submits = 0; failStage = ''; failSavePhase = ''; drift = $false }
    $hash = 'D' * 64
    $io = @{
        Data = $data
        Check = { param($Plan, $Hash, $Data) if ($Hash -cne ('D' * 64) -or $Data.drift) { throw 'SyntheticBindingDrift' } }
        Read = { param($Plan, $Data) return @($Data.fixture.model, $Data.fixture.dnsModel, $Data.fixture.complete)[$Data.index] }
        WhatIf = { param($Stage, $Plan, $Data) $Data.whatIfCalls++; return $Data.fixture.whatIf[$Stage] }
        Save = { param($Kind, $Value, $Data) $Data.events.Add($Kind + ':' + $Value.phase); $Data[$Kind.ToLowerInvariant()] = Copy-LeafProfileValue $Value; if ($Kind -ceq 'State' -and $Value.phase -ceq $Data.failSavePhase) { throw 'SyntheticAfterDurableIntentFailure' }; return Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes((Get-LeafNetworkJson $Value))) }
        Submit = { param($Stage, $Plan, $Data) $expected = if ($Stage -ceq 'DnsLink') { 'DNSLinkSubmissionPending' } else { 'EndpointSubmissionPending' }; if ($Data.state.phase -cne $expected -or $Data.events[-1] -cne ('State:' + $expected)) { throw 'IntentWasNotDurableBeforeDeployment' }; $Data.events.Add('Submit:' + $Stage); $Data.submits++; if ($Data.failStage -ceq $Stage) { throw 'SyntheticUncertainDeployment' }; $Data.index++ }
        CheckVerification = { param($Plan, $State, $Proof, $Data) if ($Data.verification.nativeProofSha256 -cne $Proof -or $State.verificationSha256 -cne (Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes((Get-LeafNetworkJson $Data.verification))))) { throw 'SyntheticVerificationChanged' } }
    }
    $execution = @{ Phase = ''; MutationRequests = 0; IntentRecorded = $false }
    $result = Invoke-LeafNetworkLifecycle 'Apply' $fixture.plan $null $hash $io $execution
    if (-not $result.Succeeded -or $result.AzureChangesMade -ne 2 -or $data.submits -ne 2 -or $data.state.phase -cne 'Verified' -or $data.whatIfCalls -ne 2) { throw 'TwoDeploymentLifecycleFailed' }; $checks++
    $events = $data.events.Count
    foreach ($mode in @('Apply', 'Verify')) {
        $execution = @{ Phase = ''; MutationRequests = 0; IntentRecorded = $false }
        $result = Invoke-LeafNetworkLifecycle $mode $fixture.plan $data.state $hash $io $execution
        if ($result.Mode -cne 'NoChange' -or $result.AzureChangesMade -ne 0 -or $data.submits -ne 2 -or $data.events.Count -ne $events -or $data.whatIfCalls -ne 2) { throw 'VerifiedRepeatWasNotReadOnly' }; $checks++
    }
    foreach ($stage in @('DnsLink', 'Endpoint')) {
        $Runtime.FailedCheck = 'Uncertain' + $stage
        $data.index = 0; $data.state = $null; $data.verification = $null; $data.events.Clear(); $data.submits = 0; $data.failStage = $stage
        $execution = @{ Phase = ''; MutationRequests = 0; IntentRecorded = $false }
        $rejected = $false; try { $null = Invoke-LeafNetworkLifecycle 'Apply' $fixture.plan $null $hash $io $execution } catch { $rejected = $true }
        $expected = if ($stage -ceq 'DnsLink') { 'DNSLinkSubmissionPending' } else { 'EndpointSubmissionPending' }
        if (-not $rejected -or $data.state.phase -cne $expected -or -not $execution.IntentRecorded) { throw 'UncertainSubmissionDidNotRemainPending' }; $checks++
        $submits = $data.submits; $events = $data.events.Count
        foreach ($mode in @('Apply', 'Verify')) {
            $rejected = $false; try { $null = Invoke-LeafNetworkLifecycle $mode $fixture.plan $data.state $hash $io @{ Phase = ''; MutationRequests = 0; IntentRecorded = $false } } catch { $rejected = $true }
            if (-not $rejected -or $data.submits -ne $submits -or $data.events.Count -ne $events) { throw 'PendingIntentReplayed' }; $checks++
        }
    }
    $Runtime.FailedCheck = 'PreviewContract'
    $current = @{ target = $fixture.target; storageOwner = $fixture.storage; image = $fixture.image; sources = $fixture.plan.sources; inputs = $fixture.plan.inputs; compiledTemplates = $fixture.plan.compiledTemplates }
    Assert-LeafNetworkPlan $fixture.plan $current $hash $hash; $checks++
    foreach ($case in @('Sources', 'Inputs', 'Compiled', 'Preview', 'Target', 'Storage', 'Image', 'Network', 'Subnet', 'Zone', 'Nonce', 'Parameters', 'Deployment', 'Acceptance', 'WhatIf')) {
        $Runtime.FailedCheck = 'Binding' + $case
        $invalid = Copy-LeafProfileValue $fixture.plan; $inputProbe = Copy-LeafProfileValue $current; $actual = $hash
        switch ($case) {
            Sources { $inputProbe.sources.fixture = 'C' * 64 } Inputs { $inputProbe.inputs['.env'] = 'C' * 64 }
            Compiled { $inputProbe.compiledTemplates.Endpoint = 'C' * 64 } Preview { $actual = 'C' * 64 }
            Target { $inputProbe.target.tenantId = '00000000-0000-0000-0000-000000000003' }
            Storage { $inputProbe.storageOwner.storageAccountId += '-other' } Image { $inputProbe.image.plan.subnet = 'other' }
            Network { $invalid.binding.workloadNetworkId += '-other' } Subnet { $invalid.binding.subnetId += '-other' }
            Zone { $invalid.binding.fileDnsZoneId = $invalid.binding.fileDnsZoneId.Replace('privatelink.file.core.windows.net', 'privatelink.blob.core.windows.net') }
            Nonce { $invalid.nonce = 'c' * 32 } Parameters { $invalid.parameters.binding.value.storageAccountId += '-other' }
            Deployment { $invalid.deploymentNames.Endpoint = 'other' } Acceptance { $invalid.fullWorkloadAcceptance = $true }
            WhatIf { $invalid.whatIf.Endpoint.resources = @() }
        }
        $rejected = $false; try { Assert-LeafNetworkPlan $invalid $inputProbe $hash $actual } catch { $rejected = $true }
        if (-not $rejected) { throw 'UnsafePreviewBindingAccepted' }; $checks++
    }
    foreach ($stage in @('DnsLink', 'Endpoint')) {
        $Runtime.FailedCheck = 'NativeArguments' + $stage
        $arguments = Get-LeafNetworkDeploymentArguments $stage 'what-if' $fixture.plan $root
        $parameterIndex = [Array]::IndexOf($arguments, '--parameters')
        $inline = ConvertFrom-Json -InputObject $arguments[$parameterIndex + 1].Replace("'", '"') -AsHashtable
        if (-not (Test-LeafProfileEqual $inline $fixture.plan.parameters) -or 'FullResourcePayloads' -cnotin $arguments -or '--no-pretty-print' -cnotin $arguments -or '--confirm-with-what-if' -cin $arguments -or @($arguments | Where-Object { $_ -match '["%!^&|<>\r\n]' }).Count) { throw 'UnsafeNativeArgumentsAccepted' }; $checks++
    }
    foreach ($case in @('Endpoint', 'Link', 'Record', 'Nic', 'Connection')) {
        $Runtime.FailedCheck = 'NoAdoption' + $case
        $invalid = Copy-LeafProfileValue $fixture.model
        switch ($case) {
            Endpoint { $invalid.endpoints = @($fixture.complete.endpoint); $invalid.endpoint = $fixture.complete.endpoint }
            Link { $invalid.links = @($fixture.dnsModel.links[0]); $invalid.zone.properties.numberOfVirtualNetworkLinks = 1 }
            Record { $invalid.records += $fixture.complete.records[1]; $invalid.zone.properties.numberOfRecordSets = 2 }
            Nic { $invalid.nics = @($fixture.complete.nic); $invalid.nic = $fixture.complete.nic }
            Connection { $invalid.account.privateEndpointConnections = $fixture.complete.account.privateEndpointConnections }
        }
        $rejected = $false; try { $null = Assert-LeafNetworkModel $fixture.plan $invalid 'Absent' } catch { $rejected = $true }
        if (-not $rejected) { throw 'UnownedResourceAdopted' }; $checks++
    }
    foreach ($phase in @('DNSLinkSubmissionPending', 'DNSLinkVerified', 'EndpointSubmissionPending')) {
        $Runtime.FailedCheck = 'DurableInterruption' + $phase
        $data.index = 0; $data.state = $null; $data.verification = $null; $data.events.Clear(); $data.submits = 0; $data.failStage = ''; $data.failSavePhase = $phase
        $execution = @{ Phase = ''; MutationRequests = 0; IntentRecorded = $false }
        $rejected = $false; try { $null = Invoke-LeafNetworkLifecycle 'Apply' $fixture.plan $null $hash $io $execution } catch { $rejected = $true }
        $expectedSubmits = if ($phase -ceq 'DNSLinkSubmissionPending') { 0 } else { 1 }
        if (-not $rejected -or $data.state.phase -cne $phase -or $data.submits -ne $expectedSubmits -or -not $execution.IntentRecorded) { throw 'DurableIntentWasNotPreserved' }; $checks++
        $rejected = $false; try { $null = Invoke-LeafNetworkLifecycle 'Apply' $fixture.plan $data.state $hash $io $execution } catch { $rejected = $true }
        if (-not $rejected -or $data.submits -ne $expectedSubmits) { throw 'DurableIntentReplayedAfterInterruption' }; $checks++
    }
    $Runtime.FailedCheck = 'CapturedTargetParser'
    & {
        $observed = @{ calls = 0 }
        function Invoke-LeafProfileProcess {
            param([string]$Program, [string[]]$Arguments)
            $expected = switch ($observed.calls) {
                0 { @('-C', 'synthetic-root', 'check-ignore', '--quiet', '--', '.env') }
                1 { @('-C', 'synthetic-root', 'check-ignore', '--quiet', '--', 'private/') }
                2 { @('-C', 'synthetic-root', 'ls-files', '--', '.env', 'private') }
            }
            if ($Program -cne 'git' -or -not (Test-LeafProfileEqual $Arguments $expected)) { throw 'TargetParserNativeArgumentsDiffer' }
            $observed.calls++
            return @{ exitCode = 0; stdout = ''; stderr = '' }
        }
        function Read-LeafPrivateTarget {
            param([string]$RepositoryRoot)
            git -C $RepositoryRoot check-ignore --quiet -- .env
            if ($LASTEXITCODE -ne 0) { throw 'TargetParserExitCodeLost' }
            git -C $RepositoryRoot check-ignore --quiet -- private/
            if ($LASTEXITCODE -ne 0) { throw 'TargetParserExitCodeLost' }
            git -C $RepositoryRoot ls-files -- .env private
            return @{ synthetic = $true }
        }
        $reply = Read-LeafNetworkTarget 'synthetic-root'
        if ($observed.calls -ne 3 -or -not $reply.synthetic) { throw 'TargetParserCaptureFailed' }
    }
    $checks++
    $Runtime.FailedCheck = 'CapturedReadAdapter'
    $adapterChecks = & {
        param($Fixture)
        $transport = @{ reply = @{ value = @() }; exitCode = 0; calls = 0 }
        function Invoke-LeafProfileProcess {
            param([string]$Program, [string[]]$Arguments)
            if ($Program -cne 'az' -or $Arguments[0] -cne 'rest' -or $Arguments[2] -cne 'get') { throw 'SyntheticTransportCommandRejected' }
            $transport.calls++
            return @{ exitCode = $transport.exitCode; stdout = ConvertTo-Json -InputObject $transport.reply -Depth 12 -Compress; stderr = 'NON_CREDENTIAL_SYNTHETIC_ERROR_NOT_FOR_OUTPUT' }
        }
        $collection = Read-LeafNetworkArm $Fixture.target ($Fixture.plan.binding.fileDnsZoneId + '/virtualNetworkLinks') '2024-06-01' -Collection
        if ($collection -isnot [array] -or $collection.Count) { throw 'EmptyCollectionShapeNotPreserved' }
        $passed = 1
        foreach ($case in @('Denied', 'Paged', 'Missing', 'WrongShape', 'ErrorEnvelope')) {
            $transport.reply = @{ value = @() }; $transport.exitCode = 0
            switch ($case) {
                Denied { $transport.exitCode = 1 }
                Paged { $transport.reply.nextLink = 'synthetic-incomplete' }
                Missing { $transport.reply = @{ unexpected = @() } }
                WrongShape { $transport.reply.value = @{ id = 'synthetic-not-an-array' } }
                ErrorEnvelope { $transport.reply = @{ error = @{ code = 'AuthorizationFailed' } } }
            }
            $rejected = $false; try { $null = Read-LeafNetworkArm $Fixture.target ($Fixture.plan.binding.fileDnsZoneId + '/virtualNetworkLinks') '2024-06-01' -Collection } catch { $rejected = $true }
            if (-not $rejected) { throw 'UnknownReadWasTreatedAsAbsence' }; $passed++
        }
        if ($transport.calls -ne 6) { throw 'SyntheticTransportUnexpectedCallCount' }
        return $passed
    } $fixture
    $checks += $adapterChecks
    $Runtime.FailedCheck = ''
    return $checks
}

$lock = $null
$frozenHandles = [Collections.Generic.List[IO.Stream]]::new()
try {
    $mode = if ($CheckOnly) { 'CheckOnly' } elseif ($Apply) { 'Apply' } elseif ($Verify) { 'Verify' } else { 'Preview' }
    $allowed = if ($mode -ceq 'Apply') { @('Apply', 'OperatorApproved', 'PreviewSha256') } elseif ($mode -ceq 'Preview') { @('Preview') } else { @($mode) }
    if (([int]$Preview.IsPresent + [int]$CheckOnly.IsPresent + [int]$Apply.IsPresent + [int]$Verify.IsPresent) -gt 1 -or @($PSBoundParameters.Keys | Where-Object { $_ -cnotin $allowed }).Count -or ($mode -ceq 'Apply' -and (-not $OperatorApproved -or $PreviewSha256 -cnotmatch '^[A-Fa-f0-9]{64}$'))) { throw 'ExclusiveModesAndExactApprovalRequired' }
    $storagePath = Join-Path $root 'avd/Deploy-ProfileStorage.ps1'
    $loadedSources = @{}
    foreach ($relative in @('avd/Deploy-ProfileNetwork.ps1', 'avd/profile-network.bicep', 'avd/profile-dns-link.bicep', 'avd/Deploy-ProfileStorage.ps1', 'nme/Deploy-TaskAutomationBlobNetwork.ps1', 'identity/Target.ps1', 'identity/Deploy-PilotCounterpart.ps1')) { $loadedSources[$relative] = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes((Join-Path $root $relative)))) }
    $helperNames = @('Get-LeafProfileHash', 'Get-LeafProfileFileHash', 'Get-LeafProfileJsonHash', 'Copy-LeafProfileValue', 'Test-LeafProfileEqual', 'Assert-LeafProfileDefinition', 'Get-LeafProfileWriterSource', 'Get-LeafProfileSources', 'Get-LeafProfileAccountProof', 'Get-LeafProfileShareProof', 'Assert-LeafProfileState', 'Invoke-LeafProfileProcess')
    . ([scriptblock]::Create(((Get-LeafNetworkFunction $storagePath $helperNames) -join "`n")))
    . ([scriptblock]::Create(((Get-LeafNetworkFunction (Join-Path $root 'nme/Deploy-TaskAutomationBlobNetwork.ps1') @('Get-TaskBlobHash')) -join "`n")))
    $compiler = Get-LeafNetworkCompiler
    $templates = Build-LeafNetworkTemplates $root $compiler
    if ($CheckOnly) {
        $runtime.Phase = 'OfflineChecks'
        $checks = Test-LeafNetworkOffline $templates $runtime
        [pscustomobject]@{ Succeeded = $true; Mode = 'CheckOnly'; Status = 'OfflineChecksPassed'; ChecksPassed = $checks; CompiledTemplates = 2; ExpectedCreates = 3; AzureChangesMade = 0; MutationRequests = 0; PrivateInputsRead = $false; NativeAzureCommandsInvoked = 0; FullWorkloadAcceptance = $false }
        return
    }
    $runtime.Phase = 'PrivateBindings'
    Assert-LeafNetworkPrivatePaths $root
    . ([scriptblock]::Create(((Get-LeafNetworkFunction (Join-Path $root 'identity/Target.ps1') @('Read-LeafTargetSettings', 'Read-LeafPrivateTarget')) -join "`n")))
    . ([scriptblock]::Create((Get-LeafProfileWriterSource (Join-Path $root 'identity/Deploy-PilotCounterpart.ps1'))))
    $sources = Get-LeafNetworkSources $root $compiler
    foreach ($relative in $loadedSources.Keys) { if ($sources[$relative] -cne $loadedSources[$relative]) { throw 'LoadedHelperSourceChanged' } }
    foreach ($relative in $sources.Keys | Where-Object { $_ -cnotin @('compiler', 'atomicWriter') }) { $frozenHandles.Add([IO.File]::Open((Join-Path $root $relative), [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)) }
    $frozenHandles.Add([IO.File]::Open($compiler, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read))
    $privateRoot = Join-Path $root 'private/avd'
    if (-not [IO.Directory]::Exists($privateRoot)) { throw 'ExistingPrivateEvidenceDirectoryRequired' }
    $paths = @{ Preview = Join-Path $privateRoot 'profile-network-preview.json'; State = Join-Path $privateRoot 'profile-network-state.json'; Verification = Join-Path $privateRoot 'profile-network-verification.json' }
    $lockPath = Join-Path $privateRoot 'profile-network.lock'
    if ([IO.File]::Exists($lockPath) -and ([IO.FileInfo]::new($lockPath)).Length -ne 0) { throw 'UnownedNetworkLockRejected' }
    $lockMode = if ($mode -ceq 'Preview') { [IO.FileMode]::OpenOrCreate } else { [IO.FileMode]::Open }
    $lock = [IO.File]::Open($lockPath, $lockMode, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $expected = @{}
    foreach ($kind in $paths.Keys) { $expected[$kind] = if ([IO.File]::Exists($paths[$kind])) { Get-LeafProfileFileHash $paths[$kind] } else { '' } }
    if ($mode -ceq 'Preview' -and @($expected.Values | Where-Object { $_ }).Count) { throw 'ExistingNetworkDocumentsMustBePreserved' }
    if ($mode -cne 'Preview' -and -not $expected.Preview) { throw 'SavedNetworkPreviewRequired' }
    $current = Read-LeafNetworkInputs $root $sources $templates
    foreach ($relative in $current.inputs.Keys) { $frozenHandles.Add([IO.File]::Open((Join-Path $root $relative), [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)) }
    $data = @{ root = $root; compiler = $compiler; paths = $paths; expected = $expected; current = $current }
    $io = @{ Data = $data; Read = ${function:Read-LeafNetworkModel}; Check = ${function:Assert-LeafNetworkFiles}; Save = ${function:Save-LeafNetworkDocument}; CheckVerification = ${function:Assert-LeafNetworkVerification}; WhatIf = { param($Stage, $Plan, $Data) Invoke-LeafNetworkDeployment $Stage 'what-if' $Plan $Data }; Submit = { param($Stage, $Plan, $Data) Invoke-LeafNetworkDeployment $Stage 'create' $Plan $Data } }
    $null = & $io.Check $null '' $data
    if ($mode -ceq 'Preview') {
        $runtime.Phase = 'NativePreview'
        Assert-LeafNetworkContext $current.target (Invoke-LeafNetworkAz @('account', 'show'))
        $zones = Read-LeafNetworkArm $current.target ('/subscriptions/' + $current.target.subscriptionId + '/providers/Microsoft.Network/privateDnsZones') '2024-06-01' -Collection
        $fileZones = @($zones | Where-Object { $_.name -ceq 'privatelink.file.core.windows.net' })
        if ($fileZones.Count -ne 1) { throw 'UniqueExistingFileZoneRequired' }
        $nonce = [guid]::NewGuid().ToString('N')
        $binding = New-LeafNetworkBinding $current.target $current.storageOwner $current.image $fileZones[0].id
        $plan = @{ schemaVersion = 1; owner = 'avd.profile-storage.network'; nonce = $nonce; target = $current.target; storageOwner = $current.storageOwner; binding = $binding; parameters = Get-LeafNetworkParameters $binding $nonce; deploymentNames = @{ DnsLink = 'avd-profiles-dns-' + $nonce; Endpoint = 'avd-profiles-pe-' + $nonce }; sources = $sources; compiledTemplates = $current.compiledTemplates; inputs = $current.inputs; baseline = $null; whatIf = @{}; expectedCreates = 3; managementContext = @{ environmentName = 'AzureCloud'; tenantId = $current.target.tenantId; subscriptionId = $current.target.subscriptionId; state = 'Enabled' }; fullWorkloadAcceptance = $false }
        $plan.baseline = Assert-LeafNetworkModel $plan (& $io.Read $plan $data) 'Absent'
        foreach ($stage in @('DnsLink', 'Endpoint')) { $plan.whatIf[$stage] = Assert-LeafNetworkWhatIf $plan $stage (& $io.WhatIf $stage $plan $data) }
        $null = & $io.Check $null '' $data
        $null = Assert-LeafNetworkModel $plan (& $io.Read $plan $data) 'Absent'
        $prospectiveHash = Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes((Get-LeafNetworkJson $plan)))
        Assert-LeafNetworkPlan $plan $current $prospectiveHash $prospectiveHash
        $hash = & $io.Save 'Preview' $plan $data
        $null = & $io.Check $plan $hash $data
        $runtime.Phase = 'Preview'
        [pscustomobject]@{ Succeeded = $true; Mode = 'Preview'; Phase = 'Preview'; PreviewSha256 = $hash; ProposedCreateOperations = 3; ProposedDeploymentRequests = 2; AzureChangesMade = 0; MutationRequests = 0; SmbClientAcceptance = $false; CustomDnsForwardersVerified = $false; IdentityAuthenticationVerified = $false; FullWorkloadAcceptance = $false }
        return
    }
    $plan = Read-LeafNetworkDocument $paths.Preview
    $hash = if ($mode -ceq 'Apply') { $PreviewSha256.ToUpperInvariant() } else { $expected.Preview }
    $null = & $io.Check $plan $hash $data
    $state = if ($expected.State) { Read-LeafNetworkDocument $paths.State } else { $null }
    if ($expected.Verification -and (-not $state -or $state.phase -cne 'Verified')) { throw 'UnownedOrPartialVerificationMustBePreserved' }
    Invoke-LeafNetworkLifecycle $mode $plan $state $hash $io $runtime
} catch {
    $global:LASTEXITCODE = 1
    [pscustomobject]@{ Succeeded = $false; Mode = 'Stopped'; Phase = $runtime.Phase; Status = 'GuardOrReadbackStopped'; MutationRequests = $runtime.MutationRequests; OutcomeUnknown = [bool]$runtime.IntentRecorded; FailedOfflineCheck = $runtime.FailedCheck; OfflineFailureLine = $(if ($CheckOnly) { $_.InvocationInfo.ScriptLineNumber } else { 0 }); FullWorkloadAcceptance = $false }
} finally { if ($lock) { $lock.Dispose() }; foreach ($handle in $frozenHandles) { $handle.Dispose() } }