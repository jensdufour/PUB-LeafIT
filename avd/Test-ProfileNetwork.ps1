#requires -Version 7.6
[CmdletBinding(PositionalBinding = $false)]
param([switch]$Run, [switch]$CheckOnly)

$ErrorActionPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $InformationPreference = 'SilentlyContinue'
$WarningPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$runtime = @{ Gate = 'Member'; GuestProbeRequests = 0 }

function Get-LeafProfileProbeFunctions {
    param([string]$Path, [string[]]$Names)
    $tokens = $null; $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count) { throw 'PublicHelperParseRejected' }
    foreach ($name in $Names) {
        $found = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name }.GetNewClosure(), $false))
        if ($found.Count -ne 1) { throw 'PublicHelperNotUnique' }
        $found[0].Extent.Text
    }
}

function Get-LeafProfileProbeJson {
    param($Value)
    ConvertTo-Json -InputObject $Value -Depth 12 -Compress -WarningAction Stop
}

function Get-LeafProfileProbeDigest {
    param($Value)
    Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes((Get-LeafProfileProbeJson $Value)))
}

function Assert-LeafProfileProbeKeys {
    param($Value, [string[]]$Keys)
    if ($Value -isnot [Collections.IDictionary] -or $Value.Count -ne $Keys.Count -or @($Value.Keys | Where-Object { $_ -cnotin $Keys }).Count) { throw 'MetadataShapeRejected' }
}

function Read-LeafProfileProbeSelectors {
    param([string]$Text)
    $selectors = @{}
    foreach ($line in $Text -split '\r?\n') {
        $entry = [regex]::Match($line, '^\s*(?<key>TARGET_[A-Z0-9_]+)\s*=\s*(?<value>.*)$')
        if (-not $entry.Success -or $entry.Groups['key'].Value -cnotin @('TARGET_CONNECT_SCHEDULE_VM_NAME', 'TARGET_AD_DOMAIN_NAME')) { continue }
        $key = $entry.Groups['key'].Value
        if ($selectors.ContainsKey($key)) { throw 'DuplicateDiagnosticSelector' }
        $selectors[$key] = $entry.Groups['value'].Value.Trim().Trim([char]34, [char]39)
    }
    if ([string]$selectors.TARGET_CONNECT_SCHEDULE_VM_NAME -cnotmatch '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$' -or [string]$selectors.TARGET_AD_DOMAIN_NAME -cnotmatch '^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$') { throw 'ExactMemberAndDomainSelectorsRequired' }
    return $selectors
}

function Read-LeafProfileProbeDocument {
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -le 0 -or $item.Length -gt 8MB) { throw 'MetadataFileRejected' }
    $value = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($Path)) -AsHashtable -NoEnumerate -DateKind String
    if ($value -isnot [Collections.IDictionary]) { throw 'MetadataObjectRequired' }
    return $value
}

function Assert-LeafProfileProbePrivatePaths {
    param($Data)
    foreach ($relative in @('.env', 'private/', 'private/avd/') + @($Data.paths.Values) + @($Data.paths.Values | ForEach-Object { $_ + '.placeholder.tmp' })) {
        $reply = Invoke-LeafProfileProcess 'git' @('-C', $Data.root, 'check-ignore', '--quiet', '--', $relative)
        if ($reply.exitCode -ne 0) { throw 'DiagnosticPathNotIgnored' }
        $path = Join-Path $Data.root $relative
        if ([IO.File]::Exists($path) -or [IO.Directory]::Exists($path)) {
            if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'DiagnosticReparsePointRejected' }
        }
    }
    $tracked = Invoke-LeafProfileProcess 'git' @('-C', $Data.root, 'ls-files', '--', '.env', 'private')
    if ($tracked.exitCode -ne 0 -or -not [string]::IsNullOrWhiteSpace($tracked.stdout)) { throw 'PrivateLocationsTrackedOrUnknown' }
}

function Add-LeafProfileProbeFrozenFile {
    param($Data, [string]$Relative)
    if ($Data.frozen.Contains($Relative)) { return }
    if ($Relative -cnotmatch '^(?:\.env|(?:avd|identity|nme|private/avd)/[A-Za-z0-9_.-]+)$') { throw 'FrozenPathRejected' }
    $path = Join-Path $Data.root $Relative
    $item = Get-Item -LiteralPath $path -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'FrozenFileRejected' }
    $handle = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $Data.handles.Add($handle)
    $Data.frozen[$Relative] = Get-LeafProfileFileHash $path
}

function Assert-LeafProfileProbeFrozenFiles {
    param($Data)
    foreach ($relative in $Data.frozen.Keys) {
        if ((Get-LeafProfileFileHash (Join-Path $Data.root $relative)) -cne $Data.frozen[$relative]) { throw 'FrozenDiagnosticInputChanged' }
    }
}

function Read-LeafProfileProbeContext {
    param($Data)
    $inputPaths = @('.env', 'private/avd/profile-network-preview.json', 'private/avd/profile-network-completion.json', 'private/avd/profile-network-state.json', 'private/avd/profile-network-verification.json', 'private/avd/profile-storage-state.json')
    foreach ($relative in $inputPaths) { Add-LeafProfileProbeFrozenFile $Data $relative }
    $settings = Read-LeafProfileTarget $Data.root
    $target = [ordered]@{ tenantId = $settings.TARGET_TENANT_ID; subscriptionId = $settings.TARGET_SUBSCRIPTION_ID }
    $selectors = Read-LeafProfileProbeSelectors ([IO.File]::ReadAllText((Join-Path $Data.root '.env')))
    $network = Read-LeafProfileProbeDocument (Join-Path $Data.root $inputPaths[1])
    $completion = Read-LeafProfileProbeDocument (Join-Path $Data.root $inputPaths[2])
    $state = Read-LeafProfileProbeDocument (Join-Path $Data.root $inputPaths[3])
    $verification = Read-LeafProfileProbeDocument (Join-Path $Data.root $inputPaths[4])
    $networkHash = $Data.frozen[$inputPaths[1]]
    if ($network.schemaVersion -ne 1 -or $network.owner -cne 'avd.profile-storage.network' -or [string]$network.nonce -cnotmatch '^[a-f0-9]{32}$' -or -not (Test-LeafProfileEqual $network.target $target) -or $network.fullWorkloadAcceptance -isnot [bool] -or $network.fullWorkloadAcceptance -or $completion.status -cne 'ApprovedPrivateFileNetworkVerifiedAndRepeatNoChange' -or $completion.previewSha256 -cne $networkHash) { throw 'VerifiedPrivateFileCompletionRequired' }
    if ($completion.Contains('binding') -and -not (Test-LeafProfileEqual $completion.binding $network.binding)) { throw 'CompletionBindingChanged' }
    if ($state.owner -cne $network.owner -or $state.nonce -cne $network.nonce -or $state.phase -cne 'Verified' -or $state.previewSha256 -cne $networkHash -or $state.dnsLinkCallCompleted -isnot [bool] -or -not $state.dnsLinkCallCompleted -or $state.endpointCallCompleted -isnot [bool] -or -not $state.endpointCallCompleted -or $state.verificationSha256 -cne $Data.frozen[$inputPaths[4]]) { throw 'VerifiedNetworkOwnerStateRequired' }
    if ($verification.owner -cne $network.owner -or $verification.nonce -cne $network.nonce -or $verification.previewSha256 -cne $networkHash -or $verification.resourceCount -ne 3 -or $verification.deploymentRequests -ne 2 -or [string]$verification.nativeProofSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'OriginalNetworkReceiptRequired' }
    foreach ($field in @('publicNetworkDisabled', 'sharedKeyDisabled', 'shareCapacityPreserved', 'unrelatedMetadataPreserved')) { if ($verification[$field] -isnot [bool] -or -not $verification[$field]) { throw 'OriginalNetworkPreservationRequired' } }
    foreach ($field in @('fullWorkloadAcceptance', 'smbClientAcceptance', 'identityAuthenticationVerified', 'customDnsForwardersVerified')) { if ($verification[$field] -isnot [bool] -or $verification[$field]) { throw 'OriginalAcceptanceBoundaryChanged' } }
    $priorInputs = @('.env', 'private/avd/profile-storage-cli-preview.json', 'private/avd/profile-storage-cli-state.json', 'private/avd/profile-storage-cli-verification.json', 'private/avd/profile-storage-cli-handoff.json', 'private/avd/desktop-images-g2-plan.json')
    Assert-LeafProfileProbeKeys $network.inputs $priorInputs
    foreach ($relative in $priorInputs) {
        Add-LeafProfileProbeFrozenFile $Data $relative
        if ($network.inputs[$relative] -cne $Data.frozen[$relative]) { throw 'OriginalNetworkInputChanged' }
    }
    $networkSourcePaths = @($Data.sourcePaths | Where-Object { $_ -cnotin @('avd/Test-ProfileNetwork.ps1', 'avd/Test-ProfileNetworkGuest.ps1') })
    Assert-LeafProfileProbeKeys $network.sources ($networkSourcePaths + @('compiler', 'atomicWriter'))
    $writerSource = (Get-LeafProfileProbeFunctions (Join-Path $Data.root 'identity/Deploy-PilotCounterpart.ps1') @('Save-LeafCanaryHostJournal')) -join "`n"
    if ($network.sources.atomicWriter -cne (Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($writerSource)))) { throw 'OriginalAtomicWriterChanged' }
    foreach ($relative in $network.sources.Keys) {
        if ([string]$network.sources[$relative] -cnotmatch '^[A-F0-9]{64}$') { throw 'NetworkSourceDigestRejected' }
        if ($relative -cin @('compiler', 'atomicWriter')) { continue }
        if ($relative -cnotin $Data.sourcePaths) { throw 'UnexpectedNetworkSource' }
        if ($network.sources[$relative] -cne $Data.frozen[$relative]) { throw 'OriginalNetworkSourceChanged' }
    }
    $storage = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/avd/profile-storage-cli-preview.json')
    if ($storage.legacyIntentSha256 -cne $Data.frozen['private/avd/profile-storage-state.json'] -or $storage.storageAccountId -cne $network.binding.storageAccountId -or $storage.shareId -cne $network.binding.shareId -or $network.storageOwner.owner -cne 'avd.profile-storage.cli' -or -not (Test-LeafProfileEqual $network.storageOwner.target $target)) { throw 'OriginalStorageOrNmeIntentChanged' }
    $inputs = [ordered]@{}; $sources = [ordered]@{}
    foreach ($relative in @($inputPaths + $priorInputs | Sort-Object -Unique)) { $inputs[$relative] = $Data.frozen[$relative] }
    foreach ($relative in $Data.sourcePaths) { $sources[$relative] = $Data.frozen[$relative] }
    Assert-LeafProfileProbeFrozenFiles $Data
    return @{ target = $target; selectors = $selectors; network = $network; inputs = $inputs; sources = $sources; networkPreviewSha256 = $networkHash }
}

function Invoke-LeafProfileProbeGraph {
    param($Context)
    $body = Get-LeafProfileProbeJson @{
        subscriptions = @($Context.target.subscriptionId)
        query = "Resources | where type =~ 'microsoft.compute/virtualmachines' | where name =~ '$($Context.selectors.TARGET_CONNECT_SCHEDULE_VM_NAME)' | project id, name, resourceGroup, location, computerName=tostring(properties.osProfile.computerName), powerState=tostring(properties.extended.instanceView.powerState.code), nicIds=properties.networkProfile.networkInterfaces | limit 2"
        options = @{ resultFormat = 'objectArray'; allowPartialScopes = $false }
    }
    $arguments = @('rest', '--method', 'post', '--url', 'https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01', '--subscription', $Context.target.subscriptionId, '--body', '@-', '--headers', 'Content-Type=application/json', '--output', 'json', '--only-show-errors')
    $command = Get-Command 'az' -CommandType Application -ErrorAction Stop | Select-Object -First 1
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.UseShellExecute = $false; $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $start.RedirectStandardError = $start.RedirectStandardInput = $true
    $start.StandardOutputEncoding = $start.StandardErrorEncoding = $start.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
    $start.Environment['AZURE_CORE_COLLECT_TELEMETRY'] = 'false'; $start.Environment['AZURE_CORE_ONLY_SHOW_ERRORS'] = 'true'
    $start.Environment['AZURE_CORE_NO_COLOR'] = 'true'; $start.Environment['AZURE_EXTENSION_USE_DYNAMIC_INSTALL'] = 'no'
    if ([IO.Path]::GetExtension($command.Source) -iin @('.cmd', '.bat')) {
        foreach ($argument in @($command.Source) + $arguments) { if ($argument -match '["%!^&|<>\r\n]') { throw 'NativeArgumentRejected' } }
        $start.FileName = $env:ComSpec
        $start.Arguments = '/d /s /c ""' + $command.Source + '" ' + (($arguments | ForEach-Object { '"' + $_ + '"' }) -join ' ') + '"'
    } else {
        $start.FileName = $command.Source
        foreach ($argument in $arguments) { $start.ArgumentList.Add($argument) }
    }
    $process = [Diagnostics.Process]::new(); $process.StartInfo = $start
    try {
        if (-not $process.Start()) { throw 'NativeStartFailed' }
        $stdout = $process.StandardOutput.ReadToEndAsync(); $stderr = $process.StandardError.ReadToEndAsync()
        $process.StandardInput.Write($body); $process.StandardInput.Close(); $process.WaitForExit()
        $text = $stdout.GetAwaiter().GetResult(); $null = $stderr.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0) { throw 'ProjectedVmReadFailed' }
        return ConvertFrom-Json -InputObject $text -AsHashtable -NoEnumerate -DateKind String
    } finally { $process.Dispose() }
}

function Read-LeafProfileProbeAz {
    param([string[]]$Arguments)
    $reply = Invoke-LeafProfileProcess 'az' ($Arguments + @('--output', 'json', '--only-show-errors'))
    if ($reply.exitCode -ne 0) { throw 'NativeMetadataReadFailed' }
    return ,(ConvertFrom-Json -InputObject $reply.stdout -AsHashtable -NoEnumerate -DateKind String)
}

function Assert-LeafProfileProbeBinding {
    param($Context)
    $target = $Context.target; $binding = $Context.network.binding
    foreach ($field in @('tenantId', 'subscriptionId')) { $parsed = [guid]::Empty; if (-not [guid]::TryParse([string]$target[$field], [ref]$parsed) -or $parsed -eq [guid]::Empty) { throw 'TargetIdentityRejected' } }
    $prefix = '/subscriptions/' + $target.subscriptionId + '/resourceGroups/'
    $networkPattern = '^' + [regex]::Escape($prefix) + '[A-Za-z0-9_.-]+/providers/Microsoft.Network/'
    if ($binding.location -cne 'swedencentral' -or [string]$binding.storageAccountName -cnotmatch '^stavdprofilesswc[0-9]{1,3}$' -or [string]$binding.workloadNetworkId -inotmatch ($networkPattern + 'virtualNetworks/[A-Za-z0-9_.-]+$') -or $binding.subnetId -cne ($binding.workloadNetworkId + '/subnets/snet-avd') -or [string]$binding.nicId -inotmatch ($networkPattern + 'networkInterfaces/[A-Za-z0-9_.-]+$') -or [string]$binding.endpointId -inotmatch ($networkPattern + 'privateEndpoints/[A-Za-z0-9_.-]+$') -or [string]$binding.storageAccountId -cnotmatch ('^' + [regex]::Escape($prefix) + '[A-Za-z0-9_.-]+/providers/Microsoft.Storage/storageAccounts/' + $binding.storageAccountName + '$') -or $binding.shareId -cne ($binding.storageAccountId + '/fileServices/default/shares/profiles') -or [string]$binding.fileDnsZoneId -cnotmatch ($networkPattern + 'privateDnsZones/privatelink\.file\.core\.windows\.net$') -or $binding.recordId -cne ($binding.fileDnsZoneId + '/A/' + $binding.storageAccountName) -or [string]$binding.linkId -inotmatch ('^' + [regex]::Escape($binding.fileDnsZoneId) + '/virtualNetworkLinks/[A-Za-z0-9_.-]+$')) { throw 'PrivateFileBindingRejected' }
}

function Get-LeafProfileProbeCandidate {
    param($Context, $Model)
    Assert-LeafProfileProbeBinding $Context
    $target = $Context.target; $binding = $Context.network.binding; $current = $Model.current
    if ($current.id -ine $target.subscriptionId -or $current.tenantId -ine $target.tenantId -or $current.environmentName -cne 'AzureCloud' -or $current.state -cne 'Enabled') { throw 'ActiveCliTargetMismatch' }
    $prefix = '/subscriptions/' + $target.subscriptionId + '/resourceGroups/'
    $networkPattern = '^' + [regex]::Escape($prefix) + '[A-Za-z0-9_.-]+/providers/Microsoft.Network/'
    $graph = $Model.graph
    if ($graph.data -isnot [array] -or $graph.data.Count -ne 1 -or $graph.totalRecords -ne 1 -or $graph.count -ne 1 -or $graph.resultTruncated -isnot [string] -or $graph.resultTruncated -cne 'false' -or $graph['$skipToken'] -or $graph.skipToken -or $graph.nextLink) { throw 'CompleteSingleVmProjectionRequired' }
    $member = $graph.data[0]
    if ($member.name -cne $Context.selectors.TARGET_CONNECT_SCHEDULE_VM_NAME -or [string]$member.resourceGroup -cnotmatch '^[A-Za-z0-9_.-]{1,90}$' -or $member.id -ine ($prefix + $member.resourceGroup + '/providers/Microsoft.Compute/virtualMachines/' + $member.name) -or $member.location -cne 'swedencentral' -or $member.powerState -ine 'PowerState/running' -or [string]$member.computerName -cnotmatch '^(?=.{1,15}$)(?![0-9]+$)[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$' -or $member.nicIds -isnot [array] -or $member.nicIds.Count -ne 1 -or [string]$member.nicIds[0].id -inotmatch ($networkPattern + 'networkInterfaces/[A-Za-z0-9_.-]+$')) { throw 'ExistingRunningConnectMemberRequired' }
    $client = $Model.clientNic; $file = $Model.fileNic
    foreach ($nic in @($client, $file)) { if ($nic.type -ine 'Microsoft.Network/networkInterfaces' -or $nic.location -cne 'swedencentral' -or $nic.provisioningState -cne 'Succeeded' -or $nic.ipConfigurations -isnot [array] -or -not $nic.ipConfigurations.Count) { throw 'NativeNicMetadataRejected' } }
    if ($client.id -ine $member.nicIds[0].id -or $client.virtualMachine.id -ine $member.id -or $client.privateEndpoint) { throw 'ExactMemberNicRequired' }
    foreach ($configuration in $client.ipConfigurations) {
        if ($configuration.publicIPAddress -or [string]$configuration.subnet.id -inotmatch ('^' + [regex]::Escape($binding.workloadNetworkId + '/subnets/') + '[A-Za-z0-9_.-]+$')) { throw 'PrivateWorkloadMemberNicRequired' }
    }
    if ($file.id -ine $binding.nicId -or $file.privateEndpoint.id -ine $binding.endpointId -or $file.virtualMachine -or $file.ipConfigurations.Count -ne 1 -or $file.ipConfigurations[0].subnet.id -ine $binding.subnetId -or $file.ipConfigurations[0].publicIPAddress -or $file.ipConfigurations[0].privateIPAddressVersion -cne 'IPv4' -or -not (Test-LeafProfileGuestPrivateIpv4 ([string]$file.ipConfigurations[0].privateIPAddress))) { throw 'ExactPrivateFileNicRequired' }
    $endpoint = $Model.endpoint; $record = $Model.record; $account = $Model.account
    if ($endpoint.id -ine $binding.endpointId -or $endpoint.location -cne 'swedencentral' -or $endpoint.provisioningState -cne 'Succeeded' -or $endpoint.subnet.id -ine $binding.subnetId -or $endpoint.networkInterfaces -isnot [array] -or $endpoint.networkInterfaces.Count -ne 1 -or $endpoint.networkInterfaces[0].id -ine $binding.nicId -or @($endpoint.manualPrivateLinkServiceConnections).Count -or $endpoint.privateLinkServiceConnections -isnot [array] -or $endpoint.privateLinkServiceConnections.Count -ne 1) { throw 'CurrentFileEndpointRequired' }
    $connection = $endpoint.privateLinkServiceConnections[0]
    if ($connection.privateLinkServiceId -ine $binding.storageAccountId -or -not (Test-LeafProfileEqual $connection.groupIds @('file')) -or $connection.privateLinkServiceConnectionState.status -cne 'Approved' -or $record.id -ine $binding.recordId -or $record.aRecords -isnot [array] -or $record.aRecords.Count -ne 1 -or $record.aRecords[0].ipv4Address -cne $file.ipConfigurations[0].privateIPAddress -or $account.id -ine $binding.storageAccountId -or $account.publicNetworkAccess -cne 'Disabled' -or $account.allowSharedKeyAccess -isnot [bool] -or $account.allowSharedKeyAccess) { throw 'CurrentPrivateFileSecurityOrDnsRequired' }
    $metadata = [ordered]@{ nonce = ''; expectedComputerSha256 = Get-LeafProfileGuestHash $member.computerName; expectedDomainSha256 = Get-LeafProfileGuestHash $Context.selectors.TARGET_AD_DOMAIN_NAME; fileHostName = $binding.storageAccountName + '.file.core.windows.net'; expectedPrivateIpv4 = $file.ipConfigurations[0].privateIPAddress }
    $proof = [ordered]@{ target = $target; member = $member; clientNic = $client; fileNic = $file; endpoint = $endpoint; record = $record; account = $account; domainSha256 = $metadata.expectedDomainSha256 }
    return @{ vmId = $member.id; metadata = $metadata; sha256 = Get-LeafProfileProbeDigest $proof }
}

function Read-LeafProfileProbeCandidate {
    param($Context)
    Assert-LeafProfileProbeBinding $Context
    $binding = $Context.network.binding; $common = @('--subscription', $Context.target.subscriptionId)
    $current = Read-LeafProfileProbeAz @('account', 'show', '--query', '{id:id,tenantId:tenantId,environmentName:environmentName,state:state}')
    if ($current.id -ine $Context.target.subscriptionId -or $current.tenantId -ine $Context.target.tenantId -or $current.environmentName -cne 'AzureCloud' -or $current.state -cne 'Enabled') { throw 'ActiveCliTargetMismatch' }
    $graph = Invoke-LeafProfileProbeGraph $Context
    if ($graph.data -isnot [array] -or $graph.data.Count -ne 1 -or $graph.data[0].nicIds -isnot [array] -or $graph.data[0].nicIds.Count -ne 1 -or [string]$graph.data[0].nicIds[0].id -inotmatch ('^/subscriptions/' + [regex]::Escape($Context.target.subscriptionId) + '/resourceGroups/[A-Za-z0-9_.-]+/providers/Microsoft.Network/networkInterfaces/[A-Za-z0-9_.-]+$')) { throw 'ProjectedMemberNicRequired' }
    $model = @{
        current = $current; graph = $graph
        clientNic = Read-LeafProfileProbeAz (@('network', 'nic', 'show', '--ids', $graph.data[0].nicIds[0].id) + $common)
        fileNic = Read-LeafProfileProbeAz (@('network', 'nic', 'show', '--ids', $binding.nicId) + $common)
        endpoint = Read-LeafProfileProbeAz (@('network', 'private-endpoint', 'show', '--ids', $binding.endpointId) + $common)
        record = Read-LeafProfileProbeAz (@('network', 'private-dns', 'record-set', 'a', 'show', '--ids', $binding.recordId) + $common)
        account = Read-LeafProfileProbeAz (@('storage', 'account', 'show', '--ids', $binding.storageAccountId, '--query', '{id:id,publicNetworkAccess:publicNetworkAccess,allowSharedKeyAccess:allowSharedKeyAccess}') + $common)
    }
    Get-LeafProfileProbeCandidate $Context $model
}

function New-LeafProfileProbePlan {
    param($Context, $Candidate, [string]$Nonce)
    if ($Nonce -cnotmatch '^[a-f0-9]{32}$') { throw 'FreshDiagnosticNonceRequired' }
    return [ordered]@{ schemaVersion = 1; owner = 'avd.profile-network.probe'; nonce = $Nonce; sources = $Context.sources; inputs = $Context.inputs; networkPreviewSha256 = $Context.networkPreviewSha256; targetSha256 = Get-LeafProfileProbeDigest $Context.target; bindingSha256 = Get-LeafProfileProbeDigest $Context.network.binding; candidateSha256 = $Candidate.sha256; configurationMutationRequests = 0; guestProbeRequestLimit = 1; fullWorkloadAcceptance = $false }
}

function Assert-LeafProfileProbePlan {
    param($Plan, $Context, $Candidate, [string]$ExpectedHash, [string]$ActualHash)
    if ($ExpectedHash -cnotmatch '^[A-F0-9]{64}$' -or $ActualHash -cne $ExpectedHash -or -not (Test-LeafProfileEqual $Plan (New-LeafProfileProbePlan $Context $Candidate ([string]$Plan.nonce)))) { throw 'DiagnosticPreviewBindingChanged' }
}

function Read-LeafProfileProbeMarker {
    param($Reply, [string]$Nonce)
    if ($Reply -isnot [Collections.IDictionary] -or $Reply.value -isnot [array] -or $Reply.value.Count -lt 1 -or $Reply.value.Count -gt 2) { throw 'RunCommandEnvelopeRejected' }
    $stdout = @($Reply.value | Where-Object { $_.code -ceq 'ComponentStatus/StdOut/succeeded' })
    if ($stdout.Count -ne 1 -or @($Reply.value | Where-Object { $_.code -cnotin @('ComponentStatus/StdOut/succeeded', 'ComponentStatus/StdErr/succeeded') -or ($_.code -ceq 'ComponentStatus/StdErr/succeeded' -and -not [string]::IsNullOrWhiteSpace($_.message)) }).Count) { throw 'RunCommandStdOutRequired' }
    $text = [string]$stdout[0].message
    if ([Text.Encoding]::UTF8.GetByteCount($text) -gt 4096) { throw 'RunCommandOutputBudgetRejected' }
    $lines = @($text -split '\r?\n' | Where-Object { $_ -cne '' })
    $prefix = 'LEAFIT_PROFILE_NETWORK_PROBE='
    if ($lines.Count -ne 1 -or -not $lines[0].StartsWith($prefix, [StringComparison]::Ordinal) -or [Text.Encoding]::UTF8.GetByteCount($lines[0]) -gt 1800) { throw 'UniqueBoundedGuestMarkerRequired' }
    $json = $lines[0].Substring($prefix.Length)
    $result = ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -DateKind String
    Assert-LeafProfileProbeKeys $result @('nonce', 'status', 'stage', 'reason', 'errorType', 'dnsQuerySucceeded', 'dnsAddressCount', 'dnsMatchesExpectedPrivateEndpoint', 'tcp445Attempted', 'tcp445Reachable', 'exactMemberAndDomainVerified', 'port', 'guestConfigurationWrites', 'credentialsRetrieved', 'shareMounted', 'shareDataReadOrWritten', 'fullWorkloadAcceptance')
    if ((Get-LeafProfileProbeJson $result) -cne $json -or $result.nonce -cne $Nonce -or $Nonce -cnotmatch '^[a-f0-9]{32}$' -or $result.port -isnot [long] -or $result.port -ne 445 -or $result.guestConfigurationWrites -isnot [long] -or $result.guestConfigurationWrites -ne 0 -or $result.dnsAddressCount -isnot [long] -or $result.dnsAddressCount -lt 0 -or $result.dnsAddressCount -gt 4096) { throw 'GuestMarkerBindingRejected' }
    foreach ($field in @('dnsQuerySucceeded', 'dnsMatchesExpectedPrivateEndpoint', 'tcp445Attempted', 'tcp445Reachable', 'exactMemberAndDomainVerified', 'credentialsRetrieved', 'shareMounted', 'shareDataReadOrWritten', 'fullWorkloadAcceptance')) { if ($result[$field] -isnot [bool]) { throw 'GuestBooleanRequired' } }
    foreach ($field in @('credentialsRetrieved', 'shareMounted', 'shareDataReadOrWritten', 'fullWorkloadAcceptance')) { if ($result[$field]) { throw 'GuestScopeBoundaryRejected' } }
    $contracts = @{
        MetadataRejected = @('Metadata', 'InvalidMetadata', 'Validation', $false, $false, $false, $false, $false)
        MemberRejected = @('Member', 'MemberMismatch', 'NativeRead', $false, $false, $false, $false, $false)
        DnsFailed = @('DNS', 'QueryFailed', 'DnsQuery', $true, $false, $false, $false, $false)
        DnsMismatch = @('DNS', 'AddressMismatch', 'Validation', $true, $true, $false, $false, $false)
        TcpFailed = @('TCP', 'ConnectionFailed', 'Socket', $true, $true, $true, $true, $false)
        Verified = @('Complete', 'Passed', 'None', $true, $true, $true, $true, $true)
    }
    if ($result.status -cnotin @($contracts.Keys)) { throw 'GuestStatusRejected' }
    $contract = $contracts[$result.status]
    $actual = @($result.stage, $result.reason, $result.errorType, $result.exactMemberAndDomainVerified, $result.dnsQuerySucceeded, $result.dnsMatchesExpectedPrivateEndpoint, $result.tcp445Attempted, $result.tcp445Reachable)
    if (-not (Test-LeafProfileEqual $actual $contract) -or (-not $result.dnsQuerySucceeded -and $result.dnsAddressCount -ne 0) -or ($result.dnsMatchesExpectedPrivateEndpoint -and $result.dnsAddressCount -ne 1)) { throw 'ContradictoryGuestResultRejected' }
    return $result
}

function Get-LeafProfileProbeActionArguments {
    param($Context, $Candidate, [string]$Nonce, [string]$GuestPath)
    $Candidate.metadata.nonce = $Nonce
    $packet = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((Get-LeafProfileProbeJson $Candidate.metadata)))
    $null = Read-LeafProfileProbeMetadata $packet
    return @('vm', 'run-command', 'invoke', '--ids', $Candidate.vmId, '--subscription', $Context.target.subscriptionId, '--command-id', 'RunPowerShellScript', '--scripts', ('@' + $GuestPath), '--parameters', ('ProbeMetadataBase64=' + $packet), '--output', 'json', '--only-show-errors')
}

function Send-LeafProfileProbeAction {
    param([string[]]$Arguments)
    $reply = Invoke-LeafProfileProcess 'az' $Arguments
    if ($reply.exitCode -ne 0 -or [Text.Encoding]::UTF8.GetByteCount($reply.stdout) -gt 64KB) { throw 'GuestActionOutcomeUnknown' }
    return ConvertFrom-Json -InputObject $reply.stdout -AsHashtable -NoEnumerate -DateKind String
}

function Save-LeafProfileProbeDocument {
    param([string]$Kind, $Value, $Data)
    if ($Kind -cnotin @('Preview', 'State', 'Verification') -or ($Kind -cne 'State' -and $Data.expected[$Kind])) { throw 'DiagnosticReceiptAlreadyExists' }
    Assert-LeafProfileProbePrivatePaths $Data
    $json = Get-LeafProfileProbeJson $Value
    if (-not (Test-LeafProfileEqual $Value (ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -DateKind String))) { throw 'DiagnosticJournalDepthRejected' }
    $path = Join-Path $Data.root $Data.paths[$Kind]
    if ($Data.expected[$Kind]) {
        if ((Get-LeafProfileFileHash $path) -cne $Data.expected[$Kind]) { throw 'DiagnosticJournalChanged' }
    } else {
        $claim = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $claim.Flush($true) } finally { $claim.Dispose() }
    }
    Save-LeafCanaryHostJournal $Value $path
    $hash = Get-LeafProfileFileHash $path
    if ($hash -cne (Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($json)))) { throw 'DiagnosticJournalNotDurable' }
    $Data.expected[$Kind] = $hash
    return $hash
}

function Get-LeafProfileProbeOutput {
    param([string]$Mode, $Result, [int]$Requests = 0, [string]$Gate = 'Metadata')
    return [pscustomobject]@{ Succeeded = ($Mode -ceq 'Preview' -or ($null -ne $Result -and $Result.status -ceq 'Verified')); Mode = $Mode; Gate = $Gate; DefaultDnsMatchesPrivateEndpoint = ($null -ne $Result -and $Result.dnsMatchesExpectedPrivateEndpoint -eq $true); Tcp445Reachable = ($null -ne $Result -and $Result.tcp445Reachable -eq $true); GuestProbeRequests = $Requests; ConfigurationMutationRequests = 0; FullWorkloadAcceptance = $false; RetainedResult = ($Mode -ceq 'NoChange') }
}

function Invoke-LeafProfileProbeRun {
    param($Plan, [string]$PreviewHash, $State, $Verification, [string[]]$Arguments, $Data, $Runtime)
    if ($State) {
        Assert-LeafProfileProbeKeys $State @('schemaVersion', 'owner', 'nonce', 'previewSha256', 'phase', 'guestProbeRequests', 'verificationSha256')
        if ($State.schemaVersion -ne 1 -or $State.owner -cne $Plan.owner -or $State.nonce -cne $Plan.nonce -or $State.previewSha256 -cne $PreviewHash -or $State.phase -cne 'Complete' -or $State.guestProbeRequests -ne 1) { throw 'UnknownOrPendingAttemptMustNeverReplay' }
        Assert-LeafProfileProbeKeys $Verification @('schemaVersion', 'owner', 'nonce', 'previewSha256', 'bindings', 'result', 'nativeVMRunCommandCount', 'configurationMutationRequests', 'originalNetworkAndNmeRecordsPreserved', 'guestSourcePreserved', 'fullWorkloadAcceptance')
        if (-not $Verification -or $State.verificationSha256 -cne $Data.expected.Verification -or $Verification.previewSha256 -cne $PreviewHash -or $Verification.owner -cne $Plan.owner -or $Verification.nonce -cne $Plan.nonce -or $Verification.nativeVMRunCommandCount -ne 1 -or $Verification.configurationMutationRequests -ne 0 -or -not (Test-LeafProfileEqual $Verification.bindings $Plan)) { throw 'RetainedDiagnosticReceiptRejected' }
        if ($Verification.schemaVersion -ne 1 -or $Verification.originalNetworkAndNmeRecordsPreserved -isnot [bool] -or -not $Verification.originalNetworkAndNmeRecordsPreserved -or $Verification.guestSourcePreserved -isnot [bool] -or -not $Verification.guestSourcePreserved -or $Verification.fullWorkloadAcceptance -isnot [bool] -or $Verification.fullWorkloadAcceptance) { throw 'RetainedDiagnosticScopeRejected' }
        $result = Read-LeafProfileProbeMarker @{ value = @(@{ code = 'ComponentStatus/StdOut/succeeded'; message = 'LEAFIT_PROFILE_NETWORK_PROBE=' + (Get-LeafProfileProbeJson $Verification.result) }) } $Plan.nonce
        return Get-LeafProfileProbeOutput 'NoChange' $result 0 $(if ($result.status -ceq 'Verified') { 'None' } else { $result.stage })
    }
    if ($Verification -or $Data.expected.Verification) { throw 'OrphanDiagnosticReceiptMustNotReplay' }
    Assert-LeafProfileProbeFrozenFiles $Data
    $state = [ordered]@{ schemaVersion = 1; owner = $Plan.owner; nonce = $Plan.nonce; previewSha256 = $PreviewHash; phase = 'SubmissionPending'; guestProbeRequests = 0; verificationSha256 = '' }
    $Runtime.Gate = 'Transport'
    $null = Save-LeafProfileProbeDocument 'State' $state $Data
    try {
        Assert-LeafProfileProbeFrozenFiles $Data
        $Runtime.GuestProbeRequests++
        $reply = Send-LeafProfileProbeAction $Arguments
        $result = Read-LeafProfileProbeMarker $reply $Plan.nonce
        Assert-LeafProfileProbeFrozenFiles $Data
        $verification = [ordered]@{ schemaVersion = 1; owner = $Plan.owner; nonce = $Plan.nonce; previewSha256 = $PreviewHash; bindings = $Plan; result = $result; nativeVMRunCommandCount = 1; configurationMutationRequests = 0; originalNetworkAndNmeRecordsPreserved = $true; guestSourcePreserved = $true; fullWorkloadAcceptance = $false }
        $state.verificationSha256 = Save-LeafProfileProbeDocument 'Verification' $verification $Data
        $state.phase = 'Complete'; $state.guestProbeRequests = 1
        $null = Save-LeafProfileProbeDocument 'State' $state $Data
        return Get-LeafProfileProbeOutput $(if ($result.status -ceq 'Verified') { 'Verified' } else { 'Stopped' }) $result $Runtime.GuestProbeRequests $(if ($result.status -ceq 'Verified') { 'None' } else { $result.stage })
    } catch {
        $state.phase = 'Unknown'; $state.guestProbeRequests = $Runtime.GuestProbeRequests
        $null = Save-LeafProfileProbeDocument 'State' $state $Data
        throw 'DiagnosticAttemptUnknownMustNeverReplay'
    }
}

function Test-LeafProfileProbeOffline {
    $checks = 0
    if ($null -eq [IO.FileStream].GetConstructor([type[]]@([string], [IO.FileMode], [IO.FileAccess], [IO.FileShare], [int], [IO.FileOptions]))) { throw 'ExclusiveDiagnosticLockConstructorUnavailable' }
    $checks++
    $target = @{ tenantId = '00000000-0000-0000-0000-000000000001'; subscriptionId = '00000000-0000-0000-0000-000000000002' }
    $group = '/subscriptions/' + $target.subscriptionId + '/resourceGroups/rg-synthetic'
    $binding = @{ location = 'swedencentral'; storageAccountName = 'stavdprofilesswc999'; storageAccountId = $group + '/providers/Microsoft.Storage/storageAccounts/stavdprofilesswc999'; workloadNetworkId = $group + '/providers/Microsoft.Network/virtualNetworks/vnet-synthetic'; nicId = $group + '/providers/Microsoft.Network/networkInterfaces/nic-file'; endpointId = $group + '/providers/Microsoft.Network/privateEndpoints/pep-file'; fileDnsZoneId = $group + '/providers/Microsoft.Network/privateDnsZones/privatelink.file.core.windows.net' }
    $binding.subnetId = $binding.workloadNetworkId + '/subnets/snet-avd'; $binding.shareId = $binding.storageAccountId + '/fileServices/default/shares/profiles'; $binding.recordId = $binding.fileDnsZoneId + '/A/' + $binding.storageAccountName; $binding.linkId = $binding.fileDnsZoneId + '/virtualNetworkLinks/link-synthetic'
    $context = @{ target = $target; selectors = @{ TARGET_CONNECT_SCHEDULE_VM_NAME = 'vm-synthetic'; TARGET_AD_DOMAIN_NAME = 'example.invalid' }; network = @{ binding = $binding }; sources = @{ synthetic = ('A' * 64) }; inputs = @{ synthetic = ('B' * 64) }; networkPreviewSha256 = ('C' * 64) }
    $vmId = $group + '/providers/Microsoft.Compute/virtualMachines/vm-synthetic'; $nicId = $group + '/providers/Microsoft.Network/networkInterfaces/nic-member'
    $model = @{
        current = @{ id = $target.subscriptionId; tenantId = $target.tenantId; environmentName = 'AzureCloud'; state = 'Enabled' }
        graph = @{ data = @(@{ id = $vmId; name = 'vm-synthetic'; resourceGroup = 'rg-synthetic'; location = 'swedencentral'; computerName = 'SYNTHETIC'; powerState = 'PowerState/running'; nicIds = @(@{ id = $nicId }) }); count = 1; totalRecords = 1; resultTruncated = 'false' }
        clientNic = @{ id = $nicId; type = 'Microsoft.Network/networkInterfaces'; location = 'swedencentral'; provisioningState = 'Succeeded'; virtualMachine = @{ id = $vmId }; ipConfigurations = @(@{ subnet = @{ id = $binding.workloadNetworkId + '/subnets/snet-member' } }) }
        fileNic = @{ id = $binding.nicId; type = 'Microsoft.Network/networkInterfaces'; location = 'swedencentral'; provisioningState = 'Succeeded'; privateEndpoint = @{ id = $binding.endpointId }; ipConfigurations = @(@{ subnet = @{ id = $binding.subnetId }; privateIPAddressVersion = 'IPv4'; privateIPAddress = '10.0.0.8' }) }
        endpoint = @{ id = $binding.endpointId; location = 'swedencentral'; provisioningState = 'Succeeded'; subnet = @{ id = $binding.subnetId }; networkInterfaces = @(@{ id = $binding.nicId }); manualPrivateLinkServiceConnections = @(); privateLinkServiceConnections = @(@{ privateLinkServiceId = $binding.storageAccountId; groupIds = @('file'); privateLinkServiceConnectionState = @{ status = 'Approved' } }) }
        record = @{ id = $binding.recordId; aRecords = @(@{ ipv4Address = '10.0.0.8' }) }; account = @{ id = $binding.storageAccountId; publicNetworkAccess = 'Disabled'; allowSharedKeyAccess = $false }
    }
    $candidate = Get-LeafProfileProbeCandidate $context $model; $checks++
    foreach ($case in @('WrongTarget', 'Stopped', 'WrongRegion', 'MultipleVms', 'Truncated', 'BooleanTruncated', 'Paging', 'TwoNics', 'WrongMemberNic', 'PublicClient', 'WrongVnet', 'WrongEndpoint', 'PublicFile', 'WrongSubnet', 'DnsMismatch', 'SharedKey', 'PublicStorage', 'WrongService')) {
        $bad = ConvertFrom-Json -InputObject (Get-LeafProfileProbeJson $model) -AsHashtable -NoEnumerate
        switch ($case) {
            WrongTarget { $bad.current.id = $target.tenantId }
            Stopped { $bad.graph.data[0].powerState = 'PowerState/deallocated' }
            WrongRegion { $bad.graph.data[0].location = 'different' }
            MultipleVms { $bad.graph.data += $bad.graph.data[0]; $bad.graph.count = 2; $bad.graph.totalRecords = 2 }
            Truncated { $bad.graph.resultTruncated = 'true' }
            BooleanTruncated { $bad.graph.resultTruncated = $false }
            Paging { $bad.graph['$skipToken'] = 'synthetic' }
            TwoNics { $bad.graph.data[0].nicIds += $bad.graph.data[0].nicIds[0] }
            WrongMemberNic { $bad.clientNic.virtualMachine.id += '-other' }
            PublicClient { $bad.clientNic.ipConfigurations[0].publicIPAddress = @{ id = 'synthetic' } }
            WrongVnet { $bad.clientNic.ipConfigurations[0].subnet.id = 'different' }
            WrongEndpoint { $bad.fileNic.privateEndpoint.id += '-other' }
            PublicFile { $bad.fileNic.ipConfigurations[0].privateIPAddress = '203.0.113.8' }
            WrongSubnet { $bad.fileNic.ipConfigurations[0].subnet.id += '-other' }
            DnsMismatch { $bad.record.aRecords[0].ipv4Address = '10.0.0.9' }
            SharedKey { $bad.account.allowSharedKeyAccess = $true }
            PublicStorage { $bad.account.publicNetworkAccess = 'Enabled' }
            WrongService { $bad.endpoint.privateLinkServiceConnections[0].groupIds = @('blob') }
        }
        $rejected = $false
        try { $null = Get-LeafProfileProbeCandidate $context $bad } catch { $rejected = $true }
        if (-not $rejected) { throw 'SyntheticNativeBindingGuardFailed' }; $checks++
    }
    $selectorText = "TARGET_CONNECT_SCHEDULE_VM_NAME=vm-synthetic`nTARGET_AD_DOMAIN_NAME=example.invalid"
    $null = Read-LeafProfileProbeSelectors $selectorText; $checks++
    foreach ($invalid in @(($selectorText + "`nTARGET_AD_DOMAIN_NAME=example.invalid"), ($selectorText -replace 'vm-synthetic', "unsafe'name"), 'TARGET_AD_DOMAIN_NAME=example.invalid')) {
        $rejected = $false; try { $null = Read-LeafProfileProbeSelectors $invalid } catch { $rejected = $true }
        if (-not $rejected) { throw 'SyntheticSelectorGuardFailed' }; $checks++
    }
    $nonce = 'a' * 32; $plan = New-LeafProfileProbePlan $context $candidate $nonce; $previewHash = Get-LeafProfileProbeDigest $plan
    $null = Assert-LeafProfileProbePlan $plan $context $candidate $previewHash $previewHash; $checks++
    foreach ($case in @('Source', 'Input', 'Candidate', 'Bytes')) {
        $changed = ConvertFrom-Json -InputObject (Get-LeafProfileProbeJson $plan) -AsHashtable -NoEnumerate
        $actualHash = $previewHash
        switch ($case) {
            Source { $changed.sources.synthetic = 'D' * 64 }
            Input { $changed.inputs.synthetic = 'D' * 64 }
            Candidate { $changed.candidateSha256 = 'D' * 64 }
            Bytes { $actualHash = 'D' * 64 }
        }
        $rejected = $false; try { $null = Assert-LeafProfileProbePlan $changed $context $candidate $previewHash $actualHash } catch { $rejected = $true }
        if (-not $rejected) { throw 'SyntheticPreviewDigestGuardFailed' }; $checks++
    }
    $arguments = @(Get-LeafProfileProbeActionArguments $context $candidate $nonce 'C:\synthetic\Test-ProfileNetworkGuest.ps1')
    if ($arguments.Count -ne 16 -or $arguments[1] -cne 'run-command' -or $arguments[2] -cne 'invoke' -or $arguments[10] -cne '@C:\synthetic\Test-ProfileNetworkGuest.ps1' -or $arguments[12] -cnotmatch '^ProbeMetadataBase64=' -or @($arguments | Where-Object { $_ -ceq '--scripts' }).Count -ne 1) { throw 'SyntheticActionArgumentShapeFailed' }; $checks++
    $result = [ordered]@{ nonce = $nonce; status = 'Verified'; stage = 'Complete'; reason = 'Passed'; errorType = 'None'; dnsQuerySucceeded = $true; dnsAddressCount = 1; dnsMatchesExpectedPrivateEndpoint = $true; tcp445Attempted = $true; tcp445Reachable = $true; exactMemberAndDomainVerified = $true; port = 445; guestConfigurationWrites = 0; credentialsRetrieved = $false; shareMounted = $false; shareDataReadOrWritten = $false; fullWorkloadAcceptance = $false }
    $marker = 'LEAFIT_PROFILE_NETWORK_PROBE=' + (Get-LeafProfileProbeJson $result)
    $reply = @{ value = @(@{ code = 'ComponentStatus/StdOut/succeeded'; message = $marker }, @{ code = 'ComponentStatus/StdErr/succeeded'; message = '' }) }
    $null = Read-LeafProfileProbeMarker $reply $nonce; $checks++
    foreach ($case in @('Nonce', 'TwoMarkers', 'StdErrOnly', 'Large', 'ExtraField', 'Contradiction', 'WrongType', 'PlatformFailure')) {
        $bad = ConvertFrom-Json -InputObject (Get-LeafProfileProbeJson $reply) -AsHashtable -NoEnumerate
        $changed = ConvertFrom-Json -InputObject (Get-LeafProfileProbeJson $result) -AsHashtable -NoEnumerate
        switch ($case) {
            Nonce { $changed.nonce = 'b' * 32 }
            TwoMarkers { $bad.value[0].message = $marker + "`n" + $marker }
            StdErrOnly { $bad.value = @(@{ code = 'ComponentStatus/StdErr/succeeded'; message = $marker }) }
            Large { $bad.value[0].message = $marker + ('x' * 1801) }
            ExtraField { $changed.privateValue = 'synthetic' }
            Contradiction { $changed.tcp445Attempted = $false }
            WrongType { $changed.guestConfigurationWrites = '0' }
            PlatformFailure { $bad.value[0].code = 'ComponentStatus/StdOut/failed' }
        }
        if ($case -cin @('Nonce', 'ExtraField', 'Contradiction', 'WrongType')) { $bad.value[0].message = 'LEAFIT_PROFILE_NETWORK_PROBE=' + (Get-LeafProfileProbeJson $changed) }
        $rejected = $false; try { $null = Read-LeafProfileProbeMarker $bad $nonce } catch { $rejected = $true }
        if (-not $rejected) { throw 'SyntheticGuestMarkerGuardFailed' }; $checks++
    }
    foreach ($case in @('MetadataRejected', 'MemberRejected', 'DnsFailed', 'DnsMismatch', 'TcpFailed')) {
        $negative = ConvertFrom-Json -InputObject (Get-LeafProfileProbeJson $result) -AsHashtable -NoEnumerate
        $negative.status = $case; $negative.tcp445Reachable = $false
        $negative.exactMemberAndDomainVerified = $case -cin @('DnsFailed', 'DnsMismatch', 'TcpFailed')
        $negative.dnsQuerySucceeded = $case -cin @('DnsMismatch', 'TcpFailed')
        $negative.dnsMatchesExpectedPrivateEndpoint = $case -ceq 'TcpFailed'; $negative.tcp445Attempted = $case -ceq 'TcpFailed'
        $negative.dnsAddressCount = if ($case -ceq 'TcpFailed') { 1 } elseif ($case -ceq 'DnsMismatch') { 2 } else { 0 }
        switch ($case) {
            MetadataRejected { $negative.stage = 'Metadata'; $negative.reason = 'InvalidMetadata'; $negative.errorType = 'Validation' }
            MemberRejected { $negative.stage = 'Member'; $negative.reason = 'MemberMismatch'; $negative.errorType = 'NativeRead' }
            DnsFailed { $negative.stage = 'DNS'; $negative.reason = 'QueryFailed'; $negative.errorType = 'DnsQuery' }
            DnsMismatch { $negative.stage = 'DNS'; $negative.reason = 'AddressMismatch'; $negative.errorType = 'Validation' }
            TcpFailed { $negative.stage = 'TCP'; $negative.reason = 'ConnectionFailed'; $negative.errorType = 'Socket' }
        }
        $negativeReply = @{ value = @(@{ code = 'ComponentStatus/StdOut/succeeded'; message = 'LEAFIT_PROFILE_NETWORK_PROBE=' + (Get-LeafProfileProbeJson $negative) }) }
        $parsed = Read-LeafProfileProbeMarker $negativeReply $nonce
        $output = Get-LeafProfileProbeOutput 'Stopped' $parsed 1 $parsed.stage
        if ($output.Succeeded -or $output.Tcp445Reachable -or $parsed.status -cne $case) { throw 'SyntheticNegativeProjectionFailed' }; $checks++
    }
    $fixture = @{ events = [Collections.Generic.List[string]]::new(); state = $null; verification = $null; transportFailure = $false; journalFailure = $false; nativeCalls = 0; reply = $reply }
    $data = @{ expected = @{} }
    function Assert-LeafProfileProbeFrozenFiles { param($Data) $fixture.events.Add('Check') }
    function Save-LeafProfileProbeDocument {
        param([string]$Kind, $Value, $Data)
        if ($fixture.journalFailure) { throw 'SyntheticIntentWriteFailure' }
        $fixture.events.Add($Kind + ':' + [string]$Value.phase)
        $copy = ConvertFrom-Json -InputObject (Get-LeafProfileProbeJson $Value) -AsHashtable -NoEnumerate
        if ($Kind -ceq 'State') { $fixture.state = $copy } else { $fixture.verification = $copy }
        $hash = Get-LeafProfileProbeDigest $copy; $Data.expected[$Kind] = $hash; return $hash
    }
    function Send-LeafProfileProbeAction {
        param([string[]]$Arguments)
        if (-not $fixture.state -or $fixture.state.phase -cne 'SubmissionPending' -or $fixture.events[$fixture.events.Count - 2] -cne 'State:SubmissionPending') { throw 'SyntheticWriteAheadRequired' }
        $fixture.events.Add('Action')
        if ($fixture.transportFailure) { throw 'SyntheticTransportFailure' }
        return $fixture.reply
    }
    function Invoke-LeafProfileProcess { param([string]$Program, [string[]]$Arguments) $fixture.nativeCalls++; throw 'CheckOnlyNativeCallForbidden' }
    $testRuntime = @{ Gate = 'Metadata'; GuestProbeRequests = 0 }
    $output = Invoke-LeafProfileProbeRun $plan $previewHash $null $null $arguments $data $testRuntime
    if (-not $output.Succeeded -or $output.GuestProbeRequests -ne 1 -or $fixture.state.phase -cne 'Complete' -or @($fixture.events | Where-Object { $_ -ceq 'Action' }).Count -ne 1) { throw 'SyntheticOneShotFailed' }; $checks++
    $testRuntime.GuestProbeRequests = 0
    $output = Invoke-LeafProfileProbeRun $plan $previewHash $fixture.state $fixture.verification $arguments $data $testRuntime
    if ($output.Mode -cne 'NoChange' -or -not $output.RetainedResult -or $output.GuestProbeRequests -or @($fixture.events | Where-Object { $_ -ceq 'Action' }).Count -ne 1) { throw 'SyntheticNoChangeFailed' }; $checks++
    foreach ($phase in @('SubmissionPending', 'Unknown')) {
        $fixture.state.phase = $phase; $rejected = $false
        try { $null = Invoke-LeafProfileProbeRun $plan $previewHash $fixture.state $fixture.verification $arguments $data $testRuntime } catch { $rejected = $true }
        if (-not $rejected -or @($fixture.events | Where-Object { $_ -ceq 'Action' }).Count -ne 1) { throw 'SyntheticReplayGuardFailed' }; $checks++
    }
    $fixture.state = $null; $fixture.verification = $null; $fixture.events.Clear(); $data.expected.Clear(); $fixture.transportFailure = $true
    $testRuntime.GuestProbeRequests = 0; $rejected = $false
    try { $null = Invoke-LeafProfileProbeRun $plan $previewHash $null $null $arguments $data $testRuntime } catch { $rejected = $true }
    if (-not $rejected -or $fixture.state.phase -cne 'Unknown' -or $testRuntime.GuestProbeRequests -ne 1 -or $fixture.nativeCalls) { throw 'SyntheticUnknownGuardFailed' }; $checks++
    $fixture.state = $null; $fixture.verification = $null; $fixture.events.Clear(); $data.expected.Clear()
    $fixture.transportFailure = $false; $fixture.journalFailure = $true; $testRuntime.GuestProbeRequests = 0; $rejected = $false
    try { $null = Invoke-LeafProfileProbeRun $plan $previewHash $null $null $arguments $data $testRuntime } catch { $rejected = $true }
    if (-not $rejected -or $testRuntime.GuestProbeRequests -or $fixture.state -or @($fixture.events | Where-Object { $_ -ceq 'Action' }).Count) { throw 'SyntheticMissingIntentGuardFailed' }; $checks++
    $fixture.journalFailure = $false; $fixture.reply = $negativeReply
    $output = Invoke-LeafProfileProbeRun $plan $previewHash $null $null $arguments $data $testRuntime
    if ($output.Succeeded -or $output.Mode -cne 'Stopped' -or $output.Gate -cne 'TCP' -or $output.GuestProbeRequests -ne 1 -or $fixture.state.phase -cne 'Complete') { throw 'SyntheticNegativeCompletionFailed' }; $checks++
    $testRuntime.GuestProbeRequests = 0
    $output = Invoke-LeafProfileProbeRun $plan $previewHash $fixture.state $fixture.verification $arguments $data $testRuntime
    if ($output.Succeeded -or $output.Mode -cne 'NoChange' -or $output.GuestProbeRequests -or @($fixture.events | Where-Object { $_ -ceq 'Action' }).Count -ne 1 -or $fixture.nativeCalls) { throw 'SyntheticNegativeReplayGuardFailed' }; $checks++
    return [pscustomobject]@{ OfflineChecksPassed = $true; Checks = $checks; NativeCalls = $fixture.nativeCalls; PrivateInputsRead = $false; ActualGuestProbeRequests = 0; ConfigurationMutationRequests = 0 }
}

$data = $null; $lock = $null
try {
    if ($Run -and $CheckOnly) { throw 'ExclusiveDiagnosticModesRequired' }
    $imports = @(
        @{ path = 'avd/Deploy-ProfileStorage.ps1'; names = @('Invoke-LeafProfileProcess', 'Read-LeafProfileTarget', 'Get-LeafProfileHash', 'Get-LeafProfileFileHash', 'Test-LeafProfileEqual') },
        @{ path = 'identity/Target.ps1'; names = @('Read-LeafTargetSettings', 'Read-LeafPrivateTarget') },
        @{ path = 'identity/Deploy-PilotCounterpart.ps1'; names = @('Save-LeafCanaryHostJournal') },
        @{ path = 'avd/Test-ProfileNetworkGuest.ps1'; names = @('Get-LeafProfileGuestHash', 'Test-LeafProfileGuestPrivateIpv4', 'Read-LeafProfileProbeMetadata') }
    )
    foreach ($import in $imports) { . ([scriptblock]::Create(((Get-LeafProfileProbeFunctions (Join-Path $root $import.path) $import.names) -join "`n"))) }
    if ($CheckOnly) { Test-LeafProfileProbeOffline; return }
    $data = @{
        root = $root; frozen = [ordered]@{}; handles = [Collections.Generic.List[IO.FileStream]]::new(); expected = @{}
        paths = @{ Preview = 'private/avd/profile-network-probe-preview.json'; State = 'private/avd/profile-network-probe-state.json'; Verification = 'private/avd/profile-network-probe-verification.json'; Lock = 'private/avd/profile-network-probe.lock' }
        sourcePaths = @('avd/Test-ProfileNetwork.ps1', 'avd/Test-ProfileNetworkGuest.ps1', 'avd/Deploy-ProfileNetwork.ps1', 'avd/profile-network.bicep', 'avd/profile-dns-link.bicep', 'avd/Deploy-ProfileStorage.ps1', 'avd/profile-storage.json', 'identity/Target.ps1', 'identity/Deploy-PilotCounterpart.ps1', 'nme/Deploy-TaskAutomationBlobNetwork.ps1', 'nme/Deploy-DesktopImages.ps1', 'nme/desktop-images.json')
    }
    Assert-LeafProfileProbePrivatePaths $data
    $lock = [IO.FileStream]::new((Join-Path $root $data.paths.Lock), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
    foreach ($kind in @('Preview', 'State', 'Verification')) {
        $path = Join-Path $root $data.paths[$kind]
        if ([IO.File]::Exists($path)) { $data.expected[$kind] = Get-LeafProfileFileHash $path }
    }
    if ($data.expected.Preview) {
        Add-LeafProfileProbeFrozenFile $data $data.paths.Preview
        if ($data.frozen[$data.paths.Preview] -cne $data.expected.Preview) { throw 'DiagnosticPreviewChangedDuringRead' }
    }
    $state = $null; $verification = $null
    if ($data.expected.State) {
        Add-LeafProfileProbeFrozenFile $data $data.paths.State
        if ($data.frozen[$data.paths.State] -cne $data.expected.State) { throw 'DiagnosticStateChangedDuringRead' }
        $state = Read-LeafProfileProbeDocument (Join-Path $root $data.paths.State)
        if ($state.owner -cne 'avd.profile-network.probe' -or $state.phase -cne 'Complete') { $runtime.Gate = 'Transport'; throw 'UnknownOrPendingAttemptMustNeverReplay' }
    }
    if ($data.expected.Verification -and -not $state) { $runtime.Gate = 'Transport'; throw 'OrphanDiagnosticReceiptMustNotReplay' }
    if (($state -or $data.expected.Verification) -and -not $data.expected.Preview) { $runtime.Gate = 'Transport'; throw 'OriginalDiagnosticPreviewRequired' }
    foreach ($relative in $data.sourcePaths) { Add-LeafProfileProbeFrozenFile $data $relative }
    $context = Read-LeafProfileProbeContext $data
    $runtime.Gate = 'Member'
    $candidate = Read-LeafProfileProbeCandidate $context
    $runtime.Gate = 'Member'
    if ($data.expected.Preview) {
        $plan = Read-LeafProfileProbeDocument (Join-Path $root $data.paths.Preview)
        Assert-LeafProfileProbePlan $plan $context $candidate $data.expected.Preview $data.frozen[$data.paths.Preview]
    } else {
        if ($Run) { throw 'RecordedDiagnosticPreviewRequired' }
        $plan = New-LeafProfileProbePlan $context $candidate ([guid]::NewGuid().ToString('N'))
        $null = Save-LeafProfileProbeDocument 'Preview' $plan $data
    }
    Assert-LeafProfileProbeFrozenFiles $data
    if (-not $Run -and -not $state) { Get-LeafProfileProbeOutput 'Preview' $null 0 'ReadyForRun'; return }
    if ($data.expected.Verification) {
        Add-LeafProfileProbeFrozenFile $data $data.paths.Verification
        if ($data.frozen[$data.paths.Verification] -cne $data.expected.Verification) { throw 'DiagnosticVerificationChangedDuringRead' }
        $verification = Read-LeafProfileProbeDocument (Join-Path $root $data.paths.Verification)
    }
    $arguments = @(Get-LeafProfileProbeActionArguments $context $candidate $plan.nonce (Join-Path $root 'avd/Test-ProfileNetworkGuest.ps1'))
    Invoke-LeafProfileProbeRun $plan $data.expected.Preview $state $verification $arguments $data $runtime
} catch {
    if ($CheckOnly) { throw }
    Get-LeafProfileProbeOutput 'Stopped' $null $runtime.GuestProbeRequests $runtime.Gate
} finally {
    if ($data) { foreach ($handle in $data.handles) { $handle.Dispose() } }
    if ($lock) { $lock.Dispose() }
}