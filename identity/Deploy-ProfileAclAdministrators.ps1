#requires -Version 7.6
[CmdletBinding(PositionalBinding = $false)]
param(
    [ValidateSet('Preview', 'Apply', 'Verify', 'Role', 'CheckOnly')][string]$Mode = 'Preview',
    [switch]$OperatorApproved,
    [string]$PreviewSha256,
    [switch]$MemberSchemaRecovery,
    [switch]$ScopeSelectionRecovery
)

$ErrorActionPreference = $WarningPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $InformationPreference = 'SilentlyContinue'
$root = Split-Path $PSScriptRoot -Parent
$runtime = @{ gate = 'PublicSource'; guestRequests = 0; syncRequests = 0; directoryWrites = 0; roleRequests = 0; roleAssignmentsMade = 0; metadataReads = 0 }
$loaded = [ordered]@{}
$snapshotFields = @('originalGroupOwned', 'groupOuOwned', 'groupOuProtected', 'administratorEnabled', 'administratorDomainSidMatches', 'administratorHasDomainAdminMembership', 'pilotMembersUnchanged', 'administratorGuidSha256', 'administratorSidSha256', 'groupOuGuidSha256', 'groupOuDnSha256', 'pilotGroupGuidSha256', 'pilotGroupSidSha256', 'collisionCount')
$paths = @{}
foreach ($suffix in @('preview', 'plan', 'state', 'apply-intent', 'verify-intent', 'result', 'verification', 'role-state', 'role-verification', 'sync-intent', 'sync-proof')) { $paths[$suffix] = 'private/avd/profile-administrator-native-' + $suffix + '.json' }
$paths.lock = 'private/avd/profile-administrator-native.lock'
if ($MemberSchemaRecovery) { foreach ($key in @($paths.Keys)) { $paths[$key] = $paths[$key].Replace('profile-administrator-native', 'profile-administrator-member-adapter') } }
if ($ScopeSelectionRecovery -and -not $MemberSchemaRecovery) { throw 'ScopeSelectionRecoveryRequiresMemberSchemaRecovery' }
if ($ScopeSelectionRecovery) { foreach ($key in @($paths.Keys)) { $paths[$key] = $paths[$key].Replace('profile-administrator-member-adapter', 'profile-administrator-ou-selection') } }

function Get-LeafAclHostFunctions {
    param([string]$RelativePath, [string[]]$Names)
    if ($RelativePath -cnotmatch '^(?:avd|identity)/[A-Za-z0-9/-]+\.ps1$') { throw 'PublicHelperPathRejected' }
    $bytes = [IO.File]::ReadAllBytes((Assert-LeafAclHostPath $root $RelativePath))
    $loaded[$RelativePath] = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
    $tokens = $null; $parseErrors = $null
    $source = [Text.UTF8Encoding]::new($false, $true).GetString($bytes)
    $ast = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count) { throw 'PublicHelperSyntaxRejected' }
    foreach ($name in $Names) {
        $definitionsFound = @($ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name })
        if ($definitionsFound.Count -ne 1) { throw 'ExactPublicHelperRequired' }
        $definitionsFound[0].Extent.Text
    }
}

function Assert-LeafAclHostKeys {
    param($Value, [string[]]$Names, [switch]$Ordered)
    $actual = if ($Value -is [Collections.IDictionary]) { @($Value.Keys) } elseif ($Value -is [pscustomobject]) { @($Value.PSObject.Properties.Name) } else { throw 'ExactObjectRequired' }
    if ($actual.Count -ne $Names.Count -or @($actual | Where-Object { $_ -cnotin $Names }).Count) { throw 'ExactObjectFieldsRequired' }
    if ($Ordered -and ($actual -join '|') -cne ($Names -join '|')) { throw 'ExactSnapshotOrderRequired' }
}

function Assert-LeafAclHostInteger {
    param($Value, [long]$Expected)
    if (($Value -isnot [int] -and $Value -isnot [long]) -or $Value -ne $Expected) { throw 'ExactIntegerRequired' }
}

function ConvertFrom-LeafAclHostJson {
    param([string]$Text, [int]$Limit = 1048576)
    if ([Text.Encoding]::UTF8.GetByteCount($Text) -gt $Limit -or -not $Text.TrimStart().StartsWith('{', [StringComparison]::Ordinal)) { throw 'BoundedJsonObjectRequired' }
    $document = [Text.Json.JsonDocument]::Parse($Text)
    try {
        $pending = [Collections.Generic.Stack[Text.Json.JsonElement]]::new()
        $pending.Push($document.RootElement)
        while ($pending.Count) {
            $element = $pending.Pop()
            if ($element.ValueKind -eq [Text.Json.JsonValueKind]::Object) {
                $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                foreach ($property in $element.EnumerateObject()) {
                    if (-not $names.Add($property.Name)) { throw 'DuplicateJsonFieldRejected' }
                    $pending.Push($property.Value)
                }
            } elseif ($element.ValueKind -eq [Text.Json.JsonValueKind]::Array) { foreach ($child in $element.EnumerateArray()) { $pending.Push($child) } }
        }
    } finally { $document.Dispose() }
    return ,(ConvertFrom-Json -InputObject $Text -AsHashtable -NoEnumerate -DateKind String -Depth 24)
}

function New-LeafAclHostMetadataFrame {
    param([string]$AdministratorSam, $Original, [string]$Nonce)
    $value = [ordered]@{ nonce = $Nonce; administratorSam = $AdministratorSam; groupName = 'Profile ACL Administrators'; groupSam = 'ProfileAclAdmins'; original = $Original }
    $text = ConvertTo-Json -InputObject $value -Depth 12 -Compress
    $frame = @{ metadataBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)); metadataSha256 = Get-LeafAclAdminHash $text -Exact }
    $null = Read-LeafAclHostMetadataFrame $frame
    return $frame
}

function Read-LeafAclHostMetadataFrame {
    param($Frame)
    $parsed = Read-LeafAclAdminJson $Frame.metadataBase64
    $null = ConvertFrom-LeafAclHostJson $parsed.text -Limit 12288
    Assert-LeafAclAdminMetadata $parsed.value
    if ($Frame.metadataSha256 -cne $parsed.hash) { throw 'SealedMetadataBytesChanged' }
    return $parsed
}

function New-LeafAclHostApproval {
    param($Plan)
    $parsed = Read-LeafAclHostMetadataFrame $Plan
    $snapshotText = [Text.UTF8Encoding]::new($false, $true).GetString([Convert]::FromBase64String($Plan.nativePreviewSnapshotBase64))
    $snapshot = ConvertFrom-LeafAclHostJson $snapshotText -Limit 12288
    Assert-LeafAclHostKeys $snapshot $snapshotFields -Ordered
    Assert-LeafAclAdminSnapshot $snapshot
    if ((Get-LeafAclAdminHash $snapshotText -Exact) -cne $Plan.nativePreviewSnapshotSha256 -or $snapshotText -cne (ConvertTo-Json -InputObject $Plan.nativePreview.snapshot -Depth 6 -Compress)) { throw 'SealedNativePreviewSnapshotChanged' }
    $approval = [ordered]@{ scope = 'CreateProfileAclAdministratorsOnly'; operatorApproved = $true; metadataSha256 = $parsed.hash; guestSourceSha256 = $Plan.guestSourceSha256; snapshotSha256 = $Plan.nativePreviewSnapshotSha256; expectedAdministratorGuidSha256 = $snapshot.administratorGuidSha256; expectedAdministratorSidSha256 = $snapshot.administratorSidSha256 }
    $text = ConvertTo-Json -InputObject $approval -Depth 6 -Compress
    Assert-LeafAclAdminApproval (ConvertFrom-Json $text) $parsed.hash $Plan.guestSourceSha256 $snapshot
    return [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text))
}

function Read-LeafAclHostMarker {
    param($Reply, [string]$Marker = 'LEAFIT_PROFILE_ACL_ADMIN=')
    if ($Marker -cnotin @('LEAFIT_PROFILE_ACL_ADMIN=', 'LEAFIT_PROFILE_ACL_SYNC=')) { throw 'FixedGuestMarkerRequired' }
    $rows = @($Reply.Value)
    if (-not $rows.Count -or $rows.Count -gt 2) { throw 'CompleteGuestTransportRequired' }
    $stdout = @(); $length = 0
    foreach ($row in $rows) {
        if ($row.Message -isnot [string]) { throw 'CompleteGuestTransportRequired' }
        $length += [Text.Encoding]::UTF8.GetByteCount($row.Message)
        if ($length -gt 16384) { throw 'GuestOutputBoundExceeded' }
        if ($row.Code -ceq 'ComponentStatus/StdOut/succeeded') { $stdout += $row.Message }
        elseif ($row.Code -cne 'ComponentStatus/StdErr/succeeded' -or -not [string]::IsNullOrWhiteSpace($row.Message)) { throw 'GuestTransportOutcomeUnknown' }
    }
    if ($stdout.Count -ne 1) { throw 'OneCompleteGuestMarkerRequired' }
    $lines = @($stdout[0] -split '\r?\n' | Where-Object { $_.Length })
    if ($lines.Count -ne 1 -or -not $lines[0].StartsWith($Marker, [StringComparison]::Ordinal)) { throw 'OneCompleteGuestMarkerRequired' }
    return (ConvertFrom-LeafAclHostJson $lines[0].Substring($Marker.Length) -Limit 16384)
}

function Assert-LeafAclHostResult {
    param($Result, $Plan, [string]$Operation)
    Assert-LeafAclHostKeys $Result @('schemaVersion', 'status', 'nonce', 'snapshot', 'directoryWrites', 'credentialsRead')
    Assert-LeafAclHostInteger $Result.schemaVersion 1
    $metadata = Read-LeafAclHostMetadataFrame $Plan
    if ($Result.nonce -cne $metadata.value.nonce -or $Result.credentialsRead -isnot [bool] -or $Result.credentialsRead) { throw 'ExactHashOnlyGuestResultRequired' }
    $expectedWrites = 0
    if ($Operation -ceq 'Preview') {
        if ($Result.status -cne 'PreviewVerified') { throw 'NativePreviewRequired' }
        Assert-LeafAclHostKeys $Result.snapshot $snapshotFields -Ordered
        Assert-LeafAclAdminSnapshot $Result.snapshot
    } else {
        if ($Operation -cnotin @('Apply', 'Verify') -or $Result.status -cnotin @('AppliedGroupAndMembership', 'VerifiedNoChange') -or ($Operation -ceq 'Verify' -and $Result.status -cne 'VerifiedNoChange')) { throw 'CompleteNativeAdministratorGroupRequired' }
        if ($Result.status -ceq 'AppliedGroupAndMembership') { $expectedWrites = 2 }
        Assert-LeafAclHostKeys $Result.snapshot ($snapshotFields + 'ownedGroup') -Ordered
        Assert-LeafAclAdminSnapshot $Result.snapshot -ExpectedCollisions 1
        foreach ($field in $snapshotFields) { if ($field -cne 'collisionCount' -and $Result.snapshot[$field] -cne $Plan.nativePreview.snapshot[$field]) { throw 'NativePreviewIdentityOrOuChanged' } }
        $group = $Result.snapshot.ownedGroup
        Assert-LeafAclHostKeys $group @('guidSha256', 'sidSha256', 'memberCount', 'ownerMarkerVerified', 'placementVerified') -Ordered
        foreach ($field in @('guidSha256', 'sidSha256')) { if ([string]$group[$field] -cnotmatch '^[A-F0-9]{64}$') { throw 'HashOnlyOwnedGroupRequired' } }
        Assert-LeafAclHostInteger $group.memberCount 1
        foreach ($field in @('ownerMarkerVerified', 'placementVerified')) { if ($group[$field] -isnot [bool] -or -not $group[$field]) { throw 'ExactOwnedGroupRequired' } }
        if ($group.guidSha256 -cin @($Result.snapshot.administratorGuidSha256, $Result.snapshot.pilotGroupGuidSha256) -or $group.sidSha256 -cin @($Result.snapshot.administratorSidSha256, $Result.snapshot.pilotGroupSidSha256)) { throw 'SeparateAdministratorGroupRequired' }
    }
    Assert-LeafAclHostInteger $Result.directoryWrites $expectedWrites
}

function Assert-LeafAclHostApprovalSwitches {
    param([string]$Operation, [bool]$Approved, [string]$ExpectedHash, [string]$ActualHash)
    if ($Operation -cin @('Apply', 'Role')) {
        if (-not $Approved -or $ExpectedHash -cnotmatch '^[A-F0-9]{64}$' -or $ExpectedHash -cne $ActualHash) { throw 'OperatorApprovedAndExactSealedPlanHashRequired' }
    } elseif ($Approved -or $ExpectedHash) { throw 'ApprovalSwitchesAreApplyOrRoleOnly' }
}

function Assert-LeafAclHostIntent {
    param($Intent, $Expected)
    if (-not (Test-LeafProfileEqual $Intent $Expected)) { throw 'ExactPreservedIntentRequired' }
    if ($Intent.unknownOutcomeMustNotReplay -isnot [bool] -or -not $Intent.unknownOutcomeMustNotReplay) { throw 'UnknownOutcomeMustNotReplay' }
}

function Assert-LeafAclHostPath {
    param([string]$RootPath, [string]$Relative)
    if ($Relative -cnotmatch '^(?:\.env|private/|(?:private|identity|avd|infra|nme)/[A-Za-z0-9._/-]+)$' -or $Relative -match '(?:^|/)\.\.(?:/|$)|//') { throw 'OwnedRepositoryPathRequired' }
    $path = [IO.Path]::GetFullPath((Join-Path $RootPath $Relative))
    if (-not $path.StartsWith(([IO.Path]::GetFullPath($RootPath).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar), [StringComparison]::OrdinalIgnoreCase)) { throw 'RepositoryPathEscapeRejected' }
    for ($ancestor = $path; $ancestor; $ancestor = [IO.Path]::GetDirectoryName($ancestor)) {
        $item = Get-Item -LiteralPath $ancestor -Force -ErrorAction Ignore
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'RepositoryReparseParentRejected' }
    }
    return $path
}

function Assert-LeafAclHostPrivatePaths {
    param($Data)
    foreach ($relative in @('.env', 'private/', 'private/avd/', 'private/identity/sync/') + @($paths.Values) + @($paths.Values | ForEach-Object { $_ + '.placeholder.tmp' })) {
        $null = Assert-LeafAclHostPath $Data.root $relative
        $reply = Invoke-LeafProfileProcess 'git' @('-C', $Data.root, 'check-ignore', '--quiet', '--', $relative)
        if ($reply.exitCode -ne 0) { throw 'PrivatePathNotIgnored' }
    }
    $reply = Invoke-LeafProfileProcess 'git' @('-C', $Data.root, 'ls-files', '--', '.env', 'private')
    if ($reply.exitCode -ne 0 -or -not [string]::IsNullOrWhiteSpace($reply.stdout)) { throw 'PrivatePathTrackedOrUnknown' }
}

function Add-LeafAclHostFrozen {
    param($Data, [string]$Relative, [switch]$Optional)
    if ($Data.files.Contains($Relative)) { return }
    $path = Assert-LeafAclHostPath $Data.root $Relative
    if (-not [IO.File]::Exists($path)) { if ($Optional) { return }; throw 'RequiredSourceOrEvidenceMissing' }
    $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if ($stream.Length -le 0 -or $stream.Length -gt 8MB) { throw 'BoundedSourceOrEvidenceRequired' }
        $bytes = [byte[]]::new([int]$stream.Length)
        $stream.ReadExactly($bytes)
        $stream.Position = 0
        $Data.files[$Relative] = @{ stream = $stream; bytes = $bytes; hash = Get-LeafProfileHash $bytes }
        $Data.frozen[$Relative] = $Data.files[$Relative].hash
        $stream = $null
    } finally { if ($stream) { $stream.Dispose() } }
}

function Read-LeafAclHostDocument {
    param($Data, [string]$Relative, [switch]$Optional)
    Add-LeafAclHostFrozen $Data $Relative -Optional:$Optional
    if (-not $Data.files.Contains($Relative)) { return $null }
    return (ConvertFrom-LeafAclHostJson ([Text.UTF8Encoding]::new($false, $true).GetString($Data.files[$Relative].bytes)) -Limit 8MB)
}

function Assert-LeafAclHostFrozen {
    param($Data)
    foreach ($relative in $Data.files.Keys) {
        $null = Assert-LeafAclHostPath $Data.root $relative
        $entry = $Data.files[$relative]
        $position = $entry.stream.Position
        try {
            $entry.stream.Position = 0
            $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($entry.stream))
        } finally { $entry.stream.Position = $position }
        if ($digest -cne $entry.hash) { throw 'FrozenSourceOrInputChanged' }
    }
}

function Save-LeafAclHostNew {
    param($Data, [string]$Name, $Value)
    if ($Name -cnotin @($paths.Keys | Where-Object { $_ -cne 'lock' })) { throw 'OwnedEvidenceNameRequired' }
    Assert-LeafAclHostPrivatePaths $Data
    Assert-LeafAclHostFrozen $Data
    $path = Assert-LeafAclHostPath $Data.root $paths[$Name]
    if ([IO.File]::Exists($path) -or [IO.Directory]::Exists($path)) { throw 'ImmutableEvidenceMustNotBeOverwritten' }
    $text = ConvertTo-Json -InputObject $Value -Depth 12 -Compress -WarningAction Stop
    if (-not (Test-LeafProfileEqual $Value (ConvertFrom-LeafAclHostJson $text -Limit 8MB))) { throw 'EvidenceSerializationDepthRejected' }
    $temporary = $path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try {
        $null = Assert-LeafAclHostPath $Data.root ($paths[$Name] + '.placeholder.tmp')
        Save-LeafCanaryHostJournal $Value $temporary
        if ((Get-LeafProfileFileHash $temporary) -cne (Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($text)))) { throw 'FlushedEvidenceHashRequired' }
        Assert-LeafAclHostFrozen $Data
        [IO.File]::Move($temporary, $path, $false)
    } finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
    Add-LeafAclHostFrozen $Data $paths[$Name]
}

function Read-LeafAclHostInputs {
    param([string]$Text)
    $names = @('TARGET_TENANT_ID', 'TARGET_SUBSCRIPTION_ID', 'TARGET_VM_ADMIN_USERNAME', 'TARGET_AD_DOMAIN_NAME', 'TARGET_LOCATION', 'TARGET_REGION_CODE', 'TARGET_INSTANCE', 'TARGET_CONNECT_SCHEDULE_VM_NAME')
    $inputs = @{}
    foreach ($line in $Text -split '\r?\n') {
        $match = [regex]::Match($line, '^\s*(?<key>TARGET_[A-Z0-9_]+)\s*=')
        if (-not $match.Success -or $match.Groups['key'].Value -cnotin $names) { continue }
        $key = $match.Groups['key'].Value
        if ($inputs.ContainsKey($key)) { throw 'DuplicateAllowlistedTargetInput' }
        $inputs[$key] = $line.Substring($match.Length).Trim().Trim([char]34, [char]39)
    }
    foreach ($name in $names[0..6]) { if ([string]::IsNullOrWhiteSpace($inputs[$name])) { throw 'ExplicitAllowlistedTargetInputsRequired' } }
    foreach ($name in $names[0..1]) { Assert-LeafAclAdminGuid $inputs[$name]; $inputs[$name] = ([guid]$inputs[$name]).ToString('D') }
    if ($inputs.TARGET_LOCATION -cne 'swedencentral' -or $inputs.TARGET_REGION_CODE -cne 'swc' -or $inputs.TARGET_INSTANCE -cnotmatch '^\d{1,3}$' -or $inputs.TARGET_VM_ADMIN_USERNAME -cnotmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,19}$' -or $inputs.TARGET_AD_DOMAIN_NAME -cnotmatch '^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$') { throw 'ExactIdentitySelectorsRequired' }
    return $inputs
}

function Assert-LeafAclHostVm {
    param($Expected, $Vm, $Power, $Inputs, [string]$ComputerHash, [switch]$Member)
    foreach ($field in @('id', 'vmInstanceId', 'name', 'resourceGroupName')) { if ([string]::IsNullOrWhiteSpace($Expected[$field])) { throw 'OriginalVmBindingRequired' } }
    Assert-LeafAclAdminGuid $Expected.vmInstanceId
    $prefix = 'identity-swc-' + $Inputs.TARGET_INSTANCE
    $names = if ($Member) { @(('vm-' + $prefix + '-sync')) } else { @(('vm-' + $prefix + '-dc1'), ('vm-' + $prefix + '-dc2')) }
    if ($Expected.resourceGroupName -cne ('rg-' + $prefix) -or $Expected.name -cnotin $names -or $Expected.id -ine ('/subscriptions/' + $Inputs.TARGET_SUBSCRIPTION_ID + '/resourceGroups/' + $Expected.resourceGroupName + '/providers/Microsoft.Compute/virtualMachines/' + $Expected.name)) { throw 'ExactOriginalVmResourceRequired' }
    if ($Vm.Id -ine $Expected.id -or [string]$Vm.VmId -ine $Expected.vmInstanceId -or $Vm.Name -cne $Expected.name -or ($Vm.Location -replace ' ', '').ToLowerInvariant() -cne 'swedencentral' -or $Vm.Tags['managed-by'] -cne 'bicep' -or $Vm.Tags['workload'] -cne 'identity' -or (Get-LeafAclAdminHash ([string]$Vm.OSProfile.ComputerName)) -cne $ComputerHash) { throw 'OriginalRunningBicepVmIdentityChanged' }
    $states = @($Power.Statuses | Where-Object { [string]$_.Code -like 'PowerState/*' })
    if ($states.Count -ne 1 -or $states[0].Code -cne 'PowerState/running') { throw 'OriginalVmMustAlreadyBeRunning' }
    if ($Member -and $Inputs.TARGET_CONNECT_SCHEDULE_VM_NAME -and $Inputs.TARGET_CONNECT_SCHEDULE_VM_NAME -cne $Expected.name) { throw 'OriginalSyncMemberSelectorChanged' }
}

function Get-LeafAclHostVmRoute {
    param($Vm)
    $match = [regex]::Match([string]$Vm.id, '^/subscriptions/(?<subscription>[a-fA-F0-9-]{36})/resourceGroups/(?<group>[A-Za-z0-9._()-]+)/providers/Microsoft.Compute/virtualMachines/(?<name>[A-Za-z0-9][A-Za-z0-9_-]{0,63})$')
    if (-not $match.Success -or $Vm.name -cne $match.Groups['name'].Value -or ($Vm.resourceGroupName -and $Vm.resourceGroupName -cne $match.Groups['group'].Value)) { throw 'ExactVmRouteRequired' }
    $instance = if ($Vm.vmInstanceId) { [string]$Vm.vmInstanceId } else { [string]$Vm.properties.vmId }
    Assert-LeafAclAdminGuid $instance
    if ($Vm.properties.vmId -and [string]$Vm.properties.vmId -ine $instance) { throw 'VmInstanceReferencesDisagree' }
    return @{ id = [string]$Vm.id; vmInstanceId = $instance; name = [string]$Vm.name; resourceGroupName = $match.Groups['group'].Value }
}

function Get-LeafAclSyncHash {
    param([string]$Text)
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text.Trim().ToLowerInvariant())))).Replace('-', '') } finally { $algorithm.Dispose() }
}

function Get-LeafAclSyncProjection {
    param($Metadata, $Scheduler, [object[]]$Connectors)
    foreach ($field in @('computerSha256', 'domainSha256', 'groupOuDnSha256', 'nonceSha256')) { if ($Metadata.$field -isnot [string] -or $Metadata.$field -cnotmatch '^[A-F0-9]{64}$') { throw 'ExactSyncScopeBindingsRequired' } }
    $groupDn = [string]$Metadata.groupOuDn
    if ($Metadata.groupOuDn -isnot [string] -or $groupDn -cnotmatch '^OU=[A-Za-z0-9][A-Za-z0-9 _-]{0,63},DC=[A-Za-z0-9-]+(?:,DC=[A-Za-z0-9-]+)+$' -or (Get-LeafAclSyncHash $groupDn) -cne $Metadata.groupOuDnSha256) { throw 'ExactOriginalGroupOuRequired' }
    foreach ($field in @('SyncCycleEnabled', 'StagingModeEnabled', 'SchedulerSuspended')) { if ($Scheduler.$field -isnot [bool]) { throw 'NativeActiveSyncFlagsRequired' } }
    if (-not $Scheduler.SyncCycleEnabled -or $Scheduler.StagingModeEnabled -or $Scheduler.SchedulerSuspended) { throw 'ExistingActiveSynchronizationRequired' }
    $ad = @($Connectors | Where-Object { [string]$_.ConnectorTypeName -match '(?i)active.directory|^AD$' -or [string]$_.ConnectorType -ceq 'AD' })
    if ($ad.Count -ne 1) { throw 'OneNativeAdConnectorRequired' }
    foreach ($partition in @($ad[0].Partitions)) { if ($partition.Selected -isnot [bool]) { throw 'NativeSelectedPartitionFlagsRequired' } }
    $partitions = @($ad[0].Partitions | Where-Object { $_.Selected })
    if ($partitions.Count -ne 1) { throw 'OneSelectedAdPartitionRequired' }
    $scope = $partitions[0].ConnectorPartitionScope
    foreach ($field in @('ContainerInclusionList', 'ContainerExclusionList', 'ObjectClasses')) { if ($field -cnotin @($scope.PSObject.Properties.Name)) { throw 'NativeGroupScopeSchemaRequired' } }
    $classes = @($scope.ObjectClasses | Where-Object { $null -ne $_ })
    if (@($classes | Where-Object { $_ -isnot [string] }).Count -or @($classes | Where-Object { $_ -ieq 'group' }).Count -ne 1) { throw 'NativeGroupObjectClassRequired' }
    $included = @($scope.ContainerInclusionList | Where-Object { $null -ne $_ })
    $excluded = @($scope.ContainerExclusionList | Where-Object { $null -ne $_ })
    if (-not $included.Count) { throw 'ExistingGroupOuInclusionRequired' }
    foreach ($container in $included + $excluded) {
        if ($container -isnot [string] -or $container -cnotmatch '^(?:(?:OU|CN)=[A-Za-z0-9][A-Za-z0-9 _-]{0,127},)*(?:DC=[A-Za-z0-9-]+,)+DC=[A-Za-z0-9-]+$') { throw 'UnresolvedNativeContainerSyntax' }
    }
    if (@($included | Where-Object { $_ -ieq $groupDn }).Count -ne 1) { throw 'ExplicitGroupOuInclusionRequired' }
    if (@($excluded | Where-Object { $_ -ieq $groupDn }).Count) { throw 'GroupOuInsideExcludedSyncScope' }
    $ancestorExcluded = @($excluded | Where-Object { $groupDn.EndsWith(',' + $_, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
    return [ordered]@{ schemaVersion = 1; status = 'VerifiedExistingExplicitGroupOuSelection'; nonceSha256 = $Metadata.nonceSha256; computerSha256 = $Metadata.computerSha256; domainSha256 = $Metadata.domainSha256; groupOuDnSha256 = $Metadata.groupOuDnSha256; exactMemberAndDomainVerified = $true; groupObjectClassEnabled = $true; groupOuIncluded = $true; groupOuDirectlyExcluded = $false; ancestorExclusionPresent = $ancestorExcluded; syncCycleEnabled = $true; stagingModeEnabled = $false; schedulerSuspended = $false; includedContainerSha256 = @($included | ForEach-Object { Get-LeafAclSyncHash $_ } | Sort-Object -CaseSensitive); excludedContainerSha256 = @($excluded | ForEach-Object { Get-LeafAclSyncHash $_ } | Sort-Object -CaseSensitive); mutationRequests = 0; credentialsRead = $false }
}

function Invoke-LeafAclSyncInspection {
    param([string]$MetadataBase64)
    $text = [Text.UTF8Encoding]::new($false, $true).GetString([Convert]::FromBase64String($MetadataBase64))
    if ([Text.Encoding]::UTF8.GetByteCount($text) -gt 4096) { throw 'BoundedSyncScopeMetadataRequired' }
    $metadata = ConvertFrom-Json -InputObject $text -ErrorAction Stop
    $fields = @('computerSha256', 'domainSha256', 'groupOuDnSha256', 'groupOuDn', 'nonceSha256')
    if ($metadata -isnot [pscustomobject] -or @($metadata.PSObject.Properties).Count -ne $fields.Count -or @($metadata.PSObject.Properties | Where-Object { $_.Name -cnotin $fields }).Count) { throw 'ExactSyncScopeMetadataRequired' }
    $system = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if ($system.PartOfDomain -isnot [bool] -or -not $system.PartOfDomain -or $system.DomainRole -notin @(1, 3) -or (Get-LeafAclSyncHash $env:COMPUTERNAME) -cne $metadata.computerSha256 -or (Get-LeafAclSyncHash $system.Domain) -cne $metadata.domainSha256) { throw 'ExactOriginalSyncMemberRequired' }
    $service = Get-Service -Name ADSync -ErrorAction Stop
    if ([string]$service.Status -cne 'Running') { throw 'SyncServiceMustAlreadyBeRunning' }
    $null = Import-Module (Join-Path $env:ProgramFiles 'Microsoft Azure AD Sync\Bin\ADSync\ADSync.psd1') -ErrorAction Stop -WarningAction SilentlyContinue
    $scheduler = Get-ADSyncScheduler -ErrorAction Stop
    $connectors = @(Get-ADSyncConnector -ErrorAction Stop)
    Get-LeafAclSyncProjection $metadata $scheduler $connectors
}

function Get-LeafAclHostSyncSource {
    $tokens = $null; $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count) { throw 'SyncReaderHostSyntaxRejected' }
    $definitions = @(foreach ($name in @('Get-LeafAclSyncHash', 'Get-LeafAclSyncProjection', 'Invoke-LeafAclSyncInspection')) {
        $definitionsFound = @($ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name })
        if ($definitionsFound.Count -ne 1) { throw 'ExactSyncReaderFunctionsRequired' }
        $definitionsFound[0].Extent.Text
    })
    $header = '#requires -Version 5.1' + "`n" + '[CmdletBinding()]param([string]$MetadataBase64)' + "`n" + '$ErrorActionPreference = ''Stop''; $VerbosePreference = $DebugPreference = $ProgressPreference = $WarningPreference = $InformationPreference = ''SilentlyContinue'''
    $footer = @'
try {
    $result = Invoke-LeafAclSyncInspection $MetadataBase64
    'LEAFIT_PROFILE_ACL_SYNC=' + (ConvertTo-Json -InputObject $result -Depth 6 -Compress)
} catch {
    'LEAFIT_PROFILE_ACL_SYNC={"status":"Stopped","mutationRequests":0,"credentialsRead":false}'
    exit 1
}
'@
    return (($header + "`n" + ($definitions -join "`n") + "`n" + $footer).Replace("`r`n", "`n").TrimEnd([char[]]"`r`n") + "`n")
}

function Assert-LeafAclHostSyncResult {
    param($Result, $Metadata)
    Assert-LeafAclHostKeys $Result @('schemaVersion', 'status', 'nonceSha256', 'computerSha256', 'domainSha256', 'groupOuDnSha256', 'exactMemberAndDomainVerified', 'groupObjectClassEnabled', 'groupOuIncluded', 'groupOuDirectlyExcluded', 'ancestorExclusionPresent', 'syncCycleEnabled', 'stagingModeEnabled', 'schedulerSuspended', 'includedContainerSha256', 'excludedContainerSha256', 'mutationRequests', 'credentialsRead')
    Assert-LeafAclHostInteger $Result.schemaVersion 1
    Assert-LeafAclHostInteger $Result.mutationRequests 0
    if ($Result.status -cne 'VerifiedExistingExplicitGroupOuSelection') { throw 'CompletedExplicitGroupOuSelectionRequired' }
    foreach ($field in @('nonceSha256', 'computerSha256', 'domainSha256', 'groupOuDnSha256')) { if ($Result[$field] -cne $Metadata[$field]) { throw 'SyncScopeProofIdentityChanged' } }
    foreach ($field in @('exactMemberAndDomainVerified', 'groupObjectClassEnabled', 'groupOuIncluded', 'syncCycleEnabled')) { if ($Result[$field] -isnot [bool] -or -not $Result[$field]) { throw 'ExistingActiveGroupScopeRequired' } }
    foreach ($field in @('groupOuDirectlyExcluded', 'stagingModeEnabled', 'schedulerSuspended', 'credentialsRead')) { if ($Result[$field] -isnot [bool] -or $Result[$field]) { throw 'ReadOnlyActiveGroupScopeRequired' } }
    if ($Result.ancestorExclusionPresent -isnot [bool]) { throw 'AncestorExclusionBooleanRequired' }
    foreach ($field in @('includedContainerSha256', 'excludedContainerSha256')) {
        if ($Result[$field] -isnot [array] -or @($Result[$field] | Where-Object { $_ -isnot [string] -or $_ -cnotmatch '^[A-F0-9]{64}$' }).Count) { throw 'HashOnlyContainerMetadataRequired' }
    }
    if (@($Result.includedContainerSha256 | Where-Object { $_ -ceq $Metadata.groupOuDnSha256 }).Count -ne 1 -or $Result.excludedContainerSha256 -ccontains $Metadata.groupOuDnSha256) { throw 'ExactExplicitIncludedContainerProofRequired' }
}

function Assert-LeafAclHostRoleDefinition {
    param($Role, $Expected, [string]$SubscriptionId)
    Assert-LeafAclHostKeys $Role @('id', 'name', 'roleName', 'roleType', 'permissions')
    Assert-LeafAclAdminGuid $Role.name
    if ($Role.id -ine ('/subscriptions/' + $SubscriptionId + '/providers/Microsoft.Authorization/roleDefinitions/' + $Role.name) -or $Role.roleName -cne 'Storage File Data SMB Admin' -or $Role.roleType -cne 'BuiltInRole' -or $Role.permissions -isnot [array] -or -not $Role.permissions.Count) { throw 'ExactBuiltInSmbAdminDefinitionRequired' }
    if ($null -ne $Expected -and -not (Test-LeafProfileEqual $Role $Expected)) { throw 'ApprovedBuiltInRoleDefinitionChanged' }
}

function Assert-LeafAclHostProposal {
    param($Proposal, $Proven, $GroupPlan, $Frozen, $Inputs)
    $target = @{ tenantId = $Inputs.TARGET_TENANT_ID; subscriptionId = $Inputs.TARGET_SUBSCRIPTION_ID }
    if ($Proposal.status -cne 'NeedsSeparateAdminGroupApproval' -or $Proposal.proposedGroup.samAccountName -cne 'ProfileAclAdmins' -or $Proposal.bindings.privateInputsSha256 -cne $Frozen['.env'] -or $Proposal.bindings.provenPermissionPreviewSha256 -cne $Frozen['private/avd/profile-permissions-proven-preview.json']) { throw 'ImmutableAdministratorProposalRequired' }
    foreach ($field in @('name', 'displayName')) { if ($Proposal.proposedGroup.Contains($field) -and $Proposal.proposedGroup[$field] -cne 'Profile ACL Administrators') { throw 'ExactAdministratorGroupNameRequired' } }
    $members = $Proposal.proposedGroup.members
    if ($members -isnot [array] -or $members.Count -ne 1) { throw 'OnlyConfiguredExistingAdministratorAllowed' }
    Assert-LeafAclHostKeys $members[0] @('selector', 'existingAccountOnly')
    if ($members[0].existingAccountOnly -isnot [bool] -or -not $members[0].existingAccountOnly) { throw 'ExistingAdministratorAccountOnlyRequired' }
    $selector = $members[0].selector
    if ($selector -cne 'TARGET_VM_ADMIN_USERNAME') { throw 'OnlyConfiguredExistingAdministratorAllowed' }
    Assert-LeafAclAdminGuid $Proposal.pilot.originalGroupId
    if ($Proposal.pilot.shareRole -cnotin @('Contributor', 'Storage File Data SMB Share Contributor') -or $Proposal.pilot.defaultSharePermission -cne 'None') { throw 'PilotContributorAndDefaultNoneMustRemain' }
    if ($Proven.owner -cne 'avd.profile-permissions.proven-preview' -or $Proven.readyForApply -isnot [bool] -or $Proven.readyForApply -or $Proven.configurationMutationRequests -ne 0 -or -not (Test-LeafProfileEqual $Proven.target $target) -or -not (Test-LeafProfileEqual $GroupPlan.target $target) -or $Proven.pilot.groupId -ine $Proposal.pilot.originalGroupId) { throw 'OriginalProvenPilotTargetRequired' }
    $scope = [string]$Proposal.proposedAdministratorRole.scope
    if ($scope -cnotmatch ('^/subscriptions/' + [regex]::Escape($Inputs.TARGET_SUBSCRIPTION_ID) + '/resourceGroups/[A-Za-z0-9._()-]+/providers/Microsoft.Storage/storageAccounts/[a-z0-9]{3,24}/fileServices/default/fileshares/profiles$')) { throw 'ExactProfilesFileShareDataScopeRequired' }
    $accountId = $scope.Substring(0, $scope.Length - '/fileServices/default/fileshares/profiles'.Length)
    if ($Proven.accountId -ine $accountId -or $Proven.shareId -ine ($accountId + '/fileServices/default/shares/profiles')) { throw 'SamePhysicalProfileShareRequired' }
    Assert-LeafAclHostRoleDefinition $Proposal.proposedAdministratorRole.role $null $Inputs.TARGET_SUBSCRIPTION_ID
}

function Assert-LeafAclHostOriginalProof {
    param($GroupPlan, $Intent, $Proof, $Proven, $Frozen)
    $previewHash = $Frozen['private/avd/profile-pilot-group-preview.json']
    $intentHash = $Frozen['private/avd/profile-pilot-group-intent.json']
    $proofHash = $Frozen['private/avd/profile-pilot-group-verification.json']
    if ($GroupPlan.schemaVersion -ne 1 -or $GroupPlan.owner -cne 'identity.pilot-group-proof' -or $GroupPlan.scope -cne 'OriginalJournalGuidToNativeSidReadOnly' -or $GroupPlan.nonce -cne $GroupPlan.metadata.nonce -or $GroupPlan.permissionPreviewSha256 -cne $Frozen['private/avd/profile-permissions-preview.json']) { throw 'OriginalOwnedGroupPreviewRequired' }
    if ($Intent.schemaVersion -ne 1 -or $Intent.owner -cne $GroupPlan.owner -or $Intent.nonce -cne $GroupPlan.nonce -or $Intent.previewSha256 -cne $previewHash -or $Intent.guestSourceSha256 -cne $GroupPlan.guestSourceSha256 -or $Intent.vmId -ine $GroupPlan.vm.id -or $Intent.vmInstanceId -ine $GroupPlan.vm.vmInstanceId -or $Intent.guestRequestLimit -ne 1 -or $Intent.status -cne 'SubmittedAwaitingSeparateProof' -or $Intent.unknownOutcomeMustNotReplay -isnot [bool] -or -not $Intent.unknownOutcomeMustNotReplay) { throw 'OriginalNativeGroupIntentRequired' }
    if ($Proof.schemaVersion -ne 1 -or $Proof.owner -cne $GroupPlan.owner -or $Proof.status -cne 'Verified' -or $Proof.previewSha256 -cne $previewHash -or $Proof.intentSha256 -cne $intentHash -or -not (Test-LeafProfileEqual $Proof.target $GroupPlan.target) -or $Proof.permissionChanges -ne 0 -or $Proof.directoryWrites -ne 0 -or $Proof.fullWorkloadAcceptance -isnot [bool] -or $Proof.fullWorkloadAcceptance) { throw 'CompletedOriginalNativeGroupProofRequired' }
    Assert-LeafGroupProofResult $Proof.result $GroupPlan.metadata
    $native = $Proven.nativeGroupProof
    if ($native.proofSha256 -cne $proofHash -or $native.inspectionPreviewSha256 -cne $previewHash -or $native.originalIntentSha256 -cne $intentHash -or $native.originalPermissionPreviewSha256 -cne $Frozen['private/avd/profile-permissions-preview.json'] -or $native.originalJournalGuidVerified -isnot [bool] -or -not $native.originalJournalGuidVerified -or $native.nativeGroupGuidSha256 -cne $Proof.result.nativeGroupGuidSha256) { throw 'IndependentNativeProofMustRemainBound' }
    if ($GroupPlan.guestSourceSha256 -cne $Frozen['identity/dc/Test-PilotGroupIdentity.ps1']) { throw 'OriginalNativeProofSourceChanged' }
}

function Get-LeafAclHostGraphArguments {
    @('rest', '--method', 'get', '--url', 'https://graph.microsoft.com/v1.0/groups', '--resource', 'https://graph.microsoft.com', '--headers', 'ConsistencyLevel=eventual', '--url-parameters', ('$filter=displayName eq ' + "'Profile ACL Administrators' or onPremisesSamAccountName eq 'ProfileAclAdmins'"), '$count=true', '$select=id,displayName,onPremisesSamAccountName,onPremisesSyncEnabled,securityEnabled,mailEnabled,groupTypes,isAssignableToRole,onPremisesSecurityIdentifier', '$top=2')
}

function Get-LeafAclHostCloudGroup {
    param($Reply, [string]$NativeSidHash, [string]$PilotId, [switch]$BeforeCreate)
    if ($Reply -isnot [Collections.IDictionary] -or @($Reply.Keys | Where-Object { $_ -cnotin @('@odata.context', '@odata.count', '@odata.nextLink', 'value') }).Count -or $Reply['@odata.nextLink'] -or $Reply.value -isnot [array] -or ($Reply['@odata.count'] -isnot [int] -and $Reply['@odata.count'] -isnot [long]) -or $Reply['@odata.count'] -ne $Reply.value.Count -or $Reply.value.Count -gt 1) { throw 'CompleteUnambiguousAdvancedGroupReadRequired' }
    if ($BeforeCreate) { if ($Reply.value.Count) { throw 'AdministratorCloudGroupCollision' }; return $null }
    if (-not $Reply.value.Count) { return $null }
    $group = $Reply.value[0]
    Assert-LeafAclHostKeys $group @('id', 'displayName', 'onPremisesSamAccountName', 'onPremisesSyncEnabled', 'securityEnabled', 'mailEnabled', 'groupTypes', 'isAssignableToRole', 'onPremisesSecurityIdentifier')
    Assert-LeafAclAdminGuid $group.id
    foreach ($field in @('onPremisesSyncEnabled', 'securityEnabled')) { if ($group[$field] -isnot [bool] -or -not $group[$field]) { throw 'ExactSynchronizedSecurityGroupRequired' } }
    foreach ($field in @('mailEnabled', 'isAssignableToRole')) { if ($group[$field] -isnot [bool] -or $group[$field]) { throw 'NonMailNonRoleAssignableGroupRequired' } }
    if ($group.displayName -cne 'Profile ACL Administrators' -or $group.onPremisesSamAccountName -cne 'ProfileAclAdmins' -or $group.id -ieq $PilotId -or $group.groupTypes -isnot [array] -or $group.groupTypes.Count -or $group.onPremisesSecurityIdentifier -isnot [string] -or $group.onPremisesSecurityIdentifier -cnotmatch '^S-1-5-21-\d+-\d+-\d+-\d+$' -or (Get-LeafAclAdminHash $group.onPremisesSecurityIdentifier) -cne $NativeSidHash) { throw 'ExactNativeToCloudGroupSidRequired' }
    return $group
}

function Assert-LeafAclHostStorage {
    param($Plan, $Account, $Share)
    $authentication = $Account.azureFilesIdentityBasedAuthentication
    if ($Account.id -ine $Plan.accountId -or $Account.name -cne $Plan.storagePlan.storageAccountName -or $Account.type -ine 'Microsoft.Storage/storageAccounts' -or ($Account.location -replace ' ', '').ToLowerInvariant() -cne 'swedencentral' -or $authentication.directoryServiceOptions -cne 'AD' -or $authentication.defaultSharePermission -cne 'None' -or -not (Test-LeafProfileEqual $authentication.activeDirectoryProperties $Plan.nativeAdProperties)) { throw 'OriginalStorageAdAndDefaultNoneRequired' }
    if ($Share.id -ine $Plan.shareId -or $Share.name -cne 'profiles' -or $Share.enabledProtocols -cne 'SMB' -or $Share.deleted -eq $true -or $Plan.roleScope -ine ($Plan.accountId + '/fileServices/default/fileshares/profiles') -or $Plan.shareId -ine ($Plan.accountId + '/fileServices/default/shares/profiles')) { throw 'ExactExistingPhysicalProfilesShareRequired' }
    if ($Plan.Contains('storageBaseline') -and (-not (Test-LeafProfileEqual $Plan.storageBaseline.authentication $authentication) -or -not (Test-LeafProfileEqual $Plan.storageBaseline.share $Share))) { throw 'SealedProfileStorageMetadataChanged' }
    return @{ authentication = Copy-LeafProfileValue $authentication; share = Copy-LeafProfileValue $Share }
}

function Assert-LeafAclHostAssignments {
    param($Assignments, [string]$SubscriptionId)
    if ($Assignments -isnot [array]) { throw 'CompleteRoleAssignmentArrayRequired' }
    $ids = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($assignment in $Assignments) {
        Assert-LeafAclHostKeys $assignment @('id', 'principalId', 'roleDefinitionId', 'scope', 'principalType', 'condition', 'conditionVersion', 'description')
        Assert-LeafAclAdminGuid $assignment.principalId
        if ($assignment.scope -isnot [string] -or $assignment.scope -notmatch '^(?:/|/subscriptions/[a-fA-F0-9-]{36}(?:/[^\r\n]+)?|/providers/Microsoft.Management/managementGroups/[A-Za-z0-9._()-]+)$' -or $assignment.id -ine ($assignment.scope.TrimEnd('/') + '/providers/Microsoft.Authorization/roleAssignments/' + ($assignment.id -split '/')[-1]) -or $assignment.roleDefinitionId -inotmatch ('^(?:/subscriptions/' + [regex]::Escape($SubscriptionId) + ')?/providers/Microsoft.Authorization/roleDefinitions/[a-fA-F0-9-]{36}$') -or $assignment.principalType -cnotin @('User', 'Group', 'ServicePrincipal', 'ForeignGroup', 'Device', 'Unknown')) { throw 'ExactExistingRoleMetadataRequired' }
        Assert-LeafAclAdminGuid (($assignment.id -split '/')[-1])
        foreach ($field in @('condition', 'conditionVersion', 'description')) { if ($null -ne $assignment[$field] -and $assignment[$field] -isnot [string]) { throw 'NativeRoleConditionMetadataRequired' } }
        if (-not $ids.Add($assignment.id)) { throw 'DuplicateRoleAssignmentRejected' }
    }
}

function New-LeafAclHostOwnedRole {
    param($Plan, $Group)
    Assert-LeafAclAdminGuid $Plan.roleAssignmentName
    Assert-LeafAclAdminGuid $Group.id
    if ($Group.id -ieq $Plan.originalGroupId -or $Plan.roleScope -ine ($Plan.accountId + '/fileServices/default/fileshares/profiles')) { throw 'SeparateGroupExactShareGrantRequired' }
    return [ordered]@{ id = $Plan.roleScope + '/providers/Microsoft.Authorization/roleAssignments/' + $Plan.roleAssignmentName; principalId = $Group.id; roleDefinitionId = $Plan.roleDefinition.id; scope = $Plan.roleScope; principalType = 'Group'; condition = $null; conditionVersion = $null; description = 'LeafIT profile ACL administrator group' }
}

function Assert-LeafAclHostRoleReadback {
    param($Current, $Baseline, $Owned, $Plan)
    Assert-LeafAclHostAssignments $Current $Plan.target.subscriptionId
    Assert-LeafAclHostAssignments $Baseline $Plan.target.subscriptionId
    $expected = @($Baseline) + @($Owned)
    if (-not (Test-LeafProfileEqual @($Current | Sort-Object id -CaseSensitive) @($expected | Sort-Object id -CaseSensitive))) { throw 'FullBaselinePlusExactOwnedRoleRequired' }
}

function Get-LeafAclHostRoleCreateArguments {
    param($Plan, $Owned)
    if ($Owned.scope -ine $Plan.roleScope -or $Owned.principalType -cne 'Group' -or $Owned.roleDefinitionId -ine $Plan.roleDefinition.id -or $Owned.description -cne 'LeafIT profile ACL administrator group' -or $null -ne $Owned.condition -or $null -ne $Owned.conditionVersion -or $Owned.id -ine ($Plan.roleScope + '/providers/Microsoft.Authorization/roleAssignments/' + $Plan.roleAssignmentName)) { throw 'ExactOwnedRoleCreateRequired' }
    Assert-LeafAclAdminGuid $Owned.principalId
    if ($Owned.principalId -ieq $Plan.originalGroupId) { throw 'PilotAdministratorGrantRejected' }
    @('role', 'assignment', 'create', '--assignee-object-id', $Owned.principalId, '--assignee-principal-type', 'Group', '--role', $Plan.roleDefinition.id, '--scope', $Plan.roleScope, '--name', $Plan.roleAssignmentName, '--description', 'LeafIT profile ACL administrator group', '--subscription', $Plan.target.subscriptionId, '--output', 'none', '--only-show-errors')
}

function Add-LeafAclHostBindingMap {
    param($Data, $Bindings)
    if ($Bindings -isnot [Collections.IDictionary] -or -not $Bindings.Count) { throw 'OriginalSourceAndInputBindingMapRequired' }
    foreach ($relative in $Bindings.Keys) {
        if ([string]$Bindings[$relative] -cnotmatch '^[A-F0-9]{64}$' -or $relative -cin @($paths.Values)) { throw 'OriginalEvidenceDigestRequired' }
        Add-LeafAclHostFrozen $Data $relative
        if ($Data.frozen[$relative] -cne $Bindings[$relative]) { throw 'OriginalGroupProvenSourceOrInputChanged' }
    }
}

function New-LeafAclHostContext {
    param($Data, $Retained)
    $inputs = $Data.inputs
    $proposal = $Data.proposal
    $groupPlan = $Data.groupPlan
    $handoff = $Data.authentication
    Assert-LeafAclHostProposal $proposal $Data.proven $groupPlan $Data.frozen $inputs
    Assert-LeafAclHostOriginalProof $groupPlan $Data.groupIntent $Data.groupProof $Data.proven $Data.frozen
    if ($handoff.owner -cne 'avd.profile-authentication.handoff' -or $handoff.status -cne 'Verified' -or -not (Test-LeafProfileEqual $handoff.binding.target $groupPlan.target) -or $handoff.binding.accountId -ine $Data.creator.storageAccountId -or $handoff.binding.shareId -ine $Data.creator.shareId -or $handoff.binding.directoryServiceOptions -cne 'AD' -or $handoff.binding.accountType -cne 'Computer' -or (Get-LeafAclAdminHash $handoff.binding.nativeAdProperties.domainSid) -cne $groupPlan.metadata.domainSidSha256) { throw 'OriginalAuthenticationBindingRequired' }
    $definitionText = [Text.UTF8Encoding]::new($false, $true).GetString([Convert]::FromBase64String($Data.definitionFrame.definitionBase64))
    if ((Get-LeafAclAdminHash $definitionText -Exact) -cne $Data.matchingApproval.definitionSha256) { throw 'OriginalMatchingDefinitionBytesChanged' }
    $definition = ConvertFrom-LeafAclHostJson $definitionText -Limit 8MB
    $first = @($definition.Users | Where-Object { $_.Alias -ceq 'BabakS' })
    if ($first.Count -ne 1 -or $definition.GroupOwnershipMarker -cne ('LeafIT disabled pilot canary; definition=' + $groupPlan.metadata.definitionSha256)) { throw 'OriginalPilotNativeDefinitionRequired' }
    $native = $first[0].NativeDefinition
    if ($native.domainName -ine $inputs.TARGET_AD_DOMAIN_NAME -or $native.groupOuName -isnot [string] -or $native.groupOuName -cnotmatch '^[A-Za-z0-9][A-Za-z0-9 _-]{0,63}$' -or $native.securityGroupName -isnot [string] -or $native.securityGroupName -cnotmatch '^[A-Za-z0-9][A-Za-z0-9 _-]{0,63}$') { throw 'UnresolvedOriginalGroupOuDefinition' }
    $groupOuDn = 'OU=' + $native.groupOuName + ',DC=' + ($native.domainName -replace '\.', ',DC=')
    if ((Get-LeafAclAdminHash ('CN=' + $native.securityGroupName + ',' + $groupOuDn)) -cne $groupPlan.metadata.groupDnSha256 -or (Get-LeafAclAdminHash $inputs.TARGET_AD_DOMAIN_NAME) -cne $groupPlan.metadata.domainSha256 -or $Data.canaryApproval.definitionSha256 -cne $groupPlan.metadata.definitionSha256 -or $Data.canaryApproval.guestSourceSha256 -cne $groupPlan.metadata.originalGuestSourceSha256 -or $Data.canaryApproval.computerSha256 -cne $groupPlan.metadata.computerSha256 -or $Data.canaryApproval.domainSha256 -cne $groupPlan.metadata.domainSha256) { throw 'OriginalProtectedGroupBindingsChanged' }
    if ($Data.memberHandoff.binding.domainSha256 -cne $groupPlan.metadata.domainSha256 -or [string]$Data.memberHandoff.binding.computerSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'OriginalSyncMemberHandoffRequired' }
    $frame = if ($null -ne $Retained) {
        $parsed = Read-LeafAclHostMetadataFrame $Retained
        if ($parsed.value.administratorSam -cne $inputs.TARGET_VM_ADMIN_USERNAME -or -not (Test-LeafProfileEqual $parsed.value.original $groupPlan.metadata)) { throw 'OriginalMetadataOrAdministratorChanged' }
        @{ metadataBase64 = $Retained.metadataBase64; metadataSha256 = $Retained.metadataSha256 }
    } else { New-LeafAclHostMetadataFrame $inputs.TARGET_VM_ADMIN_USERNAME $groupPlan.metadata ([guid]::NewGuid().ToString('N')) }
    $parsed = Read-LeafAclHostMetadataFrame $frame
    $assignmentName = if ($null -ne $Retained) { $Retained.roleAssignmentName } else { [guid]::NewGuid().ToString('D') }
    Assert-LeafAclAdminGuid $assignmentName
    $guestText = [Text.UTF8Encoding]::new($false, $true).GetString($Data.files['identity/dc/Configure-ProfileAclAdministrators.ps1'].bytes)
    $Data.guestSource = $guestText.Replace("`r`n", "`n").TrimEnd([char[]]"`r`n") + "`n"
    $Data.syncSource = Get-LeafAclHostSyncSource
    $syncMetadata = [ordered]@{ computerSha256 = $Data.memberHandoff.binding.computerSha256; domainSha256 = $Data.memberHandoff.binding.domainSha256; groupOuDnSha256 = Get-LeafAclAdminHash $groupOuDn; groupOuDn = $groupOuDn; nonceSha256 = Get-LeafAclAdminHash $parsed.value.nonce -Exact }
    $syncText = ConvertTo-Json -InputObject $syncMetadata -Depth 6 -Compress
    $accountId = $proposal.proposedAdministratorRole.scope.Substring(0, $proposal.proposedAdministratorRole.scope.Length - '/fileServices/default/fileshares/profiles'.Length)
    if ($accountId -ine $Data.creator.storageAccountId -or $Data.creator.shareId -ine ($accountId + '/fileServices/default/shares/profiles') -or -not (Test-LeafProfileEqual $Data.creator.target $groupPlan.target)) { throw 'OriginalPhysicalShareCreatorRequired' }
    $bindings = [ordered]@{}
    foreach ($relative in $Data.frozen.Keys) { if ($relative -cnotin @($paths.Values)) { $bindings[$relative] = $Data.frozen[$relative] } }
    $context = [ordered]@{ schemaVersion = 1; owner = 'identity.profile-acl-administrators'; target = Copy-LeafProfileValue $groupPlan.target; vm = Copy-LeafProfileValue $groupPlan.vm; metadataBase64 = $frame.metadataBase64; metadataSha256 = $frame.metadataSha256; guestSourceSha256 = Get-LeafAclAdminCanonicalSourceHash $Data.guestSource; inputsAndSourcesSha256 = $bindings; originalGroupId = $proposal.pilot.originalGroupId; originalGroupGuidSha256 = $Data.groupProof.result.nativeGroupGuidSha256; accountId = $accountId; shareId = $Data.creator.shareId; roleScope = $proposal.proposedAdministratorRole.scope; roleDefinition = Copy-LeafProfileValue $proposal.proposedAdministratorRole.role; roleAssignmentName = $assignmentName; nativeAdProperties = Copy-LeafProfileValue $handoff.binding.nativeAdProperties; storagePlan = [ordered]@{ target = Copy-LeafProfileValue $groupPlan.target; resourceGroupName = $Data.creator.resourceGroupName; storageAccountName = $Data.creator.storageAccountName }; syncVm = Copy-LeafProfileValue $Data.memberHandoff.vm; syncMetadataBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($syncText)); syncMetadataSha256 = Get-LeafAclAdminHash $syncText -Exact; syncSourceSha256 = Get-LeafAclAdminCanonicalSourceHash $Data.syncSource }
    if ($null -ne $Retained) { foreach ($key in $context.Keys) { if (-not (Test-LeafProfileEqual $context[$key] $Retained[$key])) { throw 'SealedSourceTargetOrInputBindingChanged' } } }
    return $context
}

function Read-LeafAclHostData {
    param($Data)
    foreach ($relative in @($loaded.Keys) + @('identity/Deploy-ProfileAclAdministrators.ps1')) { Add-LeafAclHostFrozen $Data $relative }
    foreach ($relative in $loaded.Keys) { if ($Data.frozen[$relative] -cne $loaded[$relative]) { throw 'LoadedPublicSourceChanged' } }
    Add-LeafAclHostFrozen $Data '.env'
    $Data.inputs = Read-LeafAclHostInputs ([Text.UTF8Encoding]::new($false, $true).GetString($Data.files['.env'].bytes))
    foreach ($pair in @(
        @('proposal', 'private/avd/profile-administrator-preview.json'), @('proven', 'private/avd/profile-permissions-proven-preview.json'),
        @('originalPermission', 'private/avd/profile-permissions-preview.json'), @('groupPlan', 'private/avd/profile-pilot-group-preview.json'),
        @('groupIntent', 'private/avd/profile-pilot-group-intent.json'), @('groupProof', 'private/avd/profile-pilot-group-verification.json'),
        @('authentication', 'private/avd/profile-authentication-handoff.json'), @('creator', 'private/avd/profile-storage-cli-preview.json'),
        @('matchingApproval', 'private/identity/sync/pilot-account-matching-approval.json'), @('definitionFrame', 'private/identity/sync/pilot-account-matching-approval.json.definition.json'),
        @('canaryApproval', 'private/identity/sync/canary-execution-approval.json'), @('memberHandoff', 'private/avd/profile-root-acl-member-handoff-preview.json')
    )) { $Data[$pair[0]] = Read-LeafAclHostDocument $Data $pair[1] }
    foreach ($document in @($Data.originalPermission, $Data.groupPlan, $Data.proven)) { Add-LeafAclHostBindingMap $Data $document.inputsAndSourcesSha256 }
    foreach ($bindings in @($Data.authentication.binding.inputs, $Data.authentication.binding.sources)) { Add-LeafAclHostBindingMap $Data $bindings }
    $retainedPlan = Read-LeafAclHostDocument $Data $paths.plan -Optional
    $retainedState = Read-LeafAclHostDocument $Data $paths.state -Optional
    $retained = if ($null -ne $retainedPlan) { $retainedPlan } elseif ($null -ne $retainedState) { $retainedState.context } else { $null }
    if ($ScopeSelectionRecovery) {
        foreach ($relative in @('private/avd/profile-administrator-member-adapter-plan.json', 'private/avd/profile-administrator-member-adapter-state.json', 'private/avd/profile-administrator-member-adapter-preview.json', 'private/avd/profile-administrator-member-adapter-sync-intent.json', 'private/avd/profile-administrator-host-before-explicit-ou.ps1', 'private/avd/profile-administrator-sync-scope-relation-result.json', 'private/avd/profile-administrator-sync-scope-relation-intent.json', 'private/avd/profile-administrator-sync-scope-diagnostic-result.json')) { Add-LeafAclHostFrozen $Data $relative }
    }
    $Data.context = New-LeafAclHostContext $Data $retained
    if ($MemberSchemaRecovery) { Assert-LeafAclHostMemberRecovery $Data }
    if ($ScopeSelectionRecovery) { Assert-LeafAclHostExplicitOuRecovery $Data }
    $Data.planSha256 = if ($null -ne $retainedPlan) { $Data.frozen[$paths.plan] } else { $null }
    Assert-LeafAclHostFrozen $Data
}

function Assert-LeafAclHostMemberRecovery {
    param($Data)
    $stem = 'private/avd/profile-administrator-native-'
    foreach ($suffix in @('sync-intent', 'sync-proof', 'apply-intent', 'verify-intent', 'result', 'verification', 'role-state', 'role-verification')) { if ([IO.File]::Exists((Join-Path $Data.root ($stem + $suffix + '.json')))) { throw 'MemberAdapterRecoveryRequiresNoMutationOrSyncIntent' } }
    $original = Read-LeafAclHostDocument $Data ($stem + 'plan.json')
    $intent = Read-LeafAclHostDocument $Data ($stem + 'state.json')
    $preview = Read-LeafAclHostDocument $Data ($stem + 'preview.json')
    $archive = 'private/avd/profile-administrator-host-before-member-adapter.ps1'
    Add-LeafAclHostFrozen $Data $archive
    if ($original.previewIntentSha256 -cne $Data.frozen[$stem + 'state.json'] -or $original.previewEvidenceSha256 -cne $Data.frozen[$stem + 'preview.json'] -or $original.inputsAndSourcesSha256['identity/Deploy-ProfileAclAdministrators.ps1'] -cne $Data.frozen[$archive] -or $intent.operation -cne 'Preview' -or $intent.operatorApproved -isnot [bool] -or $intent.operatorApproved -or $intent.unknownOutcomeMustNotReplay -isnot [bool] -or -not $intent.unknownOutcomeMustNotReplay) { throw 'ExactPreWritePreviewAndHostArchiveRequired' }
    if ($intent.metadataBase64 -cne $original.metadataBase64 -or $intent.metadataSha256 -cne $original.metadataSha256 -or $intent.guestSourceSha256 -cne $original.guestSourceSha256 -or $preview.intentSha256 -cne $original.previewIntentSha256 -or $preview.contextSha256 -cne (Get-LeafProfileJsonHash $intent.context) -or $preview.contextSha256 -cne $intent.contextSha256 -or $preview.operation -cne 'Preview' -or -not (Test-LeafProfileEqual $preview.result $original.nativePreview)) { throw 'CompletedReadOnlyPreviewBindingsRequired' }
    Assert-LeafAclHostResult $preview.result $original 'Preview'
    $null = New-LeafAclHostApproval $original
    foreach ($key in $intent.context.Keys) { if (-not (Test-LeafProfileEqual $intent.context[$key] $original[$key])) { throw 'OriginalPreWriteContextChanged' } }
    foreach ($relative in $original.inputsAndSourcesSha256.Keys) {
        if ($relative -ceq 'identity/Deploy-ProfileAclAdministrators.ps1') { continue }
        Add-LeafAclHostFrozen $Data $relative
        if ($Data.frozen[$relative] -cne $original.inputsAndSourcesSha256[$relative]) { throw 'MemberAdapterGuestOrOriginalInputChanged' }
    }
    foreach ($field in @('target', 'vm', 'syncVm', 'originalGroupId', 'originalGroupGuidSha256', 'accountId', 'shareId', 'roleScope', 'roleDefinition', 'guestSourceSha256', 'nativeAdProperties')) { if (-not (Test-LeafProfileEqual $original[$field] $Data.context[$field])) { throw 'MemberAdapterRecoveryCannotChangeScopeOrGuest' } }
    $oldMetadata = Read-LeafAclHostMetadataFrame $original
    $newMetadata = Read-LeafAclHostMetadataFrame $Data.context
    if ($oldMetadata.value.administratorSam -cne $newMetadata.value.administratorSam -or -not (Test-LeafProfileEqual $oldMetadata.value.original $newMetadata.value.original)) { throw 'MemberAdapterAdministratorOrGroupProofChanged' }
    $route = Get-LeafAclHostVmRoute $original.syncVm
    if ($original.syncVm.resourceGroupName -or $original.syncVm.vmInstanceId -or -not $route.vmInstanceId) { throw 'ExactOriginalFullArmMemberShapeRequired' }
}

function Assert-LeafAclHostExplicitOuRecovery {
    param($Data)
    $stem = 'private/avd/profile-administrator-member-adapter-'
    foreach ($suffix in @('sync-proof', 'apply-intent', 'verify-intent', 'result', 'verification', 'role-state', 'role-verification')) {
        $path = Assert-LeafAclHostPath $Data.root ($stem + $suffix + '.json')
        if ([IO.File]::Exists($path) -or [IO.Directory]::Exists($path)) { throw 'ExplicitOuRecoveryRequiresReadOnlyMemberAttempt' }
    }
    $original = Read-LeafAclHostDocument $Data ($stem + 'plan.json')
    $state = Read-LeafAclHostDocument $Data ($stem + 'state.json')
    $preview = Read-LeafAclHostDocument $Data ($stem + 'preview.json')
    $syncIntent = Read-LeafAclHostDocument $Data ($stem + 'sync-intent.json')
    $archive = 'private/avd/profile-administrator-host-before-explicit-ou.ps1'
    Add-LeafAclHostFrozen $Data $archive
    Assert-LeafAclHostKeys $state.context @($Data.context.Keys)
    Assert-LeafAclHostKeys $original (@($state.context.Keys) + @('nativePreview', 'nativePreviewSnapshotBase64', 'nativePreviewSnapshotSha256', 'previewIntentSha256', 'previewEvidenceSha256', 'storageBaseline'))
    Assert-LeafAclHostInteger $original.schemaVersion 1
    if ($original.owner -cne 'identity.profile-acl-administrators' -or $original.previewIntentSha256 -cne $Data.frozen[$stem + 'state.json'] -or $original.previewEvidenceSha256 -cne $Data.frozen[$stem + 'preview.json'] -or $original.inputsAndSourcesSha256['identity/Deploy-ProfileAclAdministrators.ps1'] -cne $Data.frozen[$archive] -or -not (Test-LeafProfileEqual $preview.result $original.nativePreview)) { throw 'ExactMemberPreviewAndExplicitOuHostArchiveRequired' }
    foreach ($key in $state.context.Keys) { if (-not (Test-LeafProfileEqual $state.context[$key] $original[$key])) { throw 'OriginalMemberPreviewContextChanged' } }
    $previous = @{ context = $state.context; plan = $original; planSha256 = $Data.frozen[$stem + 'plan.json'] }
    Assert-LeafAclHostIntent $state (New-LeafAclHostIntent $previous $original 'Preview')
    Assert-LeafAclHostEvidence $previous $preview 'Preview' $original.previewIntentSha256
    $null = New-LeafAclHostApproval $original
    Assert-LeafAclHostIntent $syncIntent (New-LeafAclHostIntent $previous $original 'Sync')
    foreach ($relative in $original.inputsAndSourcesSha256.Keys) {
        if ($relative -ceq 'identity/Deploy-ProfileAclAdministrators.ps1') { continue }
        Add-LeafAclHostFrozen $Data $relative
        if ($Data.frozen[$relative] -cne $original.inputsAndSourcesSha256[$relative]) { throw 'ExplicitOuRecoveryGuestOrOriginalInputChanged' }
    }
    foreach ($field in @('schemaVersion', 'owner', 'target', 'vm', 'syncVm', 'originalGroupId', 'originalGroupGuidSha256', 'accountId', 'shareId', 'roleScope', 'roleDefinition', 'guestSourceSha256', 'nativeAdProperties', 'storagePlan')) { if (-not (Test-LeafProfileEqual $original[$field] $Data.context[$field])) { throw 'ExplicitOuRecoveryCannotChangeScopeOrGuest' } }
    $oldMetadata = Read-LeafAclHostMetadataFrame $original
    $newMetadata = Read-LeafAclHostMetadataFrame $Data.context
    if ($oldMetadata.value.administratorSam -cne $newMetadata.value.administratorSam -or -not (Test-LeafProfileEqual $oldMetadata.value.original $newMetadata.value.original)) { throw 'ExplicitOuRecoveryAdministratorOrGroupProofChanged' }
    $syncText = [Text.UTF8Encoding]::new($false, $true).GetString([Convert]::FromBase64String($original.syncMetadataBase64))
    $oldSync = ConvertFrom-LeafAclHostJson $syncText
    $newSync = ConvertFrom-LeafAclHostJson ([Text.UTF8Encoding]::new($false, $true).GetString([Convert]::FromBase64String($Data.context.syncMetadataBase64)))
    Assert-LeafAclHostKeys $oldSync @('computerSha256', 'domainSha256', 'groupOuDnSha256', 'groupOuDn', 'nonceSha256')
    if ((Get-LeafAclAdminHash $syncText -Exact) -cne $original.syncMetadataSha256 -or $oldSync.nonceSha256 -cne (Get-LeafAclAdminHash $oldMetadata.value.nonce -Exact) -or $original.nativePreview.snapshot.groupOuDnSha256 -cne $oldSync.groupOuDnSha256 -or $original.nativePreview.snapshot.pilotGroupGuidSha256 -cne $original.originalGroupGuidSha256 -or $original.nativePreview.snapshot.pilotGroupSidSha256 -cne $oldMetadata.value.original.cloudGroupSidSha256) { throw 'OriginalMemberSyncMetadataAndSnapshotRequired' }
    foreach ($field in @('computerSha256', 'domainSha256', 'groupOuDnSha256', 'groupOuDn')) { if (-not (Test-LeafProfileEqual $oldSync[$field] $newSync[$field])) { throw 'ExplicitOuRecoverySyncTargetChanged' } }
    $relation = Read-LeafAclHostDocument $Data 'private/avd/profile-administrator-sync-scope-relation-result.json'
    Add-LeafAclHostFrozen $Data 'private/avd/profile-administrator-sync-scope-relation-intent.json'
    $diagnostic = Read-LeafAclHostDocument $Data 'private/avd/profile-administrator-sync-scope-diagnostic-result.json'
    Assert-LeafAclHostKeys $relation @('schemaVersion', 'owner', 'planSha256', 'metadataSha256', 'intentSha256', 'diagnosticResultSha256', 'result', 'syncFiltersChanged', 'directoryWrites', 'roleAssignmentsMade', 'verifiedUtc')
    Assert-LeafAclHostInteger $relation.schemaVersion 1
    if ($relation.owner -cne 'identity.profile-acl-administrators.scope-relation-read' -or $relation.planSha256 -cne $previous.planSha256 -or $relation.metadataSha256 -cne $original.syncMetadataSha256 -or $relation.intentSha256 -cne $Data.frozen['private/avd/profile-administrator-sync-scope-relation-intent.json'] -or $relation.diagnosticResultSha256 -cne $Data.frozen['private/avd/profile-administrator-sync-scope-diagnostic-result.json']) { throw 'ExactReadOnlyOuRelationBindingsRequired' }
    Assert-LeafAclHostKeys $relation.result @('status', 'exactOuIncluded', 'exactOuExcluded', 'excludedAncestorPresent', 'includedCount', 'excludedCount', 'mutationRequests', 'nativeNamesReturned')
    if ($relation.result.status -cne 'RelationRead' -or $diagnostic.owner -cne 'identity.profile-acl-administrators.scope-read-diagnostic' -or $diagnostic.activeSyncStateResultSha256 -isnot [string] -or $diagnostic.activeSyncStateResultSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'CompletedReadOnlyOuRelationRequired' }
    foreach ($field in @('exactOuIncluded', 'excludedAncestorPresent')) { if ($relation.result[$field] -isnot [bool] -or -not $relation.result[$field]) { throw 'ObservedExplicitOuAndAncestorExclusionRequired' } }
    foreach ($field in @('exactOuExcluded', 'nativeNamesReturned')) { if ($relation.result[$field] -isnot [bool] -or $relation.result[$field]) { throw 'ReadOnlyNonExcludedExactOuRequired' } }
    foreach ($field in @('includedCount', 'excludedCount')) { if (($relation.result[$field] -isnot [int] -and $relation.result[$field] -isnot [long]) -or $relation.result[$field] -lt 1) { throw 'ObservedOuRelationCountsRequired' } }
    Assert-LeafAclHostInteger $relation.result.mutationRequests 0
    Assert-LeafAclHostInteger $relation.directoryWrites 0
    Assert-LeafAclHostInteger $relation.roleAssignmentsMade 0
    if ($relation.syncFiltersChanged -isnot [bool] -or $relation.syncFiltersChanged) { throw 'SyncFilterChangesNotAuthorized' }
    $verified = [datetimeoffset]::MinValue
    if ($relation.verifiedUtc -isnot [string] -or -not [datetimeoffset]::TryParseExact($relation.verifiedUtc, 'o', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$verified)) { throw 'OriginalOuRelationTimestampRequired' }
    Assert-LeafAclHostKeys $diagnostic.result @('status', 'reason', 'mutationRequests', 'rawErrorReturned')
    Assert-LeafAclHostInteger $diagnostic.result.mutationRequests 0
    if ($diagnostic.result.status -cne 'Stopped' -or $diagnostic.result.reason -cne 'GroupOuInsideExcludedSyncScope' -or $diagnostic.result.rawErrorReturned -isnot [bool] -or $diagnostic.result.rawErrorReturned) { throw 'ExactFailedReadOnlyScopeDiagnosticRequired' }
}

function Read-LeafAclHostAz {
    param([string[]]$Arguments)
    $runtime.metadataReads++
    return ,(Invoke-LeafProfileAzRead $Arguments)
}

function Assert-LeafAclHostCurrent {
    param($Data, [string]$Operation)
    $runtime.gate = 'FrozenTargetAndVm'
    Assert-LeafAclHostFrozen $Data
    $runtime.metadataReads++
    $context = Get-AzContext -ErrorAction Stop
    Assert-LeafTargetContext $Data.inputs $context
    if ($context.Environment.Name -cne 'AzureCloud') { throw 'OriginalAzureCloudContextRequired' }
    $current = Read-LeafAclHostAz (Get-LeafAuthenticationReadArguments 'Context' $Data.context.storagePlan)
    if ($current.tenantId -ine $Data.context.target.tenantId -or $current.id -ine $Data.context.target.subscriptionId -or $current.environmentName -cne 'AzureCloud' -or $current.state -cne 'Enabled') { throw 'CurrentNativeCliTargetRequired' }
    if ($Operation -ceq 'Role') { return }
    $metadata = Read-LeafAclHostMetadataFrame $Data.context
    foreach ($selection in @( @{ vm = $Data.context.vm; hash = $metadata.value.original.computerSha256; member = $false } ) + $(if ($Operation -ceq 'Apply') { @( @{ vm = $Data.context.syncVm; hash = (ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Data.context.syncMetadataBase64)))).computerSha256; member = $true } ) } else { @() })) {
        $selection.vm = Get-LeafAclHostVmRoute $selection.vm
        $runtime.metadataReads++
        $vm = Get-AzVM -ResourceGroupName $selection.vm.resourceGroupName -Name $selection.vm.name -ErrorAction Stop
        $runtime.metadataReads++
        $power = Get-AzVM -ResourceGroupName $selection.vm.resourceGroupName -Name $selection.vm.name -Status -ErrorAction Stop
        Assert-LeafAclHostVm $selection.vm $vm $power $Data.inputs $selection.hash -Member:$selection.member
    }
}

function Read-LeafAclHostStorage {
    param($Plan)
    $account = Read-LeafAclHostAz (Get-LeafAuthenticationReadArguments 'Account' $Plan.storagePlan)
    $share = Read-LeafAclHostAz (Get-LeafAuthenticationReadArguments 'Share' $Plan.storagePlan)
    Assert-LeafAclHostStorage $Plan $account $share
}

function Read-LeafAclHostRole {
    param($Plan)
    $roles = Read-LeafAclHostAz @('role', 'definition', 'list', '--name', $Plan.roleDefinition.name, '--subscription', $Plan.target.subscriptionId, '--query', '[].{id:id,name:name,roleName:roleName,roleType:roleType,permissions:permissions}')
    if ($roles -isnot [array] -or $roles.Count -ne 1) { throw 'OneExactBuiltInRoleReadRequired' }
    Assert-LeafAclHostRoleDefinition $roles[0] $Plan.roleDefinition $Plan.target.subscriptionId
}

function Read-LeafAclHostRoles {
    param($Plan)
    $roles = Read-LeafAclHostAz @('role', 'assignment', 'list', '--scope', $Plan.roleScope, '--include-inherited', '--fill-principal-name', 'false', '--fill-role-definition-name', 'false', '--subscription', $Plan.target.subscriptionId, '--query', '[].{id:id,principalId:principalId,roleDefinitionId:roleDefinitionId,scope:scope,principalType:principalType,condition:condition,conditionVersion:conditionVersion,description:description}')
    Assert-LeafAclHostAssignments $roles $Plan.target.subscriptionId
    return ,$roles
}

function Invoke-LeafAclHostNative {
    param($Data, $Plan, [string]$Operation, [string]$ApprovalBase64)
    Assert-LeafAclHostFrozen $Data
    $parameters = @{}
    if ($Operation -ceq 'Sync') {
        $source = $Data.syncSource; $vm = $Plan.syncVm
        $parameters.MetadataBase64 = $Plan.syncMetadataBase64
        if ((Get-LeafAclAdminCanonicalSourceHash $source) -cne $Plan.syncSourceSha256) { throw 'FrozenSyncSourceChanged' }
        $runtime.syncRequests++
        $marker = 'LEAFIT_PROFILE_ACL_SYNC='
    } else {
        if ($Operation -cnotin @('Preview', 'Apply', 'Verify')) { throw 'ExactNativeGuestModeRequired' }
        $source = $Data.guestSource; $vm = $Plan.vm
        $parameters.Mode = $Operation; $parameters.MetadataBase64 = $Plan.metadataBase64
        if ((Get-LeafAclAdminCanonicalSourceHash $source) -cne $Plan.guestSourceSha256) { throw 'FrozenAdministratorGuestSourceChanged' }
        if ($Operation -ceq 'Apply') { if ($ApprovalBase64 -cne (New-LeafAclHostApproval $Plan)) { throw 'ExactSevenFieldNativeApprovalRequired' }; $parameters.ApprovalBase64 = $ApprovalBase64; $runtime.directoryWrites = $null }
        elseif ($ApprovalBase64) { throw 'NativeReadOnlyModeCannotCarryApproval' }
        $runtime.guestRequests++
        $marker = 'LEAFIT_PROFILE_ACL_ADMIN='
    }
    $vm = Get-LeafAclHostVmRoute $vm
    $reply = Invoke-AzVMRunCommand -ResourceGroupName $vm.resourceGroupName -VMName $vm.name -CommandId RunPowerShellScript -ScriptString $source -Parameter $parameters -ErrorAction Stop
    return (Read-LeafAclHostMarker $reply $marker)
}

function Invoke-LeafAclHostRoleCreate {
    param($Plan, $Owned)
    $arguments = @(Get-LeafAclHostRoleCreateArguments $Plan $Owned)
    $runtime.roleRequests++
    $runtime.roleAssignmentsMade = $null
    $reply = Invoke-LeafProfileProcess 'az' $arguments
    if ($reply.exitCode -ne 0) { throw 'RoleCreateOutcomeUnknownMustNotReplay' }
}

function New-LeafAclHostIo {
    @{
        Read = { param($Data, $Name); Read-LeafAclHostDocument $Data $paths[$Name] -Optional }
        Save = { param($Data, $Name, $Value); Save-LeafAclHostNew $Data $Name $Value }
        Hash = { param($Data, $Name); $Data.frozen[$paths[$Name]] }
        Check = { param($Data, $Operation); Assert-LeafAclHostCurrent $Data $Operation }
        Native = { param($Data, $Plan, $Operation, $Approval); Invoke-LeafAclHostNative $Data $Plan $Operation $Approval }
        Graph = { param($Data); Read-LeafAclHostAz (Get-LeafAclHostGraphArguments) }
        Storage = { param($Data, $Plan); Read-LeafAclHostStorage $Plan }
        Role = { param($Data, $Plan); Read-LeafAclHostRole $Plan }
        Roles = { param($Data, $Plan); return ,(Read-LeafAclHostRoles $Plan) }
        CreateRole = { param($Data, $Plan, $Owned); Invoke-LeafAclHostRoleCreate $Plan $Owned }
    }
}

function New-LeafAclHostIntent {
    param($Data, $Plan, [string]$Operation)
    $context = $Data.context
    $metadata = Read-LeafAclHostMetadataFrame $context
    $sync = $Operation -ceq 'Sync'
    return [ordered]@{ schemaVersion = 1; owner = $context.owner; operation = $Operation; context = $context; contextSha256 = Get-LeafProfileJsonHash $context; planSha256 = $(if ($Operation -ceq 'Preview') { $null } else { $Data.planSha256 }); guestSourceSha256 = $(if ($sync) { $context.syncSourceSha256 } else { $context.guestSourceSha256 }); metadataBase64 = $(if ($sync) { $context.syncMetadataBase64 } else { $context.metadataBase64 }); metadataSha256 = $(if ($sync) { $context.syncMetadataSha256 } else { $context.metadataSha256 }); vm = $(if ($sync) { $context.syncVm } else { $context.vm }); nonce = $metadata.value.nonce; operatorApproved = ($Operation -ceq 'Apply'); approvalBase64 = $(if ($Operation -ceq 'Apply') { New-LeafAclHostApproval $Plan } else { $null }); guestRequestLimit = 1; unknownOutcomeMustNotReplay = $true }
}

function New-LeafAclHostEvidence {
    param($Data, [string]$Operation, $Result, [string]$IntentHash, [string]$ReconciledVerifyHash)
    $context = $Data.context
    $metadata = Read-LeafAclHostMetadataFrame $context
    return [ordered]@{ schemaVersion = 1; owner = $context.owner; operation = $Operation; contextSha256 = Get-LeafProfileJsonHash $context; planSha256 = $(if ($Operation -ceq 'Preview') { $null } else { $Data.planSha256 }); intentSha256 = $IntentHash; metadataSha256 = $(if ($Operation -ceq 'Sync') { $context.syncMetadataSha256 } else { $context.metadataSha256 }); guestSourceSha256 = $(if ($Operation -ceq 'Sync') { $context.syncSourceSha256 } else { $context.guestSourceSha256 }); nonce = $metadata.value.nonce; result = $Result; reconciledFromVerifyIntentSha256 = $ReconciledVerifyHash; fullWorkloadAcceptance = $false }
}

function Assert-LeafAclHostEvidence {
    param($Data, $Evidence, [string]$Operation, [string]$IntentHash)
    $expected = New-LeafAclHostEvidence $Data $Operation $Evidence.result $IntentHash $Evidence.reconciledFromVerifyIntentSha256
    if (-not (Test-LeafProfileEqual $Evidence $expected) -or $IntentHash -cnotmatch '^[A-F0-9]{64}$') { throw 'ExactNativeEvidenceBindingsRequired' }
    if ($Operation -ceq 'Sync') {
        $metadata = ConvertFrom-LeafAclHostJson ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Data.context.syncMetadataBase64)))
        Assert-LeafAclHostSyncResult $Evidence.result $metadata
    } else { Assert-LeafAclHostResult $Evidence.result $Data.plan $Operation }
}

function Assert-LeafAclHostPlan {
    param($Data, $Plan)
    if ($null -eq $Plan) { throw 'CompletedSealedNativePreviewRequired' }
    Assert-LeafAclHostKeys $Plan (@($Data.context.Keys) + @('nativePreview', 'nativePreviewSnapshotBase64', 'nativePreviewSnapshotSha256', 'previewIntentSha256', 'previewEvidenceSha256', 'storageBaseline'))
    foreach ($key in $Data.context.Keys) { if (-not (Test-LeafProfileEqual $Plan[$key] $Data.context[$key])) { throw 'SealedPlanContextChanged' } }
    Assert-LeafAclHostResult $Plan.nativePreview $Plan 'Preview'
    $null = New-LeafAclHostApproval $Plan
    $metadata = Read-LeafAclHostMetadataFrame $Plan
    $syncMetadata = ConvertFrom-LeafAclHostJson ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Plan.syncMetadataBase64)))
    if ($Plan.nativePreview.snapshot.pilotGroupGuidSha256 -cne $Plan.originalGroupGuidSha256 -or $Plan.nativePreview.snapshot.pilotGroupSidSha256 -cne $metadata.value.original.cloudGroupSidSha256 -or $Plan.nativePreview.snapshot.groupOuDnSha256 -cne $syncMetadata.groupOuDnSha256) { throw 'OriginalPilotAndGroupOuSnapshotRequired' }
    $state = & $Data.io.Read $Data 'state'
    $preview = & $Data.io.Read $Data 'preview'
    Assert-LeafAclHostIntent $state (New-LeafAclHostIntent $Data $Plan 'Preview')
    if ($Plan.previewIntentSha256 -cne (& $Data.io.Hash $Data 'state') -or $Plan.previewEvidenceSha256 -cne (& $Data.io.Hash $Data 'preview') -or -not (Test-LeafProfileEqual $Plan.nativePreview $preview.result)) { throw 'SealedPreviewEvidenceChanged' }
    $Data.plan = $Plan
    Assert-LeafAclHostEvidence $Data $preview 'Preview' $Plan.previewIntentSha256
}

function Invoke-LeafAclHostPreview {
    param($Data)
    $null = & $Data.io.Check $Data 'Preview'
    $plan = & $Data.io.Read $Data 'plan'
    if ($null -ne $plan) { Assert-LeafAclHostPlan $Data $plan; return 'RetainedPreview' }
    $intent = & $Data.io.Read $Data 'state'
    $preview = & $Data.io.Read $Data 'preview'
    $expected = New-LeafAclHostIntent $Data $Data.context 'Preview'
    if ($null -ne $intent) {
        Assert-LeafAclHostIntent $intent $expected
        if ($null -eq $preview) { throw 'NativePreviewOutcomeUnknownMustNotReplay' }
    } elseif ($null -ne $preview) { throw 'OriginalNativePreviewIntentMissing' }
    $storage = & $Data.io.Storage $Data $Data.context
    $null = & $Data.io.Role $Data $Data.context
    if ($null -eq $preview) {
        $null = Get-LeafAclHostCloudGroup (& $Data.io.Graph $Data) '' '' -BeforeCreate
        $null = & $Data.io.Save $Data 'state' $expected
        $null = & $Data.io.Check $Data 'Preview'
        $result = & $Data.io.Native $Data $Data.context 'Preview' $null
        Assert-LeafAclHostResult $result $Data.context 'Preview'
        $preview = New-LeafAclHostEvidence $Data 'Preview' $result (& $Data.io.Hash $Data 'state') $null
        $null = & $Data.io.Save $Data 'preview' $preview
    }
    $Data.plan = $Data.context
    Assert-LeafAclHostEvidence $Data $preview 'Preview' (& $Data.io.Hash $Data 'state')
    $plan = Copy-LeafProfileValue $Data.context
    $plan.nativePreview = $preview.result
    $snapshotText = ConvertTo-Json -InputObject $preview.result.snapshot -Depth 6 -Compress
    $plan.nativePreviewSnapshotBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($snapshotText))
    $plan.nativePreviewSnapshotSha256 = Get-LeafAclAdminHash $snapshotText -Exact
    $plan.previewIntentSha256 = & $Data.io.Hash $Data 'state'
    $plan.previewEvidenceSha256 = & $Data.io.Hash $Data 'preview'
    $plan.storageBaseline = $storage
    Assert-LeafAclHostPlan $Data $plan
    $null = & $Data.io.Save $Data 'plan' $plan
    $Data.planSha256 = & $Data.io.Hash $Data 'plan'
    return 'PreviewVerified'
}

function Read-LeafAclHostNativeProof {
    param($Data)
    $syncIntent = & $Data.io.Read $Data 'sync-intent'
    Assert-LeafAclHostIntent $syncIntent (New-LeafAclHostIntent $Data $Data.plan 'Sync')
    $syncProof = & $Data.io.Read $Data 'sync-proof'
    Assert-LeafAclHostEvidence $Data $syncProof 'Sync' (& $Data.io.Hash $Data 'sync-intent')
    $intent = & $Data.io.Read $Data 'apply-intent'
    if ($null -eq $intent) { throw 'OriginalApprovedApplyIntentRequired' }
    Assert-LeafAclHostIntent $intent (New-LeafAclHostIntent $Data $Data.plan 'Apply')
    $evidence = & $Data.io.Read $Data 'result'
    if ($null -eq $evidence) { return $null }
    Assert-LeafAclHostEvidence $Data $evidence 'Apply' (& $Data.io.Hash $Data 'apply-intent')
    if ($evidence.reconciledFromVerifyIntentSha256) {
        $verifyIntent = & $Data.io.Read $Data 'verify-intent'
        Assert-LeafAclHostIntent $verifyIntent (New-LeafAclHostIntent $Data $Data.plan 'Verify')
        $verify = & $Data.io.Read $Data 'verification'
        if ($evidence.reconciledFromVerifyIntentSha256 -cne (& $Data.io.Hash $Data 'verify-intent')) { throw 'ExactReadOnlyReconciliationIntentRequired' }
        Assert-LeafAclHostEvidence $Data $verify 'Verify' $evidence.reconciledFromVerifyIntentSha256
        if (-not (Test-LeafProfileEqual $verify.result $evidence.result)) { throw 'ExactCompletedVerificationRequired' }
    }
    return $evidence.result
}

function Invoke-LeafAclHostApply {
    param($Data)
    $runtime.gate = 'ApprovedNativeApply'
    $null = & $Data.io.Check $Data 'Apply'
    $intent = & $Data.io.Read $Data 'apply-intent'
    if ($null -ne $intent) {
        $proof = Read-LeafAclHostNativeProof $Data
        if ($null -eq $proof) { throw 'NativeApplyOutcomeUnknownMustNotReplay' }
        return 'RetainedNoChange'
    }
    if ($null -ne (& $Data.io.Read $Data 'result')) { throw 'NativeResultWithoutOwnedIntentRejected' }
    foreach ($name in @('sync-intent', 'sync-proof')) { if ($null -ne (& $Data.io.Read $Data $name)) { throw 'ExistingSyncScopeAttemptMustNotReplay' } }
    $null = Get-LeafAclHostCloudGroup (& $Data.io.Graph $Data) '' '' -BeforeCreate
    $syncIntent = New-LeafAclHostIntent $Data $Data.plan 'Sync'
    $null = & $Data.io.Save $Data 'sync-intent' $syncIntent
    $null = & $Data.io.Check $Data 'Apply'
    $runtime.gate = 'ExistingExplicitGroupOuSelection'
    $syncResult = & $Data.io.Native $Data $Data.plan 'Sync' $null
    if ($syncResult.status -cne 'VerifiedExistingExplicitGroupOuSelection') { throw 'ExistingExplicitGroupOuSelectionUnresolved' }
    $syncEvidence = New-LeafAclHostEvidence $Data 'Sync' $syncResult (& $Data.io.Hash $Data 'sync-intent') $null
    Assert-LeafAclHostEvidence $Data $syncEvidence 'Sync' (& $Data.io.Hash $Data 'sync-intent')
    $null = & $Data.io.Save $Data 'sync-proof' $syncEvidence
    $null = & $Data.io.Check $Data 'Apply'
    $null = Get-LeafAclHostCloudGroup (& $Data.io.Graph $Data) '' '' -BeforeCreate
    $intent = New-LeafAclHostIntent $Data $Data.plan 'Apply'
    $null = & $Data.io.Save $Data 'apply-intent' $intent
    $null = & $Data.io.Check $Data 'Apply'
    $runtime.gate = 'OneApprovedAdministratorGuestApply'
    $result = & $Data.io.Native $Data $Data.plan 'Apply' $intent.approvalBase64
    Assert-LeafAclHostResult $result $Data.plan 'Apply'
    $runtime.directoryWrites = $result.directoryWrites
    $evidence = New-LeafAclHostEvidence $Data 'Apply' $result (& $Data.io.Hash $Data 'apply-intent') $null
    $null = & $Data.io.Save $Data 'result' $evidence
    return $result.status
}

function Invoke-LeafAclHostVerify {
    param($Data)
    $runtime.gate = 'ReadOnlyNativeVerification'
    $null = & $Data.io.Check $Data 'Verify'
    $applyIntent = & $Data.io.Read $Data 'apply-intent'
    Assert-LeafAclHostIntent $applyIntent (New-LeafAclHostIntent $Data $Data.plan 'Apply')
    $intent = & $Data.io.Read $Data 'verify-intent'
    $verification = & $Data.io.Read $Data 'verification'
    $retained = $null -ne $verification
    if ($null -ne $intent) {
        Assert-LeafAclHostIntent $intent (New-LeafAclHostIntent $Data $Data.plan 'Verify')
        if ($null -eq $verification) { throw 'NativeVerificationOutcomeUnknownMustNotReplay' }
    } elseif ($retained) { throw 'OriginalVerificationIntentMissing' }
    if (-not $retained) {
        $intent = New-LeafAclHostIntent $Data $Data.plan 'Verify'
        $null = & $Data.io.Save $Data 'verify-intent' $intent
        $null = & $Data.io.Check $Data 'Verify'
        $result = & $Data.io.Native $Data $Data.plan 'Verify' $null
        Assert-LeafAclHostResult $result $Data.plan 'Verify'
        $verification = New-LeafAclHostEvidence $Data 'Verify' $result (& $Data.io.Hash $Data 'verify-intent') $null
        $previous = Read-LeafAclHostNativeProof $Data
        if ($null -ne $previous -and -not (Test-LeafProfileEqual $previous.snapshot.ownedGroup $result.snapshot.ownedGroup)) { throw 'OwnedNativeGroupChangedSinceApply' }
        $null = & $Data.io.Save $Data 'verification' $verification
    }
    Assert-LeafAclHostEvidence $Data $verification 'Verify' (& $Data.io.Hash $Data 'verify-intent')
    if ($null -eq (& $Data.io.Read $Data 'result')) {
        $evidence = New-LeafAclHostEvidence $Data 'Apply' $verification.result (& $Data.io.Hash $Data 'apply-intent') (& $Data.io.Hash $Data 'verify-intent')
        $null = & $Data.io.Save $Data 'result' $evidence
    }
    $null = Read-LeafAclHostNativeProof $Data
    return $(if ($retained) { 'RetainedVerification' } else { 'VerifiedNoChange' })
}

function Assert-LeafAclHostRoleState {
    param($Data, $State, $Owned, [string]$SidHash)
    Assert-LeafAclHostKeys $State @('schemaVersion', 'owner', 'planSha256', 'contextSha256', 'operatorApproved', 'nativeSidSha256', 'owned', 'baseline', 'unknownOutcomeMustNotReplay')
    Assert-LeafAclHostInteger $State.schemaVersion 1
    if ($State.owner -cne $Data.context.owner -or $State.planSha256 -cne $Data.planSha256 -or $State.contextSha256 -cne (Get-LeafProfileJsonHash $Data.context) -or $State.operatorApproved -isnot [bool] -or -not $State.operatorApproved -or $State.nativeSidSha256 -cne $SidHash -or -not (Test-LeafProfileEqual $State.owned $Owned) -or $State.unknownOutcomeMustNotReplay -isnot [bool] -or -not $State.unknownOutcomeMustNotReplay) { throw 'ExactApprovedRoleIntentRequired' }
    Assert-LeafAclHostAssignments $State.baseline $Data.plan.target.subscriptionId
}

function Invoke-LeafAclHostRole {
    param($Data)
    $runtime.gate = 'ExactShareRole'
    $null = & $Data.io.Check $Data 'Role'
    $proof = Read-LeafAclHostNativeProof $Data
    if ($null -eq $proof) { throw 'CompletedOwnedNativeGroupRequiredBeforeRole' }
    $group = Get-LeafAclHostCloudGroup (& $Data.io.Graph $Data) $proof.snapshot.ownedGroup.sidSha256 $Data.plan.originalGroupId
    if ($null -eq $group) { return 'PendingGroupSynchronization' }
    $null = & $Data.io.Role $Data $Data.plan
    $null = & $Data.io.Storage $Data $Data.plan
    $current = & $Data.io.Roles $Data $Data.plan
    Assert-LeafAclHostAssignments $current $Data.plan.target.subscriptionId
    $owned = New-LeafAclHostOwnedRole $Data.plan $group
    $state = & $Data.io.Read $Data 'role-state'
    $created = $false
    if ($null -eq $state) {
        if ($null -ne (& $Data.io.Read $Data 'role-verification')) { throw 'RoleVerificationWithoutOwnedIntentRejected' }
        foreach ($assignment in $current) {
            if ($assignment.id -ieq $owned.id -or ($assignment.principalId -iin @($group.id, $Data.plan.originalGroupId) -and $assignment.roleDefinitionId -ieq $owned.roleDefinitionId)) { throw 'UnownedOrBroadAdministratorRoleCollision' }
        }
        $state = [ordered]@{ schemaVersion = 1; owner = $Data.context.owner; planSha256 = $Data.planSha256; contextSha256 = Get-LeafProfileJsonHash $Data.context; operatorApproved = $true; nativeSidSha256 = $proof.snapshot.ownedGroup.sidSha256; owned = $owned; baseline = $current; unknownOutcomeMustNotReplay = $true }
        $null = & $Data.io.Save $Data 'role-state' $state
        $null = & $Data.io.Check $Data 'Role'
        $freshGroup = Get-LeafAclHostCloudGroup (& $Data.io.Graph $Data) $proof.snapshot.ownedGroup.sidSha256 $Data.plan.originalGroupId
        if ($null -eq $freshGroup -or $freshGroup.id -ine $group.id) { throw 'NativeCloudGroupChangedBeforeGrant' }
        $null = & $Data.io.Role $Data $Data.plan
        $null = & $Data.io.Storage $Data $Data.plan
        if (-not (Test-LeafProfileEqual @((& $Data.io.Roles $Data $Data.plan) | Sort-Object id -CaseSensitive) @($state.baseline | Sort-Object id -CaseSensitive))) { throw 'RoleBaselineChangedBeforeGrant' }
        $null = & $Data.io.CreateRole $Data $Data.plan $owned
        $created = $true
        $null = & $Data.io.Check $Data 'Role'
        $null = & $Data.io.Role $Data $Data.plan
        $null = & $Data.io.Storage $Data $Data.plan
        $current = & $Data.io.Roles $Data $Data.plan
    }
    Assert-LeafAclHostRoleState $Data $state $owned $proof.snapshot.ownedGroup.sidSha256
    Assert-LeafAclHostRoleReadback $current $state.baseline $owned $Data.plan
    $verification = [ordered]@{ schemaVersion = 1; owner = $Data.context.owner; status = 'VerifiedExactShareRole'; planSha256 = $Data.planSha256; roleStateSha256 = & $Data.io.Hash $Data 'role-state'; nativeResultSha256 = & $Data.io.Hash $Data 'result'; nativeSidSha256 = $proof.snapshot.ownedGroup.sidSha256; cloudGroupId = $group.id; assignment = $owned; baselineSha256 = Get-LeafProfileJsonHash $state.baseline; fullBaselinePlusOwnedPreserved = $true; pilotContributorAndDefaultNonePreserved = $true; fullWorkloadAcceptance = $false }
    $existing = & $Data.io.Read $Data 'role-verification'
    if ($null -eq $existing) { $null = & $Data.io.Save $Data 'role-verification' $verification }
    elseif (-not (Test-LeafProfileEqual $existing $verification)) { throw 'OwnedRoleVerificationChanged' }
    if ($created) { $runtime.roleAssignmentsMade = 1; return 'AssignedExactShareRole' }
    return 'NoChange'
}

function Test-LeafAclHostLifecycle {
    function New-FixtureData {
        $digest = 'A' * 64
        $target = @{ tenantId = '00000000-0000-0000-0000-000000000001'; subscriptionId = '00000000-0000-0000-0000-000000000002' }
        $accountId = '/subscriptions/' + $target.subscriptionId + '/resourceGroups/rg-avd-swc-999/providers/Microsoft.Storage/storageAccounts/stfixtureprofiles999'
        $pilotSid = 'S-1-5-21-1-2-3-1000'; $ownedSid = 'S-1-5-21-1-2-3-1006'
        $groupOuDn = 'OU=FixtureGroups,DC=example,DC=invalid'
        $original = [ordered]@{ nonce = 'b' * 32; definitionSha256 = $digest; originalGuestSourceSha256 = $digest; computerSha256 = $digest; domainSha256 = $digest; groupDnSha256 = $digest; domainSidSha256 = $digest; cloudGroupSidSha256 = Get-LeafAclAdminHash $pilotSid; users = @(@{ logicalAlias = 'BabakS'; guidSha256 = $digest; sidSha256 = $digest }, @{ logicalAlias = 'AndreL'; guidSha256 = $digest; sidSha256 = $digest }) }
        $frame = New-LeafAclHostMetadataFrame 'fixtureadmin' $original ('a' * 32)
        $role = [ordered]@{ id = '/subscriptions/' + $target.subscriptionId + '/providers/Microsoft.Authorization/roleDefinitions/00000000-0000-0000-0000-000000000005'; name = '00000000-0000-0000-0000-000000000005'; roleName = 'Storage File Data SMB Admin'; roleType = 'BuiltInRole'; permissions = @(@{ actions = @(); notActions = @(); dataActions = @('NON_CREDENTIAL_FIXTURE_ACTION'); notDataActions = @() }) }
        $syncMetadata = [ordered]@{ computerSha256 = $digest; domainSha256 = $digest; groupOuDnSha256 = Get-LeafAclAdminHash $groupOuDn; groupOuDn = $groupOuDn; nonceSha256 = Get-LeafAclAdminHash ('a' * 32) -Exact }
        $syncText = ConvertTo-Json -InputObject $syncMetadata -Depth 6 -Compress
        $vm = @{ id = '/subscriptions/' + $target.subscriptionId + '/resourceGroups/rg-identity-swc-999/providers/Microsoft.Compute/virtualMachines/vm-identity-swc-999-dc1'; vmInstanceId = '00000000-0000-0000-0000-000000000008'; name = 'vm-identity-swc-999-dc1'; resourceGroupName = 'rg-identity-swc-999' }
        $syncVm = Copy-LeafProfileValue $vm; $syncVm.name = 'vm-identity-swc-999-sync'; $syncVm.id = $syncVm.id.Replace('-dc1', '-sync'); $syncVm.vmInstanceId = '00000000-0000-0000-0000-000000000009'
        $context = [ordered]@{ schemaVersion = 1; owner = 'identity.profile-acl-administrators'; target = $target; vm = $vm; metadataBase64 = $frame.metadataBase64; metadataSha256 = $frame.metadataSha256; guestSourceSha256 = $digest; inputsAndSourcesSha256 = @{ '.env' = $digest; 'identity/Deploy-ProfileAclAdministrators.ps1' = $digest }; originalGroupId = '00000000-0000-0000-0000-000000000003'; originalGroupGuidSha256 = $digest; accountId = $accountId; shareId = $accountId + '/fileServices/default/shares/profiles'; roleScope = $accountId + '/fileServices/default/fileshares/profiles'; roleDefinition = $role; roleAssignmentName = '00000000-0000-0000-0000-000000000006'; nativeAdProperties = @{ domainName = 'example.invalid'; accountType = 'Computer' }; storagePlan = @{ target = $target; resourceGroupName = 'rg-avd-swc-999'; storageAccountName = 'stfixtureprofiles999' }; syncVm = $syncVm; syncMetadataBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($syncText)); syncMetadataSha256 = Get-LeafAclAdminHash $syncText -Exact; syncSourceSha256 = $digest }
        $snapshot = [ordered]@{}
        foreach ($field in $snapshotFields) { $snapshot[$field] = if ($field -ceq 'collisionCount') { 0 } elseif ($field.EndsWith('Sha256', [StringComparison]::Ordinal)) { $digest } else { $true } }
        $snapshot.groupOuDnSha256 = $syncMetadata.groupOuDnSha256; $snapshot.pilotGroupSidSha256 = $original.cloudGroupSidSha256
        $preview = [ordered]@{ schemaVersion = 1; status = 'PreviewVerified'; nonce = 'a' * 32; snapshot = $snapshot; directoryWrites = 0; credentialsRead = $false }
        $complete = Copy-LeafProfileValue $preview
        $complete.status = 'AppliedGroupAndMembership'; $complete.directoryWrites = 2; $complete.snapshot.collisionCount = 1
        $complete.snapshot.ownedGroup = [ordered]@{ guidSha256 = 'C' * 64; sidSha256 = Get-LeafAclAdminHash $ownedSid; memberCount = 1; ownerMarkerVerified = $true; placementVerified = $true }
        $group = [ordered]@{ id = '00000000-0000-0000-0000-000000000004'; displayName = 'Profile ACL Administrators'; onPremisesSamAccountName = 'ProfileAclAdmins'; onPremisesSyncEnabled = $true; securityEnabled = $true; mailEnabled = $false; groupTypes = @(); isAssignableToRole = $false; onPremisesSecurityIdentifier = $ownedSid }
        $fixture = @{ records = [ordered]@{}; hashes = @{}; context = $context; preview = $preview; complete = $complete; nativeCreated = $false; synchronized = $true; group = $group; fault = ''; calls = @{ Preview = 0; Apply = 0; Verify = 0; Sync = 0; Role = 0; Graph = 0 }; saves = 0; assignments = @(); role = $role; syncMetadata = $syncMetadata; account = @{ id = $accountId; name = 'stfixtureprofiles999'; type = 'Microsoft.Storage/storageAccounts'; location = 'swedencentral'; azureFilesIdentityBasedAuthentication = @{ directoryServiceOptions = 'AD'; defaultSharePermission = 'None'; activeDirectoryProperties = $context.nativeAdProperties } }; share = @{ id = $context.shareId; name = 'profiles'; enabledProtocols = 'SMB'; deleted = $false } }
        $data = @{ context = $context; fixture = $fixture; plan = $null; planSha256 = $null; io = @{} }
        $data.io.Read = { param($Data, $Name); if ($Data.fixture.records.Contains($Name)) { Copy-LeafProfileValue $Data.fixture.records[$Name] } }
        $data.io.Hash = { param($Data, $Name); $Data.fixture.hashes[$Name] }
        $data.io.Save = {
            param($Data, $Name, $Value)
            if ($Data.fixture.records.Contains($Name)) { throw 'FixtureImmutableRecordOverwrite' }
            if ($Data.fixture.fault -ceq ('Save-' + $Name)) { throw 'FixtureSaveOutcomeUnknown' }
            $text = ConvertTo-Json -InputObject $Value -Depth 12 -Compress
            $Data.fixture.records[$Name] = ConvertFrom-LeafAclHostJson $text
            $Data.fixture.hashes[$Name] = Get-LeafAclAdminHash $text -Exact
            $Data.fixture.saves++
        }
        $data.io.Check = {
            param($Data, $Operation)
            if ($Data.fixture.fault -ceq 'SourceChanged' -or ($Data.fixture.fault -ceq 'IdentityBeforeApply' -and $Data.fixture.records.Contains('apply-intent'))) { throw 'FixtureSourceOrIdentityChanged' }
        }
        $data.io.Native = {
            param($Data, $Plan, $Operation, $Approval)
            $intentName = switch ($Operation) { Preview { 'state' }; Apply { 'apply-intent' }; Verify { 'verify-intent' }; Sync { 'sync-intent' } }
            if (-not $Data.fixture.records.Contains($intentName)) { throw 'FixtureWriteAheadIntentMissing' }
            Assert-LeafAclHostIntent $Data.fixture.records[$intentName] (New-LeafAclHostIntent $Data $Plan $Operation)
            $Data.fixture.calls[$Operation]++
            if ($Data.fixture.fault -ceq ('Unknown-' + $Operation) -and $Operation -cne 'Apply') { throw 'FixtureNativeTransportUnknown' }
            if ($Operation -ceq 'Sync') {
                $scope = [pscustomobject]@{ ContainerInclusionList = @($Data.fixture.syncMetadata.groupOuDn); ContainerExclusionList = @('DC=example,DC=invalid'); ObjectClasses = @('user', 'group', 'computer') }
                $connector = [pscustomobject]@{ ConnectorTypeName = 'AD'; Partitions = @([pscustomobject]@{ Selected = $true; ConnectorPartitionScope = $scope }) }
                $result = Copy-LeafProfileValue (Get-LeafAclSyncProjection ([pscustomobject]$Data.fixture.syncMetadata) ([pscustomobject]@{ SyncCycleEnabled = $true; StagingModeEnabled = $false; SchedulerSuspended = $false }) @($connector))
                if ($Data.fixture.fault -ceq 'SyncLegacyStatus') { $result.status = 'VerifiedExistingActiveSyncScope' }
                if ($Data.fixture.fault -ceq 'SyncAncestorString') { $result.ancestorExclusionPresent = 'true' }
                if ($Data.fixture.fault -ceq 'SyncDirectExclusion') { $result.groupOuDirectlyExcluded = $true }
                return $result
            }
            if ($Operation -ceq 'Preview') { return (Copy-LeafProfileValue $Data.fixture.preview) }
            if ($Operation -ceq 'Apply') {
                if ($Approval -cne (New-LeafAclHostApproval $Plan) -or -not $Data.fixture.records.Contains('sync-proof')) { throw 'FixtureApprovalOrActiveScopeMissing' }
                $Data.fixture.nativeCreated = $true
                if ($Data.fixture.fault -ceq 'Unknown-Apply') { throw 'FixtureNativeTransportUnknown' }
            } elseif (-not $Data.fixture.nativeCreated -or $Approval) { throw 'FixtureCompletedReadOnlyVerificationRequired' }
            $result = Copy-LeafProfileValue $Data.fixture.complete
            if ($Operation -ceq 'Verify') { $result.status = 'VerifiedNoChange'; $result.directoryWrites = 0 }
            if ($Data.fixture.fault -ceq 'NativeOuChanged') { $result.snapshot.groupOuGuidSha256 = 'E' * 64 }
            $reply = @{ Value = @(@{ Code = 'ComponentStatus/StdOut/succeeded'; Message = 'LEAFIT_PROFILE_ACL_ADMIN=' + (ConvertTo-Json -InputObject $result -Depth 6 -Compress) }) }
            Read-LeafAclHostMarker $reply
        }
        $data.io.Graph = { param($Data); $Data.fixture.calls.Graph++; if ($Data.fixture.nativeCreated -and $Data.fixture.synchronized) { @{ '@odata.count' = 1; value = @($Data.fixture.group) } } else { @{ '@odata.count' = 0; value = @() } } }
        $data.io.Storage = { param($Data, $Plan); Assert-LeafAclHostStorage $Plan $Data.fixture.account $Data.fixture.share }
        $data.io.Role = { param($Data, $Plan); Assert-LeafAclHostRoleDefinition $Data.fixture.role $Plan.roleDefinition $Plan.target.subscriptionId }
        $data.io.Roles = { param($Data, $Plan); return ,(Copy-LeafProfileValue $Data.fixture.assignments) }
        $data.io.CreateRole = {
            param($Data, $Plan, $Owned)
            if (-not $Data.fixture.records.Contains('role-state')) { throw 'FixtureRoleIntentMissing' }
            $null = Get-LeafAclHostRoleCreateArguments $Plan $Owned
            $Data.fixture.calls.Role++
            if ($Data.fixture.fault -cne 'UnknownRoleAbsent') { $Data.fixture.assignments += (Copy-LeafProfileValue $Owned) }
            if ($Data.fixture.fault -cin @('UnknownRoleAbsent', 'UnknownRoleCreated')) { throw 'FixtureRoleCreateUnknown' }
        }
        return $data
    }
    function Invoke-FixturePreview {
        param($Data)
        $status = Invoke-LeafAclHostPreview $Data
        Assert-LeafAclHostPlan $Data $Data.fixture.records.plan
        if ($status -cne 'PreviewVerified' -or $Data.fixture.calls.Preview -ne 1 -or $Data.plan.metadataBase64 -cne $Data.context.metadataBase64) { throw 'FixtureStablePreviewFailed' }
    }
    function Assert-FixtureLifecycleRejected {
        param([scriptblock]$Action)
        $rejected = $false; try { $null = & $Action } catch { $rejected = $true }
        if (-not $rejected) { throw 'FixtureUnsafeLifecycleAccepted' }
    }
    $checks = 0
    $data = New-FixtureData
    Invoke-FixturePreview $data; $checks++
    $saves = $data.fixture.saves
    if ((Invoke-LeafAclHostPreview $data) -cne 'RetainedPreview' -or $data.fixture.calls.Preview -ne 1 -or $data.fixture.saves -ne $saves) { throw 'FixturePreviewReplayDetected' }; $checks++
    if ((Invoke-LeafAclHostApply $data) -cne 'AppliedGroupAndMembership' -or $data.fixture.calls.Sync -ne 1 -or $data.fixture.calls.Apply -ne 1) { throw 'FixtureApprovedApplyFailed' }; $checks++
    $saves = $data.fixture.saves
    if ((Invoke-LeafAclHostApply $data) -cne 'RetainedNoChange' -or $data.fixture.calls.Sync -ne 1 -or $data.fixture.calls.Apply -ne 1 -or $data.fixture.saves -ne $saves) { throw 'FixtureApplyReplayDetected' }; $checks++
    $data.fixture.synchronized = $false
    if ((Invoke-LeafAclHostRole $data) -cne 'PendingGroupSynchronization' -or $data.fixture.calls.Role -or $data.fixture.records.Contains('role-state') -or $data.fixture.saves -ne $saves) { throw 'FixturePendingSyncWroteStateOrRole' }; $checks++
    $data.fixture.synchronized = $true
    if ((Invoke-LeafAclHostRole $data) -cne 'AssignedExactShareRole' -or $data.fixture.calls.Role -ne 1) { throw 'FixtureRoleApplyFailed' }; $checks++
    $saves = $data.fixture.saves
    if ((Invoke-LeafAclHostRole $data) -cne 'NoChange' -or $data.fixture.calls.Role -ne 1 -or $data.fixture.saves -ne $saves) { throw 'FixtureRoleReplayDetected' }; $checks++
    if ((Invoke-LeafAclHostVerify $data) -cne 'VerifiedNoChange' -or $data.fixture.calls.Verify -ne 1) { throw 'FixtureReadOnlyVerifyFailed' }; $checks++
    if ((Invoke-LeafAclHostVerify $data) -cne 'RetainedVerification' -or $data.fixture.calls.Verify -ne 1) { throw 'FixtureVerifyReplayDetected' }; $checks++
    foreach ($case in @('Unknown-Preview', 'Unknown-Sync', 'Unknown-Apply', 'IdentityBeforeApply', 'NativeOuChanged', 'Save-result', 'SourceChanged', 'SyncLegacyStatus', 'SyncAncestorString', 'SyncDirectExclusion')) {
        $data = New-FixtureData
        if ($case -cne 'Unknown-Preview') { Invoke-FixturePreview $data }
        $data.fixture.fault = $case
        $operation = if ($case -ceq 'Unknown-Preview') { 'Preview' } else { 'Apply' }
        Assert-FixtureLifecycleRejected { if ($operation -ceq 'Preview') { Invoke-LeafAclHostPreview $data } else { Invoke-LeafAclHostApply $data } }; $checks++
        if ($case -clike 'Sync*' -and ($data.fixture.calls.Apply -or $data.fixture.records.Contains('apply-intent') -or $data.fixture.records.Contains('sync-proof'))) { throw 'FixtureInvalidSyncProofAllowedCreateIntent' }
        $calls = Get-LeafProfileJsonHash $data.fixture.calls
        $data.fixture.fault = ''
        if ($case -ceq 'SourceChanged') { $data.fixture.fault = 'SourceChanged' }
        Assert-FixtureLifecycleRejected { if ($operation -ceq 'Preview') { Invoke-LeafAclHostPreview $data } else { Invoke-LeafAclHostApply $data } }
        if ((Get-LeafProfileJsonHash $data.fixture.calls) -cne $calls) { throw 'FixtureUnknownRequestReplayed' }; $checks++
        if ($case -cin @('Unknown-Apply', 'Save-result')) {
            $data.fixture.fault = ''
            if ((Invoke-LeafAclHostVerify $data) -cne 'VerifiedNoChange' -or $data.fixture.calls.Apply -ne 1 -or $data.fixture.calls.Verify -ne 1 -or -not $data.fixture.records.result.reconciledFromVerifyIntentSha256) { throw 'FixtureReadOnlyReconciliationFailed' }
            if ((Invoke-LeafAclHostApply $data) -cne 'RetainedNoChange' -or $data.fixture.calls.Apply -ne 1) { throw 'FixtureReconciledApplyReplayed' }; $checks++
        }
    }
    foreach ($case in @('UnknownRoleCreated', 'UnknownRoleAbsent')) {
        $data = New-FixtureData
        Invoke-FixturePreview $data
        $null = Invoke-LeafAclHostApply $data
        $data.fixture.fault = $case
        Assert-FixtureLifecycleRejected { Invoke-LeafAclHostRole $data }; $checks++
        if (-not $data.fixture.records.Contains('role-state') -or $data.fixture.records.Contains('role-verification') -or $data.fixture.calls.Role -ne 1) { throw 'FixtureUnknownRoleIntentLost' }
        $data.fixture.fault = ''
        if ($case -ceq 'UnknownRoleCreated') {
            if ((Invoke-LeafAclHostRole $data) -cne 'NoChange') { throw 'FixtureExactOwnedRoleReconciliationFailed' }
        } else { Assert-FixtureLifecycleRejected { Invoke-LeafAclHostRole $data } }
        if ($data.fixture.calls.Role -ne 1) { throw 'FixtureUnknownRoleReplayed' }; $checks++
    }
    $data = New-FixtureData; Invoke-FixturePreview $data; $null = Invoke-LeafAclHostApply $data
    $data.fixture.fault = 'Unknown-Verify'
    Assert-FixtureLifecycleRejected { Invoke-LeafAclHostVerify $data }; $checks++
    $data.fixture.fault = ''
    Assert-FixtureLifecycleRejected { Invoke-LeafAclHostVerify $data }
    if ($data.fixture.calls.Verify -ne 1) { throw 'FixtureUnknownVerificationReplayed' }; $checks++
    $data = New-FixtureData; Invoke-FixturePreview $data; $null = Invoke-LeafAclHostApply $data; $null = Invoke-LeafAclHostRole $data
    $data.fixture.assignments[0].description = 'NON_CREDENTIAL_UNRELATED_CHANGE'
    Assert-FixtureLifecycleRejected { Invoke-LeafAclHostRole $data }
    if ($data.fixture.calls.Role -ne 1) { throw 'FixtureRolePreservationRetriedCreate' }; $checks++
    $data = New-FixtureData; Invoke-FixturePreview $data
    $data.fixture.nativeCreated = $true
    Assert-FixtureLifecycleRejected { Invoke-LeafAclHostApply $data }
    if ($data.fixture.calls.Sync -or $data.fixture.calls.Apply -or $data.fixture.records.Contains('apply-intent')) { throw 'FixtureCloudCollisionBeforeNativeCreateAccepted' }; $checks++
    $checks += & {
        function Assert-LeafAclHostPath {
            param($RootPath, $Relative)
            if ($Relative -ceq $recovery.forbidden) { return $PSCommandPath }
            Join-Path $RootPath $Relative
        }
        function Add-LeafAclHostFrozen {
            param($Data, $Relative)
            if (-not $Data.hashes.Contains($Relative)) { throw 'FixtureUnexpectedRecoveryFileRead' }
            $Data.frozen[$Relative] = $Data.hashes[$Relative]
        }
        function Read-LeafAclHostDocument {
            param($Data, $Relative)
            Add-LeafAclHostFrozen $Data $Relative
            if (-not $Data.documents.Contains($Relative)) { throw 'FixtureExactRecoveryDocumentRequired' }
            Copy-LeafProfileValue $Data.documents[$Relative]
        }
        $data = New-FixtureData
        $data.context.inputsAndSourcesSha256['identity/dc/Configure-ProfileAclAdministrators.ps1'] = 'D' * 64
        Invoke-FixturePreview $data
        $null = & $data.io.Save $data 'sync-intent' (New-LeafAclHostIntent $data $data.plan 'Sync')
        $stem = 'private/avd/profile-administrator-member-adapter-'
        $archive = 'private/avd/profile-administrator-host-before-explicit-ou.ps1'
        $relationPath = 'private/avd/profile-administrator-sync-scope-relation-result.json'
        $relationIntentPath = 'private/avd/profile-administrator-sync-scope-relation-intent.json'
        $diagnosticPath = 'private/avd/profile-administrator-sync-scope-diagnostic-result.json'
        $recovery = @{ root = Join-Path ([IO.Path]::GetTempPath()) ('leafit-ou-synthetic-' + [guid]::NewGuid().ToString('N')); context = Copy-LeafProfileValue $data.context; documents = [ordered]@{}; hashes = [ordered]@{}; frozen = [ordered]@{}; forbidden = '' }
        foreach ($name in @('plan', 'state', 'preview', 'sync-intent')) { $recovery.documents[$stem + $name + '.json'] = Copy-LeafProfileValue $data.fixture.records[$name]; $recovery.hashes[$stem + $name + '.json'] = $data.fixture.hashes[$name] }
        foreach ($relative in $data.context.inputsAndSourcesSha256.Keys) { $recovery.hashes[$relative] = $data.context.inputsAndSourcesSha256[$relative] }
        $recovery.hashes[$archive] = $data.context.inputsAndSourcesSha256['identity/Deploy-ProfileAclAdministrators.ps1']
        $recovery.context.inputsAndSourcesSha256['identity/Deploy-ProfileAclAdministrators.ps1'] = 'B' * 64
        $recovery.context.syncSourceSha256 = 'B' * 64
        $recovery.documents[$diagnosticPath] = @{ owner = 'identity.profile-acl-administrators.scope-read-diagnostic'; activeSyncStateResultSha256 = 'E' * 64; result = @{ status = 'Stopped'; reason = 'GroupOuInsideExcludedSyncScope'; mutationRequests = 0; rawErrorReturned = $false } }
        $recovery.hashes[$diagnosticPath] = Get-LeafProfileJsonHash $recovery.documents[$diagnosticPath]
        $recovery.hashes[$relationIntentPath] = 'F' * 64
        $recovery.documents[$relationPath] = @{ schemaVersion = 1; owner = 'identity.profile-acl-administrators.scope-relation-read'; planSha256 = $data.planSha256; metadataSha256 = $data.plan.syncMetadataSha256; intentSha256 = $recovery.hashes[$relationIntentPath]; diagnosticResultSha256 = $recovery.hashes[$diagnosticPath]; result = @{ status = 'RelationRead'; exactOuIncluded = $true; exactOuExcluded = $false; excludedAncestorPresent = $true; includedCount = 1; excludedCount = 1; mutationRequests = 0; nativeNamesReturned = $false }; syncFiltersChanged = $false; directoryWrites = 0; roleAssignmentsMade = 0; verifiedUtc = '2000-01-01T00:00:00.0000000+00:00' }
        $recovery.hashes[$relationPath] = Get-LeafProfileJsonHash $recovery.documents[$relationPath]
        $seed = Copy-LeafProfileValue $recovery
        $localChecks = 0
        Assert-LeafAclHostExplicitOuRecovery $recovery; $localChecks++
        foreach ($case in @('Archive', 'Guest', 'Input', 'PreviewHash', 'PreviewResult', 'SyncOperation', 'SyncPlan', 'SyncApproval', 'SyncVm', 'Scope', 'Administrator', 'Metadata', 'RelationPlan', 'RelationMetadata', 'RelationIntent', 'RelationDiagnostic', 'RelationBoolean', 'RelationExclusion', 'RelationCount', 'FilterChange', 'DirectoryWrite', 'RoleWrite', 'Diagnostic', 'DiagnosticReference', 'Timestamp')) {
            $recovery = Copy-LeafProfileValue $seed
            switch ($case) {
                Archive { $recovery.hashes[$archive] = 'C' * 64 }
                Guest { $recovery.hashes['identity/dc/Configure-ProfileAclAdministrators.ps1'] = 'C' * 64 }
                Input { $recovery.hashes['.env'] = 'C' * 64 }
                PreviewHash { $recovery.hashes[$stem + 'preview.json'] = 'C' * 64 }
                PreviewResult { $recovery.documents[$stem + 'preview.json'].result.directoryWrites = 1 }
                SyncOperation { $recovery.documents[$stem + 'sync-intent.json'].operation = 'Apply' }
                SyncPlan { $recovery.documents[$stem + 'sync-intent.json'].planSha256 = 'C' * 64 }
                SyncApproval { $recovery.documents[$stem + 'sync-intent.json'].operatorApproved = $true }
                SyncVm { $recovery.documents[$stem + 'sync-intent.json'].vm.name = 'other' }
                Scope { $recovery.context.roleScope = $recovery.context.accountId }
                Administrator { $recovery.context.metadataBase64 = $recovery.context.metadataBase64 + 'A' }
                Metadata { $recovery.documents[$stem + 'plan.json'].syncMetadataSha256 = 'C' * 64 }
                RelationPlan { $recovery.documents[$relationPath].planSha256 = 'C' * 64 }
                RelationMetadata { $recovery.documents[$relationPath].metadataSha256 = 'C' * 64 }
                RelationIntent { $recovery.hashes[$relationIntentPath] = 'C' * 64 }
                RelationDiagnostic { $recovery.hashes[$diagnosticPath] = 'C' * 64 }
                RelationBoolean { $recovery.documents[$relationPath].result.excludedAncestorPresent = 'true' }
                RelationExclusion { $recovery.documents[$relationPath].result.exactOuExcluded = $true }
                RelationCount { $recovery.documents[$relationPath].result.includedCount = '1' }
                FilterChange { $recovery.documents[$relationPath].syncFiltersChanged = $true }
                DirectoryWrite { $recovery.documents[$relationPath].directoryWrites = 1 }
                RoleWrite { $recovery.documents[$relationPath].roleAssignmentsMade = 1 }
                Diagnostic { $recovery.documents[$diagnosticPath].result.mutationRequests = 1 }
                DiagnosticReference { $recovery.documents[$diagnosticPath].activeSyncStateResultSha256 = $null }
                Timestamp { $recovery.documents[$relationPath].verifiedUtc = 'unknown' }
            }
            Assert-FixtureLifecycleRejected { Assert-LeafAclHostExplicitOuRecovery $recovery }; $localChecks++
        }
        foreach ($suffix in @('sync-proof', 'apply-intent', 'verify-intent', 'result', 'verification', 'role-state', 'role-verification')) {
            $recovery = Copy-LeafProfileValue $seed
            $recovery.forbidden = $stem + $suffix + '.json'
            Assert-FixtureLifecycleRejected { Assert-LeafAclHostExplicitOuRecovery $recovery }; $localChecks++
        }
        $localChecks
    }
    $runtime.directoryWrites = 0; $runtime.roleAssignmentsMade = 0; $runtime.gate = 'PublicSource'
    return $checks
}

function Test-LeafAclHostGates {
    $checks = 0
    $subscription = '00000000-0000-0000-0000-000000000002'
    $tenant = '00000000-0000-0000-0000-000000000001'
    $inputs = Read-LeafAclHostInputs ("TARGET_TENANT_ID=$tenant`nTARGET_SUBSCRIPTION_ID=$subscription`nTARGET_VM_ADMIN_USERNAME=fixtureadmin`nTARGET_AD_DOMAIN_NAME=example.invalid`nTARGET_LOCATION=swedencentral`nTARGET_REGION_CODE=swc`nTARGET_INSTANCE=999`nTARGET_VM_ADMIN_PASSWORD=NON_CREDENTIAL_DO_NOT_SELECT")
    if ($inputs.Count -ne 7 -or $inputs.ContainsKey('TARGET_VM_ADMIN_PASSWORD')) { throw 'FixtureAllowlistFailed' }; $checks++
    $normalized = Read-LeafAclHostInputs ("TARGET_TENANT_ID=AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA`nTARGET_SUBSCRIPTION_ID=$subscription`nTARGET_VM_ADMIN_USERNAME=fixtureadmin`nTARGET_AD_DOMAIN_NAME=example.invalid`nTARGET_LOCATION=swedencentral`nTARGET_REGION_CODE=swc`nTARGET_INSTANCE=999")
    if ($normalized.TARGET_TENANT_ID -cne 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa') { throw 'FixtureTargetGuidNormalizationFailed' }; $checks++
    $accountId = '/subscriptions/' + $subscription + '/resourceGroups/rg-avd-swc-999/providers/Microsoft.Storage/storageAccounts/stfixtureprofiles999'
    $role = [ordered]@{ id = '/subscriptions/' + $subscription + '/providers/Microsoft.Authorization/roleDefinitions/00000000-0000-0000-0000-000000000005'; name = '00000000-0000-0000-0000-000000000005'; roleName = 'Storage File Data SMB Admin'; roleType = 'BuiltInRole'; permissions = @(@{ actions = @(); notActions = @(); dataActions = @('NON_CREDENTIAL_FIXTURE_ACTION'); notDataActions = @() }) }
    $pilotId = '00000000-0000-0000-0000-000000000003'
    $plan = @{ target = @{ tenantId = $tenant; subscriptionId = $subscription }; originalGroupId = $pilotId; accountId = $accountId; shareId = $accountId + '/fileServices/default/shares/profiles'; roleScope = $accountId + '/fileServices/default/fileshares/profiles'; roleDefinition = $role; roleAssignmentName = '00000000-0000-0000-0000-000000000006'; storagePlan = @{ storageAccountName = 'stfixtureprofiles999' }; nativeAdProperties = @{ domainName = 'example.invalid'; accountType = 'Computer' } }
    $group = [ordered]@{ id = '00000000-0000-0000-0000-000000000004'; displayName = 'Profile ACL Administrators'; onPremisesSamAccountName = 'ProfileAclAdmins'; onPremisesSyncEnabled = $true; securityEnabled = $true; mailEnabled = $false; groupTypes = @(); isAssignableToRole = $false; onPremisesSecurityIdentifier = 'S-1-5-21-1-2-3-1001' }
    $reply = @{ '@odata.count' = 1; value = @($group) }
    $sidHash = Get-LeafAclAdminHash $group.onPremisesSecurityIdentifier
    $valid = Get-LeafAclHostCloudGroup $reply $sidHash $pilotId
    if ($valid.id -cne $group.id) { throw 'FixtureNativeCloudSidMatchFailed' }; $checks++
    foreach ($case in @('Pending', 'Ambiguous', 'Paging', 'MissingCount', 'CountMismatch', 'WrongSid', 'Pilot', 'WrongName', 'WrongSam', 'Unsynced', 'StringFlag', 'RoleAssignable', 'Mail', 'GroupTypes', 'ExtraField')) {
        $changed = Copy-LeafProfileValue $reply
        switch ($case) {
            Pending { $changed.value = @(); $changed['@odata.count'] = 0 }
            Ambiguous { $changed.value += $changed.value[0]; $changed['@odata.count'] = 2 }
            Paging { $changed['@odata.nextLink'] = 'NON_CREDENTIAL_NEXT_PAGE' }
            MissingCount { $changed.Remove('@odata.count') }
            CountMismatch { $changed['@odata.count'] = 2 }
            WrongSid { $changed.value[0].onPremisesSecurityIdentifier = 'S-1-5-21-1-2-3-1009' }
            Pilot { $changed.value[0].id = $pilotId }
            WrongName { $changed.value[0].displayName = 'Other' }
            WrongSam { $changed.value[0].onPremisesSamAccountName = 'Other' }
            Unsynced { $changed.value[0].onPremisesSyncEnabled = $false }
            StringFlag { $changed.value[0].securityEnabled = 'true' }
            RoleAssignable { $changed.value[0].isAssignableToRole = $true }
            Mail { $changed.value[0].mailEnabled = $true }
            GroupTypes { $changed.value[0].groupTypes = @('Unified') }
            ExtraField { $changed.value[0].members = @() }
        }
        $rejected = $false
        try { $candidate = Get-LeafAclHostCloudGroup $changed $sidHash $pilotId } catch { $rejected = $true }
        if (($case -ceq 'Pending') -eq $rejected -or ($case -ceq 'Pending' -and $null -ne $candidate)) { throw 'FixtureCloudGroupGateFailed' }; $checks++
    }
    $rejected = $false; try { $null = Get-LeafAclHostCloudGroup $reply '' '' -BeforeCreate } catch { $rejected = $true }
    if (-not $rejected) { throw 'FixturePreCreateCloudCollisionAccepted' }; $checks++
    $arguments = @(Get-LeafAclHostGraphArguments)
    if ($arguments -cnotcontains 'ConsistencyLevel=eventual' -or $arguments -cnotcontains '$count=true' -or $arguments -cnotcontains '$top=2' -or @($arguments | Where-Object { $_ -like '$filter=*' })[0] -cne '$filter=displayName eq ''Profile ACL Administrators'' or onPremisesSamAccountName eq ''ProfileAclAdmins''') { throw 'FixtureAdvancedGraphQueryRequired' }; $checks++
    $owned = New-LeafAclHostOwnedRole $plan $group
    $baseline = @([ordered]@{ id = $plan.shareId + '/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-000000000007'; principalId = $pilotId; roleDefinitionId = '/subscriptions/' + $subscription + '/providers/Microsoft.Authorization/roleDefinitions/0c867c2a-1d8c-454a-a3db-ab2ea1bdc8bb'; scope = $plan.shareId; principalType = 'Group'; condition = $null; conditionVersion = $null; description = 'NON_CREDENTIAL_PRESERVE' })
    $current = @($baseline) + @($owned)
    Assert-LeafAclHostRoleReadback $current $baseline $owned $plan; $checks++
    foreach ($case in @('BaselineRemoved', 'Description', 'Condition', 'Broad', 'User', 'Pilot', 'ExtraAssignment', 'WrongRole', 'WrongOwnedName')) {
        $changed = Copy-LeafProfileValue $current
        switch ($case) {
            BaselineRemoved { $changed = @($changed[1]) }
            Description { $changed[0].description = 'Changed' }
            Condition { $changed[0].condition = 'Changed' }
            Broad { $changed[1].scope = $accountId }
            User { $changed[1].principalType = 'User' }
            Pilot { $changed[1].principalId = $pilotId }
            ExtraAssignment { $changed += $changed[0] }
            WrongRole { $changed[1].roleDefinitionId = $baseline[0].roleDefinitionId }
            WrongOwnedName { $changed[1].id = $changed[1].id.Replace('000000000006', '000000000009') }
        }
        $rejected = $false; try { Assert-LeafAclHostRoleReadback $changed $baseline $owned $plan } catch { $rejected = $true }
        if (-not $rejected) { throw 'FixtureRolePreservationFailed' }; $checks++
    }
    $arguments = @(Get-LeafAclHostRoleCreateArguments $plan $owned)
    if ($arguments -cnotcontains $plan.roleScope -or $arguments -cnotcontains '--assignee-object-id' -or $arguments -ccontains '--assignee') { throw 'FixtureExactShareCreateArgumentsFailed' }; $checks++
    $account = @{ id = $accountId; name = $plan.storagePlan.storageAccountName; type = 'Microsoft.Storage/storageAccounts'; location = 'swedencentral'; azureFilesIdentityBasedAuthentication = @{ directoryServiceOptions = 'AD'; defaultSharePermission = 'None'; activeDirectoryProperties = $plan.nativeAdProperties } }
    $share = @{ id = $plan.shareId; name = 'profiles'; enabledProtocols = 'SMB'; deleted = $false }
    $plan.storageBaseline = Assert-LeafAclHostStorage $plan $account $share; $checks++
    foreach ($case in @('DefaultPermission', 'AdChanged', 'PhysicalShare', 'DataScope', 'CustomRole', 'RolePermissionChanged')) {
        $changed = Copy-LeafProfileValue @{ plan = $plan; account = $account; share = $share; role = $role }
        switch ($case) {
            DefaultPermission { $changed.account.azureFilesIdentityBasedAuthentication.defaultSharePermission = 'StorageFileDataSmbShareContributor' }
            AdChanged { $changed.account.azureFilesIdentityBasedAuthentication.activeDirectoryProperties.domainName = 'other.invalid' }
            PhysicalShare { $changed.share.id = $changed.plan.roleScope }
            DataScope { $changed.plan.roleScope = $accountId }
            CustomRole { $changed.role.roleType = 'CustomRole' }
            RolePermissionChanged { $changed.role.permissions[0].dataActions += 'OTHER_NON_CREDENTIAL_ACTION' }
        }
        $rejected = $false
        try { $null = Assert-LeafAclHostStorage $changed.plan $changed.account $changed.share; Assert-LeafAclHostRoleDefinition $changed.role $role $subscription } catch { $rejected = $true }
        if (-not $rejected) { throw 'FixtureShareOrRoleGateFailed' }; $checks++
    }
    $vmReference = @{ id = '/subscriptions/' + $subscription + '/resourceGroups/rg-identity-swc-999/providers/Microsoft.Compute/virtualMachines/vm-identity-swc-999-dc1'; vmInstanceId = '00000000-0000-0000-0000-000000000008'; name = 'vm-identity-swc-999-dc1'; resourceGroupName = 'rg-identity-swc-999' }
    $vm = @{ Id = $vmReference.id; VmId = $vmReference.vmInstanceId; Name = $vmReference.name; Location = 'Sweden Central'; Tags = @{ 'managed-by' = 'bicep'; workload = 'identity' }; OSProfile = @{ ComputerName = 'FixtureDc' } }
    $power = @{ Statuses = @(@{ Code = 'PowerState/running' }) }
    Assert-LeafAclHostVm $vmReference $vm $power $inputs (Get-LeafAclAdminHash 'FixtureDc'); $checks++
    foreach ($case in @('Instance', 'Resource', 'Ownership', 'Location', 'Computer', 'Stopped', 'AmbiguousPower')) {
        $changed = Copy-LeafProfileValue @{ vm = $vm; power = $power }
        switch ($case) {
            Instance { $changed.vm.VmId = '00000000-0000-0000-0000-000000000009' }
            Resource { $changed.vm.Id = $changed.vm.Id.Replace('-dc1', '-dc2') }
            Ownership { $changed.vm.Tags['managed-by'] = 'Other' }
            Location { $changed.vm.Location = 'germanywestcentral' }
            Computer { $changed.vm.OSProfile.ComputerName = 'Other' }
            Stopped { $changed.power.Statuses[0].Code = 'PowerState/deallocated' }
            AmbiguousPower { $changed.power.Statuses += $changed.power.Statuses[0] }
        }
        $rejected = $false; try { Assert-LeafAclHostVm $vmReference $changed.vm $changed.power $inputs (Get-LeafAclAdminHash 'FixtureDc') } catch { $rejected = $true }
        if (-not $rejected) { throw 'FixtureVmIdentityOrPowerChanged' }; $checks++
    }
    return $checks
}

function Test-LeafAclHostOriginalBindings {
    $digest = 'A' * 64
    $target = [ordered]@{ tenantId = '00000000-0000-0000-0000-000000000001'; subscriptionId = '00000000-0000-0000-0000-000000000002' }
    $accountId = '/subscriptions/' + $target.subscriptionId + '/resourceGroups/rg-avd-swc-999/providers/Microsoft.Storage/storageAccounts/stfixtureprofiles999'
    $groupDn = 'CN=FixturePilot,OU=FixtureGroups,DC=example,DC=invalid'
    $domainSid = 'S-1-5-21-1-2-3'; $pilotSid = $domainSid + '-1000'
    $metadata = [ordered]@{ nonce = 'b' * 32; definitionSha256 = $digest; originalGuestSourceSha256 = $digest; computerSha256 = Get-LeafAclAdminHash 'FixtureDc'; domainSha256 = Get-LeafAclAdminHash 'example.invalid'; groupDnSha256 = Get-LeafAclAdminHash $groupDn; domainSidSha256 = Get-LeafAclAdminHash $domainSid; cloudGroupSidSha256 = Get-LeafAclAdminHash $pilotSid; users = @(@{ logicalAlias = 'BabakS'; guidSha256 = $digest; sidSha256 = $digest }, @{ logicalAlias = 'AndreL'; guidSha256 = $digest; sidSha256 = $digest }) }
    $vm = [ordered]@{ id = '/subscriptions/' + $target.subscriptionId + '/resourceGroups/rg-identity-swc-999/providers/Microsoft.Compute/virtualMachines/vm-identity-swc-999-dc1'; vmInstanceId = '00000000-0000-0000-0000-000000000008'; name = 'vm-identity-swc-999-dc1'; resourceGroupName = 'rg-identity-swc-999' }
    $frozen = [ordered]@{ '.env' = $digest; 'private/avd/profile-permissions-proven-preview.json' = $digest; 'private/avd/profile-permissions-preview.json' = $digest; 'private/avd/profile-pilot-group-preview.json' = $digest; 'private/avd/profile-pilot-group-intent.json' = $digest; 'private/avd/profile-pilot-group-verification.json' = $digest; 'identity/dc/Test-PilotGroupIdentity.ps1' = $digest }
    $groupPlan = [ordered]@{ schemaVersion = 1; owner = 'identity.pilot-group-proof'; scope = 'OriginalJournalGuidToNativeSidReadOnly'; target = $target; nonce = $metadata.nonce; metadata = $metadata; vm = $vm; permissionPreviewSha256 = $digest; guestSourceSha256 = $digest }
    $intent = [ordered]@{ schemaVersion = 1; owner = $groupPlan.owner; nonce = $groupPlan.nonce; previewSha256 = $digest; guestSourceSha256 = $digest; vmId = $vm.id; vmInstanceId = $vm.vmInstanceId; guestRequestLimit = 1; status = 'SubmittedAwaitingSeparateProof'; unknownOutcomeMustNotReplay = $true }
    $nativeProof = [ordered]@{ schemaVersion = 1; nonce = $metadata.nonce; status = 'Verified'; originalJournalGroupGuidMatches = $true; ownershipMarkerMatches = $true; exactPilotMembershipVerified = $true; nativeGroupGuidSha256 = $digest; nativeGroupSidSha256 = $metadata.cloudGroupSidSha256; originalDefinitionSha256 = $metadata.definitionSha256; originalGuestSourceSha256 = $metadata.originalGuestSourceSha256; computerSha256 = $metadata.computerSha256; domainSha256 = $metadata.domainSha256; groupDnSha256 = $metadata.groupDnSha256; domainSidSha256 = $metadata.domainSidSha256; groupMemberCount = 2; directoryWrites = 0; credentialsRetrieved = $false }
    $proof = [ordered]@{ schemaVersion = 1; owner = $groupPlan.owner; status = 'Verified'; previewSha256 = $digest; intentSha256 = $digest; target = $target; permissionChanges = 0; directoryWrites = 0; fullWorkloadAcceptance = $false; result = $nativeProof }
    $role = [ordered]@{ id = '/subscriptions/' + $target.subscriptionId + '/providers/Microsoft.Authorization/roleDefinitions/00000000-0000-0000-0000-000000000005'; name = '00000000-0000-0000-0000-000000000005'; roleName = 'Storage File Data SMB Admin'; roleType = 'BuiltInRole'; permissions = @(@{ actions = @(); notActions = @(); dataActions = @('NON_CREDENTIAL_FIXTURE_ACTION'); notDataActions = @() }) }
    $proven = [ordered]@{ owner = 'avd.profile-permissions.proven-preview'; readyForApply = $false; configurationMutationRequests = 0; target = $target; accountId = $accountId; shareId = $accountId + '/fileServices/default/shares/profiles'; pilot = @{ groupId = '00000000-0000-0000-0000-000000000003' }; nativeGroupProof = @{ proofSha256 = $digest; inspectionPreviewSha256 = $digest; originalIntentSha256 = $digest; originalPermissionPreviewSha256 = $digest; originalJournalGuidVerified = $true; nativeGroupGuidSha256 = $digest } }
    $proposal = [ordered]@{ status = 'NeedsSeparateAdminGroupApproval'; proposedGroup = @{ displayName = 'Profile ACL Administrators'; samAccountName = 'ProfileAclAdmins'; members = @(@{ selector = 'TARGET_VM_ADMIN_USERNAME'; existingAccountOnly = $true }) }; bindings = @{ privateInputsSha256 = $digest; provenPermissionPreviewSha256 = $digest }; pilot = @{ originalGroupId = $proven.pilot.groupId; shareRole = 'Storage File Data SMB Share Contributor'; defaultSharePermission = 'None' }; proposedAdministratorRole = @{ role = $role; scope = $accountId + '/fileServices/default/fileshares/profiles' } }
    $definitionText = ConvertTo-Json -InputObject ([ordered]@{ GroupOwnershipMarker = 'LeafIT disabled pilot canary; definition=' + $metadata.definitionSha256; Users = @(@{ Alias = 'BabakS'; NativeDefinition = @{ domainName = 'example.invalid'; groupOuName = 'FixtureGroups'; securityGroupName = 'FixturePilot' } }) }) -Depth 6 -Compress
    $inputs = @{ TARGET_TENANT_ID = $target.tenantId; TARGET_SUBSCRIPTION_ID = $target.subscriptionId; TARGET_VM_ADMIN_USERNAME = 'fixtureadmin'; TARGET_AD_DOMAIN_NAME = 'example.invalid'; TARGET_LOCATION = 'swedencentral'; TARGET_REGION_CODE = 'swc'; TARGET_INSTANCE = '999' }
    $seed = @{ inputs = $inputs; proposal = $proposal; proven = $proven; groupPlan = $groupPlan; groupIntent = $intent; groupProof = $proof; frozen = $frozen; authentication = @{ owner = 'avd.profile-authentication.handoff'; status = 'Verified'; binding = @{ target = $target; accountId = $accountId; shareId = $proven.shareId; directoryServiceOptions = 'AD'; accountType = 'Computer'; nativeAdProperties = @{ domainSid = $domainSid; domainName = 'example.invalid'; accountType = 'Computer' } } }; creator = @{ target = $target; storageAccountId = $accountId; shareId = $proven.shareId; storageAccountName = 'stfixtureprofiles999'; resourceGroupName = 'rg-avd-swc-999' }; definitionFrame = @{ definitionBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($definitionText)) }; matchingApproval = @{ definitionSha256 = Get-LeafAclAdminHash $definitionText -Exact }; canaryApproval = @{ definitionSha256 = $metadata.definitionSha256; guestSourceSha256 = $metadata.originalGuestSourceSha256; computerSha256 = $metadata.computerSha256; domainSha256 = $metadata.domainSha256 }; memberHandoff = @{ vm = $vm; binding = @{ computerSha256 = Get-LeafAclAdminHash 'FixtureSync'; domainSha256 = $metadata.domainSha256 } } }
    $data = Copy-LeafProfileValue $seed
    $data.files = @{ 'identity/dc/Configure-ProfileAclAdministrators.ps1' = @{ bytes = [Text.Encoding]::UTF8.GetBytes("PUBLIC_SYNTHETIC_GUEST`r`n`r`n") } }
    $context = New-LeafAclHostContext $data $null
    $parsed = Read-LeafAclHostMetadataFrame $context
    if (-not (Test-LeafProfileEqual $parsed.value.original $metadata) -or $context.guestSourceSha256 -cne (Get-LeafAclAdminHash "PUBLIC_SYNTHETIC_GUEST`n" -Exact)) { throw 'FixtureOriginalMetadataOrCanonicalSourceChanged' }
    $checks = 1
    $retained = Copy-LeafProfileValue $context
    $repeat = New-LeafAclHostContext $data $retained
    if ($repeat.metadataBase64 -cne $context.metadataBase64 -or $repeat.roleAssignmentName -cne $context.roleAssignmentName -or (Get-LeafProfileJsonHash $repeat) -cne (Get-LeafProfileJsonHash $retained)) { throw 'FixtureRetainedContextBytesChanged' }; $checks++
    foreach ($case in @('InputHash', 'PermissionHash', 'OriginalSource', 'GroupProof', 'NativeGuid', 'OriginalIntent', 'PilotRole', 'DefaultPermission', 'MemberSelector', 'ExtraMember', 'BroadScope', 'CustomRole', 'DefinitionBytes', 'OriginalOu', 'CanarySource', 'MemberDomain', 'RetainedMetadata')) {
        $changed = Copy-LeafProfileValue $seed
        $changed.files = $data.files
        switch ($case) {
            InputHash { $changed.proposal.bindings.privateInputsSha256 = 'B' * 64 }
            PermissionHash { $changed.proposal.bindings.provenPermissionPreviewSha256 = 'B' * 64 }
            OriginalSource { $changed.frozen['identity/dc/Test-PilotGroupIdentity.ps1'] = 'B' * 64 }
            GroupProof { $changed.groupProof.status = 'Stopped' }
            NativeGuid { $changed.groupProof.result.originalJournalGroupGuidMatches = $false }
            OriginalIntent { $changed.groupIntent.vmInstanceId = '00000000-0000-0000-0000-000000000009' }
            PilotRole { $changed.proposal.pilot.shareRole = 'Storage File Data SMB Admin' }
            DefaultPermission { $changed.proposal.pilot.defaultSharePermission = 'Contributor' }
            MemberSelector { $changed.proposal.proposedGroup.members[0].selector = 'BabakS' }
            ExtraMember { $changed.proposal.proposedGroup.members += @{ selector = 'AndreL' } }
            BroadScope { $changed.proposal.proposedAdministratorRole.scope = $accountId }
            CustomRole { $changed.proposal.proposedAdministratorRole.role.roleType = 'CustomRole' }
            DefinitionBytes { $changed.definitionFrame.definitionBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($definitionText + ' ')) }
            OriginalOu { $changed.groupPlan.metadata.groupDnSha256 = 'B' * 64; $changed.groupProof.result.groupDnSha256 = 'B' * 64 }
            CanarySource { $changed.canaryApproval.guestSourceSha256 = 'B' * 64 }
            MemberDomain { $changed.memberHandoff.binding.domainSha256 = 'B' * 64 }
            RetainedMetadata { $changed.groupPlan.metadata.users[0].guidSha256 = 'B' * 64 }
        }
        $rejected = $false; try { $null = New-LeafAclHostContext $changed $retained } catch { $rejected = $true }
        if (-not $rejected) { throw 'FixtureOriginalBindingDriftAccepted' }; $checks++
    }
    return $checks
}

function Test-LeafAclHostSync {
    $digest = 'A' * 64
    $metadata = [ordered]@{ computerSha256 = $digest; domainSha256 = $digest; groupOuDnSha256 = Get-LeafAclSyncHash 'OU=FixtureGroups,DC=example,DC=invalid'; groupOuDn = 'OU=FixtureGroups,DC=example,DC=invalid'; nonceSha256 = $digest }
    $seed = @{ metadata = $metadata; scheduler = @{ SyncCycleEnabled = $true; StagingModeEnabled = $false; SchedulerSuspended = $false }; connectors = @(@{ ConnectorTypeName = 'AD'; Partitions = @(@{ Selected = $true; ConnectorPartitionScope = @{ ObjectClasses = @('user', 'group', 'computer'); ContainerInclusionList = @('OU=FixtureGroups,DC=example,DC=invalid'); ContainerExclusionList = @('OU=Other,DC=example,DC=invalid') } }) }) }
    $checks = 0
    foreach ($case in @('Exact', 'Parent', 'ChildOnly', 'DuplicateExact', 'Outside', 'Excluded', 'DomainExcluded', 'GroupClassMissing', 'GroupClassType', 'AmbiguousConnector', 'AmbiguousPartition', 'PartitionMissing', 'PartitionFlagType', 'UnknownFlag', 'Disabled', 'Staging', 'Suspended', 'OuChanged', 'HashType', 'ContainerType', 'UnknownContainer')) {
        $fixture = ConvertFrom-Json (ConvertTo-Json -InputObject $seed -Depth 12 -Compress)
        $scope = $fixture.connectors[0].Partitions[0].ConnectorPartitionScope
        switch ($case) {
            Parent { $scope.ContainerInclusionList = @('DC=example,DC=invalid') }
            ChildOnly { $scope.ContainerInclusionList = @('OU=Child,' + $metadata.groupOuDn) }
            DuplicateExact { $scope.ContainerInclusionList += $metadata.groupOuDn.ToUpperInvariant() }
            Outside { $scope.ContainerInclusionList = @('OU=Other,DC=example,DC=invalid') }
            Excluded { $scope.ContainerExclusionList = @($metadata.groupOuDn) }
            DomainExcluded { $scope.ContainerExclusionList = @('DC=example,DC=invalid') }
            GroupClassMissing { $scope.ObjectClasses = @('user', 'computer') }
            GroupClassType { $scope.ObjectClasses += 1 }
            AmbiguousConnector { $fixture.connectors += $fixture.connectors[0] }
            AmbiguousPartition { $fixture.connectors[0].Partitions += $fixture.connectors[0].Partitions[0] }
            PartitionMissing { $fixture.connectors[0].Partitions = @() }
            PartitionFlagType { $fixture.connectors[0].Partitions[0].Selected = 'true' }
            UnknownFlag { $fixture.scheduler.SyncCycleEnabled = 'true' }
            Disabled { $fixture.scheduler.SyncCycleEnabled = $false }
            Staging { $fixture.scheduler.StagingModeEnabled = $true }
            Suspended { $fixture.scheduler.SchedulerSuspended = $true }
            OuChanged { $fixture.metadata.groupOuDn = 'OU=Other,DC=example,DC=invalid' }
            HashType { $fixture.metadata.computerSha256 = 1 }
            ContainerType { $scope.ContainerExclusionList = @(1) }
            UnknownContainer { $scope.ContainerInclusionList = @('OU=Escaped\,Name,DC=example,DC=invalid') }
        }
        $rejected = $false
        try {
            $result = Get-LeafAclSyncProjection $fixture.metadata $fixture.scheduler $fixture.connectors
            Assert-LeafAclHostSyncResult (Copy-LeafProfileValue $result) $metadata
        } catch { $rejected = $true }
        if (($case -cin @('Exact', 'DomainExcluded')) -eq $rejected) { throw 'FixtureSyncScopeGateFailed' }
        if (-not $rejected -and $result.ancestorExclusionPresent -ne ($case -ceq 'DomainExcluded')) { throw 'FixtureAncestorExclusionProjectionFailed' }
        if (-not $rejected -and (ConvertTo-Json -InputObject $result -Depth 6 -Compress).Contains('DC=example')) { throw 'FixtureSyncScopeDisclosure' }
        $checks++
    }
    $valid = Copy-LeafProfileValue (Get-LeafAclSyncProjection ([pscustomobject]$metadata) ([pscustomobject]$seed.scheduler) (ConvertFrom-Json (ConvertTo-Json -InputObject $seed.connectors -Depth 12 -Compress)))
    foreach ($case in @('AncestorMissing', 'AncestorString', 'AncestorInteger', 'AncestorNull', 'DirectExclusionString', 'DirectExclusionTrue', 'LegacyStatus', 'LegacyField', 'IncludedHashMissing', 'IncludedHashDuplicate', 'ExcludedHash')) {
        $changed = Copy-LeafProfileValue $valid
        switch ($case) {
            AncestorMissing { $changed.Remove('ancestorExclusionPresent') }
            AncestorString { $changed.ancestorExclusionPresent = 'false' }
            AncestorInteger { $changed.ancestorExclusionPresent = 0 }
            AncestorNull { $changed.ancestorExclusionPresent = $null }
            DirectExclusionString { $changed.groupOuDirectlyExcluded = 'false' }
            DirectExclusionTrue { $changed.groupOuDirectlyExcluded = $true }
            LegacyStatus { $changed.status = 'VerifiedExistingActiveSyncScope' }
            LegacyField { $changed.groupOuExcluded = $false }
            IncludedHashMissing { $changed.includedContainerSha256 = @('B' * 64) }
            IncludedHashDuplicate { $changed.includedContainerSha256 += $metadata.groupOuDnSha256 }
            ExcludedHash { $changed.excludedContainerSha256 = @($metadata.groupOuDnSha256) }
        }
        $rejected = $false; try { Assert-LeafAclHostSyncResult $changed $metadata } catch { $rejected = $true }
        if (-not $rejected) { throw 'FixtureExplicitOuResultShapeAccepted' }; $checks++
    }
    $source = Get-LeafAclHostSyncSource
    $tokens = $null; $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$parseErrors)
    $native = @($ast.FindAll({ param($Node); $Node -is [Management.Automation.Language.CommandAst] -and $Node.GetCommandName() -like '*-ADSync*' }, $true) | ForEach-Object { $_.GetCommandName() })
    if ($parseErrors.Count -or $native.Count -ne 2 -or $native -cnotcontains 'Get-ADSyncConnector' -or $native -cnotcontains 'Get-ADSyncScheduler') { throw 'FixtureTwoReadOnlySyncGettersRequired' }
    return ($checks + 1)
}

function Test-LeafAclHostCore {
    $fixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ('leafit-acl-path-' + [guid]::NewGuid().ToString('N'))
    $privateRoot = Assert-LeafAclHostPath $fixtureRoot 'private/'
    if ($privateRoot.TrimEnd('\', '/') -cne ([IO.Path]::GetFullPath((Join-Path $fixtureRoot 'private')))) { throw 'PrivateRootPathRegressionFailed' }
    $checks = @{ passed = 0 }
    $fixtureId = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-fixture/providers/Microsoft.Compute/virtualMachines/vm-fixture'
    $fixtureInstance = '00000000-0000-0000-0000-000000000002'
    $compact = @{ id = $fixtureId; name = 'vm-fixture'; resourceGroupName = 'rg-fixture'; vmInstanceId = $fixtureInstance }
    $arm = @{ id = $fixtureId; name = 'vm-fixture'; properties = @{ vmId = $fixtureInstance } }
    if (-not (Test-LeafProfileEqual (Get-LeafAclHostVmRoute $compact) (Get-LeafAclHostVmRoute $arm))) { throw 'EquivalentNativeVmRouteShapesRequired' }
    foreach ($kind in @('Name', 'Group', 'Instance')) {
        $changed = Copy-LeafProfileValue $compact
        switch ($kind) { Name { $changed.name = 'other' }; Group { $changed.resourceGroupName = 'other' }; Instance { $changed.properties = @{ vmId = '00000000-0000-0000-0000-000000000003' } } }
        $rejected = $false; try { $null = Get-LeafAclHostVmRoute $changed } catch { $rejected = $true }; if (-not $rejected) { throw 'ConflictingVmRouteReferencesAccepted' }
    }
    function Assert-Fixture {
        param([bool]$Condition)
        if (-not $Condition) { throw 'FixtureAssertionFailed' }
        $checks.passed++
    }
    function Assert-FixtureRejected {
        param([scriptblock]$Action)
        $rejected = $false
        try { $null = & $Action } catch { $rejected = $true }
        Assert-Fixture $rejected
    }
    $digest = 'A' * 64
    $original = [ordered]@{ nonce = 'b' * 32; definitionSha256 = $digest; originalGuestSourceSha256 = $digest; computerSha256 = $digest; domainSha256 = $digest; groupDnSha256 = $digest; domainSidSha256 = $digest; cloudGroupSidSha256 = $digest; users = @(@{ logicalAlias = 'BabakS'; guidSha256 = $digest; sidSha256 = $digest }, @{ logicalAlias = 'AndreL'; guidSha256 = $digest; sidSha256 = $digest }) }
    $frame = New-LeafAclHostMetadataFrame 'fixtureadmin' $original ('a' * 32)
    $parsed = Read-LeafAclHostMetadataFrame $frame
    Assert-Fixture ($parsed.text -ceq (ConvertTo-Json -InputObject ([ordered]@{ nonce = 'a' * 32; administratorSam = 'fixtureadmin'; groupName = 'Profile ACL Administrators'; groupSam = 'ProfileAclAdmins'; original = $original }) -Depth 12 -Compress))
    $snapshot = [ordered]@{}
    foreach ($field in $snapshotFields) { $snapshot[$field] = if ($field -ceq 'collisionCount') { 0 } elseif ($field.EndsWith('Sha256', [StringComparison]::Ordinal)) { $digest } else { $true } }
    $native = [ordered]@{ schemaVersion = 1; status = 'PreviewVerified'; nonce = $parsed.value.nonce; snapshot = $snapshot; directoryWrites = 0; credentialsRead = $false }
    $snapshotText = ConvertTo-Json -InputObject $snapshot -Depth 6 -Compress
    $plan = [ordered]@{ metadataBase64 = $frame.metadataBase64; metadataSha256 = $frame.metadataSha256; guestSourceSha256 = Get-LeafAclAdminCanonicalSourceHash "PUBLIC_FIXTURE`r`n`r`n"; nativePreview = $native; nativePreviewSnapshotBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($snapshotText)); nativePreviewSnapshotSha256 = Get-LeafAclAdminSnapshotHash $snapshot }
    Assert-LeafAclHostResult $native $plan 'Preview'; $checks.passed++
    $approval = Read-LeafAclAdminJson (New-LeafAclHostApproval $plan)
    Assert-Fixture (@($approval.value.PSObject.Properties).Count -eq 7 -and $approval.value.snapshotSha256 -ceq (Get-LeafAclAdminSnapshotHash $snapshot))
    Assert-Fixture ($plan.guestSourceSha256 -ceq (Get-LeafAclAdminCanonicalSourceHash "PUBLIC_FIXTURE`n"))
    Assert-Fixture ((Get-LeafAclAdminHash 'Fixture' -Exact) -cne (Get-LeafAclAdminHash 'fixture' -Exact))
    foreach ($case in @('Metadata', 'MetadataOrder', 'Source', 'Snapshot', 'SnapshotOrder', 'SnapshotHash', 'Administrator', 'ExtraMetadata')) {
        $changed = Copy-LeafProfileValue $plan
        switch ($case) {
            Metadata { $changed.metadataSha256 = 'B' * 64 }
            MetadataOrder { $changed.metadataBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(' ' + $parsed.text)) }
            Source { $changed.guestSourceSha256 = 'invalid' }
            Snapshot { $changed.nativePreview.snapshot.administratorEnabled = $false }
            SnapshotOrder { $changed.nativePreviewSnapshotBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('{"collisionCount":0}')) }
            SnapshotHash { $changed.nativePreviewSnapshotSha256 = 'B' * 64 }
            Administrator { $changed.nativePreview.snapshot.administratorGuidSha256 = 'B' * 64 }
            ExtraMetadata { $changed.metadataBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($parsed.text.Replace('"groupSam":', '"extra":true,"groupSam":'))) }
        }
        Assert-FixtureRejected { New-LeafAclHostApproval $changed }
    }
    $complete = Copy-LeafProfileValue $native
    $complete.status = 'AppliedGroupAndMembership'; $complete.directoryWrites = 2; $complete.snapshot.collisionCount = 1
    $complete.snapshot.ownedGroup = [ordered]@{ guidSha256 = 'C' * 64; sidSha256 = 'D' * 64; memberCount = 1; ownerMarkerVerified = $true; placementVerified = $true }
    Assert-LeafAclHostResult $complete $plan 'Apply'; $checks.passed++
    foreach ($case in @('Missing', 'Ambiguous', 'RawIdentifier', 'Nonce', 'SourceIdentity', 'Ou', 'Pilot', 'StringFlag', 'WrongCount', 'Writes', 'Credentials', 'Stopped')) {
        $changed = Copy-LeafProfileValue $complete
        switch ($case) {
            Missing { $changed.snapshot.Remove('ownedGroup') }
            Ambiguous { $changed.snapshot.ownedGroup.extra = 'NON_CREDENTIAL_FIXTURE' }
            RawIdentifier { $changed.snapshot.ownedGroup.sidSha256 = 'S-1-5-21-1-2-3-1000' }
            Nonce { $changed.nonce = 'b' * 32 }
            SourceIdentity { $changed.snapshot.administratorGuidSha256 = 'E' * 64 }
            Ou { $changed.snapshot.groupOuDnSha256 = 'E' * 64 }
            Pilot { $changed.snapshot.ownedGroup.sidSha256 = $changed.snapshot.pilotGroupSidSha256 }
            StringFlag { $changed.snapshot.ownedGroup.placementVerified = 'true' }
            WrongCount { $changed.snapshot.ownedGroup.memberCount = 2 }
            Writes { $changed.directoryWrites = 0 }
            Credentials { $changed.credentialsRead = $true }
            Stopped { $changed.status = 'Stopped' }
        }
        Assert-FixtureRejected { Assert-LeafAclHostResult $changed $plan 'Apply' }
    }
    $marker = 'LEAFIT_PROFILE_ACL_ADMIN=' + (ConvertTo-Json -InputObject $native -Depth 6 -Compress)
    $reply = @{ Value = @(@{ Code = 'ComponentStatus/StdOut/succeeded'; Message = $marker }, @{ Code = 'ComponentStatus/StdErr/succeeded'; Message = '' }) }
    Assert-Fixture (Test-LeafProfileEqual (Read-LeafAclHostMarker $reply) $native)
    foreach ($text in @($marker + "`n" + $marker, $marker + "`nextra", $marker.Substring(0, $marker.Length - 1), ('X' * 16385), 'LEAFIT_PROFILE_ACL_ADMIN={"schemaVersion":1,"schemaVersion":1}', 'LEAFIT_PROFILE_ACL_ADMIN=[]')) {
        Assert-FixtureRejected { Read-LeafAclHostMarker @{ Value = @(@{ Code = 'ComponentStatus/StdOut/succeeded'; Message = $text }) } }
    }
    Assert-FixtureRejected { Read-LeafAclHostMarker @{ Value = @(@{ Code = 'ComponentStatus/StdOut/failed'; Message = $marker }) } }
    Assert-FixtureRejected { Read-LeafAclHostMarker @{ Value = @(@{ Code = 'ComponentStatus/StdOut/succeeded'; Message = $marker }, @{ Code = 'ComponentStatus/StdErr/succeeded'; Message = 'NON_CREDENTIAL_FIXTURE' }) } }
    foreach ($operation in @('Apply', 'Role')) {
        Assert-LeafAclHostApprovalSwitches $operation $true $digest $digest; $checks.passed++
        Assert-FixtureRejected { Assert-LeafAclHostApprovalSwitches $operation $false $digest $digest }
        Assert-FixtureRejected { Assert-LeafAclHostApprovalSwitches $operation $true $digest ('B' * 64) }
    }
    $intent = @{ unknownOutcomeMustNotReplay = $true; sourceSha256 = $digest; nonce = 'a' * 32 }
    Assert-LeafAclHostIntent $intent (Copy-LeafProfileValue $intent); $checks.passed++
    $changed = Copy-LeafProfileValue $intent; $changed.sourceSha256 = 'B' * 64
    Assert-FixtureRejected { Assert-LeafAclHostIntent $changed $intent }
    $changed = Copy-LeafProfileValue $intent; $changed.unknownOutcomeMustNotReplay = $false
    Assert-FixtureRejected { Assert-LeafAclHostIntent $changed $changed }
    $checks.passed += Test-LeafAclHostSync
    $checks.passed += Test-LeafAclHostGates
    $checks.passed += Test-LeafAclHostLifecycle
    $checks.passed += Test-LeafAclHostOriginalBindings
    [pscustomobject]@{ Status = 'OfflineChecksPassed'; ChecksPassed = $checks.passed; PrivateInputsRead = $false; GuestRequests = 0; SyncRequests = 0; DirectoryWrites = 0; RoleAssignmentsMade = 0; CloudOrDirectoryAccess = $false }
}

$data = $null
$lock = $null
try {
    foreach ($library in @(
        @{ path = 'avd/Deploy-ProfileStorage.ps1'; names = @('Get-LeafProfileHash', 'Get-LeafProfileFileHash', 'Get-LeafProfileJsonHash', 'Copy-LeafProfileValue', 'Test-LeafProfileEqual', 'Invoke-LeafProfileProcess', 'Invoke-LeafProfileAzRead') },
        @{ path = 'identity/Deploy-PilotCounterpart.ps1'; names = @('Save-LeafCanaryHostJournal') },
        @{ path = 'identity/Target.ps1'; names = @('Assert-LeafTargetContext') },
        @{ path = 'avd/Preview-ProfileAuthentication.ps1'; names = @('Get-LeafAuthenticationReadArguments') },
        @{ path = 'avd/Test-ProfileNetwork.ps1'; names = @('Assert-LeafProfileProbeKeys') },
        @{ path = 'identity/Test-PilotGroupIdentity.ps1'; names = @('Assert-LeafGroupProofResult') },
        @{ path = 'identity/dc/Configure-ProfileAclAdministrators.ps1'; names = @('Get-LeafAclAdminHash', 'Get-LeafAclAdminCanonicalSourceHash', 'Get-LeafAclAdminSnapshotHash', 'Assert-LeafAclAdminMetadata', 'Assert-LeafAclAdminSnapshot', 'Assert-LeafAclAdminApproval', 'Assert-LeafAclAdminGuid', 'Read-LeafAclAdminJson') }
    )) { . ([scriptblock]::Create(((Get-LeafAclHostFunctions $library.path $library.names) -join "`n"))) }
    if ($Mode -ceq 'CheckOnly') {
        Assert-LeafAclHostApprovalSwitches $Mode ([bool]$OperatorApproved) $PreviewSha256 ''
        Test-LeafAclHostCore
        return
    }
    if ($Mode -cin @('Apply', 'Role')) { Assert-LeafAclHostApprovalSwitches $Mode ([bool]$OperatorApproved) $PreviewSha256 $PreviewSha256 }
    else { Assert-LeafAclHostApprovalSwitches $Mode ([bool]$OperatorApproved) $PreviewSha256 '' }
    if (-not $IsWindows) { throw 'WindowsPowerShell76HostRequired' }
    $data = @{ root = $root; files = [ordered]@{}; frozen = [ordered]@{}; io = New-LeafAclHostIo }
    $runtime.gate = 'PrivatePathAndExclusiveLock'
    Assert-LeafAclHostPrivatePaths $data
    $lockPath = Assert-LeafAclHostPath $root $paths.lock
    $lock = [IO.FileStream]::new($lockPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
    if ($lock.Length -ne 0) { throw 'EmptyExclusiveOwnedLockRequired' }
    $runtime.gate = 'FrozenOriginalEvidence'
    Read-LeafAclHostData $data
    if ($Mode -ceq 'Preview') { $status = Invoke-LeafAclHostPreview $data }
    else {
        $plan = & $data.io.Read $data 'plan'
        Assert-LeafAclHostPlan $data $plan
        $data.planSha256 = & $data.io.Hash $data 'plan'
        Assert-LeafAclHostApprovalSwitches $Mode ([bool]$OperatorApproved) $PreviewSha256 $data.planSha256
        $status = switch ($Mode) { Apply { Invoke-LeafAclHostApply $data }; Verify { Invoke-LeafAclHostVerify $data }; Role { Invoke-LeafAclHostRole $data } }
    }
    Assert-LeafAclHostFrozen $data
    [pscustomobject]@{ Status = $status; Mode = $Mode; PreviewSha256 = $data.planSha256; PlanPath = $paths.plan; MetadataReadCount = $runtime.metadataReads; GuestRequests = $runtime.guestRequests; SyncRequests = $runtime.syncRequests; DirectoryWrites = $runtime.directoryWrites; RoleAssignmentRequests = $runtime.roleRequests; RoleAssignmentsMade = $runtime.roleAssignmentsMade; CredentialsRead = $false; AclWrites = 0; VmPowerChanges = 0; OriginalProposalAndPermissionHistoryPreserved = $true; LiveDirectoryVerified = ($Mode -ceq 'Verify' -and $status -ceq 'VerifiedNoChange'); LiveRoleVerified = ($Mode -ceq 'Role' -and $status -cin @('AssignedExactShareRole', 'NoChange')); FullWorkloadAcceptance = $false }
} catch {
    $known = @('ExistingExplicitGroupOuSelectionUnresolved', 'ExistingSyncScopeAttemptMustNotReplay', 'NativeApplyOutcomeUnknownMustNotReplay', 'NativePreviewOutcomeUnknownMustNotReplay', 'NativeVerificationOutcomeUnknownMustNotReplay', 'RoleCreateOutcomeUnknownMustNotReplay', 'FullBaselinePlusExactOwnedRoleRequired', 'OperatorApprovedAndExactSealedPlanHashRequired', 'SealedSourceTargetOrInputBindingChanged', 'OriginalGroupProvenSourceOrInputChanged', 'OriginalVmMustAlreadyBeRunning', 'UnresolvedOriginalGroupOuDefinition')
    $reason = if ($_.Exception.Message -cin $known) { $_.Exception.Message } else { 'ProfileAclAdministratorsStopped' }
    [pscustomobject]@{ Status = 'Blocked'; Gate = $runtime.gate; Reason = $reason; ErrorType = $_.Exception.GetType().Name; ErrorLine = $_.InvocationInfo.ScriptLineNumber; GuestRequests = $runtime.guestRequests; SyncRequests = $runtime.syncRequests; DirectoryWrites = $runtime.directoryWrites; RoleAssignmentRequests = $runtime.roleRequests; RoleAssignmentsMade = $runtime.roleAssignmentsMade; CredentialsRead = $false; RawErrorReturned = $false }
    if ($Mode -ceq 'CheckOnly') { throw }
    exit 1
} finally {
    if ($data -and $data.files) { foreach ($entry in $data.files.Values) { $entry.stream.Dispose() } }
    if ($lock) { $lock.Dispose() }
}