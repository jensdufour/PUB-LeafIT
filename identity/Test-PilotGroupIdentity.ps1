#requires -Version 7.6
<#
.SYNOPSIS
Proves the original pilot group through its protected native creation journal.
.DESCRIPTION
Default previews one read-only inspection on the exact already-running original DC.
-Run records a durable one-request intent before invoking the versioned PS5.1 guest.
Completed repeats retain the proof without a guest request. An unresolved intent blocks
all replay. No directory, permission, password, power or scheduling change is performed.
The proof is separate: original permission previews and identity receipts are not edited.
.EXAMPLE
./identity/Test-PilotGroupIdentity.ps1 -CheckOnly
.EXAMPLE
./identity/Test-PilotGroupIdentity.ps1
.EXAMPLE
./identity/Test-PilotGroupIdentity.ps1 -Run
#>
[CmdletBinding(PositionalBinding = $false)]
param([switch]$Run, [switch]$CheckOnly)

$ErrorActionPreference = $WarningPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $InformationPreference = 'SilentlyContinue'
$root = Split-Path $PSScriptRoot -Parent
$runtime = @{ Gate = 'PublicHelpers'; GuestRequests = 0 }
$sourcePaths = @('identity/Test-PilotGroupIdentity.ps1', 'identity/dc/Test-PilotGroupIdentity.ps1', 'identity/Target.ps1', 'identity/Deploy-PilotCounterpart.ps1', 'avd/Deploy-ProfileStorage.ps1', 'avd/Test-ProfileNetwork.ps1', 'avd/Preview-ProfilePermissions.ps1')
$inputPaths = @('.env', 'private/avd/profile-permissions-preview.json', 'private/avd/profile-authentication-handoff.json', 'private/identity/sync/canary-execution-approval.json', 'private/identity/sync/pilot-account-matching-approval.json', 'private/identity/sync/pilot-account-matching-approval.json.definition.json', 'private/identity/sync/pilot-account-matching-baseline.json', 'private/identity/sync/pilot-account-matching-state.json', 'private/identity/sync/pilot-account-matching-final-verification.json')
$paths = @{ Preview = 'private/avd/profile-pilot-group-preview.json'; Intent = 'private/avd/profile-pilot-group-intent.json'; Proof = 'private/avd/profile-pilot-group-verification.json'; Lock = 'private/avd/profile-pilot-group.lock' }

function Add-LeafGroupProofFrozenFile {
    param($Data, [string]$Relative)
    if ($Data.frozen.Contains($Relative)) { return }
    if ($Relative -cne 'identity/dc/Test-PilotGroupIdentity.ps1') { Add-LeafProfilePermissionFrozenFile $Data $Relative; return }
    $path = Join-Path $Data.root $Relative
    $item = Get-Item -LiteralPath $path -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -le 0 -or $item.Length -gt 8MB) { throw 'ExactGuestSourceFileRequired' }
    $Data.handles.Add([IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read))
    $Data.frozen[$Relative] = Get-LeafProfileFileHash $path
}

function Get-LeafGroupProofHash {
    param([string]$Value)
    Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($Value.Trim().ToLowerInvariant()))
}

function Get-LeafGroupProofRoute {
    param([bool]$HasProof, [bool]$HasIntent, [bool]$Execute)
    if ($HasProof) { return 'Retained' }
    if ($HasIntent) { throw 'GuestInspectionOutcomeUnknownMustNotReplay' }
    if ($Execute) { return 'SubmitOnce' }
    return 'Preview'
}

function Assert-LeafGroupProofResult {
    param($Result, $Metadata)
    Assert-LeafProfileProbeKeys $Result @('schemaVersion', 'nonce', 'status', 'originalJournalGroupGuidMatches', 'ownershipMarkerMatches', 'exactPilotMembershipVerified', 'nativeGroupGuidSha256', 'nativeGroupSidSha256', 'originalDefinitionSha256', 'originalGuestSourceSha256', 'computerSha256', 'domainSha256', 'groupDnSha256', 'domainSidSha256', 'groupMemberCount', 'directoryWrites', 'credentialsRetrieved')
    if ($Result.schemaVersion -ne 1 -or $Result.nonce -cne $Metadata.nonce -or $Result.status -cne 'Verified' -or ($Result.groupMemberCount -isnot [int] -and $Result.groupMemberCount -isnot [long]) -or $Result.groupMemberCount -ne 2 -or ($Result.directoryWrites -isnot [int] -and $Result.directoryWrites -isnot [long]) -or $Result.directoryWrites -ne 0 -or $Result.credentialsRetrieved -isnot [bool] -or $Result.credentialsRetrieved) { throw 'ExactNativeGroupProofRequired' }
    foreach ($field in @('originalJournalGroupGuidMatches', 'ownershipMarkerMatches', 'exactPilotMembershipVerified')) { if ($Result[$field] -isnot [bool] -or -not $Result[$field]) { throw 'IndependentNativeIdentityRequired' } }
    foreach ($field in @('nativeGroupGuidSha256', 'nativeGroupSidSha256')) { if ([string]$Result[$field] -cnotmatch '^[A-F0-9]{64}$') { throw 'NativeIdentityDigestRequired' } }
    foreach ($pair in @(@('originalDefinitionSha256', 'definitionSha256'), @('originalGuestSourceSha256', 'originalGuestSourceSha256'), @('computerSha256', 'computerSha256'), @('domainSha256', 'domainSha256'), @('groupDnSha256', 'groupDnSha256'), @('domainSidSha256', 'domainSidSha256'), @('nativeGroupSidSha256', 'cloudGroupSidSha256'))) { if ($Result[$pair[0]] -cne $Metadata[$pair[1]]) { throw 'NativeGroupProofBindingChanged' } }
}

function Assert-LeafGroupProofPaths {
    param($Data)
    Assert-LeafProfilePermissionPaths $Data
    foreach ($relative in $paths.Values) {
        $reply = Invoke-LeafProfileProcess 'git' @('-C', $Data.root, 'check-ignore', '--quiet', '--', $relative)
        if ($reply.exitCode -ne 0) { throw 'PrivateGroupProofPathNotIgnored' }
        $item = Get-Item -LiteralPath (Join-Path $Data.root $relative) -Force -ErrorAction Ignore
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'PrivateGroupProofReparsePointRejected' }
    }
}

function Save-LeafGroupProofNew {
    param($Data, [string]$Relative, $Value)
    Assert-LeafGroupProofPaths $Data; Assert-LeafProfileProbeFrozenFiles $Data
    $path = Join-Path $Data.root $Relative
    if (Get-Item -LiteralPath $path -Force -ErrorAction Ignore) { throw 'ExistingGroupEvidenceMustNotBeOverwritten' }
    $json = ConvertTo-Json -InputObject $Value -Depth 12 -Compress -WarningAction Stop
    if (-not (Test-LeafProfileEqual $Value (ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -DateKind String))) { throw 'GroupProofDepthRejected' }
    $temporary = $path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try {
        Save-LeafCanaryHostJournal $Value $temporary
        if ((Get-LeafProfileFileHash $temporary) -cne (Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($json)))) { throw 'GroupProofDurabilityRejected' }
        [IO.File]::Move($temporary, $path, $false)
    } finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
}

function Read-LeafGroupProofPlan {
    param($Data, [string]$Nonce)
    foreach ($path in $sourcePaths + $inputPaths) { Add-LeafGroupProofFrozenFile $Data $path }
    foreach ($path in $sourcePaths) { if ($Data.loaded[$path] -cne $Data.frozen[$path]) { throw 'LoadedGroupProofSourceChanged' } }
    $target = Read-LeafProfileTarget $Data.root
    Assert-LeafTargetContext $target (Get-AzContext)
    $preview = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/avd/profile-permissions-preview.json')
    if ($preview.owner -cne 'avd.profile-permissions.preview' -or $preview.readyForApply -isnot [bool] -or $preview.readyForApply -or $preview.configurationMutationRequests -ne 0 -or -not (Test-LeafProfileEqual $preview.target @{ tenantId = $target.TARGET_TENANT_ID; subscriptionId = $target.TARGET_SUBSCRIPTION_ID })) { throw 'ExactReadOnlyPermissionPreviewRequired' }
    foreach ($path in $preview.inputsAndSourcesSha256.Keys) { Add-LeafGroupProofFrozenFile $Data $path; if ($Data.frozen[$path] -cne $preview.inputsAndSourcesSha256[$path]) { throw 'OriginalPermissionPreviewBindingChanged' } }
    $approval = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/identity/sync/canary-execution-approval.json')
    $matching = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/identity/sync/pilot-account-matching-approval.json')
    $frame = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/identity/sync/pilot-account-matching-approval.json.definition.json')
    $definitionText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($frame.definitionBase64))
    if ((Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($definitionText))) -cne $matching.definitionSha256) { throw 'OriginalMatchingDefinitionChanged' }
    $definition = ConvertFrom-Json -InputObject $definitionText -AsHashtable -DateKind String
    if ($definition.GroupOwnershipMarker -cne ('LeafIT disabled pilot canary; definition=' + $approval.definitionSha256)) { throw 'OriginalCanaryGroupMarkerRequired' }
    $state = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/identity/sync/pilot-account-matching-state.json')
    if ($state.phase -cne 'Complete' -or $state.pendingOperation -or $state.definitionSha256 -cne $matching.definitionSha256) { throw 'CompletedMatchingEvidenceRequired' }
    $first = @($definition.Users | Where-Object { $_.Alias -ceq 'BabakS' })
    if ($first.Count -ne 1) { throw 'OriginalFirstPilotDefinitionRequired' }
    $native = $first[0].NativeDefinition
    $handoff = Read-LeafProfileProbeDocument (Join-Path $Data.root 'private/avd/profile-authentication-handoff.json')
    if ($handoff.status -cne 'Verified' -or -not (Test-LeafProfileEqual $handoff.binding.target $preview.target)) { throw 'ExactAuthenticationHandoffRequired' }
    $metadata = [ordered]@{ nonce = $Nonce; definitionSha256 = $approval.definitionSha256; originalGuestSourceSha256 = $approval.guestSourceSha256; computerSha256 = $approval.computerSha256; domainSha256 = $approval.domainSha256; groupDnSha256 = Get-LeafGroupProofHash ('CN=' + $native.securityGroupName + ',OU=' + $native.groupOuName + ',DC=' + ($native.domainName -replace '\.', ',DC=')); domainSidSha256 = Get-LeafGroupProofHash $handoff.binding.nativeAdProperties.domainSid; cloudGroupSidSha256 = Get-LeafGroupProofHash $preview.pilot.groupSid; users = @() }
    foreach ($alias in @('BabakS', 'AndreL')) { $metadata.users += @{ logicalAlias = $alias; sidSha256 = $state.expectedNativeIdentities[$alias].sidSha256; guidSha256 = $state.expectedNativeIdentities[$alias].nativeGuidSha256 } }
    foreach ($digest in @($metadata.definitionSha256, $metadata.originalGuestSourceSha256, $metadata.computerSha256, $metadata.domainSha256, $metadata.groupDnSha256, $metadata.domainSidSha256, $metadata.cloudGroupSidSha256) + @($metadata.users | ForEach-Object { $_.sidSha256; $_.guidSha256 })) { if ([string]$digest -cnotmatch '^[A-F0-9]{64}$') { throw 'ExactGroupProofMetadataRequired' } }
    $selected = @{}
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $Data.root '.env'))) {
        $entry = [regex]::Match($line, '^\s*(?<key>TARGET_LOCATION|TARGET_REGION_CODE|TARGET_INSTANCE)\s*=\s*(?<value>.*)$')
        if ($entry.Success) { $key = $entry.Groups['key'].Value; if ($selected.ContainsKey($key)) { throw 'DuplicateGroupProofSelector' }; $selected[$key] = $entry.Groups['value'].Value.Trim().Trim([char]34, [char]39) }
    }
    if ($selected.TARGET_LOCATION -cne 'swedencentral' -or $selected.TARGET_REGION_CODE -cne 'swc' -or $selected.TARGET_INSTANCE -cnotmatch '^\d{1,3}$') { throw 'ExactSwedenCentralSelectorsRequired' }
    $groupName = 'rg-identity-' + $selected.TARGET_REGION_CODE + '-' + $selected.TARGET_INSTANCE
    $candidates = @(foreach ($role in @('dc1', 'dc2')) {
        $name = 'vm-identity-' + $selected.TARGET_REGION_CODE + '-' + $selected.TARGET_INSTANCE + '-' + $role
        $vm = Get-AzVM -ResourceGroupName $groupName -Name $name -ErrorAction Stop
        if ((Get-LeafGroupProofHash ([string]$vm.OSProfile.ComputerName)) -ceq $metadata.computerSha256) { $vm }
    })
    if ($candidates.Count -ne 1) { throw 'OneOriginalJournalComputerRequired' }
    $vm = $candidates[0]
    if ($vm.Id -ine ('/subscriptions/' + $target.TARGET_SUBSCRIPTION_ID + '/resourceGroups/' + $groupName + '/providers/Microsoft.Compute/virtualMachines/' + $vm.Name) -or $vm.Tags['managed-by'] -cne 'bicep' -or $vm.Tags.workload -cne 'identity') { throw 'OriginalDcOwnershipRequired' }
    $power = Get-AzVM -ResourceGroupName $groupName -Name $vm.Name -Status -ErrorAction Stop
    if (@($power.Statuses | Where-Object { $_.Code -ceq 'PowerState/running' }).Count -ne 1) { throw 'OriginalDcMustAlreadyBeRunning' }
    Assert-LeafProfileProbeFrozenFiles $Data
    return [ordered]@{ schemaVersion = 1; owner = 'identity.pilot-group-proof'; scope = 'OriginalJournalGuidToNativeSidReadOnly'; target = $preview.target; nonce = $Nonce; vm = @{ id = $vm.Id; vmInstanceId = [string]$vm.VmId; name = $vm.Name; resourceGroupName = $groupName }; metadata = $metadata; guestSourceSha256 = $Data.frozen['identity/dc/Test-PilotGroupIdentity.ps1']; inputsAndSourcesSha256 = $Data.frozen; permissionPreviewSha256 = $Data.frozen['private/avd/profile-permissions-preview.json']; guestRequestLimit = 1; directoryWrites = 0; permissionChanges = 0; powerChanges = 0; fullWorkloadAcceptance = $false }
}

function Test-LeafGroupProofHost {
    $guest = & (Join-Path $root 'identity/dc/Test-PilotGroupIdentity.ps1') -Mode CheckOnly
    if ($guest.Status -cne 'OfflineChecksPassed') { throw 'GuestOfflineChecksRequired' }
    $digest = 'A' * 64
    $metadata = @{ nonce = 'a' * 32; definitionSha256 = $digest; originalGuestSourceSha256 = $digest; computerSha256 = $digest; domainSha256 = $digest; groupDnSha256 = $digest; domainSidSha256 = $digest; cloudGroupSidSha256 = $digest }
    $baseline = @{ schemaVersion = 1; nonce = $metadata.nonce; status = 'Verified'; originalJournalGroupGuidMatches = $true; ownershipMarkerMatches = $true; exactPilotMembershipVerified = $true; nativeGroupGuidSha256 = $digest; nativeGroupSidSha256 = $digest; originalDefinitionSha256 = $digest; originalGuestSourceSha256 = $digest; computerSha256 = $digest; domainSha256 = $digest; groupDnSha256 = $digest; domainSidSha256 = $digest; groupMemberCount = 2; directoryWrites = 0; credentialsRetrieved = $false }
    $checks = $guest.ChecksPassed
    foreach ($case in @('Valid', 'Nonce', 'Source', 'Sid', 'FalseIdentity', 'StringIdentity', 'Writes', 'Credentials', 'ExtraField')) {
        $result = Copy-LeafProfileValue $baseline
        switch ($case) { Nonce { $result.nonce = 'b' * 32 }; Source { $result.originalGuestSourceSha256 = 'B' * 64 }; Sid { $result.nativeGroupSidSha256 = 'B' * 64 }; FalseIdentity { $result.originalJournalGroupGuidMatches = $false }; StringIdentity { $result.ownershipMarkerMatches = 'true' }; Writes { $result.directoryWrites = 1 }; Credentials { $result.credentialsRetrieved = $true }; ExtraField { $result.unreviewed = 'fixture' } }
        $rejected = $false
        try { Assert-LeafGroupProofResult $result $metadata } catch { $rejected = $true }
        if (($case -ceq 'Valid') -eq $rejected) { throw 'HostGroupProofFixtureRejected' }
        $checks++
    }
    if ((Get-LeafGroupProofRoute $false $false $false) -cne 'Preview' -or (Get-LeafGroupProofRoute $false $false $true) -cne 'SubmitOnce' -or (Get-LeafGroupProofRoute $true $true $true) -cne 'Retained') { throw 'OneShotGroupRouteRejected' }
    $rejected = $false; try { $null = Get-LeafGroupProofRoute $false $true $true } catch { $rejected = $true }; if (-not $rejected) { throw 'UncertainGuestReplayAccepted' }; $checks += 4
    $tokens = $null; $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$tokens, [ref]$parseErrors)
    $guestCalls = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Invoke-AzVMRunCommand' }, $true))
    if ($parseErrors.Count -or $guestCalls.Count -ne 1 -or $guestCalls[0].Extent.Text -notmatch '-ScriptString' -or $guestCalls[0].Extent.Text -notmatch 'InspectionMetadataBase64') { throw 'OneFixedGuestActionBoundaryRequired' }
    $fixtureData = @{ root = $root; frozen = [ordered]@{}; handles = [Collections.Generic.List[IO.FileStream]]::new() }
    try {
        Add-LeafGroupProofFrozenFile $fixtureData 'identity/dc/Test-PilotGroupIdentity.ps1'
        Add-LeafGroupProofFrozenFile $fixtureData 'identity/dc/Test-PilotGroupIdentity.ps1'
        if ($fixtureData.handles.Count -ne 1 -or $fixtureData.frozen['identity/dc/Test-PilotGroupIdentity.ps1'] -cne (Get-LeafProfileFileHash (Join-Path $root 'identity/dc/Test-PilotGroupIdentity.ps1'))) { throw 'NestedGuestSourceFreezeRejected' }
    } finally { foreach ($handle in $fixtureData.handles) { $handle.Dispose() } }
    [pscustomobject]@{ Status = 'OfflineChecksPassed'; ChecksPassed = ($checks + 2); OriginalNativeJournalBindingVerified = $true; UnknownIntentReplayBlocked = $true; NestedPublicGuestSourceFrozen = $true; PrivateInputsRead = $false; GuestRequests = 0; DirectoryWrites = 0; PermissionChanges = 0 }
}

$data = $null; $lock = $null
try {
    if ($Run -and $CheckOnly) { throw 'InspectionModeConflict' }
    $loaded = [ordered]@{}; foreach ($path in $sourcePaths) { $loaded[$path] = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes((Join-Path $root $path)))) }
    $tokens = $null; $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'avd/Test-ProfileNetwork.ps1'), [ref]$tokens, [ref]$parseErrors)
    $loader = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-LeafProfileProbeFunctions' }, $false))
    if ($parseErrors.Count -or $loader.Count -ne 1) { throw 'PublicHelperLoaderRejected' }
    . ([scriptblock]::Create($loader[0].Extent.Text))
    foreach ($import in @(
        @{ path = 'identity/Target.ps1'; names = @('Read-LeafTargetSettings', 'Read-LeafPrivateTarget', 'Assert-LeafTargetContext') },
        @{ path = 'avd/Deploy-ProfileStorage.ps1'; names = @('Get-LeafProfileHash', 'Get-LeafProfileFileHash', 'Get-LeafProfileJsonHash', 'Copy-LeafProfileValue', 'Test-LeafProfileEqual', 'Invoke-LeafProfileProcess', 'Read-LeafProfileTarget') },
        @{ path = 'avd/Test-ProfileNetwork.ps1'; names = @('Assert-LeafProfileProbeKeys', 'Read-LeafProfileProbeDocument', 'Add-LeafProfileProbeFrozenFile', 'Assert-LeafProfileProbeFrozenFiles') },
        @{ path = 'avd/Preview-ProfilePermissions.ps1'; names = @('Assert-LeafProfilePermissionPaths', 'Add-LeafProfilePermissionFrozenFile') },
        @{ path = 'identity/Deploy-PilotCounterpart.ps1'; names = @('Save-LeafCanaryHostJournal') }
    )) { . ([scriptblock]::Create(((Get-LeafProfileProbeFunctions (Join-Path $root $import.path) $import.names) -join "`n"))) }
    if ($CheckOnly) { Test-LeafGroupProofHost; return }
    $data = @{ root = $root; loaded = $loaded; frozen = [ordered]@{}; handles = [Collections.Generic.List[IO.FileStream]]::new(); output = $paths.Proof }
    $runtime.Gate = 'PrivatePaths'; Assert-LeafGroupProofPaths $data
    $lock = [IO.FileStream]::new((Join-Path $root $paths.Lock), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
    $oldPreview = if (Test-Path -LiteralPath (Join-Path $root $paths.Preview)) { Read-LeafProfileProbeDocument (Join-Path $root $paths.Preview) } else { $null }
    $nonce = if ($oldPreview) { $oldPreview.nonce } else { [guid]::NewGuid().ToString('N') }
    $runtime.Gate = 'OriginalJournalHostBindings'; $plan = Read-LeafGroupProofPlan $data $nonce
    if ($oldPreview) { if (-not (Test-LeafProfileEqual $oldPreview $plan)) { throw 'ExistingGroupInspectionPreviewChanged' } } else { Save-LeafGroupProofNew $data $paths.Preview $plan }
    $route = Get-LeafGroupProofRoute ([IO.File]::Exists((Join-Path $root $paths.Proof))) ([IO.File]::Exists((Join-Path $root $paths.Intent))) $Run.IsPresent
    if ($route -ceq 'Preview') { [pscustomobject]@{ Status = 'PreviewVerified'; GuestRequests = 0; DirectoryWrites = 0; PermissionChanges = 0; PowerChanges = 0 }; return }
    if ($route -ceq 'Retained') {
        $proof = Read-LeafProfileProbeDocument (Join-Path $root $paths.Proof)
        if ($proof.owner -cne $plan.owner -or $proof.status -cne 'Verified' -or $proof.previewSha256 -cne (Get-LeafProfileFileHash (Join-Path $root $paths.Preview))) { throw 'RetainedGroupProofChanged' }
        Assert-LeafGroupProofResult $proof.result $plan.metadata
        [pscustomobject]@{ Status = 'Verified'; Mode = 'NoChange'; GuestRequests = 0; OriginalNativeGroupVerified = $true; DirectoryWrites = 0; PermissionChanges = 0; PowerChanges = 0 }; return
    }
    $runtime.Gate = 'RecordOneShotIntent'
    $intent = @{ schemaVersion = 1; owner = $plan.owner; nonce = $plan.nonce; previewSha256 = Get-LeafProfileFileHash (Join-Path $root $paths.Preview); guestSourceSha256 = $plan.guestSourceSha256; vmId = $plan.vm.id; vmInstanceId = $plan.vm.vmInstanceId; guestRequestLimit = 1; status = 'SubmittedAwaitingSeparateProof'; unknownOutcomeMustNotReplay = $true }
    Save-LeafGroupProofNew $data $paths.Intent $intent
    $runtime.Gate = 'InspectOriginalNativeGroup'; $runtime.GuestRequests = 1
    $packet = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $plan.metadata -Depth 6 -Compress)))
    $reply = Invoke-AzVMRunCommand -ResourceGroupName $plan.vm.resourceGroupName -VMName $plan.vm.name -CommandId RunPowerShellScript -ScriptString ([IO.File]::ReadAllText((Join-Path $root 'identity/dc/Test-PilotGroupIdentity.ps1'))) -Parameter @{ Mode = 'Inspect'; InspectionMetadataBase64 = $packet } -ErrorAction Stop
    $text = @($reply.Value | ForEach-Object { $_.Message }) -join "`n"
    if ([Text.Encoding]::UTF8.GetByteCount($text) -gt 16384) { throw 'BoundedGuestProofRequired' }
    $markers = [regex]::Matches($text, '(?m)^LEAFIT_PILOT_GROUP_IDENTITY=(?<json>\{[^\r\n]*\})\s*$')
    if ($markers.Count -ne 1) { throw 'ExactGuestProofMarkerRequired' }
    $result = ConvertFrom-Json -InputObject $markers[0].Groups['json'].Value -AsHashtable -DateKind String
    Assert-LeafGroupProofResult $result $plan.metadata
    $runtime.Gate = 'SaveIndependentGroupProof'
    $proof = [ordered]@{ schemaVersion = 1; owner = $plan.owner; status = 'Verified'; checkedUtc = [DateTimeOffset]::UtcNow.ToString('o'); target = $plan.target; previewSha256 = Get-LeafProfileFileHash (Join-Path $root $paths.Preview); intentSha256 = Get-LeafProfileFileHash (Join-Path $root $paths.Intent); result = $result; originalPermissionPreviewUnchanged = $true; freshCloudReadRequiredBeforeGrant = $true; rootAclInspected = $false; administratorIdentityReviewed = $false; permissionChanges = 0; directoryWrites = 0; fullWorkloadAcceptance = $false }
    Save-LeafGroupProofNew $data $paths.Proof $proof
    [pscustomobject]@{ Status = 'Verified'; Mode = 'Inspected'; GuestRequests = 1; OriginalNativeGroupVerified = $true; OriginalGuidAndReviewedCloudSidMatch = $true; ExactPilotMembershipVerified = $true; DirectoryWrites = 0; PermissionChanges = 0; PowerChanges = 0; CurrentRootAclInspected = $false; FullWorkloadAcceptance = $false }
} catch {
    $known = @('GuestInspectionOutcomeUnknownMustNotReplay', 'OriginalPermissionPreviewBindingChanged', 'OriginalDcMustAlreadyBeRunning', 'OriginalDcOwnershipRequired', 'OneOriginalJournalComputerRequired', 'ExactNativeGroupProofRequired', 'IndependentNativeIdentityRequired', 'NativeGroupProofBindingChanged', 'ExistingGroupInspectionPreviewChanged', 'OriginalMatchingDefinitionChanged', 'OriginalCanaryGroupMarkerRequired', 'OriginalFirstPilotDefinitionRequired', 'ExactGroupProofMetadataRequired')
    $reason = if ($_.Exception.Message -cin $known) { $_.Exception.Message } else { 'ReadOnlyGroupInspectionValidationFailed' }
    [pscustomobject]@{ Status = 'Blocked'; Gate = $runtime.Gate; Reason = $reason; GuestRequests = $runtime.GuestRequests; DirectoryWrites = 0; PermissionChanges = 0; PowerChanges = 0; UnknownGuestOutcomeMustNotReplay = ($runtime.GuestRequests -gt 0) }
    throw 'OriginalPilotGroupInspectionStopped'
} finally {
    if ($data -and $data.handles) { foreach ($handle in $data.handles) { $handle.Dispose() } }
    if ($lock) { $lock.Dispose() }
}