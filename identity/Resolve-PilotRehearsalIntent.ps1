#requires -Version 7.6
[CmdletBinding()]
param(
    [ValidateSet('Preview','Apply','Verify','CheckOnly')][string]$Mode = 'Preview',
    [switch]$OperatorApproved
)

$ErrorActionPreference = 'Stop'
if (($Mode -ceq 'Apply') -ne [bool]$OperatorApproved) { throw 'Only explicit metadata-only recovery Apply accepts and requires operator confirmation.' }
$root = Split-Path $PSScriptRoot -Parent
$libraryPath = Join-Path $PSScriptRoot 'Deploy-PilotCounterpart.ps1'
$guestPath = Join-Path $PSScriptRoot 'sync/Resolve-PilotRehearsalIntent.ps1'
$creationPath = Join-Path $PSScriptRoot 'dc/Configure-PilotCanary.ps1'
$tokens = $null; $parseErrors = $null
$extractorAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'Enable-PilotCounterpart.ps1'),[ref]$tokens,[ref]$parseErrors)
$extractor = @($extractorAst.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-LeafEnableFunctions' },$true))
if ($parseErrors.Count -or $extractor.Count -ne 1) { throw 'The reviewed library extractor is unavailable.' }
. ([scriptblock]::Create($extractor[0].Extent.Text))
foreach ($text in (Get-LeafEnableFunctions $libraryPath @('Get-LeafCanaryHostHash','Save-LeafCanaryHostJournal','Read-LeafCanaryGuestResult'))) { . ([scriptblock]::Create($text)) }
$guestText = [IO.File]::ReadAllText($guestPath)
$guestAst = [Management.Automation.Language.Parser]::ParseInput($guestText,[ref]$tokens,[ref]$parseErrors)
if ($parseErrors.Count -or -not $guestAst.ParamBlock) { throw 'The metadata-only recovery guest does not parse.' }
$helpers = @(Get-LeafEnableFunctions $creationPath @('Save-LeafCanaryJournal','Get-LeafCanaryJournalRoot'))
$helpers[1] = $helpers[1].Replace('Get-LeafCanaryJournalRoot','Get-LeafScopeRecoveryJournalRoot').Replace("'LeafIT-PilotCanary'","'LeafIT-PilotRehearsal'")
$guestScript = $guestText.Insert($guestAst.ParamBlock.Extent.EndOffset,("`n" + ($helpers -join "`n") + "`n"))
$guestHash = Get-LeafCanaryHostHash $guestScript.Replace("`r`n","`n")

if ($Mode -ceq 'CheckOnly') {
    $checks = & ([scriptblock]::Create($guestScript)) -Mode CheckOnly
    if ($checks.OfflineChecksPassed -ne $true) { throw 'The actual composed unused-intent recovery guest failed its fixtures.' }
    $commands = @($guestAst.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] },$true) | ForEach-Object { $_.GetCommandName() })
    if (@($commands | Where-Object { $_ -match '^(Add-ADSync|Set-ADSync|Invoke-ADSync|Start-|Stop-|Set-ADUser|Set-ADAccount|New-AD|Remove-AD|Connect-|Invoke-RestMethod|Invoke-WebRequest)' }).Count) { throw 'The recovery guest has an engine, directory, sign-in or network writer.' }
    [pscustomobject]@{ OfflineChecksPassed = $true; ActualComposedGuestVerified = $true; EngineDirectoryPasswordAndCloudWritersAbsent = $true; DirectoryOrCloudAccess = $false }
    return
}

. (Join-Path $PSScriptRoot 'Target.ps1')
$lock = $null
try {
    $target = Read-LeafPrivateTarget $root
    Assert-LeafTargetContext $target (Get-AzContext)
    $privateRoot = Join-Path $root 'private/identity/sync'
    $paths = @{ approval = (Join-Path $privateRoot 'pilot-rehearsal-approval.json'); state = (Join-Path $privateRoot 'pilot-rehearsal-state.json'); recovery = (Join-Path $privateRoot 'pilot-rehearsal-recovery.json'); lock = (Join-Path $privateRoot 'canary-host.lock') }
    foreach ($path in $paths.Values) {
        git -C $root check-ignore --quiet -- $path
        if ($LASTEXITCODE -ne 0) { throw 'A recovery checkpoint path is not private.' }
        $tracked = @(git -C $root ls-files -- $path)
        if ($LASTEXITCODE -ne 0 -or $tracked.Count -or ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint))) { throw 'A recovery checkpoint path is tracked or unsafe.' }
    }
    $receipt = [IO.File]::ReadAllText($paths.approval) | ConvertFrom-Json -AsHashtable -DateKind String
    if ($receipt.executionApproved -ne $true -or $receipt.scope -cne 'BabakSStagedImportsAndSyncOnly' -or $receipt.approvalLifetime -cne 'UntilRevoked') { throw 'The original exact standing rehearsal receipt is required.' }
    $protected = @{hostSourceSha256='identity/Invoke-PilotRehearsal.ps1';syncSourceSha256='identity/sync/Invoke-PilotRehearsal.ps1';dcSourceSha256='identity/dc/Test-PilotRehearsal.ps1';librarySha256='identity/Deploy-PilotCounterpart.ps1';creationSourceSha256='identity/dc/Configure-PilotCanary.ps1';enableSourceSha256='identity/dc/Enable-PilotCounterpart.ps1';planSha256='private/identity/sync/pilot-ad-counterpart-review-plan.json';proofSha256='private/identity/sync/pilot-matching-preflight-current.json';handoffSha256='private/identity/sync/autopilot-continuation-handoff.json';enableSha256='private/identity/sync/pilot-enable-host-state.json';creationSha256='private/identity/sync/canary-host-state.json';operatorSha256='private/identity/sync/pilot-nerdio-rbac-observation.json';groupPrivilegeSha256='private/identity/sync/pilot-group-privilege-current.json';profileStorageSha256='private/avd/profile-storage-state.json'}
    $receiptFileHash = (Get-FileHash -LiteralPath $paths.approval -Algorithm SHA256).Hash
    $check = {
        Assert-LeafTargetContext $target (Get-AzContext)
        if ((Get-FileHash -LiteralPath $paths.approval -Algorithm SHA256).Hash -cne $receiptFileHash) { throw 'The original rehearsal receipt changed during recovery.' }
        foreach ($entry in $protected.GetEnumerator()) { if ((Get-FileHash -LiteralPath (Join-Path $root $entry.Value) -Algorithm SHA256).Hash -cne $receipt[$entry.Key]) { throw 'A protected original source or artifact changed during recovery.' } }
    }
    $null = & $check
    $previewText = & (Join-Path $PSScriptRoot 'Invoke-PilotRehearsal.ps1') -Mode Preview
    $preview = $previewText | ConvertFrom-Json -AsHashtable -DateKind String
    if ($preview.status -cne 'ReadOnlySingleCanaryRehearsalPreview' -or -not $preview.bothDcsExact -or -not $preview.scope.originalComputerScopeOnly -or $preview.scope.connectorSpace.pendingObjects -or @($preview.scope.connectorSpace.connectorSpaces | Where-Object { $_.objects -ne 0 -or $_.enumerationComplete -ne $true }).Count) { throw 'Exact fresh two-DC and empty original engine readback is required.' }
    $lock = [IO.File]::Open($paths.lock,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $beforeText = [IO.File]::ReadAllText($paths.state)
    $state = $beforeText | ConvertFrom-Json -AsHashtable -DateKind String
    $hostBeforeHash = Get-LeafCanaryHostHash $beforeText
    $alreadyRecovered = $state.phase -ceq 'Prepared' -and -not $state.pendingOperation -and @($state.completedOperations).Count -eq 0 -and $state.scopeIntentRecovery
    if (-not $alreadyRecovered -and ($state.phase -cne 'SubmissionPending' -or $state.pendingOperation -cne 'Scope' -or @($state.completedOperations).Count -ne 0 -or @($state.operations).Count -ne 0)) { throw 'Only the original unused host Scope intent may be reconciled.' }
    $inputs = @{}
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $root '.env'))) { $entry = [regex]::Match($line,'^\s*(?<key>TARGET_REGION_CODE|TARGET_INSTANCE)\s*=\s*(?<value>.*)$'); if ($entry.Success) { $key = $entry.Groups['key'].Value; if ($inputs.ContainsKey($key)) { throw 'A selected private target input is duplicated.' }; $inputs[$key] = $entry.Groups['value'].Value.Trim().Trim([char]34,[char]39) } }
    if ($inputs.TARGET_REGION_CODE -cne 'swc' -or $inputs.TARGET_INSTANCE -notmatch '^\d{1,3}$') { throw 'The exact private identity target differs.' }
    $groupName = 'rg-identity-' + $inputs.TARGET_REGION_CODE + '-' + $inputs.TARGET_INSTANCE
    $vmName = 'vm-identity-' + $inputs.TARGET_REGION_CODE + '-' + $inputs.TARGET_INSTANCE + '-sync'
    $vm = Get-AzVM -ResourceGroupName $groupName -Name $vmName -ErrorAction Stop
    $power = Get-AzVM -ResourceGroupName $groupName -Name $vmName -Status -ErrorAction Stop
    if ($vm.Id -ine ('/subscriptions/' + $target.TARGET_SUBSCRIPTION_ID + '/resourceGroups/' + $groupName + '/providers/Microsoft.Compute/virtualMachines/' + $vmName) -or $vm.Tags['workload'] -cne 'identity' -or $vm.Tags['managed-by'] -cne 'bicep' -or @($power.Statuses | Where-Object { $_.Code -ceq 'PowerState/running' }).Count -ne 1 -or (Get-LeafCanaryHostHash ([string]$vm.OSProfile.ComputerName).Trim().ToLowerInvariant()) -cne $receipt.computerSha256) { throw 'The exact owned original sync member is not already running.' }
    $parameters = @{ Mode = 'Preview'; ExpectedComputerSha256 = $receipt.computerSha256; ExpectedDomainSha256 = $receipt.domainSha256; ExpectedDefinitionSha256 = $receipt.definitionSha256; ExpectedNativeSourceSha256 = $receipt.syncGuestSha256; ExpectedApprovalSha256 = (Get-LeafCanaryHostHash (ConvertTo-Json -InputObject $receipt -Depth 8 -Compress)); ExpectedComputerOuSha256 = $preview.scope.includedContainerSha256[0]; ExpectedExclusionsSha256 = $receipt.exclusionsSha256; ExpectedConnectorIdsSha256 = $receipt.connectorIdsSha256; ExpectedRecoverySourceSha256 = $guestHash }
    $readGuest = {
        param([string]$GuestMode)
        $null = & $check
        $parameters.Mode = $GuestMode
        $reply = Invoke-AzVMRunCommand -ResourceGroupName $groupName -VMName $vmName -CommandId RunPowerShellScript -ScriptString $guestScript -Parameter $parameters -ErrorAction Stop
        Read-LeafCanaryGuestResult $reply 'LEAFIT_SCOPE_RECOVERY='
    }
    $nativePreview = & $readGuest 'Preview'
    if ($nativePreview.status -cnotin @('UnusedScopeIntentRecoveryPreview','NoChange') -or $nativePreview.engineWrites -ne 0) { throw 'The exact metadata-only native recovery preview failed.' }
    $result = [ordered]@{ status = 'UnusedScopeIntentRecoveryPreview'; checkedUtc = [DateTimeOffset]::UtcNow.ToString('o'); originalReceiptUnchanged = $true; originalSourcesUnchanged = $true; bothDcsExact = $true; native = $nativePreview; engineDirectoryCloudOrPasswordWrites = 0; hostMetadataWrites = 0 }
    if ($Mode -ceq 'Preview') { $result | ConvertTo-Json -Depth 6 -Compress; return }
    if ($Mode -ceq 'Apply' -and -not $alreadyRecovered) {
        if ([IO.File]::Exists($paths.recovery)) { throw 'An existing recovery receipt requires readback, not replacement or replay.' }
        $recovery = [ordered]@{ scope = 'ReconcileUnusedScopeIntentMetadataOnly'; operatorApproved = $true; approvalLifetime = 'UntilRevoked'; hostRecoverySourceSha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash; guestRecoverySourceSha256 = $guestHash; originalReceiptSha256 = $receiptFileHash; hostBeforeSha256 = $hostBeforeHash; nativeBeforeSha256 = $nativePreview.originalPendingStateSha256; originalHostState = $state; phase = 'NativeMetadataPending'; engineWrites = 0 }
        Save-LeafCanaryHostJournal $recovery $paths.recovery
        $parameters.ExpectedPendingStateSha256 = $nativePreview.originalPendingStateSha256
        $nativeApplied = & $readGuest 'Apply'
        if ($nativeApplied.status -cne 'UnusedScopeIntentReconciled' -or $nativeApplied.nativePhase -cne 'Prepared' -or $nativeApplied.engineWrites -ne 0) { throw 'Native metadata recovery lacks exact readback; retain host intent.' }
        $nativeVerified = & $readGuest 'Verify'
        if ($nativeVerified.status -cne 'NoChange' -or $nativeVerified.metadataWrites -ne 0) { throw 'Native metadata recovery repeat readback failed.' }
        $null = & $check
        if ((Get-LeafCanaryHostHash ([IO.File]::ReadAllText($paths.state))) -cne $hostBeforeHash) { throw 'The host intent changed before reconciliation.' }
        $state.phase = 'Prepared'; $state.pendingOperation = ''; $state.scopeIntentRecovery = @{ originalHostStateSha256 = $hostBeforeHash; originalNativeStateSha256 = $nativePreview.originalPendingStateSha256; hostRecoverySourceSha256 = $recovery.hostRecoverySourceSha256; guestRecoverySourceSha256 = $guestHash; engineWrites = 0 }
        Save-LeafCanaryHostJournal $state $paths.state
        $recovery.phase = 'Complete'; $recovery.nativeReadback = $nativeVerified; $recovery.hostAfterSha256 = (Get-FileHash -LiteralPath $paths.state -Algorithm SHA256).Hash
        Save-LeafCanaryHostJournal $recovery $paths.recovery
        $result.status = 'UnusedScopeIntentMetadataReconciled'; $result.native = $nativeVerified; $result.hostMetadataWrites = 3
    } else {
        if (-not $alreadyRecovered -or $nativePreview.status -cne 'NoChange') { throw 'Both exact metadata checkpoints have not been reconciled.' }
        $result.status = 'NoChange'
    }
    $after = [IO.File]::ReadAllText($paths.state) | ConvertFrom-Json -AsHashtable -DateKind String
    if ($after.phase -cne 'Prepared' -or $after.pendingOperation -or @($after.completedOperations).Count -ne 0 -or -not $after.scopeIntentRecovery) { throw 'The host metadata recovery did not read back exactly.' }
    $null = & $check
    $result | ConvertTo-Json -Depth 6 -Compress
} finally { if ($lock) { $lock.Dispose() } }