#requires -Version 7.6
[CmdletBinding()]
param(
    [ValidateSet('Preview','Apply','Verify','CheckOnly')][string]$Mode = 'Preview',
    [switch]$DiscoverObjects,
    [switch]$OperatorApproved,
    [switch]$RecordApproval
)

$ErrorActionPreference = 'Stop'
if ($RecordApproval -and ($Mode -cne 'Preview' -or -not $OperatorApproved)) { throw 'Recording dedicated rehearsal approval requires Preview and explicit operator confirmation.' }
if ($Mode -ceq 'Apply' -and -not $OperatorApproved) { throw 'Staged rehearsal Apply requires explicit operator confirmation.' }
if ($OperatorApproved -and $Mode -cne 'Apply' -and -not $RecordApproval) { throw 'Operator confirmation is only valid for explicit rehearsal Apply or approval recording.' }
if ($DiscoverObjects -and ($Mode -cne 'Preview' -or $RecordApproval)) { throw 'Schema discovery is a separate read-only preview.' }
$root = Split-Path $PSScriptRoot -Parent
$libraryPath = Join-Path $PSScriptRoot 'Deploy-PilotCounterpart.ps1'
$creationPath = Join-Path $PSScriptRoot 'dc/Configure-PilotCanary.ps1'
$enablePath = Join-Path $PSScriptRoot 'dc/Enable-PilotCounterpart.ps1'
$dcPath = Join-Path $PSScriptRoot 'dc/Test-PilotRehearsal.ps1'
$syncPath = Join-Path $PSScriptRoot 'sync/Invoke-PilotRehearsal.ps1'
$tokens = $null; $parseErrors = $null
$enableHostAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'Enable-PilotCounterpart.ps1'),[ref]$tokens,[ref]$parseErrors)
$extractor = @($enableHostAst.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-LeafEnableFunctions' },$true))
if ($parseErrors.Count -or $extractor.Count -ne 1) { throw 'The existing reviewed library extractor is unavailable.' }
. ([scriptblock]::Create($extractor[0].Extent.Text))
foreach ($text in (Get-LeafEnableFunctions $libraryPath @('Get-LeafCanaryHostHash','Save-LeafCanaryHostJournal','New-LeafCanaryHostDefinition','Read-LeafCanaryGuestResult','Get-LeafCanaryGraphReview','Assert-LeafCanaryCloudUser','Test-LeafCanaryCloudReadiness','Connect-LeafCanaryGraphReader'))) { . ([scriptblock]::Create($text)) }
$dcText = [IO.File]::ReadAllText($dcPath)
$dcAst = [Management.Automation.Language.Parser]::ParseInput($dcText,[ref]$tokens,[ref]$parseErrors)
if ($parseErrors.Count -or -not $dcAst.ParamBlock) { throw 'The rehearsal directory verifier does not parse.' }
$helpers = @(Get-LeafEnableFunctions $creationPath @('Get-LeafCanaryHash','Read-LeafCanaryDefinition','Get-LeafCanaryNativeSnapshot','Get-LeafCanaryReadbackHash')) + @(Get-LeafEnableFunctions $enablePath @('Get-LeafEnableHash','Get-LeafEnablePreservationHash'))
$dcScript = $dcText.Insert($dcAst.ParamBlock.Extent.EndOffset,("`n" + ($helpers -join "`n") + "`n"))
$syncText = [IO.File]::ReadAllText($syncPath)
$syncAst = [Management.Automation.Language.Parser]::ParseInput($syncText,[ref]$tokens,[ref]$parseErrors)
if ($parseErrors.Count -or -not $syncAst.ParamBlock) { throw 'The rehearsal sync guest does not parse.' }
$journalHelpers = @(Get-LeafEnableFunctions $creationPath @('Save-LeafCanaryJournal','Get-LeafCanaryJournalRoot'))
$journalHelpers[1] = $journalHelpers[1].Replace('Get-LeafCanaryJournalRoot','Get-LeafRehearsalJournalRoot').Replace("'LeafIT-PilotCanary'","'LeafIT-PilotRehearsal'")
$syncScript = $syncText.Insert($syncAst.ParamBlock.Extent.EndOffset,("`n" + ($journalHelpers -join "`n") + "`n"))
$syncHash = Get-LeafCanaryHostHash $syncScript.Replace("`r`n","`n")

function Get-LeafRehearsalBindingHash {
    param([Collections.IDictionary]$Bindings)
    $canonical = [ordered]@{}
    foreach ($key in @($Bindings.Keys | Sort-Object -CaseSensitive)) { $canonical[$key] = $Bindings[$key] }
    return Get-LeafCanaryHostHash (ConvertTo-Json -InputObject $canonical -Depth 8 -Compress)
}

function Assert-LeafRehearsalApproval {
    param($Approval, [Collections.IDictionary]$Bindings)
    $fields = @('executionApproved','scope','approvalLifetime') + @($Bindings.Keys)
    if ($Approval -isnot [Collections.IDictionary] -or $Approval.Count -ne $fields.Count -or @($Approval.Keys | Where-Object { $_ -cnotin $fields }).Count -or $Approval.executionApproved -isnot [bool] -or -not $Approval.executionApproved -or $Approval.scope -cne 'BabakSStagedImportsAndSyncOnly' -or $Approval.approvalLifetime -cne 'UntilRevoked') { throw 'An exact dedicated standing staged-rehearsal receipt is required; no export, credential or legacy expiry fields are allowed.' }
    foreach ($entry in $Bindings.GetEnumerator()) { if ([string]$entry.Value -cnotmatch '^[A-F0-9]{64}$' -or $Approval[$entry.Key] -cne $entry.Value) { throw 'The dedicated rehearsal receipt differs from its exact target/source/preservation bindings.' } }
}

if ($Mode -ceq 'CheckOnly') {
    $bindingOrderFixture = [ordered]@{ second = 'NON_CREDENTIAL_SECOND'; first = 'NON_CREDENTIAL_FIRST' }
    $reversedBindingOrderFixture = [ordered]@{ first = 'NON_CREDENTIAL_FIRST'; second = 'NON_CREDENTIAL_SECOND' }
    if ((Get-LeafRehearsalBindingHash $bindingOrderFixture) -cne (Get-LeafRehearsalBindingHash $reversedBindingOrderFixture)) { throw 'Binding insertion order changed the canonical execution digest.' }
    $reversedBindingOrderFixture.first = 'NON_CREDENTIAL_CHANGED'
    if ((Get-LeafRehearsalBindingHash $bindingOrderFixture) -ceq (Get-LeafRehearsalBindingHash $reversedBindingOrderFixture)) { throw 'The canonical execution digest ignored a changed binding value.' }
    $dcChecks = & ([scriptblock]::Create($dcScript)) -Mode CheckOnly
    $syncChecks = & ([scriptblock]::Create($syncScript)) -Mode CheckOnly
    if ($dcChecks.OfflineChecksPassed -ne $true -or $syncChecks.OfflineChecksPassed -ne $true) { throw 'The actual rehearsal guests failed their focused checks.' }
    $commands = @($dcAst.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] },$true) | ForEach-Object { $_.GetCommandName() })
    if (@($commands | Where-Object { $_ -match '^(Set-AD|New-AD|Remove-AD|Add-AD|Enable-AD|Disable-AD|Connect-|Invoke-RestMethod|Invoke-WebRequest)' }).Count) { throw 'The rehearsal directory verifier has an unexpected writer or network route.' }
    $nativeCommands = @($syncAst.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] },$true) | ForEach-Object { $_.GetCommandName() })
    if (@($nativeCommands | Where-Object { $_ -ceq 'Add-ADSyncConnector' }).Count -ne 1 -or @($nativeCommands | Where-Object { $_ -ceq 'Invoke-ADSyncRunProfile' }).Count -ne 1 -or @($nativeCommands | Where-Object { $_ -match '^(Start-ADSync|Set-ADSync|Stop-ADSync|Set-ADUser|Set-ADAccount|New-AD|Remove-AD|Invoke-ADSyncCSObjectPassword)' }).Count) { throw 'The native rehearsal has an unexpected export, cycle, password, directory or scheduler writer.' }
    $bindingFixture = @{ sourceSha256 = (Get-LeafCanaryHostHash 'NON_CREDENTIAL_REHEARSAL_BINDING') }
    $receiptFixture = @{ executionApproved = $true; scope = 'BabakSStagedImportsAndSyncOnly'; approvalLifetime = 'UntilRevoked'; sourceSha256 = $bindingFixture.sourceSha256 }
    Assert-LeafRehearsalApproval $receiptFixture $bindingFixture
    foreach ($kind in @('Revoked','WrongScope','WrongSource','LegacyExpiry')) {
        $invalid = $receiptFixture.Clone()
        switch ($kind) { 'Revoked' { $invalid.executionApproved = $false }; 'WrongScope' { $invalid.scope = 'ActualCloudMatchingOrExport' }; 'WrongSource' { $invalid.sourceSha256 = 'NON_CREDENTIAL_OTHER_SOURCE' }; 'LegacyExpiry' { $invalid.expiresUtc = 'NON_CREDENTIAL_LEGACY_EXPIRY' } }
        $rejected = $false; try { Assert-LeafRehearsalApproval $invalid $bindingFixture } catch { $rejected = $true }
        if (-not $rejected) { throw 'Invalid dedicated rehearsal authority was accepted.' }
    }
    [pscustomobject]@{ OfflineChecksPassed = $true; ActualComposedDcAndSyncGuestsVerified = $true; ExactSingleCanaryAndScopeRequired = $true; DirectoryOrCloudAccess = $false }
    return
}

. (Join-Path $PSScriptRoot 'Target.ps1')
$lock = $null; $session = $null
try {
    $target = Read-LeafPrivateTarget $root
    Assert-LeafTargetContext $target (Get-AzContext)
    $privateRoot = Join-Path $root 'private/identity/sync'
    $paths = @{ plan = (Join-Path $privateRoot 'pilot-ad-counterpart-review-plan.json'); proof = (Join-Path $privateRoot 'pilot-matching-preflight-current.json'); handoff = (Join-Path $privateRoot 'autopilot-continuation-handoff.json'); enable = (Join-Path $privateRoot 'pilot-enable-host-state.json'); creation = (Join-Path $privateRoot 'canary-host-state.json'); operator = (Join-Path $privateRoot 'pilot-nerdio-rbac-observation.json'); approval = (Join-Path $privateRoot 'pilot-rehearsal-approval.json'); state = (Join-Path $privateRoot 'pilot-rehearsal-state.json'); preview = (Join-Path $privateRoot 'pilot-rehearsal-preview.json'); verification = (Join-Path $privateRoot 'pilot-rehearsal-verification.json'); groupPrivilege = (Join-Path $privateRoot 'pilot-group-privilege-current.json'); profileStorage = (Join-Path $root 'private/avd/profile-storage-state.json'); lock = (Join-Path $privateRoot 'canary-host.lock') }
    foreach ($path in $paths.Values) {
        git -C $root check-ignore --quiet -- $path
        if ($LASTEXITCODE -ne 0) { throw 'A rehearsal input/checkpoint path is not private.' }
        $tracked = @(git -C $root ls-files -- $path)
        if ($LASTEXITCODE -ne 0 -or $tracked.Count -or ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint))) { throw 'A rehearsal input/checkpoint is tracked or unsafe.' }
    }
    $lock = [IO.File]::Open($paths.lock,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $plan = [IO.File]::ReadAllText($paths.plan) | ConvertFrom-Json -AsHashtable -DateKind String
    $enable = [IO.File]::ReadAllText($paths.enable) | ConvertFrom-Json -AsHashtable -DateKind String
    $creation = [IO.File]::ReadAllText($paths.creation) | ConvertFrom-Json -AsHashtable -DateKind String
    if ($enable.phase -cne 'Complete' -or $creation.phase -cne 'Complete') { throw 'Both original creation and enablement must be complete.' }
    if ((Get-FileHash -LiteralPath $libraryPath -Algorithm SHA256).Hash -cne $enable.bindings.hostLibrarySha256 -or (Get-LeafCanaryHostHash ([IO.File]::ReadAllText($creationPath).Replace("`r`n","`n"))) -cne $enable.bindings.creationGuestSha256) { throw 'The original reviewed creator and shared host library changed.' }
    $protectedHashes = @{}
    foreach ($key in @('plan','proof','handoff','enable','creation','operator','groupPrivilege','profileStorage')) { if ([IO.File]::Exists($paths[$key])) { $protectedHashes[$key] = (Get-FileHash -LiteralPath $paths[$key] -Algorithm SHA256).Hash } }
    $handoff = [IO.File]::ReadAllText($paths.handoff) | ConvertFrom-Json -AsHashtable -DateKind String
    $proof = [IO.File]::ReadAllText($paths.proof) | ConvertFrom-Json -AsHashtable -DateKind String
    $review = Get-LeafCanaryGraphReview $handoff ([IO.File]::ReadAllText($paths.operator) | ConvertFrom-Json -AsHashtable -DateKind String)
    $inputs = @{}; $keys = @('TARGET_LOCATION','TARGET_REGION_CODE','TARGET_INSTANCE','TARGET_AD_DOMAIN_NAME','TARGET_NME_JOIN_COMPUTER_OU_NAME')
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $root '.env'))) { $entry = [regex]::Match($line,'^\s*(?<key>TARGET_[A-Z0-9_]+)\s*=\s*(?<value>.*)$'); if (-not $entry.Success -or $entry.Groups['key'].Value -cnotin $keys) { continue }; $key = $entry.Groups['key'].Value; if ($inputs.ContainsKey($key)) { throw 'A selected private rehearsal input is duplicated.' }; $inputs[$key] = $entry.Groups['value'].Value.Trim().Trim([char]34,[char]39) }
    if ($inputs.TARGET_LOCATION -cne 'swedencentral' -or $inputs.TARGET_REGION_CODE -cne 'swc' -or $inputs.TARGET_INSTANCE -notmatch '^\d{1,3}$') { throw 'The exact rehearsal region/instance differs.' }
    $definition = New-LeafCanaryHostDefinition $plan $inputs
    if ($definition.Hash -cne $enable.bindings.definitionSha256 -or $enable.bindings.preservationSha256 -cnotmatch '^[A-F0-9]{64}$' -or $enable.bindings.objectBindingsSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'The exact completed native definition/preservation bindings differ.' }
    $domainHash = Get-LeafCanaryHostHash $inputs.TARGET_AD_DOMAIN_NAME.Trim().ToLowerInvariant()
    $groupName = 'rg-identity-' + $inputs.TARGET_REGION_CODE + '-' + $inputs.TARGET_INSTANCE
    $machines = @{}
    foreach ($role in @('dc1','dc2','sync')) {
        $name = 'vm-identity-' + $inputs.TARGET_REGION_CODE + '-' + $inputs.TARGET_INSTANCE + '-' + $role
        $vm = Get-AzVM -ResourceGroupName $groupName -Name $name -ErrorAction Stop
        $power = Get-AzVM -ResourceGroupName $groupName -Name $name -Status -ErrorAction Stop
        if ($vm.Id -ine ('/subscriptions/' + $target.TARGET_SUBSCRIPTION_ID + '/resourceGroups/' + $groupName + '/providers/Microsoft.Compute/virtualMachines/' + $name) -or $vm.Tags['workload'] -cne 'identity' -or $vm.Tags['managed-by'] -cne 'bicep' -or ($vm.Location -replace '\s','') -ine 'swedencentral' -or @($power.Statuses | Where-Object { $_.Code -ceq 'PowerState/running' }).Count -ne 1) { throw 'An exact owned rehearsal VM is not already running in the reviewed region; no start or schedule change is permitted.' }
        $machines[$role] = $vm
    }
        $readDirectory = {
            foreach ($role in @('dc1','dc2')) {
        Assert-LeafTargetContext $target (Get-AzContext)
        $reply = Invoke-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines[$role].Name -CommandId RunPowerShellScript -ScriptString $dcScript -Parameter @{ Mode = 'Inspect'; DefinitionBase64 = $definition.Encoded; ExpectedComputerSha256 = (Get-LeafCanaryHostHash ([string]$machines[$role].OSProfile.ComputerName).Trim().ToLowerInvariant()); ExpectedDomainSha256 = $domainHash; ExpectedObjectBindingsSha256 = $enable.bindings.objectBindingsSha256; ExpectedPreservationSha256 = $enable.bindings.preservationSha256 } -ErrorAction Stop
        $value = Read-LeafCanaryGuestResult $reply 'LEAFIT_REHEARSAL_DIRECTORY='
        if ($value.status -cne 'ExactEnabledSingleCanaryDirectoryVerified' -or $value.mutationRequests -ne 0 -or $value.preservationSha256 -cne $enable.bindings.preservationSha256) { throw 'An exact two-DC rehearsal preservation check failed.' }
        $value
            }
        }
        $directory = @(& $readDirectory)
    $syncParameters = @{ Mode = 'Preview'; DefinitionBase64 = $definition.Encoded; ExpectedDefinitionSha256 = $definition.Hash; ExpectedComputerSha256 = (Get-LeafCanaryHostHash ([string]$machines.sync.OSProfile.ComputerName).Trim().ToLowerInvariant()); ExpectedDomainSha256 = $domainHash }
    $reply = Invoke-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines.sync.Name -CommandId RunPowerShellScript -ScriptString $syncScript -Parameter $syncParameters -ErrorAction Stop
    $scope = Read-LeafCanaryGuestResult $reply 'LEAFIT_REHEARSAL_RESULT='
    if ($scope.status -cne 'ReadOnlyExactRehearsalPreview' -or $scope.mutationRequests -ne 0) { throw 'The exact staged rehearsal scope preview failed.' }
    $result = [ordered]@{ status = 'ReadOnlySingleCanaryRehearsalPreview'; checkedUtc = [DateTimeOffset]::UtcNow.ToString('o'); bothDcsExact = $directory.Count -eq 2; scope = $scope; mutationRequests = 0; scopeOrProfilesApplied = $false; exportsPHSOrPasswordAnchorWrites = $false }
    if ($DiscoverObjects) {
        $reply = Invoke-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines.sync.Name -CommandId RunPowerShellScript -ScriptString $syncScript -Parameter @{ Mode = 'Discover'; DiscoverySlice = 'Objects'; ExpectedComputerSha256 = $syncParameters.ExpectedComputerSha256; ExpectedDomainSha256 = $domainHash } -ErrorAction Stop
        $result.objectSchema = Read-LeafCanaryGuestResult $reply 'LEAFIT_REHEARSAL_RESULT='
    }
    $bindings = [ordered]@{ definitionSha256 = $definition.Hash; hostSourceSha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash; syncSourceSha256 = (Get-FileHash -LiteralPath $syncPath -Algorithm SHA256).Hash; syncGuestSha256 = $syncHash; dcSourceSha256 = (Get-FileHash -LiteralPath $dcPath -Algorithm SHA256).Hash; dcGuestSha256 = (Get-LeafCanaryHostHash $dcScript.Replace("`r`n","`n")); librarySha256 = (Get-FileHash -LiteralPath $libraryPath -Algorithm SHA256).Hash; creationSourceSha256 = (Get-FileHash -LiteralPath $creationPath -Algorithm SHA256).Hash; enableSourceSha256 = (Get-FileHash -LiteralPath $enablePath -Algorithm SHA256).Hash; targetSha256 = (Get-LeafCanaryHostHash (($target.TARGET_TENANT_ID,$target.TARGET_SUBSCRIPTION_ID,@($machines.Values | ForEach-Object { $_.Id + ':' + $_.VmId } | Sort-Object) | ConvertTo-Json -Compress))); computerSha256 = $syncParameters.ExpectedComputerSha256; domainSha256 = $domainHash; preservationSha256 = $enable.bindings.preservationSha256; objectBindingsSha256 = $enable.bindings.objectBindingsSha256; exclusionsSha256 = $scope.nativeExclusionsSha256; connectorIdsSha256 = $scope.connectorIdentifiersSha256; graphReviewSha256 = (Get-LeafCanaryHostHash (ConvertTo-Json -InputObject $review -Depth 10 -Compress)) }
    foreach ($entry in $protectedHashes.GetEnumerator()) { $bindings[$entry.Key + 'Sha256'] = $entry.Value }
    $result.bindings = $bindings
    $result.bindingsSha256 = Get-LeafRehearsalBindingHash $bindings
    if ($Mode -ceq 'Preview') {
        if ($RecordApproval) {
            if ([IO.File]::Exists($paths.approval) -or [IO.File]::Exists($paths.state) -or -not $scope.originalComputerScopeOnly -or @($scope.connectorSpace.connectorSpaces | Where-Object { $_.objects -ne 0 }).Count -or $scope.connectorSpace.pendingObjects) { throw 'Dedicated rehearsal approval requires the original empty computer-only state and no existing receipt/intent.' }
            $approval = [ordered]@{ executionApproved = $true; scope = 'BabakSStagedImportsAndSyncOnly'; approvalLifetime = 'UntilRevoked' }
            foreach ($entry in $bindings.GetEnumerator()) { $approval[$entry.Key] = $entry.Value }
            Assert-LeafRehearsalApproval $approval $bindings
            Save-LeafCanaryHostJournal $approval $paths.approval
            $result.status = 'StandingSingleCanaryStagedRehearsalApprovalRecorded'
        }
        Save-LeafCanaryHostJournal $result $paths.preview
        $result | ConvertTo-Json -Depth 12 -Compress
        return
    }
    $check = {
        Assert-LeafTargetContext $target (Get-AzContext)
        foreach ($entry in $protectedHashes.GetEnumerator()) { if ((Get-FileHash -LiteralPath $paths[$entry.Key] -Algorithm SHA256).Hash -cne $entry.Value) { throw 'A protected original artifact changed; rehearsal stopped without overwrite.' } }
        foreach ($entry in @(@($PSCommandPath,'hostSourceSha256'),@($syncPath,'syncSourceSha256'),@($dcPath,'dcSourceSha256'),@($libraryPath,'librarySha256'),@($creationPath,'creationSourceSha256'),@($enablePath,'enableSourceSha256'))) { if ((Get-FileHash -LiteralPath $entry[0] -Algorithm SHA256).Hash -cne $bindings[$entry[1]]) { throw 'An approved rehearsal source changed.' } }
        $receipt = [IO.File]::ReadAllText($paths.approval) | ConvertFrom-Json -AsHashtable -DateKind String
        Assert-LeafRehearsalApproval $receipt $bindings
        return $receipt
    }
    $approval = & $check
    $approvalText = ConvertTo-Json -InputObject $approval -Depth 8 -Compress
    $syncParameters.ApprovalBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($approvalText))
    $syncParameters.ExpectedApprovalSha256 = Get-LeafCanaryHostHash $approvalText
    $syncParameters.ExpectedRehearsalSourceSha256 = $syncHash
    $bindingHash = Get-LeafRehearsalBindingHash $bindings
    $state = @{ phase = 'Prepared'; pendingOperation = ''; completedOperations = @(); bindingsSha256 = $bindingHash; operations = @() }
    if ([IO.File]::Exists($paths.state)) {
        $state = [IO.File]::ReadAllText($paths.state) | ConvertFrom-Json -AsHashtable -DateKind String
        if ($state.bindingsSha256 -cne $bindingHash) { throw 'The retained rehearsal intent belongs to different exact bindings.' }
    }
    $session = Connect-LeafCanaryGraphReader $target $review
    $request = { param($Path) Invoke-LeafTargetGraph $target $Path }
    $collection = { param($Path) Get-LeafTargetGraphCollection $target $Path }
    $cloudBefore = Test-LeafCanaryCloudReadiness $target $plan $review $proof.completedCloudMatchingPreflight.matchingControlFlags $request $collection
    if ($cloudBefore.status -cne 'LiveCloudReadinessVerified') { throw 'Fresh GET-only cloud readiness is required.' }
    $invocationRequests = 0
    if ($Mode -ceq 'Apply') {
        if ($state.pendingOperation -or $state.phase -ceq 'SubmissionPending') { throw 'An uncertain host rehearsal submission must not replay.' }
        foreach ($step in @('Scope','AdImport','CloudImport','AdSync','CloudSync')) {
            if ($step -cin @($state.completedOperations)) { continue }
            $null = & $check
            $null = @(& $readDirectory)
            $power = Get-AzVM -ResourceGroupName $groupName -Name $machines.sync.Name -Status -ErrorAction Stop
            if (@($power.Statuses | Where-Object { $_.Code -ceq 'PowerState/running' }).Count -ne 1) { throw 'The sync member stopped; no restart or schedule extension is permitted.' }
            $state.phase = 'SubmissionPending'; $state.pendingOperation = $step
            Save-LeafCanaryHostJournal $state $paths.state
            $null = & $check
            $syncParameters.Mode = 'Apply'; $syncParameters.Operation = $step
            $reply = Invoke-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines.sync.Name -CommandId RunPowerShellScript -ScriptString $syncScript -Parameter $syncParameters -ErrorAction Stop
            $applied = Read-LeafCanaryGuestResult $reply 'LEAFIT_REHEARSAL_RESULT='
            if ($applied.status -cne 'RehearsalOperationVerified' -or $applied.operation -cne $step -or $applied.mutationRequests -ne 1 -or $applied.readback.staged -ne $true -or $applied.readback.schedulerDisabled -ne $true -or $applied.readback.idle -ne $true) { throw 'A native rehearsal operation lacks exact readback; retain pending intent without replay.' }
            $invocationRequests++
            $state.completedOperations = @($state.completedOperations) + @($step); $state.operations = @($state.operations) + @($applied); $state.pendingOperation = ''; $state.phase = if (@($state.completedOperations).Count -eq 5) { 'Complete' } else { 'KnownProgress' }
            Save-LeafCanaryHostJournal $state $paths.state
        }
    }
    $null = & $check
    $directoryAfter = @(& $readDirectory)
    $syncParameters.Mode = 'Verify'
    $reply = Invoke-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines.sync.Name -CommandId RunPowerShellScript -ScriptString $syncScript -Parameter $syncParameters -ErrorAction Stop
    $verified = Read-LeafCanaryGuestResult $reply 'LEAFIT_REHEARSAL_RESULT='
    $cloudAfter = Test-LeafCanaryCloudReadiness $target $plan $review $proof.completedCloudMatchingPreflight.matchingControlFlags $request $collection
    if ($state.phase -cne 'Complete' -or $state.pendingOperation -or $verified.nativePhase -cne 'Complete' -or $verified.pendingOperation -or @($verified.completedOperations).Count -ne 5 -or -not $verified.exactRehearsalScope -or $verified.mutationRequests -ne 0 -or $cloudAfter.status -cne 'LiveCloudReadinessVerified') { throw 'The staged rehearsal is not complete; no operation was replayed.' }
    $result.status = if ($invocationRequests -gt 0) { 'SingleCanaryStagedRehearsalComplete' } else { 'NoChange' }
    $result.scope = $verified; $result.cloudBefore = $cloudBefore; $result.cloudAfter = $cloudAfter; $result.bothDcsExact = $directoryAfter.Count -eq 2; $result.scopeOrProfilesApplied = $invocationRequests -gt 0; $result.mutationRequests = $invocationRequests; $result.actualCloudMatchingVerified = $false; $result.groupMediatedPrivilegeEligibility = 'StillUnknownNotRequiredForNoExportRehearsal'; $result.checkedUtc = [DateTimeOffset]::UtcNow.ToString('o')
    $null = & $check
    Save-LeafCanaryHostJournal $result $paths.verification
    $result | ConvertTo-Json -Depth 12 -Compress
} finally {
    if ($session -and $session.Created) { $context = Get-MgContext; if ($context -and $context.TenantId -eq $session.TenantId -and $context.ClientId -eq $session.ClientId -and $context.Account -eq $session.Account) { $null = Disconnect-MgGraph -ErrorAction SilentlyContinue } }
    if ($lock) { $lock.Dispose() }
}