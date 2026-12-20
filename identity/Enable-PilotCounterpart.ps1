#requires -Version 7.6
[CmdletBinding()]
param(
    [ValidateSet('Preview','Apply','Verify','CheckOnly')][string]$Mode = 'Preview',
    [switch]$OperatorApproved,
    [switch]$RecordApproval
)

$ErrorActionPreference = 'Stop'
if ($RecordApproval -and ($Mode -cne 'Preview' -or -not $OperatorApproved)) { throw 'Recording enable-only approval requires Preview and explicit operator confirmation.' }
if ($OperatorApproved -and $Mode -cne 'Apply' -and -not $RecordApproval) { throw 'Operator confirmation is only valid for explicit Apply or approval recording.' }
if ($Mode -ceq 'Apply' -and -not $OperatorApproved) { throw 'Enable-only Apply requires explicit operator confirmation.' }

$root = Split-Path $PSScriptRoot -Parent
$hostLibraryPath = Join-Path $PSScriptRoot 'Deploy-PilotCounterpart.ps1'
$creationPath = Join-Path $PSScriptRoot 'dc/Configure-PilotCanary.ps1'
$guestPath = Join-Path $PSScriptRoot 'dc/Enable-PilotCounterpart.ps1'

function Get-LeafEnableFunctions {
    param([string]$Path, [string[]]$Names)
    $tokens = $null; $errorsFound = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path,[ref]$tokens,[ref]$errorsFound)
    if ($errorsFound.Count) { throw 'A reviewed enablement library does not parse.' }
    return @(foreach ($name in $Names) {
        $found = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name },$true))
        if ($found.Count -ne 1) { throw 'An exact enablement library helper is missing or ambiguous.' }
        $found[0].Extent.Text
    })
}

foreach ($functionText in (Get-LeafEnableFunctions $hostLibraryPath @('Get-LeafCanaryHostHash','Save-LeafCanaryHostJournal','New-LeafCanaryHostDefinition','Read-LeafCanaryGuestResult','Get-LeafCanaryGraphReview','Assert-LeafCanaryCloudUser','Test-LeafCanaryCloudReadiness','Connect-LeafCanaryGraphReader'))) { . ([scriptblock]::Create($functionText)) }
$guestText = [IO.File]::ReadAllText($guestPath)
$guestTokens = $null; $guestErrors = $null
$guestAst = [Management.Automation.Language.Parser]::ParseInput($guestText,[ref]$guestTokens,[ref]$guestErrors)
if ($guestErrors.Count -or -not $guestAst.ParamBlock) { throw 'The enable-only guest parameter block is invalid.' }
$creationHelpers = Get-LeafEnableFunctions $creationPath @('Get-LeafCanaryHash','Read-LeafCanaryDefinition','Get-LeafCanaryNativeSnapshot','Get-LeafCanaryReadbackHash','Save-LeafCanaryJournal','Get-LeafCanaryJournalRoot')
$guestScript = $guestText.Insert($guestAst.ParamBlock.Extent.EndOffset,("`n" + ($creationHelpers -join "`n") + "`n"))
$guestHash = Get-LeafCanaryHostHash $guestScript.Replace("`r`n","`n")

function Assert-LeafEnableHostApproval {
    param($Approval, [System.Collections.IDictionary]$Bindings)
    $fields = @('executionApproved','scope','approvalLifetime') + @($Bindings.Keys)
    if ($Approval -isnot [System.Collections.IDictionary] -or $Approval.executionApproved -isnot [bool] -or -not $Approval.executionApproved -or $Approval.scope -cne 'EnableExistingBabakSAdOnly' -or $Approval.approvalLifetime -cne 'UntilRevoked' -or $Approval.Count -ne $fields.Count -or @($Approval.Keys | Where-Object { $_ -cnotin $fields }).Count) { throw 'Exact standing enable-only approval is required; no legacy expiry, credential or extra field is allowed.' }
    foreach ($entry in $Bindings.GetEnumerator()) { if ([string]$entry.Value -cnotmatch '^[A-F0-9]{64}$' -or $Approval[$entry.Key] -cne $entry.Value) { throw 'The enable-only receipt differs from the reviewed target, native preservation or source bindings.' } }
}

if ($Mode -ceq 'CheckOnly') {
    $binding = Get-LeafCanaryHostHash 'NON_CREDENTIAL_ENABLE_HOST_BINDING'
    $bindingsFixture = @{ definitionSha256 = $binding; hostSourceSha256 = $binding; enableGuestSha256 = $binding; preservationSha256 = $binding }
    $approvalFixture = @{ executionApproved = $true; scope = 'EnableExistingBabakSAdOnly'; approvalLifetime = 'UntilRevoked' }
    foreach ($entry in $bindingsFixture.GetEnumerator()) { $approvalFixture[$entry.Key] = $entry.Value }
    Assert-LeafEnableHostApproval $approvalFixture $bindingsFixture
    foreach ($kind in @('Revoked','WrongScope','WrongTarget','ExtraCredentialField')) {
        $invalid = $approvalFixture.Clone()
        switch ($kind) { 'Revoked' { $invalid.executionApproved = $false }; 'WrongScope' { $invalid.scope = 'CreateDisabledBabakSOnly' }; 'WrongTarget' { $invalid.definitionSha256 = 'NON_CREDENTIAL_WRONG_TARGET' }; 'ExtraCredentialField' { $invalid.Password = 'NON_CREDENTIAL_DO_NOT_FORWARD' } }
        $rejected = $false; try { Assert-LeafEnableHostApproval $invalid $bindingsFixture } catch { $rejected = $true }
        if (-not $rejected) { throw 'Invalid enable-only host approval was accepted.' }
    }
    $compiled = [scriptblock]::Create($guestScript)
    $guestChecks = & $compiled -Mode CheckOnly
    if ($guestChecks.OfflineChecksPassed -ne $true -or $guestChecks.DirectoryOrCloudAccess -ne $false) { throw 'The actual composed enable-only guest failed its offline contract.' }
    $commands = @($guestAst.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] },$true) | ForEach-Object { $_.GetCommandName() })
    if (@($commands | Where-Object { $_ -ceq 'Enable-ADAccount' }).Count -ne 1 -or @($commands | Where-Object { $_ -match '^(Set-AD|New-AD|Remove-AD|Add-AD|Disable-AD|Connect-|Invoke-RestMethod|Invoke-WebRequest)' }).Count) { throw 'The enable-only guest has an unexpected mutation, sign-in or network route.' }
    [pscustomobject]@{ OfflineChecksPassed = $true; ExactStandingEnableOnlyReceiptRequired = $true; ActualComposedGuestAndSingleNativeEnableCommandVerified = $true; PasswordOrCloudWriteRoutesAbsent = $true; DirectoryOrCloudAccess = $false }
    return
}

. (Join-Path $PSScriptRoot 'Target.ps1')
$lock = $null; $session = $null
try {
    $target = Read-LeafPrivateTarget $root
    Assert-LeafTargetContext $target (Get-AzContext)
    $privateRoot = Join-Path $root 'private/identity/sync'
    $planPath = Join-Path $privateRoot 'pilot-ad-counterpart-review-plan.json'
    $proofPath = Join-Path $privateRoot 'pilot-matching-preflight-current.json'
    $handoffPath = Join-Path $privateRoot 'autopilot-continuation-handoff.json'
    $creationReceiptPath = Join-Path $privateRoot 'canary-execution-approval.json'
    $creationStatePath = Join-Path $privateRoot 'canary-host-state.json'
    $approvalPath = Join-Path $privateRoot 'pilot-enable-approval.json'
    $statePath = Join-Path $privateRoot 'pilot-enable-host-state.json'
    $lockPath = Join-Path $privateRoot 'canary-host.lock'
    $operatorPath = Join-Path $privateRoot 'pilot-nerdio-rbac-observation.json'
    foreach ($path in @($planPath,$proofPath,$handoffPath,$creationReceiptPath,$creationStatePath,$approvalPath,$statePath,$lockPath,$operatorPath)) {
        git -C $root check-ignore --quiet -- $path
        if ($LASTEXITCODE -ne 0) { throw 'An enablement input/checkpoint path is not private.' }
        $tracked = @(git -C $root ls-files -- $path)
        if ($LASTEXITCODE -ne 0 -or $tracked.Count) { throw 'An enablement input/checkpoint path is tracked or unverifiable.' }
        if ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'An enablement input/checkpoint is a reparse point.' }
    }
    $lock = [IO.File]::Open($lockPath,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $plan = [IO.File]::ReadAllText($planPath) | ConvertFrom-Json -AsHashtable -DateKind String
    $proof = [IO.File]::ReadAllText($proofPath) | ConvertFrom-Json -AsHashtable -DateKind String
    $handoff = [IO.File]::ReadAllText($handoffPath) | ConvertFrom-Json -AsHashtable -DateKind String
    $creationReceipt = [IO.File]::ReadAllText($creationReceiptPath) | ConvertFrom-Json -AsHashtable -DateKind String
    $creationState = [IO.File]::ReadAllText($creationStatePath) | ConvertFrom-Json -AsHashtable -DateKind String
    $creationHash = Get-LeafCanaryHostHash ([IO.File]::ReadAllText($creationPath).Replace("`r`n","`n"))
    if ($creationState.phase -cne 'Complete' -or $creationReceipt.guestSourceSha256 -cne $creationHash -or $creationReceipt.hostSourceSha256 -cne (Get-FileHash -LiteralPath $hostLibraryPath -Algorithm SHA256).Hash -or $handoff.canaryExecutionAcceptance.repeatApplyAcceptance.status -cne 'NoChange') { throw 'The original completed canary or its unchanged source libraries are not verified.' }
    $inputs = @{}; $keys = @('TARGET_LOCATION','TARGET_REGION_CODE','TARGET_INSTANCE','TARGET_AD_DOMAIN_NAME','TARGET_NME_JOIN_COMPUTER_OU_NAME','TARGET_NME_JOIN_COMPUTER_OU_DN')
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $root '.env'))) { $entry = [regex]::Match($line,'^\s*(?<key>TARGET_[A-Z0-9_]+)\s*=\s*(?<value>.*)$'); if (-not $entry.Success -or $entry.Groups['key'].Value -cnotin $keys) { continue }; $key = $entry.Groups['key'].Value; if ($inputs.ContainsKey($key)) { throw 'A selected private input is duplicated.' }; $inputs[$key] = $entry.Groups['value'].Value.Trim().Trim([char]34,[char]39) }
    if ($inputs.TARGET_LOCATION -cne 'swedencentral' -or $inputs.TARGET_REGION_CODE -cne 'swc' -or $inputs.TARGET_INSTANCE -notmatch '^\d{1,3}$') { throw 'The selected identity region/instance is invalid.' }
    $definition = New-LeafCanaryHostDefinition $plan $inputs
    $domainHash = Get-LeafCanaryHostHash $inputs.TARGET_AD_DOMAIN_NAME.Trim().ToLowerInvariant()
    $objectHash = [string]$handoff.canaryExecutionAcceptance.objectBindingsSha256
    if ($definition.Hash -cne $creationReceipt.definitionSha256 -or $objectHash -cnotmatch '^[A-F0-9]{64}$' -or $plan.canaryPreparation.preflightSha256 -cne (Get-FileHash -LiteralPath $proofPath -Algorithm SHA256).Hash) { throw 'The exact existing-user definition or cloud-baseline binding differs.' }
    $groupName = 'rg-identity-' + $inputs.TARGET_REGION_CODE + '-' + $inputs.TARGET_INSTANCE
    $machines = @{}
    $readInfrastructure = {
        Assert-LeafTargetContext $target (Get-AzContext)
        foreach ($role in @('dc1','dc2','sync')) {
            $name = 'vm-identity-' + $inputs.TARGET_REGION_CODE + '-' + $inputs.TARGET_INSTANCE + '-' + $role
            $vm = Get-AzVM -ResourceGroupName $groupName -Name $name -ErrorAction Stop
            $power = Get-AzVM -ResourceGroupName $groupName -Name $name -Status -ErrorAction Stop
            if ($vm.Id -ine ('/subscriptions/' + $target.TARGET_SUBSCRIPTION_ID + '/resourceGroups/' + $groupName + '/providers/Microsoft.Compute/virtualMachines/' + $name) -or $vm.Tags['workload'] -cne 'identity' -or $vm.Tags['managed-by'] -cne 'bicep' -or ($vm.Location -replace '\s','') -ine 'swedencentral' -or @($power.Statuses | Where-Object { $_.Code -ceq 'PowerState/running' }).Count -ne 1) { throw 'An exact owned identity VM is not already running.' }
            if ($machines.ContainsKey($role) -and $machines[$role].VmId -cne $vm.VmId) { throw 'An identity VM instance changed.' }
            $machines[$role] = $vm
        }
        $connectPath = Join-Path $PSScriptRoot 'sync/Test-ConnectConfiguration.ps1'
        if ((Get-FileHash -LiteralPath $connectPath -Algorithm SHA256).Hash -cne $proof.connect.sourceSha256) { throw 'The reviewed Connect verifier changed.' }
        $reply = Invoke-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines.sync.Name -CommandId RunPowerShellScript -ScriptString ([IO.File]::ReadAllText($connectPath)) -Parameter @{ Mode = 'Inspect'; ExpectedComputerSha256 = (Get-LeafCanaryHostHash ([string]$machines.sync.OSProfile.ComputerName).Trim().ToLowerInvariant()); ExpectedDomainSha256 = $domainHash; ExpectedComputerOuSha256 = (Get-LeafCanaryHostHash ('OU=' + $definition.ComputerOuName + ',' + $definition.DomainDn).Trim().ToLowerInvariant()) } -ErrorAction Stop
        $value = Read-LeafCanaryGuestResult $reply 'LEAFIT_CONNECT_CONFIGURATION_TEST='
        if ($value.stagingModeEnabled -ne $true -or $value.syncCycleEnabled -ne $false -or $value.activeConnectorCount -ne 0 -or $value.exactReviewedComputerOuOnly -ne $true -or $value.desktopSsoEnabled -ne $true -or $value.mutationRequests -ne 0) { throw 'Connect no longer has the exact staged/disabled/idle computer-only scope.' }
    }
    $null = & $readInfrastructure
    $review = Get-LeafCanaryGraphReview $handoff ([IO.File]::ReadAllText($operatorPath) | ConvertFrom-Json -AsHashtable -DateKind String)
    $readGuest = {
        param([string]$GuestMode,[string]$Role,[string]$Preservation,[string]$EncodedApproval = '')
        Assert-LeafTargetContext $target (Get-AzContext)
        $parameters = @{ Mode = $GuestMode; DefinitionBase64 = $definition.Encoded; ExpectedComputerSha256 = (Get-LeafCanaryHostHash ([string]$machines[$Role].OSProfile.ComputerName).Trim().ToLowerInvariant()); ExpectedDomainSha256 = $domainHash; ExpectedCreationSourceSha256 = $creationHash; ExpectedEnableSourceSha256 = $guestHash; ExpectedObjectBindingsSha256 = $objectHash; ExpectedPreservationSha256 = $Preservation }
        if ($EncodedApproval) { $parameters.ApprovalBase64 = $EncodedApproval }
        $reply = Invoke-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines[$Role].Name -CommandId RunPowerShellScript -ScriptString $guestScript -Parameter $parameters -ErrorAction Stop
        Read-LeafCanaryGuestResult $reply 'LEAFIT_ENABLE_RESULT='
    }
    $primary = & $readGuest 'Preview' 'dc1' ''
    if ($primary.status -cnotin @('Preview','NoChange') -or $primary.mutationRequests -ne 0 -or $primary.objectBindingsSha256 -cne $objectHash -or $primary.preservationSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'The exact primary enable-only preview failed.' }
    $peerMode = if ($primary.enabled) { 'Verify' } else { 'Preview' }
    $peer = & $readGuest $peerMode 'dc2' $primary.preservationSha256
    if ($peer.objectBindingsSha256 -cne $objectHash -or $peer.preservationSha256 -cne $primary.preservationSha256 -or $peer.enabled -ne $primary.enabled -or $peer.mutationRequests -ne 0) { throw 'The exact native user/password/address/membership preservation baseline differs across DCs.' }
    $bindings = [ordered]@{ definitionSha256 = $definition.Hash; hostSourceSha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash; hostLibrarySha256 = (Get-FileHash -LiteralPath $hostLibraryPath -Algorithm SHA256).Hash; enableGuestSha256 = $guestHash; creationGuestSha256 = $creationHash; computerSha256 = (Get-LeafCanaryHostHash ([string]$machines.dc1.OSProfile.ComputerName).Trim().ToLowerInvariant()); domainSha256 = $domainHash; objectBindingsSha256 = $objectHash; preservationSha256 = $primary.preservationSha256; graphReadReviewSha256 = (Get-LeafCanaryHostHash (ConvertTo-Json -InputObject $review -Depth 10 -Compress)); planSha256 = (Get-FileHash -LiteralPath $planPath -Algorithm SHA256).Hash; proofSha256 = (Get-FileHash -LiteralPath $proofPath -Algorithm SHA256).Hash; creationStateSha256 = (Get-FileHash -LiteralPath $creationStatePath -Algorithm SHA256).Hash }
    if ($RecordApproval) {
        $approval = @{ executionApproved = $true; scope = 'EnableExistingBabakSAdOnly'; approvalLifetime = 'UntilRevoked' }
        foreach ($entry in $bindings.GetEnumerator()) { $approval[$entry.Key] = $entry.Value }
        Assert-LeafEnableHostApproval $approval $bindings
        if ([IO.File]::Exists($statePath)) { throw 'An existing enablement checkpoint requires review, not a new approval.' }
        if ([IO.File]::Exists($approvalPath)) { throw 'An enable-only approval already exists; it was not overwritten.' }
        Save-LeafCanaryHostJournal $approval $approvalPath
        [ordered]@{ status = 'StandingEnableOnlyApprovalRecorded'; mutationRequests = 0; enabled = $primary.enabled; executionBindings = $bindings } | ConvertTo-Json -Compress
        return
    }
    $state = @{ schemaVersion = 1; phase = 'Prepared'; bindings = $bindings }
    if ([IO.File]::Exists($statePath)) { $state = [IO.File]::ReadAllText($statePath) | ConvertFrom-Json -AsHashtable -DateKind String; foreach ($entry in $bindings.GetEnumerator()) { if ($state.bindings[$entry.Key] -cne $entry.Value) { throw 'The retained enablement intent is bound to different inputs.' } } }
    if ($Mode -cne 'Apply') { if ($Mode -ceq 'Verify' -and -not $primary.enabled) { throw 'The existing AD counterpart is still disabled; enablement has not been verified.' }; $primary.bothDcReadbacksVerified = $true; $primary.executionBindings = $bindings; $primary | ConvertTo-Json -Compress; return }
    $check = {
        Assert-LeafTargetContext $target (Get-AzContext)
        $approval = [IO.File]::ReadAllText($approvalPath) | ConvertFrom-Json -AsHashtable -DateKind String
        Assert-LeafEnableHostApproval $approval $bindings
        foreach ($entry in @(@($PSCommandPath,'hostSourceSha256'),@($hostLibraryPath,'hostLibrarySha256'),@($planPath,'planSha256'),@($proofPath,'proofSha256'),@($creationStatePath,'creationStateSha256'))) { if ((Get-FileHash -LiteralPath $entry[0] -Algorithm SHA256).Hash -cne $bindings[$entry[1]]) { throw 'An approved enablement input/source changed.' } }
        return $approval
    }
    $approval = & $check
    if ($state.phase -ceq 'SubmissionPending') { throw 'A prior enablement submission is uncertain and must not replay.' }
    if ($primary.enabled) { if ($state.phase -cne 'Complete') { throw 'The enabled user has no exact completed host enablement checkpoint.' }; [ordered]@{ status = 'NoChange'; mutationRequests = 0; enabled = $true; bothDcReadbacksVerified = $true; preservationSha256 = $primary.preservationSha256 } | ConvertTo-Json -Compress; return }
    if ($state.phase -cne 'Prepared') { throw 'The completed enabled user changed back to disabled; no implicit re-enable is allowed.' }
    $session = Connect-LeafCanaryGraphReader $target $review
    $request = { param($Path) Invoke-LeafTargetGraph $target $Path }
    $collection = { param($Path) Get-LeafTargetGraphCollection $target $Path }
    $cloud = Test-LeafCanaryCloudReadiness $target $plan $review $proof.completedCloudMatchingPreflight.matchingControlFlags $request $collection
    if ($cloud.status -cne 'LiveCloudReadinessVerified') { throw 'Current cloud readiness is unavailable.' }
    $null = & $readInfrastructure
    $fresh = & $readGuest 'Preview' 'dc1' $primary.preservationSha256
    if ($fresh.enabled -or $fresh.preservationSha256 -cne $primary.preservationSha256 -or $fresh.objectBindingsSha256 -cne $objectHash) { throw 'The existing native user changed after the approved preview.' }
    $approval = & $check
    $state.phase = 'SubmissionPending'; Save-LeafCanaryHostJournal $state $statePath
    $approval = & $check
    $encodedApproval = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $approval -Depth 10 -Compress)))
    $applied = & $readGuest 'Apply' 'dc1' $primary.preservationSha256 $encodedApproval
    if ($applied.status -cne 'EnabledExistingCanary' -or -not $applied.enabled -or $applied.mutationRequests -ne 1 -or $applied.preservationSha256 -cne $primary.preservationSha256) { throw 'The single enable-only operation did not pass native preservation readback; retain pending state.' }
    $primaryAfter = & $readGuest 'Verify' 'dc1' $primary.preservationSha256
    $peerAfter = & $readGuest 'Verify' 'dc2' $primary.preservationSha256
    foreach ($value in @($primaryAfter,$peerAfter)) { if ($value.status -cne 'NoChange' -or -not $value.enabled -or $value.mutationRequests -ne 0 -or $value.objectBindingsSha256 -cne $objectHash -or $value.preservationSha256 -cne $primary.preservationSha256) { throw 'The enabled preservation readback has not converged on both DCs; do not replay.' } }
    $cloudAfter = Test-LeafCanaryCloudReadiness $target $plan $review $proof.completedCloudMatchingPreflight.matchingControlFlags $request $collection
    if ($cloudAfter.status -cne 'LiveCloudReadinessVerified') { throw 'The original cloud identity readback is not established; retain pending state.' }
    $null = & $readInfrastructure
    $state.phase = 'Complete'; Save-LeafCanaryHostJournal $state $statePath
    [ordered]@{ status = 'ExistingAdCanaryEnabledAndBothDcVerified'; enabled = $true; mutationRequests = 1; bothDcReadbacksVerified = $true; preservationSha256 = $primary.preservationSha256; cloudIdentitiesAndSyncControlsUnchanged = $true; passwordAnchorGroupOrCloudWrites = 0 } | ConvertTo-Json -Compress
} catch {
    $failure = $_
    $category = if ([string]$failure.Exception.Message -like 'The live cloud readiness*') { 'LiveCloudReadinessStopped' } else { 'EnableOnlyGuardOrNativeOperationStopped' }
    $line = [int]$failure.InvocationInfo.ScriptLineNumber
    $global:Error.Remove($failure)
    throw ('Enable-only operation stopped: {0}; line={1}. Retain checkpoints; do not replay an uncertain write. No raw identity, password or service error is returned.' -f $category,$line)
} finally {
    if ($session -and $session.Created) { $context = Get-MgContext; if ($context -and $context.TenantId -eq $session.TenantId -and $context.ClientId -eq $session.ClientId -and $context.Account -eq $session.Account) { $null = Disconnect-MgGraph -ErrorAction SilentlyContinue } }
    if ($lock) { $lock.Dispose() }
}