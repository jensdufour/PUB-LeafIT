#requires -Version 7.6
[CmdletBinding()]
param(
    [ValidateSet('Preview','Apply','Verify','CheckOnly')][string]$Mode = 'Preview',
    [switch]$OperatorApproved,
    [switch]$RecordApproval,
    [switch]$ReconcileReadback,
    [string]$OriginalApprovalPath,
    [string]$OriginalHostStatePath,
    [string]$ExpectedSecondGuidSha256,
    [string]$ExpectedSecondSidSha256
)

$ErrorActionPreference = 'Stop'
if ($RecordApproval -and ($Mode -cne 'Preview' -or -not $OperatorApproved)) { throw 'Recording the selected-pair AD approval requires Preview and explicit confirmation.' }
if ($Mode -ceq 'Apply' -and -not $OperatorApproved) { throw 'Selected-pair AD Apply requires explicit operator confirmation.' }
if ($ReconcileReadback -and ($Mode -cne 'Verify' -or -not $OperatorApproved -or $RecordApproval)) { throw 'Created-user reconciliation requires explicit Verify and operator approval only.' }
if ($OperatorApproved -and $Mode -cne 'Apply' -and -not $RecordApproval -and -not $ReconcileReadback) { throw 'Operator confirmation is only valid for explicit Apply, metadata reconciliation or approval recording.' }
$root = Split-Path $PSScriptRoot -Parent
$libraryPath = Join-Path $PSScriptRoot 'Deploy-PilotCounterpart.ps1'
$creationPath = Join-Path $PSScriptRoot 'dc/Configure-PilotCanary.ps1'
$enablePath = Join-Path $PSScriptRoot 'dc/Enable-PilotCounterpart.ps1'
$guestPath = Join-Path $PSScriptRoot 'dc/Configure-PilotCounterparts.ps1'
$tokens = $null; $parseErrors = $null
$extractorAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'Enable-PilotCounterpart.ps1'),[ref]$tokens,[ref]$parseErrors)
$extractor = @($extractorAst.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-LeafEnableFunctions' },$true))
if ($parseErrors.Count -or $extractor.Count -ne 1) { throw 'The reviewed library extractor is unavailable.' }
. ([scriptblock]::Create($extractor[0].Extent.Text))
foreach ($text in (Get-LeafEnableFunctions $libraryPath @('Get-LeafCanaryHostHash','Save-LeafCanaryHostJournal','New-LeafCanaryHostDefinition','Get-LeafCanaryGraphReview','Connect-LeafCanaryGraphReader','Assert-LeafCanaryCloudUser','Test-LeafCanaryCloudReadiness'))) { . ([scriptblock]::Create($text)) }
. (Join-Path $root 'collaboration/exchange/Addresses.ps1')
$guestText = [IO.File]::ReadAllText($guestPath)
$guestAst = [Management.Automation.Language.Parser]::ParseInput($guestText,[ref]$tokens,[ref]$parseErrors)
if ($parseErrors.Count -or -not $guestAst.ParamBlock) { throw 'The scoped pair guest does not parse.' }
$helpers = @(Get-LeafEnableFunctions $creationPath @('Get-LeafCanaryHash','Read-LeafCanaryDefinition','Save-LeafCanaryJournal','Get-LeafCanaryJournalRoot')) + @(Get-LeafEnableFunctions $enablePath @('Get-LeafEnableHash','Get-LeafEnablePreservationHash'))
$originalRootHelper = $helpers[3].Replace('Get-LeafCanaryJournalRoot','Get-LeafOriginalCanaryJournalRoot')
$pairRootHelper = $helpers[3].Replace('Get-LeafCanaryJournalRoot','Get-LeafPairJournalRoot').Replace("'LeafIT-PilotCanary'","'LeafIT-PilotCounterparts'")
$helpers = @($helpers[0],$helpers[1],$helpers[2],$originalRootHelper,$pairRootHelper,$helpers[4],$helpers[5])
$guestScript = $guestText.Insert($guestAst.ParamBlock.Extent.EndOffset,("`n" + ($helpers -join "`n") + "`n"))
$guestHash = Get-LeafCanaryHostHash $guestScript.Replace("`r`n","`n")

function Assert-LeafPairHostApproval {
    param($Approval, [Collections.IDictionary]$Bindings)
    $fields = @('scope','executionApproved','approvalLifetime') + @($Bindings.Keys)
    if ($Approval -isnot [Collections.IDictionary] -or $Approval.Count -ne $fields.Count -or @($Approval.Keys | Where-Object { $_ -cnotin $fields }).Count -or $Approval.scope -cne 'CreateAndreLAndAlignSelectedAdCredentialsOnly' -or $Approval.executionApproved -isnot [bool] -or -not $Approval.executionApproved -or $Approval.approvalLifetime -cne 'UntilRevoked') { throw 'Exact selected-pair AD-only standing approval is required.' }
    foreach ($entry in $Bindings.GetEnumerator()) { if ([string]$entry.Value -cnotmatch '^[A-F0-9]{64}$' -or $Approval[$entry.Key] -cne $entry.Value) { throw 'The pair approval differs from exact source, native identity, mailbox or target bindings.' } }
}

function Read-LeafPairOutput {
    param([string]$Text)
    $markers = [regex]::Matches($Text,'(?m)^LEAFIT_PILOT_PAIR=(?<json>\{[^\r\n]*\})\s*$')
    if ($markers.Count -ne 1) { throw 'The exact sanitized pair guest marker is absent or ambiguous.' }
    $value = $markers[0].Groups['json'].Value | ConvertFrom-Json -AsHashtable -DateKind String
    if ($value.status -ceq 'Stopped') { throw ('The scoped pair guest stopped at safe source location ' + [string]$value.errorLine + '; retain pending intent without replay. No raw error or secret returned.') }
    return $value
}

function New-LeafPairInputParameter {
    param([string]$Name, [string]$Value)
    $model = [Microsoft.Azure.PowerShell.Cmdlets.Compute.Models.RunCommandInputParameter]::new()
    $model.Name = $Name; $model.Value = $Value
    return $model
}

function Test-LeafPairUndeclaredSuccessResponse {
    param([Exception]$Exception)
    for ($depth = 0; $null -ne $Exception -and $depth -lt 6; $depth++) {
        if ($Exception.GetType().FullName -ceq 'Microsoft.Azure.PowerShell.Cmdlets.Compute.Runtime.UndeclaredResponseException' -and $Exception.PSObject.Properties['Response'] -and $Exception.Response -and $Exception.Response.PSObject.Properties['StatusCode'] -and [int]$Exception.Response.StatusCode -eq 200) { return $true }
        $Exception = $Exception.InnerException
    }
    return $false
}

if ($Mode -ceq 'CheckOnly') {
    $checks = & ([scriptblock]::Create($guestScript)) -Mode CheckOnly
    if ($checks.OfflineChecksPassed -ne $true) { throw 'The actual composed scoped pair guest failed its offline lifecycle.' }
    $binding = Get-LeafCanaryHostHash 'NON_CREDENTIAL_PAIR_BINDING'
    $fixture = @{ scope = 'CreateAndreLAndAlignSelectedAdCredentialsOnly'; executionApproved = $true; approvalLifetime = 'UntilRevoked'; definitionSha256 = $binding }
    Assert-LeafPairHostApproval $fixture @{ definitionSha256 = $binding }
    foreach ($kind in @('Revoked','OtherScope','OtherDefinition','ExtraPasswordField')) {
        $invalid = $fixture.Clone()
        switch ($kind) { 'Revoked' { $invalid.executionApproved = $false }; 'OtherScope' { $invalid.scope = 'UnreviewedCloudExport' }; 'OtherDefinition' { $invalid.definitionSha256 = 'NON_CREDENTIAL_OTHER_BINDING' }; 'ExtraPasswordField' { $invalid.Password = 'NON_CREDENTIAL_DO_NOT_FORWARD' } }
        $rejected = $false; try { Assert-LeafPairHostApproval $invalid @{ definitionSha256 = $binding } } catch { $rejected = $true }
        if (-not $rejected) { throw 'Invalid selected-pair execution authority escaped refusal.' }
    }
    $protectedFixture = New-LeafPairInputParameter 'CanaryPassword' 'NON_CREDENTIAL_PROTECTED_TRANSPORT_FIXTURE'
    if ($protectedFixture.Name -cne 'CanaryPassword' -or $protectedFixture.Value -cne 'NON_CREDENTIAL_PROTECTED_TRANSPORT_FIXTURE') { throw 'The installed native protected parameter model is incompatible.' }
    $protectedFixture.Value = ''
    $parsed = Read-LeafPairOutput 'LEAFIT_PILOT_PAIR={"status":"ExactPilotPairPreview","directoryWrites":0}'
    if ($parsed.directoryWrites -ne 0) { throw 'The exact sanitized pair output fixture differs.' }
    [pscustomobject]@{ OfflineChecksPassed = $true; ActualComposedGuestLifecycleVerified = $true; ExactPairApprovalAndProtectedNativeParameterModelVerified = $true; NoTargetOrCredentialAccess = $true }
    return
}

. (Join-Path $PSScriptRoot 'Target.ps1')
$lock = $null; $password = $null; $protectedParameters = @()
try {
    $target = Read-LeafPrivateTarget $root
    Assert-LeafTargetContext $target (Get-AzContext)
    $privateRoot = Join-Path $root 'private/identity/sync'
    $paths = @{ plan = (Join-Path $privateRoot 'pilot-ad-counterpart-review-plan.json'); proof = (Join-Path $privateRoot 'pilot-matching-preflight-current.json'); handoff = (Join-Path $privateRoot 'autopilot-continuation-handoff.json'); operator = (Join-Path $privateRoot 'pilot-nerdio-rbac-observation.json'); canaryState = (Join-Path $privateRoot 'canary-host-state.json'); enableState = (Join-Path $privateRoot 'pilot-enable-host-state.json'); rehearsalState = (Join-Path $privateRoot 'pilot-rehearsal-state.json'); rehearsalProof = (Join-Path $privateRoot 'pilot-rehearsal-verification.json'); approval = (Join-Path $privateRoot 'pilot-counterparts-approval.json'); state = (Join-Path $privateRoot 'pilot-counterparts-state.json'); recovery = (Join-Path $privateRoot 'pilot-counterparts-created-readback-recovery.json'); preview = (Join-Path $privateRoot 'pilot-counterparts-preview.json'); mailbox = (Join-Path $privateRoot 'pilot-counterparts-mailbox-baseline.json'); verification = (Join-Path $privateRoot 'pilot-counterparts-verification.json'); lock = (Join-Path $privateRoot 'canary-host.lock'); env = (Join-Path $root '.env') }
    foreach ($path in $paths.Values) {
        git -C $root check-ignore --quiet -- $path
        if ($LASTEXITCODE -ne 0) { throw 'A pair private input/checkpoint path is not ignored.' }
        $tracked = @(git -C $root ls-files -- $path)
        if ($LASTEXITCODE -ne 0 -or $tracked.Count -or ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint))) { throw 'A pair private input/checkpoint path is tracked or unsafe.' }
    }
    $lock = [IO.File]::Open($paths.lock,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $plan = [IO.File]::ReadAllText($paths.plan) | ConvertFrom-Json -AsHashtable -DateKind String
    $enable = [IO.File]::ReadAllText($paths.enableState) | ConvertFrom-Json -AsHashtable -DateKind String
    $rehearsal = [IO.File]::ReadAllText($paths.rehearsalState) | ConvertFrom-Json -AsHashtable -DateKind String
    $rehearsalProof = [IO.File]::ReadAllText($paths.rehearsalProof) | ConvertFrom-Json -AsHashtable -DateKind String
    if ($enable.phase -cne 'Complete' -or $rehearsal.phase -cne 'Complete' -or $rehearsal.pendingOperation -or $rehearsalProof.status -cne 'NoChange' -or $rehearsalProof.mutationRequests -ne 0 -or @($plan.selectedPersonas).Count -ne 2 -or @($plan.selectedPersonas | Where-Object { $_.logicalAlias -cnotin @('BabakS','AndreL') }).Count) { throw 'The exact completed staged rehearsal/original selected personas are required.' }
    $inputs = @{}; $keys = @('TARGET_LOCATION','TARGET_REGION_CODE','TARGET_INSTANCE','TARGET_AD_DOMAIN_NAME','TARGET_NME_JOIN_COMPUTER_OU_NAME')
    foreach ($line in [IO.File]::ReadAllLines($paths.env)) { $entry = [regex]::Match($line,'^\s*(?<key>TARGET_[A-Z0-9_]+)\s*=\s*(?<value>.*)$'); if ($entry.Success -and $entry.Groups['key'].Value -cin $keys) { $key = $entry.Groups['key'].Value; if ($inputs.ContainsKey($key)) { throw 'A selected target input is duplicated.' }; $inputs[$key] = $entry.Groups['value'].Value.Trim().Trim([char]34,[char]39) } }
    if ($inputs.TARGET_LOCATION -cne 'swedencentral' -or $inputs.TARGET_REGION_CODE -cne 'swc' -or $inputs.TARGET_INSTANCE -notmatch '^\d{1,3}$') { throw 'The exact selected region/instance differs.' }
    $groupName = 'rg-identity-' + $inputs.TARGET_REGION_CODE + '-' + $inputs.TARGET_INSTANCE
    $machines = @{}
    foreach ($role in @('dc1','dc2','sync')) {
        $name = 'vm-identity-' + $inputs.TARGET_REGION_CODE + '-' + $inputs.TARGET_INSTANCE + '-' + $role
        $vm = Get-AzVM -ResourceGroupName $groupName -Name $name -ErrorAction Stop
        $power = Get-AzVM -ResourceGroupName $groupName -Name $name -Status -ErrorAction Stop
        if ($vm.Id -ine ('/subscriptions/' + $target.TARGET_SUBSCRIPTION_ID + '/resourceGroups/' + $groupName + '/providers/Microsoft.Compute/virtualMachines/' + $name) -or $vm.Tags['workload'] -cne 'identity' -or $vm.Tags['managed-by'] -cne 'bicep' -or @($power.Statuses | Where-Object { $_.Code -ceq 'PowerState/running' }).Count -ne 1) { throw 'An exact reviewed identity VM is not already running.' }
        $machines[$role] = $vm
    }
    $first = New-LeafCanaryHostDefinition $plan $inputs
    $secondPersonas = @($plan.selectedPersonas | Where-Object { $_.logicalAlias -ceq 'AndreL' })
    if ($secondPersonas.Count -ne 1 -or $first.Hash -cne $enable.bindings.definitionSha256) { throw 'The original first or selected second persona differs.' }
    $baseline = $secondPersonas[0].currentExchangeUserAndMailboxBaseline
    $second = [ordered]@{ Name = 'AndreL'; SamAccountName = 'AndreL'; UserPrincipalName = [string]$baseline.userPrincipalName; DisplayName = [string]$baseline.identityMetadata.DisplayName; GivenName = [string]$baseline.identityMetadata.FirstName; Surname = [string]$baseline.identityMetadata.LastName; Company = [string]$baseline.identityMetadata.Company; EmailAddress = [string]$baseline.primarySmtpAddress; Path = ('OU=' + $plan.adPlacementAndPasswordTransitionReview.recommendedPlacement.userOuName + ',' + $first.DomainDn); OtherAttributes = [ordered]@{ proxyAddresses = @($baseline.emailAddresses) } }
    $definition = [ordered]@{ schemaVersion = 1; OriginalCanaryDefinitionBase64 = $first.Encoded; SecondUser = $second; OriginalPreservationSha256 = $enable.bindings.preservationSha256; PeerComputerName = [string]$machines.dc2.OSProfile.ComputerName; PeerComputerSha256 = (Get-LeafCanaryHostHash ([string]$machines.dc2.OSProfile.ComputerName).ToLowerInvariant()) }
    $definitionText = ConvertTo-Json -InputObject $definition -Depth 12 -Compress
    $definitionHash = Get-LeafCanaryHostHash $definitionText
    $encodedDefinition = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($definitionText))
    $computerHash = Get-LeafCanaryHostHash ([string]$machines.dc1.OSProfile.ComputerName).ToLowerInvariant()
    $domainHash = Get-LeafCanaryHostHash $inputs.TARGET_AD_DOMAIN_NAME.ToLowerInvariant()
    $connections = @(Get-ConnectionInformation -ErrorAction Stop | Where-Object { $_.State -ceq 'Connected' })
    if ($connections.Count -ne 1 -or $connections[0].TenantID -ine $target.TARGET_TENANT_ID) { throw 'An existing verified native Exchange session is required; no sign-in/fallback is attempted here.' }
    $mailboxRows = @(foreach ($persona in $plan.selectedPersonas) {
        $original = $persona.currentExchangeUserAndMailboxBaseline
        $mailbox = Get-EXOMailbox -Identity ([string]$original.cloudObjectId) -Properties ExchangeGuid,ExternalDirectoryObjectId,EmailAddresses,PrimarySmtpAddress -ErrorAction Stop
        if ([string]$mailbox.ExternalDirectoryObjectId -ine [string]$original.cloudObjectId -or [string]$mailbox.ExchangeGuid -ine [string]$original.exchangeGuid -or [string]$mailbox.PrimarySmtpAddress -ine [string]$original.primarySmtpAddress -or -not (Test-LeafAddressPreservation @($original.emailAddresses) @($mailbox.EmailAddresses | ForEach-Object { [string]$_ }))) { throw 'An original cloud mailbox ID/GUID/primary/full address retention check failed.' }
        [ordered]@{ logicalAlias = $persona.logicalAlias; cloudObjectId = [string]$mailbox.ExternalDirectoryObjectId; exchangeGuid = [string]$mailbox.ExchangeGuid; primarySmtpAddress = [string]$mailbox.PrimarySmtpAddress; emailAddresses = @($mailbox.EmailAddresses | ForEach-Object { [string]$_ }) }
    })
    if ([IO.File]::Exists($paths.mailbox)) {
        $savedMailboxes = [IO.File]::ReadAllText($paths.mailbox) | ConvertFrom-Json -AsHashtable -DateKind String
        foreach ($old in $savedMailboxes.mailboxes) { $current = @($mailboxRows | Where-Object { $_.logicalAlias -ceq $old.logicalAlias }); if ($current.Count -ne 1 -or $current[0].cloudObjectId -cne $old.cloudObjectId -or $current[0].exchangeGuid -cne $old.exchangeGuid -or -not (Test-LeafAddressPreservation @($old.emailAddresses) @($current[0].emailAddresses))) { throw 'A current service-owned/full mailbox address or original mailbox identity was lost.' } }
    } else { Save-LeafCanaryHostJournal @{ definitionSha256 = $definitionHash; mailboxes = $mailboxRows; readOnlySnapshot = $true } $paths.mailbox }
    $review = Get-LeafCanaryGraphReview ([IO.File]::ReadAllText($paths.handoff) | ConvertFrom-Json -AsHashtable -DateKind String) ([IO.File]::ReadAllText($paths.operator) | ConvertFrom-Json -AsHashtable -DateKind String)
    if (-not (Get-MgContext)) { throw 'An existing approved native Graph reader is required; no sign-in/fallback is attempted here.' }
    $null = Connect-LeafCanaryGraphReader $target $review
    $proof = [IO.File]::ReadAllText($paths.proof) | ConvertFrom-Json -AsHashtable -DateKind String
    $hostState = if ([IO.File]::Exists($paths.state)) { [IO.File]::ReadAllText($paths.state) | ConvertFrom-Json -AsHashtable -DateKind String } else { $null }
    if (-not $hostState -or $hostState.phase -cne 'Complete') {
        $request = { param($Path) Invoke-LeafTargetGraph $target $Path }; $collection = { param($Path) Get-LeafTargetGraphCollection $target $Path }
        $cloud = Test-LeafCanaryCloudReadiness $target $plan $review $proof.completedCloudMatchingPreflight.matchingControlFlags $request $collection
        if ($cloud.status -cne 'LiveCloudReadinessVerified') { throw 'Fresh original cloud identity/control/collision readiness is required before pair writes.' }
    }
    $bindings = [ordered]@{ definitionSha256 = $definitionHash; guestSourceSha256 = $guestHash; hostSourceSha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash; computerSha256 = $computerHash; domainSha256 = $domainHash; originalPreservationSha256 = $definition.OriginalPreservationSha256; mailboxBaselineSha256 = (Get-FileHash -LiteralPath $paths.mailbox -Algorithm SHA256).Hash; targetSha256 = (Get-LeafCanaryHostHash (($target.TARGET_TENANT_ID,$target.TARGET_SUBSCRIPTION_ID,@($machines.Values | ForEach-Object { $_.Id + ':' + $_.VmId } | Sort-Object) | ConvertTo-Json -Compress))); graphReviewSha256 = (Get-LeafCanaryHostHash (ConvertTo-Json -InputObject $review -Depth 10 -Compress)) }
    $protected = @{}
    foreach ($path in @($libraryPath,$creationPath,$enablePath,$guestPath,$PSCommandPath,$paths.plan,$paths.proof,$paths.handoff,$paths.operator,$paths.canaryState,$paths.enableState,$paths.rehearsalState,$paths.rehearsalProof,$paths.mailbox)) { $protected[$path] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash }
    if ($ReconcileReadback) {
        foreach ($hash in @($ExpectedSecondGuidSha256,$ExpectedSecondSidSha256)) { if ($hash -cnotmatch '^[A-F0-9]{64}$') { throw 'Exact previously observed second-user native ID digests are required.' } }
        $archives = @{}
        foreach ($entry in @(@('approval',$OriginalApprovalPath),@('state',$OriginalHostStatePath))) {
            if (-not $entry[1]) { throw 'Exact archived original pair receipt and host pending state paths are required.' }
            $resolved = [IO.Path]::GetFullPath((Join-Path $root $entry[1]))
            if (-not $resolved.StartsWith(($privateRoot + [IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase)) { throw 'The original pair recovery archive is outside private history.' }
            git -C $root check-ignore --quiet -- $resolved
            if ($LASTEXITCODE -ne 0 -or @(git -C $root ls-files -- $resolved).Count) { throw 'An original pair recovery archive is not private/untracked.' }
            $archives[$entry[0]] = $resolved
        }
        $originalApproval = [IO.File]::ReadAllText($archives.approval) | ConvertFrom-Json -AsHashtable -DateKind String
        $originalState = [IO.File]::ReadAllText($archives.state) | ConvertFrom-Json -AsHashtable -DateKind String
        if ((Get-FileHash -LiteralPath $archives.approval -Algorithm SHA256).Hash -cne (Get-FileHash -LiteralPath $paths.approval -Algorithm SHA256).Hash -or (Get-FileHash -LiteralPath $archives.state -Algorithm SHA256).Hash -cne (Get-FileHash -LiteralPath $paths.state -Algorithm SHA256).Hash -or $originalState.phase -cne 'SubmissionPending' -or $originalApproval.scope -cne 'CreateAndreLAndAlignSelectedAdCredentialsOnly' -or $originalApproval.definitionSha256 -cne $definitionHash) { throw 'The exact original pending host/receipt provenance differs.' }
        foreach ($entry in $bindings.GetEnumerator()) { if ($entry.Key -cnotin @('hostSourceSha256','guestSourceSha256') -and $originalApproval[$entry.Key] -cne $entry.Value) { throw 'A non-source original pair target/identity/mailbox binding changed.' } }
        if ([IO.File]::Exists($paths.recovery)) { throw 'A prior pair metadata recovery requires explicit readback, never replay.' }
        $recoveryApproval = [ordered]@{ scope = 'ReconcileKnownCreatedAndreLReadbackOnly'; executionApproved = $true; definitionSha256 = $definitionHash; guestSourceSha256 = $guestHash; originalGuestSourceSha256 = $originalApproval.guestSourceSha256; secondGuidSha256 = $ExpectedSecondGuidSha256; secondSidSha256 = $ExpectedSecondSidSha256 }
        $recovery = [ordered]@{ phase = 'NativeMetadataPending'; originalApproval = $originalApproval; originalHostState = $originalState; originalApprovalPath = $OriginalApprovalPath; originalHostStatePath = $OriginalHostStatePath; recoveryApproval = $recoveryApproval; directoryWrites = 0 }
        Save-LeafCanaryHostJournal $recovery $paths.recovery
        $encodedRecovery = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $recoveryApproval -Depth 8 -Compress)))
        $nonce = [guid]::NewGuid().ToString('N')
        $reply = Invoke-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines.dc1.Name -CommandId RunPowerShellScript -ScriptString $guestScript -Parameter @{ Mode = 'ReconcileReadback'; DefinitionBase64 = $encodedDefinition; ApprovalBase64 = $encodedRecovery; ExpectedComputerSha256 = $computerHash; ExpectedDomainSha256 = $domainHash; ExpectedSourceSha256 = $guestHash; ExpectedOriginalSourceSha256 = $originalApproval.guestSourceSha256; ExpectedSecondGuidSha256 = $ExpectedSecondGuidSha256; ExpectedSecondSidSha256 = $ExpectedSecondSidSha256; InvocationId = $nonce } -ErrorAction Stop
        $native = Read-LeafPairOutput (@($reply.Value | ForEach-Object { $_.Message }) -join "`n")
        if ($native.status -cne 'KnownCreatedAndreLReadbackReconciled' -or $native.directoryWrites -ne 0 -or $native.invocationId -cne $nonce -or -not $native.bothDcsExactOwnedSecondUserVerified) { throw 'The exact metadata-only known-created-user recovery did not verify.' }
        $candidate = [ordered]@{ scope = 'CreateAndreLAndAlignSelectedAdCredentialsOnly'; executionApproved = $true; approvalLifetime = 'UntilRevoked' }
        foreach ($entry in $bindings.GetEnumerator()) { $candidate[$entry.Key] = $entry.Value }
        Assert-LeafPairHostApproval $candidate $bindings
        $originalState.phase = 'KnownProgress'; $originalState.bindings = $bindings; $originalState.createdReadbackRecovery = $native
        Save-LeafCanaryHostJournal $candidate $paths.approval
        Save-LeafCanaryHostJournal $originalState $paths.state
        $recovery.phase = 'Complete'; $recovery.nativeReadback = $native; $recovery.currentApprovalSha256 = (Get-FileHash -LiteralPath $paths.approval -Algorithm SHA256).Hash; $recovery.currentStateSha256 = (Get-FileHash -LiteralPath $paths.state -Algorithm SHA256).Hash
        Save-LeafCanaryHostJournal $recovery $paths.recovery
        $native | ConvertTo-Json -Depth 8 -Compress
        return
    }
    $readGuest = {
        param([string]$GuestMode)
        Assert-LeafTargetContext $target (Get-AzContext)
        $reply = Invoke-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines.dc1.Name -CommandId RunPowerShellScript -ScriptString $guestScript -Parameter @{ Mode = $GuestMode; DefinitionBase64 = $encodedDefinition; ExpectedComputerSha256 = $computerHash; ExpectedDomainSha256 = $domainHash; ExpectedSourceSha256 = $guestHash } -ErrorAction Stop
        Read-LeafPairOutput (@($reply.Value | ForEach-Object { $_.Message }) -join "`n")
    }
    $nativePreview = & $readGuest 'Preview'
    if ($nativePreview.status -cne 'ExactPilotPairPreview' -or -not $nativePreview.bothDcBaselinesVerified -or $nativePreview.directoryWrites -ne 0) { throw 'The exact two-DC scoped pair preview failed.' }
    if ($RecordApproval) {
        if ([IO.File]::Exists($paths.approval) -or [IO.File]::Exists($paths.state)) { throw 'Existing pair receipt/state requires readback, not replacement.' }
        $approval = [ordered]@{ scope = 'CreateAndreLAndAlignSelectedAdCredentialsOnly'; executionApproved = $true; approvalLifetime = 'UntilRevoked' }
        foreach ($entry in $bindings.GetEnumerator()) { $approval[$entry.Key] = $entry.Value }
        Assert-LeafPairHostApproval $approval $bindings
        Save-LeafCanaryHostJournal $approval $paths.approval
        [ordered]@{ status = 'StandingSelectedAdPairApprovalRecorded'; definitionSha256 = $definitionHash; directoryWrites = 0; passwordReadOrUsed = $false; nativePreview = $nativePreview } | ConvertTo-Json -Depth 7 -Compress
        return
    }
    if ($Mode -ceq 'Preview') { Save-LeafCanaryHostJournal @{ nativePreview = $nativePreview; bindings = $bindings; mailboxBaselinePreserved = $true } $paths.preview; [ordered]@{ status = 'SelectedAdPairPreview'; nativePreview = $nativePreview; mailboxBaselinePreserved = $true; directoryWrites = 0; passwordReadOrUsed = $false } | ConvertTo-Json -Depth 7 -Compress; return }
    $check = {
        Assert-LeafTargetContext $target (Get-AzContext)
        foreach ($entry in $protected.GetEnumerator()) { if ((Get-FileHash -LiteralPath $entry.Key -Algorithm SHA256).Hash -cne $entry.Value) { throw 'An approved pair source or original preserved artifact changed.' } }
        $approval = [IO.File]::ReadAllText($paths.approval) | ConvertFrom-Json -AsHashtable -DateKind String
        Assert-LeafPairHostApproval $approval $bindings
        return $approval
    }
    $approval = & $check
    if ($hostState -and ($hostState.phase -ceq 'SubmissionPending' -or $hostState.definitionSha256 -cne $definitionHash)) { throw 'A prior pair submission is uncertain or belongs to another definition; no replay.' }
    $passwordRows = @([IO.File]::ReadAllLines($paths.env) | Where-Object { $_ -match '^\s*AD_PASS\s*=' })
    if ($passwordRows.Count -ne 1) { throw 'One explicitly approved private AD_PASS input is required; no secret requested through chat.' }
    $password = ([regex]::Match($passwordRows[0],'^\s*AD_PASS\s*=\s*(?<value>.*)$')).Groups['value'].Value.Trim()
    if ($password.Length -ge 2 -and (($password[0] -eq [char]34 -and $password[-1] -eq [char]34) -or ($password[0] -eq [char]39 -and $password[-1] -eq [char]39))) { $password = $password.Substring(1,$password.Length-2) }
    if (-not $password -or $password -match '[\r\n\x00]') { throw 'The approved private AD password input is empty or malformed.' }
    $passwordRows = $null
    $encodedApproval = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $approval -Depth 10 -Compress)))
    $ordinary = @(); $metadata = @{ Mode = $Mode; DefinitionBase64 = $encodedDefinition; ApprovalBase64 = $encodedApproval; ExpectedComputerSha256 = $computerHash; ExpectedDomainSha256 = $domainHash; ExpectedSourceSha256 = $guestHash; InvocationId = [guid]::NewGuid().ToString('N') }
    foreach ($entry in $metadata.GetEnumerator()) { $ordinary += New-LeafPairInputParameter $entry.Key ([string]$entry.Value) }
    $protectedParameters = @(New-LeafPairInputParameter 'CanaryPassword' $password)
    $priorState = if ($hostState) { $hostState } else { @{ phase = 'Prepared'; definitionSha256 = $definitionHash; bindings = $bindings } }
    if ($Mode -ceq 'Apply' -and $priorState.phase -cne 'Complete') { $priorState.phase = 'SubmissionPending'; Save-LeafCanaryHostJournal $priorState $paths.state }
    $null = & $check
    try { $null = Set-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines.dc1.Name -RunCommandName 'ConfigurePilotCounterparts' -Location $inputs.TARGET_LOCATION -SourceScript $guestScript -Parameter $ordinary -ProtectedParameter $protectedParameters -TimeoutInSecond 600 -TreatFailureAsDeploymentFailure -ErrorAction Stop } catch { if (-not (Test-LeafPairUndeclaredSuccessResponse $_.Exception)) { throw } }
    $command = Get-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines.dc1.Name -RunCommandName 'ConfigurePilotCounterparts' -Expand 'instanceView' -ErrorAction Stop
    if (-not $command.InstanceView -or $command.InstanceView.ExitCode -ne 0 -or [string]$command.InstanceView.ExecutionState -ine 'Succeeded') { throw 'The protected pair command lacks exact successful native readback; retain pending host state without replay.' }
    $result = Read-LeafPairOutput ([string]$command.InstanceView.Output)
    if ($result.invocationId -cne $metadata.InvocationId) { throw 'The protected command output is not from this exact invocation; no replay.' }
    $directoryWrites = [int]$result.directoryWrites
    if ($result.status -ceq 'SelectedAdPairConfiguredPrimary') {
        $metadata.Mode = 'Verify'
        for ($attempt = 0; $attempt -lt 2; $attempt++) {
            $metadata.InvocationId = [guid]::NewGuid().ToString('N')
            $ordinary = @(); foreach ($entry in $metadata.GetEnumerator()) { $ordinary += New-LeafPairInputParameter $entry.Key ([string]$entry.Value) }
            $null = & $check
            try { $null = Set-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines.dc1.Name -RunCommandName 'ConfigurePilotCounterparts' -Location $inputs.TARGET_LOCATION -SourceScript $guestScript -Parameter $ordinary -ProtectedParameter $protectedParameters -TimeoutInSecond 600 -TreatFailureAsDeploymentFailure -ErrorAction Stop } catch { if (-not (Test-LeafPairUndeclaredSuccessResponse $_.Exception)) { throw } }
            $verificationCommand = Get-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines.dc1.Name -RunCommandName 'ConfigurePilotCounterparts' -Expand 'instanceView' -ErrorAction Stop
            if (-not $verificationCommand.InstanceView -or $verificationCommand.InstanceView.ExitCode -ne 0 -or [string]$verificationCommand.InstanceView.ExecutionState -ine 'Succeeded') { throw 'The read-only peer-verification command did not return exact completed output; no Apply replay.' }
            $result = Read-LeafPairOutput ([string]$verificationCommand.InstanceView.Output)
            if ($result.invocationId -cne $metadata.InvocationId) { throw 'The read-only peer verification output is stale or belongs to another invocation.' }
            if ($result.status -cne 'PeerReplicationPending') { break }
        }
        if ($result.status -ceq 'PeerReplicationPending') { throw 'Primary creation completed but peer replication remains pending; only explicit readback may continue, never another Apply.' }
        $result.directoryWrites = $directoryWrites
        if ($directoryWrites -gt 0) { $result.status = 'SelectedAdPairConfigured' }
    }
    if ($result.status -cnotin @('SelectedAdPairConfigured','NoChange') -or -not $result.twoUsersEnabled -or -not $result.bothDcReadbacksAndCredentialsVerified -or -not $result.sharedCredentialsVerified) { throw 'The exact two-DC selected-pair credential/readback result is missing.' }
    $null = & $check
    $priorState.phase = 'Complete'; $priorState.nativeReadback = $result
    Save-LeafCanaryHostJournal $priorState $paths.state
    Save-LeafCanaryHostJournal @{ checkedUtc = [DateTimeOffset]::UtcNow.ToString('o'); nativeReadback = $result; definitionSha256 = $definitionHash; originalMailboxBaselinePreserved = $true; cloudOrExportWrites = 0 } $paths.verification
    $result | ConvertTo-Json -Depth 8 -Compress
} finally {
    foreach ($parameter in $protectedParameters) { if ($parameter) { $parameter.Value = '' } }
    $protectedParameters = $null; $password = $null
    if ($lock) { $lock.Dispose() }
}