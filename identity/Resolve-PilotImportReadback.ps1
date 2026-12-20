#requires -Version 7.6
[CmdletBinding()]
param(
    [ValidateSet('Preview','Apply','Verify','CheckOnly')][string]$Mode = 'Preview',
    [ValidateSet('AdImport','CloudImport','AdSync','CloudSync')][string]$Operation = 'AdImport',
    [ValidateSet('success','completed-no-objects')][string]$ExpectedNativeResult = 'success',
    [string]$ExpectedNativeApplicationIdSha256,
    [switch]$CanonicalizeBindings,
    [string]$OriginalRehearsalHostSourcePath,
    [switch]$OperatorApproved,
    [string]$OriginalNativeSourcePath,
    [string]$OriginalReceiptPath,
    [string]$OriginalHostStatePath,
    [string]$ExpectedRunHistorySha256
)

$ErrorActionPreference = 'Stop'
if (($Mode -ceq 'Apply') -ne [bool]$OperatorApproved) { throw 'Only explicit completed-import metadata repair Apply accepts and requires operator confirmation.' }
$root = Split-Path $PSScriptRoot -Parent
$libraryPath = Join-Path $PSScriptRoot 'Deploy-PilotCounterpart.ps1'
$creationPath = Join-Path $PSScriptRoot 'dc/Configure-PilotCanary.ps1'
$corePath = Join-Path $PSScriptRoot 'sync/Invoke-PilotRehearsal.ps1'
$guestPath = Join-Path $PSScriptRoot 'sync/Resolve-PilotImportReadback.ps1'
$tokens = $null; $parseErrors = $null
$extractorAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'Enable-PilotCounterpart.ps1'),[ref]$tokens,[ref]$parseErrors)
$extractor = @($extractorAst.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-LeafEnableFunctions' },$true))
if ($parseErrors.Count -or $extractor.Count -ne 1) { throw 'The reviewed helper extractor is unavailable.' }
. ([scriptblock]::Create($extractor[0].Extent.Text))
foreach ($text in (Get-LeafEnableFunctions $libraryPath @('Get-LeafCanaryHostHash','Save-LeafCanaryHostJournal','New-LeafCanaryHostDefinition','Read-LeafCanaryGuestResult','Get-LeafCanaryGraphReview','Connect-LeafCanaryGraphReader','Assert-LeafCanaryCloudUser','Test-LeafCanaryCloudReadiness'))) { . ([scriptblock]::Create($text)) }

function Assert-LeafParserOnlyRepair {
    param([string]$OriginalText, [string]$RepairedText)
    $asts = @(foreach ($source in @($OriginalText,$RepairedText)) { $lex = $null; $errorsFound = $null; $ast = [Management.Automation.Language.Parser]::ParseInput($source,[ref]$lex,[ref]$errorsFound); if ($errorsFound.Count) { throw 'A parser-repair source does not parse.' }; $ast })
    if ($asts[0].ParamBlock.Extent.Text -cne $asts[1].ParamBlock.Extent.Text) { throw 'Parser repair changed the native execution parameters.' }
    $surfaces = @(foreach ($ast in $asts) {
        $functions = [ordered]@{}; $execution = @()
        foreach ($statement in $ast.EndBlock.Statements) {
            if ($statement -is [Management.Automation.Language.FunctionDefinitionAst]) { if ($statement.Name -cne 'Get-LeafRehearsalPendingDelta') { $functions[$statement.Name] = $statement.Extent.Text.Replace("`r`n","`n") }; continue }
            if ($statement -is [Management.Automation.Language.IfStatementAst] -and $statement.Clauses.Count -eq 1 -and $statement.Clauses[0].Item1.Extent.Text.Trim() -ceq '$Mode -ceq ''CheckOnly''') { continue }
            $execution += $statement.Extent.Text.Replace("`r`n","`n")
        }
        @{ functions = $functions; execution = $execution }
    })
    if ((ConvertTo-Json -InputObject $surfaces[0] -Depth 8 -Compress) -cne (ConvertTo-Json -InputObject $surfaces[1] -Depth 8 -Compress)) { throw 'The repair changed a non-parser helper or native execution behavior.' }
}

function Assert-LeafBindingOrderOnlyRepair {
    param([string]$OriginalText, [string]$RepairedText)
    $expectedHelper = @'
function Get-LeafRehearsalBindingHash {
    param([Collections.IDictionary]$Bindings)
    $canonical = [ordered]@{}
    foreach ($key in @($Bindings.Keys | Sort-Object -CaseSensitive)) { $canonical[$key] = $Bindings[$key] }
    return Get-LeafCanaryHostHash (ConvertTo-Json -InputObject $canonical -Depth 8 -Compress)
}
'@
    $surfaces = @()
    foreach ($version in @(0,1)) {
        $source = if ($version -eq 0) { $OriginalText } else { $RepairedText }
        $lex = $null; $errorsFound = $null
        $ast = [Management.Automation.Language.Parser]::ParseInput($source,[ref]$lex,[ref]$errorsFound)
        if ($errorsFound.Count) { throw 'A binding-order source does not parse.' }
        $ranges = @()
        $helpers = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-LeafRehearsalBindingHash' },$true))
        if ($version -eq 0 -and $helpers.Count -ne 0) { throw 'The archived host already contains a canonical binding helper.' }
        if ($version -eq 1) {
            if ($helpers.Count -ne 1 -or $helpers[0].Extent.Text.Replace("`r`n","`n").Trim() -cne $expectedHelper.Replace("`r`n","`n").Trim()) { throw 'The canonical binding helper differs from the exact reviewed key-sort/exact-value implementation.' }
            $ranges += $helpers[0].Extent
        }
        foreach ($statement in $ast.EndBlock.Statements) { if ($statement -is [Management.Automation.Language.IfStatementAst] -and $statement.Clauses.Count -eq 1 -and $statement.Clauses[0].Item1.Extent.Text.Trim() -ceq '$Mode -ceq ''CheckOnly''') { $ranges += $statement.Extent } }
        $assignments = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -ceq '$bindingHash' },$true))
        $expectedRight = if ($version -eq 0) { 'Get-LeafCanaryHostHash (ConvertTo-Json -InputObject $bindings -Depth 8 -Compress)' } else { 'Get-LeafRehearsalBindingHash $bindings' }
        if ($assignments.Count -ne 1 -or $assignments[0].Right.Extent.Text -cne $expectedRight) { throw 'The host binding digest assignment differs from the exact ordering-only change.' }
        $ranges += $assignments[0].Extent
        $previewAssignments = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -ceq '$result.bindingsSha256' },$true))
        if ($version -eq 0 -and $previewAssignments.Count) { throw 'The archived host already publishes a canonical digest.' }
        if ($version -eq 1) { if ($previewAssignments.Count -ne 1 -or $previewAssignments[0].Right.Extent.Text -cne 'Get-LeafRehearsalBindingHash $bindings') { throw 'The new preview digest differs from the canonical binding helper.' }; $ranges += $previewAssignments[0].Extent }
        $surfaces += ,@(foreach ($token in $lex) {
            if ([string]$token.Kind -cin @('NewLine','LineContinuation','Comment','EndOfInput') -or @($ranges | Where-Object { $token.Extent.StartOffset -ge $_.StartOffset -and $token.Extent.EndOffset -le $_.EndOffset }).Count) { continue }
            [ordered]@{ kind = [string]$token.Kind; text = $token.Text }
        })
    }
    if ((ConvertTo-Json -InputObject $surfaces[0] -Depth 8 -Compress) -cne (ConvertTo-Json -InputObject $surfaces[1] -Depth 8 -Compress)) { throw 'The canonicalization changed an unrelated host parameter, guard or execution statement.' }
}

$coreHelpers = @(Get-LeafEnableFunctions $corePath @('Get-LeafRehearsalHash','Get-LeafRehearsalScope','Get-LeafRehearsalPendingDelta','Get-LeafRehearsalCsState'))
$journalHelpers = @(Get-LeafEnableFunctions $creationPath @('Save-LeafCanaryJournal','Get-LeafCanaryJournalRoot'))
$journalHelpers[1] = $journalHelpers[1].Replace('Get-LeafCanaryJournalRoot','Get-LeafImportReadbackJournalRoot').Replace("'LeafIT-PilotCanary'","'LeafIT-PilotRehearsal'")
$guestText = [IO.File]::ReadAllText($guestPath)
$guestAst = [Management.Automation.Language.Parser]::ParseInput($guestText,[ref]$tokens,[ref]$parseErrors)
if ($parseErrors.Count -or -not $guestAst.ParamBlock) { throw 'The completed-import recovery guest does not parse.' }
$guestScript = $guestText.Insert($guestAst.ParamBlock.Extent.EndOffset,("`n" + (($coreHelpers + $journalHelpers) -join "`n") + "`n"))
$guestHash = Get-LeafCanaryHostHash $guestScript.Replace("`r`n","`n")

if ($Mode -ceq 'CheckOnly') {
    $originalFixture = 'param($Mode)' + "`n" + 'function Get-LeafRehearsalPendingDelta { ''NON_CREDENTIAL_ORIGINAL'' }' + "`n" + 'function OtherHelper { ''NON_CREDENTIAL_UNCHANGED'' }' + "`n" + 'if ($Mode -ceq ''CheckOnly'') { ''NON_CREDENTIAL_TEST'' }' + "`n" + '$execution = ''NON_CREDENTIAL_UNCHANGED'''
    $repairedFixture = $originalFixture.Replace('NON_CREDENTIAL_ORIGINAL','NON_CREDENTIAL_REPAIRED').Replace('NON_CREDENTIAL_TEST','NON_CREDENTIAL_NEW_TEST')
    Assert-LeafParserOnlyRepair $originalFixture $repairedFixture
    $rejected = $false; try { Assert-LeafParserOnlyRepair $originalFixture ($repairedFixture.Replace('NON_CREDENTIAL_UNCHANGED','NON_CREDENTIAL_CHANGED')) } catch { $rejected = $true }
    if (-not $rejected) { throw 'A non-parser execution/source change escaped repair refusal.' }
    if ($CanonicalizeBindings -and $Operation -cne 'CloudImport') { throw 'Binding canonicalization is limited to the exact completed cloud-import state.' }
    $checks = & ([scriptblock]::Create($guestScript)) -Mode CheckOnly
    if ($checks.OfflineChecksPassed -ne $true) { throw 'The actual composed completed-import recovery fixture failed.' }
    $commands = @($guestAst.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] },$true) | ForEach-Object { $_.GetCommandName() })
    if (@($commands | Where-Object { $_ -match '^(Add-ADSync|Set-ADSync|Invoke-ADSync|Start-|Stop-|Set-ADUser|Set-ADAccount|New-AD|Remove-AD|Connect-|Invoke-RestMethod|Invoke-WebRequest)' }).Count) { throw 'The import readback guest has an engine/directory/password/auth writer.' }
    [pscustomobject]@{ OfflineChecksPassed = $true; ParserOnlySourceDeltaRequired = $true; ActualCompletedImportHistoryAndNoReplayGuardsVerified = $true; DirectoryOrCloudAccess = $false }
    return
}

. (Join-Path $PSScriptRoot 'Target.ps1')
$lock = $null
try {
    $target = Read-LeafPrivateTarget $root
    Assert-LeafTargetContext $target (Get-AzContext)
    $privateRoot = Join-Path $root 'private/identity/sync'
    if ($CanonicalizeBindings -and $Operation -cne 'CloudImport') { throw 'Binding canonicalization requires exact completed CloudImport recovery.' }
    $repairName = if ($CanonicalizeBindings) { 'pilot-rehearsal-binding-order-repair.json' } elseif ($Operation -ceq 'CloudSync') { 'pilot-rehearsal-cloud-sync-repair.json' } elseif ($Operation -ceq 'AdSync') { 'pilot-rehearsal-ad-sync-repair.json' } elseif ($Operation -ceq 'AdImport') { 'pilot-rehearsal-import-repair.json' } else { 'pilot-rehearsal-cloud-import-repair.json' }
    $beforeSteps = if ($Operation -ceq 'AdImport') { @('Scope') } else { @('Scope','AdImport') }
    if ($Operation -ceq 'AdSync') { $beforeSteps = @('Scope','AdImport','CloudImport') }
    if ($Operation -ceq 'CloudSync') { $beforeSteps = @('Scope','AdImport','CloudImport','AdSync') }
    $afterSteps = $beforeSteps + @($Operation)
    $recoveryField = if ($Operation -ceq 'AdImport') { 'importReadbackRecovery' } else { 'cloudImportReadbackRecovery' }
    if ($Operation -ceq 'AdSync') { $recoveryField = 'adSyncReadbackRecovery' }
    if ($Operation -ceq 'CloudSync') { $recoveryField = 'cloudSyncReadbackRecovery' }
    if ($CanonicalizeBindings) { $beforeSteps = @('Scope','AdImport','CloudImport'); $afterSteps = $beforeSteps; $recoveryField = 'bindingOrderRecovery' }
    $completedPhase = if ($afterSteps.Count -eq 5) { 'Complete' } else { 'KnownProgress' }
    $statusPrefix = 'Completed' + $Operation
    $paths = @{ approval = (Join-Path $privateRoot 'pilot-rehearsal-approval.json'); state = (Join-Path $privateRoot 'pilot-rehearsal-state.json'); repair = (Join-Path $privateRoot $repairName); lock = (Join-Path $privateRoot 'canary-host.lock') }
    foreach ($entry in @(@('source',$OriginalNativeSourcePath),@('receipt',$OriginalReceiptPath),@('state',$OriginalHostStatePath))) {
        if (-not $entry[1]) { throw 'Explicit archived original source, receipt and host intent paths are required.' }
        $resolved = [IO.Path]::GetFullPath((Join-Path $root $entry[1]))
        if (-not $resolved.StartsWith(($privateRoot + [IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase)) { throw 'A source-repair archive is outside the private identity history.' }
        $paths['original' + $entry[0]] = $resolved
    }
    if ($CanonicalizeBindings) {
        if (-not $OriginalRehearsalHostSourcePath) { throw 'The byte-exact original rehearsal host source archive is required.' }
        $paths.originalhostsource = [IO.Path]::GetFullPath((Join-Path $root $OriginalRehearsalHostSourcePath))
        if (-not $paths.originalhostsource.StartsWith(($privateRoot + [IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase)) { throw 'The original host source is outside private history.' }
    }
    if ($ExpectedRunHistorySha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'The exact observed successful native run digest is required.' }
    foreach ($path in $paths.Values) {
        git -C $root check-ignore --quiet -- $path
        if ($LASTEXITCODE -ne 0) { throw 'A source-repair checkpoint/history path is not private.' }
        $tracked = @(git -C $root ls-files -- $path)
        if ($LASTEXITCODE -ne 0 -or $tracked.Count -or ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint))) { throw 'A source-repair checkpoint/history path is tracked or unsafe.' }
    }
    $original = [IO.File]::ReadAllText($paths.originalreceipt) | ConvertFrom-Json -AsHashtable -DateKind String
    if ($original.executionApproved -ne $true -or $original.scope -cne 'BabakSStagedImportsAndSyncOnly' -or $original.approvalLifetime -cne 'UntilRevoked' -or (Get-FileHash -LiteralPath $paths.originalsource -Algorithm SHA256).Hash -cne $original.syncSourceSha256) { throw 'The exact archived standing receipt and submitted native source are required.' }
    Assert-LeafParserOnlyRepair ([IO.File]::ReadAllText($paths.originalsource)) ([IO.File]::ReadAllText($corePath))
    if ($Operation -cin @('CloudImport','CloudSync') -and (Get-FileHash -LiteralPath $corePath -Algorithm SHA256).Hash -cne $original.syncSourceSha256) { throw 'Cloud profile readback does not permit any execution writer or parser source change.' }
    if ($CanonicalizeBindings) {
        if ((Get-FileHash -LiteralPath $paths.originalhostsource -Algorithm SHA256).Hash -cne $original.hostSourceSha256) { throw 'The original rehearsal host archive differs from its exact receipt.' }
        Assert-LeafBindingOrderOnlyRepair ([IO.File]::ReadAllText($paths.originalhostsource)) ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Invoke-PilotRehearsal.ps1')))
    }
    $previewText = & (Join-Path $PSScriptRoot 'Invoke-PilotRehearsal.ps1') -Mode Preview
    $preview = $previewText | ConvertFrom-Json -AsHashtable -DateKind String
    $expectedPendingCount = if ($Operation -cin @('AdSync','CloudSync')) { 2 } else { 0 }
    if ($preview.status -cne 'ReadOnlySingleCanaryRehearsalPreview' -or -not $preview.bothDcsExact -or -not $preview.scope.exactRehearsalScope -or -not $preview.scope.connectorSpace.complete -or $preview.scope.connectorSpace.pendingObjects -ne $expectedPendingCount) { throw 'Fresh exact two-DC and complete reviewed staged rehearsal readback is required.' }
    if ($original.Count -ne $preview.bindings.Count + 3) { throw 'The original receipt/binding schema differs.' }
    $allowedBindingChanges = @('syncSourceSha256','syncGuestSha256') + $(if ($CanonicalizeBindings) { @('hostSourceSha256') } else { @() })
    foreach ($entry in $preview.bindings.GetEnumerator()) { if ($entry.Key -cnotin $allowedBindingChanges -and $original[$entry.Key] -cne $entry.Value) { throw 'A protected target, source, directory, cloud-baseline or scope binding changed beyond the exact reviewed source repair.' } }
    $candidate = [ordered]@{}
    foreach ($entry in $original.GetEnumerator()) { $candidate[$entry.Key] = $entry.Value }
    $candidate.syncSourceSha256 = $preview.bindings.syncSourceSha256
    $candidate.syncGuestSha256 = $preview.bindings.syncGuestSha256
    if ($CanonicalizeBindings) { $candidate.hostSourceSha256 = $preview.bindings.hostSourceSha256 }
    $originalApprovalHash = Get-LeafCanaryHostHash (ConvertTo-Json -InputObject $original -Depth 8 -Compress)
    $candidateApprovalHash = Get-LeafCanaryHostHash (ConvertTo-Json -InputObject $candidate -Depth 8 -Compress)
    $bindingHash = if ($preview.bindingsSha256) { [string]$preview.bindingsSha256 } else { Get-LeafCanaryHostHash (ConvertTo-Json -InputObject $preview.bindings -Depth 8 -Compress) }
    $adSpace = @($preview.scope.connectorSpace.connectorSpaces | Where-Object { $_.role -ceq 'AD' })
    $cloudSpace = @($preview.scope.connectorSpace.connectorSpaces | Where-Object { $_.role -ceq 'Cloud' })
    $expectedCloudCount = if ($Operation -cin @('AdSync','CloudSync')) { 2 } else { 0 }
    if ($adSpace.Count -ne 1 -or $adSpace[0].objects -lt 1 -or $adSpace[0].objects -gt 100 -or $cloudSpace.Count -ne 1 -or $cloudSpace[0].objects -ne $expectedCloudCount) { throw 'The complete reviewed AD/cloud object counts differ.' }
    $stagedProofHash = ''
    if ($Operation -cin @('AdSync','CloudSync')) {
        $pending = @($preview.scope.connectorSpace.pending)
        if (@($pending | Where-Object { $_.role -cne 'Cloud' -or $_.operation -cne 'add' -or $_.identity -cnotin @('CanaryUser','PilotGroup') }).Count -or @($pending | Where-Object { $_.identity -ceq 'CanaryUser' }).Count -ne 1 -or @($pending | Where-Object { $_.identity -ceq 'PilotGroup' }).Count -ne 1) { throw 'The staged diff is not the exact intended user/group additions.' }
        $proofRows = @($pending | ForEach-Object { $_.role + '|' + $_.identity + '|' + $_.operation + '|' + $_.objectDnSha256 + '|' + $_.deltaSha256 + '|' + $_.identityValueSha256.sourceAnchor + '|' + $_.identityValueSha256.onPremiseSecurityIdentifier } | Sort-Object -CaseSensitive)
        $stagedProofHash = Get-LeafCanaryHostHash ($proofRows -join "`n")
    }
    $lock = [IO.File]::Open($paths.lock,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $stateText = [IO.File]::ReadAllText($paths.state)
    $state = $stateText | ConvertFrom-Json -AsHashtable -DateKind String
    $stateHash = Get-LeafCanaryHostHash $stateText
    $already = $state.phase -ceq $completedPhase -and -not $state.pendingOperation -and (@($state.completedOperations) -join ',') -ceq ($afterSteps -join ',') -and $state.bindingsSha256 -ceq $bindingHash -and $state[$recoveryField]
    $originalStateRequired = -not $already -and ((Get-FileHash -LiteralPath $paths.state -Algorithm SHA256).Hash -cne (Get-FileHash -LiteralPath $paths.originalstate -Algorithm SHA256).Hash -or (@($state.completedOperations) -join ',') -cne ($beforeSteps -join ','))
    if ($CanonicalizeBindings) {
        if (-not $already -and ($originalStateRequired -or $state.phase -cne 'KnownProgress' -or $state.pendingOperation -or -not $state.cloudImportReadbackRecovery)) { throw 'The exact completed three-step host checkpoint changed.' }
        $priorCloudRepair = [IO.File]::ReadAllText((Join-Path $privateRoot 'pilot-rehearsal-cloud-import-repair.json')) | ConvertFrom-Json -AsHashtable -DateKind String
        if (-not $already -and ($priorCloudRepair.phase -cne 'Complete' -or (Get-FileHash -LiteralPath $paths.state -Algorithm SHA256).Hash -cne $priorCloudRepair.reconciledHostStateSha256 -or (Get-FileHash -LiteralPath $paths.approval -Algorithm SHA256).Hash -cne $priorCloudRepair.workingReceiptSha256)) { throw 'The completed prior cloud-repair byte-exact state/receipt proof differs.' }
    } elseif (-not $already -and ($originalStateRequired -or $state.phase -cne 'SubmissionPending' -or $state.pendingOperation -cne $Operation)) { throw 'The exact archived pending host import intent changed.' }
    $protectedHashes = @{}
    foreach ($path in @($paths.originalsource,$paths.originalreceipt,$paths.originalstate,$corePath,$libraryPath,$creationPath,$guestPath,$PSCommandPath) + $(if ($CanonicalizeBindings) { @($paths.originalhostsource,(Join-Path $PSScriptRoot 'Invoke-PilotRehearsal.ps1')) } else { @() })) { $protectedHashes[$path] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash }
    $currentApproval = [IO.File]::ReadAllText($paths.approval) | ConvertFrom-Json -AsHashtable -DateKind String
    $expectedWorkingApprovalHash = if ($already) { $candidateApprovalHash } else { $originalApprovalHash }
    if ((Get-LeafCanaryHostHash (ConvertTo-Json -InputObject $currentApproval -Depth 8 -Compress)) -cne $expectedWorkingApprovalHash) { throw 'The current working receipt is not the exact original or reconciled parser-only receipt.' }
    $check = {
        Assert-LeafTargetContext $target (Get-AzContext)
        foreach ($entry in $protectedHashes.GetEnumerator()) { if ((Get-FileHash -LiteralPath $entry.Key -Algorithm SHA256).Hash -cne $entry.Value) { throw 'A repair source/history artifact changed during reconciliation.' } }
        $working = [IO.File]::ReadAllText($paths.approval) | ConvertFrom-Json -AsHashtable -DateKind String
        if ((Get-LeafCanaryHostHash (ConvertTo-Json -InputObject $working -Depth 8 -Compress)) -cne $expectedWorkingApprovalHash) { throw 'The working rehearsal approval changed during source-bound metadata repair.' }
    }
    $inputs = @{}; $keys = @('TARGET_REGION_CODE','TARGET_INSTANCE','TARGET_AD_DOMAIN_NAME','TARGET_NME_JOIN_COMPUTER_OU_NAME')
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $root '.env'))) { $entry = [regex]::Match($line,'^\s*(?<key>TARGET_[A-Z0-9_]+)\s*=\s*(?<value>.*)$'); if ($entry.Success -and $entry.Groups['key'].Value -cin $keys) { $key = $entry.Groups['key'].Value; if ($inputs.ContainsKey($key)) { throw 'A selected private repair input is duplicated.' }; $inputs[$key] = $entry.Groups['value'].Value.Trim().Trim([char]34,[char]39) } }
    if ($inputs.TARGET_REGION_CODE -cne 'swc' -or $inputs.TARGET_INSTANCE -notmatch '^\d{1,3}$') { throw 'The exact original identity target differs.' }
    $plan = [IO.File]::ReadAllText((Join-Path $privateRoot 'pilot-ad-counterpart-review-plan.json')) | ConvertFrom-Json -AsHashtable -DateKind String
    $definition = New-LeafCanaryHostDefinition $plan $inputs
    if ($definition.Hash -cne $original.definitionSha256) { throw 'The original canary definition differs.' }
    $targetAppProof = $null
    if ($Operation -cin @('CloudImport','CloudSync')) {
        if ($ExpectedNativeApplicationIdSha256 -cnotmatch '^[A-F0-9]{64}$' -or $ExpectedNativeResult -cnotin @('success','completed-no-objects')) { throw 'The exact native cloud application digest and completed result are required.' }
        $context = Get-MgContext
        if (-not $context) { throw 'A current approved native Graph reader is required; no sign-in or fallback is attempted by metadata recovery.' }
        $handoff = [IO.File]::ReadAllText((Join-Path $privateRoot 'autopilot-continuation-handoff.json')) | ConvertFrom-Json -AsHashtable -DateKind String
        $operator = [IO.File]::ReadAllText((Join-Path $privateRoot 'pilot-nerdio-rbac-observation.json')) | ConvertFrom-Json -AsHashtable -DateKind String
        $review = Get-LeafCanaryGraphReview $handoff $operator
        $null = Connect-LeafCanaryGraphReader $target $review
        $baseline = [IO.File]::ReadAllText((Join-Path $privateRoot 'pilot-matching-preflight-current.json')) | ConvertFrom-Json -AsHashtable -DateKind String
        $request = { param($Path) Invoke-LeafTargetGraph $target $Path }; $collection = { param($Path) Get-LeafTargetGraphCollection $target $Path }
        $cloudReadiness = Test-LeafCanaryCloudReadiness $target $plan $review $baseline.completedCloudMatchingPreflight.matchingControlFlags $request $collection
        $applications = @(Get-LeafTargetGraphCollection $target '/v1.0/applications?$select=appId,signInAudience')
        $matched = @($applications | Where-Object { (Get-LeafCanaryHostHash ([string]$_.appId).Trim().ToLowerInvariant()) -ceq $ExpectedNativeApplicationIdSha256 })
        if ($cloudReadiness.status -cne 'LiveCloudReadinessVerified' -or $matched.Count -ne 1 -or $matched[0].signInAudience -cne 'AzureADMyOrg') { throw 'The native cloud app is not uniquely verified in the target single-tenant registration.' }
        $filter = [uri]::EscapeDataString("appId eq '$($matched[0].appId)'")
        $principals = @(Get-LeafTargetGraphCollection $target ('/v1.0/servicePrincipals?$filter=' + $filter + '&$select=appId,appOwnerOrganizationId,accountEnabled'))
        if ($principals.Count -ne 1 -or $principals[0].appOwnerOrganizationId -ine $target.TARGET_TENANT_ID -or $principals[0].accountEnabled -ne $true) { throw 'The native app service principal is not enabled and owned by the reviewed tenant.' }
        $targetAppProof = @{ nativeApplicationIdSha256 = $ExpectedNativeApplicationIdSha256; targetOwnedSingleTenantAppVerified = $true; currentCloudReadiness = $cloudReadiness; mutationRequests = 0 }
    }
    $groupName = 'rg-identity-' + $inputs.TARGET_REGION_CODE + '-' + $inputs.TARGET_INSTANCE
    $vmName = 'vm-identity-' + $inputs.TARGET_REGION_CODE + '-' + $inputs.TARGET_INSTANCE + '-sync'
    $vm = Get-AzVM -ResourceGroupName $groupName -Name $vmName -ErrorAction Stop
    $power = Get-AzVM -ResourceGroupName $groupName -Name $vmName -Status -ErrorAction Stop
    if ($vm.Id -ine ('/subscriptions/' + $target.TARGET_SUBSCRIPTION_ID + '/resourceGroups/' + $groupName + '/providers/Microsoft.Compute/virtualMachines/' + $vmName) -or $vm.Tags['workload'] -cne 'identity' -or $vm.Tags['managed-by'] -cne 'bicep' -or @($power.Statuses | Where-Object { $_.Code -ceq 'PowerState/running' }).Count -ne 1) { throw 'The exact owned original sync member is not already running.' }
    $parameters = @{ Mode = 'Preview'; Operation = $Operation; ExpectedNativeResult = $ExpectedNativeResult; ExpectedNativeApplicationIdSha256 = $ExpectedNativeApplicationIdSha256; DefinitionBase64 = $definition.Encoded; ExpectedDefinitionSha256 = $definition.Hash; ExpectedComputerSha256 = $original.computerSha256; ExpectedDomainSha256 = $original.domainSha256; OriginalSourceSha256 = $original.syncGuestSha256; RepairedSourceSha256 = $candidate.syncGuestSha256; OriginalApprovalSha256 = $originalApprovalHash; RepairedApprovalSha256 = $candidateApprovalHash; ExpectedExclusionsSha256 = $original.exclusionsSha256; ExpectedConnectorIdsSha256 = $original.connectorIdsSha256; ExpectedRunHistorySha256 = $ExpectedRunHistorySha256; ExpectedRecoverySourceSha256 = $guestHash; ExpectedAdObjectCount = [int]$adSpace[0].objects }
    $parameters.ExpectedCloudObjectCount = $expectedCloudCount
    $parameters.ExpectedStagedIdentityProofSha256 = $stagedProofHash
    $parameters.CanonicalizeBindings = if ($CanonicalizeBindings) { 'Yes' } else { 'No' }
    $readGuest = {
        param([string]$GuestMode)
        $null = & $check
        $parameters.Mode = $GuestMode
        $reply = Invoke-AzVMRunCommand -ResourceGroupName $groupName -VMName $vmName -CommandId RunPowerShellScript -ScriptString $guestScript -Parameter $parameters -ErrorAction Stop
        Read-LeafCanaryGuestResult $reply 'LEAFIT_IMPORT_READBACK='
    }
    $nativePreview = & $readGuest 'Preview'
    if ($nativePreview.status -cnotin @(($statusPrefix + 'ReadbackPreview'),'NoChange') -or $nativePreview.engineWrites -ne 0) { throw 'The exact completed-import readback preview stopped.' }
    $result = [ordered]@{ status = $statusPrefix + 'ReadbackPreview'; operation = $Operation; checkedUtc = [DateTimeOffset]::UtcNow.ToString('o'); parserOnlySourceChangeVerified = $true; bothDcsExact = $true; targetAppProof = $targetAppProof; native = $nativePreview; hostMetadataWrites = 0; engineDirectoryCloudOrPasswordWrites = 0 }
    if ($Mode -ceq 'Preview') { $result | ConvertTo-Json -Depth 9 -Compress; return }
    if ($Mode -ceq 'Apply' -and -not $already) {
        if ([IO.File]::Exists($paths.repair)) { throw 'An existing source-repair intent requires explicit readback instead of replay.' }
        $repair = [ordered]@{ scope = 'ParserOnlySourceRepairAndCompletedAdImportReadback'; operatorApproved = $true; approvalLifetime = 'UntilRevoked'; phase = 'NativeMetadataPending'; originalReceiptPath = [IO.Path]::GetRelativePath($root,$paths.originalreceipt).Replace('\','/'); originalNativeSourcePath = [IO.Path]::GetRelativePath($root,$paths.originalsource).Replace('\','/'); originalHostStatePath = [IO.Path]::GetRelativePath($root,$paths.originalstate).Replace('\','/'); originalHostStateSha256 = $stateHash; originalNativeStateSha256 = $nativePreview.originalPendingStateSha256; originalApprovalSha256 = $originalApprovalHash; repairedApprovalSha256 = $candidateApprovalHash; originalGuestSourceSha256 = $original.syncGuestSha256; repairedGuestSourceSha256 = $candidate.syncGuestSha256; runHistorySha256 = $ExpectedRunHistorySha256; candidateReceipt = $candidate; originalHostState = $state; protectedSourceAndHistoryHashes = $protectedHashes; engineWrites = 0 }
        if ($Operation -ceq 'CloudImport') { $repair.scope = 'CompletedTargetBoundEmptyCloudImportReadbackOnly'; $repair.operation = $Operation; $repair.nativeResult = $ExpectedNativeResult; $repair.targetAppProof = $targetAppProof }
        if ($Operation -ceq 'AdSync') { $repair.scope = 'ParserOnlySourceRepairAndCompletedAdSyncReadback'; $repair.operation = $Operation; $repair.nativeResult = $ExpectedNativeResult }
        if ($Operation -ceq 'CloudSync') { $repair.scope = 'CompletedTargetBoundCloudSyncReadbackOnly'; $repair.operation = $Operation; $repair.nativeResult = $ExpectedNativeResult; $repair.targetAppProof = $targetAppProof }
        if ($CanonicalizeBindings) { $repair.scope = 'CanonicalHostBindingOrderOnly'; $repair.originalHostSourcePath = $OriginalRehearsalHostSourcePath; $repair.oldHostSourceSha256 = $original.hostSourceSha256; $repair.newHostSourceSha256 = $candidate.hostSourceSha256 }
        Save-LeafCanaryHostJournal $repair $paths.repair
        $parameters.ExpectedPendingStateSha256 = $nativePreview.originalPendingStateSha256
        $nativeApplied = & $readGuest 'Apply'
        if ($nativeApplied.status -cne ($statusPrefix + 'ReadbackReconciled') -or $nativeApplied.engineWrites -ne 0) { throw 'The native completed-import metadata reconciliation lacks exact readback; retain pending host intent.' }
        $nativeVerified = & $readGuest 'Verify'
        if ($nativeVerified.status -cne 'NoChange' -or $nativeVerified.metadataWrites -ne 0) { throw 'Native completed-import metadata verification did not converge.' }
        $null = & $check
        if ((Get-LeafCanaryHostHash ([IO.File]::ReadAllText($paths.state))) -cne $stateHash) { throw 'The retained host intent changed before metadata reconciliation.' }
        $state.phase = $completedPhase; $state.pendingOperation = ''; $state.completedOperations = $afterSteps; $state.bindingsSha256 = $bindingHash
        if (-not $CanonicalizeBindings) { $state.operations = @($state.operations) + @(@{ status = 'RehearsalOperationVerified'; operation = $Operation; nativeResult = $ExpectedNativeResult; mutationRequests = 1; nativePhase = 'KnownProgress'; reconciledFromNativeRunHistory = $true; runHistorySha256 = $ExpectedRunHistorySha256; readback = @{ exactRehearsalScope = $true; exclusionsPreserved = $true; staged = $true; schedulerDisabled = $true; idle = $true; connectorSpace = $preview.scope.connectorSpace } }) }
        $state[$recoveryField] = @{ originalHostStateSha256 = $stateHash; originalNativeStateSha256 = $nativePreview.originalPendingStateSha256; originalGuestSourceSha256 = $original.syncGuestSha256; repairedGuestSourceSha256 = $candidate.syncGuestSha256; runHistorySha256 = $ExpectedRunHistorySha256; engineWrites = 0 }
        Save-LeafCanaryHostJournal $state $paths.state
        if ($candidateApprovalHash -cne $originalApprovalHash) { Save-LeafCanaryHostJournal $candidate $paths.approval }
        $expectedWorkingApprovalHash = $candidateApprovalHash
        $null = & $check
        $repair.phase = 'Complete'; $repair.nativeReadback = $nativeVerified; $repair.reconciledHostStateSha256 = (Get-FileHash -LiteralPath $paths.state -Algorithm SHA256).Hash; $repair.workingReceiptSha256 = (Get-FileHash -LiteralPath $paths.approval -Algorithm SHA256).Hash
        Save-LeafCanaryHostJournal $repair $paths.repair
        $result.status = $statusPrefix + 'MetadataReconciled'; $result.native = $nativeVerified; $result.hostMetadataWrites = if ($candidateApprovalHash -cne $originalApprovalHash) { 4 } else { 3 }
    } else {
        if (-not $already -or $nativePreview.status -cne 'NoChange') { throw 'The completed-import metadata/source repair has not converged.' }
        $result.status = 'NoChange'
    }
    $after = [IO.File]::ReadAllText($paths.state) | ConvertFrom-Json -AsHashtable -DateKind String
    if ($after.pendingOperation -or (@($after.completedOperations) -join ',') -cne ($afterSteps -join ',') -or $after.bindingsSha256 -cne $bindingHash) { throw 'The host completed-import reconciliation did not read back exactly.' }
    $null = & $check
    $result | ConvertTo-Json -Depth 9 -Compress
} finally { if ($lock) { $lock.Dispose() } }