#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Preview','Apply','Verify','CheckOnly')][string]$Mode = 'Preview',
    [ValidateSet('AdImport','CloudImport','AdSync','CloudSync')][string]$Operation = 'AdImport',
    [ValidateSet('success','completed-no-objects')][string]$ExpectedNativeResult = 'success',
    [string]$ExpectedNativeApplicationIdSha256,
    [ValidateSet('Yes','No')][string]$CanonicalizeBindings = 'No',
    [string]$DefinitionBase64,
    [string]$ExpectedDefinitionSha256,
    [string]$ExpectedComputerSha256,
    [string]$ExpectedDomainSha256,
    [string]$OriginalSourceSha256,
    [string]$RepairedSourceSha256,
    [string]$OriginalApprovalSha256,
    [string]$RepairedApprovalSha256,
    [string]$ExpectedExclusionsSha256,
    [string]$ExpectedConnectorIdsSha256,
    [string]$ExpectedRunHistorySha256,
    [string]$ExpectedPendingStateSha256,
    [string]$ExpectedRecoverySourceSha256,
    [int]$ExpectedAdObjectCount,
    [int]$ExpectedCloudObjectCount,
    [string]$ExpectedStagedIdentityProofSha256
)

$ErrorActionPreference = 'Stop'

function Assert-LeafCompletedAdImport {
    param($Run, [string]$ConnectorId, [string]$ProfileId, [string]$RunHash, [DateTimeOffset]$IntentTime, [string]$ImportOperation = 'AdImport', [string]$ExpectedResult = 'success')
    if ($ImportOperation -cnotin @('AdImport','CloudImport','AdSync','CloudSync') -or ($ImportOperation -cne 'CloudImport' -and $ExpectedResult -cne 'success') -or $ExpectedResult -cnotin @('success','completed-no-objects')) { throw 'Only exact successful import/sync or reviewed cloud empty-import completion is allowed.' }
    $profileName = if ($ImportOperation -cin @('AdSync','CloudSync')) { 'Full Synchronization' } else { 'Full Import' }
    if (-not $Run -or [string]$Run.ConnectorId -ine $ConnectorId -or [string]$Run.RunProfileId -ine $ProfileId -or $Run.IsRunComplete -isnot [bool] -or -not $Run.IsRunComplete -or [string]$Run.Result -cne $ExpectedResult -or [string]$Run.RunProfileName -cne $profileName -or (Get-LeafRehearsalHash ([string]$Run.RunHistoryId)) -cne $RunHash -or $Run.StartDate -isnot [DateTime] -or $Run.EndDate -isnot [DateTime]) { throw 'The exact completed native profile and reviewed result are required.' }
    $start = [DateTimeOffset]$Run.StartDate.ToUniversalTime()
    $end = [DateTimeOffset]$Run.EndDate.ToUniversalTime()
    if ($start -lt $IntentTime -or $end -lt $start) { throw 'The native successful import does not belong to the retained server-side intent.' }
}

if ($Mode -ceq 'CheckOnly') {
    $runId = 'NON_CREDENTIAL_NATIVE_HISTORY'
    $fixture = @{ ConnectorId = 'NON_CREDENTIAL_CONNECTOR'; RunProfileId = 'NON_CREDENTIAL_PROFILE'; IsRunComplete = $true; Result = 'success'; RunProfileName = 'Full Import'; RunHistoryId = $runId; StartDate = [DateTime]::new(2030,1,1,1,0,1,[DateTimeKind]::Utc); EndDate = [DateTime]::new(2030,1,1,1,0,2,[DateTimeKind]::Utc) }
    $intent = [DateTimeOffset]::new(2030,1,1,1,0,0,[TimeSpan]::Zero)
    $hash = Get-LeafRehearsalHash $runId
    Assert-LeafCompletedAdImport $fixture $fixture.ConnectorId $fixture.RunProfileId $hash $intent
    $cloudFixture = $fixture.Clone(); $cloudFixture.Result = 'completed-no-objects'
    Assert-LeafCompletedAdImport $cloudFixture $fixture.ConnectorId $fixture.RunProfileId $hash $intent 'CloudImport' 'completed-no-objects'
    $emptyAdRejected = $false; try { Assert-LeafCompletedAdImport $cloudFixture $fixture.ConnectorId $fixture.RunProfileId $hash $intent 'AdImport' 'completed-no-objects' } catch { $emptyAdRejected = $true }
    if (-not $emptyAdRejected) { throw 'A cloud-only empty completion was accepted for AD import.' }
    $syncFixture = $fixture.Clone(); $syncFixture.RunProfileName = 'Full Synchronization'
    Assert-LeafCompletedAdImport $syncFixture $fixture.ConnectorId $fixture.RunProfileId $hash $intent 'AdSync' 'success'
    Assert-LeafCompletedAdImport $syncFixture $fixture.ConnectorId $fixture.RunProfileId $hash $intent 'CloudSync' 'success'
    foreach ($kind in @('WrongConnector','WrongProfile','Incomplete','Failed','ExportProfile','OtherHistory','OldRun','InvalidEnd')) {
        $invalid = $fixture.Clone()
        switch ($kind) { 'WrongConnector' { $invalid.ConnectorId = 'NON_CREDENTIAL_OTHER' }; 'WrongProfile' { $invalid.RunProfileId = 'NON_CREDENTIAL_OTHER' }; 'Incomplete' { $invalid.IsRunComplete = $false }; 'Failed' { $invalid.Result = 'stopped-server-down' }; 'ExportProfile' { $invalid.RunProfileName = 'Export' }; 'OtherHistory' { $invalid.RunHistoryId = 'NON_CREDENTIAL_OTHER' }; 'OldRun' { $invalid.StartDate = $fixture.StartDate.AddMinutes(-1) }; 'InvalidEnd' { $invalid.EndDate = $fixture.StartDate.AddSeconds(-1) } }
        $rejected = $false; try { Assert-LeafCompletedAdImport $invalid $fixture.ConnectorId $fixture.RunProfileId $hash $intent } catch { $rejected = $true }
        if (-not $rejected) { throw 'An unrelated, old, incomplete or failed import escaped readback refusal.' }
    }
    [pscustomobject]@{ OfflineChecksPassed = $true; ExactSuccessfulImportAndServerSideIntentRequired = $true; DirectoryOrCloudAccess = $false }
    return
}

$nativeLock = $null
try {
    foreach ($hash in @($ExpectedDefinitionSha256,$ExpectedComputerSha256,$ExpectedDomainSha256,$OriginalSourceSha256,$RepairedSourceSha256,$OriginalApprovalSha256,$RepairedApprovalSha256,$ExpectedExclusionsSha256,$ExpectedConnectorIdsSha256,$ExpectedRunHistorySha256,$ExpectedRecoverySourceSha256)) { if ($hash -cnotmatch '^[A-F0-9]{64}$') { throw 'Exact import-recovery source, receipt, native run and target bindings are required.' } }
    if ($ExpectedAdObjectCount -lt 1 -or $ExpectedAdObjectCount -gt 100 -or (Get-LeafRehearsalHash ([IO.File]::ReadAllText($PSCommandPath).Replace("`r`n","`n")) -Exact) -cne $ExpectedRecoverySourceSha256) { throw 'The exact bounded recovery source or AD object count differs.' }
    $definitionText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($DefinitionBase64))
    if ($DefinitionBase64.Length -gt 32768 -or (Get-LeafRehearsalHash $definitionText -Exact) -cne $ExpectedDefinitionSha256) { throw 'The original first-canary definition differs.' }
    $definition = $definitionText | ConvertFrom-Json -ErrorAction Stop
    $system = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if (-not $system.PartOfDomain -or $system.DomainRole -ge 4 -or (Get-LeafRehearsalHash $env:COMPUTERNAME) -cne $ExpectedComputerSha256 -or (Get-LeafRehearsalHash $system.Domain) -cne $ExpectedDomainSha256) { throw 'The exact non-DC target differs.' }
    $root = Get-LeafImportReadbackJournalRoot
    $statePath = Join-Path $root ($ExpectedDefinitionSha256 + '.json')
    if (-not [IO.File]::Exists($statePath) -or ((Get-Item -LiteralPath $statePath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-Item -LiteralPath $statePath -Force).Length -gt 32768) { throw 'The original exact native rehearsal journal is required.' }
    $nativeLock = [IO.File]::Open((Join-Path $root 'rehearsal.lock'),[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $beforeText = [IO.File]::ReadAllText($statePath)
    $beforeHash = Get-LeafRehearsalHash $beforeText -Exact
    $state = $beforeText | ConvertFrom-Json -ErrorAction Stop
    $beforeSteps = if ($Operation -ceq 'AdImport') { @('Scope') } else { @('Scope','AdImport') }
    if ($Operation -ceq 'AdSync') { $beforeSteps = @('Scope','AdImport','CloudImport') }
    if ($Operation -ceq 'CloudSync') { $beforeSteps = @('Scope','AdImport','CloudImport','AdSync') }
    $afterSteps = $beforeSteps + @($Operation)
    $recoveryField = if ($Operation -ceq 'AdImport') { 'importReadbackRecovery' } else { 'cloudImportReadbackRecovery' }
    if ($Operation -ceq 'AdSync') { $recoveryField = 'adSyncReadbackRecovery' }
    if ($Operation -ceq 'CloudSync') { $recoveryField = 'cloudSyncReadbackRecovery' }
    $canonicalize = $CanonicalizeBindings -ceq 'Yes'
    if ($canonicalize) { if ($Operation -cne 'CloudImport') { throw 'Only the exact completed CloudImport state permits ordering-only metadata migration.' }; $beforeSteps = @('Scope','AdImport','CloudImport'); $afterSteps = $beforeSteps; $recoveryField = 'bindingOrderRecovery' }
    $completedPhase = if ($afterSteps.Count -eq 5) { 'Complete' } else { 'KnownProgress' }
    $statusPrefix = 'Completed' + $Operation
    $already = $state.phase -ceq $completedPhase -and -not $state.pendingOperation -and (@($state.completedOperations) -join ',') -ceq ($afterSteps -join ',') -and $state.sourceSha256 -ceq $RepairedSourceSha256 -and $state.approvalSha256 -ceq $RepairedApprovalSha256 -and $state.$recoveryField.recoverySourceSha256 -ceq $ExpectedRecoverySourceSha256
    if (-not $already) {
        if ((@($state.completedOperations) -join ',') -cne ($beforeSteps -join ',') -or $state.sourceSha256 -cne $OriginalSourceSha256 -or $state.approvalSha256 -cne $OriginalApprovalSha256) { throw 'The exact source, approval or completed predecessors differ.' }
        if ($canonicalize) { if ($state.phase -cne 'KnownProgress' -or $state.pendingOperation -or $state.cloudImportReadbackRecovery.runHistorySha256 -cne $ExpectedRunHistorySha256) { throw 'The native completed cloud-import recovery proof differs.' } }
        elseif ($state.phase -cne 'SubmissionPending' -or $state.pendingOperation -cne $Operation) { throw 'Only the exact pending import can be reconciled.' }
    }
    $intentTime = if ($already) { [DateTimeOffset]::Parse([string]$state.$recoveryField.originalIntentUtc) } elseif ($canonicalize) { [DateTimeOffset]::Parse([string]$state.cloudImportReadbackRecovery.originalIntentUtc) } else { [DateTimeOffset](Get-Item -LiteralPath $statePath -Force).LastWriteTimeUtc }
    $null = Import-Module (Join-Path $env:ProgramFiles 'Microsoft Azure AD Sync\Bin\ADSync\ADSync.psd1') -ErrorAction Stop -WarningAction SilentlyContinue
    if ($Operation -cin @('CloudImport','CloudSync')) {
        if ($ExpectedNativeApplicationIdSha256 -cnotmatch '^[A-F0-9]{64}$' -or $OriginalSourceSha256 -cne $RepairedSourceSha256 -or (-not $canonicalize -and $OriginalApprovalSha256 -cne $RepairedApprovalSha256)) { throw 'Cloud recovery requires unchanged native execution source, exact reviewed receipt change and target-verified app digest.' }
        $nativeIdentity = Get-ADSyncEntraConnectorCredential -ErrorAction Stop
        if ([string]$nativeIdentity.ConnectorIdentityType -cne 'Application' -or (Get-LeafRehearsalHash ([string]$nativeIdentity.CertificateCredential.ApplicationId)) -cne $ExpectedNativeApplicationIdSha256) { throw 'The native cloud connector application differs from its target-verified identity.' }
        $nativeIdentity = $null
    }
    $domainDn = (($definition.domainName -split '\.' | ForEach-Object { 'DC=' + $_ }) -join ',')
    $containers = @('OU=' + $definition.computerOuName + ',' + $domainDn; 'OU=' + $definition.userOuName + ',' + $domainDn; 'OU=' + $definition.groupOuName + ',' + $domainDn)
    $read = {
        $scheduler = Get-ADSyncScheduler -ErrorAction Stop
        $connectors = @(Get-ADSyncConnector -ErrorAction Stop)
        $scope = Get-LeafRehearsalScope $connectors $containers
        if (-not $scheduler.StagingModeEnabled -or $scheduler.SyncCycleEnabled -or @(Get-ADSyncConnectorRunStatus -ErrorAction Stop).Count -or -not $scope.exactRehearsalScope -or $scope.nativeExclusionsSha256 -cne $ExpectedExclusionsSha256 -or $scope.connectorIdentifiersSha256 -cne $ExpectedConnectorIdsSha256) { throw 'The exact staged/idle rehearsal scope, connector IDs or exclusions changed.' }
        $ad = @($connectors | Where-Object { [string]$_.ConnectorTypeName -ceq 'AD' })[0]
        $selectedConnector = if ($Operation -cin @('AdImport','AdSync')) { $ad } else { @($connectors | Where-Object { $_.Identifier -ne $ad.Identifier })[0] }
        $profileName = if ($Operation -cin @('AdSync','CloudSync')) { 'Full Synchronization' } else { 'Full Import' }
        $taskType = if ($Operation -cin @('AdSync','CloudSync')) { 'FullSynchronization' } else { 'FullImport' }
        $profiles = @($selectedConnector.RunProfiles | Where-Object { $_.Name -ceq $profileName })
        if ($profiles.Count -ne 1 -or @($profiles[0].RunSteps).Count -ne 1 -or [string]$profiles[0].RunSteps[0].TaskType -cne $taskType) { throw 'The exact actual-step native profile differs.' }
        $runs = @(Get-ADSyncRunProfileResult -ConnectorId $selectedConnector.Identifier -NumberRequested 1 -ErrorAction Stop)
        if ($runs.Count -ne 1) { throw 'The exact native import history is missing or ambiguous.' }
        Assert-LeafCompletedAdImport $runs[0] ([string]$selectedConnector.Identifier) ([string]$profiles[0].Identifier) $ExpectedRunHistorySha256 $intentTime $Operation $ExpectedNativeResult
        $space = Get-LeafRehearsalCsState $connectors $definition
        $adSpace = @($space.connectorSpaces | Where-Object { $_.role -ceq 'AD' })
        $cloudSpace = @($space.connectorSpaces | Where-Object { $_.role -ceq 'Cloud' })
        $pendingCount = if ($Operation -cin @('AdSync','CloudSync')) { 2 } else { 0 }
        if (-not $space.complete -or $space.pendingObjects -ne $pendingCount -or $adSpace.Count -ne 1 -or $adSpace[0].objects -ne $ExpectedAdObjectCount -or $cloudSpace.Count -ne 1 -or $cloudSpace[0].objects -ne $ExpectedCloudObjectCount) { throw 'The complete native data/pending cardinality readback differs.' }
        if ($Operation -cin @('AdSync','CloudSync')) {
            if ($ExpectedCloudObjectCount -ne 2 -or $ExpectedStagedIdentityProofSha256 -cnotmatch '^[A-F0-9]{64}$' -or @($space.pending | Where-Object { $_.role -cne 'Cloud' -or $_.operation -cne 'add' -or $_.identity -cnotin @('CanaryUser','PilotGroup') }).Count -or @($space.pending | Where-Object { $_.identity -ceq 'CanaryUser' }).Count -ne 1 -or @($space.pending | Where-Object { $_.identity -ceq 'PilotGroup' }).Count -ne 1) { throw 'Only the exact reviewed unexported user/group additions may follow AD sync.' }
            $proofRows = @($space.pending | ForEach-Object { $_.role + '|' + $_.identity + '|' + $_.operation + '|' + $_.objectDnSha256 + '|' + $_.deltaSha256 + '|' + $_.identityValueSha256.sourceAnchor + '|' + $_.identityValueSha256.onPremiseSecurityIdentifier } | Sort-Object -CaseSensitive)
            if ((Get-LeafRehearsalHash ($proofRows -join "`n") -Exact) -cne $ExpectedStagedIdentityProofSha256) { throw 'The actual reviewed staged identities, attributes or anchors changed.' }
        }
        return @{ runHistorySha256 = $ExpectedRunHistorySha256; adObjects = $ExpectedAdObjectCount; cloudObjects = $ExpectedCloudObjectCount; pendingObjects = $pendingCount; complete = $true; staged = $true; schedulerDisabled = $true; idle = $true; reviewedStagedIdentityProofSha256 = $ExpectedStagedIdentityProofSha256 }
    }
    $proof = & $read
    $result = @{ status = if ($already) { 'NoChange' } else { $statusPrefix + 'ReadbackPreview' }; operation = $Operation; originalPendingStateSha256 = if ($already) { $state.$recoveryField.originalPendingStateSha256 } else { $beforeHash }; currentStateSha256 = $beforeHash; metadataWrites = 0; engineWrites = 0; readback = $proof }
    if ($Mode -ceq 'Verify' -and -not $already) { throw 'The successful native import has not been reconciled yet.' }
    if ($Mode -ceq 'Apply' -and -not $already) {
        if ($ExpectedPendingStateSha256 -cne $beforeHash) { throw 'The native pending intent changed from the exact repair preview.' }
        $proof = & $read
        if ((Get-LeafRehearsalHash ([IO.File]::ReadAllText($statePath)) -Exact) -cne $beforeHash) { throw 'The native intent changed before readback-only reconciliation.' }
        $historyTag = if ($canonicalize) { 'binding-order' } else { $Operation.ToLowerInvariant() + '-readback' }
        $historyPath = Join-Path $root ($ExpectedDefinitionSha256 + '-' + $historyTag + '-' + $beforeHash + '.json')
        if ([IO.File]::Exists($historyPath)) { throw 'Prior import-recovery history requires explicit readback, not replay.' }
        $recovery = @{ originalPendingStateSha256 = $beforeHash; originalSourceSha256 = $OriginalSourceSha256; originalApprovalSha256 = $OriginalApprovalSha256; originalIntentUtc = $intentTime.ToString('o'); recoverySourceSha256 = $ExpectedRecoverySourceSha256; runHistorySha256 = $ExpectedRunHistorySha256; readback = $proof; engineWrites = 0 }
        Save-LeafCanaryJournal @{ before = $state; recovery = $recovery } $historyPath
        $state.phase = $completedPhase; $state.pendingOperation = ''; $state.completedOperations = $afterSteps; $state.sourceSha256 = $RepairedSourceSha256; $state.approvalSha256 = $RepairedApprovalSha256
        $state | Add-Member -NotePropertyName $recoveryField -NotePropertyValue $recovery
        Save-LeafCanaryJournal $state $statePath
        $after = [IO.File]::ReadAllText($statePath) | ConvertFrom-Json -ErrorAction Stop
        if ($after.pendingOperation -or (@($after.completedOperations) -join ',') -cne ($afterSteps -join ',') -or $after.$recoveryField.runHistorySha256 -cne $ExpectedRunHistorySha256) { throw 'Import metadata reconciliation lacks exact readback; do not replay.' }
        $result.status = $statusPrefix + 'ReadbackReconciled'; $result.metadataWrites = 2; $result.currentStateSha256 = Get-LeafRehearsalHash ([IO.File]::ReadAllText($statePath)) -Exact
    }
    'LEAFIT_IMPORT_READBACK=' + ($result | ConvertTo-Json -Depth 7 -Compress)
} catch {
    'LEAFIT_IMPORT_READBACK=' + (@{ status = 'Stopped'; errorType = $_.Exception.GetType().Name; errorLine = $_.InvocationInfo.ScriptLineNumber; metadataMayHaveChanged = $Mode -ceq 'Apply'; engineWrites = 0; rawErrorNotReturned = $true } | ConvertTo-Json -Compress)
    exit 1
} finally { if ($nativeLock) { $nativeLock.Dispose() } }