#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Preview','Apply','Verify','CheckOnly')][string]$Mode = 'Preview',
    [string]$ExpectedComputerSha256,
    [string]$ExpectedDomainSha256,
    [string]$ExpectedDefinitionSha256,
    [string]$ExpectedNativeSourceSha256,
    [string]$ExpectedApprovalSha256,
    [string]$ExpectedComputerOuSha256,
    [string]$ExpectedExclusionsSha256,
    [string]$ExpectedConnectorIdsSha256,
    [string]$ExpectedRecoverySourceSha256,
    [string]$ExpectedPendingStateSha256
)

$ErrorActionPreference = 'Stop'

function Get-LeafScopeRecoveryHash {
    param([string]$Text, [switch]$Normalize)
    if ($Normalize) { $Text = $Text.Trim().ToLowerInvariant() }
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-','') }
    finally { $algorithm.Dispose() }
}

function Assert-LeafUnusedScopeIntent {
    param($State, $Readback, [string]$ApprovalHash, [string]$SourceHash)
    if ($State.approvalSha256 -cne $ApprovalHash -or $State.sourceSha256 -cne $SourceHash -or $State.phase -cne 'SubmissionPending' -or $State.pendingOperation -cne 'Scope' -or @($State.completedOperations).Count -ne 0) { throw 'Only the exact unused first Scope intent can be reconciled.' }
    if ($Readback.originalComputerScopeOnly -ne $true -or $Readback.staged -ne $true -or $Readback.schedulerDisabled -ne $true -or $Readback.idle -ne $true -or @($Readback.connectorSpaces).Count -ne 2 -or @($Readback.connectorSpaces | Where-Object { $_.objects -ne 0 -or $_.enumerationComplete -ne $true }).Count) { throw 'Original computer-only scope, staged idle state and both empty connector spaces are required.' }
}

if ($Mode -ceq 'CheckOnly') {
    $binding = Get-LeafScopeRecoveryHash 'NON_CREDENTIAL_RECOVERY_BINDING'
    $stateFixture = @{ approvalSha256 = $binding; sourceSha256 = $binding; phase = 'SubmissionPending'; pendingOperation = 'Scope'; completedOperations = @() }
    $proofFixture = @{ originalComputerScopeOnly = $true; staged = $true; schedulerDisabled = $true; idle = $true; connectorSpaces = @(@{ objects = 0; enumerationComplete = $true },@{ objects = 0; enumerationComplete = $true }) }
    Assert-LeafUnusedScopeIntent $stateFixture $proofFixture $binding $binding
    foreach ($kind in @('WrongApproval','WrongSource','OtherOperation','CompletedOperation','ExpandedScope','NotStaged','CycleEnabled','Busy','ImportedObjects','IncompleteSpace')) {
        $invalidState = $stateFixture.Clone(); $invalidProof = $proofFixture.Clone()
        switch ($kind) {
            'WrongApproval' { $invalidState.approvalSha256 = 'NON_CREDENTIAL_OTHER_BINDING' }
            'WrongSource' { $invalidState.sourceSha256 = 'NON_CREDENTIAL_OTHER_BINDING' }
            'OtherOperation' { $invalidState.pendingOperation = 'AdImport' }
            'CompletedOperation' { $invalidState.completedOperations = @('Scope') }
            'ExpandedScope' { $invalidProof.originalComputerScopeOnly = $false }
            'NotStaged' { $invalidProof.staged = $false }
            'CycleEnabled' { $invalidProof.schedulerDisabled = $false }
            'Busy' { $invalidProof.idle = $false }
            'ImportedObjects' { $invalidProof.connectorSpaces = @(@{ objects = 1; enumerationComplete = $true },@{ objects = 0; enumerationComplete = $true }) }
            'IncompleteSpace' { $invalidProof.connectorSpaces = @(@{ objects = 0; enumerationComplete = $false },@{ objects = 0; enumerationComplete = $true }) }
        }
        $rejected = $false; try { Assert-LeafUnusedScopeIntent $invalidState $invalidProof $binding $binding } catch { $rejected = $true }
        if (-not $rejected) { throw 'A changed, uncertain or nonempty rehearsal state escaped recovery refusal.' }
    }
    [pscustomobject]@{ OfflineChecksPassed = $true; OnlyUnusedScopeIntentAccepted = $true; DirectoryOrCloudAccess = $false }
    return
}

$nativeLock = $null
try {
    foreach ($hash in @($ExpectedComputerSha256,$ExpectedDomainSha256,$ExpectedDefinitionSha256,$ExpectedNativeSourceSha256,$ExpectedApprovalSha256,$ExpectedComputerOuSha256,$ExpectedExclusionsSha256,$ExpectedConnectorIdsSha256,$ExpectedRecoverySourceSha256)) { if ($hash -cnotmatch '^[A-F0-9]{64}$') { throw 'Exact recovery target, original source, receipt, connector and exclusion hashes are required.' } }
    if ((Get-LeafScopeRecoveryHash ([IO.File]::ReadAllText($PSCommandPath).Replace("`r`n","`n"))) -cne $ExpectedRecoverySourceSha256) { throw 'The exact recovery source differs.' }
    $system = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if (-not $system.PartOfDomain -or $system.DomainRole -ge 4 -or (Get-LeafScopeRecoveryHash $env:COMPUTERNAME -Normalize) -cne $ExpectedComputerSha256 -or (Get-LeafScopeRecoveryHash $system.Domain -Normalize) -cne $ExpectedDomainSha256) { throw 'The exact original non-DC member/domain differs.' }
    $journalRoot = Get-LeafScopeRecoveryJournalRoot
    $statePath = Join-Path $journalRoot ($ExpectedDefinitionSha256 + '.json')
    if (-not [IO.File]::Exists($statePath) -or ((Get-Item -LiteralPath $statePath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-Item -LiteralPath $statePath -Force).Length -gt 32768) { throw 'The original owned native rehearsal intent is required.' }
    $nativeLock = [IO.File]::Open((Join-Path $journalRoot 'rehearsal.lock'),[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $beforeText = [IO.File]::ReadAllText($statePath)
    $state = $beforeText | ConvertFrom-Json -ErrorAction Stop
    $beforeHash = Get-LeafScopeRecoveryHash $beforeText
    $null = Import-Module (Join-Path $env:ProgramFiles 'Microsoft Azure AD Sync\Bin\ADSync\ADSync.psd1') -ErrorAction Stop -WarningAction SilentlyContinue
    $read = {
        $scheduler = Get-ADSyncScheduler -ErrorAction Stop
        $connectors = @(Get-ADSyncConnector -ErrorAction Stop)
        $ad = @($connectors | Where-Object { [string]$_.ConnectorTypeName -ceq 'AD' })
        if ($connectors.Count -ne 2 -or $ad.Count -ne 1) { throw 'The original connector set differs.' }
        $partitions = @($ad[0].Partitions | Where-Object { $_.Selected })
        if ($partitions.Count -ne 1) { throw 'The exact original AD partition differs.' }
        $included = @($partitions[0].ConnectorPartitionScope.ContainerInclusionList | Where-Object { $null -ne $_ })
        $excluded = @($partitions[0].ConnectorPartitionScope.ContainerExclusionList | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ } | Sort-Object -CaseSensitive)
        if ((Get-LeafScopeRecoveryHash (ConvertTo-Json -InputObject $excluded -Compress)) -cne $ExpectedExclusionsSha256 -or (Get-LeafScopeRecoveryHash (ConvertTo-Json -InputObject @($connectors | ForEach-Object { [string]$_.Identifier } | Sort-Object -CaseSensitive) -Compress)) -cne $ExpectedConnectorIdsSha256) { throw 'The original connector IDs or native exclusions changed.' }
        $spaces = @(foreach ($connector in $connectors) { $objects = @(Get-ADSyncCSObject -ConnectorIdentifier $connector.Identifier -StartIndex 0 -MaxResultCount 1 -ErrorAction Stop); if ($objects.Count) { throw 'The connector space is not empty; no unused-intent recovery is allowed.' }; @{ objects = 0; enumerationComplete = $true } })
        return @{ originalComputerScopeOnly = $included.Count -eq 1 -and (Get-LeafScopeRecoveryHash ([string]$included[0]) -Normalize) -ceq $ExpectedComputerOuSha256; staged = $scheduler.StagingModeEnabled; schedulerDisabled = $scheduler.SyncCycleEnabled -eq $false; idle = @(Get-ADSyncConnectorRunStatus -ErrorAction Stop).Count -eq 0; connectorSpaces = $spaces }
    }
    $proof = & $read
    if ($state.phase -ceq 'Prepared' -and -not $state.pendingOperation -and @($state.completedOperations).Count -eq 0 -and $state.approvalSha256 -ceq $ExpectedApprovalSha256 -and $state.sourceSha256 -ceq $ExpectedNativeSourceSha256 -and $state.scopeIntentRecovery.recoverySourceSha256 -ceq $ExpectedRecoverySourceSha256) {
        $fixture = @{ approvalSha256 = $state.approvalSha256; sourceSha256 = $state.sourceSha256; phase = 'SubmissionPending'; pendingOperation = 'Scope'; completedOperations = @() }
        Assert-LeafUnusedScopeIntent $fixture $proof $ExpectedApprovalSha256 $ExpectedNativeSourceSha256
        $result = @{ status = 'NoChange'; nativePhase = 'Prepared'; metadataWrites = 0; originalPendingStateSha256 = $state.scopeIntentRecovery.originalPendingStateSha256; currentStateSha256 = $beforeHash; engineWrites = 0 }
    } else {
        Assert-LeafUnusedScopeIntent $state $proof $ExpectedApprovalSha256 $ExpectedNativeSourceSha256
        $result = @{ status = 'UnusedScopeIntentRecoveryPreview'; nativePhase = $state.phase; metadataWrites = 0; originalPendingStateSha256 = $beforeHash; currentStateSha256 = $beforeHash; engineWrites = 0 }
        if ($Mode -ceq 'Verify') { throw 'The native unused Scope intent has not been reconciled.' }
        if ($Mode -ceq 'Apply') {
            if ($ExpectedPendingStateSha256 -cne $beforeHash) { throw 'The pending native intent differs from the exact approved recovery preview.' }
            $freshProof = & $read
            Assert-LeafUnusedScopeIntent $state $freshProof $ExpectedApprovalSha256 $ExpectedNativeSourceSha256
            if ((Get-LeafScopeRecoveryHash ([IO.File]::ReadAllText($statePath))) -cne $beforeHash) { throw 'The native checkpoint changed before metadata reconciliation.' }
            $historyPath = Join-Path $journalRoot ($ExpectedDefinitionSha256 + '-scope-recovery-' + $beforeHash + '.json')
            if ([IO.File]::Exists($historyPath)) { throw 'A prior recovery history requires readback, not replay.' }
            $recovery = [ordered]@{ originalPendingStateSha256 = $beforeHash; recoverySourceSha256 = $ExpectedRecoverySourceSha256; reconciledUtc = [DateTimeOffset]::UtcNow.ToString('o'); originalScopeAndEmptySpacesVerified = $true; engineWrites = 0 }
            Save-LeafCanaryJournal @{ before = $state; recovery = $recovery } $historyPath
            $state.phase = 'Prepared'; $state.pendingOperation = ''
            $state | Add-Member -NotePropertyName 'scopeIntentRecovery' -NotePropertyValue $recovery
            Save-LeafCanaryJournal $state $statePath
            $after = [IO.File]::ReadAllText($statePath) | ConvertFrom-Json -ErrorAction Stop
            if ($after.phase -cne 'Prepared' -or $after.pendingOperation -or @($after.completedOperations).Count -ne 0 -or $after.scopeIntentRecovery.originalPendingStateSha256 -cne $beforeHash) { throw 'Native metadata reconciliation did not read back; do not replay.' }
            $result = @{ status = 'UnusedScopeIntentReconciled'; nativePhase = 'Prepared'; metadataWrites = 2; originalPendingStateSha256 = $beforeHash; currentStateSha256 = Get-LeafScopeRecoveryHash ([IO.File]::ReadAllText($statePath)); engineWrites = 0 }
        }
    }
    'LEAFIT_SCOPE_RECOVERY=' + ($result | ConvertTo-Json -Depth 5 -Compress)
} catch {
    'LEAFIT_SCOPE_RECOVERY=' + (@{ status = 'Stopped'; errorType = $_.Exception.GetType().Name; errorLine = $_.InvocationInfo.ScriptLineNumber; metadataMayHaveChanged = $Mode -ceq 'Apply'; engineWrites = 0; rawErrorNotReturned = $true } | ConvertTo-Json -Compress)
    exit 1
} finally { if ($nativeLock) { $nativeLock.Dispose() } }