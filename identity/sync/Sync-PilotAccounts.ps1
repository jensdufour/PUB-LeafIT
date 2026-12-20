#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Preview','Apply','Verify','CheckOnly')][string]$Mode = 'Preview',
    [ValidateSet('AdImport','AdSync','CloudSync','CloudExport','CloudConfirmImport')][string]$Operation = 'AdImport',
    [string]$DefinitionBase64,
    [string]$ApprovalBase64,
    [string]$ExpectedComputerSha256,
    [string]$ExpectedDomainSha256,
    [string]$ExpectedSourceSha256,
    [string]$ExpectedProposalSha256,
    [ValidateSet('Yes','No')][string]$ReadbackReconciliation = 'No',
    [string]$ExpectedPriorSourceSha256,
    [string]$ExpectedRunHistorySha256
)

$ErrorActionPreference = 'Stop'
$ReconcileReadback = $ReadbackReconciliation -ceq 'Yes'
if ($ReconcileReadback -and $Mode -cne 'Verify') { throw 'Matching reconciliation is completed-profile readback only.' }

function Read-LeafMatchXml {
    param([string]$Text)
    $settings = [Xml.XmlReaderSettings]::new(); $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit; $settings.XmlResolver = $null; $settings.MaxCharactersInDocument = 2097152
    $reader = [Xml.XmlReader]::Create([IO.StringReader]::new($Text),$settings)
    try { $document = [Xml.XmlDocument]::new(); $document.XmlResolver = $null; $document.Load($reader); return ,$document } finally { $reader.Dispose() }
}

function Get-LeafMatchXmlValues {
    param($Document, [string]$Name)
    return @($Document.SelectNodes('//*[local-name()="attr"]') | Where-Object { $_.GetAttribute('name') -ieq $Name } | ForEach-Object { $_.SelectNodes('./*[local-name()="value"]') } | ForEach-Object { $_.InnerText } | Sort-Object -Unique -CaseSensitive)
}

function Assert-LeafExactMatchProposals {
    param([object[]]$Pending, [string[]]$Aliases)
    if (($Aliases | Sort-Object -CaseSensitive) -join ',' -cne 'AndreL,BabakS' -or $Pending.Count -ne 3 -or @($Pending | Where-Object { $_.operation -cne 'add' -or $_.role -cne 'Cloud' }).Count) { throw 'Only two reviewed user additions and the exact pilot group addition may be exported.' }
    foreach ($alias in @('BabakS','AndreL','PilotGroup')) { if (@($Pending | Where-Object { $_.logicalAlias -ceq $alias }).Count -ne 1) { throw 'The exact existing-cloud matching proposal set is incomplete, duplicated or unrelated.' } }
}

function Get-LeafMatchCompletedRunProof {
    param([object[]]$Runs, [string]$ConnectorId, [string]$ProfileId, [string]$IntentServerUtc, [string]$Step)
    if ($Runs.Count -ne 1) { throw 'Exactly one latest native run is required.' }
    $run = $Runs[0]
    if (-not $run.IsRunComplete -or [string]$run.ConnectorId -ine $ConnectorId -or [string]$run.RunProfileId -ine $ProfileId -or $run.StartDate -isnot [DateTime] -or [DateTimeOffset]$run.StartDate.ToUniversalTime() -lt [DateTimeOffset]::Parse($IntentServerUtc) -or [string]$run.Result -cnotin @('success','completed-no-objects') -or ($Step -ceq 'CloudExport' -and [string]$run.Result -cne 'success')) { throw 'The submitted exact connector/profile has no accepted completed history after intent.' }
    return @{ runHistorySha256 = Get-LeafRehearsalHash ([string]$run.RunHistoryId); result = [string]$run.Result; startUtc = $run.StartDate.ToUniversalTime().ToString('o'); endUtc = $run.EndDate.ToUniversalTime().ToString('o') }
}

if ($Mode -ceq 'CheckOnly') {
    $fixture = @(@{role='Cloud';operation='add';logicalAlias='BabakS'},@{role='Cloud';operation='add';logicalAlias='AndreL'},@{role='Cloud';operation='add';logicalAlias='PilotGroup'})
    Assert-LeafExactMatchProposals $fixture @('BabakS','AndreL')
    foreach ($kind in @('Extra','Missing','Delete','OtherUser')) {
        $invalid = @($fixture | ForEach-Object { $_.Clone() })
        switch ($kind) { 'Extra' { $invalid += @{role='Cloud';operation='add';logicalAlias='NON_CREDENTIAL_OTHER'} }; 'Missing' { $invalid = @($invalid[0],$invalid[2]) }; 'Delete' { $invalid[0].operation = 'delete' }; 'OtherUser' { $invalid[1].logicalAlias = 'NON_CREDENTIAL_OTHER' } }
        $rejected = $false; try { Assert-LeafExactMatchProposals $invalid @('BabakS','AndreL') } catch { $rejected = $true }
        if (-not $rejected) { throw 'An unrelated, missing, delete or duplicate-risk export proposal escaped rejection.' }
    }
    $run = @{ IsRunComplete = $true; ConnectorId = 'NON_CREDENTIAL_CONNECTOR'; RunProfileId = 'NON_CREDENTIAL_PROFILE'; RunHistoryId = 'NON_CREDENTIAL_RUN'; Result = 'success'; StartDate = [DateTime]::Parse('2030-01-01T10:00:01Z').ToUniversalTime(); EndDate = [DateTime]::Parse('2030-01-01T10:00:02Z').ToUniversalTime() }
    $null = Get-LeafMatchCompletedRunProof @($run) 'NON_CREDENTIAL_CONNECTOR' 'NON_CREDENTIAL_PROFILE' '2030-01-01T10:00:00Z' 'AdImport'
    foreach ($kind in @('WrongConnector','WrongProfile','Stale','Failed','Incomplete')) {
        $invalid = $run.Clone()
        switch ($kind) { 'WrongConnector' { $invalid.ConnectorId = 'NON_CREDENTIAL_OTHER' }; 'WrongProfile' { $invalid.RunProfileId = 'NON_CREDENTIAL_OTHER' }; 'Stale' { $invalid.StartDate = $invalid.StartDate.AddMinutes(-1) }; 'Failed' { $invalid.Result = 'stopped-server-down' }; 'Incomplete' { $invalid.IsRunComplete = $false } }
        $rejected = $false; try { $null = Get-LeafMatchCompletedRunProof @($invalid) 'NON_CREDENTIAL_CONNECTOR' 'NON_CREDENTIAL_PROFILE' '2030-01-01T10:00:00Z' 'AdImport' } catch { $rejected = $true }
        if (-not $rejected) { throw 'Wrong, stale, failed or incomplete native history escaped refusal.' }
    }
    [pscustomobject]@{ OfflineChecksPassed = $true; ExactTwoExistingUsersAndPilotGroupOnly = $true; DirectoryOrCloudAccess = $false }
    return
}

$lock = $null
try {
    foreach ($hash in @($ExpectedComputerSha256,$ExpectedDomainSha256,$ExpectedSourceSha256)) { if ($hash -cnotmatch '^[A-F0-9]{64}$') { throw 'Exact reviewed matching source/member/domain digests are required.' } }
    if ((Get-LeafRehearsalHash ([IO.File]::ReadAllText($PSCommandPath).Replace("`r`n","`n")) -Exact) -cne $ExpectedSourceSha256 -or -not $DefinitionBase64 -or $DefinitionBase64.Length -gt 65536) { throw 'The exact bounded matching source/definition differs.' }
    $definitionText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($DefinitionBase64))
    $definition = $definitionText | ConvertFrom-Json -ErrorAction Stop
    $definitionHash = Get-LeafRehearsalHash $definitionText -Exact
    if ($definition.schemaVersion -ne 1 -or @($definition.Users).Count -ne 2 -or (@($definition.Users | ForEach-Object { $_.Alias } | Sort-Object -CaseSensitive) -join ',') -cne 'AndreL,BabakS') { throw 'Only the exact two selected persona definitions are permitted.' }
    $system = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if (-not $system.PartOfDomain -or $system.DomainRole -ge 4 -or (Get-LeafRehearsalHash $env:COMPUTERNAME) -cne $ExpectedComputerSha256 -or (Get-LeafRehearsalHash $system.Domain) -cne $ExpectedDomainSha256) { throw 'The exact existing non-DC matching member differs.' }
    $null = Import-Module (Join-Path $env:ProgramFiles 'Microsoft Azure AD Sync\Bin\ADSync\ADSync.psd1') -ErrorAction Stop -WarningAction SilentlyContinue
    $first = $definition.Users[0].NativeDefinition
    $domainDn = (($first.domainName -split '\.' | ForEach-Object { 'DC=' + $_ }) -join ',')
    $containers = @('OU=' + $first.computerOuName + ',' + $domainDn; 'OU=' + $first.userOuName + ',' + $domainDn; 'OU=' + $first.groupOuName + ',' + $domainDn)
    $check = {
        $scheduler = Get-ADSyncScheduler -ErrorAction Stop
        $connectors = @(Get-ADSyncConnector -ErrorAction Stop)
        $scope = Get-LeafRehearsalScope $connectors $containers
        if (-not $scheduler.StagingModeEnabled -or $scheduler.SyncCycleEnabled -or @(Get-ADSyncConnectorRunStatus -ErrorAction Stop).Count -or -not $scope.exactRehearsalScope -or $scope.nativeExclusionsSha256 -cne $definition.ExclusionsSha256 -or $scope.connectorIdentifiersSha256 -cne $definition.ConnectorIdsSha256) { throw 'The exact staged/disabled/idle reviewed connector scope or exclusions changed.' }
        $identity = Get-ADSyncEntraConnectorCredential -ErrorAction Stop
        if ([string]$identity.ConnectorIdentityType -cne 'Application' -or (Get-LeafRehearsalHash ([string]$identity.CertificateCredential.ApplicationId)) -cne $definition.NativeApplicationIdSha256) { throw 'The target-verified native cloud application identity changed.' }
        $identity = $null
        return $connectors
    }
    $connectors = @(& $check)
    $ad = @($connectors | Where-Object { [string]$_.ConnectorTypeName -ceq 'AD' })[0]
    $cloud = @($connectors | Where-Object { $_.Identifier -ne $ad.Identifier })[0]
    $getObjects = {
        param($Connector)
        $all = @(); $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $offset = 0
        do {
            $page = @(Get-ADSyncCSObject -ConnectorIdentifier $Connector.Identifier -StartIndex $offset -MaxResultCount 100 -ErrorAction Stop)
            foreach ($item in $page) { if (-not $seen.Add([string]$item.ObjectId) -or $item.HasSyncError -or $item.HasExportError) { throw 'Connector-space duplicate enumeration or native errors block matching.' }; $all += $item }
            $offset += $page.Count
            if ($offset -gt 1000) { throw 'The scoped connector-space inventory exceeds its reviewed bound.' }
        } while ($page.Count -eq 100)
        return $all
    }
    $getView = {
        param([bool]$RequireBoth = $false)
        $adObjects = @(& $getObjects $ad); $cloudObjects = @(& $getObjects $cloud)
        $nativeUsers = @(); $adAnchors = @{}
        foreach ($pilot in $definition.Users) {
            $matches = @($adObjects | Where-Object { [string]$_.ObjectType -ceq 'user' -and [string]$_.DistinguishedName -ieq ('CN=' + $pilot.Alias + ',' + $pilot.NativeDefinition.user.Path) })
            if ($matches.Count -gt 1 -or ($RequireBoth -and $matches.Count -ne 1)) { throw 'The exact native AD counterpart is absent or ambiguous in connector space.' }
            if (-not $matches.Count) { continue }
            $guid = [guid]::new([byte[]]$matches[0].AnchorValue)
            if ((Get-LeafRehearsalHash $guid.ToString('D')) -cne $pilot.NativeGuidSha256) { throw 'An imported AD user has the wrong native immutable object identity.' }
            $adDocument = Read-LeafMatchXml ([string]$matches[0].SerializedXml)
            $sids = @(Get-LeafMatchXmlValues $adDocument 'objectSid')
            if ($sids.Count -ne 1) { throw 'The exact native AD SID attribute is absent or ambiguous.' }
            $sid = if ($sids[0] -match '^S-1-') { [Security.Principal.SecurityIdentifier]::new($sids[0]) } else { [Security.Principal.SecurityIdentifier]::new([Convert]::FromBase64String($sids[0]),0) }
            if ((Get-LeafRehearsalHash ([string]$sid.Value) -Exact) -cne $pilot.NativeSidExactSha256) { throw 'The imported AD SID differs from the exact preserved on-premises object.' }
            $adAnchors[$pilot.Alias] = @{ sourceAnchorSha256 = Get-LeafRehearsalHash ([Convert]::ToBase64String($guid.ToByteArray())) -Exact; sidSha256 = Get-LeafRehearsalHash ([string]$sid.Value); nativeGuidSha256 = Get-LeafRehearsalHash $guid.ToString('D') }
            $nativeUsers += $pilot.Alias
        }
        $cloudUsers = @(); $userDns = @()
        foreach ($item in @($cloudObjects | Where-Object { [string]$_.ObjectType -ceq 'user' })) {
            $document = Read-LeafMatchXml ([string]$item.SerializedXml)
            $upns = @(Get-LeafMatchXmlValues $document 'userPrincipalName')
            $pilots = @($definition.Users | Where-Object { $_.NativeDefinition.user.UserPrincipalName -iin $upns })
            if ($pilots.Count -ne 1 -or @($upns | Where-Object { $_ -ine $pilots[0].NativeDefinition.user.UserPrincipalName }).Count) { throw 'An unrelated or ambiguous cloud connector user blocks export.' }
            $cloudUsers += @{ item = $item; pilot = $pilots[0] }; $userDns += Get-LeafRehearsalHash ([string]$item.DistinguishedName)
        }
        if ($RequireBoth -and $cloudUsers.Count -ne 2) { throw 'The complete two-user staged cloud set is required.' }
        $pending = @()
        foreach ($entry in $cloudUsers) {
            $pilot = $entry.pilot
            $rows = @(Get-LeafRehearsalPendingDelta ([string]$entry.item.SerializedXml) 'Cloud' 'user' ([string]$entry.item.DistinguishedName) $pilot.NativeDefinition -IdentityAlias $pilot.Alias -ExpectedOwnershipMarker $pilot.OwnershipMarker)
            foreach ($row in $rows) {
                if (-not $adAnchors.ContainsKey($pilot.Alias) -or $row.identityValueSha256.sourceAnchor -cne $adAnchors[$pilot.Alias].sourceAnchorSha256 -or $row.identityValueSha256.onPremisesObjectIdentifier -cne $adAnchors[$pilot.Alias].sourceAnchorSha256 -or $row.identityValueSha256.onPremiseSecurityIdentifier -cne $adAnchors[$pilot.Alias].sidSha256) { throw 'A staged user anchor/SID does not represent the exact intended AD object.' }
                $row.logicalAlias = [string]$pilot.Alias; $pending += $row
            }
        }
        foreach ($item in @($cloudObjects | Where-Object { [string]$_.ObjectType -cne 'user' })) {
            if ([string]$item.ObjectType -cne 'group') { throw 'An unrelated cloud connector object type is outside the exact match scope.' }
            $rows = @(Get-LeafRehearsalPendingDelta ([string]$item.SerializedXml) 'Cloud' 'group' ([string]$item.DistinguishedName) $definition.Users[0].NativeDefinition -ExpectedOwnershipMarker $definition.GroupOwnershipMarker -ExpectedMemberDnSha256 $userDns)
            foreach ($row in $rows) { $row.logicalAlias = 'PilotGroup'; $pending += $row }
        }
        foreach ($item in $adObjects) {
            $rows = @(Get-LeafRehearsalPendingDelta ([string]$item.SerializedXml) 'AD' ([string]$item.ObjectType) ([string]$item.DistinguishedName) $first)
            if ($rows.Count) { throw 'AD export proposals are outside this cloud-match-only operation.' }
        }
        $proofRows = @($pending | ForEach-Object { $_.logicalAlias + '|' + $_.operation + '|' + $_.objectDnSha256 + '|' + $_.deltaSha256 } | Sort-Object -CaseSensitive)
        $safePending = @($pending | ForEach-Object { @{ logicalAlias = $_.logicalAlias; operation = $_.operation; role = $_.role; objectDnSha256 = $_.objectDnSha256; deltaSha256 = $_.deltaSha256 } })
        return @{ nativeUsers = @($nativeUsers | Sort-Object -CaseSensitive); nativeIdentities = $adAnchors; pending = $safePending; proposalSha256 = Get-LeafRehearsalHash ($proofRows -join "`n") -Exact; adObjects = $adObjects.Count; cloudObjects = $cloudObjects.Count; staged = $true; schedulerDisabled = $true; idle = $true }
    }
    $root = Get-LeafMatchJournalRoot -Create:($Mode -ceq 'Apply')
    $statePath = Join-Path $root ($definitionHash + '.json')
    $state = @{ phase = 'Prepared'; pendingOperation = ''; completedOperations = @(); definitionSha256 = $definitionHash; sourceSha256 = $ExpectedSourceSha256; intentServerUtc = '' }
    if ([IO.File]::Exists($statePath)) { $saved = [IO.File]::ReadAllText($statePath) | ConvertFrom-Json -ErrorAction Stop; $priorSource = $ReconcileReadback -and $ExpectedPriorSourceSha256 -cmatch '^[A-F0-9]{64}$' -and $saved.sourceSha256 -ceq $ExpectedPriorSourceSha256; if ($saved.definitionSha256 -cne $definitionHash -or ($saved.sourceSha256 -cne $ExpectedSourceSha256 -and -not $priorSource)) { throw 'The native match journal belongs to another exact source/definition.' }; foreach ($field in @('phase','pendingOperation','completedOperations','intentServerUtc','verifiedRun','reconciledFromSourceSha256')) { if ($null -ne $saved.$field) { $state[$field] = $saved.$field } } }
    if ($Mode -ceq 'Preview') { $view = & $getView $false; 'LEAFIT_ACCOUNT_MATCH=' + (@{ status = 'ExactAccountMatchingPreview'; definitionSha256 = $definitionHash; nativeState = $state.phase; pendingOperation = $state.pendingOperation; view = $view; directoryOrCloudWrites = 0 } | ConvertTo-Json -Depth 8 -Compress); return }
    if (-not $ApprovalBase64) { throw 'The explicit exact existing-account matching receipt is required.' }
    $approval = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($ApprovalBase64)) | ConvertFrom-Json -ErrorAction Stop
    if ($approval.scope -cne 'MatchExistingBabakSAndAndreLCloudAccountsOnly' -or $approval.executionApproved -ne $true -or $approval.approvalLifetime -cne 'UntilRevoked' -or $approval.definitionSha256 -cne $definitionHash -or $approval.guestSourceSha256 -cne $ExpectedSourceSha256 -or $approval.computerSha256 -cne $ExpectedComputerSha256 -or $approval.domainSha256 -cne $ExpectedDomainSha256) { throw 'The existing-cloud matching receipt differs from exact source/target/definition.' }
    $sequence = @('AdImport','AdSync','CloudSync','CloudExport','CloudConfirmImport')
    $profileName = switch ($Operation) { 'AdImport' { 'Full Import' }; 'AdSync' { 'Full Synchronization' }; 'CloudSync' { 'Full Synchronization' }; 'CloudExport' { 'Export' }; 'CloudConfirmImport' { 'Delta Import' } }
    $taskType = $profileName -replace ' ',''
    $selected = if ($Operation -cin @('AdImport','AdSync')) { $ad } else { $cloud }
    $profiles = @($selected.RunProfiles | Where-Object { $_.Name -ceq $profileName })
    if ($profiles.Count -ne 1 -or @($profiles[0].RunSteps).Count -ne 1 -or [string]$profiles[0].RunSteps[0].TaskType -cne $taskType) { throw 'The exact selected native task profile differs; no resume/cycle/AD export is allowed.' }
    if ($Mode -ceq 'Verify' -and $state.pendingOperation -ceq $Operation) {
        $runs = @(Get-ADSyncRunProfileResult -ConnectorId $selected.Identifier -NumberRequested 1 -ErrorAction Stop)
        $proof = Get-LeafMatchCompletedRunProof $runs ([string]$selected.Identifier) ([string]$profiles[0].Identifier) $state.intentServerUtc $Operation
        if ($ReconcileReadback -and ($ExpectedRunHistorySha256 -cnotmatch '^[A-F0-9]{64}$' -or $proof.runHistorySha256 -cne $ExpectedRunHistorySha256)) { throw 'The exact independently inspected completed native run differs.' }
        $view = if ($Operation -ceq 'CloudExport') { @{ awaitingCloudMatchVerificationAndReimport = $true; staged = $true; schedulerDisabled = $true; idle = $true } } else { & $getView ($Operation -cne 'AdImport') }
        if ($ReconcileReadback -and $saved.sourceSha256 -cne $ExpectedSourceSha256) { $archivePath = $statePath + '.before-' + $ExpectedPriorSourceSha256 + '.json'; if ([IO.File]::Exists($archivePath)) { throw 'A prior native source-reconciliation archive already exists; inspect without overwriting.' }; Save-LeafCanaryJournal $saved $archivePath; $state.reconciledFromSourceSha256 = $saved.sourceSha256 }
        $state.verifiedRun = $proof
        $state.pendingOperation = ''; $state.completedOperations = @($state.completedOperations) + @($Operation); $state.phase = if (@($state.completedOperations).Count -eq 5) { 'Complete' } else { 'KnownProgress' }
        Save-LeafCanaryJournal $state $statePath
        'LEAFIT_ACCOUNT_MATCH=' + (@{ status = 'NativeMatchingProfileVerified'; operation = $Operation; nativePhase = $state.phase; completedOperations = @($state.completedOperations); verifiedRun = $proof; view = $view; profileWrites = 0 } | ConvertTo-Json -Depth 8 -Compress)
        return
    }
    if ($state.pendingOperation) { throw 'An uncertain matching profile must not replay.' }
    if ($Operation -cin @($state.completedOperations)) { 'LEAFIT_ACCOUNT_MATCH=' + (@{ status = 'NoChange'; operation = $Operation; nativePhase = $state.phase; completedOperations = @($state.completedOperations); profileWrites = 0 } | ConvertTo-Json -Compress); return }
    if ($Mode -cne 'Apply' -or @($state.completedOperations).Count -ge 5 -or $sequence[@($state.completedOperations).Count] -cne $Operation) { throw 'The exact reviewed matching stage sequence is required.' }
    $clock = [TimeZoneInfo]::ConvertTimeBySystemTimeZoneId([DateTimeOffset]::UtcNow,'Romance Standard Time')
    if ($clock.DayOfWeek -in @([DayOfWeek]::Saturday,[DayOfWeek]::Sunday) -or $clock.Hour -lt 6 -or $clock.TimeOfDay -ge [TimeSpan]::Parse('17:55:00')) { throw 'No matching profile may start outside the unchanged operating window.' }
    if ($Operation -ceq 'CloudExport') { $view = & $getView $true; Assert-LeafExactMatchProposals @($view.pending) @($definition.Users | ForEach-Object { $_.Alias }); if ($ExpectedProposalSha256 -cne $view.proposalSha256) { throw 'The exact reviewed cloud export proposal changed.' } }
    $lock = [IO.File]::Open((Join-Path $root 'matching.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $state.pendingOperation = $Operation; $state.intentServerUtc = [DateTimeOffset]::UtcNow.ToString('o'); $state.phase = 'SubmissionPending'
    Save-LeafCanaryJournal $state $statePath
    $null = Invoke-ADSyncRunProfile -ConnectorIdentifier $selected.Identifier -RunProfileName $profileName -ErrorAction Stop
    'LEAFIT_ACCOUNT_MATCH=' + (@{ status = 'NativeMatchingProfileSubmitted'; operation = $Operation; completedOperations = @($state.completedOperations); requiresReadback = $true; profileWrites = 1 } | ConvertTo-Json -Compress)
} catch {
    'LEAFIT_ACCOUNT_MATCH=' + (@{ status = 'Stopped'; errorType = $_.Exception.GetType().Name; errorLine = $_.InvocationInfo.ScriptLineNumber; profileMayHaveRun = $Mode -ceq 'Apply'; rawErrorsOrCredentialValuesReturned = $false } | ConvertTo-Json -Compress)
    exit 1
} finally { if ($lock) { $lock.Dispose() } }