#requires -Version 7.6
[CmdletBinding()]
param([switch]$CheckOnly)

function Enter-LeafIntuneExecutorLock {
    param([string]$Path)
    $ErrorActionPreference = 'Stop'
    $fullPath = [IO.Path]::GetFullPath($Path)
    $cursor = $fullPath
    while ($cursor) {
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Executor lock paths must not be redirected.' }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($fullPath))
    try { return [IO.FileStream]::new($fullPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) }
    catch { throw 'Another executor owns this target lock, or the lock cannot be acquired; no write was attempted.' }
}

function Assert-LeafIntuneExecutorApproval {
    param(
        [Collections.IDictionary]$Binding,
        [Collections.IDictionary]$Readiness,
        [string]$PreviewSha256,
        [Collections.IDictionary]$Preview,
        [switch]$Migration110
    )
    $ErrorActionPreference = 'Stop'
    $review = if ($Migration110) { $Readiness.migration110WriteGateReview } else { $Readiness.writeGateReview }
    $approval = $review.objectWriteApproval
    foreach ($key in @('TenantId','SubscriptionId')) {
        $identifier = [guid]::Empty
        if (-not [guid]::TryParse([string]$Binding[$key], [ref]$identifier) -or $identifier -eq [guid]::Empty) { throw 'An explicit valid target binding is required.' }
    }
    if ($Binding.DefinitionSha256 -notmatch '^[a-fA-F0-9]{64}$' -or $Binding.ArtifactSha256 -notmatch '^[a-fA-F0-9]{64}$') { throw 'Explicit definition and artifact fingerprints are required.' }
    if ($review.localNativeWriterImplementationAuthorized -ne $true -or $review.unsignedDetectionApproved -ne $true -or $review.enforceSignatureCheck -ne $false -or $review.definitionSha256 -ine $Binding.DefinitionSha256 -or $review.artifactSha256 -ine $Binding.ArtifactSha256) { throw 'The current definition/artifact lacks the reviewed design decision.' }
    if ($review.freshObjectWriteApprovalGranted -ne $true -or $review.tenantPolicyOrApplicationWritesAuthorized -ne $true -or $Readiness.authorizedWork.tenantPolicyOrApplicationWrites -ne $true -or -not $approval -or $approval.Granted -ne $true) { throw 'A separate explicit unassigned object-write approval is required; local implementation approval is not sufficient.' }
    foreach ($flag in @($review.localNativeWriterImplementationAuthorized, $review.unsignedDetectionApproved, $review.freshObjectWriteApprovalGranted, $review.tenantPolicyOrApplicationWritesAuthorized, $review.readyForApply, $Readiness.authorizedWork.tenantPolicyOrApplicationWrites, $approval.Granted)) {
        if ($flag -isnot [bool] -or -not $flag) { throw 'Execution authorization flags must be explicit JSON true booleans.' }
    }
    if ($review.enforceSignatureCheck -isnot [bool] -or $review.enforceSignatureCheck) { throw 'Only the reviewed explicit unsigned-detection choice is supported.' }
    foreach ($key in @('TenantId','SubscriptionId','DefinitionSha256','ArtifactSha256')) {
        if ([string]::IsNullOrWhiteSpace([string]$Binding[$key]) -or [string]$approval[$key] -ine [string]$Binding[$key]) { throw 'Object-write approval belongs to a different target or package.' }
    }
    $scope = if ($Migration110) { 'UnassignedAppAndPolicyMigration110' } else { 'UnassignedAppAndPolicy' }
    if ($approval.Scope -cne $scope -or $PreviewSha256 -notmatch '^[a-fA-F0-9]{64}$' -or $approval.PreviewSha256 -ine $PreviewSha256) { throw 'Object-write approval does not cover this exact unassigned preview/scope.' }
    if ($Migration110) {
        foreach ($field in @('PreviousJournalSha256','PreviousVerificationSha256')) {
            if ($Binding[$field] -notmatch '^[a-fA-F0-9]{64}$' -or $approval[$field] -ine $Binding[$field]) { throw 'Migration approval must bind the exact previous journal and verification bytes.' }
        }
        if ($Preview.DraftOnly -ne $true -or $Preview.PackageVersion -cne '1.1.0' -or $Preview.ApplyImplemented -ne $false -or $Preview.TenantApplyAllowed -ne $false) { throw 'Only the reviewed isolated v1.1.0 candidate snapshot may enter migration execution.' }
    }
    $expiry = ConvertTo-LeafIntuneExecutorTime $approval.ExpiresUtc
    if ($expiry -le [DateTimeOffset]::UtcNow -or $expiry -gt [DateTimeOffset]::UtcNow.AddHours(4)) { throw 'Object-write approval must have an explicit current, bounded expiry.' }
    $mode = if ($Migration110) { 'ReadOnlyDraftPreview' } else { 'ReadOnlyUnassignedPreview' }
    if ($Preview.Mode -cne $mode -or $Preview.TargetVerified -ne $true -or $Preview.PackageProvenanceVerified -ne $true -or $Preview.DefinitionHash -ine $Binding.DefinitionSha256 -or $Preview.PackageArtifactSha256 -ine $Binding.ArtifactSha256 -or $Preview.TenantChangesPerformed -ne $false -or $Preview.AssignmentsChanged -ne $false) { throw 'The approved preview does not prove the expected read-only target/package boundary.' }
    if ($Preview.TargetBinding.TenantId -ine $Binding.TenantId -or $Preview.TargetBinding.SubscriptionId -ine $Binding.SubscriptionId) { throw 'The preview belongs to a different private target.' }
    $time = ConvertTo-LeafIntuneExecutorTime $Preview.TimeUtc
    if ($time -lt [DateTimeOffset]::UtcNow.AddMinutes(-15) -or $time -gt [DateTimeOffset]::UtcNow.AddMinutes(1)) { throw 'The approved preview must be no more than fifteen minutes old.' }
}

function ConvertTo-LeafIntuneExecutorTime {
    param($Value)
    if ($Value -is [DateTimeOffset]) { return $Value }
    if ($Value -is [DateTime] -and $Value.Kind -eq [DateTimeKind]::Utc) { return [DateTimeOffset]$Value }
    $parsed = [DateTimeOffset]::MinValue
    if ($Value -isnot [string] -or $Value -notmatch '(?:Z|[+-][0-9]{2}:[0-9]{2})$' -or -not [DateTimeOffset]::TryParse($Value, [ref]$parsed)) { throw 'Executor timestamps require an explicit time zone.' }
    return $parsed
}

function Assert-LeafIntuneExecutorSnapshot {
    param([Collections.IDictionary]$Snapshot, [object[]]$Specifications)
    if ($Specifications.Count -ne 2 -or $Snapshot.Objects.Count -ne 2 -or $Snapshot.ObjectPlansBlocked -ne 0 -or $Snapshot.AssignmentsChanged -ne $false -or $Snapshot.TenantChangesPerformed -ne $false) { throw 'Only the reviewed two-object unassigned snapshot is supported.' }
    foreach ($specification in $Specifications) {
        $objects = @($Snapshot.Objects | Where-Object Key -CEQ $specification.Key)
        if ($objects.Count -ne 1) { throw 'The preview has missing or duplicate logical objects.' }
        $object = $objects[0]
        if ($object.ApiPath -cne $specification.Path -or $object.Plan.Key -cne $specification.Key -or $object.Plan.Action -notin @('CreateUnassigned','UpdateOwnedUnassigned','NoOwnedFieldChanges') -or $object.Plan.AssignmentsChanged -ne $false -or $object.ReadStatus.CollectionComplete -ne $true -or $object.ReadStatus.DetailsAndAssignmentsComplete -ne $true -or $object.IntendedAssignments -isnot [array] -or $object.IntendedAssignments.Count) { throw 'Unknown, assigned, blocked or changed object scope cannot be executed.' }
        $expected = [Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $specification.Body -Depth 60 -Compress))
        $proposed = [Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $object.ProposedOwnedFields -Depth 60 -Compress))
        if (-not [Text.Json.Nodes.JsonNode]::DeepEquals($expected, $proposed)) { throw 'Native payload differs from the approved preview.' }
    }
}

function New-LeafIntuneMigrationDesignReview {
    param([Collections.IDictionary]$Binding, [Collections.IDictionary]$Readiness, [object[]]$Specifications, [switch]$OperatorApproved)
    if (-not $OperatorApproved) { throw 'The candidate unsigned-detection design requires explicit operator approval.' }
    foreach ($field in @('TenantId','SubscriptionId')) {
        $identifier = [guid]::Empty
        if (-not [guid]::TryParse([string]$Binding[$field],[ref]$identifier) -or $identifier -eq [guid]::Empty) { throw 'Design approval requires an explicit valid target binding.' }
    }
    foreach ($field in @('DefinitionSha256','ArtifactSha256')) { if ($Binding[$field] -notmatch '^[a-fA-F0-9]{64}$') { throw 'Design approval requires exact candidate definition and artifact fingerprints.' } }
    $app = @($Specifications | Where-Object Key -CEQ 'windows.branding.assets')
    $policy = @($Specifications | Where-Object Key -CEQ 'windows.branding.corporate')
    if ($Specifications.Count -ne 2 -or $app.Count -ne 1 -or $policy.Count -ne 1 -or $app[0].Path -cne '/v1.0/deviceAppManagement/mobileApps' -or $policy[0].Path -cne '/v1.0/deviceManagement/deviceConfigurations') { throw 'Only the two reviewed branding objects may receive this design decision.' }
    $body = $app[0].Body
    if ($body['@odata.type'] -cne '#microsoft.graph.win32LobApp' -or $body.applicableArchitectures -cne 'x64' -or $body.minimumSupportedWindowsRelease -cne 'Windows11_24H2' -or $body.installExperience.runAsAccount -cne 'system' -or $body.rules.Count -ne 1 -or $body.rules[0]['@odata.type'] -cne '#microsoft.graph.win32LobAppPowerShellScriptRule' -or $body.rules[0].ruleType -cne 'detection' -or $body.rules[0].runAs32Bit -isnot [bool] -or $body.rules[0].runAs32Bit -or $body.rules[0].enforceSignatureCheck -isnot [bool] -or $body.rules[0].enforceSignatureCheck) { throw 'The approved design is limited to system-context installation and unsigned 64-bit detection on x64 Windows 11 24H2 or later.' }
    $result = $Readiness | ConvertTo-Json -Depth 60 | ConvertFrom-Json -AsHashtable -Depth 60 -DateKind String
    $existing = $result.migration110WriteGateReview
    if ($existing) {
        if ($existing.definitionSha256 -ine $Binding.DefinitionSha256 -or $existing.artifactSha256 -ine $Binding.ArtifactSha256 -or $existing.localNativeWriterImplementationAuthorized -isnot [bool] -or -not $existing.localNativeWriterImplementationAuthorized -or $existing.unsignedDetectionApproved -isnot [bool] -or -not $existing.unsignedDetectionApproved -or $existing.enforceSignatureCheck -isnot [bool] -or $existing.enforceSignatureCheck) { throw 'An existing different or incomplete migration design review requires separate reconciliation; do not overwrite it.' }
        return $result
    }
    $result.migration110WriteGateReview = @{
        localNativeWriterImplementationAuthorized = $true
        unsignedDetectionApproved = $true
        enforceSignatureCheck = $false
        definitionSha256 = $Binding.DefinitionSha256
        artifactSha256 = $Binding.ArtifactSha256
        designApprovedUtc = [DateTimeOffset]::UtcNow.ToString('o')
        designScope = 'Two-image v1.1.0 branding package, unsigned 64-bit detection and system-context installation; eligible x64 Windows 11 24H2+ Enterprise/Education single-session only.'
        freshObjectWriteApprovalGranted = $false
        tenantPolicyOrApplicationWritesAuthorized = $false
        readyForApply = $false
        assignmentApprovalGranted = $false
        deviceEnrollmentOrProvisioningAuthorized = $false
        objectWriteApproval = @{ Granted = $false; Scope = 'UnassignedAppAndPolicyMigration110' }
    }
    return $result
}

function Close-LeafIntuneMigrationWriteApproval {
    param([Collections.IDictionary]$Binding, [Collections.IDictionary]$Readiness, [Collections.IDictionary]$Verification)
    $review = $Readiness.migration110WriteGateReview
    $approval = $review.objectWriteApproval
    if (-not $approval -or $approval.Scope -cne 'UnassignedAppAndPolicyMigration110' -or $Verification.Mode -cne 'UnassignedNativeMigration110' -or $Verification.ReadbackComplete -ne $true -or $Verification.RepeatedNoChange -ne $true -or $Verification.ObjectMutationRequests -ne 0 -or $Verification.StorageRequests -ne 0 -or $Verification.AssignmentsChanged -ne $false -or $Verification.Results.Count -ne 3 -or @($Verification.Results | Where-Object Action -CNE 'NoChange').Count) { throw 'Receipt closure requires matching complete zero-write NoChange migration evidence.' }
    foreach ($field in @('TenantId','SubscriptionId','DefinitionSha256','ArtifactSha256','PreviousJournalSha256','PreviousVerificationSha256')) {
        if ([string]::IsNullOrWhiteSpace([string]$Binding[$field]) -or $approval[$field] -ine $Binding[$field] -or $Verification.Binding[$field] -ine $Binding[$field]) { throw 'Consumed receipt and completion evidence must match the exact target/candidate/parent binding.' }
    }
    if ($Readiness.writeGateReview.objectWriteApproval.Granted) { throw 'An active v1 receipt must be reviewed separately before closing shared write authority.' }
    $result = $Readiness | ConvertTo-Json -Depth 60 | ConvertFrom-Json -AsHashtable -Depth 60 -DateKind String
    $closedReview = $result.migration110WriteGateReview
    if ($closedReview.objectWriteApproval.Granted -eq $false -and $closedReview.objectWriteApproval.ClosureReason -ceq 'ConsumedAfterVerifiedNoChange' -and $closedReview.freshObjectWriteApprovalGranted -eq $false -and $closedReview.tenantPolicyOrApplicationWritesAuthorized -eq $false -and $closedReview.readyForApply -eq $false -and $result.authorizedWork.tenantPolicyOrApplicationWrites -eq $false) { return $result }
    $closedReview.objectWriteApproval.Granted = $false
    $closedReview.objectWriteApproval.ClosedUtc = [DateTimeOffset]::UtcNow.ToString('o')
    $closedReview.objectWriteApproval.ClosureReason = 'ConsumedAfterVerifiedNoChange'
    $closedReview.freshObjectWriteApprovalGranted = $false
    $closedReview.tenantPolicyOrApplicationWritesAuthorized = $false
    $closedReview.readyForApply = $false
    $result.authorizedWork.tenantPolicyOrApplicationWrites = $false
    return $result
}

function New-LeafIntuneObjectWriteApproval {
    param(
        [Collections.IDictionary]$Binding,
        [Collections.IDictionary]$Readiness,
        [Collections.IDictionary]$Preview,
        [string]$PreviewSha256,
        [object[]]$Specifications,
        [switch]$Migration110,
        [switch]$OperatorApproved
    )
    Assert-LeafIntuneExecutorSnapshot $Preview $Specifications
    if ($Migration110) {
        if (-not $OperatorApproved) { throw 'Migration receipt construction requires separate explicit operator approval of this exact candidate and preview.' }
        foreach ($object in $Preview.Objects) {
            $identifier = [guid]::Empty
            if ($object.Plan.Action -notin @('UpdateOwnedUnassigned','NoOwnedFieldChanges') -or -not [guid]::TryParse([string]$object.Plan.MatchedId,[ref]$identifier) -or $identifier -eq [guid]::Empty) { throw 'A migration receipt permits only the two retained unassigned object updates or verified unchanged objects, never creates.' }
        }
    } elseif (@($Preview.Objects | Where-Object { $_.Plan.Action -notin @('CreateUnassigned','NoOwnedFieldChanges') }).Count) { throw 'This approval covers unassigned creates and verified unchanged objects, not new update scope.' }
    $result = $Readiness | ConvertTo-Json -Depth 60 | ConvertFrom-Json -AsHashtable -Depth 60 -DateKind String
    $review = if ($Migration110) { $result.migration110WriteGateReview } else { $result.writeGateReview }
    if (-not $review -or $review.unsignedDetectionApproved -ne $true) { throw 'The existing exact-draft design decision is required.' }
    $review.freshObjectWriteApprovalGranted = $true
    $review.tenantPolicyOrApplicationWritesAuthorized = $true
    $review.readyForApply = $true
    $review.approvalScope = if ($Migration110) { 'Explicitly approved updates of the two retained unassigned objects and replacement app-content upload/commit/publication only; no creates, assignments, enrollment or device actions.' } else { 'Explicitly approved unassigned app/policy creation and app-content upload/commit/publication only; no assignments, enrollment or device actions.' }
    $result.authorizedWork.tenantPolicyOrApplicationWrites = $true
    $review.objectWriteApproval = @{
        Granted = $true
        Scope = if ($Migration110) { 'UnassignedAppAndPolicyMigration110' } else { 'UnassignedAppAndPolicy' }
        TenantId = $Binding.TenantId
        SubscriptionId = $Binding.SubscriptionId
        DefinitionSha256 = $Binding.DefinitionSha256
        ArtifactSha256 = $Binding.ArtifactSha256
        PreviewSha256 = $PreviewSha256
        GrantedUtc = [DateTimeOffset]::UtcNow.ToString('o')
        ExpiresUtc = [DateTimeOffset]::UtcNow.AddHours(1).ToString('o')
        ApprovalSource = if ($Migration110) { 'Separate explicit operator approval of the exact unassigned migration candidate, parent evidence and preview.' } else { 'Explicit operator approval of the two unassigned creates and app-content upload/publication.' }
    }
    if ($Migration110) {
        $review.objectWriteApproval.PreviousJournalSha256 = $Binding.PreviousJournalSha256
        $review.objectWriteApproval.PreviousVerificationSha256 = $Binding.PreviousVerificationSha256
    }
    Assert-LeafIntuneExecutorApproval $Binding $result $PreviewSha256 $Preview -Migration110:$Migration110
    if ($result.authorizedWork.assignments -or $review.assignmentApprovalGranted -or $review.deviceEnrollmentOrProvisioningAuthorized) { throw 'This receipt must not carry assignment or device authorization.' }
    return $result
}

function Invoke-LeafIntuneGuardedExecutor {
    param(
        [Collections.IDictionary]$Binding,
        [Collections.IDictionary]$Readiness,
        [Collections.IDictionary]$Preview,
        [string]$PreviewSha256,
        [object[]]$Specifications,
        [string]$LockPath,
        [Parameter(Mandatory)][scriptblock]$Refresh,
        [Parameter(Mandatory)][scriptblock]$Revalidate,
        [Parameter(Mandatory)][scriptblock]$Operation,
        [scriptblock]$ReadState,
        [switch]$Migration110
    )
    $ErrorActionPreference = 'Stop'
    Assert-LeafIntuneExecutorApproval $Binding $Readiness $PreviewSha256 $Preview -Migration110:$Migration110
    Assert-LeafIntuneExecutorSnapshot $Preview $Specifications
    if ($Migration110 -and @($Preview.Objects | Where-Object { $_.Plan.Action -eq 'CreateUnassigned' }).Count) { throw 'Migration cannot create replacement app or policy objects.' }
    $lock = Enter-LeafIntuneExecutorLock $LockPath
    try {
        $null = & $Revalidate
        $fresh = & $Refresh
        Assert-LeafIntuneExecutorApproval $Binding $Readiness $PreviewSha256 $fresh -Migration110:$Migration110
        Assert-LeafIntuneExecutorSnapshot $fresh $Specifications
        $state = if ($ReadState) { & $ReadState } else { @{} }
        if ($state -isnot [Collections.IDictionary]) { throw 'An explicit target-bound journal state is required.' }
        foreach ($specification in $Specifications) {
            $before = @($Preview.Objects | Where-Object Key -CEQ $specification.Key)[0]
            $after = @($fresh.Objects | Where-Object Key -CEQ $specification.Key)[0]
            if ($Migration110 -and (-not $state[$specification.Key].ObjectId -or $state[$specification.Key].ObjectId -ine $before.Plan.MatchedId -or $state[$specification.Key].ObjectId -ine $after.Plan.MatchedId)) { throw 'Migration preview identities must match the retained baseline journal objects.' }
            $old = [Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $before -Depth 60 -Compress))
            $current = [Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $after -Depth 60 -Compress))
            if (-not [Text.Json.Nodes.JsonNode]::DeepEquals($old, $current)) {
                $record = $state[$specification.Key]
                $wanted = [Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $specification.Body -Depth 60 -Compress))
                $owned = [Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $after.CurrentOwnedFields -Depth 60 -Compress))
                $known = $record -and $record.Stage -in @('ReadbackRequired','ObjectVerified','UpdatePending') -and $record.ObjectId -and $record.ObjectId -ieq $after.Plan.MatchedId -and $after.Plan.Action -eq 'NoOwnedFieldChanges' -and [Text.Json.Nodes.JsonNode]::DeepEquals($wanted, $owned)
                if (-not $known) { throw 'Live object state changed outside verified journal progress; refresh and review again before writes.' }
            }
        }
        $result = & $Operation
        return $result
    } finally { $lock.Dispose() }
}

if ($CheckOnly) {
    $binding = @{ TenantId = [guid]::NewGuid().ToString(); SubscriptionId = [guid]::NewGuid().ToString(); DefinitionSha256 = 'a' * 64; ArtifactSha256 = 'b' * 64 }
    $hash = 'c' * 64
    $preview = @{ Mode = 'ReadOnlyUnassignedPreview'; TargetVerified = $true; PackageProvenanceVerified = $true; DefinitionHash = $binding.DefinitionSha256; PackageArtifactSha256 = $binding.ArtifactSha256; TenantChangesPerformed = $false; AssignmentsChanged = $false; TimeUtc = [DateTimeOffset]::UtcNow.ToString('o'); TargetBinding = @{ TenantId = $binding.TenantId; SubscriptionId = $binding.SubscriptionId }; ObjectPlansBlocked = 0; Objects = @() }
    $review = @{ localNativeWriterImplementationAuthorized = $true; unsignedDetectionApproved = $true; enforceSignatureCheck = $false; definitionSha256 = $binding.DefinitionSha256; artifactSha256 = $binding.ArtifactSha256; freshObjectWriteApprovalGranted = $false; tenantPolicyOrApplicationWritesAuthorized = $false }
    $readiness = @{ writeGateReview = $review; authorizedWork = @{ tenantPolicyOrApplicationWrites = $false } }
    $rejected = $false
    try { Assert-LeafIntuneExecutorApproval $binding $readiness $hash $preview } catch { $rejected = $true }
    if (-not $rejected) { throw 'Local design/implementation approval must not authorize object writes.' }
    $approval = @{ Granted = $true; Scope = 'UnassignedAppAndPolicy'; TenantId = $binding.TenantId; SubscriptionId = $binding.SubscriptionId; DefinitionSha256 = $binding.DefinitionSha256; ArtifactSha256 = $binding.ArtifactSha256; PreviewSha256 = $hash; ExpiresUtc = [DateTimeOffset]::UtcNow.AddMinutes(30).ToString('o') }
    $review.freshObjectWriteApprovalGranted = $true
    $review.tenantPolicyOrApplicationWritesAuthorized = $true
    $review.readyForApply = $true
    $readiness.authorizedWork.tenantPolicyOrApplicationWrites = $true
    $review.objectWriteApproval = $approval
    Assert-LeafIntuneExecutorApproval $binding $readiness $hash $preview
    foreach ($key in @('TenantId','SubscriptionId','DefinitionSha256','ArtifactSha256','PreviewSha256')) {
        $saved = $approval[$key]
        $approval[$key] = 'different'
        $rejected = $false
        try { Assert-LeafIntuneExecutorApproval $binding $readiness $hash $preview } catch { $rejected = $true }
        $approval[$key] = $saved
        if (-not $rejected) { throw 'A changed approval binding must fail closed.' }
    }
    $fixture = Join-Path ([IO.Path]::GetTempPath()) ('LeafIT-Executor-Test-' + [guid]::NewGuid().ToString())
    $path = Join-Path $fixture 'target.lock'
    $lock = $null
    try {
        $lock = Enter-LeafIntuneExecutorLock $path
        $rejected = $false
        try { $other = Enter-LeafIntuneExecutorLock $path; $other.Dispose() } catch { $rejected = $true }
        if (-not $rejected) { throw 'A second executor must not acquire an already held target lock.' }
        $lock.Dispose()
        $lock = Enter-LeafIntuneExecutorLock $path
        $lock.Dispose()
        $lock = $null
        $specifications = @(
            @{ Key = 'fixture.app'; Path = '/v1.0/deviceAppManagement/mobileApps'; Body = @{ displayName = 'App' } },
            @{ Key = 'fixture.policy'; Path = '/v1.0/deviceManagement/deviceConfigurations'; Body = @{ displayName = 'Policy' } }
        )
        $designSpecifications = @(
            @{ Key = 'windows.branding.assets'; Path = '/v1.0/deviceAppManagement/mobileApps'; Body = @{ '@odata.type' = '#microsoft.graph.win32LobApp'; applicableArchitectures = 'x64'; minimumSupportedWindowsRelease = 'Windows11_24H2'; installExperience = @{ runAsAccount = 'system' }; rules = @(@{ '@odata.type' = '#microsoft.graph.win32LobAppPowerShellScriptRule'; ruleType = 'detection'; runAs32Bit = $false; enforceSignatureCheck = $false }) } },
            @{ Key = 'windows.branding.corporate'; Path = '/v1.0/deviceManagement/deviceConfigurations'; Body = @{} }
        )
        $designOnlyInput = @{ writeGateReview = @{ objectWriteApproval = @{ Granted = $false } }; authorizedWork = @{ tenantPolicyOrApplicationWrites = $false; assignments = $false } }
        $designOnlyBefore = $designOnlyInput | ConvertTo-Json -Depth 30 -Compress
        $designOnly = New-LeafIntuneMigrationDesignReview $binding $designOnlyInput $designSpecifications -OperatorApproved
        $designAgain = New-LeafIntuneMigrationDesignReview $binding $designOnly $designSpecifications -OperatorApproved
        if (($designOnlyInput | ConvertTo-Json -Depth 30 -Compress) -cne $designOnlyBefore -or $designOnly.authorizedWork.tenantPolicyOrApplicationWrites -or $designOnly.authorizedWork.assignments -or $designOnly.writeGateReview.objectWriteApproval.Granted -or $designOnly.migration110WriteGateReview.objectWriteApproval.Granted -or $designOnly.migration110WriteGateReview.readyForApply -or $designOnly.migration110WriteGateReview.assignmentApprovalGranted -or ($designAgain | ConvertTo-Json -Depth 30 -Compress) -cne ($designOnly | ConvertTo-Json -Depth 30 -Compress)) { throw 'Design approval must be repeatable without modifying caller state, v1 approval, tenant-write or assignment authority.' }
        $rejected = $false
        try { $null = New-LeafIntuneMigrationDesignReview $binding $designOnlyInput $designSpecifications } catch { $rejected = $true }
        if (-not $rejected) { throw 'Design recording requires its own explicit approval.' }
        $designSpecifications[0].Body.rules[0].runAs32Bit = $true
        $rejected = $false
        try { $null = New-LeafIntuneMigrationDesignReview $binding $designOnlyInput $designSpecifications -OperatorApproved } catch { $rejected = $true }
        if (-not $rejected) { throw 'A 32-bit detection payload is outside the approved design.' }
        $preview.Objects = @($specifications | ForEach-Object { @{ Key = $_.Key; ApiPath = $_.Path; Plan = @{ Key = $_.Key; Action = 'CreateUnassigned'; AssignmentsChanged = $false }; ReadStatus = @{ CollectionComplete = $true; DetailsAndAssignmentsComplete = $true }; IntendedAssignments = @(); ProposedOwnedFields = $_.Body } })
        $recorded = New-LeafIntuneObjectWriteApproval $binding $readiness $preview $hash $specifications
        if (-not $recorded.writeGateReview.objectWriteApproval.Granted -or $recorded.writeGateReview.objectWriteApproval.PreviewSha256 -cne $hash -or $recorded.authorizedWork.assignments -or $recorded.writeGateReview.assignmentApprovalGranted) { throw 'Recording object-write approval must bind the exact preview without granting assignments.' }
        $candidate = $preview | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -DateKind String
        $candidate.Mode = 'ReadOnlyDraftPreview'
        $candidate.DraftOnly = $true
        $candidate.PackageVersion = '1.1.0'
        $candidate.ApplyImplemented = $false
        $candidate.TenantApplyAllowed = $false
        $migrationBinding = $binding.Clone()
        $migrationBinding.PreviousJournalSha256 = 'd' * 64
        $migrationBinding.PreviousVerificationSha256 = 'e' * 64
        $rejected = $false
        try { Assert-LeafIntuneExecutorApproval $migrationBinding $readiness $hash $candidate -Migration110 } catch { $rejected = $true }
        if (-not $rejected) { throw 'An active-v1 receipt must not authorize draft migration.' }
        $migrationReadiness = $readiness | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -DateKind String
        $migrationReadiness.migration110WriteGateReview = $migrationReadiness.writeGateReview
        $migrationReadiness.migration110WriteGateReview.objectWriteApproval.Scope = 'UnassignedAppAndPolicyMigration110'
        $migrationReadiness.migration110WriteGateReview.objectWriteApproval.PreviousJournalSha256 = $migrationBinding.PreviousJournalSha256
        $migrationReadiness.migration110WriteGateReview.objectWriteApproval.PreviousVerificationSha256 = $migrationBinding.PreviousVerificationSha256
        Assert-LeafIntuneExecutorApproval $migrationBinding $migrationReadiness $hash $candidate -Migration110
        $migrationPreview = $candidate | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -DateKind String
        foreach ($object in $migrationPreview.Objects) { $object.Plan.Action = 'UpdateOwnedUnassigned'; $object.Plan.MatchedId = [guid]::NewGuid().ToString() }
        $migrationDesign = $migrationReadiness | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -DateKind String
        $migrationDesign.migration110WriteGateReview = $migrationDesign.migration110WriteGateReview | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -DateKind String
        $migrationDesign.writeGateReview.objectWriteApproval.Granted = $false
        $migrationDesign.authorizedWork.assignments = $false
        $originalDesign = $migrationDesign | ConvertTo-Json -Depth 30 -Compress
        $migrationReceipt = New-LeafIntuneObjectWriteApproval $migrationBinding $migrationDesign $migrationPreview $hash $specifications -Migration110 -OperatorApproved
        $newApproval = $migrationReceipt.migration110WriteGateReview.objectWriteApproval
        if ($newApproval.Scope -cne 'UnassignedAppAndPolicyMigration110' -or $newApproval.PreviousJournalSha256 -cne $migrationBinding.PreviousJournalSha256 -or $newApproval.PreviousVerificationSha256 -cne $migrationBinding.PreviousVerificationSha256 -or $migrationReceipt.writeGateReview.objectWriteApproval.Granted -or ($migrationDesign | ConvertTo-Json -Depth 30 -Compress) -cne $originalDesign) { throw 'Migration receipt construction must bind both parent hashes, preserve the closed v1 receipt and leave caller readiness unchanged.' }
        $completionProof = @{ Mode = 'UnassignedNativeMigration110'; Binding = $migrationBinding.Clone(); ReadbackComplete = $true; RepeatedNoChange = $true; ObjectMutationRequests = 0; StorageRequests = 0; AssignmentsChanged = $false; Results = @(@{ Action = 'NoChange' },@{ Action = 'NoChange' },@{ Action = 'NoChange' }) }
        $openReceiptBefore = $migrationReceipt | ConvertTo-Json -Depth 30 -Compress
        $closedReceipt = Close-LeafIntuneMigrationWriteApproval $migrationBinding $migrationReceipt $completionProof
        $closedAgain = Close-LeafIntuneMigrationWriteApproval $migrationBinding $closedReceipt $completionProof
        if ($closedReceipt.migration110WriteGateReview.objectWriteApproval.Granted -or $closedReceipt.authorizedWork.tenantPolicyOrApplicationWrites -or $closedReceipt.migration110WriteGateReview.readyForApply -or -not $closedReceipt.migration110WriteGateReview.unsignedDetectionApproved -or ($migrationReceipt | ConvertTo-Json -Depth 30 -Compress) -cne $openReceiptBefore -or ($closedAgain | ConvertTo-Json -Depth 30 -Compress) -cne ($closedReceipt | ConvertTo-Json -Depth 30 -Compress)) { throw 'Consumed receipt closure must preserve caller/design evidence, close only write authority and repeat unchanged.' }
        $completionProof.ObjectMutationRequests = 1
        $rejected = $false
        try { $null = Close-LeafIntuneMigrationWriteApproval $migrationBinding $migrationReceipt $completionProof } catch { $rejected = $true }
        if (-not $rejected) { throw 'Incomplete or nonzero-write completion evidence must not close a receipt as verified.' }
        $rejected = $false
        try { $null = New-LeafIntuneObjectWriteApproval $migrationBinding $migrationDesign $migrationPreview $hash $specifications -Migration110 } catch { $rejected = $true }
        if (-not $rejected) { throw 'Local implementation authorization must not substitute for exact migration write approval.' }
        foreach ($invalid in @('Create','Stale','Assignments','ParentHash')) {
            $badPreview = $migrationPreview | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -DateKind String
            $badDesign = $migrationDesign | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -DateKind String
            $badBinding = $migrationBinding.Clone()
            switch ($invalid) {
                'Create' { $badPreview.Objects[0].Plan.Action = 'CreateUnassigned' }
                'Stale' { $badPreview.TimeUtc = [DateTimeOffset]::UtcNow.AddHours(-1).ToString('o') }
                'Assignments' { $badDesign.authorizedWork.assignments = $true }
                'ParentHash' { $badBinding.PreviousJournalSha256 = 'not-a-fingerprint' }
            }
            $rejected = $false
            try { $null = New-LeafIntuneObjectWriteApproval $badBinding $badDesign $badPreview $hash $specifications -Migration110 -OperatorApproved } catch { $rejected = $true }
            if (-not $rejected) { throw 'Migration receipt construction must reject creates, stale previews, assignment authority and invalid parent fingerprints.' }
        }
        $migrationBinding.PreviousJournalSha256 = 'f' * 64
        $rejected = $false
        try { Assert-LeafIntuneExecutorApproval $migrationBinding $migrationReadiness $hash $candidate -Migration110 } catch { $rejected = $true }
        if (-not $rejected) { throw 'A changed parent journal hash must invalidate migration approval.' }
        $calls = @{ Operations = 0; Validations = 0 }
        $refresh = { return $preview }.GetNewClosure()
        $revalidate = { $calls.Validations++ }.GetNewClosure()
        $operation = {
            $calls.Operations++
            $blocked = $false
            try { $competing = Enter-LeafIntuneExecutorLock $path; $competing.Dispose() } catch { $blocked = $true }
            if (-not $blocked) { throw 'The exclusive lock must stay held while the operation executes.' }
            return @{ LocalOperationVerified = $true }
        }.GetNewClosure()
        $result = Invoke-LeafIntuneGuardedExecutor $binding $readiness $preview $hash $specifications $path $refresh $revalidate $operation
        if (-not $result.LocalOperationVerified -or $calls.Operations -ne 1 -or $calls.Validations -ne 1) { throw 'Validated execution did not remain within the held lock.' }
        $drift = $preview | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -DateKind String
        $drift.Objects[0].ProposedOwnedFields.displayName = 'Changed'
        $rejected = $false
        try { $null = Invoke-LeafIntuneGuardedExecutor $binding $readiness $preview $hash $specifications $path { $drift }.GetNewClosure() $revalidate $operation } catch { $rejected = $true }
        if (-not $rejected -or $calls.Operations -ne 1) { throw 'Fresh drift must stop before any operation.' }
        $progress = $preview | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -DateKind String
        $objectId = [guid]::NewGuid().ToString()
        $progress.Objects[0].Plan.Action = 'NoOwnedFieldChanges'
        $progress.Objects[0].Plan.MatchedId = $objectId
        $progress.Objects[0].CurrentOwnedFields = $specifications[0].Body
        $journal = @{ 'fixture.app' = @{ ObjectId = $objectId; Stage = 'UpdatePending' } }
        $result = Invoke-LeafIntuneGuardedExecutor $binding $readiness $preview $hash $specifications $path { $progress }.GetNewClosure() $revalidate $operation -ReadState { $journal }.GetNewClosure()
        if (-not $result.LocalOperationVerified -or $calls.Operations -ne 2) { throw 'Verified journal progress must permit a converged object to resume safely.' }
        $journal['fixture.app'].ObjectId = [guid]::NewGuid().ToString()
        $rejected = $false
        try { $null = Invoke-LeafIntuneGuardedExecutor $binding $readiness $preview $hash $specifications $path { $progress }.GetNewClosure() $revalidate $operation -ReadState { $journal }.GetNewClosure() } catch { $rejected = $true }
        if (-not $rejected -or $calls.Operations -ne 2) { throw 'An identity mismatch must not be accepted as known journal progress.' }
        $preview.TimeUtc = [DateTimeOffset]::UtcNow.AddHours(-1).ToString('o')
        $rejected = $false
        try { $null = Invoke-LeafIntuneGuardedExecutor $binding $readiness $preview $hash $specifications $path $refresh $revalidate $operation } catch { $rejected = $true }
        if (-not $rejected -or $calls.Operations -ne 2) { throw 'A stale preview must stop before execution.' }
        $preview.TimeUtc = [DateTimeOffset]::UtcNow.ToString('o')
        $approval.ExpiresUtc = [DateTimeOffset]::UtcNow.AddMinutes(-1).ToString('o')
        $rejected = $false
        try { $null = Invoke-LeafIntuneGuardedExecutor $binding $readiness $preview $hash $specifications $path $refresh $revalidate $operation } catch { $rejected = $true }
        if (-not $rejected -or $calls.Operations -ne 2) { throw 'Expired approval must stop before execution.' }
        $approval.ExpiresUtc = [DateTimeOffset]::UtcNow.AddMinutes(30).ToString('o')
        $approval.Granted = 'true'
        $rejected = $false
        try { Assert-LeafIntuneExecutorApproval $binding $readiness $hash $preview } catch { $rejected = $true }
        if (-not $rejected) { throw 'String values must not substitute for approval booleans.' }
        $approval.Granted = $true
        $rejected = $false
        try { $null = Invoke-LeafIntuneGuardedExecutor $binding $readiness $preview $hash $specifications $path $refresh $revalidate { throw 'synthetic operation failure' } } catch { $rejected = $true }
        if (-not $rejected) { throw 'An operation failure must not be reported as success.' }
        $released = Enter-LeafIntuneExecutorLock $path
        $released.Dispose()
    } finally { if ($lock) { $lock.Dispose() }; if (Test-Path -LiteralPath $fixture) { Remove-Item -LiteralPath $fixture -Recurse -Force } }
    [pscustomobject]@{ OfflineExecutorApprovalChecksPassed = $true; LocalApprovalDoesNotPermitWrites = $true; ExactTargetPackagePreviewBindingVerified = $true; ObjectWriteReceiptRecordingVerified = $true; SeparateMigrationScopeAndParentBindingVerified = $true; MigrationReceiptConstructorVerified = $true; ExactMigrationOperatorApprovalRequired = $true; OriginalReadinessAndV1ReceiptPreserved = $true; MigrationDesignOnlyApprovalVerified = $true; DesignRepeatNoChangeWithoutWriteAuthorityVerified = $true; ConsumedMigrationReceiptClosureVerified = $true; ExclusiveLockContentionAndReleaseVerified = $true; FreshPayloadAndStateDriftBlocked = $true; VerifiedJournalProgressResumeTested = $true; StalePreviewBlocked = $true; ExpiredAndNonBooleanApprovalBlocked = $true; OperationRemainsInsideLockVerified = $true; LockReleasedAfterOperationFailureVerified = $true; TenantAccess = $false; TenantChangesPerformed = $false }
}