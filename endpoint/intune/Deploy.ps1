#requires -Version 7.6
[CmdletBinding()]
param([switch]$CheckOnly, [switch]$Apply, [switch]$RecordApproval, [switch]$ResumePublication, [switch]$Draft, [switch]$Migration110, [switch]$OperatorApproved, [switch]$RecordDesignReview, [switch]$CloseApproval)

$ErrorActionPreference = 'Stop'
if (($RecordDesignReview -or $CloseApproval) -and -not $Migration110) { throw 'Design review and receipt closure require the explicit Migration110 selector.' }
if ($Migration110 -and ($ResumePublication -or $Draft -or (-not $CheckOnly -and -not $Apply -and -not $RecordApproval -and -not $RecordDesignReview -and -not $CloseApproval) -or ($CheckOnly -and ($Apply -or $RecordApproval -or $RecordDesignReview -or $CloseApproval -or $OperatorApproved)) -or ($CloseApproval -and ($Apply -or $RecordApproval -or $RecordDesignReview)) -or ($Apply -and ($RecordApproval -or $RecordDesignReview)) -or ($RecordApproval -and $RecordDesignReview) -or (($Apply -or $RecordApproval -or $RecordDesignReview -or $CloseApproval) -and -not $OperatorApproved))) { throw 'Migration110 permits CheckOnly or one separately OperatorApproved design, receipt, closure or apply mode; draft and publication recovery remain blocked.' }
if ($OperatorApproved -and (-not $Migration110 -or (-not $Apply -and -not $RecordApproval -and -not $RecordDesignReview -and -not $CloseApproval))) { throw 'OperatorApproved is only valid with Migration110 and one design, receipt, closure or apply mode.' }
if ($Draft -and ($Apply -or $RecordApproval -or $ResumePublication)) { throw 'Draft mode is GET-only and cannot record approval, apply, or resume publication.' }
if ($ResumePublication -and -not $Apply) { throw 'Publication reconciliation requires the guarded Apply mode and its existing approval.' }
if (@($CheckOnly.IsPresent, $Apply.IsPresent, $RecordApproval.IsPresent | Where-Object { $_ }).Count -gt 1) { throw 'Offline checks, local approval recording and live apply are separate modes.' }
$applyRequested = $Apply.IsPresent
$recordApprovalRequested = $RecordApproval.IsPresent
$recordDesignRequested = $RecordDesignReview.IsPresent
$closeApprovalRequested = $CloseApproval.IsPresent
$checkOnlyRequested = $CheckOnly.IsPresent
$resumePublicationRequested = $ResumePublication.IsPresent
$migrationAdapterChecksRequested = $Migration110.IsPresent
$operatorApprovalRequested = $OperatorApproved.IsPresent
$draftPreviewRequested = $Draft.IsPresent -or $migrationAdapterChecksRequested
$repo = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
. (Join-Path $repo 'identity/Target.ps1')
. (Join-Path $PSScriptRoot 'Migration.ps1')

function Get-LeafIntuneAppPayload {
    param([Collections.IDictionary]$Definition, [byte[]]$DetectionBytes)
    $package = $Definition.brandPackage
    $artwork = if ($Definition.Contains('assets')) { 'reviewed local desktop and lock-screen artwork' } else { 'reviewed local desktop artwork' }
    return [ordered]@{
        '@odata.type' = '#microsoft.graph.win32LobApp'
        displayName = $package.name
        description = 'LeafIT source key: ' + $package.key + '. Owns the ' + $artwork + ' package and detection only. Unassigned draft; Link, multi-session and personal devices are excluded. Verify eligible devices and artwork delivery before separately assigning personalization.'
        publisher = 'LeafIT'
        fileName = 'BrandAssets.intunewin'
        setupFilePath = 'BrandAssets.cmd'
        installCommandLine = $package.installCommand
        uninstallCommandLine = $package.uninstallCommand
        applicableArchitectures = $package.applicableArchitectures
        minimumSupportedWindowsRelease = $package.minimumSupportedWindowsRelease
        installExperience = @{ runAsAccount = 'system'; deviceRestartBehavior = 'suppress' }
        returnCodes = @(@{ returnCode = 0; type = 'success' }, @{ returnCode = 1; type = 'failed' })
        rules = @(@{
            '@odata.type' = '#microsoft.graph.win32LobAppPowerShellScriptRule'
            ruleType = 'detection'
            enforceSignatureCheck = $false
            runAs32Bit = $false
            operationType = 'notConfigured'
            operator = 'notConfigured'
            scriptContent = [Convert]::ToBase64String($DetectionBytes)
        })
    }
}

function Read-LeafIntunePreviewObjects {
    param($Settings, [string]$Path, [string]$Key, [Collections.IDictionary]$Desired)
    $result = [ordered]@{ CollectionReadComplete = $false; DetailsAndAssignmentsComplete = $true; HttpStatus = 0; Objects = @() }
    try {
        $metadata = @(Get-LeafTargetGraphCollection -Settings $Settings -Path ($Path + '?$select=id,displayName,description&$top=100'))
        $result.CollectionReadComplete = $true
        $result.HttpStatus = 200
        $marker = 'LeafIT source key: ' + $Key + '.'
        $candidates = @($metadata | Where-Object { $_.displayName -eq $Desired.displayName -or ([string]$_.description).Contains($marker) })
        $result.Objects = @($candidates | ForEach-Object { $_ | ConvertTo-Json -Depth 10 | ConvertFrom-Json -AsHashtable })
        if ($candidates.Count -ne 1) { return $result }
        $candidate = $candidates[0]
        if (-not ([string]$candidate.description).Contains($marker)) { return $result }
        $identifier = [uri]::EscapeDataString([string]$candidate.id)
        if ([string]::IsNullOrWhiteSpace($identifier)) { throw 'A matched object has no resolvable identifier.' }
        $current = Invoke-LeafTargetGraph -Settings $Settings -Path ($Path + '/' + $identifier) -Method GET
        $owned = $current | ConvertTo-Json -Depth 60 | ConvertFrom-Json -AsHashtable -Depth 60
        $readOwnedValue = { param($method, $requestPath, $body) Invoke-LeafIntuneNativeGraphTransport $Settings $method $requestPath $body }
        $owned = Resolve-LeafIntuneOwnedWallpaperReadback @{ Key = $Key; Path = $Path; Body = $Desired } $owned $readOwnedValue
        $owned.PreviewDetailsReadComplete = $true
        $owned.PreviewAssignmentsReadComplete = $false
        $owned.PreviewAssignments = @()
        $result.Objects = @($owned)
        $assignments = @(Get-LeafTargetGraphCollection -Settings $Settings -Path ($Path + '/' + $identifier + '/assignments'))
        $owned.PreviewAssignments = @($assignments | ForEach-Object { @{ id = $_.id; intent = $_.intent; target = $_.target } })
        $owned.PreviewAssignmentsReadComplete = $true
    } catch {
        $result.DetailsAndAssignmentsComplete = $false
        $status = [regex]::Match([string]$_.Exception.Message, '\(HTTP (?<status>[0-9]+)')
        $result.HttpStatus = if ($status.Success) { [int]$status.Groups['status'].Value } else { 0 }
    }
    return $result
}

function Get-LeafIntuneDeploymentInputs {
    param([switch]$DraftInput)
    $null = & (Join-Path $PSScriptRoot 'Test.ps1') -Draft:$DraftInput
    $settings = Read-LeafPrivateTarget $repo
    $definitionPath = Join-Path $PSScriptRoot $(if ($DraftInput) { 'branding/drafts/1.1.0/desired.json' } else { 'desired.json' })
    $definition = Get-Content -LiteralPath $definitionPath -Raw | ConvertFrom-Json -AsHashtable
    $buildRoot = Join-Path $repo ('private/endpoint/intune/brand-package/' + $definition.brandPackage.version)
    $assets = if ($DraftInput) { @($definition.assets) } else { @(@{ fileName = 'wallpaper.png'; source = $definition.policies[0].asset.source; sha256 = $definition.policies[0].asset.sha256 }) }
    $paths = @('build.json','output/BrandAssets.intunewin','content/BrandAssets.ps1','content/BrandAssets.cmd') + @($assets | ForEach-Object { 'content/' + $_.fileName })
    foreach ($relative in $paths) {
        $cursor = Join-Path $buildRoot $relative
        while ($cursor) {
            $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
            if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Deployment inputs/evidence must not traverse reparse points.' }
            $cursor = [IO.Path]::GetDirectoryName($cursor)
        }
    }
    $build = Get-Content -LiteralPath (Join-Path $buildRoot 'build.json') -Raw | ConvertFrom-Json -AsHashtable
    if ($DraftInput -and ($definition.tenantApplyAllowed -ne $false -or $build.LocalDraft -ne $true -or $build.TenantApplyAllowed -ne $false)) { throw 'The draft definition/build must explicitly disallow tenant apply.' }
    $artifact = Join-Path $buildRoot 'output/BrandAssets.intunewin'
    if (-not $build.IntuneWinBuilt -or -not $build.IsolatedPackageLifecycleVerified -or -not $build.ContentPrepMicrosoftSignatureVerified -or $build.DefinitionHash -ine (Get-FileHash -LiteralPath $definitionPath -Algorithm SHA256).Hash -or $build.ArtifactSha256 -ine (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash) { throw 'Build evidence is missing, stale or does not match the local package. Rebuild before deployment.' }
    $encoding = [Text.UTF8Encoding]::new($true)
    $scriptText = Get-Content -LiteralPath (Join-Path $repo $definition.brandPackage.entryPoint) -Raw
    $detectionBytes = [byte[]]($encoding.GetPreamble() + $encoding.GetBytes($scriptText))
    $expected = [ordered]@{
        'BrandAssets.ps1' = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($detectionBytes))
        'BrandAssets.cmd' = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'branding/BrandAssets.cmd') -Algorithm SHA256).Hash
    }
    foreach ($asset in $assets) { $expected[$asset.fileName] = $asset.sha256 }
    if ($build.SourceHashes.Count -ne $expected.Count) { throw 'Build evidence has unexpected or missing staged inputs.' }
    foreach ($name in $expected.Keys) {
        if ($build.SourceHashes[$name] -ine $expected[$name] -or $expected[$name] -ine (Get-FileHash -LiteralPath (Join-Path $buildRoot ('content/' + $name)) -Algorithm SHA256).Hash) { throw 'Reviewed source, staged content and build evidence differ. Rebuild before deployment.' }
    }
    $specifications = @(
        @{ Key = $definition.brandPackage.key; Path = '/v1.0/deviceAppManagement/mobileApps'; Body = Get-LeafIntuneAppPayload $definition $detectionBytes },
        @{ Key = $definition.policies[0].key; Path = $definition.policies[0].apiPath; Body = $definition.policies[0].payload }
    )
    return @{ Settings = $settings; Definition = $definition; Build = $build; Artifact = $artifact; Specifications = $specifications }
}

function New-LeafIntuneDeploymentPreview {
    param($Settings, $Build, [object[]]$Specifications, [scriptblock]$ReadObjects, [bool]$DraftSnapshot = $false)
    $objects = @(foreach ($specification in $Specifications) {
        $read = if ($ReadObjects) { & $ReadObjects $Settings $specification } else { Read-LeafIntunePreviewObjects $Settings $specification.Path $specification.Key $specification.Body }
        $plan = Get-LeafIntuneObjectPreview $specification.Key $specification.Body @($read.Objects) $read.CollectionReadComplete
        [ordered]@{
            Key = $specification.Key
            ApiPath = $specification.Path
            Plan = $plan
            ReadStatus = @{ CollectionComplete = $read.CollectionReadComplete; DetailsAndAssignmentsComplete = $read.DetailsAndAssignmentsComplete; HttpStatus = $read.HttpStatus }
            ProposedOwnedFields = $specification.Body
            CurrentOwnedFields = if ($plan.MatchedId -and $read.Objects.Count -eq 1) { ConvertTo-LeafIntuneOwnedValue $specification.Body $read.Objects[0] } else { $null }
            IntendedAssignments = @()
        }
    })
    return [ordered]@{
        TimeUtc = [DateTimeOffset]::UtcNow.ToString('o')
        Mode = if ($DraftSnapshot) { 'ReadOnlyDraftPreview' } else { 'ReadOnlyUnassignedPreview' }
        DraftOnly = $DraftSnapshot
        PackageVersion = $Build.Package.version
        TargetVerified = $true
        TargetBinding = @{ TenantId = $Settings.TARGET_TENANT_ID; SubscriptionId = $Settings.TARGET_SUBSCRIPTION_ID }
        DefinitionHash = $Build.DefinitionHash
        PackageArtifactSha256 = $Build.ArtifactSha256
        PackageProvenanceVerified = $true
        Objects = $objects
        ObjectPlansBlocked = @($objects | Where-Object { $_.Plan.Action -like 'Blocked*' }).Count
        ReadyForApply = $false
        ApplyImplemented = -not $DraftSnapshot
        TenantApplyAllowed = $false
        WriteGates = @(if ($DraftSnapshot) {
            'The isolated draft is preview-only; active v1 desired state, approval and native journal are unchanged.'
            'Implement and test an explicit changed-artifact/content-version/journal migration before promoting the candidate.'
            'Review both owned image settings, then obtain new exact-draft/package/preview authorization; no prior receipt is reusable.'
        } else {
            'Confirm the exact definition/artifact design review, including unsigned detection and platform limits.',
            'Obtain a separate target/package/preview-bound expiring unassigned object-write approval.',
            'Verify effective write prerequisites and perform a fresh unchanged preview under the exclusive target lock.'
        })
        AssignmentAndDeviceAcceptance = 'DeferredNoDevices'
        DefaultEnrollmentOrPortalChangesPlanned = $false
        AppContentOrSecretsUploaded = $false
        AssignmentsChanged = $false
        TenantChangesPerformed = $false
    }
}

function Get-LeafIntuneMigrationAdapterBinding {
    param([Collections.IDictionary]$Candidate, [Collections.IDictionary]$Baseline, [Collections.IDictionary]$Previous)
    if ($Candidate.Definition.brandPackage.version -cne '1.1.0' -or $Baseline.Definition.brandPackage.version -cne '1.0.0' -or $Candidate.Definition.tenantApplyAllowed -ne $false) { throw 'The adapter requires the isolated v1.1.0 candidate and unchanged v1.0.0 baseline.' }
    foreach ($field in @('TARGET_TENANT_ID','TARGET_SUBSCRIPTION_ID')) {
        if ([string]::IsNullOrWhiteSpace([string]$Candidate.Settings[$field]) -or $Candidate.Settings[$field] -ine $Baseline.Settings[$field]) { throw 'Candidate and baseline inputs must target the same tenant and subscription.' }
    }
    foreach ($document in @($Previous.Journal,$Previous.Verification)) {
        if ($document.Sha256 -notmatch '^[a-fA-F0-9]{64}$' -or $document.Value.Binding.TenantId -ine $Baseline.Settings.TARGET_TENANT_ID -or $document.Value.Binding.DefinitionSha256 -ine $Baseline.Build.DefinitionHash -or $document.Value.Binding.ArtifactSha256 -ine $Baseline.Build.ArtifactSha256) { throw 'Parent documents do not match the current verified baseline provenance.' }
    }
    if ($Previous.Verification.Value.Binding.SubscriptionId -ine $Baseline.Settings.TARGET_SUBSCRIPTION_ID) { throw 'Parent verification belongs to a different subscription.' }
    return @{ TenantId = $Candidate.Settings.TARGET_TENANT_ID; SubscriptionId = $Candidate.Settings.TARGET_SUBSCRIPTION_ID; DefinitionSha256 = $Candidate.Build.DefinitionHash; ArtifactSha256 = $Candidate.Build.ArtifactSha256; PreviousJournalSha256 = $Previous.Journal.Sha256; PreviousVerificationSha256 = $Previous.Verification.Sha256 }
}

function Save-LeafIntuneObjectApproval {
    param([Collections.IDictionary]$Inputs, [switch]$Migration110, [switch]$OperatorApproved)
    if ($Migration110) { return Save-LeafIntuneMigrationApproval $Inputs -OperatorApproved:$OperatorApproved }
    Assert-LeafTargetContext $Inputs.Settings (Get-AzContext)
    $approvalLock = Enter-LeafIntuneExecutorLock (Join-Path $repo ('private/endpoint/intune/native-' + $Inputs.Settings.TARGET_TENANT_ID + '.lock'))
    try {
        $readinessPath = Join-Path $repo 'private/endpoint/intune/readiness.json'
        $previewPath = Join-Path $repo 'private/endpoint/intune/deployment-preview.json'
        $readiness = Read-LeafIntuneExecutionDocument $readinessPath
        $preview = Read-LeafIntuneExecutionDocument $previewPath
        $binding = @{ TenantId = $Inputs.Settings.TARGET_TENANT_ID; SubscriptionId = $Inputs.Settings.TARGET_SUBSCRIPTION_ID; DefinitionSha256 = $Inputs.Build.DefinitionHash; ArtifactSha256 = $Inputs.Build.ArtifactSha256 }
        $updated = New-LeafIntuneObjectWriteApproval $binding $readiness.Value $preview.Value $preview.Sha256 $Inputs.Specifications
        if ((Read-LeafIntuneExecutionDocument $readinessPath).Sha256 -cne $readiness.Sha256 -or (Read-LeafIntuneExecutionDocument $previewPath).Sha256 -cne $preview.Sha256) { throw 'Approval inputs changed before recording; no receipt was written.' }
        [IO.File]::WriteAllText($readinessPath, ($updated | ConvertTo-Json -Depth 60), [Text.UTF8Encoding]::new($false))
        return [pscustomobject]@{ Mode = 'LocalObjectWriteApprovalRecorded'; ExactTargetPackageAndPreviewBound = $true; Scope = 'UnassignedAppAndPolicy'; AssignmentsApproved = $false; TenantChangesPerformed = $false }
    } finally { $approvalLock.Dispose() }
}

function Save-LeafIntuneMigrationApproval {
    param([Collections.IDictionary]$Inputs, [switch]$OperatorApproved, [switch]$DesignReviewOnly, [switch]$CloseConsumedReceipt)
    if ($DesignReviewOnly -and $CloseConsumedReceipt) { throw 'Design review and receipt closure are separate operations.' }
    if (-not $OperatorApproved) { throw 'Recording a migration receipt requires separate exact-operation approval; implementation approval is not enough.' }
    $receiptTarget = $Inputs.Settings
    Assert-LeafTargetContext $receiptTarget (Get-AzContext)
    $receiptPaths = @{
        Readiness = (Join-Path $repo 'private/endpoint/intune/readiness.json')
        Preview = (Join-Path $repo 'private/endpoint/intune/draft-1.1.0-preview.json')
        Journal = (Join-Path $repo 'private/endpoint/intune/native-state.json')
        Verification = (Join-Path $repo 'private/endpoint/intune/native-verification.json')
    }
    if ($DesignReviewOnly) { $receiptPaths = @{ Readiness = $receiptPaths.Readiness } }
    if ($CloseConsumedReceipt) {
        $receiptPaths.Child = Join-Path $repo 'private/endpoint/intune/native-1.1.0-state.json'
        $receiptPaths.Completion = Join-Path $repo 'private/endpoint/intune/native-1.1.0-verification.json'
    }
    $receiptRelative = 'private/endpoint/intune/readiness.json'
    git -C $repo check-ignore --quiet -- $receiptRelative
    if ($LASTEXITCODE -ne 0) { throw 'Approval evidence must remain ignored.' }
    $trackedReceipt = @(git -C $repo ls-files -- $receiptRelative)
    if ($LASTEXITCODE -ne 0 -or $trackedReceipt.Count) { throw 'Approval evidence must remain untracked.' }
    $receiptLock = Enter-LeafIntuneExecutorLock (Join-Path $repo ('private/endpoint/intune/native-' + $receiptTarget.TARGET_TENANT_ID + '.lock'))
    $temporaryReceipt = $null
    try {
        $currentCandidate = Get-LeafIntuneDeploymentInputs -DraftInput
        foreach ($field in @('DefinitionHash','ArtifactSha256')) { if ($currentCandidate.Build[$field] -ine $Inputs.Build[$field]) { throw 'The reviewed candidate changed before receipt recording.' } }
        foreach ($field in @('TARGET_TENANT_ID','TARGET_SUBSCRIPTION_ID')) { if ($currentCandidate.Settings[$field] -ine $receiptTarget[$field]) { throw 'The reviewed target changed before receipt recording.' } }
        $receiptDocuments = @{}
        foreach ($key in $receiptPaths.Keys) { $receiptDocuments[$key] = Read-LeafIntuneExecutionDocument $receiptPaths[$key] }
        if ($DesignReviewOnly) {
            if ($currentCandidate.Definition.brandPackage.version -cne '1.1.0') { throw 'Design recording is limited to the isolated v1.1.0 candidate.' }
            $designBinding = @{ TenantId = $receiptTarget.TARGET_TENANT_ID; SubscriptionId = $receiptTarget.TARGET_SUBSCRIPTION_ID; DefinitionSha256 = $currentCandidate.Build.DefinitionHash; ArtifactSha256 = $currentCandidate.Build.ArtifactSha256 }
            $updatedReceipt = New-LeafIntuneMigrationDesignReview $designBinding $receiptDocuments.Readiness.Value $currentCandidate.Specifications -OperatorApproved
            $unchangedDesign = [Text.Json.Nodes.JsonNode]::DeepEquals([Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $updatedReceipt -Depth 60 -Compress)),[Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $receiptDocuments.Readiness.Value -Depth 60 -Compress)))
            if ($unchangedDesign) { return [pscustomobject]@{ Mode = 'LocalMigrationDesignReviewRecorded'; NoChange = $true; DesignOnly = $true; ReceiptRecorded = $false; TenantChangesPerformed = $false } }
        } elseif ($CloseConsumedReceipt) {
            $receiptBinding = Get-LeafIntuneMigrationAdapterBinding $currentCandidate (Get-LeafIntuneDeploymentInputs) @{ Journal = $receiptDocuments.Journal; Verification = $receiptDocuments.Verification }
            $completedChild = $receiptDocuments.Child.Value
            foreach ($field in @('TenantId','DefinitionSha256','ArtifactSha256')) { if ($completedChild.Binding[$field] -ine $receiptBinding[$field]) { throw 'Published child evidence belongs to a different target or candidate.' } }
            $completedContent = $completedChild.Objects['content:windows.branding.assets']
            if ($completedChild.SchemaVersion -ne 1 -or $completedChild.Objects.Count -ne 3 -or $completedContent.Stage -cne 'Published' -or $completedChild.Previous.JournalSha256 -ine $receiptBinding.PreviousJournalSha256 -or $completedChild.Objects['windows.branding.assets'].ObjectId -ine $receiptDocuments.Journal.Value.Objects['windows.branding.assets'].ObjectId -or $completedChild.Objects['windows.branding.corporate'].ObjectId -ine $receiptDocuments.Journal.Value.Objects['windows.branding.corporate'].ObjectId -or $completedContent.AppId -ine $completedChild.Objects['windows.branding.assets'].ObjectId -or $completedContent.ArtifactSha256 -ine $receiptBinding.ArtifactSha256 -or $receiptDocuments.Readiness.Value.migration110WriteGateReview.objectWriteApproval.PreviewSha256 -ine $receiptDocuments.Preview.Sha256) { throw 'Consumed receipt closure requires the retained published child, parent identities and exact approved preview.' }
            $updatedReceipt = Close-LeafIntuneMigrationWriteApproval $receiptBinding $receiptDocuments.Readiness.Value $receiptDocuments.Completion.Value
            $unchangedClosure = [Text.Json.Nodes.JsonNode]::DeepEquals([Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $updatedReceipt -Depth 60 -Compress)),[Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $receiptDocuments.Readiness.Value -Depth 60 -Compress)))
            if ($unchangedClosure) { return [pscustomobject]@{ Mode = 'LocalMigrationWriteApprovalClosed'; NoChange = $true; WriteAuthorityClosed = $true; TenantChangesPerformed = $false } }
        } else {
            $receiptBinding = Get-LeafIntuneMigrationAdapterBinding $currentCandidate (Get-LeafIntuneDeploymentInputs) @{ Journal = $receiptDocuments.Journal; Verification = $receiptDocuments.Verification }
            $priorJournal = $receiptDocuments.Journal.Value
            $priorVerification = $receiptDocuments.Verification.Value
            if ($priorJournal.SchemaVersion -ne 1 -or $priorJournal.Objects.Count -ne 3 -or $priorJournal.Objects['content:windows.branding.assets'].Stage -cne 'Published' -or $priorVerification.ReadbackComplete -ne $true -or $priorVerification.RepeatedNoChange -ne $true -or $priorVerification.ObjectMutationRequests -ne 0 -or $priorVerification.StorageRequests -ne 0 -or $priorVerification.AssignmentsChanged -ne $false) { throw 'A migration receipt requires the saved complete zero-write published parent baseline.' }
            foreach ($object in $receiptDocuments.Preview.Value.Objects) {
                $priorObject = $priorJournal.Objects[$object.Key]
                if (-not $priorObject -or $priorObject.Stage -cne 'ObjectVerified' -or $object.Plan.MatchedId -ine $priorObject.ObjectId) { throw 'Migration receipt preview IDs must match both retained verified parent objects.' }
            }
            $updatedReceipt = New-LeafIntuneObjectWriteApproval $receiptBinding $receiptDocuments.Readiness.Value $receiptDocuments.Preview.Value $receiptDocuments.Preview.Sha256 $currentCandidate.Specifications -Migration110 -OperatorApproved
        }
        $receiptBytes = [Text.UTF8Encoding]::new($false).GetBytes(($updatedReceipt | ConvertTo-Json -Depth 60))
        if ($receiptBytes.Length -gt 5MB) { throw 'The updated readiness document exceeds its bounded size.' }
        $temporaryReceipt = $receiptPaths.Readiness + '.' + [guid]::NewGuid().ToString() + '.tmp'
        $receiptStream = [IO.FileStream]::new($temporaryReceipt,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough)
        try { $receiptStream.Write($receiptBytes); $receiptStream.Flush($true) } finally { $receiptStream.Dispose() }
        Assert-LeafTargetContext $receiptTarget (Get-AzContext)
        foreach ($key in $receiptPaths.Keys) {
            if ((Read-LeafIntuneExecutionDocument $receiptPaths[$key]).Sha256 -cne $receiptDocuments[$key].Sha256) { throw 'Approval inputs changed before atomic receipt replacement; no receipt was recorded.' }
        }
        [IO.File]::Move($temporaryReceipt,$receiptPaths.Readiness,$true)
        if ($DesignReviewOnly) { return [pscustomobject]@{ Mode = 'LocalMigrationDesignReviewRecorded'; NoChange = $false; DesignOnly = $true; ReceiptRecorded = $false; TenantChangesPerformed = $false } }
        if ($CloseConsumedReceipt) { return [pscustomobject]@{ Mode = 'LocalMigrationWriteApprovalClosed'; NoChange = $false; WriteAuthorityClosed = $true; TenantChangesPerformed = $false } }
        return [pscustomobject]@{ Mode = 'LocalMigrationWriteApprovalRecorded'; Scope = 'UnassignedAppAndPolicyMigration110'; ExactTargetCandidatePreviewAndParentBound = $true; AssignmentsApproved = $false; TenantChangesPerformed = $false }
    } finally {
        if ($temporaryReceipt -and (Test-Path -LiteralPath $temporaryReceipt)) { [IO.File]::Delete($temporaryReceipt) }
        $receiptLock.Dispose()
    }
}

function Invoke-LeafIntuneApprovedDeployment {
    param([Collections.IDictionary]$Inputs, [switch]$Migration110)
    $migrationDeploymentRequested = $Migration110.IsPresent
    $settings = $Inputs.Settings
    $binding = @{ TenantId = $settings.TARGET_TENANT_ID; SubscriptionId = $settings.TARGET_SUBSCRIPTION_ID; DefinitionSha256 = $Inputs.Build.DefinitionHash; ArtifactSha256 = $Inputs.Build.ArtifactSha256 }
    $readinessPath = Join-Path $repo 'private/endpoint/intune/readiness.json'
    $previewPath = Join-Path $repo $(if ($migrationDeploymentRequested) { 'private/endpoint/intune/draft-1.1.0-preview.json' } else { 'private/endpoint/intune/deployment-preview.json' })
    $migrationAdapter = @{ ParentJournalPath = (Join-Path $repo 'private/endpoint/intune/native-state.json'); ParentVerificationPath = (Join-Path $repo 'private/endpoint/intune/native-verification.json') }
    $readPrevious = { @{ Journal = Read-LeafIntuneExecutionDocument $migrationAdapter.ParentJournalPath; Verification = Read-LeafIntuneExecutionDocument $migrationAdapter.ParentVerificationPath } }
    if ($migrationDeploymentRequested) { $binding = Get-LeafIntuneMigrationAdapterBinding $Inputs (Get-LeafIntuneDeploymentInputs) (& $readPrevious) }
    $approved = Read-LeafIntuneExecutionDocument $previewPath
    $readiness = (Read-LeafIntuneExecutionDocument $readinessPath).Value
    Assert-LeafIntuneExecutorApproval $binding $readiness $approved.Sha256 $approved.Value -Migration110:$migrationDeploymentRequested
    Assert-LeafIntuneExecutorSnapshot $approved.Value $Inputs.Specifications
    $assertApproval = {
        $current = Read-LeafIntuneExecutionDocument $readinessPath
        $snapshot = Read-LeafIntuneExecutionDocument $previewPath
        if ($snapshot.Sha256 -cne $approved.Sha256) { throw 'The approved preview file changed; stop before further writes.' }
        Assert-LeafIntuneExecutorApproval $binding $current.Value $approved.Sha256 $approved.Value -Migration110:$migrationDeploymentRequested
        Assert-LeafTargetContext $settings (Get-AzContext)
        if ((Get-MgContext).TenantId -ine $binding.TenantId) { throw 'Graph target changed during execution.' }
    }
    $revalidate = {
        $current = Get-LeafIntuneDeploymentInputs -DraftInput:$migrationDeploymentRequested
        if ($current.Build.DefinitionHash -ine $binding.DefinitionSha256 -or $current.Build.ArtifactSha256 -ine $binding.ArtifactSha256 -or $current.Settings.TARGET_TENANT_ID -ine $binding.TenantId -or $current.Settings.TARGET_SUBSCRIPTION_ID -ine $binding.SubscriptionId) { throw 'Execution inputs changed before acquiring the target lock.' }
        if ($migrationDeploymentRequested) {
            $currentBinding = Get-LeafIntuneMigrationAdapterBinding $current (Get-LeafIntuneDeploymentInputs) (& $readPrevious)
            foreach ($field in $binding.Keys) { if ($currentBinding[$field] -ine $binding[$field]) { throw 'Migration candidate or parent provenance changed before further operations.' } }
        }
        $null = & $assertApproval
    }
    $refresh = { New-LeafIntuneDeploymentPreview $settings $Inputs.Build $Inputs.Specifications -DraftSnapshot $migrationDeploymentRequested }
    $counts = @{ ObjectMutationRequests = 0; StorageRequests = 0 }
    $request = {
        param($method, $path, $body)
        if ($method -ne 'GET') { $null = & $assertApproval; if (-not $migrationDeploymentRequested) { $counts.ObjectMutationRequests++ } }
        if ($method -eq 'GET' -and $path -in @('/v1.0/deviceAppManagement/mobileApps?$select=id,displayName,description','/v1.0/deviceManagement/deviceConfigurations?$select=id,displayName,description')) {
            $items = @(Get-LeafTargetGraphCollection -Settings $settings -Path $path)
            return @{ value = @($items | ForEach-Object { $_ | ConvertTo-Json -Depth 60 | ConvertFrom-Json -AsHashtable -Depth 60 }) }
        }
        Invoke-LeafIntuneNativeGraphTransport $settings $method $path $body
    }
    $send = {
        param($method, $uri, $bytes, $headers)
        $null = & $assertApproval
        if (-not $migrationDeploymentRequested) { $counts.StorageRequests++ }
        Send-LeafIntuneNativeStorageTransport $method $uri $bytes $headers
    }
    $journalPath = Join-Path $repo $(if ($migrationDeploymentRequested) { 'private/endpoint/intune/native-1.1.0-state.json' } else { 'private/endpoint/intune/native-state.json' })
    $readState = { Invoke-LeafIntuneNativeStateFile -Mode Read -Path $journalPath -Binding $binding }
    $saveState = { param($state) Invoke-LeafIntuneNativeStateFile -Mode Write -Path $journalPath -Binding $binding -State $state }
    $verificationRelative = if ($migrationDeploymentRequested) { 'private/endpoint/intune/native-1.1.0-verification.json' } else { 'private/endpoint/intune/native-verification.json' }
    $writeVerification = {
        param($verification)
        $verificationPath = Join-Path $repo $verificationRelative
        $cursor = $verificationPath
        while ($cursor) {
            $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
            if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Private verification evidence cannot be redirected.' }
            $cursor = [IO.Path]::GetDirectoryName($cursor)
        }
        git -C $repo check-ignore --quiet -- $verificationRelative
        if ($LASTEXITCODE -ne 0 -or @(git -C $repo ls-files -- $verificationRelative).Count -or $LASTEXITCODE -ne 0) { throw 'Verification evidence must remain ignored and untracked.' }
        [IO.File]::WriteAllText($verificationPath, ($verification | ConvertTo-Json -Depth 20), [Text.UTF8Encoding]::new($false))
    }
    $operation = {
        $state = Invoke-LeafIntuneNativeStateFile -Mode Read -Path $journalPath -Binding $binding
        $results = [Collections.Generic.List[object]]::new()
        $appId = [guid]::Empty
        foreach ($specification in $Inputs.Specifications) {
            $result = Invoke-LeafIntuneNativeObject $specification $state $request $saveState
            $results.Add([pscustomobject]@{ Key = $specification.Key; Action = $result.Action })
            if ($specification.Key -ceq $Inputs.Definition.brandPackage.key) { $appId = [guid]$result.ObjectId }
        }
        if ($appId -eq [guid]::Empty) { throw 'The reviewed native app was not resolved.' }
        $package = Read-LeafIntuneNativePackage $Inputs.Artifact $binding.ArtifactSha256
        try {
            $content = Invoke-LeafIntuneNativeContent $appId $Inputs.Definition.brandPackage.key $binding.ArtifactSha256 $package $state $request $send $saveState -ReconcileRejectedPublication:$resumePublicationRequested
            $results.Add([pscustomobject]@{ Key = $Inputs.Definition.brandPackage.key; Action = $content.Action })
        } finally {
            $package.Stream.Dispose()
            $package.Archive.Dispose()
            $package.FileEncryptionInfo.Clear()
        }
        $verification = [ordered]@{
            TimeUtc = [DateTimeOffset]::UtcNow.ToString('o')
            Mode = 'UnassignedNativeApply'
            Binding = $binding
            Results = $results.ToArray()
            ObjectMutationRequests = $counts.ObjectMutationRequests
            StorageRequests = $counts.StorageRequests
            ReadbackComplete = @($results | Where-Object { $_.Action -notin @('NoChange','CreatedUnassigned','UpdatedUnassigned','PublishedUnassigned') }).Count -eq 0
            RepeatedNoChange = @($results | Where-Object Action -NE 'NoChange').Count -eq 0 -and $counts.ObjectMutationRequests -eq 0 -and $counts.StorageRequests -eq 0
            AssignmentsChanged = $false
            DeviceAcceptance = 'DeferredNoDevices'
        }
        $null = & $writeVerification $verification
        return [pscustomobject]@{ Mode = $verification.Mode; Results = $verification.Results; ObjectMutationRequests = $verification.ObjectMutationRequests; StorageRequests = $verification.StorageRequests; ReadbackComplete = $verification.ReadbackComplete; RepeatedNoChange = $verification.RepeatedNoChange; AssignmentsChanged = $false; DeviceAcceptance = 'DeferredNoDevices'; Evidence = $verificationRelative }
    }
    $session = $null
    try {
        $session = Connect-LeafTargetGraph $settings
        $lockPath = Join-Path $repo ('private/endpoint/intune/native-' + $binding.TenantId + '.lock')
        if ($migrationDeploymentRequested) {
            $baseline = Get-LeafIntuneDeploymentInputs
            $readMigration = { if (Test-Path -LiteralPath $journalPath) { Invoke-LeafIntuneNativeStateFile -Path $journalPath -Binding $binding -Migration110 } }
            $saveMigration = { param($migration) Invoke-LeafIntuneNativeStateFile -Mode Write -Path $journalPath -Binding $binding -State $migration.Objects -Previous $migration.Previous -Migration110 }
            $readPackage = { Read-LeafIntuneNativePackage $Inputs.Artifact $binding.ArtifactSha256 }
            $result = Invoke-LeafIntuneGuardedMigration $binding $readiness $approved.Value $approved.Sha256 $Inputs.Specifications $baseline.Specifications $lockPath $refresh $revalidate $readPrevious $readMigration $saveMigration $request $send -ReadPackage $readPackage -SaveVerification $writeVerification
            return [pscustomobject]@{ Mode = $result.Mode; Results = $result.Results; ObjectMutationRequests = $result.ObjectMutationRequests; StorageRequests = $result.StorageRequests; ReadbackComplete = $result.ReadbackComplete; RepeatedNoChange = $result.RepeatedNoChange; AssignmentsChanged = $false; DeviceAcceptance = 'DeferredNoDevices'; Evidence = $verificationRelative }
        }
        Invoke-LeafIntuneGuardedExecutor $binding $readiness $approved.Value $approved.Sha256 $Inputs.Specifications $lockPath $refresh $revalidate $operation -ReadState $readState
    } finally { Disconnect-LeafTargetGraph $session }
}

if ($checkOnlyRequested) {
    $null = & (Join-Path $PSScriptRoot 'Test.ps1') -Draft:$draftPreviewRequested
    if ($migrationAdapterChecksRequested) {
        $invalidReceiptModes = @(
            @{ Migration110 = $true },
            @{ Migration110 = $true; RecordApproval = $true },
            @{ Migration110 = $true; Apply = $true },
            @{ Migration110 = $true; RecordApproval = $true; OperatorApproved = $true; Apply = $true },
            @{ Migration110 = $true; ResumePublication = $true },
            @{ Migration110 = $true; RecordApproval = $true; OperatorApproved = $true; ResumePublication = $true },
            @{ Migration110 = $true; CheckOnly = $true; RecordApproval = $true; OperatorApproved = $true },
            @{ Migration110 = $true; CheckOnly = $true; OperatorApproved = $true },
            @{ Migration110 = $true; Draft = $true; RecordApproval = $true; OperatorApproved = $true },
            @{ Migration110 = $true; CheckOnly = $true; Draft = $true },
            @{ RecordApproval = $true; OperatorApproved = $true },
            @{ CheckOnly = $true; OperatorApproved = $true },
            @{ RecordDesignReview = $true },
            @{ Migration110 = $true; RecordDesignReview = $true },
            @{ Migration110 = $true; RecordDesignReview = $true; RecordApproval = $true; OperatorApproved = $true },
            @{ Migration110 = $true; RecordDesignReview = $true; CheckOnly = $true; OperatorApproved = $true },
            @{ Migration110 = $true; RecordDesignReview = $true; Apply = $true; OperatorApproved = $true },
            @{ Migration110 = $true; Apply = $true; OperatorApproved = $true; CheckOnly = $true },
            @{ Migration110 = $true; Apply = $true; OperatorApproved = $true; Draft = $true },
            @{ Migration110 = $true; Apply = $true; OperatorApproved = $true; ResumePublication = $true },
            @{ CloseApproval = $true },
            @{ Migration110 = $true; CloseApproval = $true },
            @{ Migration110 = $true; CloseApproval = $true; Apply = $true; OperatorApproved = $true },
            @{ Migration110 = $true; CloseApproval = $true; RecordApproval = $true; OperatorApproved = $true },
            @{ Migration110 = $true; CloseApproval = $true; CheckOnly = $true; OperatorApproved = $true }
        )
        foreach ($invalidMode in $invalidReceiptModes) {
            $rejected = $false
            try { $null = & $PSCommandPath @invalidMode }
            catch {
                if ($_.Exception.Message -notin @('Migration110 permits CheckOnly or one separately OperatorApproved design, receipt, closure or apply mode; draft and publication recovery remain blocked.','OperatorApproved is only valid with Migration110 and one design, receipt, closure or apply mode.','Design review and receipt closure require the explicit Migration110 selector.')) { throw }
                $rejected = $true
            }
            if (-not $rejected) { throw 'An unsupported receipt CLI combination reached input loading instead of its pre-input guard.' }
        }
        $adapterChecks = & (Join-Path $PSScriptRoot 'Migration.ps1') -CheckOnly
        if (-not $adapterChecks.DeferredPackageReadInsideLockVerified -or -not $adapterChecks.PackageReleasedAfterSuccessAndFailureVerified -or -not $adapterChecks.MigrationVerificationInsideLockVerified -or $adapterChecks.TenantAccess -or $adapterChecks.TenantChangesPerformed) { throw 'The local adapter handoff must validate locked package and verification lifetime without tenant access.' }
        $documentFixture = Join-Path ([IO.Path]::GetTempPath()) ('LeafIT-Executor-Test-' + [guid]::NewGuid().ToString())
        $documentPath = Join-Path $documentFixture 'parent.json'
        try {
            [void][IO.Directory]::CreateDirectory($documentFixture)
            $documentBytes = [Text.Encoding]::UTF8.GetBytes('{ "TimeUtc": "2026-01-01T00:00:00+01:00", "Synthetic": true }')
            [IO.File]::WriteAllBytes($documentPath,$documentBytes)
            $readDocument = Read-LeafIntuneExecutionDocument $documentPath
            $expectedHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($documentBytes)).ToLowerInvariant()
            if ($readDocument.Sha256 -cne $expectedHash -or $readDocument.Value.TimeUtc -isnot [string] -or $readDocument.Value.TimeUtc -cne '2026-01-01T00:00:00+01:00') { throw 'Execution documents must hash their exact original bytes and retain explicit timestamp offsets.' }
            [IO.File]::WriteAllBytes($documentPath,[byte[]]::new(5MB + 1))
            $rejected = $false
            try { $null = Read-LeafIntuneExecutionDocument $documentPath } catch { $rejected = $true }
            if (-not $rejected) { throw 'An oversized parent document must be rejected before parsing.' }
        } finally { if (Test-Path -LiteralPath $documentFixture) { Remove-Item -LiteralPath $documentFixture -Recurse -Force } }
        $fakeSettings = @{ TARGET_TENANT_ID = [guid]::NewGuid().ToString(); TARGET_SUBSCRIPTION_ID = [guid]::NewGuid().ToString() }
        $baselineInput = @{ Settings = $fakeSettings; Definition = @{ brandPackage = @{ version = '1.0.0' } }; Build = @{ DefinitionHash = 'a' * 64; ArtifactSha256 = 'b' * 64 } }
        $candidateInput = @{ Settings = $fakeSettings; Definition = @{ tenantApplyAllowed = $false; brandPackage = @{ version = '1.1.0' } }; Build = @{ DefinitionHash = 'c' * 64; ArtifactSha256 = 'd' * 64 } }
        $parentBinding = @{ TenantId = $fakeSettings.TARGET_TENANT_ID; SubscriptionId = $fakeSettings.TARGET_SUBSCRIPTION_ID; DefinitionSha256 = $baselineInput.Build.DefinitionHash; ArtifactSha256 = $baselineInput.Build.ArtifactSha256 }
        $parentDocuments = @{ Journal = @{ Sha256 = 'e' * 64; Value = @{ Binding = $parentBinding } }; Verification = @{ Sha256 = 'f' * 64; Value = @{ Binding = $parentBinding } } }
        $bound = Get-LeafIntuneMigrationAdapterBinding $candidateInput $baselineInput $parentDocuments
        if ($bound.PreviousJournalSha256 -cne $parentDocuments.Journal.Sha256 -or $bound.PreviousVerificationSha256 -cne $parentDocuments.Verification.Sha256 -or $bound.DefinitionSha256 -cne $candidateInput.Build.DefinitionHash) { throw 'The adapter must bind candidate and both raw parent-document fingerprints.' }
        $parentBinding.SubscriptionId = [guid]::NewGuid().ToString()
        $rejected = $false
        try { $null = Get-LeafIntuneMigrationAdapterBinding $candidateInput $baselineInput $parentDocuments } catch { $rejected = $true }
        if (-not $rejected) { throw 'A parent from a different subscription must stop before authentication.' }
        & {
            $null = . (Join-Path $PSScriptRoot 'Migration.ps1') -CheckOnly
            $adapterFixture = @{ Root = (Join-Path ([IO.Path]::GetTempPath()) ('LeafIT-Native-Test-' + [guid]::NewGuid().ToString())); Store = $store; Request = $executorRequest; StateImplementation = (Get-Command Invoke-LeafIntuneNativeStateFile).ScriptBlock; Connected = 0; Disconnected = 0; ContextChecks = 0; Mutations = 0; Storage = 0; RevokeAfterMetadata = $true; Packages = [Collections.Generic.List[object]]::new() }
            $adapterFixture.DocumentReader = (Get-Command Read-LeafIntuneExecutionDocument).ScriptBlock
            $adapterFixture.LateWriterArmed = $false
            $adapterFixture.LateWriterAttempts = 0
            $adapterFixture.LateWriterBlocked = 0
            $repo = $adapterFixture.Root
            $adapterFixture.Settings = @{ TARGET_TENANT_ID = $tenant; TARGET_SUBSCRIPTION_ID = $executorBinding.SubscriptionId }
            $adapterFixture.Baseline = @{ Settings = $adapterFixture.Settings; Definition = @{ brandPackage = @{ version = '1.0.0'; key = 'windows.branding.assets' } }; Build = @{ DefinitionHash = 'a' * 64; ArtifactSha256 = 'b' * 64; Package = @{ version = '1.0.0' } }; Specifications = $specifications }
            $adapterFixture.Candidate = @{ Settings = $adapterFixture.Settings; Definition = @{ tenantApplyAllowed = $false; brandPackage = @{ version = '1.1.0'; key = 'windows.branding.assets' } }; Build = @{ DefinitionHash = 'c' * 64; ArtifactSha256 = 'd' * 64; Package = @{ version = '1.1.0' } }; Specifications = $candidateSpecifications; Artifact = (Join-Path $repo 'synthetic.intunewin') }
            $candidateSpecifications[0].Body.applicableArchitectures = 'x64'
            $candidateSpecifications[0].Body.minimumSupportedWindowsRelease = 'Windows11_24H2'
            $candidateSpecifications[0].Body.installExperience = @{ runAsAccount = 'system' }
            $candidateSpecifications[0].Body.rules[0]['@odata.type'] = '#microsoft.graph.win32LobAppPowerShellScriptRule'
            $candidateSpecifications[0].Body.rules[0].runAs32Bit = $false
            $candidateSpecifications[0].Body.rules[0].enforceSignatureCheck = $false
            $adapterFixture.Store.App = $specifications[0].Body | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
            $adapterFixture.Store.App.id = $appId
            $adapterFixture.Store.App.committedContentVersion = '1'
            $adapterFixture.Store.App.publishingState = 'published'
            $adapterFixture.Store.Policy = $specifications[1].Body | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
            $adapterFixture.Store.Policy.id = $policyId
            $adapterFixture.Store.Assigned = $false
            $adapterFixture.Store.ActivationDrift = 'ImmediatePublication'
            $adapterFixture.Store.Activated = $false
            foreach ($field in @('Versions','Files','Commits','Patches','Puts')) { $adapterFixture.Store[$field] = 0 }
            $executorCalls.RevokeAfterMetadata = $false
            $executorCalls.RevokeAfterStorage = $false
            $executorCalls.LateOwnedDrift = ''
            function Assert-LeafAdapterFixtureLock {
                $held = $false
                $fixtureLockPath = Join-Path $adapterFixture.Root ('private/endpoint/intune/native-' + $adapterFixture.Settings.TARGET_TENANT_ID + '.lock')
                try { $competing = Enter-LeafIntuneExecutorLock $fixtureLockPath; $competing.Dispose() } catch { $held = $true }
                if (-not $held) { throw 'Actual adapter callbacks must execute under the held temporary target lock.' }
            }
            function Get-LeafIntuneDeploymentInputs {
                param([switch]$DraftInput)
                if ($DraftInput) { return $adapterFixture.Candidate }
                return $adapterFixture.Baseline
            }
            function Read-LeafIntuneExecutionDocument {
                param([string]$Path)
                $document = & $adapterFixture.DocumentReader $Path
                if ($adapterFixture.LateWriterArmed -and $receiptPaths -is [Collections.IDictionary] -and $receiptDocuments.Count -eq $receiptPaths.Count -and $Path -ceq $receiptPaths[@($receiptPaths.Keys)[-1]]) {
                    $adapterFixture.LateWriterArmed = $false
                    $adapterFixture.LateWriterAttempts++
                    $lateReadinessHash = (& $adapterFixture.DocumentReader $adapterFixture.ReadinessPath).Sha256
                    try { $null = Save-LeafIntuneObjectApproval $adapterFixture.Baseline }
                    catch {
                        if ($_.Exception.Message -cne 'Another executor owns this target lock, or the lock cannot be acquired; no write was attempted.') { throw }
                        $adapterFixture.LateWriterBlocked++
                    }
                    if ($adapterFixture.LateWriterBlocked -ne 1 -or (& $adapterFixture.DocumentReader $adapterFixture.ReadinessPath).Sha256 -cne $lateReadinessHash) { throw 'A competing v1 writer must stop without changing readiness after the migration recorder has computed its final document hash.' }
                }
                return $document
            }
            function Connect-LeafTargetGraph { param($Settings) $adapterFixture.Connected++; return @{ CreatedByScript = $true } }
            function Disconnect-LeafTargetGraph { param($Session) if ($Session.CreatedByScript) { $adapterFixture.Disconnected++ } }
            function Get-AzContext {
                if ($adapterFixture.RecordTamper) {
                    $adapterFixture.RecordContextCalls++
                    if ($adapterFixture.RecordContextCalls -eq 2) {
                        $concurrentReadiness = (Read-LeafIntuneExecutionDocument $adapterFixture.ReadinessPath).Value
                        $concurrentReadiness.concurrentReviewMarker = 'synthetic-preserve-concurrent-review'
                        [IO.File]::WriteAllText($adapterFixture.ReadinessPath,($concurrentReadiness | ConvertTo-Json -Depth 30))
                        $adapterFixture.RecordTamper = $false
                    }
                }
                return @{ Tenant = @{ Id = $adapterFixture.Settings.TARGET_TENANT_ID }; Subscription = @{ Id = $adapterFixture.Settings.TARGET_SUBSCRIPTION_ID } }
            }
            function Get-MgContext { return @{ TenantId = $adapterFixture.Settings.TARGET_TENANT_ID } }
            function Assert-LeafTargetContext {
                param($Settings,$Context)
                if ($Settings.TARGET_TENANT_ID -ine $adapterFixture.Settings.TARGET_TENANT_ID -or $Context.Tenant.Id -ine $adapterFixture.Settings.TARGET_TENANT_ID -or $Context.Subscription.Id -ine $adapterFixture.Settings.TARGET_SUBSCRIPTION_ID) { throw 'Unexpected target reached the mocked adapter context boundary.' }
                $adapterFixture.ContextChecks++
            }
            function Invoke-LeafIntuneNativeGraphTransport {
                param($Settings,$Method,$Path,$Body)
                Assert-LeafAdapterFixtureLock
                if ($Method -ne 'GET') { $adapterFixture.Mutations++ }
                $response = & $adapterFixture.Request $Method $Path $Body
                if ($adapterFixture.RevokeAfterMetadata -and $Method -eq 'PATCH' -and -not $Body.Contains('committedContentVersion')) {
                    $revoked = (Read-LeafIntuneExecutionDocument $adapterFixture.ReadinessPath).Value
                    $revoked.migration110WriteGateReview.objectWriteApproval.Granted = $false
                    [IO.File]::WriteAllText($adapterFixture.ReadinessPath,($revoked | ConvertTo-Json -Depth 30))
                    $adapterFixture.RevokeAfterMetadata = $false
                }
                return $response
            }
            function Invoke-LeafTargetGraph {
                param($Settings,$Path,$Method,$Body)
                Invoke-LeafIntuneNativeGraphTransport $Settings $Method $Path $Body
            }
            function Get-LeafTargetGraphCollection {
                param($Settings,$Path)
                $response = Invoke-LeafIntuneNativeGraphTransport $Settings 'GET' $Path $null
                return @($response.value)
            }
            function Send-LeafIntuneNativeStorageTransport {
                param($Method,$Uri,$Bytes,$Headers)
                Assert-LeafAdapterFixtureLock
                if ($Method -ne 'PUT' -or $Headers.Contains('Authorization')) { throw 'Only credential-isolated synthetic PUTs may reach the mocked storage boundary.' }
                $adapterFixture.Storage++
                return @{ StatusCode = 201 }
            }
            function Read-LeafIntuneNativePackage {
                param($Path,$ExpectedSha256)
                Assert-LeafAdapterFixtureLock
                if ($Path -cne $adapterFixture.Candidate.Artifact -or $ExpectedSha256 -cne $adapterFixture.Candidate.Build.ArtifactSha256) { throw 'The actual package callback did not bind the candidate artifact.' }
                $fixturePackage = @{ Name = 'IntunePackage.intunewin'; Size = 1L; SizeEncrypted = 1L; Stream = [IO.MemoryStream]::new([byte[]]::new(1)); Archive = [IO.MemoryStream]::new(); FileEncryptionInfo = @{ profileIdentifier = 'ProfileVersion1'; encryptionKey = 'synthetic-not-a-secret' } }
                $adapterFixture.Packages.Add($fixturePackage)
                return $fixturePackage
            }
            function Invoke-LeafIntuneNativeStateFile {
                param([string]$Mode = 'Read',$Path,$Binding,$State,[switch]$Migration110,$Previous)
                Assert-LeafAdapterFixtureLock
                if (-not $Migration110 -or $Path -cne (Join-Path $adapterFixture.Root 'private/endpoint/intune/native-1.1.0-state.json')) { throw 'The actual checkpoint callback must select only the separate child journal.' }
                & $adapterFixture.StateImplementation -Mode $Mode -Path (Join-Path $adapterFixture.Root 'state.json') -Binding $Binding -State $State -Previous $Previous -Migration110 -IsolatedTest
                if ($Mode -eq 'Write') { [IO.File]::Copy((Join-Path $adapterFixture.Root 'state.json'),$Path,$true) }
            }
            $evidenceRoot = Join-Path $repo 'private/endpoint/intune'
            $parentJournalPath = Join-Path $evidenceRoot 'native-state.json'
            $parentVerificationPath = Join-Path $evidenceRoot 'native-verification.json'
            $fixturePreviewPath = Join-Path $evidenceRoot 'draft-1.1.0-preview.json'
            $fixtureReadinessPath = Join-Path $evidenceRoot 'readiness.json'
            $adapterFixture.ReadinessPath = $fixtureReadinessPath
            try {
                [void][IO.Directory]::CreateDirectory($evidenceRoot)
                git -C $repo init --quiet
                if ($LASTEXITCODE -ne 0) { throw 'The temporary adapter repository could not be initialized.' }
                [IO.File]::WriteAllText((Join-Path $repo '.gitignore'),"private/`n")
                git -C $repo check-ignore --quiet -- 'private/endpoint/intune/native-state.json'
                if ($LASTEXITCODE -ne 0) { throw 'Temporary evidence must be ignored before fixture creation.' }
                [IO.File]::WriteAllText($parentJournalPath,($journal | ConvertTo-Json -Depth 30))
                [IO.File]::WriteAllText($parentVerificationPath,($executorVerification | ConvertTo-Json -Depth 30))
                $fixturePrevious = @{ Journal = Read-LeafIntuneExecutionDocument $parentJournalPath; Verification = Read-LeafIntuneExecutionDocument $parentVerificationPath }
                $initialRead = {
                    param($unusedSettings,$specification)
                    $actual = if ($specification.Key -ceq 'windows.branding.assets') { $adapterFixture.Store.App } else { $adapterFixture.Store.Policy }
                    $copy = $actual | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
                    $copy.PreviewDetailsReadComplete = $true
                    $copy.PreviewAssignmentsReadComplete = $true
                    $copy.PreviewAssignments = @()
                    return @{ CollectionReadComplete = $true; DetailsAndAssignmentsComplete = $true; HttpStatus = 200; Objects = @($copy) }
                }
                $fixturePreview = New-LeafIntuneDeploymentPreview $adapterFixture.Settings $adapterFixture.Candidate.Build $candidateSpecifications $initialRead -DraftSnapshot $true
                [IO.File]::WriteAllText($fixturePreviewPath,($fixturePreview | ConvertTo-Json -Depth 60))
                $fixtureApproval = $executorReadiness | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -DateKind String
                $receipt = $fixtureApproval.migration110WriteGateReview.objectWriteApproval
                $receipt.PreviewSha256 = (Read-LeafIntuneExecutionDocument $fixturePreviewPath).Sha256
                $receipt.PreviousJournalSha256 = $fixturePrevious.Journal.Sha256
                $receipt.PreviousVerificationSha256 = $fixturePrevious.Verification.Sha256
                $fixtureApproval.writeGateReview = @{ localNativeWriterImplementationAuthorized = $true; unsignedDetectionApproved = $true; enforceSignatureCheck = $false; definitionSha256 = $adapterFixture.Baseline.Build.DefinitionHash; artifactSha256 = $adapterFixture.Baseline.Build.ArtifactSha256; objectWriteApproval = @{ Granted = $false; Scope = 'UnassignedAppAndPolicy'; ApprovalSource = 'Closed synthetic v1 receipt' } }
                $fixtureApproval.migration110WriteGateReview.freshObjectWriteApprovalGranted = $false
                $fixtureApproval.migration110WriteGateReview.tenantPolicyOrApplicationWritesAuthorized = $false
                $fixtureApproval.migration110WriteGateReview.readyForApply = $false
                $fixtureApproval.migration110WriteGateReview.objectWriteApproval.Granted = $false
                $fixtureApproval.authorizedWork.tenantPolicyOrApplicationWrites = $false
                $fixtureApproval.Remove('migration110WriteGateReview')
                [IO.File]::WriteAllText($fixtureReadinessPath,($fixtureApproval | ConvertTo-Json -Depth 30))
                $designRecorded = Save-LeafIntuneMigrationApproval $adapterFixture.Candidate -DesignReviewOnly -OperatorApproved
                $designHash = (Read-LeafIntuneExecutionDocument $fixtureReadinessPath).Sha256
                $designRepeated = Save-LeafIntuneMigrationApproval $adapterFixture.Candidate -DesignReviewOnly -OperatorApproved
                $fixtureApproval = (Read-LeafIntuneExecutionDocument $fixtureReadinessPath).Value
                if ($designRecorded.Mode -cne 'LocalMigrationDesignReviewRecorded' -or $designRecorded.ReceiptRecorded -or -not $designRepeated.NoChange -or (Read-LeafIntuneExecutionDocument $fixtureReadinessPath).Sha256 -cne $designHash -or $fixtureApproval.authorizedWork.tenantPolicyOrApplicationWrites -or $fixtureApproval.migration110WriteGateReview.objectWriteApproval.Granted -or $fixtureApproval.migration110WriteGateReview.readyForApply -or $fixtureApproval.writeGateReview.objectWriteApproval.Granted) { throw 'The actual design recorder must persist only its approved design, preserve closed v1/write gates and repeat without rewriting readiness.' }
                $unapprovedHash = (Read-LeafIntuneExecutionDocument $fixtureReadinessPath).Sha256
                $rejected = $false
                try { $null = Save-LeafIntuneMigrationApproval $adapterFixture.Candidate } catch { $rejected = $true }
                if (-not $rejected -or (Read-LeafIntuneExecutionDocument $fixtureReadinessPath).Sha256 -cne $unapprovedHash) { throw 'Implementation approval must not record a write receipt or alter readiness.' }
                $adapterFixture.RecordTamper = $true
                $adapterFixture.RecordContextCalls = 0
                $rejected = $false
                try { $null = Save-LeafIntuneMigrationApproval $adapterFixture.Candidate -OperatorApproved }
                catch {
                    if ($_.Exception.Message -cne 'Approval inputs changed before atomic receipt replacement; no receipt was recorded.') { throw }
                    $rejected = $true
                }
                $concurrentResult = (Read-LeafIntuneExecutionDocument $fixtureReadinessPath).Value
                if (-not $rejected -or $concurrentResult.concurrentReviewMarker -cne 'synthetic-preserve-concurrent-review' -or $concurrentResult.migration110WriteGateReview.objectWriteApproval.Granted -or @(Get-ChildItem -LiteralPath $evidenceRoot -Filter '*.tmp').Count) { throw 'Concurrent readiness changes must survive failed receipt recording without an approval grant or leftover temporary file.' }
                $wrongIds = $fixturePreview | ConvertTo-Json -Depth 60 | ConvertFrom-Json -AsHashtable
                $wrongIds.Objects[0].Plan.MatchedId = [guid]::NewGuid().ToString()
                [IO.File]::WriteAllText($fixturePreviewPath,($wrongIds | ConvertTo-Json -Depth 60))
                $rejected = $false
                try { $null = Save-LeafIntuneMigrationApproval $adapterFixture.Candidate -OperatorApproved }
                catch { if ($_.Exception.Message -cne 'Migration receipt preview IDs must match both retained verified parent objects.') { throw }; $rejected = $true }
                if (-not $rejected -or (Read-LeafIntuneExecutionDocument $fixtureReadinessPath).Value.migration110WriteGateReview.objectWriteApproval.Granted) { throw 'A changed retained preview identity must not receive a migration receipt.' }
                [IO.File]::WriteAllText($fixturePreviewPath,($fixturePreview | ConvertTo-Json -Depth 60))
                $v1Preview = New-LeafIntuneDeploymentPreview $adapterFixture.Settings $adapterFixture.Baseline.Build $specifications $initialRead
                [IO.File]::WriteAllText((Join-Path $evidenceRoot 'deployment-preview.json'),($v1Preview | ConvertTo-Json -Depth 60))
                $recordedV1 = Save-LeafIntuneObjectApproval $adapterFixture.Baseline
                $closedV1 = (Read-LeafIntuneExecutionDocument $fixtureReadinessPath).Value
                if ($recordedV1.Mode -cne 'LocalObjectWriteApprovalRecorded' -or -not $closedV1.writeGateReview.objectWriteApproval.Granted -or $closedV1.migration110WriteGateReview.objectWriteApproval.Granted -or $closedV1.concurrentReviewMarker -cne 'synthetic-preserve-concurrent-review') { throw 'The v1 writer must still record correctly when the shared target lock is available and preserve unrelated readiness.' }
                $closedV1.writeGateReview.objectWriteApproval.Granted = $false
                [IO.File]::WriteAllText($fixtureReadinessPath,($closedV1 | ConvertTo-Json -Depth 30))
                $adapterFixture.LateWriterArmed = $true
                $cliTokens = $null
                $cliErrors = $null
                $cliSyntax = [Management.Automation.Language.Parser]::ParseFile($PSCommandPath,[ref]$cliTokens,[ref]$cliErrors)
                $cliInput = @($cliSyntax.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -ceq '$inputs' })
                $cliReceiptBranch = @($cliSyntax.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text -ceq '$recordApprovalRequested' })
                $cliApplyBranch = @($cliSyntax.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text -ceq '$applyRequested' })
                $cliModeBoundary = @($cliSyntax.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -ceq '$applyRequested' })
                if ($cliErrors.Count -or $cliInput.Count -ne 1 -or $cliReceiptBranch.Count -ne 1 -or $cliApplyBranch.Count -ne 1 -or $cliModeBoundary.Count -ne 1) { throw 'The actual CLI guard/input/receipt/apply paths must remain identifiable for the isolated routing test.' }
                $cliGuards = @($cliSyntax.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.IfStatementAst] -and $_.Extent.StartOffset -lt $cliModeBoundary[0].Extent.StartOffset })
                if (-not $cliGuards.Count) { throw 'Actual pre-input CLI guards are required for the permitted-mode test.' }
                $cliGuardScript = [scriptblock]::Create([string]::Join("`n",@($cliGuards | ForEach-Object { $_.Extent.Text })))
                & {
                    [switch]$Migration110 = $true
                    [switch]$RecordApproval = $true
                    [switch]$OperatorApproved = $true
                    [switch]$CheckOnly = $false
                    [switch]$Apply = $false
                    [switch]$Draft = $false
                    [switch]$ResumePublication = $false
                    [switch]$RecordDesignReview = $false
                    [switch]$CloseApproval = $false
                    if (-not $Migration110 -or -not $RecordApproval -or -not $OperatorApproved -or $CheckOnly -or $Apply -or $Draft -or $ResumePublication -or $RecordDesignReview -or $CloseApproval) { throw 'The receipt preflight fixture must contain only its explicitly approved mode.' }
                    & $cliGuardScript
                }
                & {
                    [switch]$Migration110 = $true
                    [switch]$Apply = $true
                    [switch]$OperatorApproved = $true
                    [switch]$CheckOnly = $false
                    [switch]$RecordApproval = $false
                    [switch]$RecordDesignReview = $false
                    [switch]$Draft = $false
                    [switch]$ResumePublication = $false
                    [switch]$CloseApproval = $false
                    if (-not $Migration110 -or -not $Apply -or -not $OperatorApproved -or $CheckOnly -or $RecordApproval -or $RecordDesignReview -or $Draft -or $ResumePublication -or $CloseApproval) { throw 'The apply preflight fixture must contain only its explicitly approved mode.' }
                    & $cliGuardScript
                }
                $cliRoute = [scriptblock]::Create($cliInput[0].Extent.Text + "`n" + [string]::Join("`n",@($cliReceiptBranch[0].Clauses[0].Item2.Statements | ForEach-Object { $_.Extent.Text })))
                $cliApplyRoute = [scriptblock]::Create($cliInput[0].Extent.Text + "`n" + [string]::Join("`n",@($cliApplyBranch[0].Clauses[0].Item2.Statements | ForEach-Object { $_.Extent.Text })))
                $migrationAdapterChecksRequested = $true
                $draftPreviewRequested = $true
                $operatorApprovalRequested = $true
                if (-not $migrationAdapterChecksRequested -or -not $draftPreviewRequested -or -not $operatorApprovalRequested) { throw 'The parsed CLI routes require the explicit migration candidate and operator confirmation.' }
                $recordedReceipt = & $cliRoute
                $fixtureApproval = (Read-LeafIntuneExecutionDocument $fixtureReadinessPath).Value
                $receipt = $fixtureApproval.migration110WriteGateReview.objectWriteApproval
                if ($adapterFixture.LateWriterArmed -or $adapterFixture.LateWriterAttempts -ne 1 -or $adapterFixture.LateWriterBlocked -ne 1 -or $fixtureApproval.concurrentReviewMarker -cne 'synthetic-preserve-concurrent-review') { throw 'The late repository writer regression must run at the final-hash boundary without losing concurrent review state.' }
                if ($recordedReceipt.Mode -cne 'LocalMigrationWriteApprovalRecorded' -or -not $receipt.Granted -or $receipt.Scope -cne 'UnassignedAppAndPolicyMigration110' -or $receipt.PreviewSha256 -cne (Read-LeafIntuneExecutionDocument $fixturePreviewPath).Sha256 -or $receipt.PreviousJournalSha256 -cne $fixturePrevious.Journal.Sha256 -or $receipt.PreviousVerificationSha256 -cne $fixturePrevious.Verification.Sha256 -or $fixtureApproval.writeGateReview.objectWriteApproval.Granted -or $adapterFixture.Connected -or $adapterFixture.Mutations -or $adapterFixture.Storage) { throw 'The local recorder must bind the exact synthetic evidence, preserve v1 and perform no authentication or tenant operations.' }
                $rejected = $false
                try { $null = & $cliApplyRoute }
                catch {
                    if ($_.Exception.Message -cne 'A separate explicit unassigned object-write approval is required; local implementation approval is not sufficient.') { throw }
                    $rejected = $true
                }
                $stoppedChild = (Read-LeafIntuneExecutionDocument (Join-Path $adapterFixture.Root 'state.json')).Value
                if (-not $rejected -or $adapterFixture.Mutations -ne 1 -or $adapterFixture.Storage -or $adapterFixture.Disconnected -ne 1 -or $stoppedChild.Objects['windows.branding.corporate'].Stage -cne 'ObjectVerified' -or (Test-Path -LiteralPath (Join-Path $evidenceRoot 'native-1.1.0-verification.json'))) { throw 'Actual adapter revocation must stop before the next checkpoint/write, release its session and avoid success evidence.' }
                [IO.File]::WriteAllText($fixtureReadinessPath,($fixtureApproval | ConvertTo-Json -Depth 30))
                $mutationsBefore = $adapterFixture.Mutations
                $storageBefore = $adapterFixture.Storage
                $pending = & $cliApplyRoute
                if ($pending.ReadbackComplete -or $pending.ObjectMutationRequests -ne ($adapterFixture.Mutations - $mutationsBefore) -or $pending.StorageRequests -ne ($adapterFixture.Storage - $storageBefore) -or $adapterFixture.Store.App.committedContentVersion -cne '1') { throw 'The actual adapter must record pending commit with accurate request counts and retain the old active content.' }
                $adapterFixture.Store.NewFile.isCommitted = $true
                $adapterFixture.Store.NewFile.uploadState = 'commitFileSuccess'
                $published = & $cliApplyRoute
                $again = & $cliApplyRoute
                $savedVerification = (Read-LeafIntuneExecutionDocument (Join-Path $evidenceRoot 'native-1.1.0-verification.json')).Value
                if (-not $published.ReadbackComplete -or -not $again.RepeatedNoChange -or $again.ObjectMutationRequests -or $again.StorageRequests -or -not $savedVerification.RepeatedNoChange -or $savedVerification.Binding.PreviousJournalSha256 -cne $fixturePrevious.Journal.Sha256 -or $savedVerification.Binding.PreviousVerificationSha256 -cne $fixturePrevious.Verification.Sha256) { throw 'Actual adapter callbacks must converge and persist separate parent-bound zero-write verification.' }
                if ((Read-LeafIntuneExecutionDocument $parentJournalPath).Sha256 -cne $fixturePrevious.Journal.Sha256 -or (Read-LeafIntuneExecutionDocument $parentVerificationPath).Sha256 -cne $fixturePrevious.Verification.Sha256 -or $adapterFixture.Store.Versions -ne 1 -or $adapterFixture.Store.Files -ne 1 -or $adapterFixture.Store.Commits -ne 1 -or $adapterFixture.Store.Patches -ne 1 -or $adapterFixture.Storage -ne 2 -or $adapterFixture.Connected -ne 4 -or $adapterFixture.Disconnected -ne 4 -or -not $adapterFixture.ContextChecks) { throw 'The mocked adapter must preserve parent evidence, avoid duplicate operations and release every session.' }
                foreach ($openedPackage in $adapterFixture.Packages) { if ($openedPackage.Stream.CanRead -or $openedPackage.Archive.CanRead -or $openedPackage.FileEncryptionInfo.Count) { throw 'Actual adapter callbacks must release every package and transient encryption field.' } }
                $closedFixtureReceipt = Save-LeafIntuneMigrationApproval $adapterFixture.Candidate -CloseConsumedReceipt -OperatorApproved
                $closedFixtureDocument = Read-LeafIntuneExecutionDocument $fixtureReadinessPath
                $repeatedFixtureClosure = Save-LeafIntuneMigrationApproval $adapterFixture.Candidate -CloseConsumedReceipt -OperatorApproved
                if ($closedFixtureReceipt.Mode -cne 'LocalMigrationWriteApprovalClosed' -or -not $closedFixtureReceipt.WriteAuthorityClosed -or -not $repeatedFixtureClosure.NoChange -or (Read-LeafIntuneExecutionDocument $fixtureReadinessPath).Sha256 -cne $closedFixtureDocument.Sha256 -or $closedFixtureDocument.Value.migration110WriteGateReview.objectWriteApproval.Granted -or $closedFixtureDocument.Value.authorizedWork.tenantPolicyOrApplicationWrites -or -not $closedFixtureDocument.Value.migration110WriteGateReview.unsignedDetectionApproved) { throw 'The actual local closer must preserve design/evidence, close write authority and repeat without rewriting readiness.' }
                $rejected = $false
                try { $null = & $cliApplyRoute } catch { if ($_.Exception.Message -cne 'A separate explicit unassigned object-write approval is required; local implementation approval is not sufficient.') { throw }; $rejected = $true }
                if (-not $rejected -or $adapterFixture.Connected -ne 4 -or $adapterFixture.Storage -ne 2) { throw 'A consumed closed receipt must reject further apply before authentication or upload.' }
            } finally { if (Test-Path -LiteralPath $adapterFixture.Root) { Remove-Item -LiteralPath $adapterFixture.Root -Recurse -Force } }
        }
    }
    $null = Test-LeafTargetGuards
    $key = 'fixture.branding'
    $desired = @{ '@odata.type' = '#fixture'; displayName = 'LeafIT-Fixture'; description = 'LeafIT source key: fixture.branding.'; setting = @{ enabled = $true; value = 'reviewed' } }
    $current = @{ id = 'synthetic'; '@odata.type' = '#fixture'; displayName = 'LeafIT-Fixture'; description = $desired.description; setting = @{ value = 'reviewed'; enabled = $true }; PreviewDetailsReadComplete = $true; PreviewAssignmentsReadComplete = $true; PreviewAssignments = @() }
    if ((Get-LeafIntuneObjectPreview $key $desired @() $false).Action -ne 'BlockedUnknownRead') { throw 'An unknown read must not become a create proposal.' }
    if ((Get-LeafIntuneObjectPreview $key $desired @() $true).Action -ne 'CreateUnassigned') { throw 'Only a completed absent read can propose an unassigned create.' }
    if ((Get-LeafIntuneObjectPreview $key $desired @($current) $true).Action -ne 'NoOwnedFieldChanges') { throw 'Equivalent nested settings must ignore dictionary key ordering.' }
    if ((Get-LeafIntuneObjectPreview $key $desired @($current, $current) $true).Action -ne 'BlockedAmbiguousMatch') { throw 'Duplicate matches must not be reconciled.' }
    $current.description = 'Unmanaged'
    if ((Get-LeafIntuneObjectPreview $key $desired @($current) $true).Action -ne 'BlockedUnownedOrWrongType') { throw 'A matching name alone must not establish ownership.' }
    $current.description = $desired.description
    $current.setting.enabled = $false
    $changed = Get-LeafIntuneObjectPreview $key $desired @($current) $true
    if ($changed.Action -ne 'UpdateOwnedUnassigned' -or $changed.ChangedFields.Count -ne 1 -or $changed.ChangedFields[0] -ne 'setting') { throw 'The preview must identify only changed owned fields.' }
    $current.PreviewAssignments = @(@{ target = 'synthetic' })
    if ((Get-LeafIntuneObjectPreview $key $desired @($current) $true).Action -ne 'BlockedExistingAssignments') { throw 'Assigned objects require their own impact review.' }
    $current.PreviewAssignments = @()
    $current.PreviewAssignmentsReadComplete = $false
    if ((Get-LeafIntuneObjectPreview $key $desired @($current) $true).Action -ne 'BlockedUnknownRead') { throw 'Unknown assignments must remain blocked.' }
    $thin = @{ id = 'synthetic'; displayName = $desired.displayName; description = $desired.description }
    if ((Get-LeafIntuneObjectPreview $key $desired @($thin) $true).Action -ne 'BlockedUnknownRead') { throw 'An unread owned detail must stay unknown even when its type is absent from list metadata.' }
    $definitionPath = Join-Path $PSScriptRoot $(if ($draftPreviewRequested) { 'branding/drafts/1.1.0/desired.json' } else { 'desired.json' })
    $definition = Get-Content -LiteralPath $definitionPath -Raw | ConvertFrom-Json -AsHashtable
    $app = Get-LeafIntuneAppPayload $definition ([Text.Encoding]::UTF8.GetBytes('synthetic-detection'))
    $scopedCallback = { Get-LeafIntuneAppPayload $definition ([Text.Encoding]::UTF8.GetBytes('synthetic-detection')) }
    $scopedResult = & { param([scriptblock]$Callback) & $Callback } $scopedCallback
    if ($scopedResult['@odata.type'] -cne $app['@odata.type'] -or $scopedResult.displayName -cne $app.displayName) { throw 'Synchronous executor callbacks must retain access to script-scoped helpers and inputs.' }
    if ($app['@odata.type'] -ne '#microsoft.graph.win32LobApp' -or $app.rules.Count -ne 1 -or $app.rules[0]['@odata.type'] -ne '#microsoft.graph.win32LobAppPowerShellScriptRule' -or $app.rules[0].ruleType -ne 'detection' -or $app.rules[0].runAs32Bit -or $app.rules[0].ContainsKey('runAsAccount') -or $app.rules[0].ContainsKey('displayName')) { throw 'The app must use the documented stable detection-rule shape.' }
    if ($app.installExperience.runAsAccount -ne 'system' -or $app.setupFilePath -ne 'BrandAssets.cmd' -or $app.uninstallCommandLine.Contains('%') -or $app.Contains('committedContentVersion') -or $app.Contains('assignments') -or $app.Contains('size')) { throw 'The app draft must not imply content commit, assignment, read-only fields or unsupported uninstall expansion.' }
    $fakeSettings = @{ TARGET_TENANT_ID = [guid]::NewGuid().ToString(); TARGET_SUBSCRIPTION_ID = [guid]::NewGuid().ToString() }
    $fakeBuild = @{ DefinitionHash = 'a' * 64; ArtifactSha256 = 'b' * 64 }
    $fakeSpecifications = @(@{ Key = $definition.brandPackage.key; Path = '/v1.0/deviceAppManagement/mobileApps'; Body = $app }, @{ Key = $definition.policies[0].key; Path = $definition.policies[0].apiPath; Body = $definition.policies[0].payload })
    $snapshot = New-LeafIntuneDeploymentPreview $fakeSettings $fakeBuild $fakeSpecifications { @{ CollectionReadComplete = $true; DetailsAndAssignmentsComplete = $true; HttpStatus = 200; Objects = @() } }
    if ($snapshot.TargetBinding.TenantId -cne $fakeSettings.TARGET_TENANT_ID -or $snapshot.TargetBinding.SubscriptionId -cne $fakeSettings.TARGET_SUBSCRIPTION_ID -or $snapshot.Objects.Count -ne 2 -or $snapshot.ReadyForApply -or @($snapshot.Objects | Where-Object { $_.Plan.Action -ne 'CreateUnassigned' }).Count) { throw 'The shared preview builder must bind the target and preserve unassigned read-only proposals.' }
    $unknown = New-LeafIntuneDeploymentPreview $fakeSettings $fakeBuild $fakeSpecifications { @{ CollectionReadComplete = $false; DetailsAndAssignmentsComplete = $false; HttpStatus = 403; Objects = @() } }
    if ($unknown.ObjectPlansBlocked -ne 2) { throw 'The shared preview builder must preserve unknown reads rather than proposing creates.' }
    $draftSnapshot = New-LeafIntuneDeploymentPreview $fakeSettings $fakeBuild $fakeSpecifications { @{ CollectionReadComplete = $true; DetailsAndAssignmentsComplete = $true; HttpStatus = 200; Objects = @() } } -DraftSnapshot $true
    if ($draftSnapshot.Mode -cne 'ReadOnlyDraftPreview' -or -not $draftSnapshot.DraftOnly -or $draftSnapshot.ApplyImplemented -or $draftSnapshot.TenantApplyAllowed -or $draftSnapshot.ReadyForApply) { throw 'Draft snapshots must remain ineligible for executor apply/approval.' }
    if ($draftPreviewRequested) {
        $activeDefinition = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'desired.json') -Raw | ConvertFrom-Json -AsHashtable
        $active = @{}
        $active[$activeDefinition.brandPackage.key] = Get-LeafIntuneAppPayload $activeDefinition ([Text.Encoding]::UTF8.GetBytes('current-v1-detection'))
        $active[$activeDefinition.policies[0].key] = $activeDefinition.policies[0].payload
        foreach ($value in $active.Values) { $value.id = [guid]::NewGuid().ToString(); $value.PreviewDetailsReadComplete = $true; $value.PreviewAssignmentsReadComplete = $true; $value.PreviewAssignments = @() }
        $readActive = { param($unusedSettings,$specification) @{ CollectionReadComplete = $true; DetailsAndAssignmentsComplete = $true; HttpStatus = 200; Objects = @($active[$specification.Key]) } }.GetNewClosure()
        $upgradeSnapshot = New-LeafIntuneDeploymentPreview $fakeSettings $fakeBuild $fakeSpecifications $readActive -DraftSnapshot $true
        $policyPlan = @($upgradeSnapshot.Objects | Where-Object Key -CEQ 'windows.branding.corporate')[0]
        if ($upgradeSnapshot.ObjectPlansBlocked -ne 0 -or @($upgradeSnapshot.Objects | Where-Object { $_.Plan.Action -ne 'UpdateOwnedUnassigned' }).Count -or $policyPlan.CurrentOwnedFields.omaSettings.Count -ne 1 -or $policyPlan.ProposedOwnedFields.omaSettings.Count -ne 2 -or $policyPlan.Plan.ChangedFields -notcontains 'omaSettings') { throw 'A one-setting v1 profile must show the missing lock-screen setting as draft drift, not as a verified match.' }
    }
    $tokens = $null
    $parseErrors = $null
    $syntax = [Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count) { throw 'Preview script syntax is invalid.' }
    $requests = @($syntax.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Invoke-LeafTargetGraph' }, $true))
    foreach ($request in $requests) {
        if ($request.Extent.Text -notmatch '-Method GET(?:\s|$)') { throw 'Every direct preview request must explicitly use GET.' }
    }
    [pscustomobject]@{ OfflinePreviewChecksPassed = $true; DraftPreviewRequested = $draftPreviewRequested; MigrationAdapterChecksRequested = $migrationAdapterChecksRequested; MigrationParentBindingVerified = $migrationAdapterChecksRequested; LockedPackageAndEvidenceHandoffVerified = $migrationAdapterChecksRequested; RawBoundedDocumentReaderVerified = $migrationAdapterChecksRequested; MockedActualAdapterCallbacksVerified = $migrationAdapterChecksRequested; LocalMigrationReceiptRecorderVerified = $migrationAdapterChecksRequested; ReadinessWritersSerializedVerified = $migrationAdapterChecksRequested; LateReadinessWriterBlockedVerified = $migrationAdapterChecksRequested; MigrationReceiptCliGuardsVerified = $migrationAdapterChecksRequested; MigrationReceiptCliRoutingVerified = $migrationAdapterChecksRequested; MigrationDesignRecordingAndRepeatVerified = $migrationAdapterChecksRequested; MigrationApplyCliRoutingVerified = $migrationAdapterChecksRequested; ConsumedMigrationReceiptClosedAndRepeatVerified = $migrationAdapterChecksRequested; MigrationApplyImplemented = $true; DraftSnapshotCannotApply = $true; AmbiguityAndOwnershipGuardsVerified = $true; AssignedAndUnknownStateBlocked = $true; NativeAppShapeVerified = $true; DirectRequestsGetOnly = $true; TenantAccess = $false; TenantChangesPerformed = $false }
    return
}

$inputs = Get-LeafIntuneDeploymentInputs -DraftInput:$draftPreviewRequested
if ($closeApprovalRequested) {
    Save-LeafIntuneMigrationApproval $inputs -CloseConsumedReceipt -OperatorApproved:$operatorApprovalRequested
    return
}
if ($recordDesignRequested) {
    Save-LeafIntuneMigrationApproval $inputs -DesignReviewOnly -OperatorApproved:$operatorApprovalRequested
    return
}
if ($recordApprovalRequested) {
    Save-LeafIntuneObjectApproval $inputs -Migration110:$migrationAdapterChecksRequested -OperatorApproved:$operatorApprovalRequested
    return
}
if ($applyRequested) {
    Invoke-LeafIntuneApprovedDeployment $inputs -Migration110:$migrationAdapterChecksRequested
    return
}
$settings = $inputs.Settings
$evidenceRelative = if ($draftPreviewRequested) { 'private/endpoint/intune/draft-1.1.0-preview.json' } else { 'private/endpoint/intune/deployment-preview.json' }
$reportPath = Join-Path $repo $evidenceRelative
$cursor = $reportPath
while ($cursor) {
    $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
    if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Private preview evidence cannot be redirected.' }
    $cursor = [IO.Path]::GetDirectoryName($cursor)
}
$session = $null
try {
    $session = Connect-LeafTargetGraph $settings
    $report = New-LeafIntuneDeploymentPreview $settings $inputs.Build $inputs.Specifications -DraftSnapshot $draftPreviewRequested
    [IO.File]::WriteAllText($reportPath, ($report | ConvertTo-Json -Depth 60), [Text.UTF8Encoding]::new($false))
    [pscustomobject]@{ Mode = $report.Mode; PackageVersion = $inputs.Definition.brandPackage.version; DraftOnly = $report.DraftOnly; TargetVerified = $true; PackageProvenanceVerified = $true; Plans = @($report.Objects | ForEach-Object { [pscustomobject]@{ Key = $_.Key; Action = $_.Plan.Action; ChangedFields = $_.Plan.ChangedFields } }); ObjectPlansBlocked = $report.ObjectPlansBlocked; ReadyForApply = $false; ApplyImplemented = $report.ApplyImplemented; TenantApplyAllowed = $false; TenantChangesPerformed = $false; AssignmentsChanged = $false; DeviceAcceptance = 'DeferredNoDevices'; Evidence = $evidenceRelative }
} finally { Disconnect-LeafTargetGraph $session }