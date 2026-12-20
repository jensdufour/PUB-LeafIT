#requires -Version 7.6
[CmdletBinding()]
param([switch]$CheckOnly)

$migrationChecksRequested = $CheckOnly.IsPresent
. (Join-Path $PSScriptRoot 'Native.ps1')
. (Join-Path $PSScriptRoot 'Executor.ps1')

function New-LeafIntuneNativeMigration {
    param(
        [Parameter(Mandatory)][Collections.IDictionary]$PreviousJournal,
        [Parameter(Mandatory)][Collections.IDictionary]$PreviousVerification,
        [Parameter(Mandatory)][Collections.IDictionary]$NextBinding,
        [Parameter(Mandatory)][string]$PreviousJournalSha256,
        [Parameter(Mandatory)][object[]]$BaselineSpecifications,
        [Parameter(Mandatory)][scriptblock]$Request
    )
    $ErrorActionPreference = 'Stop'
    $prior = $PreviousJournal.Binding
    $evidence = $PreviousVerification.Binding
    $tenant = [guid]::Empty
    if ($PreviousJournal.SchemaVersion -ne 1 -or -not [guid]::TryParse([string]$NextBinding.TenantId,[ref]$tenant) -or $tenant -eq [guid]::Empty -or $NextBinding.TenantId -ine $prior.TenantId -or $NextBinding.TenantId -ine $evidence.TenantId -or $PreviousJournalSha256 -notmatch '^[a-fA-F0-9]{64}$') { throw 'Migration requires a valid same-target previous journal and verification.' }
    foreach ($field in @('DefinitionSha256','ArtifactSha256')) {
        if ($NextBinding[$field] -notmatch '^[a-fA-F0-9]{64}$' -or $prior[$field] -notmatch '^[a-fA-F0-9]{64}$' -or $prior[$field] -ine $evidence[$field] -or $NextBinding[$field] -ieq $prior[$field]) { throw 'Migration must explicitly bind different reviewed definition/artifact fingerprints to the verified previous baseline.' }
    }
    if ($PreviousVerification.ReadbackComplete -ne $true -or $PreviousVerification.RepeatedNoChange -ne $true -or $PreviousVerification.ObjectMutationRequests -ne 0 -or $PreviousVerification.StorageRequests -ne 0 -or $PreviousVerification.AssignmentsChanged -ne $false) { throw 'The previous baseline must have verified zero-write NoChange and no assignment changes.' }
    $appKey = 'windows.branding.assets'
    $policyKey = 'windows.branding.corporate'
    $contentKey = 'content:' + $appKey
    $objects = $PreviousJournal.Objects
    $content = $objects[$contentKey]
    if ($objects.Count -ne 3 -or $BaselineSpecifications.Count -ne 2 -or $objects[$appKey].Stage -ne 'ObjectVerified' -or $objects[$policyKey].Stage -ne 'ObjectVerified' -or $content.Stage -ne 'Published' -or $content.ArtifactSha256 -ine $prior.ArtifactSha256 -or $content.AppId -ine $objects[$appKey].ObjectId -or $content.ContentVersion -notmatch '^[A-Za-z0-9-]{1,80}$') { throw 'Only the completed two-object published baseline can migrate.' }
    foreach ($key in @($appKey,$policyKey,$contentKey)) {
        $identifier = if ($key -eq $contentKey) { $objects[$key].FileId } else { $objects[$key].ObjectId }
        $parsed = [guid]::Empty
        if (-not [guid]::TryParse([string]$identifier,[ref]$parsed) -or $parsed -eq [guid]::Empty) { throw 'The previous journal has an invalid native identity.' }
    }
    $live = @{}
    foreach ($key in @($appKey,$policyKey)) {
        $specifications = @($BaselineSpecifications | Where-Object Key -CEQ $key)
        $expectedPath = if ($key -eq $appKey) { '/v1.0/deviceAppManagement/mobileApps' } else { '/v1.0/deviceManagement/deviceConfigurations' }
        if ($specifications.Count -ne 1 -or $specifications[0].Path -cne $expectedPath) { throw 'Migration baseline specifications contain an unsupported or ambiguous object.' }
        $specification = $specifications[0]
        $path = $expectedPath + '/' + $objects[$key].ObjectId
        $current = & $Request 'GET' $path $null
        $assignments = & $Request 'GET' ($path + '/assignments') $null
        if (-not $current -or [string]$current.id -ine [string]$objects[$key].ObjectId -or $current['@odata.type'] -cne $specification.Body['@odata.type'] -or -not ([string]$current.description).Contains('LeafIT source key: ' + $key + '.') -or -not $assignments -or -not $assignments.Contains('value') -or $assignments['@odata.nextLink'] -or @($assignments.value).Count) { throw 'Migration requires exact owned object identities and complete empty assignment readback.' }
        $current = Resolve-LeafIntuneOwnedWallpaperReadback $specification $current $Request
        $owned = ConvertTo-LeafIntuneOwnedValue $specification.Body $current
        if (-not [Text.Json.Nodes.JsonNode]::DeepEquals([Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $specification.Body -Depth 60 -Compress)),[Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $owned -Depth 60 -Compress)))) { throw 'The current baseline has external owned-field drift; do not migrate it.' }
        $live[$key] = $current
    }
    if ($live[$appKey].publishingState -ne 'published' -or [string]$live[$appKey].committedContentVersion -cne [string]$content.ContentVersion) { throw 'The previous content version is not the current published baseline.' }
    $filePath = '/v1.0/deviceAppManagement/mobileApps/' + $content.AppId + '/microsoft.graph.win32LobApp/contentVersions/' + $content.ContentVersion + '/files/' + $content.FileId
    $file = & $Request 'GET' $filePath $null
    if (-not $file -or [string]$file.id -ine [string]$content.FileId -or $file.isCommitted -ne $true -or $file.uploadState -ne 'commitFileSuccess') { throw 'The previous native content file is not verified committed.' }
    return [ordered]@{
        SchemaVersion = 1
        Binding = @{ TenantId = $tenant.ToString(); DefinitionSha256 = $NextBinding.DefinitionSha256.ToLowerInvariant(); ArtifactSha256 = $NextBinding.ArtifactSha256.ToLowerInvariant() }
        Previous = @{ JournalSha256 = $PreviousJournalSha256.ToLowerInvariant(); DefinitionSha256 = $prior.DefinitionSha256; ArtifactSha256 = $prior.ArtifactSha256; AppId = $content.AppId; PolicyId = $objects[$policyKey].ObjectId; ContentVersion = $content.ContentVersion; FileId = $content.FileId }
        Objects = @{
            $appKey = @{ Stage = 'ObjectVerified'; ObjectId = $objects[$appKey].ObjectId }
            $policyKey = @{ Stage = 'ObjectVerified'; ObjectId = $objects[$policyKey].ObjectId }
        }
    }
}

function Assert-LeafIntuneMigrationBaseline {
    param([Collections.IDictionary]$Migration, [scriptblock]$Request, [object[]]$CandidateSpecifications = @())
    $parent = $Migration.Previous
    $next = $Migration.Binding
    $record = $Migration.Objects['content:windows.branding.assets']
    if ($CandidateSpecifications.Count -and $CandidateSpecifications.Count -ne 2) { throw 'Final candidate verification requires both reviewed object specifications.' }
    if ($record -and ($record.AppId -ine $parent.AppId -or $record.ArtifactSha256 -ine $next.ArtifactSha256 -or $record.ContentVersion -eq $parent.ContentVersion -or $record.FileId -eq $parent.FileId)) { throw 'New content must not reuse a parent artifact, content version or file checkpoint.' }
    foreach ($item in @(@{ Id = $parent.AppId; Path = '/v1.0/deviceAppManagement/mobileApps'; Key = 'windows.branding.assets'; Type = '#microsoft.graph.win32LobApp' },@{ Id = $parent.PolicyId; Path = '/v1.0/deviceManagement/deviceConfigurations'; Key = 'windows.branding.corporate'; Type = '#microsoft.graph.windows10CustomConfiguration' })) {
        $current = & $Request 'GET' ($item.Path + '/' + $item.Id) $null
        $assignments = & $Request 'GET' ($item.Path + '/' + $item.Id + '/assignments') $null
        if (-not $current -or [string]$current.id -ine [string]$item.Id -or $current['@odata.type'] -cne $item.Type -or -not ([string]$current.description).Contains('LeafIT source key: ' + $item.Key + '.') -or -not $assignments -or -not $assignments.Contains('value') -or $assignments['@odata.nextLink'] -or @($assignments.value).Count) { throw 'Migration ownership, identity or unassigned state changed.' }
        if ($CandidateSpecifications.Count) {
            $candidate = @($CandidateSpecifications | Where-Object Key -CEQ $item.Key)
            if ($candidate.Count -ne 1 -or $candidate[0].Path -cne $item.Path -or $candidate[0].Body['@odata.type'] -cne $item.Type) { throw 'Final candidate verification requires exact logical keys, native paths and types.' }
            $current = Resolve-LeafIntuneOwnedWallpaperReadback $candidate[0] $current $Request
            $owned = ConvertTo-LeafIntuneOwnedValue $candidate[0].Body $current
            if (-not [Text.Json.Nodes.JsonNode]::DeepEquals([Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $candidate[0].Body -Depth 60 -Compress)),[Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $owned -Depth 60 -Compress)))) { throw 'Candidate owned fields changed before final publication readback; completion is not accepted.' }
        }
        if ($item.Key -eq 'windows.branding.assets') {
            $replacementActive = $record -and $record.ContentVersion -and [string]$current.committedContentVersion -ceq [string]$record.ContentVersion -and $record.Stage -in @('PublishPending','Published')
            $baselineActive = [string]$current.committedContentVersion -ceq [string]$parent.ContentVersion -and $current.publishingState -eq 'published'
            if (-not $baselineActive -and -not $replacementActive) { throw 'The active content version changed outside this migration.' }
        }
    }
    $oldFilePath = '/v1.0/deviceAppManagement/mobileApps/' + $parent.AppId + '/microsoft.graph.win32LobApp/contentVersions/' + $parent.ContentVersion + '/files/' + $parent.FileId
    $oldFile = & $Request 'GET' $oldFilePath $null
    if (-not $oldFile -or [string]$oldFile.id -ine [string]$parent.FileId -or $oldFile.isCommitted -ne $true -or $oldFile.uploadState -ne 'commitFileSuccess') { throw 'The retained previous committed file is no longer verified.' }
}

function Invoke-LeafIntuneMigratedContent {
    param(
        [Parameter(Mandatory)][Collections.IDictionary]$Migration,
        [Parameter(Mandatory)][Collections.IDictionary]$Package,
        [Parameter(Mandatory)][scriptblock]$Request,
        [Parameter(Mandatory)][scriptblock]$Send,
        [Parameter(Mandatory)][scriptblock]$SaveMigration,
        [object[]]$CandidateSpecifications = @()
    )
    $ErrorActionPreference = 'Stop'
    $appKey = 'windows.branding.assets'
    $policyKey = 'windows.branding.corporate'
    $parent = $Migration.Previous
    $next = $Migration.Binding
    $objects = $Migration.Objects
    if ($Migration.SchemaVersion -ne 1 -or -not $parent -or -not $next -or $objects[$appKey].ObjectId -ine $parent.AppId -or $objects[$policyKey].ObjectId -ine $parent.PolicyId -or $next.ArtifactSha256 -ieq $parent.ArtifactSha256 -or $next.DefinitionSha256 -ieq $parent.DefinitionSha256) { throw 'A distinct, validated child journal retaining both baseline object identities is required.' }
    $migrationTransport = $Request
    $migrationSend = $Send
    $migrationSave = $SaveMigration
    $assertBaseline = { Assert-LeafIntuneMigrationBaseline $Migration $migrationTransport }
    $assertPublication = { Assert-LeafIntuneMigrationBaseline $Migration $migrationTransport $CandidateSpecifications }
    $guardedRequest = {
        param($method,$path,$body)
        if ($method -notin @('GET','POST','PATCH')) { throw 'Migration never deletes native objects or old content.' }
        if ($method -ne 'GET') { $null = & $assertBaseline }
        & $migrationTransport $method $path $body
    }
    $guardedSend = { param($method,$uri,$bytes,$headers) $null = & $assertBaseline; & $migrationSend $method $uri $bytes $headers }
    $save = { param($state) $Migration.Objects = $state; $null = & $migrationSave $Migration }
    $null = & $assertBaseline
    return Invoke-LeafIntuneNativeContent ([guid]$parent.AppId) $appKey $next.ArtifactSha256 $Package $Migration.Objects $guardedRequest $guardedSend $save -VerifyPublicationState $assertPublication
}

function Invoke-LeafIntuneGuardedMigration {
    param(
        [Parameter(Mandatory)][Collections.IDictionary]$Binding,
        [Parameter(Mandatory)][Collections.IDictionary]$Readiness,
        [Parameter(Mandatory)][Collections.IDictionary]$Preview,
        [Parameter(Mandatory)][string]$PreviewSha256,
        [Parameter(Mandatory)][object[]]$Specifications,
        [Parameter(Mandatory)][object[]]$BaselineSpecifications,
        [Parameter(Mandatory)][string]$LockPath,
        [Parameter(Mandatory)][scriptblock]$Refresh,
        [Parameter(Mandatory)][scriptblock]$Revalidate,
        [Parameter(Mandatory)][scriptblock]$ReadPrevious,
        [Parameter(Mandatory)][scriptblock]$ReadMigration,
        [Parameter(Mandatory)][scriptblock]$SaveMigration,
        [Parameter(Mandatory)][scriptblock]$Request,
        [Parameter(Mandatory)][scriptblock]$Send,
        [Collections.IDictionary]$Package,
        [scriptblock]$ReadPackage,
        [scriptblock]$SaveVerification
    )
    $ErrorActionPreference = 'Stop'
    if (($Package -and $ReadPackage) -or (-not $Package -and -not $ReadPackage)) { throw 'Provide exactly one validated package or deferred package reader.' }
    $execution = @{ Child = $null; Binding = $Binding; Readiness = $Readiness; Preview = $Preview; PreviewSha256 = $PreviewSha256; Specifications = $Specifications; BaselineSpecifications = $BaselineSpecifications; Revalidate = $Revalidate; ReadPrevious = $ReadPrevious; ReadMigration = $ReadMigration; SaveMigration = $SaveMigration; Request = $Request; Send = $Send; Package = $Package; ReadPackage = $ReadPackage; SaveVerification = $SaveVerification }
    $counts = @{ ObjectMutationRequests = 0; StorageRequests = 0 }
    $assertPrevious = {
        $documents = & $execution.ReadPrevious
        if ($documents.Journal.Sha256 -ine $execution.Binding.PreviousJournalSha256 -or $documents.Verification.Sha256 -ine $execution.Binding.PreviousVerificationSha256 -or $documents.Verification.Value.Binding.SubscriptionId -ine $execution.Binding.SubscriptionId) { throw 'Migration parent evidence changed or belongs to a different subscription.' }
        $previousJournal = $documents.Journal.Value
        $previousVerification = $documents.Verification.Value
        foreach ($field in @('TenantId','DefinitionSha256','ArtifactSha256')) {
            if ([string]::IsNullOrWhiteSpace([string]$previousJournal.Binding[$field]) -or $previousJournal.Binding[$field] -ine $previousVerification.Binding[$field]) { throw 'Migration parent journal and verification bindings differ.' }
        }
        if ($previousJournal.SchemaVersion -ne 1 -or $previousJournal.Binding.TenantId -ine $execution.Binding.TenantId -or $previousVerification.ReadbackComplete -ne $true -or $previousVerification.RepeatedNoChange -ne $true -or $previousVerification.ObjectMutationRequests -ne 0 -or $previousVerification.StorageRequests -ne 0 -or $previousVerification.AssignmentsChanged -ne $false) { throw 'Migration requires the unchanged verified zero-write parent baseline.' }
        if ($execution.Child) {
            $parentContent = $previousJournal.Objects['content:windows.branding.assets']
            $expectedParent = @{ JournalSha256 = $execution.Binding.PreviousJournalSha256.ToLowerInvariant(); DefinitionSha256 = $previousJournal.Binding.DefinitionSha256; ArtifactSha256 = $previousJournal.Binding.ArtifactSha256; AppId = $previousJournal.Objects['windows.branding.assets'].ObjectId; PolicyId = $previousJournal.Objects['windows.branding.corporate'].ObjectId; ContentVersion = $parentContent.ContentVersion; FileId = $parentContent.FileId }
            foreach ($field in @('TenantId','DefinitionSha256','ArtifactSha256')) {
                if ($execution.Child.Binding[$field] -ine $execution.Binding[$field]) { throw 'Migration child binding differs from its approved candidate.' }
            }
            if ($execution.Child.SchemaVersion -ne 1 -or -not [Text.Json.Nodes.JsonNode]::DeepEquals([Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $expectedParent -Depth 10 -Compress)),[Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $execution.Child.Previous -Depth 10 -Compress)))) { throw 'Migration child provenance differs from the immutable parent evidence.' }
        }
        return $documents
    }
    $readState = {
        $documents = & $assertPrevious
        $child = & $execution.ReadMigration
        if ($null -eq $child) { $child = New-LeafIntuneNativeMigration $documents.Journal.Value $documents.Verification.Value $execution.Binding $documents.Journal.Sha256 $execution.BaselineSpecifications $execution.Request }
        $execution.Child = $child
        $null = & $assertPrevious
        return $child.Objects
    }
    $assertWrite = {
        $null = & $execution.Revalidate
        Assert-LeafIntuneExecutorApproval $execution.Binding $execution.Readiness $execution.PreviewSha256 $execution.Preview -Migration110
        $null = & $assertPrevious
        Assert-LeafIntuneMigrationBaseline $execution.Child $execution.Request
    }
    $guardedRequest = {
        param($method,$path,$body)
        if ($method -ne 'GET') { $null = & $assertWrite; $counts.ObjectMutationRequests++ }
        & $execution.Request $method $path $body
    }
    $guardedSend = {
        param($method,$uri,$bytes,$headers)
        $null = & $assertWrite
        $counts.StorageRequests++
        & $execution.Send $method $uri $bytes $headers
    }
    $saveObjects = { param($state) $execution.Child.Objects = $state; $null = & $execution.SaveMigration $execution.Child }
    $operation = {
        $null = & $assertWrite
        try {
            if ($execution.ReadPackage) {
                $execution.Package = & $execution.ReadPackage
                if ($execution.Package -isnot [Collections.IDictionary]) { throw 'The deferred reader must return a validated native package.' }
            }
            $null = & $execution.SaveMigration $execution.Child
            $results = [Collections.Generic.List[object]]::new()
            foreach ($specification in $execution.Specifications) {
                $null = & $assertWrite
                $result = Invoke-LeafIntuneNativeObject $specification $execution.Child.Objects $guardedRequest $saveObjects
                $results.Add(@{ Key = $specification.Key; Action = $result.Action })
            }
            $content = Invoke-LeafIntuneMigratedContent $execution.Child $execution.Package $guardedRequest $guardedSend $execution.SaveMigration -CandidateSpecifications $execution.Specifications
            $results.Add(@{ Key = 'windows.branding.assets'; Action = $content.Action })
            $verification = @{ TimeUtc = [DateTimeOffset]::UtcNow.ToString('o'); Mode = 'UnassignedNativeMigration110'; Binding = $execution.Binding; Results = $results.ToArray(); ObjectMutationRequests = $counts.ObjectMutationRequests; StorageRequests = $counts.StorageRequests; ReadbackComplete = @($results | Where-Object { $_.Action -notin @('NoChange','UpdatedUnassigned','PublishedUnassigned') }).Count -eq 0; RepeatedNoChange = @($results | Where-Object Action -NE 'NoChange').Count -eq 0 -and $counts.ObjectMutationRequests -eq 0 -and $counts.StorageRequests -eq 0; AssignmentsChanged = $false; DeviceAcceptance = 'DeferredNoDevices' }
            if ($execution.SaveVerification) { $null = & $execution.SaveVerification $verification }
            return $verification
        } finally {
            if ($execution.ReadPackage -and $execution.Package) {
                if ($execution.Package.Stream) { $execution.Package.Stream.Dispose() }
                if ($execution.Package.Archive) { $execution.Package.Archive.Dispose() }
                if ($execution.Package.FileEncryptionInfo) { $execution.Package.FileEncryptionInfo.Clear() }
            }
        }
    }
    return Invoke-LeafIntuneGuardedExecutor $Binding $Readiness $Preview $PreviewSha256 $Specifications $LockPath $Refresh $Revalidate $operation -ReadState $readState -Migration110
}

if ($migrationChecksRequested) {
    $appKey = 'windows.branding.assets'
    $policyKey = 'windows.branding.corporate'
    $appId = [guid]::NewGuid().ToString()
    $policyId = [guid]::NewGuid().ToString()
    $fileId = [guid]::NewGuid().ToString()
    $tenant = [guid]::NewGuid().ToString()
    $previousBinding = @{ TenantId = $tenant; DefinitionSha256 = 'a' * 64; ArtifactSha256 = 'b' * 64 }
    $nextBinding = @{ TenantId = $tenant; DefinitionSha256 = 'c' * 64; ArtifactSha256 = 'd' * 64 }
    $journal = @{ SchemaVersion = 1; Binding = $previousBinding; Objects = @{ $appKey = @{ Stage = 'ObjectVerified'; ObjectId = $appId }; $policyKey = @{ Stage = 'ObjectVerified'; ObjectId = $policyId }; ('content:' + $appKey) = @{ Stage = 'Published'; AppId = $appId; ArtifactSha256 = $previousBinding.ArtifactSha256; ContentVersion = '1'; FileId = $fileId } } }
    $verification = @{ Binding = $previousBinding; ReadbackComplete = $true; RepeatedNoChange = $true; ObjectMutationRequests = 0; StorageRequests = 0; AssignmentsChanged = $false }
    $specifications = @(
        @{ Key = $appKey; Path = '/v1.0/deviceAppManagement/mobileApps'; Body = @{ '@odata.type' = '#microsoft.graph.win32LobApp'; description = 'LeafIT source key: windows.branding.assets.'; displayName = 'App' } },
        @{ Key = $policyKey; Path = '/v1.0/deviceManagement/deviceConfigurations'; Body = @{ '@odata.type' = '#microsoft.graph.windows10CustomConfiguration'; description = 'LeafIT source key: windows.branding.corporate.'; displayName = 'Policy'; omaSettings = @(@{ omaUri = './Vendor/MSFT/Personalization/DesktopImageUrl'; value = 'file:///C:/ProgramData/LeafIT/Branding/wallpaper.png' }) } }
    )
    $store = @{ Reads = 0; Assigned = $false; Versions = 0; Files = 0; Commits = 0; Patches = 0; Puts = 0; Saved = 0; UncertainVersionCreate = $false; ActivationDrift = ''; Activated = $false; LastSavedContentStage = ''; App = ($specifications[0].Body | ConvertTo-Json | ConvertFrom-Json -AsHashtable); Policy = ($specifications[1].Body | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable) }
    $store.App.id = $appId
    $store.App.publishingState = 'published'
    $store.App.committedContentVersion = '1'
    $store.Policy.id = $policyId
    $request = {
        param($method,$path,$body)
        if ($method -ne 'GET' -or $body) { throw 'Baseline migration construction must be read-only.' }
        $store.Reads++
        if ($path.EndsWith('/assignments')) { return @{ value = @(if ($store.Assigned) { @{ target = 'synthetic' } }) } }
        if ($path.Contains('/files/')) { return @{ id = $fileId; isCommitted = $true; uploadState = 'commitFileSuccess' } }
        if ($path.EndsWith($appId)) { return $store.App }
        if ($path.EndsWith($policyId)) { return $store.Policy }
        throw 'Unexpected synthetic baseline read.'
    }.GetNewClosure()
    $before = $journal | ConvertTo-Json -Depth 30 -Compress
    $migration = New-LeafIntuneNativeMigration $journal $verification $nextBinding ('e' * 64) $specifications $request
    if ($migration.Binding.ArtifactSha256 -cne $nextBinding.ArtifactSha256 -or $migration.Objects.Count -ne 2 -or $migration.Objects.Contains('content:' + $appKey) -or $migration.Previous.ContentVersion -cne '1' -or ($journal | ConvertTo-Json -Depth 30 -Compress) -cne $before) { throw 'Migration must preserve the old published journal and must not reuse its content upload record.' }
    $store.Assigned = $true
    $rejected = $false
    try { $null = New-LeafIntuneNativeMigration $journal $verification $nextBinding ('e' * 64) $specifications $request } catch { $rejected = $true }
    if (-not $rejected) { throw 'Assigned baseline objects must not migrate.' }
    $store.Assigned = $false
    $store.App.committedContentVersion = 'external'
    $rejected = $false
    try { $null = New-LeafIntuneNativeMigration $journal $verification $nextBinding ('e' * 64) $specifications $request } catch { $rejected = $true }
    if (-not $rejected) { throw 'Changed committed baseline content must block migration.' }
    $store.App.committedContentVersion = '1'
    $nextBinding.TenantId = [guid]::NewGuid().ToString()
    $reads = $store.Reads
    $rejected = $false
    try { $null = New-LeafIntuneNativeMigration $journal $verification $nextBinding ('e' * 64) $specifications $request } catch { $rejected = $true }
    if (-not $rejected -or $store.Reads -ne $reads) { throw 'A different tenant must be rejected before baseline transport.' }
    $lifecycleRequest = {
        param($method,$path,$body)
        if ($method -eq 'POST' -and $path.EndsWith('/contentVersions')) { $store.Versions++; if ($store.UncertainVersionCreate) { throw 'synthetic uncertain version create' }; return @{ id = '2' } }
        if ($method -eq 'POST' -and $path.EndsWith('/files')) {
            $store.Files++
            $store.NewFile = @{ id = [guid]::NewGuid().ToString(); name = $body.name; size = $body.size; sizeEncrypted = $body.sizeEncrypted; isCommitted = $false; uploadState = 'azureStorageUriRequestSuccess'; azureStorageUri = 'https://fixture.blob.core.windows.net/container/blob?sig=synthetic'; azureStorageUriExpirationDateTime = [DateTimeOffset]::UtcNow.AddHours(1) }
            return @{ id = $store.NewFile.id }
        }
        if ($method -eq 'POST' -and $path.EndsWith('/commit')) { $store.Commits++; $store.NewFile.uploadState = 'commitFilePending'; return $null }
        if ($method -eq 'PATCH') {
            if ($body['@odata.type'] -cne '#microsoft.graph.win32LobApp' -or $body.committedContentVersion -cne '2' -or $store.NewFile.isCommitted -ne $true) { throw 'Only a verified committed replacement may be activated.' }
            $store.Patches++; $store.App.committedContentVersion = '2'; $store.App.publishingState = if ($store.ActivationDrift) { 'published' } else { 'processing' }; $store.Activated = $true
            switch ($store.ActivationDrift) {
                'AppOwnership' { $store.App.description = 'Unmanaged after activation' }
                'PolicyOwnership' { $store.Policy.description = 'Unmanaged after activation' }
                'AppIdentity' { $store.App.id = [guid]::NewGuid().ToString() }
                'PolicyIdentity' { $store.Policy.id = [guid]::NewGuid().ToString() }
            }
            return $null
        }
        if ($method -ne 'GET') { throw 'No delete or unrelated mutation is supported.' }
        if ($path.EndsWith('/assignments')) {
            if ($store.Activated -and $store.ActivationDrift -eq 'UnknownAssignments' -and $path.Contains('/mobileApps/')) { return @{} }
            if ($store.Activated -and $store.ActivationDrift -eq 'PagedAssignments' -and $path.Contains('/mobileApps/')) { return @{ value = @(); '@odata.nextLink' = 'synthetic-unread-page' } }
            $assigned = $store.Assigned -or ($store.Activated -and (($store.ActivationDrift -eq 'AppAssignments' -and $path.Contains('/mobileApps/')) -or ($store.ActivationDrift -eq 'PolicyAssignments' -and $path.Contains('/deviceConfigurations/'))))
            return @{ value = @(if ($assigned) { @{ target = 'synthetic' } }) }
        }
        if ($path.Contains('/contentVersions/1/files/')) { return @{ id = $fileId; isCommitted = $true; uploadState = 'commitFileSuccess' } }
        if ($path.Contains('/contentVersions/2/files/')) { return $store.NewFile }
        if ($path.EndsWith($appId)) { return $store.App }
        if ($path.EndsWith($policyId)) { return $store.Policy }
        throw 'Unexpected synthetic migration read.'
    }.GetNewClosure()
    $send = {
        param($method,$uri,$bytes,$headers)
        if ($method -ne 'PUT' -or $store.App.committedContentVersion -cne '1' -or $headers.ContainsKey('Authorization')) { throw 'The old version must remain active during credential-isolated upload.' }
        $store.Puts++; return @{ StatusCode = 201 }
    }.GetNewClosure()
    $saveMigration = {
        param($value)
        $json = $value | ConvertTo-Json -Depth 30 -Compress
        if ($json -match '(?i)https?://|sig=|encryptionKey|macKey|fileEncryptionInfo' -or $value.Previous.ContentVersion -cne '1') { throw 'Parent provenance must remain intact and journals must be secret-free.' }
        $store.LastSavedContentStage = $value.Objects['content:windows.branding.assets'].Stage
        $store.Saved++
    }.GetNewClosure()
    $package = @{ Name = 'IntunePackage.intunewin'; Size = 1L; SizeEncrypted = 1L; Stream = [IO.MemoryStream]::new([byte[]]::new(1)); FileEncryptionInfo = @{ profileIdentifier = 'ProfileVersion1'; encryptionKey = 'synthetic-not-a-secret' } }
    try {
        $pending = Invoke-LeafIntuneMigratedContent $migration $package $lifecycleRequest $send $saveMigration
        if ($pending.Action -ne 'PendingCommit' -or $store.App.committedContentVersion -cne '1' -or $store.Versions -ne 1 -or $store.Puts -ne 2) { throw 'Changed-artifact upload must retain the previous active version until commit succeeds.' }
        $pending = Invoke-LeafIntuneMigratedContent $migration $package $lifecycleRequest $send $saveMigration
        if ($pending.Action -ne 'PendingCommit' -or $store.Versions -ne 1 -or $store.Commits -ne 1 -or $store.Puts -ne 2) { throw 'Pending migrated content must not create, upload or commit twice.' }
        $store.NewFile.isCommitted = $true
        $store.NewFile.uploadState = 'commitFileSuccess'
        $pending = Invoke-LeafIntuneMigratedContent $migration $package $lifecycleRequest $send $saveMigration
        if ($pending.Action -ne 'PendingPublication' -or $store.Patches -ne 1) { throw 'Migration activation must await actual published readback.' }
        $store.App.publishingState = 'published'
        $published = Invoke-LeafIntuneMigratedContent $migration $package $lifecycleRequest $send $saveMigration
        $again = Invoke-LeafIntuneMigratedContent $migration $package $lifecycleRequest $send $saveMigration
        if ($published.Action -ne 'PublishedUnassigned' -or $again.Action -ne 'NoChange' -or $store.Versions -ne 1 -or $store.Files -ne 1 -or $store.Commits -ne 1 -or $store.Patches -ne 1 -or $store.Puts -ne 2 -or ($journal | ConvertTo-Json -Depth 30 -Compress) -cne $before) { throw 'Migration must publish once, retain parent state and converge without duplicate operations.' }
        $store.App.committedContentVersion = 'external'
        $rejected = $false
        try { $null = Invoke-LeafIntuneMigratedContent $migration $package $lifecycleRequest $send $saveMigration } catch { $rejected = $true }
        if (-not $rejected -or $store.Patches -ne 1) { throw 'External activation drift must stop migration without repair or deletion.' }
        $store.App.committedContentVersion = '2'
        $store.Assigned = $true
        $rejected = $false
        try { $null = Invoke-LeafIntuneMigratedContent $migration $package $lifecycleRequest $send $saveMigration } catch { $rejected = $true }
        if (-not $rejected -or $store.Puts -ne 2 -or $store.Patches -ne 1) { throw 'Assignments introduced during migration must stop further mutation/upload.' }
        $store.Assigned = $false
        foreach ($drift in @('AppAssignments','PolicyAssignments','AppOwnership','PolicyOwnership','AppIdentity','PolicyIdentity','UnknownAssignments','PagedAssignments')) {
            $racingMigration = $migration | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
            $racingMigration.Objects['content:windows.branding.assets'].Stage = 'FileCommitted'
            $store.App = $specifications[0].Body | ConvertTo-Json | ConvertFrom-Json -AsHashtable
            $store.App.id = $appId
            $store.App.committedContentVersion = '1'
            $store.App.publishingState = 'published'
            $store.Policy = $specifications[1].Body | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable
            $store.Policy.id = $policyId
            $store.ActivationDrift = $drift
            $store.Activated = $false
            $patches = $store.Patches
            $rejected = $false
            try { $null = Invoke-LeafIntuneMigratedContent $racingMigration $package $lifecycleRequest $send $saveMigration } catch { $rejected = $true }
            if (-not $rejected -or $store.Patches -ne $patches + 1 -or $store.LastSavedContentStage -ne 'PublishPending' -or $racingMigration.Objects['content:windows.branding.assets'].Stage -ne 'PublishPending' -or $store.Puts -ne 2 -or $store.Commits -ne 1) { throw ('Activation-time drift must not be marked published, retried or reuploaded: ' + $drift) }
        }
        $store.ActivationDrift = ''
        $store.Activated = $false
        $uncertain = $migration | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
        $uncertain.Objects.Remove('content:windows.branding.assets')
        $store.App.committedContentVersion = '1'
        $store.UncertainVersionCreate = $true
        try { $null = Invoke-LeafIntuneMigratedContent $uncertain $package $lifecycleRequest $send $saveMigration } catch { }
        $versions = $store.Versions
        if ($uncertain.Objects['content:windows.branding.assets'].Stage -ne 'VersionCreatePending') { throw 'An uncertain new-version outcome must preserve its pending journal.' }
        $rejected = $false
        try { $null = Invoke-LeafIntuneMigratedContent $uncertain $package $lifecycleRequest $send $saveMigration } catch { $rejected = $true }
        if (-not $rejected -or $store.Versions -ne $versions) { throw 'An uncertain migration create must not repeat POST against a published old baseline.' }
    } finally { $package.Stream.Dispose() }
    $fixture = Join-Path ([IO.Path]::GetTempPath()) ('LeafIT-Native-Test-' + [guid]::NewGuid().ToString())
    $path = Join-Path $fixture 'state.json'
    try {
        Invoke-LeafIntuneNativeStateFile -Mode Write -Path $path -Binding $migration.Binding -State $migration.Objects -Previous $migration.Previous -Migration110 -IsolatedTest
        $restored = Invoke-LeafIntuneNativeStateFile -Path $path -Binding $migration.Binding -Migration110 -IsolatedTest
        if ($restored.Previous.JournalSha256 -cne ('e' * 64) -or $restored.Objects.Count -ne 3 -or $restored.Objects['content:windows.branding.assets'].Stage -ne 'Published' -or ($journal | ConvertTo-Json -Depth 30 -Compress) -cne $before) { throw 'Child journal persistence must preserve parent provenance and the new publication checkpoint without changing the baseline.' }
        $changedParent = $migration.Previous | ConvertTo-Json | ConvertFrom-Json -AsHashtable
        $changedParent.FileId = [guid]::NewGuid().ToString()
        $rejected = $false
        try { Invoke-LeafIntuneNativeStateFile -Mode Write -Path $path -Binding $migration.Binding -State $migration.Objects -Previous $changedParent -Migration110 -IsolatedTest } catch { $rejected = $true }
        if (-not $rejected) { throw 'A persisted migration parent identity must not be replaced.' }
        $rejected = $false
        try { $null = Invoke-LeafIntuneNativeStateFile -Path $path -Binding $migration.Binding -IsolatedTest } catch { $rejected = $true }
        if (-not $rejected) { throw 'A migration journal must not be accepted as the active baseline journal.' }
    } finally { if (Test-Path -LiteralPath $fixture) { Remove-Item -LiteralPath $fixture -Recurse -Force } }
    $fixture = Join-Path ([IO.Path]::GetTempPath()) ('LeafIT-Native-Test-' + [guid]::NewGuid().ToString())
    $executorJournalPath = Join-Path $fixture 'state.json'
    $lockPath = Join-Path $fixture 'target.lock'
    $executorBinding = @{ TenantId = $tenant; SubscriptionId = [guid]::NewGuid().ToString(); DefinitionSha256 = 'c' * 64; ArtifactSha256 = 'd' * 64; PreviousJournalSha256 = 'e' * 64; PreviousVerificationSha256 = 'f' * 64 }
    $executorVerification = $verification | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable
    $executorVerification.Binding.SubscriptionId = $executorBinding.SubscriptionId
    $executorDocuments = @{ Journal = @{ Sha256 = $executorBinding.PreviousJournalSha256; Value = $journal }; Verification = @{ Sha256 = $executorBinding.PreviousVerificationSha256; Value = $executorVerification } }
    $candidateSpecifications = @($specifications | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable)
    foreach ($specification in $candidateSpecifications) { $specification.Body.description += ' Candidate v1.1.0.' }
    $candidateSpecifications[0].Body.rules = @(@{ ruleType = 'detection'; scriptContent = 'reviewed-synthetic-detection' })
    $candidateSpecifications[1].Body.omaSettings += @{ omaUri = './Vendor/MSFT/Personalization/LockScreenImageUrl'; value = 'file:///C:/ProgramData/LeafIT/Branding/lock-screen.png' }
    $store.App = $specifications[0].Body | ConvertTo-Json | ConvertFrom-Json -AsHashtable
    $store.App.id = $appId
    $store.App.committedContentVersion = '1'
    $store.App.publishingState = 'published'
    $store.Policy = $specifications[1].Body | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable
    $store.Policy.id = $policyId
    $store.Versions = 0; $store.Files = 0; $store.Commits = 0; $store.Patches = 0; $store.Puts = 0; $store.UncertainVersionCreate = $false
    $executorCalls = @{ MetadataPatches = 0; RevokeAfterMetadata = $true; RevokeAfterStorage = $false; Validations = 0; LateOwnedDrift = ''; DriftInjected = $false }
    $encryptedFixtureSend = $send
    $previewHash = '9' * 64
    $executorReadiness = @{ authorizedWork = @{ tenantPolicyOrApplicationWrites = $true; assignments = $false }; migration110WriteGateReview = @{ localNativeWriterImplementationAuthorized = $true; unsignedDetectionApproved = $true; enforceSignatureCheck = $false; definitionSha256 = $executorBinding.DefinitionSha256; artifactSha256 = $executorBinding.ArtifactSha256; freshObjectWriteApprovalGranted = $true; tenantPolicyOrApplicationWritesAuthorized = $true; readyForApply = $true; objectWriteApproval = @{ Granted = $true; Scope = 'UnassignedAppAndPolicyMigration110'; TenantId = $executorBinding.TenantId; SubscriptionId = $executorBinding.SubscriptionId; DefinitionSha256 = $executorBinding.DefinitionSha256; ArtifactSha256 = $executorBinding.ArtifactSha256; PreviewSha256 = $previewHash; PreviousJournalSha256 = $executorBinding.PreviousJournalSha256; PreviousVerificationSha256 = $executorBinding.PreviousVerificationSha256; ExpiresUtc = [DateTimeOffset]::UtcNow.AddMinutes(30).ToString('o') } } }
    $refresh = {
        $objects = @(foreach ($specification in $candidateSpecifications) {
            $actual = if ($specification.Key -eq 'windows.branding.assets') { $store.App } else { $store.Policy }
            $owned = ConvertTo-LeafIntuneOwnedValue $specification.Body $actual
            $same = [Text.Json.Nodes.JsonNode]::DeepEquals([Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $specification.Body -Depth 30 -Compress)),[Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $owned -Depth 30 -Compress)))
            @{ Key = $specification.Key; ApiPath = $specification.Path; ProposedOwnedFields = $specification.Body; CurrentOwnedFields = $owned; IntendedAssignments = @(); ReadStatus = @{ CollectionComplete = $true; DetailsAndAssignmentsComplete = $true }; Plan = @{ Key = $specification.Key; MatchedId = $actual.id; Action = if ($same) { 'NoOwnedFieldChanges' } else { 'UpdateOwnedUnassigned' }; AssignmentsChanged = $false } }
        })
        return @{ Mode = 'ReadOnlyDraftPreview'; DraftOnly = $true; PackageVersion = '1.1.0'; ApplyImplemented = $false; TenantApplyAllowed = $false; TargetVerified = $true; PackageProvenanceVerified = $true; DefinitionHash = $executorBinding.DefinitionSha256; PackageArtifactSha256 = $executorBinding.ArtifactSha256; TenantChangesPerformed = $false; AssignmentsChanged = $false; TimeUtc = [DateTimeOffset]::UtcNow.ToString('o'); TargetBinding = @{ TenantId = $executorBinding.TenantId; SubscriptionId = $executorBinding.SubscriptionId }; ObjectPlansBlocked = 0; Objects = $objects }
    }
    $executorPreview = & $refresh
    $revalidate = {
        $executorCalls.Validations++
        $held = $false
        try { $competing = Enter-LeafIntuneExecutorLock $lockPath; $competing.Dispose() } catch { $held = $true }
        if (-not $held) { throw 'Migration revalidation and all mutations must remain inside the held target lock.' }
    }
    $readPrevious = { return $executorDocuments }
    $readMigration = { if (Test-Path -LiteralPath $executorJournalPath) { Invoke-LeafIntuneNativeStateFile -Path $executorJournalPath -Binding $executorBinding -Migration110 -IsolatedTest } }
    $persistMigration = { param($value) Invoke-LeafIntuneNativeStateFile -Mode Write -Path $executorJournalPath -Binding $executorBinding -State $value.Objects -Previous $value.Previous -Migration110 -IsolatedTest }
    $executorRequest = {
        param($method,$requestPath,$body)
        if ($method -ne 'GET') { $null = & $revalidate }
        if ($method -eq 'GET' -and $requestPath.Contains('?$select=')) { return @{ value = @(if ($requestPath.StartsWith('/v1.0/deviceAppManagement/mobileApps')) { $store.App } else { $store.Policy }) } }
        if ($method -eq 'PATCH' -and -not $body.Contains('committedContentVersion')) {
            $actual = if ($requestPath.EndsWith($appId)) { $store.App } elseif ($requestPath.EndsWith($policyId)) { $store.Policy } else { throw 'Unexpected metadata update identity.' }
            foreach ($field in $body.Keys) { $actual[$field] = $body[$field] }
            $executorCalls.MetadataPatches++
            if ($executorCalls.RevokeAfterMetadata) { $executorCalls.RevokeAfterMetadata = $false; $executorReadiness.migration110WriteGateReview.objectWriteApproval.Granted = $false }
            return $null
        }
        $response = & $lifecycleRequest $method $requestPath $body
        if ($method -eq 'GET' -and $requestPath.Contains('/contentVersions/2/files/') -and $executorCalls.LateOwnedDrift -and -not $executorCalls.DriftInjected) {
            switch ($executorCalls.LateOwnedDrift) {
                'AppDetection' { $store.App.rules[0].scriptContent = 'changed-synthetic-detection' }
                'PolicyValue' { $store.Policy.omaSettings[1].value = 'file:///C:/ProgramData/LeafIT/Branding/not-reviewed.png' }
                'PolicyMissingSetting' { $store.Policy.omaSettings = @($store.Policy.omaSettings[0]) }
                'PolicySettingOrder' { $store.Policy.omaSettings = @($store.Policy.omaSettings[1],$store.Policy.omaSettings[0]) }
                'UnownedAppDefault' { $store.App.rules[0].serviceAddedDefault = $true }
            }
            $executorCalls.DriftInjected = $true
        }
        return $response
    }
    $executorSend = {
        param($method,$uri,$bytes,$headers)
        $null = & $revalidate
        $response = & $encryptedFixtureSend $method $uri $bytes $headers
        if ($executorCalls.RevokeAfterStorage) { $executorCalls.RevokeAfterStorage = $false; $executorReadiness.migration110WriteGateReview.objectWriteApproval.Granted = $false }
        return $response
    }
    $executorPackage = @{ Name = 'IntunePackage.intunewin'; Size = 1L; SizeEncrypted = 1L; Stream = [IO.MemoryStream]::new([byte[]]::new(1)); FileEncryptionInfo = @{ profileIdentifier = 'ProfileVersion1'; encryptionKey = 'synthetic-not-a-secret' } }
    $invoke = { Invoke-LeafIntuneGuardedMigration $executorBinding $executorReadiness $executorPreview $previewHash $candidateSpecifications $specifications $lockPath $refresh $revalidate $readPrevious $readMigration $persistMigration $executorRequest $executorSend $executorPackage }
    try {
        $executorDocuments.Journal.Sha256 = '0' * 64
        $rejected = $false
        try { $null = & $invoke } catch { $rejected = $true }
        if (-not $rejected -or (Test-Path $executorJournalPath) -or $executorCalls.MetadataPatches) { throw 'Changed parent bytes must stop before child creation or writes.' }
        $executorDocuments.Journal.Sha256 = $executorBinding.PreviousJournalSha256
        $rejected = $false
        try { $null = & $invoke } catch { $rejected = $true; $metadataFailure = $_.Exception.Message }
        if (-not $rejected -or $executorCalls.MetadataPatches -ne 1 -or $store.Versions) { throw ('Revocation after the first metadata update must stop the next operation. Synthetic failure: ' + $metadataFailure) }
        $stoppedMigration = & $readMigration
        if ($stoppedMigration.Objects['windows.branding.corporate'].Stage -cne 'ObjectVerified') { throw 'Revoked approval must stop before the untouched policy receives a pending checkpoint.' }
        $executorReadiness.migration110WriteGateReview.objectWriteApproval.Granted = $true
        $executorCalls.RevokeAfterStorage = $true
        $rejected = $false
        try { $null = & $invoke } catch { $rejected = $true; $storageFailure = $_.Exception.Message }
        if (-not $rejected -or $executorCalls.MetadataPatches -ne 2 -or $store.Versions -ne 1 -or $store.Files -ne 1 -or $store.Puts -ne 1 -or $store.Commits) { throw ('Revocation between encrypted PUTs must stop further upload and commit. Synthetic failure: ' + $storageFailure) }
        $executorReadiness.migration110WriteGateReview.objectWriteApproval.Granted = $true
        $pending = & $invoke
        if ($pending.ReadbackComplete -or $pending.Results[-1].Action -ne 'PendingCommit' -or $store.Versions -ne 1 -or $store.Commits -ne 1) { throw 'The guarded migration must resume only its checkpointed upload and preserve pending commit.' }
        $store.NewFile.isCommitted = $true
        $store.NewFile.uploadState = 'commitFileSuccess'
        $pending = & $invoke
        if ($pending.ReadbackComplete -or $pending.Results[-1].Action -ne 'PendingPublication' -or $store.Patches -ne 1) { throw 'Guarded migration must not report processing publication as complete.' }
        $store.App.publishingState = 'published'
        $published = & $invoke
        $again = & $invoke
        if (-not $published.ReadbackComplete -or -not $again.RepeatedNoChange -or $again.ObjectMutationRequests -or $again.StorageRequests -or $executorCalls.MetadataPatches -ne 2 -or $store.Versions -ne 1 -or $store.Files -ne 1 -or $store.Commits -ne 1 -or $store.Patches -ne 1 -or ($journal | ConvertTo-Json -Depth 30 -Compress) -cne $before) { throw 'Guarded metadata/content migration must converge with zero repeated writes and unchanged parent journal.' }
        $convergedChild = & $readMigration
        $convergedApp = $store.App | ConvertTo-Json -Depth 30 -Compress
        $convergedPolicy = $store.Policy | ConvertTo-Json -Depth 30 -Compress
        $readerFixture = @{ Calls = 0; Package = $null; Verifications = 0 }
        $saveVerification = {
            param($value)
            $null = & $revalidate
            if ($value.Mode -cne 'UnassignedNativeMigration110' -or $value.Binding.PreviousJournalSha256 -cne $executorBinding.PreviousJournalSha256 -or -not $value.RepeatedNoChange) { throw 'Migration evidence must retain exact parent binding and verified result inside the lock.' }
            $readerFixture.Verifications++
        }
        $readPackage = {
            $null = & $revalidate
            $readerFixture.Calls++
            $readerFixture.Package = @{ Name = 'IntunePackage.intunewin'; Size = 1L; SizeEncrypted = 1L; Stream = [IO.MemoryStream]::new([byte[]]::new(1)); Archive = [IO.MemoryStream]::new(); FileEncryptionInfo = @{ profileIdentifier = 'ProfileVersion1'; encryptionKey = 'synthetic-not-a-secret' } }
            return $readerFixture.Package
        }
        $deferred = Invoke-LeafIntuneGuardedMigration $executorBinding $executorReadiness $executorPreview $previewHash $candidateSpecifications $specifications $lockPath $refresh $revalidate $readPrevious $readMigration $persistMigration $executorRequest $executorSend -ReadPackage $readPackage -SaveVerification $saveVerification
        if (-not $deferred.RepeatedNoChange -or $readerFixture.Calls -ne 1 -or $readerFixture.Verifications -ne 1 -or $readerFixture.Package.Stream.CanRead -or $readerFixture.Package.Archive.CanRead -or $readerFixture.Package.FileEncryptionInfo.Count) { throw 'Deferred package reading/evidence must stay inside the lock and dispose streams/encryption metadata after success.' }
        $rejected = $false
        try {
            $null = Invoke-LeafIntuneGuardedMigration $executorBinding $executorReadiness $executorPreview $previewHash $candidateSpecifications $specifications $lockPath $refresh $revalidate $readPrevious $readMigration { param($value) throw 'synthetic checkpoint failure after package open' } $executorRequest $executorSend -ReadPackage $readPackage
        } catch { if ($_.Exception.Message -cne 'synthetic checkpoint failure after package open') { throw }; $rejected = $true }
        if (-not $rejected -or $readerFixture.Calls -ne 2 -or $readerFixture.Package.Stream.CanRead -or $readerFixture.Package.Archive.CanRead -or $readerFixture.Package.FileEncryptionInfo.Count) { throw 'Deferred package streams/encryption metadata must also be released after operation failure.' }
        foreach ($phase in @('FileCommitted','Published')) {
            foreach ($drift in @('AppDetection','PolicyValue','PolicyMissingSetting','PolicySettingOrder','UnownedAppDefault')) {
                $store.App = $convergedApp | ConvertFrom-Json -AsHashtable
                $store.Policy = $convergedPolicy | ConvertFrom-Json -AsHashtable
                $store.App.committedContentVersion = if ($phase -eq 'FileCommitted') { '1' } else { '2' }
                $store.ActivationDrift = 'ImmediatePublication'
                $executorCalls.LateOwnedDrift = $drift
                $executorCalls.DriftInjected = $false
                $racingChild = $convergedChild | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
                $racingChild.Objects['content:windows.branding.assets'].Stage = $phase
                $null = & $persistMigration $racingChild
                $patches = $store.Patches
                $puts = $store.Puts
                $commits = $store.Commits
                $rejected = $false
                try { $raceResult = & $invoke } catch {
                    if ($_.Exception.Message -cne 'Candidate owned fields changed before final publication readback; completion is not accepted.') { throw }
                    $rejected = $true
                }
                $shouldReject = $drift -ne 'UnownedAppDefault'
                if (-not $executorCalls.DriftInjected -or $rejected -ne $shouldReject -or $store.Puts -ne $puts -or $store.Commits -ne $commits -or $store.Patches -ne ($patches + [int]($phase -eq 'FileCommitted'))) { throw 'Final candidate readback must detect only owned drift without replaying upload, commit or activation.' }
                $savedRace = & $readMigration
                $expectedStage = if ($shouldReject -and $phase -eq 'FileCommitted') { 'PublishPending' } else { 'Published' }
                if ($savedRace.Objects['content:windows.branding.assets'].Stage -cne $expectedStage) { throw 'Rejected final owned fields must not advance or erase the publication checkpoint.' }
                if (-not $shouldReject -and (-not $raceResult.ReadbackComplete -or ($phase -eq 'Published' -and -not $raceResult.RepeatedNoChange))) { throw 'Unowned service defaults must remain excluded from candidate comparison.' }
            }
        }
        $released = Enter-LeafIntuneExecutorLock $lockPath
        $released.Dispose()
    } finally { $executorPackage.Stream.Dispose(); if (Test-Path -LiteralPath $fixture) { Remove-Item -LiteralPath $fixture -Recurse -Force } }
    [pscustomobject]@{ OfflineMigrationConstructionVerified = $true; PreviousPublishedJournalUnchanged = $true; OldUploadCheckpointNotReused = $true; BaselineIdentityAssignmentsAndContentChecked = $true; SeparateAtomicChildJournalVerified = $true; ImmutableParentMetadataVerified = $true; PreviousVersionRetainedUntilCommitVerified = $true; NewVersionCommitPublicationAndNoChangeVerified = $true; PendingMigrationReplayAndExternalDriftBlocked = $true; UncertainMigrationCreateReplayBlocked = $true; PostActivationAssignmentOwnershipAndIdentityDriftBlocked = $true; UnknownFinalAssignmentReadBlocked = $true; FailedFinalReadbackRetainsPublishPending = $true; GuardedMigrationLifecycleVerified = $true; MigrationParentEvidenceBindingVerified = $true; MigrationApprovalRevocationBeforeEveryWriteVerified = $true; MigrationRepeatedZeroWriteNoChangeVerified = $true; FinalCandidateOwnedFieldsVerified = $true; LateOwnedDriftPublicationAndNoChangeBlocked = $true; UnownedFinalServiceDefaultsIgnored = $true; DeferredPackageReadInsideLockVerified = $true; PackageReleasedAfterSuccessAndFailureVerified = $true; MigrationVerificationInsideLockVerified = $true; TenantAccess = $false; TenantChangesPerformed = $false }
}