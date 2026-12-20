#requires -Version 7.6
[CmdletBinding()]
param([switch]$Package, [switch]$Writer, [switch]$Executor, [switch]$Draft, [switch]$Migration, [switch]$Policies)

$ErrorActionPreference = 'Stop'
if ($Policies) {
    if ($Package -or $Writer -or $Executor -or $Draft -or $Migration) { throw 'The separate policy catalog check cannot be combined with branding package modes.' }
    & (Join-Path $PSScriptRoot 'Policies.ps1') -CheckOnly
    return
}
$repo = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$migrationVerified = $false
if ($Migration) {
    $migrationChecks = & (Join-Path $PSScriptRoot 'Migration.ps1') -CheckOnly
    if (-not $migrationChecks.OfflineMigrationConstructionVerified -or -not $migrationChecks.SeparateAtomicChildJournalVerified -or -not $migrationChecks.NewVersionCommitPublicationAndNoChangeVerified -or -not $migrationChecks.UncertainMigrationCreateReplayBlocked -or -not $migrationChecks.PostActivationAssignmentOwnershipAndIdentityDriftBlocked -or -not $migrationChecks.UnknownFinalAssignmentReadBlocked -or -not $migrationChecks.FailedFinalReadbackRetainsPublishPending -or -not $migrationChecks.GuardedMigrationLifecycleVerified -or -not $migrationChecks.MigrationParentEvidenceBindingVerified -or -not $migrationChecks.MigrationApprovalRevocationBeforeEveryWriteVerified -or -not $migrationChecks.MigrationRepeatedZeroWriteNoChangeVerified -or -not $migrationChecks.FinalCandidateOwnedFieldsVerified -or -not $migrationChecks.LateOwnedDriftPublicationAndNoChangeBlocked -or -not $migrationChecks.UnownedFinalServiceDefaultsIgnored -or $migrationChecks.TenantAccess -or $migrationChecks.TenantChangesPerformed) { throw 'Guarded content/journal migration, approval revocation and complete candidate-owned final readback checks must pass entirely offline.' }
    $migrationVerified = $true
    $adapterChecks = & (Join-Path $PSScriptRoot 'Deploy.ps1') -Migration110 -CheckOnly
    if (-not $adapterChecks.MigrationAdapterChecksRequested -or -not $adapterChecks.MigrationParentBindingVerified -or -not $adapterChecks.LockedPackageAndEvidenceHandoffVerified -or -not $adapterChecks.RawBoundedDocumentReaderVerified -or -not $adapterChecks.MockedActualAdapterCallbacksVerified -or -not $adapterChecks.LocalMigrationReceiptRecorderVerified -or -not $adapterChecks.ReadinessWritersSerializedVerified -or -not $adapterChecks.LateReadinessWriterBlockedVerified -or -not $adapterChecks.MigrationReceiptCliGuardsVerified -or -not $adapterChecks.MigrationReceiptCliRoutingVerified -or -not $adapterChecks.MigrationDesignRecordingAndRepeatVerified -or -not $adapterChecks.MigrationApplyCliRoutingVerified -or -not $adapterChecks.ConsumedMigrationReceiptClosedAndRepeatVerified -or -not $adapterChecks.MigrationApplyImplemented -or $adapterChecks.TenantAccess -or $adapterChecks.TenantChangesPerformed) { throw 'The design, receipt, closure and guarded migration apply CLI must pass using isolated fake boundaries, without real target inputs or tenant operations.' }
}
if ($Draft) {
    if ($Writer -or $Executor) { throw 'The isolated draft is not a native writer/executor input.' }
    $draftPath = Join-Path $PSScriptRoot 'branding/drafts/1.1.0/desired.json'
    $draftDefinition = Get-Content -LiteralPath $draftPath -Raw | ConvertFrom-Json -AsHashtable
    if ($draftDefinition.schemaVersion -ne 1 -or $draftDefinition.preparationState -ne 'DraftUnassigned' -or $draftDefinition.tenantApplyAllowed -ne $false -or $draftDefinition.assignments -isnot [array] -or $draftDefinition.assignments.Count -or $draftDefinition.brandPackage.assignments -isnot [array] -or $draftDefinition.brandPackage.assignments.Count -or $draftDefinition.brandPackage.version -cne '1.1.0' -or $draftDefinition.assets.Count -ne 2 -or $draftDefinition.policies.Count -ne 1) { throw 'The v1.1.0 draft must remain isolated, two-image and unassigned.' }
    if ($draftDefinition.brandPackage.entryPoint -cne 'endpoint/intune/branding/drafts/1.1.0/BrandAssets.ps1' -or $draftDefinition.brandPackage.installBehavior -cne 'System' -or $draftDefinition.brandPackage.applicableArchitectures -cne 'x64' -or $draftDefinition.brandPackage.minimumSupportedWindowsRelease -cne 'Windows11_24H2' -or $draftDefinition.brandPackage.runDetectionAs32Bit -ne $false) { throw 'The draft must preserve the reviewed platform/system-context boundaries.' }
    $names = @($draftDefinition.assets | ForEach-Object fileName)
    if (@(Compare-Object @('wallpaper.png','lock-screen.png') $names).Count) { throw 'Unexpected or missing draft artwork.' }
    foreach ($asset in $draftDefinition.assets) {
        if ($asset.source -cne ('branding/exports/windows/' + $asset.fileName) -or $asset.destinationPath -cne ('C:\ProgramData\LeafIT\Branding\' + $asset.fileName) -or $asset.sha256 -notmatch '^[a-f0-9]{64}$' -or (Get-FileHash -LiteralPath (Join-Path $repo $asset.source) -Algorithm SHA256).Hash -ine $asset.sha256) { throw 'Draft source/destination/checksum validation failed.' }
    }
    $policy = $draftDefinition.policies[0]
    if ($policy.key -cne 'windows.branding.corporate' -or $policy.apiPath -cne '/v1.0/deviceManagement/deviceConfigurations' -or $policy.payload['@odata.type'] -cne '#microsoft.graph.windows10CustomConfiguration' -or $policy.payload.omaSettings.Count -ne 2 -or @($policy.payload.omaSettings | ForEach-Object omaUri | Sort-Object -Unique).Count -ne 2) { throw 'The draft must extend only the reviewed owned personalization profile.' }
    $expectedUris = @('DesktopImageUrl','LockScreenImageUrl')
    for ($index = 0; $index -lt 2; $index++) {
        $setting = $policy.payload.omaSettings[$index]
        if ($setting['@odata.type'] -cne '#microsoft.graph.omaSettingString' -or $setting.omaUri -cne ('./Vendor/MSFT/Personalization/' + $expectedUris[$index]) -or $setting.value -cne ([uri]$draftDefinition.assets[$index].destinationPath).AbsoluteUri) { throw 'The draft must reference the exact two owned local image files.' }
    }
    if (@(Compare-Object @('Enterprise','Education') @($policy.applicability.editions)).Count -or $policy.applicability.scope -cne 'Device' -or $draftDefinition.upgradeFrom.version -cne '1.0.0' -or $draftDefinition.upgradeFrom.requireMatchingInstalledWallpaper -ne $true -or $draftDefinition.upgradeFrom.adoptExistingLockScreenFile -ne $false) { throw 'Edition and strict previous-version ownership constraints are required.' }
    foreach ($excluded in @('Windows365Link','AvdMultiSession','PersonalWindows','WindowsServer','ProWithoutApprovedSpecialMode')) { if ($excluded -notin $policy.applicability.excludedScenarios) { throw 'A required draft scenario exclusion is missing.' } }
    if ($Package) {
        $runner = Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
        $fixture = Join-Path ([IO.Path]::GetTempPath()) ('LeafIT-BrandAssets-Test-' + [guid]::NewGuid().ToString())
        $target = Join-Path $fixture 'Branding'
        $content = Join-Path $fixture 'content'
        [void][IO.Directory]::CreateDirectory($content)
        try {
            Copy-Item -LiteralPath (Join-Path $repo $draftDefinition.brandPackage.entryPoint) -Destination (Join-Path $content 'BrandAssets.ps1')
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'branding/BrandAssets.cmd') -Destination $content
            foreach ($asset in $draftDefinition.assets) { Copy-Item -LiteralPath (Join-Path $repo $asset.source) -Destination $content }
            $wrapper = Join-Path $content 'BrandAssets.cmd'
            $arguments = @('-TargetRoot',$target,'-IsolatedTest')
            $output = @(& $wrapper @arguments)
            if ($LASTEXITCODE -ne 1 -or $output.Count) { throw 'Absent draft detection must be silent with exit 1.' }
            $draftLockSource = Join-Path $content 'lock-screen.png'
            [IO.File]::WriteAllText($draftLockSource,'unreviewed-source')
            $output = @(& $wrapper @arguments -Mode Install 2>$null)
            if ($LASTEXITCODE -ne 1 -or (Test-Path $target)) { throw 'Bad second-image source must fail before any target directory or receipt is created.' }
            Copy-Item -LiteralPath (Join-Path $repo $draftDefinition.assets[1].source) -Destination $draftLockSource -Force
            $output = @(& $wrapper @arguments -Mode Install)
            if ($LASTEXITCODE -ne 0 -or $output -notcontains 'Installed') { throw 'Fresh two-image draft installation failed.' }
            $output = @(& $wrapper @arguments)
            if ($LASTEXITCODE -ne 0 -or $output -notcontains 'LeafIT.Windows.BrandAssets 1.1.0') { throw 'Both images and the v1.1.0 receipt must be detected.' }
            $output = @(& $wrapper @arguments -Mode Install)
            if ($LASTEXITCODE -ne 0 -or $output -notcontains 'NoChange') { throw 'Repeat two-image installation must be NoChange.' }
            $lockImage = Join-Path $target 'lock-screen.png'
            $accessOnly = [Security.AccessControl.AccessControlSections]::Access
            $safeSddl = (Get-Acl -LiteralPath $lockImage).GetSecurityDescriptorSddlForm($accessOnly)
            $unsafeAcl = [Security.AccessControl.FileSecurity]::new()
            $unsafeAcl.SetSecurityDescriptorSddlForm($safeSddl,$accessOnly)
            $unsafeAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'),[Security.AccessControl.FileSystemRights]::Write,[Security.AccessControl.AccessControlType]::Allow))
            [IO.FileSystemAclExtensions]::SetAccessControl([IO.FileInfo]::new($lockImage),$unsafeAcl)
            $output = @(& $wrapper @arguments)
            if ($LASTEXITCODE -ne 1 -or $output.Count) { throw 'Draft detection must reject a lock-screen file writable by untrusted principals.' }
            $safeAcl = [Security.AccessControl.FileSecurity]::new()
            $safeAcl.SetSecurityDescriptorSddlForm($safeSddl,$accessOnly)
            [IO.FileSystemAclExtensions]::SetAccessControl([IO.FileInfo]::new($lockImage),$safeAcl)
            [IO.File]::WriteAllText($lockImage,'changed-draft-artwork')
            $output = @(& $wrapper @arguments -Mode Uninstall 2>$null)
            if ($LASTEXITCODE -ne 1 -or -not (Test-Path (Join-Path $target 'wallpaper.png')) -or (Get-Content $lockImage -Raw) -cne 'changed-draft-artwork') { throw 'Changed lock-screen artwork must prevent partial removal of either image.' }
            $output = @(& $wrapper @arguments -Mode Install)
            if ($LASTEXITCODE -ne 0 -or $output -notcontains 'Installed') { throw 'Owned changed draft artwork must be repairable from verified source.' }
            $unrelated = Join-Path $target 'unrelated.txt'
            [IO.File]::WriteAllText($unrelated,'keep-this-draft-fixture')
            $output = @(& $wrapper @arguments -Mode Uninstall)
            if ($LASTEXITCODE -ne 0 -or $output -notcontains 'Removed' -or (Get-Content $unrelated -Raw) -cne 'keep-this-draft-fixture') { throw 'Two-image removal must preserve unrelated files.' }
            $legacyRuntime = Join-Path $PSScriptRoot 'branding/BrandAssets.ps1'
            $legacySource = Join-Path $repo $draftDefinition.assets[0].source
            $output = @(& $runner -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $legacyRuntime @arguments -Mode Install -SourcePath $legacySource)
            if ($LASTEXITCODE -ne 0) { throw 'The actual v1.0.0 runtime could not prepare the upgrade fixture.' }
            $desktop = Join-Path $target 'wallpaper.png'
            $stamp = (Get-Item $desktop).LastWriteTimeUtc
            Copy-Item -LiteralPath (Join-Path $content 'lock-screen.png') -Destination $lockImage
            $output = @(& $wrapper @arguments -Mode Install 2>$null)
            if ($LASTEXITCODE -ne 1 -or (Get-Content (Join-Path $target 'LeafIT.BrandAssets.json') -Raw | ConvertFrom-Json).version -cne '1.0.0') { throw 'Migration must reject an existing unowned lock-screen file without replacing the legacy receipt.' }
            Remove-Item -LiteralPath $lockImage -Force
            $output = @(& $wrapper @arguments -Mode Install)
            if ($LASTEXITCODE -ne 0 -or $output -notcontains 'Upgraded' -or (Get-Item $desktop).LastWriteTimeUtc -ne $stamp) { throw 'Strict v1.0.0 migration must add the new image without rewriting unchanged desktop artwork.' }
            $output = @(& $wrapper @arguments)
            if ($LASTEXITCODE -ne 0) { throw 'The upgraded two-image receipt must detect successfully.' }
            $output = @(& $wrapper @arguments -Mode Uninstall)
            if ($LASTEXITCODE -ne 0 -or (Test-Path $desktop) -or (Test-Path $lockImage) -or (Get-Content $unrelated -Raw) -cne 'keep-this-draft-fixture') { throw 'Upgraded owned-file removal must preserve unrelated data.' }
        } finally { if (Test-Path $fixture) { Remove-Item -LiteralPath $fixture -Recurse -Force } }
    }
    [pscustomobject]@{ Mode = 'OfflineLockScreenDraftValidation'; PackageVersion = '1.1.0'; Images = 2; NativeSettings = 2; Assignments = 0; AssetHashesVerified = $true; IsolatedPackageLifecycleVerified = $Package.IsPresent; StrictLegacyMigrationVerified = $Package.IsPresent; OfflineContentJournalMigrationVerified = $migrationVerified; TenantApplyAllowed = $false; DeviceAcceptance = 'NotRun'; TenantAccess = $false }
    return
}
$desired = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'desired.json') -Raw | ConvertFrom-Json -AsHashtable
if ($desired.schemaVersion -ne 1 -or $desired.preparationState -ne 'DraftUnassigned' -or $desired.assignments -isnot [array] -or $desired.assignments.Count -ne 0 -or $desired.policies.Count -ne 1) {
    throw 'This slice must contain one unassigned draft policy and no automatic targets.'
}
$policy = $desired.policies[0]
$packageDefinition = $desired.brandPackage
if ($packageDefinition.version -cne '1.0.0' -or $packageDefinition.installBehavior -cne 'System' -or $packageDefinition.entryPoint -cne 'endpoint/intune/branding/BrandAssets.ps1' -or $packageDefinition.assignments -isnot [array] -or $packageDefinition.assignments.Count -ne 0 -or $packageDefinition.runDetectionAs32Bit -ne $false) {
    throw 'The reviewed version, system context, standalone entry point, 64-bit detection and empty app assignments must remain explicit.'
}
foreach ($mode in @('Install', 'Uninstall')) {
    $command = $packageDefinition[($mode.ToLowerInvariant() + 'Command')]
    if ($command -cne ('BrandAssets.cmd -Mode ' + $mode)) { throw 'Package commands must use the wrapper that resolves native Windows PowerShell without relying on Intune environment expansion.' }
}
if ($packageDefinition.key -cne 'windows.branding.assets' -or $packageDefinition.applicableArchitectures -cne 'x64' -or $packageDefinition.minimumSupportedWindowsRelease -cne 'Windows11_24H2') { throw 'The first app preview must retain its reviewed source key and conservative platform requirements.' }
if ($policy.key -ne 'windows.branding.corporate' -or $policy.apiPath -ne '/v1.0/deviceManagement/deviceConfigurations') {
    throw 'The reviewed logical key and stable native API path must remain explicit.'
}
$payload = $policy.payload
$fields = @('@odata.type', 'displayName', 'description', 'omaSettings')
if (@(Compare-Object $fields @($payload.Keys)).Count -or $payload['@odata.type'] -ne '#microsoft.graph.windows10CustomConfiguration' -or $payload.displayName -ne 'LeafIT-WIN-CFG-Personalization-Corporate' -or -not $payload.description.Contains($policy.key)) {
    throw 'The native payload must contain only the reviewed type, name, ownership description and OMA settings.'
}
$scenarios = @('CorporateWindows11SingleSession', 'Windows365SingleSession')
if ($policy.applicability.scope -ne 'Device' -or @(Compare-Object $scenarios @($policy.applicability.scenarios)).Count -or @(Compare-Object @('Enterprise', 'Education') @($policy.applicability.editions)).Count) {
    throw 'This profile is limited to eligible corporate Windows single-session Enterprise/Education scenarios.'
}
foreach ($excluded in @('Windows365Link', 'AvdMultiSession', 'PersonalWindows', 'WindowsServer', 'ProWithoutApprovedSpecialMode')) {
    if ($excluded -notin $policy.applicability.excludedScenarios) { throw ('Required scenario exclusion is missing: ' + $excluded) }
}
if ($policy.asset.source -ne 'branding/exports/windows/wallpaper.png' -or $policy.asset.destinationPath -cne 'C:\ProgramData\LeafIT\Branding\wallpaper.png' -or $policy.asset.sha256 -notmatch '^[a-f0-9]{64}$') {
    throw 'The reviewed source, owned local destination and pinned checksum must remain explicit.'
}
$hash = Get-FileHash -LiteralPath (Join-Path $repo $policy.asset.source) -Algorithm SHA256
if ($hash.Hash -ine $policy.asset.sha256) { throw 'The artwork changed; review the asset and update its pinned checksum deliberately.' }
if ($payload.omaSettings -isnot [array] -or $payload.omaSettings.Count -ne 1) { throw 'Only the reviewed desktop-image setting is implemented in this slice.' }
$setting = $payload.omaSettings[0]
if ($setting['@odata.type'] -ne '#microsoft.graph.omaSettingString' -or $setting.omaUri -cne './Vendor/MSFT/Personalization/DesktopImageUrl' -or $setting.value -cne ([uri]$policy.asset.destinationPath).AbsoluteUri) {
    throw 'The setting must use the documented string CSP and exact owned local-file URL.'
}
if ($policy.assignmentPrerequisites.Count -lt 5 -or $policy.deviceAcceptanceChecks.Count -lt 2 -or [string]::IsNullOrWhiteSpace($policy.rollback)) {
    throw 'Payload/assignment prerequisites, later device acceptance checks and rollback must remain separate and explicit.'
}
if ($Package) {
    $runner = Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
    if (-not (Test-Path -LiteralPath $runner)) { throw 'The package check requires Windows PowerShell 5.1 on Windows.' }
    $entryPoint = Join-Path $PSScriptRoot 'branding/BrandAssets.ps1'
    $fixture = Join-Path ([IO.Path]::GetTempPath()) ('LeafIT-BrandAssets-Test-' + [guid]::NewGuid().ToString())
    $target = Join-Path $fixture 'Branding'
    $source = Join-Path $repo $policy.asset.source
    [void][IO.Directory]::CreateDirectory($fixture)
    try {
        $arguments = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $entryPoint, '-TargetRoot', $target, '-IsolatedTest')
        $output = @(& $runner @arguments)
        if ($LASTEXITCODE -ne 1 -or $output.Count) { throw 'Detection must return exit 1 and no output before installation.' }
        $badSource = Join-Path $fixture 'wrong.png'
        [IO.File]::WriteAllText($badSource, 'not-reviewed-artwork')
        $output = @(& $runner @arguments -Mode Install -SourcePath $badSource 2>$null)
        if ($LASTEXITCODE -ne 1 -or (Test-Path -LiteralPath $target)) { throw 'Bad source content must be rejected before creating an installation directory.' }
        $output = @(& (Join-Path $PSScriptRoot 'branding/BrandAssets.cmd') -Mode Install -SourcePath $source -TargetRoot $target -IsolatedTest)
        if ($LASTEXITCODE -ne 0 -or $output -notcontains 'Installed') { throw 'Isolated artwork installation failed.' }
        $image = Join-Path $target 'wallpaper.png'
        $stamp = (Get-Item -LiteralPath $image).LastWriteTimeUtc
        $output = @(& $runner @arguments)
        if ($LASTEXITCODE -ne 0 -or $output -notcontains 'LeafIT.Windows.BrandAssets 1.0.0') { throw 'Installed detection must produce the Intune success output and exit 0.' }
        $output = @(& $runner @arguments -Mode Install -SourcePath $source)
        if ($LASTEXITCODE -ne 0 -or $output -notcontains 'NoChange' -or (Get-Item -LiteralPath $image).LastWriteTimeUtc -ne $stamp) { throw 'Repeat installation must be NoChange without rewriting artwork.' }
        $accessOnly = [Security.AccessControl.AccessControlSections]::Access
        $safeSddl = (Get-Acl -LiteralPath $image).GetSecurityDescriptorSddlForm($accessOnly)
        $unsafeAcl = [Security.AccessControl.FileSecurity]::new()
        $unsafeAcl.SetSecurityDescriptorSddlForm($safeSddl, $accessOnly)
        $everyone = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
        $unsafeAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($everyone, [Security.AccessControl.FileSystemRights]::Write, [Security.AccessControl.AccessControlType]::Allow))
        [IO.FileSystemAclExtensions]::SetAccessControl([IO.FileInfo]::new($image), $unsafeAcl)
        $output = @(& $runner @arguments -Mode Detect)
        if ($LASTEXITCODE -ne 1 -or $output.Count) { throw 'Detection must refuse an image writable by an untrusted principal.' }
        $safeAcl = [Security.AccessControl.FileSecurity]::new()
        $safeAcl.SetSecurityDescriptorSddlForm($safeSddl, $accessOnly)
        [IO.FileSystemAclExtensions]::SetAccessControl([IO.FileInfo]::new($image), $safeAcl)
        [IO.File]::WriteAllText($image, 'changed-installed-content')
        $output = @(& $runner @arguments -Mode Detect)
        if ($LASTEXITCODE -ne 1 -or $output.Count) { throw 'Detection must reject changed installed content.' }
        $output = @(& $runner @arguments -Mode Uninstall 2>$null)
        if ($LASTEXITCODE -ne 1 -or (Get-Content -LiteralPath $image -Raw) -cne 'changed-installed-content') { throw 'Removal must refuse to delete changed artwork.' }
        $output = @(& $runner @arguments -Mode Install -SourcePath $source)
        if ($LASTEXITCODE -ne 0 -or $output -notcontains 'Installed' -or (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash -ine $policy.asset.sha256) { throw 'Installation must repair only its own changed artwork from verified source.' }
        $unrelated = Join-Path $target 'unrelated.txt'
        [IO.File]::WriteAllText($unrelated, 'keep-this-isolated-fixture')
        $output = @(& (Join-Path $PSScriptRoot 'branding/BrandAssets.cmd') -Mode Uninstall -TargetRoot $target -IsolatedTest)
        if ($LASTEXITCODE -ne 0 -or $output -notcontains 'Removed' -or (Test-Path -LiteralPath $image) -or (Get-Content -LiteralPath $unrelated -Raw) -cne 'keep-this-isolated-fixture') { throw 'Removal must preserve unrelated files and remove only owned package files.' }
        $output = @(& $runner @arguments -Mode Uninstall)
        if ($LASTEXITCODE -ne 0 -or $output -notcontains 'NoChange') { throw 'Repeat removal must be NoChange.' }
        $output = @(& $runner @arguments -Mode Detect)
        if ($LASTEXITCODE -ne 1 -or $output.Count) { throw 'Removed artwork must not be detected.' }
        Copy-Item -LiteralPath $source -Destination $image
        $output = @(& $runner @arguments -Mode Install -SourcePath $source 2>$null)
        if ($LASTEXITCODE -ne 1) { throw 'An image without the owned receipt must not be adopted.' }
        $output = @(& $runner @arguments -Mode Uninstall 2>$null)
        if ($LASTEXITCODE -ne 1 -or (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash -ine $policy.asset.sha256) { throw 'Uninstall must leave an unowned image untouched.' }
        Remove-Item -LiteralPath $image, $unrelated -Force
        $output = @(& $runner @arguments -Mode Uninstall)
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $target)) { throw 'An empty unowned directory must not be removed.' }
        Remove-Item -LiteralPath $target -Force
        $outside = Join-Path $fixture 'Outside'
        [void][IO.Directory]::CreateDirectory($outside)
        [void](New-Item -ItemType Junction -Path $target -Target $outside)
        $output = @(& $runner @arguments -Mode Detect)
        if ($LASTEXITCODE -ne 1 -or $output.Count) { throw 'Detection must reject a redirected installation directory.' }
        $output = @(& $runner @arguments -Mode Install -SourcePath $source 2>$null)
        if ($LASTEXITCODE -ne 1 -or @(Get-ChildItem -LiteralPath $outside -Force).Count) { throw 'Installation must reject a directory junction without writing through it.' }
        Remove-Item -LiteralPath $target -Force
    } finally {
        if (Test-Path -LiteralPath $fixture) { Remove-Item -LiteralPath $fixture -Recurse -Force }
    }
}
$writerVerified = $false
if ($Writer) {
    $writerChecks = & (Join-Path $PSScriptRoot 'Native.ps1') -CheckOnly
    if (-not $writerChecks.OfflineNativeObjectChecksPassed -or -not $writerChecks.NativeContentCommitAndPublishVerified -or -not $writerChecks.SecretFreeCheckpointVerified -or -not $writerChecks.AtomicTargetBoundCheckpointVerified -or $writerChecks.TenantAccess -or $writerChecks.TenantChangesPerformed) { throw 'Native writer checks must pass entirely offline.' }
    $writerVerified = $true
}
$executorVerified = $false
if ($Executor) {
    $executorChecks = & (Join-Path $PSScriptRoot 'Executor.ps1') -CheckOnly
    if (-not $executorChecks.OfflineExecutorApprovalChecksPassed -or -not $executorChecks.SeparateMigrationScopeAndParentBindingVerified -or -not $executorChecks.MigrationReceiptConstructorVerified -or -not $executorChecks.ExactMigrationOperatorApprovalRequired -or -not $executorChecks.OriginalReadinessAndV1ReceiptPreserved -or -not $executorChecks.MigrationDesignOnlyApprovalVerified -or -not $executorChecks.DesignRepeatNoChangeWithoutWriteAuthorityVerified -or -not $executorChecks.ConsumedMigrationReceiptClosureVerified -or -not $executorChecks.ExclusiveLockContentionAndReleaseVerified -or -not $executorChecks.FreshPayloadAndStateDriftBlocked -or -not $executorChecks.LockReleasedAfterOperationFailureVerified -or $executorChecks.TenantAccess -or $executorChecks.TenantChangesPerformed) { throw 'Executor and separate migration design/receipt/closure guards must pass entirely offline.' }
    $executorVerified = $true
}
[pscustomobject]@{
    Mode = 'OfflineDefinitionValidation'
    Policies = $desired.policies.Count
    AssignmentCount = $desired.assignments.Count
    NativeApiVersion = 'v1.0'
    AssetHashVerified = $true
    IsolatedPackageLifecycleVerified = $Package.IsPresent
    OfflineNativeWriterVerified = $writerVerified
    OfflineGuardedExecutorVerified = $executorVerified
    OfflineContentJournalMigrationVerified = $migrationVerified
    DeviceAcceptance = 'NotRun'
    TenantAccess = $false
    TenantChangesPerformed = $false
}