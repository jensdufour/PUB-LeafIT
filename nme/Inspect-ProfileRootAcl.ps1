#requires -Version 7.6
<#
.SYNOPSIS
Inspects one profile-share root ACL through a temporary existing-worker read grant.
.DESCRIPTION
Default saves a new private preview without granting access. -Run requires the exact
preview hash and -OperatorApproved. Only Storage File Data Privileged Reader on this
share is allowed. The owned grant is removed in finally and its baseline verified.
Native RBAC does not expire this grant automatically. Pending writes cannot replay.
The worker reads root ACL metadata only, never file contents, keys or credentials.
.EXAMPLE
./nme/Inspect-ProfileRootAcl.ps1 -CheckOnly
.EXAMPLE
./nme/Inspect-ProfileRootAcl.ps1
#>
[CmdletBinding(PositionalBinding = $false)]
param([switch]$Run, [switch]$OperatorApproved, [string]$PreviewSha256, [switch]$CheckOnly, [switch]$Remove, [switch]$Verify)

$ErrorActionPreference = $WarningPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $InformationPreference = 'SilentlyContinue'
$root = Split-Path $PSScriptRoot -Parent
$readerRole = 'b8eda974-7b85-4f76-af95-65846b26df6d'
$description = 'LeafIT one-share root ACL metadata inspection; remove after inspection.'
$assignmentFields = @('id', 'principalId', 'roleDefinitionId', 'scope', 'principalType', 'condition', 'conditionVersion', 'description')
$projection = '[].{id:id,principalId:principalId,roleDefinitionId:roleDefinitionId,scope:scope,principalType:principalType,condition:condition,conditionVersion:conditionVersion,description:description}'
$sourcePaths = @('nme/Inspect-ProfileRootAcl.ps1', 'nme/Test-ProfileRootAcl.ps1', 'nme/Set-ProfileDiagnosticRead.ps1', 'nme/PrivateWorker.ps1', 'avd/Deploy-ProfileStorage.ps1', 'avd/Test-ProfileNetwork.ps1', 'avd/Preview-VerifiedProfilePermissions.ps1', 'identity/Target.ps1', 'identity/Deploy-PilotCounterpart.ps1')
$inputPaths = @('.env', 'private/avd/profile-permissions-proven-preview.json', 'private/avd/profile-network-preview.json', 'private/avd/profile-diagnostic-read-preview.json', 'private/nme/installation-plan.json')
$paths = @{ Preview = 'private/avd/profile-root-acl-preview.json'; State = 'private/avd/profile-root-acl-state.json'; Verification = 'private/avd/profile-root-acl-grant-verification.json'; Removal = 'private/avd/profile-root-acl-removal.json'; Result = 'private/avd/profile-root-acl-result.json'; WorkerIntent = 'private/avd/profile-root-acl-worker-intent.json'; Lock = 'private/avd/profile-root-acl.lock' }
$runtime = @{ Gate = 'PublicHelpers'; GrantRequests = 0; DeleteRequests = 0; WorkerRequests = 0; Removed = $false }
$data = $lock = $null

function Assert-LeafRootAclPlan {
    param($Plan)
    foreach ($value in @($Plan.target.tenantId, $Plan.target.subscriptionId, $Plan.principal.principalId, $Plan.assignmentName)) { $guid = [guid]::Empty; if (-not [guid]::TryParseExact([string]$value, 'D', [ref]$guid) -or $guid -eq [guid]::Empty) { throw 'ExactRootAclIdentityRequired' } }
    $prefix = '/subscriptions/' + $Plan.target.subscriptionId
    if ($Plan.schemaVersion -ne 1 -or $Plan.owner -cne 'nme.profile-root-acl' -or [string]$Plan.nonce -cnotmatch '^[a-f0-9]{32}$' -or $Plan.scope -ine $Plan.binding.shareId -or $Plan.scope -inotmatch ('^' + [regex]::Escape($prefix) + '/resourceGroups/[A-Za-z0-9_.-]+/providers/Microsoft.Storage/storageAccounts/[a-z0-9]{3,24}/fileServices/default/shares/profiles$') -or $Plan.roleDefinitionId -cne ($prefix + '/providers/Microsoft.Authorization/roleDefinitions/' + $readerRole) -or $Plan.assignmentId -cne ($Plan.scope + '/providers/Microsoft.Authorization/roleAssignments/' + $Plan.assignmentName) -or $Plan.principal.tenantId -ine $Plan.target.tenantId -or $Plan.principal.type -cnotin @('SystemAssigned', 'SystemAssigned, UserAssigned') -or $Plan.baseline -isnot [array]) { throw 'ExactShareAndExistingWorkerRequired' }
}

function Assert-LeafDiagnosticCurrent {
    param($Plan, $Model)
    Assert-LeafRootAclPlan $Plan
    Assert-LeafProfileContext $Plan $Model.account
    if ($Model.account.environmentName -cne 'AzureCloud' -or $Model.account.state -cne 'Enabled' -or -not (Test-LeafProfileEqual $Plan.principal $Model.principal)) { throw 'CurrentWorkerOrTargetChanged' }
    $permissions = Copy-LeafProfileValue $Model.role.permissions
    foreach ($permission in $permissions) { foreach ($field in @('condition', 'conditionVersion')) { if ($permission.Contains($field)) { if ($null -ne $permission[$field]) { throw 'UnconditionedReaderRequired' }; [void]$permission.Remove($field) } } }
    $expectedPermissions = @(@{ actions = @(); notActions = @(); dataActions = @('Microsoft.Storage/storageAccounts/fileServices/fileshares/files/read', 'Microsoft.Storage/storageAccounts/fileServices/readFileBackupSemantics/action'); notDataActions = @() })
    if ($Model.role.id -ine $Plan.roleDefinitionId -or $Model.role.roleName -cne 'Storage File Data Privileged Reader' -or $Model.role.roleType -cne 'BuiltInRole' -or -not (Test-LeafProfileEqual $permissions $expectedPermissions) -or -not (Test-LeafProfileEqual $Model.role $Plan.role)) { throw 'ExactReadOnlyFileRoleRequired' }
}

function Get-LeafRootAclArguments {
    param([string]$Operation, $Plan)
    Assert-LeafRootAclPlan $Plan
    if ($Operation -ceq 'Account') { return @('account', 'show', '--query', '{id:id,tenantId:tenantId,environmentName:environmentName,state:state}') }
    $arguments = switch ($Operation) {
        Identity { @('webapp', 'identity', 'show', '--name', $Plan.binding.app.name, '--resource-group', $Plan.binding.app.resourceGroupName, '--query', '{principalId:principalId,tenantId:tenantId,type:type}') }
        Role { @('role', 'definition', 'list', '--name', $readerRole, '--scope', $Plan.scope, '--query', '[].{id:id,roleName:roleName,roleType:roleType,permissions:permissions}') }
        List { @('role', 'assignment', 'list', '--scope', $Plan.scope, '--include-inherited', '--fill-principal-name', 'false', '--fill-role-definition-name', 'false', '--query', $projection) }
        Create { @('role', 'assignment', 'create', '--name', $Plan.assignmentName, '--assignee-object-id', $Plan.principal.principalId, '--assignee-principal-type', 'ServicePrincipal', '--role', $readerRole, '--scope', $Plan.scope, '--description', $description, '--query', $projection.Substring(3)) }
        Delete { @('role', 'assignment', 'delete', '--ids', $Plan.assignmentId) }
        default { throw 'RootAclNativeOperationRejected' }
    }
    return @($arguments) + @('--subscription', $Plan.target.subscriptionId)
}

function Read-LeafRootAclNative {
    param($Plan)
    $account = Invoke-LeafProfileAzRead (Get-LeafRootAclArguments Account $Plan)
    Assert-LeafProfileContext $Plan $account
    $principal = Invoke-LeafProfileAzRead (Get-LeafRootAclArguments Identity $Plan)
    $roles = Invoke-LeafProfileAzRead (Get-LeafRootAclArguments Role $Plan)
    if ($roles -isnot [array] -or $roles.Count -ne 1) { throw 'OneBuiltInFileReaderRequired' }
    $assignments = Invoke-LeafProfileAzRead (Get-LeafRootAclArguments List $Plan)
    return @{ account = $account; principal = $principal; role = $roles[0]; assignments = $assignments }
}

function Assert-LeafRootAclPaths {
    param($Data)
    foreach ($relative in @('.env', 'private/', 'private/avd/', 'private/nme/') + $inputPaths + @($paths.Values) + @($paths.Values | ForEach-Object { $_ + '.placeholder.tmp' })) {
        Assert-LeafDiagnosticPath (Join-Path $Data.root $relative)
        $reply = Invoke-LeafProfileProcess git @('-C', $Data.root, 'check-ignore', '--quiet', '--', $relative)
        if ($reply.exitCode -ne 0) { throw 'PrivateAclPathNotIgnored' }
    }
    $tracked = Invoke-LeafProfileProcess git @('-C', $Data.root, 'ls-files', '--', '.env', 'private')
    if ($tracked.exitCode -ne 0 -or -not [string]::IsNullOrWhiteSpace($tracked.stdout)) { throw 'PrivateAclEvidenceTrackedOrUnknown' }
}

function Add-LeafRootAclFrozenFile {
    param($Data, [string]$Relative)
    if ($Data.frozen.Contains($Relative)) { return }
    if ($Relative -cne 'private/nme/installation-plan.json') { Add-LeafProfileProbeFrozenFile $Data $Relative; return }
    $path = Join-Path $Data.root $Relative
    Assert-LeafDiagnosticPath $path
    $item = Get-Item -LiteralPath $path -Force
    if ($item.PSIsContainer -or $item.Length -le 0 -or $item.Length -gt 8MB) { throw 'ExactInstalledWorkerEvidenceRequired' }
    $Data.handles.Add([IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read))
    $Data.frozen[$Relative] = Get-LeafProfileFileHash $path
}

function Save-LeafRootAclEvidence {
    param($Data, [string]$Kind, $Value)
    & $Data.Guard
    if ($Kind -cnotin @('State', 'Verification', 'Removal') -and $Data.expected[$Kind]) { throw 'ImmutableAclEvidenceMustNotBeOverwritten' }
    $json = ConvertTo-Json -InputObject $Value -Depth 12 -Compress -WarningAction Stop
    if (-not (Test-LeafProfileEqual $Value (ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -DateKind String))) { throw 'AclEvidenceDepthRejected' }
    Save-LeafCanaryHostJournal $Value (Join-Path $Data.root $paths[$Kind])
    $Data.expected[$Kind] = Get-LeafProfileFileHash (Join-Path $Data.root $paths[$Kind])
}

function Invoke-LeafRootAclWorker {
    param($Connection, $Plan, [ValidateSet('Preflight', 'Inspect')][string]$Mode)
    $nonce = [guid]::NewGuid().ToString('N')
    $sourcePath = '/api/vfs/data/leafit-nme-bootstrap/' + $nonce + '.ps1'
    $packetPath = '/api/vfs/data/leafit-nme-bootstrap/' + $nonce + '.json'
    $packet = @{ Mode = $Mode; TenantId = $Plan.target.tenantId; WorkerSiteName = $Plan.binding.app.name; AccountName = $Plan.binding.accountName; ShareName = 'profiles'; ExpectedPrivateIp = $Plan.binding.privateIp; DomainSid = $Plan.binding.domainSid; PilotSidSha256 = $Plan.binding.pilotSidSha256; Nonce = $nonce; ExpiresUtc = [datetimeoffset]::UtcNow.AddMinutes(5).ToString('o') }
    $entry = '$sourcePath = Join-Path $env:HOME ''data\leafit-nme-bootstrap\' + $nonce + '.ps1''; try { $source = [IO.File]::ReadAllText($sourcePath) } finally { [IO.File]::Delete($sourcePath) }; & ([scriptblock]::Create($source)) -PacketName ' + $nonce
    $command = 'powershell.exe -NoProfile -NonInteractive -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($entry))
    if ($command.Length -gt 4000) { throw 'BoundedWorkerEntryRequired' }
    try {
        $null = Invoke-NmePrivateWorkerHttp -Connection $Connection -Method PUT -Path '/api/vfs/data/leafit-nme-bootstrap/'
        $null = Invoke-NmePrivateWorkerHttp -Connection $Connection -Method PUT -Path $sourcePath -Body (Get-LeafProfileRootAclWorkerSource)
        $null = Invoke-NmePrivateWorkerHttp -Connection $Connection -Method PUT -Path $packetPath -Body (ConvertTo-Json -InputObject $packet -Depth 5 -Compress)
        $runtime.WorkerRequests++
        $response = Invoke-NmePrivateWorkerHttp -Connection $Connection -Method POST -Path '/api/command' -Body (ConvertTo-Json -InputObject @{ command = $command; dir = 'site\wwwroot' } -Compress) -SensitiveResponse
        if ($response.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace([string]$response.Output) -or [Text.Encoding]::UTF8.GetByteCount([string]$response.Output) -gt 32768 -or -not [string]::IsNullOrWhiteSpace([string]$response.Error)) { throw 'BoundedWorkerResponseRequired' }
        $result = ConvertFrom-Json -InputObject ([string]$response.Output).Trim() -AsHashtable -DateKind String
        Assert-LeafProfileProbeKeys $result @('schemaVersion', 'Status', 'Nonce', 'Reason', 'PrivateDnsVerified', 'PrivateHttpsVerified', 'FileMetadataRequests', 'RootAcl', 'CredentialsReturned', 'FileContentsRead', 'ConfigurationWrites')
        if ($result.schemaVersion -ne 1 -or $result.Nonce -cne $nonce -or $result.CredentialsReturned -isnot [bool] -or $result.CredentialsReturned -or $result.FileContentsRead -isnot [bool] -or $result.FileContentsRead -or $result.ConfigurationWrites -ne 0 -or $result.Status -cnotin @('PreflightReady', 'Inspected', 'Stopped')) { throw 'FixedWorkerProjectionRequired' }
        return $result
    } finally {
        try { $null = Invoke-NmePrivateWorkerHttp -Connection $Connection -Method DELETE -Path $packetPath } finally { $null = Invoke-NmePrivateWorkerHttp -Connection $Connection -Method DELETE -Path $sourcePath }
        $packet = $response = $null
    }
}

function Test-LeafRootAclLifecycle {
    $subscription = '00000000-0000-0000-0000-000000000002'; $tenant = '00000000-0000-0000-0000-000000000001'
    $scope = '/subscriptions/' + $subscription + '/resourceGroups/rg-fixture/providers/Microsoft.Storage/storageAccounts/stfixture/fileServices/default/shares/profiles'
    $principal = @{ principalId = '00000000-0000-0000-0000-000000000003'; tenantId = $tenant; type = 'SystemAssigned' }
    $plan = @{ schemaVersion = 1; owner = 'nme.profile-root-acl'; nonce = 'a' * 32; target = @{ tenantId = $tenant; subscriptionId = $subscription }; scope = $scope; principal = $principal; assignmentName = '00000000-0000-0000-0000-000000000004'; roleDefinitionId = '/subscriptions/' + $subscription + '/providers/Microsoft.Authorization/roleDefinitions/' + $readerRole; baseline = @(); status = 'Ready'; binding = @{ shareId = $scope; app = @{ name = 'fixture'; resourceGroupName = 'rg-fixture' } } }
    $plan.assignmentId = $scope + '/providers/Microsoft.Authorization/roleAssignments/' + $plan.assignmentName
    $plan.role = @{ id = $plan.roleDefinitionId; roleName = 'Storage File Data Privileged Reader'; roleType = 'BuiltInRole'; permissions = @(@{ actions = @(); notActions = @(); dataActions = @('Microsoft.Storage/storageAccounts/fileServices/fileshares/files/read', 'Microsoft.Storage/storageAccounts/fileServices/readFileBackupSemantics/action'); notDataActions = @() }) }
    $fixture = @{ model = @{ account = @{ id = $subscription; tenantId = $tenant; environmentName = 'AzureCloud'; state = 'Enabled' }; principal = $principal; role = $plan.role; assignments = @() }; state = $null; grants = 0; deletes = 0; fail = $false }
    $io = @{ Guard = { }; Read = { $fixture.model }; Save = { param($Kind, $Value) if ($Kind -ceq 'State') { $fixture.state = Copy-LeafProfileValue $Value } }; Submit = { param($Operation, $Plan) $null = Get-LeafRootAclArguments $Operation $Plan; if ($Operation -ceq 'Create') { $fixture.grants++; if ($fixture.state.phase -cne 'GrantPending') { throw 'MissingCreateIntent' }; if ($fixture.fail) { throw 'UnknownCreate' }; $fixture.model.assignments = @((Get-LeafDiagnosticOwned $Plan)) } else { $fixture.deletes++; if ($fixture.state.phase -cne 'RemovePending') { throw 'MissingRemoveIntent' }; $fixture.model.assignments = @() } } }
    $hash = 'A' * 64
    $rejected = $false; try { $null = Invoke-LeafDiagnosticLifecycle Apply $plan $null $false $hash $hash $io } catch { $rejected = $true }; if (-not $rejected) { throw 'UnapprovedFileGrantAccepted' }
    if ((Invoke-LeafDiagnosticLifecycle Apply $plan $null $true $hash $hash $io) -cne 'GrantVerified' -or $fixture.grants -ne 1 -or $fixture.state.phase -cne 'Complete') { throw 'SingleFileReaderGrantFixtureFailed' }
    if ((Invoke-LeafDiagnosticLifecycle Apply $plan (Copy-LeafProfileValue $fixture.state) $false '' $hash $io) -cne 'NoChange' -or $fixture.grants -ne 1) { throw 'ReaderRepeatWroteAgain' }
    if ((Invoke-LeafDiagnosticLifecycle Remove $plan (Copy-LeafProfileValue $fixture.state) $false '' $hash $io) -cne 'Removed' -or (Invoke-LeafDiagnosticLifecycle Remove $plan (Copy-LeafProfileValue $fixture.state) $false '' $hash $io) -cne 'NoChange' -or $fixture.deletes -ne 1) { throw 'ReaderRemovalFixtureFailed' }
    $rejected = $false; try { $null = Invoke-LeafDiagnosticLifecycle Apply $plan (Copy-LeafProfileValue $fixture.state) $true $hash $hash $io } catch { $rejected = $true }; if (-not $rejected) { throw 'ConsumedFileGrantReused' }
    $fixture.state = $null; $fixture.fail = $true; try { $null = Invoke-LeafDiagnosticLifecycle Apply $plan $null $true $hash $hash $io } catch { }
    $grants = $fixture.grants; $rejected = $false; try { $null = Invoke-LeafDiagnosticLifecycle Apply $plan (Copy-LeafProfileValue $fixture.state) $true $hash $hash $io } catch { $rejected = $true }; if (-not $rejected -or $fixture.grants -ne $grants) { throw 'UnknownFileGrantReplayed' }
    foreach ($drift in @('Scope', 'Identity', 'WriteRole')) {
        $wrong = Copy-LeafProfileValue $plan; $model = Copy-LeafProfileValue $fixture.model
        switch ($drift) { Scope { $wrong.scope = '/subscriptions/' + $subscription }; Identity { $model.principal.principalId = $tenant }; WriteRole { $model.role.permissions[0].dataActions += 'Microsoft.Storage/storageAccounts/fileServices/fileshares/files/write' } }
        $rejected = $false; try { Assert-LeafDiagnosticCurrent $wrong $model } catch { $rejected = $true }; if (-not $rejected) { throw 'ScopeIdentityOrWriteRoleAccepted' }
    }
    $fixtureData = @{ root = $root; frozen = [ordered]@{}; handles = [Collections.Generic.List[IO.FileStream]]::new() }
    try { Add-LeafRootAclFrozenFile $fixtureData 'nme/Test-ProfileRootAcl.ps1'; Add-LeafRootAclFrozenFile $fixtureData 'nme/Test-ProfileRootAcl.ps1'; if ($fixtureData.handles.Count -ne 1 -or $fixtureData.frozen['nme/Test-ProfileRootAcl.ps1'] -cne (Get-LeafProfileFileHash (Join-Path $root 'nme/Test-ProfileRootAcl.ps1'))) { throw 'SourceFreezeFixtureFailed' } } finally { foreach ($handle in $fixtureData.handles) { $handle.Dispose() } }
    $worker = & (Join-Path $root 'nme/Test-ProfileRootAcl.ps1') -CheckOnly
    if ($worker.Status -cne 'OfflineChecksPassed') { throw 'WorkerChecksRequired' }
    [pscustomobject]@{ Status = 'OfflineChecksPassed'; ChecksPassed = (10 + $worker.ChecksPassed); PrivateInputsRead = $false; GrantRequests = 0; WorkerRequests = 0; FileContentsRead = $false }
}

try {
    if (@($Run, $CheckOnly, $Remove, $Verify | Where-Object { $_ }).Count -gt 1 -or (($OperatorApproved -or $PSBoundParameters.ContainsKey('PreviewSha256')) -and -not $Run)) { throw 'ExclusiveAclInspectionModesRequired' }
    $tokens = $null; $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'avd/Test-ProfileNetwork.ps1'), [ref]$tokens, [ref]$parseErrors)
    $loader = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-LeafProfileProbeFunctions' }, $false))
    if ($parseErrors.Count -or $loader.Count -ne 1) { throw 'PublicLoaderRequired' }; . ([scriptblock]::Create($loader[0].Extent.Text))
    foreach ($import in @(
        @{ path = 'identity/Target.ps1'; names = @('Read-LeafTargetSettings', 'Read-LeafPrivateTarget', 'Assert-LeafTargetContext') },
        @{ path = 'avd/Deploy-ProfileStorage.ps1'; names = @('Get-LeafProfileHash', 'Get-LeafProfileFileHash', 'Copy-LeafProfileValue', 'Test-LeafProfileEqual', 'Read-LeafProfileTarget', 'Assert-LeafProfileContext', 'Invoke-LeafProfileProcess', 'Invoke-LeafProfileAzRead') },
        @{ path = 'avd/Test-ProfileNetwork.ps1'; names = @('Assert-LeafProfileProbeKeys', 'Read-LeafProfileProbeDocument', 'Add-LeafProfileProbeFrozenFile', 'Assert-LeafProfileProbeFrozenFiles') },
        @{ path = 'nme/Set-ProfileDiagnosticRead.ps1'; names = @('Assert-LeafDiagnosticPath', 'Get-LeafDiagnosticOwned', 'Assert-LeafDiagnosticSet', 'Invoke-LeafDiagnosticLifecycle') },
        @{ path = 'nme/PrivateWorker.ps1'; names = @('Invoke-NmePrivateWorkerHttp') },
        @{ path = 'nme/Test-ProfileRootAcl.ps1'; names = @('Get-LeafProfileRootAclWorkerSource') },
        @{ path = 'identity/Deploy-PilotCounterpart.ps1'; names = @('Save-LeafCanaryHostJournal') }
    )) { . ([scriptblock]::Create(((Get-LeafProfileProbeFunctions (Join-Path $root $import.path) $import.names) -join "`n"))) }
    if ($CheckOnly) { Test-LeafRootAclLifecycle; return }
    $data = @{ root = $root; frozen = [ordered]@{}; handles = [Collections.Generic.List[IO.FileStream]]::new(); expected = @{} }
    $runtime.Gate = 'PrivatePaths'; Assert-LeafRootAclPaths $data
    $lock = [IO.FileStream]::new((Join-Path $root $paths.Lock), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
    foreach ($kind in @('Preview', 'State', 'Verification', 'Removal', 'Result', 'WorkerIntent')) { $path = Join-Path $root $paths[$kind]; $data.expected[$kind] = if ([IO.File]::Exists($path)) { Get-LeafProfileFileHash $path } else { $null } }
    $data.Guard = { Assert-LeafRootAclPaths $data; Assert-LeafProfileProbeFrozenFiles $data; foreach ($kind in $data.expected.Keys) { $path = Join-Path $root $paths[$kind]; if ([IO.File]::Exists($path)) { if ((Get-LeafProfileFileHash $path) -cne $data.expected[$kind]) { throw 'AclJournalChanged' } } elseif ($data.expected[$kind]) { throw 'AclJournalDisappeared' } } }
    foreach ($path in $sourcePaths + $inputPaths) { Add-LeafRootAclFrozenFile $data $path }
    $runtime.Gate = 'ApprovedScopeBindings'
    $settings = Read-LeafProfileTarget $root
    $permissionPreview = Read-LeafProfileProbeDocument (Join-Path $root 'private/avd/profile-permissions-proven-preview.json')
    if ($permissionPreview.owner -cne 'avd.profile-permissions.proven-preview' -or $permissionPreview.pilot.originalGroupIdentityIndependentlyVerified -ne $true -or -not (Test-LeafProfileEqual $permissionPreview.target @{ tenantId = $settings.TARGET_TENANT_ID; subscriptionId = $settings.TARGET_SUBSCRIPTION_ID })) { throw 'ExactProvenPermissionPreviewRequired' }
    foreach ($path in $permissionPreview.inputsAndSourcesSha256.Keys) { if ((Get-LeafProfileFileHash (Join-Path $root $path)) -cne $permissionPreview.inputsAndSourcesSha256[$path]) { throw 'ProvenPermissionEvidenceChanged' } }
    $oldWorker = Read-LeafProfileProbeDocument (Join-Path $root 'private/avd/profile-diagnostic-read-preview.json')
    $network = Read-LeafProfileProbeDocument (Join-Path $root 'private/avd/profile-network-preview.json')
    $installation = Read-LeafProfileProbeDocument (Join-Path $root 'private/nme/installation-plan.json')
    if (-not (Test-LeafProfileEqual $oldWorker.target $permissionPreview.target) -or -not (Test-LeafProfileEqual $network.target $permissionPreview.target) -or $network.binding.shareId -ine $permissionPreview.shareId -or $installation.deploymentSucceeded -ne $true) { throw 'ExistingWorkerAndNetworkBindingsRequired' }
    $app = $oldWorker.binding.app
    $siteUri = [uri]$installation.appUrl
    if ($siteUri.Scheme -cne 'https' -or $siteUri.Host -cne ($app.name + '.azurewebsites.net') -or $app.resourceGroupName -cne $installation.resourceGroupName) { throw 'OriginalInstalledWorkerRequired' }
    $plan = @{ schemaVersion = 1; owner = 'nme.profile-root-acl'; nonce = [guid]::NewGuid().ToString('N'); assignmentName = [guid]::NewGuid().ToString(); target = $permissionPreview.target; scope = $permissionPreview.shareId; principal = $oldWorker.principal; baseline = @(); status = 'Ready'; roleDefinitionId = '/subscriptions/' + $permissionPreview.target.subscriptionId + '/providers/Microsoft.Authorization/roleDefinitions/' + $readerRole; binding = @{ app = $app; shareId = $permissionPreview.shareId; accountId = $permissionPreview.accountId; accountName = $network.binding.storageAccountName; domainSid = $network.baseline.account.azureFilesIdentityBasedAuthentication.activeDirectoryProperties.domainSid; pilotSidSha256 = $permissionPreview.pilot.originalGroupSidSha256 }; sources = [ordered]@{}; inputs = [ordered]@{} }
    $handoff = Read-LeafProfileProbeDocument (Join-Path $root 'private/avd/profile-authentication-handoff.json'); $plan.binding.domainSid = $handoff.binding.nativeAdProperties.domainSid
    $plan.assignmentId = $plan.scope + '/providers/Microsoft.Authorization/roleAssignments/' + $plan.assignmentName
    Assert-LeafProfileContext $plan (Invoke-LeafProfileAzRead (Get-LeafRootAclArguments Account $plan))
    $nic = Invoke-LeafProfileAzRead @('network', 'nic', 'show', '--ids', $network.binding.nicId, '--subscription', $plan.target.subscriptionId, '--query', '{id:id,endpointId:privateEndpoint.id,addresses:ipConfigurations[].privateIPAddress}')
    if ($nic.id -ine $network.binding.nicId -or $nic.endpointId -ine $network.binding.endpointId -or $nic.addresses -isnot [array] -or $nic.addresses.Count -ne 1) { throw 'ExactProfilePrivateEndpointRequired' }
    $plan.binding.privateIp = $nic.addresses[0]
    $appResourceId = '/subscriptions/' + $plan.target.subscriptionId + '/resourceGroups/' + $app.resourceGroupName + '/providers/Microsoft.Web/sites/' + $app.name
    $web = Invoke-LeafProfileAzRead @('rest', '--method', 'get', '--url', ('https://management.azure.com' + $appResourceId + '?api-version=2024-04-01'), '--subscription', $plan.target.subscriptionId, '--query', '{id:id,name:name,hosts:properties.enabledHostNames,inboundIpAddress:properties.inboundIpAddress}')
    $scmHost = $app.name + '.scm.azurewebsites.net'
    if ($web.id -ine $appResourceId -or $scmHost -cnotin $web.hosts) { throw 'ExactWorkerScmHostRequired' }
    $address = $null
    if (-not [Net.IPAddress]::TryParse([string]$web.inboundIpAddress, [ref]$address) -or $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { throw 'NativeWorkerInboundAddressRequired' }
    $plan.binding.scmHost = $scmHost; $plan.binding.scmAddress = $address.ToString()
    foreach ($path in $sourcePaths) { $plan.sources[$path] = $data.frozen[$path] }; foreach ($path in $inputPaths) { $plan.inputs[$path] = $data.frozen[$path] }
    if ($data.expected.Preview) { $saved = Read-LeafProfileProbeDocument (Join-Path $root $paths.Preview); foreach ($field in @('binding', 'principal', 'sources', 'inputs', 'scope', 'target')) { if (-not (Test-LeafProfileEqual $saved[$field] $plan[$field])) { throw 'SealedAclPreviewBindingChanged' } }; $plan = $saved }
    $model = Read-LeafRootAclNative $plan
    if (-not $data.expected.Preview) { $plan.role = $model.role; $plan.baseline = @($model.assignments | Sort-Object id); Assert-LeafDiagnosticCurrent $plan $model; $null = Assert-LeafDiagnosticSet $plan $model.assignments $false; if (@($model.assignments | Where-Object { $_.principalId -ieq $plan.principal.principalId -and $_.roleDefinitionId -imatch ('/' + $readerRole + '$') }).Count) { throw 'ExistingReaderMustNotBeAdopted' }; Save-LeafRootAclEvidence $data Preview $plan }
    Assert-LeafDiagnosticCurrent $plan $model
    $io = @{ Guard = $data.Guard; Read = { Read-LeafRootAclNative $plan }; Save = { param($Kind, $Value) Save-LeafRootAclEvidence $data $Kind $Value }; Submit = { param($Operation, $Plan) & $data.Guard; Assert-LeafProfileContext $Plan (Invoke-LeafProfileAzRead (Get-LeafRootAclArguments Account $Plan)); if ($Operation -ceq 'Create') { $runtime.GrantRequests++ } else { $runtime.DeleteRequests++ }; $reply = Invoke-LeafProfileProcess az ((Get-LeafRootAclArguments $Operation $Plan) + @('--output', 'json', '--only-show-errors')); if ($reply.exitCode -ne 0) { throw 'NativeAclGrantOutcomeRequiresReadback' } } }
    $state = if ($data.expected.State) { Read-LeafProfileProbeDocument (Join-Path $root $paths.State) } else { $null }
    if ($Remove -or $Verify) { $mode = if ($Remove) { 'Remove' } else { 'Verify' }; $status = Invoke-LeafDiagnosticLifecycle $mode $plan $state $false '' $data.expected.Preview $io; [pscustomobject]@{ Status = $status; GrantRequests = $runtime.GrantRequests; DeleteRequests = $runtime.DeleteRequests; FileContentsRead = $false }; return }
    if ($data.expected.Result -and $state.phase -ceq 'Removed') { $null = Assert-LeafDiagnosticSet $plan $model.assignments $false; [pscustomobject]@{ Status = 'Verified'; Mode = 'NoChange'; GrantRequests = 0; DeleteRequests = 0; WorkerRequests = 0; TemporaryGrantRemoved = $true }; return }
    if (-not $Run) { [pscustomobject]@{ Status = 'PreviewReady'; GrantRequests = 0; WorkerRequests = 0; Role = 'Storage File Data Privileged Reader'; ScopeKind = 'ExactProfileShare'; RequiresOperatorApprovedAndPreviewHash = $true }; return }
    if (-not $OperatorApproved -or $PreviewSha256 -ine $data.expected.Preview -or $state -or $data.expected.WorkerIntent) { throw 'ExplicitUnusedAclPreviewApprovalRequired' }
    $runtime.Gate = 'PrivateWorkerTransport'
    $context = Get-AzContext; Assert-LeafTargetContext $settings $context
    $connection = @{ Settings = $settings; Context = $context; Host = $plan.binding.scmHost; Address = $plan.binding.scmAddress }
    $preflight = Invoke-LeafRootAclWorker $connection $plan Preflight
    if ($preflight.Status -cne 'PreflightReady' -or $preflight.PrivateDnsVerified -ne $true -or $preflight.PrivateHttpsVerified -ne $true -or $preflight.FileMetadataRequests -ne 0) { throw 'PrivateRootAclPreflightFailedNoGrant' }
    Save-LeafRootAclEvidence $data WorkerIntent @{ owner = $plan.owner; nonce = $plan.nonce; previewSha256 = $data.expected.Preview; operatorApproved = $true; operation = 'RootMetadataOnly'; unknownOutcomeMustNotReplay = $true }
    $inspection = $null; $inspectionError = $null
    try {
        $runtime.Gate = 'TemporaryShareReader'
        $null = Invoke-LeafDiagnosticLifecycle Apply $plan $null $true $PreviewSha256 $data.expected.Preview $io
        $runtime.Gate = 'ReadRootAclMetadata'
        $inspection = Invoke-LeafRootAclWorker $connection $plan Inspect
        if ($inspection.Status -cne 'Inspected' -or $inspection.FileMetadataRequests -ne 2 -or $null -eq $inspection.RootAcl) { throw 'RootAclInspectionStopped' }
    } catch { $inspectionError = 'RootAclInspectionOrGrantStopped' }
    finally {
        $runtime.Gate = 'RemoveTemporaryShareReader'
        if ($data.expected.State) {
            $currentState = Read-LeafProfileProbeDocument (Join-Path $root $paths.State)
            if ($currentState.phase -cin @('GrantPending', 'RemovePending')) { $null = Invoke-LeafDiagnosticLifecycle Verify $plan $currentState $false '' $data.expected.Preview $io; $currentState = Read-LeafProfileProbeDocument (Join-Path $root $paths.State) }
            if ($currentState.phase -ceq 'Complete') { $null = Invoke-LeafDiagnosticLifecycle Remove $plan $currentState $false '' $data.expected.Preview $io }
            $currentState = Read-LeafProfileProbeDocument (Join-Path $root $paths.State)
            $runtime.Removed = $currentState.phase -ceq 'Removed'
        }
    }
    if (-not $runtime.Removed) { throw 'TemporaryShareReaderRemovalNotVerified' }
    $repeat = Invoke-LeafDiagnosticLifecycle Remove $plan (Read-LeafProfileProbeDocument (Join-Path $root $paths.State)) $false '' $data.expected.Preview $io
    if ($repeat -cne 'NoChange') { throw 'ReaderRemovalRepeatNotNoChange' }
    Save-LeafRootAclEvidence $data Result @{ schemaVersion = 1; owner = $plan.owner; status = $(if ($inspectionError) { 'InspectionStoppedGrantRemoved' } else { 'RootAclInspectedGrantRemoved' }); target = $plan.target; shareId = $plan.scope; previewSha256 = $data.expected.Preview; inspection = $inspection; temporaryGrantRemoved = $true; removalSha256 = $data.expected.Removal; removalRepeat = 'NoChange'; fileContentsRead = $false; aclWrites = 0; pilotAccessGranted = $false; administratorSelected = $false; fullWorkloadAcceptance = $false }
    [pscustomobject]@{ Status = $(if ($inspectionError) { 'InspectionStoppedGrantRemoved' } else { 'RootAclInspectedGrantRemoved' }); GrantRequests = $runtime.GrantRequests; DeleteRequests = $runtime.DeleteRequests; WorkerRequests = $runtime.WorkerRequests; TemporaryGrantRemoved = $true; RemovalRepeat = 'NoChange'; RootAclInspected = (-not $inspectionError); FileContentsRead = $false; AclWrites = 0; PilotAccessGranted = $false }
} catch {
    $known = @('PrivateRootAclPreflightFailedNoGrant', 'NativeWorkerInboundAddressRequired', 'CurrentWorkerOrTargetChanged', 'ExactReadOnlyFileRoleRequired', 'ExactShareAndExistingWorkerRequired', 'SealedAclPreviewBindingChanged', 'ExplicitUnusedAclPreviewApprovalRequired', 'PendingWriteMustNeverReplay', 'ConsumedIntentMustNotGrantAgain', 'TemporaryShareReaderRemovalNotVerified', 'RootAclInspectionStopped', 'ExistingReaderMustNotBeAdopted', 'NativeManagementReadFailed')
    $reason = if ($_.Exception.Message -cin $known) { $_.Exception.Message } else { 'RootAclGuardOrTransportStopped' }
    [pscustomobject]@{ Status = 'Blocked'; Gate = $runtime.Gate; Reason = $reason; GrantRequests = $runtime.GrantRequests; DeleteRequests = $runtime.DeleteRequests; WorkerRequests = $runtime.WorkerRequests; TemporaryGrantRemoved = $runtime.Removed; AclWrites = 0; FileContentsRead = $false }
    throw 'ProfileRootAclInspectionStopped'
} finally {
    if ($lock) { $lock.Dispose() }
    if ($data -and $data.handles) { foreach ($handle in $data.handles) { $handle.Dispose() } }
}