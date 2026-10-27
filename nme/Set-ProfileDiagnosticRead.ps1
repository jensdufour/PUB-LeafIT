#requires -Version 7.6
<#
Temporary, exact-helper-VM Reader only. Native RBAC has no expiry: the caller must
run -Remove immediately after inspection. No timer, diagnostic execution or wider grant.
Default Preview seals a new intent; -Apply requires -OperatorApproved -PreviewSha256
only for creation. -Verify can reconcile exact pending readback, never replay a write.
-CheckOnly uses public helper sources and in-memory IO, without private/native reads.
#>
[CmdletBinding(PositionalBinding = $false)]
param([switch]$Apply, [switch]$OperatorApproved, [string]$PreviewSha256, [switch]$Remove, [switch]$Verify, [switch]$CheckOnly, [ValidateSet('Initial','AfterAdwsResume')][string]$DiagnosticStage = 'Initial')
$ErrorActionPreference = $WarningPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $InformationPreference = 'SilentlyContinue'
$root = Split-Path $PSScriptRoot -Parent
$runtime = @{ GrantRequests = 0; DeleteRequests = 0; Preserved = $false; Status = 'GuardOrNativeOperationStopped' }
$handles = [Collections.Generic.List[IO.FileStream]]::new(); $frozen = [ordered]@{}; $expected = @{}; $lock = $null
$readerRole = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
$description = 'LeafIT temporary exact-VM diagnostic read; remove after inspection.'
$assignmentFields = @('id','principalId','roleDefinitionId','scope','principalType','condition','conditionVersion','description')
$projection = '[].{id:id,principalId:principalId,roleDefinitionId:roleDefinitionId,scope:scope,principalType:principalType,condition:condition,conditionVersion:conditionVersion,description:description}'
function Assert-LeafDiagnosticPath([string]$Path) {
    for ($cursor = [IO.Path]::GetFullPath($Path); $cursor; $cursor = [IO.Path]::GetDirectoryName($cursor)) {
        if ((Test-Path -LiteralPath $cursor) -and ((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'ReparsePathRejected' }
    }
}
function Add-LeafDiagnosticFrozen([string]$Relative) {
    $path = Join-Path $root $Relative; Assert-LeafDiagnosticPath $path
    $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $handles.Add($stream); $frozen[$Relative] = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream))
}
function Assert-LeafDiagnosticPlan($Plan) {
    foreach ($value in @($Plan.target.tenantId, $Plan.target.subscriptionId, $Plan.principal.principalId, $Plan.vm.vmId, $Plan.assignmentName)) {
        if ([string]$value -cnotmatch '^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$' -or [guid]$value -eq [guid]::Empty) { throw 'ExactIdentityRequired' }
    }
    $prefix = '/subscriptions/' + $Plan.target.subscriptionId
    if ($Plan.owner -cne 'nme.profile-diagnostic.read' -or $Plan.schemaVersion -ne 1 -or [string]$Plan.nonce -cnotmatch '^[a-f0-9]{32}$' -or $Plan.scope -cne $Plan.binding.helper.id -or $Plan.scope -cne $Plan.vm.id -or $Plan.scope -inotmatch ('^' + [regex]::Escape($prefix) + '/resourceGroups/[A-Za-z0-9_.-]+/providers/Microsoft.Compute/virtualMachines/' + [regex]::Escape([string]$Plan.vm.name) + '$') -or [string]$Plan.vm.name -cnotmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$') { throw 'ExactHelperScopeRequired' }
    if ($Plan.roleDefinitionId -cne ($prefix + '/providers/Microsoft.Authorization/roleDefinitions/' + $readerRole) -or $Plan.assignmentId -cne ($Plan.scope + '/providers/Microsoft.Authorization/roleAssignments/' + $Plan.assignmentName) -or $Plan.baseline -isnot [array]) { throw 'ReaderIntentRequired' }
    if (-not (Test-LeafProfileEqual $Plan.target $Plan.binding.target) -or -not (Test-LeafProfileEqual $Plan.principal $Plan.binding.principal) -or $Plan.principal.tenantId -ine $Plan.target.tenantId -or $Plan.principal.type -cnotin @('SystemAssigned','SystemAssigned, UserAssigned')) { throw 'OriginalAppIdentityRequired' }
}
function Assert-LeafDiagnosticRecovery($Result, $Recovery, [string]$PreviewHash, [string]$IntentHash) {
    if ($Result.status -cne 'FailedCustomScriptAfterSuccessfulAllocationAndHelperDomainJoin' -or $Result.helperAllocationSucceeded -isnot [bool] -or -not $Result.helperAllocationSucceeded -or $Result.previewSha256 -cne $PreviewHash -or $Result.plan.previewSha256 -cne $PreviewHash -or $Result.originalIntentSha256 -cne $IntentHash -or $Result.plan.nonce -cne $Recovery.nonce -or $Result.plan.sourceSha256 -cne $Recovery.sourceSha256 -or $Result.plan.draftSha256 -cne $Recovery.draftSha256 -or $Result.plan.originSha256 -cne $Recovery.draft.originSha256 -or $Result.plan.path -cne '/storage/azure-files' -or $Result.plan.actionLimit -ne 1 -or [string]$Recovery.recoverySourceSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'ExactFailedRecoveryRequired' }
}
function Assert-LeafDiagnosticCurrent($Plan, $Model) {
    Assert-LeafDiagnosticPlan $Plan
    if ($Model.account.id -ine $Plan.target.subscriptionId -or $Model.account.tenantId -ine $Plan.target.tenantId -or $Model.account.environmentName -cne 'AzureCloud' -or $Model.account.state -cne 'Enabled') { throw 'ActiveCliTargetMismatch' }
    foreach ($field in @('id','name','vmId','timeCreated','location','size')) { if (-not $Plan.binding.helper[$field] -or $Model.vm[$field] -cne $Plan.binding.helper[$field]) { throw 'OriginalHelperInstanceRequired' } }
    $instant = [DateTimeOffset]::MinValue
    if ($Model.vm.location -cne 'swedencentral' -or $Model.vm.size -cne 'Standard_D2s_v5' -or [string]$Model.vm.timeCreated -notmatch '(?:Z|[+-]\d{2}:\d{2})$' -or -not [DateTimeOffset]::TryParse($Model.vm.timeCreated, [ref]$instant) -or -not (Test-LeafProfileEqual $Model.vm $Plan.vm) -or -not (Test-LeafProfileEqual $Model.principal $Plan.principal)) { throw 'FreshHelperOrWorkerChanged' }
    $permissions = @(@{ actions = @('*/read'); notActions = @(); dataActions = @(); notDataActions = @() })
    $actualPermissions = Copy-LeafProfileValue $Model.role.permissions
    foreach ($permission in $actualPermissions) {
        foreach ($field in @('condition','conditionVersion')) {
            if ($permission.Contains($field)) { if ($null -ne $permission[$field]) { throw 'StandardReaderDefinitionRequired' }; $null = $permission.Remove($field) }
        }
    }
    if ($Model.role.id -ine $Plan.roleDefinitionId -or $Model.role.roleName -cne 'Reader' -or $Model.role.roleType -cne 'BuiltInRole' -or -not (Test-LeafProfileEqual $actualPermissions $permissions) -or -not (Test-LeafProfileEqual $Model.role $Plan.role)) { throw 'StandardReaderDefinitionRequired' }
}
function Get-LeafDiagnosticOwned($Plan) {
    return @{ id = $Plan.assignmentId; principalId = $Plan.principal.principalId; roleDefinitionId = $Plan.roleDefinitionId; scope = $Plan.scope; principalType = 'ServicePrincipal'; condition = $null; conditionVersion = $null; description = $description }
}
function Assert-LeafDiagnosticSet($Plan, $Rows, [bool]$Owned) {
    if ($Rows -isnot [array]) { throw 'CompleteAssignmentArrayRequired' }
    foreach ($row in $Rows) {
        if ($row -isnot [Collections.IDictionary] -or $row.Count -ne $assignmentFields.Count -or @($assignmentFields | Where-Object { -not $row.Contains($_) }).Count -or [string]$row.id -inotmatch '^/(?:subscriptions|providers)/.+/providers/Microsoft.Authorization/roleAssignments/[a-f0-9-]{36}$') { throw 'AssignmentMetadataRejected' }
    }
    if (@($Rows.id | Sort-Object -Unique).Count -ne $Rows.Count) { throw 'DuplicateAssignmentRejected' }
    $own = @($Rows | Where-Object { $_.id -ieq $Plan.assignmentId }); $others = @($Rows | Where-Object { $_.id -ine $Plan.assignmentId } | Sort-Object id)
    if (-not (Test-LeafProfileEqual $others @($Plan.baseline | Sort-Object id)) -or $own.Count -ne [int]$Owned -or ($Owned -and -not (Test-LeafProfileEqual $own[0] (Get-LeafDiagnosticOwned $Plan)))) { throw 'BaselineOrOwnedAssignmentChanged' }
    return ,$own
}
function Get-LeafDiagnosticArguments([ValidateSet('Account','Vm','Identity','Role','List','Create','Delete')][string]$Operation, $Plan) {
    Assert-LeafDiagnosticPlan $Plan
    if ($Operation -ceq 'Account') { return @('account','show','--query','{id:id,tenantId:tenantId,environmentName:environmentName,state:state}') }
    $arguments = switch ($Operation) {
        Vm { @('vm','show','--ids',$Plan.scope,'--query','{id:id,name:name,vmId:vmId,timeCreated:timeCreated,location:location,size:hardwareProfile.vmSize,osDisk:storageProfile.osDisk.{name:name,id:managedDisk.id},nics:networkProfile.networkInterfaces[].id}') }
        Identity { @('webapp','identity','show','--name',$Plan.binding.app.name,'--resource-group',$Plan.binding.app.resourceGroupName,'--query','{principalId:principalId,tenantId:tenantId,type:type}') }
        Role { @('role','definition','list','--name',$readerRole,'--scope',$Plan.scope,'--query','[].{id:id,roleName:roleName,roleType:roleType,permissions:permissions}') }
        List { @('role','assignment','list','--scope',$Plan.scope,'--include-inherited','--fill-principal-name','false','--fill-role-definition-name','false','--query',$projection) }
        Create { @('role','assignment','create','--name',$Plan.assignmentName,'--assignee-object-id',$Plan.principal.principalId,'--assignee-principal-type','ServicePrincipal','--role',$readerRole,'--scope',$Plan.scope,'--description',$description,'--query',$projection.Substring(3)) }
        Delete { @('role','assignment','delete','--ids',$Plan.assignmentId) }
    }
    return @($arguments) + @('--subscription',$Plan.target.subscriptionId)
}
function Read-LeafDiagnosticNative($Plan) {
    $account = Invoke-LeafProfileAzRead (Get-LeafDiagnosticArguments Account $Plan)
    if ($account.id -ine $Plan.target.subscriptionId -or $account.tenantId -ine $Plan.target.tenantId) { throw 'ActiveCliTargetMismatch' }
    $vm = Invoke-LeafProfileAzRead (Get-LeafDiagnosticArguments Vm $Plan)
    $principal = Invoke-LeafProfileAzRead (Get-LeafDiagnosticArguments Identity $Plan)
    $roles = Invoke-LeafProfileAzRead (Get-LeafDiagnosticArguments Role $Plan)
    if ($roles -isnot [array] -or $roles.Count -ne 1) { throw 'UniqueReaderDefinitionRequired' }
    $rows = Invoke-LeafProfileAzRead (Get-LeafDiagnosticArguments List $Plan)
    return @{ account = $account; vm = $vm; principal = $principal; role = $roles[0]; assignments = $rows }
}
function Invoke-LeafDiagnosticLifecycle([string]$Mode, $Plan, $State, [bool]$Approved, [string]$SuppliedHash, [string]$SealedHash, $Io) {
    & $Io.Guard; $creating = -not $State
    $model = & $Io.Read; Assert-LeafDiagnosticCurrent $Plan $model
    if ($Plan.status -cne 'Ready') { throw 'AlreadyPresentNoOwnedGrant' }
    if ($State -and ($State.nonce -cne $Plan.nonce -or $State.previewSha256 -cne $SealedHash -or $State.operatorApproved -isnot [bool] -or -not $State.operatorApproved -or $State.assignmentId -cne $Plan.assignmentId -or $State.phase -cnotin @('GrantPending','Complete','RemovePending','Removed'))) { throw 'OwnedJournalRequired' }
    if (-not $State) {
        if ($Mode -cne 'Apply' -or -not $Approved -or $SuppliedHash -cnotmatch '^[A-Fa-f0-9]{64}$' -or $SuppliedHash -ine $SealedHash) { throw 'ExplicitSealedPreviewApprovalRequired' }
        $null = Assert-LeafDiagnosticSet $Plan $model.assignments $false
        if (@($model.assignments | Where-Object { $_.principalId -ieq $Plan.principal.principalId -and $_.roleDefinitionId -imatch ('/' + $readerRole + '$') }).Count) { throw 'AlreadyPresentNoOwnedGrant' }
        $State = @{ phase = 'GrantPending'; nonce = $Plan.nonce; previewSha256 = $SealedHash; operatorApproved = $true; assignmentId = $Plan.assignmentId; owned = $null }
        & $Io.Save State $State; & $Io.Guard; & $Io.Submit Create $Plan
        $model = & $Io.Read; Assert-LeafDiagnosticCurrent $Plan $model
    } elseif ($State.phase -cin @('GrantPending','RemovePending') -and $Mode -cne 'Verify') { throw 'PendingWriteMustNeverReplay' }
    if ($State.phase -cin @('RemovePending','Removed')) {
        $null = Assert-LeafDiagnosticSet $Plan $model.assignments $false
        if (-not (Test-LeafProfileEqual $State.owned (Get-LeafDiagnosticOwned $Plan))) { throw 'VerifiedOwnedRemovalRequired' }
        if ($Mode -ceq 'Apply') { throw 'ConsumedIntentMustNotGrantAgain' }
        if ($State.phase -ceq 'Removed') { return 'NoChange' }
        & $Io.Save Removal @{ nonce = $Plan.nonce; previewSha256 = $SealedHash; assignmentId = $State.assignmentId; baseline = $Plan.baseline; ownedAbsent = $true; nativeAbsenceVerified = $true }
        $State.phase = 'Removed'; & $Io.Save State $State; return 'Removed'
    }
    $owned = Assert-LeafDiagnosticSet $Plan $model.assignments $true
    if ($State.phase -ceq 'GrantPending') { $State.owned = $owned[0]; $State.phase = 'Complete'; & $Io.Save State $State }
    if (-not (Test-LeafProfileEqual $State.owned $owned[0])) { throw 'VerifiedOwnedAssignmentChanged' }
    if ($Mode -ceq 'Remove') {
        $State.phase = 'RemovePending'; & $Io.Save State $State; & $Io.Guard; & $Io.Submit Delete $Plan
        $model = & $Io.Read; Assert-LeafDiagnosticCurrent $Plan $model; $null = Assert-LeafDiagnosticSet $Plan $model.assignments $false
        & $Io.Save Removal @{ nonce = $Plan.nonce; previewSha256 = $SealedHash; assignmentId = $State.assignmentId; baseline = $Plan.baseline; ownedAbsent = $true; nativeAbsenceVerified = $true }
        $State.phase = 'Removed'; & $Io.Save State $State; return 'Removed'
    }
    if ($Mode -ceq 'Verify' -or $creating) { & $Io.Save Verification @{ nonce = $Plan.nonce; previewSha256 = $SealedHash; owned = $State.owned; baseline = $Plan.baseline; groupMediatedAccessIndependentlyUnknown = $true; diagnosticAcceptanceVerified = $false }; return 'GrantVerified' }
    return 'NoChange'
}
function Test-LeafDiagnosticOffline {
    function Invoke-LeafProfileProcess { param($Program, $Arguments) throw 'CheckOnlyNativeCallForbidden' }
    $subscription = '11111111-1111-4111-8111-111111111111'; $tenant = '22222222-2222-4222-8222-222222222222'
    $helper = @{ id = "/subscriptions/$subscription/resourceGroups/rg-fixture/providers/Microsoft.Compute/virtualMachines/vm-fixture"; name = 'vm-fixture'; vmId = '44444444-4444-4444-8444-444444444444'; timeCreated = '2026-01-01T00:00:00Z'; location = 'swedencentral'; size = 'Standard_D2s_v5' }
    $principal = @{ principalId = '33333333-3333-4333-8333-333333333333'; tenantId = $tenant; type = 'SystemAssigned' }
    $plan = @{ schemaVersion = 1; owner = 'nme.profile-diagnostic.read'; nonce = [guid]::NewGuid().ToString('N'); assignmentName = [guid]::NewGuid().ToString(); target = @{ tenantId = $tenant; subscriptionId = $subscription }; vm = $helper; principal = $principal; scope = $helper.id; baseline = @(); status = 'Ready'; roleDefinitionId = "/subscriptions/$subscription/providers/Microsoft.Authorization/roleDefinitions/$readerRole" }
    $plan.binding = @{ target = $plan.target; helper = $helper; principal = $principal; app = @{ name = 'fixture'; resourceGroupName = 'rg-fixture' } }; $plan.assignmentId = $plan.scope + '/providers/Microsoft.Authorization/roleAssignments/' + $plan.assignmentName
    $plan.role = @{ id = $plan.roleDefinitionId; roleName = 'Reader'; roleType = 'BuiltInRole'; permissions = @(@{ actions = @('*/read'); notActions = @(); dataActions = @(); notDataActions = @() }) }
    foreach ($number in @('6','5')) { $foreign = Copy-LeafProfileValue (Get-LeafDiagnosticOwned $plan); $foreign.id = $plan.scope + '/providers/Microsoft.Authorization/roleAssignments/' + ($number * 8) + '-5555-4555-8555-' + ($number * 12); $foreign.principalId = '77777777-7777-4777-8777-777777777777'; $plan.baseline += $foreign }
    $fixture = @{ model = @{ account = @{ id = $subscription; tenantId = $tenant; environmentName = 'AzureCloud'; state = 'Enabled' }; vm = $helper; principal = $principal; role = $plan.role; assignments = @($plan.baseline | Sort-Object id) }; state = $null; fail = ''; grants = 0; deletes = 0; events = [Collections.Generic.List[string]]::new() }
    $hash = 'A' * 64; $io = @{
        Read = { return $fixture.model }; Guard = { }
        Save = { param($Kind,$Value) $fixture.events.Add($Kind); if ($Kind -ceq 'State') { $fixture.state = Copy-LeafProfileValue $Value } }
        Submit = { param($Operation,$Plan) $null = Get-LeafDiagnosticArguments $Operation $Plan; if ($Operation -ceq 'Create') { $fixture.grants++; if ($fixture.state.phase -cne 'GrantPending') { throw 'MissingGrantCheckpoint' }; if ($fixture.fail) { throw 'SyntheticSubmissionUnknown' }; $fixture.model.assignments = @($Plan.baseline) + @((Get-LeafDiagnosticOwned $Plan)) } else { $fixture.deletes++; if ($fixture.state.phase -cne 'RemovePending') { throw 'MissingRemoveCheckpoint' }; if ($fixture.fail) { throw 'SyntheticDeletionUnknown' }; $fixture.model.assignments = @($Plan.baseline) } }
    }
    function Invoke-LeafDiagnosticFixture([string]$Mode, [bool]$Approved = $true, [string]$ApprovalHash = $hash) { Invoke-LeafDiagnosticLifecycle $Mode $plan (Copy-LeafProfileValue $fixture.state) $Approved $ApprovalHash $hash $io }
    function Assert-LeafDiagnosticRejected([scriptblock]$Action) { $rejected = $false; try { $null = & $Action } catch { $rejected = $true }; if (-not $rejected) { throw 'OfflineExpectedRejectionMissing' } }
    foreach ($bad in @({ Invoke-LeafDiagnosticFixture Apply $false }, { Invoke-LeafDiagnosticFixture Apply $true ('B' * 64) })) { Assert-LeafDiagnosticRejected $bad }
    if ((Invoke-LeafDiagnosticFixture Apply) -cne 'GrantVerified' -or $fixture.state.phase -cne 'Complete' -or $fixture.grants -ne 1 -or 'Verification' -cnotin $fixture.events) { throw 'OfflineCreateFailed' }
    if ((Invoke-LeafDiagnosticFixture Verify) -cne 'GrantVerified' -or (Invoke-LeafDiagnosticFixture Apply $false '') -cne 'NoChange' -or $fixture.grants -ne 1) { throw 'OfflineVerifyOrRepeatFailed' }
    $plan.role.permissions[0].condition = $null; $plan.role.permissions[0].conditionVersion = $null
    if ((Invoke-LeafDiagnosticFixture Verify) -cne 'GrantVerified') { throw 'NullReaderMetadataRejected' }
    $plan.role.permissions[0].condition = 'NON_CREDENTIAL_CONDITION'; Assert-LeafDiagnosticRejected { Invoke-LeafDiagnosticFixture Verify }; $plan.role.permissions[0].condition = $null
    $original = Copy-LeafProfileValue $fixture.model.assignments
    foreach ($field in @('scope','principalId','roleDefinitionId','condition','conditionVersion','principalType','description','id')) { $owned = Get-LeafDiagnosticOwned $plan; $owned[$field] = 'NON_CREDENTIAL_WRONG_METADATA'; $fixture.model.assignments = @($plan.baseline) + @($owned); Assert-LeafDiagnosticRejected { Invoke-LeafDiagnosticFixture Remove } }
    $owned = Get-LeafDiagnosticOwned $plan; $fixture.model.assignments = @($plan.baseline) + @($owned,$owned); Assert-LeafDiagnosticRejected { Invoke-LeafDiagnosticFixture Remove }
    $foreign = Copy-LeafProfileValue $owned; $foreign.id = $plan.scope + '/providers/Microsoft.Authorization/roleAssignments/88888888-8888-4888-8888-888888888888'; $fixture.model.assignments = @($original) + @($foreign); Assert-LeafDiagnosticRejected { Invoke-LeafDiagnosticFixture Remove }
    $fixture.model.assignments = $original; if ((Invoke-LeafDiagnosticFixture Remove) -cne 'Removed' -or (Invoke-LeafDiagnosticFixture Remove) -cne 'NoChange' -or $fixture.deletes -ne 1) { throw 'OfflineRemovalRepeatFailed' }; Assert-LeafDiagnosticRejected { Invoke-LeafDiagnosticFixture Apply }
    $fixture.state = $null; $fixture.fail = 'Create'; Assert-LeafDiagnosticRejected { Invoke-LeafDiagnosticFixture Apply }
    if ($fixture.state.phase -cne 'GrantPending') { throw 'OfflineUnknownCreateNotRetained' }; $before = $fixture.grants
    foreach ($mode in @('Apply','Verify','Remove')) { Assert-LeafDiagnosticRejected { Invoke-LeafDiagnosticFixture $mode } }; if ($fixture.grants -ne $before) { throw 'OfflineCreateReplayed' }
    $fixture.model.assignments = $original; $null = Invoke-LeafDiagnosticFixture Verify; $fixture.fail = 'Delete'; Assert-LeafDiagnosticRejected { Invoke-LeafDiagnosticFixture Remove }; $before = $fixture.deletes
    foreach ($mode in @('Remove','Verify')) { Assert-LeafDiagnosticRejected { Invoke-LeafDiagnosticFixture $mode } }; if ($fixture.state.phase -cne 'RemovePending' -or $fixture.deletes -ne $before) { throw 'OfflineDeleteReplayed' }
    $fixture.model.assignments = @($plan.baseline); $fixture.fail = ''; if ((Invoke-LeafDiagnosticFixture Verify) -cne 'Removed' -or (Invoke-LeafDiagnosticFixture Remove) -cne 'NoChange') { throw 'OfflineAbsenceReconciliationFailed' }
    foreach ($operation in @('Account','Vm','Identity','Role','List','Create','Delete')) {
        $arguments = @(Get-LeafDiagnosticArguments $operation $plan); $text = $arguments -join ' '
        if ($text -match '(?i)\bstorage\b|\bgraph\b|--assignee\s|--all\b|\*' -or ($operation -cin @('Vm','Role','List','Create') -and $plan.scope -cnotin $arguments)) { throw 'OfflineWideRouteRejected' }
        if ($operation -ceq 'Create' -and ($readerRole -cnotin $arguments -or '--assignee-object-id' -cnotin $arguments -or $plan.assignmentName -cnotin $arguments)) { throw 'OfflineCreateRouteFailed' }
        if ($operation -ceq 'Delete' -and ($arguments.Count -ne 7 -or $arguments[3] -cne '--ids' -or $arguments[4] -cne $plan.assignmentId)) { throw 'OfflineDeleteRouteFailed' }
    }
    $plan.scope = '/subscriptions/' + $subscription; Assert-LeafDiagnosticRejected { Get-LeafDiagnosticArguments Create $plan }
    $recovery = @{ nonce = 'a' * 32; sourceSha256 = 'A' * 64; draftSha256 = 'B' * 64; recoverySourceSha256 = 'C' * 64; draft = @{ originSha256 = 'D' * 64 } }
    $result = @{ status = 'FailedCustomScriptAfterSuccessfulAllocationAndHelperDomainJoin'; helperAllocationSucceeded = $true; previewSha256 = 'E' * 64; originalIntentSha256 = 'F' * 64; plan = @{ nonce = $recovery.nonce; sourceSha256 = $recovery.sourceSha256; draftSha256 = $recovery.draftSha256; originSha256 = $recovery.draft.originSha256; previewSha256 = 'E' * 64; path = '/storage/azure-files'; actionLimit = 1 } }
    Assert-LeafDiagnosticRecovery $result $recovery ('E' * 64) ('F' * 64)
    $result.plan.nonce = 'b' * 32; Assert-LeafDiagnosticRejected { Assert-LeafDiagnosticRecovery $result $recovery ('E' * 64) ('F' * 64) }
}
try {
    if (@($Apply,$Remove,$Verify,$CheckOnly | Where-Object { $_ }).Count -gt 1 -or (($OperatorApproved -or $PSBoundParameters.ContainsKey('PreviewSha256')) -and -not $Apply)) { throw 'ExclusiveModesRequired' }
    $sources = @('nme/Set-ProfileDiagnosticRead.ps1','avd/Test-ProfileNetwork.ps1','avd/Deploy-ProfileStorage.ps1','identity/Target.ps1','identity/Deploy-PilotCounterpart.ps1')
    foreach ($relative in $sources) { Add-LeafDiagnosticFrozen $relative }
    $errors = $null; $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root $sources[1]), [ref]$null, [ref]$errors)
    $loader = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-LeafProfileProbeFunctions' }, $false)); if ($errors.Count -or $loader.Count -ne 1) { throw 'PublicAstLoaderRejected' }
    . ([scriptblock]::Create($loader[0].Extent.Text))
    foreach ($import in @(@{ path = $sources[1]; names = @('Read-LeafProfileProbeDocument') }, @{ path = $sources[2]; names = @('Invoke-LeafProfileProcess','Invoke-LeafProfileAzRead','Read-LeafProfileTarget','Get-LeafProfileHash','Get-LeafProfileFileHash','Test-LeafProfileEqual','Copy-LeafProfileValue') }, @{ path = $sources[3]; names = @('Read-LeafTargetSettings','Read-LeafPrivateTarget') }, @{ path = $sources[4]; names = @('Save-LeafCanaryHostJournal') })) { . ([scriptblock]::Create((Get-LeafProfileProbeFunctions (Join-Path $root $import.path) $import.names) -join "`n")) }
    if ($CheckOnly) { $runtime.Status = 'CheckOnlyFailed'; Test-LeafDiagnosticOffline; $runtime.Status = 'CheckOnlyPassed'; $runtime.Preserved = $true }
    else {
        $mode = if ($Apply) { 'Apply' } elseif ($Remove) { 'Remove' } elseif ($Verify) { 'Verify' } else { 'Preview' }
        $stem = if ($DiagnosticStage -ceq 'Initial') { 'private/avd/profile-diagnostic-read' } else { 'private/avd/profile-diagnostic-read-after-resume' }; $paths = @{ Preview = $stem + '-preview.json'; State = $stem + '-state.json'; Verification = $stem + '-verification.json'; Removal = $stem + '-removal.json'; Lock = $stem + '.lock' }
        $inputs = @('.env','private/avd/profile-ad-join-recovery-result.json','private/avd/profile-ad-join-recovery-preview.json','private/nme/installation-plan.json','private/avd/profile-ad-join-recovery-state.json')
        if ($DiagnosticStage -ceq 'AfterAdwsResume') { $inputs += @('private/avd/profile-diagnostic-read-stage-review.json','private/avd/profile-diagnostic-read-removal.json','private/avd/profile-ad-join-resume-submission.json') }
        foreach ($relative in @('.env','private/','private/avd/','private/nme/') + $inputs + @($paths.Values) + @($paths.Values | ForEach-Object { $_ + '.placeholder.tmp' })) { Assert-LeafDiagnosticPath (Join-Path $root $relative); $reply = Invoke-LeafProfileProcess git @('-C',$root,'check-ignore','--quiet','--',$relative); if ($reply.exitCode -ne 0) { throw 'PrivatePathNotIgnored' } }
        $tracked = Invoke-LeafProfileProcess git @('-C',$root,'ls-files','--','.env','private'); if ($tracked.exitCode -ne 0 -or -not [string]::IsNullOrWhiteSpace($tracked.stdout)) { throw 'PrivatePathsTrackedOrUnknown' }
        $lock = [IO.FileStream]::new((Join-Path $root $paths.Lock), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
        foreach ($kind in @('Preview','State','Verification','Removal')) { $path = Join-Path $root $paths[$kind]; $expected[$kind] = if ([IO.File]::Exists($path)) { Get-LeafProfileFileHash $path } else { $null } }
        if (($mode -ceq 'Preview' -and @($expected.Values | Where-Object { $_ }).Count) -or ($mode -cne 'Preview' -and -not $expected.Preview) -or ((-not $expected.State) -and ($expected.Verification -or $expected.Removal))) { throw 'SealedIntentMustNotBeOverwritten' }
        foreach ($relative in $inputs) { Add-LeafDiagnosticFrozen $relative }
        $settings = Read-LeafProfileTarget $root; $result = Read-LeafProfileProbeDocument (Join-Path $root $inputs[1]); $recovery = Read-LeafProfileProbeDocument (Join-Path $root $inputs[2]); $installation = Read-LeafProfileProbeDocument (Join-Path $root $inputs[3])
        Assert-LeafDiagnosticRecovery $result $recovery $frozen[$inputs[2]] $frozen[$inputs[4]]
        if ($DiagnosticStage -ceq 'AfterAdwsResume') {
            $review = Read-LeafProfileProbeDocument (Join-Path $root $inputs[5]); $removed = Read-LeafProfileProbeDocument (Join-Path $root $inputs[6]); $resume = Read-LeafProfileProbeDocument (Join-Path $root $inputs[7])
            if ($review.scope -cne 'SeparateApprovedPostAdwsResumeDiagnosticWindow' -or $review.firstRemovalSha256 -cne $frozen[$inputs[6]] -or $review.resumeSubmissionSha256 -cne $frozen[$inputs[7]] -or $review.firstIntentRemainsConsumed -ne $true -or $review.newWindowGrantLimit -ne 1 -or $removed.ownedAbsent -ne $true -or $removed.nativeAbsenceVerified -ne $true -or $resume.nativeResumeRequestsObserved -ne 1 -or -not @($review.nativeActivityAfterResume | Where-Object { $_.resourceId -ilike ($result.helperResourceMetadata.id + '/extensions/*') -and $_.operationName.value -ceq 'Microsoft.Compute/virtualMachines/extensions/write' -and $_.status.value -ceq 'Failed' }).Count) { throw 'SeparateDiagnosticStageProofRequired' }
        }
        $target = @{ tenantId = $settings.TARGET_TENANT_ID; subscriptionId = $settings.TARGET_SUBSCRIPTION_ID }; if (-not (Test-LeafProfileEqual $target $recovery.target)) { throw 'PrivateTargetMismatch' }
        $uri = $null; if ($installation.deploymentSucceeded -isnot [bool] -or -not $installation.deploymentSucceeded -or -not [uri]::TryCreate([string]$installation.appUrl,[UriKind]::Absolute,[ref]$uri) -or $uri.Scheme -cne 'https' -or $uri.Port -ne 443 -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or $uri.AbsolutePath -cne '/' -or $uri.Host -cnotmatch '^([a-z0-9][a-z0-9-]{0,59})\.azurewebsites\.net$' -or [string]$installation.resourceGroupName -cnotmatch '^[A-Za-z0-9_.-]+$') { throw 'ExactInstalledAppRequired' }
        $binding = @{ target = $target; helper = @{}; principal = $result.workerDiagnostic.accessMetadata.identity; app = @{ name = $uri.Host.Split('.')[0]; resourceGroupName = $installation.resourceGroupName } }
        foreach ($field in @('id','name','vmId','timeCreated','location','size')) { $binding.helper[$field] = $result.helperResourceMetadata[$field] }
        $plan = @{ schemaVersion = 1; owner = 'nme.profile-diagnostic.read'; nonce = [guid]::NewGuid().ToString('N'); assignmentName = [guid]::NewGuid().ToString(); target = $target; binding = $binding; vm = $binding.helper; principal = $binding.principal; scope = $binding.helper.id; baseline = @(); status = 'Ready'; roleDefinitionId = '/subscriptions/' + $target.subscriptionId + '/providers/Microsoft.Authorization/roleDefinitions/' + $readerRole; sources = @{}; inputs = @{}; groupMediatedAccessIndependentlyUnknown = $true }
        $plan.assignmentId = $plan.scope + '/providers/Microsoft.Authorization/roleAssignments/' + $plan.assignmentName
        foreach ($relative in $sources) { $plan.sources[$relative] = $frozen[$relative] }; foreach ($relative in $inputs) { $plan.inputs[$relative] = $frozen[$relative] }
        if ($expected.Preview) { Add-LeafDiagnosticFrozen $paths.Preview; $saved = Read-LeafProfileProbeDocument (Join-Path $root $paths.Preview); foreach ($field in @('binding','sources','inputs')) { if (-not (Test-LeafProfileEqual $saved[$field] $plan[$field])) { throw 'SealedSourceOrInputChanged' } }; $plan = $saved }
        $guard = { foreach ($relative in $frozen.Keys) { if ((Get-LeafProfileFileHash (Join-Path $root $relative)) -cne $frozen[$relative]) { throw 'FrozenInputChanged' } }; foreach ($kind in $expected.Keys) { $path = Join-Path $root $paths[$kind]; Assert-LeafDiagnosticPath $path; if ([IO.File]::Exists($path)) { if ((Get-LeafProfileFileHash $path) -cne $expected[$kind]) { throw 'JournalChanged' } } elseif ($expected[$kind]) { throw 'JournalDisappeared' } } }
        $io = @{ Read = { Read-LeafDiagnosticNative $plan }; Guard = $guard
            Save = { param($Kind,$Value) & $guard; if ($Kind -ceq 'Preview' -and $expected.Preview) { throw 'ImmutablePreviewRequired' }; $null = ConvertTo-Json -InputObject $Value -Depth 12 -Compress -WarningAction Stop; Save-LeafCanaryHostJournal $Value (Join-Path $root $paths[$Kind]); $expected[$Kind] = Get-LeafProfileFileHash (Join-Path $root $paths[$Kind]) }
            Submit = { param($Operation,$Plan) & $guard; $current = Invoke-LeafProfileAzRead (Get-LeafDiagnosticArguments Account $Plan); if ($current.id -ine $Plan.target.subscriptionId -or $current.tenantId -ine $Plan.target.tenantId) { throw 'ActiveCliTargetMismatch' }; if ($Operation -ceq 'Create') { $runtime.GrantRequests++; $runtime.Status = 'GrantOutcomeUnknownRequiresVerify' } else { $runtime.DeleteRequests++; $runtime.Status = 'RemoveOutcomeUnknownRequiresVerify' }; $reply = Invoke-LeafProfileProcess az ((Get-LeafDiagnosticArguments $Operation $Plan) + @('--output','json','--only-show-errors')); if ($reply.exitCode -ne 0) { throw 'NativeOutcomeRequiresReadback' }; if ($Operation -ceq 'Create') { $created = ConvertFrom-Json -InputObject $reply.stdout -AsHashtable -NoEnumerate -DateKind String; if (-not (Test-LeafProfileEqual $created (Get-LeafDiagnosticOwned $Plan))) { throw 'CreateResponseRequiresReadback' } } }
        }
        if ($mode -ceq 'Preview') {
            $model = & $io.Read; $plan.vm = $model.vm; $plan.role = $model.role; Assert-LeafDiagnosticCurrent $plan $model
            if ($model.assignments -isnot [array]) { throw 'CompleteAssignmentArrayRequired' }; $plan.baseline = @($model.assignments | Sort-Object id); $null = Assert-LeafDiagnosticSet $plan $model.assignments $false
            if (@($model.assignments | Where-Object { $_.principalId -ieq $plan.principal.principalId -and $_.roleDefinitionId -imatch ('/' + $readerRole + '$') }).Count) { $plan.status = 'AlreadyPresentNoOwnedGrant' }
            & $io.Save Preview $plan; $runtime.Status = if ($plan.status -ceq 'Ready') { 'PreviewReady' } else { 'AlreadyPresentNoOwnedGrant' }
        } else { $state = if ($expected.State) { Read-LeafProfileProbeDocument (Join-Path $root $paths.State) } else { $null }; $runtime.Status = Invoke-LeafDiagnosticLifecycle $mode $plan $state ([bool]$OperatorApproved) $PreviewSha256 $expected.Preview $io }
        & $guard; $runtime.Preserved = $true
    }
    } catch { if ($_.Exception.Message -ceq 'AlreadyPresentNoOwnedGrant') { $runtime.Status = 'AlreadyPresentNoOwnedGrant' } elseif ($runtime.Status -cnotin @('CheckOnlyFailed','GrantOutcomeUnknownRequiresVerify','RemoveOutcomeUnknownRequiresVerify')) { $runtime.Status = 'GuardOrNativeOperationStopped' }; $runtime.Preserved = $false }
finally { if ($lock) { $lock.Dispose() }; foreach ($handle in $handles) { $handle.Dispose() } }
[pscustomobject]@{ Status = $runtime.Status; GrantRequests = $runtime.GrantRequests; DeleteRequests = $runtime.DeleteRequests; Role = 'Reader'; ScopeKind = 'ExactHelperVm'; CurrentAssignmentsPreserved = $runtime.Preserved; ReadOnlyDiagnosticOnly = $true }
if (-not $runtime.Preserved) { exit 1 }