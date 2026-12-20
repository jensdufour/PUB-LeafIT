#requires -Version 7.6
[CmdletBinding()]
param(
    [ValidateSet('Preview','Apply','Verify','CheckOnly')][string]$Mode = 'Preview',
    [switch]$OperatorApproved,
    [switch]$ReconcileReadback
)

$ErrorActionPreference = 'Stop'
if ($ReconcileReadback -and $Mode -cne 'Verify') { throw 'Readback reconciliation is valid only with explicit Verify; it never creates directory objects or accepts credentials.' }
if ($OperatorApproved -and $Mode -cne 'Apply') { throw 'Operator confirmation is only valid with explicit Apply.' }
if ($Mode -ceq 'Apply' -and -not $OperatorApproved) { throw 'Apply requires separate explicit operator confirmation and a valid private execution receipt.' }

function Get-LeafCanaryHostHash {
    param([string]$Text)
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Text)))
}

function Get-LeafCanaryStopCategory {
    param($Failure)
    switch -Wildcard ([string]$Failure.Exception.Message) {
        'The live cloud readiness*' { return 'LiveCloudReadinessStopped' }
        'An explicit standing execution receipt*' { return 'StandingApprovalRequired' }
        'The private receipt is not bound*' { return 'ExecutionReceiptBindingMismatch' }
        'The approved private preview or preflight changed*' { return 'PreviewOrPreflightChanged' }
        'The existing local Bicep compiler*' { return 'LocalCompilationStopped' }
        'Authenticate explicitly to the configured target*' { return 'TargetContextMismatch' }
        'The guest guard stopped*' { return 'GuestGuardStopped' }
        'A prior protected submission*' { return 'PriorSubmissionPending' }
        default { return 'GuardOrNativeOperationStopped' }
    }
}

function Assert-LeafCanaryHostApproval {
    param($Approval, [System.Collections.IDictionary]$Bindings)
    if ($Approval -isnot [System.Collections.IDictionary] -or $Approval.executionApproved -isnot [bool] -or -not $Approval.executionApproved -or $Approval.firstLogonDecisionApproved -isnot [bool] -or -not $Approval.firstLogonDecisionApproved -or $Approval.scope -cne 'CreateDisabledBabakSOnly') { throw 'Exact canary execution and first-logon approval is required.' }
    $allowed = @('executionApproved','firstLogonDecisionApproved','scope','approvalLifetime') + @($Bindings.Keys)
    if ($Approval.Count -ne $allowed.Count -or @($Approval.Keys | Where-Object { $_ -cnotin $allowed }).Count) { throw 'The execution receipt contains unexpected fields; it must never carry a credential.' }
    foreach ($entry in $Bindings.GetEnumerator()) { if ($entry.Value -isnot [string] -or $entry.Value -cnotmatch '^[A-F0-9]{64}$' -or [string]$Approval[$entry.Key] -cne $entry.Value) { throw 'The private receipt is not bound to the current target, sources and preview.' } }
    if ($Approval.approvalLifetime -cne 'UntilRevoked') { throw 'An explicit standing execution receipt with approvalLifetime UntilRevoked is required.' }
}

function New-LeafCanaryProtectedParameters {
    param([System.Collections.IDictionary]$Metadata, [securestring]$Password)
    $parameters = @{}
    $allowed = @('location','vmName','mode','definitionBase64','approvalBase64','expectedComputerSha256','expectedDomainSha256')
    foreach ($entry in $Metadata.GetEnumerator()) { if ($entry.Key -cnotin $allowed) { throw 'Only known non-secret deployment metadata may be supplied.' }; $parameters[$entry.Key] = $entry.Value }
    if (-not $Password -or $Password.Length -eq 0) { throw 'A nonempty operator-entered SecureString is required.' }
    $pointer = [IntPtr]::Zero
    try {
        $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
        $parameters.canaryPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
    } finally { if ($pointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) } }
    return $parameters
}

function Save-LeafCanaryHostJournal {
    param($State, [string]$Path)
    $temporary = $Path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    $stream = $null
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $State -Depth 12 -Compress))
        $stream = [IO.File]::Open($temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        $stream.Write($bytes,0,$bytes.Length)
        $stream.Flush($true)
        $stream.Dispose(); $stream = $null
        [IO.File]::Move($temporary,$Path,$true)
    } finally {
        if ($stream) { $stream.Dispose() }
        if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
    }
}

function Invoke-LeafCanaryHostOperation {
    param([string]$OperationMode, $State, [System.Collections.IDictionary]$Metadata, [scriptblock]$CheckApproval, [scriptblock]$ReadPreview, [scriptblock]$ReadPassword, [scriptblock]$SubmitProtected, [scriptblock]$ReadVerification, [scriptblock]$SaveState, [scriptblock]$RefreshReadiness)
    if ($State.phase -ceq 'SubmissionPending') { throw 'A prior protected submission has an uncertain outcome; it must not replay.' }
    if ($State.phase -cnotin @('Prepared','Complete')) { throw 'The retained host checkpoint phase is unsupported.' }
    $preview = & $ReadPreview
    if ($preview.status -cnotin @('Preview','NoChange') -or $preview.canaryEnabled -ne $false -or $preview.matchingOrSyncChanged -ne $false -or $preview.mutationRequests -ne 0) { throw 'The read-only guest preview failed its allowed result contract.' }
    if ($OperationMode -cne 'Apply') {
        if ($OperationMode -ceq 'Verify') { if ($preview.status -cne 'NoChange') { throw 'The complete canary does not exist.' }; $verified = & $ReadVerification; if ($verified.status -cne 'NoChange' -or $verified.bothDcReadbacksVerified -ne $true) { throw 'Both exact DC readbacks are required.' }; return $verified }
        return $preview
    }
    $null = & $CheckApproval
    if ($preview.status -ceq 'NoChange') { $verified = & $ReadVerification; if ($verified.status -cne 'NoChange' -or $verified.bothDcReadbacksVerified -ne $true) { throw 'Both exact DC readbacks are required for a zero-write repeat.' }; return $verified }
    if (-not $RefreshReadiness) { throw 'Live readiness refresh is required before secure entry and submission.' }
    if ($State.phase -ceq 'Complete' -or $preview.proposedOperations -ne 5) { throw 'Only the fully reviewed initial five-operation create is supported; partial work requires separate reconciliation.' }
    $password = $null
    $parameters = $null
    try {
        $null = & $RefreshReadiness
        $null = & $CheckApproval
        $password = & $ReadPassword
        if ($password -isnot [securestring] -or $password.Length -eq 0) { throw 'The native secure prompt did not return a nonempty SecureString.' }
        $null = & $RefreshReadiness
        $currentPreview = & $ReadPreview
        if ($currentPreview.status -cne 'Preview' -or $currentPreview.proposedOperations -ne 5 -or $currentPreview.mutationRequests -ne 0 -or $currentPreview.canaryEnabled -ne $false -or $currentPreview.matchingOrSyncChanged -ne $false) { throw 'The live canary state changed during secure entry; no submission checkpoint was created.' }
        $null = & $CheckApproval
        $State.phase = 'SubmissionPending'
        $null = & $SaveState $State
        $null = & $CheckApproval
        $parameters = New-LeafCanaryProtectedParameters $Metadata $password
        $null = & $SubmitProtected $parameters
        $parameters.canaryPassword = $null
        $verification = & $ReadVerification
        if ($verification.status -cne 'NoChange' -or $verification.canaryEnabled -ne $false -or $verification.matchingOrSyncChanged -ne $false -or $verification.mutationRequests -ne 0 -or $verification.bothDcReadbacksVerified -ne $true) { throw 'The submitted canary has not passed complete two-DC zero-write readback.' }
        $State.phase = 'Complete'
        $null = & $SaveState $State
        return [ordered]@{ status = 'VerifiedDisabledCanary'; mutationRequests = 5; canaryEnabled = $false; matchingOrSyncChanged = $false; bothDcReadbacksVerified = $true; passwordReturned = $false }
    } finally {
        if ($parameters) { $parameters.canaryPassword = $null }
        if ($password -is [IDisposable]) { $password.Dispose() }
    }
}

function Invoke-LeafCanaryReadbackReconciliation {
    param($State, [System.Collections.IDictionary]$Bindings, $Approval, [scriptblock]$ReadVerification, [scriptblock]$SaveState)
    if ($State.schemaVersion -ne 1 -or $State.phase -cne 'SubmissionPending' -or $State.bindings.Count -ne $Bindings.Count) { throw 'Only an exact retained pending host submission may be reconciled by readback.' }
    Assert-LeafCanaryHostApproval $Approval $State.bindings
    $changed = @($Bindings.Keys | Where-Object { $State.bindings[$_] -cne $Bindings[$_] })
    if (@($changed | Where-Object { $_ -cne 'hostSourceSha256' }).Count) { throw 'Readback reconciliation cannot change the submitted guest, definition, target, plan, proof, transport or Graph review.' }
    $verified = & $ReadVerification
    if ($verified.status -cne 'NoChange' -or $verified.mutationRequests -ne 0 -or $verified.canaryEnabled -ne $false -or $verified.matchingOrSyncChanged -ne $false -or $verified.bothDcReadbacksVerified -ne $true -or $verified.objectBindingsSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'Exact unchanged native object, SID and membership readback on both DCs is required before clearing pending state.' }
    if ($changed.Count) { $State.reconciledFromHostSourceSha256 = $State.bindings.hostSourceSha256 }
    $State.bindings = $Bindings
    $State.phase = 'Complete'
    $null = & $SaveState $State
    return [ordered]@{ status = 'VerifiedDisabledCanaryReadbackReconciled'; mutationRequests = 0; canaryEnabled = $false; matchingOrSyncChanged = $false; bothDcReadbacksVerified = $true; objectBindingsSha256 = $verified.objectBindingsSha256; directoryOrPasswordWriteReplayed = $false }
}

function Get-LeafCanaryCompiledTemplate {
    param([string]$Root)
    $sourcePath = Join-Path $Root 'identity/dc/pilot-canary.bicep'
    $lines = @(& az bicep build --file $sourcePath --stdout --no-restore)
    if ($LASTEXITCODE -ne 0) { throw 'The existing local Bicep compiler did not build the canary transport.' }
    $text = $lines -join "`n"
    $template = $text | ConvertFrom-Json -AsHashtable -ErrorAction Stop
    $resources = if ($template.resources -is [System.Collections.IDictionary]) { @($template.resources.Values) } else { @($template.resources) }
    $commands = @($resources | Where-Object { $_.type -ceq 'Microsoft.Compute/virtualMachines/runCommands' })
    $ordinary = @($commands[0].properties.parameters)
    $protected = @($commands[0].properties.protectedParameters)
    if ($template.parameters.canaryPassword.type -ine 'securestring' -or $commands.Count -ne 1 -or $protected.Count -ne 1 -or $protected[0].name -cne 'CanaryPassword' -or $protected[0].value -cne "[parameters('canaryPassword')]" -or @($ordinary | Where-Object { [string]$_.value -match 'canaryPassword' -or $_.name -ceq 'CanaryPassword' }).Count -or $template.outputs.Count -gt 0) { throw 'The compiled canary password is not isolated to one secure protected guest parameter.' }
    $guestSource = [IO.File]::ReadAllText((Join-Path $Root 'identity/dc/Configure-PilotCanary.ps1')).Replace("`r`n","`n")
    $embedded = [string]$commands[0].properties.source.script
    $reference = [regex]::Match($embedded,"^\[variables\('(?<name>[^']+)'\)\]$")
    if ($reference.Success) { $embedded = $template.variables[$reference.Groups['name'].Value] }
    if ($embedded -isnot [string] -or (Get-LeafCanaryHostHash $embedded.Replace("`r`n","`n")) -cne (Get-LeafCanaryHostHash $guestSource)) { throw 'The compiled transport guest source differs from the reviewed source.' }
    return [pscustomobject]@{ Template = $template; Hash = Get-LeafCanaryHostHash $text; GuestSourceHash = Get-LeafCanaryHostHash $guestSource }
}

function New-LeafCanaryHostDefinition {
    param($Plan, [System.Collections.IDictionary]$Inputs)
    $canaries = @($Plan.selectedPersonas | Where-Object { $_.logicalAlias -ceq 'BabakS' })
    if ($canaries.Count -ne 1 -or $Plan.adPlacementAndPasswordTransitionReview.matching.cloudNamingPilotExcluded -cne 'AadiK') { throw 'The exact canary and excluded naming pilot were not verified.' }
    $baseline = $canaries[0].currentExchangeUserAndMailboxBaseline
    $placement = $Plan.adPlacementAndPasswordTransitionReview.recommendedPlacement
    $domainDn = (($Inputs.TARGET_AD_DOMAIN_NAME -split '\.' | ForEach-Object { 'DC=' + $_ }) -join ',')
    $user = [ordered]@{ Name = 'BabakS'; SamAccountName = 'BabakS'; UserPrincipalName = [string]$baseline.userPrincipalName; DisplayName = [string]$baseline.identityMetadata.DisplayName; GivenName = [string]$baseline.identityMetadata.FirstName; Surname = [string]$baseline.identityMetadata.LastName; Company = [string]$baseline.identityMetadata.Company; EmailAddress = [string]$baseline.primarySmtpAddress; Path = ('OU=' + $placement.userOuName + ',' + $domainDn); Enabled = $false; PasswordNeverExpires = $false; ChangePasswordAtLogon = $false; OtherAttributes = [ordered]@{ proxyAddresses = @($baseline.emailAddresses) } }
    if ((Get-LeafCanaryHostHash (ConvertTo-Json -InputObject $user -Depth 80 -Compress)) -cne $Plan.canaryPreparation.nativeAttributesWithoutPasswordSha256) { throw 'The exact password-free canary attribute preview changed.' }
    $computerOuName = if ($Inputs.TARGET_NME_JOIN_COMPUTER_OU_NAME) { $Inputs.TARGET_NME_JOIN_COMPUTER_OU_NAME } else { 'NMe-Computers' }
    $definition = [ordered]@{ domainName = $Inputs.TARGET_AD_DOMAIN_NAME; computerOuName = $computerOuName; userOuName = $placement.userOuName; groupOuName = $placement.groupOuName; securityGroupName = $placement.securityGroupName; user = $user }
    $text = ConvertTo-Json -InputObject $definition -Depth 12 -Compress
    return [pscustomobject]@{ Encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)); Hash = Get-LeafCanaryHostHash $text; DomainDn = $domainDn; ComputerOuName = $computerOuName }
}

function Read-LeafCanaryGuestResult {
    param($Reply, [string]$Marker)
    $text = @($Reply.Value | ForEach-Object { $_.Message }) -join "`n"
    $records = [regex]::Matches($text,('(?m)^' + [regex]::Escape($Marker) + '(?<json>\{[^\r\n]*\})\s*$'))
    if ($records.Count -ne 1) { throw 'The exact guest metadata result marker is absent or ambiguous.' }
    $result = $records[0].Groups['json'].Value | ConvertFrom-Json -AsHashtable -ErrorAction Stop
    if ($result.status -ceq 'Stopped') { throw 'The guest guard stopped; inspect only its safe metadata before a separately approved recovery.' }
    return $result
}

function Get-LeafCanaryGraphReview {
    param($Handoff, $OperatorObservation)
    $inventory = $Handoff.nativeSignInContinuation.scopeInventory
    $permission = $Handoff.nativeSignInContinuation.approvedGetOnlyCloudPreflight
    $scopes = @($inventory.reportedScopes | Sort-Object -Unique)
    $operators = @($OperatorObservation.assignments | Where-Object { $_.role -ceq 'WvdAdmin' } | ForEach-Object { [string]$_.principalId } | Sort-Object -Unique)
    if ($permission.operatorExplicitlyApprovedExistingAppForGetOnlyPreflight -ne $true -or $inventory.reportedScopesAreSdkContextMetadata -ne $true -or -not $scopes.Count -or -not $operators.Count -or @($scopes | Where-Object { $_ -cnotmatch '^(?:[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*){1,5}|openid|profile|email|offline_access)$' }).Count -or @($operators | Where-Object { $_ -notmatch '^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$' }).Count) { throw 'The live cloud readiness requires the exact reviewed existing-app GET-only scope and protected-operator metadata.' }
    return [ordered]@{ reportedScopes = $scopes; protectedOperatorIds = $operators }
}

function Assert-LeafCanaryCloudUser {
    param($User, $Baseline)
    if (-not $User -or $User.id -ne $Baseline.cloudObjectId -or $User.accountEnabled -ne $true -or $User.userType -cne 'Member' -or $User.userPrincipalName -ine $Baseline.userPrincipalName -or $User.mail -ine $Baseline.primarySmtpAddress -or $User.onPremisesSyncEnabled -eq $true -or -not [string]::IsNullOrEmpty([string]$User.onPremisesImmutableId) -or -not [string]::IsNullOrEmpty([string]$User.onPremisesSecurityIdentifier)) { throw 'The live cloud readiness found changed original cloud identity or matching state.' }
    $expected = @($Baseline.emailAddresses | Where-Object { $_ -imatch '^smtp:' } | ForEach-Object { ([string]$_).ToLowerInvariant() } | Sort-Object -Unique)
    $actual = @($User.proxyAddresses | Where-Object { $_ -imatch '^smtp:' } | ForEach-Object { ([string]$_).ToLowerInvariant() } | Sort-Object -Unique)
    if (-not $expected.Count -or $expected.Count -ne $actual.Count -or @(Compare-Object $expected $actual).Count) { throw 'The live cloud readiness found a changed complete SMTP address set.' }
}

function Test-LeafCanaryCloudReadiness {
    param($Settings, $Plan, $Review, $ExpectedFeatures, [scriptblock]$Request, [scriptblock]$ReadCollection)
    if (@($Plan.selectedPersonas).Count -ne 2 -or @($Plan.selectedPersonas | Where-Object { $_.logicalAlias -cnotin @('BabakS','AndreL') }).Count -or $Plan.adPlacementAndPasswordTransitionReview.matching.cloudNamingPilotExcluded -cne 'AadiK') { throw 'The live cloud readiness requires the exact two-persona review and excluded naming pilot.' }
    $organization = & $Request '/v1.0/organization?$select=id'
    $caller = & $Request '/v1.0/me?$select=id,userType,accountEnabled'
    if (@($organization.value).Count -ne 1 -or $organization.value[0].id -ne $Settings.TARGET_TENANT_ID -or $caller.userType -cne 'Member' -or $caller.accountEnabled -ne $true -or $caller.id -notin @($Review.protectedOperatorIds)) { throw 'The live cloud readiness target or protected caller differs from its review.' }
    $filter = [uri]::EscapeDataString("principalId eq '$($caller.id)'")
    $roles = @(& $ReadCollection ('/v1.0/roleManagement/directory/roleAssignmentScheduleInstances?$filter={0}&$select=principalId,roleDefinitionId,startDateTime,endDateTime' -f $filter))
    $now = [DateTimeOffset]::UtcNow
    $active = @(foreach ($role in $roles) {
        if ($role.principalId -ne $caller.id -or $role.roleDefinitionId -ne '62e90394-69f5-4237-9190-012177145e10') { continue }
        $start = if ($role.startDateTime -is [DateTime]) { [DateTimeOffset]$role.startDateTime } elseif ($role.startDateTime) { [DateTimeOffset]::Parse([string]$role.startDateTime) } else { [DateTimeOffset]::MinValue }
        $end = if ($role.endDateTime -is [DateTime]) { [DateTimeOffset]$role.endDateTime } elseif ($role.endDateTime) { [DateTimeOffset]::Parse([string]$role.endDateTime) } else { [DateTimeOffset]::MaxValue }
        if ($start -le $now -and $end -gt $now) { $role }
    })
    if (-not $active.Count) { throw 'The live cloud readiness could not verify the existing supported active role; no activation or grant was attempted.' }
    $sync = & $Request '/v1.0/directory/onPremisesSynchronization?$select=id,features'
    if (@($sync.value).Count -ne 1) { throw 'The live cloud readiness matching-control collection is ambiguous.' }
    foreach ($field in @('blockSoftMatchEnabled','blockCloudObjectTakeoverThroughHardMatchEnabled','softMatchOnUpnEnabled','passwordSyncEnabled')) {
        if ($ExpectedFeatures[$field] -isnot [bool] -or $sync.value[0].features.$field -isnot [bool] -or $sync.value[0].features.$field -cne $ExpectedFeatures[$field]) { throw 'The live cloud readiness found missing or changed matching controls.' }
    }
    $paths = [ordered]@{ Users = '/v1.0/users?$select=id,accountEnabled,userType,userPrincipalName,mail,mailNickname,proxyAddresses,onPremisesSyncEnabled,onPremisesImmutableId,onPremisesSecurityIdentifier'; DeletedUsers = '/v1.0/directory/deletedItems/microsoft.graph.user?$select=id,userPrincipalName,mail,mailNickname,proxyAddresses'; Groups = '/v1.0/groups?$select=id,displayName,mail,mailNickname,proxyAddresses'; DeletedGroups = '/v1.0/directory/deletedItems/microsoft.graph.group?$select=id,displayName,mail,mailNickname,proxyAddresses'; Contacts = '/v1.0/contacts?$select=id,mail,mailNickname,proxyAddresses' }
    $collections = @{}
    foreach ($entry in $paths.GetEnumerator()) { $collections[$entry.Key] = @(& $ReadCollection $entry.Value) }
    foreach ($persona in $Plan.selectedPersonas) {
        $baseline = $persona.currentExchangeUserAndMailboxBaseline
        $own = @($collections.Users | Where-Object { $_.id -eq $baseline.cloudObjectId })
        if ($own.Count -ne 1) { throw 'The live cloud readiness selected account is absent or ambiguous.' }
        Assert-LeafCanaryCloudUser $own[0] $baseline
        foreach ($name in $collections.Keys) {
            $conflicts = @($collections[$name] | Where-Object { ($name -cne 'Users' -or $_.id -ne $baseline.cloudObjectId) -and ([string]$_.userPrincipalName -ieq [string]$baseline.userPrincipalName -or [string]$_.mail -ieq [string]$baseline.primarySmtpAddress -or [string]$_.mailNickname -ieq [string]$persona.logicalAlias -or @($_.proxyAddresses | Where-Object { $_ -iin @($baseline.emailAddresses) }).Count -gt 0) })
            if ($conflicts.Count) { throw 'The live cloud readiness found a current or retained-deleted identity/address collision.' }
        }
    }
    $groupName = [string]$Plan.adPlacementAndPasswordTransitionReview.recommendedPlacement.securityGroupName
    if ([string]::IsNullOrWhiteSpace($groupName) -or $collections.DeletedUsers.Count -or $collections.DeletedGroups.Count -or @($collections.Groups | Where-Object { $_.displayName -ieq $groupName -or $_.mailNickname -ieq $groupName }).Count) { throw 'The live cloud readiness found a deleted-object or proposed-group uncertainty.' }
    $second = & $Request '/v1.0/directory/onPremisesSynchronization?$select=id,features'
    if (@($second.value).Count -ne 1) { throw 'The live cloud readiness matching-control reread is ambiguous.' }
    foreach ($field in $ExpectedFeatures.Keys) { if ($second.value[0].features.$field -isnot [bool] -or $second.value[0].features.$field -cne $ExpectedFeatures[$field]) { throw 'The live cloud readiness matching controls changed during inspection.' } }
    foreach ($persona in $Plan.selectedPersonas) {
        $baseline = $persona.currentExchangeUserAndMailboxBaseline
        $user = & $Request ('/v1.0/users/{0}?$select=id,accountEnabled,userType,userPrincipalName,mail,proxyAddresses,onPremisesSyncEnabled,onPremisesImmutableId,onPremisesSecurityIdentifier' -f [uri]::EscapeDataString([string]$baseline.cloudObjectId))
        Assert-LeafCanaryCloudUser $user $baseline
    }
    return [ordered]@{ status = 'LiveCloudReadinessVerified'; checkedUtc = [DateTimeOffset]::UtcNow.ToString('o'); mutationRequests = 0 }
}

function Connect-LeafCanaryGraphReader {
    param($Settings, $Review, [scriptblock]$ReadContext = { Get-MgContext }, [scriptblock]$Authenticate = { param($TargetSettings,$Scopes) $null = Connect-MgGraph -TenantId $TargetSettings.TARGET_TENANT_ID -Scopes $Scopes -ContextScope Process -NoWelcome -ErrorAction Stop }, [scriptblock]$Close = { $null = Disconnect-MgGraph -ErrorAction SilentlyContinue })
    $context = & $ReadContext
    if ($context -and ($context.TenantId -ne $Settings.TARGET_TENANT_ID -or $context.AuthType -cne 'Delegated' -or $context.ClientId -ine '14d82eec-204b-4c2f-b7e8-296a70dab67e')) { throw 'The live cloud readiness found an unrelated Graph reader; it was preserved.' }
    $created = $null -eq $context
    $scopes = @('User.Read','User.Read.All','Organization.Read.All','Directory.Read.All','RoleManagement.Read.Directory','OnPremDirectorySynchronization.Read.All')
    try {
        if ($created) { $null = & $Authenticate $Settings $scopes }
        $context = & $ReadContext
        $reported = @($context.Scopes | Sort-Object -Unique)
        if (-not $context -or $context.TenantId -ne $Settings.TARGET_TENANT_ID -or $context.AuthType -cne 'Delegated' -or $context.ClientId -ine '14d82eec-204b-4c2f-b7e8-296a70dab67e' -or $reported.Count -ne @($Review.reportedScopes).Count -or @(Compare-Object @($Review.reportedScopes) $reported -CaseSensitive).Count -or @($scopes | Where-Object { $_ -cnotin $reported }).Count -or ($created -and $context.ContextScope -cne 'Process')) { throw 'The live cloud readiness native reader differs from its exact reviewed app, target or reported scopes.' }
        return [pscustomobject]@{ Created = $created; TenantId = $context.TenantId; ClientId = $context.ClientId; Account = $context.Account }
    } catch {
        if ($created) { $current = & $ReadContext; if ($current -and $current.TenantId -eq $Settings.TARGET_TENANT_ID -and $current.ClientId -ieq '14d82eec-204b-4c2f-b7e8-296a70dab67e') { $null = & $Close } }
        throw 'The live cloud readiness native sign-in or reviewed-context check stopped; no automatic retry, consent or role change was attempted.'
    }
}

if ($Mode -ceq 'CheckOnly') {
    $binding = Get-LeafCanaryHostHash 'NON_CREDENTIAL_FIXTURE_BINDING'
    $bindings = [ordered]@{ definitionSha256 = $binding; guestSourceSha256 = $binding; hostSourceSha256 = $binding; templateSourceSha256 = $binding; compiledTemplateSha256 = $binding; targetBindingSha256 = $binding; previewSha256 = $binding; preflightSha256 = $binding; computerSha256 = $binding; domainSha256 = $binding; graphReadReviewSha256 = $binding }
    $approval = @{ executionApproved = $true; firstLogonDecisionApproved = $true; scope = 'CreateDisabledBabakSOnly'; approvalLifetime = 'UntilRevoked' }
    foreach ($entry in $bindings.GetEnumerator()) { $approval[$entry.Key] = $entry.Value }
    $fixture = @{ prompts = 0; sends = 0; saves = 0; refreshes = 0; failRefreshAt = 0; changeAtPrompt = $false; fail = $false; revoke = $false; preview = @{ status = 'Preview'; proposedOperations = 5; mutationRequests = 0; canaryEnabled = $false; matchingOrSyncChanged = $false }; verified = @{ status = 'NoChange'; proposedOperations = 0; mutationRequests = 0; canaryEnabled = $false; matchingOrSyncChanged = $false; bothDcReadbacksVerified = $true } }
    $state = @{ phase = 'Prepared' }
    $check = { Assert-LeafCanaryHostApproval $approval $bindings }
    $read = { return $fixture.preview }
    $prompt = { $fixture.prompts++; if ($fixture.changeAtPrompt) { $fixture.preview = $fixture.verified }; ConvertTo-SecureString 'NON_CREDENTIAL_FIXTURE_DO_NOT_USE' -AsPlainText -Force }
    $refresh = { $fixture.refreshes++; if ($fixture.refreshes -eq $fixture.failRefreshAt) { throw 'The live cloud readiness fixture stopped.' } }
    $send = { param($Parameters) $fixture.sends++; if ($Parameters.canaryPassword -cne 'NON_CREDENTIAL_FIXTURE_DO_NOT_USE' -or $Parameters.definitionBase64 -cne 'NON_CREDENTIAL_METADATA') { throw 'The protected parameter map differs.' }; if ($fixture.fail) { throw 'NON_CREDENTIAL_FIXTURE_UNKNOWN_SUBMISSION' } }
    $verify = { return $fixture.verified }
    $save = { param($Value) $fixture.saves++; if ($fixture.revoke) { $approval.executionApproved = $false } }
    $metadata = @{ definitionBase64 = 'NON_CREDENTIAL_METADATA' }
    $null = Invoke-LeafCanaryHostOperation 'Preview' $state $metadata $check $read $prompt $send $verify $save $refresh
    if ($fixture.prompts -ne 0 -or $fixture.sends -ne 0 -or $fixture.saves -ne 0 -or $fixture.refreshes -ne 0) { throw 'Preview prompted, refreshed or changed state.' }
    $applied = Invoke-LeafCanaryHostOperation 'Apply' $state $metadata $check $read $prompt $send $verify $save $refresh
    $fixture.preview = $fixture.verified
    $repeat = Invoke-LeafCanaryHostOperation 'Apply' $state $metadata $check $read $prompt $send $verify $save $refresh
    if ($applied.status -cne 'VerifiedDisabledCanary' -or $repeat.status -cne 'NoChange' -or $fixture.prompts -ne 1 -or $fixture.sends -ne 1 -or $fixture.refreshes -ne 2 -or $state.phase -cne 'Complete') { throw 'The protected apply/readback/password-preserving repeat fixture failed.' }
    foreach ($kind in @('WrongLifetime','LegacyExpiry','WrongTarget','WrongPreview','WrongGraphReview','NoFirstLogonDecision','NoExecutionApproval','UnexpectedReceiptField')) {
        $invalid = $approval.Clone()
        switch ($kind) {
            'WrongLifetime' { $invalid.approvalLifetime = 'Implicit' }
            'LegacyExpiry' { $invalid.expiresUtc = '2000-01-01T00:00:00Z' }
            'WrongTarget' { $invalid.targetBindingSha256 = 'NON_CREDENTIAL_WRONG_BINDING' }
            'WrongPreview' { $invalid.previewSha256 = 'NON_CREDENTIAL_WRONG_BINDING' }
            'WrongGraphReview' { $invalid.graphReadReviewSha256 = 'NON_CREDENTIAL_WRONG_BINDING' }
            'NoFirstLogonDecision' { $invalid.firstLogonDecisionApproved = $false }
            'NoExecutionApproval' { $invalid.executionApproved = $false }
            'UnexpectedReceiptField' { $invalid.CanaryPassword = 'NON_CREDENTIAL_FIXTURE_DO_NOT_FORWARD' }
        }
        $rejected = $false
        try { Assert-LeafCanaryHostApproval $invalid $bindings } catch { $rejected = $true }
        if (-not $rejected) { throw 'An invalid host receipt was accepted.' }
    }
    foreach ($kind in @('UnknownSubmission','RevokedAfterCheckpoint','FailedReadback','MissingSecondDcReadback')) {
        $state.phase = 'Prepared'; $approval.executionApproved = $true
        $fixture.preview = @{ status = 'Preview'; proposedOperations = 5; mutationRequests = 0; canaryEnabled = $false; matchingOrSyncChanged = $false }
        $fixture.fail = $kind -ceq 'UnknownSubmission'; $fixture.revoke = $kind -ceq 'RevokedAfterCheckpoint'
        $fixture.verified.status = if ($kind -ceq 'FailedReadback') { 'Stopped' } else { 'NoChange' }
        $fixture.verified.bothDcReadbacksVerified = $kind -cne 'MissingSecondDcReadback'
        $rejected = $false
        try { $null = Invoke-LeafCanaryHostOperation 'Apply' $state $metadata $check $read $prompt $send $verify $save $refresh } catch { $rejected = $true }
        $sends = $fixture.sends; $prompts = $fixture.prompts
        if (-not $rejected -or $state.phase -cne 'SubmissionPending') { throw 'A failed or revoked submission lost its replay blocker.' }
        try { $null = Invoke-LeafCanaryHostOperation 'Apply' $state $metadata $check $read $prompt $send $verify $save $refresh } catch { }
        if ($fixture.sends -ne $sends -or $fixture.prompts -ne $prompts) { throw 'A pending submission prompted or replayed.' }
    }
    foreach ($kind in @('RefreshBeforePrompt','RefreshAfterPrompt','CanaryChangedAtPrompt','MissingRefreshCallback')) {
        $state.phase = 'Prepared'; $approval.executionApproved = $true
        $fixture.preview = @{ status = 'Preview'; proposedOperations = 5; mutationRequests = 0; canaryEnabled = $false; matchingOrSyncChanged = $false }
        $fixture.fail = $false; $fixture.revoke = $false
        $fixture.verified.status = 'NoChange'; $fixture.verified.bothDcReadbacksVerified = $true
        $fixture.changeAtPrompt = $kind -ceq 'CanaryChangedAtPrompt'
        $fixture.failRefreshAt = if ($kind -ceq 'RefreshBeforePrompt') { $fixture.refreshes + 1 } elseif ($kind -ceq 'RefreshAfterPrompt') { $fixture.refreshes + 2 } else { 0 }
        $callback = if ($kind -ceq 'MissingRefreshCallback') { $null } else { $refresh }
        $sends = $fixture.sends; $saves = $fixture.saves; $prompts = $fixture.prompts
        $rejected = $false
        try { $null = Invoke-LeafCanaryHostOperation 'Apply' $state $metadata $check $read $prompt $send $verify $save $callback } catch { $rejected = $true }
        if (-not $rejected -or $fixture.sends -ne $sends -or $fixture.saves -ne $saves -or $state.phase -cne 'Prepared' -or ($kind -cin @('RefreshBeforePrompt','MissingRefreshCallback') -and $fixture.prompts -ne $prompts)) { throw 'Missing, failed or changed live readiness reached a checkpoint, prompt or submission.' }
    }
    $cloudSettingsFixture = @{ TARGET_TENANT_ID = [guid]::NewGuid().ToString() }
    $cloudOperatorFixture = [guid]::NewGuid().ToString()
    $cloudReviewFixture = @{ protectedOperatorIds = @($cloudOperatorFixture) }
    $cloudFeaturesFixture = @{ blockSoftMatchEnabled = $false; blockCloudObjectTakeoverThroughHardMatchEnabled = $false; softMatchOnUpnEnabled = $true; passwordSyncEnabled = $false }
    $cloudPlanFixture = @{ selectedPersonas = @(); adPlacementAndPasswordTransitionReview = @{ matching = @{ cloudNamingPilotExcluded = 'AadiK' }; recommendedPlacement = @{ securityGroupName = 'NON-CREDENTIAL-PILOT' } } }
    $cloudUsersFixture = @(foreach ($alias in @('BabakS','AndreL')) {
        $address = $alias.ToLowerInvariant() + '@example.test'
        $identifier = [guid]::NewGuid().ToString()
        $cloudPlanFixture.selectedPersonas += @{ logicalAlias = $alias; currentExchangeUserAndMailboxBaseline = @{ cloudObjectId = $identifier; userPrincipalName = $address; primarySmtpAddress = $address; emailAddresses = @('SMTP:' + $address) } }
        @{ id = $identifier; accountEnabled = $true; userType = 'Member'; userPrincipalName = $address; mail = $address; mailNickname = $alias; proxyAddresses = @('SMTP:' + $address); onPremisesSyncEnabled = $null; onPremisesImmutableId = $null; onPremisesSecurityIdentifier = $null }
    })
    $cloudRequestFixture = {
        param($Path)
        $canaryCloudFixture.calls++
        switch -Wildcard ($Path) {
            '/v1.0/organization?*' { return @{ value = @(@{ id = if ($canaryCloudFixture.kind -ceq 'WrongOrganization') { 'NON_CREDENTIAL_WRONG_TARGET' } else { $cloudSettingsFixture.TARGET_TENANT_ID } }) } }
            '/v1.0/me?*' { return @{ id = if ($canaryCloudFixture.kind -ceq 'WrongCaller') { 'NON_CREDENTIAL_WRONG_OPERATOR' } else { $cloudOperatorFixture }; userType = 'Member'; accountEnabled = $true } }
            '/v1.0/directory/onPremisesSynchronization?*' {
                $canaryCloudFixture.controlReads++
                $features = $cloudFeaturesFixture.Clone()
                if ($canaryCloudFixture.kind -ceq 'ChangedControls' -or ($canaryCloudFixture.kind -ceq 'ChangedControlsOnReread' -and $canaryCloudFixture.controlReads -gt 1)) { $features.passwordSyncEnabled = $true }
                return @{ value = @(@{ features = $features }) }
            }
            '/v1.0/users/*' {
                $user = @($cloudUsersFixture | Where-Object { $Path.StartsWith('/v1.0/users/' + $_.id + '?') })[0].Clone()
                if ($canaryCloudFixture.kind -ceq 'ChangedSmtpOnReread') { $user.proxyAddresses = @('SMTP:changed@example.test') }
                return $user
            }
            default { throw 'An unexpected fixture GET was requested.' }
        }
    }
    $cloudCollectionFixture = {
        param($Path)
        $canaryCloudFixture.calls++
        if ($Path.StartsWith('/v1.0/roleManagement/')) { if ($canaryCloudFixture.kind -ceq 'MissingRole') { return @() }; return @{ principalId = $cloudOperatorFixture; roleDefinitionId = '62e90394-69f5-4237-9190-012177145e10'; startDateTime = $null; endDateTime = if ($canaryCloudFixture.kind -ceq 'ExpiredRole') { [DateTimeOffset]::UtcNow.AddMinutes(-1).ToString('o') } else { $null } } }
        if ($Path.StartsWith('/v1.0/users?')) {
            foreach ($originalUser in $cloudUsersFixture) {
                $user = $originalUser.Clone()
                if ($canaryCloudFixture.kind -ceq 'ChangedAnchor') { $user.onPremisesImmutableId = 'NON_CREDENTIAL_ANCHOR' }
                if ($canaryCloudFixture.kind -ceq 'ChangedUser') { $user.accountEnabled = $false }
                if ($canaryCloudFixture.kind -ceq 'ChangedSmtp') { $user.proxyAddresses = @('SMTP:changed@example.test') }
                $user
            }
            return
        }
        if ($Path.StartsWith('/v1.0/directory/deletedItems/microsoft.graph.user?') -and $canaryCloudFixture.kind -ceq 'DeletedUserUncertainty') { return @{ id = 'NON_CREDENTIAL_DELETED_OBJECT' } }
        if ($Path.StartsWith('/v1.0/directory/deletedItems/microsoft.graph.group?') -and $canaryCloudFixture.kind -ceq 'DeletedGroupUncertainty') { return @{ id = 'NON_CREDENTIAL_DELETED_GROUP' } }
        if ($Path.StartsWith('/v1.0/groups?') -and $canaryCloudFixture.kind -ceq 'ExistingGroup') { return @{ id = 'NON_CREDENTIAL_EXISTING_GROUP'; displayName = 'NON-CREDENTIAL-PILOT' } }
        if ($Path.StartsWith('/v1.0/contacts?')) {
            if ($canaryCloudFixture.kind -ceq 'ContactCollision') { return @{ id = 'NON_CREDENTIAL_CONTACT'; mail = 'babaks@example.test' } }
            if ($canaryCloudFixture.kind -ceq 'UnreadableCollection') { throw 'The fixture collection is unreadable.' }
        }
        return @()
    }
    foreach ($kind in @('Ready','WrongOrganization','WrongCaller','MissingRole','ExpiredRole','ChangedControls','ChangedControlsOnReread','ChangedAnchor','ChangedUser','ChangedSmtp','ChangedSmtpOnReread','DeletedUserUncertainty','DeletedGroupUncertainty','ExistingGroup','ContactCollision','UnreadableCollection')) {
        $canaryCloudFixture = @{ kind = $kind; calls = 0; controlReads = 0 }
        $rejected = $false
        try { $cloudResult = Test-LeafCanaryCloudReadiness $cloudSettingsFixture $cloudPlanFixture $cloudReviewFixture $cloudFeaturesFixture $cloudRequestFixture $cloudCollectionFixture } catch { $rejected = $true }
        if ($kind -ceq 'Ready') { if ($rejected -or $cloudResult.status -cne 'LiveCloudReadinessVerified' -or $cloudResult.mutationRequests -ne 0 -or $canaryCloudFixture.calls -ne 12) { throw 'The actual twelve-GET live-readiness fixture failed.' } }
        elseif (-not $rejected) { throw 'Changed, colliding, unauthorized or unknown live cloud readiness was accepted.' }
    }
    $nativeScopesFixture = @('User.Read','User.Read.All','Organization.Read.All','Directory.Read.All','RoleManagement.Read.Directory','OnPremDirectorySynchronization.Read.All','User.ReadWrite.All') | Sort-Object -Unique
    $nativeReviewFixture = @{ reportedScopes = @($nativeScopesFixture) }
    $nativeContextFixture = { return $canaryNativeFixture.context }
    $nativeConnectFixture = {
        param($Settings,$Scopes)
        $canaryNativeFixture.connects++
        if ($Settings.TARGET_TENANT_ID -ne $cloudSettingsFixture.TARGET_TENANT_ID -or $Scopes.Count -ne 6) { throw 'The native fixture requested unreviewed authentication inputs.' }
        if ($canaryNativeFixture.kind -ceq 'SignInStops') { throw 'NON_CREDENTIAL_NATIVE_SIGN_IN_STOP' }
        $canaryNativeFixture.context = [pscustomobject]@{ TenantId = $Settings.TARGET_TENANT_ID; ClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'; Account = 'NON_CREDENTIAL_OPERATOR'; AuthType = 'Delegated'; ContextScope = 'Process'; Scopes = if ($canaryNativeFixture.kind -ceq 'ChangedScopes') { @($nativeScopesFixture) + 'UserAuthenticationMethod.Read.All' } else { @($nativeScopesFixture) } }
    }
    $nativeCloseFixture = { $canaryNativeFixture.closes++; $canaryNativeFixture.context = $null }
    foreach ($kind in @('NewReader','ExistingReader','UnrelatedReader','ChangedScopes','SignInStops')) {
        $canaryNativeFixture = @{ kind = $kind; connects = 0; closes = 0; context = $null }
        if ($kind -cin @('ExistingReader','UnrelatedReader')) { $canaryNativeFixture.context = [pscustomobject]@{ TenantId = if ($kind -ceq 'UnrelatedReader') { 'NON_CREDENTIAL_OTHER_TARGET' } else { $cloudSettingsFixture.TARGET_TENANT_ID }; ClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'; Account = 'NON_CREDENTIAL_OPERATOR'; AuthType = 'Delegated'; ContextScope = 'Process'; Scopes = @($nativeScopesFixture) } }
        $rejected = $false
        try { $reader = Connect-LeafCanaryGraphReader $cloudSettingsFixture $nativeReviewFixture $nativeContextFixture $nativeConnectFixture $nativeCloseFixture } catch { $rejected = $true }
        if ($kind -ceq 'NewReader') { if ($rejected -or $reader.Created -ne $true -or $canaryNativeFixture.connects -ne 1 -or $canaryNativeFixture.closes -ne 0) { throw 'The native new-reader fixture failed.' } }
        elseif ($kind -ceq 'ExistingReader') { if ($rejected -or $reader.Created -ne $false -or $canaryNativeFixture.connects -ne 0 -or $canaryNativeFixture.closes -ne 0) { throw 'An existing matching reader was replaced or closed.' } }
        elseif ($kind -ceq 'UnrelatedReader') { if (-not $rejected -or $canaryNativeFixture.connects -ne 0 -or $canaryNativeFixture.closes -ne 0 -or -not $canaryNativeFixture.context) { throw 'An unrelated native reader was changed.' } }
        elseif ($kind -ceq 'ChangedScopes') { if (-not $rejected -or $canaryNativeFixture.connects -ne 1 -or $canaryNativeFixture.closes -ne 1 -or $canaryNativeFixture.context) { throw 'A newly acquired reader with changed permissions was retained.' } }
        elseif (-not $rejected -or $canaryNativeFixture.connects -ne 1) { throw 'A failed native sign-in was accepted or retried.' }
    }
    foreach ($kind in @('Verified','ChangedGuest','Revoked','MissingPeer','ChangedObjects')) {
        $recordedBindings = @{}; $reconcileBindings = @{}
        foreach ($entry in $bindings.GetEnumerator()) { $recordedBindings[$entry.Key] = $entry.Value; $reconcileBindings[$entry.Key] = $entry.Value }
        $reconcileState = @{ schemaVersion = 1; phase = 'SubmissionPending'; bindings = $recordedBindings }
        $reconcileBindings.hostSourceSha256 = Get-LeafCanaryHostHash 'NON_CREDENTIAL_REPAIRED_READBACK_SOURCE'
        $reconcileApproval = $approval.Clone(); $reconcileApproval.executionApproved = $kind -cne 'Revoked'
        if ($kind -ceq 'ChangedGuest') { $reconcileBindings.guestSourceSha256 = Get-LeafCanaryHostHash 'NON_CREDENTIAL_WRONG_GUEST' }
        $reconcileFixture = @{ saves = 0 }
        $reconcileRead = { return @{ status = if ($kind -ceq 'ChangedObjects') { 'Stopped' } else { 'NoChange' }; mutationRequests = 0; canaryEnabled = $false; matchingOrSyncChanged = $false; bothDcReadbacksVerified = $kind -cne 'MissingPeer'; objectBindingsSha256 = $binding } }
        $reconcileSave = { param($Value) $reconcileFixture.saves++; if ($Value.phase -cne 'Complete') { throw 'Only verified completion may be recorded.' } }
        $rejected = $false
        try { $reconciled = Invoke-LeafCanaryReadbackReconciliation $reconcileState $reconcileBindings $reconcileApproval $reconcileRead $reconcileSave } catch { $rejected = $true }
        if ($kind -ceq 'Verified') { if ($rejected -or $reconciled.mutationRequests -ne 0 -or $reconciled.directoryOrPasswordWriteReplayed -ne $false -or $reconcileFixture.saves -ne 1 -or $reconcileState.reconciledFromHostSourceSha256 -cne $binding) { throw 'The exact readback-only reconciliation fixture failed.' } }
        elseif (-not $rejected -or $reconcileFixture.saves -ne 0 -or $reconcileState.phase -cne 'SubmissionPending') { throw 'Incomplete, revoked or differently bound readback cleared a pending submission.' }
    }
    $testRoot = Join-Path ([IO.Path]::GetTempPath()) ('leafit-canary-host-' + [guid]::NewGuid().ToString('N'))
    $null = [IO.Directory]::CreateDirectory($testRoot)
    try { $path = Join-Path $testRoot 'state.json'; Save-LeafCanaryHostJournal $state $path; $state.phase = 'Complete'; Save-LeafCanaryHostJournal $state $path; if (([IO.File]::ReadAllText($path) | ConvertFrom-Json).phase -cne 'Complete' -or [IO.File]::ReadAllText($path).Contains('NON_CREDENTIAL_FIXTURE_DO_NOT_USE')) { throw 'The atomic host checkpoint was incorrect or retained a credential fixture.' } }
    finally { if ([IO.File]::Exists($path)) { [IO.File]::Delete($path) }; [IO.Directory]::Delete($testRoot) }
    $compiled = Get-LeafCanaryCompiledTemplate (Split-Path $PSScriptRoot -Parent)
    foreach ($fixtureFailure in @(
        @{ message = 'The live cloud readiness fixture stopped.'; category = 'LiveCloudReadinessStopped' }
        @{ message = 'An explicit standing execution receipt is required.'; category = 'StandingApprovalRequired' }
        @{ message = 'NON_CREDENTIAL_FIXTURE_DO_NOT_RETURN'; category = 'GuardOrNativeOperationStopped' }
    )) {
        $category = Get-LeafCanaryStopCategory ([pscustomobject]@{ Exception = [InvalidOperationException]::new($fixtureFailure.message) })
        if ($category -cne $fixtureFailure.category -or $category.Contains('NON_CREDENTIAL')) { throw 'The safe stop-category projection failed.' }
    }
    $guestReply = [pscustomobject]@{ Value = @([pscustomobject]@{ Message = 'LEAFIT_PILOT_CANARY_RESULT={"status":"NoChange","mutationRequests":0,"canaryEnabled":false,"matchingOrSyncChanged":false}' }) }
    if ((Read-LeafCanaryGuestResult $guestReply 'LEAFIT_PILOT_CANARY_RESULT=').status -cne 'NoChange') { throw 'The fixed native result parser differs.' }
    $transportTokens = $null; $transportErrors = $null
    $transportAst = [Management.Automation.Language.Parser]::ParseFile($PSCommandPath,[ref]$transportTokens,[ref]$transportErrors)
    $guestReaders = @($transportAst.FindAll({ param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left -is [Management.Automation.Language.VariableExpressionAst] -and $node.Left.VariablePath.UserPath -ceq 'readGuest' },$true))
    $guestCommands = @($guestReaders[0].Right.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Invoke-AzVMRunCommand' },$true))
    $transportParameters = @($guestCommands[0].CommandElements | Where-Object { $_ -is [Management.Automation.Language.CommandParameterAst] } | ForEach-Object { $_.ParameterName })
    if ($transportErrors.Count -or $guestReaders.Count -ne 1 -or $guestCommands.Count -ne 1 -or 'ScriptString' -cnotin $transportParameters -or 'ScriptPath' -cin $transportParameters -or $guestReaders[0].Right.Extent.Text -notmatch '\[IO\.File\]::ReadAllText') { throw 'The read-only canary transport must preserve the original full guest text and source hash.' }
    [pscustomobject]@{ OfflineChecksPassed = $true; NativeSecureInputAndProtectedParameterMockVerified = $true; CompiledArmSecureParameterBoundaryVerified = $true; CompiledGuestSourceMatchesCurrentFile = $true; PreviewAndRepeatDoNotPrompt = $true; ExactStandingReceiptRequired = $true; LiveRefreshBeforeAndAfterSecureEntryRequired = $true; RefreshFailureOrChangedCanaryBlocksSubmission = $true; ActualTwelveGetCloudReadinessAndDriftFixturesVerified = $true; NativeReaderReuseScopeRefusalAndOwnedCleanupVerified = $true; PreservedGuestTextAndReadbackOnlyReconciliationVerified = $true; PendingFailureRevocationAndReadbackBlockReplay = $true; JournalContainsNoCredentialFixture = $true; CloudOrDirectoryAccess = $false }
    return
}

$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'Target.ps1')
$lock = $null
$deploymentParameters = $null
$operationResult = $null
$canaryRuntimeGraph = @{ session = $null; readiness = $null }
try {
    $target = Read-LeafPrivateTarget $root
    Assert-LeafTargetContext $target (Get-AzContext)
    $privateRoot = Join-Path $root 'private/identity/sync'
    $planPath = Join-Path $privateRoot 'pilot-ad-counterpart-review-plan.json'
    $proofPath = Join-Path $privateRoot 'pilot-matching-preflight-current.json'
    $receiptPath = Join-Path $privateRoot 'canary-execution-approval.json'
    $journalPath = Join-Path $privateRoot 'canary-host-state.json'
    $lockPath = Join-Path $privateRoot 'canary-host.lock'
    $graphReviewPath = Join-Path $privateRoot 'autopilot-continuation-handoff.json'
    $operatorReviewPath = Join-Path $privateRoot 'pilot-nerdio-rbac-observation.json'
    foreach ($path in @($planPath,$proofPath,$receiptPath,$journalPath,$lockPath,$graphReviewPath,$operatorReviewPath)) {
        git -C $root check-ignore --quiet -- $path
        if ($LASTEXITCODE -ne 0) { throw 'The canary inputs/checkpoints must remain private.' }
        $tracked = @(git -C $root ls-files -- $path)
        if ($LASTEXITCODE -ne 0 -or $tracked.Count) { throw 'A private canary path is tracked or unverifiable.' }
        if (Test-Path -LiteralPath $path) { if (((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'A private canary input or checkpoint is a reparse point.' } }
    }
    $plan = [IO.File]::ReadAllText($planPath) | ConvertFrom-Json -AsHashtable -DateKind String
    $proof = [IO.File]::ReadAllText($proofPath) | ConvertFrom-Json -AsHashtable -DateKind String
    $graphReview = Get-LeafCanaryGraphReview ([IO.File]::ReadAllText($graphReviewPath) | ConvertFrom-Json -AsHashtable -DateKind String) ([IO.File]::ReadAllText($operatorReviewPath) | ConvertFrom-Json -AsHashtable -DateKind String)
    if ($plan.adPlacementAndPasswordTransitionReview.designApproval.approved -ne $true -or $plan.canaryPreparation.scope -cne 'BabakSCanaryOnlyAndreLAfterSeparateAcceptance' -or $proof.completedCloudMatchingPreflight.status -cne 'ReadOnlyCloudMatchingPreflightVerifiedExecutionStillBlocked' -or $proof.targetBindingSha256 -cne $plan.targetBindingSha256 -or (Get-FileHash -LiteralPath $proofPath -Algorithm SHA256).Hash -cne $plan.canaryPreparation.preflightSha256) { throw 'The approved canary design or exact cloud-preflight binding is incomplete.' }
    if ($Mode -ceq 'Apply' -and ($plan.status -cne 'ApprovedDisabledCanaryExecution' -or $plan.createApplyAllowed -ne $true -or $plan.canaryPreparation.createApplyAllowed -ne $true -or $plan.canaryPreparation.executionPreviewReady -ne $true -or $plan.canaryPreparation.passwordAtFirstLogonProposal.decisionApproved -ne $true -or $plan.canaryPreparation.passwordAtFirstLogonProposal.changePasswordAtLogon -ne $false)) { throw 'Current private execution and first-logon approvals are closed; no cloud request or credential prompt was made.' }
    if ($Mode -ceq 'Apply' -and ($VerbosePreference -ne 'SilentlyContinue' -or $DebugPreference -ne 'SilentlyContinue')) { throw 'The credential operation refuses verbose/debug output; no logging policy is disabled.' }
    $inputs = @{}
    $names = @('TARGET_LOCATION','TARGET_REGION_CODE','TARGET_INSTANCE','TARGET_AD_DOMAIN_NAME','TARGET_NME_JOIN_COMPUTER_OU_NAME','TARGET_NME_JOIN_COMPUTER_OU_DN')
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $root '.env'))) { $entry = [regex]::Match($line,'^\s*(?<key>TARGET_[A-Z0-9_]+)\s*=\s*(?<value>.*)$'); if (-not $entry.Success -or $entry.Groups['key'].Value -cnotin $names) { continue }; $key = $entry.Groups['key'].Value; if ($inputs.ContainsKey($key)) { throw 'A selected private canary input is duplicated.' }; $inputs[$key] = $entry.Groups['value'].Value.Trim().Trim([char]34,[char]39) }
    if ($inputs.TARGET_LOCATION -cne 'swedencentral' -or $inputs.TARGET_REGION_CODE -cne 'swc' -or $inputs.TARGET_INSTANCE -notmatch '^\d{1,3}$' -or $inputs.TARGET_AD_DOMAIN_NAME -notmatch '^(?=.{1,253}$)[A-Za-z0-9][A-Za-z0-9.-]+\.[A-Za-z]{2,}$') { throw 'The selected private identity target is invalid.' }
    $definition = New-LeafCanaryHostDefinition $plan $inputs
    $computerOuDn = 'OU=' + $definition.ComputerOuName + ',' + $definition.DomainDn
    if ($inputs.TARGET_NME_JOIN_COMPUTER_OU_DN -and $inputs.TARGET_NME_JOIN_COMPUTER_OU_DN -ine $computerOuDn) { throw 'The private computer-OU binding differs from its owner.' }
    $prefix = 'identity-' + $inputs.TARGET_REGION_CODE + '-' + $inputs.TARGET_INSTANCE
    $groupName = 'rg-' + $prefix
    $machines = @{}
    $domainHash = Get-LeafCanaryHostHash $inputs.TARGET_AD_DOMAIN_NAME.Trim().ToLowerInvariant()
    $readIdentityReadiness = {
        Assert-LeafTargetContext $target (Get-AzContext)
        foreach ($role in @('dc1','dc2','sync')) {
            $vmName = 'vm-' + $prefix + '-' + $role
            $vm = Get-AzVM -ResourceGroupName $groupName -Name $vmName -ErrorAction Stop
            $status = Get-AzVM -ResourceGroupName $groupName -Name $vmName -Status -ErrorAction Stop
            $expectedId = '/subscriptions/' + $target.TARGET_SUBSCRIPTION_ID + '/resourceGroups/' + $groupName + '/providers/Microsoft.Compute/virtualMachines/' + $vmName
            if ($vm.Id -ine $expectedId -or ($vm.Location -replace '\s','') -ine 'swedencentral' -or $vm.Tags['workload'] -cne 'identity' -or $vm.Tags['managed-by'] -cne 'bicep' -or @($status.Statuses | Where-Object { $_.Code -ceq 'PowerState/running' }).Count -ne 1) { throw 'An exact identity VM is not already running with the expected ownership.' }
            if ($machines.ContainsKey($role) -and ([string]$machines[$role].VmId -cne [string]$vm.VmId -or [string]$machines[$role].OSProfile.ComputerName -cne [string]$vm.OSProfile.ComputerName)) { throw 'An identity VM instance or computer binding changed during execution.' }
            $machines[$role] = $vm
        }
        $connectPath = Join-Path $PSScriptRoot 'sync/Test-ConnectConfiguration.ps1'
        if ((Get-FileHash -LiteralPath $connectPath -Algorithm SHA256).Hash -cne $proof.connect.sourceSha256) { throw 'The staged Connect verifier source changed since preflight.' }
        $connectReply = Invoke-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines.sync.Name -CommandId RunPowerShellScript -ScriptPath $connectPath -Parameter @{ Mode = 'Inspect'; ExpectedComputerSha256 = (Get-LeafCanaryHostHash ([string]$machines.sync.OSProfile.ComputerName).Trim().ToLowerInvariant()); ExpectedDomainSha256 = $domainHash; ExpectedComputerOuSha256 = (Get-LeafCanaryHostHash $computerOuDn.Trim().ToLowerInvariant()) } -ErrorAction Stop
        $connectResult = Read-LeafCanaryGuestResult $connectReply 'LEAFIT_CONNECT_CONFIGURATION_TEST='
        if ($connectResult.stagingModeEnabled -ne $true -or $connectResult.syncCycleEnabled -ne $false -or $connectResult.activeConnectorCount -ne 0 -or $connectResult.exactReviewedComputerOuOnly -ne $true -or $connectResult.desktopSsoEnabled -ne $true -or $connectResult.mutationRequests -ne 0) { throw 'The current staged/disabled/idle computer-only Connect scope differs.' }
    }
    $null = & $readIdentityReadiness
    $computerHash = Get-LeafCanaryHostHash ([string]$machines.dc1.OSProfile.ComputerName).Trim().ToLowerInvariant()
    $compiled = Get-LeafCanaryCompiledTemplate $root
    $bindings = [ordered]@{ definitionSha256 = $definition.Hash; guestSourceSha256 = $compiled.GuestSourceHash; hostSourceSha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash; templateSourceSha256 = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'dc/pilot-canary.bicep') -Algorithm SHA256).Hash; compiledTemplateSha256 = $compiled.Hash; targetBindingSha256 = $plan.targetBindingSha256; previewSha256 = (Get-FileHash -LiteralPath $planPath -Algorithm SHA256).Hash; preflightSha256 = (Get-FileHash -LiteralPath $proofPath -Algorithm SHA256).Hash; computerSha256 = $computerHash; domainSha256 = $domainHash; graphReadReviewSha256 = (Get-LeafCanaryHostHash (ConvertTo-Json -InputObject $graphReview -Depth 10 -Compress)) }
    $state = @{ schemaVersion = 1; phase = 'Prepared'; bindings = $bindings }
    $metadata = @{ location = $inputs.TARGET_LOCATION; vmName = $machines.dc1.Name; mode = 'Apply'; definitionBase64 = $definition.Encoded; approvalBase64 = ''; expectedComputerSha256 = $computerHash; expectedDomainSha256 = $domainHash }
    $readGuest = {
        param([string]$GuestMode, [string]$VmRole = 'dc1', [string]$ReadbackHash = '')
        Assert-LeafTargetContext $target (Get-AzContext)
        $guestParameters = @{ Mode = $GuestMode; DefinitionBase64 = $definition.Encoded; ExpectedComputerSha256 = (Get-LeafCanaryHostHash ([string]$machines[$VmRole].OSProfile.ComputerName).Trim().ToLowerInvariant()); ExpectedDomainSha256 = $domainHash }
        if ($ReadbackHash) { $guestParameters.ExpectedReadbackSha256 = $ReadbackHash }
        $reply = Invoke-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines[$VmRole].Name -CommandId RunPowerShellScript -ScriptString ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'dc/Configure-PilotCanary.ps1'))) -Parameter $guestParameters -ErrorAction Stop
        Read-LeafCanaryGuestResult $reply 'LEAFIT_PILOT_CANARY_RESULT='
    }
    $check = {
        Assert-LeafTargetContext $target (Get-AzContext)
        if ((Get-FileHash -LiteralPath $planPath -Algorithm SHA256).Hash -cne $bindings.previewSha256 -or (Get-FileHash -LiteralPath $proofPath -Algorithm SHA256).Hash -cne $bindings.preflightSha256) { throw 'The approved private preview or preflight changed.' }
        $currentReview = Get-LeafCanaryGraphReview ([IO.File]::ReadAllText($graphReviewPath) | ConvertFrom-Json -AsHashtable -DateKind String) ([IO.File]::ReadAllText($operatorReviewPath) | ConvertFrom-Json -AsHashtable -DateKind String)
        if ((Get-LeafCanaryHostHash (ConvertTo-Json -InputObject $currentReview -Depth 10 -Compress)) -cne $bindings.graphReadReviewSha256) { throw 'The live cloud readiness GET-only scope or protected-operator review changed.' }
        foreach ($entry in @(@($PSCommandPath,'hostSourceSha256'),@((Join-Path $PSScriptRoot 'dc/pilot-canary.bicep'),'templateSourceSha256'))) { if ((Get-FileHash -LiteralPath $entry[0] -Algorithm SHA256).Hash -cne $bindings[$entry[1]]) { throw 'An approved controller or transport source changed.' } }
        if ((Get-LeafCanaryHostHash ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'dc/Configure-PilotCanary.ps1')).Replace("`r`n","`n"))) -cne $bindings.guestSourceSha256) { throw 'The approved guest writer source changed.' }
        $receipt = [IO.File]::ReadAllText($receiptPath) | ConvertFrom-Json -AsHashtable -DateKind String
        Assert-LeafCanaryHostApproval $receipt $bindings
        $metadata.approvalBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $receipt -Depth 10 -Compress)))
    }
    $refreshReadiness = {
        $null = & $check
        $null = & $readIdentityReadiness
        if (-not $canaryRuntimeGraph.session) { $canaryRuntimeGraph.session = Connect-LeafCanaryGraphReader $target $graphReview }
        $context = Get-MgContext
        if (-not $context -or $context.TenantId -ne $canaryRuntimeGraph.session.TenantId -or $context.ClientId -ne $canaryRuntimeGraph.session.ClientId -or $context.Account -ne $canaryRuntimeGraph.session.Account -or $context.AuthType -cne 'Delegated') { throw 'The live cloud readiness authenticated reader changed; no automatic sign-in retry was attempted.' }
        $scopes = @($context.Scopes | Sort-Object -Unique)
        if ($scopes.Count -ne @($graphReview.reportedScopes).Count -or @(Compare-Object @($graphReview.reportedScopes) $scopes -CaseSensitive).Count) { throw 'The live cloud readiness reported permissions changed.' }
        $request = { param($Path) Invoke-LeafTargetGraph $target $Path }
        $collection = { param($Path) Get-LeafTargetGraphCollection $target $Path }
        $canaryRuntimeGraph.readiness = Test-LeafCanaryCloudReadiness $target $plan $graphReview $proof.completedCloudMatchingPreflight.matchingControlFlags $request $collection
        $null = & $check
    }
    $read = { & $readGuest 'Preview' }
    $verify = {
        $primary = & $readGuest 'Verify' 'dc1'
        if ($primary.status -cne 'NoChange' -or $primary.objectBindingsSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'The primary DC exact-object readback failed.' }
        $secondary = & $readGuest 'Verify' 'dc2' $primary.objectBindingsSha256
        if ($secondary.status -cne 'NoChange' -or $secondary.objectBindingsSha256 -cne $primary.objectBindingsSha256) { throw 'The secondary DC has not converged to the exact owned identities.' }
        $primary.bothDcReadbacksVerified = $true
        return $primary
    }
    $prompt = { Read-Host -Prompt 'Enter the existing BabakS password locally; never provide it in chat' -AsSecureString }
    $submit = {
        param($Parameters)
        $null = & $check
        $Parameters.approvalBase64 = $metadata.approvalBase64
        Assert-LeafTargetContext $target (Get-AzContext)
        $null = New-AzResourceGroupDeployment -Name 'identity-pilot-canary' -ResourceGroupName $groupName -TemplateObject $compiled.Template -TemplateParameterObject $Parameters -SkipTemplateParameterPrompt -ErrorAction Stop
    }
    $save = { param($Value) Save-LeafCanaryHostJournal $Value $journalPath }
    if ($Mode -ceq 'Apply' -or $ReconcileReadback) { $lock = [IO.File]::Open($lockPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None) }
    if ([IO.File]::Exists($journalPath)) { $state = [IO.File]::ReadAllText($journalPath) | ConvertFrom-Json -AsHashtable -DateKind String; if (-not $ReconcileReadback) { foreach ($entry in $bindings.GetEnumerator()) { if ($state.bindings[$entry.Key] -cne $entry.Value) { throw 'The retained host checkpoint is bound to different input/source bytes.' } } } }
    if ($Mode -ceq 'Apply') { $null = & $check }
    if ($ReconcileReadback) { $operationResult = Invoke-LeafCanaryReadbackReconciliation $state $bindings ([IO.File]::ReadAllText($receiptPath) | ConvertFrom-Json -AsHashtable -DateKind String) $verify $save }
    else { $operationResult = Invoke-LeafCanaryHostOperation $Mode $state $metadata $check $read $prompt $submit $verify $save $refreshReadiness }
    $operationResult.executionBindings = $bindings
    if ($canaryRuntimeGraph.readiness) { $operationResult.liveCloudReadiness = $canaryRuntimeGraph.readiness }
    $operationResult | ConvertTo-Json -Compress
} catch {
    $failure = $_
    $category = Get-LeafCanaryStopCategory $failure
    $command = [string]$failure.InvocationInfo.MyCommand.Name
    if ($command -notmatch '^[A-Za-z0-9_.-]{1,80}$') { $command = 'Unknown' }
    $line = [int]$failure.InvocationInfo.ScriptLineNumber
    if ($Mode -ceq 'Apply') { $global:Error.Remove($failure) }
    throw ('Guarded canary stopped: {0}; command={1}; line={2}. Retain checkpoints and inspect state before retrying. No credential or raw service error is returned.' -f $category,$command,$line)
} finally {
    if ($deploymentParameters) { $deploymentParameters.canaryPassword = $null }
    if ($canaryRuntimeGraph.session -and $canaryRuntimeGraph.session.Created) {
        $current = Get-MgContext
        if ($current -and $current.TenantId -eq $canaryRuntimeGraph.session.TenantId -and $current.ClientId -eq $canaryRuntimeGraph.session.ClientId -and $current.Account -eq $canaryRuntimeGraph.session.Account) { $null = Disconnect-MgGraph -ErrorAction SilentlyContinue }
    }
    if ($lock) { $lock.Dispose() }
}