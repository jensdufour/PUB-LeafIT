#requires -Version 7.6
param(
	[ValidateSet('Preview', 'Audit', 'Cleanup')][string]$Mode = 'Preview',
	[ValidatePattern('^[a-f0-9]{32}$')][string]$AuditId = '',
	[switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'Target.ps1')
$readRoles = @('PrivilegedEligibilitySchedule.Read.AzureADGroup', 'PrivilegedAssignmentSchedule.Read.AzureADGroup')

function Assert-LeafPilotPimGrantDeletion {
	param($Assignment, $State, [string]$ClientId, [string]$ResourceId)
	if (-not $Assignment -or $Assignment.id -notin @($State.grantIds) -or $Assignment.id -in @($State.originalGrantIds) -or $Assignment.principalId -ne $ClientId -or $Assignment.resourceId -ne $ResourceId -or $Assignment.appRoleId -notin @($State.roleIds)) { throw 'Only an exact audit-owned temporary read grant may be removed.' }
}

function Get-LeafPilotPimAuthenticationCheck {
	param($Authentication, [string]$TenantId, [string]$ClientId, [string]$AcquiringClientId, [string]$AcquiringAuthority)
	$scopes = @($Authentication.Scopes | ForEach-Object { [string]$_ })
	$expiryValid = $Authentication.ExpiresOn -is [DateTimeOffset]
	$authority = $null
	$authorityMatches = [uri]::TryCreate($AcquiringAuthority, [UriKind]::Absolute, [ref]$authority) -and $authority.Scheme -ceq 'https' -and $authority.Host -ceq 'login.microsoftonline.com' -and $authority.Port -eq 443 -and $authority.AbsolutePath.Trim('/') -eq $TenantId -and -not $authority.Query -and -not $authority.Fragment -and -not $authority.UserInfo
	$tenantResponseConsistent = ($null -eq $Authentication.TenantId -or $Authentication.TenantId -is [string]) -and ([string]::IsNullOrWhiteSpace([string]$Authentication.TenantId) -or $Authentication.TenantId -eq $TenantId)
	return [pscustomobject]@{
		AuthorityTenantMatches = [bool]$authorityMatches
		TenantResponseConsistent = [bool]$tenantResponseConsistent
		ClientMatches = -not [string]::IsNullOrWhiteSpace($AcquiringClientId) -and $AcquiringClientId -eq $ClientId
		ExpiryMetadataValid = $expiryValid
		ExpiryCurrent = $expiryValid -and $Authentication.ExpiresOn -gt [DateTimeOffset]::UtcNow.AddMinutes(2)
		GraphScopeMatches = $scopes.Count -eq 1 -and $scopes[0] -ceq 'https://graph.microsoft.com/.default'
		OpaqueTokenPresent = $Authentication.AccessToken -is [string] -and -not [string]::IsNullOrWhiteSpace($Authentication.AccessToken)
	}
}

function Assert-LeafPilotPimAuthentication {
	param($Authentication, [string]$TenantId, [string]$ClientId, [string]$AcquiringClientId, [string]$AcquiringAuthority)
	$check = Get-LeafPilotPimAuthenticationCheck $Authentication $TenantId $ClientId $AcquiringClientId $AcquiringAuthority
	if (@($check.PSObject.Properties | Where-Object { $_.Value -isnot [bool] -or $_.Value -ne $true }).Count) { throw 'The native authentication response does not establish the exact target, acquiring client, Graph scope, current expiry and opaque token.' }
}

function Get-LeafPilotPimGrantDigest {
	param([array]$Assignments)
	$text = @($Assignments | ForEach-Object { @($_.id, $_.principalId, $_.resourceId, $_.appRoleId) -join '|' } | Sort-Object) -join "`n"
	return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($text)))
}

function Assert-LeafPilotPimGrantSet {
	param([array]$Actual, [array]$Expected)
	if ($Actual.Count -ne $Expected.Count -or (Get-LeafPilotPimGrantDigest $Actual) -cne (Get-LeafPilotPimGrantDigest $Expected)) { throw 'The live application assignment set differs from the original baseline plus the exact two approved read grants.' }
}

function Test-LeafPilotPimReadComplete {
	param($State, [string]$Operation)
	return $Operation -ceq 'Audit' -and -not $State.auditErrorType -and @($State.results).Count -eq 2 -and @($State.results | Where-Object { $_.clear -isnot [bool] -or $_.clear -ne $true }).Count -eq 0
}

function Get-LeafPilotPimResourceReadMetadata {
	param([ValidatePattern('^[A-Za-z][A-Za-z0-9]{1,30}$')][string]$Alias, [ValidateSet('eligibilityScheduleInstances', 'assignmentScheduleInstances')][string]$Endpoint, [ValidateRange(100, 599)][int]$StatusCode, [ValidateRange(1, 100)][int]$PageNumber)
	return [ordered]@{ alias = $Alias; endpoint = $Endpoint; httpStatus = $StatusCode; pageNumber = $PageNumber; responseOk = $StatusCode -eq 200 }
}

function Resolve-LeafPilotPimPendingGrant {
	param([array]$Assignments, $State, [string]$ClientId, [string]$ResourceId)
	$candidates = @($Assignments | Where-Object { $_.principalId -eq $ClientId -and $_.resourceId -eq $ResourceId -and $_.appRoleId -eq $State.pendingRoleId -and $_.id -notin @($State.originalGrantIds) })
	if ($candidates.Count -ne 1) { return $null }
	return $candidates[0]
}

function Assert-LeafPilotPimAttemptApproval {
	param($Approval, [string]$AttemptId, [string]$BindingHash, [string]$SourceHash, [string]$DefinitionHash, [string]$PriorReceiptHash)
	if ($Approval -isnot [Collections.IDictionary] -or ($Approval.schemaVersion -isnot [int] -and $Approval.schemaVersion -isnot [long]) -or $Approval.schemaVersion -ne 1 -or $Approval.scope -cne 'OneTwoPilotPimReadAuditAndCleanup' -or $Approval.approved -isnot [bool] -or $Approval.approved -ne $true -or ($Approval.maxGrantCycles -isnot [int] -and $Approval.maxGrantCycles -isnot [long]) -or $Approval.maxGrantCycles -ne 1 -or $Approval.auditId -cne $AttemptId -or $Approval.clientBindingSha256 -cne $BindingHash -or $Approval.sourceSha256 -cne $SourceHash -or $Approval.definitionSha256 -cne $DefinitionHash -or $Approval.priorReceiptSha256 -cne $PriorReceiptHash) { throw 'The named PIM attempt requires its exact current-source, target/client, persona and preserved-receipt approval for one grant cycle.' }
	$approvedRoles = @($Approval.applicationReadRoles)
	if ($Approval.applicationReadRoles -isnot [array] -or $approvedRoles.Count -ne 2 -or @($readRoles | Where-Object { $_ -cnotin $approvedRoles }).Count -or @($approvedRoles | Where-Object { $_ -isnot [string] -or $_ -cnotin $readRoles }).Count) { throw 'The approval must allow exactly the two documented application read roles.' }
	$issued = [DateTimeOffset]::MinValue
	$expires = [DateTimeOffset]::MinValue
	if ($Approval.recordedUtc -isnot [string] -or $Approval.expiresUtc -isnot [string] -or $Approval.recordedUtc -notmatch '(?:Z|[+-]\d{2}:\d{2})$' -or $Approval.expiresUtc -notmatch '(?:Z|[+-]\d{2}:\d{2})$' -or -not [DateTimeOffset]::TryParse($Approval.recordedUtc, [ref]$issued) -or -not [DateTimeOffset]::TryParse($Approval.expiresUtc, [ref]$expires) -or $issued -gt [DateTimeOffset]::UtcNow.AddMinutes(1) -or $expires -le [DateTimeOffset]::UtcNow -or $expires -le $issued -or $expires -gt $issued.AddHours(1)) { throw 'The one-attempt approval is invalid, expired or exceeds its one-hour authorization window.' }
}

if ($CheckOnly) {
	$state = @{ originalGrantIds = @('existing'); grantIds = @('owned'); roleIds = @('read-role') }
	$assignment = @{ id = 'owned'; principalId = 'fixture-client'; resourceId = 'fixture-resource'; appRoleId = 'read-role' }
	Assert-LeafPilotPimGrantDeletion $assignment $state 'fixture-client' 'fixture-resource'
	foreach ($kind in @('Existing', 'Unowned', 'WrongClient', 'WrongResource', 'WrongRole')) {
		$invalid = $assignment.Clone()
		switch ($kind) {
			Existing { $invalid.id = 'existing' }
			Unowned { $invalid.id = 'unknown' }
			WrongClient { $invalid.principalId = 'another-client' }
			WrongResource { $invalid.resourceId = 'another-resource' }
			WrongRole { $invalid.appRoleId = 'write-role' }
		}
		$rejected = $false
		try { Assert-LeafPilotPimGrantDeletion $invalid $state 'fixture-client' 'fixture-resource' } catch { $rejected = $true }
		if (-not $rejected) { throw 'An unsafe grant-deletion fixture was accepted.' }
	}
	$authentication = @{ TenantId = 'fixture-tenant'; ExpiresOn = [DateTimeOffset]::UtcNow.AddHours(1); Scopes = @('https://graph.microsoft.com/.default'); AccessToken = 'synthetic-not-a-token' }
	$fixtureAuthority = 'https://login.microsoftonline.com/fixture-tenant'
	Assert-LeafPilotPimAuthentication $authentication 'fixture-tenant' 'fixture-client' 'fixture-client' $fixtureAuthority
	$withoutTenantMetadata = $authentication.Clone()
	$withoutTenantMetadata.TenantId = $null
	Assert-LeafPilotPimAuthentication $withoutTenantMetadata 'fixture-tenant' 'fixture-client' 'fixture-client' $fixtureAuthority
	foreach ($kind in @('WrongTenant', 'InvalidTenantType', 'WrongClient', 'WrongAuthorityTenant', 'WrongAuthorityHost', 'AuthorityQuery', 'MissingAuthorityWithNullTenant', 'WrongResource', 'ExtraScope', 'Expired', 'InvalidExpiry', 'MissingToken')) {
		$invalid = $authentication.Clone()
		$acquiringClient = 'fixture-client'
		$acquiringAuthority = $fixtureAuthority
		switch ($kind) {
			WrongTenant { $invalid.TenantId = 'another-tenant' }
			InvalidTenantType { $invalid.TenantId = $true }
			WrongClient { $acquiringClient = 'another-client' }
			WrongAuthorityTenant { $acquiringAuthority = 'https://login.microsoftonline.com/another-tenant' }
			WrongAuthorityHost { $acquiringAuthority = 'https://example.invalid/fixture-tenant' }
			AuthorityQuery { $acquiringAuthority = $fixtureAuthority + '?unapproved=true' }
			MissingAuthorityWithNullTenant { $invalid.TenantId = $null; $acquiringAuthority = '' }
			WrongResource { $invalid.Scopes = @('https://example.invalid/.default') }
			ExtraScope { $invalid.Scopes = @($authentication.Scopes) + 'SyntheticUnapprovedScope' }
			Expired { $invalid.ExpiresOn = [DateTimeOffset]::UtcNow.AddMinutes(-1) }
			InvalidExpiry { $invalid.ExpiresOn = $true }
			MissingToken { $invalid.AccessToken = '' }
		}
		$rejected = $false
		try { Assert-LeafPilotPimAuthentication $invalid 'fixture-tenant' 'fixture-client' $acquiringClient $acquiringAuthority } catch { $rejected = $true }
		if (-not $rejected) { throw 'An unsafe native authentication metadata fixture was accepted.' }
		$check = Get-LeafPilotPimAuthenticationCheck $invalid 'fixture-tenant' 'fixture-client' $acquiringClient $acquiringAuthority
		if (@($check.PSObject.Properties | Where-Object { $_.Value -isnot [bool] }).Count) { throw 'Authentication diagnostics must contain only Boolean flags.' }
	}
	Assert-LeafPilotPimGrantSet @($assignment) @($assignment)
	foreach ($kind in @('Missing', 'Extra', 'WrongClient', 'WrongResource', 'WrongRole')) {
		$changed = $assignment.Clone()
		switch ($kind) {
			WrongClient { $changed.principalId = 'another-client' }
			WrongResource { $changed.resourceId = 'another-resource' }
			WrongRole { $changed.appRoleId = 'write-role' }
		}
		$actual = if ($kind -ceq 'Missing') { @() } elseif ($kind -ceq 'Extra') { @($assignment, $changed) } else { @($changed) }
		$rejected = $false
		try { Assert-LeafPilotPimGrantSet $actual @($assignment) } catch { $rejected = $true }
		if (-not $rejected) { throw 'A mismatched live application grant set was accepted.' }
	}
	foreach ($statusCode in @(200, 400, 401, 403, 404, 429, 500)) {
		$readMetadata = Get-LeafPilotPimResourceReadMetadata 'FixturePilot' 'eligibilityScheduleInstances' $statusCode 1
		if ($readMetadata.httpStatus -ne $statusCode -or $readMetadata.responseOk -ne ($statusCode -eq 200) -or @($readMetadata.Keys | Where-Object { $_ -notin @('alias', 'endpoint', 'httpStatus', 'pageNumber', 'responseOk') }).Count) { throw 'The HTTP metadata fixture lost its status or exposed unsupported response fields.' }
	}
	$completed = @{ results = @(@{ clear = $true }, @{ clear = $true }); auditErrorType = $null }
	if (-not (Test-LeafPilotPimReadComplete $completed 'Audit') -or (Test-LeafPilotPimReadComplete $completed 'Cleanup')) { throw 'Cleanup must not establish a successful live PIM read.' }
	$completed.auditErrorType = 'SyntheticReadFailure'
	if (Test-LeafPilotPimReadComplete $completed 'Audit') { throw 'A stored audit error must prevent read acceptance even when two result rows exist.' }
	$completed.auditErrorType = $null
	$completed.results[1].clear = 'true'
	if (Test-LeafPilotPimReadComplete $completed 'Audit') { throw 'A non-Boolean result flag must not establish read acceptance.' }
	if ((Get-LeafPilotPimGrantDigest @($assignment)) -ceq (Get-LeafPilotPimGrantDigest @($assignment, $assignment))) { throw 'The original grant-set fingerprint must detect an added assignment.' }
	$state.pendingRoleId = 'read-role'
	if (-not (Resolve-LeafPilotPimPendingGrant @($assignment) $state 'fixture-client' 'fixture-resource')) { throw 'An exact pending grant must be discoverable for cleanup.' }
	foreach ($observed in @(@(), @($assignment, $assignment), @(@{ id = 'existing'; principalId = 'fixture-client'; resourceId = 'fixture-resource'; appRoleId = 'read-role' }))) {
		if (Resolve-LeafPilotPimPendingGrant $observed $state 'fixture-client' 'fixture-resource') { throw 'An absent, ambiguous or baseline grant must not resolve an uncertain submission.' }
	}
	$attemptId = [guid]::NewGuid().ToString('N')
	$approval = @{ schemaVersion = 1; scope = 'OneTwoPilotPimReadAuditAndCleanup'; approved = $true; maxGrantCycles = 1; auditId = $attemptId; clientBindingSha256 = 'fixture-binding'; sourceSha256 = 'fixture-source'; definitionSha256 = 'fixture-definition'; priorReceiptSha256 = 'fixture-prior'; applicationReadRoles = $readRoles; recordedUtc = [DateTimeOffset]::UtcNow.ToString('o'); expiresUtc = [DateTimeOffset]::UtcNow.AddMinutes(30).ToString('o') }
	Assert-LeafPilotPimAttemptApproval $approval $attemptId 'fixture-binding' 'fixture-source' 'fixture-definition' 'fixture-prior'
	$serializedApproval = $approval | ConvertTo-Json -Depth 8 | ConvertFrom-Json -AsHashtable -DateKind String
	Assert-LeafPilotPimAttemptApproval $serializedApproval $attemptId 'fixture-binding' 'fixture-source' 'fixture-definition' 'fixture-prior'
	foreach ($kind in @('Unapproved', 'WrongAttempt', 'WrongBinding', 'WrongSource', 'WrongDefinition', 'WrongPriorReceipt', 'ExtraRole', 'MultipleCycles', 'BooleanSchema', 'BooleanCycles', 'StringCycles', 'Expired', 'Overlong')) {
		$invalid = $approval.Clone()
		switch ($kind) {
			Unapproved { $invalid.approved = $false }
			WrongAttempt { $invalid.auditId = [guid]::NewGuid().ToString('N') }
			WrongBinding { $invalid.clientBindingSha256 = 'another-binding' }
			WrongSource { $invalid.sourceSha256 = 'another-source' }
			WrongDefinition { $invalid.definitionSha256 = 'another-definition' }
			WrongPriorReceipt { $invalid.priorReceiptSha256 = 'another-receipt' }
			ExtraRole { $invalid.applicationReadRoles = @($readRoles) + 'SyntheticWriteRole' }
			MultipleCycles { $invalid.maxGrantCycles = 2 }
			BooleanSchema { $invalid.schemaVersion = $true }
			BooleanCycles { $invalid.maxGrantCycles = $true }
			StringCycles { $invalid.maxGrantCycles = '1' }
			Expired { $invalid.expiresUtc = [DateTimeOffset]::UtcNow.AddMinutes(-1).ToString('o') }
			Overlong { $invalid.expiresUtc = [DateTimeOffset]::UtcNow.AddHours(2).ToString('o') }
		}
		$rejected = $false
		try { Assert-LeafPilotPimAttemptApproval $invalid $attemptId 'fixture-binding' 'fixture-source' 'fixture-definition' 'fixture-prior' } catch { $rejected = $true }
		if (-not $rejected) { throw 'An invalid one-attempt approval fixture was accepted.' }
	}
	[pscustomobject]@{ OfflineChecksPassed = $true; ExactTemporaryGrantCleanupRequired = $true; CleanupCannotEstablishLiveReadAcceptance = $true; HistoricalReadFailureBlocksAcceptance = $true; OriginalGrantsProtected = $true; OnlyTwoApplicationReadRolesAllowed = $true; OpaqueGraphTokenAcceptedWithoutParsing = $true; NativeAuthenticationMetadataGuardsPassed = $true; PinnedAuthorityRequiredWithOptionalTenantMetadata = $true; ConflictingTenantAndAuthorityRejected = $true; ExactServerGrantSetRequired = $true; TokenDiagnosticsContainOnlyFlagsAndCounts = $true; ResourceHttpStatusMetadataWithoutBodiesPassed = $true; NamedAttemptRequiresBoundOneCycleApproval = $true; JsonApprovalRoundTripPassed = $true; InvalidApprovalNumericTypesRejected = $true; UnknownGrantAbsenceNeverClearsSubmission = $true; TenantAccess = $false }
	return
}

$settings = Read-LeafPrivateTarget $root
Assert-LeafTargetContext $settings (Get-AzContext)
$context = Get-MgContext
if (-not $context -or $context.TenantId -ne $settings.TARGET_TENANT_ID -or [string]$context.AuthType -cne 'Delegated') { throw 'A separately authenticated target delegated Graph session is required; no sign-in or permission fallback is performed.' }
foreach ($scope in @('Application.Read.All') + $(if ($Mode -ne 'Cleanup') { @('User.Read.All') } else { @() })) {
	if ($scope -notin @($context.Scopes)) { throw 'The current delegated session lacks a concretely required audit permission; no consent is requested by this script.' }
}
if ($Mode -ne 'Preview' -and 'AppRoleAssignment.ReadWrite.All' -notin @($context.Scopes)) { throw 'The explicit audit/cleanup mode requires its existing app-role grant permission; no consent is requested.' }
$organization = Invoke-LeafTargetGraph $settings '/v1.0/organization?$select=id'
if (@($organization.value).Count -ne 1 -or $organization.value[0].id -ne $settings.TARGET_TENANT_ID) { throw 'The delegated organization does not match the configured target.' }
$pilots = @()
if ($Mode -ne 'Cleanup') {
	$definition = Get-Content -LiteralPath (Join-Path $root 'identity/users/desired.json') -Raw | ConvertFrom-Json -AsHashtable
	$aliases = @($definition.adOwnedAliases)
	if ($aliases.Count -ne 2 -or @($aliases | Sort-Object -Unique).Count -ne 2 -or $definition.pilotAlias -in $aliases -or @($aliases | Where-Object { $_ -notmatch '^[A-Za-z][A-Za-z0-9]{1,30}$' }).Count) { throw 'The audit requires exactly the two declared AD-owned logical aliases, excluding the cloud naming pilot.' }
	$pilots = @(foreach ($alias in $aliases) {
		$filter = [uri]::EscapeDataString("mailNickname eq '$alias'")
		$users = @(Get-LeafTargetGraphCollection $settings ('/v1.0/users?$filter=' + $filter + '&$select=id,mailNickname,userPrincipalName,accountEnabled,userType'))
		if ($users.Count -ne 1 -or $users[0].mailNickname -ine $alias -or $users[0].accountEnabled -ne $true -or $users[0].userType -cne 'Member' -or $users[0].userPrincipalName -ine ($alias + '@' + $settings.TARGET_DNS_ZONE_NAME)) { throw 'A selected pilot is missing, ambiguous, disabled, external or outside the exact configured suffix.' }
		@{ alias = $alias; id = [string]$users[0].id }
	})
}
. (Join-Path $root 'nme/RestApi.ps1')
$connection = Get-LeafNmeRestConnection -RepositoryRoot $root
try { $clientBinding = $connection.TargetClientBindingSha256 } finally { $connection.AccessToken.Dispose() }
$clientJournal = Get-Content -LiteralPath (Join-Path $root 'private/nme/rest-api-client.json') -Raw | ConvertFrom-Json -AsHashtable -DateKind String
$clientId = [string]$clientJournal.servicePrincipalId
$graph = @(Get-LeafTargetGraphCollection $settings '/v1.0/servicePrincipals?$filter=appId%20eq%20%2700000003-0000-0000-c000-000000000000%27&$select=id,appRoles')
if ($graph.Count -ne 1) { throw 'The Microsoft Graph resource service principal is ambiguous.' }
$resourceId = [string]$graph[0].id
$roleIds = @(foreach ($role in $readRoles) {
	$matchesForRole = @($graph[0].appRoles | Where-Object { $_.value -ceq $role -and $_.isEnabled -eq $true -and 'Application' -in @($_.allowedMemberTypes) })
	if ($matchesForRole.Count -ne 1) { throw 'An exact required application read permission is unavailable.' }
	[string]$matchesForRole[0].id
})
$assignmentPath = '/v1.0/servicePrincipals/' + $clientId + '/appRoleAssignments'
$original = @(Get-LeafTargetGraphCollection $settings ($assignmentPath + '?$select=id,principalId,resourceId,appRoleId'))
$relativeJournal = if ($AuditId) { 'private/identity/sync/pilot-group-privilege-' + $AuditId + '.json' } else { 'private/identity/sync/pilot-group-privilege-current.json' }
& git -C $root check-ignore --quiet -- $relativeJournal
if ($LASTEXITCODE -ne 0 -or @(& git -C $root ls-files -- $relativeJournal).Count) { throw 'The audit journal must be ignored and untracked.' }
$journalPath = Join-Path $root $relativeJournal
$approvalPath = if ($AuditId) { Join-Path $root ('private/identity/sync/pilot-group-privilege-' + $AuditId + '-approval.json') } else { $null }
$priorReceiptPath = Join-Path $root 'private/identity/sync/pilot-group-privilege-current.json'
$state = if (Test-Path -LiteralPath $journalPath) { Get-Content -LiteralPath $journalPath -Raw | ConvertFrom-Json -AsHashtable -DateKind String } else { $null }
if ($state -and ($state.clientBindingSha256 -cne $clientBinding -or $state.phase -cne 'Revoked') -and $Mode -cne 'Cleanup') { throw 'An unfinished or differently bound audit requires exact reconciliation/cleanup, never another grant submission.' }
if ($Mode -eq 'Preview') {
	if (@($original | Where-Object { $_.resourceId -eq $resourceId }).Count) { throw 'The dedicated client already has Graph grants; preserve them and review before a new temporary audit.' }
	[pscustomobject]@{ Mode = 'Preview'; SelectedPilotCount = $pilots.Count; DedicatedClientBound = $true; TemporaryApplicationReadRoles = $readRoles; ExistingGrantsPreserved = $true; MutationRequests = 0 }
	return
}
if ($Mode -eq 'Audit') {
	if (Test-Path -LiteralPath $journalPath) { throw 'A prior current-audit journal already exists; preserve its evidence instead of overwriting or replaying it.' }
	if (@($original | Where-Object { $_.resourceId -eq $resourceId }).Count) { throw 'Existing Graph grants must not be adopted as temporary audit-owned grants.' }
	$state = [ordered]@{ schemaVersion = 1; checkedUtc = [DateTimeOffset]::UtcNow.ToString('o'); sourceSha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash; clientBindingSha256 = $clientBinding; phase = 'Prepared'; originalGrantIds = @($original | ForEach-Object { $_.id }); originalGrantSetSha256 = Get-LeafPilotPimGrantDigest $original; roleIds = $roleIds; grantIds = @(); pendingRoleId = $null; results = @(); readRolesRevoked = $false; readGrantExpiresUtc = [DateTimeOffset]::UtcNow.AddMinutes(15).ToString('o'); localExpiryIsNotServerRevocation = $true; mutationRequests = 0 }
} elseif (-not $state -or $state.clientBindingSha256 -cne $clientBinding -or @(Compare-Object @($roleIds | Sort-Object) @($state.roleIds | Sort-Object)).Count) { throw 'Cleanup requires the exact current target/client/read-role journal.' }

function Save-LeafPilotPimAudit {
	$temporaryPath = $journalPath + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
	try {
		[IO.File]::WriteAllText($temporaryPath, ($state | ConvertTo-Json -Depth 15), [Text.UTF8Encoding]::new($false))
		[IO.File]::Move($temporaryPath, $journalPath, $true)
	} finally { if (Test-Path -LiteralPath $temporaryPath) { Remove-Item -LiteralPath $temporaryPath -Force } }
}

$startingMutationRequests = $state.mutationRequests
$clientLock = [IO.File]::Open((Join-Path $root 'private/nme/rest-api-client.lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
if ($Mode -eq 'Audit' -and (Test-Path -LiteralPath $journalPath)) { $clientLock.Dispose(); throw 'An audit receipt appeared before the lock; preserve it without a second submission.' }
$certificate = $null
$token = $null
$auditFailure = $null
try {
	if ($Mode -eq 'Audit' -and $AuditId) {
		foreach ($otherPath in @(Get-ChildItem -LiteralPath (Join-Path $root 'private/identity/sync') -File | Where-Object { $_.Name -cmatch '^pilot-group-privilege-(?:current|[a-f0-9]{32})\.json$' })) {
			$other = Get-Content -LiteralPath $otherPath.FullName -Raw | ConvertFrom-Json -AsHashtable -DateKind String
			if ($other.phase -cne 'Revoked' -or $other.readRolesRevoked -ne $true -or $other.pendingRoleId) { throw 'Another unresolved PIM receipt blocks a new grant cycle; reconcile it rather than choosing another attempt id.' }
		}
		& git -C $root check-ignore --quiet -- ([IO.Path]::GetRelativePath($root, $approvalPath))
		if ($LASTEXITCODE -ne 0 -or @(& git -C $root ls-files -- ([IO.Path]::GetRelativePath($root, $approvalPath))).Count) { throw 'The named-attempt approval must be ignored and untracked.' }
		$approval = Get-Content -LiteralPath $approvalPath -Raw | ConvertFrom-Json -AsHashtable -DateKind String
		Assert-LeafPilotPimAttemptApproval $approval $AuditId $clientBinding $state.sourceSha256 (Get-FileHash (Join-Path $root 'identity/users/desired.json') -Algorithm SHA256).Hash (Get-FileHash $priorReceiptPath -Algorithm SHA256).Hash
		$state['approvalSha256'] = (Get-FileHash -LiteralPath $approvalPath -Algorithm SHA256).Hash
		$state['priorReceiptSha256'] = $approval.priorReceiptSha256
	}
	Save-LeafPilotPimAudit
	if ($Mode -eq 'Audit') {
		$expectedGrants = @($original)
		foreach ($roleId in $roleIds) {
			if ($AuditId) {
				$approval = Get-Content -LiteralPath $approvalPath -Raw | ConvertFrom-Json -AsHashtable -DateKind String
				Assert-LeafPilotPimAttemptApproval $approval $AuditId $clientBinding (Get-FileHash $PSCommandPath -Algorithm SHA256).Hash (Get-FileHash (Join-Path $root 'identity/users/desired.json') -Algorithm SHA256).Hash (Get-FileHash $priorReceiptPath -Algorithm SHA256).Hash
			}
			$state.phase = 'GrantSubmissionPending'
			$state.pendingRoleId = $roleId
			$state.mutationRequests++
			Save-LeafPilotPimAudit
			$grant = Invoke-LeafTargetGraph -Settings $settings -Path $assignmentPath -Method POST -Body @{ principalId = $clientId; resourceId = $resourceId; appRoleId = $roleId }
			if (-not $grant.id -or $grant.principalId -ne $clientId -or $grant.resourceId -ne $resourceId -or $grant.appRoleId -ne $roleId) { throw 'The grant result requires exact readback; no repeat submission is allowed.' }
			$expectedGrants += $grant
			$state.grantIds += [string]$grant.id
			$state.pendingRoleId = $null
			$state.phase = 'ReadGranted'
			Save-LeafPilotPimAudit
		}
		$liveGrants = @(Get-LeafTargetGraphCollection $settings ($assignmentPath + '?$select=id,principalId,resourceId,appRoleId'))
		Assert-LeafPilotPimGrantSet $liveGrants $expectedGrants
		$state['exactApprovedServerGrantSetVerified'] = $true
		Save-LeafPilotPimAudit
		$certificate = Get-Item -LiteralPath ('Cert:/CurrentUser/My/' + $clientJournal.certificateThumbprint)
		$assembly = @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -eq 'Microsoft.Identity.Client' -and $_.GetType('Microsoft.Identity.Client.ConfidentialClientApplicationBuilder', $false) })[0]
		$builderType = $assembly.GetType('Microsoft.Identity.Client.ConfidentialClientApplicationBuilder', $true)
		$builder = $builderType.GetMethod('Create', [type[]]@([string])).Invoke($null, [object[]]@([string]$clientJournal.clientId))
		$application = $builder.WithAuthority('https://login.microsoftonline.com/' + $settings.TARGET_TENANT_ID).WithCertificate($certificate).Build()
		$authentication = $application.AcquireTokenForClient([string[]]@('https://graph.microsoft.com/.default')).WithForceRefresh($true).ExecuteAsync().GetAwaiter().GetResult()
		$state['authenticationResponseMetadata'] = Get-LeafPilotPimAuthenticationCheck $authentication $settings.TARGET_TENANT_ID $clientJournal.clientId $application.AppConfig.ClientId $application.Authority
		Save-LeafPilotPimAudit
		Assert-LeafPilotPimAuthentication $authentication $settings.TARGET_TENANT_ID $clientJournal.clientId $application.AppConfig.ClientId $application.Authority
		$token = [Net.NetworkCredential]::new('', $authentication.AccessToken).SecurePassword
		$authentication = $null
		foreach ($pilot in $pilots) {
			$counts = @{}
			foreach ($endpoint in @('eligibilityScheduleInstances', 'assignmentScheduleInstances')) {
				$endpointPath = '/v1.0/identityGovernance/privilegedAccess/group/' + $endpoint
				$filter = "principalId eq '$($pilot.id)'"
				$uri = [uri]('https://graph.microsoft.com' + $endpointPath + '?$filter=' + [uri]::EscapeDataString($filter) + '&$select=id,principalId,groupId')
				$count = 0
				$pages = 0
				do {
					if ([DateTimeOffset]::UtcNow -ge [DateTimeOffset]::Parse($state.readGrantExpiresUtc) -or $uri.Scheme -cne 'https' -or $uri.Host -cne 'graph.microsoft.com' -or $uri.Port -ne 443 -or $uri.AbsolutePath -cne $endpointPath -or $uri.UserInfo -or $uri.Fragment -or -not [Net.WebUtility]::UrlDecode($uri.Query).Contains($filter) -or ++$pages -gt 100) { throw 'The scoped PIM read expired or its pagination escaped the exact principal/endpoint boundary.' }
					$response = Invoke-WebRequest -Method GET -Uri $uri -Authentication Bearer -Token $token -MaximumRedirection 0 -SkipHttpErrorCheck
					$state['resourceReadMetadata'] = @($state.resourceReadMetadata | Where-Object { $null -ne $_ }) + @(Get-LeafPilotPimResourceReadMetadata $pilot.alias $endpoint ([int]$response.StatusCode) $pages)
					Save-LeafPilotPimAudit
					if ($response.StatusCode -ne 200) { throw 'The application PIM read returned a non-success HTTP status; no empty result or alternate grant is assumed.' }
					$page = $response.Content | ConvertFrom-Json -AsHashtable -DateKind String
					if ($page -isnot [Collections.IDictionary] -or $page['value'] -isnot [array] -or @($page.value | Where-Object { $_.principalId -ne $pilot.id }).Count) { throw 'The PIM response does not establish a complete correctly scoped result.' }
					$count += @($page.value).Count
					$uri = if ($page['@odata.nextLink']) { [uri]$page['@odata.nextLink'] } else { $null }
				} while ($uri)
				$counts[$endpoint] = $count
			}
			$state.results += @{ alias = $pilot.alias; eligibleGroupSchedules = $counts.eligibilityScheduleInstances; activeGroupSchedules = $counts.assignmentScheduleInstances; clear = $counts.eligibilityScheduleInstances -eq 0 -and $counts.assignmentScheduleInstances -eq 0 }
			Save-LeafPilotPimAudit
		}
	}
} catch {
	$auditFailure = $_.Exception.GetType().Name
} finally {
	if ($token) { $token.Dispose() }
	if ($certificate) { $certificate.Dispose() }
	$authentication = $null
	$application = $null
	try {
		$current = @(Get-LeafTargetGraphCollection $settings ($assignmentPath + '?$select=id,principalId,resourceId,appRoleId'))
		if ($state.pendingRoleId) {
			$uncertain = Resolve-LeafPilotPimPendingGrant $current $state $clientId $resourceId
			if ($uncertain) {
				if ($uncertain.id -notin @($state.grantIds)) { $state.grantIds += [string]$uncertain.id }
				$state.pendingRoleId = $null
				Save-LeafPilotPimAudit
			}
		}
		foreach ($grant in @($current | Where-Object { $_.id -in @($state.grantIds) })) {
			Assert-LeafPilotPimGrantDeletion $grant $state $clientId $resourceId
			$state.phase = 'CleanupPending'
			$state.mutationRequests++
			Save-LeafPilotPimAudit
			$null = Invoke-LeafTargetGraph -Settings $settings -Path ($assignmentPath + '/' + [uri]::EscapeDataString([string]$grant.id)) -Method DELETE
		}
		if ($state.pendingRoleId) {
			$state.phase = 'GrantOutcomeUnresolved'
			Save-LeafPilotPimAudit
			throw 'Known audit grants were cleaned; the inconclusive pending grant still requires authoritative reconciliation, not replay.'
		}
		$remaining = @(Get-LeafTargetGraphCollection $settings ($assignmentPath + '?$select=id,principalId,resourceId,appRoleId'))
		if ((Get-LeafPilotPimGrantDigest $remaining) -cne $state.originalGrantSetSha256) { throw 'The original assignment set is not restored; no audit acceptance is recorded.' }
		$state.readRolesRevoked = $true
		$state.phase = 'Revoked'
		$state.checkedUtc = [DateTimeOffset]::UtcNow.ToString('o')
		if ($Mode -eq 'Audit') { $state.auditErrorType = $auditFailure }
		Save-LeafPilotPimAudit
	} finally { $clientLock.Dispose() }
}
[pscustomobject]@{ Mode = $Mode; Phase = $state.phase; CompletePilotResults = @($state.results).Count; AllSelectedPilotsClear = Test-LeafPilotPimReadComplete $state $Mode; TemporaryReadGrantsRevoked = $state.readRolesRevoked; OriginalGrantsPreserved = $true; MutationRequests = $state.mutationRequests - $startingMutationRequests; NoChange = $Mode -eq 'Cleanup' -and $state.mutationRequests -eq $startingMutationRequests; IdentityOrDirectoryRoleChanges = 0; AuditErrorType = $state.auditErrorType }
