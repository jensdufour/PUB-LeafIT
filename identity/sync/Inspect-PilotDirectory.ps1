#requires -Version 5.1
[CmdletBinding()]
param(
	[ValidateSet('Inspect','CheckOnly')][string]$Mode = 'Inspect',
	[string]$ExpectedComputerSha256,
	[string]$ExpectedDomainSha256,
	[string]$PilotMetadataBase64,
	[string]$UserOuName = 'AVD-Pilot-Users',
	[string]$GroupOuName = 'AVD-Pilot-Groups',
	[string]$SecurityGroupName = 'SG-AVD-Pilot-Users'
)

$ErrorActionPreference = 'Stop'

function Get-LeafPilotDirectoryHash {
	param([string]$Text, [switch]$Exact)
	$algorithm = [Security.Cryptography.SHA256]::Create()
	$value = if ($Exact) { $Text } else { $Text.Trim().ToLowerInvariant() }
	try { return ([BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($value)))).Replace('-','') }
	finally { $algorithm.Dispose() }
}

function Get-LeafPilotIdentityFingerprints {
	param($User)
	if ($User.ObjectGUID -isnot [guid] -or $User.ObjectGUID -eq [guid]::Empty -or $User.SID -isnot [Security.Principal.SecurityIdentifier] -or $User.Enabled -isnot [bool]) { throw 'Exact native GUID, SID and enablement metadata are required.' }
	$anchorPresent = $null -ne $User.'mS-DS-ConsistencyGuid' -and @($User.'mS-DS-ConsistencyGuid').Count -gt 0
	$anchorBytes = if ($anchorPresent) { [byte[]]$User.'mS-DS-ConsistencyGuid' } else { $User.ObjectGUID.ToByteArray() }
	if ($anchorBytes.Count -ne 16) { throw 'The native candidate anchor is not a complete GUID-sized binary value.' }
	return [ordered]@{
		available = $true
		enabled = $User.Enabled
		passwordSetTimestampPresent = [long]$User.pwdLastSet -gt 0
		consistencyGuidAlreadySet = $anchorPresent
		candidateAnchorBasis = if ($anchorPresent) { 'ExistingConsistencyGuid' } else { 'NativeObjectGuidIfConnectPopulatesConsistencyGuid' }
		nativeObjectGuidSha256 = Get-LeafPilotDirectoryHash $User.ObjectGUID.ToString('D')
		nativeSidSha256 = Get-LeafPilotDirectoryHash ([string]$User.SID.Value)
		candidateImmutableIdSha256 = Get-LeafPilotDirectoryHash ([Convert]::ToBase64String([byte[]]$anchorBytes)) -Exact
		anchorWrittenOrMatchingApproved = $false
	}
}

function Read-LeafPilotDirectoryMetadata {
	param([string]$Encoded)
	if ([string]::IsNullOrWhiteSpace($Encoded) -or $Encoded.Length -gt 32768) { throw 'Bounded reviewed pilot metadata is required.' }
	$decoded = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Encoded))
	$parsed = $decoded | ConvertFrom-Json -ErrorAction Stop
	$pilots = @(foreach ($pilot in $parsed) { $pilot })
	if ($pilots.Count -ne 2 -or @($pilots | Where-Object { $_.logicalAlias -cnotin @('BabakS','AndreL') }).Count -or @($pilots.logicalAlias | Sort-Object -Unique).Count -ne 2) { throw 'Exactly the two reviewed pilot aliases are required.' }
	foreach ($pilot in $pilots) {
		if ([string]$pilot.userPrincipalName -notmatch '^[^\s@]+@[^\s@]+\.[^\s@]+$' -or [string]$pilot.mail -notmatch '^[^\s@]+@[^\s@]+\.[^\s@]+$') { throw 'The reviewed pilot UPN and mail values are required.' }
		$addresses = @($pilot.proxyAddresses)
		if (-not $addresses.Count -or $addresses.Count -gt 100 -or @($addresses | Where-Object { $_ -isnot [string] -or $_ -notmatch '^[A-Za-z0-9]+:[^\r\n]+$' }).Count) { throw 'The complete bounded reviewed address set is required.' }
		if (@($addresses | Where-Object { $_ -cmatch '^SMTP:' }).Count -ne 1 -or ('SMTP:' + $pilot.mail) -cnotin $addresses) { throw 'The reviewed primary SMTP address must match mail.' }
	}
	return $pilots
}

function Get-LeafPilotDirectoryMatches {
	param($Pilot, [object[]]$Objects, [switch]$IncludeNativeIdentity)
	$live = 0
	$deleted = 0
	$anchored = 0
	$liveObject = $null
	foreach ($candidate in $Objects) {
		$addresses = @($candidate.proxyAddresses)
		$matchesPilot = [string]$candidate.sAMAccountName -ieq [string]$Pilot.logicalAlias -or
			[string]$candidate.userPrincipalName -ieq [string]$Pilot.userPrincipalName -or
			[string]$candidate.mail -ieq [string]$Pilot.mail -or
			@($addresses | Where-Object { $_ -iin @($Pilot.proxyAddresses) }).Count -gt 0
		if (-not $matchesPilot) { continue }
		if ($candidate.isDeleted -eq $true) { $deleted++ }
		else {
			$live++
			$liveObject = $candidate
			if ($null -ne $candidate.'mS-DS-ConsistencyGuid' -and @($candidate.'mS-DS-ConsistencyGuid').Count -gt 0) { $anchored++ }
		}
	}
	$result = [ordered]@{ logicalAlias = $Pilot.logicalAlias; liveCandidateCount = $live; retainedDeletedAttributeMatchCount = $deleted; liveCandidatesWithAnchor = $anchored; existingObjectAdoptionApproved = $false }
	if ($IncludeNativeIdentity) {
		$result.nativeIdentity = @{ available = $false }
		if ($live -eq 1 -and $deleted -eq 0) {
			$user = Get-ADUser -Server localhost -Identity $liveObject.ObjectGUID -Properties 'mS-DS-ConsistencyGuid',pwdLastSet -ErrorAction Stop
			$result.nativeIdentity = Get-LeafPilotIdentityFingerprints $user
		}
	}
	return $result
}

if ($Mode -ceq 'CheckOnly') {
	$fixture = @(
		@{ logicalAlias = 'BabakS'; userPrincipalName = 'pilot-one@example.invalid'; mail = 'pilot-one@example.invalid'; proxyAddresses = @('SMTP:pilot-one@example.invalid','smtp:old-one@example.invalid') }
		@{ logicalAlias = 'AndreL'; userPrincipalName = 'pilot-two@example.invalid'; mail = 'pilot-two@example.invalid'; proxyAddresses = @('SMTP:pilot-two@example.invalid') }
	)
	$encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($fixture | ConvertTo-Json -Depth 5 -Compress)))
	$pilots = @(Read-LeafPilotDirectoryMetadata $encoded)
	$objects = @(
		[pscustomobject]@{ sAMAccountName = 'DifferentAlias'; userPrincipalName = 'other@example.invalid'; mail = ''; proxyAddresses = @('smtp:OLD-ONE@example.invalid'); isDeleted = $false; 'mS-DS-ConsistencyGuid' = [byte[]]@(1,2,3) }
		[pscustomobject]@{ sAMAccountName = 'AndreL'; userPrincipalName = ''; mail = ''; proxyAddresses = @(); isDeleted = $true }
	)
	$first = Get-LeafPilotDirectoryMatches $pilots[0] $objects
	$second = Get-LeafPilotDirectoryMatches $pilots[1] $objects
	$empty = Get-LeafPilotDirectoryMatches $pilots[0] @()
	$unanchored = Get-LeafPilotDirectoryMatches $pilots[0] @([pscustomobject]@{ sAMAccountName = 'BabakS'; proxyAddresses = @(); isDeleted = $false; 'mS-DS-ConsistencyGuid' = $null })
	if ($first.liveCandidateCount -ne 1 -or $first.liveCandidatesWithAnchor -ne 1 -or $second.retainedDeletedAttributeMatchCount -ne 1 -or $empty.liveCandidateCount -ne 0 -or $unanchored.liveCandidatesWithAnchor -ne 0) { throw 'The alias, retained-address, deleted-user, empty-directory or missing-anchor checks failed.' }
	foreach ($invalid in @(@($fixture[0]), @($fixture[0],$fixture[0]), @($fixture[0],@{ logicalAlias = 'AadiK' }))) {
		$rejected = $false
		try { $null = Read-LeafPilotDirectoryMetadata ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($invalid | ConvertTo-Json -Depth 5 -Compress)))) } catch { $rejected = $true }
		if (-not $rejected) { throw 'An invalid pilot scope was accepted.' }
	}
	$projection = @($first,$second) | ConvertTo-Json -Depth 5 -Compress
	if ($projection.Contains('example.invalid') -or $projection.Contains('DifferentAlias')) { throw 'Raw directory values escaped the projection.' }
	$nativeFixture = [pscustomobject]@{ ObjectGUID = [guid]::NewGuid(); SID = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-101-202-303-1001'); Enabled = $false; pwdLastSet = [long]1; 'mS-DS-ConsistencyGuid' = $null }
	$fingerprints = Get-LeafPilotIdentityFingerprints $nativeFixture
	if ($fingerprints.enabled -ne $false -or $fingerprints.consistencyGuidAlreadySet -ne $false -or $fingerprints.candidateImmutableIdSha256 -cne (Get-LeafPilotDirectoryHash ([Convert]::ToBase64String($nativeFixture.ObjectGUID.ToByteArray())) -Exact) -or (Get-LeafPilotDirectoryHash 'AbC=' -Exact) -ceq (Get-LeafPilotDirectoryHash 'abc=' -Exact)) { throw 'Native identity/candidate-anchor fingerprints or case-sensitive anchor comparison failed.' }
	$nativeFixture.'mS-DS-ConsistencyGuid' = [guid]::NewGuid().ToByteArray()
	$existingAnchor = Get-LeafPilotIdentityFingerprints $nativeFixture
	if ($existingAnchor.consistencyGuidAlreadySet -ne $true -or $existingAnchor.candidateAnchorBasis -cne 'ExistingConsistencyGuid' -or $existingAnchor.candidateImmutableIdSha256 -ceq $fingerprints.candidateImmutableIdSha256) { throw 'An existing native consistency anchor was ignored.' }
	$projection = @($fingerprints,$existingAnchor) | ConvertTo-Json -Depth 5 -Compress
	if ($projection.Contains($nativeFixture.ObjectGUID.ToString('D')) -or $projection.Contains($nativeFixture.SID.Value) -or $projection.Contains([Convert]::ToBase64String($nativeFixture.'mS-DS-ConsistencyGuid'))) { throw 'Raw native identity or anchor values escaped the hash-only projection.' }
	$tokens = $null; $parseErrors = $null
	$syntax = [Management.Automation.Language.Parser]::ParseFile($PSCommandPath,[ref]$tokens,[ref]$parseErrors)
	if (@($parseErrors).Count) { throw 'The read-only directory inspector has parser errors.' }
	$commands = @($syntax.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] },$true) | ForEach-Object { $_.GetCommandName() })
	if (@($commands | Where-Object { $_ -match '^(Set|Add|Remove|New|Start|Stop|Restart|Enable|Disable|Export|Connect)-' -or $_ -in @('Invoke-Expression','Invoke-Command','Invoke-WebRequest','Invoke-RestMethod') }).Count) { throw 'Mutation, sign-in or HTTP commands are outside this guest inspector.' }
	[pscustomobject]@{ OfflineChecksPassed = $true; ExactTwoPilotScopeRequired = $true; DifferentlyNamedAddressCollisionDetected = $true; RetainedDeletedAttributesChecked = $true; NativeSidGuidAndCandidateAnchorHashesVerified = $true; AnchorHashComparisonIsCaseSensitive = $true; RawDirectoryValuesNotReturned = $true; MutationAndHttpCommandsAbsent = $true; TenantOrGuestAccess = $false }
	return
}

try {
	foreach ($hash in @($ExpectedComputerSha256,$ExpectedDomainSha256)) { if ($hash -cnotmatch '^[A-F0-9]{64}$') { throw 'Explicit reviewed DC and domain hashes are required.' } }
	foreach ($name in @($UserOuName,$GroupOuName,$SecurityGroupName)) { if ($name -notmatch '^[A-Za-z][A-Za-z0-9-]{1,62}$') { throw 'The reviewed OU/group name is invalid.' } }
	if ($UserOuName -ieq $GroupOuName) { throw 'Separate pilot user and group OUs are required.' }
	$pilots = @(Read-LeafPilotDirectoryMetadata $PilotMetadataBase64)
	$system = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
	if (-not $system.PartOfDomain -or $system.DomainRole -lt 4 -or (Get-LeafPilotDirectoryHash $env:COMPUTERNAME) -cne $ExpectedComputerSha256 -or (Get-LeafPilotDirectoryHash $system.Domain) -cne $ExpectedDomainSha256) { throw 'The inspector is restricted to the exact reviewed domain controller.' }
	$null = Import-Module ActiveDirectory -ErrorAction Stop -WarningAction SilentlyContinue
	$domain = Get-ADDomain -Server localhost -ErrorAction Stop
	$forest = Get-ADForest -Server localhost -ErrorAction Stop
	$controller = Get-ADDomainController -Identity $env:COMPUTERNAME -Server localhost -ErrorAction Stop
	if ((Get-LeafPilotDirectoryHash $domain.DNSRoot) -cne $ExpectedDomainSha256 -or @($forest.Domains).Count -ne 1 -or [string]$forest.RootDomain -ine [string]$domain.DNSRoot -or $controller.IsReadOnly -ne $false) { throw 'The exact writable single-domain forest was not verified.' }
	$root = Get-ADRootDSE -Server localhost -ErrorAction Stop
	$schemaNames = @('sAMAccountName','userPrincipalName','mail','proxyAddresses','mS-DS-ConsistencyGuid','mailNickname','msExchMailboxGuid','msExchRecipientTypeDetails','msExchRemoteRecipientType')
	$schemaFilter = '(|' + (($schemaNames | ForEach-Object { '(lDAPDisplayName=' + $_ + ')' }) -join '') + ')'
	$schema = @(Get-ADObject -Server localhost -SearchBase $root.schemaNamingContext -LDAPFilter $schemaFilter -Properties lDAPDisplayName -ErrorAction Stop)
	$present = @($schema | ForEach-Object { [string]$_.lDAPDisplayName })
	foreach ($required in @('sAMAccountName','userPrincipalName','mail','proxyAddresses','mS-DS-ConsistencyGuid')) { if ($required -notin $present) { throw 'A required supported identity/address/anchor attribute is missing.' } }
	$objects = @(Get-ADObject -Server localhost -SearchBase $domain.DistinguishedName -LDAPFilter '(&(objectClass=user)(!(objectClass=computer)))' -IncludeDeletedObjects -Properties isDeleted,sAMAccountName,userPrincipalName,mail,proxyAddresses,'mS-DS-ConsistencyGuid' -ErrorAction Stop)
	$deletedCount = @($objects | Where-Object { $_.isDeleted -eq $true }).Count
	$matches = @(foreach ($pilot in $pilots) { Get-LeafPilotDirectoryMatches $pilot $objects -IncludeNativeIdentity })
	$ous = @(foreach ($name in @($UserOuName,$GroupOuName)) {
		$ouDn = 'OU=' + $name + ',' + $domain.DistinguishedName
		$found = @(Get-ADOrganizationalUnit -Server localhost -Filter { DistinguishedName -eq $ouDn } -ErrorAction Stop)
		if ($found.Count -gt 1) { throw 'A reviewed OU lookup was ambiguous.' }
		[ordered]@{ role = if ($name -ceq $UserOuName) { 'PilotUsers' } else { 'PilotGroups' }; existingCount = $found.Count; existingObjectAdoptionApproved = $false }
	})
	$groups = @(Get-ADGroup -Server localhost -Filter { SamAccountName -eq $SecurityGroupName -or Name -eq $SecurityGroupName } -ErrorAction Stop)
	$publicSuffixes = @($pilots | ForEach-Object { ([string]$_.userPrincipalName -split '@')[1] } | Sort-Object -Unique)
	$suffixReady = $publicSuffixes.Count -eq 1 -and ($publicSuffixes[0] -iin @($forest.UPNSuffixes) -or $publicSuffixes[0] -ieq $domain.DNSRoot)
	$result = [ordered]@{
		status = 'ReadOnlyDirectoryPreflightObserved'
		exactWritableDcAndSingleDomainVerified = $true
		selectedUpnSuffixPresent = $suffixReady
		personaCollisionReadbacks = $matches
		deletedUserCount = $deletedCount
		deletedAttributeStrippingRequiresReview = $deletedCount -gt 0
		completeCurrentAndDeletedEnumeration = $true
		proposedOuReadbacks = $ous
		proposedGroupNameMatchCount = $groups.Count
		missingRecipientSchemaAttributes = @($schemaNames | Where-Object { $_ -notin $present })
		userGroupPasswordAnchorOrSchemaWrites = 0
		matchingOrSynchronizationApproved = $false
	}
	'LEAFIT_PILOT_DIRECTORY_INSPECTION=' + ($result | ConvertTo-Json -Depth 8 -Compress)
} catch {
	'LEAFIT_PILOT_DIRECTORY_INSPECTION=' + (@{ status = 'Stopped'; errorType = $_.Exception.GetType().Name; errorCommand = [string]$_.InvocationInfo.MyCommand.Name; errorLine = $_.InvocationInfo.ScriptLineNumber; userGroupPasswordAnchorOrSchemaWrites = 0 } | ConvertTo-Json -Compress)
	exit 1
} finally {
	$objects = $null
	$pilots = $null
	$PilotMetadataBase64 = $null
}
