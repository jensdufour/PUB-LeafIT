#requires -Version 7.6
[CmdletBinding(PositionalBinding = $false)]
param(
    [switch]$CheckOnly,
    [switch]$OperatorApproved,
    [string]$PreviewSha256
)

$ErrorActionPreference = $WarningPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $InformationPreference = 'SilentlyContinue'
$root = Split-Path $PSScriptRoot -Parent
$originalHostRelative = 'identity/Deploy-ProfileAclAdministrators.ps1'
$originalHostPath = Join-Path $root $originalHostRelative
$originalHostSha256 = '8CFEEE5FCB5ECFC9962A0018F0F4164D530FE74F1D17049A45A2A41914F56A4F'
$wrapperRelative = 'identity/Complete-ProfileAclAdministratorRole.ps1'
$clearanceRelative = 'private/avd/profile-administrator-role-metadata-clearance.json'
$Mode = 'Role'
$MemberSchemaRecovery = $ScopeSelectionRecovery = $true
$runtime = @{ gate = 'PublicSource'; guestRequests = 0; syncRequests = 0; directoryWrites = 0; roleRequests = 0; roleAssignmentsMade = 0; metadataReads = 0 }
$loaded = [ordered]@{}
$snapshotFields = @('originalGroupOwned', 'groupOuOwned', 'groupOuProtected', 'administratorEnabled', 'administratorDomainSidMatches', 'administratorHasDomainAdminMembership', 'pilotMembersUnchanged', 'administratorGuidSha256', 'administratorSidSha256', 'groupOuGuidSha256', 'groupOuDnSha256', 'pilotGroupGuidSha256', 'pilotGroupSidSha256', 'collisionCount')
$paths = @{}
foreach ($suffix in @('preview', 'plan', 'state', 'apply-intent', 'verify-intent', 'result', 'verification', 'role-state', 'role-verification', 'sync-intent', 'sync-proof')) { $paths[$suffix] = 'private/avd/profile-administrator-ou-selection-' + $suffix + '.json' }
$paths.lock = 'private/avd/profile-administrator-ou-selection.lock'

function Get-LeafAclCompletedRoleClearanceArguments {
    param([string]$GroupId)
    Assert-LeafAclAdminGuid $GroupId
    @('rest', '--method', 'get', '--url', 'https://graph.microsoft.com/v1.0/groups', '--resource', 'https://graph.microsoft.com', '--headers', 'ConsistencyLevel=eventual', '--url-parameters', ('$filter=id eq ' + "'" + $GroupId + "' and isAssignableToRole eq true"), '$count=true', '$select=id,isAssignableToRole', '$top=2')
}

function Assert-LeafAclCompletedRoleCollection {
    param($Reply)
    if ($Reply -isnot [Collections.IDictionary] -or @($Reply.Keys | Where-Object { $_ -cnotin @('@odata.context', '@odata.count', '@odata.nextLink', 'value') }).Count -or $Reply['@odata.nextLink'] -or $Reply.value -isnot [array] -or ($Reply['@odata.count'] -isnot [int] -and $Reply['@odata.count'] -isnot [long]) -or $Reply['@odata.count'] -ne $Reply.value.Count -or $Reply.value.Count -gt 1) { throw 'CompleteUnambiguousAdvancedGroupReadRequired' }
}

function Assert-LeafAclCompletedRoleClearance {
    param($Reply)
    if ($Reply -isnot [Collections.IDictionary] -or @($Reply.Keys | Where-Object { $_ -cnotin @('@odata.context', '@odata.count', 'value') }).Count -or $Reply.value -isnot [array] -or $Reply.value.Count) { throw 'IndependentRoleMetadataClearanceUnknown' }
    Assert-LeafAclHostInteger $Reply['@odata.count'] 0
    if ($Reply.Contains('@odata.context') -and $Reply['@odata.context'] -cnotin @('https://graph.microsoft.com/v1.0/$metadata#groups', 'https://graph.microsoft.com/v1.0/$metadata#groups(id,isAssignableToRole)')) { throw 'IndependentRoleMetadataClearanceUnknown' }
}

function New-LeafAclCompletedRoleClearance {
    param($Data, [string]$NativeSidHash, [string]$GroupId)
    Assert-LeafAclAdminGuid $GroupId
    $evidence = [ordered]@{
        schemaVersion = 1
        owner = 'identity.profile-acl-administrators.role-metadata-clearance'
        clearanceMethod = 'ExactIdAndIsAssignableToRoleTrueFilter'
        resultCount = 0
        planSha256 = $Data.planSha256
        originalHostSha256 = $Data.frozen[$originalHostRelative]
        currentWrapperSha256 = $Data.frozen[$wrapperRelative]
        nativeResultSha256 = $Data.frozen[$paths.result]
        nativeSidSha256 = $NativeSidHash
        cloudGroupId = $GroupId
        rawNull = $true
        RawPropertyNull = $true
        DerivedFalseAfterIndependentServerClearance = $true
    }
    foreach ($field in @('planSha256', 'originalHostSha256', 'currentWrapperSha256', 'nativeResultSha256', 'nativeSidSha256')) { if ($evidence[$field] -isnot [string] -or $evidence[$field] -cnotmatch '^[A-F0-9]{64}$') { throw 'ExactRoleMetadataSourceAndNativeBindingsRequired' } }
    return $evidence
}

function Assert-LeafAclCompletedRoleEvidence {
    param($Existing, $Expected)
    Assert-LeafAclHostKeys $Existing @($Expected.Keys)
    if (-not (Test-LeafProfileEqual $Existing $Expected)) { throw 'RoleMetadataClearanceChangedExplicitMigrationRequired' }
}

function Save-LeafAclCompletedRoleClearance {
    param($Data, $Expected)
    $existing = & $Data.io.Read $Data 'metadata-clearance'
    if ($null -eq $existing) {
        $null = & $Data.io.Save $Data 'metadata-clearance' $Expected
    } else { Assert-LeafAclCompletedRoleEvidence $existing $Expected }
    $readback = & $Data.io.Read $Data 'metadata-clearance'
    Assert-LeafAclCompletedRoleEvidence $readback $Expected
}

function Read-LeafAclCompletedRoleGroup {
    param(
        $Data,
        [scriptblock]$Query = { param($Target, $Arguments); if ($CheckOnly) { throw 'OfflineCloudAccessRejected' }; Read-LeafAclHostAz $Arguments },
        [scriptblock]$ReadProof = { param($Target); if ($CheckOnly) { throw 'OfflinePrivateEvidenceAccessRejected' }; Read-LeafAclHostNativeProof $Target },
        [scriptblock]$Check = { param($Target); if ($CheckOnly) { throw 'OfflineContextAccessRejected' }; Assert-LeafAclHostCurrent $Target 'Role' }
    )
    $null = & $Check $Data
    $proof = & $ReadProof $Data
    if ($null -eq $proof -or [string]$proof.snapshot.ownedGroup.sidSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'CompletedOwnedNativeGroupRequiredBeforeRole' }
    $nativeSidHash = $proof.snapshot.ownedGroup.sidSha256
    $existing = & $Data.io.Read $Data 'metadata-clearance'
    if ($null -ne $existing) {
        $expected = New-LeafAclCompletedRoleClearance $Data $nativeSidHash $existing.cloudGroupId
        Assert-LeafAclCompletedRoleEvidence $existing $expected
    }
    $reply = & $Query $Data (Get-LeafAclHostGraphArguments)
    Assert-LeafAclCompletedRoleCollection $reply
    if (-not $reply.value.Count) { return ,$reply }
    $group = $reply.value[0]
    Assert-LeafAclHostKeys $group @('id', 'displayName', 'onPremisesSamAccountName', 'onPremisesSyncEnabled', 'securityEnabled', 'mailEnabled', 'groupTypes', 'isAssignableToRole', 'onPremisesSecurityIdentifier')
    Assert-LeafAclAdminGuid $group.id
    $expected = New-LeafAclCompletedRoleClearance $Data $nativeSidHash $group.id
    if ($null -ne $existing) { Assert-LeafAclCompletedRoleEvidence $existing $expected }
    if ($group.isAssignableToRole -is [bool]) {
        $null = Get-LeafAclHostCloudGroup $reply $nativeSidHash $Data.plan.originalGroupId
        return ,$reply
    }
    if ($null -ne $group.isAssignableToRole) { throw 'MalformedRoleAssignableFlagRejected' }
    foreach ($field in @('onPremisesSyncEnabled', 'securityEnabled')) { if ($group[$field] -isnot [bool] -or -not $group[$field]) { throw 'ExactSynchronizedSecurityGroupRequired' } }
    if ($group.mailEnabled -isnot [bool] -or $group.mailEnabled -or $group.displayName -cne 'Profile ACL Administrators' -or $group.onPremisesSamAccountName -cne 'ProfileAclAdmins' -or $group.id -ieq $Data.plan.originalGroupId -or $group.groupTypes -isnot [array] -or $group.groupTypes.Count -or $group.onPremisesSecurityIdentifier -isnot [string] -or $group.onPremisesSecurityIdentifier -cnotmatch '^S-1-5-21-\d+-\d+-\d+-\d+$' -or (Get-LeafAclAdminHash $group.onPremisesSecurityIdentifier) -cne $nativeSidHash) { throw 'ExactNativeToCloudGroupSidRequired' }
    $Data.rawOptionalFlagWasNull = $true
    $null = & $Check $Data
    $clearance = & $Query $Data (Get-LeafAclCompletedRoleClearanceArguments $group.id)
    Assert-LeafAclCompletedRoleClearance $clearance
    Save-LeafAclCompletedRoleClearance $Data $expected
    $derived = Copy-LeafProfileValue $reply
    $derived.value[0].isAssignableToRole = $false
    $null = Get-LeafAclHostCloudGroup $derived $nativeSidHash $Data.plan.originalGroupId
    $Data.independentClearanceEstablished = $true
    return ,$derived
}

function Test-LeafAclCompletedRole {
    function Assert-CompletedFixture {
        param([bool]$Condition)
        if (-not $Condition) { throw 'OfflineRoleMetadataAssertionFailed' }
    }
    function New-CompletedFixture {
        $sid = 'S-1-5-21-101-202-303-404'
        $group = [ordered]@{ id = '11111111-1111-1111-1111-111111111111'; displayName = 'Profile ACL Administrators'; onPremisesSamAccountName = 'ProfileAclAdmins'; onPremisesSyncEnabled = $true; securityEnabled = $true; mailEnabled = $false; groupTypes = @(); isAssignableToRole = $null; onPremisesSecurityIdentifier = $sid }
        $frozen = [ordered]@{}
        $frozen[$originalHostRelative] = $originalHostSha256
        $frozen[$wrapperRelative] = 'B' * 64
        $frozen[$paths.result] = 'C' * 64
        @{
            planSha256 = 'A' * 64; frozen = $frozen
            plan = @{ originalGroupId = '22222222-2222-2222-2222-222222222222' }
            fixture = @{
                reply = @{ '@odata.count' = 1; value = @($group) }
                clearance = @{ '@odata.count' = 0; value = @() }
                proof = @{ snapshot = @{ ownedGroup = @{ sidSha256 = Get-LeafAclAdminHash $sid } } }
                records = @{}; queries = 0; independentQueries = 0; saves = 0; deny = $false
            }
            io = @{
                Read = { param($Target, $Name); if ($Name -cne 'metadata-clearance') { throw 'OfflineEvidenceRouteRejected' }; if ($Target.fixture.records.ContainsKey($Name)) { return $Target.fixture.records[$Name] } }
                Save = { param($Target, $Name, $Value); if ($Name -cne 'metadata-clearance' -or $Target.fixture.records.ContainsKey($Name)) { throw 'OfflineImmutableEvidenceRouteRejected' }; $Target.fixture.records[$Name] = Copy-LeafProfileValue $Value; $Target.fixture.saves++ }
            }
        }
    }
    $query = {
        param($Target, $Arguments)
        $Target.fixture.queries++
        if (Test-LeafProfileEqual $Arguments (Get-LeafAclHostGraphArguments)) { return ,$Target.fixture.reply }
        $expectedArguments = @('rest', '--method', 'get', '--url', 'https://graph.microsoft.com/v1.0/groups', '--resource', 'https://graph.microsoft.com', '--headers', 'ConsistencyLevel=eventual', '--url-parameters', ('$filter=id eq ' + "'11111111-1111-1111-1111-111111111111' and isAssignableToRole eq true"), '$count=true', '$select=id,isAssignableToRole', '$top=2')
        Assert-CompletedFixture (Test-LeafProfileEqual $Arguments $expectedArguments)
        $Target.fixture.independentQueries++
        if ($Target.fixture.deny) { throw 'SyntheticReadDenied' }
        return ,$Target.fixture.clearance
    }
    $readProof = { param($Target); return $Target.fixture.proof }
    $check = { param($Target); Assert-CompletedFixture ($null -ne $Target.fixture) }
    $checks = 0
    $runtime.gate = 'OfflineSourceBinding'
    $referenceTokens = $null; $referenceErrors = $null
    $referenceAst = [Management.Automation.Language.Parser]::ParseFile($originalHostPath, [ref]$referenceTokens, [ref]$referenceErrors)
    $referenceFunction = @($referenceAst.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq 'Get-LeafAclHostSyncSource' })
    Assert-CompletedFixture ($referenceErrors.Count -eq 0 -and $referenceFunction.Count -eq 1)
    $reference = & $referenceFunction[0].Body.GetScriptBlock()
    Assert-CompletedFixture ([string]::Equals((Get-LeafAclHostSyncSource), $reference, [StringComparison]::Ordinal))
    Assert-CompletedFixture ($loaded.Count -eq 7 -and -not $loaded.Contains($wrapperRelative) -and -not $loaded.Contains($originalHostRelative))
    $checks++
    $target = New-CompletedFixture
    $rejected = $false
    try { $null = Get-LeafAclHostCloudGroup $target.fixture.reply $target.fixture.proof.snapshot.ownedGroup.sidSha256 $target.plan.originalGroupId } catch { $rejected = $true }
    Assert-CompletedFixture $rejected
    $checks++
    $target.fixture.reply.value[0].isAssignableToRole = $false
    $reply = Read-LeafAclCompletedRoleGroup $target $query $readProof $check
    Assert-CompletedFixture ([object]::ReferenceEquals($reply, $target.fixture.reply) -and $target.fixture.queries -eq 1 -and $target.fixture.saves -eq 0)
    $checks++
    $target = New-CompletedFixture
    $target.fixture.reply = @{ '@odata.count' = 0; value = @() }
    $reply = Read-LeafAclCompletedRoleGroup $target $query $readProof $check
    Assert-CompletedFixture ($null -eq (Get-LeafAclHostCloudGroup $reply $target.fixture.proof.snapshot.ownedGroup.sidSha256 $target.plan.originalGroupId) -and $target.fixture.queries -eq 1 -and $target.fixture.saves -eq 0)
    $checks++
    $target = New-CompletedFixture
    $raw = Copy-LeafProfileValue $target.fixture.reply
    $reply = Read-LeafAclCompletedRoleGroup $target $query $readProof $check
    $null = Get-LeafAclHostCloudGroup $reply $target.fixture.proof.snapshot.ownedGroup.sidSha256 $target.plan.originalGroupId
    Assert-CompletedFixture ($target.fixture.queries -eq 2 -and $target.fixture.saves -eq 1 -and $target.independentClearanceEstablished -and (Test-LeafProfileEqual $raw $target.fixture.reply))
    $reply.value[0].displayName = 'SYNTHETIC_COPY_ONLY'
    Assert-CompletedFixture (Test-LeafProfileEqual $raw $target.fixture.reply)
    $checks++
    $retained = Get-LeafProfileJsonHash $target.fixture.records['metadata-clearance']
    $null = Read-LeafAclCompletedRoleGroup $target $query $readProof $check
    Assert-CompletedFixture ($target.fixture.queries -eq 4 -and $target.fixture.independentQueries -eq 2 -and $target.fixture.saves -eq 1 -and (Get-LeafProfileJsonHash $target.fixture.records['metadata-clearance']) -ceq $retained)
    $checks++
    $cases = @(
        @{ name = 'TrueFlag'; change = { $target.fixture.reply.value[0].isAssignableToRole = $true } },
        @{ name = 'Denied'; change = { $target.fixture.deny = $true } },
        @{ name = 'PrimaryNextLink'; change = { $target.fixture.reply['@odata.nextLink'] = 'SYNTHETIC_NEXT_PAGE' } },
        @{ name = 'PrimaryMissingCount'; change = { $target.fixture.reply.Remove('@odata.count') } },
        @{ name = 'PrimaryOpaque'; change = { $target.fixture.reply.opaque = 'NON_CREDENTIAL_FIXTURE' } },
        @{ name = 'MissingCount'; change = { $target.fixture.clearance.Remove('@odata.count') } },
        @{ name = 'StringCount'; change = { $target.fixture.clearance['@odata.count'] = '0' } },
        @{ name = 'BooleanCount'; change = { $target.fixture.clearance['@odata.count'] = $false } },
        @{ name = 'NonzeroTrue'; change = { $target.fixture.clearance = @{ '@odata.count' = 1; value = @(@{ id = '11111111-1111-1111-1111-111111111111'; isAssignableToRole = $true }) } } },
        @{ name = 'DifferentId'; change = { $target.fixture.clearance = @{ '@odata.count' = 1; value = @(@{ id = '33333333-3333-3333-3333-333333333333'; isAssignableToRole = $true }) } } },
        @{ name = 'NextLink'; change = { $target.fixture.clearance['@odata.nextLink'] = 'SYNTHETIC_NEXT_PAGE' } },
        @{ name = 'Opaque'; change = { $target.fixture.clearance.opaque = 'NON_CREDENTIAL_FIXTURE' } },
        @{ name = 'WrongArray'; change = { $target.fixture.clearance.value = @{} } },
        @{ name = 'StringFlag'; change = { $target.fixture.reply.value[0].isAssignableToRole = 'false' } },
        @{ name = 'IntegerFlag'; change = { $target.fixture.reply.value[0].isAssignableToRole = 0 } },
        @{ name = 'MissingFlag'; change = { $target.fixture.reply.value[0].Remove('isAssignableToRole') } },
        @{ name = 'NativeSid'; change = { $target.fixture.reply.value[0].onPremisesSecurityIdentifier = 'S-1-5-21-101-202-303-405' } },
        @{ name = 'PilotId'; change = { $target.fixture.reply.value[0].id = $target.plan.originalGroupId } },
        @{ name = 'DisplayName'; change = { $target.fixture.reply.value[0].displayName = 'SYNTHETIC_OTHER_GROUP' } },
        @{ name = 'Sam'; change = { $target.fixture.reply.value[0].onPremisesSamAccountName = 'SyntheticOther' } },
        @{ name = 'Mail'; change = { $target.fixture.reply.value[0].mailEnabled = $true } },
        @{ name = 'Security'; change = { $target.fixture.reply.value[0].securityEnabled = $false } },
        @{ name = 'Synchronized'; change = { $target.fixture.reply.value[0].onPremisesSyncEnabled = $false } },
        @{ name = 'GroupTypes'; change = { $target.fixture.reply.value[0].groupTypes = @('SYNTHETIC_TYPE') } },
        @{ name = 'MultipleGroups'; change = { $target.fixture.reply.value += Copy-LeafProfileValue $target.fixture.reply.value[0]; $target.fixture.reply['@odata.count'] = 2 } },
        @{ name = 'MissingNativeProof'; change = { $target.fixture.proof = $null } }
    )
    foreach ($case in $cases) {
        $runtime.gate = 'Offline' + $case.name
        $target = New-CompletedFixture
        $null = & $case.change
        $rejected = $false
        try { $null = Read-LeafAclCompletedRoleGroup $target $query $readProof $check } catch { $rejected = $true }
        Assert-CompletedFixture ($rejected -and $target.fixture.saves -eq 0)
        $checks++
    }
    foreach ($field in @('planSha256', 'originalHostSha256', 'currentWrapperSha256', 'nativeResultSha256', 'nativeSidSha256', 'cloudGroupId', 'MissingField', 'ExtraField')) {
        $runtime.gate = 'OfflineEvidenceBinding'
        $target = New-CompletedFixture
        $null = Read-LeafAclCompletedRoleGroup $target $query $readProof $check
        $evidence = $target.fixture.records['metadata-clearance']
        if ($field -ceq 'MissingField') { $evidence.Remove('RawPropertyNull') }
        elseif ($field -ceq 'ExtraField') { $evidence.opaque = 'NON_CREDENTIAL_FIXTURE' }
        elseif ($field -ceq 'cloudGroupId') { $evidence[$field] = '33333333-3333-3333-3333-333333333333' }
        else { $evidence[$field] = 'D' * 64 }
        $rejected = $false
        try { $null = Read-LeafAclCompletedRoleGroup $target $query $readProof $check } catch { $rejected = $true }
        Assert-CompletedFixture ($rejected -and $target.fixture.saves -eq 1)
        $checks++
    }
    Assert-CompletedFixture ($checks -eq 40 -and $runtime.metadataReads -eq 0 -and $runtime.roleRequests -eq 0 -and $runtime.guestRequests -eq 0 -and $runtime.syncRequests -eq 0 -and $runtime.directoryWrites -eq 0)
    [pscustomobject]@{ Status = 'OfflineChecksPassed'; ChecksPassed = $checks; ByteIdenticalOriginalSyncSource = $true; OriginalLoadedSourceMapPreserved = $true; PrivateInputsRead = $false; CloudOrDirectoryAccess = $false; RoleAssignmentRequests = 0; RoleAssignmentsMade = 0; DirectoryWrites = 0; GuestRequests = 0; SyncRequests = 0; AclWrites = 0; CredentialsRead = $false }
}

$data = $null
$lock = $null
try {
    if ($Mode -cne 'Role' -or -not $MemberSchemaRecovery -or -not $ScopeSelectionRecovery -or $snapshotFields.Count -ne 14) { throw 'ExactRoleOnlyRecoveryConstantsRequired' }
    for ($ancestor = $originalHostPath; $ancestor; $ancestor = [IO.Path]::GetDirectoryName($ancestor)) {
        $item = Get-Item -LiteralPath $ancestor -Force -ErrorAction Ignore
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'RepositoryReparseParentRejected' }
    }
    $hostBytes = [IO.File]::ReadAllBytes($originalHostPath)
    if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($hostBytes)) -cne $originalHostSha256) { throw 'SealedOriginalHostSourceChanged' }
    $tokens = $null; $parseErrors = $null
    $hostAst = [Management.Automation.Language.Parser]::ParseInput([Text.UTF8Encoding]::new($false, $true).GetString($hostBytes), [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count) { throw 'OriginalHostSyntaxRejected' }
    $definitions = @($hostAst.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -cnotlike 'Test-*' })
    foreach ($definition in $definitions) { . ([scriptblock]::Create($definition.Extent.Text)) }
    $syncDefinition = @($definitions | Where-Object Name -CEQ 'Get-LeafAclHostSyncSource')
    if ($syncDefinition.Count -ne 1) { throw 'ExactOriginalSyncSourceFunctionRequired' }
    $originalSyncDefinition = $syncDefinition[0].Extent.Text
    $parseCall = '::ParseFile($PSCommandPath, [ref]$tokens, [ref]$parseErrors)'
    if ([regex]::Matches($originalSyncDefinition, [regex]::Escape($parseCall)).Count -ne 1 -or [regex]::Matches($originalSyncDefinition, '\$PSCommandPath\b').Count -ne 1) { throw 'ExactOriginalSyncParserArgumentRequired' }
    $pinnedSyncDefinition = $originalSyncDefinition.Replace($parseCall, '::ParseFile($originalHostPath, [ref]$tokens, [ref]$parseErrors)')
    . ([scriptblock]::Create($pinnedSyncDefinition))
    foreach ($library in @(
        @{ path = 'avd/Deploy-ProfileStorage.ps1'; names = @('Get-LeafProfileHash', 'Get-LeafProfileFileHash', 'Get-LeafProfileJsonHash', 'Copy-LeafProfileValue', 'Test-LeafProfileEqual', 'Invoke-LeafProfileProcess', 'Invoke-LeafProfileAzRead') },
        @{ path = 'identity/Deploy-PilotCounterpart.ps1'; names = @('Save-LeafCanaryHostJournal') },
        @{ path = 'identity/Target.ps1'; names = @('Assert-LeafTargetContext') },
        @{ path = 'avd/Preview-ProfileAuthentication.ps1'; names = @('Get-LeafAuthenticationReadArguments') },
        @{ path = 'avd/Test-ProfileNetwork.ps1'; names = @('Assert-LeafProfileProbeKeys') },
        @{ path = 'identity/Test-PilotGroupIdentity.ps1'; names = @('Assert-LeafGroupProofResult') },
        @{ path = 'identity/dc/Configure-ProfileAclAdministrators.ps1'; names = @('Get-LeafAclAdminHash', 'Get-LeafAclAdminCanonicalSourceHash', 'Get-LeafAclAdminSnapshotHash', 'Assert-LeafAclAdminMetadata', 'Assert-LeafAclAdminSnapshot', 'Assert-LeafAclAdminApproval', 'Assert-LeafAclAdminGuid', 'Read-LeafAclAdminJson') }
    )) { . ([scriptblock]::Create(((Get-LeafAclHostFunctions $library.path $library.names) -join "`n"))) }
    if ($CheckOnly) {
        Assert-LeafAclHostApprovalSwitches 'CheckOnly' ([bool]$OperatorApproved) $PreviewSha256 ''
        Test-LeafAclCompletedRole
        return
    }
    Assert-LeafAclHostApprovalSwitches $Mode ([bool]$OperatorApproved) $PreviewSha256 $PreviewSha256
    if (-not $IsWindows) { throw 'WindowsPowerShell76HostRequired' }
    $wrapperSourceSha256 = Get-LeafProfileFileHash (Assert-LeafAclHostPath $root $wrapperRelative)
    $data = @{ root = $root; files = [ordered]@{}; frozen = [ordered]@{}; io = New-LeafAclHostIo; rawOptionalFlagWasNull = $false; independentClearanceEstablished = $false }
    $runtime.gate = 'PrivatePathAndExclusiveLock'
    Assert-LeafAclHostPrivatePaths $data
    $lockPath = Assert-LeafAclHostPath $root $paths.lock
    $lock = [IO.FileStream]::new($lockPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
    if ($lock.Length -ne 0) { throw 'EmptyExclusiveOwnedLockRequired' }
    $runtime.gate = 'FrozenOriginalEvidence'
    Read-LeafAclHostData $data
    $plan = & $data.io.Read $data 'plan'
    Assert-LeafAclHostPlan $data $plan
    $data.planSha256 = & $data.io.Hash $data 'plan'
    Assert-LeafAclHostApprovalSwitches $Mode ([bool]$OperatorApproved) $PreviewSha256 $data.planSha256
    Add-LeafAclHostFrozen $data $wrapperRelative
    if ($data.frozen[$wrapperRelative] -cne $wrapperSourceSha256 -or $data.frozen[$originalHostRelative] -cne $originalHostSha256) { throw 'ExecutingRoleAdapterSourceChanged' }
    $paths['metadata-clearance'] = $clearanceRelative
    Assert-LeafAclHostPrivatePaths $data
    $data.io.Graph = { param($Data); Read-LeafAclCompletedRoleGroup $Data }
    $status = Invoke-LeafAclHostRole $data
    if ($status -cne 'PendingGroupSynchronization') {
        $runtime.gate = 'PostRoleMetadataReadback'
        $postReply = & $data.io.Graph $data
        $proof = Read-LeafAclHostNativeProof $data
        $postGroup = Get-LeafAclHostCloudGroup $postReply $proof.snapshot.ownedGroup.sidSha256 $data.plan.originalGroupId
        $state = & $data.io.Read $data 'role-state'
        if ($null -eq $postGroup -or $postGroup.id -ine $state.owned.principalId) { throw 'NativeCloudGroupChangedAfterGrant' }
    }
    Assert-LeafAclHostFrozen $data
    if ($runtime.directoryWrites -ne 0 -or $runtime.guestRequests -ne 0 -or $runtime.syncRequests -ne 0) { throw 'RoleOnlyOperationBoundaryChanged' }
    [pscustomobject]@{ Status = $status; RoleAssignmentRequests = $runtime.roleRequests; RoleAssignmentsMade = $runtime.roleAssignmentsMade; MetadataReadCount = $runtime.metadataReads; DirectoryWrites = 0; GuestRequests = 0; SyncRequests = 0; AclWrites = 0; CredentialsRead = $false; RawOptionalFlagWasNull = $data.rawOptionalFlagWasNull; IndependentClearanceEstablished = $data.independentClearanceEstablished }
} catch {
    [pscustomobject]@{ Status = 'Blocked'; FailureClass = 'ProfileAclRoleCompletionStopped'; Gate = $runtime.gate; ErrorLine = $_.InvocationInfo.ScriptLineNumber; RoleAssignmentRequests = $runtime.roleRequests; RoleAssignmentsMade = $runtime.roleAssignmentsMade; MetadataReadCount = $runtime.metadataReads; DirectoryWrites = $runtime.directoryWrites; GuestRequests = $runtime.guestRequests; SyncRequests = $runtime.syncRequests; AclWrites = 0; CredentialsRead = $false; RawOptionalFlagWasNull = ($data -and $data.rawOptionalFlagWasNull); IndependentClearanceEstablished = ($data -and $data.independentClearanceEstablished); RawErrorReturned = $false }
    exit 1
} finally {
    if ($data -and $data.files) { foreach ($entry in $data.files.Values) { $entry.stream.Dispose() } }
    if ($lock) { $lock.Dispose() }
}