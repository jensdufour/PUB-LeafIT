#requires -Version 7.6
[CmdletBinding()]
param(
    [ValidateSet('Preview','Apply','Verify','CheckOnly')][string]$Mode = 'Preview',
    [switch]$OperatorApproved,
    [switch]$RecordApproval,
    [switch]$ReconcileReadback,
    [string]$OriginalHostSourcePath,
    [string]$OriginalGuestSourcePath,
    [string]$OriginalApprovalPath,
    [string]$OriginalHostStatePath,
    [string]$ExpectedRunHistorySha256
)

$ErrorActionPreference = 'Stop'
if ($RecordApproval -and ($Mode -cne 'Preview' -or -not $OperatorApproved)) { throw 'Matching approval recording requires explicit Preview and operator confirmation.' }
if ($Mode -ceq 'Apply' -and -not $OperatorApproved) { throw 'Matching Apply requires explicit selected existing-account confirmation.' }
if ($ReconcileReadback -and ($Mode -cne 'Verify' -or -not $OperatorApproved -or $RecordApproval -or $ExpectedRunHistorySha256 -cnotmatch '^[A-F0-9]{64}$')) { throw 'Exact completed-run reconciliation requires explicit Verify, operator confirmation and the inspected run digest.' }
if ($OperatorApproved -and $Mode -cne 'Apply' -and -not $RecordApproval -and -not $ReconcileReadback) { throw 'Operator approval is only accepted for recording, explicit Apply or readback reconciliation.' }
if (-not $ReconcileReadback -and ($OriginalHostSourcePath -or $OriginalGuestSourcePath -or $OriginalApprovalPath -or $OriginalHostStatePath -or $ExpectedRunHistorySha256)) { throw 'Original-source/history inputs are only permitted for explicit readback reconciliation.' }
$root = Split-Path $PSScriptRoot -Parent
$libraryPath = Join-Path $PSScriptRoot 'Deploy-PilotCounterpart.ps1'
$corePath = Join-Path $PSScriptRoot 'sync/Invoke-PilotRehearsal.ps1'
$guestPath = Join-Path $PSScriptRoot 'sync/Sync-PilotAccounts.ps1'
$creationPath = Join-Path $PSScriptRoot 'dc/Configure-PilotCanary.ps1'
$tokens = $null; $parseErrors = $null
$extractorAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'Enable-PilotCounterpart.ps1'),[ref]$tokens,[ref]$parseErrors)
$extractor = @($extractorAst.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-LeafEnableFunctions'},$true))
if ($parseErrors.Count -or $extractor.Count -ne 1) { throw 'The reviewed source helper extractor is unavailable.' }
. ([scriptblock]::Create($extractor[0].Extent.Text))
foreach ($text in (Get-LeafEnableFunctions $libraryPath @('Get-LeafCanaryHostHash','Save-LeafCanaryHostJournal','Get-LeafCanaryGraphReview','Connect-LeafCanaryGraphReader','Assert-LeafCanaryCloudUser','Test-LeafCanaryCloudReadiness'))) { . ([scriptblock]::Create($text)) }
. (Join-Path $root 'collaboration/exchange/Addresses.ps1')
$guestText = [IO.File]::ReadAllText($guestPath)
$guestAst = [Management.Automation.Language.Parser]::ParseInput($guestText,[ref]$tokens,[ref]$parseErrors)
if ($parseErrors.Count -or -not $guestAst.ParamBlock) { throw 'The exact selected-account matching guest does not parse.' }
$helpers = @(Get-LeafEnableFunctions $corePath @('Get-LeafRehearsalHash','Get-LeafRehearsalScope','Get-LeafRehearsalPendingDelta'))
$journals = @(Get-LeafEnableFunctions $creationPath @('Save-LeafCanaryJournal','Get-LeafCanaryJournalRoot'))
$journals[1] = $journals[1].Replace('Get-LeafCanaryJournalRoot','Get-LeafMatchJournalRoot').Replace("'LeafIT-PilotCanary'","'LeafIT-PilotAccountMatching'")
$guestScript = $guestText.Insert($guestAst.ParamBlock.Extent.EndOffset,("`n" + (($helpers + $journals) -join "`n") + "`n"))
$guestHash = Get-LeafCanaryHostHash $guestScript.Replace("`r`n","`n")

function Read-LeafMatchResult {
    param($Reply)
    $text = @($Reply.Value | ForEach-Object { $_.Message }) -join "`n"
    $markers = [regex]::Matches($text,'(?m)^LEAFIT_ACCOUNT_MATCH=(?<json>\{[^\r\n]*\})\s*$')
    if ($markers.Count -ne 1) { throw 'The bounded exact account-matching result marker is absent; raw output withheld.' }
    $result = $markers[0].Groups['json'].Value | ConvertFrom-Json -AsHashtable -DateKind String
    if ($result.status -ceq 'Stopped') { throw ('The exact matching guest stopped at safe source line ' + [string]$result.errorLine + '; no replay or fallback is allowed.') }
    return $result
}

function Assert-LeafMatchingApproval {
    param($Approval, [Collections.IDictionary]$Bindings)
    if ($Approval.scope -cne 'MatchExistingBabakSAndAndreLCloudAccountsOnly' -or $Approval.executionApproved -isnot [bool] -or -not $Approval.executionApproved -or $Approval.approvalLifetime -cne 'UntilRevoked' -or $Approval.Count -ne $Bindings.Count + 3) { throw 'Exact source/target/existing-object-bound matching approval is required.' }
    foreach ($entry in $Bindings.GetEnumerator()) { if ([string]$entry.Value -cnotmatch '^[A-F0-9]{64}$' -or $Approval[$entry.Key] -cne $entry.Value) { throw 'The exact matching approval differs from reviewed native/cloud/mailbox/source bindings.' } }
}

function Assert-LeafMatchingCloudPreservation {
    param($Baseline, $Current)
    if (@($Baseline.Users).Count -ne 2 -or @($Current.Users).Count -ne 2 -or $Current.AllUserIdsSha256 -cne $Baseline.AllUserIdsSha256) { throw 'The complete original cloud user-ID inventory changed.' }
    foreach ($oldUser in $Baseline.Users) {
        $matches = @($Current.Users | Where-Object { $_.Alias -ceq $oldUser.Alias })
        if ($matches.Count -ne 1) { throw 'An original selected cloud identity is absent or ambiguous.' }
        $user = $matches[0]
        if ($user.CloudObjectId -cne $oldUser.CloudObjectId -or $user.ExchangeGuid -cne $oldUser.ExchangeGuid -or $user.PrimarySmtp -ine $oldUser.PrimarySmtp -or $user.LicensesSha256 -cne $oldUser.LicensesSha256 -or $user.MfaMethodsSha256 -cne $oldUser.MfaMethodsSha256 -or -not (Test-LeafAddressPreservation @($oldUser.Addresses) @($user.Addresses))) { throw 'Original cloud/mailbox/full address/license/MFA preservation failed.' }
    }
}

function Assert-LeafMatchingNativeWriterPreserved {
    param([string]$Original, [string]$Candidate)
    $surfaces = @(foreach ($source in @($Original,$Candidate)) {
        $lex = $null; $errorsFound = $null
        $ast = [Management.Automation.Language.Parser]::ParseInput($source,[ref]$lex,[ref]$errorsFound)
        if ($errorsFound.Count) { throw 'A retained matching source does not parse.' }
        $surface = [ordered]@{}
        foreach ($name in @('Read-LeafMatchXml','Get-LeafMatchXmlValues','Assert-LeafExactMatchProposals')) { $nodes = @($ast.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name},$true)); if ($nodes.Count -ne 1) { throw 'A protected matching validation helper is ambiguous.' }; $surface[$name] = $nodes[0].Extent.Text.Replace("`r`n","`n") }
        foreach ($name in @('$first','$domainDn','$containers','$check','$getObjects','$sequence','$profileName','$taskType','$selected','$profiles','$clock')) { $nodes = @($ast.FindAll({param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -ceq $name},$true)); if ($nodes.Count -ne 1) { throw 'A protected matching target/profile guard is ambiguous.' }; $surface[$name] = $nodes[0].Extent.Text.Replace("`r`n","`n") }
        $writers = @($ast.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Invoke-ADSyncRunProfile'},$true))
        if ($writers.Count -ne 1) { throw 'The sole native profile execution route differs.' }; $surface.nativeWriter = $writers[0].Extent.Text.Replace("`r`n","`n")
        $surface
    })
    if ((ConvertTo-Json -InputObject $surfaces[0] -Depth 6 -Compress) -cne (ConvertTo-Json -InputObject $surfaces[1] -Depth 6 -Compress)) { throw 'Readback recovery changed a protected native writer, scope, target or profile selection.' }
}

function Read-LeafMatchingBoundDefinition {
    param([string]$GeneratedText, [Collections.IDictionary]$Frame, [string]$ExpectedSha256)
    if ($Frame.Count -ne 2 -or $Frame.schemaVersion -ne 1 -or $Frame.definitionBase64 -isnot [string] -or $Frame.definitionBase64.Length -gt 65536 -or $ExpectedSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'The retained exact nonsecret definition frame is invalid.' }
    $text = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Frame.definitionBase64))
    if ((Get-LeafCanaryHostHash $text) -cne $ExpectedSha256 -or -not [Text.Json.Nodes.JsonNode]::DeepEquals([Text.Json.Nodes.JsonNode]::Parse($GeneratedText),[Text.Json.Nodes.JsonNode]::Parse($text))) { throw 'The exact approved definition bytes or current directory/cloud definition values differ.' }
    return $text
}

if ($Mode -ceq 'CheckOnly') {
    $checks = & ([scriptblock]::Create($guestScript)) -Mode CheckOnly
    if ($checks.OfflineChecksPassed -ne $true) { throw 'The actual composed matching guest failed its export-scope fixture.' }
    $hash = Get-LeafCanaryHostHash 'NON_CREDENTIAL_EXISTING_ACCOUNT_BINDING'
    $receipt = @{scope='MatchExistingBabakSAndAndreLCloudAccountsOnly';executionApproved=$true;approvalLifetime='UntilRevoked';definitionSha256=$hash}
    Assert-LeafMatchingApproval $receipt @{definitionSha256=$hash}
    $receipt.executionApproved=$false;$rejected=$false;try{Assert-LeafMatchingApproval $receipt @{definitionSha256=$hash}}catch{$rejected=$true}
    if(-not $rejected){throw 'A revoked matching approval escaped refusal.'}
    $baseline = @{AllUserIdsSha256=$hash;Users=@(foreach($alias in @('BabakS','AndreL')){@{Alias=$alias;CloudObjectId=('NON_CREDENTIAL_CLOUD_'+$alias);ExchangeGuid=('NON_CREDENTIAL_MAILBOX_'+$alias);PrimarySmtp=($alias+'@example.invalid');Addresses=@(('SMTP:'+$alias+'@example.invalid'),'SPO:NON_CREDENTIAL_SERVICE_ADDRESS');LicensesSha256=$hash;MfaMethodsSha256=$hash}})}
    $current = ($baseline|ConvertTo-Json -Depth 8 -Compress)|ConvertFrom-Json -AsHashtable
    Assert-LeafMatchingCloudPreservation $baseline $current
    foreach($field in @('CloudObjectId','ExchangeGuid','LicensesSha256','MfaMethodsSha256','Addresses')){$invalid=($baseline|ConvertTo-Json -Depth 8 -Compress)|ConvertFrom-Json -AsHashtable;if($field -ceq 'Addresses'){$invalid.Users[0].Addresses=@($invalid.Users[0].Addresses[0])}else{$invalid.Users[0][$field]='NON_CREDENTIAL_CHANGED'};$rejected=$false;try{Assert-LeafMatchingCloudPreservation $baseline $invalid}catch{$rejected=$true};if(-not$rejected){throw 'A cloud/mailbox/license/MFA/service-address change escaped preservation refusal.'}}
    Assert-LeafMatchingNativeWriterPreserved $guestText $guestText
    $legacyDefinition = '{"Users":[{"Alias":"NON_CREDENTIAL_FIRST","Native":{"first":1,"second":2}},{"Alias":"NON_CREDENTIAL_SECOND"}]}'
    $reorderedDefinition = '{"Users":[{"Native":{"second":2,"first":1},"Alias":"NON_CREDENTIAL_FIRST"},{"Alias":"NON_CREDENTIAL_SECOND"}]}'
    $frame = @{schemaVersion=1;definitionBase64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($legacyDefinition))}
    $definitionDigest = Get-LeafCanaryHostHash $legacyDefinition
    if ((Read-LeafMatchingBoundDefinition $reorderedDefinition $frame $definitionDigest) -cne $legacyDefinition) { throw 'Exact approved definition bytes were not retained across harmless key ordering.' }
    foreach ($invalid in @($reorderedDefinition.Replace('"second":2','"second":3'),$reorderedDefinition.Replace('NON_CREDENTIAL_FIRST','NON_CREDENTIAL_CHANGED'),'{"Users":[{"Alias":"NON_CREDENTIAL_SECOND"},{"Alias":"NON_CREDENTIAL_FIRST","Native":{"first":1,"second":2}}]}')) {
        $rejected=$false;try{$null=Read-LeafMatchingBoundDefinition $invalid $frame $definitionDigest}catch{$rejected=$true};if(-not$rejected){throw 'A changed definition value/identity/array order escaped exact-definition refusal.'}
    }
    $hostAst=[Management.Automation.Language.Parser]::ParseFile($PSCommandPath,[ref]$tokens,[ref]$parseErrors)
    $condition='$ReconcileReadback -and $hostState.phase -ceq ''Complete'' -and -not $hostState.pendingOperation'
    $completedRepair=@($hostAst.FindAll({param($node) $node -is [Management.Automation.Language.IfStatementAst] -and $node.Clauses.Count -eq 1 -and ($node.Clauses[0].Item1.Extent.Text -replace '\s','') -ceq ($condition -replace '\s','')},$true))
    if($parseErrors.Count -or $completedRepair.Count -ne 1){throw 'The completed host-only recovery branch is ambiguous.'}
    foreach($command in @($completedRepair[0].FindAll({param($node) $node -is [Management.Automation.Language.CommandAst]},$true))){if($command.GetCommandName() -match '^(Start-|Stop-|Restart-|Set-|New-AD|Remove-|Connect-|Invoke-ADSync)'){throw 'Completed host readback contains a power/directory/auth/engine writer.'};if($command.CommandElements[0].Extent.Text -ceq '$callGuest' -and $command.CommandElements[1].Extent.Text -cnotin @('''Preview''','''Verify''')){throw 'Completed host readback cannot submit a native profile.'}}
    $commands=@($guestAst.FindAll({param($node)$node -is [Management.Automation.Language.CommandAst]},$true)|ForEach-Object{$_.GetCommandName()})
    if(@($commands|Where-Object{$_ -match '^(Set-AD|New-AD|Remove-AD|Start-ADSync|Set-ADSync|Invoke-ADSyncCSObjectPassword|Connect-|Invoke-RestMethod|Invoke-WebRequest)'}).Count){throw 'The matching guest has an unexpected password/anchor/directory/policy/cycle writer.'}
    [pscustomobject]@{OfflineChecksPassed=$true;ActualComposedExactExistingAccountGateVerified=$true;RevocationAndNoPasswordAnchorCycleWritersVerified=$true;NoTargetOrCredentialAccess=$true}
    return
}

. (Join-Path $PSScriptRoot 'Target.ps1')
$lock = $null
try {
    $target = Read-LeafPrivateTarget $root
    Assert-LeafTargetContext $target (Get-AzContext)
    $privateRoot=Join-Path $root 'private/identity/sync'
    $paths=@{plan=(Join-Path $privateRoot 'pilot-ad-counterpart-review-plan.json');proof=(Join-Path $privateRoot 'pilot-matching-preflight-current.json');handoff=(Join-Path $privateRoot 'autopilot-continuation-handoff.json');operator=(Join-Path $privateRoot 'pilot-nerdio-rbac-observation.json');pairApproval=(Join-Path $privateRoot 'pilot-counterparts-approval.json');pairState=(Join-Path $privateRoot 'pilot-counterparts-state.json');pairMailbox=(Join-Path $privateRoot 'pilot-counterparts-mailbox-baseline.json');pairVerification=(Join-Path $privateRoot 'pilot-counterparts-verification.json');oldRehearsalApproval=(Join-Path $privateRoot 'pilot-rehearsal-approval.json');approval=(Join-Path $privateRoot 'pilot-account-matching-approval.json');state=(Join-Path $privateRoot 'pilot-account-matching-state.json');baseline=(Join-Path $privateRoot 'pilot-account-matching-baseline.json');preview=(Join-Path $privateRoot 'pilot-account-matching-preview.json');verification=(Join-Path $privateRoot 'pilot-account-matching-verification.json');lock=(Join-Path $privateRoot 'canary-host.lock')}
    foreach($path in $paths.Values){git -C $root check-ignore --quiet -- $path;if($LASTEXITCODE -ne 0){throw 'A matching input/checkpoint is not ignored.'};$tracked=@(git -C $root ls-files -- $path);if($LASTEXITCODE -ne 0 -or $tracked.Count -or ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint))){throw 'A matching input/checkpoint is tracked or unsafe.'}}
    $lock=[IO.File]::Open($paths.lock,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $plan=[IO.File]::ReadAllText($paths.plan)|ConvertFrom-Json -AsHashtable -DateKind String
    $pair=[IO.File]::ReadAllText($paths.pairState)|ConvertFrom-Json -AsHashtable -DateKind String
    $pairApproval=[IO.File]::ReadAllText($paths.pairApproval)|ConvertFrom-Json -AsHashtable -DateKind String
    $pairProof=[IO.File]::ReadAllText($paths.pairVerification)|ConvertFrom-Json -AsHashtable -DateKind String
    $old=[IO.File]::ReadAllText($paths.oldRehearsalApproval)|ConvertFrom-Json -AsHashtable -DateKind String
    if($pair.phase -cne 'Complete' -or -not $pairProof.nativeReadback.bothDcReadbacksAndCredentialsVerified -or $pairProof.nativeReadback.status -cne 'NoChange'){throw 'The exact two-user AD identity/credential zero-write verification is required.'}
    $inputs=@{};$keys=@('TARGET_LOCATION','TARGET_REGION_CODE','TARGET_INSTANCE')
    foreach($line in [IO.File]::ReadAllLines((Join-Path $root '.env'))){$entry=[regex]::Match($line,'^\s*(?<key>TARGET_[A-Z0-9_]+)\s*=\s*(?<value>.*)$');if($entry.Success -and $entry.Groups['key'].Value -cin $keys){$key=$entry.Groups['key'].Value;if($inputs.ContainsKey($key)){throw 'A selected target input is duplicated.'};$inputs[$key]=$entry.Groups['value'].Value.Trim().Trim([char]34,[char]39)}}
    if($inputs.TARGET_LOCATION -cne 'swedencentral' -or $inputs.TARGET_REGION_CODE -cne 'swc' -or $inputs.TARGET_INSTANCE -notmatch '^\d{1,3}$'){throw 'The exact selected target region/instance differs.'}
    $groupName='rg-identity-'+$inputs.TARGET_REGION_CODE+'-'+$inputs.TARGET_INSTANCE
    $machines=@{}
    foreach($role in @('dc1','dc2','sync')){$name='vm-identity-'+$inputs.TARGET_REGION_CODE+'-'+$inputs.TARGET_INSTANCE+'-'+$role;$vm=Get-AzVM -ResourceGroupName $groupName -Name $name -ErrorAction Stop;$power=Get-AzVM -ResourceGroupName $groupName -Name $name -Status -ErrorAction Stop;if($vm.Id -ine ('/subscriptions/'+$target.TARGET_SUBSCRIPTION_ID+'/resourceGroups/'+$groupName+'/providers/Microsoft.Compute/virtualMachines/'+$name) -or $vm.Tags['workload'] -cne 'identity' -or $vm.Tags['managed-by'] -cne 'bicep' -or @($power.Statuses|Where-Object{$_.Code -ceq 'PowerState/running'}).Count -ne 1){throw 'An exact original matching VM is not already running.'};$machines[$role]=$vm}
    if(-not(Get-MgContext)){throw 'The reviewed native Graph session is required; no automatic sign-in or fallback is attempted.'}
    $review=Get-LeafCanaryGraphReview ([IO.File]::ReadAllText($paths.handoff)|ConvertFrom-Json -AsHashtable -DateKind String) ([IO.File]::ReadAllText($paths.operator)|ConvertFrom-Json -AsHashtable -DateKind String)
    $null=Connect-LeafCanaryGraphReader $target $review
    $connections=@(Get-ConnectionInformation|Where-Object{$_.State -ceq 'Connected'})
    if($connections.Count -ne 1 -or $connections[0].TenantID -ine $target.TARGET_TENANT_ID){throw 'The native original-tenant Exchange session is required.'}
    $command=Get-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines.dc1.Name -RunCommandName 'ConfigurePilotCounterparts' -Expand 'instanceView' -ErrorAction Stop
    $definitions=@($command.Parameters|Where-Object{$_.Name -ceq 'DefinitionBase64'})
    if($definitions.Count -ne 1){throw 'The explicit nonsecret original pair definition is unavailable; protected parameters are not read.'}
    $encodedPair=[string]$definitions[0].Value
    $pairText=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($encodedPair))
    if((Get-LeafCanaryHostHash $pairText) -cne $pairApproval.definitionSha256){throw 'The original submitted pair definition differs from approval.'}
    $pairDefinition=$pairText|ConvertFrom-Json -AsHashtable -DateKind String
    $firstText=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($pairDefinition.OriginalCanaryDefinitionBase64))
    $firstDefinition=$firstText|ConvertFrom-Json -AsHashtable -DateKind String
    $inspectorText=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'dc/Test-PilotCounterpartsState.ps1'))
    $inspectorAst=[Management.Automation.Language.Parser]::ParseInput($inspectorText,[ref]$tokens,[ref]$parseErrors)
    $rootHelper=@(Get-LeafEnableFunctions $creationPath @('Get-LeafCanaryJournalRoot'))[0].Replace('Get-LeafCanaryJournalRoot','Get-LeafPairPendingJournalRoot').Replace("'LeafIT-PilotCanary'","'LeafIT-PilotCounterparts'")
    $inspector=$inspectorText.Insert($inspectorAst.ParamBlock.Extent.EndOffset,("`n"+$rootHelper+"`n"))
    $reply=Invoke-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines.dc1.Name -CommandId RunPowerShellScript -ScriptString $inspector -Parameter @{Mode='Inspect';DefinitionBase64=$encodedPair;ExpectedDefinitionSha256=$pairApproval.definitionSha256;ExpectedComputerSha256=$pairApproval.computerSha256;ExpectedDomainSha256=$pairApproval.domainSha256;ExpectedSubmittedSourceSha256=$pairApproval.guestSourceSha256} -ErrorAction Stop
    $text=@($reply.Value|ForEach-Object{$_.Message}) -join "`n";$markers=[regex]::Matches($text,'(?m)^LEAFIT_PAIR_STATE=(?<json>\{[^\r\n]*\})\s*$')
    if($markers.Count -ne 1){throw 'The exact scoped native AD identity-proof marker is absent.'}
    $adProof=$markers[0].Groups['json'].Value|ConvertFrom-Json -AsHashtable -DateKind String
    if($adProof.status -cne 'ReadOnlyExactPairPendingState' -or $adProof.nativePhase -cne 'Complete' -or $adProof.pilotGroupMemberCount -ne 2){throw 'The exact two native users and group membership are not proven.'}
    $users=@(foreach($alias in @('BabakS','AndreL')){$identity=@($adProof.selectedUsers|Where-Object{$_.logicalAlias -ceq $alias});if($identity.Count -ne 1 -or -not $identity[0].enabled -or -not $identity[0].expectedOwnershipMarkerMatches -or -not $identity[0].exactIdentityFieldsMatch -or -not $identity[0].exactFullAddressSetMatches -or -not $identity[0].unprivilegedNormalPolicy -or -not $identity[0].consistencyGuidUnset){throw 'The original scoped AD identity/address/policy/anchor proof differs.'};$native=($firstText|ConvertFrom-Json -AsHashtable -DateKind String);if($alias -ceq 'AndreL'){$native.user=$pairDefinition.SecondUser};@{Alias=$alias;NativeDefinition=$native;NativeGuidSha256=$identity[0].nativeObjectGuidSha256;NativeSidExactSha256=$identity[0].nativeSidSha256;OwnershipMarker=if($alias -ceq 'BabakS'){'LeafIT disabled pilot canary; definition='+(Get-LeafCanaryHostHash $firstText)}else{'LeafIT pilot AD counterpart; alias=AndreL; definition='+$pairApproval.definitionSha256}}})
    $appProof=[IO.File]::ReadAllText((Join-Path $privateRoot 'pilot-rehearsal-cloud-import-repair.json'))|ConvertFrom-Json -AsHashtable -DateKind String
    $definition=[ordered]@{schemaVersion=1;Users=$users;GroupOwnershipMarker=('LeafIT disabled pilot canary; definition='+(Get-LeafCanaryHostHash $firstText));ExclusionsSha256=$old.exclusionsSha256;ConnectorIdsSha256=$old.connectorIdsSha256;NativeApplicationIdSha256=$appProof.targetAppProof.nativeApplicationIdSha256}
    $definitionText=ConvertTo-Json -InputObject $definition -Depth 20 -Compress
    $definitionPath=$paths.approval+'.definition.json'
    if($RecordApproval -or [IO.File]::Exists($definitionPath)){
        git -C $root check-ignore --quiet -- $definitionPath;if($LASTEXITCODE -ne 0){throw 'The exact nonsecret definition artifact is not ignored.'};$tracked=@(git -C $root ls-files -- $definitionPath);if($LASTEXITCODE -ne 0 -or $tracked.Count -or ((Test-Path -LiteralPath $definitionPath) -and ((Get-Item -LiteralPath $definitionPath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint))){throw 'The exact definition artifact is tracked or unsafe.'}
        if(-not[IO.File]::Exists($definitionPath)){if([IO.File]::Exists($paths.approval) -or [IO.File]::Exists($paths.state)){throw 'Retain the exact original approved definition before reconciling an existing receipt; do not adopt generated ordering.'};Save-LeafCanaryHostJournal ([ordered]@{schemaVersion=1;definitionBase64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($definitionText))}) $definitionPath}
        if((Get-Item -LiteralPath $definitionPath -Force).Length -gt 98304){throw 'The exact nonsecret definition artifact exceeds its bound.'}
        $definitionFrame=[IO.File]::ReadAllText($definitionPath)|ConvertFrom-Json -AsHashtable -DateKind String
        $expectedDefinition=if([IO.File]::Exists($paths.approval)){([IO.File]::ReadAllText($paths.approval)|ConvertFrom-Json -AsHashtable -DateKind String).definitionSha256}else{Get-LeafCanaryHostHash $definitionText}
        $definitionText=Read-LeafMatchingBoundDefinition $definitionText $definitionFrame $expectedDefinition
    }
    $definitionHash=Get-LeafCanaryHostHash $definitionText
    $encodedDefinition=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($definitionText))
    $computerHash=Get-LeafCanaryHostHash ([string]$machines.sync.OSProfile.ComputerName).ToLowerInvariant()
    $getCloudSnapshot={
        $rows=@(foreach($persona in $plan.selectedPersonas){$original=$persona.currentExchangeUserAndMailboxBaseline;$user=Invoke-LeafTargetGraph $target ('/v1.0/users/'+[uri]::EscapeDataString([string]$original.cloudObjectId)+'?$select=id,userPrincipalName,accountEnabled,mail,proxyAddresses,onPremisesSyncEnabled,onPremisesImmutableId,onPremisesSecurityIdentifier,assignedLicenses');$mailbox=Get-EXOMailbox -Identity ([string]$original.cloudObjectId) -Properties ExchangeGuid,ExternalDirectoryObjectId,EmailAddresses,PrimarySmtpAddress -ErrorAction Stop;if($user.id -ine $original.cloudObjectId -or $user.userPrincipalName -ine $original.userPrincipalName -or $user.accountEnabled -ne $true -or [string]$mailbox.ExternalDirectoryObjectId -ine $original.cloudObjectId -or [string]$mailbox.ExchangeGuid -ine $original.exchangeGuid -or [string]$mailbox.PrimarySmtpAddress -ine $original.primarySmtpAddress -or -not(Test-LeafAddressPreservation @($original.emailAddresses) @($mailbox.EmailAddresses|ForEach-Object{[string]$_}))){throw 'An original cloud ID/mailbox GUID/primary/full historical address set changed.'};$licenses=@($user.assignedLicenses|ForEach-Object{[ordered]@{skuId=[string]$_.skuId;disabledPlans=@($_.disabledPlans|Sort-Object)}}|Sort-Object skuId);$methods=@(Get-LeafTargetGraphCollection $target ('/v1.0/users/'+[uri]::EscapeDataString([string]$original.cloudObjectId)+'/authentication/methods'));$methodIds=@($methods|ForEach-Object{[string]$_.id+'|'+[string]$_.'@odata.type'}|Sort-Object -CaseSensitive);@{Alias=$persona.logicalAlias;CloudObjectId=[string]$user.id;ExchangeGuid=[string]$mailbox.ExchangeGuid;PrimarySmtp=[string]$mailbox.PrimarySmtpAddress;Addresses=@($mailbox.EmailAddresses|ForEach-Object{[string]$_});LicensesSha256=(Get-LeafCanaryHostHash (ConvertTo-Json -InputObject $licenses -Depth 8 -Compress));MfaMethodsSha256=(Get-LeafCanaryHostHash ($methodIds -join "`n"));SyncEnabled=$user.onPremisesSyncEnabled -eq $true;SourceAnchorSha256=if($user.onPremisesImmutableId){Get-LeafCanaryHostHash ([string]$user.onPremisesImmutableId)}else{''};SidSha256=if($user.onPremisesSecurityIdentifier){Get-LeafCanaryHostHash ([string]$user.onPremisesSecurityIdentifier).ToLowerInvariant()}else{''}}})
        $all=@(Get-LeafTargetGraphCollection $target '/v1.0/users?$select=id,userPrincipalName,mail,proxyAddresses,onPremisesSyncEnabled')
        foreach($persona in $plan.selectedPersonas){$original=$persona.currentExchangeUserAndMailboxBaseline;$matches=@($all|Where-Object{$_.userPrincipalName -ieq $original.userPrincipalName -or $_.mail -ieq $original.primarySmtpAddress -or @($_.proxyAddresses|Where-Object{$_ -iin @($original.emailAddresses)}).Count});if($matches.Count -ne 1 -or $matches[0].id -ine $original.cloudObjectId){throw 'A selected cloud identity/address is absent, duplicated or mapped to another ID.'}}
        return @{Users=$rows;AllUserIdsSha256=(Get-LeafCanaryHostHash ((@($all|ForEach-Object{[string]$_.id}|Sort-Object -CaseSensitive)) -join "`n"));UserCount=$all.Count}
    }
    $snapshot=& $getCloudSnapshot
    if([IO.File]::Exists($paths.baseline)){$baseline=[IO.File]::ReadAllText($paths.baseline)|ConvertFrom-Json -AsHashtable -DateKind String;if($baseline.definitionSha256 -cne $definitionHash){throw 'The exact matching baseline belongs to another native definition.'};Assert-LeafMatchingCloudPreservation $baseline.snapshot $snapshot}
    else{$baseline=@{definitionSha256=$definitionHash;snapshot=$snapshot};Save-LeafCanaryHostJournal $baseline $paths.baseline}
    $hostState=if([IO.File]::Exists($paths.state)){[IO.File]::ReadAllText($paths.state)|ConvertFrom-Json -AsHashtable -DateKind String}else{@{phase='Prepared';pendingOperation='';completedOperations=@();definitionSha256=$definitionHash}}
    $checkCloudBeforeExport={
        $proof=[IO.File]::ReadAllText($paths.proof)|ConvertFrom-Json -AsHashtable -DateKind String
        $request={param($Path)Invoke-LeafTargetGraph $target $Path};$collection={param($Path)Get-LeafTargetGraphCollection $target $Path}
        $ready=Test-LeafCanaryCloudReadiness $target $plan $review $proof.completedCloudMatchingPreflight.matchingControlFlags $request $collection
        $controls=Invoke-LeafTargetGraph $target '/v1.0/directory/onPremisesSynchronization?$select=id,features'
        if($ready.status -cne 'LiveCloudReadinessVerified' -or $controls.value[0].features.blockSoftMatchEnabled -ne $false -or $controls.value[0].features.softMatchOnUpnEnabled -ne $true){throw 'The existing-account soft matching controls are not ready; no protection flags will be changed.'}
        $roleGroups=@(Get-LeafTargetGraphCollection $target ('/v1.0/groups?$filter='+[uri]::EscapeDataString('isAssignableToRole eq true')+'&$select=id'))
        if($roleGroups.Count){throw 'Role-assignable groups require explicit transitive eligibility review before matching.'}
        foreach($persona in $plan.selectedPersonas){$filter=[uri]::EscapeDataString("principalId eq '$($persona.currentExchangeUserAndMailboxBaseline.cloudObjectId)'");foreach($endpoint in @('roleAssignmentScheduleInstances','roleEligibilityScheduleInstances')){if(@(Get-LeafTargetGraphCollection $target ('/v1.0/roleManagement/directory/'+$endpoint+'?$filter='+$filter+'&$select=principalId')).Count){throw 'An assigned or eligible privileged role blocks selected-user matching.'}};$beta=Invoke-LeafTargetGraph $target ('/beta/users/'+[uri]::EscapeDataString([string]$persona.currentExchangeUserAndMailboxBaseline.cloudObjectId)+'?$select=id,onPremisesObjectIdentifier');$present=if($beta -is [Collections.IDictionary]){$beta.Contains('onPremisesObjectIdentifier')}else{'onPremisesObjectIdentifier' -cin @($beta.PSObject.Properties.Name)};if(-not $present -or -not[string]::IsNullOrEmpty([string]$beta.onPremisesObjectIdentifier)){throw 'The original explicit cloud identifier projection is missing or already mapped.'}}
    }
    if('CloudExport' -cnotin @($hostState.completedOperations) -and -not($ReconcileReadback -and $hostState.pendingOperation -ceq 'CloudExport')){$null=& $checkCloudBeforeExport}
    $bindings=[ordered]@{definitionSha256=$definitionHash;guestSourceSha256=$guestHash;hostSourceSha256=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash;parserSourceSha256=(Get-FileHash -LiteralPath $corePath -Algorithm SHA256).Hash;computerSha256=$computerHash;domainSha256=$old.domainSha256;baselineSha256=(Get-FileHash -LiteralPath $paths.baseline -Algorithm SHA256).Hash;pairStateSha256=(Get-FileHash -LiteralPath $paths.pairState -Algorithm SHA256).Hash;targetSha256=(Get-LeafCanaryHostHash (($target.TARGET_TENANT_ID,$target.TARGET_SUBSCRIPTION_ID,$machines.sync.Id,$machines.sync.VmId)|ConvertTo-Json -Compress))}
    $callGuest={param([string]$GuestMode,[string]$Step,[string]$Proposal='',$ReceiptOverride=$null,[switch]$ReadbackOnly)
        Assert-LeafTargetContext $target (Get-AzContext)
        $parameters=@{Mode=$GuestMode;Operation=$Step;DefinitionBase64=$encodedDefinition;ExpectedComputerSha256=$computerHash;ExpectedDomainSha256=$old.domainSha256;ExpectedSourceSha256=$guestHash}
        if($GuestMode -cne 'Preview'){$approval=if($ReceiptOverride){$ReceiptOverride}else{[IO.File]::ReadAllText($paths.approval)|ConvertFrom-Json -AsHashtable -DateKind String};Assert-LeafMatchingApproval $approval $bindings;$parameters.ApprovalBase64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $approval -Depth 10 -Compress)));$parameters.ExpectedProposalSha256=$Proposal}
        if($ReadbackOnly){if(-not$ReconcileReadback -or $GuestMode -cne 'Verify'){throw 'The original-source transition is readback only.'};$parameters.ReadbackReconciliation='Yes';$parameters.ExpectedPriorSourceSha256=$originalApproval.guestSourceSha256;$parameters.ExpectedRunHistorySha256=$ExpectedRunHistorySha256}
        $reply=Invoke-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines.sync.Name -CommandId RunPowerShellScript -ScriptString $guestScript -Parameter $parameters -ErrorAction Stop
        Read-LeafMatchResult $reply
    }
    if($ReconcileReadback -and $hostState.phase -ceq 'Complete' -and -not$hostState.pendingOperation){
        $archives=@{}
        foreach($entry in @(@{key='host';path=$OriginalHostSourcePath},@{key='guest';path=$OriginalGuestSourcePath},@{key='approval';path=$OriginalApprovalPath},@{key='state';path=$OriginalHostStatePath})){
            if(-not$entry.path){throw 'Exact completed-state original sources, receipt and state archives are required.'};$path=[IO.Path]::GetFullPath($entry.path);if(-not$path.StartsWith(($privateRoot+[IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase) -or -not[IO.File]::Exists($path) -or ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'A completed-state source archive is absent or unsafe.'};git -C $root check-ignore --quiet -- $path;if($LASTEXITCODE -ne 0){throw 'A completed-state source archive is not ignored.'};$tracked=@(git -C $root ls-files -- $path);if($LASTEXITCODE -ne 0 -or $tracked.Count){throw 'A completed-state source archive is tracked.'};$archives[$entry.key]=$path
        }
        $originalApproval=[IO.File]::ReadAllText($archives.approval)|ConvertFrom-Json -AsHashtable -DateKind String
        $completedStateHash=(Get-FileHash -LiteralPath $paths.state).Hash
        if((Get-FileHash -LiteralPath $archives.host).Hash -cne $originalApproval.hostSourceSha256 -or (Get-FileHash -LiteralPath $archives.guest).Hash -cne (Get-FileHash -LiteralPath $guestPath).Hash -or (Get-FileHash -LiteralPath $archives.state).Hash -cne $completedStateHash -or (Get-FileHash -LiteralPath $archives.approval).Hash -cne (Get-FileHash -LiteralPath $paths.approval).Hash -or $originalApproval.guestSourceSha256 -cne $guestHash -or $originalApproval.definitionSha256 -cne $definitionHash){throw 'The exact completed source/receipt/definition or unchanged native guest/state differs.'}
        $oldBindings=[ordered]@{};foreach($entry in $bindings.GetEnumerator()){$oldBindings[$entry.Key]=if($entry.Key -ceq 'hostSourceSha256'){$originalApproval.hostSourceSha256}else{$entry.Value}};Assert-LeafMatchingApproval $originalApproval $oldBindings
        $candidate=[ordered]@{};foreach($entry in $originalApproval.GetEnumerator()){$candidate[$entry.Key]=$entry.Value};$candidate.hostSourceSha256=$bindings.hostSourceSha256;Assert-LeafMatchingApproval $candidate $bindings
        $nativePreview=& $callGuest 'Preview' 'AdImport'
        if($nativePreview.nativeState -cne 'Complete' -or $nativePreview.pendingOperation -or @($nativePreview.view.pending).Count -or (@($nativePreview.view.nativeUsers) -join ',') -cne 'AndreL,BabakS'){throw 'The exact complete idle two-user native view without pending exports is not proven.'}
        foreach($user in $snapshot.Users){$expected=$hostState.expectedNativeIdentities[$user.Alias];if(-not$user.SyncEnabled -or -not$expected -or $user.SourceAnchorSha256 -cne $expected.sourceAnchorSha256 -or $user.SidSha256 -cne $expected.sidSha256){throw 'Completed host readback does not preserve the original cloud ID and exact native SID/anchor.'}}
        $verified=& $callGuest 'Verify' 'AdImport' '' $candidate
        if($verified.status -cne 'NoChange' -or $verified.profileWrites -ne 0 -or $verified.nativePhase -cne 'Complete' -or (@($verified.completedOperations) -join ',') -cne 'AdImport,AdSync,CloudSync,CloudExport,CloudConfirmImport' -or (Get-FileHash -LiteralPath $paths.state).Hash -cne $completedStateHash){throw 'The unchanged native complete-state readback did not prove exact zero-profile-write completion.'}
        if($ExpectedRunHistorySha256 -cne $hostState.lastNativeReadback.verifiedRun.runHistorySha256){throw 'The exact retained confirming-import history digest differs.'}
        $domainDn=(($firstDefinition.domainName -split '\.'|ForEach-Object{'DC='+$_}) -join ',')
        $historyReply=Invoke-AzVMRunCommand -ResourceGroupName $groupName -VMName $machines.sync.Name -CommandId RunPowerShellScript -ScriptString ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'sync/Test-PilotRehearsalState.ps1'))) -Parameter @{Mode='Inspect';Projection='State';ExpectedComputerSha256=$computerHash;ExpectedDomainSha256=$old.domainSha256;ExpectedDefinitionSha256=$old.definitionSha256;ExpectedNativeSourceSha256=$old.syncGuestSha256;ExpectedComputerOuSha256=(Get-LeafCanaryHostHash ('OU='+$firstDefinition.computerOuName+','+$domainDn).Trim().ToLowerInvariant())} -ErrorAction Stop
        $historyText=@($historyReply.Value|ForEach-Object{$_.Message}) -join "`n";$historyMarkers=[regex]::Matches($historyText,'(?m)^LEAFIT_REHEARSAL_STATE=(?<json>\{[^\r\n]*\})\s*$');if($historyMarkers.Count -ne 1){throw 'The exact read-only native history marker is absent.'};$history=$historyMarkers[0].Groups['json'].Value|ConvertFrom-Json -AsHashtable -DateKind String
        $cloudHistory=@($history.nativeRunHistory|Where-Object{$_.role -ceq 'Cloud'})
        if($history.status -cne 'ReadOnlyRetainedRehearsalState' -or -not$history.staged -or -not$history.schedulerDisabled -or -not$history.idle -or $cloudHistory.Count -ne 1 -or -not$cloudHistory[0].safeFields.IsRunComplete -or -not$cloudHistory[0].safeFields.exactConnectorMatches -or $cloudHistory[0].safeFields.RunProfileName -cne 'Delta Import' -or $cloudHistory[0].safeFields.Result -cne $hostState.lastNativeReadback.verifiedRun.result -or $cloudHistory[0].safeFields.runHistoryIdSha256 -cne $ExpectedRunHistorySha256){throw 'The latest native confirming import differs from exact retained completion; no host source rebind.'}
        $repairPath=Join-Path $privateRoot 'pilot-account-matching-definition-order-repair.json'
        git -C $root check-ignore --quiet -- $repairPath;if($LASTEXITCODE -ne 0){throw 'The completed-host metadata repair path is not ignored.'};$tracked=@(git -C $root ls-files -- $repairPath);if($LASTEXITCODE -ne 0 -or $tracked.Count -or [IO.File]::Exists($repairPath)){throw 'A completed-host metadata repair is tracked or already recorded; inspect without overwrite.'}
        Save-LeafCanaryHostJournal $candidate $paths.approval
        $repair=[ordered]@{status='CompletedMatchingHostDefinitionReadbackReconciled';checkedUtc=[DateTimeOffset]::UtcNow.ToString('o');originalHostSourceSha256=$originalApproval.hostSourceSha256;currentHostSourceSha256=$bindings.hostSourceSha256;originalDefinitionSha256=$definitionHash;exactApprovedDefinitionArtifactSha256=(Get-FileHash -LiteralPath $definitionPath).Hash;nativeGuestSourceUnchanged=$true;nativeAndHostCompletedStateUnchanged=$true;exactLatestConfirmingImportHistorySha256=$ExpectedRunHistorySha256;originalCloudMailboxAddressLicenseAndMfaPreserved=$true;profileWrites=0;nativeReadback=$verified}
        Save-LeafCanaryHostJournal $repair $repairPath
        $repair|ConvertTo-Json -Depth 10 -Compress
        return
    }
    if($ReconcileReadback){
        if($hostState.definitionSha256 -cne $definitionHash -or $hostState.pendingOperation -cnotin @('AdImport','AdSync','CloudSync','CloudExport','CloudConfirmImport')){throw 'An exact retained pending matching operation is required.'}
        $archives=@{}
        foreach($entry in @(@{key='host';path=$OriginalHostSourcePath},@{key='guest';path=$OriginalGuestSourcePath},@{key='approval';path=$OriginalApprovalPath},@{key='state';path=$OriginalHostStatePath})){
            if(-not$entry.path){throw 'All exact original source/receipt/intent archives are required.'};$path=[IO.Path]::GetFullPath($entry.path);if(-not$path.StartsWith(($privateRoot+[IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase) -or -not[IO.File]::Exists($path) -or ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'A recovery archive is absent or outside private non-reparse history.'};git -C $root check-ignore --quiet -- $path;if($LASTEXITCODE -ne 0){throw 'A recovery archive is not ignored.'};$tracked=@(git -C $root ls-files -- $path);if($LASTEXITCODE -ne 0 -or $tracked.Count){throw 'A recovery archive is tracked.'};$archives[$entry.key]=$path
        }
        $originalApproval=[IO.File]::ReadAllText($archives.approval)|ConvertFrom-Json -AsHashtable -DateKind String
        if((Get-FileHash -LiteralPath $archives.host).Hash -cne $originalApproval.hostSourceSha256 -or (Get-FileHash -LiteralPath $archives.state).Hash -cne (Get-FileHash -LiteralPath $paths.state).Hash -or (Get-FileHash -LiteralPath $archives.approval).Hash -cne (Get-FileHash -LiteralPath $paths.approval).Hash){throw 'The exact original host, unchanged pending intent or standing receipt differs.'}
        $originalGuest=[IO.File]::ReadAllText($archives.guest);$originalAst=[Management.Automation.Language.Parser]::ParseInput($originalGuest,[ref]$tokens,[ref]$parseErrors);if($parseErrors.Count){throw 'The original matching guest does not parse.'};$originalComposed=$originalGuest.Insert($originalAst.ParamBlock.Extent.EndOffset,("`n"+(($helpers+$journals) -join "`n")+"`n"));if((Get-LeafCanaryHostHash $originalComposed.Replace("`r`n","`n")) -cne $originalApproval.guestSourceSha256){throw 'The archived native source/helper composition differs from its exact receipt.'}
        Assert-LeafMatchingNativeWriterPreserved $originalGuest $guestText
        $oldBindings=[ordered]@{};foreach($entry in $bindings.GetEnumerator()){$oldBindings[$entry.Key]=if($entry.Key -cin @('hostSourceSha256','guestSourceSha256')){$originalApproval[$entry.Key]}else{$entry.Value}};Assert-LeafMatchingApproval $originalApproval $oldBindings
        $candidate=[ordered]@{};foreach($entry in $originalApproval.GetEnumerator()){$candidate[$entry.Key]=$entry.Value};$candidate.hostSourceSha256=$bindings.hostSourceSha256;$candidate.guestSourceSha256=$bindings.guestSourceSha256;Assert-LeafMatchingApproval $candidate $bindings
        $step=$hostState.pendingOperation;$verified=& $callGuest 'Verify' $step '' $candidate -ReadbackOnly
        if($verified.status -cne 'NativeMatchingProfileVerified' -or $verified.profileWrites -ne 0 -or $verified.verifiedRun.runHistorySha256 -cne $ExpectedRunHistorySha256){throw 'Exact zero-profile-write native readback was not proven.'}
        Save-LeafCanaryHostJournal $candidate $paths.approval
        $hostState.pendingOperation='';$hostState.completedOperations=@($hostState.completedOperations)+@($step);$hostState.phase=if(@($hostState.completedOperations).Count -eq 5){'Complete'}else{'KnownProgress'};$hostState.lastNativeReadback=$verified;$hostState.readbackReconciliation=@{operation=$step;originalGuestSourceSha256=$originalApproval.guestSourceSha256;originalHostSourceSha256=$originalApproval.hostSourceSha256;runHistorySha256=$ExpectedRunHistorySha256;profileWrites=0};Save-LeafCanaryHostJournal $hostState $paths.state
        [ordered]@{status='ExactCompletedMatchingProfileReconciled';operation=$step;checkedUtc=[DateTimeOffset]::UtcNow.ToString('o');profileWrites=0;cloudExportsReplayed=0;originalSourcesReceiptAndIntentPreserved=$true;nativeReadback=$verified}|ConvertTo-Json -Depth 10 -Compress
        return
    }
    $preview=& $callGuest 'Preview' 'AdImport'
    if($RecordApproval){if([IO.File]::Exists($paths.approval) -or [IO.File]::Exists($paths.state)){throw 'An existing matching receipt/state cannot be overwritten.'};$approval=[ordered]@{scope='MatchExistingBabakSAndAndreLCloudAccountsOnly';executionApproved=$true;approvalLifetime='UntilRevoked'};foreach($entry in $bindings.GetEnumerator()){$approval[$entry.Key]=$entry.Value};Assert-LeafMatchingApproval $approval $bindings;Save-LeafCanaryHostJournal $approval $paths.approval;[ordered]@{status='ExistingCloudAccountMatchingApprovalRecorded';nativePreview=$preview;cloudWrites=0;passwordReadOrUsed=$false}|ConvertTo-Json -Depth 10 -Compress;return}
    if($Mode -ceq 'Preview'){Save-LeafCanaryHostJournal @{native=$preview;bindings=$bindings;originalMailboxLicenseAndMfaPreserved=$true} $paths.preview;[ordered]@{status='ExactTwoExistingAccountMatchingPreview';nativePreview=$preview;originalMailboxLicenseAndMfaPreserved=$true;cloudWrites=0}|ConvertTo-Json -Depth 10 -Compress;return}
    $approval=[IO.File]::ReadAllText($paths.approval)|ConvertFrom-Json -AsHashtable -DateKind String;Assert-LeafMatchingApproval $approval $bindings
    if($hostState.definitionSha256 -cne $definitionHash -or $hostState.pendingOperation){throw 'A prior matching submission is uncertain or targets another definition; no replay.'}
    $profileWrites=0
    if($Mode -ceq 'Apply'){
        foreach($step in @('AdImport','AdSync','CloudSync','CloudExport','CloudConfirmImport')){
            if($step -cin @($hostState.completedOperations)){continue}
            $proposal=''
            if($step -ceq 'CloudExport'){$null=& $checkCloudBeforeExport;$snapshot=& $getCloudSnapshot;Assert-LeafMatchingCloudPreservation $baseline.snapshot $snapshot;$native=& $callGuest 'Preview' $step;$proposal=$native.view.proposalSha256;if(@($native.view.pending).Count -ne 3){throw 'The exact three-object existing-user/group export proposal is not ready.'};$hostState.expectedNativeIdentities=$native.view.nativeIdentities;$hostState.reviewedExportProposalSha256=$proposal}
            $hostState.phase='SubmissionPending';$hostState.pendingOperation=$step;Save-LeafCanaryHostJournal $hostState $paths.state
            $sent=& $callGuest 'Apply' $step $proposal
            if($sent.status -cne 'NativeMatchingProfileSubmitted'){throw 'The exact native profile submission did not return expected intent; no replay.'}
            $profileWrites += [int]$sent.profileWrites
            $verified=& $callGuest 'Verify' $step
            if($verified.status -cne 'NativeMatchingProfileVerified'){throw 'The exact native profile lacks verified history/readback; retain pending.'}
            $hostState.pendingOperation='';$hostState.completedOperations=@($hostState.completedOperations)+@($step);$hostState.phase=if(@($hostState.completedOperations).Count -eq 5){'Complete'}else{'KnownProgress'};$hostState.lastNativeReadback=$verified;Save-LeafCanaryHostJournal $hostState $paths.state
            if($step -ceq 'CloudExport'){
                $post=& $getCloudSnapshot
                foreach($user in $post.Users){$expected=$hostState.expectedNativeIdentities[$user.Alias];if(-not$user.SyncEnabled -or -not$expected -or $user.SourceAnchorSha256 -cne $expected.sourceAnchorSha256 -or $user.SidSha256 -cne $expected.sidSha256){throw 'The existing original cloud ID is not linked to the exact reviewed native SID/anchor after export; no fallback, deletion or repeated export.'}}
            }
        }
    }
    $final=& $getCloudSnapshot
    if($hostState.phase -cne 'Complete' -or @($final.Users|Where-Object{-not$_.SyncEnabled}).Count){throw 'Both exact original cloud accounts have not completed matching; no success is claimed.'}
    foreach($user in $final.Users){$expected=$hostState.expectedNativeIdentities[$user.Alias];if(-not$expected -or $user.SourceAnchorSha256 -cne $expected.sourceAnchorSha256 -or $user.SidSha256 -cne $expected.sidSha256){throw 'Final exact native source-anchor/SID matching is not proven for the original cloud object.'}}
    Assert-LeafMatchingCloudPreservation $baseline.snapshot $final
    $result=[ordered]@{status=if($profileWrites -gt 0){'TwoOriginalCloudAccountsMatched'}else{'NoChange'};checkedUtc=[DateTimeOffset]::UtcNow.ToString('o');profileWrites=$profileWrites;bothOriginalCloudIdsAndMailboxGuidsPreserved=$true;completeMailboxAddressesLicensesAndMfaPreserved=$true;completeCloudUserIdInventoryUnchanged=$true;duplicateUsersCreated=0;passwordHashSyncEnabledOrPasswordsChanged=$false;stagingAndSchedulesUnchanged=$true;nativeCompletedSteps=@($hostState.completedOperations);noHardMatchFallbackOrProtectionChanges=$true}
    Save-LeafCanaryHostJournal $result $paths.verification
    $result|ConvertTo-Json -Depth 8 -Compress
}finally{if($lock){$lock.Dispose()}}