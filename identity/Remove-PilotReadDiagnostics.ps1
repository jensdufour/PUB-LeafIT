#requires -Version 7.6
<#
.SYNOPSIS
Removes only the four journal-owned temporary pilot read diagnostics.
.DESCRIPTION
Preview is read-only. Apply requires separate cleanup approval and an existing target
session. No sign-in, context change, guest invocation or VM power change is performed.
Exactly one original journal per diagnostic is required; history is never selected.
Immutable write-ahead receipts prevent another DELETE after uncertainty or interruption.
Preserve all evidence; Pending/Unknown requires operator readback, never resubmission.
.PARAMETER Apply
Explicitly permits the four verified managed Run Command resource deletions only.
.PARAMETER CheckOnly
Runs synthetic guards and operations with scoped in-memory transports and receipts.
#>
[CmdletBinding(DefaultParameterSetName='Preview')]
param([Parameter(ParameterSetName='Apply')][switch]$Apply, [Parameter(ParameterSetName='CheckOnly')][switch]$CheckOnly)
$ErrorActionPreference='Stop'; $VerbosePreference='SilentlyContinue'; $DebugPreference='SilentlyContinue'; $WarningPreference='SilentlyContinue'; $InformationPreference='SilentlyContinue'
$kinds=@(@('pilot-sync-transport-probe-','Transport','PilotSyncTransport-'),@('pilot-sync-active-history-','ActiveVerification','PilotSyncHistory-'),@('pilot-sync-active-bindings-','ActiveBindings','PilotSyncBindings-'),@('pilot-sync-password-log-schema-','PasswordLogSchema','PilotPasswordLogSchema-'))
$counts=@{Preview=0;Deleted=0;NoChange=0;Pending=0;Unknown=0}; $checks=@{Count=0}
function Get-LeafDiagnosticHash([string]$Text) { [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Text))) }
function Read-LeafDiagnosticJson([string]$Path) {
    if((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unsafe journal.'}
    $stream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try { if($stream.Length -gt 131072){throw 'Oversized journal.'}; $reader=[IO.StreamReader]::new($stream,[Text.UTF8Encoding]::new($false,$true),$false); $text=$reader.ReadToEnd() } finally { $stream.Dispose() }
    $document=[Text.Json.JsonDocument]::Parse($text)
    try { if($document.RootElement.ValueKind -ne [Text.Json.JsonValueKind]::Object){throw 'Invalid journal.'}; $names=@($document.RootElement.EnumerateObject().Name); if(@($names|Sort-Object -Unique -CaseSensitive).Count -ne $names.Count){throw 'Duplicate journal fields.'} } finally { $document.Dispose() }
    $text|ConvertFrom-Json -AsHashtable -NoEnumerate -DateKind String -Depth 20
}
function Assert-LeafDiagnosticJournal($Journal,[string[]]$Kind,[string]$TargetHash,[string]$VmId) {
    if($Journal -isnot [Collections.IDictionary] -or $Journal['schemaVersion'] -isnot [long] -and $Journal['schemaVersion'] -isnot [int] -or $Journal['schemaVersion'] -ne 1){throw 'Invalid journal schema.'}
    if($Journal['targetBindingSha256'] -isnot [string] -or $Journal['targetBindingSha256'] -ine $TargetHash -or $Journal['vmIdSha256'] -cne (Get-LeafDiagnosticHash $VmId.ToLowerInvariant())){throw 'Journal target mismatch.'}
    if($Journal['requestNonce'] -isnot [string] -or $Journal['requestNonce'] -cnotmatch '^[a-f0-9]{32}$' -or $Journal['projection'] -cne $Kind[1] -or $Journal['commandName'] -cne ($Kind[2]+$Journal['requestNonce'].Substring(0,12))){throw 'Journal ownership mismatch.'}
    if($Journal['submittedSourceTextSha256'] -isnot [string] -or $Journal['submittedSourceTextSha256'] -cnotmatch '^[a-fA-F0-9]{64}$' -or $Journal['timeoutInSeconds'] -isnot [long] -and $Journal['timeoutInSeconds'] -isnot [int] -or $Journal['timeoutInSeconds'] -ne 60 -or $Journal['doNotResubmit'] -isnot [bool] -or -not $Journal['doNotResubmit']){throw 'Journal safety mismatch.'}
}
function Assert-LeafDiagnosticCommand($Command,$Journal,[string]$CommandId) {
    if($Command -isnot [Collections.IDictionary] -or $Command['id'] -ine $CommandId -or $Command['name'] -cne $Journal['commandName'] -or $Command['type'] -ine 'Microsoft.Compute/virtualMachines/runCommands'){throw 'Native command identity mismatch.'}
    $properties=$Command['properties']; $allowed=@('source','parameters','timeoutInSeconds','provisioningState','asyncExecution','treatFailureAsDeploymentFailure')
    if($properties -isnot [Collections.IDictionary] -or @($properties.Keys|Where-Object{$_ -cnotin $allowed}).Count){throw 'Unowned native settings.'}
    $source=$properties['source']
    if($source -isnot [Collections.IDictionary] -or $source.Count -ne 1 -or $source['script'] -isnot [string] -or (Get-LeafDiagnosticHash $source['script']) -ine $Journal['submittedSourceTextSha256']){throw 'Native source mismatch.'}
    if($properties['timeoutInSeconds'] -ne 60 -or $properties['timeoutInSeconds'] -isnot [long] -and $properties['timeoutInSeconds'] -isnot [int]){throw 'Native timeout mismatch.'}
    foreach($flag in @('asyncExecution','treatFailureAsDeploymentFailure')){if($properties[$flag] -isnot [bool] -or $properties[$flag] -cne $true){throw 'Unowned native execution mode.'}}
    $parameters=@{}; $allowedParameters=@('Mode','Projection','InspectionNonce','ExpectedComputerSha256','ExpectedDomainSha256','ExpectedDefinitionSha256','ExpectedNativeSourceSha256','ExpectedComputerOuSha256','ExpectedTenantSha256','ConnectorRole','InspectionNotBeforeUtc','PilotMetadataBase64','ExpectedPilotMetadataSha256')
    foreach($parameter in @($properties['parameters'])){
        if($parameter -isnot [Collections.IDictionary] -or $parameter.Count -ne 2 -or $parameter['name'] -cnotin $allowedParameters -or $parameters.ContainsKey($parameter['name']) -or $parameter['value'] -isnot [string]){throw 'Unowned native parameter.'}
        $parameters[$parameter['name']]=$parameter['value']
    }
    if($parameters['Mode'] -cne 'Inspect' -or $parameters['Projection'] -cne $Journal['projection'] -or $parameters['InspectionNonce'] -cne $Journal['requestNonce']){throw 'Native inspection binding mismatch.'}
    if($Journal['parameters'] -isnot [Collections.IDictionary] -or $parameters.Count -ne $Journal['parameters'].Count){throw 'The complete original native parameter set differs.'}
    foreach($entry in $Journal['parameters'].GetEnumerator()){if(-not$parameters.ContainsKey($entry.Key) -or $parameters[$entry.Key] -cne [string]$entry.Value){throw 'An original native parameter changed.'}}
}
function Invoke-LeafDiagnosticArm([string]$Path,[ValidateSet('GET','DELETE')][string]$Method='GET') {
    Assert-LeafTargetContext $target (Get-AzContext)
    try { $response=Invoke-AzRestMethod -Path ($Path+'?api-version=2024-11-01') -Method $Method -ErrorAction Stop; return @{Code=[int]$response.StatusCode;Body=if($Method -ceq 'GET' -and [int]$response.StatusCode -eq 200){$response.Content|ConvertFrom-Json -AsHashtable -NoEnumerate -DateKind String -Depth 30}else{$null}} }
    catch { $code=0; if($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response){$code=[int]$_.Exception.Response.StatusCode}; return @{Code=$code;Body=$null} }
}
function Save-LeafDiagnosticReceipt([string]$Path,$Receipt) {
    git -C $repositoryRoot check-ignore --quiet -- $Path 2>$null
    if($LASTEXITCODE -ne 0){throw 'Receipt is not ignored.'}; $tracked=@(git -C $repositoryRoot ls-files -- $Path 2>$null)
    if($LASTEXITCODE -ne 0 -or $tracked.Count){throw 'Receipt is tracked.'}
    $bytes=[Text.Encoding]::UTF8.GetBytes(($Receipt|ConvertTo-Json -Depth 5 -Compress)); $stream=[IO.FileStream]::new($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough)
    try { $stream.Write($bytes); $stream.Flush($true) } finally { $stream.Dispose() }
}
function Invoke-LeafDiagnosticCleanup($Journal,[string[]]$Kind,[string]$TargetHash,[string]$VmId,[string]$ReceiptDirectory,[switch]$Commit) {
    Assert-LeafDiagnosticJournal $Journal $Kind $TargetHash $VmId
    $commandId=$VmId+'/runCommands/'+$Journal['commandName']; $native=Invoke-LeafDiagnosticArm $commandId
    if($native.Code -eq 404){if((Invoke-LeafDiagnosticArm $commandId).Code -eq 404){return 'NoChange'}; return 'Pending'}
    if($native.Code -ne 200){throw 'Native read unavailable.'}; Assert-LeafDiagnosticCommand $native.Body $Journal $commandId
    $operation=Get-LeafDiagnosticHash ($TargetHash+'|'+$VmId.ToLowerInvariant()+'|'+$Journal['commandName']); $receiptPath=Join-Path $ReceiptDirectory ('pilot-read-cleanup-'+$operation+'.json')
    if(Test-Path -LiteralPath $receiptPath){return 'Unknown'}
    if($native.Body['properties']['provisioningState'] -ieq 'Deleting'){return 'Pending'}
    if(-not $Commit){return 'Preview'}
    $receipt=@{schemaVersion=1;status='Unknown';operation='DeleteRunCommand';targetBindingSha256=$TargetHash;vmIdSha256=$Journal['vmIdSha256'];commandNameSha256=(Get-LeafDiagnosticHash $Journal['commandName']);requestNonceSha256=(Get-LeafDiagnosticHash $Journal['requestNonce']);submittedSourceTextSha256=$Journal['submittedSourceTextSha256'];createdUtc=[DateTimeOffset]::UtcNow.ToString('o')}
    Save-LeafDiagnosticReceipt $receiptPath $receipt
    $deleted=Invoke-LeafDiagnosticArm $commandId 'DELETE'; $status='Unknown'
    if($deleted.Code -in @(200,202,204,404)){
        $readback=Invoke-LeafDiagnosticArm $commandId
        $status=if($deleted.Code -eq 202 -or $readback.Code -eq 200){'Pending'}elseif($readback.Code -ne 404){'Unknown'}elseif($deleted.Code -eq 404){'NoChange'}else{'Deleted'}
    }
    Save-LeafDiagnosticReceipt ($receiptPath+'.result.json') @{schemaVersion=1;status=$status;operationSha256=$operation;checkedUtc=[DateTimeOffset]::UtcNow.ToString('o')}
    return $status
}
try {
    . (Join-Path $PSScriptRoot 'Target.ps1')
    if($CheckOnly){
        $output=@(& {
            $target=Read-LeafTargetSettings "TARGET_TENANT_ID=00000000-0000-0000-0000-000000000001`nTARGET_SUBSCRIPTION_ID=00000000-0000-0000-0000-000000000002`nTARGET_DNS_ZONE_NAME=example.invalid"
            $binding=Get-LeafDiagnosticHash ($target.TARGET_TENANT_ID+'|'+$target.TARGET_SUBSCRIPTION_ID); $vmId='/subscriptions/'+$target.TARGET_SUBSCRIPTION_ID+'/resourceGroups/rg-identity-swc-01/providers/Microsoft.Compute/virtualMachines/fixture-sync'
            $journal=@{schemaVersion=1;targetBindingSha256=$binding;vmIdSha256=(Get-LeafDiagnosticHash $vmId.ToLowerInvariant());projection='Transport';requestNonce='0123456789abcdef0123456789abcdef';commandName='PilotSyncTransport-0123456789ab';submittedSourceTextSha256=(Get-LeafDiagnosticHash ("synthetic-"+[char]233+"`r`n"));timeoutInSeconds=60;doNotResubmit=$true}
            $journal.parameters=@{Mode='Inspect';Projection='Transport';InspectionNonce=$journal.requestNonce;InspectionNotBeforeUtc='2030-01-01T00:00:00Z'}
            $command=@{id=$vmId+'/runCommands/'+$journal.commandName;name=$journal.commandName;type='Microsoft.Compute/virtualMachines/runCommands';properties=@{source=@{script="synthetic-"+[char]233+"`r`n"};parameters=@(@{name='Mode';value='Inspect'},@{name='Projection';value='Transport'},@{name='InspectionNonce';value=$journal.requestNonce},@{name='InspectionNotBeforeUtc';value=$journal.parameters.InspectionNotBeforeUtc});timeoutInSeconds=60;provisioningState='Succeeded';asyncExecution=$true;treatFailureAsDeploymentFailure=$true}}
            $fixture=@{Codes=[Collections.Generic.Queue[int]]::new();Receipts=@{};Deletes=0;Gets=0;DeleteCode=204;FailDelete=$false;Command=$command}; $receiptDirectory=[IO.Path]::GetTempPath()
            function Get-AzContext { [pscustomobject]@{Tenant=@{Id=$target.TARGET_TENANT_ID};Subscription=@{Id=$target.TARGET_SUBSCRIPTION_ID}} }
            function Invoke-AzRestMethod {
                [CmdletBinding()]param($Path,$Method)
                if($Path -cne ($vmId+'/runCommands/'+$journal.commandName+'?api-version=2024-11-01')){throw 'Unexpected fixture route.'}
                if($Method -ceq 'DELETE'){if($fixture.Receipts.Count -ne 1 -or $fixture.Gets -lt 1){throw 'Missing write-ahead fixture.'};$fixture.Deletes++;if($fixture.FailDelete){throw 'Synthetic transport uncertainty.'};return @{StatusCode=$fixture.DeleteCode}}
                if($Method -cne 'GET' -or -not $fixture.Codes.Count){throw 'Unexpected fixture operation.'};$fixture.Gets++;$code=$fixture.Codes.Dequeue();return @{StatusCode=$code;Content=($fixture.Command|ConvertTo-Json -Depth 12 -Compress)}
            }
            function Test-Path { param($LiteralPath) $fixture.Receipts.ContainsKey($LiteralPath) }
            function Save-LeafDiagnosticReceipt($Path,$Receipt) { if($fixture.Receipts.ContainsKey($Path)){throw 'Fixture receipt overwrite.'};$fixture.Receipts[$Path]=$Receipt.Clone() }
            function Reset-LeafDiagnosticFixture([int[]]$Codes=@(200,404)) { $fixture.Codes=[Collections.Generic.Queue[int]]::new($Codes);$fixture.Receipts=@{};$fixture.Deletes=0;$fixture.Gets=0;$fixture.DeleteCode=204;$fixture.FailDelete=$false;$fixture.Command=$command }
            function Assert-LeafDiagnosticFixture([bool]$Condition) { if(-not $Condition){throw 'Offline cleanup fixture failed.'};$checks.Count++ }
            function Test-LeafDiagnosticRejection([scriptblock]$Action) { $rejected=$false;try{$null=& $Action}catch{$rejected=$true};Assert-LeafDiagnosticFixture $rejected;Assert-LeafDiagnosticFixture ($fixture.Deletes -eq 0 -and $fixture.Receipts.Count -eq 0) }
            function Invoke-LeafDiagnosticFixture($Candidate=$journal,[switch]$Commit) {
                $captured=@(Invoke-LeafDiagnosticCleanup $Candidate $kinds[0] $binding $vmId $receiptDirectory -Commit:$Commit *>&1)
                if($captured.Count -ne 1 -or $captured[0] -isnot [string] -or $captured[0] -cnotmatch '^(Preview|Deleted|NoChange|Pending|Unknown)$'){throw 'Unexpected fixture output.'};$captured[0]
            }
            foreach($kind in $kinds){$candidate=$journal.Clone();$candidate.projection=$kind[1];$candidate.commandName=$kind[2]+$candidate.requestNonce.Substring(0,12);Assert-LeafDiagnosticJournal $candidate $kind $binding $vmId;$checks.Count++}
            Reset-LeafDiagnosticFixture;Assert-LeafDiagnosticFixture ((Invoke-LeafDiagnosticFixture) -ceq 'Preview' -and $fixture.Deletes -eq 0 -and $fixture.Receipts.Count -eq 0)
            Reset-LeafDiagnosticFixture;Assert-LeafDiagnosticFixture ((Invoke-LeafDiagnosticFixture -Commit) -ceq 'Deleted' -and $fixture.Deletes -eq 1 -and $fixture.Gets -eq 2 -and $fixture.Receipts.Count -eq 2)
            $fixture.Codes=[Collections.Generic.Queue[int]]::new([int[]]@(200));Assert-LeafDiagnosticFixture ((Invoke-LeafDiagnosticFixture -Commit) -ceq 'Unknown' -and $fixture.Deletes -eq 1)
            foreach($field in @('targetBindingSha256','vmIdSha256','requestNonce','commandName','submittedSourceTextSha256','projection','timeoutInSeconds','doNotResubmit','schemaVersion')){
                Reset-LeafDiagnosticFixture;$candidate=$journal.Clone();$candidate[$field]=switch($field){'timeoutInSeconds'{61};'doNotResubmit'{$false};'schemaVersion'{2};'requestNonce'{'ffffffffffffffffffffffffffffffff'};'projection'{'State'};'commandName'{'PilotSyncTransport-ffffffffffff'};default{('f'*64)}}
                Test-LeafDiagnosticRejection { Invoke-LeafDiagnosticFixture $candidate -Commit }
            }
            foreach($setting in @('runAsPassword','runAsUser','protectedParameters','outputBlobUri','errorBlobUri','outputBlobManagedIdentity','errorBlobManagedIdentity','unownedSetting')){
                Reset-LeafDiagnosticFixture;$fixture.Command=$command|ConvertTo-Json -Depth 12|ConvertFrom-Json -AsHashtable;$fixture.Command.properties[$setting]='NON_CREDENTIAL_PLACEHOLDER';Test-LeafDiagnosticRejection { Invoke-LeafDiagnosticFixture -Commit }
            }
            foreach($change in @('source','extraSource','nonce','projection','mode','name','id','timeout','extraParameter','duplicateParameter','syncExecution','failureMode','originalParameter')){
                Reset-LeafDiagnosticFixture;$fixture.Command=$command|ConvertTo-Json -Depth 12|ConvertFrom-Json -AsHashtable
                switch($change){'source'{$fixture.Command.properties.source.script="synthetic-"+[char]233+"`n"};'extraSource'{$fixture.Command.properties.source.scriptUri='NON_CREDENTIAL_PLACEHOLDER'};'nonce'{$fixture.Command.properties.parameters[2].value='ffffffffffffffffffffffffffffffff'};'projection'{$fixture.Command.properties.parameters[1].value='State'};'mode'{$fixture.Command.properties.parameters[0].value='CheckOnly'};'name'{$fixture.Command.name='historical-command'};'id'{$fixture.Command.id+='/other'};'timeout'{$fixture.Command.properties.timeoutInSeconds=61};'extraParameter'{$fixture.Command.properties.parameters+=@{name='Unowned';value='NON_CREDENTIAL_PLACEHOLDER'}};'duplicateParameter'{$fixture.Command.properties.parameters+=@{name='InspectionNonce';value=$journal.requestNonce}};'syncExecution'{$fixture.Command.properties.asyncExecution=$false};'failureMode'{$fixture.Command.properties.treatFailureAsDeploymentFailure=$false};'originalParameter'{$fixture.Command.properties.parameters+=@{name='ExpectedDomainSha256';value=('A'*64)}}}
                Test-LeafDiagnosticRejection { Invoke-LeafDiagnosticFixture -Commit }
            }
            Reset-LeafDiagnosticFixture @(404,404,404,404);Assert-LeafDiagnosticFixture ((Invoke-LeafDiagnosticFixture -Commit) -ceq 'NoChange');Assert-LeafDiagnosticFixture ((Invoke-LeafDiagnosticFixture -Commit) -ceq 'NoChange' -and $fixture.Deletes -eq 0 -and $fixture.Receipts.Count -eq 0 -and $fixture.Gets -eq 4)
            Reset-LeafDiagnosticFixture @(200,404);$fixture.DeleteCode=404;Assert-LeafDiagnosticFixture ((Invoke-LeafDiagnosticFixture -Commit) -ceq 'NoChange' -and $fixture.Deletes -eq 1)
            Reset-LeafDiagnosticFixture @(200,200);$fixture.DeleteCode=202;Assert-LeafDiagnosticFixture ((Invoke-LeafDiagnosticFixture -Commit) -ceq 'Pending')
            Reset-LeafDiagnosticFixture @(404,200);Assert-LeafDiagnosticFixture ((Invoke-LeafDiagnosticFixture -Commit) -ceq 'Pending' -and $fixture.Deletes -eq 0)
            Reset-LeafDiagnosticFixture @(200,200);$fixture.FailDelete=$true;Assert-LeafDiagnosticFixture ((Invoke-LeafDiagnosticFixture -Commit) -ceq 'Unknown');Assert-LeafDiagnosticFixture ((Invoke-LeafDiagnosticFixture -Commit) -ceq 'Unknown' -and $fixture.Deletes -eq 1)
            [pscustomobject]@{Status='CheckOnlyPassed';ChecksPassed=$checks.Count;CloudRequests=0;FileWrites=0}
        } *>&1)
        if($output.Count -ne 1 -or $output[0].Status -cne 'CheckOnlyPassed' -or ($output|ConvertTo-Json -Compress) -match 'NON_CREDENTIAL|synthetic|/subscriptions/|[a-f0-9]{32}|PilotSync|fixture-sync'){throw 'Unsafe offline output.'};$output[0];return
    }
    $repositoryRoot=Split-Path $PSScriptRoot -Parent; $directory=Join-Path $repositoryRoot 'private/identity/sync'
    foreach($relative in @('.env','private','private/identity','private/identity/sync')){if((Get-Item -LiteralPath (Join-Path $repositoryRoot $relative) -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unsafe private path.'}}
    $target=Read-LeafPrivateTarget $repositoryRoot; Assert-LeafTargetContext $target (Get-AzContext); $naming=@{}
    foreach($line in [IO.File]::ReadLines((Join-Path $repositoryRoot '.env'))){if($line -cmatch '^\s*(TARGET_LOCATION|TARGET_REGION_CODE|TARGET_INSTANCE)\s*=\s*(.*)$'){if($naming.ContainsKey($Matches[1])){throw 'Duplicate naming input.'};$naming[$Matches[1]]=$Matches[2].Trim().Trim([char]34,[char]39)}}
    if($naming['TARGET_INSTANCE'] -cnotmatch '^\d{1,3}$' -or -not (($naming['TARGET_LOCATION'] -ceq 'swedencentral' -and $naming['TARGET_REGION_CODE'] -ceq 'swc') -or ($naming['TARGET_LOCATION'] -ceq 'germanywestcentral' -and $naming['TARGET_REGION_CODE'] -ceq 'gwc'))){throw 'Explicit reviewed naming inputs required.'}
    $binding=Get-LeafDiagnosticHash ($target.TARGET_TENANT_ID+'|'+$target.TARGET_SUBSCRIPTION_ID)
    $journals=@(foreach($kind in $kinds){
        $files=@(Get-ChildItem -LiteralPath $directory -Filter ($kind[0]+'*.json') -File -Force);if($files.Count -ne 1){throw 'Exactly one original journal per diagnostic required.'}
        git -C $repositoryRoot check-ignore --quiet -- $files[0].FullName 2>$null
        if($LASTEXITCODE -ne 0){throw 'Journal is not ignored.'};Read-LeafDiagnosticJson $files[0].FullName
    })
    $group='rg-identity-'+$naming['TARGET_REGION_CODE']+'-'+$naming['TARGET_INSTANCE'];$vmRoot='/subscriptions/'+$target.TARGET_SUBSCRIPTION_ID+'/resourceGroups/'+$group+'/providers/Microsoft.Compute/virtualMachines'
    $inventory=Invoke-LeafDiagnosticArm $vmRoot
    if($inventory.Code -ne 200 -or $inventory.Body['nextLink'] -or @($inventory.Body['value']).Count -gt 32){throw 'Complete bounded VM metadata required.'}
    $members=@($inventory.Body['value']|Where-Object{$_['name'] -cmatch '^[a-zA-Z0-9-]{1,59}-sync$' -and $_['id'] -ieq ($vmRoot+'/'+$_['name']) -and (Get-LeafDiagnosticHash $_['id'].ToLowerInvariant()) -ceq $journals[0]['vmIdSha256']})
    if($members.Count -ne 1){throw 'Exact original sync member required.'};$vm=$members[0];$vmId=[string]$vm['id']
    if($vm['location'] -cne $naming['TARGET_LOCATION'] -or $vm['tags']['workload'] -cne 'identity' -or $vm['tags']['managed-by'] -cne 'bicep'){throw 'Sync ownership mismatch.'}
    $power=Invoke-LeafDiagnosticArm ($vmId+'/instanceView');if($power.Code -ne 200 -or @($power.Body['statuses']|Where-Object{$_['code'] -ceq 'PowerState/running'}).Count -ne 1){throw 'Existing running sync VM required.'}
    for($index=0;$index -lt 4;$index++){Assert-LeafDiagnosticJournal $journals[$index] $kinds[$index] $binding $vmId;$native=Invoke-LeafDiagnosticArm ($vmId+'/runCommands/'+$journals[$index]['commandName']);if($native.Code -eq 200){Assert-LeafDiagnosticCommand $native.Body $journals[$index] ($vmId+'/runCommands/'+$journals[$index]['commandName'])}elseif($native.Code -ne 404){throw 'Native preflight unavailable.'}}
    for($index=0;$index -lt 4;$index++){$status=Invoke-LeafDiagnosticCleanup $journals[$index] $kinds[$index] $binding $vmId $directory -Commit:$Apply;$counts[$status]++}
    [pscustomobject]@{Status=if($counts.Unknown){'Unknown'}elseif($counts.Pending){'Pending'}elseif($Apply){'ApplyComplete'}else{'PreviewComplete'};Candidates=4;Preview=$counts.Preview;Deleted=$counts.Deleted;NoChange=$counts.NoChange;Pending=$counts.Pending;Unknown=$counts.Unknown}
} catch { [pscustomobject]@{Status='Stopped';ChecksPassed=$checks.Count;Deleted=$counts.Deleted;Pending=$counts.Pending;Unknown=$counts.Unknown};exit 1 }