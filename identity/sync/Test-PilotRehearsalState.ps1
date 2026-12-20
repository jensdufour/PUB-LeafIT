#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Inspect','CheckOnly')][string]$Mode = 'Inspect',
    [string]$ExpectedComputerSha256,
    [string]$ExpectedDomainSha256,
    [string]$ExpectedDefinitionSha256,
    [string]$ExpectedNativeSourceSha256,
    [string]$ExpectedComputerOuSha256,
    [ValidateSet('State','Xml','Binding','Country','Timestamp','ActivationCommands','ActivationState','PasswordSyncConfiguration','ActiveVerification','ActiveBindings','Transport','PasswordLogSchema')][string]$Projection = 'State',
    [string]$ExpectedTenantSha256,
    [ValidateSet('Both','AD','Cloud')][string]$ConnectorRole = 'Both',
    [ValidatePattern('^[a-f0-9]{32}$')][string]$InspectionNonce,
    [string]$InspectionNotBeforeUtc,
    [string]$PilotMetadataBase64,
    [string]$ExpectedPilotMetadataSha256
)

$ErrorActionPreference = 'Stop'

function Get-LeafRehearsalStateHash {
    param([string]$Text, [switch]$Exact)
    $algorithm = [Security.Cryptography.SHA256]::Create()
    $value = if ($Exact) { $Text } else { $Text.Trim().ToLowerInvariant() }
    try { return ([BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($value)))).Replace('-','') }
    finally { $algorithm.Dispose() }
}

function Get-LeafNativeCountryShape {
    param([string]$Xml)
    $settings = [Xml.XmlReaderSettings]::new(); $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit; $settings.XmlResolver = $null; $settings.MaxCharactersInDocument = 2097152
    $reader = [Xml.XmlReader]::Create([IO.StringReader]::new($Xml),$settings)
    try { $document = [Xml.XmlDocument]::new(); $document.XmlResolver = $null; $document.Load($reader) } finally { $reader.Dispose() }
    return @($document.SelectNodes('//*[local-name()="attr" and @name="countryCode"]') | ForEach-Object {
        $values = @($_.SelectNodes('./*[local-name()="value"]') | ForEach-Object { $_.InnerText })
        $kind = $_.GetAttribute('operation').ToLowerInvariant()
        $typeName = $_.GetAttribute('type').ToLowerInvariant()
        $valueAttributeNames = @($_.SelectNodes('./*[local-name()="value"]') | ForEach-Object { $_.Attributes } | ForEach-Object { $_.LocalName } | Sort-Object -Unique)
        $hexValue = [uint64]0; $decimalValue = [long]0
        $text = if ($values.Count -eq 1) { $values[0].Trim() } else { '' }
        $hexadecimal = $text -cmatch '^0[xX][0-9A-Fa-f]{1,16}$' -and [uint64]::TryParse($text.Substring(2),[Globalization.NumberStyles]::HexNumber,[Globalization.CultureInfo]::InvariantCulture,[ref]$hexValue)
        $decimal = $values.Count -eq 1 -and [long]::TryParse($text,[Globalization.NumberStyles]::Integer,[Globalization.CultureInfo]::InvariantCulture,[ref]$decimalValue)
        @{ parentSection = $_.ParentNode.ParentNode.LocalName; operationEnum = if ($kind -cin @('','none','add','update','modify','replace','delete')) { $kind } else { 'Unknown' }; nativeType = if ($typeName -cin @('','string','integer','number','binary','boolean')) { $typeName } else { 'Other' }; valueElementAttributeNames = $valueAttributeNames; valueCount = $values.Count; explicitEmpty = $values.Count -eq 0; soleDefaultZero = $values.Count -eq 1 -and $values[0] -ceq '0'; trimmedSoleDefaultZero = $values.Count -eq 1 -and $text -ceq '0'; numericValuesOnly = @($values | Where-Object { $_ -cnotmatch '^\d{1,3}$' }).Count -eq 0; hexadecimalInteger = $hexadecimal; hexadecimalDefaultZero = $hexadecimal -and $hexValue -eq 0; decimalInteger = $decimal; decimalDefaultZero = $decimal -and $decimalValue -eq 0; emptyScalarText = $values.Count -eq 1 -and $text.Length -eq 0 }
    })
}

function Test-LeafGeneralizedTime {
    param([string]$Text)
    $timestamp = [DateTimeOffset]::MinValue
    return $Text -cmatch '^\d{14}(?:\.\d{1,7})?Z$' -and [DateTimeOffset]::TryParseExact($Text,[string[]]@("yyyyMMddHHmmss'Z'","yyyyMMddHHmmss.FFFFFFF'Z'"),[Globalization.CultureInfo]::InvariantCulture,([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal),[ref]$timestamp)
}

function Get-LeafPilotPasswordLogSelection {
    param([object[]]$Selectors,[object[]]$Objects)
    if($Selectors.Count -ne 2 -or $Objects.Count -ge 100 -or @($Selectors|Where-Object{$_.logicalAlias -ceq 'BabakS'}).Count -ne 1 -or @($Selectors|Where-Object{$_.logicalAlias -ceq 'AndreL'}).Count -ne 1 -or @($Selectors|ForEach-Object{$_.dnSha256}|Sort-Object -Unique).Count -ne 2){throw 'The exact two reviewed password-log selectors are required.'}
    $users=@($Objects|Where-Object{[string]$_.ObjectType -ceq 'user'})
    if($users.Count -ne 2){throw 'The complete AD connector space must contain exactly the two scoped users.'}
    foreach($selector in $Selectors){
        if([string]$selector.dnSha256 -cnotmatch '^[A-F0-9]{64}$'){throw 'A reviewed password-log user DN digest is invalid.'}
        $selected=@($users|Where-Object{(Get-LeafRehearsalStateHash ([string]$_.DistinguishedName)) -ceq $selector.dnSha256})
        if($selected.Count -ne 1 -or $selected[0].HasSyncError -or $selected[0].HasExportError){throw 'The exact native password-log user is ambiguous or has a synchronization/export error.'}
        $identifier=[guid]::Empty
        if(-not[guid]::TryParse([string]$selected[0].ObjectId,[ref]$identifier) -or $identifier -eq [guid]::Empty){throw 'The selected native connector-space object reference is invalid.'}
        @{logicalAlias=[string]$selector.logicalAlias;identifier=$identifier}
    }
}

function Get-LeafPilotPasswordLogSchema {
    param([object[]]$Records)
    if($Records.Count -gt 5){throw 'The native password-log count exceeds its requested bound.'}
    foreach($record in $Records){
        if($null -eq $record){throw 'A native password-log record is null.'}
        $typeName=$record.GetType().FullName
        if($typeName -cnotmatch '^[A-Za-z][A-Za-z0-9._+`\[\],]{0,180}$'){throw 'The native password-log type name is not safe schema metadata.'}
        $names=@($record.PSObject.Properties.Name)
        if($names.Count -gt 40 -or @($names|Where-Object{$_ -cnotmatch '^[A-Za-z][A-Za-z0-9_]{0,80}$'}).Count){throw 'The native password-log property schema exceeds its bound.'}
        @{typeName=$typeName;propertyNames=$names}
    }
}

if ($Mode -ceq 'CheckOnly') {
    if ((Get-LeafRehearsalStateHash ' Reviewed ') -cne (Get-LeafRehearsalStateHash 'reviewed')) { throw 'The read-only state target hash differs.' }
    if ((Get-LeafRehearsalStateHash ' Reviewed ' -Exact) -ceq (Get-LeafRehearsalStateHash 'reviewed' -Exact)) { throw 'Exact metadata hashing must preserve whitespace and case.' }
    $schemaFixture = @{ connectorSpaces = @(@{ exportNodeShapes = @(@{ exportNodes = @(@{ deltaSchema = @(@{ operationEnumOnly = 'none'; attributeChangeCount = 0 }) }) }) }) }
    $roundTrip = ($schemaFixture | ConvertTo-Json -Depth 12 -Compress) | ConvertFrom-Json
    if (@($roundTrip.connectorSpaces[0].exportNodeShapes[0].exportNodes[0].deltaSchema).Count -ne 1 -or $roundTrip.connectorSpaces[0].exportNodeShapes[0].exportNodes[0].deltaSchema[0].operationEnumOnly -cne 'none') { throw 'The nested native delta schema was truncated by serialization.' }
    $countryFixture = '<cs-object><unapplied-export><delta><attr name="countryCode"><value>0</value></attr></delta></unapplied-export></cs-object>'
    $countryZero = @(Get-LeafNativeCountryShape $countryFixture)
    $countryEmpty = @(Get-LeafNativeCountryShape ($countryFixture.Replace('<value>0</value>','')))
    if ($countryZero.Count -ne 1 -or -not $countryZero[0].soleDefaultZero -or $countryEmpty.Count -ne 1 -or -not $countryEmpty[0].explicitEmpty) { throw 'The no-value/default-value country metadata distinction failed.' }
    $countryHex = @(Get-LeafNativeCountryShape ($countryFixture.Replace('<value>0</value>','<value>0x00000000</value>')))
    if ($countryHex.Count -ne 1 -or -not $countryHex[0].hexadecimalInteger -or -not $countryHex[0].hexadecimalDefaultZero) { throw 'The native hexadecimal integer metadata distinction failed.' }
    if (-not (Test-LeafGeneralizedTime '20300101010203.0Z') -or -not (Test-LeafGeneralizedTime '20300101010203Z') -or (Test-LeafGeneralizedTime '20301399010203.0Z')) { throw 'The native generalized UTC timestamp format check failed.' }
    $fixtureObjects=@([pscustomobject]@{ObjectType='user';DistinguishedName='CN=First,DC=example,DC=invalid';ObjectId='00000000-0000-0000-0000-000000000001';HasSyncError=$false;HasExportError=$false},[pscustomobject]@{ObjectType='user';DistinguishedName='CN=Second,DC=example,DC=invalid';ObjectId='00000000-0000-0000-0000-000000000002';HasSyncError=$false;HasExportError=$false})
    $fixtureSelectors=@(@{logicalAlias='BabakS';dnSha256=(Get-LeafRehearsalStateHash $fixtureObjects[0].DistinguishedName)},@{logicalAlias='AndreL';dnSha256=(Get-LeafRehearsalStateHash $fixtureObjects[1].DistinguishedName)})
    $selectedFixture=@(Get-LeafPilotPasswordLogSelection $fixtureSelectors $fixtureObjects)
    if($selectedFixture.Count -ne 2 -or $selectedFixture[0].identifier -ne [guid]$fixtureObjects[0].ObjectId){throw 'The exact native password-log selection fixture failed.'}
    $wrongSelectors=@(@{logicalAlias='BabakS';dnSha256=$fixtureSelectors[0].dnSha256},@{logicalAlias='Other';dnSha256=$fixtureSelectors[1].dnSha256})
    $selectionRejected=$false;try{$null=Get-LeafPilotPasswordLogSelection $wrongSelectors $fixtureObjects}catch{$selectionRejected=$true}
    if(-not$selectionRejected){throw 'An unrelated native password-log user was accepted.'}
    $schemaFixture=@(Get-LeafPilotPasswordLogSchema @([pscustomobject]@{Result='NON_CREDENTIAL_LOG_VALUE_DO_NOT_RETURN';Details='NON_CREDENTIAL_LOG_VALUE_DO_NOT_RETURN'}))
    if($schemaFixture.Count -ne 1 -or ($schemaFixture|ConvertTo-Json -Depth 5 -Compress).Contains('NON_CREDENTIAL_LOG_VALUE_DO_NOT_RETURN')){throw 'The schema-only native password-log fixture leaked a record value.'}
    $lex=$null;$errorsFound=$null;$selfAst=[Management.Automation.Language.Parser]::ParseFile($PSCommandPath,[ref]$lex,[ref]$errorsFound)
    $writers=@($selfAst.FindAll({param($node)$node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -match '^(Set-|Enable-|Disable-|Start-|Stop-|Restart-|Invoke-ADSync|New-AD|Remove-AD)'},$true))
    if($errorsFound.Count -or $writers.Count){throw 'The native read-only inspector contains a parse error or configuration/auth/power writer.'}
    $optionalBranches=@($selfAst.FindAll({param($node)$node -is [Management.Automation.Language.IfStatementAst] -and $node.Clauses.Count -eq 1 -and $node.Clauses[0].Item1.Extent.Text -ceq '$Projection -ceq ''PasswordSyncConfiguration'''},$true))
    if($optionalBranches.Count -ne 1){throw 'The optional PHS metadata projection is not uniquely isolated.'}
    foreach($commandName in @('Get-ADSyncAADCompanyFeature','Get-ADSyncAADPasswordSyncConfiguration')){
        $calls=@($selfAst.FindAll({param($node)$node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq $commandName},$true))
        if($calls.Count -ne 1 -or $calls[0].Extent.StartOffset -lt $optionalBranches[0].Extent.StartOffset -or $calls[0].Extent.EndOffset -gt $optionalBranches[0].Extent.EndOffset){throw 'An optional cloud-backed PHS getter escaped its explicit projection.'}
    }
    & {
        function Get-CimInstance {
            param($ClassName,$Query,$OperationTimeoutSec,$ErrorAction)
            if($ClassName -ceq 'Win32_ComputerSystem'){return [pscustomobject]@{PartOfDomain=$true;DomainRole=3;Domain='example.invalid'}}
            if($Query -ceq "SELECT Name,ProcessId,CreationDate FROM Win32_Process WHERE (Name='powershell.exe' OR Name='pwsh.exe') AND CommandLine LIKE '%Microsoft.CPlat.Core.RunCommandWindows%'"){return [pscustomobject]@{Name='powershell.exe';ProcessId=2147483000;CreationDate=[DateTime]::UtcNow.AddMinutes(-5)}}
            throw 'Unexpected transport fixture CIM query.'
        }
        function Get-ChildItem {param($LiteralPath,$Filter,[switch]$File,[switch]$Recurse,[int]$Depth,$ErrorAction) return @()}
        $fixtureNonce='0123456789abcdef0123456789abcdef'
        $fixtureHash=Get-LeafRehearsalStateHash 'fixture'
        $output=@(& $PSCommandPath -Mode Inspect -Projection Transport -ExpectedComputerSha256 (Get-LeafRehearsalStateHash $env:COMPUTERNAME) -ExpectedDomainSha256 (Get-LeafRehearsalStateHash 'example.invalid') -ExpectedDefinitionSha256 $fixtureHash -ExpectedNativeSourceSha256 $fixtureHash -ExpectedComputerOuSha256 $fixtureHash -InspectionNonce $fixtureNonce -InspectionNotBeforeUtc '2030-01-01T00:00:00Z')
        if($output.Count -ne 1 -or [string]$output[0] -cnotmatch '^LEAFIT_REHEARSAL_STATE=\{'){throw 'The actual transport fixture did not return its single bounded marker.'}
        $native=([string]$output[0]).Substring('LEAFIT_REHEARSAL_STATE='.Length)|ConvertFrom-Json
        if($native.status -cne 'ReadOnlyActionTransportState' -or $native.inspectionNonce -cne $fixtureNonce -or $native.actionPowerShellProcessCount -ne 1 -or $native.previousActionCompletionEstablished -ne $false -or $native.syncEngineQueries -ne 0 -or ([string]$output[0]).Contains('2147483000')){throw 'The actual transport fixture leaked a process identifier or misreported completion.'}
    }
    [pscustomobject]@{ OfflineChecksPassed = $true; DirectoryOrCloudAccess = $false }
    return
}

try {
    foreach ($hash in @($ExpectedComputerSha256,$ExpectedDomainSha256,$ExpectedDefinitionSha256,$ExpectedNativeSourceSha256,$ExpectedComputerOuSha256)) { if ($hash -cnotmatch '^[A-F0-9]{64}$') { throw 'Exact target, original source, definition and computer-OU hashes are required.' } }
    $system = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if (-not $system.PartOfDomain -or $system.DomainRole -ge 4 -or (Get-LeafRehearsalStateHash $env:COMPUTERNAME) -cne $ExpectedComputerSha256 -or (Get-LeafRehearsalStateHash $system.Domain) -cne $ExpectedDomainSha256) { throw 'The exact non-DC member and domain were not verified.' }
    if($Projection -ceq 'Transport'){
        if($InspectionNonce -cnotmatch '^[a-f0-9]{32}$' -or $InspectionNotBeforeUtc -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|\+00:00)$'){throw 'Transport inspection requires a request nonce and explicit UTC lower bound.'}
        $notBefore=[DateTimeOffset]::Parse($InspectionNotBeforeUtc,[Globalization.CultureInfo]::InvariantCulture)
        $processes=@(Get-CimInstance -Query "SELECT Name,ProcessId,CreationDate FROM Win32_Process WHERE (Name='powershell.exe' OR Name='pwsh.exe') AND CommandLine LIKE '%Microsoft.CPlat.Core.RunCommandWindows%'" -OperationTimeoutSec 10 -ErrorAction Stop|Where-Object{[uint32]$_.ProcessId -ne [uint32]$PID})
        if($processes.Count -gt 20){throw 'The action transport process metadata exceeds its bound.'}
        $pluginRoot=Join-Path $env:SystemDrive 'Packages\Plugins\Microsoft.CPlat.Core.RunCommandWindows'
        $files=@(Get-ChildItem -LiteralPath $pluginRoot -Filter '*.status' -File -Recurse -Depth 3 -ErrorAction SilentlyContinue|Where-Object{$_.LastWriteTimeUtc -ge $notBefore.UtcDateTime}|Sort-Object LastWriteTimeUtc -Descending)
        $previousStatus='Unknown';$completeMarker=$false;$statusUtc=$null
        if($files.Count){
            $file=$files[0]
            if($file.Length -gt 65536 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'The action transport status artifact is unsafe or exceeds its bound.'}
            $entries=@([IO.File]::ReadAllText($file.FullName)|ConvertFrom-Json -ErrorAction Stop)
            if($entries.Count -ne 1){throw 'The latest action transport status entry is not unique.'}
            $nativeStatus=$entries[0].status
            if([string]$nativeStatus.status -cin @('success','error','transitioning','warning')){$previousStatus=[string]$nativeStatus.status}
            foreach($substatus in @($nativeStatus.substatus)){
                $matchesFound=[regex]::Matches([string]$substatus.formattedMessage.message,'(?m)^LEAFIT_REHEARSAL_STATE=(?<json>\{[^\r\n]*\})\s*$')
                if($matchesFound.Count -eq 1){$previous=$matchesFound[0].Groups['json'].Value|ConvertFrom-Json -ErrorAction Stop;if([string]$previous.status -cin @('ReadOnlyNativeActivationState','Stopped')){$completeMarker=$true}}
            }
            $statusUtc=$file.LastWriteTimeUtc.ToString('o')
        }
        $result=@{status='ReadOnlyActionTransportState';inspectionNonce=$InspectionNonce;checkedUtc=[DateTimeOffset]::UtcNow.ToString('o');actionPowerShellProcessCount=$processes.Count;latestActionStatus=$previousStatus;latestActionStatusUtc=$statusUtc;completePreviousInspectorMarker=$completeMarker;previousActionCompletionEstablished=$processes.Count -eq 0 -and $previousStatus -cin @('success','error') -and $completeMarker;syncEngineQueries=0;mutationRequests=0;processIdsPathsCommandLinesAndRawMessagesReturned=$false}
        'LEAFIT_REHEARSAL_STATE='+(ConvertTo-Json -InputObject $result -Depth 5 -Compress)
        return
    }
    $null = Import-Module (Join-Path $env:ProgramFiles 'Microsoft Azure AD Sync\Bin\ADSync\ADSync.psd1') -ErrorAction Stop -WarningAction SilentlyContinue
    $scheduler = Get-ADSyncScheduler -ErrorAction Stop
    $connectors = @(Get-ADSyncConnector -ErrorAction Stop)
    $ad = @($connectors | Where-Object { [string]$_.ConnectorTypeName -ceq 'AD' })
    if ($connectors.Count -ne 2 -or $ad.Count -ne 1) { throw 'The exact original native connector pair is not verified.' }
    if($Projection -ceq 'PasswordLogSchema'){
        if($InspectionNonce -cnotmatch '^[a-f0-9]{32}$' -or $ExpectedPilotMetadataSha256 -cnotmatch '^[A-F0-9]{64}$' -or $PilotMetadataBase64.Length -gt 4096){throw 'Password-log inspection requires exact bounded selector metadata and a request nonce.'}
        $selectorText=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($PilotMetadataBase64))
        if((Get-LeafRehearsalStateHash $selectorText -Exact) -cne $ExpectedPilotMetadataSha256){throw 'The original password-log selector metadata digest differs.'}
        $parsedSelectors=$selectorText|ConvertFrom-Json -ErrorAction Stop
        $objects=@(Get-ADSyncCSObject -ConnectorIdentifier $ad[0].Identifier -StartIndex 0 -MaxResultCount 100 -ErrorAction Stop)
        $selectedUsers=@(Get-LeafPilotPasswordLogSelection @($parsedSelectors) $objects)
        $rows=@(foreach($user in $selectedUsers){
            $logs=@(Get-ADSyncCSObjectLog -Identifier $user.identifier -Count 5 -ErrorAction Stop)
            @{logicalAlias=$user.logicalAlias;recordCount=$logs.Count;schema=@(Get-LeafPilotPasswordLogSchema $logs)}
        })
        $result=@{status='ReadOnlyPilotPasswordLogSchema';inspectionNonce=$InspectionNonce;users=$rows;mutationRequests=0;passwordHashOrCredentialValuesRead=$false;recordValuesOrMessagesReturned=$false;cloudPHSGetterInvocations=0}
        $json=ConvertTo-Json -InputObject $result -Depth 7 -Compress
        if([Text.Encoding]::UTF8.GetByteCount($json) -gt 3600){throw 'The safe per-user password-log schema exceeds its response bound.'}
        'LEAFIT_REHEARSAL_STATE='+$json
        return
    }
    if ($Projection -cin @('ActivationCommands','ActivationState','PasswordSyncConfiguration','ActiveVerification','ActiveBindings')) {
        $active=@(Get-ADSyncConnectorRunStatus -ErrorAction Stop)
        if($Projection -ceq 'ActivationCommands'){
            $rows=@(foreach($name in @('Set-ADSyncScheduler','Get-ADSyncAADCompanyFeature','Set-ADSyncAADCompanyFeature','Get-ADSyncAADPasswordSyncConfiguration','Enable-ADSyncAADPasswordSyncConfiguration','Set-ADSyncAADPasswordSyncConfiguration','Get-ADSyncADConnectorAccount','Get-ADSyncConnectorStatistics','Get-ADSyncAADPasswordSyncStatus')){
                $command=Get-Command $name -ErrorAction SilentlyContinue
                @{name=$name;available=($null -ne $command);parameters=@(if($command){foreach($entry in $command.Parameters.GetEnumerator()){if($entry.Key -cin @('StagingModeEnabled','SyncCycleEnabled','PasswordHashSync','PasswordSync','SourceConnector','TargetConnector','SourceConnectorIdentifier','TargetConnectorIdentifier','ConnectorIdentifier','ConnectorId','Enable','Enabled')){@{name=$entry.Key;type=$entry.Value.ParameterType.Name;mandatory=@($entry.Value.Attributes|Where-Object{$_ -is [Management.Automation.ParameterAttribute] -and $_.Mandatory}).Count -gt 0}}}})}
            })
            $result=@{status='ReadOnlyNativeActivationCommandMetadata';commands=$rows;mutationRequests=0;noParameterValuesCredentialsOrIdentifiersReturned=$true}
        }else{
            $fields=[ordered]@{};foreach($name in @('StagingModeEnabled','SyncCycleEnabled','MaintenanceEnabled','SchedulerSuspended','SyncCycleInProgress')){if($scheduler.$name -is [bool]){$fields[$name]=$scheduler.$name}}
            $parameters=Get-ADSyncGlobalSettings -ErrorAction Stop
            $globalFlags=@(foreach($item in @($parameters.Parameters|Where-Object{$_.Name -match '(?i)password|hash|sso|anchor'})){if([string]$item.Name -cmatch '^[A-Za-z][A-Za-z0-9._-]{0,100}$'){@{name=[string]$item.Name;booleanValue=if([string]$item.Value -cin @('True','true','False','false')){[string]$item.Value -ieq 'true'}else{$null};nonBooleanValueReturned=$false}}})
            $result=@{status='ReadOnlyNativeActivationState';scheduler=$fields;activeConnectorCount=$active.Count;globalNonsecretBooleanFlags=$globalFlags;mutationRequests=0;noCredentialsOrIdentifiersReturned=$true}
            if($Projection -ceq 'PasswordSyncConfiguration'){
                try{
                    $companyFlags=[ordered]@{};$companyFeature=Get-ADSyncAADCompanyFeature -ErrorAction Stop
                    foreach($name in @('PasswordHashSync','ForcePasswordChangeOnLogOn','DeviceWriteback','UserWriteback','GroupWritebackV2','UnifiedGroupWriteback')){if($companyFeature.$name -is [bool]){$companyFlags[$name]=$companyFeature.$name}}
                    $channel=@(Get-ADSyncAADPasswordSyncConfiguration -SourceConnector ([string]$ad[0].Name) -ErrorAction Stop)
                    $result.companyNonsecretBooleanFlags=$companyFlags
                    $result.passwordSyncChannelMetadata=@(foreach($entry in $channel){@{propertyNames=@($entry.PSObject.Properties.Name|Where-Object{$_ -cmatch '^[A-Za-z][A-Za-z0-9_]{0,60}$'});enabled=if($entry.Enabled -is [bool]){$entry.Enabled}elseif($entry.Enable -is [bool]){$entry.Enable}else{$null};targetIdentifiersOrValuesReturned=$false}})
                    $result.phsMetadataAvailable=$true
                }catch{$result.phsMetadataAvailable=$false;$result.phsReadErrorType=$_.Exception.GetType().Name}
            }
            if($Projection -ceq 'ActiveVerification'){
                $history=@()
                foreach($connector in $connectors){
                    $runs=@(Get-ADSyncRunProfileResult -ConnectorId $connector.Identifier -NumberRequested 4 -ErrorAction Stop)
                    $history+=@{role=if([string]$connector.ConnectorTypeName -ceq 'AD'){'AD'}else{'Cloud'};runs=@(foreach($run in $runs){@{complete=$run.IsRunComplete -eq $true;profile=if([string]$run.RunProfileName -cin @('Delta Import','Delta Synchronization','Full Import','Full Synchronization','Export')){[string]$run.RunProfileName}else{'Other'};result=if([string]$run.Result -cmatch '^[a-z][a-z0-9-]{0,80}$'){[string]$run.Result}else{'Unknown'};startUtc=if($run.StartDate -is [DateTime]){$run.StartDate.ToUniversalTime().ToString('o')}else{$null};endUtc=if($run.EndDate -is [DateTime]){$run.EndDate.ToUniversalTime().ToString('o')}else{$null};exactConnectorMatches=[string]$run.ConnectorId -ieq [string]$connector.Identifier}})}
                }
                $selected=@($ad[0].Partitions|Where-Object{$_.Selected})
                if($selected.Count -ne 1){throw 'The active AD partition is not unique.'}
                $result.includedContainerSha256=@($selected[0].ConnectorPartitionScope.ContainerInclusionList|Where-Object{$null -ne $_}|ForEach-Object{Get-LeafRehearsalStateHash ([string]$_)}|Sort-Object -CaseSensitive)
                $result.nativeHistory=$history
                $result.readOnlyPasswordResultCommandNames=@(Get-Command 'Get-ADSync*Password*' -ErrorAction SilentlyContinue|ForEach-Object{$_.Name}|Where-Object{$_ -cmatch '^Get-ADSync[A-Za-z0-9]+$'})
            }
            if($Projection -ceq 'ActiveBindings'){
                $selected=@($ad[0].Partitions|Where-Object{$_.Selected})
                if($selected.Count -ne 1){throw 'The active AD partition is not unique.'}
                $excluded=@($selected[0].ConnectorPartitionScope.ContainerExclusionList|Where-Object{$null -ne $_}|ForEach-Object{[string]$_}|Sort-Object -CaseSensitive)
                $anchor=@($parameters.Parameters|Where-Object{$_.Name -ceq 'Microsoft.SynchronizationOption.AnchorAttribute'})
                $identity=Get-ADSyncEntraConnectorCredential -ErrorAction Stop
                $appId=[guid]::Empty
                if(-not[guid]::TryParse([string]$identity.CertificateCredential.ApplicationId,[ref]$appId)){throw 'The native application reference is unavailable.'}
                $result.nativeExclusionsSha256=Get-LeafRehearsalStateHash (ConvertTo-Json -InputObject $excluded -Compress) -Exact
                $result.nativeExclusionCount=$excluded.Count
                $result.connectorIdentifiersSha256=Get-LeafRehearsalStateHash (ConvertTo-Json -InputObject @($connectors|ForEach-Object{[string]$_.Identifier}|Sort-Object -CaseSensitive) -Compress) -Exact
                $result.sourceAnchorIsReviewedConsistencyGuid=$anchor.Count -eq 1 -and [string]$anchor[0].Value -ceq 'mS-DS-ConsistencyGuid'
                $result.applicationIdentity=[string]$identity.ConnectorIdentityType -ceq 'Application'
                $result.nativeApplicationIdSha256=Get-LeafRehearsalStateHash $appId.ToString('D')
                $identity=$null
                $result.readOnlyPasswordCommandParameters=@(foreach($command in @(Get-Command -Name 'Get-ADSync*Password*','Get-ADSyncCSObjectLog' -ErrorAction SilentlyContinue|Where-Object{$_.Name -cmatch '^Get-ADSync[A-Za-z0-9]+$'})){
                    @{name=$command.Name;outputTypeNames=@($command.OutputType|ForEach-Object{[string]$_.Name}|Where-Object{$_ -cmatch '^[A-Za-z][A-Za-z0-9._+`\[\],]{0,180}$'});parameters=@(foreach($entry in $command.Parameters.GetEnumerator()){if($entry.Key -cnotin @('Verbose','Debug','ErrorAction','WarningAction','InformationAction','ProgressAction','ErrorVariable','WarningVariable','InformationVariable','OutVariable','OutBuffer','PipelineVariable')){@{name=$entry.Key;type=$entry.Value.ParameterType.Name;mandatory=@($entry.Value.Attributes|Where-Object{$_ -is [Management.Automation.ParameterAttribute] -and $_.Mandatory}).Count -gt 0}}})}
                })
            }
        }
        if($InspectionNonce){$result.inspectionNonce=$InspectionNonce}
        $json=ConvertTo-Json -InputObject $result -Depth 8 -Compress
        if([Text.Encoding]::UTF8.GetByteCount($json) -gt 3600){throw 'The native activation metadata exceeds its bounded response budget.'}
        'LEAFIT_REHEARSAL_STATE='+$json
        return
    }
    if (-not $scheduler.StagingModeEnabled -or $scheduler.SyncCycleEnabled -or @(Get-ADSyncConnectorRunStatus -ErrorAction Stop).Count) { throw 'The original staged, disabled and idle engine is not verified.' }
    $partitions = @($ad[0].Partitions | Where-Object { $_.Selected })
    if ($partitions.Count -ne 1) { throw 'The exact selected AD partition differs.' }
    $included = @($partitions[0].ConnectorPartitionScope.ContainerInclusionList | Where-Object { $null -ne $_ })
    $root = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'LeafIT-PilotRehearsal'
    $path = Join-Path $root ($ExpectedDefinitionSha256 + '.json')
    $exists = [IO.File]::Exists($path)
    $journal = $null
    if ($exists) {
        foreach ($itemPath in @($root,$path)) { if ((Get-Item -LiteralPath $itemPath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'The retained native rehearsal journal path is a reparse point.' } }
        if ((Get-Item -LiteralPath $path -Force).Length -gt 32768) { throw 'The retained native journal exceeds its metadata bound.' }
        $journal = [IO.File]::ReadAllText($path) | ConvertFrom-Json -ErrorAction Stop
        if ($journal.sourceSha256 -cne $ExpectedNativeSourceSha256) { throw 'The retained native journal source differs from the exact submitted source.' }
    }
    if ($Projection -ceq 'Binding') {
        if ($ExpectedTenantSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'The explicit expected private tenant digest is required.' }
        $cloud = @($connectors | Where-Object { $_.Identifier -ne $ad[0].Identifier })
        if ($cloud.Count -ne 1) { throw 'The exact other connector is ambiguous.' }
        $credentialMetadata = Get-ADSyncEntraConnectorCredential -ErrorAction Stop
        $comparisons = @()
        foreach ($name in @('TenantId','TenantIdentifier','DirectoryId','AzureADTenantId')) {
            if ($name -iin @($credentialMetadata.PSObject.Properties.Name)) {
                $candidate = [guid]::Empty
                if ([guid]::TryParse([string]$credentialMetadata.$name,[ref]$candidate)) { $comparisons += @{ source = 'NativeCredentialMetadata'; field = $name; matchesExpectedTenant = (Get-LeafRehearsalStateHash $candidate.ToString('D')) -ceq $ExpectedTenantSha256 } }
            }
        }
        $tenantParameterNames = @($cloud[0].ConnectivityParameters | Where-Object { $_.Name -match '(?i)tenant|company|directory|application|identity' } | ForEach-Object { [string]$_.Name })
        foreach ($parameter in @($cloud[0].ConnectivityParameters | Where-Object { $_.Name -imatch '^(?:TenantId|TenantIdentifier|DirectoryId|AzureADTenantId)$' })) {
            $candidate = [guid]::Empty
            if ([guid]::TryParse([string]$parameter.Value,[ref]$candidate)) { $comparisons += @{ source = 'NativeConnectorParameter'; field = [string]$parameter.Name; matchesExpectedTenant = (Get-LeafRehearsalStateHash $candidate.ToString('D')) -ceq $ExpectedTenantSha256 } }
        }
        $certificateMetadata = $credentialMetadata.CertificateCredential
        foreach ($name in @('TenantId','TenantIdentifier','DirectoryId','AzureADTenantId','EntraTenantId')) {
            if ($name -iin @($certificateMetadata.PSObject.Properties.Name)) { $candidate = [guid]::Empty; if ([guid]::TryParse([string]$certificateMetadata.$name,[ref]$candidate)) { $comparisons += @{ source = 'NativeCertificateMetadata'; field = $name; matchesExpectedTenant = (Get-LeafRehearsalStateHash $candidate.ToString('D')) -ceq $ExpectedTenantSha256 } } }
        }
        $globalTenantNames = @($cloud[0].GlobalParameters | Where-Object { $_.Name -match '(?i)tenant|company|directory' } | ForEach-Object { [string]$_.Name })
        foreach ($parameter in @($cloud[0].GlobalParameters | Where-Object { $_.Name -imatch '(?:^|[. -])(?:TenantId|TenantIdentifier|DirectoryId|AzureADTenantId|CompanyId)$' })) {
            $candidate = [guid]::Empty
            if ([guid]::TryParse([string]$parameter.Value,[ref]$candidate)) { $comparisons += @{ source = 'NativeConnectorGlobalParameter'; field = [string]$parameter.Name; matchesExpectedTenant = (Get-LeafRehearsalStateHash $candidate.ToString('D')) -ceq $ExpectedTenantSha256 } }
        }
        $registry = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Azure AD Connect' -ErrorAction Stop
        $registryTenantNames = @($registry.GetValueNames() | Where-Object { $_ -match '(?i)tenant|company|directory' })
        foreach ($name in @('TenantId','TenantIdentifier','AzureADTenantId','AADTenantId','CompanyId')) {
            if ($name -iin $registryTenantNames) { $candidate = [guid]::Empty; if ([guid]::TryParse([string]$registry.GetValue($name),[ref]$candidate)) { $comparisons += @{ source = 'NativeConnectRegistryReference'; field = $name; matchesExpectedTenant = (Get-LeafRehearsalStateHash $candidate.ToString('D')) -ceq $ExpectedTenantSha256 } } }
        }
        $bindingResult = @{ status = 'ReadOnlyNativeCloudConnectorBinding'; credentialMetadataPropertyNames = @($credentialMetadata.PSObject.Properties.Name); certificateMetadataPropertyNames = @($certificateMetadata.PSObject.Properties.Name); connectorTenantParameterNames = $tenantParameterNames; connectorGlobalTenantParameterNames = $globalTenantNames; registryTenantReferenceNames = $registryTenantNames; connectorPropertyNames = @($cloud[0].PSObject.Properties.Name | Where-Object { $_ -match '(?i)tenant|credential|identity|global|connectivity' }); applicationIdentity = [string]$credentialMetadata.ConnectorIdentityType -ceq 'Application'; tenantComparisons = $comparisons; tenantBindingEstablished = $comparisons.Count -gt 0 -and @($comparisons | Where-Object { $_.matchesExpectedTenant -ne $true }).Count -eq 0; credentialOrIdentifierValuesReturned = $false; mutationRequests = 0 }
        $applicationId = [guid]::Empty
        if ([guid]::TryParse([string]$certificateMetadata.ApplicationId,[ref]$applicationId)) { $bindingResult.nativeApplicationIdSha256 = Get-LeafRehearsalStateHash $applicationId.ToString('D') }
        $credentialMetadata = $null
        $certificateMetadata = $null
        $json = $bindingResult | ConvertTo-Json -Depth 6 -Compress
        if ([Text.Encoding]::UTF8.GetByteCount($json) -gt 3600) { throw 'The safe native binding schema exceeds its response bound.' }
        'LEAFIT_REHEARSAL_STATE=' + $json
        return
    }
    if ($Projection -ceq 'Timestamp') {
        $cloud = @($connectors | Where-Object { $_.Identifier -ne $ad[0].Identifier })[0]
        $objects = @(Get-ADSyncCSObject -ConnectorIdentifier $cloud.Identifier -StartIndex 0 -MaxResultCount 100 -ErrorAction Stop)
        $users = @($objects | Where-Object { [string]$_.ObjectType -ceq 'user' })
        if ($objects.Count -ge 100 -or $users.Count -ne 1) { throw 'The timestamp format diagnostic requires the complete sole cloud canary.' }
        $settings = [Xml.XmlReaderSettings]::new(); $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit; $settings.XmlResolver = $null; $settings.MaxCharactersInDocument = 2097152
        $reader = [Xml.XmlReader]::Create([IO.StringReader]::new([string]$users[0].SerializedXml),$settings)
        try { $document = [Xml.XmlDocument]::new(); $document.XmlResolver = $null; $document.Load($reader) } finally { $reader.Dispose() }
        $rows = @($document.SelectNodes('//*[local-name()="attr" and @name="lastPasswordChangeTimestamp"]') | ForEach-Object {
            $values = @($_.SelectNodes('./*[local-name()="value"]') | ForEach-Object { $_.InnerText })
            $nativeType = $_.GetAttribute('type').ToLowerInvariant()
            @{ nativeType = if ($nativeType -cin @('integer','string')) { $nativeType } else { 'Other' }; valueCount = $values.Count; generalizedUtcTimestamp = $values.Count -eq 1 -and (Test-LeafGeneralizedTime $values[0]); attributeValuesReturned = $false }
        })
        'LEAFIT_REHEARSAL_STATE=' + (@{ status = 'ReadOnlyNativeTimestampRepresentation'; rows = $rows; mutationRequests = 0; passwordMaterialReadOrReturned = $false } | ConvertTo-Json -Depth 5 -Compress)
        return
    }
    if ($Projection -ceq 'Country') {
        $countryValues = @{}
        $countryRows = @(foreach ($connector in $connectors) {
            $objects = @(Get-ADSyncCSObject -ConnectorIdentifier $connector.Identifier -StartIndex 0 -MaxResultCount 100 -ErrorAction Stop)
            if ($objects.Count -ge 100) { throw 'The country diagnostic needs a complete small pilot page.' }
            $users = @($objects | Where-Object { [string]$_.ObjectType -ceq 'user' })
            if ($users.Count -ne 1) { throw 'Exactly one scoped canary user is required for country metadata comparison.' }
            $role = if ([string]$connector.ConnectorTypeName -ceq 'AD') { 'AD' } else { 'Cloud' }
            $settings = [Xml.XmlReaderSettings]::new(); $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit; $settings.XmlResolver = $null; $settings.MaxCharactersInDocument = 2097152
            $reader = [Xml.XmlReader]::Create([IO.StringReader]::new([string]$users[0].SerializedXml),$settings)
            try { $document = [Xml.XmlDocument]::new(); $document.XmlResolver = $null; $document.Load($reader) } finally { $reader.Dispose() }
            $countryValues[$role] = @($document.SelectNodes('//*[local-name()="attr" and @name="countryCode"]/*[local-name()="value"]') | ForEach-Object { $_.InnerText } | Sort-Object -Unique -CaseSensitive)
            @{ role = $role; countryMetadata = @(Get-LeafNativeCountryShape ([string]$users[0].SerializedXml)) }
        })
        $same = @($countryValues.AD).Count -eq @($countryValues.Cloud).Count -and @($countryValues.AD).Count -gt 0 -and @(Compare-Object @($countryValues.AD) @($countryValues.Cloud) -CaseSensitive).Count -eq 0
        'LEAFIT_REHEARSAL_STATE=' + (@{ status = 'ReadOnlyNativeCountryMappingShape'; sourceAndStagedCountryValuesExactlyEqual = $same; rows = $countryRows; attributeValuesReturned = $false; mutationRequests = 0 } | ConvertTo-Json -Depth 8 -Compress)
        $countryValues = $null
        return
    }
    $selectedConnectors = if ($Projection -ceq 'Xml' -and $ConnectorRole -cne 'Both') { @($connectors | Where-Object { $(if ([string]$_.ConnectorTypeName -ceq 'AD') { 'AD' } else { 'Cloud' }) -ceq $ConnectorRole }) } else { $connectors }
    $spaceCounts = @(foreach ($connector in $selectedConnectors) {
        $requested = if ($Projection -ceq 'Xml') { 100 } else { 1 }
        $sample = @(Get-ADSyncCSObject -ConnectorIdentifier $connector.Identifier -StartIndex 0 -MaxResultCount $requested -ErrorAction Stop)
        $space = @{ role = if ([string]$connector.ConnectorTypeName -ceq 'AD') { 'AD' } else { 'Cloud' }; firstPageCount = $sample.Count }
        if ($Projection -ceq 'Xml' -and $sample.Count) {
            $shapes = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach ($sampleObject in $sample) {
                $settings = [Xml.XmlReaderSettings]::new(); $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit; $settings.XmlResolver = $null; $settings.MaxCharactersInDocument = 2097152
                $reader = [Xml.XmlReader]::Create([IO.StringReader]::new([string]$sampleObject.SerializedXml),$settings)
                try { $document = [Xml.XmlDocument]::new(); $document.XmlResolver = $null; $document.Load($reader) } finally { $reader.Dispose() }
                $nodes = @($document.SelectNodes('//*') | Where-Object { $_.LocalName -match '(?i)export' })
                if ($nodes.Count -gt 30) { throw 'The safe export-node schema projection exceeds its bound.' }
                $nodeSchema = @($nodes | ForEach-Object {
                    if ($_.LocalName -cnotmatch '^[a-zA-Z][a-zA-Z0-9-]{0,100}$') { throw 'An unexpected XML schema name cannot be returned.' }
                    $booleanValue = if ($_.InnerText -cin @('true','false','True','False')) { $_.InnerText.ToLowerInvariant() } else { $null }
                    $operationEnum = if ($_.LocalName -ceq 'export-delta-operation' -and $_.InnerText.Trim() -iin @('none','add','update','modify','delete','replace','delete-add','unspecified')) { $_.InnerText.Trim().ToLowerInvariant() } else { $null }
                    $deltaSchema = @($_.SelectNodes('./*[local-name()="delta"]') | ForEach-Object {
                        $deltaOperation = $_.GetAttribute('operation').ToLowerInvariant()
                        $changes = @($_.SelectNodes('./*[local-name()="attr" or local-name()="dn-attr"]'))
                        $changeNames = @($changes | ForEach-Object { $name = $_.GetAttribute('name'); if ($name -cnotmatch '^[A-Za-z][A-Za-z0-9-]{0,100}$') { throw 'A native pending attribute name is not safe schema metadata.' }; $name } | Sort-Object -Unique)
                        @{ operationEnumOnly = if ($deltaOperation -cin @('none','add','update','modify','delete','replace','delete-add','unspecified')) { $deltaOperation } else { 'Unknown' }; attributeNames = @($_.Attributes | ForEach-Object { $_.LocalName }); elementChildNames = @($_.SelectNodes('./*') | ForEach-Object { $_.LocalName } | Sort-Object -Unique); attributeChangeCount = $changes.Count; attributeChangeNames = $changeNames }
                    })
                    @{ name = $_.LocalName; elementChildNames = @($_.SelectNodes('./*') | ForEach-Object { $_.LocalName } | Sort-Object -Unique); attributeNames = @($_.Attributes | ForEach-Object { $_.LocalName }); empty = [string]::IsNullOrWhiteSpace($_.InnerText); booleanValueOnly = $booleanValue; operationEnumOnly = $operationEnum; deltaSchema = $deltaSchema }
                })
                $shape = @{ exportNodes = $nodeSchema }
                $null = $shapes.Add(($shape | ConvertTo-Json -Depth 6 -Compress))
                if ($shapes.Count -gt 10) { throw 'The native diagnostic has too many distinct schema shapes.' }
            }
            $space.exportNodeShapes = @($shapes | ForEach-Object { $_ | ConvertFrom-Json })
            $space.samplePageComplete = $sample.Count -lt $requested
        }
        $space
    })
    $pending = if ($journal) { [string]$journal.pendingOperation } else { '' }
    if ($pending -and $pending -cnotin @('Scope','AdImport','CloudImport','AdSync','CloudSync')) { throw 'An unexpected native pending operation was retained.' }
    $history = @(foreach ($connector in $connectors) {
        $runs = @(Get-ADSyncRunProfileResult -ConnectorId $connector.Identifier -NumberRequested 1 -ErrorAction Stop)
        $run = if ($runs.Count) { $runs[0] } else { $null }
        $safeFields = @{}
        foreach ($name in @('Result','Status','RunStatus','ResultCode','RunProfileName','ProfileName')) {
            if ($run -and $name -cin @($run.PSObject.Properties.Name)) { $value = [string]$run.$name; if ($value -cmatch '^[A-Za-z][A-Za-z0-9 -]{0,100}$') { $safeFields[$name] = $value } }
        }
        if ($run -and $run.IsRunComplete -is [bool]) { $safeFields.IsRunComplete = $run.IsRunComplete }
        foreach ($name in @('StartTime','EndTime','StartDateTime','EndDateTime','StartDate','EndDate')) {
            if ($run -and $run.$name -is [DateTime]) { $safeFields[$name] = $run.$name.ToUniversalTime().ToString('o') }
        }
        if ($run) {
            $expectedProfile = @($connector.RunProfiles | Where-Object { $_.Name -ceq 'Full Import' })
            $safeFields.exactConnectorMatches = [string]$run.ConnectorId -ieq [string]$connector.Identifier
            $safeFields.fullImportProfileMatches = $expectedProfile.Count -eq 1 -and [string]$run.RunProfileId -ieq [string]$expectedProfile[0].Identifier
            $safeFields.runHistoryIdSha256 = Get-LeafRehearsalStateHash ([string]$run.RunHistoryId)
        }
        @{ role = if ([string]$connector.ConnectorTypeName -ceq 'AD') { 'AD' } else { 'Cloud' }; returnedRunCount = $runs.Count; runPropertyNames = if ($run) { @($run.PSObject.Properties.Name) } else { @() }; safeFields = $safeFields }
    })
    $clock = [TimeZoneInfo]::ConvertTimeBySystemTimeZoneId([DateTimeOffset]::UtcNow,'Romance Standard Time')
    $result = @{ status = 'ReadOnlyRetainedRehearsalState'; checkedUtc = [DateTimeOffset]::UtcNow.ToString('o'); nativeJournalExists = $exists; nativePhase = if ($journal) { [string]$journal.phase } else { 'Absent' }; pendingOperation = $pending; completedOperationCount = if ($journal) { @($journal.completedOperations).Count } else { 0 }; nativeJournalLastWriteUtc = if ($exists) { (Get-Item -LiteralPath $path -Force).LastWriteTimeUtc.ToString('o') } else { $null }; originalComputerScopeOnly = $included.Count -eq 1 -and (Get-LeafRehearsalStateHash ([string]$included[0])) -ceq $ExpectedComputerOuSha256; inclusionCount = $included.Count; exclusionCount = @($partitions[0].ConnectorPartitionScope.ContainerExclusionList | Where-Object { $null -ne $_ }).Count; connectorSpaces = $spaceCounts; nativeRunHistory = $history; staged = $true; schedulerDisabled = $true; idle = $true; operatingCutoffPassed = $clock.TimeOfDay -ge [TimeSpan]::Parse('17:55:00'); mutationRequests = 0; intentOrJournalChanged = $false }
    if ($Projection -ceq 'Xml') { $result = @{ status = 'ReadOnlyNativeExportNodeSchema'; connectorSpaces = $spaceCounts; mutationRequests = 0; attributeValuesOrRawXmlReturned = $false } }
    $json = $result | ConvertTo-Json -Depth 12 -Compress
    if ([Text.Encoding]::UTF8.GetByteCount($json) -gt 3600) { throw 'The safe retained-state projection exceeds the native response budget.' }
    'LEAFIT_REHEARSAL_STATE=' + $json
} catch {
    'LEAFIT_REHEARSAL_STATE=' + (@{ status = 'Stopped'; errorType = $_.Exception.GetType().Name; errorLine = $_.InvocationInfo.ScriptLineNumber; mutationRequests = 0; rawErrorNotReturned = $true } | ConvertTo-Json -Compress)
    exit 1
} finally { $connectors = $null; $journal = $null }