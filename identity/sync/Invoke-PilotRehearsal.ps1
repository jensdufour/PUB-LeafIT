#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Discover','Preview','Apply','Verify','CheckOnly')][string]$Mode = 'Discover',
    [string]$ExpectedComputerSha256,
    [string]$ExpectedDomainSha256,
    [ValidateSet('Commands','Profiles','Scope','Objects')][string]$DiscoverySlice = 'Commands',
    [string]$DefinitionBase64,
    [string]$ExpectedDefinitionSha256,
    [ValidateSet('Scope','AdImport','CloudImport','AdSync','CloudSync')][string]$Operation = 'Scope',
    [string]$ApprovalBase64,
    [string]$ExpectedApprovalSha256,
    [string]$ExpectedRehearsalSourceSha256
)

$ErrorActionPreference = 'Stop'

function Get-LeafRehearsalHash {
    param([string]$Text, [switch]$Exact)
    $algorithm = [Security.Cryptography.SHA256]::Create()
    $value = if ($Exact) { $Text } else { $Text.Trim().ToLowerInvariant() }
    try { return ([BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($value)))).Replace('-','') }
    finally { $algorithm.Dispose() }
}

function Get-LeafRehearsalProfiles {
    param([object[]]$Profiles)
    return @(foreach ($profile in $Profiles) {
        $name = [string]$profile.Name
        if ($name -notmatch '^[A-Za-z][A-Za-z0-9 -]{0,80}$') { throw 'A native run-profile name is not safe metadata.' }
        $steps = @($profile.RunSteps | Where-Object { $null -ne $_ })
        $kinds = @(foreach ($step in $steps) {
            $kind = if ('TaskType' -cin @($step.PSObject.Properties.Name)) { [string]$step.TaskType } else { [string]$step.StepType }
            if ($kind -notmatch '^[A-Za-z][A-Za-z0-9 -]{0,80}$') { $kind = 'Unknown' }
            $kind
        })
        $allowed = $steps.Count -gt 0 -and @($kinds | Where-Object { ($_ -replace '[- ]','').ToLowerInvariant() -cnotin @('fullimport','deltaimport','fullsynchronization','deltasynchronization') }).Count -eq 0
        [ordered]@{ name = $name; stepCount = $steps.Count; stepTypes = $kinds; importSyncOnly = $allowed; propertyNames = @($profile.PSObject.Properties.Name); firstStepPropertyNames = if ($steps.Count) { @($steps[0].PSObject.Properties.Name) } else { @() } }
    })
}

function Get-LeafRehearsalScope {
    param([object[]]$Connectors, [string[]]$ExpectedContainers)
    $ad = @($Connectors | Where-Object { [string]$_.ConnectorTypeName -match '(?i)active.directory|^AD$' -or [string]$_.ConnectorType -ceq 'AD' })
    if ($Connectors.Count -ne 2 -or $ad.Count -ne 1 -or $ExpectedContainers.Count -ne 3 -or @($ExpectedContainers | Sort-Object -Unique).Count -ne 3) { throw 'Exactly two connectors and three distinct reviewed containers are required.' }
    $partitions = @($ad[0].Partitions | Where-Object { $_.Selected })
    if ($partitions.Count -ne 1) { throw 'Exactly one selected AD partition is required.' }
    $scope = $partitions[0].ConnectorPartitionScope
    foreach ($property in @('ContainerInclusionList','ContainerExclusionList','ObjectClasses')) { if ($property -cnotin @($scope.PSObject.Properties.Name)) { throw 'The native container-scope schema differs.' } }
    $included = @($scope.ContainerInclusionList | Where-Object { $null -ne $_ })
    $before = $included.Count -eq 1 -and [string]$included[0] -ieq $ExpectedContainers[0]
    $after = $included.Count -eq 3 -and @(Compare-Object @($ExpectedContainers | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object) @($included | ForEach-Object { ([string]$_).ToLowerInvariant() } | Sort-Object)).Count -eq 0
    if (-not $before -and -not $after) { throw 'Only the original computer-only scope or exact three-container rehearsal scope is allowed.' }
    $excluded = @($scope.ContainerExclusionList | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ } | Sort-Object -CaseSensitive)
    return @{ originalComputerScopeOnly = $before; exactRehearsalScope = $after; nativeExclusionCount = $excluded.Count; nativeExclusionsSha256 = Get-LeafRehearsalHash (ConvertTo-Json -InputObject $excluded -Compress) -Exact; includedContainerSha256 = @($included | ForEach-Object { Get-LeafRehearsalHash ([string]$_) }); connectorIdentifiersSha256 = Get-LeafRehearsalHash (ConvertTo-Json -InputObject @($Connectors | ForEach-Object { [string]$_.Identifier } | Sort-Object -CaseSensitive) -Compress) -Exact }
}

function Get-LeafRehearsalPendingDelta {
    param([string]$Xml, [string]$Role, [string]$ObjectType, [string]$ObjectDn, $Definition, [ValidateSet('BabakS','AndreL')][string]$IdentityAlias = 'BabakS', [string]$ExpectedOwnershipMarker, [string[]]$ExpectedMemberDnSha256 = @())
    if ($ExpectedOwnershipMarker -and $ExpectedOwnershipMarker -cnotmatch '^LeafIT (?:disabled pilot canary; definition=[A-F0-9]{64}|pilot AD counterpart; alias=AndreL; definition=[A-F0-9]{64})$') { throw 'The explicit native ownership marker is malformed.' }
    if ($ExpectedMemberDnSha256.Count -gt 2 -or @($ExpectedMemberDnSha256 | Where-Object { $_ -cnotmatch '^[A-F0-9]{64}$' }).Count) { throw 'Only the reviewed one/two-user membership references may be supplied.' }
    if (-not $Xml -or $Xml.Length -gt 2097152) { throw 'A bounded native connector-space XML document is required.' }
    $settings = [Xml.XmlReaderSettings]::new(); $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit; $settings.XmlResolver = $null; $settings.MaxCharactersInDocument = 2097152
    $reader = [Xml.XmlReader]::Create([IO.StringReader]::new($Xml),$settings)
    try { $document = [Xml.XmlDocument]::new(); $document.XmlResolver = $null; $document.Load($reader) } finally { $reader.Dispose() }
    $sections = @($document.SelectNodes('//*') | Where-Object { $_.LocalName -in @('unapplied-export','pending-export','unconfirmed-export') })
    if (@($sections | Group-Object LocalName | Where-Object { $_.Count -gt 1 }).Count) { throw 'Duplicate native export sections require inspection.' }
    $pending = @(foreach ($section in $sections) {
        $sectionDeltas = @($section.SelectNodes('./*[local-name()="delta"]'))
        if ($section.Attributes.Count -or $sectionDeltas.Count -ne 1 -or $section.SelectNodes('./*').Count -ne 1) { throw 'An unfamiliar native export-section shape requires inspection.' }
        $sectionKind = $sectionDeltas[0].GetAttribute('operation').ToLowerInvariant()
        if ($sectionKind -ceq 'none') {
            if (@($sectionDeltas[0].Attributes | Where-Object { $_.LocalName -cnotin @('operation','dn') }).Count -or @($sectionDeltas[0].SelectNodes('./*') | Where-Object { $_.LocalName -cne 'anchor' }).Count -or $sectionDeltas[0].SelectNodes('./*[local-name()="anchor"]').Count -gt 1) { throw 'A native no-op export delta contains unexpected changes or metadata.' }
            continue
        }
        if ($section.LocalName -ceq 'unconfirmed-export') { throw 'An actionable unconfirmed export is outside this no-export rehearsal.' }
        Write-Output -NoEnumerate $section
    })
    $operationMetadata = @($document.SelectNodes('//*[local-name()="export-delta-operation"]'))
    $metadataKind = ''
    if ($operationMetadata.Count -gt 1) { throw 'Duplicate native export-operation metadata requires inspection.' }
    if ($operationMetadata.Count -eq 1) {
        if ($operationMetadata[0].Attributes.Count -or $operationMetadata[0].SelectNodes('./*').Count) { throw 'Native export-operation metadata must be a scalar.' }
        $metadataKind = $operationMetadata[0].InnerText.Trim().ToLowerInvariant()
        if ($metadataKind -cnotin @('none','add','update') -or ($metadataKind -ceq 'none' -and $pending.Count) -or ($metadataKind -cne 'none' -and $pending.Count -ne 1)) { throw 'Unknown, deletion or contradictory native export-operation metadata is blocked.' }
    }
    foreach ($timestampNode in @($document.SelectNodes('//*[local-name()="last-export-delta-time"]'))) {
        $timestampValue = [DateTimeOffset]::MinValue
        if ($timestampNode.Attributes.Count -or $timestampNode.SelectNodes('./*').Count -or -not [DateTimeOffset]::TryParse($timestampNode.InnerText,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$timestampValue)) { throw 'Native export-delta timing metadata is not a valid scalar timestamp.' }
    }
    $otherExport = @($document.SelectNodes('//*') | Where-Object { $_.LocalName -match '(?i)export' -and $_.LocalName -notin @('last-export-delta-time','export-delta-operation','unapplied-export','pending-export','unconfirmed-export','unapplied-export-hologram','pending-export-hologram','unconfirmed-export-hologram','export-hologram','export-error','export-errors','exported-delta') })
    if ($otherExport.Count) { throw 'An unrecognized export-related connector-space XML node requires inspection.' }
    $result = @(foreach ($container in $pending) {
        $deltas = @($container.SelectNodes('./*[local-name()="delta"]'))
        if ($container.HasChildNodes -and $deltas.Count -ne 1) { throw 'An unrecognized pending-export delta shape requires inspection.' }
        foreach ($delta in $deltas) {
            $operationKind = $delta.GetAttribute('operation').ToLowerInvariant()
            if ($operationKind -cnotin @('add','update')) { throw 'Deletion, replacement or unknown pending operations are not permitted.' }
            if ($metadataKind -and $metadataKind -cne $operationKind) { throw 'Native export-operation metadata contradicts its pending delta.' }
            $attributes = @($delta.SelectNodes('./*[local-name()="attr" or local-name()="dn-attr"]'))
            $names = @($attributes | ForEach-Object { $_.GetAttribute('name') })
            if (-not $names.Count -or @($names | Where-Object { $_ -cnotmatch '^[A-Za-z][A-Za-z0-9-]{0,100}$' -or ($_ -ine 'lastPasswordChangeTimestamp' -and $_ -match '(?i)password|unicodepwd|pwdhistory|supplementalcredential|keycredential') }).Count) { throw 'Unexpected or credential-bearing pending attributes are blocked.' }
            $userDn = 'CN=' + $IdentityAlias + ',' + $Definition.user.Path
            $domainDn = (($Definition.domainName -split '\.' | ForEach-Object { 'DC=' + $_ }) -join ',')
            $groupDn = 'CN=' + $Definition.securityGroupName + ',OU=' + $Definition.groupOuName + ',' + $domainDn
            $identity = if ($Role -ceq 'AD') { if ($ObjectType -ceq 'user' -and $ObjectDn -ieq $userDn) { 'CanaryUser' } elseif ($ObjectType -ceq 'group' -and $ObjectDn -ieq $groupDn) { 'PilotGroup' } else { 'Unexpected' } } else {
                $userValues = @($document.SelectNodes('//*[local-name()="attr"]') | Where-Object { $_.GetAttribute('name') -ieq 'userPrincipalName' } | ForEach-Object { $_.SelectNodes('./*[local-name()="value"]') } | ForEach-Object { $_.InnerText })
                $groupValues = @($document.SelectNodes('//*[local-name()="attr"]') | Where-Object { $_.GetAttribute('name') -ieq 'displayName' } | ForEach-Object { $_.SelectNodes('./*[local-name()="value"]') } | ForEach-Object { $_.InnerText })
                if ($ObjectType -ceq 'user' -and $Definition.user.UserPrincipalName -iin $userValues -and @($userValues | Where-Object { $_ -ine $Definition.user.UserPrincipalName }).Count -eq 0) { 'CanaryUser' } elseif ($ObjectType -ceq 'group' -and $Definition.securityGroupName -cin $groupValues -and @($groupValues | Where-Object { $_ -cne $Definition.securityGroupName }).Count -eq 0) { 'PilotGroup' } else { 'Unexpected' }
            }
            if ($identity -ceq 'Unexpected') { throw 'An unrelated pending AD/cloud object is blocked.' }
            $allowed = if ($Role -ceq 'AD') { @('mS-DS-ConsistencyGuid') } elseif ($identity -ceq 'CanaryUser') { @('accountEnabled','sourceAnchor','sourceAnchorBinary','displayName','givenName','sn','surname','userPrincipalName','mail','proxyAddresses','mailNickname','company','companyName','onPremisesSecurityIdentifier','onPremisesSamAccountName','onPremisesDomainName','onPremisesDistinguishedName','onPremisesUserPrincipalName','securityIdentifier','netBiosName','domainFQDN','dnsDomainName') } else { @('sourceAnchor','displayName','description','mailNickname','member','securityEnabled','mailEnabled','onPremisesSecurityIdentifier','securityIdentifier') }
            if ($Role -ceq 'Cloud') { $allowed += @('commonName','description','dnsDomainName','netBiosName','onPremiseSecurityIdentifier','onPremisesObjectIdentifier','onPremisesSamAccountName'); if ($identity -ceq 'CanaryUser') { $allowed += @('countryCode','lastPasswordChangeTimestamp') } }
            if (@($names | Where-Object { $_ -inotin $allowed }).Count) { throw 'A pending attribute is outside the reviewed first-canary projection.' }
            if ($Role -ceq 'AD' -and ($identity -cne 'CanaryUser' -or $operationKind -cne 'update' -or $names.Count -ne 1 -or $names[0] -ine 'mS-DS-ConsistencyGuid')) { throw 'Only the expected unexported native source-anchor proposal is recognized for AD.' }
            $valueHashes = [ordered]@{}
            foreach ($attribute in $attributes) {
                $attributeName = $attribute.GetAttribute('name')
                $values = @($attribute.SelectNodes('./*[local-name()="value"]') | ForEach-Object {
                    $text = $_.InnerText
                    if ($attribute.GetAttribute('type') -ieq 'integer') {
                        $number = [long]0
                        if ($text -cmatch '^0[xX][0-9A-Fa-f]{1,16}$') { $number = [Convert]::ToInt64($text.Substring(2),16) }
                        elseif (-not [long]::TryParse($text,[Globalization.NumberStyles]::Integer,[Globalization.CultureInfo]::InvariantCulture,[ref]$number)) { throw 'A declared native integer has an invalid representation.' }
                        $number.ToString([Globalization.CultureInfo]::InvariantCulture)
                    } else { $text }
                })
                if ($attributeName -iin @('userPrincipalName','mail') -and ($values.Count -ne 1 -or $values[0] -ine $Definition.user.UserPrincipalName)) { throw 'The proposed cloud UPN or primary mail address differs.' }
                if ($attributeName -ieq 'proxyAddresses' -and @($values | Where-Object { $_ -inotin @($Definition.user.OtherAttributes.proxyAddresses) }).Count) { throw 'An unexpected proposed cloud address is blocked.' }
                if ($Role -ceq 'Cloud' -and $attributeName -ieq 'proxyAddresses' -and ($values.Count -ne @($Definition.user.OtherAttributes.proxyAddresses).Count -or @(Compare-Object @($Definition.user.OtherAttributes.proxyAddresses) $values -CaseSensitive).Count)) { throw 'The full proposed cloud address set differs from the original reviewed set.' }
                if ($Role -ceq 'Cloud' -and $attributeName -iin @('commonName','displayName','givenName','surname','company','onPremisesSamAccountName','onPremisesDistinguishedName')) {
                    $expected = switch ($attributeName.ToLowerInvariant()) { 'commonname' { if ($identity -ceq 'CanaryUser') { $IdentityAlias } else { [string]$Definition.securityGroupName } }; 'displayname' { if ($identity -ceq 'CanaryUser') { [string]$Definition.user.DisplayName } else { [string]$Definition.securityGroupName } }; 'givenname' { [string]$Definition.user.GivenName }; 'surname' { [string]$Definition.user.Surname }; 'company' { [string]$Definition.user.Company }; 'onpremisessamaccountname' { if ($identity -ceq 'CanaryUser') { $IdentityAlias } else { [string]$Definition.securityGroupName } }; 'onpremisesdistinguishedname' { $userDn } }
                    if ($values.Count -ne 1 -or $values[0] -cne $expected) { throw 'A proposed cloud identity attribute differs from the reviewed original identity.' }
                }
                if ($Role -ceq 'Cloud' -and $attributeName -ieq 'description') {
                    $marker = 'LeafIT disabled pilot canary; definition=' + (Get-LeafRehearsalHash (ConvertTo-Json -InputObject $Definition -Depth 12 -Compress) -Exact)
                    if ($ExpectedOwnershipMarker) { $marker = $ExpectedOwnershipMarker }
                    if ($values.Count -ne 1 -or $values[0] -cne $marker) { throw 'The proposed cloud description differs from the original native ownership marker.' }
                }
                if ($Role -ceq 'Cloud' -and $attributeName -ieq 'dnsDomainName' -and ($values.Count -ne 1 -or $values[0] -ine $Definition.domainName)) { throw 'The proposed cloud DNS domain differs from the reviewed AD domain.' }
                if ($Role -ceq 'Cloud' -and $attributeName -ieq 'countryCode' -and ($values.Count -ne 1 -or $values[0] -cne '0')) { throw 'An unreviewed non-default country code is proposed.' }
                if ($Role -ceq 'Cloud' -and $attributeName -ieq 'member') {
                    $memberDns = @($attribute.SelectNodes('./*[local-name()="dn-value"]/*[local-name()="dn"]') | ForEach-Object { $_.InnerText })
                    $expectedMemberCount = if ($ExpectedMemberDnSha256.Count) { $ExpectedMemberDnSha256.Count } else { 1 }
                    if ($identity -cne 'PilotGroup' -or $memberDns.Count -ne $expectedMemberCount -or @($memberDns | Where-Object { [string]::IsNullOrWhiteSpace($_) }).Count) { throw 'The staged pilot group must contain exactly the reviewed native user DN references.' }
                    $memberHashes = @($memberDns | ForEach-Object { Get-LeafRehearsalHash $_ } | Sort-Object -CaseSensitive)
                    if ($ExpectedMemberDnSha256.Count -and @(Compare-Object @($ExpectedMemberDnSha256 | Sort-Object -CaseSensitive) $memberHashes -CaseSensitive).Count) { throw 'An unrelated staged group membership reference is proposed.' }
                    if ($memberHashes.Count -eq 1) { $valueHashes.memberObjectDnSha256 = $memberHashes[0] }
                    $valueHashes.memberSetSha256 = Get-LeafRehearsalHash ($memberHashes -join "`n") -Exact
                }
                if ($Role -ceq 'Cloud' -and $attributeName -iin @('accountEnabled','securityEnabled') -and ($values.Count -ne 1 -or $values[0] -inotin @('true','1'))) { throw 'The proposed cloud identity/security enablement is not true.' }
                if ($Role -ceq 'Cloud' -and $attributeName -ieq 'lastPasswordChangeTimestamp') {
                    $changedAt = [DateTimeOffset]::MinValue
                    if ($values.Count -ne 1) { throw 'The staged password-change timestamp is missing or multivalued.' }
                    if ($attribute.GetAttribute('type') -ieq 'integer') { $changedAt = [DateTimeOffset][DateTime]::FromFileTimeUtc([long]$values[0]) }
                    elseif (-not [DateTimeOffset]::TryParse($values[0],[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$changedAt) -and -not ($values[0] -cmatch '^\d{14}(?:\.\d{1,7})?Z$' -and [DateTimeOffset]::TryParseExact($values[0],[string[]]@("yyyyMMddHHmmss'Z'","yyyyMMddHHmmss.FFFFFFF'Z'"),[Globalization.CultureInfo]::InvariantCulture,([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal),[ref]$changedAt))) { throw 'The staged password-change timestamp is invalid metadata, not a password transition.' }
                    if ($changedAt -gt [DateTimeOffset]::UtcNow.AddMinutes(5)) { throw 'The staged password-change timestamp is in the future.' }
                }
                if ($Role -ceq 'Cloud' -and $attributeName -iin @('sourceAnchor','onPremisesObjectIdentifier','onPremiseSecurityIdentifier')) {
                    if ($values.Count -ne 1 -or [string]::IsNullOrWhiteSpace($values[0])) { throw 'A staged source identity attribute is missing or multivalued.' }
                    if ($attributeName -ieq 'onPremiseSecurityIdentifier') {
                        if ($values[0] -match '^S-1-') { $sid = [Security.Principal.SecurityIdentifier]::new($values[0]) }
                        else { $sidBytes = [Convert]::FromBase64String($values[0]); $sid = [Security.Principal.SecurityIdentifier]::new($sidBytes,0); if ($sid.BinaryLength -ne $sidBytes.Length) { throw 'The staged binary SID contains trailing or incomplete data.' } }
                        $valueHashes[$attributeName] = Get-LeafRehearsalHash ([string]$sid.Value)
                    }
                    else { $guidValue = [guid]::Empty; $validGuid = [guid]::TryParse($values[0],[ref]$guidValue); if (-not $validGuid) { $bytes = [Convert]::FromBase64String($values[0]); if ($bytes.Count -ne 16) { throw 'A staged source identifier is not GUID-sized.' } }; $valueHashes[$attributeName] = Get-LeafRehearsalHash $values[0] -Exact }
                }
            }
            @{ role = $Role; identity = $identity; operation = $operationKind; attributeNames = @($names | Sort-Object -CaseSensitive); identityValueSha256 = $valueHashes; objectDnSha256 = Get-LeafRehearsalHash $ObjectDn; deltaSha256 = Get-LeafRehearsalHash $delta.OuterXml -Exact; exported = $false }
        }
    })
    return $result
}

function Get-LeafRehearsalCsState {
    param([object[]]$Connectors, $Definition)
    $counts = @(); $pending = @()
    foreach ($connector in $Connectors) {
        $role = if ([string]$connector.ConnectorTypeName -ceq 'AD') { 'AD' } else { 'Cloud' }
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $offset = 0
        do {
            $page = @(Get-ADSyncCSObject -ConnectorIdentifier $connector.Identifier -StartIndex $offset -MaxResultCount 100 -ErrorAction Stop)
            foreach ($item in $page) {
                if ($null -eq $item -or -not $seen.Add([string]$item.ObjectId) -or $item.HasSyncError -or $item.HasExportError) { throw 'Connector-space pagination, sync errors or export errors require review.' }
                $pending += @(Get-LeafRehearsalPendingDelta ([string]$item.SerializedXml) $role ([string]$item.ObjectType) ([string]$item.DistinguishedName) $Definition)
            }
            $offset += $page.Count
            if ($offset -gt 5000 -or $pending.Count -gt 10) { throw 'The complete pilot connector-space projection exceeds its reviewed bound.' }
        } while ($page.Count -eq 100)
        $counts += @{ role = $role; objects = $seen.Count; enumerationComplete = $true }
    }
    return @{ connectorSpaces = $counts; pending = $pending; pendingObjects = $pending.Count; pendingProjectionSha256 = Get-LeafRehearsalHash (ConvertTo-Json -InputObject $pending -Depth 6 -Compress) -Exact; complete = $true }
}

function Invoke-LeafRehearsalStep {
    param([string]$Step, $State, [scriptblock]$Check, [scriptblock]$Write, [scriptblock]$Save, [scriptblock]$Readback)
    $sequence = @('Scope','AdImport','CloudImport','AdSync','CloudSync')
    if ($State.pendingOperation -or $State.phase -ceq 'SubmissionPending') { throw 'An uncertain rehearsal operation must not replay.' }
    $null = & $Check
    if ($Step -cin @($State.completedOperations)) { return @{ status = 'NoChange'; operation = $Step; mutationRequests = 0; completedOperations = @($State.completedOperations); readback = (& $Readback) } }
    if (@($State.completedOperations).Count -ge $sequence.Count -or $sequence[@($State.completedOperations).Count] -cne $Step) { throw 'Rehearsal operations must follow the exact approved sequence.' }
    $State.phase = 'SubmissionPending'; $State.pendingOperation = $Step
    $null = & $Save $State
    $null = & $Check
    $null = & $Write
    $observedReadback = & $Readback
    $State.completedOperations = @($State.completedOperations) + @($Step); $State.pendingOperation = ''; $State.phase = if (@($State.completedOperations).Count -eq 5) { 'Complete' } else { 'KnownProgress' }
    $null = & $Save $State
    return @{ status = 'RehearsalOperationVerified'; operation = $Step; mutationRequests = 1; completedOperations = @($State.completedOperations); readback = $observedReadback }
}

if ($Mode -ceq 'CheckOnly') {
    $profiles = @(
        [pscustomobject]@{ Name = 'Full Import'; RunSteps = @([pscustomobject]@{ StepType = 'FullImport' }) }
        [pscustomobject]@{ Name = 'Delta Synchronization'; RunSteps = @([pscustomobject]@{ StepType = 'DeltaSynchronization' }) }
        [pscustomobject]@{ Name = 'Export'; RunSteps = @([pscustomobject]@{ StepType = 'Export' }) }
        [pscustomobject]@{ Name = 'Misleading Import'; RunSteps = @([pscustomobject]@{ StepType = 'FullImport' },[pscustomobject]@{ StepType = 'Export' }) }
        [pscustomobject]@{ Name = 'Unknown'; RunSteps = @() }
        [pscustomobject]@{ Name = 'Native Full Import'; RunSteps = @([pscustomobject]@{ TaskType = 'FullImport' }) }
        [pscustomobject]@{ Name = 'Conflicting Import'; RunSteps = @([pscustomobject]@{ TaskType = 'Export'; StepType = 'FullImport' }) }
    )
    $result = @(Get-LeafRehearsalProfiles $profiles)
    if ($result.Count -ne 7 -or -not $result[0].importSyncOnly -or -not $result[1].importSyncOnly -or -not $result[5].importSyncOnly -or @($result[2],$result[3],$result[4],$result[6] | Where-Object { $_.importSyncOnly }).Count) { throw 'Export, mixed or unknown native profiles escaped the import/sync allowlist.' }
    $containers = @('OU=Computers,DC=example,DC=invalid','OU=Users,DC=example,DC=invalid','OU=Groups,DC=example,DC=invalid')
    $scopeFixture = [pscustomobject]@{ ContainerInclusionList = @($containers[0]); ContainerExclusionList = @('NON_CREDENTIAL_EXCLUSION'); ObjectClasses = @('user','group','computer') }
    $connectorFixture = @([pscustomobject]@{ ConnectorTypeName = 'AD'; Identifier = 'NON_CREDENTIAL_AD'; Partitions = @([pscustomobject]@{ Selected = $true; ConnectorPartitionScope = $scopeFixture }) },[pscustomobject]@{ ConnectorTypeName = 'Other'; Identifier = 'NON_CREDENTIAL_CLOUD' })
    $original = Get-LeafRehearsalScope $connectorFixture $containers
    $scopeFixture.ContainerInclusionList = $containers
    $expanded = Get-LeafRehearsalScope $connectorFixture $containers
    if (-not $original.originalComputerScopeOnly -or -not $expanded.exactRehearsalScope -or $original.nativeExclusionsSha256 -cne $expanded.nativeExclusionsSha256) { throw 'Exact scope or exclusion preservation failed.' }
    $scopeFixture.ContainerInclusionList = @($containers[0],'DC=example,DC=invalid')
    $rejected = $false; try { $null = Get-LeafRehearsalScope $connectorFixture $containers } catch { $rejected = $true }
    if (-not $rejected) { throw 'A broadened or partial scope was accepted.' }
    $definitionFixture = [pscustomobject]@{ domainName = 'example.invalid'; securityGroupName = 'PilotGroup'; groupOuName = 'Groups'; user = [pscustomobject]@{ Path = $containers[1]; UserPrincipalName = 'canary@example.invalid'; OtherAttributes = [pscustomobject]@{ proxyAddresses = @('SMTP:canary@example.invalid') } } }
    $xmlFixture = '<cs-object><unapplied-export><delta operation="add"><attr name="userPrincipalName"><value>canary@example.invalid</value></attr></delta></unapplied-export></cs-object>'
    if (@(Get-LeafRehearsalPendingDelta $xmlFixture 'Cloud' 'user' 'NON_CREDENTIAL_OBJECT_DN' $definitionFixture).Count -ne 1) { throw 'The recognized single-user pending XML was not projected.' }
    $nativeNoneFixture = '<cs-object><export-delta-operation>none</export-delta-operation></cs-object>'
    if (@(Get-LeafRehearsalPendingDelta $nativeNoneFixture 'AD' 'user' 'NON_CREDENTIAL_OBJECT_DN' $definitionFixture).Count -ne 0) { throw 'Native scalar none metadata was not recognized as no pending export.' }
    $noOpDeltaFixture = '<delta operation="none" dn="NON_CREDENTIAL_OBJECT_DN"><anchor>NON_CREDENTIAL_ANCHOR_METADATA</anchor></delta>'
    $nativeNoOpSectionsFixture = '<cs-object><unapplied-export>' + $noOpDeltaFixture + '</unapplied-export><unconfirmed-export>' + $noOpDeltaFixture + '</unconfirmed-export><unapplied-export-hologram><entry /></unapplied-export-hologram><unconfirmed-export-hologram><entry /></unconfirmed-export-hologram><export-delta-operation>none</export-delta-operation></cs-object>'
    if (@(Get-LeafRehearsalPendingDelta $nativeNoOpSectionsFixture 'AD' 'user' 'NON_CREDENTIAL_OBJECT_DN' $definitionFixture).Count -ne 0) { throw 'The actual native no-op section schema was not accepted as zero pending changes.' }
    foreach ($invalidNoOp in @($nativeNoOpSectionsFixture.Replace('<anchor>NON_CREDENTIAL_ANCHOR_METADATA</anchor>','<attr name="unicodePwd"><value>NON_CREDENTIAL_DO_NOT_ACCEPT</value></attr>'),$nativeNoOpSectionsFixture.Replace('operation="none"','operation="update"'))) {
        $rejected = $false; try { $null = Get-LeafRehearsalPendingDelta $invalidNoOp 'AD' 'user' 'NON_CREDENTIAL_OBJECT_DN' $definitionFixture } catch { $rejected = $true }
        if (-not $rejected) { throw 'Changed or actionable native no-op/confirmation sections escaped refusal.' }
    }
    $nativeAddFixture = $xmlFixture.Replace('<cs-object>','<cs-object><export-delta-operation>add</export-delta-operation>')
    if (@(Get-LeafRehearsalPendingDelta $nativeAddFixture 'Cloud' 'user' 'NON_CREDENTIAL_OBJECT_DN' $definitionFixture).Count -ne 1) { throw 'Native operation metadata was not checked against its matching pending delta.' }
    $timestampedAddFixture = $nativeAddFixture.Replace('</cs-object>','<last-export-delta-time>2030-01-01T00:00:00Z</last-export-delta-time></cs-object>')
    if (@(Get-LeafRehearsalPendingDelta $timestampedAddFixture 'Cloud' 'user' 'NON_CREDENTIAL_OBJECT_DN' $definitionFixture).Count -ne 1) { throw 'Native delta timing metadata blocked a valid pending add.' }
    $invalidTimestampRejected = $false; try { $null = Get-LeafRehearsalPendingDelta ($timestampedAddFixture.Replace('2030-01-01T00:00:00Z','NON_CREDENTIAL_NOT_A_TIMESTAMP')) 'Cloud' 'user' 'NON_CREDENTIAL_OBJECT_DN' $definitionFixture } catch { $invalidTimestampRejected = $true }
    if (-not $invalidTimestampRejected) { throw 'An invalid native metadata timestamp escaped rejection.' }
    $sidFixture = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    $sidBytesFixture = [byte[]]::new($sidFixture.BinaryLength); $sidFixture.GetBinaryForm($sidBytesFixture,0)
    $binarySidFixture = $xmlFixture.Replace('</delta>',('<attr name="onPremiseSecurityIdentifier"><value>' + [Convert]::ToBase64String($sidBytesFixture) + '</value></attr></delta>'))
    $parsedSid = @(Get-LeafRehearsalPendingDelta $binarySidFixture 'Cloud' 'user' 'NON_CREDENTIAL_OBJECT_DN' $definitionFixture)
    if ($parsedSid[0].identityValueSha256.onPremiseSecurityIdentifier -cne (Get-LeafRehearsalHash ([string]$sidFixture.Value))) { throw 'The native binary SID encoding differs from the exact Windows SID identity.' }
    $fileTimeFixture = [DateTime]::UtcNow.AddDays(-1).ToFileTimeUtc()
    $nativeIntegerFixture = $xmlFixture.Replace('</delta>',('<attr name="countryCode" type="integer"><value>0x00000000</value></attr><attr name="lastPasswordChangeTimestamp" type="integer"><value>0x' + $fileTimeFixture.ToString('X16',[Globalization.CultureInfo]::InvariantCulture) + '</value></attr></delta>'))
    if (@(Get-LeafRehearsalPendingDelta $nativeIntegerFixture 'Cloud' 'user' 'NON_CREDENTIAL_OBJECT_DN' $definitionFixture).Count -ne 1) { throw 'Native hexadecimal country and FILETIME metadata were not normalized correctly.' }
    $generalizedTimeFixture = $xmlFixture.Replace('</delta>',('<attr name="lastPasswordChangeTimestamp" type="string"><value>' + [DateTime]::UtcNow.AddDays(-1).ToString("yyyyMMddHHmmss'.0Z'",[Globalization.CultureInfo]::InvariantCulture) + '</value></attr></delta>'))
    if (@(Get-LeafRehearsalPendingDelta $generalizedTimeFixture 'Cloud' 'user' 'NON_CREDENTIAL_OBJECT_DN' $definitionFixture).Count -ne 1) { throw 'Native LDAP generalized UTC metadata was not normalized correctly.' }
    $invalidGeneralizedTimeRejected = $false; try { $null = Get-LeafRehearsalPendingDelta ($xmlFixture.Replace('</delta>','<attr name="lastPasswordChangeTimestamp" type="string"><value>20301399010203.0Z</value></attr></delta>')) 'Cloud' 'user' 'NON_CREDENTIAL_OBJECT_DN' $definitionFixture } catch { $invalidGeneralizedTimeRejected = $true }
    if (-not $invalidGeneralizedTimeRejected) { throw 'An invalid native generalized UTC calendar value escaped rejection.' }
    $memberFixture = '<cs-object><unapplied-export><delta operation="add"><attr name="displayName"><value>PilotGroup</value></attr><dn-attr name="member"><dn-value><dn>CN=NON_CREDENTIAL_CANARY</dn></dn-value></dn-attr></delta></unapplied-export></cs-object>'
    $memberProof = @(Get-LeafRehearsalPendingDelta $memberFixture 'Cloud' 'group' 'NON_CREDENTIAL_GROUP_DN' $definitionFixture)
    if ($memberProof.Count -ne 1 -or $memberProof[0].identityValueSha256.memberObjectDnSha256 -cne (Get-LeafRehearsalHash 'CN=NON_CREDENTIAL_CANARY')) { throw 'The exact staged group membership reference was not fingerprinted.' }
    $twoMemberFixture = $memberFixture.Replace('</dn-attr>','<dn-value><dn>CN=NON_CREDENTIAL_SECOND</dn></dn-value></dn-attr>')
    $twoMemberHashes = @((Get-LeafRehearsalHash 'CN=NON_CREDENTIAL_CANARY'),(Get-LeafRehearsalHash 'CN=NON_CREDENTIAL_SECOND'))
    if (@(Get-LeafRehearsalPendingDelta $twoMemberFixture 'Cloud' 'group' 'NON_CREDENTIAL_GROUP_DN' $definitionFixture -ExpectedMemberDnSha256 $twoMemberHashes).Count -ne 1) { throw 'The exact two-user staged group set was rejected.' }
    $wrongMemberRejected = $false; try { $null = Get-LeafRehearsalPendingDelta ($twoMemberFixture.Replace('NON_CREDENTIAL_SECOND','NON_CREDENTIAL_UNRELATED')) 'Cloud' 'group' 'NON_CREDENTIAL_GROUP_DN' $definitionFixture -ExpectedMemberDnSha256 $twoMemberHashes } catch { $wrongMemberRejected = $true }
    if (-not $wrongMemberRejected) { throw 'An unrelated member escaped the exact two-user group guard.' }
    foreach ($invalidIntegerFixture in @($nativeIntegerFixture.Replace('0x00000000','0x00000001'),$nativeIntegerFixture.Replace('0x00000000','0xINVALID'))) {
        $rejected = $false; try { $null = Get-LeafRehearsalPendingDelta $invalidIntegerFixture 'Cloud' 'user' 'NON_CREDENTIAL_OBJECT_DN' $definitionFixture } catch { $rejected = $true }
        if (-not $rejected) { throw 'A changed country value or invalid native integer escaped rejection.' }
    }
    foreach ($invalidMetadata in @($nativeNoneFixture.Replace('>none<','>delete<'),$nativeNoneFixture.Replace('>none<','>NON_CREDENTIAL_UNKNOWN<'),$nativeAddFixture.Replace('>add<','>none<'),$nativeAddFixture.Replace('>add<','>update<'))) {
        $rejected = $false; try { $null = Get-LeafRehearsalPendingDelta $invalidMetadata 'Cloud' 'user' 'NON_CREDENTIAL_OBJECT_DN' $definitionFixture } catch { $rejected = $true }
        if (-not $rejected) { throw 'Deletion, unknown or contradictory native operation metadata escaped rejection.' }
    }
    foreach ($invalidXml in @($xmlFixture.Replace('operation="add"','operation="delete"'),$xmlFixture.Replace('userPrincipalName','unicodePwd'),$xmlFixture.Replace('canary@example.invalid','other@example.invalid'),$xmlFixture.Replace('name="userPrincipalName"','name="assignedLicenses"'))) {
        $rejected = $false; try { $null = Get-LeafRehearsalPendingDelta $invalidXml 'Cloud' 'user' 'NON_CREDENTIAL_OBJECT_DN' $definitionFixture } catch { $rejected = $true }
        if (-not $rejected) { throw 'Deletion, credential, unrelated-object or unexpected-attribute pending XML escaped rejection.' }
    }
    $stateFixture = @{ phase = 'Prepared'; pendingOperation = ''; completedOperations = @() }
    $script:leafRehearsalFixtureWrites = 0
    $writeFixture = { $script:leafRehearsalFixtureWrites++ }; $saveFixture = { param($Value) }; $checkFixture = { }; $readFixture = { @{ staged = $true } }
    $first = Invoke-LeafRehearsalStep 'Scope' $stateFixture $checkFixture $writeFixture $saveFixture $readFixture
    $repeat = Invoke-LeafRehearsalStep 'Scope' $stateFixture $checkFixture $writeFixture $saveFixture $readFixture
    if ($first.mutationRequests -ne 1 -or $repeat.status -cne 'NoChange' -or $script:leafRehearsalFixtureWrites -ne 1) { throw 'Known rehearsal progress repeated a native write.' }
    $failedState = @{ phase = 'Prepared'; pendingOperation = ''; completedOperations = @() }
    try { $null = Invoke-LeafRehearsalStep 'Scope' $failedState $checkFixture { throw 'NON_CREDENTIAL_UNKNOWN_SUBMISSION' } $saveFixture $readFixture } catch { }
    $rejected = $false; try { $null = Invoke-LeafRehearsalStep 'Scope' $failedState $checkFixture $writeFixture $saveFixture $readFixture } catch { $rejected = $true }
    if (-not $rejected -or $failedState.pendingOperation -cne 'Scope' -or $script:leafRehearsalFixtureWrites -ne 1) { throw 'An uncertain rehearsal operation was replayed.' }
    [pscustomobject]@{ OfflineChecksPassed = $true; ActualStepTypesNotNamesControlRunAllowlist = $true; ExportMixedAndUnknownProfilesRejected = $true; ExactScopeAndExclusionPreservationVerified = $true; DirectoryOrCloudAccess = $false }
    return
}

try {
    foreach ($hash in @($ExpectedComputerSha256,$ExpectedDomainSha256)) { if ($hash -cnotmatch '^[A-F0-9]{64}$') { throw 'Explicit exact member and domain hashes are required.' } }
    $system = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if (-not $system.PartOfDomain -or $system.DomainRole -ge 4 -or (Get-LeafRehearsalHash $env:COMPUTERNAME) -cne $ExpectedComputerSha256 -or (Get-LeafRehearsalHash $system.Domain) -cne $ExpectedDomainSha256) { throw 'The exact non-DC member and domain were not verified.' }
    $null = Import-Module (Join-Path $env:ProgramFiles 'Microsoft Azure AD Sync\Bin\ADSync\ADSync.psd1') -ErrorAction Stop -WarningAction SilentlyContinue
    $scheduler = Get-ADSyncScheduler -ErrorAction Stop
    if ($scheduler.StagingModeEnabled -ne $true -or $scheduler.SyncCycleEnabled -ne $false -or @(Get-ADSyncConnectorRunStatus -ErrorAction Stop).Count) { throw 'The engine must remain staged, disabled and idle.' }
    $commands = @(foreach ($name in @('Get-ADSyncConnector','Set-ADSyncConnector','Add-ADSyncConnector','Invoke-ADSyncRunProfile','Get-ADSyncRunProfileResult','Get-ADSyncCSObject')) {
        $command = Get-Command $name -ErrorAction SilentlyContinue
        $parameters = @(if ($command) { foreach ($entry in $command.Parameters.GetEnumerator()) { if ($entry.Key -cin @('Connector','ConnectorIdentifier','Identifier','RunProfileName','ConnectorId','NumberRequested','StartIndex','MaxResultCount')) { @{ name = $entry.Key; type = $entry.Value.ParameterType.FullName } } } })
        @{ name = $name; available = $null -ne $command; parameters = $parameters }
    })
    $connectors = @(Get-ADSyncConnector -ErrorAction Stop)
    if ($Mode -cne 'Discover') {
        if ($ExpectedDefinitionSha256 -cnotmatch '^[A-F0-9]{64}$' -or -not $DefinitionBase64 -or $DefinitionBase64.Length -gt 32768) { throw 'The exact bounded original canary definition is required.' }
        $definitionText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($DefinitionBase64))
        if ((Get-LeafRehearsalHash $definitionText -Exact) -cne $ExpectedDefinitionSha256) { throw 'The reviewed canary definition hash differs.' }
        $definition = $definitionText | ConvertFrom-Json -ErrorAction Stop
        if ((Get-LeafRehearsalHash ([string]$definition.domainName)) -cne $ExpectedDomainSha256 -or $definition.user.SamAccountName -cne 'BabakS') { throw 'The exact first-canary domain binding differs.' }
        foreach ($name in @($definition.computerOuName,$definition.userOuName,$definition.groupOuName)) { if ([string]$name -cnotmatch '^[A-Za-z][A-Za-z0-9-]{1,62}$') { throw 'A reviewed container name is invalid.' } }
        $domainDn = (($definition.domainName -split '\.' | ForEach-Object { 'DC=' + $_ }) -join ',')
        $containers = @('OU=' + $definition.computerOuName + ',' + $domainDn; 'OU=' + $definition.userOuName + ',' + $domainDn; 'OU=' + $definition.groupOuName + ',' + $domainDn)
        $scopeResult = Get-LeafRehearsalScope $connectors $containers
        $authentication = Get-ADSyncEntraConnectorCredential -ErrorAction Stop
        if ([string]$authentication.ConnectorIdentityType -cne 'Application') { throw 'The original application identity differs.' }
        $authentication = $null
        $globals = Get-ADSyncGlobalSettings -ErrorAction Stop
        foreach ($pair in @(@('Microsoft.SynchronizationOption.AnchorAttribute','mS-DS-ConsistencyGuid'),@('Microsoft.UserSignIn.DesktopSsoEnabled','True'))) { $entry = @($globals.Parameters | Where-Object { $_.Name -ceq $pair[0] }); if ($entry.Count -ne 1 -or [string]$entry[0].Value -cne $pair[1]) { throw 'The source anchor or Seamless SSO configuration changed.' } }
        $scopeResult.status = 'ReadOnlyExactRehearsalPreview'; $scopeResult.mutationRequests = 0; $scopeResult.staged = $true; $scopeResult.schedulerDisabled = $true; $scopeResult.idle = $true; $scopeResult.applicationIdentityAnchorAndSsoPreserved = $true
        $scopeResult.nativeRunProfileOutputTypes = @((Get-Command Invoke-ADSyncRunProfile -ErrorAction Stop).OutputType | ForEach-Object { $_.Name })
        $space = Get-LeafRehearsalCsState $connectors $definition
        $scopeResult.connectorSpace = $space
        if ($Mode -ceq 'Apply' -or $Mode -ceq 'Verify') {
            foreach ($hash in @($ExpectedApprovalSha256,$ExpectedRehearsalSourceSha256)) { if ($hash -cnotmatch '^[A-F0-9]{64}$') { throw 'Exact dedicated rehearsal approval and source hashes are required.' } }
            if ((Get-LeafRehearsalHash ([IO.File]::ReadAllText($PSCommandPath).Replace("`r`n","`n")) -Exact) -cne $ExpectedRehearsalSourceSha256) { throw 'The exact rehearsal source text differs.' }
            if (-not $ApprovalBase64 -or $ApprovalBase64.Length -gt 32768) { throw 'A bounded dedicated rehearsal receipt is required.' }
            $approvalText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($ApprovalBase64))
            $approval = $approvalText | ConvertFrom-Json -ErrorAction Stop
            $check = {
                if ((Get-LeafRehearsalHash $approvalText -Exact) -cne $ExpectedApprovalSha256 -or $approval.executionApproved -isnot [bool] -or -not $approval.executionApproved -or $approval.scope -cne 'BabakSStagedImportsAndSyncOnly' -or $approval.approvalLifetime -cne 'UntilRevoked' -or $approval.definitionSha256 -cne $ExpectedDefinitionSha256 -or $approval.syncGuestSha256 -cne $ExpectedRehearsalSourceSha256 -or $approval.computerSha256 -cne $ExpectedComputerSha256 -or $approval.domainSha256 -cne $ExpectedDomainSha256) { throw 'The dedicated source/target-bound staged rehearsal receipt differs.' }
                $fresh = @(Get-ADSyncConnector -ErrorAction Stop)
                $freshScope = Get-LeafRehearsalScope $fresh $containers
                $freshScheduler = Get-ADSyncScheduler -ErrorAction Stop
                if (-not $freshScheduler.StagingModeEnabled -or $freshScheduler.SyncCycleEnabled -or @(Get-ADSyncConnectorRunStatus -ErrorAction Stop).Count -or $freshScope.nativeExclusionsSha256 -cne $approval.exclusionsSha256 -or $freshScope.connectorIdentifiersSha256 -cne $approval.connectorIdsSha256) { throw 'Staging, idle state, exact exclusions or connector identities changed.' }
            }
            $null = & $check
            $journalRoot = Get-LeafRehearsalJournalRoot -Create:($Mode -ceq 'Apply')
            $statePath = Join-Path $journalRoot ($ExpectedDefinitionSha256 + '.json')
            if ([IO.File]::Exists($statePath) -and ((Get-Item -LiteralPath $statePath -Force).Length -gt 32768 -or ((Get-Item -LiteralPath $statePath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint))) { throw 'The native rehearsal journal is oversized or a reparse point.' }
            $state = @{ phase = 'Prepared'; pendingOperation = ''; completedOperations = @(); approvalSha256 = $ExpectedApprovalSha256; sourceSha256 = $ExpectedRehearsalSourceSha256 }
            if ([IO.File]::Exists($statePath)) {
                $saved = [IO.File]::ReadAllText($statePath) | ConvertFrom-Json -ErrorAction Stop
                if ($saved.approvalSha256 -cne $ExpectedApprovalSha256 -or $saved.sourceSha256 -cne $ExpectedRehearsalSourceSha256) { throw 'The retained native rehearsal journal belongs to different approval/source bindings.' }
                $state.phase = $saved.phase; $state.pendingOperation = $saved.pendingOperation; $state.completedOperations = @($saved.completedOperations)
            } elseif ($scopeResult.exactRehearsalScope -or $Mode -ceq 'Verify') { throw 'An existing expanded rehearsal scope without its exact journal cannot be adopted.' }
            if ($Mode -ceq 'Verify') { $scopeResult.nativePhase = $state.phase; $scopeResult.completedOperations = @($state.completedOperations); $scopeResult.pendingOperation = $state.pendingOperation }
            else {
                $nativeLock = [IO.File]::Open((Join-Path $journalRoot 'rehearsal.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
                try {
                    $write = {
                        $clock = [TimeZoneInfo]::ConvertTimeBySystemTimeZoneId([DateTimeOffset]::UtcNow,'Romance Standard Time')
                        if ($clock.DayOfWeek -in @([DayOfWeek]::Saturday,[DayOfWeek]::Sunday) -or $clock.Hour -lt 6 -or $clock.TimeOfDay -ge [TimeSpan]::Parse('17:55:00')) { throw 'No rehearsal operation starts outside the unchanged weekday operating window.' }
                        $freshConnectors = @(Get-ADSyncConnector -ErrorAction Stop)
                        $ad = @($freshConnectors | Where-Object { [string]$_.ConnectorTypeName -ceq 'AD' })
                        if ($ad.Count -ne 1) { throw 'The exact AD connector became ambiguous.' }
                        if ($Operation -ceq 'Scope') {
                            if (-not $scopeResult.originalComputerScopeOnly -or @($space.connectorSpaces | Where-Object { $_.objects -ne 0 }).Count -or $space.pendingObjects) { throw 'The first scoped rehearsal requires exact computer-only scope and empty connector spaces.' }
                            $partition = @($ad[0].Partitions | Where-Object { $_.Selected })[0]
                            foreach ($containerDn in @($containers | Select-Object -Skip 1)) { $null = $partition.ConnectorPartitionScope.ContainerInclusionList.Add($containerDn) }
                            $null = Add-ADSyncConnector -Connector $ad[0] -ErrorAction Stop
                        } else {
                            $selected = if ($Operation -cin @('AdImport','AdSync')) { $ad[0] } else { @($freshConnectors | Where-Object { $_.Identifier -ne $ad[0].Identifier })[0] }
                            $profileName = if ($Operation -cin @('AdImport','CloudImport')) { 'Full Import' } else { 'Full Synchronization' }
                            $profile = @(Get-LeafRehearsalProfiles @($selected.RunProfiles) | Where-Object { $_.name -ceq $profileName })
                            if ($profile.Count -ne 1 -or -not $profile[0].importSyncOnly -or $profile[0].stepCount -ne 1 -or ($profile[0].stepTypes[0] -replace '[- ]','') -cne ($profileName -replace ' ','')) { throw 'The exact actual-step import/sync-only run profile differs.' }
                            $nativeResult = @(Invoke-ADSyncRunProfile -ConnectorIdentifier $selected.Identifier -RunProfileName $profileName -ErrorAction Stop)
                            if ($nativeResult.Count -ne 1 -or [string]$nativeResult[0] -ine 'success') { throw 'The native run did not return the exact success result; retain pending intent without replay.' }
                        }
                    }
                    $save = { param($Value) Save-LeafCanaryJournal $Value $statePath }
                    $readback = {
                        $null = & $check
                        $currentConnectors = @(Get-ADSyncConnector -ErrorAction Stop)
                        $currentScope = Get-LeafRehearsalScope $currentConnectors $containers
                        if (-not $currentScope.exactRehearsalScope) { throw 'The exact rehearsal scope did not converge.' }
                        $currentSpace = Get-LeafRehearsalCsState $currentConnectors $definition
                        @{ exactRehearsalScope = $true; exclusionsPreserved = $true; connectorSpace = $currentSpace; staged = $true; schedulerDisabled = $true; idle = $true }
                    }
                    $applied = Invoke-LeafRehearsalStep $Operation $state $check $write $save $readback
                    $applied.nativePhase = $state.phase
                    $scopeResult = $applied
                } finally { $nativeLock.Dispose() }
            }
        }
        $responseJson = $scopeResult | ConvertTo-Json -Depth 10 -Compress
        if ([Text.Encoding]::UTF8.GetByteCount($responseJson) -gt 3600) { throw 'The safe rehearsal result exceeds its native response budget; retained journals must be inspected without replay.' }
        'LEAFIT_REHEARSAL_RESULT=' + $responseJson
        return
    }
    $projection = @(foreach ($connector in $connectors) {
        $role = if ([string]$connector.ConnectorTypeName -match '(?i)active.directory|^AD$' -or [string]$connector.ConnectorType -ceq 'AD') { 'AD' } else { 'Other' }
        $profiles = @(Get-LeafRehearsalProfiles @($connector.RunProfiles))
        $partitions = @(foreach ($partition in @($connector.Partitions | Where-Object { $_.Selected })) {
            @{ propertyNames = @($partition.PSObject.Properties.Name); scopePropertyNames = @($partition.ConnectorPartitionScope.PSObject.Properties.Name); inclusionCount = @($partition.ConnectorPartitionScope.ContainerInclusionList | Where-Object { $null -ne $_ }).Count; exclusionCount = @($partition.ConnectorPartitionScope.ContainerExclusionList | Where-Object { $null -ne $_ }).Count }
        })
        $compactProfiles = @($profiles | ForEach-Object { @{ name = $_.name; stepTypes = $_.stepTypes; importSyncOnly = $_.importSyncOnly } })
        @{ role = $role; profilePropertyNames = @($connector.PSObject.Properties.Name | Where-Object { $_ -match 'Run|Profile|Partition' }); firstProfileProperties = if ($profiles.Count) { $profiles[0].propertyNames } else { @() }; firstStepProperties = if ($profiles.Count) { $profiles[0].firstStepPropertyNames } else { @() }; profiles = $compactProfiles; selectedPartitions = $partitions }
    })
    $result = @{ status = 'ReadOnlyNativeRehearsalCapabilities'; staged = $true; schedulerDisabled = $true; idle = $true; discoverySlice = $DiscoverySlice; mutationRequests = 0; credentialsOrRawConnectorConfigurationReturned = $false }
    if ($DiscoverySlice -ceq 'Commands') { $result.commands = $commands }
    elseif ($DiscoverySlice -ceq 'Profiles') { $result.connectors = @($projection | ForEach-Object { @{ role = $_.role; profilePropertyNames = $_.profilePropertyNames; firstProfileProperties = $_.firstProfileProperties; firstStepProperties = $_.firstStepProperties; profiles = $_.profiles } }) }
    elseif ($DiscoverySlice -ceq 'Scope') { $result.connectors = @($projection | ForEach-Object { @{ role = $_.role; selectedPartitions = $_.selectedPartitions } }) }
    else {
        $objectType = @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -ceq 'Microsoft.IdentityManagement.PowerShell.ObjectModel' } | ForEach-Object { $_.GetTypes() } | Where-Object { $_.Name -ceq 'CsObject' })
        $result.csObjectTypeProperties = @($objectType | ForEach-Object { $_.GetProperties() } | ForEach-Object { @{ name = $_.Name; type = $_.PropertyType.Name } })
        $result.samples = @(foreach ($connector in $connectors) {
            $sample = @(Get-ADSyncCSObject -ConnectorIdentifier $connector.Identifier -StartIndex 0 -MaxResultCount 1 -ErrorAction Stop)
            @{ role = if ([string]$connector.ConnectorTypeName -ceq 'AD') { 'AD' } else { 'Other' }; sampleCount = $sample.Count; samplePropertyNames = @($sample | Select-Object -First 1 | ForEach-Object { $_.PSObject.Properties.Name }) }
        })
    }
    $json = $result | ConvertTo-Json -Depth 12 -Compress
    if ([Text.Encoding]::UTF8.GetByteCount($json) -gt 3600) { throw 'The allowlisted discovery projection exceeds its native response budget.' }
    'LEAFIT_REHEARSAL_RESULT=' + $json
} catch {
    'LEAFIT_REHEARSAL_RESULT=' + (@{ status = 'Stopped'; errorType = $_.Exception.GetType().Name; errorLine = $_.InvocationInfo.ScriptLineNumber; mutationRequests = if ($Mode -ceq 'Apply') { $null } else { 0 }; localEngineChangesMayHaveOccurred = $Mode -ceq 'Apply'; directoryOrCloudExportRequested = $false; rawErrorNotReturned = $true } | ConvertTo-Json -Compress)
    exit 1
} finally { $connectors = $null }