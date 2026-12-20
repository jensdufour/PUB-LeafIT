#requires -Version 7.6
[CmdletBinding()]
param([switch]$CheckOnly, [switch]$RecordApproval, [switch]$Apply, [switch]$CloseApproval, [switch]$ReconcileRejectedCreate, [switch]$OperatorApproved, [string]$PreviewSha256, [string[]]$Keys = @())

$ErrorActionPreference = 'Stop'
if (@($CheckOnly.IsPresent, $RecordApproval.IsPresent, $Apply.IsPresent, $CloseApproval.IsPresent, $ReconcileRejectedCreate.IsPresent | Where-Object { $_ }).Count -gt 1 -or (($RecordApproval -or $Apply -or $CloseApproval -or $ReconcileRejectedCreate) -and -not $OperatorApproved) -or ($OperatorApproved -and -not ($RecordApproval -or $Apply -or $CloseApproval -or $ReconcileRejectedCreate))) { throw 'Checks, preview, approval, apply, rejected-create reconciliation and closure are separate modes; mutations require explicit operator approval.' }
if (($RecordApproval -and $PreviewSha256 -notmatch '^[a-fA-F0-9]{64}$') -or ($PreviewSha256 -and -not $RecordApproval)) { throw 'Receipt recording requires the exact reviewed preview SHA-256; other modes do not accept a replacement preview hash.' }
$policyCheckRequested = $CheckOnly.IsPresent
$policyMode = if ($RecordApproval) { 'RecordApproval' } elseif ($Apply) { 'Apply' } elseif ($CloseApproval) { 'CloseApproval' } elseif ($ReconcileRejectedCreate) { 'ReconcileRejectedCreate' } else { 'Preview' }
$policyOperatorApproved = $OperatorApproved.IsPresent
$policyRequestedHash = if ($PreviewSha256) { $PreviewSha256.ToLowerInvariant() } else { $null }
$policyRequestedKeys = @($Keys)
if (($policyMode -cne 'Preview' -and -not $policyOperatorApproved) -or ($policyMode -ceq 'RecordApproval' -and $policyRequestedHash -notmatch '^[a-f0-9]{64}$')) { throw 'The captured execution mode lacks explicit operator approval or an exact preview fingerprint.' }
$policyRepository = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
. (Join-Path $PSScriptRoot 'Native.ps1')
. (Join-Path $PSScriptRoot 'Executor.ps1')
. (Join-Path $policyRepository 'identity/Target.ps1')

function ConvertTo-LeafIntuneCatalogSetting {
    param([Collections.IDictionary]$Setting)
    if ($Setting.id -notmatch '^(?:(?:device|user)_|com\.apple\.)[a-z0-9_{}~.-]+$') { throw 'Catalog definitions must use explicit portable vendor setting identifiers.' }
    $instance = [ordered]@{ settingDefinitionId = $Setting.id }
    switch ($Setting.kind) {
        'group' {
            if (-not $Setting.children.Count) { throw 'A catalog group must contain explicit reviewed settings.' }
            $instance['@odata.type'] = '#microsoft.graph.deviceManagementConfigurationGroupSettingCollectionInstance'
            $instance.groupSettingCollectionValue = @(@{ children = @(foreach ($child in $Setting.children) { ConvertTo-LeafIntuneCatalogSetting $child }) })
        }
        'choice' {
            $instance['@odata.type'] = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
            $instance.choiceSettingValue = @{ value = $Setting.id + '_' + [string]$Setting.value; children = @(foreach ($child in @($Setting.children)) { if ($child) { ConvertTo-LeafIntuneCatalogSetting $child } }) }
        }
        { $_ -in @('integer','string') } {
            $instance['@odata.type'] = '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance'
            $valueType = if ($Setting.kind -ceq 'integer') { 'Integer' } else { 'String' }
            if (($Setting.kind -ceq 'integer' -and $Setting.value -isnot [long] -and $Setting.value -isnot [int]) -or ($Setting.kind -ceq 'string' -and $Setting.value -isnot [string])) { throw 'A catalog value must have its declared native JSON type.' }
            $instance.simpleSettingValue = @{ '@odata.type' = '#microsoft.graph.deviceManagementConfiguration' + $valueType + 'SettingValue'; value = $Setting.value }
        }
        default { throw 'Only reviewed catalog group, choice, integer and string settings are supported.' }
    }
    return $instance
}

function Get-LeafIntunePolicyBody {
    param([Collections.IDictionary]$Policy, [Collections.IDictionary]$Settings)
    $body = $Policy.payload | ConvertTo-Json -Depth 60 | ConvertFrom-Json -AsHashtable -Depth 60
    if ($Policy.Contains('settings')) {
        $body.settings = @(foreach ($setting in $Policy.settings) { @{ settingInstance = ConvertTo-LeafIntuneCatalogSetting $setting } })
    }
    foreach ($setting in @($body.omaSettings)) {
        if ($setting -and ([string]$setting.omaUri).Contains('{tenantId}')) {
            $tenant = [guid]::Empty
            if (-not $Settings -or -not [guid]::TryParse([string]$Settings.TARGET_TENANT_ID, [ref]$tenant) -or $tenant -eq [guid]::Empty) { throw 'Tenant-scoped CSP settings require an explicit privately verified target.' }
            $setting.omaUri = $setting.omaUri.Replace('{tenantId}', $tenant.ToString())
        }
    }
    return $body
}

function Get-LeafIntunePolicyDefinitions {
    param([string]$Path = (Join-Path $PSScriptRoot 'policies.json'))
    $definition = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -AsHashtable -Depth 60 -DateKind String
    if ($definition.schemaVersion -ne 1 -or $definition.owner -cne 'MicrosoftGraph' -or $definition.assignments -isnot [array] -or $definition.assignments.Count -or [string]::IsNullOrWhiteSpace($definition.assignmentGate) -or -not $definition.policies.Count) { throw 'Policy definitions must explicitly retain native ownership and empty assignments.' }
    $keys = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($policy in $definition.policies) {
        $name = if ($policy.apiPath.EndsWith('/configurationPolicies')) { $policy.payload.name } else { $policy.payload.displayName }
        if ($policy.key -notmatch '^[a-z][a-z0-9._-]{1,127}$' -or -not $keys.Add($policy.key) -or [string]::IsNullOrWhiteSpace($name) -or -not $names.Add($name)) { throw 'Policy keys and names must be explicit and unique.' }
        if ($policy.apiPath -notin @('/v1.0/deviceManagement/deviceConfigurations', '/beta/deviceManagement/deviceConfigurations', '/v1.0/deviceManagement/deviceCompliancePolicies', '/beta/deviceManagement/deviceCompliancePolicies', '/beta/deviceManagement/configurationPolicies', '/beta/deviceAppManagement/mobileApps', '/beta/deviceAppManagement/iosManagedAppProtections', '/beta/deviceAppManagement/androidManagedAppProtections')) { throw 'A policy uses an unsupported native collection.' }
        if ($policy.payload['@odata.type'] -notmatch '^#microsoft\.graph\.[a-zA-Z0-9]+$' -or -not $policy.payload.description.StartsWith(('LeafIT source key: ' + $policy.key + '.')) -or $policy.payload.ContainsKey('assignments') -or -not $policy.scenarios.Count -or -not $policy.prerequisites.Count -or -not $policy.references.Count) { throw 'Each policy needs its native type, ownership, applicability, prerequisites and references, without assignments.' }
        if ($policy.apiPath.EndsWith('/configurationPolicies')) {
            $expectedPlatform = if ('CorporateMacOS' -cin @($policy.scenarios)) { 'macOS' } else { 'windows10' }
            if ($policy.payload.platforms -cne $expectedPlatform -or $policy.payload.technologies -cne 'mdm' -or -not $policy.settings.Count) { throw 'Catalog policies require their explicit scenario-matched platform, MDM technology and native settings.' }
        }
        if ($policy.key -ceq 'windows.security.asr.audit' -and ($policy.settings.Count -ne 1 -or $policy.settings[0].kind -cne 'group' -or $policy.settings[0].children.Count -ne 8 -or @($policy.settings[0].children | Where-Object value -CNE 'audit').Count)) { throw 'The selected eight ASR rules must use the exact named catalog audit option, never numeric CSP values or block mode.' }
        if ($policy.apiPath.EndsWith('ManagedAppProtections') -and ($policy.payload.targetedAppManagementLevels -cne 'unmanaged' -or $policy.payload.appGroupType -cne 'allCoreMicrosoftApps' -or $policy.payload.appActionIfMaximumPinRetriesExceeded -cne 'block' -or $policy.payload.ContainsKey('periodOfflineBeforeWipeIsEnforced'))) { throw 'BYOD app protection must remain unmanaged-only, core-app scoped and free from an authored wipe timer.' }
        if ($policy.apiPath.EndsWith('/deviceCompliancePolicies')) {
            $rules = @($policy.payload.scheduledActionsForRule)
            if ($rules.Count -ne 1 -or $rules[0].scheduledActionConfigurations.Count -ne 1 -or $rules[0].scheduledActionConfigurations[0].actionType -cne 'block' -or $rules[0].scheduledActionConfigurations[0].gracePeriodHours -ne 168) { throw 'Compliance policies require the explicit seven-day noncompliance grace without destructive actions.' }
        }
    }
    return $definition
}

function Get-LeafIntunePolicyFingerprint {
    param($Value)
    function ConvertTo-CanonicalPolicyValue {
        param($CurrentValue)
        if ($CurrentValue -is [Collections.IDictionary]) {
            $result = [ordered]@{}
            $propertyNames = [string[]]@($CurrentValue.PSBase.Keys)
            [Array]::Sort($propertyNames, [StringComparer]::Ordinal)
            foreach ($propertyName in $propertyNames) { $result[$propertyName] = ConvertTo-CanonicalPolicyValue $CurrentValue[$propertyName] }
            return $result
        }
        if ($CurrentValue -is [Collections.IList]) { return ,@(foreach ($entry in $CurrentValue) { ConvertTo-CanonicalPolicyValue $entry }) }
        return ,$CurrentValue
    }
    $canonical = ConvertTo-CanonicalPolicyValue $Value
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $canonical -Depth 60 -Compress)))).ToLowerInvariant()
}

function Get-LeafIntunePolicyInputs {
    param([Collections.IDictionary]$Settings, [string[]]$SelectedKeys = @())
    $definition = Get-LeafIntunePolicyDefinitions
    $allSpecifications = @(foreach ($policy in $definition.policies) { @{ Key = $policy.key; Path = $policy.apiPath; Body = Get-LeafIntunePolicyBody $policy $Settings; Gate = [string]$policy.deploymentGate; CatalogSettings = @($policy.settings) } })
    if (@($SelectedKeys | Sort-Object -Unique).Count -ne $SelectedKeys.Count -or @($SelectedKeys | Where-Object { $_ -cnotin @($allSpecifications | ForEach-Object Key) }).Count) { throw 'Selected policy keys must be unique exact keys from the versioned manifest.' }
    $source = [ordered]@{}
    foreach ($relative in @('endpoint/intune/Policies.ps1','endpoint/intune/Native.ps1','endpoint/intune/Executor.ps1','identity/Target.ps1')) { $source[$relative] = (Get-FileHash -LiteralPath (Join-Path $policyRepository $relative) -Algorithm SHA256).Hash.ToLowerInvariant() }
    $binding = @{ TenantId = $Settings.TARGET_TENANT_ID; SubscriptionId = $Settings.TARGET_SUBSCRIPTION_ID; DefinitionSha256 = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'policies.json') -Algorithm SHA256).Hash.ToLowerInvariant(); ArtifactSha256 = Get-LeafIntunePolicyFingerprint $allSpecifications; ImplementationSha256 = Get-LeafIntunePolicyFingerprint $source }
    return @{ Settings = $Settings; Definition = $definition; Binding = $binding; Specifications = @($allSpecifications | Where-Object { -not $_.Gate -and (-not $SelectedKeys.Count -or $_.Key -cin $SelectedKeys) }); Gated = @($allSpecifications | Where-Object { $_.Gate -and (-not $SelectedKeys.Count -or $_.Key -cin $SelectedKeys) } | ForEach-Object { @{ Key = $_.Key; Gate = $_.Gate } }) }
}

function Write-LeafIntunePolicyDocument {
    param([string]$Path, [Collections.IDictionary]$Document, [switch]$IsolatedTest)
    $fullPath = [IO.Path]::GetFullPath($Path)
    if (-not $IsolatedTest) {
        $relative = [IO.Path]::GetRelativePath($policyRepository, $fullPath).Replace('\','/')
        if ($relative -notin @('private/endpoint/intune/policy-preview.json','private/endpoint/intune/policy-approval.json','private/endpoint/intune/policy-verification.json','private/endpoint/intune/policy-create-rejection.json')) { throw 'Policy evidence must use its reviewed private path.' }
        & git -C $policyRepository check-ignore --quiet -- $relative
        if ($LASTEXITCODE -ne 0 -or @(& git -C $policyRepository ls-files -- $relative).Count) { throw 'Policy evidence must be ignored and untracked.' }
    } elseif ([IO.Path]::GetDirectoryName($fullPath) -notmatch 'LeafIT-Policy-Test-[a-fA-F0-9-]{36}$' -or -not $fullPath.StartsWith([IO.Path]::GetTempPath(), [StringComparison]::OrdinalIgnoreCase)) { throw 'Isolated policy evidence requires a unique temporary fixture.' }
    $cursor = $fullPath
    while ($cursor) {
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Policy evidence cannot traverse redirected paths.' }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Document -Depth 60))
    if ($bytes.Length -gt 5MB) { throw 'Policy evidence exceeds its bounded document size.' }
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($fullPath))
    $temporary = $fullPath + '.' + [guid]::NewGuid().ToString() + '.tmp'
    try {
        $stream = [IO.FileStream]::new($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough)
        try { $stream.Write($bytes); $stream.Flush($true) } finally { $stream.Dispose() }
        [IO.File]::Move($temporary, $fullPath, $true)
    } finally { if (Test-Path -LiteralPath $temporary) { [IO.File]::Delete($temporary) } }
}

function Assert-LeafIntuneCatalogMetadata {
    param([Collections.IDictionary]$Specification, [scriptblock]$ReadDefinition)
    foreach ($setting in @($Specification.CatalogSettings)) {
        if (-not $setting) { continue }
        $metadata = & $ReadDefinition $setting.id
        if (-not $metadata -or $metadata.id -cne $setting.id) { throw 'A required exact vendor setting definition is unavailable.' }
        if ($setting.kind -ceq 'group') {
            if ($metadata['@odata.type'] -cne '#microsoft.graph.deviceManagementConfigurationSettingGroupCollectionDefinition' -or -not $setting.children.Count) { throw 'A catalog setting group is not supported by the current vendor definition.' }
            Assert-LeafIntuneCatalogMetadata @{ CatalogSettings = @($setting.children) } $ReadDefinition
        } elseif ($setting.kind -ceq 'choice') {
            if ($metadata['@odata.type'] -cne '#microsoft.graph.deviceManagementConfigurationChoiceSettingDefinition' -or ($setting.id + '_' + [string]$setting.value) -cnotin @($metadata.options | ForEach-Object itemId)) { throw 'A catalog choice/type is not supported by the current vendor definition.' }
        } else {
            $nativeType = if ($setting.kind -ceq 'integer') { 'Integer' } else { 'String' }
            if ($metadata['@odata.type'] -cne '#microsoft.graph.deviceManagementConfigurationSimpleSettingDefinition' -or $metadata.valueDefinition['@odata.type'] -cne ('#microsoft.graph.deviceManagementConfiguration' + $nativeType + 'SettingValueDefinition')) { throw 'A catalog simple value/type is not supported by the current vendor definition.' }
            if ($setting.kind -ceq 'integer' -and (($metadata.valueDefinition.Contains('minimumValue') -and $setting.value -lt $metadata.valueDefinition.minimumValue) -or ($metadata.valueDefinition.Contains('maximumValue') -and $setting.value -gt $metadata.valueDefinition.maximumValue))) { throw 'A catalog integer is outside its current vendor-defined range.' }
        }
    }
}

function Get-LeafIntunePolicyLicensePreflight {
    param([Collections.IDictionary]$Settings)
    $result = @{ ReadComplete = $false; IntuneTenantEnabled = $false; Scope = 'TenantStagingOnlyNotUserOrDeviceEntitlement' }
    try {
        $skus = @(Get-LeafTargetGraphCollection $Settings '/v1.0/subscribedSkus?$select=capabilityStatus,servicePlans')
        $plans = @($skus | Where-Object capabilityStatus -EQ 'Enabled' | ForEach-Object servicePlans | Where-Object provisioningStatus -EQ 'Success' | ForEach-Object servicePlanName)
        $result.IntuneTenantEnabled = [bool]@($plans | Where-Object { $_ -match '^INTUNE_(?:A|SMB|A_VL|A_D)$' }).Count
        $result.ReadComplete = $true
    } catch { return $result }
    return $result
}

function Resolve-LeafIntunePolicyCspReadback {
    param([Collections.IDictionary]$Specification, [Collections.IDictionary]$Current, [scriptblock]$ReadNative)
    if ($Specification.Key -cnotin @('windows.security.laps','windows.security.hello')) { return $Current }
    $expected = @($Specification.Body.omaSettings)
    $actual = @($Current.omaSettings)
    if ($Specification.Path -cne '/v1.0/deviceManagement/deviceConfigurations' -or $Current['@odata.type'] -cne '#microsoft.graph.windows10CustomConfiguration' -or $expected.Count -ne $actual.Count -or @($actual | ForEach-Object omaUri | Sort-Object -Unique).Count -ne $actual.Count) { throw 'Typed CSP readback requires the exact owned LAPS or Hello settings.' }
    foreach ($setting in $actual) {
        $wanted = @($expected | Where-Object omaUri -CEQ $setting.omaUri)
        if ($wanted.Count -ne 1 -or $wanted[0]['@odata.type'] -cnotin @('#microsoft.graph.omaSettingInteger','#microsoft.graph.omaSettingBoolean') -or $setting['@odata.type'] -cne $wanted[0]['@odata.type']) { throw 'Only exact non-secret integer/Boolean policy settings may use typed CSP readback.' }
    }
    $metadata = & $ReadNative 'GET' ('/beta/deviceManagement/deviceConfigurations/' + $Current.id) $null
    if ([string]$metadata.id -ine [string]$Current.id -or $metadata['@odata.type'] -cne $Current['@odata.type'] -or -not ([string]$metadata.description).Contains(('LeafIT source key: ' + $Specification.Key + '.')) -or $metadata.omaSettings.Count -ne $expected.Count) { throw 'Typed policy reference metadata differs from its reviewed object.' }
    foreach ($setting in $actual) {
        $reference = @($metadata.omaSettings | Where-Object omaUri -CEQ $setting.omaUri)
        if ($reference.Count -ne 1 -or $reference[0]['@odata.type'] -cne $setting['@odata.type']) { throw 'Typed policy reference metadata is missing or has a different type.' }
        if ($reference[0].isEncrypted -ne $true) { continue }
        if ([string]::IsNullOrWhiteSpace([string]$reference[0].secretReferenceValueId)) { throw 'The typed non-secret policy value has no usable reference.' }
        $escaped = [uri]::EscapeDataString([string]$reference[0].secretReferenceValueId)
        $plain = & $ReadNative 'GET' ('/v1.0/deviceManagement/deviceConfigurations/' + $Current.id + "/getOmaSettingPlainTextValue(secretReferenceValueId='" + $escaped + "')") $null
        if ($setting['@odata.type'] -ceq '#microsoft.graph.omaSettingInteger') {
            $integer = 0
            if (-not [int]::TryParse([string]$plain.value, [ref]$integer)) { throw 'The returned policy value is not the expected non-secret integer; content omitted.' }
            $setting.value = $integer
        } else {
            $boolean = $false
            if (-not [bool]::TryParse([string]$plain.value, [ref]$boolean)) { throw 'The returned policy value is not the expected non-secret Boolean; content omitted.' }
            $setting.value = $boolean
        }
    }
    return $Current
}

function Resolve-LeafIntuneCatalogOrder {
    param($Reference, $Actual)
    if ($Reference -is [Collections.IDictionary] -and $Actual -is [Collections.IDictionary]) {
        foreach ($field in $Reference.PSBase.Keys) { if ($Actual.Contains($field)) { $Actual[$field] = Resolve-LeafIntuneCatalogOrder $Reference[$field] $Actual[$field] } }
    } elseif ($Reference -is [Collections.IList] -and $Actual -is [Collections.IList]) {
        if ($Reference.Count -and $Reference[0] -is [Collections.IDictionary] -and $Reference[0].Contains('settingDefinitionId')) {
            $wantedIds = @($Reference | ForEach-Object settingDefinitionId)
            if (@($Actual | Where-Object { $_.settingDefinitionId -cnotin $wantedIds }).Count -or @($Actual | ForEach-Object settingDefinitionId | Sort-Object -Unique).Count -ne $Actual.Count) { throw 'Unowned or duplicate catalog group children require explicit reconciliation.' }
            return ,@(foreach ($wanted in $Reference) { $matching = @($Actual | Where-Object settingDefinitionId -CEQ $wanted.settingDefinitionId); if ($matching.Count) { Resolve-LeafIntuneCatalogOrder $wanted $matching[0] } })
        }
        return ,@(for ($valueIndex = 0; $valueIndex -lt $Actual.Count; $valueIndex++) { if ($valueIndex -lt $Reference.Count) { Resolve-LeafIntuneCatalogOrder $Reference[$valueIndex] $Actual[$valueIndex] } else { $Actual[$valueIndex] } })
    }
    return ,$Actual
}

function Resolve-LeafIntunePolicyResourceType {
    param([string]$Collection, [Collections.IDictionary]$Current)
    $declaredTypes = @{
        '/beta/deviceManagement/configurationPolicies' = '#microsoft.graph.deviceManagementConfigurationPolicy'
        '/beta/deviceAppManagement/iosManagedAppProtections' = '#microsoft.graph.iosManagedAppProtection'
        '/beta/deviceAppManagement/androidManagedAppProtections' = '#microsoft.graph.androidManagedAppProtection'
    }
    if (-not $Current.Contains('@odata.type') -and $declaredTypes.ContainsKey($Collection)) { $Current['@odata.type'] = $declaredTypes[$Collection] }
    return $Current
}

function Invoke-LeafIntunePolicyGraphRequest {
    param([Collections.IDictionary]$Runtime, [ValidateSet('GET','POST','PATCH')][string]$Method, [string]$Path, [Collections.IDictionary]$Body)
    $specification = $Runtime.Specification
    $root = $specification.Path
    $nameField = if ($root.EndsWith('/configurationPolicies')) { 'name' } else { 'displayName' }
    if ($Method -ceq 'GET' -and $Path -ceq ($root + '?$select=id,' + $nameField + ',description')) {
        $metadata = @(Get-LeafTargetGraphCollection $Runtime.Inputs.Settings $Path)
        if ($metadata.Count -ge 1000) { throw 'A possibly capped collection cannot prove complete policy discovery.' }
        if ($specification.Body['@odata.type'] -ceq '#microsoft.graph.winGetApp') {
            $packages = @(Get-LeafTargetGraphCollection $Runtime.Inputs.Settings ($root + '?$filter=isof(''microsoft.graph.winGetApp'')&$select=id,description,microsoft.graph.winGetApp/packageIdentifier'))
            if ($packages.Count -ge 1000 -or @($packages | Where-Object { [string]::IsNullOrWhiteSpace([string]$_.packageIdentifier) }).Count) { throw 'Store package identity discovery is capped or incomplete.' }
            foreach ($package in @($packages | Where-Object packageIdentifier -CEQ $specification.Body.packageIdentifier)) {
                if (-not ([string]$package.description).Contains(('LeafIT source key: ' + $specification.Key + '.'))) { throw 'An existing Store package is not owned by this source key; do not create another entry or adopt it.' }
            }
        }
        return @{ value = @($metadata | ForEach-Object { $_ | ConvertTo-Json -Depth 10 | ConvertFrom-Json -AsHashtable }) }
    }
    if ($Method -cne 'GET') {
        if (-not $Runtime.BeforeWrite) { throw 'The policy preview transport cannot mutate tenant state.' }
        $null = & $Runtime.BeforeWrite $Method $Path $Body
        $Runtime.Mutations++
        return Invoke-LeafIntuneNativeGraphTransport $Runtime.Inputs.Settings $Method $Path $Body
    }
    $objectPath = $Path
    if ($Path.EndsWith('/assignments')) {
        $objectPath = $Path.Substring(0, $Path.Length - '/assignments'.Length)
        if (-not $objectPath.StartsWith(($root + '/'), [StringComparison]::Ordinal)) { throw 'The policy assignment read is outside its reviewed object path.' }
        $null = ConvertTo-LeafIntuneNativeObjectId $objectPath.Substring($root.Length + 1) $root
        return @{ value = @(Get-LeafTargetGraphCollection $Runtime.Inputs.Settings $Path | ForEach-Object { $_ | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable -Depth 20 }) }
    }
    if (-not $objectPath.StartsWith(($root + '/'), [StringComparison]::Ordinal)) { throw 'The policy object read is outside its reviewed collection.' }
    $identifier = ConvertTo-LeafIntuneNativeObjectId $objectPath.Substring($root.Length + 1) $root
    $current = Invoke-LeafIntuneNativeGraphTransport $Runtime.Inputs.Settings 'GET' $objectPath $null
    if ([string]$current.id -ine $identifier -or -not ([string]$current.description).Contains(('LeafIT source key: ' + $specification.Key + '.'))) { throw 'Policy relationship reads require proven object identity and ownership.' }
    $current.id = $identifier
    $current = Resolve-LeafIntunePolicyResourceType $root $current
    if ($root.EndsWith('/configurationPolicies')) {
        $settings = @(Get-LeafTargetGraphCollection $Runtime.Inputs.Settings ($objectPath + '/settings') | ForEach-Object { $_ | ConvertTo-Json -Depth 60 | ConvertFrom-Json -AsHashtable -Depth 60 })
        $wantedIds = @($specification.Body.settings | ForEach-Object { $_.settingInstance.settingDefinitionId })
        if (@($settings | Where-Object { $_.settingInstance.settingDefinitionId -cnotin $wantedIds }).Count) { throw 'Unowned catalog settings require explicit reconciliation, not replacement.' }
        $current.settings = @(foreach ($wantedSetting in $specification.Body.settings) {
            $matching = @($settings | Where-Object { $_.settingInstance.settingDefinitionId -ceq $wantedSetting.settingInstance.settingDefinitionId })
            if ($matching.Count -gt 1) { throw 'Duplicate catalog settings cannot be reconciled.' }
            if ($matching.Count) { Resolve-LeafIntuneCatalogOrder $wantedSetting $matching[0] }
        })
    }
    if ($root.EndsWith('/deviceCompliancePolicies')) {
        $expanded = Invoke-LeafTargetGraph $Runtime.Inputs.Settings ($objectPath + '?$expand=scheduledActionsForRule($expand=scheduledActionConfigurations)') -Method GET
        if ([string]$expanded.id -ine $identifier -or -not $expanded.PSObject.Properties['scheduledActionsForRule'] -or -not ([string]$expanded.description).Contains(('LeafIT source key: ' + $specification.Key + '.'))) { throw 'Compliance action expansion did not return the exact owned parent relationship.' }
        $current.scheduledActionsForRule = @($expanded.scheduledActionsForRule | ForEach-Object { $_ | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -Depth 30 })
    }
    $readTypedPolicyValue = { param($nativeMethod, $nativePath, $nativeBody) Invoke-LeafIntuneNativeGraphTransport $Runtime.Inputs.Settings $nativeMethod $nativePath $nativeBody }
    $current = Resolve-LeafIntunePolicyCspReadback $specification $current $readTypedPolicyValue
    return $current
}

function New-LeafIntunePolicyPreview {
    param([Collections.IDictionary]$Inputs, [scriptblock]$Request, [scriptblock]$ReadDefinition, [Collections.IDictionary]$Runtime)
    $objects = @(foreach ($specification in $Inputs.Specifications) {
        $Runtime.Specification = $specification
        $collectionComplete = $false
        $detailsComplete = $true
        $currentObjects = @()
        $failure = $null
        try {
            Assert-LeafIntuneCatalogMetadata $specification $ReadDefinition
            $nameField = if ($specification.Path.EndsWith('/configurationPolicies')) { 'name' } else { 'displayName' }
            $metadata = & $Request 'GET' ($specification.Path + '?$select=id,' + $nameField + ',description') $null
            if (-not $metadata -or -not $metadata.Contains('value') -or $metadata['@odata.nextLink']) { throw 'Policy discovery did not return a complete collection.' }
            $collectionComplete = $true
            $marker = 'LeafIT source key: ' + $specification.Key + '.'
            $currentObjects = @($metadata.value | Where-Object { $_[$nameField] -eq $specification.Body[$nameField] -or ([string]$_.description).Contains($marker) })
            if ($currentObjects.Count -eq 1 -and ([string]$currentObjects[0].description).Contains($marker)) {
                $detail = & $Request 'GET' ($specification.Path + '/' + [uri]::EscapeDataString([string]$currentObjects[0].id)) $null
                $assignments = & $Request 'GET' ($specification.Path + '/' + [uri]::EscapeDataString([string]$currentObjects[0].id) + '/assignments') $null
                if (-not $assignments -or -not $assignments.Contains('value') -or $assignments['@odata.nextLink']) { throw 'Policy assignment readback is incomplete.' }
                $detail.PreviewDetailsReadComplete = $true
                $detail.PreviewAssignmentsReadComplete = $true
                $detail.PreviewAssignments = @($assignments.value)
                $currentObjects = @($detail)
            }
        } catch { $detailsComplete = $false; $failure = 'Required policy metadata, vendor setting or relationship readback is unavailable; private details omitted.' }
        $plan = Get-LeafIntuneObjectPreview $specification.Key $specification.Body $currentObjects ($collectionComplete -and $detailsComplete)
        @{ Key = $specification.Key; ApiPath = $specification.Path; Plan = $plan; ProposedOwnedFields = $specification.Body; CurrentOwnedFields = if ($currentObjects.Count -eq 1 -and $currentObjects[0].PreviewDetailsReadComplete) { ConvertTo-LeafIntuneOwnedValue $specification.Body $currentObjects[0] } else { $null }; ReadComplete = $collectionComplete -and $detailsComplete; IntendedAssignments = @(); Failure = $failure }
    })
    return @{ SchemaVersion = 1; Mode = 'ReadOnlyUnassignedPolicyPreview'; TimeUtc = [DateTimeOffset]::UtcNow.ToString('o'); Binding = $Inputs.Binding; Objects = $objects; GatedPolicies = $Inputs.Gated; LicensePreflight = $Inputs.LicensePreflight; Blocked = @($objects | Where-Object { $_.Plan.Action -like 'Blocked*' }).Count; AssignmentsChanged = $false; TenantChangesPerformed = $false; DeviceAcceptance = 'NotRun' }
}

function Assert-LeafIntunePolicyApproval {
    param([Collections.IDictionary]$Inputs, [Collections.IDictionary]$Approval, [Collections.IDictionary]$Preview, [string]$PreviewHash)
    if (-not $Approval -or $Approval.SchemaVersion -ne 1 -or $Approval.Scope -cne 'UnassignedEndpointPolicyBatch' -or $Approval.Granted -isnot [bool] -or -not $Approval.Granted -or $Approval.PreviewSha256 -cne $PreviewHash -or $PreviewHash -notmatch '^[a-f0-9]{64}$') { throw 'An explicit exact-preview policy-batch receipt is required.' }
    foreach ($flag in @('AssignmentsAuthorized','DeviceActionsAuthorized','TenantDefaultsAuthorized')) { if ($Approval[$flag] -isnot [bool] -or $Approval[$flag]) { throw 'Policy staging cannot authorize assignments, device actions or tenant defaults.' } }
    foreach ($field in @('TenantId','SubscriptionId','DefinitionSha256','ArtifactSha256','ImplementationSha256')) {
        if ([string]::IsNullOrWhiteSpace([string]$Inputs.Binding[$field]) -or [string]$Approval.Binding[$field] -ine [string]$Inputs.Binding[$field] -or [string]$Preview.Binding[$field] -ine [string]$Inputs.Binding[$field]) { throw 'The policy receipt/preview differs from the current target, definition, payloads or implementation.' }
    }
    $expires = ConvertTo-LeafIntuneExecutorTime $Approval.ExpiresUtc
    $previewTime = ConvertTo-LeafIntuneExecutorTime $Preview.TimeUtc
    if ($expires -le [DateTimeOffset]::UtcNow -or $expires -gt [DateTimeOffset]::UtcNow.AddHours(1).AddMinutes(1) -or $previewTime -lt [DateTimeOffset]::UtcNow.AddMinutes(-15) -or $previewTime -gt [DateTimeOffset]::UtcNow.AddMinutes(1)) { throw 'The receipt must be current and bounded; its exact preview must be no older than fifteen minutes.' }
    if ($Preview.Mode -cne 'ReadOnlyUnassignedPolicyPreview' -or $Preview.SchemaVersion -ne 1 -or $Preview.Blocked -ne 0 -or $Preview.AssignmentsChanged -ne $false -or $Preview.TenantChangesPerformed -ne $false -or $Preview.Objects.Count -ne $Inputs.Specifications.Count -or -not $Inputs.Specifications.Count) { throw 'Only a complete read-only unassigned policy preview can be approved.' }
    if ($Preview.LicensePreflight.ReadComplete -ne $true -or $Preview.LicensePreflight.IntuneTenantEnabled -ne $true -or $Preview.LicensePreflight.Scope -cne 'TenantStagingOnlyNotUserOrDeviceEntitlement') { throw 'Active tenant Intune staging eligibility must be verified; this does not establish user/device entitlements.' }
    if ((Get-LeafIntunePolicyFingerprint @($Approval['Keys'])) -cne (Get-LeafIntunePolicyFingerprint @($Inputs.Specifications | ForEach-Object Key))) { throw 'The receipt must cover the exact selected logical policy keys.' }
    foreach ($specification in $Inputs.Specifications) {
        $rows = @($Preview.Objects | Where-Object Key -CEQ $specification.Key)
        if ($rows.Count -ne 1) { throw 'A preview policy is missing or duplicated.' }
        $row = $rows[0]
        if ($row.ApiPath -cne $specification.Path -or $row.ReadComplete -isnot [bool] -or -not $row.ReadComplete -or $row.IntendedAssignments -isnot [array] -or $row.IntendedAssignments.Count -or $row.Plan.Action -cnotin @('CreateUnassigned','UpdateOwnedUnassigned','NoOwnedFieldChanges') -or $row.Plan.AssignmentsChanged -ne $false -or (Get-LeafIntunePolicyFingerprint $row.ProposedOwnedFields) -cne (Get-LeafIntunePolicyFingerprint $specification.Body)) { throw 'The approved policy payload, path, readback or assignment boundary is invalid.' }
    }
}

function New-LeafIntunePolicyApproval {
    param([Collections.IDictionary]$Inputs, [Collections.IDictionary]$Preview, [string]$PreviewHash, [switch]$OperatorApproved)
    if (-not $OperatorApproved) { throw 'Recording exact-policy execution approval requires explicit operator authorization.' }
    $approval = @{ SchemaVersion = 1; Scope = 'UnassignedEndpointPolicyBatch'; Granted = $true; Binding = $Inputs.Binding; PreviewSha256 = $PreviewHash; Keys = @($Inputs.Specifications | ForEach-Object Key); CreatedUtc = [DateTimeOffset]::UtcNow.ToString('o'); ExpiresUtc = [DateTimeOffset]::UtcNow.AddHours(1).ToString('o'); AssignmentsAuthorized = $false; DeviceActionsAuthorized = $false; TenantDefaultsAuthorized = $false }
    Assert-LeafIntunePolicyApproval $Inputs $approval $Preview $PreviewHash
    return $approval
}

function Assert-LeafIntunePolicyProgress {
    param([Collections.IDictionary]$Inputs, [Collections.IDictionary]$Approved, [Collections.IDictionary]$Current, [Collections.IDictionary]$State)
    if ($Current.Blocked -or $Current.Objects.Count -ne $Inputs.Specifications.Count -or $Current.AssignmentsChanged -ne $false -or $Current.TenantChangesPerformed -ne $false) { throw 'Fresh policy discovery is incomplete, assigned or blocked.' }
    foreach ($specification in $Inputs.Specifications) {
        $before = @($Approved.Objects | Where-Object Key -CEQ $specification.Key)
        $after = @($Current.Objects | Where-Object Key -CEQ $specification.Key)
        if ($before.Count -ne 1 -or $after.Count -ne 1 -or $after[0].ReadComplete -ne $true -or $after[0].ApiPath -cne $specification.Path -or (Get-LeafIntunePolicyFingerprint $after[0].ProposedOwnedFields) -cne (Get-LeafIntunePolicyFingerprint $specification.Body)) { throw 'Fresh policy state differs from the exact approved scope.' }
        $original = $before[0]
        $actual = $after[0]
        $tracked = $State[$specification.Key]
        if ($actual.Plan.Action -ceq 'NoOwnedFieldChanges' -and (($original.Plan.MatchedId -and $actual.Plan.MatchedId -ceq $original.Plan.MatchedId) -or ($tracked -and $tracked.ObjectId -ceq $actual.Plan.MatchedId -and $tracked.Stage -cin @('ReadbackRequired','ObjectVerified')))) { continue }
        if ($actual.Plan.Action -ceq 'CreateUnassigned' -and $original.Plan.Action -ceq 'CreateUnassigned' -and -not $tracked) { continue }
        if ($actual.Plan.Action -ceq 'CreateUnassigned' -and $original.Plan.Action -ceq 'CreateUnassigned' -and $tracked.Stage -ceq 'CreatePending' -and -not $tracked.ObjectId) { continue }
        if ($actual.Plan.Action -ceq 'UpdateOwnedUnassigned' -and $original.Plan.Action -ceq 'UpdateOwnedUnassigned' -and $actual.Plan.MatchedId -ceq $original.Plan.MatchedId -and (Get-LeafIntunePolicyFingerprint $actual.CurrentOwnedFields) -ceq (Get-LeafIntunePolicyFingerprint $original.CurrentOwnedFields)) { continue }
        throw 'An unapproved policy identity, ownership or value change requires a fresh preview; it cannot be adopted as progress.'
    }
}

function Invoke-LeafIntunePolicyBatch {
    param([Collections.IDictionary]$Runtime, [Collections.IDictionary]$ApprovedPreview, [Collections.IDictionary]$State, [scriptblock]$Request, [scriptblock]$AssertAuthority, [scriptblock]$ReadPreview, [scriptblock]$SaveState)
    $null = & $AssertAuthority
    $fresh = & $ReadPreview
    Assert-LeafIntunePolicyProgress $Runtime.Inputs $ApprovedPreview $fresh $State
    $results = @(foreach ($specification in $Runtime.Inputs.Specifications) {
        $Runtime.Specification = $specification
        $null = & $AssertAuthority
        $result = Invoke-LeafIntuneNativeObject $specification $State $Request $SaveState
        @{ Key = $specification.Key; Action = $result.Action; ObjectId = $result.ObjectId }
    })
    $final = & $ReadPreview
    if ($final.Blocked -or @($final.Objects | Where-Object { $_.Plan.Action -cne 'NoOwnedFieldChanges' -or $_.ReadComplete -ne $true }).Count) { throw 'Final owned-field and empty-assignment readback did not converge.' }
    foreach ($row in $final.Objects) { if ($State[$row.Key].Stage -cne 'ObjectVerified' -or $State[$row.Key].ObjectId -cne $row.Plan.MatchedId) { throw 'Final policy readback differs from its known verified journal identity.' } }
    return @{ SchemaVersion = 1; Binding = $Runtime.Inputs.Binding; TimeUtc = [DateTimeOffset]::UtcNow.ToString('o'); Complete = $true; Results = $results; MutationRequests = $Runtime.Mutations; NoChange = $Runtime.Mutations -eq 0 -and -not @($results | Where-Object Action -CNE 'NoChange').Count; OwnedFieldsVerified = $true; EmptyAssignmentsVerified = $true; AssignmentsChanged = $false; DeviceAcceptance = 'NotRun' }
}

function Assert-LeafIntunePolicyMutation {
    param([Collections.IDictionary]$Specification, [Collections.IDictionary]$State, [string]$Method, [string]$Path, [Collections.IDictionary]$Body)
    if ($Method -ceq 'POST') {
        if ($Path -cne $Specification.Path -or (Get-LeafIntunePolicyFingerprint $Body) -cne (Get-LeafIntunePolicyFingerprint $Specification.Body)) { throw 'A create must match the exact approved collection and payload.' }
        return
    }
    if ($Method -cne 'PATCH' -or -not $State[$Specification.Key].ObjectId -or $Path -cne ($Specification.Path + '/' + $State[$Specification.Key].ObjectId) -or $Body['@odata.type'] -cne $Specification.Body['@odata.type']) { throw 'A policy update must use its exact tracked object identity and native type.' }
    foreach ($field in $Body.PSBase.Keys) {
        if (-not $Specification.Body.Contains($field) -or (Get-LeafIntunePolicyFingerprint $Body[$field]) -cne (Get-LeafIntunePolicyFingerprint $Specification.Body[$field])) { throw 'A policy update contains an unapproved field or value.' }
    }
}

function Close-LeafIntunePolicyApproval {
    param([Collections.IDictionary]$Approval, [Collections.IDictionary]$Verification)
    if ($Approval.SchemaVersion -ne 1 -or $Approval.Scope -cne 'UnassignedEndpointPolicyBatch' -or $Approval.Granted -isnot [bool]) { throw 'Only the separate native policy-batch receipt can be closed here.' }
    $closed = $Approval | ConvertTo-Json -Depth 60 | ConvertFrom-Json -AsHashtable -Depth 60 -DateKind String
    if (-not $closed.Granted) { return $closed }
    $consumed = [bool]($Verification -and $Verification.Complete -eq $true -and $Verification.NoChange -eq $true -and $Verification.MutationRequests -eq 0 -and $Verification.OwnedFieldsVerified -eq $true -and $Verification.EmptyAssignmentsVerified -eq $true -and $Verification.AssignmentsChanged -eq $false -and $Verification.Results.Count -eq @($Approval['Keys']).Count -and (Get-LeafIntunePolicyFingerprint $Verification.Binding) -ceq (Get-LeafIntunePolicyFingerprint $Approval.Binding) -and (Get-LeafIntunePolicyFingerprint @($Verification.Results | ForEach-Object Key)) -ceq (Get-LeafIntunePolicyFingerprint @($Approval['Keys'])) -and -not @($Verification.Results | Where-Object Action -CNE 'NoChange').Count)
    $closed.Granted = $false
    $closed.ClosedUtc = [DateTimeOffset]::UtcNow.ToString('o')
    $closed.ClosureReason = if ($consumed) { 'ConsumedAfterVerifiedNoChange' } else { 'RevokedBeforeVerifiedCompletion' }
    return $closed
}

function Resolve-LeafIntuneRejectedPolicyCreate {
    param([Collections.IDictionary]$Specification, [Collections.IDictionary]$State, [Collections.IDictionary]$Proof)
    if ($State[$Specification.Key].Stage -cne 'CreatePending' -or $State[$Specification.Key].ObjectId -or $Proof.HttpStatus -ne 400 -or $Proof.Method -cne 'POST' -or $Proof.Path -cne $Specification.Path -or $Proof.PayloadSha256 -cne (Get-LeafIntunePolicyFingerprint $Specification.Body) -or $Proof.CollectionReadComplete -isnot [bool] -or -not $Proof.CollectionReadComplete -or $Proof.MatchingObjects -ne 0 -or $Proof.ApprovedAttemptVerified -isnot [bool] -or -not $Proof.ApprovedAttemptVerified) { throw 'Only an exact originally approved HTTP400 rejection with a complete absent-object read can clear its pending create intent.' }
    $result = $State | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -Depth 30
    $result.Remove($Specification.Key)
    return $result
}

function Test-LeafIntunePolicyDefinitions {
    $definition = Get-LeafIntunePolicyDefinitions
    $fixtureSettings = @{ TARGET_TENANT_ID = [guid]::NewGuid().ToString(); TARGET_SUBSCRIPTION_ID = [guid]::NewGuid().ToString() }
    $fixture = @{ Objects = @{}; Mutations = 0; Assignments = @{}; UnknownAssignments = $false; RevokeAfterFirstWrite = $false; Patches = 0 }
    $request = {
        param($method, $requestPath, $body)
        if ($method -eq 'GET' -and $requestPath.Contains('?$select=')) { return @{ value = @($fixture.Objects.Values | Where-Object { $_.Collection -ceq $requestPath.Split('?')[0] } | ForEach-Object Body) } }
        if ($method -eq 'GET' -and $requestPath.EndsWith('/assignments')) { if ($fixture.UnknownAssignments) { return @{} }; return @{ value = @(if ($fixture.Assignments.ContainsKey($requestPath)) { $fixture.Assignments[$requestPath] }) } }
        if ($method -eq 'GET') { return $fixture.Objects[$requestPath].Body }
        if ($method -eq 'PATCH') { $fixture.Patches++ }
        if ($method -ne 'POST') { throw 'The initial policy fixture permits only create and zero-write repeat.' }
        $created = $body | ConvertTo-Json -Depth 60 | ConvertFrom-Json -AsHashtable -Depth 60
        $created.id = $(if ($requestPath.EndsWith('ManagedAppProtections')) { 'T_' }) + [guid]::NewGuid().ToString()
        $fixture.Objects[$requestPath + '/' + $created.id] = @{ Collection = $requestPath; Body = $created }
        $fixture.Mutations++
        if ($fixture.RevokeAfterFirstWrite -and $fixture.Mutations -eq 1) { $policyFixtureContext.Approval.Granted = $false }
        return $created
    }
    $state = @{}
    foreach ($policy in $definition.policies) {
        $specification = @{ Key = $policy.key; Path = $policy.apiPath; Body = Get-LeafIntunePolicyBody $policy $fixtureSettings }
        $created = Invoke-LeafIntuneNativeObject $specification $state $request { param($unusedState) $null = $unusedState }
        $repeated = Invoke-LeafIntuneNativeObject $specification $state $request { param($unusedState) $null = $unusedState }
        if ($created.Action -cne 'CreatedUnassigned' -or $repeated.Action -cne 'NoChange') { throw 'Every policy must create once and repeat without writes in the offline fixture.' }
    }
    if ($fixture.Mutations -ne $definition.policies.Count -or $state.Count -ne $definition.policies.Count) { throw 'The policy lifecycle fixture produced missing or duplicate objects.' }
    $fixtureInputs = Get-LeafIntunePolicyInputs $fixtureSettings
    $fixtureInputs.LicensePreflight = @{ ReadComplete = $true; IntuneTenantEnabled = $true; Scope = 'TenantStagingOnlyNotUserOrDeviceEntitlement' }
    $fixtureRuntime = @{ Specification = $null }
    $fixtureDefinitions = @{}
    foreach ($setting in @(foreach ($catalogSetting in @($definition.policies | ForEach-Object settings)) { $catalogSetting; if ($catalogSetting.kind -ceq 'group') { $catalogSetting.children } })) {
        if (-not $setting) { continue }
        $fixtureDefinitions[$setting.id] = if ($setting.kind -ceq 'group') { @{ id = $setting.id; '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSettingGroupCollectionDefinition' } } elseif ($setting.kind -ceq 'choice') { @{ id = $setting.id; '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingDefinition'; options = @(@{ itemId = $setting.id + '_' + [string]$setting.value }) } } else { @{ id = $setting.id; '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSimpleSettingDefinition'; valueDefinition = @{ '@odata.type' = '#microsoft.graph.deviceManagementConfiguration' + $(if ($setting.kind -ceq 'integer') { 'Integer' } else { 'String' }) + 'SettingValueDefinition' } } }
    }
    $readDefinition = { param($definitionId) $fixtureDefinitions[$definitionId] }
    $snapshot = New-LeafIntunePolicyPreview $fixtureInputs $request $readDefinition $fixtureRuntime
    if ($snapshot.Blocked -or @($snapshot.Objects | Where-Object { $_.Plan.Action -cne 'NoOwnedFieldChanges' }).Count -or $snapshot.GatedPolicies.Count -ne 1) { throw 'A complete matching unassigned preview must show only NoChange, while retaining the separate EDR gate.' }
    $assignedPath = $fixtureInputs.Specifications[0].Path + '/' + $state[$fixtureInputs.Specifications[0].Key].ObjectId + '/assignments'
    $fixture.Assignments[$assignedPath] = @{ id = 'synthetic-assignment'; target = @{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } }
    $assignedSnapshot = New-LeafIntunePolicyPreview $fixtureInputs $request $readDefinition $fixtureRuntime
    if ($assignedSnapshot.Blocked -ne 1 -or $assignedSnapshot.Objects[0].Plan.Action -cne 'BlockedExistingAssignments') { throw 'Assigned policy state must block preview execution.' }
    $fixture.Assignments.Clear()
    $fixture.UnknownAssignments = $true
    $unknownSnapshot = New-LeafIntunePolicyPreview $fixtureInputs $request $readDefinition $fixtureRuntime
    if ($unknownSnapshot.Blocked -ne $fixtureInputs.Specifications.Count) { throw 'Unknown assignment reads must never become empty state.' }
    $fixture.UnknownAssignments = $false
    $unknownMetadata = New-LeafIntunePolicyPreview $fixtureInputs $request { param($unusedId) $null = $unusedId; $null } $fixtureRuntime
    if ($unknownMetadata.Blocked -ne @($fixtureInputs.Specifications | Where-Object { @($_.CatalogSettings | Where-Object { $_ }).Count }).Count) { throw 'Unavailable vendor definitions must block the affected catalog policies.' }
    $temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) ('LeafIT-Policy-Test-' + [guid]::NewGuid().ToString())
    try {
        $fixtureDocument = Join-Path $temporaryRoot 'preview.json'
        Write-LeafIntunePolicyDocument $fixtureDocument $snapshot -IsolatedTest
        $stored = Read-LeafIntuneExecutionDocument $fixtureDocument
        if ($stored.Value.Binding.TenantId -cne $fixtureSettings.TARGET_TENANT_ID -or $stored.Sha256 -ine (Get-FileHash -LiteralPath $fixtureDocument -Algorithm SHA256).Hash -or $stored.Value.TimeUtc -isnot [string]) { throw 'Private policy evidence must preserve exact bytes, binding and timestamp strings.' }
    } finally { if (Test-Path -LiteralPath $temporaryRoot) { [IO.Directory]::Delete($temporaryRoot, $true) } }
    if ((Get-LeafIntunePolicyFingerprint ([ordered]@{ first = 1; second = @{ alpha = $true; beta = @() } })) -cne (Get-LeafIntunePolicyFingerprint ([ordered]@{ second = [ordered]@{ beta = @(); alpha = $true }; first = 1 }))) { throw 'Policy fingerprints must ignore JSON object property order while preserving array order and value types.' }
    if ((Get-LeafIntunePolicyFingerprint ([ordered]@{ Keys = @('first','second'); Scope = 'fixture' })) -cne (Get-LeafIntunePolicyFingerprint ([ordered]@{ Scope = 'fixture'; Keys = @('first','second') }))) { throw 'Canonical hashing must not confuse a stored Keys field with dictionary members.' }
    $declaredMam = Resolve-LeafIntunePolicyResourceType '/beta/deviceAppManagement/iosManagedAppProtections' @{ id = 'T_' + [guid]::NewGuid().ToString() }
    $wrongMam = Resolve-LeafIntunePolicyResourceType '/beta/deviceAppManagement/iosManagedAppProtections' @{ '@odata.type' = '#microsoft.graph.androidManagedAppProtection' }
    $untypedClassic = Resolve-LeafIntunePolicyResourceType '/beta/deviceManagement/deviceConfigurations' @{}
    if ($declaredMam['@odata.type'] -cne '#microsoft.graph.iosManagedAppProtection' -or $wrongMam['@odata.type'] -cne '#microsoft.graph.androidManagedAppProtection' -or $untypedClassic.Contains('@odata.type')) { throw 'Only known concrete collection types may supply omitted annotations; explicit wrong types and polymorphic collections must remain unchanged.' }
    $groupFixture = @{ id = 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules'; kind = 'group'; children = @(@{ id = 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules_fixturefirst'; kind = 'choice'; value = 2 }, @{ id = 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules_fixturesecond'; kind = 'choice'; value = 2 }) }
    $wantedGroup = ConvertTo-LeafIntuneCatalogSetting $groupFixture
    if ($wantedGroup.groupSettingCollectionValue[0].Contains('@odata.type') -or $wantedGroup.groupSettingCollectionValue[0].children[0].choiceSettingValue.Contains('@odata.type')) { throw 'Declared catalog child types must not require redundant annotations omitted by service readback.' }
    $reorderedGroup = $wantedGroup | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -Depth 30
    [array]::Reverse($reorderedGroup.groupSettingCollectionValue[0].children)
    $normalizedGroup = Resolve-LeafIntuneCatalogOrder $wantedGroup $reorderedGroup
    if ((Get-LeafIntunePolicyFingerprint $wantedGroup) -cne (Get-LeafIntunePolicyFingerprint $normalizedGroup)) { throw 'Service reordering of keyed catalog group children must not create false drift.' }
    foreach ($typedKey in @('windows.security.laps','windows.security.hello')) {
        $typedSpec = @($fixtureInputs.Specifications | Where-Object Key -CEQ $typedKey)[0]
        $typedCurrent = $typedSpec.Body | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -Depth 30
        $typedCurrent.id = [guid]::NewGuid().ToString()
        $typedMetadata = $typedCurrent | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -Depth 30
        $typedFixture = @{ Metadata = $typedMetadata; Values = @{}; UnexpectedValue = $false; PlainReads = 0 }
        for ($settingIndex = 0; $settingIndex -lt $typedMetadata.omaSettings.Count; $settingIndex++) {
            $handle = 'synthetic-policy-reference-' + $settingIndex
            $typedMetadata.omaSettings[$settingIndex].isEncrypted = $true
            $typedMetadata.omaSettings[$settingIndex].secretReferenceValueId = $handle
            $typedFixture.Values[$handle] = [string]$typedSpec.Body.omaSettings[$settingIndex].value
            $typedCurrent.omaSettings[$settingIndex].value = $null
        }
        $typedRead = {
            param($nativeMethod, $nativePath, $unusedBody)
            if ($unusedBody) { throw 'Typed policy verification cannot send a request body.' }
            if ($nativeMethod -cne 'GET') { throw 'Typed value verification cannot mutate tenant state.' }
            if ($nativePath.StartsWith('/beta/')) { return $typedFixture.Metadata }
            $typedFixture.PlainReads++
            $handleMatch = [regex]::Match($nativePath, "secretReferenceValueId='(?<handle>synthetic-policy-reference-[0-9]+)'")
            if (-not $handleMatch.Success) { throw 'Typed fixture requested an unexpected value reference.' }
            return @{ value = if ($typedFixture.UnexpectedValue) { 'NOT_A_POLICY_VALUE' } else { $typedFixture.Values[$handleMatch.Groups['handle'].Value] } }
        }
        $typedResolved = Resolve-LeafIntunePolicyCspReadback $typedSpec $typedCurrent $typedRead
        if ((Get-LeafIntunePolicyFingerprint @($typedResolved.omaSettings | ForEach-Object value)) -cne (Get-LeafIntunePolicyFingerprint @($typedSpec.Body.omaSettings | ForEach-Object value))) { throw 'Known non-secret integer/Boolean configuration values did not round-trip with native types.' }
        $typedFixture.UnexpectedValue = $true
        $unexpectedTypedValueBlocked = $false
        try { $null = Resolve-LeafIntunePolicyCspReadback $typedSpec $typedCurrent $typedRead } catch { $unexpectedTypedValueBlocked = $true }
        if (-not $unexpectedTypedValueBlocked) { throw 'Unexpected typed reference content must stop without accepting or persisting it.' }
    }
    $receiptHash = 'a' * 64
    $fixtureApproval = New-LeafIntunePolicyApproval $fixtureInputs $snapshot $receiptHash -OperatorApproved
    foreach ($invalidCase in @('Granted','Expired','Target','Source','Preview','Assignments')) {
        $invalidApproval = $fixtureApproval | ConvertTo-Json -Depth 60 | ConvertFrom-Json -AsHashtable -Depth 60 -DateKind String
        switch ($invalidCase) {
            'Granted' { $invalidApproval.Granted = 'true' }
            'Expired' { $invalidApproval.ExpiresUtc = [DateTimeOffset]::UtcNow.AddMinutes(-1).ToString('o') }
            'Target' { $invalidApproval.Binding.TenantId = [guid]::NewGuid().ToString() }
            'Source' { $invalidApproval.Binding.ImplementationSha256 = 'b' * 64 }
            'Preview' { $invalidApproval.PreviewSha256 = 'c' * 64 }
            'Assignments' { $invalidApproval.AssignmentsAuthorized = $true }
        }
        $rejected = $false
        try { Assert-LeafIntunePolicyApproval $fixtureInputs $invalidApproval $snapshot $receiptHash } catch { $rejected = $true }
        if (-not $rejected) { throw 'An invalid policy execution receipt was accepted.' }
    }
    $fixture.Objects.Clear()
    $fixture.Mutations = 0
    $fixtureState = @{}
    $fixtureRuntime.Inputs = $fixtureInputs
    $fixtureRuntime.Mutations = 0
    $createSnapshot = New-LeafIntunePolicyPreview $fixtureInputs $request $readDefinition $fixtureRuntime
    $policyFixtureContext = @{ Inputs = $fixtureInputs; Runtime = $fixtureRuntime; State = $fixtureState; Snapshot = $createSnapshot; Approval = New-LeafIntunePolicyApproval $fixtureInputs $createSnapshot $receiptHash -OperatorApproved; Transport = $request }
    $authority = { Assert-LeafIntunePolicyApproval $policyFixtureContext.Inputs $policyFixtureContext.Approval $policyFixtureContext.Snapshot $receiptHash }
    $coreRequest = {
        param($method, $requestPath, $body)
        if ($method -cne 'GET') { $null = & $authority; $policyFixtureContext.Runtime.Mutations++ }
        & $policyFixtureContext.Transport $method $requestPath $body
    }
    $currentPreview = { New-LeafIntunePolicyPreview $policyFixtureContext.Inputs $policyFixtureContext.Transport $readDefinition $policyFixtureContext.Runtime }
    $executed = Invoke-LeafIntunePolicyBatch $fixtureRuntime $createSnapshot $fixtureState $coreRequest $authority $currentPreview { param($unusedState) $null = $unusedState }
    if (-not $executed.Complete -or $executed.NoChange -or $executed.MutationRequests -ne $fixtureInputs.Specifications.Count) { throw 'The actual policy batch must create exactly the approved unassigned objects.' }
    $fixtureRuntime.Mutations = 0
    $repeatedBatch = Invoke-LeafIntunePolicyBatch $fixtureRuntime $createSnapshot $fixtureState $coreRequest $authority $currentPreview { param($unusedState) $null = $unusedState }
    if (-not $repeatedBatch.NoChange -or $repeatedBatch.MutationRequests -ne 0 -or $fixture.Mutations -ne $fixtureInputs.Specifications.Count) { throw 'The actual policy batch must repeat with no mutations or duplicates.' }
    $identityFixture = Join-Path ([IO.Path]::GetTempPath()) ('LeafIT-Native-Test-' + [guid]::NewGuid().ToString())
    $identityPath = Join-Path $identityFixture 'state.json'
    try {
        Invoke-LeafIntuneNativeStateFile -Mode Write -Path $identityPath -Binding $fixtureInputs.Binding -State $fixtureState -IsolatedTest -PolicyBatch
        $changedDefinitionBinding = $fixtureInputs.Binding | ConvertTo-Json | ConvertFrom-Json -AsHashtable
        $changedDefinitionBinding.DefinitionSha256 = 'd' * 64
        $changedDefinitionBinding.ArtifactSha256 = 'e' * 64
        $retainedIdentities = Invoke-LeafIntuneNativeStateFile -Mode Read -Path $identityPath -Binding $changedDefinitionBinding -IsolatedTest -PolicyBatch
        if ($retainedIdentities.Count -ne $fixtureState.Count -or $retainedIdentities['ios.mam.protection'].ObjectId -cne $fixtureState['ios.mam.protection'].ObjectId) { throw 'Policy identity tracking must survive separately approved value revisions and retain bounded MAM identifiers.' }
        $wrongJournalScopeBlocked = $false
        try { $null = Invoke-LeafIntuneNativeStateFile -Mode Read -Path $identityPath -Binding $fixtureInputs.Binding -IsolatedTest } catch { $wrongJournalScopeBlocked = $true }
        if (-not $wrongJournalScopeBlocked) { throw 'A policy identity ledger must never be loaded as a branding content checkpoint.' }
    } finally { if (Test-Path -LiteralPath $identityFixture) { [IO.Directory]::Delete($identityFixture, $true) } }
    $closedFixture = Close-LeafIntunePolicyApproval $policyFixtureContext.Approval $repeatedBatch
    $closedAgain = Close-LeafIntunePolicyApproval $closedFixture $repeatedBatch
    if ($closedFixture.Granted -ne $false -or $closedFixture.ClosureReason -cne 'ConsumedAfterVerifiedNoChange' -or (Get-LeafIntunePolicyFingerprint $closedFixture) -cne (Get-LeafIntunePolicyFingerprint $closedAgain)) { throw 'Consumed policy receipt closure must be non-authorizing and repeat without changing its content.' }
    $revokedFixture = Close-LeafIntunePolicyApproval $policyFixtureContext.Approval $null
    if ($revokedFixture.Granted -ne $false -or $revokedFixture.ClosureReason -cne 'RevokedBeforeVerifiedCompletion') { throw 'Revoking an incomplete receipt must not claim verified completion.' }
    $mutationSpec = $fixtureInputs.Specifications[0]
    Assert-LeafIntunePolicyMutation $mutationSpec $fixtureState 'POST' $mutationSpec.Path $mutationSpec.Body
    foreach ($badRoute in @(($mutationSpec.Path + '/assign'), '/v1.0/deviceManagement/managedDevices/synthetic/wipe', '/v1.0/identity/conditionalAccess/policies')) {
        $blockedMutation = $false
        try { Assert-LeafIntunePolicyMutation $mutationSpec $fixtureState 'POST' $badRoute $mutationSpec.Body } catch { $blockedMutation = $true }
        if (-not $blockedMutation) { throw 'An assignment, device action or unrelated policy operation escaped the policy-batch mutation boundary.' }
    }
    $policyFixtureContext.Approval.Granted = $false
    $revoked = $false
    try { $null = Invoke-LeafIntunePolicyBatch $fixtureRuntime $createSnapshot $fixtureState $coreRequest $authority $currentPreview { param($unusedState) $null = $unusedState } } catch { $revoked = $true }
    if (-not $revoked -or $fixtureRuntime.Mutations) { throw 'Revocation must stop policy execution before any mutation.' }
    $fixture.Objects.Clear()
    $fixture.Mutations = 0
    $fixtureState.Clear()
    $fixtureRuntime.Mutations = 0
    $fixture.RevokeAfterFirstWrite = $true
    $policyFixtureContext.Approval = New-LeafIntunePolicyApproval $fixtureInputs $createSnapshot $receiptHash -OperatorApproved
    $midBatchRevoked = $false
    try { $null = Invoke-LeafIntunePolicyBatch $fixtureRuntime $createSnapshot $fixtureState $coreRequest $authority $currentPreview { param($unusedState) $null = $unusedState } } catch { $midBatchRevoked = $true }
    if (-not $midBatchRevoked -or $fixture.Mutations -ne 1 -or $fixtureState.Count -ne 1 -or $fixtureState[$fixtureInputs.Specifications[0].Key].Stage -cne 'ObjectVerified') { throw 'Mid-batch revocation must retain known first-object proof and stop before the next metadata operation.' }
    $rejectedSpec = $fixtureInputs.Specifications[0]
    $rejectedState = @{ 'unrelated.verified' = @{ Stage = 'ObjectVerified'; ObjectId = [guid]::NewGuid().ToString() }; $rejectedSpec.Key = @{ Stage = 'CreatePending'; ObjectId = $null } }
    $rejectedProof = @{ HttpStatus = 400; Method = 'POST'; Path = $rejectedSpec.Path; PayloadSha256 = Get-LeafIntunePolicyFingerprint $rejectedSpec.Body; CollectionReadComplete = $true; MatchingObjects = 0; ApprovedAttemptVerified = $true }
    $reconciledState = Resolve-LeafIntuneRejectedPolicyCreate $rejectedSpec $rejectedState $rejectedProof
    if ($reconciledState.ContainsKey($rejectedSpec.Key) -or $reconciledState['unrelated.verified'].ObjectId -cne $rejectedState['unrelated.verified'].ObjectId -or -not $rejectedState.ContainsKey($rejectedSpec.Key)) { throw 'Rejected-create reconciliation must preserve unrelated identities and the original proof state.' }
    foreach ($unsafeProof in @('UnknownStatus','DifferentPayload','ExistingObject','UnknownRead','UnapprovedAttempt')) {
        $badProof = $rejectedProof.Clone()
        switch ($unsafeProof) { 'UnknownStatus' { $badProof.HttpStatus = 0 }; 'DifferentPayload' { $badProof.PayloadSha256 = '0' * 64 }; 'ExistingObject' { $badProof.MatchingObjects = 1 }; 'UnknownRead' { $badProof.CollectionReadComplete = $false }; 'UnapprovedAttempt' { $badProof.ApprovedAttemptVerified = $false } }
        $unsafeReconciliationBlocked = $false
        try { $null = Resolve-LeafIntuneRejectedPolicyCreate $rejectedSpec $rejectedState $badProof } catch { $unsafeReconciliationBlocked = $true }
        if (-not $unsafeReconciliationBlocked) { throw 'An uncertain, unapproved or mismatched create cannot be reconciled as a rejected request.' }
    }
    foreach ($invalidArguments in @(@{ Apply = $true }, @{ RecordApproval = $true; OperatorApproved = $true }, @{ CloseApproval = $true }, @{ OperatorApproved = $true }, @{ PreviewSha256 = 'a' * 64 }, @{ CheckOnly = $true; Apply = $true; OperatorApproved = $true })) {
        $invalidModeBlocked = $false
        try { $null = & $PSCommandPath @invalidArguments } catch { $invalidModeBlocked = $true }
        if (-not $invalidModeBlocked) { throw 'An invalid policy CLI mode reached private input or tenant processing.' }
    }
    return [pscustomobject]@{ Policies = $definition.policies.Count; OfflineDefinitionsVerified = $true; CreateAndZeroWriteRepeatVerified = $true; CompletePreviewAndCatalogTypesVerified = $true; AssignedUnknownAndUnsupportedStateBlocked = $true; AtomicBoundedPrivateEvidenceVerified = $true; CanonicalPayloadBindingVerified = $true; ExactReceiptExpiryTargetAndRevocationVerified = $true; GuardedBatchCreateAndZeroWriteRepeatVerified = $true; MidBatchRevocationBeforeNextOperationVerified = $true; TypedNonSecretCspReadbackVerified = $true; UnrelatedMutationRoutesBlocked = $true; InvalidCliModesBlockedBeforeInputs = $true; ReceiptClosureAndIncompleteRevocationVerified = $true; Assignments = 0; TenantAccess = $false; TenantChangesPerformed = $false }
}

if ($policyCheckRequested) { Test-LeafIntunePolicyDefinitions; return }
if ($MyInvocation.InvocationName -eq '.') { return }
$policySettings = Read-LeafPrivateTarget $policyRepository
Assert-LeafTargetContext $policySettings (Get-AzContext)
$policyInputs = Get-LeafIntunePolicyInputs $policySettings $policyRequestedKeys
$policyPreviewPath = Join-Path $policyRepository 'private/endpoint/intune/policy-preview.json'
$policyApprovalPath = Join-Path $policyRepository 'private/endpoint/intune/policy-approval.json'
$policyVerificationPath = Join-Path $policyRepository 'private/endpoint/intune/policy-verification.json'
$policyJournalPath = Join-Path $policyRepository 'private/endpoint/intune/native-policies-state.json'
$policyLockPath = Join-Path $policyRepository ('private/endpoint/intune/native-' + $policySettings.TARGET_TENANT_ID + '.lock')
if ($policyMode -ceq 'ReconcileRejectedCreate') {
    if (-not $policyOperatorApproved -or $policyRequestedKeys.Count -ne 1 -or $policyInputs.Specifications.Count -ne 1) { throw 'Rejected-create reconciliation requires one explicit approved source key.' }
    if ((Get-MgContext).TenantId -ine $policySettings.TARGET_TENANT_ID) { throw 'Rejected-create reconciliation requires the existing verified target Graph context.' }
    $rejectionLock = Enter-LeafIntuneExecutorLock $policyLockPath
    try {
        $rejectedSpecification = $policyInputs.Specifications[0]
        $rejectedJournalDocument = Read-LeafIntuneExecutionDocument $policyJournalPath
        $rejectedState = Invoke-LeafIntuneNativeStateFile -Mode Read -Path $policyJournalPath -Binding $policyInputs.Binding -PolicyBatch
        $rejectionPath = Join-Path $policyRepository 'private/endpoint/intune/policy-create-rejection.json'
        if (-not $rejectedState.ContainsKey($rejectedSpecification.Key)) { throw 'There is no pending create intent for the selected key; no journal change was made.' }
        $submittedPreview = Read-LeafIntuneExecutionDocument $policyPreviewPath
        $closedReceipt = (Read-LeafIntuneExecutionDocument $policyApprovalPath).Value
        $submittedRow = @($submittedPreview.Value.Objects | Where-Object Key -CEQ $rejectedSpecification.Key)
        if ($closedReceipt.Granted -ne $false -or $closedReceipt.Scope -cne 'UnassignedEndpointPolicyBatch' -or $closedReceipt.PreviewSha256 -cne $submittedPreview.Sha256 -or $rejectedSpecification.Key -cnotin @($closedReceipt['Keys']) -or $submittedRow.Count -ne 1 -or $submittedRow[0].Plan.Action -cne 'CreateUnassigned' -or (Get-LeafIntunePolicyFingerprint $submittedRow[0].ProposedOwnedFields) -cne (Get-LeafIntunePolicyFingerprint $rejectedSpecification.Body)) { throw 'The rejected intent does not match its exact original closed receipt and submitted payload.' }
        foreach ($field in @('TenantId','SubscriptionId','DefinitionSha256','ArtifactSha256')) { if ($closedReceipt.Binding[$field] -ine $policyInputs.Binding[$field] -or $submittedPreview.Value.Binding[$field] -ine $policyInputs.Binding[$field]) { throw 'Rejected-create proof belongs to different target or definition inputs.' } }
        $intentTime = [DateTimeOffset](Get-Item -LiteralPath $policyJournalPath).LastWriteTimeUtc
        $attemptStart = ConvertTo-LeafIntuneExecutorTime $closedReceipt.CreatedUtc
        $responses = @(foreach ($failure in @($global:Error)) {
            $response = $failure.Exception.Response
            if (-not $response -or [int]$response.StatusCode -ne 400 -or -not $response.RequestMessage -or $response.RequestMessage.Method.Method -cne 'POST' -or $response.RequestMessage.RequestUri.Host -ine 'graph.microsoft.com' -or $response.RequestMessage.RequestUri.AbsolutePath -cne $rejectedSpecification.Path -or -not $response.Headers.Date) { continue }
            $responseTime = [DateTimeOffset]$response.Headers.Date
            if ($responseTime -ge $attemptStart.AddMinutes(-1) -and $responseTime -ge $intentTime.AddMinutes(-2) -and $responseTime -le $intentTime.AddMinutes(2)) { $response }
        })
        if ($responses.Count -ne 1 -or -not $responses[0].RequestMessage.Content) { throw 'A single retained native HTTP400 response for this exact intent window is required; absence is not rejection proof.' }
        $originalPayload = $responses[0].RequestMessage.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json -AsHashtable -Depth 60 -DateKind String
        if ((Get-LeafIntunePolicyFingerprint $originalPayload) -cne (Get-LeafIntunePolicyFingerprint $rejectedSpecification.Body)) { throw 'The original submitted request body differs from the exact approved source payload; contents omitted.' }
        $rejectionRuntime = @{ Inputs = $policyInputs; Specification = $rejectedSpecification; BeforeWrite = $null; Mutations = 0 }
        $rejectionNameField = if ($rejectedSpecification.Path.EndsWith('/configurationPolicies')) { 'name' } else { 'displayName' }
        $rejectionMetadata = Invoke-LeafIntunePolicyGraphRequest $rejectionRuntime 'GET' ($rejectedSpecification.Path + '?$select=id,' + $rejectionNameField + ',description') $null
        $rejectionMatches = @($rejectionMetadata.value | Where-Object { $_[$rejectionNameField] -ceq $rejectedSpecification.Body[$rejectionNameField] -or ([string]$_.description).Contains(('LeafIT source key: ' + $rejectedSpecification.Key + '.')) })
        $rejectionProof = @{ HttpStatus = 400; Method = 'POST'; Path = $rejectedSpecification.Path; PayloadSha256 = Get-LeafIntunePolicyFingerprint $originalPayload; CollectionReadComplete = $rejectionMetadata.Contains('value') -and -not $rejectionMetadata['@odata.nextLink']; MatchingObjects = $rejectionMatches.Count; ApprovedAttemptVerified = $true }
        $reconciledObjects = Resolve-LeafIntuneRejectedPolicyCreate $rejectedSpecification $rejectedState $rejectionProof
        $rejectionDocument = @{ SchemaVersion = 1; Binding = $policyInputs.Binding; Key = $rejectedSpecification.Key; TimeUtc = [DateTimeOffset]::UtcNow.ToString('o'); OriginalApprovalCreatedUtc = $closedReceipt.CreatedUtc; OriginalPreviewSha256 = $submittedPreview.Sha256; PriorJournalSha256 = $rejectedJournalDocument.Sha256; Rejection = $rejectionProof; Outcome = 'OriginalHttp400RejectedNoObjectCreated'; TenantChangesPerformed = $false; RawRequestBodyOrAuthorizationRetained = $false }
        if (Test-Path -LiteralPath $rejectionPath) { $rejectionDocument.Previous = (Read-LeafIntuneExecutionDocument $rejectionPath).Value }
        Write-LeafIntunePolicyDocument $rejectionPath $rejectionDocument
        if ((Read-LeafIntuneExecutionDocument $policyJournalPath).Sha256 -cne $rejectedJournalDocument.Sha256) { throw 'The journal changed during rejection reconciliation; no intent was cleared.' }
        Invoke-LeafIntuneNativeStateFile -Mode Write -Path $policyJournalPath -Binding $policyInputs.Binding -State $reconciledObjects -PolicyBatch
        [pscustomobject]@{ Mode = 'RejectedPolicyCreateReconciliation'; Key = $rejectedSpecification.Key; ExactOriginalHttp400Verified = $true; ExactSubmittedPayloadVerified = $true; CompleteAbsentObjectReadVerified = $true; OtherJournalIdentitiesPreserved = $true; TenantChangesPerformed = $false } | Format-List
    } finally { $rejectionLock.Dispose() }
    return
}
if ($policyMode -ceq 'CloseApproval') {
    if (-not $policyOperatorApproved) { throw 'Policy receipt closure requires explicit operator approval.' }
    $policyCloseLock = Enter-LeafIntuneExecutorLock $policyLockPath
    try {
        $policyExistingApproval = Read-LeafIntuneExecutionDocument $policyApprovalPath
        foreach ($field in @('TenantId','SubscriptionId')) { if ($policyExistingApproval.Value.Binding[$field] -ine $policyInputs.Binding[$field]) { throw 'The policy receipt belongs to a different private target.' } }
        $policyCompletion = if (Test-Path -LiteralPath $policyVerificationPath) { (Read-LeafIntuneExecutionDocument $policyVerificationPath).Value } else { $null }
        $policyClosed = Close-LeafIntunePolicyApproval $policyExistingApproval.Value $policyCompletion
        $policyCloseChanged = (Get-LeafIntunePolicyFingerprint $policyClosed) -cne (Get-LeafIntunePolicyFingerprint $policyExistingApproval.Value)
        if ($policyCloseChanged) { Write-LeafIntunePolicyDocument $policyApprovalPath $policyClosed }
        [pscustomobject]@{ Mode = 'PolicyReceiptClosure'; Action = if ($policyCloseChanged) { 'Closed' } else { 'NoChange' }; ReceiptGranted = $false; ClosureReason = $policyClosed.ClosureReason; TenantChangesPerformed = $false } | Format-List
    } finally { $policyCloseLock.Dispose() }
    return
}
if (-not (Get-MgContext) -or (Get-MgContext).TenantId -ine $policySettings.TARGET_TENANT_ID) { throw 'An existing matching Graph context is required; no authentication or context change was attempted.' }
if ($policyMode -ceq 'RecordApproval') {
    if (-not $policyOperatorApproved) { throw 'Recording a policy receipt requires explicit operator approval.' }
    $policyRecordLock = Enter-LeafIntuneExecutorLock $policyLockPath
    try {
        $policySavedPreview = Read-LeafIntuneExecutionDocument $policyPreviewPath
        if ($policySavedPreview.Sha256 -cne $policyRequestedHash) { throw 'The preview changed after operator review; no receipt was recorded.' }
        $policyReceipt = New-LeafIntunePolicyApproval $policyInputs $policySavedPreview.Value $policySavedPreview.Sha256 -OperatorApproved
        if (Test-Path -LiteralPath $policyApprovalPath) {
            $policyPreviousReceipt = (Read-LeafIntuneExecutionDocument $policyApprovalPath).Value
            if ($policyPreviousReceipt.Granted -ne $false -or $policyPreviousReceipt.Binding.TenantId -ine $policySettings.TARGET_TENANT_ID -or $policyPreviousReceipt.Binding.SubscriptionId -ine $policySettings.TARGET_SUBSCRIPTION_ID) { throw 'An open or differently targeted policy receipt cannot be overwritten.' }
            $policyReceipt.PreviousApproval = $policyPreviousReceipt
        }
        Write-LeafIntunePolicyDocument $policyApprovalPath $policyReceipt
        [pscustomobject]@{ Mode = 'ExactPolicyApprovalRecorded'; Policies = $policyInputs.Specifications.Count; AssignmentsAuthorized = $false; DeviceActionsAuthorized = $false; TenantDefaultsAuthorized = $false; TenantChangesPerformed = $false } | Format-List
    } finally { $policyRecordLock.Dispose() }
    return
}
$policyRuntime = @{ Inputs = $policyInputs; Specification = $null; Mutations = 0; BeforeWrite = $null }
$policySession = $null
$policyExecutionLock = $null
try {
    $policySession = Connect-LeafTargetGraph $policySettings
    $policyInputs.LicensePreflight = Get-LeafIntunePolicyLicensePreflight $policySettings
    $policyRequest = { param($method, $requestPath, $body) Invoke-LeafIntunePolicyGraphRequest $policyRuntime $method $requestPath $body }
    $policyReadDefinition = { param($definitionId) $metadata = Invoke-LeafTargetGraph $policySettings ('/beta/deviceManagement/configurationSettings/' + [uri]::EscapeDataString($definitionId)) -Method GET; $metadata | ConvertTo-Json -Depth 60 | ConvertFrom-Json -AsHashtable -Depth 60 }
    $policyExecutionLock = Enter-LeafIntuneExecutorLock $policyLockPath
    if ($policyMode -ceq 'Apply') {
        if (-not $policyOperatorApproved) { throw 'Policy apply requires explicit operator approval.' }
        if (-not $policyInputs.LicensePreflight.ReadComplete -or -not $policyInputs.LicensePreflight.IntuneTenantEnabled) { throw 'Current tenant Intune licensing could not be established; no policy mutation was attempted.' }
        foreach ($requiredScope in @('DeviceManagementConfiguration.ReadWrite.All','DeviceManagementApps.ReadWrite.All')) { if ($requiredScope -notin @((Get-MgContext).Scopes)) { throw 'The retained context lacks a required configuration/app write capability; no permission change was attempted.' } }
        $policySavedPreview = Read-LeafIntuneExecutionDocument $policyPreviewPath
        $policyState = Invoke-LeafIntuneNativeStateFile -Mode Read -Path $policyJournalPath -Binding $policyInputs.Binding -PolicyBatch
        $policyAssertAuthority = {
            $currentSettings = Read-LeafPrivateTarget $policyRepository
            Assert-LeafTargetContext $currentSettings (Get-AzContext)
            if ((Get-MgContext).TenantId -ine $currentSettings.TARGET_TENANT_ID) { throw 'The Graph context no longer matches the private target.' }
            $currentInputs = Get-LeafIntunePolicyInputs $currentSettings $policyRequestedKeys
            if ((Get-LeafIntunePolicyFingerprint $currentInputs.Binding) -cne (Get-LeafIntunePolicyFingerprint $policyInputs.Binding)) { throw 'Private targeting, source or rendered policy inputs changed during execution.' }
            $currentPreview = Read-LeafIntuneExecutionDocument $policyPreviewPath
            $currentApproval = Read-LeafIntuneExecutionDocument $policyApprovalPath
            if ($currentPreview.Sha256 -cne $policySavedPreview.Sha256) { throw 'The approved preview bytes changed during execution.' }
            Assert-LeafIntunePolicyApproval $policyInputs $currentApproval.Value $currentPreview.Value $currentPreview.Sha256
        }
        $policyRuntime.BeforeWrite = {
            param($method, $requestPath, $body)
            $null = & $policyAssertAuthority
            Assert-LeafIntunePolicyMutation $policyRuntime.Specification $policyState $method $requestPath $body
            $singleInputs = @{ Binding = $policyInputs.Binding; Specifications = @($policyRuntime.Specification); Gated = @() }
            $singleCurrent = New-LeafIntunePolicyPreview $singleInputs $policyRequest $policyReadDefinition $policyRuntime
            Assert-LeafIntunePolicyProgress $singleInputs $policySavedPreview.Value $singleCurrent $policyState
        }
        $policyReadPreview = { New-LeafIntunePolicyPreview $policyInputs $policyRequest $policyReadDefinition $policyRuntime }
        $policySaveState = { param($nextObjects) Invoke-LeafIntuneNativeStateFile -Mode Write -Path $policyJournalPath -Binding $policyInputs.Binding -State $nextObjects -PolicyBatch }
        $policyVerification = Invoke-LeafIntunePolicyBatch $policyRuntime $policySavedPreview.Value $policyState $policyRequest $policyAssertAuthority $policyReadPreview $policySaveState
        Write-LeafIntunePolicyDocument $policyVerificationPath $policyVerification
        [pscustomobject]@{ Mode = 'ApprovedUnassignedPolicyApply'; Complete = $policyVerification.Complete; Objects = $policyVerification.Results.Count; MutationRequests = $policyVerification.MutationRequests; NoChange = $policyVerification.NoChange; OwnedFieldsVerified = $true; EmptyAssignmentsVerified = $true; AssignmentsChanged = $false; DeviceAcceptance = 'NotRun'; Evidence = 'private/endpoint/intune/policy-verification.json' } | Format-List
        return
    }
    if (Test-Path -LiteralPath $policyApprovalPath) { $openReceipt = (Read-LeafIntuneExecutionDocument $policyApprovalPath).Value; if ($openReceipt.Granted -eq $true) { throw 'Close or explicitly revoke the existing policy receipt before replacing its exact preview.' } }
    $policyPreview = New-LeafIntunePolicyPreview $policyInputs $policyRequest $policyReadDefinition $policyRuntime
    Write-LeafIntunePolicyDocument $policyPreviewPath $policyPreview
    [pscustomobject]@{ Mode = $policyPreview.Mode; Policies = $policyPreview.Objects.Count; Plans = @($policyPreview.Objects | ForEach-Object { [pscustomobject]@{ Key = $_.Key; Action = $_.Plan.Action; ChangedFields = $_.Plan.ChangedFields } }); GatedPolicies = @($policyPreview.GatedPolicies | ForEach-Object Key); Blocked = $policyPreview.Blocked; AssignmentsChanged = $false; TenantChangesPerformed = $false; Evidence = 'private/endpoint/intune/policy-preview.json' } | Format-List
} finally { if ($policyExecutionLock) { $policyExecutionLock.Dispose() }; Disconnect-LeafTargetGraph $policySession }