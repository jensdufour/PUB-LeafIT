#requires -Version 7.6
[CmdletBinding()]
param(
    [switch]$IncludePolicyDetails,
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
. (Join-Path $repo 'identity/Target.ps1')
$surfaces = @(
    @{ Key = 'SettingsCatalog'; Path = '/beta/deviceManagement/configurationPolicies?$select=id,name,description,platforms,technologies&$top=100'; Fields = @('id', 'name', 'description', 'platforms', 'technologies') },
    @{ Key = 'ConfigurationProfiles'; Path = '/v1.0/deviceManagement/deviceConfigurations?$select=id,displayName,description&$top=100'; Fields = @('id', 'displayName', 'description', '@odata.type') },
    @{ Key = 'CompliancePolicies'; Path = '/v1.0/deviceManagement/deviceCompliancePolicies?$select=id,displayName,description&$top=100'; Fields = @('id', 'displayName', 'description', '@odata.type') },
    @{ Key = 'EndpointSecurityIntents'; Path = '/beta/deviceManagement/intents?$select=id,displayName,description,templateId&$top=100'; Fields = @('id', 'displayName', 'description', 'templateId') },
    @{ Key = 'Applications'; Path = '/v1.0/deviceAppManagement/mobileApps?$select=id,displayName,publisher&$top=100'; Fields = @('id', 'displayName', 'publisher', '@odata.type') },
    @{ Key = 'AppProtectionIos'; Path = '/v1.0/deviceAppManagement/iosManagedAppProtections?$select=id,displayName,description&$top=100'; Fields = @('id', 'displayName', 'description') },
    @{ Key = 'AppProtectionAndroid'; Path = '/v1.0/deviceAppManagement/androidManagedAppProtections?$select=id,displayName,description&$top=100'; Fields = @('id', 'displayName', 'description') },
    @{ Key = 'EnrollmentConfigurations'; Path = '/v1.0/deviceManagement/deviceEnrollmentConfigurations?$select=id,displayName,description&$top=100'; Fields = @('id', 'displayName', 'description', '@odata.type') },
    @{ Key = 'AssignmentFilters'; Path = '/beta/deviceManagement/assignmentFilters?$select=id,displayName,platform,rule&$top=100'; Fields = @('id', 'displayName', 'platform', 'rule') },
    @{ Key = 'CompanyPortalProfiles'; Path = '/beta/deviceManagement/intuneBrandingProfiles?$select=id,profileName,isDefaultProfile&$top=100'; Fields = @('id', 'profileName', 'isDefaultProfile') },
    @{ Key = 'ManagedDeviceMetadata'; Path = '/v1.0/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,model,manufacturer,managedDeviceOwnerType,managementAgent,deviceEnrollmentType&$top=100'; Fields = @('id', 'operatingSystem', 'osVersion', 'model', 'manufacturer', 'managedDeviceOwnerType', 'managementAgent', 'deviceEnrollmentType') },
    @{ Key = 'AppleEnrollmentTokens'; Path = '/beta/deviceManagement/depOnboardingSettings?$select=id,tokenExpirationDateTime&$top=100'; Fields = @('id', 'tokenExpirationDateTime') },
    @{ Key = 'DirectoryGroups'; Path = '/v1.0/groups?$select=id,displayName,description,groupTypes,membershipRule&$top=100'; Fields = @('id', 'displayName', 'description', 'groupTypes', 'membershipRule') },
    @{ Key = 'LicensePlanMetadata'; Path = '/v1.0/subscribedSkus?$select=skuPartNumber,capabilityStatus,servicePlans'; Fields = @('skuPartNumber', 'capabilityStatus', 'servicePlans') }
)

if ($IncludePolicyDetails) {
    $surfaces += @(
        @{ Key = 'AdministrativeTemplates'; Path = '/beta/deviceManagement/groupPolicyConfigurations?$select=id,displayName,description&$top=100'; Fields = @('id', 'displayName', 'description') },
        @{ Key = 'WindowsScripts'; Path = '/beta/deviceManagement/deviceManagementScripts?$select=id,displayName,description&$top=100'; Fields = @('id', 'displayName', 'description') },
        @{ Key = 'MacosScripts'; Path = '/beta/deviceManagement/deviceShellScripts?$select=id,displayName,description&$top=100'; Fields = @('id', 'displayName', 'description') },
        @{ Key = 'RemediationPackages'; Path = '/beta/deviceManagement/deviceHealthScripts?$select=id,displayName,description&$top=100'; Fields = @('id', 'displayName', 'description') },
        @{ Key = 'FeatureUpdateProfiles'; Path = '/beta/deviceManagement/windowsFeatureUpdateProfiles?$select=id,displayName,description&$top=100'; Fields = @('id', 'displayName', 'description') },
        @{ Key = 'QualityUpdateProfiles'; Path = '/beta/deviceManagement/windowsQualityUpdateProfiles?$select=id,displayName,description&$top=100'; Fields = @('id', 'displayName', 'description') },
        @{ Key = 'DriverUpdateProfiles'; Path = '/beta/deviceManagement/windowsDriverUpdateProfiles?$select=id,displayName,description&$top=100'; Fields = @('id', 'displayName', 'description') },
        @{ Key = 'DeviceAppConfigurations'; Path = '/v1.0/deviceAppManagement/mobileAppConfigurations?$select=id,displayName,description&$top=100'; Fields = @('id', 'displayName', 'description', '@odata.type') },
        @{ Key = 'ManagedAppConfigurations'; Path = '/v1.0/deviceAppManagement/targetedManagedAppConfigurations?$select=id,displayName,description&$top=100'; Fields = @('id', 'displayName', 'description') },
        @{ Key = 'AutopilotProfiles'; Path = '/beta/deviceManagement/windowsAutopilotDeploymentProfiles?$select=id,displayName,description&$top=100'; Fields = @('id', 'displayName', 'description', '@odata.type') }
    )
}

$relationships = @{
    SettingsCatalog = @('settings', 'assignments')
    ConfigurationProfiles = @('assignments')
    CompliancePolicies = @('assignments')
    EndpointSecurityIntents = @('settings', 'assignments')
    Applications = @('assignments')
    AppProtectionIos = @('assignments')
    AppProtectionAndroid = @('assignments')
    EnrollmentConfigurations = @('assignments')
    CompanyPortalProfiles = @('assignments')
    AdministrativeTemplates = @('definitionValues', 'assignments')
    WindowsScripts = @('assignments')
    MacosScripts = @('assignments')
    RemediationPackages = @('assignments')
    FeatureUpdateProfiles = @('assignments')
    QualityUpdateProfiles = @('assignments')
    DriverUpdateProfiles = @('assignments')
    DeviceAppConfigurations = @('assignments')
    ManagedAppConfigurations = @('assignments')
    AutopilotProfiles = @('assignments')
}

function New-LeafIntuneReadStatus {
    param([string]$Key, [int]$HttpStatus, [bool]$Complete, [int]$ItemCount = 0)
    $verified = $Complete -and $HttpStatus -eq 200
    return [ordered]@{
        Key = $Key
        HttpStatus = $HttpStatus
        ReadComplete = $verified
        Status = if ($verified) { 'VerifiedRead' } elseif ($HttpStatus -eq 403) { 'AccessDeniedUnknownState' } elseif ($HttpStatus -eq 404) { 'UnavailableOrUnsupportedUnknownState' } else { 'ReadFailedUnknownState' }
        ItemCount = if ($verified) { $ItemCount } else { $null }
        AssignmentAndSettingDetailsVerified = $false
    }
}

function Select-LeafIntuneMetadata {
    param($Item, [string[]]$Fields)
    $metadata = [ordered]@{}
    foreach ($field in $Fields) {
        if ($Item.PSObject.Properties[$field]) { $metadata[$field] = $Item.$field }
    }
    return $metadata
}

function ConvertTo-LeafCanonicalValue {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [Collections.IDictionary]) {
        $ordered = [ordered]@{}
        foreach ($key in @($Value.Keys | Sort-Object -CaseSensitive)) { $ordered[$key] = ConvertTo-LeafCanonicalValue $Value[$key] }
        return $ordered
    }
    if ($Value -is [Collections.IEnumerable] -and $Value -isnot [string]) {
        $items = @($Value | ForEach-Object { ConvertTo-LeafCanonicalValue $_ })
        return ,$items
    }
    return $Value
}

function Get-LeafSettingFingerprints {
    param([System.Collections.IDictionary]$Object)
    $ignored = @('id', 'displayName', 'name', 'description', 'createdDateTime', 'lastModifiedDateTime', 'version', '@odata.context', '@odata.etag')
    $fingerprints = [Collections.Generic.List[object]]::new()
    foreach ($key in @($Object.Keys | Sort-Object -CaseSensitive)) {
        if ($key -in $ignored) { continue }
        $canonical = ConvertTo-LeafCanonicalValue $Object[$key]
        $json = ConvertTo-Json -InputObject $canonical -Depth 80 -Compress
        $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($json)))
        $fingerprints.Add([ordered]@{ Key = $key; ValueHash = $hash; RawValueRetained = $false })
    }
    return $fingerprints.ToArray()
}

function Read-LeafIntunePolicyDetails {
    param($Settings, [Collections.IDictionary]$Surface, [Collections.IDictionary]$Metadata)
    $identifier = [uri]::EscapeDataString([string]$Metadata.id)
    if ([string]::IsNullOrWhiteSpace($identifier)) { throw 'A discovered policy has no resolvable identifier.' }
    $path = ($Surface.Path -split '\?')[0] + '/' + $identifier
    $result = [ordered]@{ ItemId = $Metadata.id; Ownership = 'UnadoptedDoNotModify'; SettingsReadComplete = $false; Settings = @(); Relationships = [ordered]@{}; GeneralSettingsStoredAsFingerprints = $true; SelectedSafeDefaultValuesRetained = $Surface.Key -in @('EnrollmentConfigurations', 'CompanyPortalProfiles'); SemanticConflictAnalysisComplete = $false }
    if ($Surface.Key -notin @('Applications', 'WindowsScripts', 'MacosScripts', 'RemediationPackages')) {
        try {
            $detailPath = if ($Surface.Key -eq 'CompanyPortalProfiles') { $path + '?$select=id,profileName,isDefaultProfile,displayName,themeColor,showLogo,showDisplayNameNextToLogo' } else { $path }
            $current = Invoke-LeafTargetGraph -Settings $Settings -Path $detailPath
            $object = $current | ConvertTo-Json -Depth 80 -Compress | ConvertFrom-Json -AsHashtable -Depth 80
            $result.Settings = @(Get-LeafSettingFingerprints $object)
            $result.SettingsReadComplete = $true
            if ($Surface.Key -eq 'EnrollmentConfigurations') {
                $result.CurrentEnrollmentSettings = Select-LeafIntuneMetadata $current @('@odata.type', 'priority', 'limit', 'androidRestriction', 'iosRestriction', 'macOSRestriction', 'windowsMobileRestriction', 'windowsRestriction', 'state', 'enhancedBiometricsState', 'pinExpirationInDays', 'pinLowercaseCharactersUsage', 'pinMaximumLength', 'pinMinimumLength', 'pinPreviousBlockCount', 'pinSpecialCharactersUsage', 'pinUppercaseCharactersUsage', 'remotePassportEnabled', 'securityDeviceRequired', 'unlockWithBiometricsEnabled', 'allowNonBlockingAppInstallation')
            }
            if ($Surface.Key -eq 'CompanyPortalProfiles') {
                $result.CurrentBrandSettings = Select-LeafIntuneMetadata $current @('isDefaultProfile', 'displayName', 'themeColor', 'showLogo', 'showDisplayNameNextToLogo')
                $result.DefaultProfileMayAffectAllUsers = $current.isDefaultProfile -eq $true
            }
        } catch {
            $match = [regex]::Match([string]$_.Exception.Message, '\(HTTP (?<status>[0-9]+)')
            $result.SettingsReadStatus = if ($match.Success) { [int]$match.Groups['status'].Value } else { 0 }
        }
    } else {
        $result.ContentExcluded = 'Executable app/script content is not downloaded; inspect assignment and ownership before any separate code/content review.'
    }
    foreach ($relationship in @($relationships[$Surface.Key])) {
        try {
            $values = @(Get-LeafTargetGraphCollection -Settings $Settings -Path ($path + '/' + $relationship))
            $retained = @(if ($relationship -eq 'assignments') {
                $values | ForEach-Object { Select-LeafIntuneMetadata $_ @('id', 'intent', 'target', 'source', 'sourceId') }
            } else {
                $values | ForEach-Object { $value = $_ | ConvertTo-Json -Depth 80 -Compress | ConvertFrom-Json -AsHashtable -Depth 80; [ordered]@{ Metadata = Select-LeafIntuneMetadata $_ @('id', '@odata.type'); Settings = @(Get-LeafSettingFingerprints $value) } }
            })
            $result.Relationships[$relationship] = [ordered]@{ ReadComplete = $true; HttpStatus = 200; Items = $retained }
        } catch {
            $match = [regex]::Match([string]$_.Exception.Message, '\(HTTP (?<status>[0-9]+)')
            $result.Relationships[$relationship] = [ordered]@{ ReadComplete = $false; HttpStatus = if ($match.Success) { [int]$match.Groups['status'].Value } else { 0 }; Items = $null }
        }
    }
    return $result
}

if ($CheckOnly) {
    Test-LeafTargetGuards
    $keys = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($surface in $surfaces) {
        if (-not $keys.Add($surface.Key) -or $surface.Path -notmatch '^/(v1\.0|beta)/(deviceManagement|deviceAppManagement|groups|subscribedSkus)(/|\?|$)' -or -not $surface.Path.Contains('$select=') -or $surface.Fields.Count -eq 0) { throw 'The read-only discovery catalog is invalid.' }
        if (@($surface.Fields | Where-Object { $_ -in @('userPrincipalName', 'emailAddress', 'serialNumber', 'wiFiMacAddress', 'recoveryKeys', 'token') }).Count -gt 0) { throw 'Unnecessary private or secret fields were included in discovery.' }
    }
    $empty = New-LeafIntuneReadStatus 'Synthetic' 200 $true 0
    if (-not $empty.ReadComplete -or $empty.ItemCount -ne 0) { throw 'A completed empty read must be distinguishable from denied access.' }
    foreach ($status in @(0, 400, 401, 403, 404, 429, 500)) {
        $failed = New-LeafIntuneReadStatus 'Synthetic' $status $false 0
        if ($failed.ReadComplete -or $null -ne $failed.ItemCount) { throw 'Unknown state must never be reported as an absent configuration.' }
    }
    $metadata = Select-LeafIntuneMetadata ([pscustomobject]@{ id = 'synthetic'; displayName = 'Example'; token = 'do-not-retain' }) @('id', 'displayName')
    if ($metadata.Count -ne 2 -or $metadata.Contains('token')) { throw 'Discovery metadata allowlisting failed.' }
    $first = @(Get-LeafSettingFingerprints @{ id = 'first'; sample = @{ enabled = $true; text = 'sensitive-example' } })
    $same = @(Get-LeafSettingFingerprints @{ sample = @{ text = 'sensitive-example'; enabled = $true }; id = 'second' })
    $different = @(Get-LeafSettingFingerprints @{ sample = @{ enabled = $false; text = 'sensitive-example' } })
    if ($first.Count -ne 1 -or $first[0].ValueHash -ne $same[0].ValueHash -or $first[0].ValueHash -eq $different[0].ValueHash -or ($first | ConvertTo-Json -Depth 8) -match 'sensitive-example') { throw 'Private setting fingerprints must be stable, change-sensitive and exclude raw settings values.' }
    $empty = @(if ($true) { @() })
    $single = @(if ($true) { [ordered]@{ target = [ordered]@{ '@odata.type' = 'synthetic' } } })
    $fixture = @{ EmptyAssignments = $empty; SingleAssignment = $single } | ConvertTo-Json -Depth 8 | ConvertFrom-Json -AsHashtable
    if ($null -eq $fixture.EmptyAssignments -or $fixture.EmptyAssignments.Count -ne 0 -or $fixture.SingleAssignment.Count -ne 1 -or $fixture.SingleAssignment[0].target['@odata.type'] -ne 'synthetic') { throw 'Empty and single assignment collections must survive JSON as arrays.' }
    [pscustomobject]@{ OfflineChecksPassed = $true; ReadOnlySurfaces = $surfaces.Count; DeniedReadsRemainUnknown = $true; MetadataMinimized = $true; PolicyDetailsRequested = $IncludePolicyDetails.IsPresent; RawSensitiveValuesExcluded = $true; TenantAccess = $false }
    return
}

$settings = Read-LeafPrivateTarget $repo
$privateRelative = 'private/endpoint/intune/'
git -C $repo check-ignore --quiet -- $privateRelative
if ($LASTEXITCODE -ne 0) { throw 'Intune discovery evidence must be ignored.' }
$session = $null
$statuses = [Collections.Generic.List[object]]::new()
$inventory = [ordered]@{
    TimeUtc = [DateTimeOffset]::UtcNow.ToString('o')
    DiscoveryType = 'ReadOnlyMetadata'
    TargetVerified = $false
    TenantChangesPerformed = $false
    AssignmentAndSettingDetailsVerified = $false
    PilotMembershipApproved = $false
    PolicyDetailsRequested = $IncludePolicyDetails.IsPresent
    Surfaces = [ordered]@{}
}
try {
    $session = Connect-LeafTargetGraph $settings
    $inventory.TargetVerified = $true
    foreach ($surface in $surfaces) {
        try {
            $items = @(Get-LeafTargetGraphCollection -Settings $settings -Path $surface.Path)
            $metadata = @($items | ForEach-Object { Select-LeafIntuneMetadata $_ $surface.Fields })
            $status = New-LeafIntuneReadStatus $surface.Key 200 $true $items.Count
            $inventory.Surfaces[$surface.Key] = [ordered]@{ ReadStatus = $status; Items = $metadata }
            if ($IncludePolicyDetails -and $relationships.ContainsKey($surface.Key)) {
                $inventory.Surfaces[$surface.Key].Details = @($metadata | ForEach-Object { Read-LeafIntunePolicyDetails $settings $surface $_ })
            }
        } catch {
            $http = [regex]::Match([string]$_.Exception.Message, '\(HTTP (?<status>[0-9]+)')
            $code = if ($http.Success) { [int]$http.Groups['status'].Value } else { 0 }
            $status = New-LeafIntuneReadStatus $surface.Key $code $false
            $inventory.Surfaces[$surface.Key] = [ordered]@{ ReadStatus = $status; Items = $null }
        }
        $statuses.Add($status)
    }
    $privateRoot = Join-Path $repo $privateRelative
    [void][IO.Directory]::CreateDirectory($privateRoot)
    $fileName = if ($IncludePolicyDetails) { 'policy-review.json' } else { 'discovery.json' }
    [IO.File]::WriteAllText((Join-Path $privateRoot $fileName), ($inventory | ConvertTo-Json -Depth 40), [Text.UTF8Encoding]::new($false))
    $verified = @($statuses | Where-Object ReadComplete -eq $true)
    $unknown = @($statuses | Where-Object ReadComplete -ne $true)
    $requiredIntune = @($statuses | Where-Object { $_.Key -in @('SettingsCatalog', 'ConfigurationProfiles', 'CompliancePolicies', 'Applications', 'ManagedDeviceMetadata', 'CompanyPortalProfiles') })
    $intuneReady = @($requiredIntune | Where-Object ReadComplete -ne $true).Count -eq 0 -and $requiredIntune.Count -eq 6
    [pscustomobject]@{ Mode = if ($IncludePolicyDetails) { 'ReadOnlyPolicyReview' } else { 'ReadOnlyDiscovery' }; TargetVerified = $true; MetadataSurfacesRead = $verified.Count; UnknownSurfaces = $unknown.Count; CoreIntuneMetadataReadable = $intuneReady; AssignmentAndSettingDetailsVerified = $false; SemanticConflictAnalysisComplete = $false; TenantChangesPerformed = $false; Results = @($statuses | ForEach-Object { [pscustomobject]@{ Surface = $_.Key; Status = $_.Status; HttpStatus = $_.HttpStatus; ReadComplete = $_.ReadComplete } }) }
} finally { Disconnect-LeafTargetGraph $session }