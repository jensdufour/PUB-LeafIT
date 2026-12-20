#requires -Version 7.6
[CmdletBinding()]
param([switch]$CheckOnly, [string]$PackagePath)

function ConvertTo-LeafIntuneOwnedValue {
    param($Reference, $Actual)
    if ($Reference -is [Collections.IDictionary] -and $Actual -is [Collections.IDictionary]) {
        $result = [ordered]@{}
        foreach ($key in $Reference.Keys) {
            if ($Actual.Contains($key)) { $result[$key] = ConvertTo-LeafIntuneOwnedValue $Reference[$key] $Actual[$key] }
        }
        return $result
    }
    if ($Reference -is [Collections.IList] -and $Actual -is [Collections.IList]) {
        $items = @(for ($index = 0; $index -lt $Actual.Count; $index++) {
            if ($index -lt $Reference.Count) { ConvertTo-LeafIntuneOwnedValue $Reference[$index] $Actual[$index] } else { $Actual[$index] }
        })
        return ,$items
    }
    return ,$Actual
}

function Get-LeafIntuneObjectPreview {
    param([string]$Key, [Collections.IDictionary]$Desired, [object[]]$CurrentObjects = @(), [bool]$ReadComplete = $false)
    $result = [ordered]@{ Key = $Key; Action = 'BlockedUnknownRead'; ChangedFields = @(); MatchedId = $null; AssignmentsChanged = $false }
    if (-not $ReadComplete) { return $result }
    $nameField = if ($Desired.Contains('name')) { 'name' } else { 'displayName' }
    $marker = 'LeafIT source key: ' + $Key + '.'
    $candidates = @($CurrentObjects | Where-Object { $_[$nameField] -eq $Desired[$nameField] -or ([string]$_.description).Contains($marker) })
    if ($candidates.Count -gt 1) { $result.Action = 'BlockedAmbiguousMatch'; return $result }
    if ($candidates.Count -eq 0) { $result.Action = 'CreateUnassigned'; return $result }
    $current = $candidates[0]
    $result.MatchedId = $current.id
    if (-not ([string]$current.description).Contains($marker)) { $result.Action = 'BlockedUnownedOrWrongType'; return $result }
    if (-not $current.PreviewDetailsReadComplete) { return $result }
    if ($current['@odata.type'] -cne $Desired['@odata.type']) { $result.Action = 'BlockedUnownedOrWrongType'; return $result }
    if ([string]::IsNullOrWhiteSpace([string]$current.id) -or -not $current.PreviewAssignmentsReadComplete) { return $result }
    if (@($current.PreviewAssignments).Count) { $result.Action = 'BlockedExistingAssignments'; return $result }
    $changes = @(foreach ($field in $Desired.Keys) {
        $wanted = [Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $Desired[$field] -Depth 60 -Compress))
        $owned = ConvertTo-LeafIntuneOwnedValue $Desired[$field] $current[$field]
        $actual = [Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $owned -Depth 60 -Compress))
        if (-not [Text.Json.Nodes.JsonNode]::DeepEquals($wanted, $actual)) { $field }
    })
    $result.ChangedFields = $changes
    $result.Action = if ($changes.Count) { 'UpdateOwnedUnassigned' } else { 'NoOwnedFieldChanges' }
    return $result
}

function Read-LeafIntuneExecutionDocument {
    param([string]$Path)
    $cursor = $Path
    while ($cursor) {
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Execution documents/evidence cannot be redirected.' }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf) -or (Get-Item -LiteralPath $Path).Length -gt 5MB) { throw 'An existing bounded execution document is required.' }
    $bytes = [IO.File]::ReadAllBytes($Path)
    try { $value = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json -AsHashtable -Depth 60 -DateKind String }
    catch { throw 'Execution document JSON is invalid; private contents are omitted.' }
    return @{ Value = $value; Sha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() }
}

function Resolve-LeafIntuneOwnedWallpaperReadback {
    param([Collections.IDictionary]$Specification, [Collections.IDictionary]$Current, [scriptblock]$Request)
    if ($Specification.Key -cne 'windows.branding.corporate') { return $Current }
    $allowed = @{
        './Vendor/MSFT/Personalization/DesktopImageUrl' = 'file:///C:/ProgramData/LeafIT/Branding/wallpaper.png'
        './Vendor/MSFT/Personalization/LockScreenImageUrl' = 'file:///C:/ProgramData/LeafIT/Branding/lock-screen.png'
    }
    $marker = 'LeafIT source key: windows.branding.corporate.'
    $wanted = @($Specification.Body.omaSettings)
    $existing = @($Current.omaSettings)
    if ($Specification.Path -cne '/v1.0/deviceManagement/deviceConfigurations' -or $wanted.Count -notin @(1,2) -or $existing.Count -lt 1 -or $existing.Count -gt $wanted.Count -or $Current['@odata.type'] -cne '#microsoft.graph.windows10CustomConfiguration' -or -not ([string]$Current.description).Contains($marker)) { throw 'Plain-value readback is limited to the approved owned image settings.' }
    foreach ($setting in $wanted) {
        if ($setting.omaUri -cnotin @($allowed.Keys) -or $setting.value -cne $allowed[$setting.omaUri]) { throw 'Only exact allowlisted local image URLs may use plaintext verification.' }
    }
    if (@($wanted | ForEach-Object omaUri | Sort-Object -Unique).Count -ne $wanted.Count -or @($existing | ForEach-Object omaUri | Sort-Object -Unique).Count -ne $existing.Count) { throw 'Duplicate image settings cannot be verified safely.' }
    foreach ($setting in $existing) {
        if ($setting.omaUri -cnotin @($wanted | ForEach-Object omaUri)) { throw 'Unowned or unexpected settings cannot use image readback.' }
    }
    if (-not @($existing | Where-Object value -CEQ '****').Count) { return $Current }
    $identifier = [guid]::Empty
    if (-not [guid]::TryParse([string]$Current.id, [ref]$identifier) -or $identifier -eq [guid]::Empty) { throw 'Owned wallpaper profile has no valid identifier.' }
    $metadata = & $Request 'GET' ('/beta/deviceManagement/deviceConfigurations/' + $identifier.ToString()) $null
    if (-not $metadata -or [string]$metadata.id -ine $identifier.ToString() -or $metadata['@odata.type'] -cne $Current['@odata.type'] -or -not ([string]$metadata.description).Contains($marker) -or $metadata.omaSettings.Count -ne $existing.Count) { throw 'Owned image encrypted-reference readback failed; reference details omitted.' }
    foreach ($setting in $existing) {
        if ($setting.value -cne '****') { continue }
        $entry = @($metadata.omaSettings | Where-Object omaUri -CEQ $setting.omaUri)
        if ($entry.Count -ne 1 -or $entry[0].isEncrypted -ne $true -or [string]::IsNullOrWhiteSpace([string]$entry[0].secretReferenceValueId)) { throw 'Owned image reference is missing or ambiguous; reference details omitted.' }
        $reference = [uri]::EscapeDataString([string]$entry[0].secretReferenceValueId)
        $plain = & $Request 'GET' ('/v1.0/deviceManagement/deviceConfigurations/' + $identifier.ToString() + "/getOmaSettingPlainTextValue(secretReferenceValueId='" + $reference + "')") $null
        if (-not $plain -or $plain.value -cne $allowed[$setting.omaUri]) { throw 'Owned image plaintext does not match its allowlisted URL; returned text omitted.' }
        $setting.value = $allowed[$setting.omaUri]
    }
    return $Current
}

function Invoke-LeafIntuneNativeStateFile {
    param(
        [ValidateSet('Read','Write')][string]$Mode = 'Read',
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][Collections.IDictionary]$Binding,
        [Collections.IDictionary]$State,
        [switch]$IsolatedTest,
        [switch]$Migration110,
        [switch]$PolicyBatch,
        [Collections.IDictionary]$Previous
    )
    $ErrorActionPreference = 'Stop'
    if ($PolicyBatch -and $Migration110) { throw 'Policy-batch and branding migration journals must remain separate.' }
    $tenant = [guid]::Empty
    if (-not [guid]::TryParse([string]$Binding.TenantId, [ref]$tenant) -or $tenant -eq [guid]::Empty) { throw 'Checkpoint binding requires an explicit valid target.' }
    $subscription = [guid]::Empty
    if ($PolicyBatch) {
        if (-not [guid]::TryParse([string]$Binding.SubscriptionId, [ref]$subscription) -or $subscription -eq [guid]::Empty) { throw 'Policy identity ledgers require the explicit target subscription.' }
    } elseif ($Binding.DefinitionSha256 -notmatch '^[a-fA-F0-9]{64}$' -or $Binding.ArtifactSha256 -notmatch '^[a-fA-F0-9]{64}$') { throw 'Content checkpoints require exact definition/artifact fingerprints.' }
    $fullPath = [IO.Path]::GetFullPath($Path)
    $parent = [IO.Path]::GetDirectoryName($fullPath)
    if ($IsolatedTest) {
        $name = [IO.Path]::GetFileName($parent)
        $identifier = [guid]::Empty
        $match = [regex]::Match($name, '^LeafIT-Native-Test-(?<identifier>[0-9a-fA-F-]+)$')
        if ([IO.Path]::GetFileName($fullPath) -cne 'state.json' -or [IO.Path]::GetDirectoryName($parent).TrimEnd('\') -ine [IO.Path]::GetTempPath().TrimEnd('\') -or -not $match.Success -or -not [guid]::TryParse($match.Groups['identifier'].Value, [ref]$identifier)) { throw 'Isolated checkpoints require a unique current-temp fixture.' }
    } else {
        $repository = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
        $relative = if ($PolicyBatch) { 'private/endpoint/intune/native-policies-state.json' } elseif ($Migration110) { 'private/endpoint/intune/native-1.1.0-state.json' } else { 'private/endpoint/intune/native-state.json' }
        if ($fullPath -ine (Join-Path $repository $relative)) { throw 'The native journal must use its reviewed ignored private path.' }
        git -C $repository check-ignore --quiet -- $relative
        if ($LASTEXITCODE -ne 0) { throw 'Native checkpoints must be ignored.' }
        $tracked = @(git -C $repository ls-files -- $relative)
        if ($LASTEXITCODE -ne 0 -or $tracked.Count) { throw 'Native checkpoints must be untracked.' }
    }
    $cursor = $fullPath
    while ($cursor) {
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Native checkpoints cannot traverse redirected paths.' }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
    if (Test-Path -LiteralPath $fullPath) {
        if ((Get-Item -LiteralPath $fullPath).Length -gt 1MB) { throw 'Unexpected native checkpoint size.' }
        $stored = Get-Content -LiteralPath $fullPath -Raw | ConvertFrom-Json -AsHashtable
        if ($stored.SchemaVersion -ne 1 -or $stored.Binding.TenantId -ine $Binding.TenantId) { throw 'Native checkpoint belongs to a different target or schema.' }
        if ($PolicyBatch) {
            if ($stored.Binding.SubscriptionId -ine $Binding.SubscriptionId -or $stored.Binding.Scope -cne 'UnassignedEndpointPolicyIdentities') { throw 'The policy identity ledger belongs to a different subscription or owner scope.' }
        } elseif ($stored.Binding.DefinitionSha256 -ine $Binding.DefinitionSha256 -or $stored.Binding.ArtifactSha256 -ine $Binding.ArtifactSha256 -or $stored.Binding.Scope) { throw 'Content checkpoint belongs to a different definition/artifact or journal scope.' }
        if ($Migration110) {
            if ($Previous -and -not [Text.Json.Nodes.JsonNode]::DeepEquals([Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $Previous -Depth 10 -Compress)),[Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $stored.Previous -Depth 10 -Compress)))) { throw 'Migration parent metadata cannot change after child-journal creation.' }
            $Previous = $stored.Previous
        } elseif ($stored.Contains('Previous')) { throw 'A migration journal cannot be loaded as an active baseline journal.' }
        if ($Mode -eq 'Read') { $State = $stored.Objects }
    } elseif ($Mode -eq 'Read') {
        if ($Migration110) { throw 'An explicitly prepared migration journal is required; absence is not an empty active baseline.' }
        return @{}
    }
    if ($Migration110) {
        $fields = @('JournalSha256','DefinitionSha256','ArtifactSha256','AppId','PolicyId','ContentVersion','FileId')
        if ($Previous -isnot [Collections.IDictionary] -or @(Compare-Object $fields @($Previous.Keys)).Count) { throw 'Migration parent metadata must contain only the reviewed fingerprints and native identities.' }
        foreach ($field in $fields) {
            $valid = if ($field.EndsWith('Sha256')) { $Previous[$field] -match '^[a-fA-F0-9]{64}$' } elseif ($field -eq 'ContentVersion') { $Previous[$field] -match '^[A-Za-z0-9-]{1,80}$' } else { $identifier = [guid]::Empty; [guid]::TryParse([string]$Previous[$field],[ref]$identifier) -and $identifier -ne [guid]::Empty }
            if (-not $valid) { throw 'Invalid migration parent value; no sensitive or unbounded parent metadata may be persisted.' }
        }
        if ($Previous.DefinitionSha256 -ieq $Binding.DefinitionSha256 -or $Previous.ArtifactSha256 -ieq $Binding.ArtifactSha256) { throw 'A migration child must bind distinct definition/artifact fingerprints.' }
    } elseif ($Previous) { throw 'Parent metadata is allowed only in the separate migration journal.' }
    if ($State -isnot [Collections.IDictionary]) { throw 'An explicit native object/content state is required.' }
    foreach ($key in $State.Keys) {
        if ($key -notmatch '^(?:content:)?[a-z][a-z0-9._-]{0,127}$' -or $State[$key] -isnot [Collections.IDictionary]) { throw 'Unexpected native checkpoint record.' }
        if ($PolicyBatch -and ($key.StartsWith('content:') -or @($State[$key].Keys | Where-Object { $_ -notin @('Stage','ObjectId') }).Count)) { throw 'Policy identity ledgers cannot retain app-content, encryption or request data.' }
        if (-not $State[$key].Contains('Stage') -or [string]::IsNullOrWhiteSpace([string]$State[$key].Stage)) { throw 'A native checkpoint must have an explicit phase.' }
        foreach ($field in $State[$key].Keys) {
            $value = $State[$key][$field]
            if ($field -notin @('Stage','ObjectId','AppId','ArtifactSha256','ContentVersion','FileId')) { throw 'Native checkpoint rejected an unreviewed field; secrets and request bodies must stay out of state.' }
            if ($null -eq $value) { continue }
            $valid = switch ($field) {
                'Stage' { $value -in @('CreatePending','ReadbackRequired','UpdatePending','ObjectVerified','VersionCreatePending','VersionCreated','FileCreatePending','FileCreated','UploadPending','Uploaded','CommitPending','FileCommitted','PublishPending','Published') }
                'ArtifactSha256' { $value -match '^[a-fA-F0-9]{64}$' }
                'ContentVersion' { $value -match '^[A-Za-z0-9-]{1,80}$' }
                'ObjectId' { $parsed = [guid]::Empty; ([guid]::TryParse([string]$value, [ref]$parsed) -and $parsed -ne [guid]::Empty) -or ($PolicyBatch -and $key -match '^(?:ios|android)\.mam\.' -and [string]$value -cmatch '^T_[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$') }
                default { $parsed = [guid]::Empty; [guid]::TryParse([string]$value, [ref]$parsed) -and $parsed -ne [guid]::Empty }
            }
            if (-not $valid) { throw 'Invalid native checkpoint value; do not infer resumable state.' }
        }
    }
    if ($Mode -eq 'Read') {
        if ($Migration110) { return @{ SchemaVersion = 1; Binding = $stored.Binding; Previous = $Previous; Objects = $State } }
        return $State
    }
    $journalBinding = if ($PolicyBatch) { @{ TenantId = $tenant.ToString(); SubscriptionId = $subscription.ToString(); Scope = 'UnassignedEndpointPolicyIdentities' } } else { @{ TenantId = $tenant.ToString(); DefinitionSha256 = $Binding.DefinitionSha256.ToLowerInvariant(); ArtifactSha256 = $Binding.ArtifactSha256.ToLowerInvariant() } }
    $envelope = @{ SchemaVersion = 1; Binding = $journalBinding; Objects = $State }
    if ($Migration110) { $envelope.Previous = $Previous }
    $bytes = [Text.Encoding]::UTF8.GetBytes(($envelope | ConvertTo-Json -Depth 20))
    if ($bytes.Length -gt 1MB) { throw 'Unexpected native checkpoint size.' }
    [void][IO.Directory]::CreateDirectory($parent)
    $temporary = $fullPath + '.' + [guid]::NewGuid().ToString() + '.tmp'
    try {
        $stream = [IO.FileStream]::new($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough)
        try { $stream.Write($bytes); $stream.Flush($true) } finally { $stream.Dispose() }
        [IO.File]::Move($temporary, $fullPath, $true)
    } finally { if (Test-Path -LiteralPath $temporary) { [IO.File]::Delete($temporary) } }
}

function Invoke-LeafIntuneNativeGraphTransport {
    param($Settings, [ValidateSet('GET','POST','PATCH')][string]$Method, [string]$Path, [Collections.IDictionary]$Body)
    $guid = '[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}'
    $app = '/v1\.0/deviceAppManagement/mobileApps'
    $policy = '(?:/(?:v1\.0|beta)/deviceManagement/device(?:Configurations|CompliancePolicies)|/beta/deviceManagement/configurationPolicies|/beta/deviceAppManagement/(?:mobileApps|iosManagedAppProtections|androidManagedAppProtections))'
    $object = "(?:(?:$app|$policy)/$guid|/beta/deviceAppManagement/(?:iosManagedAppProtections|androidManagedAppProtections)/T_$guid)"
    $contentRoot = "$app/$guid/microsoft\.graph\.win32LobApp/contentVersions"
    $version = "$contentRoot(?:/[A-Za-z0-9-]{1,80})?"
    $file = "$contentRoot/[A-Za-z0-9-]{1,80}/files(?:/$guid)?"
    $allowed = switch ($Method) {
        'GET' { $Path -match "^(?:$app|$policy)(?:\?\`$select=id,(?:displayName|name),description)?$" -or $Path -match "^$object(?:/assignments)?$" -or $Path -match "^$version$" -or $Path -match "^$file$" -or $Path -match "^/beta/deviceManagement/deviceConfigurations/$guid$" -or $Path -match "^$policy/$guid/getOmaSettingPlainTextValue\(secretReferenceValueId='[A-Za-z0-9%._~-]{1,2048}'\)$" }
        'POST' { $Path -match "^(?:$app|$policy)$" -or $Path -match "^$contentRoot$" -or $Path -match "^$version/files$" -or $Path -match "^$file/commit$" }
        'PATCH' { $Path -match "^$object$" }
    }
    if (-not $allowed) { throw 'Native writer transport rejected an operation outside the reviewed app/policy/content routes.' }
    $VerbosePreference = 'SilentlyContinue'
    $DebugPreference = 'SilentlyContinue'
    try {
        Assert-LeafTargetContext $Settings (Get-AzContext)
        if ((Get-MgContext).TenantId -ne $Settings.TARGET_TENANT_ID) { throw 'Wrong Graph target.' }
        $response = Invoke-LeafTargetGraph -Settings $Settings -Path $Path -Method $Method -Body $Body
        if ($null -eq $response) { return $null }
        return $response | ConvertTo-Json -Depth 60 | ConvertFrom-Json -AsHashtable -Depth 60
    } catch { throw 'Native Graph transport stopped; target IDs, request bodies and encryption metadata are omitted.' }
}

function Send-LeafIntuneNativeStorageTransport {
    param([string]$Method, [uri]$Uri, [byte[]]$Bytes, [Collections.IDictionary]$Headers)
    $client = $null
    $message = $null
    $response = $null
    try {
        if ($Method -ne 'PUT' -or $Uri.Scheme -ne 'https' -or $Uri.Port -ne 443 -or $Uri.UserInfo -or $Uri.Fragment -or $Uri.Host -notmatch '^[a-z0-9]{3,24}\.blob\.core\.windows\.net$' -or $Uri.Query -notmatch '(?:\?|&)sig=[^&]+' -or $Uri.Query -notmatch '(?:\?|&)comp=block(?:list)?(?:&|$)' -or $Bytes.Length -gt 4MB) { throw 'Invalid storage request.' }
        if (@($Headers.Keys | Where-Object { $_ -notin @('x-ms-version','Content-Type','Content-MD5') }).Count) { throw 'Only native storage/content headers are accepted.' }
        $handler = [Net.Http.HttpClientHandler]::new()
        $handler.AllowAutoRedirect = $false
        $handler.UseCookies = $false
        $handler.UseDefaultCredentials = $false
        $client = [Net.Http.HttpClient]::new($handler)
        $client.Timeout = [TimeSpan]::FromMinutes(2)
        $message = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Put, $Uri)
        $message.Content = [Net.Http.ByteArrayContent]::new($Bytes)
        foreach ($key in $Headers.Keys) {
            $added = if ($key -like 'Content-*') { $message.Content.Headers.TryAddWithoutValidation($key, [string]$Headers[$key]) } else { $message.Headers.TryAddWithoutValidation($key, [string]$Headers[$key]) }
            if (-not $added) { throw 'Invalid storage header.' }
        }
        $response = $client.Send($message)
        return @{ StatusCode = [int]$response.StatusCode }
    } catch { throw 'Native storage transport stopped; signed URLs and transport details are omitted.' }
    finally {
        if ($response) { $response.Dispose() }
        if ($message) { $message.Dispose() }
        if ($client) { $client.Dispose() }
    }
}

function Read-LeafIntuneNativePackage {
    param([string]$Path, [string]$ExpectedSha256)
    $source = $null
    $archive = $null
    try {
        if ($ExpectedSha256 -notmatch '^[a-fA-F0-9]{64}$') { throw 'Invalid fingerprint.' }
        $source = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($source)) -ine $ExpectedSha256) { throw 'Package changed.' }
        $source.Position = 0
        $archive = [IO.Compression.ZipArchive]::new($source, [IO.Compression.ZipArchiveMode]::Read)
        $metadata = $archive.GetEntry('IntuneWinPackage/Metadata/Detection.xml')
        $encrypted = $archive.GetEntry('IntuneWinPackage/Contents/IntunePackage.intunewin')
        if ($archive.Entries.Count -ne 2 -or -not $metadata -or -not $encrypted -or $metadata.Length -gt 65536 -or $encrypted.Length -le 0 -or $encrypted.Length -gt 30GB) { throw 'Unsupported package layout.' }
        $options = [Xml.XmlReaderSettings]::new()
        $options.DtdProcessing = [Xml.DtdProcessing]::Prohibit
        $options.XmlResolver = $null
        $options.MaxCharactersInDocument = 65536
        $reader = [Xml.XmlReader]::Create($metadata.Open(), $options)
        try { $document = [Xml.XmlDocument]::new(); $document.XmlResolver = $null; $document.Load($reader) } finally { $reader.Dispose() }
        $nodes = $document.SelectNodes('//*[local-name()="ApplicationInfo"]')
        if ($nodes.Count -ne 1) { throw 'Ambiguous package metadata.' }
        $info = $nodes[0]
        $size = 0L
        if (-not [long]::TryParse([string]$info.UnencryptedContentSize, [ref]$size) -or $size -le 0 -or $size -gt 30GB -or [string]$info.FileName -cne 'IntunePackage.intunewin' -or [string]$info.SetupFile -cne 'BrandAssets.cmd') { throw 'Unexpected installer metadata.' }
        $secret = [ordered]@{ profileIdentifier = [string]$info.EncryptionInfo.ProfileIdentifier; fileDigestAlgorithm = [string]$info.EncryptionInfo.FileDigestAlgorithm }
        if ($secret.profileIdentifier -cne 'ProfileVersion1' -or $secret.fileDigestAlgorithm -cne 'SHA256') { throw 'Unsupported encryption profile.' }
        foreach ($field in @('encryptionKey','macKey','initializationVector','mac','fileDigest')) {
            $node = @($info.EncryptionInfo.ChildNodes | Where-Object { $_.LocalName -ieq $field })
            if ($node.Count -ne 1) { throw 'Missing encryption metadata.' }
            $value = [string]$node[0].InnerText
            $expectedLength = if ($field -eq 'initializationVector') { 16 } else { 32 }
            if ([Convert]::FromBase64String($value).Length -ne $expectedLength) { throw 'Invalid encryption metadata.' }
            $secret[$field] = $value
        }
        return [ordered]@{ Archive = $archive; Stream = $encrypted.Open(); Name = 'IntunePackage.intunewin'; Size = $size; SizeEncrypted = $encrypted.Length; FileEncryptionInfo = $secret }
    } catch {
        if ($archive) { $archive.Dispose() } elseif ($source) { $source.Dispose() }
        throw 'Native package validation failed; sensitive package metadata is not included in errors.'
    }
}

function Invoke-LeafIntuneEncryptedBlocks {
    param(
        [Parameter(Mandatory)][IO.Stream]$Stream,
        [Parameter(Mandatory)][long]$ExpectedLength,
        [Parameter(Mandatory)][uri]$StorageUri,
        [Parameter(Mandatory)][DateTimeOffset]$ExpiresOn,
        [Parameter(Mandatory)][scriptblock]$Send
    )
    try {
        if ($StorageUri.Scheme -ne 'https' -or $StorageUri.Port -ne 443 -or $StorageUri.UserInfo -or $StorageUri.Fragment -or $StorageUri.Host -notmatch '^[a-z0-9]{3,24}\.blob\.core\.windows\.net$' -or $StorageUri.Query -notmatch '(?:\?|&)sig=[^&]+' -or $StorageUri.Query -match '(?:\?|&)(?:comp|blockid)=' -or $ExpiresOn -le [DateTimeOffset]::UtcNow.AddMinutes(2) -or $ExpectedLength -le 0 -or $ExpectedLength -gt 30GB) { throw 'Untrusted or expired destination.' }
        $buffer = [byte[]]::new(4MB)
        $identifiers = [Collections.Generic.List[string]]::new()
        $total = 0L
        do {
            $count = 0
            while ($count -lt $buffer.Length) { $read = $Stream.Read($buffer, $count, $buffer.Length - $count); if (-not $read) { break }; $count += $read }
            if (-not $count) { break }
            $total += $count
            if ($total -gt $ExpectedLength -or $identifiers.Count -ge 50000) { throw 'Unexpected encrypted content length.' }
            $identifier = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($identifiers.Count.ToString('D8')))
            $identifiers.Add($identifier)
            $bytes = [byte[]]::new($count)
            [Array]::Copy($buffer, $bytes, $count)
            $headers = @{ 'x-ms-version' = '2023-11-03'; 'Content-Type' = 'application/octet-stream'; 'Content-MD5' = [Convert]::ToBase64String([Security.Cryptography.MD5]::HashData($bytes)) }
            $result = & $Send 'PUT' ($StorageUri.AbsoluteUri + '&comp=block&blockid=' + [uri]::EscapeDataString($identifier)) $bytes $headers
            if ($result.StatusCode -ne 201) { throw 'Block upload was not acknowledged.' }
        } while ($count)
        if ($total -ne $ExpectedLength) { throw 'Encrypted content is incomplete.' }
        $document = [Xml.XmlDocument]::new()
        $root = $document.CreateElement('BlockList')
        [void]$document.AppendChild($root)
        foreach ($identifier in $identifiers) { $node = $document.CreateElement('Latest'); $node.InnerText = $identifier; [void]$root.AppendChild($node) }
        $headers = @{ 'x-ms-version' = '2023-11-03'; 'Content-Type' = 'application/xml' }
        $result = & $Send 'PUT' ($StorageUri.AbsoluteUri + '&comp=blocklist') ([Text.Encoding]::UTF8.GetBytes($document.OuterXml)) $headers
        if ($result.StatusCode -ne 201) { throw 'Block-list commit was not acknowledged.' }
        return [pscustomobject]@{ UploadedBytes = $total; Blocks = $identifiers.Count }
    } catch { throw 'Encrypted block upload failed; destination credentials and transport details are intentionally omitted.' }
}

function Invoke-LeafIntuneNativeContent {
    param(
        [Parameter(Mandatory)][guid]$AppId,
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][string]$ArtifactSha256,
        [Parameter(Mandatory)][Collections.IDictionary]$Package,
        [Parameter(Mandatory)][Collections.IDictionary]$State,
        [Parameter(Mandatory)][scriptblock]$Request,
        [Parameter(Mandatory)][scriptblock]$Send,
        [Parameter(Mandatory)][scriptblock]$SaveState,
        [switch]$ReconcileRejectedPublication,
        [scriptblock]$VerifyPublicationState
    )
    $ErrorActionPreference = 'Stop'
    if ($AppId -eq [guid]::Empty -or $ArtifactSha256 -notmatch '^[a-fA-F0-9]{64}$' -or [string]::IsNullOrWhiteSpace($Key) -or $Package.Name -cne 'IntunePackage.intunewin' -or $Package.Size -le 0 -or $Package.SizeEncrypted -le 0) { throw 'Explicit app identity and validated artifact metadata are required.' }
    $appPath = '/v1.0/deviceAppManagement/mobileApps/' + $AppId.ToString()
    $contentRoot = $appPath + '/microsoft.graph.win32LobApp/contentVersions'
    $marker = 'LeafIT source key: ' + $Key + '.'
    $app = & $Request 'GET' $appPath $null
    $assignments = & $Request 'GET' ($appPath + '/assignments') $null
    if (-not $app -or $app['@odata.type'] -cne '#microsoft.graph.win32LobApp' -or -not ([string]$app.description).Contains($marker) -or -not $assignments -or -not $assignments.Contains('value') -or $assignments['@odata.nextLink'] -or @($assignments.value).Count) { throw 'Content publication requires a verified owned, unassigned native app.' }
    $stateKey = 'content:' + $Key
    $record = $State[$stateKey]
    $wasPublished = $record -and $record.Stage -eq 'Published'
    if ($record -and ($record.AppId -cne $AppId.ToString() -or $record.ArtifactSha256 -ine $ArtifactSha256)) { throw 'Content journal identity/artifact differs; a new reviewed migration is required.' }
    if ($record -and $record.Stage -notin @('VersionCreatePending','VersionCreated','FileCreatePending','FileCreated','UploadPending','Uploaded','CommitPending','FileCommitted','PublishPending','Published')) { throw 'Unknown content checkpoint; do not infer a resumable phase.' }
    if ($record -and $record.Stage -eq 'VersionCreatePending') {
        if ($record.ContentVersion -or $record.FileId -or -not [string]::IsNullOrWhiteSpace([string]$app.committedContentVersion)) { throw 'Uncertain content version is not a clean uncommitted recovery candidate.' }
        $versions = & $Request 'GET' $contentRoot $null
        if (-not $versions -or -not $versions.Contains('value') -or $versions['@odata.nextLink'] -or @($versions.value).Count -ne 1) { throw 'Uncertain content version cannot be uniquely recovered; do not recreate it.' }
        $existing = @($versions.value)[0]
        if ([string]$existing.id -notmatch '^[A-Za-z0-9-]{1,80}$') { throw 'Recovered content version has an invalid identifier.' }
        $files = & $Request 'GET' ($contentRoot + '/' + $existing.id + '/files') $null
        if (-not $files -or -not $files.Contains('value') -or $files['@odata.nextLink'] -or @($files.value).Count) { throw 'Uncertain content version is not proven empty; stop recovery.' }
        $record.ContentVersion = [string]$existing.id
        $record.Stage = 'VersionCreated'
        $null = & $SaveState $State
    }
    if ($record -and $record.Stage -eq 'FileCreatePending') { throw 'A prior content-file create outcome is uncertain; reconcile it before any further create.' }
    if (-not $record) {
        $record = [ordered]@{ AppId = $AppId.ToString(); ArtifactSha256 = $ArtifactSha256.ToLowerInvariant(); Stage = 'VersionCreatePending'; ContentVersion = $null; FileId = $null }
        $State[$stateKey] = $record
        $null = & $SaveState $State
        try { $version = & $Request 'POST' $contentRoot @{ '@odata.type' = '#microsoft.graph.mobileAppContent' } } catch { throw 'Content-version create outcome is uncertain; retain its pending checkpoint.' }
        if (-not $version -or [string]$version.id -notmatch '^[A-Za-z0-9-]{1,80}$') { throw 'No valid content-version ID was returned; retain its pending checkpoint.' }
        $record.ContentVersion = [string]$version.id
        $record.Stage = 'VersionCreated'
        $null = & $SaveState $State
    }
    $versionPath = $contentRoot + '/' + $record.ContentVersion
    if (-not $record.FileId) {
        $record.Stage = 'FileCreatePending'
        $null = & $SaveState $State
        $body = @{ '@odata.type' = '#microsoft.graph.mobileAppContentFile'; name = $Package.Name; size = [long]$Package.Size; sizeEncrypted = [long]$Package.SizeEncrypted; isDependency = $false }
        try { $created = & $Request 'POST' ($versionPath + '/files') $body } catch { throw 'Content-file create outcome is uncertain; retain its pending checkpoint.' }
        $identifier = [guid]::Empty
        if (-not $created -or -not [guid]::TryParse([string]$created.id, [ref]$identifier) -or $identifier -eq [guid]::Empty) { throw 'No valid content-file ID was returned; retain its pending checkpoint.' }
        $record.FileId = $identifier.ToString()
        $record.Stage = 'FileCreated'
        $null = & $SaveState $State
    }
    $filePath = $versionPath + '/files/' + $record.FileId
    $file = & $Request 'GET' $filePath $null
    if (-not $file -or $file.name -cne $Package.Name -or [long]$file.size -ne [long]$Package.Size -or [long]$file.sizeEncrypted -ne [long]$Package.SizeEncrypted) { throw 'Content-file identity/size readback failed.' }
    $committed = $file.isCommitted -eq $true -and $file.uploadState -eq 'commitFileSuccess'
    if (-not $committed) {
        if ($file.uploadState -match '(?:Failed|TimedOut)$' -or $file.uploadState -in @('error','transientError','unknown')) { throw 'Native content service reported failure; do not silently recreate or recommit content.' }
        if ($record.Stage -eq 'CommitPending') { return [pscustomobject]@{ Action = 'PendingCommit'; AssignmentsChanged = $false } }
        if ($record.Stage -in @('Published','PublishPending','FileCommitted')) { throw 'Previously committed content is no longer verified.' }
        if ($record.Stage -in @('FileCreated','UploadPending')) {
            if ($file.uploadState -in @('azureStorageUriRequestPending','azureStorageUriRenewalPending')) { return [pscustomobject]@{ Action = 'PendingStorageUri'; AssignmentsChanged = $false } }
            if ($file.uploadState -notin @('azureStorageUriRequestSuccess','azureStorageUriRenewalSuccess')) { throw 'Storage allocation has not reached a known successful state.' }
            $record.Stage = 'UploadPending'
            $null = & $SaveState $State
            if ($Package.Stream.CanSeek) { $Package.Stream.Position = 0 }
            try {
                $expiry = [DateTimeOffset]$file.azureStorageUriExpirationDateTime
                $null = Invoke-LeafIntuneEncryptedBlocks $Package.Stream $Package.SizeEncrypted $file.azureStorageUri $expiry $Send
            } catch { throw 'Encrypted content transfer did not finish; credentials and transport details are omitted.' }
            $record.Stage = 'Uploaded'
            $null = & $SaveState $State
        }
        if ($record.Stage -ne 'Uploaded') { throw 'The content checkpoint cannot authorize a commit.' }
        $record.Stage = 'CommitPending'
        $null = & $SaveState $State
        try { $null = & $Request 'POST' ($filePath + '/commit') @{ fileEncryptionInfo = $Package.FileEncryptionInfo } } catch { throw 'Commit outcome is uncertain; read back the existing file instead of repeating the commit.' }
        $file = & $Request 'GET' $filePath $null
        if (-not $file -or $file.isCommitted -ne $true -or $file.uploadState -ne 'commitFileSuccess') { return [pscustomobject]@{ Action = 'PendingCommit'; AssignmentsChanged = $false } }
    }
    if ($record.Stage -notin @('PublishPending','Published')) { $record.Stage = 'FileCommitted'; $null = & $SaveState $State }
    $app = & $Request 'GET' $appPath $null
    $assignments = & $Request 'GET' ($appPath + '/assignments') $null
    if (-not $app -or -not ([string]$app.description).Contains($marker) -or -not $assignments -or -not $assignments.Contains('value') -or $assignments['@odata.nextLink'] -or @($assignments.value).Count) { throw 'App ownership/assignment state changed before publication.' }
    if ([string]$app.committedContentVersion -cne $record.ContentVersion) {
        if ($record.Stage -eq 'PublishPending') {
            if (-not $ReconcileRejectedPublication) { return [pscustomobject]@{ Action = 'PendingPublication'; AssignmentsChanged = $false } }
            if ($app.publishingState -ne 'notPublished' -or -not [string]::IsNullOrWhiteSpace([string]$app.committedContentVersion)) { throw 'Rejected-publication recovery requires a proven inactive uncommitted app.' }
            $record.Stage = 'FileCommitted'
            $null = & $SaveState $State
        }
        if ($record.Stage -eq 'Published') { throw 'Published content version changed outside this journal.' }
        $record.Stage = 'PublishPending'
        $null = & $SaveState $State
        try { $null = & $Request 'PATCH' $appPath @{ '@odata.type' = '#microsoft.graph.win32LobApp'; committedContentVersion = $record.ContentVersion } } catch { throw 'App publication outcome is uncertain; inspect current committed content before any further patch.' }
        $app = & $Request 'GET' $appPath $null
    }
    $assignments = & $Request 'GET' ($appPath + '/assignments') $null
    if (-not $app -or [string]$app.id -ine $AppId.ToString() -or $app['@odata.type'] -cne '#microsoft.graph.win32LobApp' -or -not ([string]$app.description).Contains($marker) -or -not $assignments -or -not $assignments.Contains('value') -or $assignments['@odata.nextLink'] -or @($assignments.value).Count) { throw 'App identity, ownership or complete empty assignments failed final publication readback; completion is not accepted.' }
    if (-not $app -or [string]$app.committedContentVersion -cne $record.ContentVersion -or $app.publishingState -ne 'published') { return [pscustomobject]@{ Action = 'PendingPublication'; AssignmentsChanged = $false } }
    if ($VerifyPublicationState) { $null = & $VerifyPublicationState }
    $record.Stage = 'Published'
    $null = & $SaveState $State
    return [pscustomobject]@{ Action = if ($wasPublished) { 'NoChange' } else { 'PublishedUnassigned' }; AssignmentsChanged = $false }
}

function ConvertTo-LeafIntuneNativeObjectId {
    param([string]$Value, [string]$Path)
    $identifier = [guid]::Empty
    if ([guid]::TryParse($Value, [ref]$identifier) -and $identifier -ne [guid]::Empty) { return $identifier.ToString() }
    if ($Path -cin @('/beta/deviceAppManagement/iosManagedAppProtections','/beta/deviceAppManagement/androidManagedAppProtections') -and $Value -cmatch '^T_[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$' -and [guid]::TryParse($Value.Substring(2), [ref]$identifier) -and $identifier -ne [guid]::Empty) { return 'T_' + $identifier.ToString() }
    throw 'The native object identifier does not match its reviewed collection format.'
}

function Invoke-LeafIntuneNativeObject {
    param(
        [Parameter(Mandatory)][Collections.IDictionary]$Specification,
        [Parameter(Mandatory)][Collections.IDictionary]$State,
        [Parameter(Mandatory)][scriptblock]$Request,
        [Parameter(Mandatory)][scriptblock]$SaveState
    )
    $ErrorActionPreference = 'Stop'
    $path = $Specification.Path
    if ($path -notin @('/v1.0/deviceAppManagement/mobileApps', '/beta/deviceAppManagement/mobileApps', '/v1.0/deviceManagement/deviceConfigurations', '/beta/deviceManagement/deviceConfigurations', '/v1.0/deviceManagement/deviceCompliancePolicies', '/beta/deviceManagement/deviceCompliancePolicies', '/beta/deviceManagement/configurationPolicies', '/beta/deviceAppManagement/iosManagedAppProtections', '/beta/deviceAppManagement/androidManagedAppProtections')) { throw 'Only the reviewed native app/policy collections are supported.' }
    $desired = $Specification.Body
    $nameField = if ($path -ceq '/beta/deviceManagement/configurationPolicies') { 'name' } else { 'displayName' }
    $marker = 'LeafIT source key: ' + $Specification.Key + '.'
    if ([string]::IsNullOrWhiteSpace([string]$Specification.Key) -or -not ([string]$desired.description).Contains($marker)) { throw 'An explicit logical ownership marker is required.' }
    $response = & $Request 'GET' ($path + '?$select=id,' + $nameField + ',description') $null
    if (-not $response -or -not $response.Contains('value') -or $response['@odata.nextLink']) { throw 'The writer requires a complete collection read; unresolved pagination is blocked.' }
    $candidates = @($response.value | Where-Object { $_[$nameField] -eq $desired[$nameField] -or ([string]$_.description).Contains($marker) })
    if ($candidates.Count -gt 1) { throw 'Duplicate object matches require a separate review.' }
    $record = $State[$Specification.Key]
    $pendingUpdate = [bool]($record -and $record.Stage -eq 'UpdatePending')
    if ($record -and $record.Stage -notin @('CreatePending','UpdatePending','ReadbackRequired','ObjectVerified')) { throw 'Unknown object checkpoint; do not infer a safe write phase.' }
    if ($record -and $record.Stage -eq 'CreatePending') { throw 'A prior create outcome is uncertain; reconcile its readback before any further write.' }
    if (-not $candidates.Count) {
        if ($record) { throw 'A previously tracked object is absent; do not silently recreate it.' }
        $record = [ordered]@{ Stage = 'CreatePending'; ObjectId = $null }
        $State[$Specification.Key] = $record
        $null = & $SaveState $State
        try { $created = & $Request 'POST' $path $desired } catch { throw 'Object create outcome is uncertain; retain the pending checkpoint and reconcile before retry.' }
        if (-not $created) { throw 'Create returned no valid object identifier; retain the pending checkpoint.' }
        $record.ObjectId = ConvertTo-LeafIntuneNativeObjectId ([string]$created.id) $path
        $record.Stage = 'ReadbackRequired'
        $null = & $SaveState $State
        $action = 'CreatedUnassigned'
    } else {
        $candidate = $candidates[0]
        if (-not ([string]$candidate.description).Contains($marker)) { throw 'A matching name alone does not establish ownership.' }
        $identifier = ConvertTo-LeafIntuneNativeObjectId ([string]$candidate.id) $path
        if ($record -and $record.ObjectId -cne $identifier) { throw 'Tracked object identity changed; stop before writes.' }
        $record = [ordered]@{ Stage = if ($pendingUpdate) { 'UpdatePending' } else { 'ReadbackRequired' }; ObjectId = $identifier }
        $State[$Specification.Key] = $record
        $action = 'NoChange'
    }
    $objectPath = $path + '/' + $record.ObjectId
    $current = & $Request 'GET' $objectPath $null
    $assignments = & $Request 'GET' ($objectPath + '/assignments') $null
    if (-not $current -or [string]$current.id -ine $record.ObjectId -or $current['@odata.type'] -cne $desired['@odata.type'] -or -not ([string]$current.description).Contains($marker)) { throw 'Owned object identity/type/description readback failed.' }
    if (-not $assignments -or -not $assignments.Contains('value') -or $assignments['@odata.nextLink'] -or @($assignments.value).Count) { throw 'Unknown or existing assignments block this unassigned writer.' }
    $current = Resolve-LeafIntuneOwnedWallpaperReadback $Specification $current $Request
    $changes = [ordered]@{}
    foreach ($field in $desired.Keys) {
        $wanted = [Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $desired[$field] -Depth 60 -Compress))
        $owned = ConvertTo-LeafIntuneOwnedValue $desired[$field] $current[$field]
        $actual = [Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $owned -Depth 60 -Compress))
        if (-not [Text.Json.Nodes.JsonNode]::DeepEquals($wanted, $actual)) { $changes[$field] = $desired[$field] }
    }
    if ($changes.Count) {
        if ($desired['@odata.type'] -ceq '#microsoft.graph.winGetApp' -and @($changes.Keys | Where-Object { $_ -in @('packageIdentifier','installExperience') }).Count) { throw 'Store package identity/install context is immutable; no replacement or unsupported PATCH is permitted.' }
        if ($pendingUpdate) { throw 'A pending update is not converged; do not repeat PATCH without separate reconciliation.' }
        $record.Stage = 'UpdatePending'
        $null = & $SaveState $State
        $changes['@odata.type'] = $desired['@odata.type']
        try { $null = & $Request 'PATCH' $objectPath $changes } catch { throw 'Object update outcome is uncertain; retain the pending checkpoint.' }
        $record.Stage = 'ReadbackRequired'
        $null = & $SaveState $State
        $current = & $Request 'GET' $objectPath $null
        $afterAssignments = & $Request 'GET' ($objectPath + '/assignments') $null
        if (-not $current -or [string]$current.id -ine $record.ObjectId -or -not $afterAssignments -or -not $afterAssignments.Contains('value') -or $afterAssignments['@odata.nextLink'] -or @($afterAssignments.value).Count) { throw 'Object identity/assignments changed during update; readback is not accepted.' }
        $current = Resolve-LeafIntuneOwnedWallpaperReadback $Specification $current $Request
        foreach ($field in $desired.Keys) {
            $owned = ConvertTo-LeafIntuneOwnedValue $desired[$field] $current[$field]
            if (-not [Text.Json.Nodes.JsonNode]::DeepEquals([Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $desired[$field] -Depth 60 -Compress)), [Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -InputObject $owned -Depth 60 -Compress)))) { throw 'Owned fields did not converge after update.' }
        }
        $action = 'UpdatedUnassigned'
    }
    $record.Stage = 'ObjectVerified'
    $null = & $SaveState $State
    return [pscustomobject]@{ Action = $action; ObjectId = $record.ObjectId; AssignmentsChanged = $false }
}

if ($CheckOnly) {
    foreach ($policyRoute in @('/beta/deviceManagement/deviceConfigurations', '/v1.0/deviceManagement/deviceCompliancePolicies', '/beta/deviceManagement/deviceCompliancePolicies', '/beta/deviceManagement/configurationPolicies', '/beta/deviceAppManagement/iosManagedAppProtections', '/beta/deviceAppManagement/androidManagedAppProtections')) {
        $routeFixture = @{ Object = $null; Writes = 0 }
        $routeSpecification = @{ Key = 'windows.health.routefixture'; Path = $policyRoute; Body = @{ '@odata.type' = '#microsoft.graph.windows10CompliancePolicy'; displayName = 'LeafIT-WIN-COMP-RouteFixture-Corporate'; description = 'LeafIT source key: windows.health.routefixture.'; secureBootEnabled = $true } }
        if ($policyRoute.EndsWith('/configurationPolicies')) {
            $routeSpecification.Body.name = $routeSpecification.Body.displayName
            $routeSpecification.Body.Remove('displayName')
            $routeSpecification.Body['@odata.type'] = '#microsoft.graph.deviceManagementConfigurationPolicy'
        }
        $routeRequest = {
            param($method, $requestPath, $body)
            if ($method -eq 'GET' -and $requestPath.Contains('?$select=')) { return @{ value = @(if ($routeFixture.Object) { $routeFixture.Object }) } }
            if ($method -eq 'GET' -and $requestPath.EndsWith('/assignments')) { return @{ value = @() } }
            if ($method -eq 'GET') { return $routeFixture.Object }
            if ($method -ne 'POST' -or $requestPath -cne $policyRoute) { throw 'Unexpected policy-route fixture mutation.' }
            $routeFixture.Writes++
            $routeFixture.Object = $body | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable
            $routeFixture.Object.id = [guid]::NewGuid().ToString()
            return $routeFixture.Object
        }
        $routeState = @{}
        $routeCreated = Invoke-LeafIntuneNativeObject $routeSpecification $routeState $routeRequest { param($unusedState) }
        $routeRepeated = Invoke-LeafIntuneNativeObject $routeSpecification $routeState $routeRequest { param($unusedState) }
        if ($routeCreated.Action -cne 'CreatedUnassigned' -or $routeRepeated.Action -cne 'NoChange' -or $routeFixture.Writes -ne 1) { throw 'Unassigned native policy routes must create once and repeat without mutation.' }
    }
    $wallpaperSpec = @{ Key = 'windows.branding.corporate'; Path = '/v1.0/deviceManagement/deviceConfigurations'; Body = @{ omaSettings = @(@{ omaUri = './Vendor/MSFT/Personalization/DesktopImageUrl'; value = 'file:///C:/ProgramData/LeafIT/Branding/wallpaper.png' }) } }
    $masked = @{ id = [guid]::NewGuid().ToString(); '@odata.type' = '#microsoft.graph.windows10CustomConfiguration'; description = 'LeafIT source key: windows.branding.corporate.'; omaSettings = @(@{ omaUri = './Vendor/MSFT/Personalization/DesktopImageUrl'; value = '****' }) }
    $wallpaperStore = @{ Reads = 0; ReturnUnexpected = $false }
    $readWallpaper = {
        param($method, $path, $body)
        if ($method -ne 'GET' -or $body) { throw 'Wallpaper verification must remain read-only.' }
        $wallpaperStore.Reads++
        if ($path.StartsWith('/beta/')) { return @{ id = $masked.id; '@odata.type' = $masked['@odata.type']; description = $masked.description; omaSettings = @(for ($index = 0; $index -lt $masked.omaSettings.Count; $index++) { @{ omaUri = $masked.omaSettings[$index].omaUri; isEncrypted = $true; secretReferenceValueId = 'synthetic-reference-' + $index } }) } }
        return @{ value = if ($wallpaperStore.ReturnUnexpected) { 'synthetic-unexpected-value' } elseif ($path.Contains('synthetic-reference-1')) { 'file:///C:/ProgramData/LeafIT/Branding/lock-screen.png' } else { 'file:///C:/ProgramData/LeafIT/Branding/wallpaper.png' } }
    }.GetNewClosure()
    $verified = Resolve-LeafIntuneOwnedWallpaperReadback $wallpaperSpec $masked $readWallpaper
    if ($verified.omaSettings[0].value -cne $wallpaperSpec.Body.omaSettings[0].value -or $wallpaperStore.Reads -ne 2) { throw 'Masked wallpaper must be verified through the exact owned GET readback.' }
    $masked.omaSettings[0].value = '****'
    $wallpaperStore.ReturnUnexpected = $true
    $rejected = $false
    try { $null = Resolve-LeafIntuneOwnedWallpaperReadback $wallpaperSpec $masked $readWallpaper } catch { $rejected = $_.Exception.Message -notmatch 'synthetic-unexpected-value' }
    if (-not $rejected -or $masked.omaSettings[0].value -cne '****') { throw 'Unexpected plaintext must be rejected without logging or accepting it.' }
    $wallpaperStore.ReturnUnexpected = $false
    $wallpaperSpec.Body.omaSettings += @{ omaUri = './Vendor/MSFT/Personalization/LockScreenImageUrl'; value = 'file:///C:/ProgramData/LeafIT/Branding/lock-screen.png' }
    $verified = Resolve-LeafIntuneOwnedWallpaperReadback $wallpaperSpec $masked $readWallpaper
    if ($verified.omaSettings.Count -ne 1 -or $verified.omaSettings[0].value -cne 'file:///C:/ProgramData/LeafIT/Branding/wallpaper.png') { throw 'Reading a one-setting existing profile must not invent the missing draft setting.' }
    $masked.omaSettings[0].value = '****'
    $masked.omaSettings += @{ omaUri = './Vendor/MSFT/Personalization/LockScreenImageUrl'; value = '****' }
    $reads = $wallpaperStore.Reads
    $verified = Resolve-LeafIntuneOwnedWallpaperReadback $wallpaperSpec $masked $readWallpaper
    if ($verified.omaSettings.Count -ne 2 -or $verified.omaSettings[1].value -cne 'file:///C:/ProgramData/LeafIT/Branding/lock-screen.png' -or $wallpaperStore.Reads -ne $reads + 3) { throw 'Two masked image settings require one metadata GET plus two exact allowlisted value GETs.' }
    $reads = $wallpaperStore.Reads
    $masked.omaSettings[1].omaUri = './Vendor/MSFT/Unowned/Secret'
    $rejected = $false
    try { $null = Resolve-LeafIntuneOwnedWallpaperReadback $wallpaperSpec $masked $readWallpaper } catch { $rejected = $true }
    if (-not $rejected -or $wallpaperStore.Reads -ne $reads) { throw 'Unexpected OMA settings must be refused before any plaintext request.' }
    $masked.omaSettings[1].omaUri = $masked.omaSettings[0].omaUri
    $rejected = $false
    try { $null = Resolve-LeafIntuneOwnedWallpaperReadback $wallpaperSpec $masked $readWallpaper } catch { $rejected = $true }
    if (-not $rejected -or $wallpaperStore.Reads -ne $reads) { throw 'Duplicate settings must be refused before any plaintext request.' }
    $store = @{ Objects = @{}; Posts = 0; Patches = 0; Saved = 0; UncertainCreate = $false; UncertainPatch = $false }
    $state = @{}
    $specification = @{ Key = 'fixture.native'; Path = '/v1.0/deviceManagement/deviceConfigurations'; Body = @{ '@odata.type' = '#fixture'; displayName = 'LeafIT-Fixture'; description = 'LeafIT source key: fixture.native.'; setting = 'reviewed'; nested = @{ enabled = $true } } }
    $save = { param($value) if ($value.Count -ne 1) { throw 'Unexpected synthetic state.' }; $store.Saved++ }.GetNewClosure()
    $request = {
        param($method, $path, $body)
        if ($method -eq 'POST') {
            if ($state['fixture.native'].Stage -ne 'CreatePending' -or -not $store.Saved) { throw 'Create must be checkpointed before transport.' }
            $store.Posts++
            if ($store.UncertainCreate) { throw 'synthetic transport failure' }
            $item = $body | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
            $item.nested.serverDefault = 'synthetic-default'
            $item.id = [guid]::NewGuid().ToString()
            $store.Objects[$item.id] = $item
            return @{ id = $item.id }
        }
        if ($path.Contains('?')) { return @{ value = @($store.Objects.Values) } }
        if ($path.EndsWith('/assignments')) { return @{ value = @() } }
        $identifier = ($path -split '/')[-1]
        if ($method -eq 'PATCH') { $store.Patches++; foreach ($field in $body.Keys) { $store.Objects[$identifier][$field] = $body[$field] }; if ($store.UncertainPatch) { throw 'synthetic uncertain patch' }; return $null }
        return $store.Objects[$identifier]
    }.GetNewClosure()
    $first = Invoke-LeafIntuneNativeObject $specification $state $request $save
    $again = Invoke-LeafIntuneNativeObject $specification $state $request $save
    if ($first.Action -ne 'CreatedUnassigned' -or $again.Action -ne 'NoChange' -or $store.Posts -ne 1 -or $store.Patches -ne 0) { throw 'Repeat reconciliation must ignore unowned server defaults without duplicate creates or unnecessary patches.' }
    $store.Objects[$first.ObjectId].setting = 'drift'
    $repaired = Invoke-LeafIntuneNativeObject $specification $state $request $save
    if ($repaired.Action -ne 'UpdatedUnassigned' -or $store.Patches -ne 1) { throw 'The native writer must repair only reviewed owned fields.' }
    $store.Objects[$first.ObjectId].setting = 'drift-again'
    $store.UncertainPatch = $true
    try { $null = Invoke-LeafIntuneNativeObject $specification $state $request $save } catch { }
    if ($state['fixture.native'].Stage -ne 'UpdatePending') { throw 'Uncertain patch must retain a pending checkpoint.' }
    $store.UncertainPatch = $false
    $recovered = Invoke-LeafIntuneNativeObject $specification $state $request $save
    if ($recovered.Action -ne 'NoChange' -or $store.Patches -ne 2 -or $state['fixture.native'].Stage -ne 'ObjectVerified') { throw 'A converged pending update must recover by readback without another PATCH.' }
    $state['fixture.native'].Stage = 'UpdatePending'
    $store.Objects[$first.ObjectId].setting = 'unverified'
    $rejected = $false
    try { $null = Invoke-LeafIntuneNativeObject $specification $state $request $save } catch { $rejected = $true }
    if (-not $rejected -or $store.Patches -ne 2) { throw 'A divergent pending update must not repeat PATCH.' }
    $store.Objects.Clear()
    $state.Clear()
    $store.UncertainCreate = $true
    try { $null = Invoke-LeafIntuneNativeObject $specification $state $request $save } catch { }
    $posts = $store.Posts
    $rejected = $false
    try { $null = Invoke-LeafIntuneNativeObject $specification $state $request $save } catch { $rejected = $true }
    if (-not $rejected -or $store.Posts -ne $posts -or $state['fixture.native'].Stage -ne 'CreatePending') { throw 'An uncertain create must not be blindly repeated.' }
    $upload = @{ Blocks = 0; Lists = 0; Bytes = 0L }
    $send = {
        param($method, $uri, $bytes, $headers)
        if ($method -ne 'PUT' -or $headers.ContainsKey('Authorization')) { throw 'Storage must not receive Graph credentials.' }
        if ($uri.Contains('comp=blocklist')) { $upload.Lists++; [xml]$list = [Text.Encoding]::UTF8.GetString($bytes); if (@($list.BlockList.Latest).Count -ne $upload.Blocks) { throw 'Wrong committed block list.' } }
        else { $upload.Blocks++; $upload.Bytes += $bytes.Length }
        return @{ StatusCode = 201 }
    }.GetNewClosure()
    $stream = [IO.MemoryStream]::new([byte[]]::new(5MB))
    try { $sent = Invoke-LeafIntuneEncryptedBlocks $stream 5MB 'https://fixture.blob.core.windows.net/container/blob?sig=synthetic' ([DateTimeOffset]::UtcNow.AddHours(1)) $send } finally { $stream.Dispose() }
    if ($sent.Blocks -ne 2 -or $upload.Lists -ne 1 -or $upload.Bytes -ne 5MB) { throw 'The fake block upload must preserve bounded chunking and total length.' }
    foreach ($badUri in @('http://fixture.blob.core.windows.net/c/b?sig=synthetic', 'https://example.com/c/b?sig=synthetic')) {
        $stream = [IO.MemoryStream]::new([byte[]]::new(1))
        $rejected = $false
        try { $null = Invoke-LeafIntuneEncryptedBlocks $stream 1 $badUri ([DateTimeOffset]::UtcNow.AddHours(1)) $send } catch { $rejected = $true }
        finally { $stream.Dispose() }
        if (-not $rejected -or $upload.Bytes -ne 5MB) { throw 'Unsafe upload destinations must be rejected before transport.' }
    }
    $stream = [IO.MemoryStream]::new([byte[]]::new(1))
    $safeError = $false
    try { $null = Invoke-LeafIntuneEncryptedBlocks $stream 1 'https://fixture.blob.core.windows.net/c/b?sig=synthetic' ([DateTimeOffset]::UtcNow.AddHours(1)) { throw 'sig=synthetic-sensitive-error' } } catch { $safeError = $_.Exception.Message -notmatch 'synthetic-sensitive|sig=' }
    finally { $stream.Dispose() }
    if (-not $safeError) { throw 'Transport errors must not expose upload credentials.' }
    $rejected = $false
    try { $null = Send-LeafIntuneNativeStorageTransport 'PUT' 'https://example.com/c/b?sig=synthetic&comp=block' ([byte[]]::new(1)) @{ 'x-ms-version' = '2023-11-03' } } catch { $rejected = $true }
    if (-not $rejected) { throw 'The real storage adapter must reject untrusted hosts before networking.' }
    $rejected = $false
    try { $null = Invoke-LeafIntuneNativeGraphTransport @{} 'POST' '/v1.0/groups' @{} } catch { $rejected = $true }
    if (-not $rejected) { throw 'The real Graph adapter must reject unrelated routes before authentication/networking.' }
    $fixture = Join-Path ([IO.Path]::GetTempPath()) ('LeafIT-Native-Test-' + [guid]::NewGuid().ToString())
    $checkpointPath = Join-Path $fixture 'state.json'
    $binding = @{ TenantId = [guid]::NewGuid().ToString(); DefinitionSha256 = 'a' * 64; ArtifactSha256 = 'b' * 64 }
    try {
        $empty = Invoke-LeafIntuneNativeStateFile -Path $checkpointPath -Binding $binding -IsolatedTest
        if ($empty.Count) { throw 'An absent isolated journal must be distinguishable from a populated one.' }
        Invoke-LeafIntuneNativeStateFile -Mode Write -Path $checkpointPath -Binding $binding -State $state -IsolatedTest
        $restored = Invoke-LeafIntuneNativeStateFile -Path $checkpointPath -Binding $binding -IsolatedTest
        if ($restored['fixture.native'].Stage -ne 'CreatePending') { throw 'The uncertain-write checkpoint must survive a new file read.' }
        $wrongBinding = @{ TenantId = [guid]::NewGuid().ToString(); DefinitionSha256 = $binding.DefinitionSha256; ArtifactSha256 = $binding.ArtifactSha256 }
        $rejected = $false
        try { $null = Invoke-LeafIntuneNativeStateFile -Path $checkpointPath -Binding $wrongBinding -IsolatedTest } catch { $rejected = $true }
        if (-not $rejected) { throw 'A different target must not reuse an old journal.' }
        $unsafe = @{ 'fixture.native' = @{ Stage = 'CreatePending'; encryptionKey = 'synthetic-not-a-secret' } }
        $rejected = $false
        try { Invoke-LeafIntuneNativeStateFile -Mode Write -Path $checkpointPath -Binding $binding -State $unsafe -IsolatedTest } catch { $rejected = $true }
        if (-not $rejected -or (Get-Content -LiteralPath $checkpointPath -Raw) -match 'encryptionKey') { throw 'Sensitive/unreviewed fields must be rejected before persistence.' }
    } finally { if (Test-Path -LiteralPath $fixture) { Remove-Item -LiteralPath $fixture -Recurse -Force } }
    $contentStore = @{ AppId = [guid]::NewGuid(); FileId = [guid]::NewGuid().ToString(); Versions = 0; Files = 0; Commits = 0; Patches = 0; Puts = 0; Saved = @(); PublicationPending = $true; Assigned = $false }
    $contentStore.App = @{ id = $contentStore.AppId.ToString(); '@odata.type' = '#microsoft.graph.win32LobApp'; description = 'LeafIT source key: fixture.content.'; committedContentVersion = ''; publishingState = 'notPublished' }
    $contentState = @{}
    $saveContent = {
        param($value)
        $json = $value | ConvertTo-Json -Depth 20 -Compress
        if ($json -match '(?i)https?://|sig=|encryptionKey|macKey|fileEncryptionInfo') { throw 'Sensitive values must never enter the durable content journal.' }
        $contentStore.Saved += $json
    }.GetNewClosure()
    $contentRequest = {
        param($method, $path, $body)
        $record = $contentState['content:fixture.content']
        if ($method -eq 'GET' -and $path.EndsWith('/contentVersions')) { return @{ value = @(@{ id = '1' }) } }
        if ($method -eq 'GET' -and $path.EndsWith('/files')) { return @{ value = @() } }
        if ($method -eq 'POST' -and $path.EndsWith('/contentVersions')) { if ($record.Stage -ne 'VersionCreatePending') { throw 'Missing version checkpoint.' }; $contentStore.Versions++; return @{ id = '1' } }
        if ($method -eq 'POST' -and $path.EndsWith('/files')) {
            if ($record.Stage -ne 'FileCreatePending' -or $body.ContainsKey('azureStorageUri') -or $body.ContainsKey('sizeInBytes')) { throw 'Wrong native file create shape/checkpoint.' }
            $contentStore.Files++
            $contentStore.File = @{ id = $contentStore.FileId; name = $body.name; size = $body.size; sizeEncrypted = $body.sizeEncrypted; isCommitted = $false; uploadState = 'azureStorageUriRequestPending'; azureStorageUri = 'https://fixture.blob.core.windows.net/container/blob?sig=synthetic'; azureStorageUriExpirationDateTime = [DateTimeOffset]::UtcNow.AddHours(1) }
            return @{ id = $contentStore.FileId }
        }
        if ($method -eq 'POST' -and $path.EndsWith('/commit')) {
            if ($record.Stage -ne 'CommitPending' -or -not $body.fileEncryptionInfo) { throw 'Missing native commit shape/checkpoint.' }
            $contentStore.Commits++
            $contentStore.File.uploadState = 'commitFilePending'
            return $null
        }
        if ($path.EndsWith('/assignments')) { return @{ value = @(if ($contentStore.Assigned) { @{ target = 'synthetic' } }) } }
        if ($path.Contains('/files/')) { return $contentStore.File }
        if ($method -eq 'PATCH') {
            if ($record.Stage -ne 'PublishPending' -or $body.Keys.Count -ne 2 -or $body['@odata.type'] -cne '#microsoft.graph.win32LobApp' -or -not $body.ContainsKey('committedContentVersion')) { throw 'Publication must include its concrete type and change only committed content after checkpointing.' }
            $contentStore.Patches++; $contentStore.App.committedContentVersion = $body.committedContentVersion; $contentStore.App.publishingState = if ($contentStore.PublicationPending) { 'processing' } else { 'published' }
            return $null
        }
        return $contentStore.App
    }.GetNewClosure()
    $contentSend = { param($method, $uri, $bytes, $headers) $contentStore.Puts++; return @{ StatusCode = 201 } }.GetNewClosure()
    $contentPackage = @{ Name = 'IntunePackage.intunewin'; Size = 1L; SizeEncrypted = 1L; Stream = [IO.MemoryStream]::new([byte[]]::new(1)); FileEncryptionInfo = @{ profileIdentifier = 'ProfileVersion1'; encryptionKey = 'synthetic-not-a-credential' } }
    $contentHash = 'a' * 64
    try {
        $pending = Invoke-LeafIntuneNativeContent $contentStore.AppId 'fixture.content' $contentHash $contentPackage $contentState $contentRequest $contentSend $saveContent
        if ($pending.Action -ne 'PendingStorageUri' -or $contentStore.Puts) { throw 'Pending storage allocation must not upload or create duplicates.' }
        $contentStore.File.uploadState = 'azureStorageUriRequestSuccess'
        $pending = Invoke-LeafIntuneNativeContent $contentStore.AppId 'fixture.content' $contentHash $contentPackage $contentState $contentRequest $contentSend $saveContent
        if ($pending.Action -ne 'PendingCommit' -or $contentStore.Commits -ne 1) { throw 'Commit progress must remain pending until service readback succeeds.' }
        $pending = Invoke-LeafIntuneNativeContent $contentStore.AppId 'fixture.content' $contentHash $contentPackage $contentState $contentRequest $contentSend $saveContent
        if ($pending.Action -ne 'PendingCommit' -or $contentStore.Commits -ne 1 -or $contentStore.Puts -ne 2) { throw 'A pending commit must not reupload or repeat commit.' }
        $contentStore.File.isCommitted = $true
        $contentStore.File.uploadState = 'commitFileSuccess'
        $pending = Invoke-LeafIntuneNativeContent $contentStore.AppId 'fixture.content' $contentHash $contentPackage $contentState $contentRequest $contentSend $saveContent
        if ($pending.Action -ne 'PendingPublication' -or $contentStore.Patches -ne 1) { throw 'Unpublished app state must not be accepted as completed publication.' }
        $pending = Invoke-LeafIntuneNativeContent $contentStore.AppId 'fixture.content' $contentHash $contentPackage $contentState $contentRequest $contentSend $saveContent
        if ($pending.Action -ne 'PendingPublication' -or $contentStore.Patches -ne 1) { throw 'Pending publication must not repeat its patch.' }
        $contentStore.App.publishingState = 'published'
        $published = Invoke-LeafIntuneNativeContent $contentStore.AppId 'fixture.content' $contentHash $contentPackage $contentState $contentRequest $contentSend $saveContent
        $again = Invoke-LeafIntuneNativeContent $contentStore.AppId 'fixture.content' $contentHash $contentPackage $contentState $contentRequest $contentSend $saveContent
        if ($published.Action -ne 'PublishedUnassigned' -or $again.Action -ne 'NoChange' -or $contentStore.Versions -ne 1 -or $contentStore.Files -ne 1 -or $contentStore.Commits -ne 1 -or $contentStore.Patches -ne 1 -or $contentStore.Puts -ne 2) { throw 'Published content must converge with no duplicate creates, commits or uploads.' }
        $contentState['content:fixture.content'].Stage = 'PublishPending'
        $contentStore.App.committedContentVersion = ''
        $contentStore.App.publishingState = 'notPublished'
        $pending = Invoke-LeafIntuneNativeContent $contentStore.AppId 'fixture.content' $contentHash $contentPackage $contentState $contentRequest $contentSend $saveContent
        if ($pending.Action -ne 'PendingPublication' -or $contentStore.Patches -ne 1) { throw 'A rejected publication must not retry without explicit reconciliation.' }
        $pending = Invoke-LeafIntuneNativeContent $contentStore.AppId 'fixture.content' $contentHash $contentPackage $contentState $contentRequest $contentSend $saveContent -ReconcileRejectedPublication
        if ($pending.Action -ne 'PendingPublication' -or $contentStore.Patches -ne 2 -or $contentStore.Puts -ne 2 -or $contentStore.Commits -ne 1) { throw 'Explicit publication recovery must not reupload or recommit.' }
        $contentStore.App.publishingState = 'published'
        $null = Invoke-LeafIntuneNativeContent $contentStore.AppId 'fixture.content' $contentHash $contentPackage $contentState $contentRequest $contentSend $saveContent
        $rejected = $false
        try { $null = Invoke-LeafIntuneNativeContent $contentStore.AppId 'fixture.content' ('b' * 64) $contentPackage $contentState $contentRequest $contentSend $saveContent } catch { $rejected = $true }
        if (-not $rejected) { throw 'A different artifact must not reuse an old upload checkpoint.' }
        $contentStore.Assigned = $true
        $rejected = $false
        try { $null = Invoke-LeafIntuneNativeContent $contentStore.AppId 'fixture.content' $contentHash $contentPackage $contentState $contentRequest $contentSend $saveContent } catch { $rejected = $true }
        if (-not $rejected -or $contentStore.Versions -ne 1 -or $contentStore.Puts -ne 2) { throw 'An assigned app must not enter the unassigned content writer.' }
        $contentStore.Assigned = $false
        $contentState['content:fixture.content'].Stage = 'VersionCreatePending'
        $rejected = $false
        try { $null = Invoke-LeafIntuneNativeContent $contentStore.AppId 'fixture.content' $contentHash $contentPackage $contentState $contentRequest $contentSend $saveContent } catch { $rejected = $true }
        if (-not $rejected -or $contentStore.Versions -ne 1) { throw 'An uncertain content version create must not be repeated.' }
        $contentStore.App.committedContentVersion = ''
        $contentStore.App.publishingState = 'notPublished'
        $contentState['content:fixture.content'] = @{ AppId = $contentStore.AppId.ToString(); ArtifactSha256 = $contentHash; Stage = 'VersionCreatePending'; ContentVersion = $null; FileId = $null }
        $recovered = Invoke-LeafIntuneNativeContent $contentStore.AppId 'fixture.content' $contentHash $contentPackage $contentState $contentRequest $contentSend $saveContent
        if ($recovered.Action -ne 'PendingStorageUri' -or $contentStore.Versions -ne 1 -or $contentState['content:fixture.content'].ContentVersion -ne '1') { throw 'A unique empty uncommitted content version must recover by readback without a duplicate version create.' }
    } finally { $contentPackage.Stream.Dispose() }
    $packageVerified = $false
    if ($PackagePath) {
        $package = Read-LeafIntuneNativePackage $PackagePath (Get-FileHash -LiteralPath $PackagePath -Algorithm SHA256).Hash
        try { $packageVerified = $package.Size -gt 0 -and $package.SizeEncrypted -gt 0 -and $package.FileEncryptionInfo.profileIdentifier -eq 'ProfileVersion1' } finally { $package.Stream.Dispose(); $package.Archive.Dispose() }
    }
    [pscustomobject]@{ OfflineNativeObjectChecksPassed = $true; RepeatApplyNoDuplicateVerified = $true; OwnedFieldRepairVerified = $true; UncertainCreateReplayBlocked = $true; PendingUpdateReadbackRecoveryVerified = $true; ExactOwnedMaskedWallpaperGetVerified = $true; EncryptedBlockProtocolVerified = $true; UnsafeStorageAndCredentialLeaksBlocked = $true; NativeContentCommitAndPublishVerified = $true; PendingCommitReplayBlocked = $true; RepeatedPublicationNoChangeVerified = $true; SecretFreeCheckpointVerified = $true; AtomicTargetBoundCheckpointVerified = $true; LocalPackageMetadataVerified = $packageVerified; TenantAccess = $false; TenantChangesPerformed = $false }
}