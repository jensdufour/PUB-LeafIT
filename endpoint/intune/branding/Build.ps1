#requires -Version 7.6
[CmdletBinding()]
param(
    [switch]$StageOnly,
    [switch]$Draft,
    [switch]$DownloadTool,
    [string]$ContentPrepTool
)

$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../..'))
$intune = Split-Path $PSScriptRoot -Parent
$definitionPath = Join-Path $intune $(if ($Draft) { 'branding/drafts/1.1.0/desired.json' } else { 'desired.json' })
$definition = Get-Content -LiteralPath $definitionPath -Raw | ConvertFrom-Json -AsHashtable
$toolHash = 'c1ba45b5cb939e84af064bb7ff4b38fb3dfe33c8dc1078fd9b157672eae671f6'
$toolUrl = 'https://raw.githubusercontent.com/microsoft/Microsoft-Win32-Content-Prep-Tool/v1.8.7/IntuneWinAppUtil.exe'
$checks = & (Join-Path $intune 'Test.ps1') -Package -Draft:$Draft
if (-not $checks.IsolatedPackageLifecycleVerified) { throw 'The isolated lifecycle checks must pass before building.' }

function Assert-BuildPath {
    param([string]$Path)
    $cursor = [IO.Path]::GetFullPath($Path)
    while ($cursor) {
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Build paths must not traverse reparse points.' }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
}

foreach ($relative in @('private/endpoint/intune/brand-package/', 'private/tools/content-prep/')) {
    git -C $repo check-ignore --quiet -- $relative
    if ($LASTEXITCODE -ne 0) { throw 'Generated content and tools must be ignored.' }
    $tracked = @(git -C $repo ls-files -- $relative)
    if ($LASTEXITCODE -ne 0 -or $tracked.Count) { throw 'Generated content and tools must be untracked.' }
    Assert-BuildPath (Join-Path $repo $relative)
}
$buildRoot = Join-Path $repo ('private/endpoint/intune/brand-package/' + $definition.brandPackage.version)
$content = Join-Path $buildRoot 'content'
$outputRoot = Join-Path $buildRoot 'output'
$assets = if ($Draft) { @($definition.assets) } else { @(@{ fileName = 'wallpaper.png'; source = $definition.policies[0].asset.source }) }
$allowedNames = @('BrandAssets.ps1','BrandAssets.cmd') + @($assets | ForEach-Object fileName)
Assert-BuildPath $buildRoot
Assert-BuildPath $content
Assert-BuildPath $outputRoot
if (Test-Path -LiteralPath $content) {
    foreach ($item in @(Get-ChildItem -LiteralPath $content -Force)) {
        if ($item.PSIsContainer -or $item.Name -notin $allowedNames -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected content in the owned installer-input directory; do not bundle unrelated files.' }
    }
}
[void][IO.Directory]::CreateDirectory($content)
$encoding = [Text.UTF8Encoding]::new($true)
$scriptText = Get-Content -LiteralPath (Join-Path $repo $definition.brandPackage.entryPoint) -Raw
$inputs = [ordered]@{
    'BrandAssets.ps1' = [byte[]]($encoding.GetPreamble() + $encoding.GetBytes($scriptText))
    'BrandAssets.cmd' = [IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'BrandAssets.cmd'))
}
foreach ($asset in $assets) { $inputs[$asset.fileName] = [IO.File]::ReadAllBytes((Join-Path $repo $asset.source)) }
$sourceHashes = [ordered]@{}
foreach ($name in $inputs.Keys) {
    $path = Join-Path $content $name
    Assert-BuildPath $path
    $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($inputs[$name])).ToLowerInvariant()
    if (-not (Test-Path -LiteralPath $path) -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $hash) { [IO.File]::WriteAllBytes($path, $inputs[$name]) }
    $sourceHashes[$name] = $hash
}
$reportPath = Join-Path $buildRoot 'build.json'
Assert-BuildPath $reportPath
$report = [ordered]@{
    Package = $definition.brandPackage
    SourceHashes = $sourceHashes
    DefinitionHash = (Get-FileHash -LiteralPath $definitionPath -Algorithm SHA256).Hash.ToLowerInvariant()
    ContentPrepToolTag = 'v1.8.7'
    ContentPrepToolSha256 = $toolHash
    IsolatedPackageLifecycleVerified = $true
    DeviceAcceptance = 'NotRun'
    TenantChangesPerformed = $false
    IntuneWinBuilt = $false
    LocalDraft = $Draft.IsPresent
    TenantApplyAllowed = $false
}
$status = 'Staged'
if (-not $StageOnly) {
    if ([string]::IsNullOrWhiteSpace($ContentPrepTool)) { $ContentPrepTool = Join-Path $repo 'private/tools/content-prep/v1.8.7/IntuneWinAppUtil.exe' }
    Assert-BuildPath $ContentPrepTool
    if (-not (Test-Path -LiteralPath $ContentPrepTool) -and $DownloadTool) {
        $defaultTool = Join-Path $repo 'private/tools/content-prep/v1.8.7/IntuneWinAppUtil.exe'
        if ([IO.Path]::GetFullPath($ContentPrepTool) -ine [IO.Path]::GetFullPath($defaultTool)) { throw 'Automatic tool download is restricted to the ignored default cache.' }
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($defaultTool))
        Invoke-WebRequest -Uri $toolUrl -OutFile $defaultTool
    }
    if (-not (Test-Path -LiteralPath $ContentPrepTool -PathType Leaf) -or (Get-FileHash -LiteralPath $ContentPrepTool -Algorithm SHA256).Hash -ine $toolHash) { throw 'Supply the reviewed v1.8.7 tool or use -DownloadTool for its pinned official file.' }
    $signature = Get-AuthenticodeSignature -LiteralPath $ContentPrepTool
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Microsoft Corporation') { throw 'The pinned content-prep tool must have a valid Microsoft signature.' }
    $artifact = Join-Path $outputRoot 'BrandAssets.intunewin'
    Assert-BuildPath $artifact
    $unchanged = $false
    if ((Test-Path -LiteralPath $reportPath) -and (Test-Path -LiteralPath $artifact)) {
        $previous = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json -AsHashtable
        $unchanged = $previous.IntuneWinBuilt -and $previous.DefinitionHash -ceq $report.DefinitionHash -and $previous.ContentPrepToolSha256 -ceq $toolHash -and $previous.SourceHashes.Count -eq $sourceHashes.Count -and $previous.ArtifactSha256 -ieq (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash
        foreach ($name in $sourceHashes.Keys) { if ($previous.SourceHashes[$name] -cne $sourceHashes[$name]) { $unchanged = $false } }
    }
    if (-not $unchanged) {
        [void][IO.Directory]::CreateDirectory($outputRoot)
        $null = & $ContentPrepTool -c $content -s 'BrandAssets.cmd' -o $outputRoot -q
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $artifact -PathType Leaf) -or (Get-Item -LiteralPath $artifact).Length -eq 0) { throw 'Content preparation failed or did not produce the expected package.' }
    }
    $report.IntuneWinBuilt = $true
    $report.ArtifactSha256 = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash.ToLowerInvariant()
    $report.ContentPrepMicrosoftSignatureVerified = $true
    $status = if ($unchanged) { 'NoChange' } else { 'Built' }
}
if (-not $StageOnly -or -not (Test-Path -LiteralPath $reportPath)) { [IO.File]::WriteAllText($reportPath, ($report | ConvertTo-Json -Depth 12), [Text.UTF8Encoding]::new($false)) }
[pscustomobject]@{ Status = $status; Version = $definition.brandPackage.version; StagedFiles = $sourceHashes.Count; IntuneWinBuilt = $report.IntuneWinBuilt; LocalDraft = $Draft.IsPresent; TenantApplyAllowed = $false; IsolatedPackageLifecycleVerified = $true; DeviceAcceptance = 'NotRun'; TenantChangesPerformed = $false; OutputDirectory = 'private/endpoint/intune/brand-package/' + $definition.brandPackage.version }