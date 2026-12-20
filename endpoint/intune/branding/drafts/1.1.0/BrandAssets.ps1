#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Install','Detect','Uninstall')][string]$Mode = 'Detect',
    [string]$SourceDirectory,
    [string]$TargetRoot = 'C:\ProgramData\LeafIT\Branding',
    [switch]$IsolatedTest
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($SourceDirectory)) { $SourceDirectory = Split-Path $MyInvocation.MyCommand.Path -Parent }
$version = '1.1.0'
$files = [ordered]@{
    'wallpaper.png' = '4f8227bb63865e8bfc16723c6ac63dc24b8251e18fa05228eeef19aee0140ea1'
    'lock-screen.png' = '1d318c5e67d03c2bb2336e2614f38b2bc14fa15d4e0856071b759cfa7f2c8e9f'
}
$currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$trusted = @('S-1-5-18','S-1-5-32-544')
if ($IsolatedTest) { $trusted += $currentSid }
$writeRights = [Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership

function Assert-SafePath {
    param([string]$Path)
    $cursor = [IO.Path]::GetFullPath($Path)
    while ($cursor) {
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Package paths must not traverse reparse points.' }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
}

function Assert-ProtectedItem {
    param([string]$Path)
    Assert-SafePath $Path
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $acl = Get-Acl -LiteralPath $Path
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { throw 'An existing package path has an untrusted owner.' }
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and ($rule.FileSystemRights -band $writeRights) -and $rule.IdentityReference.Value -notin $trusted) { throw 'An existing package path permits untrusted writes.' }
    }
}

function Set-ProtectedItem {
    param([string]$Path,[bool]$Directory)
    $acl = if ($Directory) { New-Object Security.AccessControl.DirectorySecurity } else { New-Object Security.AccessControl.FileSecurity }
    $acl.SetAccessRuleProtection($true,$false)
    $inheritance = if ($Directory) { [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit' } else { [Security.AccessControl.InheritanceFlags]::None }
    foreach ($sid in $trusted) {
        $identity = New-Object Security.Principal.SecurityIdentifier($sid)
        [void]$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($identity,[Security.AccessControl.FileSystemRights]::FullControl,$inheritance,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)))
    }
    $readers = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-545')
    [void]$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($readers,[Security.AccessControl.FileSystemRights]::ReadAndExecute,$inheritance,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)))
    if ($Directory) { [IO.Directory]::SetAccessControl($Path,$acl) } else { [IO.File]::SetAccessControl($Path,$acl) }
    Assert-ProtectedItem $Path
}

try {
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell 5.1.' }
    $root = [IO.Path]::GetFullPath($TargetRoot).TrimEnd('\')
    $parent = [IO.Path]::GetDirectoryName($root)
    if ($IsolatedTest) {
        $match = [regex]::Match([IO.Path]::GetFileName($parent),'^LeafIT-BrandAssets-Test-(?<identifier>[0-9a-fA-F-]+)$')
        $identifier = [guid]::Empty
        if ([IO.Path]::GetFileName($root) -cne 'Branding' -or [IO.Path]::GetDirectoryName($parent).TrimEnd('\') -ine [IO.Path]::GetTempPath().TrimEnd('\') -or -not $match.Success -or -not [guid]::TryParse($match.Groups['identifier'].Value,[ref]$identifier)) { throw 'Isolated tests require a unique current-temp fixture.' }
    } elseif ($root -ine 'C:\ProgramData\LeafIT\Branding') { throw 'Production operations are restricted to the reviewed owned directory.' }
    elseif ($Mode -ne 'Detect' -and -not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Production writes require elevated system/admin context.' }
    if (-not $IsolatedTest) { Assert-ProtectedItem $parent }
    Assert-ProtectedItem $root
    $receipt = Join-Path $root 'LeafIT.BrandAssets.json'
    foreach ($name in @('LeafIT.BrandAssets.json') + @($files.Keys)) {
        $path = Join-Path $root $name
        Assert-ProtectedItem $path
        if (Test-Path -LiteralPath $path -PathType Container) { throw 'An owned file path is occupied by a directory.' }
    }
    $owned = $false
    $legacy = $false
    if (Test-Path -LiteralPath $receipt -PathType Leaf) {
        $installed = Get-Content -LiteralPath $receipt -Raw | ConvertFrom-Json
        if ($installed.package -cne 'LeafIT.Windows.BrandAssets') { throw 'The existing receipt belongs to another package.' }
        if ($installed.version -ceq '1.0.0') {
            $desktop = Join-Path $root 'wallpaper.png'
            if ($installed.sha256 -ine $files['wallpaper.png'] -or -not (Test-Path -LiteralPath $desktop -PathType Leaf) -or (Get-FileHash -LiteralPath $desktop -Algorithm SHA256).Hash -ine $files['wallpaper.png']) { throw 'The legacy receipt/artwork must match the exact reviewed v1.0.0 baseline.' }
            if (Test-Path -LiteralPath (Join-Path $root 'lock-screen.png')) { throw 'An existing lock-screen file is not owned by the v1.0.0 package.' }
            $legacy = $true
        } elseif ($installed.version -ceq $version) {
            if (@($installed.files.PSObject.Properties).Count -ne $files.Count) { throw 'The two-image receipt has unexpected file ownership.' }
            foreach ($name in $files.Keys) { if ($installed.files.$name -ine $files[$name]) { throw 'The receipt differs from reviewed two-image checksums.' } }
            $owned = $true
        } else { throw 'Unknown receipt version; no migration or downgrade is implied.' }
    } else {
        foreach ($name in $files.Keys) { if (Test-Path -LiteralPath (Join-Path $root $name)) { throw 'Existing artwork without an owned receipt will not be adopted.' } }
    }
    $matching = $owned
    foreach ($name in $files.Keys) {
        $path = Join-Path $root $name
        if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $files[$name]) { $matching = $false }
    }
    if ($Mode -eq 'Detect') {
        if (-not $matching) { exit 1 }
        Write-Output ('LeafIT.Windows.BrandAssets ' + $version)
        exit 0
    }
    if ($Mode -eq 'Uninstall') {
        if ($legacy) { throw 'Use the v1.0.0 package to remove its legacy receipt; this version will not remove it.' }
        if ($owned) {
            foreach ($name in $files.Keys) {
                $path = Join-Path $root $name
                if ((Test-Path -LiteralPath $path) -and (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $files[$name]) { throw 'Changed artwork prevents removal; no owned file was deleted.' }
            }
            foreach ($name in $files.Keys) { $path = Join-Path $root $name; if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force } }
            Remove-Item -LiteralPath $receipt -Force
            if (@(Get-ChildItem -LiteralPath $root -Force).Count -eq 0) { Remove-Item -LiteralPath $root -Force }
        }
        Write-Output $(if ($owned) { 'Removed' } else { 'NoChange' })
        exit 0
    }
    Assert-SafePath $SourceDirectory
    foreach ($name in $files.Keys) {
        $source = Join-Path $SourceDirectory $name
        Assert-SafePath $source
        if (-not (Test-Path -LiteralPath $source -PathType Leaf) -or (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ine $files[$name]) { throw 'Source artwork is missing or differs from its pinned checksum.' }
    }
    if ($matching) { Write-Output 'NoChange'; exit 0 }
    if (-not (Test-Path -LiteralPath $parent)) { [void][IO.Directory]::CreateDirectory($parent); if (-not $IsolatedTest) { Set-ProtectedItem $parent $true } }
    if (-not (Test-Path -LiteralPath $root)) { [void][IO.Directory]::CreateDirectory($root); Set-ProtectedItem $root $true }
    $marker = [ordered]@{ package = 'LeafIT.Windows.BrandAssets'; version = $version; files = $files }
    [IO.File]::WriteAllText($receipt,($marker | ConvertTo-Json -Depth 4),(New-Object Text.UTF8Encoding($false)))
    Set-ProtectedItem $receipt $false
    foreach ($name in $files.Keys) {
        $path = Join-Path $root $name
        if (-not (Test-Path -LiteralPath $path) -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $files[$name]) { Copy-Item -LiteralPath (Join-Path $SourceDirectory $name) -Destination $path -Force }
        Set-ProtectedItem $path $false
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $files[$name]) { throw 'Installed artwork verification failed; the owned receipt permits a verified repair.' }
    }
    Write-Output $(if ($legacy) { 'Upgraded' } else { 'Installed' })
    exit 0
} catch {
    if ($Mode -ne 'Detect') { [Console]::Error.WriteLine($_.Exception.Message) }
    exit 1
}