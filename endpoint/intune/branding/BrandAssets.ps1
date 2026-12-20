#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Install', 'Detect', 'Uninstall')][string]$Mode = 'Detect',
    [string]$SourcePath,
    [string]$TargetRoot = 'C:\ProgramData\LeafIT\Branding',
    [switch]$IsolatedTest
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($SourcePath)) { $SourcePath = Join-Path (Split-Path $MyInvocation.MyCommand.Path -Parent) 'wallpaper.png' }
$version = '1.0.0'
$expectedHash = '4f8227bb63865e8bfc16723c6ac63dc24b8251e18fa05228eeef19aee0140ea1'
$currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$trusted = @('S-1-5-18', 'S-1-5-32-544')
if ($IsolatedTest) { $trusted += $currentSid }
$writeRights = [Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership

function Assert-SafePath {
    param([string]$Path)
    $cursor = [IO.Path]::GetFullPath($Path)
    while ($cursor) {
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse points are not supported in package paths.' }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
}

function Assert-ProtectedItem {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    Assert-SafePath $Path
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin $trusted) { throw 'An existing package path has an untrusted owner.' }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and ($rule.FileSystemRights -band $writeRights) -ne 0 -and $rule.IdentityReference.Value -notin $trusted) {
            throw 'An existing package path allows untrusted writes.'
        }
    }
}

function Set-ProtectedItem {
    param([string]$Path, [bool]$Directory)
    $acl = if ($Directory) { New-Object Security.AccessControl.DirectorySecurity } else { New-Object Security.AccessControl.FileSecurity }
    $acl.SetAccessRuleProtection($true, $false)
    $inheritance = if ($Directory) { [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit' } else { [Security.AccessControl.InheritanceFlags]::None }
    foreach ($sid in $trusted) {
        $identity = New-Object Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($identity, [Security.AccessControl.FileSystemRights]::FullControl, $inheritance, [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)
        [void]$acl.AddAccessRule($rule)
    }
    $readers = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-545')
    [void]$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($readers, [Security.AccessControl.FileSystemRights]::ReadAndExecute, $inheritance, [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)))
    if ($Directory) { [IO.Directory]::SetAccessControl($Path, $acl) } else { [IO.File]::SetAccessControl($Path, $acl) }
    Assert-ProtectedItem $Path
}

try {
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) { throw 'Run this package using 64-bit Windows PowerShell 5.1, not pwsh or 32-bit PowerShell.' }
    $root = [IO.Path]::GetFullPath($TargetRoot).TrimEnd('\')
    $parent = [IO.Path]::GetDirectoryName($root)
    if ($IsolatedTest) {
        $temporary = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
        $testName = [IO.Path]::GetFileName($parent)
        $testGuid = [guid]::Empty
        if ([IO.Path]::GetFileName($root) -cne 'Branding' -or [IO.Path]::GetDirectoryName($parent) -ine $temporary -or $testName -notmatch '^LeafIT-BrandAssets-Test-(?<identifier>[0-9a-fA-F-]+)$' -or -not [guid]::TryParse($Matches.identifier, [ref]$testGuid)) {
            throw 'Isolated tests require a unique direct child of the current temporary directory.'
        }
    } elseif ($root -ine 'C:\ProgramData\LeafIT\Branding') {
        throw 'Production operations are restricted to the reviewed owned directory.'
    } elseif ($Mode -ne 'Detect' -and -not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Production installation and removal require an elevated system/admin context.'
    }
    Assert-SafePath $root
    if (-not $IsolatedTest) { Assert-ProtectedItem $parent }
    Assert-ProtectedItem $root
    $image = Join-Path $root 'wallpaper.png'
    $receipt = Join-Path $root 'LeafIT.BrandAssets.json'
    foreach ($path in @($image, $receipt)) {
        Assert-ProtectedItem $path
        if (Test-Path -LiteralPath $path -PathType Container) { throw 'An owned file path is occupied by a directory.' }
    }
    $owned = $false
    if (Test-Path -LiteralPath $receipt -PathType Leaf) {
        $installed = Get-Content -LiteralPath $receipt -Raw | ConvertFrom-Json
        if ($installed.package -cne 'LeafIT.Windows.BrandAssets' -or $installed.version -cne $version -or $installed.sha256 -ine $expectedHash) { throw 'The installed receipt is not owned by this reviewed package version.' }
        $owned = $true
    } elseif (Test-Path -LiteralPath $image) {
        throw 'An existing image without the owned receipt will not be adopted or overwritten.'
    }
    $matching = $owned -and (Test-Path -LiteralPath $image -PathType Leaf) -and (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash -ieq $expectedHash
    if ($Mode -eq 'Detect') {
        if (-not $matching) { exit 1 }
        Write-Output ('LeafIT.Windows.BrandAssets ' + $version)
        exit 0
    }
    if ($Mode -eq 'Uninstall') {
        if ($owned) {
            if (Test-Path -LiteralPath $image) {
                if (-not $matching) { throw 'The installed image changed; removal requires a separate review.' }
                Remove-Item -LiteralPath $image -Force
            }
            Remove-Item -LiteralPath $receipt -Force
        }
        if ($owned -and (Test-Path -LiteralPath $root) -and @(Get-ChildItem -LiteralPath $root -Force).Count -eq 0) { Remove-Item -LiteralPath $root -Force }
        Write-Output $(if ($owned) { 'Removed' } else { 'NoChange' })
        exit 0
    }
    Assert-SafePath $SourcePath
    if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf) -or (Get-FileHash -LiteralPath $SourcePath -Algorithm SHA256).Hash -ine $expectedHash) { throw 'Source artwork is missing or its pinned checksum does not match.' }
    if ($matching) {
        Write-Output 'NoChange'
        exit 0
    }
    if (-not (Test-Path -LiteralPath $parent)) {
        [void][IO.Directory]::CreateDirectory($parent)
        if (-not $IsolatedTest) { Set-ProtectedItem $parent $true }
    }
    if (-not (Test-Path -LiteralPath $root)) {
        [void][IO.Directory]::CreateDirectory($root)
        Set-ProtectedItem $root $true
    }
    Copy-Item -LiteralPath $SourcePath -Destination $image -Force
    Set-ProtectedItem $image $false
    if ((Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash -ine $expectedHash) { throw 'Installed artwork checksum verification failed.' }
    $marker = [ordered]@{ package = 'LeafIT.Windows.BrandAssets'; version = $version; sha256 = $expectedHash }
    [IO.File]::WriteAllText($receipt, ($marker | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
    Set-ProtectedItem $receipt $false
    Write-Output 'Installed'
    exit 0
} catch {
    if ($Mode -ne 'Detect') { [Console]::Error.WriteLine($_.Exception.Message) }
    exit 1
}