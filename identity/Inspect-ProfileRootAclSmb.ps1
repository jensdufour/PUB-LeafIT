#requires -Version 5.1
[CmdletBinding(PositionalBinding = $false)]
param([switch]$CheckOnly)

function Get-LeafSmbNativeAclSource {
    return @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;
public static class LeafSmbReadControl {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint sharing, IntPtr attributes, uint disposition, uint flags, IntPtr template);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityInfo(SafeFileHandle handle, uint objectType, uint securityInformation, out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
    public static DirectorySecurity Read(string path) {
        const uint ReadControl = 0x00020000;
        const uint ShareReadWriteDelete = 7;
        const uint OpenExisting = 3;
        const uint DirectoryHandle = 0x02000000;
        using (SafeFileHandle handle = CreateFileW(path, ReadControl, ShareReadWriteDelete, IntPtr.Zero, OpenExisting, DirectoryHandle, IntPtr.Zero)) {
            if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            IntPtr owner, group, dacl, sacl;
            IntPtr descriptor = IntPtr.Zero;
            byte[] binary = null;
            try {
                uint status = GetSecurityInfo(handle, 1, 7, out owner, out group, out dacl, out sacl, out descriptor);
                if (status != 0) throw new Win32Exception((int)status);
                uint length = GetSecurityDescriptorLength(descriptor);
                if (length == 0 || length > 65536) throw new InvalidOperationException("BoundedDescriptorRequired");
                binary = new byte[length];
                Marshal.Copy(descriptor, binary, 0, (int)length);
                DirectorySecurity result = new DirectorySecurity();
                result.SetSecurityDescriptorBinaryForm(binary, AccessControlSections.Owner | AccessControlSections.Group | AccessControlSections.Access);
                return result;
            } finally {
                if (binary != null) Array.Clear(binary, 0, binary.Length);
                if (descriptor != IntPtr.Zero) LocalFree(descriptor);
            }
        }
    }
}
'@
}

function Get-LeafSmbRootAclSource {
    param([string]$ProjectionSource, [switch]$NativeReadControl)
    $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($ProjectionSource, [ref]$tokens, [ref]$errors)
    $projection = @($ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq 'ConvertTo-LeafProfileRootAclProjection' })
    if ($errors.Count -or $projection.Count -ne 1 -or $ast.EndBlock.Statements.Count -ne 1) { throw 'ExactExistingAclProjectionRequired' }
    $source = (@'
param([string]$MetadataBase64)
$ErrorActionPreference = 'Stop'
$ProgressPreference = $VerbosePreference = $DebugPreference = $WarningPreference = $InformationPreference = 'SilentlyContinue'
'@ + "`n" + $ProjectionSource + "`n" + @'
function GetSmbIdentityHash {
    param([string]$Text)
    $hash = [Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text.Trim().ToLowerInvariant())))).Replace('-', '') } finally { $hash.Dispose() }
}
function AssertSmbRootMetadata {
    param($Metadata)
    $fields = @('Nonce', 'ComputerSha256', 'DomainSha256', 'AdministratorSidSha256', 'AdminGroupSidSha256', 'PilotSidSha256', 'DomainSid', 'AccountName', 'ShareName', 'PrivateIp')
    if ($Metadata -isnot [pscustomobject] -or @($Metadata.PSObject.Properties).Count -ne $fields.Count -or @($Metadata.PSObject.Properties | Where-Object { $_.Name -cnotin $fields -or $_.Value -isnot [string] }).Count) { throw 'Rejected' }
    foreach ($field in @('ComputerSha256', 'DomainSha256', 'AdministratorSidSha256', 'AdminGroupSidSha256', 'PilotSidSha256')) { if ($Metadata.$field -cnotmatch '^[A-F0-9]{64}$') { throw 'Rejected' } }
    $address = $null
    if ($Metadata.Nonce -cnotmatch '^[a-f0-9]{32}$' -or $Metadata.DomainSid -cnotmatch '^S-1-5-21-\d+-\d+-\d+$' -or $Metadata.AccountName -cnotmatch '^[a-z0-9]{3,24}$' -or $Metadata.ShareName -cne 'profiles' -or -not [Net.IPAddress]::TryParse($Metadata.PrivateIp, [ref]$address) -or $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $Metadata.PrivateIp -cnotmatch '^(10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.)') { throw 'Rejected' }
}
$result = [ordered]@{ schemaVersion = 1; Status = 'Stopped'; Nonce = $null; Reason = 'InvalidMetadata'; ExactMemberDomainVerified = $false; ExactAdministratorVerified = $false; AdminGroupInTokenVerified = $false; PrivateDnsVerified = $false; PrivateSmbVerified = $false; RootAclRequests = 0; RootAcl = $null; RootAclErrorCode = -1; PasswordReceivedByScript = $false; FileContentsRead = $false; ProfileEnumeration = $false; AclWrites = 0; ConfigurationWrites = 0 }
$identity = $client = $null
try {
    if (-not $MetadataBase64 -or $MetadataBase64.Length -gt 8192) { throw 'Rejected' }
    $metadata = [Text.UTF8Encoding]::new($false, $true).GetString([Convert]::FromBase64String($MetadataBase64)) | ConvertFrom-Json
    AssertSmbRootMetadata $metadata
    $result.Nonce = $metadata.Nonce; $result.Reason = 'ExactMemberDomainMismatch'
    $system = Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 5
    if (-not $system.PartOfDomain -or $system.DomainRole -notin @(1, 3) -or (GetSmbIdentityHash $system.Name) -cne $metadata.ComputerSha256 -or (GetSmbIdentityHash $system.Domain) -cne $metadata.DomainSha256) { throw 'Rejected' }
    $result.ExactMemberDomainVerified = $true; $result.Reason = 'ExactAdministratorMismatch'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $identity.IsAuthenticated -or $identity.IsSystem -or $null -eq $identity.User -or (GetSmbIdentityHash $identity.User.Value) -cne $metadata.AdministratorSidSha256) { throw 'Rejected' }
    $result.ExactAdministratorVerified = $true; $result.Reason = 'AdministratorGroupMissingFromLogonToken'
    if (@($identity.Groups | Where-Object { (GetSmbIdentityHash $_.Value) -ceq $metadata.AdminGroupSidSha256 }).Count -ne 1) { throw 'Rejected' }
    $result.AdminGroupInTokenVerified = $true; $result.Reason = 'PrivateDnsMismatch'
    $hostName = $metadata.AccountName + '.file.core.windows.net'
    $addresses = @([Net.Dns]::GetHostAddresses($hostName))
    if ($addresses.Count -ne 1 -or $addresses[0].ToString() -cne $metadata.PrivateIp) { throw 'Rejected' }
    $result.PrivateDnsVerified = $true; $result.Reason = 'PrivateSmbUnavailable'
    $client = [Net.Sockets.TcpClient]::new(); $pending = $client.BeginConnect($metadata.PrivateIp, 445, $null, $null)
    try { if (-not $pending.AsyncWaitHandle.WaitOne(5000)) { throw 'Rejected' }; $client.EndConnect($pending) } finally { $pending.AsyncWaitHandle.Close(); $client.Dispose(); $client = $null }
    $result.PrivateSmbVerified = $true; $result.Reason = 'RootAclReadFailed'
    $shareRoot = '\\' + $hostName + '\' + $metadata.ShareName
    $result.RootAclRequests = 1
    $acl = Get-Acl -LiteralPath $shareRoot -ErrorAction Stop
    $sddl = $acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group -bor [Security.AccessControl.AccessControlSections]::Access)
    $result.Reason = 'RootAclProjectionFailed'
    $result.RootAcl = ConvertTo-LeafProfileRootAclProjection $sddl $metadata.DomainSid $metadata.PilotSidSha256
    $result.Status = 'Inspected'; $result.Reason = $null
} catch {
    $result.Status = 'Stopped'; $result.RootAcl = $null
    if ($result.Reason -ceq 'RootAclReadFailed') {
        $exception = $_.Exception
        for ($depth = 0; $exception -and $depth -lt 6; $depth++) {
            if ($exception -is [ComponentModel.Win32Exception] -and $exception.NativeErrorCode -gt 0 -and $exception.NativeErrorCode -le 65535) { $result.RootAclErrorCode = [int]$exception.NativeErrorCode; break }
            $code = [long]$exception.HResult -band 4294967295L
            if (($code -band 4294901760L) -eq 2147942400L -and ($code -band 65535L) -gt 0) { $result.RootAclErrorCode = [int]($code -band 65535L); break }
            $exception = $exception.InnerException
        }
        $exception = $code = $null
    }
}
finally {
    if ($client) { $client.Dispose() }; if ($identity) { $identity.Dispose() }
    $metadata = $MetadataBase64 = $system = $identity = $client = $pending = $addresses = $hostName = $shareRoot = $acl = $sddl = $null
    $Error.Clear()
}
'LEAFIT_PROFILE_SMB_ROOT_ACL=' + (ConvertTo-Json -InputObject $result -Depth 9 -Compress)
'@)
    if ($NativeReadControl) {
        $native = Get-LeafSmbNativeAclSource
        $helper = "function GetSmbNativeRootAcl {`nparam([string]`$Path)`nif (-not ('LeafSmbReadControl' -as [type])) { Add-Type -TypeDefinition @'`n" + $native + "`n'@ -ErrorAction Stop }`n[LeafSmbReadControl]::Read(`$Path)`n}`n"
        $source = $source.Replace('function GetSmbIdentityHash {', ($helper + 'function GetSmbIdentityHash {')).Replace('Get-Acl -LiteralPath $shareRoot -ErrorAction Stop', 'GetSmbNativeRootAcl -Path $shareRoot')
    }
    return $source
}

if ($CheckOnly) {
    $root = Split-Path $PSScriptRoot -Parent
    $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'nme/Test-ProfileRootAcl.ps1'), [ref]$tokens, [ref]$errors)
    $getter = @($ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq 'Get-LeafProfileRootAclWorkerSource' })
    if ($errors.Count -or $getter.Count -ne 1) { throw 'ExistingProjectionGetterRequired' }; . ([scriptblock]::Create($getter[0].Extent.Text))
    $ast = [Management.Automation.Language.Parser]::ParseInput((Get-LeafProfileRootAclWorkerSource), [ref]$tokens, [ref]$errors)
    $projection = @($ast.FindAll({ param($entry) $entry -is [Management.Automation.Language.FunctionDefinitionAst] -and $entry.Name -ceq 'ConvertTo-LeafProfileRootAclProjection' }, $false))
    $source = Get-LeafSmbRootAclSource $projection[0].Extent.Text
    $ast = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$errors)
    $reads = @($ast.FindAll({ param($entry) $entry -is [Management.Automation.Language.CommandAst] -and $entry.GetCommandName() -ceq 'Get-Acl' }, $true))
    $parameters = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
    if ($errors.Count -or $reads.Count -ne 1 -or $reads[0].Extent.Text -cne 'Get-Acl -LiteralPath $shareRoot -ErrorAction Stop' -or $parameters.Count -ne 1 -or $parameters[0] -cne 'MetadataBase64' -or $source -match 'Set-Acl|takeown|Get-ChildItem|Get-Content|Get-AzStorageAccountKey|SharedKey |net use|cmdkey|Start-Sleep|ConvertTo-SecureString') { throw 'ReadOnlyPasswordFreeSmbGuestRequired' }
    $validator = @($ast.FindAll({ param($entry) $entry -is [Management.Automation.Language.FunctionDefinitionAst] -and $entry.Name -ceq 'AssertSmbRootMetadata' }, $false))[0].Body.GetScriptBlock()
    $metadata = [pscustomobject]@{ Nonce = 'a' * 32; ComputerSha256 = 'A' * 64; DomainSha256 = 'B' * 64; AdministratorSidSha256 = 'C' * 64; AdminGroupSidSha256 = 'D' * 64; PilotSidSha256 = 'E' * 64; DomainSid = 'S-1-5-21-1-2-3'; AccountName = 'stfixture'; ShareName = 'profiles'; PrivateIp = '10.0.0.4' }
    & $validator $metadata
    $checks = 2
    foreach ($case in @('Nonce', 'Administrator', 'Group', 'PublicIp', 'Share', 'PasswordField')) {
        $fixture = ($metadata | ConvertTo-Json -Compress) | ConvertFrom-Json
        switch ($case) { Nonce { $fixture.Nonce = 'invalid' }; Administrator { $fixture.AdministratorSidSha256 = 'invalid' }; Group { $fixture.AdminGroupSidSha256 = 'invalid' }; PublicIp { $fixture.PrivateIp = '203.0.113.1' }; Share { $fixture.ShareName = 'other' }; PasswordField { $fixture | Add-Member -NotePropertyName Password -NotePropertyValue 'NON_CREDENTIAL_PLACEHOLDER' } }
        $rejected = $false; try { & $validator $fixture } catch { $rejected = $true }; if (-not $rejected) { throw 'InvalidSmbReadMetadataAccepted' }; $checks++
    }
    $nativeSource = Get-LeafSmbNativeAclSource
    if ($nativeSource -match 'SetSecurityInfo|AdjustTokenPrivileges|WriteFile|ReadFile|CreateDirectory|DeleteFile|WRITE_DAC|WRITE_OWNER' -or -not $nativeSource.Contains('const uint ReadControl = 0x00020000;') -or -not $nativeSource.Contains('const uint OpenExisting = 3;')) { throw 'NativeReadControlOnlyRequired' }
    if (-not ('LeafSmbReadControl' -as [type])) { Add-Type -TypeDefinition $nativeSource -ErrorAction Stop }
    $fixturePath = Join-Path ([IO.Path]::GetTempPath()) ('leafit-acl-' + [guid]::NewGuid().ToString('N'))
    $created = $false
    try {
        $null = [IO.Directory]::CreateDirectory($fixturePath); $created = $true
        $nativeAcl = [LeafSmbReadControl]::Read($fixturePath)
        $expectedAcl = Get-Acl -LiteralPath $fixturePath -ErrorAction Stop
        $sections = [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group -bor [Security.AccessControl.AccessControlSections]::Access
        if ($nativeAcl.GetSecurityDescriptorSddlForm($sections) -cne $expectedAcl.GetSecurityDescriptorSddlForm($sections)) { throw 'LocalReadControlDescriptorMismatch' }
        $nativeChecks = 1
    } finally { if ($created) { [IO.Directory]::Delete($fixturePath) } }
    $code = -1
    try { $null = [LeafSmbReadControl]::Read($fixturePath) } catch { $exception = $_.Exception; while ($exception) { if ($exception -is [ComponentModel.Win32Exception]) { $code = $exception.NativeErrorCode; break }; $exception = $exception.InnerException } }
    if ($code -notin @(2, 3)) { throw 'NativeReadControlErrorCodeLost' }; $nativeChecks++
    $nativeGuest = Get-LeafSmbRootAclSource $projection[0].Extent.Text -NativeReadControl
    $null = [Management.Automation.Language.Parser]::ParseInput($nativeGuest, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw 'NativeReadControlGuestSyntaxRejected' }; $nativeChecks++
    [pscustomobject]@{ Status = 'OfflineChecksPassed'; ChecksPassed = $checks; NativeReadControlChecks = $nativeChecks; ComposedSourceParsed = $true; PasswordParameterAllowed = $false; RootAclRequestLimit = 1; DirectoryOrCloudAccess = $false; AclWrites = 0 }
} else { [pscustomobject]@{ Status = 'ContractOnly'; RootAclRequestLimit = 1; PasswordParameterAllowed = $false; AclWrites = 0 } }