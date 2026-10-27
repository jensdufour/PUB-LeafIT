#requires -Version 7.6
[CmdletBinding(PositionalBinding = $false)]
param([switch]$CheckOnly, [switch]$Apply, [switch]$OperatorApproved, [string]$PreviewSha256, [switch]$Verify)
$ErrorActionPreference = $WarningPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $InformationPreference = 'SilentlyContinue'
$root = Split-Path $PSScriptRoot -Parent
$runtime = @{ Updates = 0; Proven = $false; Check = 0 }; $lock = $null
$handles = [Collections.Generic.List[IO.FileStream]]::new(); $frozen = [ordered]@{}
$basePorts = @('53', '88', '135', '389', '445', '464', '636', '3268', '3269', '49152-65535')
function Assert-LeafAdwsPath([string]$Relative) {
    for ($cursor = [IO.Path]::GetFullPath((Join-Path $root $Relative)); $cursor; $cursor = [IO.Path]::GetDirectoryName($cursor)) {
        if (([IO.File]::Exists($cursor) -or [IO.Directory]::Exists($cursor)) -and ((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'UnsafePath' }
    }
}
function Open-LeafAdwsFrozen([string]$Relative) {
    Assert-LeafAdwsPath $Relative; $stream = [IO.File]::Open((Join-Path $root $Relative), 'Open', 'Read', 'Read'); $handles.Add($stream)
    if ($stream.Length -le 0 -or $stream.Length -gt 8MB) { throw 'InputRejected' }
    $frozen[$Relative] = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)); $stream.Position = 0
}
function Assert-LeafAdwsFrozen {
    foreach ($relative in $frozen.Keys) { Assert-LeafAdwsPath $relative; if ((Get-LeafProfileFileHash (Join-Path $root $relative)) -cne $frozen[$relative]) { throw 'FrozenInputChanged' } }
}
function Assert-LeafAdwsFields($Value, $Expected) {
    if ($Value -isnot [Collections.IDictionary]) { throw 'InputRejected' }
    foreach ($entry in $Expected.GetEnumerator()) { if (-not (Test-LeafProfileEqual $Value[$entry.Key] $entry.Value)) { throw 'BindingRejected' } }
}
function Get-LeafAdwsDesiredPorts([string]$Text) {
    $desired = $basePorts[0..8] + @('9389', $basePorts[9]); $literal = ($desired | ForEach-Object { "'$_'" }) -join ', '
    $definitions = [regex]::Matches($Text, "(?m)^\s*\{ name: 'AllowWorkloadDomainTcp', priority: 120, protocol: 'Tcp', ports: \[(?<ports>[^\r\n]+)\] \}\s*$")
    if ($definitions.Count -ne 1 -or $definitions[0].Groups['ports'].Value -cne $literal -or [regex]::Matches($Text, "name:\s*'AllowWorkloadDomainTcp'").Count -ne 1) { throw 'PublicDefinitionRejected' }; return ,$desired
}
function Read-LeafAdwsSelectors([string]$Text) {
    $settings = @{}; $keys = @('TARGET_DC1_PRIVATE_IP', 'TARGET_DC2_PRIVATE_IP', 'TARGET_NME_WORKLOAD_SUBNET_PREFIX')
    foreach ($line in $Text -split '\r?\n') {
        $entry = [regex]::Match($line, '^\s*(?<key>TARGET_[A-Z0-9_]+)\s*=\s*(?<value>.*)$'); $key = $entry.Groups['key'].Value
        if (-not $entry.Success -or $key -cnotin $keys) { continue }; $value = $entry.Groups['value'].Value.Trim()
        if ($value -match '^(["''])(?<value>[0-9./]+)\1$') { $value = $Matches.value } elseif ($value -cnotmatch '^[0-9./]+$') { throw 'InputRejected' }
        if ($settings.ContainsKey($key)) { throw 'InputRejected' }; $settings[$key] = $value
    }
    if ($settings.Count -ne 3) { throw 'InputRejected' }
    foreach ($key in $keys[0..1]) { $address = [Net.IPAddress]::Parse($settings[$key]); if ($address.AddressFamily -ne 'InterNetwork' -or $address.ToString() -cne $settings[$key] -or -not (@('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16') | Where-Object { [Net.IPNetwork]::Parse($_).Contains($address) })) { throw 'InputRejected' } }
    $network = [Net.IPNetwork]::Parse($settings[$keys[2]]); if ($network.ToString() -cne $settings[$keys[2]] -or $network.BaseAddress.AddressFamily -ne 'InterNetwork' -or $network.PrefixLength -lt 8 -or $settings[$keys[0]] -ceq $settings[$keys[1]]) { throw 'InputRejected' }; return $settings
}
function Assert-LeafAdwsRule($Rule, $Binding, $Ports) {
    Assert-LeafAdwsFields $Rule @{ id = $Binding.ruleId; name = 'AllowWorkloadDomainTcp'; sourceAddressPrefix = $Binding.sourceCidr; destinationAddressPrefixes = $Binding.destinations; sourcePortRange = '*'; direction = 'Inbound'; access = 'Allow'; protocol = 'Tcp'; priority = $Binding.rulePriority }
    foreach ($field in @('destinationPortRange', 'destinationAddressPrefix')) { if (-not [string]::IsNullOrEmpty([string]$Rule[$field])) { throw 'RuleScopeRejected' } }
    foreach ($field in @('sourceAddressPrefixes', 'sourcePortRanges', 'sourceApplicationSecurityGroups', 'destinationApplicationSecurityGroups')) { if (@($Rule[$field] | Where-Object { $null -ne $_ }).Count) { throw 'RuleScopeRejected' } }
    if ($Rule.destinationPortRanges -isnot [array] -or -not (Test-LeafProfileEqual @($Rule.destinationPortRanges | Sort-Object -CaseSensitive) @($Ports | Sort-Object -CaseSensitive))) { throw 'RulePortsRejected' }
}
function Get-LeafAdwsSecurityView($Group) {
    if ($Group.securityRules -isnot [array]) { throw 'IncompleteRules' }; $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $rules = @(foreach ($rule in $Group.securityRules) {
        if ($rule -isnot [Collections.IDictionary] -or $rule.id -cne ($Group.id + '/securityRules/' + $rule.name) -or -not $seen.Add([string]$rule.id)) { throw 'IncompleteRules' }
        $copy = Copy-LeafProfileValue $rule; $copy.Remove('etag'); foreach ($field in @('sourcePortRanges', 'destinationPortRanges')) { if ($copy[$field] -is [array]) { $copy[$field] = @($copy[$field] | Sort-Object -CaseSensitive) } }; $copy
    }); return @{ id = $Group.id; location = $Group.location; tags = $Group.tags; securityRules = @($rules | Sort-Object -Property id -CaseSensitive) }
}
function Assert-LeafAdwsDenials($Group) {
    foreach ($name in @('DenyOtherInbound', 'DenyInteractiveManagement')) {
        $denialRules = @($Group.securityRules | Where-Object { $_.name -ceq $name }); if ($denialRules.Count -ne 1) { throw 'DenialPolicyRejected' }; $rule = $denialRules[0]
        Assert-LeafAdwsFields $rule @{ id = $Group.id + '/securityRules/' + $name; sourceAddressPrefix = '*'; sourcePortRange = '*'; destinationAddressPrefix = '*'; direction = 'Inbound'; access = 'Deny' }
        foreach ($field in @('sourceAddressPrefixes', 'destinationAddressPrefixes', 'sourcePortRanges', 'sourceApplicationSecurityGroups', 'destinationApplicationSecurityGroups')) { if (@($rule[$field] | Where-Object { $null -ne $_ }).Count) { throw 'DenialPolicyRejected' } }
        if ($name -ceq 'DenyOtherInbound') { Assert-LeafAdwsFields $rule @{ protocol = '*'; destinationPortRange = '*' }; if ($rule.priority -notin @(200, 1004) -or @($rule.destinationPortRanges | Where-Object { $null -ne $_ }).Count) { throw 'DenialPolicyRejected' } }
        elseif ($rule.priority -notin @(100, 105, 1000) -or $rule.protocol -cne 'Tcp' -or $rule.destinationPortRange -or -not (Test-LeafProfileEqual @($rule.destinationPortRanges | Sort-Object) @('3389', '5985', '5986'))) { throw 'DenialPolicyRejected' }
    }
    $catchAll = @($Group.securityRules | Where-Object { $_.name -ceq 'DenyOtherInbound' })[0]
    $management = @($Group.securityRules | Where-Object { $_.name -ceq 'DenyInteractiveManagement' })[0]
    if (($catchAll.priority -eq 1004) -ne ($management.priority -eq 1000)) { throw 'DenialPolicyRejected' }
}
function Assert-LeafAdwsModel($Plan, $Model, [bool]$Desired) {
    Assert-LeafAdwsRule $Plan.originalRule $Plan.binding $basePorts; Assert-LeafAdwsDenials $Plan.baselineNsg
    $catchAll = @($Plan.baselineNsg.securityRules | Where-Object { $_.name -ceq 'DenyOtherInbound' })[0]
    if ($Plan.binding.rulePriority -ne $(if ($catchAll.priority -eq 1004) { 1002 } else { 120 })) { throw 'DenialPolicyRejected' }
    Assert-LeafAdwsRule $Model.rule $Plan.binding $(if ($Desired) { $Plan.desiredPorts } else { $basePorts })
    $expected = Copy-LeafProfileValue $Plan.baselineNsg; $selected = @($expected.securityRules | Where-Object { $_.id -ceq $Plan.binding.ruleId })
    if ($selected.Count -ne 1 -or -not (Test-LeafProfileEqual (Get-LeafAdwsSecurityView @{ id = $expected.id; securityRules = @($Plan.originalRule) }).securityRules (Get-LeafAdwsSecurityView @{ id = $expected.id; securityRules = $selected }).securityRules)) { throw 'OriginalRuleRejected' }
    if ($Desired) { $selected[0].destinationPortRanges = $Plan.desiredPorts }
    $nativeRule = @($Model.nsg.securityRules | Where-Object { $_.id -ceq $Plan.binding.ruleId })
    if ($nativeRule.Count -ne 1 -or -not (Test-LeafProfileEqual (Get-LeafAdwsSecurityView @{ id = $Model.nsg.id; securityRules = @($Model.rule) }).securityRules (Get-LeafAdwsSecurityView @{ id = $Model.nsg.id; securityRules = $nativeRule }).securityRules) -or -not (Test-LeafProfileEqual (Get-LeafAdwsSecurityView $expected) (Get-LeafAdwsSecurityView $Model.nsg)) -or -not (Test-LeafProfileEqual $Plan.networkBaseline $Model.network)) { throw 'SecurityPreservationRejected' }
}
function Get-LeafAdwsUpdateArguments($Plan) { return ,(@('network', 'nsg', 'rule', 'update', '--resource-group', $Plan.binding.nsgId.Split('/')[4], '--nsg-name', $Plan.binding.nsgId.Split('/')[-1], '--name', 'AllowWorkloadDomainTcp', '--destination-port-ranges') + $Plan.desiredPorts + @('--subscription', $Plan.binding.target.subscriptionId)) }
function Read-LeafAdwsNative($Binding) {
    $account = Invoke-LeafProfileAzRead @('account', 'show'); Assert-LeafAdwsFields $account @{ id = $Binding.target.subscriptionId; tenantId = $Binding.target.tenantId }
    $common = @('--subscription', $Binding.target.subscriptionId); $dc = Invoke-LeafProfileAzRead (@('network', 'vnet', 'subnet', 'show', '--ids', $Binding.dcSubnetId) + $common); $workload = Invoke-LeafProfileAzRead (@('network', 'vnet', 'subnet', 'show', '--ids', $Binding.subnetId) + $common)
    Assert-LeafAdwsFields $dc @{ id = $Binding.dcSubnetId; name = 'snet-adds' }; Assert-LeafAdwsFields $workload @{ id = $Binding.subnetId; name = 'snet-avd'; addressPrefix = $Binding.sourceCidr }
    if ($dc.networkSecurityGroup.id -cne $Binding.nsgId -or $workload.networkSecurityGroup.id -cne $Binding.workloadNsgId -or $dc.addressPrefixes -or $workload.addressPrefixes) { throw 'NetworkBindingRejected' }
    foreach ($address in $Binding.destinations) { if (-not [Net.IPNetwork]::Parse($dc.addressPrefix).Contains([Net.IPAddress]::Parse($address))) { throw 'NetworkBindingRejected' } }
    $group = Invoke-LeafProfileAzRead (@('network', 'nsg', 'show', '--ids', $Binding.nsgId) + $common); $rule = Invoke-LeafProfileAzRead (@('network', 'nsg', 'rule', 'show', '--resource-group', $Binding.nsgId.Split('/')[4], '--nsg-name', $Binding.nsgId.Split('/')[-1], '--name', 'AllowWorkloadDomainTcp') + $common)
    Assert-LeafAdwsFields $group @{ id = $Binding.nsgId; name = $Binding.nsgId.Split('/')[-1]; type = 'Microsoft.Network/networkSecurityGroups' }
    if ($group.tags -isnot [Collections.IDictionary] -or ($group.tags.Contains('project') -and $group.tags.project -cne 'LeafIT') -or $group.tags['managed-by'] -cne 'bicep' -or @($group.subnets).Count -ne 1 -or $group.subnets[0].id -ine $Binding.dcSubnetId) { throw 'NetworkOwnershipRejected' }; Assert-LeafAdwsDenials $group
    $member = Invoke-LeafProfileAzRead (@('vm', 'show', '--ids', $Binding.helperId, '--query', '{id:id,computerName:osProfile.computerName,nicIds:networkProfile.networkInterfaces[].id}') + $common)
    if ($member.id -cne $Binding.helperId -or $member.nicIds -isnot [array] -or $member.nicIds.Count -ne 1 -or (Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes(([string]$member.computerName).Trim().ToLowerInvariant()))) -cne $Binding.computerSha256 -or $member.nicIds[0] -notmatch ('^/subscriptions/' + [regex]::Escape($Binding.target.subscriptionId) + '/resourceGroups/[A-Za-z0-9_.()-]+/providers/Microsoft.Network/networkInterfaces/[A-Za-z0-9_.-]+$')) { throw 'HelperBindingRejected' }
    $nic = Invoke-LeafProfileAzRead (@('network', 'nic', 'show', '--ids', $member.nicIds[0], '--query', '{id:id,vmId:virtualMachine.id,subnetIds:ipConfigurations[].subnet.id,publicIpIds:ipConfigurations[].publicIPAddress.id,nsgId:networkSecurityGroup.id}') + $common)
    if ($nic.id -cne $member.nicIds[0] -or $nic.vmId -cne $Binding.helperId -or $nic.subnetIds -isnot [array] -or -not $nic.subnetIds.Count -or @($nic.subnetIds | Where-Object { $_ -cne $Binding.subnetId }).Count -or @($nic.publicIpIds | Where-Object { $null -ne $_ }).Count) { throw 'HelperNetworkRejected' }
    return @{ nsg = $group; rule = $rule; network = @{ dc = @{ id = $dc.id; prefix = $dc.addressPrefix; nsgId = $dc.networkSecurityGroup.id }; workload = @{ id = $workload.id; prefix = $workload.addressPrefix; nsgId = $workload.networkSecurityGroup.id }; helper = $nic } }
}
function Invoke-LeafAdwsLifecycle([string]$Mode, $Plan, $State, [string]$Hash, $Io, $Runtime) {
    Assert-LeafAdwsFields $Plan @{ schemaVersion = 1; owner = 'identity.workload-adws'; originalPorts = $basePorts; desiredPorts = $desiredPorts }
    if ($Mode -cnotin @('Apply', 'Verify') -or [string]$Plan.nonce -cnotmatch '^[a-f0-9]{32}$' -or $Hash -cnotmatch '^[A-F0-9]{64}$') { throw 'BindingRejected' }
    if ($State) { Assert-LeafAdwsFields $State @{ schemaVersion = 1; owner = $Plan.owner; nonce = $Plan.nonce; previewSha256 = $Hash; submissionRequests = 1 }; if ($State.phase -cnotin @('SubmissionPending', 'Complete') -or -not (Test-LeafProfileEqual $State.unknownOutcomeMustNotReplay ($State.phase -ceq 'SubmissionPending'))) { throw 'OwnershipRequired' } }
    if ($Mode -ceq 'Apply' -and $State -and $State.phase -ceq 'SubmissionPending') { throw 'PendingMustNotReplay' }; if ($Mode -ceq 'Verify' -and -not $State) { throw 'OwnershipRequired' }
    $null = & $Io.Check $Plan $Hash $Io.Data; $model = & $Io.Read $Plan.binding $Io.Data
    if (-not $State) {
        if (Test-LeafProfileEqual @($model.rule.destinationPortRanges | Sort-Object) @($Plan.desiredPorts | Sort-Object)) { throw 'AlreadyPresentNeedsOwnershipReview' }
        Assert-LeafAdwsModel $Plan $model $false
        $State = @{ schemaVersion = 1; owner = $Plan.owner; nonce = $Plan.nonce; previewSha256 = $Hash; phase = 'SubmissionPending'; submissionRequests = 1; unknownOutcomeMustNotReplay = $true }
        $null = & $Io.Save 'State' $State $Io.Data; $null = & $Io.Check $Plan $Hash $Io.Data
        Assert-LeafAdwsModel $Plan (& $Io.Read $Plan.binding $Io.Data) $false; $null = & $Io.Check $Plan $Hash $Io.Data
        $null = & $Io.Update $Plan $Io.Data $Runtime; $model = & $Io.Read $Plan.binding $Io.Data
    }
    Assert-LeafAdwsModel $Plan $model $true; $null = & $Io.Check $Plan $Hash $Io.Data; $Runtime.Proven = $true
    if ($State.phase -ceq 'Complete') { return 'NoChange' }
    $proof = @{ schemaVersion = 1; owner = $Plan.owner; nonce = $Plan.nonce; previewSha256 = $Hash; ruleId = $Plan.binding.ruleId; otherSecurityRulesPreserved = $true; networkPreserved = $true; security = Get-LeafAdwsSecurityView $model.nsg }
    $State.verificationSha256 = & $Io.Save 'Verification' $proof $Io.Data; $State.phase = 'Complete'; $State.unknownOutcomeMustNotReplay = $false
    $null = & $Io.Save 'State' $State $Io.Data; return $(if ($Runtime.Updates) { 'Complete' } else { 'Verified' })
}
function Test-LeafAdwsOffline {
    $binding = @{ ruleId = '/synthetic/securityRules/AllowWorkloadDomainTcp'; nsgId = '/subscriptions/synthetic/resourceGroups/synthetic/providers/Microsoft.Network/networkSecurityGroups/synthetic'; sourceCidr = '10.99.1.0/24'; destinations = @('10.99.0.4', '10.99.0.5'); target = @{ subscriptionId = 'synthetic' }; rulePriority = 120 }
    $rule = @{ id = $binding.ruleId; name = 'AllowWorkloadDomainTcp'; priority = 120; protocol = 'Tcp'; access = 'Allow'; direction = 'Inbound'; sourceAddressPrefix = $binding.sourceCidr; destinationAddressPrefixes = $binding.destinations; sourcePortRange = '*'; destinationPortRanges = $basePorts; etag = 'original' }
    $denials = @(foreach ($name in @('DenyOtherInbound', 'DenyInteractiveManagement')) { @{ id = '/synthetic/securityRules/' + $name; name = $name; priority = $(if ($name -ceq 'DenyOtherInbound') { 200 } else { 100 }); protocol = $(if ($name -ceq 'DenyOtherInbound') { '*' } else { 'Tcp' }); access = 'Deny'; direction = 'Inbound'; sourceAddressPrefix = '*'; destinationAddressPrefix = '*'; sourcePortRange = '*'; destinationPortRange = $(if ($name -ceq 'DenyOtherInbound') { '*' } else { $null }); destinationPortRanges = $(if ($name -ceq 'DenyOtherInbound') { @() } else { @('3389', '5985', '5986') }); etag = 'original' } })
    $original = @{ rule = $rule; nsg = @{ id = '/synthetic'; location = 'synthetic'; tags = @{ preserve = 'exact' }; securityRules = @($rule) + $denials }; network = @{ preserve = 'exact-helper-network' } }
    $plan = @{ schemaVersion = 1; owner = 'identity.workload-adws'; nonce = ('a' * 32); binding = $binding; originalRule = Copy-LeafProfileValue $rule; baselineNsg = Copy-LeafProfileValue $original.nsg; networkBaseline = $original.network; originalPorts = $basePorts; desiredPorts = $desiredPorts }; $hash = 'A' * 64
    $fixture = @{ model = Copy-LeafProfileValue $original; saved = @{}; fail = $false; drift = $false; writes = 0 }; $testRuntime = @{ Updates = 0; Proven = $false }
    $io = @{ Data = $fixture; Check = { param($Plan, $Hash, $Data) if ($Data.rejectCheck -or $Hash -cne ('A' * 64) -or $Plan.owner -cne 'identity.workload-adws') { throw 'OfflineAssertion' } }; Read = { param($Binding, $Data) Copy-LeafProfileValue $Data.model }
        Save = { param($Kind, $Value, $Data) $Data.saved[$Kind] = Copy-LeafProfileValue $Value; Get-LeafProfileJsonHash $Value }
        Update = { param($Plan, $Data, $Runtime) if ($Data.saved.State.phase -cne 'SubmissionPending') { throw 'OfflineAssertion' }; $Runtime.Updates++; $Data.writes++; if ($Data.fail) { throw 'SyntheticNativeFailure' }; $Data.model.rule.destinationPortRanges = $Plan.desiredPorts; $Data.model.nsg.securityRules[0].destinationPortRanges = $Plan.desiredPorts; $Data.model.nsg.securityRules[1].etag = 'provider-rotated'; if ($Data.drift) { $Data.model.nsg.securityRules[1].access = 'Allow' } }
    }
    $runtime.Check = 1; $status = Invoke-LeafAdwsLifecycle 'Apply' $plan $null $hash $io $testRuntime
    if ($status -cne 'Complete' -or $testRuntime.Updates -ne 1 -or $fixture.writes -ne 1 -or $fixture.saved.State.phase -cne 'Complete') { throw 'OfflineAssertion' }
    $runtime.Check = 2; $testRuntime.Updates = 0; foreach ($mode in @('Apply', 'Verify')) { if ((Invoke-LeafAdwsLifecycle $mode $plan $fixture.saved.State $hash $io $testRuntime) -cne 'NoChange' -or $testRuntime.Updates -or $fixture.writes -ne 1) { throw 'OfflineAssertion' } }
    $runtime.Check = 3; foreach ($field in @('sourceAddressPrefix', 'destinationAddressPrefixes', 'priority', 'id')) {
        $fixture.model = Copy-LeafProfileValue $original; $fixture.saved = @{}; $fixture.model.rule[$field] = switch ($field) { priority { 121 } destinationAddressPrefixes { ,@('10.99.0.4', '10.99.0.6') } default { 'synthetic-wrong' } }; $rejected = $false
        try { $null = Invoke-LeafAdwsLifecycle 'Apply' $plan $null $hash $io $testRuntime } catch { $rejected = $true }; if (-not $rejected -or $testRuntime.Updates -or $fixture.saved.Count) { throw 'OfflineAssertion' }
    }
    $runtime.Check = 4; $fixture.model = Copy-LeafProfileValue $original; $fixture.saved = @{}; $fixture.drift = $true; $rejected = $false
    try { $null = Invoke-LeafAdwsLifecycle 'Apply' $plan $null $hash $io $testRuntime } catch { $rejected = $true }; if (-not $rejected -or $fixture.saved.State.phase -cne 'SubmissionPending' -or $fixture.saved.ContainsKey('Verification')) { throw 'OfflineAssertion' }
    $runtime.Check = 5; $fixture.model = Copy-LeafProfileValue $original; $fixture.saved = @{}; $fixture.drift = $false; $fixture.fail = $true; $testRuntime.Updates = 0; $rejected = $false
    try { $null = Invoke-LeafAdwsLifecycle 'Apply' $plan $null $hash $io $testRuntime } catch { $rejected = $true }; if (-not $rejected -or $testRuntime.Updates -ne 1 -or $fixture.saved.State.phase -cne 'SubmissionPending') { throw 'OfflineAssertion' }; $testRuntime.Updates = 0; $rejected = $false
    try { $null = Invoke-LeafAdwsLifecycle 'Apply' $plan $fixture.saved.State $hash $io $testRuntime } catch { $rejected = $true }; if (-not $rejected -or $testRuntime.Updates) { throw 'OfflineAssertion' }
    $runtime.Check = 6; $rejected = $false; try { $null = Invoke-LeafAdwsLifecycle 'Verify' $plan $fixture.saved.State $hash $io $testRuntime } catch { $rejected = $true }; if (-not $rejected -or $fixture.saved.State.phase -cne 'SubmissionPending') { throw 'OfflineAssertion' }
    $fixture.model.rule.destinationPortRanges = $desiredPorts; $fixture.model.nsg.securityRules[0].destinationPortRanges = $desiredPorts
    if ((Invoke-LeafAdwsLifecycle 'Verify' $plan $fixture.saved.State $hash $io $testRuntime) -cne 'Verified' -or $testRuntime.Updates -or $fixture.saved.State.phase -cne 'Complete') { throw 'OfflineAssertion' }
    $runtime.Check = 7; $text = [IO.File]::ReadAllText((Join-Path $root 'identity/network/resources.bicep')); $null = Get-LeafAdwsDesiredPorts $text
    foreach ($bad in @($text.Replace("'9389'", "'9390'"), ($text + "`n{ name: 'AllowWorkloadDomainTcp' }"))) { $rejected = $false; try { $null = Get-LeafAdwsDesiredPorts $bad } catch { $rejected = $true }; if (-not $rejected) { throw 'OfflineAssertion' } }
    $expectedArgs = @('network', 'nsg', 'rule', 'update', '--resource-group', 'synthetic', '--nsg-name', 'synthetic', '--name', 'AllowWorkloadDomainTcp', '--destination-port-ranges') + $desiredPorts + @('--subscription', 'synthetic')
    if (-not (Test-LeafProfileEqual (Get-LeafAdwsUpdateArguments $plan) $expectedArgs)) { throw 'OfflineAssertion' }
    $policyPlan = Copy-LeafProfileValue $plan; $policyModel = Copy-LeafProfileValue $original
    $policyPlan.binding.rulePriority = 1002; $policyPlan.originalRule.priority = 1002; $policyModel.rule.priority = 1002
    foreach ($group in @($policyPlan.baselineNsg, $policyModel.nsg)) { foreach ($rule in $group.securityRules) { $rule.priority = switch ($rule.name) { AllowWorkloadDomainTcp { 1002 } DenyOtherInbound { 1004 } DenyInteractiveManagement { 1000 } } } }
    Assert-LeafAdwsModel $policyPlan $policyModel $false
    $policyModel.nsg.securityRules[1].priority = 999; $rejected = $false; try { Assert-LeafAdwsModel $policyPlan $policyModel $false } catch { $rejected = $true }; if (-not $rejected) { throw 'OfflineAssertion' }
    $fixture.rejectCheck = $true; $rejected = $false; try { $null = Invoke-LeafAdwsLifecycle 'Verify' $plan $fixture.saved.State $hash $io $testRuntime } catch { $rejected = $true }; if (-not $rejected -or $testRuntime.Updates) { throw 'OfflineAssertion' }
    return [pscustomobject]@{ OfflineChecksPassed = $true; Checks = 7; DiagnosticsClean = $true; NativeCalls = 0; PrivateInputsRead = $false; Warning = 'ModelAndSourceArgumentsOnly;LiveAcceptanceNotRun' }
}
try {
    if (@($CheckOnly, $Apply, $Verify | Where-Object { $_ }).Count -gt 1 -or ($OperatorApproved -and -not $Apply) -or ($PreviewSha256 -and -not $Apply) -or ($Apply -and (-not $OperatorApproved -or $PreviewSha256 -cnotmatch '^[A-Fa-f0-9]{64}$'))) { throw 'ArgumentsRejected' }
    $sourcePaths = @('identity/Set-WorkloadAdws.ps1', 'identity/network/resources.bicep', 'avd/Test-ProfileNetwork.ps1', 'avd/Deploy-ProfileStorage.ps1', 'identity/Target.ps1', 'identity/Deploy-PilotCounterpart.ps1', 'nme/Test-ProfileJoinAdws.ps1'); foreach ($relative in $sourcePaths) { Open-LeafAdwsFrozen $relative }
    $tokens = $null; $parseErrors = $null; $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'avd/Test-ProfileNetwork.ps1'), [ref]$tokens, [ref]$parseErrors); $loader = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-LeafProfileProbeFunctions' }, $false))
    if ($parseErrors.Count -or $loader.Count -ne 1) { throw 'PublicDefinitionRejected' }; . ([scriptblock]::Create($loader[0].Extent.Text))
    foreach ($import in @(@{ path = 'avd/Deploy-ProfileStorage.ps1'; names = @('Invoke-LeafProfileProcess', 'Invoke-LeafProfileAzRead', 'Read-LeafProfileTarget', 'Get-LeafProfileHash', 'Get-LeafProfileFileHash', 'Get-LeafProfileJsonHash', 'Copy-LeafProfileValue', 'Test-LeafProfileEqual') }, @{ path = 'identity/Target.ps1'; names = @('Read-LeafTargetSettings', 'Read-LeafPrivateTarget') }, @{ path = 'identity/Deploy-PilotCounterpart.ps1'; names = @('Save-LeafCanaryHostJournal') }, @{ path = 'nme/Test-ProfileJoinAdws.ps1'; names = @('TestPacket') })) { . ([scriptblock]::Create(((Get-LeafProfileProbeFunctions (Join-Path $root $import.path) $import.names) -join "`n"))) }
    Set-Alias -Name AtomicSaveLeafCanaryHostJournal -Value Save-LeafCanaryHostJournal -Scope Local
    $desiredPorts = Get-LeafAdwsDesiredPorts ([IO.File]::ReadAllText((Join-Path $root 'identity/network/resources.bicep')))
    if ($CheckOnly) { Test-LeafAdwsOffline; return }
    $inputs = @('.env', 'private/avd/profile-network-preview.json', 'private/avd/profile-adws-before-intent.json', 'private/avd/profile-adws-before-result.json'); $paths = @{ Preview = 'private/avd/workload-adws-preview.json'; State = 'private/avd/workload-adws-state.json'; Verification = 'private/avd/workload-adws-verification.json'; Lock = 'private/avd/workload-adws.lock' }
    foreach ($relative in @('.env', 'private/', 'private/avd/') + $inputs + @($paths.Values) + @($paths.Values | ForEach-Object { $_ + '.placeholder.tmp' })) { Assert-LeafAdwsPath $relative; $reply = Invoke-LeafProfileProcess 'git' @('-C', $root, 'check-ignore', '--quiet', '--', $relative); if ($reply.exitCode -ne 0) { throw 'UnsafePath' } }
    $tracked = Invoke-LeafProfileProcess 'git' @('-C', $root, 'ls-files', '--', '.env', 'private'); if ($tracked.exitCode -ne 0 -or -not [string]::IsNullOrWhiteSpace($tracked.stdout)) { throw 'UnsafePath' }
    $lock = [IO.FileStream]::new((Join-Path $root $paths.Lock), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
    foreach ($relative in $inputs) { Open-LeafAdwsFrozen $relative }; $settings = Read-LeafProfileTarget $root; $selectors = Read-LeafAdwsSelectors ([IO.File]::ReadAllText((Join-Path $root '.env')))
    $documents = @{}; foreach ($relative in $inputs[1..3]) { $documents[$relative] = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path $root $relative))) -AsHashtable -NoEnumerate -DateKind String }
    $network = $documents[$inputs[1]]; $intent = $documents[$inputs[2]]; $result = $documents[$inputs[3]]; $target = @{ tenantId = $settings.TARGET_TENANT_ID; subscriptionId = $settings.TARGET_SUBSCRIPTION_ID }
    Assert-LeafAdwsFields $network @{ schemaVersion = 1; owner = 'avd.profile-storage.network'; target = $target }; Assert-LeafAdwsFields $intent @{ scope = 'ReadOnlyExactHelperAdwsBeforeNetworkRepair'; target = $target; requestLimit = 1; configurationWrites = 0; sourceSha256 = $frozen['nme/Test-ProfileJoinAdws.ps1'] }
    $packet = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $intent.metadata -Compress))); $metadata = TestPacket $packet
    if ($intent.nonce -cne $metadata.Nonce -or $metadata.Dc1IPv4 -cne $selectors.TARGET_DC1_PRIVATE_IP -or $metadata.Dc2IPv4 -cne $selectors.TARGET_DC2_PRIVATE_IP) { throw 'BindingRejected' }
    Assert-LeafAdwsFields $result @{ schemaVersion = 1; nonce = $intent.nonce; status = 'Inspected'; exactMemberDomainVerified = $true; ConfigurationWrites = 0; CredentialsRetrieved = $false; RawErrorsReturned = $false }
    Assert-LeafAdwsFields $result.diagnostic @{ Dc1Ldap389 = $true; Dc2Ldap389 = $true; Dc1Adws9389 = $false; Dc2Adws9389 = $false; ActiveDirectoryModuleAvailable = $true; GetAdDomainDefaultSucceeded = $false; DefaultAdDomainErrorKind = 'ADServerDownException' }
    $vnetId = [string]$network.binding.workloadNetworkId; $prefix = '^/subscriptions/' + [regex]::Escape($target.subscriptionId) + '/resourceGroups/[A-Za-z0-9_.()-]+/providers/'
    if ($vnetId -notmatch ($prefix + 'Microsoft\.Network/virtualNetworks/vnet-[A-Za-z0-9_.-]+$') -or $network.binding.subnetName -cne 'snet-avd' -or $network.binding.subnetId -cne ($vnetId + '/subnets/snet-avd') -or $intent.helper.id -notmatch ($prefix + 'Microsoft\.Compute/virtualMachines/[A-Za-z0-9_.-]+$') -or $intent.helper.name -cne $intent.helper.id.Split('/')[-1]) { throw 'BindingRejected' }
    $groupId = ($vnetId.Split('/')[0..4] -join '/') + '/providers/Microsoft.Network/networkSecurityGroups/'; $nsgStem = 'nsg-' + $vnetId.Split('/')[-1].Substring(5)
    $binding = @{ target = $target; networkId = $vnetId; subnetId = $network.binding.subnetId; dcSubnetId = $vnetId + '/subnets/snet-adds'; nsgId = $groupId + $nsgStem + '-adds'; workloadNsgId = $groupId + $nsgStem + '-avd'; ruleId = $groupId + $nsgStem + '-adds/securityRules/AllowWorkloadDomainTcp'; sourceCidr = $selectors.TARGET_NME_WORKLOAD_SUBNET_PREFIX; destinations = @($metadata.Dc1IPv4, $metadata.Dc2IPv4); helperId = $intent.helper.id; computerSha256 = $metadata.ExpectedComputerSha256 }
    $currentRule = Invoke-LeafProfileAzRead @('network', 'nsg', 'rule', 'show', '--resource-group', $binding.nsgId.Split('/')[4], '--nsg-name', $binding.nsgId.Split('/')[-1], '--name', 'AllowWorkloadDomainTcp', '--subscription', $target.subscriptionId)
    if ($currentRule.id -cne $binding.ruleId -or $currentRule.priority -notin @(120, 1002)) { throw 'BindingRejected' }; $binding.rulePriority = $currentRule.priority
    $data = @{ binding = $binding; sources = [ordered]@{}; inputs = [ordered]@{}; paths = $paths; expected = @{} }; foreach ($relative in $sourcePaths) { $data.sources[$relative] = $frozen[$relative] }; foreach ($relative in $inputs) { $data.inputs[$relative] = $frozen[$relative] }
    foreach ($kind in @('Preview', 'State', 'Verification')) { $path = Join-Path $root $paths[$kind]; $data.expected[$kind] = if ([IO.File]::Exists($path)) { Get-LeafProfileFileHash $path } else { '' } }
    $io = @{ Data = $data; Read = { param($Binding, $Data) Read-LeafAdwsNative $Binding }
        Check = { param($Plan, $Hash, $Data) Assert-LeafAdwsFrozen; Assert-LeafAdwsFields $Plan @{ binding = $Data.binding; sources = $Data.sources; inputs = $Data.inputs }; if ((Get-LeafProfileFileHash (Join-Path $root $Data.paths.Preview)) -cne $Hash) { throw 'FrozenInputChanged' }; foreach ($kind in @('State', 'Verification')) { Assert-LeafAdwsPath $Data.paths[$kind]; $path = Join-Path $root $Data.paths[$kind]; $actual = if ([IO.File]::Exists($path)) { Get-LeafProfileFileHash $path } else { '' }; if ($actual -cne $Data.expected[$kind]) { throw 'JournalChanged' } } }
        Save = { param($Kind, $Value, $Data) Assert-LeafAdwsFrozen; $path = Join-Path $root $Data.paths[$Kind]; Assert-LeafAdwsPath $Data.paths[$Kind]; $actual = if ([IO.File]::Exists($path)) { Get-LeafProfileFileHash $path } else { '' }; if ($actual -cne $Data.expected[$Kind] -or ($Kind -ceq 'Preview' -and $actual)) { throw 'JournalChanged' }; AtomicSaveLeafCanaryHostJournal $Value $path; $Data.expected[$Kind] = Get-LeafProfileFileHash $path; return $Data.expected[$Kind] }
        Update = { param($Plan, $Data, $Runtime) $null = & $io.Check $Plan $Data.expected.Preview $Data; $account = Invoke-LeafProfileAzRead @('account', 'show'); Assert-LeafAdwsFields $account @{ id = $Plan.binding.target.subscriptionId; tenantId = $Plan.binding.target.tenantId }; Assert-LeafAdwsFrozen; $Runtime.Updates++; $reply = Invoke-LeafProfileProcess 'az' (Get-LeafAdwsUpdateArguments $Plan); if ($reply.exitCode -ne 0) { throw 'NativeUpdateFailed' } }
    }
    if (-not $Apply -and -not $Verify) {
        if ($data.expected.Preview -or $data.expected.State -or $data.expected.Verification) { throw 'ExistingPreviewRefused' }; $model = Read-LeafAdwsNative $binding
        if (Test-LeafProfileEqual @($model.rule.destinationPortRanges | Sort-Object) @($desiredPorts | Sort-Object)) { throw 'AlreadyPresentNeedsOwnershipReview' }; Assert-LeafAdwsRule $model.rule $binding $basePorts
        $plan = @{ schemaVersion = 1; owner = 'identity.workload-adws'; nonce = [guid]::NewGuid().ToString('N'); binding = $binding; sources = $data.sources; inputs = $data.inputs; originalRule = Copy-LeafProfileValue $model.rule; baselineNsg = Copy-LeafProfileValue $model.nsg; networkBaseline = $model.network; originalPorts = $basePorts; desiredPorts = $desiredPorts }; Assert-LeafAdwsModel $plan $model $false
        $null = & $io.Save 'Preview' $plan $data; $runtime.Proven = $true; $status = 'Preview'
    } else {
        if (-not $data.expected.Preview -or ($Apply -and $PreviewSha256.ToUpperInvariant() -cne $data.expected.Preview)) { throw 'PreviewHashRequired' }; Open-LeafAdwsFrozen $paths.Preview
        $plan = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path $root $paths.Preview))) -AsHashtable -NoEnumerate -DateKind String; $state = $null
        if ($data.expected.State) { $state = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path $root $paths.State))) -AsHashtable -NoEnumerate -DateKind String }
        if (($data.expected.Verification -and -not $state) -or ($state.phase -ceq 'Complete' -and (-not $data.expected.Verification -or $state.verificationSha256 -cne $data.expected.Verification))) { throw 'OwnershipRequired' }
        $status = Invoke-LeafAdwsLifecycle $(if ($Apply) { 'Apply' } else { 'Verify' }) $plan $state $data.expected.Preview $io $runtime
    }
    [pscustomobject]@{ Status = $status; Updates = $runtime.Updates; Port = 9389; Protocol = 'TCP'; Scope = 'WorkloadSubnetToTwoDCs'; OtherSecurityRulesPreserved = $runtime.Proven }
} catch {
    if ($CheckOnly) { throw ('OfflineCheckFailedGroup' + $runtime.Check) }
    $category = if ($_.Exception.Message -cin @('ArgumentsRejected', 'UnsafePath', 'InputRejected', 'BindingRejected', 'PublicDefinitionRejected', 'FrozenInputChanged', 'RuleScopeRejected', 'RulePortsRejected', 'DenialPolicyRejected', 'NetworkBindingRejected', 'NetworkOwnershipRejected', 'HelperBindingRejected', 'HelperNetworkRejected', 'SecurityPreservationRejected', 'OwnershipRequired', 'PendingMustNotReplay', 'JournalChanged', 'NativeUpdateFailed', 'ExistingPreviewRefused', 'PreviewHashRequired', 'AlreadyPresentNeedsOwnershipReview')) { $_.Exception.Message } else { 'GuardOrNativeReadStopped' }
    [pscustomobject]@{ Status = $(if ($category -ceq 'AlreadyPresentNeedsOwnershipReview') { $category } else { 'Stopped' }); Reason = $category; Updates = $runtime.Updates; Port = 9389; Protocol = 'TCP'; Scope = 'WorkloadSubnetToTwoDCs'; OtherSecurityRulesPreserved = $false }
} finally { foreach ($stream in $handles) { $stream.Dispose() }; if ($lock) { $lock.Dispose() }; $Error.Clear() }