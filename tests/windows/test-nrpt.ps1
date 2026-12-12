#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Tests Discord DNS resolution through Windows NRPT for a limited time.
.DESCRIPTION
    Run cargo build --release --locked first. This test creates a uniquely
    tagged temporary rule for discord.com and .discord.com only. It clears
    the Windows DNS client cache when adding and removing the rule.
    Forced termination can skip the finally block. If that happens, use
    Get-DnsClientNrptRule to locate the printed marker, verify DisplayName
    and Comment, then pass only that rule's Name to Remove-DnsClientNrptRule.
    https://learn.microsoft.com/powershell/module/dnsclient/add-dnsclientnrptrule
    https://learn.microsoft.com/powershell/module/dnsclient/remove-dnsclientnrptrule
#>
[CmdletBinding()]
param([string]$OutputDirectory)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$exe = (Get-Item -LiteralPath (Join-Path $root 'target\release\discord-net.exe')).FullName
$windowsPowerShell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$marker = 'Discord Net NRPT test ' + [Guid]::NewGuid().ToString('D')
$namespaces = @('discord.com', '.discord.com')
$testNames = @('discord.com', 'updates.discord.com')
$loopback = '::1'
$listenAddress = '[::1]:53'
$listenerSeconds = 90
$probeTimeoutMs = 12000
if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path $root ('measurements\nrpt-' + (Get-Date -Format 'yyyyMMdd-HHmmssfff'))
}
$null = New-Item -ItemType Directory -Path $OutputDirectory -Force

function Test-Overlap([string]$Namespace, [string]$Target) {
    $name = $Namespace.Trim().TrimEnd('.')
    if ($name.StartsWith('*.')) { $name = $name.Substring(2) }
    elseif ($name.StartsWith('.')) { $name = $name.Substring(1) }
    # Root, wildcard and unrecognized syntax are potentially overlapping.
    if (-not $name -or $name.Contains('*')) { return $true }
    try { $name = [Globalization.IdnMapping]::new().GetAscii($name).ToLowerInvariant() }
    catch { return $true }
    if ($name -notmatch '^[a-z0-9-]+(\.[a-z0-9-]+)*$') { return $true }
    return ($name -eq $Target -or $name.EndsWith(".$Target", [StringComparison]::Ordinal) -or
        $Target.EndsWith(".$name", [StringComparison]::Ordinal))
}

function Assert-NoOverlap($Rules, [string[]]$Targets) {
    foreach ($rule in $Rules) {
        $ruleNamespaces = @($rule.Namespace)
        if (-not $ruleNamespaces.Count) { throw 'Could not determine the scope of an existing NRPT rule.' }
        foreach ($namespace in $ruleNamespaces) {
            foreach ($target in $Targets) {
                if (Test-Overlap $namespace $target) {
                    throw 'An existing local or effective NRPT rule overlaps the test domains.'
                }
            }
        }
    }
}

function Start-OwnedProcess([string]$File, [string[]]$Arguments) {
    # Every argument is generated from fixed test data or encoded as Base64.
    $info = [Diagnostics.ProcessStartInfo]::new($File, ($Arguments -join ' '))
    $info.WorkingDirectory = $root
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    return [Diagnostics.Process]::Start($info)
}

function Stop-OwnedProcess([Diagnostics.Process]$Process) {
    try {
        if (-not $Process.HasExited) {
            try { $Process.Kill() }
            catch { if (-not $Process.HasExited) { throw } }
            if (-not $Process.WaitForExit(5000)) { throw 'The test process did not exit.' }
        }
    } finally { $Process.Dispose() }
}

function Invoke-JsonProbe([string]$File, [string[]]$Arguments) {
    $process = Start-OwnedProcess $File $Arguments
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($probeTimeoutMs) -or -not $stdout.Wait(1000) -or -not $stderr.Wait(1000)) {
            throw 'DNS diagnostics timed out.'
        }
        return @{ data = ($stdout.Result | ConvertFrom-Json); exit_code = $process.ExitCode }
    } finally { Stop-OwnedProcess $process }
}

function Resolve-TestA([ValidateSet('discord.com', 'updates.discord.com', 'example.com')][string]$Name, [switch]$Direct) {
    $server = if ($Direct) { "-Server '$loopback'" } else { '' }
    $command = @"
`$ErrorActionPreference = 'Stop'
`$records = Resolve-DnsName -Name '$Name.' -Type A -DnsOnly -NoHostsFile -QuickTimeout $server |
    Where-Object Type -eq 'A' | Select-Object -ExpandProperty IPAddress -Unique
ConvertTo-Json -InputObject @(`$records) -Compress
"@
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    $result = Invoke-JsonProbe $windowsPowerShell @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded)
    if ($result.exit_code -ne 0 -or -not $result.data) { throw "No A record returned for $Name." }
    return $result.data
}

function Get-SystemProbe([string]$Name) {
    # diagnose can exit 1 because TLS fails even when Windows DNS succeeds.
    $result = Invoke-JsonProbe $exe @('diagnose', $Name, '--json')
    return @{
        exit_code = $result.exit_code
        records = @(foreach ($query in $result.data.dns.system) {
            @{
                type = $query.record_type
                status = $query.windows_status
                addresses = @($query.records | Where-Object {
                    $_.section -eq 'answer' -and $_.record_type -in @('A', 'AAAA')
                } | Select-Object -ExpandProperty data -Unique)
            }
        })
        tls_succeeded = ($null -ne $result.data.tls.tls_ms)
    }
}

function Get-OwnedRules {
    Get-DnsClientNrptRule | Where-Object { $_.DisplayName -ceq $marker -and $_.Comment -ceq $marker }
}

function Assert-ListenerBudget {
    if ($listener.HasExited -or $timer.Elapsed.TotalSeconds -ge ($listenerSeconds - 20)) {
        throw 'The DNS listener exceeded the test time limit.'
    }
}

$sample = [ordered]@{
    timestamp_utc = [DateTimeOffset]::UtcNow.ToString('o')
    marker = $marker
    rule_id = $null
    listener_pid = $null
    listener_stats = $null
    baseline = [ordered]@{}
    active = [ordered]@{}
    control_after = @()
    rollback_verified = $false
    failure_stage = $null
}
$listener = $null
$ruleAttempted = $false
$testFailure = $null
$cleanupFailure = $null
$stage = 'preflight'
$targets = @('discord.com', 'example.com')

try {
    Assert-NoOverlap @(Get-DnsClientNrptRule) $targets
    Assert-NoOverlap @(Get-DnsClientNrptPolicy -Effective) $targets
    $sockets = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    $conflicts = @($sockets.GetActiveTcpListeners(); $sockets.GetActiveUdpListeners()) |
        Where-Object { $_.Port -eq 53 -and $_.Address.ToString() -in @($loopback, '::') }
    if ($conflicts) {
        throw 'DNS port 53 is already bound on loopback or a wildcard address.'
    }
    $stage = 'baseline'
    $sample.baseline['example.com'] = @(Resolve-TestA 'example.com')
    foreach ($name in $testNames) { $sample.baseline[$name] = Get-SystemProbe $name }

    $stage = 'listener'
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $listener = Start-OwnedProcess $exe @('dns-listen', '--listen', $listenAddress, '--seconds', "$listenerSeconds", '--json')
    $sample.listener_pid = $listener.Id
    $listenerStderr = $listener.StandardError.ReadToEndAsync()
    $readyTask = $listener.StandardOutput.ReadLineAsync()
    if (-not $readyTask.Wait(5000) -or -not $readyTask.Result) { throw 'The DNS listener did not become ready.' }
    $ready = $readyTask.Result | ConvertFrom-Json
    if ($ready.event -cne 'ready' -or $ready.address -cne $listenAddress) { throw 'The DNS listener bound to an unexpected address.' }
    $statsTask = $listener.StandardOutput.ReadToEndAsync()

    $stage = 'policy'
    Assert-NoOverlap @(Get-DnsClientNrptRule) $targets
    Assert-NoOverlap @(Get-DnsClientNrptPolicy -Effective) $targets
    Assert-ListenerBudget
    Write-Host "Temporary NRPT rule marker is $marker"
    $ruleAttempted = $true
    $rules = @(Add-DnsClientNrptRule -Namespace $namespaces -NameServers $loopback `
        -DisplayName $marker -Comment $marker -PassThru -Confirm:$false)
    if ($rules.Count -ne 1 -or -not $rules[0].Name) { throw 'Could not read the new NRPT rule ID.' }
    $sample.rule_id = [string]$rules[0].Name
    Assert-NoOverlap @(Get-DnsClientNrptRule | Where-Object Name -ne $sample.rule_id) $targets
    $effective = @(Get-DnsClientNrptPolicy -Effective)
    foreach ($namespace in $namespaces) {
        $entries = @($effective | Where-Object { @($_.Namespace) -contains $namespace })
        if ($entries.Count -ne 1 -or (@($entries[0].NameServers) -join ',') -ne $loopback) {
            throw 'Could not verify the temporary NRPT rule in the effective policy.'
        }
    }
    $otherEffective = @($effective | Where-Object {
        (@($_.Namespace | Where-Object { $_ -notin $namespaces }).Count -gt 0) -or
        ((@($_.NameServers) -join ',') -ne $loopback)
    })
    Assert-NoOverlap $otherEffective $targets
    Clear-DnsClientCache

    $stage = 'active_probes'
    Assert-ListenerBudget
    $sample.active['example.com'] = @(Resolve-TestA 'example.com')
    foreach ($name in $testNames) {
        Assert-ListenerBudget
        $probe = Get-SystemProbe $name
        $a = @($probe.records | Where-Object { $_.type -eq 'A' -and $_.status -eq 0 })
        if ($a.Count -ne 1 -or $a[0].addresses.Count -eq 0) { throw "The system resolver returned no A records for $name." }
        Assert-ListenerBudget
        $direct = @(Resolve-TestA $name -Direct)
        $sample.active[$name] = @{ system = $probe; loopback_a = $direct }
        if (-not @($a[0].addresses | Where-Object { $_ -in $direct }).Count) {
            throw "The system resolver and local listener returned different A records for $name."
        }
    }
} catch {
    $testFailure = $_
    $sample.failure_stage = $stage
    $sample.failure = $_.Exception.Message
} finally {
    if ($ruleAttempted) {
        try {
            foreach ($owned in @(Get-OwnedRules)) {
                if ($sample.rule_id -and $owned.Name -ne $sample.rule_id) {
                    throw 'The rule marker matched an unexpected ID.'
                }
                Remove-DnsClientNrptRule -Name $owned.Name -Force -Confirm:$false
            }
            Clear-DnsClientCache
            if (@(Get-OwnedRules).Count -or ($sample.rule_id -and
                @(Get-DnsClientNrptRule | Where-Object Name -eq $sample.rule_id).Count)) {
                throw 'The temporary NRPT rule is still present.'
            }
            Assert-NoOverlap @(Get-DnsClientNrptPolicy -Effective) $targets
            $sample.rollback_verified = $true
        } catch { $cleanupFailure = $_ }
    }
    if ($listener) {
        try {
            if (-not $testFailure -and -not $cleanupFailure) {
                $stage = 'listener_stats'
                $remainingMs = [Math]::Max(0, ($listenerSeconds + 10) * 1000 - $timer.ElapsedMilliseconds)
                if (-not $listener.WaitForExit([int]$remainingMs) -or
                    -not $statsTask.Wait(1000) -or -not $listenerStderr.Wait(1000)) {
                    throw 'The DNS listener did not exit in time.'
                }
                $final = $statsTask.Result | ConvertFrom-Json
                if ($listener.ExitCode -ne 0 -or $final.event -cne 'stats' -or $final.stats.allowed -lt 4) {
                    throw 'The DNS listener did not confirm the expected queries.'
                }
                $sample.listener_stats = @{
                    allowed = [uint64]$final.stats.allowed
                    refused = [uint64]$final.stats.refused
                    cache_hits = [uint64]$final.stats.cache_hits
                    upstream_failures = [uint64]$final.stats.upstream_failures
                }
            }
        } catch {
            $testFailure = $_
            $sample.failure_stage = $stage
        } finally {
            try { Stop-OwnedProcess $listener }
            catch { if (-not $cleanupFailure) { $cleanupFailure = $_ } }
        }
    }
}

if ($sample.rollback_verified) {
    try { $sample.control_after = @(Resolve-TestA 'example.com') }
    catch {
        if (-not $testFailure) { $testFailure = $_; $sample.failure_stage = 'control_after' }
    }
}
if ($cleanupFailure) { $sample.failure_stage = 'rollback' }
$samplePath = Join-Path $OutputDirectory 'nrpt.json'
$sample | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $samplePath -Encoding UTF8
if ($cleanupFailure) { throw "Could not verify rollback ($marker). $($cleanupFailure.Exception.Message)" }
if ($testFailure) { throw $testFailure }
Write-Output $samplePath
