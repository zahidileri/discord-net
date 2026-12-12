#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding(DefaultParameterSetName = 'Start')]
param(
    [Parameter(ParameterSetName = 'Start')]
    [ValidateRange(0, 3480)][int]$Seconds = 0,
    [Parameter(ParameterSetName = 'Start', DontShow)]
    [int]$TrayId,
    [Parameter(ParameterSetName = 'Start', DontShow)]
    [long]$TrayStart,
    [Parameter(ParameterSetName = 'Start')]
    [string]$OutputDirectory,
    [Parameter(ParameterSetName = 'Start')]
    [switch]$IncludeTestCurl,
    [Parameter(ParameterSetName = 'Restore', Mandatory)]
    [switch]$Restore,
    [Parameter(ParameterSetName = 'Watch', Mandatory, DontShow)]
    [string]$WatchMarker,
    [Parameter(ParameterSetName = 'Watch', Mandatory, DontShow)]
    [int]$ParentId,
    [Parameter(ParameterSetName = 'Watch', Mandatory, DontShow)]
    [long]$ParentStart,
    [Parameter(ParameterSetName = 'Watch', Mandatory, DontShow)]
    [long]$Deadline,
    [Parameter(ParameterSetName = 'Watch', Mandatory, DontShow)]
    [string]$StopFile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$markerPattern = '^Discord Net pilot [0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
$loopback = '::1'

function Get-OwnedRules([string]$Marker = '') {
    Get-DnsClientNrptRule | Where-Object {
        $_.DisplayName -cmatch $markerPattern -and $_.DisplayName -ceq $_.Comment -and
        (-not $Marker -or $_.DisplayName -ceq $Marker)
    }
}

function Remove-OwnedRules([string]$Marker = '') {
    $rules = @(Get-OwnedRules $Marker)
    foreach ($rule in $rules) {
        Remove-DnsClientNrptRule -Name $rule.Name -Force -Confirm:$false
    }
    if ($rules.Count) { Clear-DnsClientCache }
    if (@(Get-OwnedRules $Marker).Count) { throw 'Could not remove the Discord Net NRPT rules.' }
}

if ($PSCmdlet.ParameterSetName -eq 'Watch') {
    if ($WatchMarker -cnotmatch $markerPattern) { throw 'Invalid session marker.' }
    $expiry = [DateTime]::FromFileTimeUtc($Deadline)
    try {
        while (($Deadline -eq 0 -or [DateTime]::UtcNow -lt $expiry) -and -not (Test-Path -LiteralPath $StopFile)) {
            $parent = Get-Process -Id $ParentId -ErrorAction SilentlyContinue
            if (-not $parent -or $parent.StartTime.ToFileTimeUtc() -ne $ParentStart) { break }
            Start-Sleep -Milliseconds 250
        }
        if (-not (Test-Path -LiteralPath $StopFile)) { Remove-OwnedRules $WatchMarker }
    } finally {
        [IO.File]::WriteAllText($StopFile, '')
    }
    return
}

$mutex = [Threading.Mutex]::new($false, 'Global\DiscordNetPilot')
$lock = $false
try {
    try { $lock = $mutex.WaitOne(0) }
    catch [Threading.AbandonedMutexException] { $lock = $true }
    if (-not $lock) { throw 'Another Discord Net session is active.' }
    if ($Restore) { Remove-OwnedRules; return }
    if (@(Get-OwnedRules).Count) { throw 'Run the launcher with -Restore to clean up the previous Discord Net session.' }
    if (Get-Process goodbyedpi -ErrorAction SilentlyContinue) { throw 'Close GoodbyeDPI before starting Discord Net.' }

    $root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
    $exe = (Get-Item -LiteralPath (Join-Path $root 'target\release\discord-net.exe')).FullName
    $driver = (Resolve-Path -LiteralPath (Join-Path $root 'vendor\WinDivert')).Path
    if (-not $OutputDirectory) {
        $OutputDirectory = Join-Path $root ('measurements\discord-net-' + (Get-Date -Format 'yyyyMMdd-HHmmssfff'))
    }
    $null = New-Item -ItemType Directory -Path $OutputDirectory -Force
    $output = (Resolve-Path -LiteralPath $OutputDirectory).Path
    $stop = Join-Path $output 'stop'
    if (Test-Path -LiteralPath $stop) { throw 'Choose an empty output directory.' }
    $status = (& $exe status --json) -join "`n" | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or -not $status.policy_domains) { throw 'Could not read the profile rules.' }
    $domains = @($status.policy_domains)
    $namespaces = @(foreach ($domain in $domains) { $domain; ".$domain" })
    $marker = 'Discord Net pilot ' + [Guid]::NewGuid().ToString('D')

    function Assert-NoOverlap($Rules) {
        foreach ($rule in $Rules) {
            foreach ($namespace in @($rule.Namespace)) {
                $name = ([string]$namespace).Trim().Trim('.').ToLowerInvariant()
                if ($name.StartsWith('*.')) { $name = $name.Substring(2) }
                if ($name -notmatch '^[a-z0-9-]+(\.[a-z0-9-]+)*$') {
                    throw 'Could not determine the scope of an existing NRPT rule.'
                }
                foreach ($domain in $domains) {
                    if ($name -eq $domain -or $name.EndsWith(".$domain") -or $domain.EndsWith(".$name")) {
                        throw "An existing NRPT rule conflicts with $domain."
                    }
                }
            }
        }
    }

    function Start-Worker([string]$Name, [string[]]$Arguments) {
        $stdout = Join-Path $output "$Name.jsonl"
        $worker = Start-Process -FilePath $exe -ArgumentList $Arguments -WorkingDirectory $root `
            -WindowStyle Hidden -RedirectStandardOutput $stdout `
            -RedirectStandardError (Join-Path $output "$Name.err.txt") -PassThru
        $null = $worker.Handle
        return $worker
    }

    function Wait-Ready([Diagnostics.Process]$Worker, [string]$Name) {
        $watch = [Diagnostics.Stopwatch]::StartNew()
        while ($watch.Elapsed.TotalSeconds -lt 45 -and -not $Worker.HasExited) {
            $line = Get-Content -LiteralPath (Join-Path $output "$Name.jsonl") -TotalCount 1 -ErrorAction SilentlyContinue
            if ($line -and ($line | ConvertFrom-Json).event -ceq 'ready') { return }
            Start-Sleep -Milliseconds 75
        }
        throw "$Name did not become ready. Check the error log in $output."
    }

    Assert-NoOverlap @(Get-DnsClientNrptRule)
    Assert-NoOverlap @(Get-DnsClientNrptPolicy -Effective)
    $sockets = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    if (@($sockets.GetActiveTcpListeners(); $sockets.GetActiveUdpListeners()) |
        Where-Object { $_.Port -eq 53 -and $_.Address.ToString() -in @($loopback, '::') }) {
        throw 'The IPv6 loopback DNS port is already in use.'
    }

    $dns = $tls = $watchdog = $null
    $policyAttempted = $false
    $duration = @('--until-stopped')
    if ($Seconds) { $duration = @('--seconds', "$($Seconds + 120)") }
    if ($TrayId) {
        $tray = Get-Process -Id $TrayId
        $null = $tray.Handle
        if ($tray.StartTime.ToFileTimeUtc() -ne $TrayStart) { throw 'The desktop app has closed.' }
    }
    try {
        $tlsArgs = @('tls-pilot', '--auto-ttl', '--windivert-dir', "`"$driver`"", '--stop-file', "`"$stop`"") + $duration
        foreach ($name in @('discord.com', 'updates.discord.com', 'gateway.discord.gg', 'cdn.discordapp.com', 'media.discordapp.net')) {
            $tlsArgs += @('--target-host', $name)
        }
        if ($IncludeTestCurl) { $tlsArgs += '--include-test-curl' }
        $shell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
        $parent = [Diagnostics.Process]::GetCurrentProcess()
        $watchExpiry = 0
        if ($Seconds) { $watchExpiry = [DateTime]::UtcNow.AddSeconds($Seconds + 110).ToFileTimeUtc() }
        $watchdog = Start-Process -FilePath $shell -ArgumentList @('-NoProfile', '-NonInteractive',
            '-File', "`"$PSCommandPath`"", '-WatchMarker', "`"$marker`"", '-ParentId', "$PID",
            '-ParentStart', "$($parent.StartTime.ToFileTimeUtc())", '-Deadline', "$watchExpiry", '-StopFile', "`"$stop`"") `
            -WindowStyle Hidden -PassThru -RedirectStandardError (Join-Path $output 'watchdog.err.txt')
        $null = $watchdog.Handle
        $tls = Start-Worker 'tls' $tlsArgs
        Wait-Ready $tls 'tls'
        $dns = Start-Worker 'dns' (@('dns-listen', '--listen', '[::1]:53', '--stop-file', "`"$stop`"") + $duration)
        Wait-Ready $dns 'dns'
        Assert-NoOverlap @(Get-DnsClientNrptRule)
        Assert-NoOverlap @(Get-DnsClientNrptPolicy -Effective)
        if (($TrayId -and $tray.HasExited) -or (Test-Path (Join-Path $output 'quit'))) { return }
        if ($watchdog.HasExited) { throw 'Could not start the rollback watchdog.' }
        $policyAttempted = $true
        $null = Add-DnsClientNrptRule -Namespace $namespaces -NameServers $loopback `
            -DisplayName $marker -Comment $marker -Confirm:$false
        $effective = @(Get-DnsClientNrptPolicy -Effective)
        foreach ($namespace in $namespaces) {
            $entries = @($effective | Where-Object { @($_.Namespace) -contains $namespace })
            if ($entries.Count -ne 1 -or (@($entries[0].NameServers) -join ',') -ne $loopback) {
                throw "Could not verify the effective NRPT rule for $namespace."
            }
        }
        Clear-DnsClientCache
        $ready = @{ marker = $marker; seconds = $Seconds; timestamp = Get-Date -Format o; version = $status.version }
        $ready | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $output 'ready.json') -Encoding UTF8
        Write-Host "Discord Net is ready. Press Ctrl+C to stop. Logs are in $output"
        $timer = [Diagnostics.Stopwatch]::StartNew()
        while (($Seconds -eq 0 -or $timer.Elapsed.TotalSeconds -lt $Seconds) -and -not (Test-Path -LiteralPath $stop)) {
            if ($TrayId -and ($tray.HasExited -or (Test-Path (Join-Path $output 'quit')))) { break }
            if ($dns.HasExited -or $tls.HasExited -or $watchdog.HasExited) { throw 'A background process stopped unexpectedly.' }
            Start-Sleep -Milliseconds 125
        }
    } finally {
        try {
            if ($policyAttempted) { Remove-OwnedRules $marker }
            [IO.File]::WriteAllText($stop, '')
        } finally {
            foreach ($worker in @($dns, $tls) | Where-Object { $_ }) {
                if (-not $worker.WaitForExit(7000)) { $worker.Kill(); $worker.WaitForExit() }
                $worker.Dispose()
            }
        }
    }
} catch {
    if ($TrayId -and $OutputDirectory -and (Test-Path -LiteralPath $OutputDirectory)) {
        $_.Exception.Message | Set-Content -LiteralPath (Join-Path $OutputDirectory 'error.txt') -Encoding UTF8
    }
    throw
} finally {
    if ($lock) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
