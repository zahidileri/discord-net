#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$OutputDirectory,
    [switch]$CompareOrder
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$package = Join-Path $root 'vendor\WinDivert'
$exe = Join-Path $root 'target\release\discord-net.exe'
if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path $root ('measurements\tls-pilot-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
}
$null = New-Item -ItemType Directory -Path $OutputDirectory -Force
if (Get-Process goodbyedpi -ErrorAction SilentlyContinue) { throw 'GoodbyeDPI is running.' }
$target = 'updates.discord.com'

function Save-Probe([string]$Name, [string[]]$ProbeArgs) {
    $raw = & $exe @ProbeArgs --json
    $raw | Set-Content -LiteralPath (Join-Path $OutputDirectory "$Name.json") -Encoding UTF8
    return ($raw -join "`n" | ConvertFrom-Json)
}

function Start-Session([string]$Name, [string[]]$SessionArgs) {
    $stdout = Join-Path $OutputDirectory "$Name.jsonl"
    $worker = Start-Process -FilePath $exe -WorkingDirectory $root -ArgumentList $SessionArgs `
        -WindowStyle Hidden -PassThru -RedirectStandardOutput $stdout `
        -RedirectStandardError (Join-Path $OutputDirectory "$Name.err.txt")
    $null = $worker.Handle
    try {
        $watch = [Diagnostics.Stopwatch]::StartNew()
        while ($watch.ElapsedMilliseconds -lt 5000) {
            if ($worker.HasExited) { throw "$Name exited early ($($worker.ExitCode))." }
            $ready = Get-Content -LiteralPath $stdout -TotalCount 1 -ErrorAction SilentlyContinue
            if ($ready -and ($ready | ConvertFrom-Json).event -eq 'ready') { return $worker }
            Start-Sleep -Milliseconds 50
        }
        throw "Timed out waiting for $Name to start."
    } catch {
        if (-not $worker.HasExited) { $worker.Kill(); $worker.WaitForExit() }
        throw
    }
}

function Wait-Session($Worker) {
    if (-not $Worker.WaitForExit(25000)) {
        $Worker.Kill()
        $Worker.WaitForExit()
        throw 'The WinDivert worker did not exit in time.'
    }
    if ($Worker.ExitCode -ne 0) { throw "The WinDivert worker exited with code $($Worker.ExitCode)." }
}

function Test-UnapprovedProcess([string]$Address) {
    $client = [Net.Sockets.TcpClient]::new()
    try {
        if (-not $client.ConnectAsync([Net.IPAddress]::Parse($Address), 443).Wait(3000)) {
            throw 'Control TCP connection timed out.'
        }
        $stream = [Net.Security.SslStream]::new($client.GetStream(), $false)
        try {
            $handshake = $stream.AuthenticateAsClientAsync($target)
            return $handshake.Wait(3000) -and -not $handshake.IsFaulted
        } catch [AggregateException] { return $false }
        finally { $stream.Dispose() }
    } finally { $client.Dispose() }
}

$dns = Save-Probe 'dns' @('dns-diagnose', $target)
$ip = $dns.dns.alternate | ForEach-Object { $_.records } |
    Where-Object { $_.section -eq 'answer' -and $_.record_type -eq 'A' } |
    Select-Object -First 1 -ExpandProperty data
if (-not $ip) { throw 'Could not resolve an IP address for the fixed-IP test.' }
$fixed = @('tls-diagnose', $target, '--ip', $ip)
$off = Save-Probe 'off-fixed' $fixed
if ($CompareOrder) {
    $variants = [ordered]@{
        reverse = @()
        forward = @('--forward-order')
        sniReverse = @('--split-sni')
        sniForward = @('--split-sni','--forward-order')
    }
    foreach ($key in $variants.Keys) {
        $options = @('tls-pilot','--seconds','7','--include-test-curl','--target-ip',$ip,
            '--windivert-dir',"`"$package`"") + $variants[$key]
        $worker = Start-Session $key $options
        try {
            $null = Save-Probe "$key-updater" $fixed
            $null = Save-Probe "$key-discord" @('tls-diagnose','discord.com','--ip',$ip)
        } finally { Wait-Session $worker }
    }
    return
}
$observe = Start-Session 'observe' @('observe', '--seconds', '5', '--include-test-curl', '--windivert-dir', "`"$package`"")
$null = Save-Probe 'observe-fixed' $fixed
Wait-Session $observe
$pilot = Start-Session 'pilot' @('tls-pilot', '--auto-ttl', '--seconds', '12', '--include-test-curl', '--target-ip', $ip,
    '--windivert-dir', "`"$package`"")
try {
    $active = Save-Probe 'on-fixed' $fixed
    $control = Save-Probe 'on-control' @('tls-diagnose', 'example.com')
    $unapprovedTls = Test-UnapprovedProcess $ip
} finally {
    Wait-Session $pilot
}
$post = Save-Probe 'post-fixed' $fixed
$stats = Get-Content -LiteralPath (Join-Path $OutputDirectory 'pilot.jsonl') -Tail 1 | ConvertFrom-Json
$sample = [ordered]@{
    timestamp = Get-Date -Format o
    cli = (& $exe --version)
    target = $target
    ip = $ip
    off_failure = $off.tls.failure.stage
    on_http = $active.tls.http_status
    on_failure = $active.tls.failure.stage
    control_http = $control.tls.http_status
    unapproved_process_tls = $unapprovedTls
    post_failure = $post.tls.failure.stage
    stats = $stats.stats
}
$sample | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'session.json') -Encoding UTF8
$sample | ConvertTo-Json -Depth 8
if (-not $sample.off_failure -or -not $sample.on_http -or $sample.control_http -ne 200 -or
    -not $sample.post_failure -or $sample.unapproved_process_tls -or
    $stats.stats.split -lt 1 -or $stats.stats.unverified_flow -lt 1 -or $stats.stats.reinjection_failures) {
    throw 'The pilot did not meet the baseline, identity, control, or rollback criteria.'
}
