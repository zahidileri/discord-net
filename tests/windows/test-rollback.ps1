#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([string]$OutputDirectory)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$launcher = Join-Path $root 'scripts\discord-net.ps1'
if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path $root ('measurements\rollback-' + (Get-Date -Format 'yyyyMMdd-HHmmssfff'))
}
$null = New-Item -ItemType Directory -Path $OutputDirectory -Force
$readyPath = Join-Path $OutputDirectory 'ready.json'
if (Test-Path -LiteralPath $readyPath) { throw 'Use a fresh result directory.' }
$ps = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$parent = Start-Process -FilePath $ps -ArgumentList @('-NoProfile', '-NonInteractive', '-File',
    "`"$launcher`"", '-OutputDirectory', "`"$OutputDirectory`"") `
    -WindowStyle Hidden -PassThru -RedirectStandardError (Join-Path $OutputDirectory 'harness-error.txt')
$null = $parent.Handle
$result = [ordered]@{ timestamp = Get-Date -Format o; had_rule = $false; recovered = $false; workers_stopped = $false }
try {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (-not (Test-Path -LiteralPath $readyPath) -and -not $parent.HasExited -and $timer.Elapsed.TotalSeconds -lt 55) {
        Start-Sleep -Milliseconds 100
    }
    if (-not (Test-Path -LiteralPath $readyPath)) { throw 'Pilot did not become ready.' }
    $ready = Get-Content -LiteralPath $readyPath -Raw | ConvertFrom-Json
    $result.had_rule = @(Get-DnsClientNrptRule | Where-Object DisplayName -ceq $ready.marker).Count -eq 1
    if (-not $result.had_rule) { throw 'Pilot NRPT rule was absent.' }

    # Kill only the parent process this test started. Its independent watchdog should clean up.
    $parent.Kill()
    $parent.WaitForExit()
    $timer.Restart()
    do {
        $result.recovered = @(Get-DnsClientNrptRule | Where-Object DisplayName -ceq $ready.marker).Count -eq 0
        $finished = @(foreach ($worker in @('dns', 'tls')) {
            $path = Join-Path $OutputDirectory "$worker.jsonl"
            $last = Get-Content -LiteralPath $path -Tail 1 -ErrorAction SilentlyContinue
            if ($last -and ($last | ConvertFrom-Json).event -eq 'stats') { $worker }
        })
        $result.workers_stopped = $finished.Count -eq 2
        if ($result.recovered -and $result.workers_stopped) { break }
        Start-Sleep -Milliseconds 250
    } while ($timer.Elapsed.TotalSeconds -lt 18)
    $result.elapsed_ms = $timer.ElapsedMilliseconds
    if (-not ($result.recovered -and $result.workers_stopped)) { throw 'Watchdog recovery was incomplete.' }
} finally {
    if (-not $parent.HasExited) { $parent.Kill(); $parent.WaitForExit() }
    if ($result.had_rule -and -not $result.recovered) { & $launcher -Restore }
    $result | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OutputDirectory 'session.json') -Encoding UTF8
}
$result | ConvertTo-Json
