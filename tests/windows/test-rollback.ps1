#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([string]$Root = (Join-Path $PSScriptRoot '..\..'))

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $root).Path
$launcher = Join-Path $root 'Discord Net.exe'
if (Get-Process 'Discord Net' -ErrorAction SilentlyContinue) { throw 'Close Discord Net before testing.' }
$ui = Start-Process -FilePath $launcher -ArgumentList '/connect' -PassThru -WindowStyle Hidden
$timer = [Diagnostics.Stopwatch]::StartNew()
do {
    Start-Sleep -Milliseconds 300
    $session = Get-CimInstance Win32_Process -Filter "ParentProcessId = $($ui.Id)" |
        Where-Object { $_.ExecutablePath -eq $launcher -and $_.CommandLine -match '/session [a-f0-9]{32} ' } |
        Select-Object -First 1
} until ($session -or $ui.HasExited -or $timer.Elapsed.TotalSeconds -gt 15)
if (!$session) { throw 'Session process missing.' }
$parent = Get-Process -Id $session.ProcessId
$id = [regex]::Match($session.CommandLine, '/session ([a-f0-9]{32}) ').Groups[1].Value
$OutputDirectory = Join-Path $root "measurements\tray-$id"
$readyPath = Join-Path $OutputDirectory 'ready.json'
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
    $workers = @(Get-CimInstance Win32_Process -Filter "ParentProcessId = $($parent.Id)" | Where-Object Name -eq "discord-net.exe" | ForEach-Object { Get-Process -Id $_.ProcessId })
    if ($workers.Count -ne 2) { throw "Expected two workers." }
    $parent.Kill()
    $parent.WaitForExit()
    $timer.Restart()
    do {
        $result.recovered = @(Get-DnsClientNrptRule | Where-Object DisplayName -ceq $ready.marker).Count -eq 0
        $result.workers_stopped = @($workers | Where-Object { -not $_.HasExited }).Count -eq 0
        if ($result.recovered -and $result.workers_stopped) { break }
        Start-Sleep -Milliseconds 250
    } while ($timer.Elapsed.TotalSeconds -lt 18)
    $result.elapsed_ms = $timer.ElapsedMilliseconds
    if (-not ($result.recovered -and $result.workers_stopped)) { throw 'Watchdog recovery was incomplete.' }
} finally {
    if (-not $parent.HasExited) { $parent.Kill(); $parent.WaitForExit() }
    if ($result.had_rule -and -not $result.recovered) { Start-Process -FilePath $launcher -ArgumentList /restore -Wait -WindowStyle Hidden }
    if (-not $ui.HasExited) { $ui.Kill(); $ui.WaitForExit() }
    $result | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OutputDirectory 'session.json') -Encoding UTF8
}
$result | ConvertTo-Json
