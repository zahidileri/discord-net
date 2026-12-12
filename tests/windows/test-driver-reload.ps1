#Requires -RunAsAdministrator
[CmdletBinding()]
param([string]$OutputDirectory)
$ErrorActionPreference='Stop'
$root=(Resolve-Path "$PSScriptRoot\..\..").Path
$driver=Join-Path $root 'vendor\WinDivert'
$sys=Join-Path $driver 'WinDivert64.sys'
$exe=Join-Path $root 'target\release\discord-net.exe'
$idle=Join-Path $root 'target\release\examples\driver_idle.exe'
if (!$OutputDirectory) { $OutputDirectory=Join-Path $root ('measurements\driver-'+(Get-Date -Format yyyyMMdd-HHmmss)) }
$null=New-Item -ItemType Directory -Path $OutputDirectory
$key='HKLM:\SYSTEM\CurrentControlSet\Services\WinDivert'
$logKey='HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\System\WinDivert'
$report=[ordered]@{ success=$false; stage='preflight' }
function Convert-DriverPath([string]$path) {
    if ($path.StartsWith('\??\') -or $path.StartsWith('\\?\')) { $path=$path.Substring(4) }
    return [IO.Path]::GetFullPath($path)
}
function Get-DriverPath {
    return Convert-DriverPath (Get-ItemProperty -LiteralPath $key -Name ImagePath).ImagePath
}
function Assert-Idle {
    if (Get-Process goodbyedpi,discord-net,winws -ErrorAction SilentlyContinue) { throw 'A client is running.' }
    & $idle $driver 2>&1 | Out-File "$OutputDirectory\idle.txt" -Append
    if ($LASTEXITCODE) { throw 'Driver not idle or REFLECT check failed.' }
}
function Start-LocalDriver {
    & $exe observe --windivert-dir $driver --seconds 1 2>&1 | Out-File "$OutputDirectory\observe.txt" -Append
    if ($LASTEXITCODE) { throw 'Local driver load failed' }
    $report.image=Get-DriverPath
    $report.event_source=Convert-DriverPath (Get-ItemProperty -LiteralPath $logKey).EventMessageFile
    $report.state=(Get-CimInstance Win32_SystemDriver -Filter "Name='WinDivert'").State
    if ($report.image -ne $sys -or $report.state -ne 'Running') {throw 'Unexpected driver path or state'}
    if ($report.event_source -ne $sys) {throw 'Unexpected event source path'}
}
$mutex=[Threading.Mutex]::new($false,'Global\DiscordNetPilot')
$locked=$false
try {
    $locked=$mutex.WaitOne(0)
    if (!$locked) {throw 'Discord Net busy'}
    $expected='E69B5BA3F0CD6CFB2983E442636E7F0B342B61B15264B0328317D4559C82CF50'
    if ((Get-FileHash $sys).Hash -ne $expected -or (Get-AuthenticodeSignature $sys).Status -ne 'Valid' -or
        (Get-FileHash "$driver\WinDivert.dll").Hash -ne '6110BFA44667405179C3E15E12AF1B62037E447ED59B054B19042032995E6C7E') {throw 'Package check failed'}
    if (Get-Process goodbyedpi,discord-net,winws -ErrorAction SilentlyContinue) {throw 'A client is running'}
    if (Test-Path $key) {
        $old=Get-DriverPath
        $report.previous=$old
        $service=Get-ItemProperty -LiteralPath $key
        if ($old -ne $sys -and $old -notmatch '\\goodbyedpi-0\.2\.3rc3-turkey\\x86_64\\WinDivert64\.sys$') {throw 'Unrelated driver path'}
        if ($service.DeleteFlag -ne 1 -or $service.Type -ne 1 -or $service.Start -ne 4 -or
            (Get-FileHash -LiteralPath $old).Hash -ne $expected) {throw 'Not the expected temporary driver'}
        $report.stage='idle'
        Assert-Idle
        $report.idle_verified=$true
        $report.stage='unload'
        if ((Get-DriverPath) -ne $old) {throw 'Driver changed'}
        & "$env:SystemRoot\System32\sc.exe" stop WinDivert | Out-File "$OutputDirectory\stop.txt"
        if ($LASTEXITCODE) {throw "Driver stop failed $LASTEXITCODE"}
        $timer=[Diagnostics.Stopwatch]::StartNew()
        while ((Test-Path $key) -and $timer.Elapsed.TotalSeconds -lt 10) { Start-Sleep -Milliseconds 150 }
        if (Test-Path $key) {throw 'SCM has not released the temporary service'}
        $report.unloaded=$true
    }
    $report.stage='load-local'
    Start-LocalDriver
    $report.stage='verify'
    Assert-Idle
    $report.success=$true
    $report.stage='done'
} catch {
    $report.error=$_.Exception.Message
    throw
} finally {
    if ($locked) {$mutex.ReleaseMutex()}
    $mutex.Dispose()
    $report | ConvertTo-Json | Set-Content "$OutputDirectory\session.json" -Encoding UTF8
}
