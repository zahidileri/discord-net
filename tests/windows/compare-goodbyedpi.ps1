#Requires -RunAsAdministrator
[CmdletBinding(DefaultParameterSetName='Desktop')]
param(
    [string]$OutputDirectory,
    [Parameter(ParameterSetName='Matrix')][switch]$ComparePresets,
    [Parameter(ParameterSetName='Desktop')][switch]$Alternative4,
    [Parameter(ParameterSetName='Desktop')][ValidateRange(0, 180)][int]$HoldSeconds = 0
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$package = Join-Path $root 'goodbyedpi-0.2.3rc3-turkey\x86_64'
$exe = Join-Path $root 'target\release\discord-net.exe'
if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path $root ('measurements\reference-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
}
$files = @{
    'goodbyedpi.exe' = '8D412B094BB9C137FF25BA9A794D1122ECC84BB776DEBFF6C249723A13CC31CD'
    'WinDivert.dll' = '6110BFA44667405179C3E15E12AF1B62037E447ED59B054B19042032995E6C7E'
    'WinDivert64.sys' = 'E69B5BA3F0CD6CFB2983E442636E7F0B342B61B15264B0328317D4559C82CF50'
    'discord-domains.txt' = '7A1F1D92C131403DEA60755D1F07374516164E02B1A6D03A5B31E6F702D97DAE'
}
foreach ($entry in $files.GetEnumerator()) {
    if ((Get-FileHash -LiteralPath (Join-Path $package $entry.Key)).Hash -ne $entry.Value) {
        throw "Reference package SHA-256 verification failed ($($entry.Key))."
    }
}
if ((Get-AuthenticodeSignature -LiteralPath (Join-Path $package 'WinDivert64.sys')).Status -ne 'Valid') {
    throw 'Could not verify the signature of the reference WinDivert driver.'
}
if ((Get-Process goodbyedpi,discord-net,winws -ErrorAction SilentlyContinue) -or
    (Get-Process | Where-Object { $_.Modules.ModuleName -contains 'WinDivert.dll' })) {
    throw 'Close active GoodbyeDPI or WinDivert clients before running the reference test.'
}
# The service can outlive the client. Refuse unknown driver images.
foreach ($service in Get-CimInstance Win32_SystemDriver -Filter "Name LIKE 'WinDivert%' AND State = 'Running'") {
    $image = $service.PathName -replace '^\\\?\?\\', ''
    if ((Get-FileHash -LiteralPath $image).Hash -ne $files['WinDivert64.sys']) {
        throw 'Unknown running WinDivert driver.'
    }
}
$null = Get-Item -LiteralPath $exe
$null = New-Item -ItemType Directory -Path $OutputDirectory -Force
$metadata = [ordered]@{
    timestamp = Get-Date -Format o
    cli = (& $exe --version)
    windows = [Environment]::OSVersion.Version.ToString()
    reference = 'release-0.2.3rc3-turkey'
    sha256 = $files
    probes = [ordered]@{}
}

function Invoke-Probe([string]$Name, [string[]]$ProbeArgs) {
    $raw = & $exe @ProbeArgs --json
    $probeExit = $LASTEXITCODE
    $raw | Set-Content -LiteralPath (Join-Path $OutputDirectory "$Name.json") -Encoding UTF8
    $metadata.probes[$Name] = @{ arguments = $ProbeArgs; exit_code = $probeExit }
    return ($raw -join "`n" | ConvertFrom-Json)
}

$reference = $null
try {
    $dns = Invoke-Probe 'off-updater' @('diagnose', 'updates.discord.com')
    $ip = $dns.dns.alternate | ForEach-Object { $_.records } |
        Where-Object { $_.section -eq 'answer' -and $_.record_type -eq 'A' } |
        Select-Object -First 1 -ExpandProperty data
    if (-not $ip) { throw 'Could not resolve an A record for the fixed-IP test.' }
    $null = Invoke-Probe 'off-updater-fixed' @('tls-diagnose', 'updates.discord.com', '--ip', $ip)
    $null = Invoke-Probe 'off-control' @('tls-diagnose', 'example.com')

    $dnsOptions = @('--dns-addr', '77.88.8.8', '--dns-port', '1253',
        '--dnsv6-addr', '2a02:6b8::feed:0ff', '--dnsv6-port', '1253')
    $referenceArgs = @('-e', '2', '--reverse-frag', '--max-payload', '1200', '--blacklist',
        'discord-domains.txt') + $dnsOptions
    if ($Alternative4) { $referenceArgs = @('-5') + $dnsOptions }
    $metadata.reference_arguments = $referenceArgs
    $reference = Start-Process -FilePath (Join-Path $package 'goodbyedpi.exe') -WorkingDirectory $package `
        -ArgumentList $referenceArgs -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $OutputDirectory 'reference-stdout.txt') `
        -RedirectStandardError (Join-Path $OutputDirectory 'reference-stderr.txt')
    Start-Sleep -Milliseconds 1000
    if ($reference.HasExited) { throw "Could not start GoodbyeDPI ($($reference.ExitCode))." }

    Clear-DnsClientCache
    $null = Invoke-Probe 'on-updater-fixed' @('tls-diagnose', 'updates.discord.com', '--ip', $ip)
    $null = Invoke-Probe 'on-updater' @('diagnose', 'updates.discord.com')
    $null = Invoke-Probe 'on-discord' @('diagnose', 'discord.com')
    $null = Invoke-Probe 'on-control' @('tls-diagnose', 'example.com')
    if ($ComparePresets) {
        $reference.Kill()
        $reference.WaitForExit()
        $presets = [ordered]@{
            default = @('-5','--set-ttl','5')
            alternative4 = @('-5')
            alternative5 = @('-9')
            alternative3 = @('--set-ttl','3')
        }
        foreach ($key in $presets.Keys) {
            $options = $presets[$key] + $dnsOptions
            $metadata[$key] = $options
            $reference = Start-Process -FilePath (Join-Path $package 'goodbyedpi.exe') -WorkingDirectory $package `
                -ArgumentList $options -PassThru -WindowStyle Hidden
            Start-Sleep -Milliseconds 1000
            if ($reference.HasExited) { throw "Preset $key failed to start" }
            Clear-DnsClientCache
            $null = Invoke-Probe "$key-updater" @('tls-diagnose','updates.discord.com','--ip',$ip)
            $null = Invoke-Probe "$key-discord" @('tls-diagnose','discord.com','--ip',$ip)
            $reference.Kill()
            $reference.WaitForExit()
        }
    }
    if ($HoldSeconds) {
        Get-Date -Format o | Set-Content -LiteralPath (Join-Path $OutputDirectory 'reference-ready.txt')
        Start-Sleep -Seconds $HoldSeconds
    }
} finally {
    if ($reference -and -not $reference.HasExited) {
        $reference.Kill()
        $reference.WaitForExit()
    }
    if ($reference) { Clear-DnsClientCache }
    $metadata | ConvertTo-Json -Depth 8 |
        Set-Content -LiteralPath (Join-Path $OutputDirectory 'session.json') -Encoding UTF8
}

Write-Output $OutputDirectory
