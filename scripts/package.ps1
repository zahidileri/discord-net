[CmdletBinding()]
param([string]$Tag)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
try {
    $version = (Get-Content Cargo.toml -Raw | Select-String '(?m)^version\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
    if ($version -notmatch '^\d+\.\d+\.\d+(-[a-zA-Z0-9.-]+)?$') { throw 'Invalid workspace version.' }
    if ($Tag -and $Tag -cne "v$version") { throw "Expected tag v$version." }

    # Keep the running desktop executable untouched while building the archive.
    & "$PSScriptRoot\build-desktop.ps1" -OutputFile 'target\Discord Net.exe'
    foreach ($path in 'target\Discord Net.exe', 'target\release\discord-net.exe') {
        $info = (Get-Item -LiteralPath $path).VersionInfo
        if ($info.ProductName -cne 'Discord Net' -or $info.ProductVersion -cne $version) {
            throw "Incorrect product name or version in $path"
        }
    }
    $cliVersion = & '.\target\release\discord-net.exe' --version
    if ($LASTEXITCODE -or $cliVersion -cne "discord-net $version") {
        throw 'Desktop, CLI, and workspace versions must match.'
    }

    $metadata = cargo metadata --locked --format-version 1 --filter-platform x86_64-pc-windows-msvc | ConvertFrom-Json
    if ($LASTEXITCODE) { throw 'Cannot read dependency licenses.' }
    $notices = foreach ($pkg in $metadata.packages | Where-Object source | Sort-Object name, version) {
        "$($pkg.name) $($pkg.version) ($($pkg.license))"
        $texts = Get-ChildItem -LiteralPath (Split-Path $pkg.manifest_path) -File |
            Where-Object { $_.Name.ToUpperInvariant() -cmatch '^(LICENSE|LICENCE|COPYING|NOTICE|COPYRIGHT)' } |
            Sort-Object Name
        if (!$texts) { throw "Missing license text for $($pkg.name)" }
        foreach ($text in $texts) {
            $text.Name
            Get-Content -LiteralPath $text.FullName -Raw -Encoding UTF8
        }
    }
    $notices | Set-Content target\THIRD-PARTY-NOTICES.txt -Encoding UTF8
    $files = [ordered]@{
        'LICENSE' = 'LICENSE'
        'THIRD-PARTY-NOTICES.txt' = 'target\THIRD-PARTY-NOTICES.txt'
        'PRIVACY.md' = 'PRIVACY.md'
        'Discord Net.exe' = 'target\Discord Net.exe'
        'START-HERE.txt' = 'START-HERE.txt'
        'target/release/discord-net.exe' = 'target\release\discord-net.exe'
        'vendor/WinDivert/WinDivert.dll' = 'vendor\WinDivert\WinDivert.dll'
        'vendor/WinDivert/WinDivert64.sys' = 'vendor\WinDivert\WinDivert64.sys'
        'vendor/WinDivert/LICENSE-windivert.txt' = 'vendor\WinDivert\LICENSE-windivert.txt'
    }
    $hashes = @{
        'WinDivert.dll' = '6110BFA44667405179C3E15E12AF1B62037E447ED59B054B19042032995E6C7E'
        'WinDivert64.sys' = 'E69B5BA3F0CD6CFB2983E442636E7F0B342B61B15264B0328317D4559C82CF50'
    }
    foreach ($file in $hashes.Keys) {
        if ((Get-FileHash -LiteralPath "vendor\WinDivert\$file").Hash -cne $hashes[$file]) {
            throw "Unexpected WinDivert file: $file"
        }
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = "discord-net-$version-win64.zip"
    $path = Join-Path $root "target\$archive"
    $tmp = Join-Path $root ("target\" + [guid]::NewGuid().ToString('N') + '.zip')
    $zip = [IO.Compression.ZipFile]::Open($tmp, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($name in $files.Keys) {
            $source = Join-Path $root $files[$name]
            if ((Get-Item -LiteralPath $source).Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Unexpected link: $source"
            }
            $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $source, $name)
        }
    } finally { $zip.Dispose() }
    $zip = [IO.Compression.ZipFile]::OpenRead($tmp)
    try {
        if ($zip.Entries.Count -ne $files.Count) { throw 'Unexpected archive contents.' }
        if ($zip.Entries.FullName -match '\.(ps1|psm1|psd1)$') { throw 'The portable runtime must not include PowerShell scripts.' }
        foreach ($name in $files.Keys) {
            $stream = $zip.GetEntry($name).Open()
            try {
                $actual = (Get-FileHash -InputStream $stream).Hash
                if ($actual -cne (Get-FileHash -LiteralPath $files[$name]).Hash) { throw "Hash mismatch: $name" }
            } finally { $stream.Dispose() }
        }
    } finally { $zip.Dispose() }
    Move-Item -LiteralPath $tmp -Destination $path -Force
    $digest = (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant()
    "$digest  $archive" | Set-Content -LiteralPath "$path.sha256" -Encoding ascii
    Write-Output $path
    Write-Output "$path.sha256"
} finally { Pop-Location }
