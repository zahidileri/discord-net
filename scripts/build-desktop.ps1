param([string]$OutputFile = 'Discord Net.exe')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
try {
    # Attach Windows version information to the shipping Rust executable.
    $metadata = cargo metadata --locked --no-deps --format-version 1 | ConvertFrom-Json
    if ($LASTEXITCODE) { throw 'Cannot read workspace metadata.' }
    $version = ($metadata.packages | Where-Object name -eq 'discord-net').version
    if ($version -notmatch '^(\d+)\.(\d+)\.(\d+)(?:-[a-zA-Z0-9.-]+)?$') { throw 'Invalid product version.' }
    $numeric = "$($Matches[1]),$($Matches[2]),$($Matches[3]),0"
    $rc = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\rc.exe" |
        Sort-Object FullName -Descending | Select-Object -First 1
    if (!$rc) { throw 'Install the Windows SDK with the C++ build tools.' }
    $null = New-Item -ItemType Directory -Force -Path target
    @"
1 VERSIONINFO
FILEVERSION $numeric
PRODUCTVERSION $numeric
FILETYPE 1
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "ProductName", "Discord Net\0"
            VALUE "ProductVersion", "$version\0"
            VALUE "FileDescription", "Discord Net CLI\0"
            VALUE "FileVersion", "$version\0"
            VALUE "OriginalFilename", "discord-net.exe\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"@ | Set-Content target\cli-version.rc -Encoding ascii
    & $rc.FullName /nologo /fo target\cli-version.res target\cli-version.rc
    if ($LASTEXITCODE) { throw 'Could not compile CLI version information.' }
    cargo rustc --locked --release -p discord-net --bin discord-net -- "-C" "link-arg=$root\target\cli-version.res"
    if ($LASTEXITCODE) { throw 'Rust build failed' }
    Add-Type -AssemblyName System.Drawing
    $bitmap = [Drawing.Bitmap]::new(64,64)
    $g = [Drawing.Graphics]::FromImage($bitmap)
    $g.SmoothingMode = 'AntiAlias'
    $bg = [Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(51,65,193))
    $g.FillEllipse($bg,0,0,64,64)
    $pen = [Drawing.Pen]::new([Drawing.Color]::White,6)
    $g.DrawLines($pen,[Drawing.Point[]]@([Drawing.Point]::new(17,44),[Drawing.Point]::new(17,20),[Drawing.Point]::new(46,44),[Drawing.Point]::new(46,20)))
    $green = [Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(99,255,202))
    $g.FillEllipse($green,39,12,14,14)
    $g.FillEllipse($green,10,37,14,14)
    $ico = [Drawing.Icon]::FromHandle($bitmap.GetHicon())
    $stream = [IO.File]::Create((Join-Path $root 'target\tray.ico'))
    try { $ico.Save($stream) } finally {
        $stream.Dispose(); $ico.Dispose(); $g.Dispose(); $pen.Dispose()
        $bg.Dispose(); $green.Dispose(); $bitmap.Dispose()
    }
    $compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    & $compiler /nologo /target:winexe /platform:x64 /optimize+ /win32icon:target\tray.ico /win32manifest:desktop\app.manifest "/out:$OutputFile" /reference:System.Drawing.dll /reference:System.Windows.Forms.dll /reference:System.Management.dll /reference:System.Web.Extensions.dll desktop\Tray.cs desktop\Session.cs desktop\DnsPolicy.cs desktop\UpdateReport.cs
    if ($LASTEXITCODE) { throw 'Desktop build failed' }
} finally { Pop-Location }
