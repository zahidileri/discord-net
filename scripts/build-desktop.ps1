param([string]$OutputFile = 'Discord Net.exe')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
try {
    cargo build --locked --release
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
    & $compiler /nologo /target:winexe /platform:x64 /optimize+ /win32icon:target\tray.ico /win32manifest:desktop\app.manifest "/out:$OutputFile" /reference:System.Drawing.dll /reference:System.Windows.Forms.dll /reference:System.Management.dll /reference:System.Web.Extensions.dll desktop\Tray.cs desktop\Session.cs desktop\DnsPolicy.cs
    if ($LASTEXITCODE) { throw 'Desktop build failed' }
} finally { Pop-Location }
