$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$dir = Join-Path $root ('target\report-test-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $dir
@'
using System;
using System.Web.Script.Serialization;
class ReportTest {
    public static void Main(string[] args) {
        var start = new DateTime(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
        Console.WriteLine(new JavaScriptSerializer().Serialize(UpdateReport.Read(args[0], start, start.AddMinutes(2))));
    }
}
'@ | Set-Content "$dir\Test.cs" -Encoding ascii
& $compiler /nologo "/out:$dir\test.exe" /reference:System.Windows.Forms.dll /reference:System.Web.Extensions.dll "$root\desktop\UpdateReport.cs" "$dir\Test.cs"
if ($LASTEXITCODE) { throw 'Report test build failed.' }
$log = Join-Path $dir 'update.log'
if ((& "$dir\test.exe" $log | ConvertFrom-Json).status -ne 'missing') { throw 'Missing log not reported.' }
@'
[2026-01-01 12:59:59.123456 +03:00] INFO Already up to date
[2026-01-01 13:00:01.000001 +03:00] INFO Requesting manifest for HostIdentifier
[2026-01-01 13:00:02.000002 +03:00] ERROR Failed 0: Reqwest code: 10054, url: https://secret.invalid
[2026-01-01 13:00:03.000003 +03:00] ERROR Failed 1: ConnectionReset C:\private
[2026-01-01 13:00:04.000004 +03:00] ERROR HTTP status: 403
[2026-01-01 13:02:01.000005 +03:00] ERROR timeout
'@ | Set-Content $log -Encoding ascii
$data = & "$dir\test.exe" $log
$counts = ($data | ConvertFrom-Json).counts
if ($counts.manifest_requested -ne 1 -or $counts.connection_reset -ne 2 -or $counts.http_403 -ne 1 -or
    $data -match 'secret|private|up_to_date|timeout') { throw "Unexpected report: $data" }
$data
