# Developer guide

## Portable releases

Run `./scripts/package.ps1` with PowerShell from the project root on Windows x64. The script builds the desktop app and CLI, checks the driver hashes, and writes a portable ZIP and SHA-256 checksum to `target/`. Only explicitly listed runtime files are included. The desktop app and CLI must report the same version as the Cargo workspace.

To prepare a GitHub release, update the versions in `Cargo.toml`, `Cargo.lock`, `desktop/Tray.cs`, and `desktop/app.manifest`. Commit the reviewed code, then push a tag matching the workspace version with a leading `v`, such as `v0.2.0-alpha.5`. The release workflow runs tests and creates a **draft** with the ZIP and checksum. Tags with a hyphen are marked as prereleases. Review the draft and test the downloaded files on a clean Windows machine before publishing.

The launcher uses Windows PowerShell. Local execution policies can block downloaded scripts. Keep system protections enabled and check script signing requirements before distributing to managed devices.

## How it works

Windows Name Resolution Policy Table (NRPT) rules send queries for the six [profile domains](../config/default.example.toml) and their subdomains to a local DNS listener on `[::1]:53`. This applies to all applications using the Windows resolver. The listener forwards supported queries to Cloudflare over DNS over HTTPS (DoH) with certificate verification.

The TLS worker checks outbound TCP traffic on port 443 for Discord endpoint addresses resolved at startup. It checks the process path, creation time, current TCP owner, and visible server name before splitting a ClientHello. For a ClientHello spanning multiple segments, the first segment must contain the complete server name. Complete records with ECH and UDP traffic pass through unchanged. The extra TLS packet uses an estimated hop limit. Asymmetric routes can make this estimate inaccurate and a connection may need to retry.

The Windows desktop client reached Gateway `READY` on the tested connection on December 12, 2026. Previous tests also verified DNS, TLS, the update manifest, the Gateway WebSocket handshake, and rollback. Update package installation, voice, screen sharing, gaming performance, and long-running stability still need testing. See the [Windows test results](test-matrix.md) and [pilot architecture](adr-0002.md).

## Build on Windows

Install the stable MSVC Rust toolchain and the Visual Studio **Desktop development with C++** workload. The desktop build uses the Windows .NET Framework C# compiler. TLS diagnostics use the system copy of `curl.exe` and the Windows certificate store. See [Rust on Windows](https://learn.microsoft.com/en-us/windows/dev-environment/rust/setup) and [Windows curl](https://learn.microsoft.com/en-us/windows/curl/).

From the source directory, run the following in PowerShell with the desktop app closed.

```powershell
rustup show
.\scripts\build-desktop.ps1
.\target\release\discord-net.exe --help
```

## Command line

Run diagnostics from a regular PowerShell window. The `status` command reports elevation and can inspect the PE architecture of `WinDivert.dll` and `WinDivert64.sys`. Driver signatures, version compatibility, and loading require separate checks. See the [WinDivert documentation](https://www.reqrypt.org/windivert-doc.html).

```powershell
$exe = '.\target\release\discord-net.exe'
& $exe status --windivert-dir .\vendor\WinDivert
& $exe dns-diagnose discord.com
& $exe tls-diagnose discord.com
& $exe diagnose gateway.discord.gg --json
```

`dns-diagnose` compares Windows and alternate A and AAAA results. It reports Windows `DNS_STATUS` and the alternate server's wire `RCODE` separately, including TTLs and CNAMEs when available. The alternate query uses plaintext UDP and retries over TCP if the response is truncated. The profile timeout applies separately to each alternate record type and each HTTPS probe. Windows controls system DNS timing. See the [Windows DNS API](https://learn.microsoft.com/en-us/windows/win32/api/windns/nf-windns-dnsquery_w).

`tls-diagnose` makes a direct HTTPS HEAD request and reports DNS, TCP, and verified TLS timings separately. With `--ip`, the TCP connection uses the specified address while TLS still verifies the requested hostname. A completed handshake is reported even if the HTTP request fails. The output includes the HTTP status when available. See [curl options](https://curl.se/docs/manpage.html).

| Exit code | Diagnostic result |
|---|---|
| `0` | Measurements completed. TLS commands completed a verified handshake. DNS answers can be negative. |
| `1` | A prerequisite check, DNS query, or TLS handshake failed. The report includes partial results. |
| `2` | An argument, profile, or output error occurred. |

### Profile

The default profile is embedded in the executable. To try local settings, copy the example and pass the copy to the CLI.

```powershell
Copy-Item .\config\default.example.toml .\config\local.toml
& $exe --config .\config\local.toml dns-diagnose discord.com
```

Each `domains` entry matches the exact domain and its subdomains at a dot boundary. For example, `discord.com` matches `cdn.discord.com` and excludes `notdiscord.com`. A CNAME target does not expand the policy. Diagnostics also accept unrelated domains for control measurements and report whether each name matches. The `upstream` setting specifies an IP address and port for diagnostic comparisons. Set `timeout_ms` between 100 and 30,000 milliseconds.

### Elevated sessions and recovery

Use an administrator PowerShell window for the following commands. The first observes connection metadata for 30 seconds. The second starts a five-minute session. Omit `-Seconds` to run until you press Ctrl+C.

```powershell
.\target\release\discord-net.exe observe --windivert-dir .\vendor\WinDivert --seconds 30
.\scripts\discord-net.ps1 -Seconds 300
```

The launcher uses the CLI to verify the SHA-256 hashes of the WinDivert files in `vendor\WinDivert`. Wait for `Discord Net is ready` before opening Discord as a normal user. On exit, the launcher removes its DNS rule and drains the packet queue. A separate watchdog handles unexpected launcher termination. If an abrupt reboot leaves a rule behind, run the following from an administrator PowerShell window.

```powershell
.\scripts\discord-net.ps1 -Restore
```

## Verification

```powershell
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

[Windows test procedure and results](test-matrix.md) · [Architecture and milestones](adr-0001.md)
