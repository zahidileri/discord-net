# Test plan

| Stage | Execution | Expected result |
|---|---|---|
| Offline unit tests | Profile and domain tests | Exact names, subdomains, IDNA, and the trailing root dot are handled correctly. Similar suffixes do not match. |
| Local DNS | Mock resolver on the loopback interface | A/AAAA, RCODE, response validation, and TCP fallback after a truncated UDP response are tested. |
| Local TCP/TLS | Controlled connection on the loopback interface | TCP reachability and the TLS result are evaluated separately. |
| Manual Windows tests | A/AAAA comparison, TLS with normal resolution and a fixed IP, prerequisite checks | Responses and the stage of each failure are recorded. |
| Superonline | First-delivery output, baseline without intervention, and historical reference | Interface, time, IP, upstream, version, command, and raw result are recorded. |

## Historical observations

| Scenario | Observation |
|---|---|
| System DNS | `195.175.254.2` and `2a01:358:4014:a00::3` for `discord.com`. `195.175.254.2` for `gateway.discord.gg`. |
| Comparison with `1.1.1.1` | Responses in the `162.159.x.x` range. |
| Fixed-IP test without intervention | TCP to `162.159.137.232:443` was reachable, and the TLS connection was reset. |
| GoodbyeDPI reference | A fixed-IP HTTPS request succeeded with `-e 2 --reverse-frag`. Startup, messaging, and voice were observed with the DNS redirection profile used for the initial tests. |

Historical IP values are retained as records. New fixed-IP tests use an address selected from the current DNS response.

## Initial live validation

November 10, 2026, 15:29 (Turkey time). Discord Net 0.1.0, Windows x64 build 22631, curl 8.13.0 Schannel, Wi-Fi. Commands, exit codes, and raw JSON were recorded in the local `measurements/20261110-152912/` directory.

| Measurement | Result |
|---|---|
| System DNS for `discord.com` and `gateway.discord.gg` | A `195.175.254.2`, AAAA `2a01:358:4014:a00::3`. |
| The same domains through `1.1.1.1:53` | A records in `162.159.x.x`. For AAAA, RCODE `0` with SOA in the authority section. |
| HTTPS to `discord.com` using system DNS | TCP connected. The connection was reset during TLS. |
| HTTPS to `discord.com` using the current alternate A record `162.159.135.232` | TCP connected. The connection was reset during TLS. |
| `example.com` control target | Certificate-verified TLS and HTTP 200. |

Live GoodbyeDPI comparison and game measurements were pending in this session. Historical GoodbyeDPI results appear in the reference table above.

November 10, 2026, 15:35 (Turkey time). The Discord updater recorded Windows error `10054 (ConnectionReset)` while requesting a manifest from `updates.discord.com`. TCP connected and the connection was reset during TLS both with `diagnose updates.discord.com --json` through system DNS and with `tls-diagnose updates.discord.com --ip 162.159.136.232 --json` using the IPv4 address returned by the alternate resolver at that time. Phase 4 was planned to add the updater's manifest and package download results to this measurement.

## Windows validation procedure

1. Run formatting, Clippy, tests, and the release build on Windows 11 x64 with Rust stable MSVC. When inspecting WinDivert files, record the official distribution version and check the driver signature separately.

   ```powershell
   $driverDir = 'C:\Tools\WinDivert\x64' # Replace with the directory extracted from the official package.
   .\target\release\discord-net.exe status --windivert-dir $driverDir
   Get-AuthenticodeSignature (Join-Path $driverDir 'WinDivert64.sys') |
     Select-Object Status, StatusMessage, SignerCertificate
   ```
2. Capture a baseline while using the Superonline interface. Record the network interface, Windows and curl versions, and running network tools in the session record. The default `upstream` address is `1.1.1.1:53`.

   ```powershell
   $exe = '.\target\release\discord-net.exe'
   $sample = Join-Path '.\measurements' (Get-Date -Format 'yyyyMMdd-HHmmss')
   New-Item -ItemType Directory -Path $sample -Force | Out-Null
   Get-Date -Format o | Set-Content (Join-Path $sample 'timestamp.txt')
   Get-NetAdapter | Where-Object Status -eq Up | Select-Object Name, InterfaceDescription, LinkSpeed |
     Out-File (Join-Path $sample 'adapters.txt')
   & $exe --version | Set-Content (Join-Path $sample 'version.txt')
   & "$env:SystemRoot\System32\curl.exe" --version | Set-Content (Join-Path $sample 'curl-version.txt')
   & $exe status --json | Set-Content (Join-Path $sample 'status.json')
   & $exe diagnose discord.com --json | Set-Content (Join-Path $sample 'discord.json')
   & $exe dns-diagnose gateway.discord.gg --json | Set-Content (Join-Path $sample 'gateway-dns.json')
   & $exe tls-diagnose example.com --json | Set-Content (Join-Path $sample 'control-tls.json')
   ```

3. If the alternate DNS response contains a current A or AAAA address for `discord.com`, run a fixed-IP test with the same hostname. Test IPv4 and IPv6 addresses separately. This example selects the first suitable A record.

   ```powershell
   $baseline = Get-Content (Join-Path $sample 'discord.json') -Raw | ConvertFrom-Json
   $address = $baseline.dns.alternate.records |
     Where-Object { $_.section -eq 'answer' -and $_.record_type -eq 'A' } |
     Select-Object -First 1 -ExpandProperty data
   if ($address) {
     & $exe tls-diagnose discord.com --ip $address --json |
       Set-Content (Join-Path $sample 'fixed-ip-tls.json')
   }
   ```

4. In a separate controlled session, repeat the measurement with the same target and IP if using the existing GoodbyeDPI reference. Record the version and command. See [Historical observations](#historical-observations) for the baseline.
5. Compare `windows_status`, `response_code`, records, and the TLS failure stage. Measurements with exit code `1` also provide data about network behavior at that time. Game isolation and Discord desktop functions are measured in separate sessions in later phases.

Rollback for the first delivery consisted of closing the CLI and optionally removing build output. Network diagnostics can run independently of WinDivert or GoodbyeDPI.

## Active pilot validation

November 10, 2026, Windows 11 x64 build 22631. SHA-256 hashes of the GoodbyeDPI `release-0.2.3rc3-turkey` binaries matched the published archive. Windows accepted the WinDivert driver signature. FFI sizes and bitfields were compared against `tests/windows/windivert-abi.c`, compiled with MSVC from the WinDivert 2.2.2 C header, and against Rust tests.

| Test | Observed result | Local record |
|---|---|---|
| GoodbyeDPI reference | TLS to the same `updates.discord.com` IPv4 address was reset with the reference off. With it on, the HTTPS root request returned 404. The control target worked. | `measurements/reference-live/` |
| Passive FLOW and active TLS | Passive observation reported the Windows curl PID and five-tuple. The active pilot obtained certificate-verified TLS and HTTP 404 at the same update IP. The control returned HTTP 200. After the pilot stopped, fixed-IP TLS was reset again. | `measurements/pilot-suite/test-tls-pilot/` |
| Scoped DoH and NRPT | Windows DNS obtained the loopback listener's A records for `discord.com` and `updates.discord.com`. `example.com` resolved before, during, and after the test. The temporary rule was removed. | `measurements/nrpt-ipv6-live/nrpt.json` |
| Combined session | `discord.com` returned HTTP 200, the update and gateway roots returned TLS + HTTP 404, and `example.com` returned HTTP 200. `Discord.exe` 1.0.9266 opened a responsive main window. | `measurements/combined-20261110-160102/` |
| Combined shutdown | Pilot NRPT rule count was 0. Fixed-IP TLS resets returned at the update endpoint. The network worker split 4 of 24 candidates, passed 20 through unchanged, and recorded no reinjection errors. | `measurements/combined-20261110-160102/client-check.json` |
| Manifest and WebSocket | The update manifest returned HTTP 200 with a temporary test identity. The gateway upgrade request returned HTTP 101. | `measurements/desktop-20261110-161012/desktop-check.json` |
| Discord processes only | The client opened a responsive window. Fifteen Discord flows were observed and one ClientHello was split. Fourteen candidates that did not meet safe splitting conditions passed through unchanged. No Gateway `READY` or `RESUMED` event was observed for this startup. | `measurements/app-only-20261110-161352/` |
| Unauthorized-process check on the final binary | A PowerShell TLS request using the same IP and SNI was left unchanged. One eligible curl packet was split, and one unauthorized packet passed through unchanged. | `measurements/release-verification/session.json` |
| Forced shutdown | The test terminated the controller it had started. The watchdog removed the NRPT rule and both workers wrote shutdown counters. Total time was 544 ms. | `measurements/final-windows/test-rollback/session.json` |

The combined test launched the existing Discord installation. Installation of a new update package and a Gateway `READY` event for that startup were not observed. Messaging, voice calls, and screen sharing were not tested in that session. Game acceptance measurements require 30 independent game sessions, network transitions, and anti-cheat compatibility checks. Windows service implementation belongs to the productization phase.

One automated DNS/TCP test encountered a transient read timeout. Repeating the targeted test 120 times and the complete DNS test suite 100 times succeeded. Query identity and response stage were added to the test's failure output. The cause of the isolated failure remains unresolved.

After building, the live tests can be run separately in elevated PowerShell. Each script cleans up the temporary test process it started and the rule it created.

```powershell
.\tests\windows\compare-goodbyedpi.ps1
.\tests\windows\test-tls-pilot.ps1
.\tests\windows\test-nrpt.ps1
.\tests\windows\test-rollback.ps1
```

## December 12, 2026, Superonline

| Attempt | Result |
|---|---|
| Discord Net, default splitting and splitting in the middle of SNI | The updater failed despite 6 and 7 processed connections, respectively. Windows 10054 was recorded in the first session. There were no DNS upstream errors. |
| Fixed IP, two split positions, and two send orders | All 8 requests returned curl 35. Eight test packets were processed, with 0 splits for the Discord application and 0 reinjection errors. |
| GoodbyeDPI reference and Alternative3 | TLS was reset. Alternative5 timed out. |
| GoodbyeDPI default and Alternative4 | `discord.com` returned HTTP 200, and the `updates.discord.com` root path returned HTTP 404. A root-path measurement does not test the update manifest. |
| Alternative4, separate desktop test | Update check at 06.12.00, launching at 06.12.01, Gateway READY and CONNECTION_OPEN at 06.12.05. The user confirmed startup. The reference process stopped at the end of the 42-second test. |

Run comparisons separately in administrator PowerShell. Reference profiles can affect system-wide DNS and network traffic. Close other WinDivert clients first. Process and module checks cannot detect every open driver handle.

```powershell
.\tests\windows\compare-goodbyedpi.ps1 -ComparePresets
.\tests\windows\compare-goodbyedpi.ps1 -Alternative4 -HoldSeconds 42
.\tests\windows\test-tls-pilot.ps1 -CompareOrder
```

Comparison script exit codes indicate that measurement completed. Check HTTP and TLS results in the JSON files. Local measurements are in the `resume-20261212-060627`, `resume-20261212-060826`, `compare-goodbyedpi-20261212-061034`, `desktop-alt4-20261212-061142`, and `test-tls-pilot-20261212-061328` folders under `measurements`.

## Independent engine, December 12, 2026

With GoodbyeDPI stopped and test-curl permission disabled, two desktop launches reached Gateway READY. The first attempt completed between 06.24.23 and 06.24.28. The final build removed the FLOW time tolerance. Version 0.2.0-alpha.2 recorded an update check at 06.27.38,447, launching at 06.27.39,215, and READY at 06.27.42,875. Message content from application startup was not recorded.

In the final session, 6 first packets were split across 16 Discord flows. In four cases, the record spanned multiple TCP packets. The remaining 10 incomplete records passed through unchanged. Fifteen DNS requests produced no upstream errors. These observations do not establish that every connection worked or that every launch will succeed.

Forty-two local tests, one live DoH test, Clippy, and formatting checks passed. The unauthorized PowerShell connection was left unchanged. The test curl connection received 404 from the updater root path. The control returned 200. NRPT rollback was verified. After the launcher was forcibly terminated, both workers stopped and the rule was removed within 544 ms.

Local report folders are `measurements/independent-20261212-062413`, `independent-20261212-062730`, `final-test-tls-pilot-20261212-062514`, `final-test-nrpt-20261212-062536`, and `final-test-rollback-20261212-062711`.

## 0.2.0-alpha.3 desktop

Connect started both workers without a duration limit. After the Disconnect signal, both workers wrote their statistics and exited, and the active Discord DNS rule count reached zero. The window remained responsive. In a separate test, the rule had been removed and both workers had stopped 535 ms after forced termination of the launcher without a duration limit. Forty-four local tests and Clippy passed. History cleanup with 32,768 closed connection records and rejection of stale events were also tested. Long-term durability of the unlimited mode was not measured.

## December 12, 2026 — Independent WinDivert loading

The Windows service and event log source now point to `vendor/WinDivert/WinDivert64.sys` inside the project. WinDivert is loaded when needed through [its own installation mechanism](https://reqrypt.org/windivert-doc.html#installing). The Windows service registration is temporary. During the first load, the Windows prefix on the event log path affected comparison. After path normalization, the second removal and reload succeeded. The old folder was not deleted.

- `measurements/test-driver-reload-20261212-064745/session.json` verified the idle state, removal, driver path, and event log path.
- `measurements/driver-live-20261212-064751` recorded 13 DNS queries, 3 Discord TLS splits, and zero reinjection errors. Discord progressed from the update check at 06.47.58,234 to Gateway READY at 06.48.01,793.
- DLL, SYS, and launcher hashes in the distribution ZIP matched local files. The computer was not restarted.

To repeat the maintenance test, first close all WinDivert clients. This procedure stops the temporary system driver and reloads the project copy. It is unnecessary during normal use.

```powershell
cargo build --release --locked
cargo build --release --locked -p discord-net-windivert --example driver_idle
.\tests\windows\test-driver-reload.ps1
```

## December 12, 2026 — After removing the project's GoodbyeDPI folder

The project's `goodbyedpi-0.2.3rc3-turkey` folder was removed. Testing preserved the copy in the Documents folder. The WinDivert service was stopped and reloaded from `vendor/WinDivert`. The driver and event log source pointed to the local SYS file. Connect opened a session without a duration limit in desktop application 0.2.0-alpha.4. Discord reached Gateway READY 3.673 seconds after the update check. Fifteen DNS queries produced no upstream errors. Three Discord TLS connections were processed, with no packet send errors. After Disconnect, both workers closed and no temporary Discord DNS rule remained. Forty-four local tests, the build, formatting checks, and Clippy passed.

Local records are in `measurements/test-driver-reload-20261212-064943` and `measurements/tray-e589360118c14a8da034173dda016950`. Only the optional GoodbyeDPI comparison test requires the old package.

## English desktop release 0.2.0-alpha.5

The desktop Connect action started both workers with no time limit. The local listener handled one DNS request with no upstream errors. Disconnect stopped both workers, removed the effective Discord DNS rule, and left the window responsive. This check covered the session lifecycle. It did not repeat the Discord sign-in test. All 44 local tests, formatting, and Clippy passed.
