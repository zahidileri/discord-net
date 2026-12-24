# Discord Net

[![Download for Windows x64](https://img.shields.io/badge/Download-Windows%20x64-5865F2?style=for-the-badge)](https://github.com/zahidileri/discord-net/releases/download/v0.2.0-alpha.8/discord-net-0.2.0-alpha.8-win64.zip)

Discord Net is a small Windows 11 x64 app that manages DNS and TLS connections for Discord. It runs in the system tray until you disconnect.

## Get started

1. Click **Download** above for the latest portable ZIP, including pre-releases. See [Releases](https://github.com/zahidileri/discord-net/releases) for checksums and older versions.
2. Extract the entire ZIP to a writable folder. No installation is required.
3. Open **Discord Net.exe**, select **Connect**, and approve the Windows administrator prompt.
4. When you see **Services ready** (**Connected** in alpha.6), open Discord. This confirms local setup only.

Minimize the app to keep it running. Double-click the tray icon to reopen it. **Disconnect** stops the session. **Exit** also closes the app.

## If Discord shows Update Failed

Fully quit Discord, connect Discord Net, then reopen Discord. If the update fails again, select **Disconnect** and keep Discord Net open. Right-click its tray icon and choose **Create update report** (alpha.8 or later).

With your permission, Discord Net reads local Discord Stable updater logs and saves a summary for that session. Review `update-report.json`, `dns.jsonl` and `tls.jsonl` before sharing them. Nothing is uploaded automatically.

## Before you connect

This experimental app loads the WinDivert driver and temporarily changes Windows DNS rules. Queries for Discord domains from all apps using the Windows resolver go to Cloudflare over HTTPS. Discord Net also splits selected Discord TLS handshakes to work around network filtering. **Disconnect** removes the temporary DNS rules. To uninstall, exit the app and delete the extracted folder.

The current Windows executables are unsigned. Read the [Code signing policy](CODE_SIGNING.md), [Privacy policy](PRIVACY.md) and [Security policy](SECURITY.md).

Discord Net is available under the [MIT License](LICENSE). [WinDivert](https://reqrypt.org/windivert.html) retains its [own license](vendor/WinDivert/LICENSE-windivert.txt).

[Build and troubleshooting guide](docs/development.md) · [Test results](docs/test-matrix.md)
