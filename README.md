# Discord Net

[![Download for Windows x64](https://img.shields.io/badge/Download-Windows%20x64-5865F2?style=for-the-badge)](https://github.com/zahidileri/discord-net/releases/download/v0.2.0-alpha.6/discord-net-0.2.0-alpha.6-win64.zip)

Discord Net is a small Windows 11 x64 app that manages DNS and TLS connections for Discord. It runs in the system tray until you disconnect.

## Get started

1. Click **Download** above for the latest portable ZIP, including pre-releases. See [Releases](https://github.com/zahidileri/discord-net/releases) for checksums and older versions.
2. Extract the entire ZIP to a writable folder. No installation is required.
3. Open **Discord Net.exe**, select **Connect**, and approve the Windows administrator prompt.
4. When you see **Connected**, open Discord.

Minimize the app to keep it running. Double-click the tray icon to reopen it. **Disconnect** stops the session. **Exit** also closes the app.

## Before you connect

This is an experimental release. It uses the included WinDivert driver and temporarily changes Windows DNS rules for Discord domains. These rules also apply to other apps using the Windows resolver. Disconnecting removes them.

[Build and troubleshooting guide](docs/development.md) · [Test results](docs/test-matrix.md)
