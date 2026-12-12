# Discord Net

Discord Net is a small Windows 11 x64 app that manages DNS and TLS connections for Discord. It runs in the system tray until you disconnect.

## Get started

1. Open [Releases](https://github.com/zahidileri/discord-net/releases). Under **Assets**, download the file ending in **`-win64.zip`**. The **Source code** archives are for developers.
2. Extract the entire ZIP to a writable folder. No installation is required.
3. Open **Discord Net.exe**, select **Connect**, and approve the Windows administrator prompt.
4. When you see **Connected**, open Discord.

Minimize the app to keep it running. Double-click the tray icon to reopen it. **Disconnect** stops the session. **Exit** also closes the app.

## Before you connect

This is an experimental release. It uses the included WinDivert driver and temporarily changes Windows DNS rules for Discord domains. These rules also apply to other apps using the Windows resolver. Disconnecting removes them.

[Build and troubleshooting guide](docs/development.md) · [Test results](docs/test-matrix.md)
