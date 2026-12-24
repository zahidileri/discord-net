# Privacy policy

Discord Net has no analytics service or automatic log upload. It runs on Windows and needs administrator approval to load WinDivert and apply temporary DNS rules.

## While connected

- Windows sends queries for the configured Discord domains and their subdomains to a local DNS listener. This affects **all applications using the Windows resolver**. The listener forwards supported queries to [Cloudflare's public DNS resolver](https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/) over HTTPS. Cloudflare receives the requested names and the connection's public IP address. The app also resolves selected Discord endpoints at startup.
- WinDivert allows local inspection of packet headers, connection ownership and TLS handshake metadata. Discord Net can split selected Discord TLS handshakes and send synthetic TLS records to work around network filtering. It does not decrypt Discord messages. Discord connections remain subject to [Discord's privacy policy](https://discord.com/privacy).
- Optional command-line diagnostics may query the Windows resolver and a configured DNS server or contact a requested host over HTTPS. Diagnostic DNS queries can use unencrypted UDP or TCP.

## Local files and removal

After disconnecting, **Create update report** asks before reading up to the last 1 MiB of each of two local Discord Stable updater logs. It saves the app version, session timestamps, read status and counts of recognized events in `update-report.json`. It does not copy raw log lines or upload anything. Missing events do not establish success.

Session files in `measurements` can include session IDs, connection statistics, errors and local paths. Diagnostic output can contain hostnames and IP addresses. Review and redact files before sharing them. They remain on disk until you delete them.

Select **Disconnect** to stop the workers and remove temporary DNS rules. Exit the application and delete the extracted folder to remove its files and logs. A driver registration may remain in Windows. Other applications may also use WinDivert. Do not remove shared drivers manually.
