using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

static class UpdateReport {
    const int Limit = 1024 * 1024;

    static string Classify(string line) {
        if (line.Contains("already up to date")) return "up_to_date";
        if (line.Contains("requesting manifest")) return "manifest_requested";
        if (!line.Contains("error") && !line.Contains("failed")) return null;
        if (line.Contains("10054") || line.Contains("connectionreset")) return "connection_reset";
        if (line.Contains("11001") || line.Contains("dns error") || line.Contains("failed to lookup")) return "dns_failure";
        if (line.Contains("10060") || line.Contains("timed out") || line.Contains("timeout")) return "timeout";
        if (line.Contains("10061") || line.Contains("connectionrefused")) return "connection_refused";
        if (line.Contains("certificate")) return "certificate_error";
        if (line.Contains("tls error") || line.Contains("handshake failed")) return "tls_failure";
        if (line.Contains("permissiondenied") || line.Contains("access is denied")) return "access_denied";
        if (line.Contains("disk full") || line.Contains("not enough space")) return "disk_full";
        if (line.Contains("reqwest") || line.Contains("http")) {
            var status = Regex.Match(line, @"\b(?:status(?: code)?[:( ]+|http )([45]\d\d)\b");
            return status.Success ? "http_" + status.Groups[1].Value : "request_error";
        }
        return "other_error";
    }

    internal static object Read(string path, DateTime start, DateTime end) {
        var counts = new SortedDictionary<string, int>();
        bool truncated = false;
        try {
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
                truncated = stream.Length > Limit;
                if (truncated) stream.Seek(-Limit, SeekOrigin.End);
                var bytes = new byte[Math.Min(Limit, stream.Length)];
                int size = 0, n;
                while ((n = stream.Read(bytes, size, bytes.Length - size)) > 0) size += n;
                using (var reader = new StringReader(Encoding.UTF8.GetString(bytes, 0, size))) {
                    if (truncated) reader.ReadLine();
                    string line;
                    while ((line = reader.ReadLine()) != null) {
                        int close = line.IndexOf(']');
                        if (close < 2 || close > 45 || line[0] != '[') continue;
                        DateTimeOffset time;
                        if (!DateTimeOffset.TryParse(line.Substring(1, close - 1), CultureInfo.InvariantCulture,
                            DateTimeStyles.AllowWhiteSpaces, out time) ||
                            time.UtcDateTime < start || time.UtcDateTime > end) continue;
                        var kind = Classify(line.Substring(close + 1).ToLowerInvariant());
                        if (kind == null) continue;
                        int count;
                        counts.TryGetValue(kind, out count);
                        counts[kind] = count + 1;
                    }
                }
            }
        } catch (FileNotFoundException) { return new { status = "missing" }; }
        catch (DirectoryNotFoundException) { return new { status = "missing" }; }
        catch (IOException) { return new { status = "unreadable" }; }
        catch (UnauthorizedAccessException) { return new { status = "unreadable" }; }
        return new { status = counts.Count == 0 ? "no_matching_events" : "events", truncated, counts };
    }

    public static void Save(string folder, DateTime start, DateTime end) {
        const string log = "Discord_updater_rCURRENT.log";
        var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var report = new {
            version = System.Windows.Forms.Application.ProductVersion,
            start_utc = start.ToString("o"),
            end_utc = end.ToString("o"),
            client = Read(Path.Combine(roaming, "discord", "logs", log), start, end),
            launcher = Read(Path.Combine(local, "Discord", log), start, end)
        };
        File.WriteAllText(Path.Combine(folder, "update-report.json"), new JavaScriptSerializer().Serialize(report));
    }
}
