using System;
using System.Collections.Generic;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

static class DnsPolicy {
    public const string Prefix = "Discord Net pilot ";
    const string Local = "::1";

    [DllImport("dnsapi.dll")]
    static extern bool DnsFlushResolverCache();

    static ManagementBaseObject[] Invoke(string type, string method, params object[] args) {
        using (var api = new ManagementClass(@"root\Microsoft\Windows\DNS:PS_DnsClientNrpt" + type))
        using (var input = api.GetMethodParameters(method)) {
            for (int i = 0; i < args.Length; i += 2) input[(string)args[i]] = args[i + 1];
            using (var result = api.InvokeMethod(method, input, null)) {
                if (result == null) return new ManagementBaseObject[0];
                var code = Convert.ToUInt32(result["ReturnValue"]);
                if (code != 0) throw new InvalidOperationException("DNS " + method + " failed (" + code + ").");
                return result["cmdletOutput"] as ManagementBaseObject[] ?? new ManagementBaseObject[0];
            }
        }
    }

    static ManagementBaseObject[] Rules() { return Invoke("Rule", "Get"); }
    static ManagementBaseObject[] Effective() { return Invoke("Policy", "Get", "Effective", true); }

    static bool Owned(ManagementBaseObject rule, string marker) {
        string label = rule["DisplayName"] as string;
        Guid id;
        return label != null && label.StartsWith(Prefix, StringComparison.Ordinal) &&
            Guid.TryParseExact(label.Substring(Prefix.Length), "D", out id) &&
            label == rule["Comment"] as string && (marker == null || marker == label);
    }

    public static void Remove(string marker) {
        bool changed = false;
        foreach (var rule in Rules().Where(r => Owned(r, marker))) {
            Invoke("Rule", "Remove", "Name", rule["Name"], "Force", true);
            changed = true;
        }
        if (changed) DnsFlushResolverCache();
        if (Rules().Any(r => Owned(r, marker))) throw new InvalidOperationException("DNS cleanup failed. Run /restore.");
    }

    static string[] Values(object value) {
        return value as string[] ?? new string[] { Convert.ToString(value) };
    }

    public static void Check(string[] domains) {
        foreach (var rule in Rules().Concat(Effective())) {
            foreach (var item in Values(rule["Namespace"])) {
                string name = item.ToLowerInvariant().Trim().Trim('.');
                if (name.StartsWith("*.")) name = name.Substring(2);
                if (!Regex.IsMatch(name, @"^[a-z0-9-]+(\.[a-z0-9-]+)*$") ||
                    domains.Any(d => name == d || name.EndsWith("." + d) || d.EndsWith("." + name)))
                    throw new InvalidOperationException("Existing DNS policy conflict. Check DNS rules before connecting.");
            }
        }
    }

    public static void Install(string marker, string[] domains) {
        Check(domains);
        string[] names = domains.SelectMany(d => new[] { d, "." + d }).ToArray();
        Invoke("Rule", "Add", "Namespace", names, "NameServers", new[] { Local },
               "DisplayName", marker, "Comment", marker);
        if (!Rules().Any(r => Owned(r, marker))) throw new InvalidOperationException("Windows did not install the DNS rule.");
        var effective = Effective();
        foreach (var name in names) {
            var matches = effective.Where(r => Values(r["Namespace"]).Contains(name)).ToArray();
            if (matches.Length != 1 || !Values(matches[0]["NameServers"]).SequenceEqual(new[] { Local }))
                throw new InvalidOperationException("Could not verify DNS policy for " + name);
        }
        DnsFlushResolverCache();
    }
}
