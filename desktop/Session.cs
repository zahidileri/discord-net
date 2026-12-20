using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Principal;
using System.Threading;
using System.Web.Script.Serialization;

sealed class Session {
    static readonly string Root = AppDomain.CurrentDomain.BaseDirectory;
    static readonly string Cli = Path.Combine(Root, @"target\release\discord-net.exe");
    readonly string folder;
    readonly string marker;
    readonly string stop;
    readonly JavaScriptSerializer json = new JavaScriptSerializer();

    Session(Guid id) {
        folder = Path.Combine(Root, "measurements", "tray-" + id.ToString("N"));
        marker = DnsPolicy.Prefix + id.ToString("D");
        stop = Path.Combine(folder, "stop");
    }

    static Process Parent(string[] args) {
        var p = Process.GetProcessById(int.Parse(args[2]));
        if (p.StartTime.ToFileTimeUtc() != long.Parse(args[3]) ||
            !String.Equals(p.MainModule.FileName, System.Windows.Forms.Application.ExecutablePath, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The desktop session has ended.");
        return p;
    }

    public static int Run(string[] args) {
        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)) return 5;
        Session session = null;
        try {
            if (args[0] != "/restore") {
                session = new Session(Guid.ParseExact(args[1], "N"));
                Directory.CreateDirectory(session.folder);
                if (args[0] == "/watch") {
                    session.Watch(args);
                    return 0;
                }
            }
            using (var gate = new Mutex(false, @"Global\DiscordNetPilot")) {
                try {
                    if (!gate.WaitOne(0)) throw new InvalidOperationException("Another Discord Net session is active.");
                } catch (AbandonedMutexException) {}
                try {
                    if (session == null) DnsPolicy.Remove(null);
                    else using (var tray = Parent(args)) session.Connect(tray, args[1]);
                } finally { gate.ReleaseMutex(); }
            }
            return 0;
        } catch (Exception e) {
            if (session != null && Directory.Exists(session.folder)) {
                try { File.WriteAllText(Path.Combine(session.folder, "error.txt"), e.Message); }
                catch (IOException) {} catch (UnauthorizedAccessException) {}
            }
            return 1;
        }
    }

    void Watch(string[] args) {
        try {
            try {
                using (var p = Parent(args)) {
                    File.WriteAllText(Path.Combine(folder, "watching"), "");
                    while (!p.WaitForExit(200)) if (File.Exists(stop)) return;
                }
            } catch (ArgumentException) { /* Supervisor already exited. */ }
        } finally {
            if (!File.Exists(stop)) {
                try { DnsPolicy.Remove(marker); }
                finally { File.WriteAllText(stop, ""); }
            }
        }
    }

    static ProcessStartInfo Info(string path, string arguments) {
        return new ProcessStartInfo(path, arguments) {
            WorkingDirectory = Root, UseShellExecute = false, CreateNoWindow = true
        };
    }

    string[] Domains() {
        var info = Info(Cli, "status --json");
        info.RedirectStandardOutput = true;
        using (var p = Process.Start(info)) {
            string output = p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            if (p.ExitCode != 0) throw new InvalidOperationException("Could not read the domain profile.");
            var values = json.Deserialize<System.Collections.Generic.Dictionary<string, object>>(output);
            var names = json.ConvertToType<string[]>(values["policy_domains"]);
            if (names.Length == 0 || names.Any(d => Uri.CheckHostName(d) != UriHostNameType.Dns || !d.Contains(".")))
                throw new InvalidOperationException("Invalid domain profile.");
            return names;
        }
    }

    Process Worker(string name, string args) {
        var info = Info(Cli, args + " --stop-file \"" + stop + "\" --until-stopped");
        info.RedirectStandardOutput = info.RedirectStandardError = true;
        var p = new Process { StartInfo = info };
        string log = Path.Combine(folder, name + ".jsonl");
        string error = Path.Combine(folder, name + ".err.txt");
        var ready = new ManualResetEventSlim();
        p.OutputDataReceived += delegate(object sender, DataReceivedEventArgs data) {
            if (data.Data == null) return;
            try {
                File.AppendAllText(log, data.Data + Environment.NewLine);
                var entry = new JavaScriptSerializer().Deserialize<System.Collections.Generic.Dictionary<string, object>>(data.Data);
                if (entry.ContainsKey("event") && (string)entry["event"] == "ready") ready.Set();
            } catch (IOException) {} catch (UnauthorizedAccessException) {}
            catch (ArgumentException) {} catch (InvalidOperationException) {}
        };
        p.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs data) {
            try { if (data.Data != null) File.AppendAllText(error, data.Data + Environment.NewLine); }
            catch (IOException) {} catch (UnauthorizedAccessException) {}
        };
        p.Start();
        try {
            p.BeginOutputReadLine();
            p.BeginErrorReadLine();
            var clock = Stopwatch.StartNew();
            while (!p.HasExited && clock.Elapsed.TotalSeconds < 45) {
                if (ready.Wait(100)) return p;
            }
            throw new InvalidOperationException(name + " failed to start. Check " + error);
        } catch {
            if (!p.HasExited) p.Kill();
            p.Dispose();
            throw;
        }
    }

    void Connect(Process tray, string id) {
        if (File.Exists(stop)) throw new InvalidOperationException("Session directory already used.");
        if (Process.GetProcessesByName("goodbyedpi").Length != 0)
            throw new InvalidOperationException("Close other WinDivert clients before connecting.");
        var domains = Domains();
        DnsPolicy.Remove(null);
        DnsPolicy.Check(domains);
        var network = IPGlobalProperties.GetIPGlobalProperties();
        if (network.GetActiveTcpListeners().Concat(network.GetActiveUdpListeners()).Any(ep =>
            ep.Port == 53 && (ep.Address.Equals(IPAddress.IPv6Loopback) || ep.Address.Equals(IPAddress.IPv6Any))))
            throw new InvalidOperationException("The IPv6 loopback DNS port is already in use.");

        Process watch = null, tls = null, dns = null;
        bool attempted = false;
        try {
            using (var self = Process.GetCurrentProcess()) {
                watch = Process.Start(Info(System.Windows.Forms.Application.ExecutablePath,
                    "/watch " + id + " " + self.Id + " " + self.StartTime.ToFileTimeUtc()));
            }
            var clock = Stopwatch.StartNew();
            while (!File.Exists(Path.Combine(folder, "watching"))) {
                if (watch.HasExited || clock.Elapsed.TotalSeconds > 10)
                    throw new InvalidOperationException("Could not start the DNS recovery process.");
                Thread.Sleep(50);
            }
            tls = Worker("tls", "tls-pilot --auto-ttl --windivert-dir \"" + Path.Combine(Root, @"vendor\WinDivert") +
                "\" --target-host discord.com --target-host updates.discord.com --target-host gateway.discord.gg" +
                " --target-host cdn.discordapp.com --target-host media.discordapp.net" +
                " --optional-host stable.dl2.discordapp.net");
            dns = Worker("dns", "dns-listen --listen [::1]:53");
            if (tray.HasExited || File.Exists(Path.Combine(folder, "quit"))) return;
            if (watch.HasExited) throw new InvalidOperationException("DNS recovery process exited.");
            attempted = true;
            DnsPolicy.Install(marker, domains);
            File.WriteAllText(Path.Combine(folder, "ready.json"), json.Serialize(new { marker = marker }));
            while (!tray.WaitForExit(125) && !File.Exists(Path.Combine(folder, "quit"))) {
                if (dns.HasExited || tls.HasExited || watch.HasExited)
                    throw new InvalidOperationException("A background process stopped unexpectedly.");
            }
        } finally {
            try {
                if (attempted) DnsPolicy.Remove(marker);
                File.WriteAllText(stop, "");
            } finally {
                foreach (var p in new[] { dns, tls }) {
                    if (p == null) continue;
                    if (!p.WaitForExit(7000)) p.Kill();
                    p.WaitForExit();
                    p.Dispose();
                }
                if (watch != null) watch.Dispose();
            }
        }
    }
}
