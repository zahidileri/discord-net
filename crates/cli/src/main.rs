use std::error::Error;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use discord_net_core::{Profile, normalize_domain};
use discord_net_diagnostics::{dns, preflight, tls};
use serde::Serialize;

mod pilots;

const DEFAULT_PROFILE: &str = include_str!("../../../config/default.example.toml");

#[derive(Parser)]
#[command(
    version,
    about = "Discord Net network diagnostics and DNS/TLS sessions"
)]
struct Cli {
    /// Use this TOML file instead of the built-in profile.
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// Produce structured JSON output.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check administrator privileges and optional WinDivert files.
    Status(Prerequisites),
    /// Compare A/AAAA responses from the system DNS client and an alternate resolver.
    DnsDiagnose {
        #[arg(default_value = "discord.com", value_parser = parse_domain)]
        host: String,
    },
    /// Probe TCP connectivity and TLS with certificate validation.
    TlsDiagnose(TlsTarget),
    /// Run prerequisite checks, DNS diagnostics, and TLS diagnostics together.
    Diagnose {
        #[command(flatten)]
        target: TlsTarget,
        #[command(flatten)]
        prerequisites: Prerequisites,
    },
    /// Start a passive WinDivert FLOW session and observe connection metadata.
    Observe(pilots::FlowArgs),
    /// Start a scoped Discord DNS diagnostic listener on loopback.
    DnsListen(pilots::DnsArgs),
    /// Start an experimental TLS session with process verification for selected endpoints.
    TlsPilot(pilots::TlsArgs),
}

#[derive(Args)]
struct Prerequisites {
    /// Directory containing WinDivert.dll and WinDivert64.sys.
    #[arg(long)]
    windivert_dir: Option<PathBuf>,
}

#[derive(Args)]
struct TlsTarget {
    #[arg(default_value = "discord.com", value_parser = parse_domain)]
    host: String,
    /// Connect to the specified IPv4 or IPv6 address instead of using system DNS.
    #[arg(long)]
    ip: Option<IpAddr>,
    /// HTTPS destination port.
    #[arg(long, default_value_t = 443, value_parser = clap::value_parser!(u16).range(1..))]
    port: u16,
}

#[derive(Serialize)]
struct Report<'a> {
    version: &'static str,
    profile: &'a str,
    policy_domains: &'a [String],
    matches_policy: Option<bool>,
    preflight: Option<preflight::Preflight>,
    dns: Option<dns::DnsReport>,
    tls: Option<tls::TlsReport>,
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("discord-net: {error}");
            ExitCode::from(2)
        }
    }
}

fn parse_domain(host: &str) -> Result<String, String> {
    normalize_domain(host).map_err(|error| error.to_string())
}

fn run(cli: Cli) -> Result<bool, Box<dyn Error>> {
    let content = cli
        .config
        .as_ref()
        .map(std::fs::read_to_string)
        .transpose()?;
    let profile = Profile::parse(content.as_deref().unwrap_or(DEFAULT_PROFILE))?;
    let mut report = Report {
        version: env!("CARGO_PKG_VERSION"),
        profile: profile.name(),
        policy_domains: profile.domains(),
        matches_policy: None,
        preflight: None,
        dns: None,
        tls: None,
    };

    match cli.command {
        Command::Status(args) => {
            report.preflight = Some(preflight::inspect(args.windivert_dir.as_deref()));
        }
        Command::DnsDiagnose { host } => {
            report.matches_policy = Some(profile.matches(&host));
            report.dns = Some(dns::compare(&host, profile.upstream(), profile.timeout()));
        }
        Command::TlsDiagnose(target) => {
            report.matches_policy = Some(profile.matches(&target.host));
            report.tls = Some(tls::probe(
                &target.host,
                target.port,
                target.ip,
                profile.timeout(),
            ));
        }
        Command::Diagnose {
            target,
            prerequisites,
        } => {
            report.matches_policy = Some(profile.matches(&target.host));
            report.preflight = Some(preflight::inspect(prerequisites.windivert_dir.as_deref()));
            report.dns = Some(dns::compare(
                &target.host,
                profile.upstream(),
                profile.timeout(),
            ));
            report.tls = Some(tls::probe(
                &target.host,
                target.port,
                target.ip,
                profile.timeout(),
            ));
        }
        Command::Observe(args) => return pilots::observe(args).map(|()| true),
        Command::DnsListen(args) => return pilots::dns_listen(profile, args).map(|()| true),
        Command::TlsPilot(args) => return pilots::tls_pilot(&profile, args).map(|()| true),
    }

    let mut output = io::stdout().lock();
    if cli.json {
        serde_json::to_writer_pretty(&mut output, &report)?;
        writeln!(output)?;
    } else {
        write_text(&mut output, &report)?;
    }
    output.flush()?;

    let preflight_ok = report.preflight.as_ref().is_none_or(|result| {
        result.elevation_error.is_none() && result.windivert.iter().all(|item| item.error.is_none())
    });
    let dns_ok = report.dns.as_ref().is_none_or(|result| {
        result
            .system
            .iter()
            .chain(&result.alternate)
            .all(|query| query.error.is_none())
    });
    let tls_ok = report
        .tls
        .as_ref()
        .is_none_or(tls::TlsReport::tls_succeeded);
    Ok(preflight_ok && dns_ok && tls_ok)
}

fn write_text(out: &mut impl Write, report: &Report<'_>) -> io::Result<()> {
    writeln!(
        out,
        "Discord Net {}  |  Profile {}",
        report.version, report.profile
    )?;
    if let Some(matches) = report.matches_policy {
        writeln!(
            out,
            "Does the domain match the profile? {}",
            yes_no(matches)
        )?;
    }
    if let Some(check) = &report.preflight {
        writeln!(out, "Platform {}", check.build_target)?;
        match check.elevated {
            Some(elevated) => writeln!(out, "Running as administrator? {}", yes_no(elevated))?,
            None => writeln!(
                out,
                "Could not determine administrator privileges: {}",
                check.elevation_error.as_deref().unwrap_or("unknown")
            )?,
        }
        if check.windivert.is_empty() {
            writeln!(out, "Use --windivert-dir to check WinDivert files.")?;
        }
        for item in &check.windivert {
            let detail = item
                .error
                .as_deref()
                .or(item.pe_machine.as_deref())
                .unwrap_or("unknown");
            writeln!(out, "  {}  {detail}", item.path.display())?;
        }
    }
    if let Some(result) = &report.dns {
        writeln!(out, "DNS {}  |  Alternate {}", result.host, result.upstream)?;
        for (source, queries) in [("System", &result.system), ("Alternate", &result.alternate)] {
            for query in queries {
                writeln!(
                    out,
                    "  {source} {} ({}, {:.1} ms){}{}",
                    query.record_type,
                    query.transport,
                    query.elapsed_ms,
                    query
                        .windows_status
                        .map(|status| format!("  Windows DNS_STATUS {status}"))
                        .unwrap_or_default(),
                    query
                        .response_code
                        .map(|code| format!("  RCODE {code}"))
                        .unwrap_or_default(),
                )?;
                if let Some(error) = &query.error {
                    writeln!(out, "    Error: {}", error.escape_debug())?;
                }
                for record in &query.records {
                    writeln!(
                        out,
                        "    {}  {}  {}  TTL {}  {}",
                        record.section,
                        record.name.escape_debug(),
                        record.record_type,
                        record.ttl,
                        record.data.escape_debug()
                    )?;
                }
            }
        }
    }
    if let Some(result) = &report.tls {
        let ip = result
            .remote_ip
            .or(result.ip_override)
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "—".into());
        writeln!(out, "HTTPS {}:{}  |  IP {}", result.host, result.port, ip)?;
        writeln!(
            out,
            "  DNS {}  |  TCP {}  |  TLS {}  |  Total {}",
            ms(result.dns_ms),
            ms(result.tcp_ms),
            ms(result.tls_ms),
            ms(result.total_ms)
        )?;
        if let Some(status) = result.http_status {
            writeln!(out, "  HTTP {status}")?;
        }
        if let Some(failure) = &result.failure {
            writeln!(
                out,
                "  Error ({:?}): {}",
                failure.stage,
                failure.detail.escape_debug()
            )?;
        }
    }
    Ok(())
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn ms(value: Option<f64>) -> String {
    value
        .map(|time| format!("{time:.1} ms"))
        .unwrap_or_else(|| "—".into())
}
