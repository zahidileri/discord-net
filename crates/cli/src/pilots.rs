use std::collections::{BTreeSet, HashMap};
use std::error::Error;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use clap::Args;
use discord_net_core::Profile;
use discord_net_diagnostics::{preflight, tls};
use discord_net_dns_engine::DnsListener;
use discord_net_flow_tracker::{FlowKey, FlowTracker, ProcessKind, ProcessPolicy};
use discord_net_windivert::{Driver, ERROR_NO_DATA, NetworkHandle};
use serde::Serialize;
use serde_json::json;
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

type CliResult = Result<(), Box<dyn Error>>;

#[derive(Args)]
pub struct FlowArgs {
    #[arg(long)]
    windivert_dir: PathBuf,
    /// Session duration in seconds.
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=3600))]
    seconds: u64,
    /// Recognize the Windows system curl.exe for control measurements.
    #[arg(long)]
    include_test_curl: bool,
}

#[derive(Args)]
pub struct DnsArgs {
    #[arg(long, default_value = "127.0.0.1:53")]
    listen: SocketAddr,
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600))]
    seconds: u64,
    #[arg(long, hide = true)]
    stop_file: Option<PathBuf>,
    /// Run without a time limit.
    #[arg(long, conflicts_with = "seconds")]
    until_stopped: bool,
}

#[derive(Args)]
pub struct TlsArgs {
    #[command(flatten)]
    flow: FlowArgs,
    /// Current, verified Discord endpoint IP address. Can be repeated.
    #[arg(
        long,
        required_unless_present = "target_host",
        conflicts_with = "target_host"
    )]
    target_ip: Vec<IpAddr>,
    /// Resolve an endpoint covered by the profile using verified DoH at session start. Can be repeated.
    #[arg(long)]
    target_host: Vec<String>,
    /// Also cover a download mirror if available, without blocking startup on its DNS failure.
    #[arg(long, requires = "target_host")]
    optional_host: Vec<String>,
    /// Experimentally split in the middle of the visible server name.
    #[arg(long)]
    split_sni: bool,
    /// Send TCP segments in sequence-number order.
    #[arg(long)]
    forward_order: bool,
    /// Calculate a bounded TTL from SYN-ACK packets on verified flows.
    #[arg(long)]
    auto_ttl: bool,
    #[arg(long, hide = true)]
    stop_file: Option<PathBuf>,
    /// Run without a time limit.
    #[arg(long, conflicts_with = "seconds")]
    until_stopped: bool,
}

pub fn observe(args: FlowArgs) -> CliResult {
    let (driver, tracker) = prepare(&args)?;
    let handle = driver.open_flow()?;
    write_event(&json!({"event": "ready", "layer": "flow"}))?;
    let mut output_error = None;
    discord_net_flow_tracker::observe_handle(
        &handle,
        &tracker,
        Duration::from_secs(args.seconds),
        |event| {
            if event
                .process
                .as_ref()
                .is_some_and(|process| process.kind != ProcessKind::Other)
                && output_error.is_none()
            {
                output_error = write_event(&json!({"event": "flow", "flow": event})).err();
                if output_error.is_some() {
                    let _ = handle.shutdown();
                }
            }
        },
    )?;
    if let Some(error) = output_error {
        return Err(error.into());
    }
    Ok(())
}

pub fn dns_listen(profile: Profile, args: DnsArgs) -> CliResult {
    let _console = ConsoleHandler::register()?;
    let listener = DnsListener::start(profile, args.listen)?;
    write_event(&json!({"event": "ready", "address": listener.local_addr()}))?;
    let deadline = worker_deadline(args.until_stopped, args.seconds);
    while listener.is_running() && !should_stop(deadline, args.stop_file.as_deref()) {
        thread::sleep(Duration::from_millis(25));
    }
    let stats = listener.stats();
    listener.shutdown()?;
    write_event(&json!({"event": "stats", "stats": stats}))?;
    Ok(())
}

pub fn tls_pilot(profile: &Profile, args: TlsArgs) -> CliResult {
    let _console = ConsoleHandler::register()?;
    let (driver, tracker) = prepare(&args.flow)?;
    let mut targets = args.target_ip;
    for host in args.target_host {
        targets.extend(discord_net_dns_engine::resolve_ips(profile, &host)?);
    }
    let mut skipped = Vec::new();
    for host in args.optional_host {
        if !profile.matches(&host) {
            return Err("Optional host outside the domain profile".into());
        }
        if let Ok(extra) = discord_net_dns_engine::resolve_ips(profile, &host)
            && targets.iter().chain(&extra).collect::<BTreeSet<_>>().len() <= 64
        {
            targets.extend(extra);
        } else {
            skipped.push(host);
        }
    }
    let (flow_filter, mut network_filter) = capture_filters(&targets)?;
    if args.auto_ttl {
        let sources = targets
            .iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|ip| match ip {
                IpAddr::V4(ip) => format!("ip.SrcAddr == {ip}"),
                IpAddr::V6(ip) => format!("ipv6.SrcAddr == {ip}"),
            })
            .collect::<Vec<_>>()
            .join(" or ");
        network_filter = format!(
            "({network_filter}) or (inbound and !loopback and !impostor and tcp.SrcPort == 443 and tcp.Syn and tcp.Ack and ({sources}))"
        );
    }
    let flow = driver.open_filtered_flow(&flow_filter)?;
    let network = driver.open_network(&network_filter)?;
    let draining = AtomicBool::new(false);
    let deadline = worker_deadline(args.until_stopped, args.flow.seconds);

    let stats = thread::scope(|scope| -> io::Result<TlsStats> {
        let flow_worker = scope.spawn(|| {
            let mut app_flows = [0u64; 2];
            let result = loop {
                match flow.recv() {
                    Ok(event) => {
                        let observation = tracker.record(&event);
                        if observation.established
                            && let Some(process) = observation.process
                        {
                            match process.kind {
                                ProcessKind::Discord => app_flows[0] += 1,
                                ProcessKind::Updater => app_flows[1] += 1,
                                _ => {}
                            }
                        }
                    }
                    Err(error) if no_data(&error) => break Ok(()),
                    Err(error) => break Err(error),
                }
            };
            tracker.clear();
            result.map(|()| app_flows)
        });
        let packet_worker = scope.spawn(|| {
            process_packets(
                &network,
                &tracker,
                profile,
                &draining,
                args.split_sni,
                args.forward_order,
            )
        });
        let ready = write_event(&json!({"event": "ready", "layer": "network", "skipped": skipped}));
        if ready.is_ok() {
            while !should_stop(deadline, args.stop_file.as_deref())
                && !flow_worker.is_finished()
                && !packet_worker.is_finished()
            {
                thread::sleep(Duration::from_millis(25));
            }
        }

        draining.store(true, Ordering::Release);
        let network_shutdown = network.shutdown();
        let flow_shutdown = flow.shutdown();
        let stats = packet_worker
            .join()
            .map_err(|_| io::Error::other("Packet worker panicked"))?;
        let flow_result = flow_worker
            .join()
            .map_err(|_| io::Error::other("Flow worker panicked"))?;
        ready?;
        network_shutdown?;
        flow_shutdown?;
        let [discord_flows, updater_flows] = flow_result?;
        Ok(TlsStats {
            discord_flows,
            updater_flows,
            ..stats?
        })
    })?;
    write_event(&json!({"event": "stats", "stats": stats}))?;
    if stats.reinjection_failures > 0 {
        return Err(io::Error::other("Some packets could not be reinjected").into());
    }
    Ok(())
}

fn prepare(args: &FlowArgs) -> Result<(Driver, FlowTracker), Box<dyn Error>> {
    if preflight::inspect(None).elevated != Some(true) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "WinDivert requires an elevated PowerShell session",
        )
        .into());
    }
    let test_exe = args
        .include_test_curl
        .then(tls::system_curl_path)
        .transpose()?;
    let tracker = FlowTracker::new(ProcessPolicy::new(None, test_exe.as_deref())?);
    Ok((Driver::load(&args.windivert_dir)?, tracker))
}

fn capture_filters(targets: &[IpAddr]) -> io::Result<(String, String)> {
    let addresses: BTreeSet<_> = targets.iter().map(|target| target.to_canonical()).collect();
    if addresses.is_empty()
        || addresses.len() > 64
        || addresses.iter().any(|ip| {
            ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || match ip {
                    IpAddr::V4(ip) => ip.is_link_local() || ip.is_broadcast(),
                    IpAddr::V6(ip) => ip.is_unicast_link_local(),
                }
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Between 1 and 64 valid remote IP addresses are required",
        ));
    }
    let remote = addresses
        .iter()
        .map(|ip| format!("remoteAddr == {ip}"))
        .collect::<Vec<_>>()
        .join(" or ");
    let destinations = addresses
        .iter()
        .map(|ip| match ip {
            IpAddr::V4(ip) => format!("ip.DstAddr == {ip}"),
            IpAddr::V6(ip) => format!("ipv6.DstAddr == {ip}"),
        })
        .collect::<Vec<_>>()
        .join(" or ");
    Ok((
        format!("outbound and !loopback and protocol == 6 and remotePort == 443 and ({remote})"),
        format!(
            "outbound and !loopback and !impostor and tcp.DstPort == 443 and tcp.PayloadLength >= 9 and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 3 and tcp.Payload[5] == 1 and ({destinations})"
        ),
    ))
}

#[derive(Default, Serialize)]
struct TlsStats {
    captured: u64,
    syn_acks: u64,
    syn_matches: u64,
    seq_misses: u64,
    ack_misses: u64,
    probes: u64,
    probe_errors: u64,
    discord_flows: u64,
    updater_flows: u64,
    split: u64,
    discord_splits: u64,
    updater_splits: u64,
    test_splits: u64,
    passed: u64,
    unverified_flow: u64,
    flow_reasons: std::collections::BTreeMap<&'static str, u64>,
    ineligible_client_hello: u64,
    incomplete_record: u64,
    prefix_splits: u64,
    trailing_bytes: u64,
    encrypted_hello: u64,
    invalid_hello: u64,
    outside_profile: u64,
    unsupported_packet: u64,
    split_failures: u64,
    reinjection_failures: u64,
}

fn probe_limit(hop: u8) -> Option<u8> {
    let distance = match hop {
        35..=63 => 64 - hop,
        99..=127 => 128 - hop,
        _ => return None,
    };
    (distance >= 5).then(|| (distance - 3).min(5))
}

#[test]
fn hop_budget_excludes_nearby_and_unknown_routes() {
    for hop in [0, 34, 60, 64, 98, 124, 128, 255] {
        assert_eq!(probe_limit(hop), None);
    }
    assert_eq!(probe_limit(59), Some(2));
    assert_eq!(probe_limit(120), Some(5));
    assert_eq!(probe_limit(35), Some(5));
}

fn process_packets(
    network: &NetworkHandle,
    tracker: &FlowTracker,
    profile: &Profile,
    draining: &AtomicBool,
    split_sni: bool,
    forward_order: bool,
) -> io::Result<TlsStats> {
    let mut stats = TlsStats::default();
    let mut buffer = vec![0; 40 + usize::from(u16::MAX)];
    let mut sequences = HashMap::new();
    let mut last_cleanup = Instant::now();
    let mut paths = HashMap::new();
    loop {
        let capture = match network.recv(&mut buffer) {
            Ok(capture) => capture,
            Err(error) if no_data(&error) => return Ok(stats),
            Err(error) => return Err(error),
        };
        if last_cleanup.elapsed() >= Duration::from_secs(60) {
            sequences.retain(|key, _| tracker.is_active(key));
            last_cleanup = Instant::now();
        }
        use discord_net_tls_engine::ClientHello;
        let candidate = discord_net_tls_engine::inspect(capture.packet);
        if capture.is_inbound() {
            stats.syn_acks += 1;
            if let Some(p) = candidate
                && p.flags() & 0x17 == 0x12
                && p.payload().is_empty()
            {
                let key = FlowKey::new(
                    p.destination().ip(),
                    p.source().ip(),
                    p.destination().port(),
                    p.source().port(),
                    6,
                );
                sequences.remove(&key);
                if paths.len() >= 32768 {
                    paths.retain(|_, value: &mut (u32, u32, u8, Instant)| {
                        value.3.elapsed() < Duration::from_secs(10)
                    });
                }
                if paths.len() < 32768 {
                    paths.insert(
                        key,
                        (
                            p.acknowledgment(),
                            p.sequence().wrapping_add(1),
                            p.hop_limit(),
                            Instant::now(),
                        ),
                    );
                }
            }
            network.reinject(&capture)?;
            continue;
        }
        stats.captured += 1;
        let prefix = candidate
            .as_ref()
            .and_then(|p| p.prefix_name())
            .is_some_and(|name| profile.matches(name));
        let rejection = match candidate.as_ref().map(|p| p.classify_client_hello()) {
            Some(ClientHello::Eligible(name)) if profile.matches(name) => None,
            Some(ClientHello::Eligible(_)) => Some(&mut stats.outside_profile),
            Some(ClientHello::IncompleteRecord) if prefix => None,
            Some(ClientHello::IncompleteRecord) => Some(&mut stats.incomplete_record),
            Some(ClientHello::TrailingBytes) => Some(&mut stats.trailing_bytes),
            Some(ClientHello::EncryptedHello) => Some(&mut stats.encrypted_hello),
            Some(ClientHello::Invalid) => Some(&mut stats.invalid_hello),
            None => Some(&mut stats.unsupported_packet),
        };
        let candidate = if let Some(count) = rejection {
            *count += 1;
            None
        } else {
            candidate
        };
        if !draining.load(Ordering::Acquire)
            && let Some(packet) = candidate
        {
            let source = packet.source();
            let dest = packet.destination();
            let key = FlowKey::new(source.ip(), dest.ip(), source.port(), dest.port(), 6);
            let matched_syn = paths.get(&key).is_some_and(|&(first, ack, _, start)| {
                first == packet.sequence()
                    && ack == packet.acknowledgment()
                    && start.elapsed() < Duration::from_secs(10)
            });
            if matched_syn {
                stats.syn_matches += 1;
            } else {
                if let Some((seq, ack, _, _)) = paths.get(&key) {
                    stats.seq_misses += u64::from(*seq != packet.sequence());
                    stats.ack_misses += u64::from(*ack != packet.acknowledgment());
                }
            };
            if let Some(process) =
                tracker.lookup_with_wait(&key, capture.timestamp(), Duration::from_millis(5))
            {
                let seq = packet.sequence();
                let authorize = |host: &str| profile.matches(host);
                if sequences.get(&key).is_none_or(|first| *first == seq)
                    && let Some(mut parts) = (if prefix {
                        packet.split_prefix(authorize)
                    } else if split_sni {
                        packet.split_server_name(authorize)
                    } else {
                        packet.split_client_hello(authorize)
                    })
                {
                    if forward_order {
                        parts.reverse();
                    }
                    if sequences.len() < 32_768 {
                        if let Some((first, ack, hop, start)) = paths.remove(&key)
                            && first == seq
                            && ack == packet.acknowledgment()
                            && start.elapsed() < Duration::from_secs(10)
                            && let Some(limit) = probe_limit(hop)
                            && let Some(mut probe) = packet.short_probe(limit)
                        {
                            match network.inject_probe(&capture, &mut probe) {
                                Ok(()) => stats.probes += 1,
                                Err(_) => stats.probe_errors += 1,
                            }
                        }
                        sequences.insert(key, seq);
                        match network.inject_pair(&capture, &mut parts) {
                            Ok(()) => {
                                stats.split += 1;
                                stats.prefix_splits += u64::from(prefix);
                                match process.kind {
                                    ProcessKind::Discord => stats.discord_splits += 1,
                                    ProcessKind::Updater => stats.updater_splits += 1,
                                    ProcessKind::Test => stats.test_splits += 1,
                                    ProcessKind::Other => {}
                                }
                                continue;
                            }
                            Err(_) => stats.split_failures += 1,
                        }
                    }
                } else {
                    stats.unsupported_packet += 1;
                    stats.ineligible_client_hello += 1;
                }
            } else {
                stats.unverified_flow += 1;
                *stats
                    .flow_reasons
                    .entry(tracker.rejection_reason(&key, capture.timestamp()))
                    .or_default() += 1;
            }
        } else if candidate.is_none() {
            stats.ineligible_client_hello += 1;
        }
        match network.reinject(&capture) {
            Ok(()) => stats.passed += 1,
            Err(_) => {
                stats.reinjection_failures += 1;
                draining.store(true, Ordering::Release);
                network.shutdown()?;
            }
        }
    }
}

fn no_data(error: &io::Error) -> bool {
    error.raw_os_error() == Some(ERROR_NO_DATA)
}

fn write_event(event: &impl Serialize) -> io::Result<()> {
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, event)?;
    writeln!(output)?;
    output.flush()
}

static STOP: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn console_event(event: u32) -> i32 {
    if !matches!(event, 0 | 1) {
        return 0;
    }
    STOP.store(true, Ordering::Release);
    1
}

fn worker_deadline(until_stopped: bool, seconds: u64) -> Option<Instant> {
    (!until_stopped).then(|| Instant::now() + Duration::from_secs(seconds))
}

#[test]
fn indefinite_worker_still_obeys_stop_file() {
    let forever = worker_deadline(true, 900);
    assert!(forever.is_none());
    assert!(!should_stop(forever, None));
    assert!(should_stop(
        forever,
        Some(std::path::Path::new("Cargo.toml"))
    ));
    assert!(should_stop(worker_deadline(false, 0), None));
}

fn should_stop(deadline: Option<Instant>, stop_file: Option<&std::path::Path>) -> bool {
    STOP.load(Ordering::Acquire)
        || deadline.is_some_and(|end| Instant::now() >= end)
        || stop_file.is_some_and(std::path::Path::is_file)
}

struct ConsoleHandler;

impl ConsoleHandler {
    fn register() -> io::Result<Self> {
        if unsafe { SetConsoleCtrlHandler(Some(console_event), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self)
    }
}

impl Drop for ConsoleHandler {
    fn drop(&mut self) {
        unsafe { SetConsoleCtrlHandler(Some(console_event), 0) };
    }
}
