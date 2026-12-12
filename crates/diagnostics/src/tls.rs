use serde::Serialize;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const WRITE_OUT: &str = "%{remote_ip}\t%{time_namelookup}\t%{time_connect}\t%{time_appconnect}\t%{time_total}\t%{http_code}\n";

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureStage {
    Setup,
    Resolution,
    Tcp,
    Tls,
    Http,
}

#[derive(Debug, Serialize)]
pub struct TlsFailure {
    pub stage: FailureStage,
    pub curl_exit_code: Option<i32>,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct TlsReport {
    pub host: String,
    pub port: u16,
    pub ip_override: Option<IpAddr>,
    pub remote_ip: Option<IpAddr>,
    pub dns_ms: Option<f64>,
    pub tcp_ms: Option<f64>,
    pub tls_ms: Option<f64>,
    pub total_ms: Option<f64>,
    pub http_status: Option<u16>,
    pub failure: Option<TlsFailure>,
}

impl TlsReport {
    fn new(host: &str, port: u16, ip_override: Option<IpAddr>) -> Self {
        Self {
            host: host.to_owned(),
            port,
            ip_override,
            remote_ip: None,
            dns_ms: None,
            tcp_ms: None,
            tls_ms: None,
            total_ms: None,
            http_status: None,
            failure: None,
        }
    }

    pub fn tls_succeeded(&self) -> bool {
        self.tls_ms.is_some()
    }
}

/// Probes one direct HTTPS connection using the system curl and certificate store.
/// `host` is an ASCII DNS name. A supplied IP overrides routing for this probe.
pub fn probe(host: &str, port: u16, ip: Option<IpAddr>, timeout: Duration) -> TlsReport {
    let mut report = TlsReport::new(host, port, ip);

    if host.is_empty()
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
        || port == 0
        || timeout.is_zero()
    {
        report.failure = Some(TlsFailure {
            stage: FailureStage::Setup,
            curl_exit_code: None,
            detail: "An ASCII hostname, nonzero port and positive timeout are required".to_owned(),
        });
        return report;
    }

    let output = system_directory()
        .and_then(|directory| curl_command(&directory, host, port, ip, timeout).output());
    match output {
        Ok(output) => {
            let exit_code = output.status.code();
            let detail = String::from_utf8_lossy(&output.stderr);
            report.apply_output(
                &String::from_utf8_lossy(&output.stdout),
                exit_code,
                detail.trim(),
            );
        }
        Err(error) => {
            report.failure = Some(TlsFailure {
                stage: FailureStage::Setup,
                curl_exit_code: None,
                detail: format!("Unable to run the system curl.exe: {error}"),
            });
        }
    }
    report
}

pub fn system_curl_path() -> io::Result<PathBuf> {
    system_directory().map(|directory| directory.join("curl.exe"))
}

impl TlsReport {
    fn apply_output(&mut self, output: &str, exit_code: Option<i32>, detail: &str) {
        let Some(timings) = CurlTimings::parse(output) else {
            self.failure = Some(TlsFailure {
                stage: FailureStage::Setup,
                curl_exit_code: exit_code,
                detail: if detail.is_empty() {
                    "System curl returned no valid timing data".to_owned()
                } else {
                    detail.to_owned()
                },
            });
            return;
        };

        self.total_ms = Some(timings.total_ms);
        self.http_status = timings.http_status;
        let tcp_connected = timings.connect_ms > 0.0 || timings.remote_ip.is_some();
        let tls_connected = timings.appconnect_ms > 0.0 || timings.http_status.is_some();
        let dns_resolved = timings.lookup_ms > 0.0 || tcp_connected;
        if self.ip_override.is_none() && dns_resolved {
            self.dns_ms = Some(timings.lookup_ms);
        }
        if tcp_connected {
            // curl may leave remote_ip empty if Schannel fails after TCP connects.
            self.remote_ip = timings.remote_ip.or(self.ip_override);
            self.tcp_ms = Some((timings.connect_ms - timings.lookup_ms).max(0.0));
        }
        if tls_connected {
            self.tls_ms = Some((timings.appconnect_ms - timings.connect_ms).max(0.0));
        }

        if exit_code != Some(0) || !tls_connected {
            let stage = if tls_connected {
                FailureStage::Http
            } else if tcp_connected || exit_code == Some(35) {
                FailureStage::Tls
            } else if exit_code == Some(6)
                || (exit_code == Some(28) && self.ip_override.is_none() && !dns_resolved)
            {
                FailureStage::Resolution
            } else if matches!(exit_code, Some(7 | 28)) {
                FailureStage::Tcp
            } else {
                FailureStage::Setup
            };
            self.failure = Some(TlsFailure {
                stage,
                curl_exit_code: exit_code,
                detail: if detail.is_empty() {
                    "System curl did not complete the probe".to_owned()
                } else {
                    detail.to_owned()
                },
            });
        }
    }
}

struct CurlTimings {
    remote_ip: Option<IpAddr>,
    lookup_ms: f64,
    connect_ms: f64,
    appconnect_ms: f64,
    total_ms: f64,
    http_status: Option<u16>,
}

impl CurlTimings {
    fn parse(output: &str) -> Option<Self> {
        let [remote_ip, lookup, connect, appconnect, total, http_status]: [&str; 6] = output
            .trim_end_matches(['\r', '\n'])
            .split('\t')
            .collect::<Vec<_>>()
            .try_into()
            .ok()?;
        Some(Self {
            remote_ip: remote_ip.parse().ok(),
            lookup_ms: parse_milliseconds(lookup)?,
            connect_ms: parse_milliseconds(connect)?,
            appconnect_ms: parse_milliseconds(appconnect)?,
            total_ms: parse_milliseconds(total)?,
            http_status: http_status
                .parse()
                .ok()
                .filter(|status| (100..=599).contains(status)),
        })
    }
}

fn parse_milliseconds(seconds: &str) -> Option<f64> {
    let millis = seconds.parse::<f64>().ok()? * 1_000.0;
    (millis.is_finite() && millis >= 0.0).then_some(millis)
}

fn curl_command(
    directory: &Path,
    host: &str,
    port: u16,
    ip: Option<IpAddr>,
    timeout: Duration,
) -> Command {
    let mut command = Command::new(directory.join("curl.exe"));
    command
        .current_dir(directory)
        .args([
            "-q", // Must be first: disables per-user curl configuration.
            "--noproxy",
            "*",
            "--proto",
            "=https",
            "--http1.1",
            "--tlsv1.2",
            "--silent",
            "--show-error",
            "--head",
            "--output",
            "NUL",
            "--write-out",
            WRITE_OUT,
            "--max-time",
        ])
        .arg(format!("{:.3}", timeout.as_secs_f64().max(0.001)))
        .env_remove("CURL_SSL_BACKEND")
        .env_remove("CURL_CA_BUNDLE")
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR")
        .env_remove("SSLKEYLOGFILE");

    if let Some(ip) = ip {
        let address = match ip {
            IpAddr::V4(ip) => ip.to_string(),
            IpAddr::V6(ip) => format!("[{ip}]"),
        };
        command
            .arg("--resolve")
            .arg(format!("{host}:{port}:{address}"));
    }
    command.arg("--url").arg(format!("https://{host}:{port}/"));
    command
}

#[cfg(windows)]
fn system_directory() -> io::Result<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

    let mut buffer = [0u16; 260];
    // The API writes at most the supplied number of UTF-16 code units.
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    if length >= buffer.len() {
        return Err(io::Error::other(
            "Windows system directory path exceeds MAX_PATH",
        ));
    }
    Ok(PathBuf::from(OsString::from_wide(&buffer[..length])))
}

#[cfg(not(windows))]
fn system_directory() -> io::Result<PathBuf> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TLS diagnostics require Windows",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_override_preserves_url_hostname() {
        let command = curl_command(
            Path::new("C:/Windows/System32"),
            "discord.com",
            443,
            Some("2001:db8::10".parse().unwrap()),
            Duration::from_secs(2),
        );
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(args[0], "-q");
        assert!(
            args.windows(2)
                .any(|pair| pair[0] == "--noproxy" && pair[1] == "*")
        );
        assert!(
            args.windows(2)
                .any(|pair| pair[0] == "--resolve" && pair[1] == "discord.com:443:[2001:db8::10]")
        );
        assert_eq!(args.last().unwrap(), &"https://discord.com:443/");
    }

    #[test]
    fn preserves_empty_remote_ip_in_curl_timings() {
        let timings =
            CurlTimings::parse("\t0.000000\t0.000000\t0.000000\t0.375000\t000\r\n").unwrap();
        assert!(timings.remote_ip.is_none());
        assert!(timings.http_status.is_none());
        assert_eq!(timings.total_ms, 375.0);
    }

    #[test]
    fn preserves_tls_success_after_http_timeout() {
        let mut report = TlsReport::new("discord.com", 443, None);
        report.apply_output(
            "192.0.2.1\t0.010000\t0.020000\t0.050000\t1.000000\t000\n",
            Some(28),
            "Operation timed out",
        );
        assert_eq!(report.dns_ms, Some(10.0));
        assert_eq!(report.tcp_ms, Some(10.0));
        assert_eq!(report.tls_ms, Some(30.0));
        assert!(report.tls_succeeded());
        assert!(report.http_status.is_none());
        assert!(matches!(report.failure.unwrap().stage, FailureStage::Http));
    }

    #[test]
    fn classifies_tls_failure_after_tcp_connect_without_remote_ip() {
        let ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let mut report = TlsReport::new("discord.com", 443, Some(ip));
        report.apply_output(
            "\t0.001000\t0.003000\t0.000000\t1.000000\t000\n",
            Some(28),
            "Connection timed out",
        );
        assert_eq!(report.tcp_ms, Some(2.0));
        assert!(!report.tls_succeeded(), "{report:?}");
        assert_eq!(report.remote_ip, Some(ip));
        assert!(report.dns_ms.is_none(), "{report:?}");
        assert!(matches!(report.failure.unwrap().stage, FailureStage::Tls));
    }

    #[cfg(windows)]
    #[test]
    fn probe_reaches_plain_listener_but_cannot_complete_tls() {
        use std::net::{Ipv4Addr, TcpListener};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let endpoint = listener.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            probe(
                "discord.com",
                endpoint.port(),
                Some(endpoint.ip()),
                Duration::from_secs(5),
            )
        });
        listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(6);
        let socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("{e}"),
            }
        };
        drop(socket);
        let report = client.join().unwrap();
        assert!(!report.tls_succeeded(), "{report:?}");
        let failure = report.failure.unwrap();
        assert_eq!(failure.curl_exit_code, Some(35));
        assert!(matches!(failure.stage, FailureStage::Tls));
    }
}
