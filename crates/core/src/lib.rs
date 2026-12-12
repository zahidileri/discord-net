use std::error::Error;
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
use serde::Deserialize;

const MIN_TIMEOUT_MS: u64 = 100;
const MAX_TIMEOUT_MS: u64 = 30_000;

/// A validated profile for read-only diagnostics.
#[derive(Debug)]
pub struct Profile {
    name: String,
    domains: Vec<String>,
    upstream: SocketAddr,
    timeout: Duration,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    name: String,
    domains: Vec<String>,
    upstream: SocketAddr,
    timeout_ms: u64,
}

impl Profile {
    pub fn parse(input: &str) -> Result<Self, ProfileError> {
        let raw: RawProfile = toml::from_str(input).map_err(ProfileError::Toml)?;
        if raw.name.is_empty()
            || !raw
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(ProfileError::InvalidName);
        }
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&raw.timeout_ms) {
            return Err(ProfileError::InvalidTimeout);
        }
        let upstream_ip = raw.upstream.ip().to_canonical();
        if raw.upstream.port() == 0
            || upstream_ip.is_unspecified()
            || upstream_ip.is_multicast()
            || matches!(upstream_ip, std::net::IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(ProfileError::InvalidUpstream);
        }
        if raw.domains.is_empty() {
            return Err(ProfileError::EmptyDomains);
        }

        let mut domains = Vec::with_capacity(raw.domains.len());
        for entry in raw.domains {
            let domain = normalize_domain(&entry)
                .ok()
                .filter(|domain| domain.contains('.'))
                .ok_or(ProfileError::InvalidDomain(entry))?;
            if domains.contains(&domain) {
                return Err(ProfileError::DuplicateDomain(domain));
            }
            domains.push(domain);
        }

        Ok(Self {
            name: raw.name,
            domains,
            upstream: raw.upstream,
            timeout: Duration::from_millis(raw.timeout_ms),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn domains(&self) -> &[String] {
        &self.domains
    }

    pub fn upstream(&self) -> SocketAddr {
        self.upstream
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Match the queried hostname. CNAME targets do not extend the policy.
    pub fn matches(&self, host: &str) -> bool {
        normalize_domain(host).is_ok_and(|host| {
            self.domains.iter().any(|domain| {
                host == *domain
                    || host
                        .strip_suffix(domain)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            })
        })
    }
}

/// Normalize a DNS hostname to its ASCII labels without the optional root dot.
pub fn normalize_domain(host: &str) -> Result<String, DomainError> {
    let ascii = Uts46::new()
        .to_ascii(
            host.as_bytes(),
            AsciiDenyList::STD3,
            Hyphens::Check,
            DnsLength::VerifyAllowRootDot,
        )
        .map_err(|_| DomainError)?;
    let domain = ascii.strip_suffix('.').unwrap_or(&ascii);

    // Also exclude decimal and hexadecimal IPv4 shorthand accepted by some resolvers.
    if domain.split('.').all(|label| {
        label.bytes().all(|byte| byte.is_ascii_digit())
            || label.strip_prefix("0x").is_some_and(|digits| {
                !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
    }) {
        return Err(DomainError);
    }

    Ok(domain.to_owned())
}

#[derive(Debug)]
pub struct DomainError;

impl fmt::Display for DomainError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Enter a valid DNS hostname")
    }
}

impl Error for DomainError {}

#[derive(Debug)]
pub enum ProfileError {
    Toml(toml::de::Error),
    InvalidName,
    InvalidTimeout,
    InvalidUpstream,
    EmptyDomains,
    InvalidDomain(String),
    DuplicateDomain(String),
}

impl fmt::Display for ProfileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Toml(error) => write!(formatter, "Invalid profile TOML ({error})"),
            Self::InvalidName => {
                formatter.write_str("name may contain letters, digits, hyphens, and underscores")
            }
            Self::InvalidTimeout => write!(
                formatter,
                "timeout_ms must be between {MIN_TIMEOUT_MS} and {MAX_TIMEOUT_MS}"
            ),
            Self::InvalidUpstream => {
                formatter.write_str("upstream must contain a unicast IP address and a valid port")
            }
            Self::EmptyDomains => {
                formatter.write_str("domains must contain at least one domain name")
            }
            Self::InvalidDomain(domain) => write!(formatter, "Invalid domain name {domain:?}"),
            Self::DuplicateDomain(domain) => write!(formatter, "Duplicate domain name {domain:?}"),
        }
    }
}

impl Error for ProfileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Toml(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../../../config/default.example.toml");

    #[test]
    fn loads_example_profile_and_matches_only_at_label_boundaries() {
        let profile = Profile::parse(EXAMPLE).unwrap();
        assert_eq!(profile.name(), "default");
        assert_eq!(profile.upstream(), "1.1.1.1:53".parse().unwrap());
        assert_eq!(profile.timeout(), Duration::from_secs(3));

        for allowed in ["discord.com", "CDN.DiScOrD.CoM.", "gateway.discord.gg"] {
            assert!(profile.matches(allowed), "{allowed}");
        }
        for denied in [
            "notdiscord.com",
            "discord.com.example.org",
            "discord-com.example.org",
            "discord..com",
            ".discord.com",
        ] {
            assert!(!profile.matches(denied), "{denied}");
        }
    }

    #[test]
    fn normalizes_idna_and_maps_unicode_dots() {
        let profile = Profile::parse(&EXAMPLE.replace("discord.com", "Bücher.Example.")).unwrap();
        assert!(profile.matches("Ü.BÜCHER。EXAMPLE。"));
        assert!(profile.matches("xn--bcher-kva.example"));
        assert!(!profile.matches("xbücher.example"));
        assert_eq!(profile.domains()[0], "xn--bcher-kva.example");
    }

    #[test]
    fn rejects_invalid_names_and_address_literals() {
        for invalid in [
            "",
            ".",
            "discord.com..",
            "discord.com:443",
            "https://discord.com",
            "discord.com/",
            "discord.com\n",
            "discord.com\0",
            "a_b.discord.com",
            "-a.discord.com",
            "a-.discord.com",
            "*.discord.com",
            "127.0.0.1.",
            "0x7f.1",
            "2130706433",
            "::1",
            "[2001:db8::1]",
        ] {
            assert!(normalize_domain(invalid).is_err(), "{invalid:?}");
        }
        assert!(normalize_domain(&format!("{}.com", "a".repeat(64))).is_err());

        let label = "a".repeat(63);
        let maximum = format!("{label}.{label}.{label}.{}", "a".repeat(61));
        assert_eq!(normalize_domain(&format!("{maximum}.")).unwrap(), maximum);
        assert!(normalize_domain(&format!("{maximum}a")).is_err());
    }

    #[test]
    fn rejects_duplicate_normalized_rules_and_top_level_rules() {
        let duplicate = EXAMPLE.replace("discord.gg", "DISCORD.COM.");
        assert!(matches!(
            Profile::parse(&duplicate),
            Err(ProfileError::DuplicateDomain(domain)) if domain == "discord.com"
        ));
        assert!(matches!(
            Profile::parse(&EXAMPLE.replace("discord.gg", "com")),
            Err(ProfileError::InvalidDomain(domain)) if domain == "com"
        ));
    }

    #[test]
    fn validates_upstream_timeout_and_unknown_fields() {
        for invalid in [
            "0.0.0.0:53",
            "1.1.1.1:0",
            "[ff02::1]:53",
            "255.255.255.255:53",
        ] {
            assert!(matches!(
                Profile::parse(&EXAMPLE.replace("1.1.1.1:53", invalid)),
                Err(ProfileError::InvalidUpstream)
            ));
        }
        let ipv6 = Profile::parse(&EXAMPLE.replace("1.1.1.1:53", "[::1]:1253")).unwrap();
        assert_eq!(ipv6.upstream(), "[::1]:1253".parse().unwrap());
        assert!(matches!(
            Profile::parse(&EXAMPLE.replace("3000", "30001")),
            Err(ProfileError::InvalidTimeout)
        ));
        assert!(matches!(
            Profile::parse(&format!("{EXAMPLE}\ntimout_ms = 500")),
            Err(ProfileError::Toml(_))
        ));
    }
}
