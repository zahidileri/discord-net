use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const TCP_HEADER: usize = 20;
const TCP_PROTOCOL: u8 = 6;
const TCP_ACK: u8 = 0x10;
const TCP_PSH: u8 = 0x08;
const IPV4_DONT_FRAGMENT: u16 = 0x4000;
const SPLIT_OFFSET: usize = 2;
const TLS_MAX_PLAINTEXT: usize = 1 << 14;
const SERVER_NAME_EXTENSION: u16 = 0;
const ENCRYPTED_CLIENT_HELLO_EXTENSION: u16 = 0xfe0d;

/// TLS payload classification. Flow ownership and TCP header checks are separate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientHello<'a> {
    IncompleteRecord,
    TrailingBytes,
    EncryptedHello,
    Invalid,
    Eligible(&'a str),
}

/// A view into an unfragmented IP packet carrying TCP.
pub struct TcpPacket<'a> {
    packet: &'a [u8],
    source: SocketAddr,
    destination: SocketAddr,
    tcp_offset: usize,
    payload_offset: usize,
    may_split: bool,
}

/// Parse an exact IP packet with a direct TCP header. IPv4 options and IPv6
/// extension headers are outside the supported packet forms.
pub fn inspect(packet: &[u8]) -> Option<TcpPacket<'_>> {
    let (tcp_offset, source_ip, destination_ip, may_split) = match packet.first()? >> 4 {
        4 => {
            let header = packet.get(..IPV4_HEADER)?;
            let fragment = read_u16(header, 6);
            if header[0] != 0x45
                || header[9] != TCP_PROTOCOL
                || usize::from(read_u16(header, 2)) != packet.len()
                || fragment & !IPV4_DONT_FRAGMENT != 0
            {
                return None;
            }
            (
                IPV4_HEADER,
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&header[12..16]).ok()?)),
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&header[16..20]).ok()?)),
                // Retaining the IPv4 ID across both outputs is safe for atomic datagrams.
                fragment == IPV4_DONT_FRAGMENT,
            )
        }
        6 => {
            let header = packet.get(..IPV6_HEADER)?;
            if header[6] != TCP_PROTOCOL
                || IPV6_HEADER + usize::from(read_u16(header, 4)) != packet.len()
            {
                return None;
            }
            (
                IPV6_HEADER,
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&header[8..24]).ok()?)),
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&header[24..40]).ok()?)),
                true,
            )
        }
        _ => return None,
    };

    let tcp = packet.get(tcp_offset..)?;
    let header = tcp.get(..TCP_HEADER)?;
    let tcp_header_len = usize::from(header[12] >> 4) * 4;
    if tcp_header_len < TCP_HEADER || tcp_header_len > tcp.len() {
        return None;
    }
    let source_port = read_u16(header, 0);
    let destination_port = read_u16(header, 2);
    if source_port == 0 || destination_port == 0 {
        return None;
    }
    Some(TcpPacket {
        packet,
        source: SocketAddr::new(source_ip, source_port),
        destination: SocketAddr::new(destination_ip, destination_port),
        tcp_offset,
        payload_offset: tcp_offset + tcp_header_len,
        may_split,
    })
}

impl<'a> TcpPacket<'a> {
    pub fn source(&self) -> SocketAddr {
        self.source
    }

    pub fn destination(&self) -> SocketAddr {
        self.destination
    }

    pub fn sequence(&self) -> u32 {
        u32::from_be_bytes(
            self.packet[self.tcp_offset + 4..self.tcp_offset + 8]
                .try_into()
                .unwrap(),
        )
    }

    pub fn acknowledgment(&self) -> u32 {
        u32::from_be_bytes(
            self.packet[self.tcp_offset + 8..self.tcp_offset + 12]
                .try_into()
                .unwrap(),
        )
    }

    pub fn flags(&self) -> u8 {
        self.packet[self.tcp_offset + 13]
    }

    pub fn payload(&self) -> &'a [u8] {
        &self.packet[self.payload_offset..]
    }

    pub fn hop_limit(&self) -> u8 {
        self.packet[if self.tcp_offset == IPV4_HEADER { 8 } else { 7 }]
    }

    /// Build an independent TLS record. Never copy session IDs, keys, names or tickets.
    pub fn short_probe(&self, limit: u8) -> Option<Vec<u8>> {
        if !(1..=5).contains(&limit) || !self.may_split || self.flags() & TCP_ACK == 0 {
            return None;
        }
        let mut data = vec![22, 3, 1, 0, 0, 1, 0, 0, 0, 3, 3];
        data.extend_from_slice(&[0x43; 32]);
        data.extend_from_slice(&[0, 0, 4, 0xc0, 0x2f, 0xc0, 0x30, 1, 0]);
        let name = b"www.example.com";
        let n = name.len() as u8;
        data.extend_from_slice(&[0, n + 9, 0, 0, 0, n + 5, 0, n + 3, 0, 0, n]);
        data.extend_from_slice(name);
        data[4] = (data.len() - 5) as u8;
        data[8] = (data.len() - 9) as u8;
        let mut packet = self.segment(&data, self.sequence(), self.flags());
        packet[if self.tcp_offset == IPV4_HEADER { 8 } else { 7 }] = limit;
        Some(packet)
    }

    pub fn client_hello_server_name(&self) -> Option<&'a str> {
        client_hello_server_name(self.payload())
    }

    pub fn classify_client_hello(&self) -> ClientHello<'a> {
        classify_client_hello(self.payload())
    }

    /// Accept only an entire SNI extension inside the first TCP segment.
    pub fn prefix_name(&self) -> Option<&'a str> {
        let [22, 3, 1..=3, h, l, 1, 0, a, b, body @ ..] = self.payload() else {
            return None;
        };
        let size = u16::from_be_bytes([*a, *b]) as usize;
        if size <= body.len()
            || size + 4 > TLS_MAX_PLAINTEXT
            || size + 4 != u16::from_be_bytes([*h, *l]) as usize
        {
            return None;
        }
        let mut hello = body;
        let mut extensions = hello_extensions(&mut hello, size)?;
        let mut seen = HashSet::new();
        let mut name = None;
        while extensions.len() >= 4 {
            let kind = read_u16(extensions, 0);
            if !seen.insert(kind) {
                return None;
            }
            let Some(data) = take_extension(&mut extensions) else {
                break;
            };
            if kind == SERVER_NAME_EXTENSION {
                name = Some(parse_server_name(data)?);
            }
        }
        name
    }

    pub fn split_prefix(&self, authorize: impl FnOnce(&str) -> bool) -> Option<[Vec<u8>; 2]> {
        let name = self.prefix_name()?;
        self.split_checked(SPLIT_OFFSET, name, authorize)
    }

    /// Return the tail and head, in send order. The caller must authorize the
    /// direction, established flow, first data sequence, and cleartext server name.
    /// The adapter must recalculate TCP and IPv4 checksums before sending either.
    pub fn split_client_hello(&self, authorize: impl FnOnce(&str) -> bool) -> Option<[Vec<u8>; 2]> {
        self.split_at(SPLIT_OFFSET, authorize)
    }

    /// Divide the validated, visible DNS name between two TCP segments.
    pub fn split_server_name(&self, authorize: impl FnOnce(&str) -> bool) -> Option<[Vec<u8>; 2]> {
        let name = self.client_hello_server_name()?;
        if name.len() < 2 {
            return None;
        }
        // The parser returns a subslice of this packet, even if random bytes
        // elsewhere in the handshake happen to contain the same name.
        let start = name.as_ptr() as usize - self.payload().as_ptr() as usize;
        self.split_at(start + name.len() / 2, authorize)
    }

    fn split_at(
        &self,
        offset: usize,
        authorize: impl FnOnce(&str) -> bool,
    ) -> Option<[Vec<u8>; 2]> {
        self.split_checked(offset, self.client_hello_server_name()?, authorize)
    }

    fn split_checked(
        &self,
        offset: usize,
        name: &str,
        authorize: impl FnOnce(&str) -> bool,
    ) -> Option<[Vec<u8>; 2]> {
        let flags = self.flags();
        let tcp = &self.packet[self.tcp_offset..self.payload_offset];
        if !self.may_split
            || flags & TCP_ACK == 0
            || flags & !(TCP_ACK | TCP_PSH) != 0
            || tcp[12] & 0x0f != 0
            || read_u16(tcp, 18) != 0
            || !supported_tcp_options(&tcp[TCP_HEADER..])
            || !authorize(name)
        {
            return None;
        }

        let (head, tail) = self.payload().split_at(offset);
        let tail = self.segment(tail, self.sequence().wrapping_add(offset as u32), flags);
        let head = self.segment(head, self.sequence(), flags & !TCP_PSH);
        Some([tail, head])
    }

    fn segment(&self, payload: &[u8], sequence: u32, flags: u8) -> Vec<u8> {
        let mut packet = Vec::with_capacity(self.payload_offset + payload.len());
        packet.extend_from_slice(&self.packet[..self.payload_offset]);
        packet.extend_from_slice(payload);

        if self.tcp_offset == IPV4_HEADER {
            let length = packet.len() as u16;
            packet[2..4].copy_from_slice(&length.to_be_bytes());
            packet[10..12].fill(0);
        } else {
            let payload_length = (packet.len() - IPV6_HEADER) as u16;
            packet[4..6].copy_from_slice(&payload_length.to_be_bytes());
        }

        let tcp = &mut packet[self.tcp_offset..];
        tcp[4..8].copy_from_slice(&sequence.to_be_bytes());
        tcp[13] = flags;
        tcp[16..18].fill(0);
        packet
    }
}

fn supported_tcp_options(mut options: &[u8]) -> bool {
    while let Some((kind, remainder)) = options.split_first() {
        match kind {
            0 => return remainder.iter().all(|byte| *byte == 0),
            1 => options = remainder,
            // Acknowledgment metadata and timestamps can be repeated in both segments.
            5 | 8 => {
                let Some(length) = remainder.first().copied().map(usize::from) else {
                    return false;
                };
                let valid_length = if *kind == 5 {
                    matches!(length, 10 | 18 | 26 | 34)
                } else {
                    length == 10
                };
                let Some(next) = options.get(length..).filter(|_| valid_length) else {
                    return false;
                };
                options = next;
            }
            _ => return false,
        }
    }
    true
}

fn client_hello_server_name(payload: &[u8]) -> Option<&str> {
    match classify_client_hello(payload) {
        ClientHello::Eligible(server_name) => Some(server_name),
        _ => None,
    }
}

fn classify_client_hello(payload: &[u8]) -> ClientHello<'_> {
    use ClientHello::{IncompleteRecord, Invalid, TrailingBytes};
    use std::cmp::Ordering;

    let [22, 3, 1..=3, high, low, record @ ..] = payload else {
        return match payload {
            [22] | [22, 3] | [22, 3, 1..=3] | [22, 3, 1..=3, _] => IncompleteRecord,
            _ => Invalid,
        };
    };
    let record_length = usize::from(u16::from_be_bytes([*high, *low]));
    if record_length == 0 || record_length > TLS_MAX_PLAINTEXT {
        return Invalid;
    }
    match record_length.cmp(&record.len()) {
        Ordering::Greater => return IncompleteRecord,
        Ordering::Less => return TrailingBytes,
        Ordering::Equal => {}
    }

    let [1, high, middle, low, hello @ ..] = record else {
        return if matches!(record, [1] | [1, _] | [1, _, _]) {
            IncompleteRecord
        } else {
            Invalid
        };
    };
    let hello_length = u32::from_be_bytes([0, *high, *middle, *low]) as usize;
    match hello_length.cmp(&hello.len()) {
        Ordering::Greater => IncompleteRecord,
        Ordering::Less => TrailingBytes,
        Ordering::Equal => parse_client_hello_body(hello).unwrap_or(Invalid),
    }
}

fn take_extension<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    take(data, 2)?;
    take_vector(data, Length::Two)
}

fn hello_extensions<'a>(body: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
    let mut hello = *body;
    let legacy_version_and_random = take(&mut hello, 34)?;
    if !matches!(legacy_version_and_random[..2], [3, 1..=3]) {
        return None;
    }
    if take_vector(&mut hello, Length::One)?.len() > 32 {
        return None;
    }
    let cipher_suites = take_vector(&mut hello, Length::Two)?;
    if cipher_suites.is_empty() || cipher_suites.len() % 2 != 0 {
        return None;
    }
    if !take_vector(&mut hello, Length::One)?.contains(&0) {
        return None;
    }
    let total = read_u16(take(&mut hello, 2)?, 0) as usize;
    if body.len() - hello.len() + total != size {
        return None;
    }
    Some(hello)
}

fn parse_client_hello_body(mut hello: &[u8]) -> Option<ClientHello<'_>> {
    let size = hello.len();
    let mut extensions = hello_extensions(&mut hello, size)?;
    let mut seen = HashSet::new();
    let mut server_name = None;
    while !extensions.is_empty() {
        let kind = read_u16(take(&mut extensions, 2)?, 0);
        let extension = take_vector(&mut extensions, Length::Two)?;
        if !seen.insert(kind) {
            return None;
        }
        if kind == ENCRYPTED_CLIENT_HELLO_EXTENSION {
            return Some(ClientHello::EncryptedHello);
        }
        if kind == SERVER_NAME_EXTENSION {
            server_name = Some(parse_server_name(extension)?);
        }
    }
    server_name.map(ClientHello::Eligible)
}

fn parse_server_name(mut extension: &[u8]) -> Option<&str> {
    let mut names = take_vector(&mut extension, Length::Two)?;
    if !extension.is_empty() || take(&mut names, 1)? != [0] {
        return None;
    }
    let name = std::str::from_utf8(take_vector(&mut names, Length::Two)?).ok()?;
    if !names.is_empty() || name.len() > 253 || name.parse::<Ipv4Addr>().is_ok() {
        return None;
    }
    name.split('.')
        .all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        .then_some(name)
}

enum Length {
    One,
    Two,
}

fn take_vector<'a>(remaining: &mut &'a [u8], size: Length) -> Option<&'a [u8]> {
    let length = match size {
        Length::One => usize::from(take(remaining, 1)?[0]),
        Length::Two => usize::from(read_u16(take(remaining, 2)?, 0)),
    };
    take(remaining, length)
}

fn take<'a>(remaining: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
    let (value, rest) = remaining.split_at_checked(length)?;
    *remaining = rest;
    Some(value)
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

#[cfg(test)]
mod tests;
