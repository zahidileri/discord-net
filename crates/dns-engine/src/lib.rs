use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use discord_net_core::{Profile, normalize_domain};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};

mod cache;
#[cfg(windows)]
mod doh;

const MAX_DNS_MESSAGE: usize = u16::MAX as usize;
const MAX_UDP_MESSAGE: u16 = 1232;
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(2);
const WORKERS_PER_TRANSPORT: usize = 2;

type Upstream = fn(&[u8], Duration) -> io::Result<UpstreamAnswer>;

struct UpstreamAnswer {
    wire: Vec<u8>,
    age: u32,
    cache_limit: u32,
}

/// Resolve an in-profile hostname over verified DoH without opening a DNS listener.
/// Only addresses in the answer section, reached from the queried name, are returned.
pub fn resolve_ips(profile: &Profile, host: &str) -> io::Result<Vec<IpAddr>> {
    #[cfg(windows)]
    {
        resolve_ips_with(profile, host, doh::query)
    }
    #[cfg(not(windows))]
    {
        let _ = (profile, host);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "DoH transport requires Windows",
        ))
    }
}

fn resolve_ips_with(profile: &Profile, host: &str, upstream: Upstream) -> io::Result<Vec<IpAddr>> {
    if !profile.matches(host) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "DNS name outside the profile",
        ));
    }
    let hostname = normalize_domain(host).map_err(invalid_message)?;
    let name = Name::from_ascii(format!("{hostname}.")).map_err(invalid_message)?;
    let mut ips = Vec::new();
    let mut failure = None;
    for record_type in [RecordType::A, RecordType::AAAA] {
        let key = cache::Key {
            query: Query::query(name.clone(), record_type),
            recursion_desired: true,
            checking_disabled: false,
            dnssec_ok: false,
        };
        match query_upstream(&key, profile.timeout(), upstream)
            .and_then(|(response, _, _)| answer_ips(&key.query, &response))
        {
            Ok(addresses) => ips.extend(addresses),
            Err(error) => failure = Some(error),
        }
    }
    if ips.is_empty() {
        return Err(failure.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "DoH returned no A or AAAA answer")
        }));
    }
    ips.sort_unstable();
    ips.dedup();
    Ok(ips)
}

fn answer_ips(query: &Query, response: &Message) -> io::Result<Vec<IpAddr>> {
    if response.metadata.response_code == ResponseCode::NXDomain {
        return Ok(Vec::new());
    }
    if response.metadata.response_code != ResponseCode::NoError {
        return Err(io::Error::other(format!(
            "DoH DNS status {}",
            response.metadata.response_code
        )));
    }
    let mut owner = &query.name;
    let mut seen = Vec::new();
    for _ in 0..=8 {
        if seen.contains(&owner) {
            return Err(invalid_message("DoH CNAME loop"));
        }
        seen.push(owner);
        let mut target = None;
        let mut addresses = Vec::new();
        for record in response
            .answers
            .iter()
            .filter(|record| &record.name == owner && record.dns_class == DNSClass::IN)
        {
            match &record.data {
                RData::CNAME(alias) => {
                    if target
                        .replace(&alias.0)
                        .is_some_and(|previous| previous != &alias.0)
                    {
                        return Err(invalid_message("Conflicting DoH CNAME answers"));
                    }
                }
                RData::A(address) if query.query_type == RecordType::A => {
                    addresses.push(IpAddr::from(address.0))
                }
                RData::AAAA(address) if query.query_type == RecordType::AAAA => {
                    addresses.push(IpAddr::from(address.0))
                }
                _ => (),
            }
        }
        let Some(target) = target else {
            return Ok(addresses);
        };
        if !addresses.is_empty() {
            return Err(invalid_message(
                "DoH owner has both CNAME and address answers",
            ));
        }
        owner = target;
    }
    Err(invalid_message("DoH CNAME chain too long"))
}

/// Listens on a loopback address for DNS over UDP and TCP, forwarding only the profile's names.
/// Dropping the listener stops its workers and releases both sockets.
pub struct DnsListener {
    address: SocketAddr,
    state: Arc<State>,
    workers: Vec<JoinHandle<io::Result<()>>>,
}

impl DnsListener {
    /// Port zero requests an ephemeral port, shared by UDP and TCP.
    /// This opens only local sockets; each accepted query uses Cloudflare's verified HTTPS endpoint.
    pub fn start(profile: Profile, bind: SocketAddr) -> io::Result<Self> {
        #[cfg(windows)]
        {
            Self::start_with(profile, bind, doh::query)
        }
        #[cfg(not(windows))]
        {
            let _ = (profile, bind);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DoH transport requires Windows",
            ))
        }
    }

    fn start_with(profile: Profile, bind: SocketAddr, upstream: Upstream) -> io::Result<Self> {
        if !bind.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS listener requires loopback",
            ));
        }
        let tcp = TcpListener::bind(bind)?;
        tcp.set_nonblocking(true)?;
        let address = tcp.local_addr()?;
        let udp = UdpSocket::bind(address)?;
        udp.set_read_timeout(Some(POLL_INTERVAL))?;
        udp.set_write_timeout(Some(POLL_INTERVAL))?;
        let tcp = Arc::new(tcp);
        let udp = Arc::new(udp);
        let mut listener = Self {
            address,
            state: Arc::new(State {
                profile,
                upstream,
                stop: AtomicBool::new(false),
                cache: Mutex::new(cache::Cache::default()),
                counters: Counters::default(),
            }),
            workers: Vec::with_capacity(2 * WORKERS_PER_TRANSPORT),
        };
        for _ in 0..WORKERS_PER_TRANSPORT {
            let socket = Arc::clone(&udp);
            let state = Arc::clone(&listener.state);
            listener.workers.push(
                thread::Builder::new()
                    .name("dns-udp".into())
                    .spawn(move || serve_udp(&socket, &state))?,
            );
            let socket = Arc::clone(&tcp);
            let state = Arc::clone(&listener.state);
            listener.workers.push(
                thread::Builder::new()
                    .name("dns-tcp".into())
                    .spawn(move || serve_tcp(&socket, &state))?,
            );
        }
        Ok(listener)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    pub fn is_running(&self) -> bool {
        self.workers.iter().all(|worker| !worker.is_finished())
    }

    /// Counts application-layer events without retaining client addresses or query names.
    pub fn stats(&self) -> DnsStats {
        let counters = &self.state.counters;
        DnsStats {
            allowed: counters.allowed.load(Ordering::Relaxed),
            refused: counters.refused.load(Ordering::Relaxed),
            cache_hits: counters.cache_hits.load(Ordering::Relaxed),
            upstream_failures: counters.upstream_failures.load(Ordering::Relaxed),
        }
    }

    pub fn shutdown(mut self) -> io::Result<()> {
        self.stop_workers()
    }

    fn stop_workers(&mut self) -> io::Result<()> {
        self.state.stop.store(true, Ordering::Relaxed);
        let mut result = Ok(());
        for worker in self.workers.drain(..) {
            let outcome = worker
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("DNS worker panicked")));
            if result.is_ok() {
                result = outcome;
            }
        }
        result
    }
}

impl Drop for DnsListener {
    fn drop(&mut self) {
        let _ = self.stop_workers();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct DnsStats {
    pub allowed: u64,
    pub refused: u64,
    pub cache_hits: u64,
    pub upstream_failures: u64,
}

#[derive(Default)]
struct Counters {
    allowed: AtomicU64,
    refused: AtomicU64,
    cache_hits: AtomicU64,
    upstream_failures: AtomicU64,
}

struct State {
    profile: Profile,
    upstream: Upstream,
    stop: AtomicBool,
    cache: Mutex<cache::Cache>,
    counters: Counters,
}

fn serve_udp(socket: &UdpSocket, state: &State) -> io::Result<()> {
    let mut buffer = vec![0; MAX_DNS_MESSAGE];
    while !state.stop.load(Ordering::Relaxed) {
        let (count, peer) = match socket.recv_from(&mut buffer) {
            Ok(message) => message,
            // Windows may report a previous send's ICMP Port Unreachable during receive.
            Err(error) if retryable(&error) || error.kind() == io::ErrorKind::ConnectionReset => {
                continue;
            }
            Err(error) => return Err(error),
        };
        if !peer.ip().is_loopback() || state.stop.load(Ordering::Relaxed) {
            continue;
        }
        if let Some(response) = answer(&buffer[..count], true, state) {
            let _ = socket.send_to(&response, peer);
        }
    }
    Ok(())
}

fn serve_tcp(socket: &TcpListener, state: &State) -> io::Result<()> {
    while !state.stop.load(Ordering::Relaxed) {
        match socket.accept() {
            Ok((stream, peer)) if peer.ip().is_loopback() => {
                let _ = serve_stream(stream, state);
            }
            Ok(_) => (),
            Err(error) if retryable(&error) => thread::sleep(POLL_INTERVAL),
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn serve_stream(mut stream: TcpStream, state: &State) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    while !state.stop.load(Ordering::Relaxed) {
        let deadline = Instant::now() + TCP_IO_TIMEOUT;
        let mut length = [0_u8; 2];
        read_frame_part(&mut stream, &mut length, deadline)?;
        let mut wire = vec![0; usize::from(u16::from_be_bytes(length))];
        read_frame_part(&mut stream, &mut wire, deadline)?;
        if state.stop.load(Ordering::Relaxed) {
            break;
        }
        let response =
            answer(&wire, false, state).ok_or_else(|| invalid_message("Invalid TCP DNS query"))?;
        let mut framed = Vec::with_capacity(2 + response.len());
        framed.extend_from_slice(&(response.len() as u16).to_be_bytes());
        framed.extend(response);
        let deadline = Instant::now() + TCP_IO_TIMEOUT;
        let mut remaining_frame = framed.as_slice();
        while !remaining_frame.is_empty() {
            stream.set_write_timeout(Some(remaining(deadline)?))?;
            let written = stream.write(remaining_frame)?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            remaining_frame = &remaining_frame[written..];
        }
    }
    Ok(())
}

fn read_frame_part(
    stream: &mut TcpStream,
    mut buffer: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !buffer.is_empty() {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        let count = stream.read(buffer)?;
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buffer = &mut buffer[count..];
    }
    Ok(())
}

fn answer(wire: &[u8], udp: bool, state: &State) -> Option<Vec<u8>> {
    let request = decode(wire).ok()?;
    if request.metadata.message_type != MessageType::Query {
        return None;
    }
    let mut response = match check_query(&request, state) {
        Ok(query) => resolve(&request, query, state).unwrap_or_else(|_| {
            state
                .counters
                .upstream_failures
                .fetch_add(1, Ordering::Relaxed);
            error_response(&request, ResponseCode::ServFail)
        }),
        Err(code) => error_response(&request, code),
    };
    // EDNS options are hop-by-hop; never reuse the resolver's OPT record or client identifiers.
    response.edns = request
        .edns
        .as_ref()
        .map(|_| response_edns(dnssec_ok(&request)));
    if response.edns.is_none() && u16::from(response.metadata.response_code) > 15 {
        response = error_response(&request, ResponseCode::ServFail);
    }
    let max_size = if udp {
        request
            .edns
            .as_ref()
            .map_or(512, |edns| edns.max_payload().min(MAX_UDP_MESSAGE)) as usize
    } else {
        MAX_DNS_MESSAGE
    };
    if let Ok(bytes) = response.to_vec()
        && bytes.len() <= max_size
    {
        return Some(bytes);
    }
    response
        .truncate()
        .to_vec()
        .ok()
        .filter(|bytes| bytes.len() <= max_size)
}

fn check_query<'a>(request: &'a Message, state: &State) -> Result<&'a Query, ResponseCode> {
    if request.metadata.op_code != OpCode::Query {
        return Err(ResponseCode::NotImp);
    }
    let [query] = request.queries.as_slice() else {
        return Err(ResponseCode::FormErr);
    };
    if request.metadata.truncation
        || request.metadata.response_code != ResponseCode::NoError
        || !request.answers.is_empty()
        || !request.authorities.is_empty()
        || !request.additionals.is_empty()
        || request.signature.is_some()
    {
        return Err(ResponseCode::FormErr);
    }
    if request
        .edns
        .as_ref()
        .is_some_and(|edns| edns.version() != 0)
    {
        return Err(ResponseCode::BADVERS);
    }
    if query.query_class != DNSClass::IN
        || !matches!(
            query.query_type,
            RecordType::A
                | RecordType::AAAA
                | RecordType::CNAME
                | RecordType::HTTPS
                | RecordType::SVCB
        )
        || !state.profile.matches(&query.name.to_ascii())
    {
        state.counters.refused.fetch_add(1, Ordering::Relaxed);
        return Err(ResponseCode::Refused);
    }
    state.counters.allowed.fetch_add(1, Ordering::Relaxed);
    Ok(query)
}

fn resolve(request: &Message, query: &Query, state: &State) -> io::Result<Message> {
    let key = cache::Key {
        query: query.clone(),
        recursion_desired: request.metadata.recursion_desired,
        checking_disabled: request.metadata.checking_disabled,
        dnssec_ok: dnssec_ok(request),
    };
    let cached = state.cache.lock().unwrap().get(&key, Instant::now());
    let mut response = if let Some(cached) = cached {
        state.counters.cache_hits.fetch_add(1, Ordering::Relaxed);
        cached
    } else {
        let (response, wire_len, cache_limit) =
            query_upstream(&key, state.profile.timeout(), state.upstream)?;
        if wire_len <= cache::MAX_ENTRY_WIRE_BYTES {
            state
                .cache
                .lock()
                .unwrap()
                .insert(key, &response, cache_limit, Instant::now());
        }
        response
    };
    response.metadata.id = request.metadata.id;
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.checking_disabled = request.metadata.checking_disabled;
    response.metadata.authentic_data &= request.metadata.authentic_data || dnssec_ok(request);
    response.queries[0] = query.clone();
    Ok(response)
}

fn query_upstream(
    key: &cache::Key,
    timeout: Duration,
    upstream: Upstream,
) -> io::Result<(Message, usize, u32)> {
    let mut request = Message::new(0, MessageType::Query, OpCode::Query);
    request.metadata.recursion_desired = key.recursion_desired;
    request.metadata.checking_disabled = key.checking_disabled;
    request.metadata.authentic_data = true;
    request.add_query(key.query.clone());
    request.set_edns(response_edns(key.dnssec_ok));
    let wire = request.to_vec().map_err(invalid_message)?;
    let answer = upstream(&wire, timeout)?;
    let mut response = decode(&answer.wire)?;
    if response.metadata.id != 0
        || response.metadata.message_type != MessageType::Response
        || response.metadata.op_code != OpCode::Query
        || response.metadata.truncation
        || response.queries.as_slice() != std::slice::from_ref(&key.query)
        || response.signature.is_some()
    {
        return Err(invalid_message(
            "DoH response does not match the forwarded DNS query",
        ));
    }
    response.edns = None;
    cache::clamp_negative_soa(&mut response, &key.query);
    cache::age_records(&mut response, answer.age);
    Ok((response, answer.wire.len(), answer.cache_limit))
}

fn response_edns(dnssec_ok: bool) -> Edns {
    let mut edns = Edns::new();
    edns.set_max_payload(MAX_UDP_MESSAGE)
        .set_dnssec_ok(dnssec_ok);
    edns
}

fn dnssec_ok(message: &Message) -> bool {
    message
        .edns
        .as_ref()
        .is_some_and(|edns| edns.flags().dnssec_ok)
}

fn error_response(request: &Message, code: ResponseCode) -> Message {
    let mut response = Message::error_msg(request.metadata.id, request.metadata.op_code, code);
    response.metadata.recursion_available = true;
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.checking_disabled = request.metadata.checking_disabled;
    if let [query] = request.queries.as_slice() {
        response.add_query(query.clone());
    }
    response
}

fn decode(bytes: &[u8]) -> io::Result<Message> {
    let mut decoder = BinDecoder::new(bytes);
    let message = Message::read(&mut decoder).map_err(invalid_message)?;
    if !decoder.is_empty() {
        return Err(invalid_message("Trailing bytes after DNS message"));
    }
    Ok(message)
}

fn invalid_message(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

fn retryable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests;
