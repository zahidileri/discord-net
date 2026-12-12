use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use hickory_proto::op::{Header, Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
use rand::{TryRng, rngs::SysRng};
use serde::Serialize;

#[cfg(windows)]
mod windows;

#[derive(Debug, Serialize)]
pub struct DnsReport {
    pub host: String,
    pub upstream: SocketAddr,
    pub system: Vec<DnsQueryReport>,
    pub alternate: Vec<DnsQueryReport>,
}

#[derive(Debug, Serialize)]
pub struct DnsQueryReport {
    pub record_type: &'static str,
    pub transport: &'static str,
    pub elapsed_ms: f64,
    pub windows_status: Option<u32>,
    pub response_code: Option<u16>,
    pub records: Vec<DnsRecord>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DnsRecord {
    pub name: String,
    pub record_type: String,
    pub ttl: u32,
    pub data: String,
    pub section: &'static str,
}

impl DnsQueryReport {
    fn new(record_type: RecordType, transport: &'static str) -> Self {
        Self {
            record_type: record_type.into(),
            transport,
            elapsed_ms: 0.0,
            windows_status: None,
            response_code: None,
            records: Vec::new(),
            error: None,
        }
    }
}

/// Compare Windows' resolver and an explicit DNS server for a canonical host name.
/// `timeout` applies per alternate query, including its TCP retry. Windows controls
/// the system resolver's timeout and caching behavior.
pub fn compare(host: &str, upstream: SocketAddr, timeout: Duration) -> DnsReport {
    const TYPES: [RecordType; 2] = [RecordType::A, RecordType::AAAA];

    let qualified = format!("{}.", host.trim_end_matches('.'));
    let name = Name::from_ascii(&qualified).map_err(|error| error.to_string());
    let system = TYPES
        .into_iter()
        .map(|record_type| {
            let mut report = DnsQueryReport::new(record_type, "windows");
            match &name {
                Ok(name) => {
                    let start = Instant::now();
                    query_system(&name.to_ascii(), record_type, &mut report);
                    report.elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;
                }
                Err(error) => report.error = Some(error.clone()),
            }
            report
        })
        .collect();
    let alternate = TYPES
        .into_iter()
        .map(|record_type| {
            let mut report = DnsQueryReport::new(record_type, "udp");
            match &name {
                Ok(name) => {
                    let start = Instant::now();
                    let query = Query::query(name.clone(), record_type);
                    match query_alternate(upstream, query, start, timeout, &mut report.transport) {
                        Ok(response) => {
                            report.response_code = Some(response.metadata.response_code.into());
                            report.records = wire_records(&response);
                        }
                        Err(error) => report.error = Some(error.to_string()),
                    }
                    report.elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;
                }
                Err(error) => report.error = Some(error.clone()),
            }
            report
        })
        .collect();
    DnsReport {
        host: host.to_owned(),
        upstream,
        system,
        alternate,
    }
}

#[cfg(windows)]
use windows::query_system;

#[cfg(not(windows))]
fn query_system(_: &str, _: RecordType, report: &mut DnsQueryReport) {
    report.error = Some("Windows DNS Client is only available on Windows".into());
}

fn wire_records(response: &Message) -> Vec<DnsRecord> {
    let sections = [
        ("answer", &response.answers),
        ("authority", &response.authorities),
        ("additional", &response.additionals),
    ];
    sections
        .into_iter()
        .flat_map(|(section, records)| {
            records
                .iter()
                .map(move |record| wire_record(record, section))
        })
        .collect()
}

fn wire_record(record: &Record, section: &'static str) -> DnsRecord {
    DnsRecord {
        name: record.name.to_ascii(),
        record_type: record.record_type().to_string(),
        ttl: record.ttl,
        data: record.data.to_string(),
        section,
    }
}

fn query_alternate(
    upstream: SocketAddr,
    query: Query,
    start: Instant,
    timeout: Duration,
    transport: &mut &'static str,
) -> io::Result<Message> {
    let deadline = start
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "DNS timeout out of range"))?;
    let mut id = [0; 2];
    SysRng
        .try_fill_bytes(&mut id)
        .map_err(|error| io::Error::other(error.to_string()))?;
    let id = u16::from_be_bytes(id);
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(query.clone());
    let request = message.to_vec().map_err(invalid_message)?;

    let bind = if upstream.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)?;
    socket.connect(upstream)?;
    socket.set_write_timeout(Some(remaining(deadline)?))?;
    socket.send(&request)?;
    let mut buffer = vec![0; usize::from(u16::MAX)];
    loop {
        socket.set_read_timeout(Some(remaining(deadline)?))?;
        let size = socket.recv(&mut buffer)?;
        let response = &buffer[..size];
        let Ok(header) = checked_header(response, id, &query) else {
            continue;
        };
        if header.metadata.truncation {
            *transport = "tcp";
            return query_tcp(upstream, &request, id, &query, deadline);
        }
        return parse_response(response);
    }
}

fn checked_header(bytes: &[u8], id: u16, query: &Query) -> io::Result<Header> {
    let mut decoder = BinDecoder::new(bytes);
    let header = Header::read(&mut decoder).map_err(invalid_message)?;
    if header.metadata.id != id
        || header.metadata.message_type != MessageType::Response
        || header.metadata.op_code != OpCode::Query
        || header.counts.queries != 1
        || Query::read(&mut decoder).map_err(invalid_message)? != *query
    {
        return Err(invalid_message("DNS response does not match query"));
    }
    Ok(header)
}

fn parse_response(bytes: &[u8]) -> io::Result<Message> {
    let mut decoder = BinDecoder::new(bytes);
    let response = Message::read(&mut decoder).map_err(invalid_message)?;
    if !decoder.is_empty() {
        return Err(invalid_message("unexpected data after DNS response"));
    }
    Ok(response)
}

fn query_tcp(
    upstream: SocketAddr,
    request: &[u8],
    id: u16,
    query: &Query,
    deadline: Instant,
) -> io::Result<Message> {
    let mut stream = TcpStream::connect_timeout(&upstream, remaining(deadline)?)?;
    let size = u16::try_from(request.len()).map_err(invalid_message)?;
    let mut frame = Vec::from(size.to_be_bytes());
    frame.extend_from_slice(request);
    let mut unsent = frame.as_slice();
    while !unsent.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        let written = stream.write(unsent)?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        unsent = &unsent[written..];
    }
    let mut length = [0; 2];
    read_frame_bytes(&mut stream, &mut length, deadline)?;
    let mut bytes = vec![0; usize::from(u16::from_be_bytes(length))];
    read_frame_bytes(&mut stream, &mut bytes, deadline)?;
    if checked_header(&bytes, id, query)?.metadata.truncation {
        return Err(invalid_message("truncated DNS response over TCP"));
    }
    parse_response(&bytes)
}

fn read_frame_bytes(
    stream: &mut TcpStream,
    mut buffer: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !buffer.is_empty() {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        let size = stream.read(buffer)?;
        if size == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buffer = &mut buffer[size..];
    }
    Ok(())
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "DNS query timed out"))
}

fn invalid_message(error: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
    use std::thread;

    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::RData;
    use hickory_proto::rr::rdata::{A, AAAA, CNAME, SOA};

    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(3);

    fn name(value: &str) -> Name {
        Name::from_ascii(value).unwrap()
    }

    fn udp_socket() -> UdpSocket {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        socket
    }

    fn udp_request(socket: &UdpSocket) -> (Message, SocketAddr) {
        let mut buffer = [0; 512];
        let (size, client) = socket.recv_from(&mut buffer).unwrap();
        (Message::from_vec(&buffer[..size]).unwrap(), client)
    }

    fn response(request: &Message) -> Message {
        let mut response = Message::response(request.metadata.id, OpCode::Query);
        response.add_query(request.queries[0].clone());
        response
    }

    fn run_query(server: SocketAddr, record_type: RecordType) -> (Message, &'static str) {
        let query = Query::query(name("example.test."), record_type);
        let mut transport = "udp";
        let response = query_alternate(server, query, Instant::now(), TIMEOUT, &mut transport);
        (response.unwrap(), transport)
    }

    #[test]
    fn ignores_unmatched_datagrams_and_preserves_cname_and_a() {
        let server = udp_socket();
        let address = server.local_addr().unwrap();
        let worker = thread::spawn(move || {
            let (request, client) = udp_request(&server);
            let mut matching = response(&request);
            matching.metadata.response_code = ResponseCode::Refused;
            // A valid-looking response from a different source port is not from our upstream.
            udp_socket()
                .send_to(&matching.to_vec().unwrap(), client)
                .unwrap();
            let mut wrong_id = matching.clone();
            wrong_id.metadata.id = request.metadata.id.wrapping_add(1);
            server.send_to(&wrong_id.to_vec().unwrap(), client).unwrap();
            let mut wrong_question = matching.clone();
            wrong_question.queries[0].set_query_type(RecordType::AAAA);
            server
                .send_to(&wrong_question.to_vec().unwrap(), client)
                .unwrap();

            let canonical = name("canonical.test.");
            matching.metadata.response_code = ResponseCode::NoError;
            matching
                .add_answer(Record::from_rdata(
                    name("example.test."),
                    11,
                    RData::CNAME(CNAME(canonical.clone())),
                ))
                .add_answer(Record::from_rdata(
                    canonical,
                    7,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 3))),
                ));
            server.send_to(&matching.to_vec().unwrap(), client).unwrap();
        });

        let (answer, transport) = run_query(address, RecordType::A);
        worker.join().unwrap();
        let records = wire_records(&answer);
        assert_eq!(transport, "udp");
        assert_eq!(answer.metadata.response_code, ResponseCode::NoError);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].section, "answer");
        assert_eq!(records[0].record_type, "CNAME");
        assert_eq!(records[0].data, "canonical.test.");
        assert_eq!(records[0].ttl, 11);
        assert_eq!(records[1].record_type, "A");
        assert_eq!(records[1].data, "192.0.2.3");
        assert_eq!(records[1].ttl, 7);
    }

    #[test]
    fn preserves_nxdomain_and_its_authority_soa() {
        let server = udp_socket();
        let address = server.local_addr().unwrap();
        let worker = thread::spawn(move || {
            let (request, client) = udp_request(&server);
            let mut response = response(&request);
            response.metadata.response_code = ResponseCode::NXDomain;
            let bytes = response
                .add_authority(Record::from_rdata(
                    name("test."),
                    30,
                    RData::SOA(SOA::new(
                        name("ns.test."),
                        name("admin.test."),
                        1,
                        60,
                        60,
                        120,
                        30,
                    )),
                ))
                .to_vec()
                .unwrap();
            server.send_to(&bytes, client).unwrap();
        });

        let (answer, _) = run_query(address, RecordType::AAAA);
        worker.join().unwrap();
        let records = wire_records(&answer);
        assert_eq!(u16::from(answer.metadata.response_code), 3);
        assert!(answer.answers.is_empty());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].section, "authority");
        assert_eq!(records[0].record_type, "SOA");
        assert_eq!(records[0].ttl, 30);
    }

    #[test]
    fn retries_truncated_udp_over_tcp_and_reads_aaaa() {
        // Windows reserves different ephemeral ranges for TCP and UDP.
        let (tcp, udp, address) = (0..64)
            .find_map(|_| {
                let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
                let address = udp.local_addr().unwrap();
                TcpListener::bind(address)
                    .ok()
                    .map(|tcp| (tcp, udp, address))
            })
            .expect("no loopback port available for both UDP and TCP");
        udp.set_read_timeout(Some(TIMEOUT)).unwrap();
        let worker = thread::spawn(move || {
            let (request, client) = udp_request(&udp);
            let mut truncated = response(&request);
            truncated.metadata.truncation = true;
            let mut truncated = truncated.to_vec().unwrap();
            // The header claims an answer, but that part of the datagram was truncated.
            truncated[7] = 1;
            udp.send_to(&truncated, client).unwrap();

            let (mut stream, _) = tcp.accept().unwrap();
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            stream.set_write_timeout(Some(TIMEOUT)).unwrap();
            let mut length = [0; 2];
            stream.read_exact(&mut length).unwrap();
            let mut bytes = vec![0; usize::from(u16::from_be_bytes(length))];
            stream.read_exact(&mut bytes).unwrap();
            let retried = Message::from_vec(&bytes).unwrap();
            assert_eq!(retried.queries, request.queries);
            let bytes = response(&retried)
                .add_answer(Record::from_rdata(
                    name("example.test."),
                    20,
                    RData::AAAA(AAAA("2001:db8::3".parse::<Ipv6Addr>().unwrap())),
                ))
                .to_vec()
                .unwrap();
            let length = u16::try_from(bytes.len()).unwrap().to_be_bytes();
            stream.write_all(&length).unwrap();
            stream.write_all(&bytes).unwrap();
        });

        let (answer, transport) = run_query(address, RecordType::AAAA);
        worker.join().unwrap();
        let records = wire_records(&answer);
        assert_eq!(transport, "tcp");
        assert_eq!(records[0].record_type, "AAAA");
        assert_eq!(records[0].data, "2001:db8::3");
        assert_eq!(records[0].ttl, 20);
    }
}
