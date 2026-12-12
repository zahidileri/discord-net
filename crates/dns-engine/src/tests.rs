use std::net::{Ipv4Addr, Ipv6Addr};

use hickory_proto::rr::rdata::{A, AAAA, CNAME, SOA};
use hickory_proto::rr::{Name, RData, Record};

use super::*;

const PROFILE: &str = include_str!("../../../config/default.example.toml");
const TEST_IO_TIMEOUT: Duration = Duration::from_secs(5);

fn name(domain: &str) -> Name {
    Name::from_ascii(domain).unwrap()
}

fn query(id: u16, domain: &str, record_type: RecordType) -> Message {
    let mut request = Message::new(id, MessageType::Query, OpCode::Query);
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(name(domain), record_type));
    request
}

fn example_upstream(wire: &[u8], _: Duration) -> io::Result<UpstreamAnswer> {
    let request = decode(wire)?;
    let question = &request.queries[0];
    assert_eq!(request.metadata.id, 0);
    assert!(request.edns.as_ref().unwrap().options().as_ref().is_empty());
    let mut response = Message::response(0, OpCode::Query);
    response.metadata.recursion_available = true;
    response.add_query(question.clone());
    let zone = name("discord.com.");
    let owner = question.name.clone();
    match owner.to_ascii().as_str() {
        "wrong.discord.com." => {
            response.queries[0].name = name("other.discord.com.");
        }
        "broken.discord.com." => {
            return Err(io::ErrorKind::TimedOut.into());
        }
        "nx.discord.com." | "nodata.discord.com." => {
            if owner == name("nx.discord.com.") {
                response.metadata.response_code = ResponseCode::NXDomain;
            }
            let soa = SOA::new(
                name("ns.discord.com."),
                name("hostmaster.discord.com."),
                1,
                2,
                3,
                4,
                30,
            );
            response
                .authorities
                .push(Record::from_rdata(zone, 90, RData::SOA(soa)));
        }
        "big.discord.com." => {
            for index in 0..30 {
                let ip = Ipv6Addr::from(0x2001_0db8_0000_0000_0000_0000_0000_0000_u128 + index);
                response.answers.push(Record::from_rdata(
                    owner.clone(),
                    120,
                    RData::AAAA(AAAA(ip)),
                ));
            }
        }
        _ => {
            let canonical = name("edge.example.net.");
            response.answers.push(Record::from_rdata(
                owner,
                90,
                RData::CNAME(CNAME(canonical.clone())),
            ));
            let address = match question.query_type {
                RecordType::A => RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
                RecordType::AAAA => RData::AAAA(AAAA("2001:db8::1".parse().unwrap())),
                _ => unreachable!(),
            };
            response
                .answers
                .push(Record::from_rdata(canonical, 120, address));
            response.answers.push(Record::from_rdata(
                name("unrelated.example.net."),
                120,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 2))),
            ));
        }
    }
    Ok(UpstreamAnswer {
        wire: response.to_vec().unwrap(),
        age: 5,
        cache_limit: 60,
    })
}

fn listener() -> DnsListener {
    DnsListener::start_with(
        Profile::parse(PROFILE).unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        example_upstream,
    )
    .unwrap()
}

fn udp_query(address: SocketAddr, request: &Message) -> Message {
    let bind = if address.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    };
    let socket = UdpSocket::bind(bind).unwrap();
    socket.connect(address).unwrap();
    socket.set_read_timeout(Some(TEST_IO_TIMEOUT)).unwrap();
    socket.send(&request.to_vec().unwrap()).unwrap();
    let mut wire = [0; MAX_UDP_MESSAGE as usize];
    let len = socket.recv(&mut wire).unwrap();
    decode(&wire[..len]).unwrap()
}

fn tcp_query(stream: &mut TcpStream, request: &Message) -> Message {
    let bytes = request.to_vec().unwrap();
    stream
        .write_all(&(bytes.len() as u16).to_be_bytes())
        .unwrap();
    stream.write_all(&bytes).unwrap();
    let mut length = [0; 2];
    stream.read_exact(&mut length).unwrap_or_else(|error| {
        panic!(
            "TCP DNS query {} response length: {error}",
            request.metadata.id
        )
    });
    let mut wire = vec![0; u16::from_be_bytes(length) as usize];
    stream.read_exact(&mut wire).unwrap_or_else(|error| {
        panic!(
            "TCP DNS query {} response body ({} bytes): {error}",
            request.metadata.id,
            wire.len()
        )
    });
    decode(&wire).unwrap()
}

#[test]
fn scopes_udp_queries_and_restores_client_id_on_cache_hit() {
    let server = listener();
    let address = server.local_addr();
    let mut request = query(11, "discord.com.", RecordType::A);
    let first = udp_query(address, &request);
    assert_eq!(first.metadata.id, 11);
    assert_eq!(first.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(first.answers[1].record_type(), RecordType::A);
    assert_eq!(first.answers[1].ttl, 115);
    request.metadata.id = 23;
    request.queries[0].name = name("Discord.COM.");
    let hit = udp_query(address, &request);
    assert_eq!(hit.metadata.id, 23);
    assert_eq!(hit.queries[0].name.to_ascii(), "Discord.COM.");
    let denied = udp_query(address, &query(33, "notdiscord.com.", RecordType::A));
    assert_eq!(denied.metadata.response_code, ResponseCode::Refused);
    // A CNAME answer does not open a second namespace.
    let target = udp_query(address, &query(34, "edge.example.net.", RecordType::A));
    assert_eq!(target.metadata.response_code, ResponseCode::Refused);
    assert_eq!(
        server.stats(),
        DnsStats {
            allowed: 2,
            refused: 2,
            cache_hits: 1,
            upstream_failures: 0
        }
    );
    assert!(server.is_running());
    server.shutdown().unwrap();
    let rebound =
        DnsListener::start_with(Profile::parse(PROFILE).unwrap(), address, example_upstream)
            .unwrap();
    rebound.shutdown().unwrap();
}

#[test]
fn rejects_upstream_mismatch_and_preserves_negative_responses() {
    let server = listener();
    let address = server.local_addr();
    for host in ["wrong.discord.com.", "broken.discord.com."] {
        let response = udp_query(address, &query(55, host, RecordType::AAAA));
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
        assert!(response.answers.is_empty());
    }
    for (id, domain, code) in [
        (1, "nx.discord.com.", ResponseCode::NXDomain),
        (2, "nodata.discord.com.", ResponseCode::NoError),
    ] {
        let request = query(id, domain, RecordType::AAAA);
        for _ in 0..2 {
            let result = udp_query(address, &request);
            assert_eq!(result.metadata.response_code, code);
            assert!(result.answers.is_empty());
            assert_eq!(result.authorities[0].record_type(), RecordType::SOA);
            assert_eq!(result.authorities[0].ttl, 25);
        }
    }
    assert_eq!(server.stats().cache_hits, 2);
    assert_eq!(server.stats().upstream_failures, 2);
}

#[test]
fn truncates_for_legacy_udp_and_supports_edns_and_persistent_tcp() {
    let server = listener();
    let address = server.local_addr();
    let mut request = query(44, "big.discord.com.", RecordType::AAAA);
    let truncated = udp_query(address, &request);
    assert!(truncated.metadata.truncation);
    assert!(truncated.answers.is_empty());

    let mut stream = TcpStream::connect_timeout(&address, TEST_IO_TIMEOUT).unwrap();
    stream.set_read_timeout(Some(TEST_IO_TIMEOUT)).unwrap();
    for id in [48, 49] {
        request.metadata.id = id;
        let answer = tcp_query(&mut stream, &request);
        assert_eq!(answer.metadata.id, id);
        assert_eq!(answer.answers.len(), 30);
        assert!(!answer.metadata.truncation);
    }
    drop(stream);

    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    request.set_edns(edns);
    let answer = udp_query(address, &request);
    assert_eq!(answer.answers.len(), 30);
    assert_eq!(answer.edns.unwrap().max_payload(), 1232);
    assert!(!answer.metadata.truncation);
}

#[test]
fn rejects_non_loopback_and_accepts_ipv6_loopback() {
    let invalid = DnsListener::start_with(
        Profile::parse(PROFILE).unwrap(),
        "0.0.0.0:0".parse().unwrap(),
        example_upstream,
    );
    assert!(matches!(invalid, Err(error) if error.kind() == io::ErrorKind::InvalidInput));
    let ipv6 = DnsListener::start_with(
        Profile::parse(PROFILE).unwrap(),
        "[::1]:0".parse().unwrap(),
        example_upstream,
    )
    .unwrap();
    let answer = udp_query(
        ipv6.local_addr(),
        &query(51, "discord.com.", RecordType::AAAA),
    );
    assert_eq!(answer.answers[1].record_type(), RecordType::AAAA);
}

#[test]
fn refuses_multiple_questions_and_unsupported_types_or_edns_version() {
    let server = listener();
    let mut multiple = query(1, "discord.com.", RecordType::A);
    multiple.add_query(Query::query(name("example.net."), RecordType::A));
    assert_eq!(
        udp_query(server.local_addr(), &multiple)
            .metadata
            .response_code,
        ResponseCode::FormErr
    );
    let any = query(2, "discord.com.", RecordType::ANY);
    assert_eq!(
        udp_query(server.local_addr(), &any).metadata.response_code,
        ResponseCode::Refused
    );
    let mut unsupported = query(3, "discord.com.", RecordType::A);
    let mut edns = Edns::new();
    edns.set_version(1);
    unsupported.set_edns(edns);
    let response = udp_query(server.local_addr(), &unsupported);
    assert_eq!(u16::from(response.metadata.response_code), 16);
    assert_eq!(response.edns.unwrap().version(), 0);
    assert_eq!(server.stats().allowed, 0);
}

#[test]
fn resolves_only_addresses_reachable_from_the_question() {
    let profile = Profile::parse(PROFILE).unwrap();
    let ips = resolve_ips_with(&profile, "DISCORD.COM.", example_upstream).unwrap();
    assert_eq!(
        ips,
        [
            "192.0.2.1".parse::<IpAddr>().unwrap(),
            "2001:db8::1".parse().unwrap()
        ]
    );
    let refused = resolve_ips_with(&profile, "notdiscord.com", example_upstream).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
    let empty = resolve_ips_with(&profile, "nx.discord.com", example_upstream).unwrap_err();
    assert_eq!(empty.kind(), io::ErrorKind::NotFound);
    let mismatch = resolve_ips_with(&profile, "wrong.discord.com", example_upstream).unwrap_err();
    assert_eq!(mismatch.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn detects_cname_loops_and_rejects_unrelated_additional_addresses() {
    let question = Query::query(name("discord.com."), RecordType::A);
    let mut response = Message::response(0, OpCode::Query);
    response.answers.push(Record::from_rdata(
        question.name.clone(),
        60,
        RData::CNAME(CNAME(name("alias.example.net."))),
    ));
    response.additionals.push(Record::from_rdata(
        name("alias.example.net."),
        60,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 7))),
    ));
    assert!(answer_ips(&question, &response).unwrap().is_empty());
    response.answers.push(Record::from_rdata(
        name("alias.example.net."),
        60,
        RData::CNAME(CNAME(question.name.clone())),
    ));
    assert_eq!(
        answer_ips(&question, &response).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[cfg(windows)]
#[test]
#[ignore = "requires direct HTTPS to Cloudflare 1.1.1.1"]
fn live_doh_forwards_public_discord_dns() {
    let server = DnsListener::start(
        Profile::parse(PROFILE).unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let request = query(9, "discord.com.", RecordType::A);
    let upstream = doh::query(&request.to_vec().unwrap(), Duration::from_secs(5)).unwrap();
    assert_eq!(
        decode(&upstream.wire).unwrap().metadata.response_code,
        ResponseCode::NoError
    );
    let response = udp_query(server.local_addr(), &request);
    assert_eq!(response.metadata.id, 9);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::A)
    );
    let addresses = resolve_ips(&Profile::parse(PROFILE).unwrap(), "discord.com").unwrap();
    assert!(addresses.iter().any(IpAddr::is_ipv4));
}
