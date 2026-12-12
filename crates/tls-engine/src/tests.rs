use super::*;

const HOST: &str = "gateway.discord.gg";

#[test]
fn prefix_requires_complete_name_and_consistent_record_length() {
    let mut hello = client_hello(HOST, &[]);
    let end = hello
        .windows(HOST.len())
        .position(|w| w == HOST.as_bytes())
        .unwrap()
        + HOST.len();
    for n in 0..=hello.len() {
        let raw = ipv4_packet(&hello[..n], &OPTIONS, 42, TCP_ACK);
        let p = inspect(&raw).unwrap();
        assert_eq!(p.prefix_name().is_some(), (end..hello.len()).contains(&n));
        assert!(p.split_prefix(|_| false).is_none());
        if let Some([tail, head]) = p.split_prefix(|host| host == HOST) {
            assert_eq!(
                [
                    inspect(&head).unwrap().payload(),
                    inspect(&tail).unwrap().payload()
                ]
                .concat(),
                &hello[..n]
            );
        }
    }
    hello[4] += 1;
    assert!(
        inspect(&ipv6_packet(&hello[..end]))
            .unwrap()
            .prefix_name()
            .is_none()
    );
}

#[test]
fn probe_has_independent_record_and_bounded_hop_limit() {
    let hello = client_hello(HOST, &[]);
    for original in [
        ipv4_packet(&hello, &OPTIONS, 7, TCP_ACK),
        ipv6_packet(&hello),
    ] {
        let p = inspect(&original).unwrap();
        assert!(p.short_probe(0).is_none());
        assert!(p.short_probe(6).is_none());
        let probe = p.short_probe(5).unwrap();
        let q = inspect(&probe).unwrap();
        assert_eq!(q.hop_limit(), 5);
        assert_eq!(q.sequence(), p.sequence());
        assert_eq!(q.client_hello_server_name(), Some("www.example.com"));
        assert_eq!(p.payload(), hello);
        assert!(
            !q.payload()
                .windows(HOST.len())
                .any(|w| w == HOST.as_bytes())
        );
    }
}

#[test]
fn splits_parsed_name_even_when_random_contains_same_bytes() {
    let mut hello = client_hello(HOST, &[]);
    hello[11..11 + HOST.len()].copy_from_slice(HOST.as_bytes());
    let original = ipv4_packet(&hello, &OPTIONS, u32::MAX, TCP_ACK | TCP_PSH);
    let packet = inspect(&original).unwrap();
    assert!(packet.split_server_name(|_| false).is_none());
    let [tail, head] = packet.split_server_name(|host| host == HOST).unwrap();
    let (head, tail) = (inspect(&head).unwrap(), inspect(&tail).unwrap());
    let (a, b) = HOST.as_bytes().split_at(HOST.len() / 2);
    assert!(head.payload().ends_with(a));
    assert!(tail.payload().starts_with(b));
    assert!(head.payload().len() > 43);
    assert_eq!([head.payload(), tail.payload()].concat(), hello);
    assert_eq!(
        tail.sequence(),
        u32::MAX.wrapping_add(head.payload().len() as u32)
    );
}
const OPTIONS: [u8; 12] = [1, 1, 8, 10, 0, 0, 0, 100, 0, 0, 0, 99];

#[test]
fn reverses_ipv4_tcp_segments_at_offset_two() {
    let hello = client_hello(HOST, &[]);
    let original = ipv4_packet(&hello, &OPTIONS, u32::MAX, TCP_ACK | TCP_PSH);
    let packet = inspect(&original).unwrap();
    assert_eq!(packet.source(), "192.0.2.10:55000".parse().unwrap());
    assert_eq!(packet.destination(), "198.51.100.20:443".parse().unwrap());
    assert_eq!(packet.client_hello_server_name(), Some(HOST));
    assert_eq!(packet.sequence(), u32::MAX);
    assert_eq!(packet.acknowledgment(), 4321);

    let [tail, head] = packet.split_client_hello(|host| host == HOST).unwrap();
    let tail_view = inspect(&tail).unwrap();
    let head_view = inspect(&head).unwrap();
    assert_eq!(head_view.sequence(), u32::MAX);
    assert_eq!(tail_view.sequence(), 1);
    assert_eq!(head_view.flags(), TCP_ACK);
    assert_eq!(tail_view.flags(), TCP_ACK | TCP_PSH);
    assert_eq!(head_view.payload(), &hello[..2]);
    assert_eq!(tail_view.payload(), &hello[2..]);

    for segment in [&head, &tail] {
        let view = inspect(segment).unwrap();
        assert_eq!(view.source(), packet.source());
        assert_eq!(view.destination(), packet.destination());
        assert_eq!(view.acknowledgment(), packet.acknowledgment());
        assert_eq!(read_u16(segment, 2) as usize, segment.len());
        assert_eq!(
            &segment[IPV4_HEADER + TCP_HEADER..view.payload_offset],
            &OPTIONS
        );
        assert_eq!(read_u16(segment, 4), read_u16(&original, 4));
        assert_eq!(read_u16(segment, 10), 0);
        assert_eq!(read_u16(segment, IPV4_HEADER + 16), 0);
    }
    assert_ne!(read_u16(&original, 10), 0);
    assert_ne!(read_u16(&original, IPV4_HEADER + 16), 0);
}

#[test]
fn reverses_ipv6_tcp_segments_and_updates_payload_length() {
    let hello = client_hello(HOST, &[]);
    let original = ipv6_packet(&hello);
    let packet = inspect(&original).unwrap();
    assert_eq!(packet.source(), "[2001:db8::1]:55000".parse().unwrap());
    assert_eq!(packet.destination(), "[2001:db8::2]:443".parse().unwrap());

    let [tail, head] = packet.split_client_hello(|host| host == HOST).unwrap();
    assert_eq!(&head[IPV6_HEADER + TCP_HEADER..], &hello[..2]);
    assert_eq!(&tail[IPV6_HEADER + TCP_HEADER..], &hello[2..]);
    assert_eq!(inspect(&head).unwrap().flags(), TCP_ACK);
    assert_eq!(inspect(&tail).unwrap().flags(), TCP_ACK);
    for segment in [head, tail] {
        assert_eq!(read_u16(&segment, 4) as usize, segment.len() - IPV6_HEADER);
        assert_eq!(read_u16(&segment, IPV6_HEADER + 16), 0);
    }
}

#[test]
fn never_splits_without_caller_authorization() {
    let original = ipv4_packet(&client_hello(HOST, &[]), &[], 100, TCP_ACK);
    let packet = inspect(&original).unwrap();
    let mut checked = false;
    assert!(
        packet
            .split_client_hello(|host| {
                checked = true;
                assert_eq!(host, HOST);
                false
            })
            .is_none()
    );
    assert!(checked);
}

#[test]
fn bypasses_fin_syn_rst_urg_ecn_and_authenticated_or_malformed_options() {
    let hello = client_hello(HOST, &[]);
    for flags in [0, 0x11, 0x12, 0x14, 0x30, 0x50, 0x90] {
        let original = ipv4_packet(&hello, &[], 100, flags);
        let packet = inspect(&original).unwrap();
        assert_eq!(packet.flags(), flags);
        assert!(
            packet
                .split_client_hello(|_| panic!("ineligible flags"))
                .is_none()
        );
    }
    for options in [[29, 4, 0, 0], [19, 4, 0, 0], [8, 10, 0, 0], [0, 1, 0, 0]] {
        let original = ipv4_packet(&hello, &options, 100, TCP_ACK);
        assert!(
            inspect(&original)
                .unwrap()
                .split_client_hello(|_| panic!("ineligible options"))
                .is_none()
        );
    }
}

#[test]
fn bypasses_ip_fragments_options_and_extension_headers() {
    let hello = client_hello(HOST, &[]);
    let mut v4 = ipv4_packet(&hello, &[], 100, TCP_ACK);
    for fragment_field in [0x2000u16, 0x2001, 0x0001, 0x8000] {
        v4[6..8].copy_from_slice(&fragment_field.to_be_bytes());
        assert!(inspect(&v4).is_none());
    }
    v4[6..8].fill(0);
    assert!(
        inspect(&v4)
            .unwrap()
            .split_client_hello(|_| panic!("non-atomic IPv4"))
            .is_none()
    );
    v4[0] = 0x46;
    assert!(inspect(&v4).is_none());

    let mut v6 = ipv6_packet(&hello);
    for next_header in [0, 43, 44, 60] {
        v6[6] = next_header;
        assert!(inspect(&v6).is_none());
    }
}

#[test]
fn bypasses_partial_or_coalesced_tls_records_and_encrypted_hello() {
    let hello = client_hello(HOST, &[]);
    for length in 0..hello.len() {
        let original = ipv4_packet(&hello[..length], &[], 100, TCP_ACK);
        assert!(
            inspect(&original)
                .unwrap()
                .client_hello_server_name()
                .is_none()
        );
    }
    let mut coalesced = hello.clone();
    coalesced.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
    assert!(client_hello_server_name(&coalesced).is_none());
    assert!(client_hello_server_name(&client_hello(HOST, &[0xfe, 0x0d, 0, 0])).is_none());
    assert!(client_hello_server_name(&client_hello(HOST, &[0, 43, 0, 0])).is_none());
}

#[test]
fn classifies_client_hello_without_changing_split_eligibility() {
    let hello = client_hello(HOST, &[]);
    let mut trailing = hello.clone();
    trailing.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
    let encrypted = client_hello(HOST, &[0xfe, 0x0d, 0, 0]);
    let cases = [
        (hello.as_slice(), ClientHello::Eligible(HOST)),
        (&hello[..hello.len() - 1], ClientHello::IncompleteRecord),
        (trailing.as_slice(), ClientHello::TrailingBytes),
        (encrypted.as_slice(), ClientHello::EncryptedHello),
        (&[23, 3, 3, 0, 1, 0], ClientHello::Invalid),
    ];
    for (payload, expected) in cases {
        let original = ipv4_packet(payload, &[], 100, TCP_ACK);
        let packet = inspect(&original).unwrap();
        assert_eq!(packet.classify_client_hello(), expected);
        assert_eq!(
            packet.split_client_hello(|_| true).is_some(),
            matches!(expected, ClientHello::Eligible(_)),
        );
    }
}

#[test]
fn rejects_invalid_sni_and_packet_lengths() {
    for name in [
        "",
        "a..b",
        "foo.discord.gg.",
        "-foo.discord.gg",
        "foo.-b",
        "127.0.0.1",
        "foo\0.discord.gg",
        "öz.discord.gg",
    ] {
        assert!(
            client_hello_server_name(&client_hello(name, &[])).is_none(),
            "{name:?}"
        );
    }
    let mut original = ipv4_packet(&client_hello(HOST, &[]), &[], 100, TCP_ACK);
    for length in 0..original.len() {
        assert!(inspect(&original[..length]).is_none());
    }
    original[IPV4_HEADER + 12] = 4 << 4;
    assert!(inspect(&original).is_none());
}

fn ipv4_packet(payload: &[u8], options: &[u8], sequence: u32, flags: u8) -> Vec<u8> {
    let mut packet = vec![0; IPV4_HEADER];
    packet[0] = 0x45;
    packet[4..6].copy_from_slice(&4567u16.to_be_bytes());
    packet[6..8].copy_from_slice(&IPV4_DONT_FRAGMENT.to_be_bytes());
    packet[8] = 64;
    packet[9] = TCP_PROTOCOL;
    packet[10..12].copy_from_slice(&0x1111u16.to_be_bytes());
    packet[12..16].copy_from_slice(&[192, 0, 2, 10]);
    packet[16..20].copy_from_slice(&[198, 51, 100, 20]);
    packet.extend_from_slice(&tcp_segment(payload, options, sequence, flags));
    let length = packet.len() as u16;
    packet[2..4].copy_from_slice(&length.to_be_bytes());
    packet
}

fn ipv6_packet(payload: &[u8]) -> Vec<u8> {
    let tcp = tcp_segment(payload, &[], 7, TCP_ACK);
    let mut packet = vec![0; IPV6_HEADER];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
    packet[6] = TCP_PROTOCOL;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
    packet[24..40].copy_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
    packet.extend_from_slice(&tcp);
    packet
}

fn tcp_segment(payload: &[u8], options: &[u8], sequence: u32, flags: u8) -> Vec<u8> {
    let mut segment = vec![0; TCP_HEADER];
    segment[..2].copy_from_slice(&55000u16.to_be_bytes());
    segment[2..4].copy_from_slice(&443u16.to_be_bytes());
    segment[4..8].copy_from_slice(&sequence.to_be_bytes());
    segment[8..12].copy_from_slice(&4321u32.to_be_bytes());
    segment[12] = (((TCP_HEADER + options.len()) / 4) as u8) << 4;
    segment[13] = flags;
    segment[14..16].copy_from_slice(&1234u16.to_be_bytes());
    segment[16..18].copy_from_slice(&0x2222u16.to_be_bytes());
    segment.extend_from_slice(options);
    segment.extend_from_slice(payload);
    segment
}

fn client_hello(host: &str, extra_extensions: &[u8]) -> Vec<u8> {
    let mut server_name = vec![0];
    append_u16_vector(&mut server_name, host.as_bytes());
    let mut server_names = Vec::new();
    append_u16_vector(&mut server_names, &server_name);
    let mut extensions = vec![0, 0];
    append_u16_vector(&mut extensions, &server_names);
    extensions.extend_from_slice(&[0, 43, 0, 3, 2, 3, 4]);
    extensions.extend_from_slice(extra_extensions);

    let mut hello = vec![3, 3];
    hello.extend_from_slice(&[0x55; 32]);
    hello.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
    append_u16_vector(&mut hello, &extensions);

    let mut handshake = vec![1];
    handshake.extend_from_slice(&(hello.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&hello);
    let mut record = vec![22, 3, 1];
    append_u16_vector(&mut record, &handshake);
    record
}

fn append_u16_vector(buffer: &mut Vec<u8>, data: &[u8]) {
    buffer.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buffer.extend_from_slice(data);
}
