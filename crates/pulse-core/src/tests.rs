use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use tokio::io::duplex;

use crate::config::{ClientConfig, ServerConfig};
use crate::crypto::{
    hkdf_sha256, CipherKind, Psk, StreamCipher, UdpCipher, DIR_C2S, DIR_S2C, INFO_TCP_C2S,
};
use crate::protocol::{
    NativeUdpInner, PulseStreamReader, PulseStreamWriter, StreamRequest, TargetAddr, UotFrame,
    NATIVE_UDP_TYPE_ICMP, NATIVE_UDP_TYPE_UDP,
};
use crate::quic::{inspect_quic_payload, QuicDetector, QuicMatchReason};
use crate::replay::{unix_timestamp_secs, verify_timestamp, SaltReplayGuard, UdpSlidingWindow};
use crate::slab::SlabPool;
use crate::socks5::{decode_socks5_udp, encode_socks5_udp_into_slab};
use crate::uot_queue::{EnqueueResult, UotChannelState, UotCongestionQueue, UotQueueConfig};

#[test]
fn test_hkdf_and_stream_cipher_roundtrip() {
    let psk = Psk::from_bytes([0x42u8; 32]);
    let salt = [0x11u8; 16];
    let key16 = hkdf_sha256(&psk, &salt, INFO_TCP_C2S, 16).unwrap();
    assert_eq!(key16.len(), 16);

    for cipher in [CipherKind::Aes128Gcm, CipherKind::ChaCha20Poly1305] {
        let mut enc = StreamCipher::new_c2s(&psk, cipher, &salt).unwrap();
        let mut dec = StreamCipher::new_c2s(&psk, cipher, &salt).unwrap();

        for i in 0..5u8 {
            let msg = vec![i; 64];
            let mut ct = enc.seal_to_vec(&msg).unwrap();
            let pt = dec.open_in_place(&mut ct).unwrap();
            assert_eq!(pt, msg.as_slice());
        }

        // Bidirectional session binding: different ServerSalt must fail decryption
        let ss1 = [0xAAu8; 16];
        let ss2 = [0xBBu8; 16];
        let mut s2c_enc = StreamCipher::new_s2c(&psk, cipher, &salt, &ss1).unwrap();
        let mut s2c_wrong = StreamCipher::new_s2c(&psk, cipher, &salt, &ss2).unwrap();
        let mut ct = s2c_enc.seal_to_vec(b"hello pulse").unwrap();
        assert!(s2c_wrong.open_in_place(&mut ct).is_err());
    }
}

#[tokio::test]
async fn test_stream_protocol_0rtt_tcp_and_uot() {
    let psk = Psk::generate();
    for cipher in [CipherKind::Aes128Gcm, CipherKind::ChaCha20Poly1305] {
        let (client_io, server_io) = duplex(65536);
        let (c_r, c_w) = tokio::io::split(client_io);
        let (s_r, s_w) = tokio::io::split(server_io);

        let req = StreamRequest::Tcp {
            timestamp: unix_timestamp_secs(),
            target: TargetAddr::Domain("example.com".into(), 443),
            init_data: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
        };

        let (mut cw, client_salt) = PulseStreamWriter::client_handshake(c_w, &psk, cipher, &req)
            .await
            .unwrap();
        let mut cr = PulseStreamReader::client_new(c_r, psk.clone(), cipher, client_salt);

        let (mut sr, recv_salt, recv_req) = PulseStreamReader::server_handshake(s_r, &psk, cipher)
            .await
            .unwrap();
        assert_eq!(recv_salt, client_salt);
        match recv_req {
            StreamRequest::Tcp {
                target, init_data, ..
            } => {
                assert_eq!(target, TargetAddr::Domain("example.com".into(), 443));
                assert_eq!(init_data, b"GET / HTTP/1.1\r\n\r\n");
            }
            _ => panic!("expected TCP request"),
        }

        let mut sw = PulseStreamWriter::server_new(s_w, &psk, cipher, &recv_salt).unwrap();
        sw.write_frame(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        let resp = cr.read_frame().await.unwrap().unwrap();
        assert_eq!(resp, b"HTTP/1.1 200 OK\r\n\r\n");

        cw.write_frame(b"more client bytes").await.unwrap();
        let more = sr.read_frame().await.unwrap().unwrap();
        assert_eq!(more, b"more client bytes");
    }

    // UoT header & frames roundtrip
    let uot_req = StreamRequest::Uot {
        timestamp: unix_timestamp_secs(),
        session_id: 0x0102_0304_0506_0708,
    };
    let enc = uot_req.encode().unwrap();
    let dec = StreamRequest::decode(&enc).unwrap();
    match dec {
        StreamRequest::Uot { session_id, .. } => assert_eq!(session_id, 0x0102_0304_0506_0708),
        _ => panic!("expected UoT"),
    }

    let frames = vec![
        UotFrame::Udp {
            flag: 0,
            client_port: 54321,
            remote: TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 53),
            data: vec![1, 2, 3, 4],
        },
        UotFrame::Icmp {
            flag: 0,
            icmp_id: 0x1234,
            icmp_seq: 7,
            remote: TargetAddr::Ipv4(Ipv4Addr::new(8, 8, 8, 8), 7),
            data: b"ping!".to_vec(),
        },
        UotFrame::Ping {
            flag: 0,
            timestamp_ms: 1700000000123,
        },
        UotFrame::Pong {
            flag: 0,
            timestamp_ms: 1700000000123,
        },
    ];
    for f in frames {
        let wire = f.encode().unwrap();
        let parsed = UotFrame::decode(&wire).unwrap();
        assert_eq!(parsed, f);
    }
}

#[test]
fn test_native_udp_slab_and_direction_separation() {
    let psk = Psk::generate();
    let pool = SlabPool::new(4, 16);
    let cipher = UdpCipher::new(&psk, CipherKind::Aes128Gcm, 0xCAFE_BABE_1234_5678).unwrap();

    let pkt = NativeUdpInner::new_udp(
        40000,
        TargetAddr::Ipv6(Ipv6Addr::LOCALHOST, 53),
        b"dns-query-bytes".to_vec(),
    );
    let mut slab = pool.alloc();
    pkt.seal_into_slab(&cipher, DIR_C2S, 1, &mut slab).unwrap();

    // Opening with wrong direction (reflection attack) MUST fail
    let mut reflected = slab.as_slice().to_vec();
    assert!(NativeUdpInner::open_in_place(&cipher, DIR_S2C, &mut reflected, true).is_err());

    // Opening with correct direction MUST succeed
    let mut valid = slab.as_slice().to_vec();
    let (pid, decoded) = NativeUdpInner::open_in_place(&cipher, DIR_C2S, &mut valid, true).unwrap();
    assert_eq!(pid, 1);
    assert_eq!(decoded.ptype, NATIVE_UDP_TYPE_UDP);
    assert_eq!(decoded.client_port, 40000);
    assert_eq!(decoded.payload, b"dns-query-bytes");

    // ICMP packet roundtrip
    let icmp = NativeUdpInner::new_icmp(
        0x2222,
        0x0003,
        TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 0),
        b"icmp-data".to_vec(),
    );
    icmp.seal_into_slab(&cipher, DIR_C2S, 2, &mut slab).unwrap();
    let mut valid2 = slab.as_slice().to_vec();
    let (_, dec_icmp) = NativeUdpInner::open_in_place(&cipher, DIR_C2S, &mut valid2, true).unwrap();
    assert_eq!(dec_icmp.ptype, NATIVE_UDP_TYPE_ICMP);
    assert_eq!(dec_icmp.client_port, 0x2222);
    assert_eq!(dec_icmp.remote.port(), 0x0003);
}

#[test]
fn test_anti_replay_guards() {
    let now = unix_timestamp_secs();
    assert!(verify_timestamp(now).is_ok());
    assert!(verify_timestamp(now - 25).is_ok());
    assert!(verify_timestamp(now + 25).is_ok());
    assert!(verify_timestamp(now - 35).is_err());
    assert!(verify_timestamp(now + 35).is_err());

    let salt_guard = SaltReplayGuard::new();
    let s1 = [0x01u8; 16];
    let s2 = [0x02u8; 16];
    assert!(salt_guard.check_and_insert(s1).is_ok());
    assert!(salt_guard.check_and_insert(s1).is_err());
    assert!(salt_guard.check_and_insert(s2).is_ok());

    let mut win = UdpSlidingWindow::new();
    assert!(win.check_and_accept(10));
    assert!(!win.check_and_accept(10)); // duplicate
    assert!(win.check_and_accept(12));
    assert!(win.check_and_accept(11)); // out-of-order within window
    assert!(!win.check_and_accept(11)); // duplicate
    assert!(win.check_and_accept(200)); // jump forward
    assert!(!win.check_and_accept(10)); // expired (> 128 behind)
    assert!(win.check_and_accept(73)); // 200 - 73 = 127 (just inside window)
    assert!(!win.check_and_accept(72)); // 200 - 72 = 128 (outside)
}

fn build_synthetic_quic_initial(version: u32, fixed_bit: bool, total_len: usize) -> Vec<u8> {
    let mut pkt = vec![0u8; total_len];
    let pkt_type = if version == 0x6b33_43cf { 0x10 } else { 0x00 };
    pkt[0] = 0x80 | (if fixed_bit { 0x40 } else { 0x00 }) | pkt_type;
    pkt[1..5].copy_from_slice(&version.to_be_bytes());
    pkt[5] = 8; // DCID len
    // DCID = 8 bytes (pkt[6..14])
    pkt[14] = 8; // SCID len
    // SCID = 8 bytes (pkt[15..23])
    pkt[23] = 0; // TokenLen = 0 (1-byte varint)
    // PayloadLen = 2-byte varint: (0x4000 | remaining)
    let remaining = (total_len - 26) as u16;
    let varint = 0x4000 | remaining;
    pkt[24..26].copy_from_slice(&varint.to_be_bytes());
    pkt
}

#[test]
fn test_quic_detector_precision_and_zero_false_positives() {
    // QUIC v1 Initial (Fixed bit = 1)
    let qv1 = build_synthetic_quic_initial(0x0000_0001, true, 1200);
    assert_eq!(inspect_quic_payload(&qv1), Some(QuicMatchReason::IetfInitial));

    // QUIC v1 Initial with RFC 9287 grease_quic_bit (Fixed bit = 0)
    let qv1_grease = build_synthetic_quic_initial(0x0000_0001, false, 1250);
    assert_eq!(
        inspect_quic_payload(&qv1_grease),
        Some(QuicMatchReason::IetfInitial)
    );

    // QUIC v2 Initial
    let qv2 = build_synthetic_quic_initial(0x6b33_43cf, true, 1200);
    assert_eq!(inspect_quic_payload(&qv2), Some(QuicMatchReason::IetfInitial));

    // IETF Draft-29
    let qdraft = build_synthetic_quic_initial(0xff00_001d, true, 1200);
    assert_eq!(
        inspect_quic_payload(&qdraft),
        Some(QuicMatchReason::IetfInitial)
    );

    // Google Q050
    let q050 = build_synthetic_quic_initial(0x5130_3530, true, 1200);
    assert_eq!(inspect_quic_payload(&q050), Some(QuicMatchReason::IetfInitial));

    // Initial < 1200B MUST NOT match (RFC 9000 §14.1)
    let qv1_short = build_synthetic_quic_initial(0x0000_0001, true, 500);
    assert_eq!(inspect_quic_payload(&qv1_short), None);

    // Legacy Q046 & Q043
    let mut q046 = vec![0u8; 1200];
    q046[0] = 0xC3;
    q046[1..5].copy_from_slice(b"Q046");
    assert_eq!(
        inspect_quic_payload(&q046),
        Some(QuicMatchReason::LegacyGquic)
    );

    let mut q043 = vec![0u8; 1200];
    q043[0] = 0x09;
    q043[9..13].copy_from_slice(b"Q043");
    assert_eq!(
        inspect_quic_payload(&q043),
        Some(QuicMatchReason::LegacyGquic)
    );

    // Zero false positives on common UDP protocols (design.md §5.4.3 table):
    // 1. DNS (53)
    let dns = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    assert_eq!(inspect_quic_payload(dns), None);
    // 2. STUN / WebRTC (first byte 0x00..0x3F)
    let mut stun = vec![0u8; 1200];
    stun[0] = 0x00;
    stun[1] = 0x01;
    stun[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
    assert_eq!(inspect_quic_payload(&stun), None);
    // 3. DTLS (first byte 0x16)
    let mut dtls = vec![0u8; 1200];
    dtls[0] = 0x16;
    dtls[1] = 0xFE;
    dtls[2] = 0xFD;
    assert_eq!(inspect_quic_payload(&dtls), None);
    // 4. WireGuard (first byte 0x01..0x04)
    let mut wg = vec![0u8; 1200];
    wg[0] = 0x01;
    assert_eq!(inspect_quic_payload(&wg), None);
    // 5. NTP (48B)
    let mut ntp = vec![0u8; 48];
    ntp[0] = 0x1B;
    assert_eq!(inspect_quic_payload(&ntp), None);
    // 6. RTP (first byte 0x80, random SSRC)
    let mut rtp = vec![0u8; 1200];
    rtp[0] = 0x80;
    rtp[1] = 0x60;
    rtp[2] = 0x12;
    rtp[3] = 0x34;
    rtp[4] = 0x56;
    assert_eq!(inspect_quic_payload(&rtp), None);

    // Negative Flow Cache (Rule C)
    let det = QuicDetector::with_params(true, false, 16, Duration::from_secs(30));
    let src_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
    let dst = TargetAddr::Ipv4(Ipv4Addr::new(142, 250, 1, 1), 443);
    assert_eq!(
        det.should_drop(src_ip, 50000, &dst, &qv1),
        Some(QuicMatchReason::IetfInitial)
    );
    // Subsequent short-header encrypted QUIC packet on same 5-tuple hits cache!
    let short_hdr = vec![0x43u8; 100];
    assert_eq!(
        det.should_drop(src_ip, 50000, &dst, &short_hdr),
        Some(QuicMatchReason::NegativeFlowCache)
    );
    // Different port is NOT affected
    assert_eq!(det.should_drop(src_ip, 50001, &dst, &short_hdr), None);
}

#[test]
fn test_uot_congestion_queue_watermarks_and_cold_start() {
    let cfg = UotQueueConfig {
        queue_packets: 8,
        max_backlog_bytes: 32_768,
        ..Default::default()
    };
    let q = UotCongestionQueue::new(cfg, UotChannelState::Connecting);

    let bulk = || UotFrame::Udp {
        flag: 0,
        client_port: 1000,
        remote: TargetAddr::Ipv4(Ipv4Addr::new(8, 8, 4, 4), 12345),
        data: vec![0u8; 100],
    };
    let dns = || UotFrame::Udp {
        flag: 0,
        client_port: 1001,
        remote: TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 53),
        data: vec![0u8; 50],
    };

    // Cold start allows at most 4 packets
    for _ in 0..4 {
        assert_eq!(q.try_enqueue(bulk()), EnqueueResult::Enqueued);
    }
    assert_eq!(q.try_enqueue(bulk()), EnqueueResult::DroppedColdStartFull);

    // Reconnecting drops everything immediately and clears queue
    q.set_state(UotChannelState::Reconnecting);
    assert_eq!(q.stats().0, 0);
    assert_eq!(q.try_enqueue(dns()), EnqueueResult::DroppedReconnecting);

    // Connected: soft watermark = 75% of 8 = 6 packets
    q.set_state(UotChannelState::Connected);
    for _ in 0..6 {
        assert_eq!(q.try_enqueue(bulk()), EnqueueResult::Enqueued);
    }
    // 7th bulk packet hits 75% soft watermark -> early drop!
    assert_eq!(q.try_enqueue(bulk()), EnqueueResult::DroppedSoftWatermark);
    // DNS(53) and Keepalive can still use remaining 25% slots (packets 7 & 8)
    assert_eq!(q.try_enqueue(dns()), EnqueueResult::Enqueued);
    assert_eq!(
        q.try_enqueue(UotFrame::Ping {
            flag: 0,
            timestamp_ms: 1
        }),
        EnqueueResult::Enqueued
    );
    // 9th packet hits 100% hard limit -> drop even DNS
    assert_eq!(q.try_enqueue(dns()), EnqueueResult::DroppedHardFull);
}

#[test]
fn test_socks5_udp_slab_framing() {
    let pool = SlabPool::new(2, 4);
    let mut slab = pool.alloc();
    let dst = TargetAddr::Domain("dns.google".into(), 53);
    encode_socks5_udp_into_slab(&dst, b"query", &mut slab).unwrap();
    let (parsed, payload) = decode_socks5_udp(slab.as_slice()).unwrap();
    assert_eq!(parsed, dst);
    assert_eq!(payload, b"query");

    // Fragmented packet (FRAG != 0) must be rejected
    let mut frag = slab.as_slice().to_vec();
    frag[2] = 0x01;
    assert!(decode_socks5_udp(&frag).is_err());
}

#[test]
fn test_config_validation() {
    let psk = Psk::generate().to_base64();
    let valid_client = format!(
        r#"
[general]
log_level = "info"
control_listen = "127.0.0.1:9090"

[inbounds.tun]
enable = true
inet4_address = "198.18.0.1/16"

[dns]
enable = true
listen = "198.18.0.2:53"
fake_ip_range = "198.18.0.3-198.18.255.254"

[[outbounds]]
tag = "vps-main"
type = "pulse-native"
server = "1.2.3.4"
port = 4433
psk = "{psk}"

[[outbound_groups]]
tag = "failover"
type = "failover"
members = ["vps-main"]

[routing]
default_outbound = "failover"
rules = ["DOMAIN-SUFFIX,cn,DIRECT", "MATCH,failover"]
"#
    );
    assert!(ClientConfig::from_toml_str(&valid_client).is_ok());

    // Conflict: dns.listen overlaps fake_ip_range
    let bad_dns = valid_client.replace("198.18.0.2:53", "198.18.0.5:53");
    assert!(ClientConfig::from_toml_str(&bad_dns).is_err());

    // Cycle in outbound_groups
    let cyclic = format!(
        r#"
[[outbounds]]
tag = "n1"
type = "pulse-native"
server = "1.2.3.4"
port = 4433
psk = "{psk}"

[[outbound_groups]]
tag = "g1"
type = "failover"
members = ["g2"]

[[outbound_groups]]
tag = "g2"
type = "failover"
members = ["g1"]

[routing]
default_outbound = "g1"
"#
    );
    assert!(ClientConfig::from_toml_str(&cyclic).is_err());

    // Valid server config
    let valid_srv = format!(
        r#"
[server]
psk = "{psk}"
cipher = "aes-128-gcm"
[server.native]
enable = true
listen_tcp = "0.0.0.0:4433"
listen_udp = "0.0.0.0:4433"
[server.ws]
enable = true
listen = "127.0.0.1:8443"
path = "/ws/test"
[upstream]
type = "direct"
udp = true
"#
    );
    assert!(ServerConfig::from_toml_str(&valid_srv).is_ok());
}
