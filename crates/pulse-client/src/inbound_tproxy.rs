use anyhow::Result;
use pulse_core::config::TproxyInboundConfig;

use crate::inbound_mixed::InboundContext;

#[cfg(target_os = "linux")]
pub async fn run_tproxy_inbound(cfg: TproxyInboundConfig, ctx: InboundContext) -> Result<()> {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::os::fd::AsRawFd;
    use std::sync::Arc;
    use std::time::Duration;

    use pulse_core::protocol::TargetAddr;
    use socket2::{Domain, Protocol, Socket, Type};
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::sync::mpsc;
    use tracing::{debug, info, warn};

    use crate::inbound_mixed::dispatch_tcp_connection;
    use crate::outbound::InboundDatagramReply;
    use crate::sniff::{extract_http_host, extract_tls_sni, looks_like_http_method};

    // 1. TCP TPROXY listener with IP_TRANSPARENT
    let tcp_addr: SocketAddr = cfg.listen_tcp.parse()?;
    let tcp_domain = if tcp_addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let tcp_sock = Socket::new(tcp_domain, Type::STREAM, Some(Protocol::TCP))?;
    tcp_sock.set_reuse_address(true)?;
    tcp_sock.set_nonblocking(true)?;
    let one: libc::c_int = 1;
    unsafe {
        if libc::setsockopt(
            tcp_sock.as_raw_fd(),
            libc::SOL_IP,
            libc::IP_TRANSPARENT,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    tcp_sock.bind(&tcp_addr.into())?;
    tcp_sock.listen(1024)?;
    let std_listener: std::net::TcpListener = tcp_sock.into();
    let listener = TcpListener::from_std(std_listener)?;
    info!("Pulse TPROXY TCP listening on {}", cfg.listen_tcp);

    // 2. UDP TPROXY listener with IP_TRANSPARENT + IP_RECVORIGDSTADDR
    let udp_addr: SocketAddr = cfg.listen_udp.parse()?;
    let udp_domain = if udp_addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let udp_sock = Socket::new(udp_domain, Type::DGRAM, Some(Protocol::UDP))?;
    udp_sock.set_reuse_address(true)?;
    udp_sock.set_nonblocking(true)?;
    unsafe {
        libc::setsockopt(
            udp_sock.as_raw_fd(),
            libc::SOL_IP,
            libc::IP_TRANSPARENT,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            udp_sock.as_raw_fd(),
            libc::SOL_IP,
            libc::IP_RECVORIGDSTADDR,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    udp_sock.bind(&udp_addr.into())?;
    let std_udp: std::net::UdpSocket = udp_sock.into();
    let udp_listener = Arc::new(UdpSocket::from_std(std_udp)?);
    info!("Pulse TPROXY UDP listening on {}", cfg.listen_udp);

    let ctx_tcp = ctx.clone();
    let sniff = cfg.sniff_http_sni;
    let tcp_task = tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    warn!("TPROXY TCP accept error: {e}");
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let orig_dst = match stream.local_addr() {
                Ok(a) => a,
                Err(_) => continue,
            };
            let ctx = ctx_tcp.clone();
            tokio::spawn(async move {
                let raw_target = TargetAddr::from_socket_addr(orig_dst);
                let Some(mut target) = ctx.resolve_fake_ip_target(raw_target) else {
                    return; // Strict Fake-IP cache miss reject
                };
                // Optional HTTP Host / TLS SNI sniffing when original target is raw IP
                if sniff && !matches!(target, TargetAddr::Domain(_, _)) {
                    let mut pbuf = [0u8; 1024];
                    if let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_millis(80), stream.peek(&mut pbuf))
                            .await
                    {
                        if n > 5 && pbuf[0] == 0x16 && pbuf[1] == 0x03 {
                            if let Some(sni) = extract_tls_sni(&pbuf[..n]) {
                                target = TargetAddr::Domain(sni, orig_dst.port());
                            }
                        } else if looks_like_http_method(&pbuf[..n]) {
                            if let Some((host, _)) = extract_http_host(&pbuf[..n]) {
                                target = TargetAddr::Domain(host, orig_dst.port());
                            }
                        }
                    }
                }
                let _ =
                    dispatch_tcp_connection(stream, peer, "tproxy-tcp", target, Vec::new(), ctx)
                        .await;
            });
        }
    });

    let ctx_udp = ctx;
    let udp_task = tokio::spawn(async move {
        use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags, SockaddrIn};
        use std::io::IoSliceMut;

        let mut buf = vec![0u8; 2048];
        let mut cmsg_space = nix::cmsg_space!(libc::sockaddr_in);
        loop {
            if udp_listener.readable().await.is_err() {
                break;
            }
            let fd = udp_listener.as_raw_fd();
            let parsed = udp_listener.try_io(tokio::io::Interest::READABLE, || {
                let mut iov = [IoSliceMut::new(&mut buf)];
                match recvmsg::<SockaddrIn>(fd, &mut iov, Some(&mut cmsg_space), MsgFlags::empty()) {
                    Ok(msg) => {
                        let n = msg.bytes;
                        let src = msg.address.map(|a| {
                            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(a.ip()), a.port()))
                        });
                        let mut orig_dst = None;
                        if let Ok(cmsgs) = msg.cmsgs() {
                            for cmsg in cmsgs {
                                if let ControlMessageOwned::Ipv4OrigDstAddr(sin) = cmsg {
                                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                                    let port = u16::from_be(sin.sin_port);
                                    orig_dst = Some(SocketAddr::V4(SocketAddrV4::new(ip, port)));
                                }
                            }
                        }
                        Ok((n, src, orig_dst))
                    }
                    Err(nix::errno::Errno::EAGAIN) => {
                        Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
                    }
                    Err(e) => Err(std::io::Error::from_raw_os_error(e as i32)),
                }
            });

            let (n, Some(src), Some(orig_dst)) = (match parsed {
                Ok(v) => v,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => {
                    debug!("TPROXY UDP recvmsg error: {e}");
                    continue;
                }
            }) else {
                continue;
            };

            let payload = buf[..n].to_vec();
            let raw_target = TargetAddr::from_socket_addr(orig_dst);
            if let TargetAddr::Ipv4(ip, _) = raw_target {
                if ctx_udp.dns.fake_ip_pool().is_fake_ip(IpAddr::V4(ip)) {
                    ctx_udp.dns.reverse_nat().record(src.ip(), src.port(), ip);
                }
            }
            let Some(target) = ctx_udp.resolve_fake_ip_target(raw_target) else {
                continue;
            };
            let decision = ctx_udp.route_target(&target);

            let (tx, mut rx) = mpsc::channel::<InboundDatagramReply>(32);
            let ctx_r = ctx_udp.clone();
            tokio::spawn(async move {
                while let Some(InboundDatagramReply::Udp { remote, payload }) = rx.recv().await {
                    let spoof_src = if let Some(fake_ip) =
                        ctx_r.dns.reverse_nat().lookup(src.ip(), src.port())
                    {
                        SocketAddr::new(IpAddr::V4(fake_ip), remote.port())
                    } else if let Some(sa) = remote.to_socket_addr() {
                        sa
                    } else {
                        orig_dst
                    };
                    let _ = send_tproxy_udp_reply(spoof_src, src, &payload);
                }
            });

            let _ = ctx_udp
                .outbounds
                .send_udp(&decision.outbound, src.ip(), src.port(), target, payload, tx)
                .await;
        }
    });

    let _ = tokio::join!(tcp_task, udp_task);
    Ok(())
}

#[cfg(target_os = "linux")]
fn send_tproxy_udp_reply(
    spoof_src: std::net::SocketAddr,
    client_dst: std::net::SocketAddr,
    payload: &[u8],
) -> std::io::Result<()> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::os::fd::AsRawFd;

    let domain = if spoof_src.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_IP,
            libc::IP_TRANSPARENT,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    sock.bind(&spoof_src.into())?;
    sock.send_to(payload, &client_dst.into())?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub async fn run_tproxy_inbound(_cfg: TproxyInboundConfig, _ctx: InboundContext) -> Result<()> {
    tracing::warn!("inbounds.tproxy is only supported on Linux; skipping TPROXY listener");
    std::future::pending::<Result<()>>().await
}
