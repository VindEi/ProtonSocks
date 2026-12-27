use crate::proxy::auth::{AuthPolicy, Socks5Auth};
use crate::proxy::router::ProxyRouter;
use crate::tunnel::NetstackHandle;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket as TokioUdpSocket};
use tokio::sync::mpsc;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_TIMEOUT: Duration = Duration::from_secs(8);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

pub struct Socks5Server {
    pub bind_address: String,
    pub auth_policy: AuthPolicy,
    pub router: ProxyRouter,
    pub ip_preference: String,
}

impl Socks5Server {
    pub fn new(
        bind_address: String,
        auth_policy: AuthPolicy,
        router: ProxyRouter,
        ip_preference: String,
    ) -> Self {
        Self {
            bind_address,
            auth_policy,
            router,
            ip_preference,
        }
    }

    pub async fn listen_port(&self, port: u16) -> io::Result<()> {
        let addr = format!("{}:{}", self.bind_address, port);
        let listener = TcpListener::bind(&addr).await?;
        println!("[SOCKS5] Listening on {}", addr);

        let router = self.router.clone();
        let auth_policy = self.auth_policy.clone();
        let ip_preference = self.ip_preference.clone();

        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _client_addr)) => {
                        let _ = stream.set_nodelay(true);
                        let r = router.clone();
                        let a = auth_policy.clone();
                        let pref = ip_preference.clone();
                        tokio::spawn(async move {
                            if let Err(e) = Self::handle_client(stream, port, r, a, pref).await {
                                eprintln!("[SOCKS5] Port {} connection error: {}", port, e);
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("[SOCKS5 Error] Accept failed on port {}: {}", port, e);
                    }
                }
            }
        });

        Ok(())
    }

    async fn connect_single(
        netstack: &NetstackHandle,
        target: SocketAddr,
    ) -> Result<(mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>), (u8, io::Error)> {
        let (client_tx, client_rx) = mpsc::channel(16);
        match tokio::time::timeout(CONNECT_TIMEOUT, netstack.connect_stream(target, client_tx)).await
        {
            Ok(Ok(to_netstack_tx)) => Ok((to_netstack_tx, client_rx)),
            Ok(Err(e)) => {
                drop(client_rx);
                netstack.wake.notify_one();
                Err((0x05, io::Error::new(io::ErrorKind::ConnectionRefused, e)))
            }
            Err(_) => {
                drop(client_rx);
                netstack.wake.notify_one();
                Err((0x04, io::Error::new(io::ErrorKind::TimedOut, "TCP connect timed out")))
            }
        }
    }

    /// RFC 8305 Happy Eyeballs: give IPv6 a 250 ms head-start; if it hasn't connected yet
    /// (or fails early), race IPv4 alongside it and abort whichever loses immediately.
    /// If IPv6 fails twice in a row on an IPv4-only server, skip the 250 ms wait for 5 minutes.
    async fn connect_happy_eyeballs(
        netstack: &NetstackHandle,
        v6: IpAddr,
        v4: IpAddr,
        port: u16,
    ) -> Result<(mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>), (u8, io::Error)> {
        if !netstack.should_try_ipv6_first() {
            return Self::connect_single(netstack, SocketAddr::new(v4, port)).await;
        }

        let winner = {
            let v6_fut = Self::connect_single(netstack, SocketAddr::new(v6, port));
            tokio::pin!(v6_fut);

            match tokio::time::timeout(HAPPY_EYEBALLS_DELAY, &mut v6_fut).await {
                Ok(Ok(conn)) => {
                    netstack.record_ipv6_success();
                    return Ok(conn);
                }
                Ok(Err(_)) => {
                    netstack.record_ipv6_failure();
                    return Self::connect_single(netstack, SocketAddr::new(v4, port)).await;
                }
                Err(_) => {}
            }

            let v4_fut = Self::connect_single(netstack, SocketAddr::new(v4, port));
            tokio::pin!(v4_fut);

            tokio::select! {
                res = &mut v6_fut => match res {
                    Ok(conn) => {
                        netstack.record_ipv6_success();
                        Ok(conn)
                    }
                    Err(_) => {
                        netstack.record_ipv6_failure();
                        v4_fut.await
                    }
                },
                res = &mut v4_fut => match res {
                    Ok(conn) => {
                        netstack.record_ipv6_failure();
                        Ok(conn)
                    }
                    Err(_) => {
                        let r = v6_fut.await;
                        if r.is_ok() {
                            netstack.record_ipv6_success();
                        }
                        r
                    }
                },
            }
        };
        // Both racing futures are now dropped; wake netstack so the loser's socket is aborted & freed immediately.
        netstack.wake.notify_one();
        winner
    }

    async fn handle_client(
        mut stream: TcpStream,
        listen_port: u16,
        router: ProxyRouter,
        auth_policy: AuthPolicy,
        ip_preference: String,
    ) -> io::Result<()> {
        enum DestHost {
            Ip(IpAddr),
            Domain(String),
        }

        // 1 & 2. Bounded handshake + full SOCKS5 request read so stalled scanners can't leak tasks.
        let (cmd, dest, target_port) = match tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            Socks5Auth::handshake(&mut stream, &auth_policy).await?;

            let mut req_header = [0u8; 4];
            stream.read_exact(&mut req_header).await?;

            if req_header[0] != 0x05 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Expected SOCKS5 request version",
                ));
            }

            let cmd = req_header[1];
            if cmd != 0x01 && cmd != 0x03 {
                // Only CONNECT (0x01) and UDP ASSOCIATE (0x03) are supported.
                stream
                    .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await?;
                return Ok(None);
            }

            let dest = match req_header[3] {
                0x01 => {
                    let mut ip_bytes = [0u8; 4];
                    stream.read_exact(&mut ip_bytes).await?;
                    DestHost::Ip(IpAddr::V4(Ipv4Addr::from(ip_bytes)))
                }
                0x03 => {
                    let mut len = [0u8; 1];
                    stream.read_exact(&mut len).await?;
                    let mut domain_bytes = vec![0u8; len[0] as usize];
                    stream.read_exact(&mut domain_bytes).await?;
                    let domain = String::from_utf8_lossy(&domain_bytes).to_string();
                    match domain.parse::<IpAddr>() {
                        Ok(ip) => DestHost::Ip(ip),
                        Err(_) => DestHost::Domain(domain),
                    }
                }
                0x04 => {
                    let mut ip_bytes = [0u8; 16];
                    stream.read_exact(&mut ip_bytes).await?;
                    DestHost::Ip(IpAddr::V6(Ipv6Addr::from(ip_bytes)))
                }
                _ => {
                    stream
                        .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await?;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Address type not supported",
                    ));
                }
            };

            let mut port_bytes = [0u8; 2];
            stream.read_exact(&mut port_bytes).await?;
            Ok(Some((cmd, dest, u16::from_be_bytes(port_bytes))))
        })
        .await
        {
            Ok(Ok(Some(parsed))) => parsed,
            Ok(Ok(None)) => return Ok(()),
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 handshake timed out")),
        };

        // 3. Find tunnel for port (before domain resolution so DNS goes through the tunnel)
        let tunnel = match router.get_tunnel_for_port(listen_port).await {
            Some(t) => t,
            None => {
                stream
                    .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await?;
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "No active tunnel for port",
                ));
            }
        };

        if cmd == 0x03 {
            return Self::handle_udp_associate(stream, tunnel.netstack, &ip_preference).await;
        }

        // 4. Resolve (through tunnel DNS only) & connect according to ip_preference
        let connect_res = match dest {
            DestHost::Ip(ip) => {
                Self::connect_single(&tunnel.netstack, SocketAddr::new(ip, target_port)).await
            }
            DestHost::Domain(domain) => match ip_preference.as_str() {
                "happy_eyeballs" => {
                    match tokio::time::timeout(DNS_TIMEOUT, tunnel.netstack.resolve_both(&domain)).await {
                        Ok((Some(v6), Some(v4))) => {
                            Self::connect_happy_eyeballs(&tunnel.netstack, v6, v4, target_port).await
                        }
                        Ok((Some(ip), None)) | Ok((None, Some(ip))) => {
                            Self::connect_single(&tunnel.netstack, SocketAddr::new(ip, target_port)).await
                        }
                        _ => Err((0x04, io::Error::new(io::ErrorKind::NotFound, "Host unreachable"))),
                    }
                }
                "ipv6" => {
                    match tokio::time::timeout(
                        DNS_TIMEOUT,
                        tunnel.netstack.resolve_host_with_pref(&domain, true),
                    )
                    .await
                    {
                        Ok(Ok(ip)) => {
                            Self::connect_single(&tunnel.netstack, SocketAddr::new(ip, target_port)).await
                        }
                        _ => Err((0x04, io::Error::new(io::ErrorKind::NotFound, "Host unreachable"))),
                    }
                }
                _ => {
                    match tokio::time::timeout(
                        DNS_TIMEOUT,
                        tunnel.netstack.resolve_host_with_pref(&domain, false),
                    )
                    .await
                    {
                        Ok(Ok(ip)) => {
                            Self::connect_single(&tunnel.netstack, SocketAddr::new(ip, target_port)).await
                        }
                        _ => Err((0x04, io::Error::new(io::ErrorKind::NotFound, "Host unreachable"))),
                    }
                }
            },
        };

        let wake = tunnel.netstack.wake.clone();
        let (to_netstack_tx, mut client_rx) = match connect_res {
            Ok(pair) => pair,
            Err((reply_code, err)) => {
                let _ = stream
                    .write_all(&[0x05, reply_code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Err(err);
            }
        };
        drop(tunnel); // Don't keep an old tunnel alive across server rotation.

        // 5. Send success response
        stream.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;

        // 6. Split stream and pump data bidirectionally (cancelling the other side on disconnect)
        let (mut stream_reader, mut stream_writer) = stream.into_split();

        {
            let reader = async {
                let mut buf = [0u8; 16384];
                loop {
                    match stream_reader.read(&mut buf).await {
                        Ok(0) => {
                            drop(to_netstack_tx);
                            wake.notify_one();
                            return Ok::<(), ()>(());
                        }
                        Ok(n) => {
                            if to_netstack_tx.send(buf[..n].to_vec()).await.is_err() {
                                return Err(());
                            }
                            wake.notify_one();
                        }
                        Err(_) => {
                            drop(to_netstack_tx);
                            wake.notify_one();
                            return Err(());
                        }
                    }
                }
            };

            let writer = async {
                while let Some(chunk) = client_rx.recv().await {
                    wake.notify_one();
                    if stream_writer.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            };

            tokio::pin!(reader);
            tokio::pin!(writer);
            tokio::select! {
                res = &mut reader => {
                    if res.is_ok() {
                        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), writer).await;
                    }
                }
                _ = &mut writer => {}
            }
        }
        // Wake netstack after both channel halves are dropped so it reaps the socket immediately.
        wake.notify_one();

        Ok(())
    }

    async fn handle_udp_associate(
        mut control_stream: TcpStream,
        netstack: NetstackHandle,
        ip_preference: &str,
    ) -> io::Result<()> {
        let local_ip = control_stream.local_addr()?.ip();
        let allowed_client_ip = control_stream.peer_addr()?.ip();

        let local_udp = TokioUdpSocket::bind(SocketAddr::new(local_ip, 0)).await?;
        let relay_addr = local_udp.local_addr()?;

        let (udp_tx, mut udp_rx) = match netstack.open_udp().await {
            Ok(pair) => pair,
            Err(e) => {
                let _ = control_stream
                    .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Err(io::Error::new(io::ErrorKind::Other, e));
            }
        };

        // Reply with the bound local UDP relay IP + port (RFC 1928 §6).
        let mut reply = Vec::with_capacity(22);
        reply.extend_from_slice(&[0x05, 0x00, 0x00]);
        match relay_addr.ip() {
            IpAddr::V4(v4) => {
                reply.push(0x01);
                reply.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                reply.push(0x04);
                reply.extend_from_slice(&v6.octets());
            }
        }
        reply.extend_from_slice(&relay_addr.port().to_be_bytes());
        control_stream.write_all(&reply).await?;

        let wake = netstack.wake.clone();
        let mut client_udp_addr: Option<SocketAddr> = None;
        let mut udp_buf = [0u8; 2048];
        let mut ctrl_buf = [0u8; 64];

        // RFC 1928 §7: UDP association lives strictly as long as the TCP control connection stays open.
        loop {
            tokio::select! {
                ctrl = control_stream.read(&mut ctrl_buf) => {
                    match ctrl {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                pkt = local_udp.recv_from(&mut udp_buf) => {
                    let (n, src_addr) = match pkt {
                        Ok(v) => v,
                        Err(_) => break,
                    };
                    // Only accept UDP packets from the same IP that authenticated on TCP.
                    if src_addr.ip() != allowed_client_ip {
                        continue;
                    }
                    client_udp_addr = Some(src_addr);

                    let Some((dest, payload)) = parse_socks5_udp_packet(&udp_buf[..n]) else {
                        continue;
                    };

                    let dst_addr = match dest {
                        Socks5UdpDest::Addr(addr) => addr,
                        Socks5UdpDest::Domain(domain, port) => {
                            let prefer_v6 = match ip_preference {
                                "ipv6" => true,
                                "happy_eyeballs" => netstack.should_try_ipv6_first(),
                                _ => false,
                            };
                            match tokio::time::timeout(
                                DNS_TIMEOUT,
                                netstack.resolve_host_with_pref(&domain, prefer_v6),
                            )
                            .await
                            {
                                Ok(Ok(ip)) => SocketAddr::new(ip, port),
                                _ => continue,
                            }
                        }
                    };

                    if udp_tx.try_send((dst_addr, payload.to_vec())).is_ok() {
                        wake.notify_one();
                    }
                }
                inbound = udp_rx.recv() => {
                    let Some((src, payload)) = inbound else {
                        break;
                    };
                    if let Some(peer) = client_udp_addr {
                        let wrapped = build_socks5_udp_packet(src, &payload);
                        let _ = local_udp.send_to(&wrapped, peer).await;
                    }
                }
            }
        }

        drop(udp_tx);
        drop(udp_rx);
        wake.notify_one();
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Socks5UdpDest {
    Addr(SocketAddr),
    Domain(String, u16),
}

/// Parses an RFC 1928 §7 SOCKS5 UDP datagram header. Drops fragmented packets (FRAG != 0).
fn parse_socks5_udp_packet(pkt: &[u8]) -> Option<(Socks5UdpDest, &[u8])> {
    if pkt.len() < 4 || pkt[0] != 0x00 || pkt[1] != 0x00 || pkt[2] != 0x00 {
        return None;
    }
    match pkt[3] {
        0x01 => {
            if pkt.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Some((Socks5UdpDest::Addr(SocketAddr::new(IpAddr::V4(ip), port)), &pkt[10..]))
        }
        0x03 => {
            if pkt.len() < 5 {
                return None;
            }
            let len = pkt[4] as usize;
            let header_end = 5 + len + 2;
            if pkt.len() < header_end {
                return None;
            }
            let domain = String::from_utf8_lossy(&pkt[5..5 + len]).to_string();
            let port = u16::from_be_bytes([pkt[5 + len], pkt[6 + len]]);
            let dest = match domain.parse::<IpAddr>() {
                Ok(ip) => Socks5UdpDest::Addr(SocketAddr::new(ip, port)),
                Err(_) => Socks5UdpDest::Domain(domain, port),
            };
            Some((dest, &pkt[header_end..]))
        }
        0x04 => {
            if pkt.len() < 22 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&pkt[4..20]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Some((Socks5UdpDest::Addr(SocketAddr::new(IpAddr::V6(ip), port)), &pkt[22..]))
        }
        _ => None,
    }
}

/// Wraps a payload with an RFC 1928 §7 SOCKS5 UDP datagram header.
fn build_socks5_udp_packet(src: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    match src.ip() {
        IpAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&src.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod udp_tests {
    use super::*;

    #[test]
    fn roundtrips_ipv4_and_ipv6_udp_headers() {
        let v4: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let pkt4 = build_socks5_udp_packet(v4, b"hello-v4");
        assert_eq!(parse_socks5_udp_packet(&pkt4), Some((Socks5UdpDest::Addr(v4), &b"hello-v4"[..])));

        let v6: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
        let pkt6 = build_socks5_udp_packet(v6, b"hello-v6");
        assert_eq!(parse_socks5_udp_packet(&pkt6), Some((Socks5UdpDest::Addr(v6), &b"hello-v6"[..])));
    }

    #[test]
    fn parses_domain_and_rejects_fragmented_udp_packets() {
        let mut pkt = vec![0x00, 0x00, 0x00, 0x03, 11];
        pkt.extend_from_slice(b"example.com");
        pkt.extend_from_slice(&443u16.to_be_bytes());
        pkt.extend_from_slice(b"quic");
        assert_eq!(
            parse_socks5_udp_packet(&pkt),
            Some((Socks5UdpDest::Domain("example.com".to_string(), 443), &b"quic"[..]))
        );

        // FRAG != 0 must be dropped per RFC 1928 §7.
        pkt[2] = 0x01;
        assert_eq!(parse_socks5_udp_packet(&pkt), None);
    }
}
