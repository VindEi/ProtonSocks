use crate::proxy::auth::{AuthPolicy, Socks5Auth};
use crate::proxy::router::ProxyRouter;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

pub struct Socks5Server {
    pub bind_address: String,
    pub auth_policy: AuthPolicy,
    pub router: ProxyRouter,
}

impl Socks5Server {
    pub fn new(bind_address: String, auth_policy: AuthPolicy, router: ProxyRouter) -> Self {
        Self {
            bind_address,
            auth_policy,
            router,
        }
    }

    pub async fn listen_port(&self, port: u16) -> io::Result<()> {
        let addr = format!("{}:{}", self.bind_address, port);
        let listener = TcpListener::bind(&addr).await?;
        println!("[SOCKS5] Listening on {}", addr);

        let router = self.router.clone();
        let auth_policy = self.auth_policy.clone();

        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _client_addr)) => {
                        let r = router.clone();
                        let a = auth_policy.clone();
                        tokio::spawn(async move {
                            if let Err(e) = Self::handle_client(stream, port, r, a).await {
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

    async fn handle_client(
        mut stream: TcpStream,
        listen_port: u16,
        router: ProxyRouter,
        auth_policy: AuthPolicy,
    ) -> io::Result<()> {
        // 1. SOCKS5 Authentication Handshake
        Socks5Auth::handshake(&mut stream, &auth_policy).await?;

        // 2. Request Details
        // +----+-----+-------+------+----------+----------+
        // |VER | CMD |  RSV  | ATYP | DST.ADDR | DST.PORT |
        // +----+-----+-------+------+----------+----------+
        // | 1  |  1  | X'00' |  1   | Variable |    2     |
        // +----+-----+-------+------+----------+----------+
        let mut req_header = [0u8; 4];
        stream.read_exact(&mut req_header).await?;

        if req_header[0] != 0x05 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Expected SOCKS5 request version"));
        }

        if req_header[1] != 0x01 {
            // Only CONNECT (0x01) is supported; reply 0x07 quietly (clients commonly probe UDP ASSOCIATE).
            stream.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(());
        }

        // 3. Find tunnel for port (before domain resolution so DNS goes through the tunnel)
        let tunnel = match router.get_tunnel_for_port(listen_port).await {
            Some(t) => t,
            None => {
                stream.write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
                return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "No active tunnel for port"));
            }
        };

        let atyp = req_header[3];
        let target_ip: IpAddr = match atyp {
            0x01 => {
                // IPv4: 4 bytes
                let mut ip_bytes = [0u8; 4];
                stream.read_exact(&mut ip_bytes).await?;
                IpAddr::V4(Ipv4Addr::from(ip_bytes))
            }
            0x03 => {
                // Domain: 1 byte len + string
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                let mut domain_bytes = vec![0u8; len[0] as usize];
                stream.read_exact(&mut domain_bytes).await?;
                let domain = String::from_utf8_lossy(&domain_bytes).to_string();

                if let Ok(ip) = domain.parse::<IpAddr>() {
                    ip
                } else {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(8),
                        tunnel.netstack.resolve_host(&domain),
                    )
                    .await
                    {
                        Ok(Ok(ip)) => ip,
                        _ => {
                            stream.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
                            return Err(io::Error::new(io::ErrorKind::NotFound, "Host unreachable"));
                        }
                    }
                }
            }
            0x04 => {
                // IPv6: 16 bytes
                let mut ip_bytes = [0u8; 16];
                stream.read_exact(&mut ip_bytes).await?;
                IpAddr::V6(Ipv6Addr::from(ip_bytes))
            }
            _ => {
                // Address type not supported
                stream.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "Address type not supported"));
            }
        };

        let mut port_bytes = [0u8; 2];
        stream.read_exact(&mut port_bytes).await?;
        let target_port = u16::from_be_bytes(port_bytes);
        let target_addr = SocketAddr::new(target_ip, target_port);

        // 4. Connect through userspace netstack (bounded to 15s so dead SYNs don't hoard 320 KiB sockets for 60s)
        let wake = tunnel.netstack.wake.clone();
        let (client_tx, mut client_rx) = mpsc::channel(16);
        let to_netstack_tx = match tokio::time::timeout(
            std::time::Duration::from_secs(15),
            tunnel.netstack.connect_stream(target_addr, client_tx),
        )
        .await
        {
            Ok(Ok(tx)) => tx,
            Ok(Err(e)) => {
                drop(client_rx);
                wake.notify_one();
                stream.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
                return Err(io::Error::new(io::ErrorKind::ConnectionRefused, e));
            }
            Err(_) => {
                drop(client_rx);
                wake.notify_one();
                stream.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
                return Err(io::Error::new(io::ErrorKind::TimedOut, "TCP connect timed out"));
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
}
