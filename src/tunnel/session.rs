use crate::config::WireguardConfig;
use boringtun::noise::{Tunn, TunnResult};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use x25519_dalek::{PublicKey, StaticSecret};

pub struct WireguardSession {
    pub config: WireguardConfig,
}

impl WireguardSession {
    pub fn new(config: WireguardConfig) -> Self {
        Self { config }
    }

    pub fn parse_key32(b64: &str) -> Result<[u8; 32], String> {
        let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64.trim())
            .map_err(|e| format!("Base64 decode error for key: {}", e))?;
        if decoded.len() != 32 {
            return Err(format!("Invalid key length {}, expected 32 bytes", decoded.len()));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&decoded);
        Ok(key)
    }

    pub async fn start(
        self,
        mut outbound_ip_rx: mpsc::Receiver<Vec<u8>>,
        inbound_ip_tx: mpsc::Sender<Vec<u8>>,
    ) -> Result<(), String> {
        let priv_bytes = Self::parse_key32(&self.config.private_key)?;
        let peer_pub_bytes = Self::parse_key32(&self.config.server_public_key)?;

        let static_private = StaticSecret::from(priv_bytes);
        let peer_public = PublicKey::from(peer_pub_bytes);

        let tunn = Tunn::new(
            static_private,
            peer_public,
            None,
            Some(25), // keepalive 25 seconds
            0,
            None,
        );

        let tunn = Arc::new(std::sync::Mutex::new(tunn));

        let endpoint_addr: SocketAddr = self.config.server_endpoint.parse()
            .map_err(|e| format!("Invalid server endpoint {}: {}", self.config.server_endpoint, e))?;

        let udp_socket = UdpSocket::bind("0.0.0.0:0").await
            .map_err(|e| format!("Failed to bind local UDP socket: {}", e))?;
        udp_socket.connect(endpoint_addr).await
            .map_err(|e| format!("Failed to connect UDP socket to {}: {}", endpoint_addr, e))?;
        let udp_socket = Arc::new(udp_socket);

        // Initial handshake trigger
        {
            let mut buf = [0u8; 2048];
            let init_pkt = {
                let mut t = tunn.lock().unwrap();
                match t.format_handshake_initiation(&mut buf, false) {
                    TunnResult::WriteToNetwork(packet) => Some(packet.to_vec()),
                    _ => None,
                }
            };
            if let Some(pkt) = init_pkt {
                let _ = udp_socket.send(&pkt).await;
            }
        }

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

        // Spawn timer worker for keepalives and re-handshaking
        let tunn_timer = Arc::clone(&tunn);
        let udp_timer = Arc::clone(&udp_socket);
        let mut timer_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(250));
            let mut buf = [0u8; 2048];
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let pkt = {
                            let mut t = tunn_timer.lock().unwrap();
                            match t.update_timers(&mut buf) {
                                TunnResult::WriteToNetwork(packet) => Some(packet.to_vec()),
                                _ => None,
                            }
                        };
                        if let Some(p) = pkt {
                            let _ = udp_timer.send(&p).await;
                        }
                    }
                    _ = timer_shutdown.changed() => break,
                }
            }
        });

        // Spawn task to handle outgoing IP packets -> encapsulate -> send to UDP
        let tunn_encap = Arc::clone(&tunn);
        let udp_encap = Arc::clone(&udp_socket);
        tokio::spawn(async move {
            let mut send_buf = [0u8; 4096];
            while let Some(ip_packet) = outbound_ip_rx.recv().await {
                // Release the boringtun lock before awaiting UDP I/O so RX never stalls TX.
                let pkt = {
                    let mut t = tunn_encap.lock().unwrap();
                    match t.encapsulate(&ip_packet, &mut send_buf) {
                        TunnResult::WriteToNetwork(packet) => Some(packet.to_vec()),
                        _ => None,
                    }
                };
                if let Some(p) = pkt {
                    let _ = udp_encap.send(&p).await;
                }
            }
            // Netstack exited (tunnel rotated/closed): stop timer and recv loops.
            let _ = shutdown_tx.send(true);
        });

        // Main loop: receive UDP packets -> decapsulate -> send plain IP packet to channel
        let mut recv_udp_buf = [0u8; 4096];
        let mut decaps_buf = [0u8; 4096];
        enum DecapAction {
            Network(Vec<Vec<u8>>),
            Tunnel(Vec<u8>),
            None,
        }
        loop {
            let recv_res = tokio::select! {
                res = udp_socket.recv(&mut recv_udp_buf) => res,
                _ = shutdown_rx.changed() => return Ok(()),
            };
            match recv_res {
                Ok(n) => {
                    let action = {
                        let mut t = tunn.lock().unwrap();
                        match t.decapsulate(None, &recv_udp_buf[..n], &mut decaps_buf) {
                            TunnResult::WriteToNetwork(packet) => {
                                let mut out = vec![packet.to_vec()];
                                // Flush any queued packets boringtun released after handshake completion.
                                loop {
                                    match t.decapsulate(None, &[], &mut decaps_buf) {
                                        TunnResult::WriteToNetwork(p) => out.push(p.to_vec()),
                                        _ => break,
                                    }
                                }
                                DecapAction::Network(out)
                            }
                            TunnResult::WriteToTunnelV4(packet, _)
                            | TunnResult::WriteToTunnelV6(packet, _) => {
                                DecapAction::Tunnel(packet.to_vec())
                            }
                            TunnResult::Err(e) => {
                                eprintln!("[WireGuard] Decapsulate error: {:?}", e);
                                DecapAction::None
                            }
                            _ => DecapAction::None,
                        }
                    };
                    match action {
                        DecapAction::Network(pkts) => {
                            for p in pkts {
                                let _ = udp_socket.send(&p).await;
                            }
                        }
                        DecapAction::Tunnel(pkt) => {
                            let _ = inbound_ip_tx.send(pkt).await;
                        }
                        DecapAction::None => {}
                    }
                }
                Err(_e) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}
