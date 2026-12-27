use smoltcp::iface::{Config, Interface, PollResult, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::dns::{GetQueryResultError, QueryHandle, Socket as DnsSocket};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState};
use smoltcp::socket::udp::{
    PacketBuffer as UdpPacketBuffer, PacketMetadata as UdpPacketMetadata, Socket as UdpSocket,
};
use smoltcp::time::Instant;
use smoltcp::wire::{
    DnsQueryType, HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv4Cidr,
    Ipv6Address, Ipv6Cidr,
};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant as StdInstant};
use tokio::sync::{mpsc, oneshot, Notify};

const DNS_CACHE_MAX_ENTRIES: usize = 256;
const DNS_CACHE_TTL: Duration = Duration::from_secs(120);
const IPV6_COOLDOWN: Duration = Duration::from_secs(300);

struct DnsCacheEntry {
    ip: Option<IpAddr>,
    expires: StdInstant,
}

#[derive(Default)]
struct Ipv6Health {
    consecutive_failures: u8,
    skip_until: Option<StdInstant>,
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn trim_heap() {
    extern "C" {
        fn malloc_trim(pad: usize) -> i32;
    }
    unsafe {
        malloc_trim(0);
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn trim_heap() {}

pub struct PacketDevice {
    pub rx_queue: VecDeque<Vec<u8>>,
    pub tx_sender: mpsc::Sender<Vec<u8>>,
}

impl Device for PacketDevice {
    type RxToken<'a> = PacketRxToken where Self: 'a;
    type TxToken<'a> = PacketTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if let Some(packet) = self.rx_queue.pop_front() {
            let rx = PacketRxToken { packet };
            let tx = PacketTxToken { sender: &self.tx_sender };
            Some((rx, tx))
        } else {
            None
        }
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(PacketTxToken { sender: &self.tx_sender })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1420;
        caps
    }
}

pub struct PacketRxToken {
    packet: Vec<u8>,
}

impl RxToken for PacketRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.packet)
    }
}

pub struct PacketTxToken<'a> {
    sender: &'a mpsc::Sender<Vec<u8>>,
}

impl<'a> TxToken for PacketTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0u8; len];
        let result = f(&mut buffer);
        let _ = self.sender.try_send(buffer);
        result
    }
}

pub enum NetstackCommand {
    Connect {
        target: SocketAddr,
        reply: oneshot::Sender<Result<mpsc::Sender<Vec<u8>>, String>>,
        client_data_tx: mpsc::Sender<Vec<u8>>,
    },
    Resolve {
        domain: String,
        ipv6: bool,
        reply: oneshot::Sender<Result<IpAddr, String>>,
    },
    OpenUdp {
        reply: oneshot::Sender<Result<mpsc::Sender<(SocketAddr, Vec<u8>)>, String>>,
        inbound_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    },
}

#[derive(Clone)]
pub struct NetstackHandle {
    cmd_tx: mpsc::Sender<NetstackCommand>,
    pub wake: Arc<Notify>,
    dns_cache: Arc<Mutex<HashMap<(String, bool), DnsCacheEntry>>>,
    ipv6_health: Arc<Mutex<Ipv6Health>>,
}

impl NetstackHandle {
    pub fn should_try_ipv6_first(&self) -> bool {
        let h = self.ipv6_health.lock().unwrap();
        match h.skip_until {
            Some(until) => StdInstant::now() >= until,
            None => true,
        }
    }

    pub fn record_ipv6_success(&self) {
        let mut h = self.ipv6_health.lock().unwrap();
        h.consecutive_failures = 0;
        h.skip_until = None;
    }

    pub fn record_ipv6_failure(&self) {
        let mut h = self.ipv6_health.lock().unwrap();
        h.consecutive_failures = h.consecutive_failures.saturating_add(1);
        if h.consecutive_failures >= 2 {
            h.skip_until = Some(StdInstant::now() + IPV6_COOLDOWN);
        }
    }

    pub async fn connect_stream(
        &self,
        target: SocketAddr,
        client_data_tx: mpsc::Sender<Vec<u8>>,
    ) -> Result<mpsc::Sender<Vec<u8>>, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx.send(NetstackCommand::Connect {
            target,
            reply: reply_tx,
            client_data_tx,
        }).await.map_err(|e| format!("Netstack loop closed: {}", e))?;
        self.wake.notify_one();

        reply_rx.await.map_err(|e| format!("Netstack dropped response: {}", e))?
    }

    /// Opens a dual-stack (IPv4 + IPv6) UDP socket inside the WireGuard tunnel for SOCKS5 UDP ASSOCIATE.
    /// Dropping the returned receiver immediately tears down the tunnel UDP socket.
    pub async fn open_udp(
        &self,
    ) -> Result<(mpsc::Sender<(SocketAddr, Vec<u8>)>, mpsc::Receiver<(SocketAddr, Vec<u8>)>), String>
    {
        let (inbound_tx, inbound_rx) = mpsc::channel(32);
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(NetstackCommand::OpenUdp {
                reply: reply_tx,
                inbound_tx,
            })
            .await
            .map_err(|e| format!("Netstack loop closed: {}", e))?;
        self.wake.notify_one();

        let outbound_tx = reply_rx
            .await
            .map_err(|e| format!("Netstack dropped UDP response: {}", e))??;
        Ok((outbound_tx, inbound_rx))
    }

    /// Resolves `domain` through the tunnel's DNS server (never the host resolver, so no DNS leak).
    /// Tries an A record first, then falls back to AAAA for IPv6-only hosts.
    pub async fn resolve_host(&self, domain: &str) -> Result<IpAddr, String> {
        self.resolve_host_with_pref(domain, false).await
    }

    /// Resolves `domain` through the tunnel's DNS server, querying either AAAA or A first
    /// and falling back to the other family if the preferred record is missing.
    pub async fn resolve_host_with_pref(&self, domain: &str, prefer_ipv6: bool) -> Result<IpAddr, String> {
        match self.resolve_record(domain, prefer_ipv6).await {
            Ok(ip) => Ok(ip),
            Err(_) => self.resolve_record(domain, !prefer_ipv6).await,
        }
    }

    /// Queries both AAAA and A concurrently through the tunnel's DNS server for Happy Eyeballs.
    pub async fn resolve_both(&self, domain: &str) -> (Option<IpAddr>, Option<IpAddr>) {
        let (v6, v4) = tokio::join!(
            self.resolve_record(domain, true),
            self.resolve_record(domain, false),
        );
        (v6.ok(), v4.ok())
    }

    async fn resolve_record(&self, domain: &str, ipv6: bool) -> Result<IpAddr, String> {
        let key = (domain.to_ascii_lowercase(), ipv6);
        {
            let cache = self.dns_cache.lock().unwrap();
            if let Some(entry) = cache.get(&key) {
                if StdInstant::now() < entry.expires {
                    return entry.ip.ok_or_else(|| "Cached DNS miss".to_string());
                }
            }
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx.send(NetstackCommand::Resolve {
            domain: domain.to_string(),
            ipv6,
            reply: reply_tx,
        }).await.map_err(|e| format!("Netstack loop closed: {}", e))?;
        self.wake.notify_one();

        let res = reply_rx
            .await
            .map_err(|e| format!("Netstack dropped DNS response: {}", e))?;

        {
            let mut cache = self.dns_cache.lock().unwrap();
            if cache.len() >= DNS_CACHE_MAX_ENTRIES {
                let now = StdInstant::now();
                cache.retain(|_, v| v.expires > now);
                if cache.len() >= DNS_CACHE_MAX_ENTRIES {
                    cache.clear();
                }
            }
            // Cache hits for 120s and negative misses for 30s to avoid repeated tunnel RTTs.
            let ttl = if res.is_ok() { DNS_CACHE_TTL } else { Duration::from_secs(30) };
            cache.insert(key, DnsCacheEntry { ip: res.as_ref().ok().copied(), expires: StdInstant::now() + ttl });
        }

        res
    }
}

pub struct NetstackEngine {
    client_ip: Ipv4Address,
    dns_ip: Ipv4Address,
}

impl NetstackEngine {
    pub fn new(client_ip_str: &str, dns_ip_str: &str) -> Result<Self, String> {
        let ip_part = client_ip_str.split('/').next().unwrap_or(client_ip_str);
        let std_ip: Ipv4Addr = ip_part.parse()
            .map_err(|e| format!("Invalid client IP {}: {}", client_ip_str, e))?;
        let dns_std: Ipv4Addr = dns_ip_str.trim().parse().unwrap_or(Ipv4Addr::new(10, 2, 0, 1));
        Ok(Self {
            client_ip: Ipv4Address::from_octets(std_ip.octets()),
            dns_ip: Ipv4Address::from_octets(dns_std.octets()),
        })
    }

    pub fn spawn(
        self,
        mut inbound_ip_rx: mpsc::Receiver<Vec<u8>>,
        outbound_ip_tx: mpsc::Sender<Vec<u8>>,
    ) -> NetstackHandle {
        let (cmd_tx, mut cmd_rx) = mpsc::channel(128);
        let wake = Arc::new(Notify::new());
        let wake_loop = Arc::clone(&wake);

        tokio::spawn(async move {
            let mut device = PacketDevice {
                rx_queue: VecDeque::new(),
                tx_sender: outbound_ip_tx,
            };

            let mut config = Config::new(HardwareAddress::Ip);
            config.random_seed = rand::random();
            let client_ipv6 = Ipv6Address::new(0x2a07, 0xb944, 0, 0, 0, 0, 2, 2);
            let mut iface = Interface::new(config, &mut device, Instant::now());
            iface.update_ip_addrs(|addrs| {
                addrs.push(IpCidr::Ipv4(Ipv4Cidr::new(self.client_ip, 32))).unwrap();
                addrs.push(IpCidr::Ipv6(Ipv6Cidr::new(client_ipv6, 128))).unwrap();
            });
            // Route all external IPv4 & IPv6 traffic out the WireGuard IP device.
            let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(10, 2, 0, 1));
            let _ = iface
                .routes_mut()
                .add_default_ipv6_route(Ipv6Address::new(0x2a07, 0xb944, 0, 0, 0, 0, 0, 1));

            let mut sockets = SocketSet::new(vec![]);
            let dns_servers = [IpAddress::Ipv4(self.dns_ip)];
            let dns_handle = sockets.add(DnsSocket::new(&dns_servers, (0..64).map(|_| None).collect::<Vec<_>>()));
            let mut pending_dns: Vec<(QueryHandle, oneshot::Sender<Result<IpAddr, String>>)> = Vec::new();
            struct ConnState {
                local_port: u16,
                client_rx: mpsc::Receiver<Vec<u8>>,
                client_tx: mpsc::Sender<Vec<u8>>,
                pending_tx: VecDeque<u8>,
                pending_reply: Option<(oneshot::Sender<Result<mpsc::Sender<Vec<u8>>, String>>, mpsc::Sender<Vec<u8>>)>,
            }
            struct UdpState {
                local_port: u16,
                outbound_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
                inbound_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
            }
            let mut active_connections: HashMap<smoltcp::iface::SocketHandle, ConnState> = HashMap::new();
            let mut active_udp: HashMap<smoltcp::iface::SocketHandle, UdpState> = HashMap::new();
            let mut next_ephemeral_port: u16 = 40000;
            let mut next_udp_port: u16 = 40000;

            // Helper closure-style macro/block for handling Connect, Resolve, or OpenUdp commands
            let mut accept_cmd = |cmd: NetstackCommand,
                                  iface: &mut Interface,
                                  sockets: &mut SocketSet<'_>,
                                  active_connections: &mut HashMap<smoltcp::iface::SocketHandle, ConnState>,
                                  active_udp: &mut HashMap<smoltcp::iface::SocketHandle, UdpState>,
                                  pending_dns: &mut Vec<(QueryHandle, oneshot::Sender<Result<IpAddr, String>>)>| {
                match cmd {
                    NetstackCommand::OpenUdp { reply, inbound_tx } => {
                        let rx_buf = UdpPacketBuffer::new(vec![UdpPacketMetadata::EMPTY; 32], vec![0; 16_384]);
                        let tx_buf = UdpPacketBuffer::new(vec![UdpPacketMetadata::EMPTY; 32], vec![0; 16_384]);
                        let mut socket = UdpSocket::new(rx_buf, tx_buf);

                        let mut local_port = next_udp_port;
                        for _ in 0..25000 {
                            next_udp_port = if next_udp_port >= 65000 { 40000 } else { next_udp_port + 1 };
                            if !active_udp.values().any(|u| u.local_port == local_port) {
                                break;
                            }
                            local_port = next_udp_port;
                        }

                        if let Err(e) = socket.bind(local_port) {
                            let _ = reply.send(Err(format!("UDP bind error: {:?}", e)));
                            return;
                        }

                        let handle = sockets.add(socket);
                        let (outbound_tx, outbound_rx) = mpsc::channel(32);
                        active_udp.insert(
                            handle,
                            UdpState {
                                local_port,
                                outbound_rx,
                                inbound_tx,
                            },
                        );
                        let _ = reply.send(Ok(outbound_tx));
                    }
                    NetstackCommand::Resolve { domain, ipv6, reply } => {
                        let qtype = if ipv6 { DnsQueryType::Aaaa } else { DnsQueryType::A };
                        let dns_socket = sockets.get_mut::<DnsSocket>(dns_handle);
                        match dns_socket.start_query(iface.context(), &domain, qtype) {
                            Ok(qh) => pending_dns.push((qh, reply)),
                            Err(e) => {
                                let _ = reply.send(Err(format!("DNS query failed: {:?}", e)));
                            }
                        }
                    }
                    NetstackCommand::Connect { target, reply, client_data_tx } => {
                        // 256 KiB RX / 64 KiB TX keeps per-socket RAM low while preserving download throughput.
                        let rx_buf = TcpSocketBuffer::new(vec![0; 262_144]);
                        let tx_buf = TcpSocketBuffer::new(vec![0; 65_536]);
                        let mut socket = TcpSocket::new(rx_buf, tx_buf);
                        socket.set_nagle_enabled(false);
                        socket.set_ack_delay(None);
                        socket.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
                        socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));

                        let mut local_port = next_ephemeral_port;
                        for _ in 0..25000 {
                            next_ephemeral_port = if next_ephemeral_port >= 65000 { 40000 } else { next_ephemeral_port + 1 };
                            if !active_connections.values().any(|c| c.local_port == local_port) {
                                break;
                            }
                            local_port = next_ephemeral_port;
                        }

                        let (remote_ip, local_ip) = match target.ip() {
                            std::net::IpAddr::V4(v4) => {
                                let o = v4.octets();
                                (
                                    IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3])),
                                    IpAddress::Ipv4(self.client_ip),
                                )
                            }
                            std::net::IpAddr::V6(v6) => (
                                IpAddress::Ipv6(v6),
                                IpAddress::Ipv6(client_ipv6),
                            ),
                        };

                        let remote_endpoint = (remote_ip, target.port());
                        let local_endpoint = (local_ip, local_port);

                        if let Err(e) = socket.connect(iface.context(), remote_endpoint, local_endpoint) {
                            let _ = reply.send(Err(format!("Socket connect error: {:?}", e)));
                            return;
                        }

                        let handle = sockets.add(socket);
                        let (to_netstack_tx, to_netstack_rx) = mpsc::channel(16);
                        active_connections.insert(handle, ConnState {
                            local_port,
                            client_rx: to_netstack_rx,
                            client_tx: client_data_tx,
                            pending_tx: VecDeque::new(),
                            pending_reply: Some((reply, to_netstack_tx)),
                        });
                    }
                }
            };

            loop {
                // Drain all queued inbound IP packets and commands without waiting.
                while let Ok(packet) = inbound_ip_rx.try_recv() {
                    device.rx_queue.push_back(packet);
                }
                while let Ok(cmd) = cmd_rx.try_recv() {
                    accept_cmd(cmd, &mut iface, &mut sockets, &mut active_connections, &mut active_udp, &mut pending_dns);
                }

                // Poll smoltcp and pump sockets until quiescent for this batch.
                loop {
                    let timestamp = Instant::now();
                    let poll_res = iface.poll(timestamp, &mut device, &mut sockets);
                    let mut made_progress = matches!(poll_res, PollResult::SocketStateChanged);

                    let mut sockets_to_remove = Vec::new();
                    for (&handle, conn) in active_connections.iter_mut() {
                        let socket = sockets.get_mut::<TcpSocket>(handle);

                        // Client closed its read half: abort immediately so dead sockets don't hold buffers.
                        if conn.client_tx.is_closed() {
                            socket.abort();
                            if let Some((reply, _)) = conn.pending_reply.take() {
                                let _ = reply.send(Err("Client disconnected".to_string()));
                            }
                            sockets_to_remove.push(handle);
                            continue;
                        }

                        if socket.state() == TcpState::Established && conn.pending_reply.is_some() {
                            let (reply, to_netstack_tx) = conn.pending_reply.take().unwrap();
                            let _ = reply.send(Ok(to_netstack_tx));
                        }

                        // Only read from smoltcp when client_tx has space; cap chunks to 16 KiB to bound channel RAM.
                        while socket.can_recv() && conn.client_tx.capacity() > 0 {
                            let mut pulled = false;
                            let _ = socket.recv(|data| {
                                let take = data.len().min(16_384);
                                if take > 0 {
                                    let _ = conn.client_tx.try_send(data[..take].to_vec());
                                    pulled = true;
                                }
                                (take, ())
                            });
                            if pulled {
                                made_progress = true;
                            } else {
                                break;
                            }
                        }

                        // Drain queued client bytes into smoltcp without discarding partial writes.
                        if socket.can_send() {
                            if conn.pending_tx.is_empty() {
                                match conn.client_rx.try_recv() {
                                    Ok(chunk) => conn.pending_tx.extend(chunk),
                                    Err(mpsc::error::TryRecvError::Empty) => {}
                                    Err(mpsc::error::TryRecvError::Disconnected) => {
                                        if matches!(socket.state(), TcpState::Established | TcpState::CloseWait) {
                                            socket.close();
                                            made_progress = true;
                                        }
                                    }
                                }
                            }
                            while !conn.pending_tx.is_empty() && socket.can_send() {
                                let (slice, _) = conn.pending_tx.as_slices();
                                match socket.send_slice(slice) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        conn.pending_tx.drain(..n);
                                        made_progress = true;
                                    }
                                    Err(_) => break,
                                }
                            }
                        }

                        if socket.state() == TcpState::CloseWait && !socket.can_recv() {
                            socket.close();
                            made_progress = true;
                        }

                        if socket.state() == TcpState::Closed || socket.state() == TcpState::TimeWait {
                            if let Some((reply, _)) = conn.pending_reply.take() {
                                let _ = reply.send(Err("TCP handshake failed or timed out".to_string()));
                            }
                            sockets_to_remove.push(handle);
                        }
                    }

                    let removed_tcp = !sockets_to_remove.is_empty();
                    for handle in sockets_to_remove {
                        active_connections.remove(&handle);
                        sockets.remove(handle);
                    }

                    // Pump active UDP sockets (SOCKS5 UDP ASSOCIATE).
                    let mut udp_to_remove = Vec::new();
                    for (&handle, udp) in active_udp.iter_mut() {
                        if udp.inbound_tx.is_closed() {
                            udp_to_remove.push(handle);
                            continue;
                        }
                        let socket = sockets.get_mut::<UdpSocket>(handle);

                        while socket.can_recv() && udp.inbound_tx.capacity() > 0 {
                            match socket.recv() {
                                Ok((data, meta)) => {
                                    let src = match meta.endpoint.addr {
                                        IpAddress::Ipv4(v4) => SocketAddr::new(
                                            IpAddr::V4(Ipv4Addr::from(v4.octets())),
                                            meta.endpoint.port,
                                        ),
                                        IpAddress::Ipv6(v6) => SocketAddr::new(
                                            IpAddr::V6(Ipv6Addr::from(v6.octets())),
                                            meta.endpoint.port,
                                        ),
                                    };
                                    let _ = udp.inbound_tx.try_send((src, data.to_vec()));
                                    made_progress = true;
                                }
                                Err(_) => break,
                            }
                        }

                        while socket.can_send() {
                            match udp.outbound_rx.try_recv() {
                                Ok((dst, payload)) => {
                                    let ip = match dst.ip() {
                                        IpAddr::V4(v4) => IpAddress::Ipv4(Ipv4Address::from_octets(v4.octets())),
                                        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
                                    };
                                    let _ = socket.send_slice(&payload, IpEndpoint::new(ip, dst.port()));
                                    made_progress = true;
                                }
                                Err(mpsc::error::TryRecvError::Empty) => break,
                                Err(mpsc::error::TryRecvError::Disconnected) => {
                                    udp_to_remove.push(handle);
                                    break;
                                }
                            }
                        }
                    }

                    let removed_udp = !udp_to_remove.is_empty();
                    for handle in udp_to_remove {
                        active_udp.remove(&handle);
                        sockets.remove(handle);
                    }
                    if (removed_tcp || removed_udp) && active_connections.is_empty() && active_udp.is_empty() {
                        if active_connections.capacity() > 64 {
                            active_connections.shrink_to(16);
                        }
                        if active_udp.capacity() > 64 {
                            active_udp.shrink_to(16);
                        }
                        trim_heap();
                    }

                    if !pending_dns.is_empty() {
                        let dns_socket = sockets.get_mut::<DnsSocket>(dns_handle);
                        let mut i = 0;
                        while i < pending_dns.len() {
                            if pending_dns[i].1.is_closed() {
                                let (qh, _) = pending_dns.swap_remove(i);
                                dns_socket.cancel_query(qh);
                                made_progress = true;
                                continue;
                            }
                            match dns_socket.get_query_result(pending_dns[i].0) {
                                Ok(addrs) => {
                                    let (_, reply) = pending_dns.swap_remove(i);
                                    let ip = addrs.into_iter().next().map(|a| match a {
                                        IpAddress::Ipv4(v4) => IpAddr::V4(Ipv4Addr::from(v4.octets())),
                                        IpAddress::Ipv6(v6) => IpAddr::V6(Ipv6Addr::from(v6.octets())),
                                    });
                                    let _ = reply.send(ip.ok_or_else(|| "DNS returned no addresses".to_string()));
                                    made_progress = true;
                                }
                                Err(GetQueryResultError::Pending) => i += 1,
                                Err(GetQueryResultError::Failed) => {
                                    let (_, reply) = pending_dns.swap_remove(i);
                                    let _ = reply.send(Err("Tunnel DNS resolution failed".to_string()));
                                    made_progress = true;
                                }
                            }
                        }
                    }

                    if !made_progress && device.rx_queue.is_empty() {
                        break;
                    }
                }

                // Event-driven sleep: when smoltcp has no pending timers, wait purely on I/O events
                // (0 idle wakeups/sec). When poll_delay is 0, back off 1 ms to prevent a 100% CPU spin.
                let poll_delay = iface.poll_delay(Instant::now(), &sockets).map(|d| {
                    let dur = Duration::from_micros(d.total_micros());
                    if dur.is_zero() {
                        Duration::from_millis(1)
                    } else {
                        dur.min(Duration::from_secs(5))
                    }
                });

                match poll_delay {
                    Some(delay) => {
                        tokio::select! {
                            biased;
                            pkt = inbound_ip_rx.recv() => {
                                match pkt {
                                    Some(packet) => device.rx_queue.push_back(packet),
                                    None => break,
                                }
                            }
                            cmd = cmd_rx.recv() => {
                                match cmd {
                                    Some(cmd) => accept_cmd(cmd, &mut iface, &mut sockets, &mut active_connections, &mut active_udp, &mut pending_dns),
                                    None => break, // Tunnel handle dropped (e.g., server rotation)
                                }
                            }
                            _ = wake_loop.notified() => {}
                            _ = tokio::time::sleep(delay) => {}
                        }
                    }
                    None => {
                        tokio::select! {
                            biased;
                            pkt = inbound_ip_rx.recv() => {
                                match pkt {
                                    Some(packet) => device.rx_queue.push_back(packet),
                                    None => break,
                                }
                            }
                            cmd = cmd_rx.recv() => {
                                match cmd {
                                    Some(cmd) => accept_cmd(cmd, &mut iface, &mut sockets, &mut active_connections, &mut active_udp, &mut pending_dns),
                                    None => break, // Tunnel handle dropped (e.g., server rotation)
                                }
                            }
                            _ = wake_loop.notified() => {}
                        }
                    }
                }
            }
        });

        NetstackHandle {
            cmd_tx,
            wake,
            dns_cache: Arc::new(Mutex::new(HashMap::new())),
            ipv6_health: Arc::new(Mutex::new(Ipv6Health::default())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn aborts_socket_when_client_drops_receiver() {
        let (_inbound_tx, inbound_rx) = mpsc::channel(16);
        let (outbound_tx, _outbound_rx) = mpsc::channel(16);
        let handle = NetstackEngine::new("10.2.0.2/32", "10.2.0.1")
            .unwrap()
            .spawn(inbound_rx, outbound_tx);

        let (client_tx, client_rx) = mpsc::channel(16);
        drop(client_rx);

        let target: SocketAddr = "1.1.1.1:80".parse().unwrap();
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            handle.connect_stream(target, client_tx),
        )
        .await
        .expect("netstack should reap aborted socket promptly");

        assert!(res.is_err());
    }

    /// DNS leak guard: a hostname lookup must emit a UDP/53 packet into the tunnel
    /// (addressed to the tunnel DNS server) and must never touch the host resolver.
    #[tokio::test]
    async fn dns_queries_are_sent_into_the_tunnel() {
        let (_inbound_tx, inbound_rx) = mpsc::channel(16);
        let (outbound_tx, mut outbound_rx) = mpsc::channel(16);
        let handle = NetstackEngine::new("10.2.0.2/32", "10.2.0.1")
            .unwrap()
            .spawn(inbound_rx, outbound_tx);

        let h = handle.clone();
        tokio::spawn(async move {
            let _ = h.resolve_host("leak-test.invalid").await;
        });

        let pkt = tokio::time::timeout(Duration::from_secs(2), outbound_rx.recv())
            .await
            .expect("DNS query should be emitted into the tunnel")
            .expect("channel open");

        assert_eq!(pkt[0] >> 4, 4, "IPv4 packet");
        assert_eq!(pkt[9], 17, "UDP");
        assert_eq!(&pkt[16..20], &[10, 2, 0, 1], "destined to tunnel DNS");
        assert_eq!(u16::from_be_bytes([pkt[22], pkt[23]]), 53, "port 53");
    }

    #[tokio::test]
    async fn ipv6_connect_emits_ipv6_packet_from_tunnel_address() {
        let (_inbound_tx, inbound_rx) = mpsc::channel(16);
        let (outbound_tx, mut outbound_rx) = mpsc::channel(16);
        let handle = NetstackEngine::new("10.2.0.2/32", "10.2.0.1")
            .unwrap()
            .spawn(inbound_rx, outbound_tx);

        let (client_tx, _client_rx) = mpsc::channel(16);
        let target: SocketAddr = "[2606:4700:4700::1111]:80".parse().unwrap();
        tokio::spawn(async move {
            let _ = handle.connect_stream(target, client_tx).await;
        });

        let pkt = tokio::time::timeout(Duration::from_secs(2), outbound_rx.recv())
            .await
            .expect("IPv6 SYN should be emitted")
            .expect("channel open");
        assert_eq!(pkt[0] >> 4, 6, "IPv6 packet");
        assert_eq!(&pkt[8..24], &Ipv6Addr::new(0x2a07, 0xb944, 0, 0, 0, 0, 2, 2).octets(), "src is tunnel v6 addr");
    }

    #[tokio::test]
    async fn resolve_both_emits_aaaa_and_a_queries_into_tunnel() {
        let (_inbound_tx, inbound_rx) = mpsc::channel(16);
        let (outbound_tx, mut outbound_rx) = mpsc::channel(16);
        let handle = NetstackEngine::new("10.2.0.2/32", "10.2.0.1")
            .unwrap()
            .spawn(inbound_rx, outbound_tx);

        let h = handle.clone();
        tokio::spawn(async move {
            let _ = h.resolve_both("dual.invalid").await;
        });

        let mut qtypes = Vec::new();
        for _ in 0..2 {
            let pkt = tokio::time::timeout(Duration::from_secs(2), outbound_rx.recv())
                .await
                .expect("DNS query should be emitted into tunnel")
                .expect("channel open");
            assert_eq!(&pkt[16..20], &[10, 2, 0, 1], "destined to tunnel DNS");
            assert_eq!(u16::from_be_bytes([pkt[22], pkt[23]]), 53, "port 53");
            // DNS QTYPE sits 4 bytes before end of question section (QTYPE u16 + QCLASS u16).
            let n = pkt.len();
            qtypes.push(u16::from_be_bytes([pkt[n - 4], pkt[n - 3]]));
        }
        qtypes.sort_unstable();
        assert_eq!(qtypes, vec![1, 28], "expected both A (1) and AAAA (28) queries");
    }

    #[tokio::test]
    async fn ipv6_cooldown_skips_after_two_failures_and_resets_on_success() {
        let (_inbound_tx, inbound_rx) = mpsc::channel(4);
        let (outbound_tx, _outbound_rx) = mpsc::channel(4);
        let handle = NetstackEngine::new("10.2.0.2/32", "10.2.0.1")
            .unwrap()
            .spawn(inbound_rx, outbound_tx);

        assert!(handle.should_try_ipv6_first());
        handle.record_ipv6_failure();
        assert!(handle.should_try_ipv6_first(), "single failure should not trip cooldown");
        handle.record_ipv6_failure();
        assert!(!handle.should_try_ipv6_first(), "two consecutive failures should trip cooldown");
        handle.record_ipv6_success();
        assert!(handle.should_try_ipv6_first(), "success should clear cooldown");
    }

    #[tokio::test]
    async fn udp_open_emits_ipv4_and_ipv6_datagrams_into_tunnel() {
        let (_inbound_tx, inbound_rx) = mpsc::channel(16);
        let (outbound_tx, mut outbound_rx) = mpsc::channel(16);
        let handle = NetstackEngine::new("10.2.0.2/32", "10.2.0.1")
            .unwrap()
            .spawn(inbound_rx, outbound_tx);

        let (udp_tx, _udp_rx) = handle.open_udp().await.expect("open_udp should succeed");

        udp_tx
            .send(("1.1.1.1:443".parse().unwrap(), b"quic-v4".to_vec()))
            .await
            .unwrap();
        handle.wake.notify_one();
        let pkt4 = tokio::time::timeout(Duration::from_secs(2), outbound_rx.recv())
            .await
            .expect("v4 UDP packet emitted")
            .unwrap();
        assert_eq!(pkt4[0] >> 4, 4, "IPv4 packet");
        assert_eq!(pkt4[9], 17, "UDP protocol");
        assert_eq!(&pkt4[16..20], &[1, 1, 1, 1]);

        udp_tx
            .send(("[2606:4700:4700::1111]:443".parse().unwrap(), b"quic-v6".to_vec()))
            .await
            .unwrap();
        handle.wake.notify_one();
        let pkt6 = tokio::time::timeout(Duration::from_secs(2), outbound_rx.recv())
            .await
            .expect("v6 UDP packet emitted")
            .unwrap();
        assert_eq!(pkt6[0] >> 4, 6, "IPv6 packet");
        assert_eq!(pkt6[6], 17, "UDP next header");
        assert_eq!(&pkt6[8..24], &Ipv6Addr::new(0x2a07, 0xb944, 0, 0, 0, 0, 2, 2).octets());
    }
}
