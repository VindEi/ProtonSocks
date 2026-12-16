pub mod latency;
pub mod throughput;

pub use latency::LatencyProbe;
pub use throughput::ThroughputProbe;

use crate::config::AccountConfig;
use std::net::Ipv6Addr;
use std::time::Duration;
use tabled::Tabled;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub enum Socks5Target<'a> {
    Domain(&'a str, u16),
    Ipv6(Ipv6Addr, u16),
}

pub async fn socks5_connect(
    proxy_host: &str,
    proxy_port: u16,
    auth: Option<(&str, &str)>,
    target: Socks5Target<'_>,
) -> Result<TcpStream, String> {
    let mut stream = TcpStream::connect((proxy_host, proxy_port))
        .await
        .map_err(|e| format!("Proxy connection failed: {}", e))?;

    if auth.is_some() {
        stream
            .write_all(&[0x05, 0x02, 0x00, 0x02])
            .await
            .map_err(|e| format!("Greeting write failed: {}", e))?;
    } else {
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| format!("Greeting write failed: {}", e))?;
    }

    let mut resp = [0u8; 2];
    stream
        .read_exact(&mut resp)
        .await
        .map_err(|e| format!("Greeting read failed: {}", e))?;
    if resp[0] != 0x05 {
        return Err("Invalid SOCKS5 greeting response".to_string());
    }

    match resp[1] {
        0x00 => {}
        0x02 => {
            let (user, pass) = auth.ok_or_else(|| "SOCKS5 server requires auth".to_string())?;
            let ub = user.as_bytes();
            let pb = pass.as_bytes();
            if ub.len() > 255 || pb.len() > 255 {
                return Err("SOCKS5 credentials exceed 255 bytes".to_string());
            }
            let mut pkt = Vec::with_capacity(3 + ub.len() + pb.len());
            pkt.push(0x01);
            pkt.push(ub.len() as u8);
            pkt.extend_from_slice(ub);
            pkt.push(pb.len() as u8);
            pkt.extend_from_slice(pb);
            stream
                .write_all(&pkt)
                .await
                .map_err(|e| format!("Auth write failed: {}", e))?;

            let mut auth_resp = [0u8; 2];
            stream
                .read_exact(&mut auth_resp)
                .await
                .map_err(|e| format!("Auth read failed: {}", e))?;
            if auth_resp[1] != 0x00 {
                return Err("SOCKS5 authentication failed".to_string());
            }
        }
        _ => return Err("SOCKS5 auth negotiation failed".to_string()),
    }

    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target {
        Socks5Target::Domain(domain, port) => {
            let domain_bytes = domain.as_bytes();
            req.push(0x03);
            req.push(domain_bytes.len() as u8);
            req.extend_from_slice(domain_bytes);
            req.extend_from_slice(&port.to_be_bytes());
        }
        Socks5Target::Ipv6(ip, port) => {
            req.push(0x04);
            req.extend_from_slice(&ip.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
    }

    stream
        .write_all(&req)
        .await
        .map_err(|e| format!("Connect write failed: {}", e))?;

    let mut reply_header = [0u8; 4];
    stream
        .read_exact(&mut reply_header)
        .await
        .map_err(|e| format!("Connect reply failed: {}", e))?;
    if reply_header[1] != 0x00 {
        return Err(format!("Proxy connect rejected with code: {}", reply_header[1]));
    }

    match reply_header[3] {
        0x01 => {
            let mut dummy = [0u8; 6];
            stream.read_exact(&mut dummy).await.map_err(|e| e.to_string())?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(|e| e.to_string())?;
            let mut dummy = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut dummy).await.map_err(|e| e.to_string())?;
        }
        0x04 => {
            let mut dummy = [0u8; 18];
            stream.read_exact(&mut dummy).await.map_err(|e| e.to_string())?;
        }
        _ => {}
    }

    Ok(stream)
}

#[derive(Debug, Clone, Tabled)]
pub struct BenchmarkResult {
    #[tabled(rename = "Account ID")]
    pub account_id: String,
    #[tabled(rename = "Country")]
    pub country: String,
    #[tabled(rename = "Port")]
    pub port: u16,
    #[tabled(rename = "Ping (ms)")]
    pub ping_display: String,
    #[tabled(rename = "Speed (Mbps)")]
    pub speed_display: String,
    #[tabled(rename = "IPv6")]
    pub ipv6_display: String,
    #[tabled(rename = "Status")]
    pub status: String,

    #[tabled(skip)]
    pub ping_ms: Option<u64>,
    #[tabled(skip)]
    pub speed_mbps: Option<f64>,
}

pub struct BenchmarkRunner;

impl BenchmarkRunner {
    pub async fn run_single(
        account: &AccountConfig,
        proxy_host: &str,
        auth: Option<(&str, &str)>,
        test_speed: bool,
    ) -> BenchmarkResult {
        let timeout = Duration::from_secs(5);

        // Ping test
        let (ping_ms, ping_display, status) =
            match LatencyProbe::measure(proxy_host, account.port, auth, timeout).await {
                Ok(ms) => (Some(ms), format!("{} ms", ms), "OK".to_string()),
                Err(e) => (None, "FAIL".to_string(), format!("Error: {}", e)),
            };

        // Speed test
        let (speed_mbps, speed_display) = if test_speed && ping_ms.is_some() {
            let speed_timeout = Duration::from_secs(20);
            match ThroughputProbe::measure(proxy_host, account.port, auth, speed_timeout).await {
                Ok(mbps) => (Some(mbps), format!("{:.2} Mbps", mbps)),
                Err(_) => (None, "N/A".to_string()),
            }
        } else {
            (None, "N/A".to_string())
        };

        // End-to-end IPv6 check (4s timeout, only if IPv4 ping passed; high-RTT servers need >2s margin)
        let ipv6_display = if ping_ms.is_some() {
            if LatencyProbe::check_ipv6(proxy_host, account.port, auth, Duration::from_secs(4)).await {
                "YES".to_string()
            } else {
                "NO".to_string()
            }
        } else {
            "N/A".to_string()
        };

        BenchmarkResult {
            account_id: account.id.clone(),
            country: account.country.clone(),
            port: account.port,
            ping_display,
            speed_display,
            ipv6_display,
            status,
            ping_ms,
            speed_mbps,
        }
    }

    pub async fn run_all(
        accounts: &[AccountConfig],
        proxy_host: &str,
        auth: Option<(&str, &str)>,
        test_speed: bool,
    ) -> Vec<BenchmarkResult> {
        let mut results = Vec::new();
        for acc in accounts {
            results.push(Self::run_single(acc, proxy_host, auth, test_speed).await);
        }
        results
    }

    pub fn pick_winner(results: &[BenchmarkResult], metric: &str) -> Option<String> {
        if metric == "speed" {
            // Find highest speed
            results
                .iter()
                .filter_map(|r| r.speed_mbps.map(|s| (s, &r.account_id)))
                .max_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal))
                .map(|(_, id)| id.clone())
        } else {
            // Default: lowest ping
            results
                .iter()
                .filter_map(|r| r.ping_ms.map(|p| (p, &r.account_id)))
                .min_by_key(|(p, _)| *p)
                .map(|(_, id)| id.clone())
        }
    }
}
