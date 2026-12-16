use super::{socks5_connect, Socks5Target};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub struct LatencyProbe;

impl LatencyProbe {
    pub const TARGET_DOMAIN: &'static str = "cp.cloudflare.com";
    pub const TARGET_PORT: u16 = 80;

    /// Tests latency (RTT in milliseconds) through the local SOCKS5 proxy port
    pub async fn measure(
        proxy_host: &str,
        proxy_port: u16,
        auth: Option<(&str, &str)>,
        timeout: Duration,
    ) -> Result<u64, String> {
        tokio::time::timeout(timeout, async {
            let mut stream = socks5_connect(
                proxy_host,
                proxy_port,
                auth,
                Socks5Target::Domain(Self::TARGET_DOMAIN, Self::TARGET_PORT),
            )
            .await?;

            // Measure a single HTTP RTT over the already-established tunnel connection
            let start = Instant::now();
            let http_req = format!(
                "HEAD /generate_204 HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                Self::TARGET_DOMAIN
            );
            stream
                .write_all(http_req.as_bytes())
                .await
                .map_err(|e| format!("HTTP request failed: {}", e))?;

            let mut http_resp = [0u8; 12];
            stream
                .read_exact(&mut http_resp)
                .await
                .map_err(|e| format!("HTTP response read failed: {}", e))?;

            Ok(start.elapsed().as_millis() as u64)
        })
        .await
        .map_err(|_| "Latency probe timed out".to_string())?
    }

    /// Tests end-to-end IPv6 connectivity through the SOCKS5 proxy via ATYP=0x04
    /// to Cloudflare's IPv6 address (2606:4700:4700::1111:80).
    pub async fn check_ipv6(
        proxy_host: &str,
        proxy_port: u16,
        auth: Option<(&str, &str)>,
        timeout: Duration,
    ) -> bool {
        let target_v6: std::net::Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let res = tokio::time::timeout(
            timeout,
            socks5_connect(proxy_host, proxy_port, auth, Socks5Target::Ipv6(target_v6, 80)),
        )
        .await;
        matches!(res, Ok(Ok(_)))
    }
}
