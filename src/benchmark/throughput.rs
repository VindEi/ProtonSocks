use super::{socks5_connect, Socks5Target};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub struct ThroughputProbe;

impl ThroughputProbe {
    pub const TARGET_DOMAIN: &'static str = "speed.cloudflare.com";
    pub const TARGET_PORT: u16 = 80;
    pub const TEST_BYTES: usize = 10_485_760; // 10 MB payload to get past TCP slow-start

    /// Measures download throughput (Mbps) through the local SOCKS5 proxy port
    pub async fn measure(
        proxy_host: &str,
        proxy_port: u16,
        auth: Option<(&str, &str)>,
        timeout: Duration,
    ) -> Result<f64, String> {
        tokio::time::timeout(timeout, async {
            let mut stream = socks5_connect(
                proxy_host,
                proxy_port,
                auth,
                Socks5Target::Domain(Self::TARGET_DOMAIN, Self::TARGET_PORT),
            )
            .await?;

            // Request download payload
            let http_get = format!(
                "GET /__down?bytes={} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                Self::TEST_BYTES,
                Self::TARGET_DOMAIN
            );
            stream
                .write_all(http_get.as_bytes())
                .await
                .map_err(|e| e.to_string())?;

            let mut start: Option<Instant> = None;
            let mut total_read = 0usize;
            let mut buf = [0u8; 32768];

            loop {
                let n = stream.read(&mut buf).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                if start.is_none() {
                    start = Some(Instant::now());
                }
                total_read += n;
            }

            let elapsed_secs = start.map(|s| s.elapsed().as_secs_f64()).unwrap_or(0.0);
            if elapsed_secs <= 0.001 || total_read < 1000 {
                return Err("Insufficient data received".to_string());
            }

            // Calculate Mbps = (bits / seconds) / 1_000_000
            let bits = (total_read as f64) * 8.0;
            let mbps = (bits / elapsed_secs) / 1_000_000.0;
            Ok((mbps * 100.0).round() / 100.0)
        })
        .await
        .map_err(|_| "Speed probe timed out".to_string())?
    }
}
