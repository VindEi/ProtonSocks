use crate::api::client::ProtonApiClient;
use crate::benchmark::{BenchmarkRunner, LatencyProbe};
use crate::config::{AccountConfig, DaemonSettings};
use crate::proxy::ProxyRouter;
use crate::tunnel::AccountTunnel;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(5 * 60);
const FAILURES_BEFORE_ROTATE: u32 = 2;
const TOKEN_MARGIN_SECS: u64 = 30 * 60;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct DaemonScheduler {
    pub config_dir: PathBuf,
    pub router: ProxyRouter,
}

impl DaemonScheduler {
    pub fn new(config_dir: PathBuf, router: ProxyRouter) -> Self {
        Self { config_dir, router }
    }

    pub fn spawn_loop(self) {
        let health_config = self.config_dir.clone();
        let health_router = self.router.clone();

        // 1. Lightweight 5-minute health check + automatic server rotation on dead tunnels.
        tokio::spawn(async move {
            let mut failures: HashMap<String, u32> = HashMap::new();
            loop {
                tokio::time::sleep(HEALTH_CHECK_INTERVAL).await;
                let settings = DaemonSettings::load_or_default(&health_config);
                let accounts = AccountConfig::load_all(&health_config);
                if accounts.is_empty() {
                    continue;
                }

                let proxy_host = settings.local_proxy_host();
                let auth = settings.socks_auth();

                let mut healthy: Vec<(u64, String)> = Vec::new();
                let mut failed_accounts: Vec<AccountConfig> = Vec::new();

                for acc in &accounts {
                    match LatencyProbe::measure(proxy_host, acc.port, auth, Duration::from_secs(5)).await {
                        Ok(ms) => {
                            failures.insert(acc.id.clone(), 0);
                            healthy.push((ms, acc.id.clone()));
                        }
                        Err(e) => {
                            let count = failures.entry(acc.id.clone()).or_insert(0);
                            *count += 1;
                            eprintln!(
                                "[Health] {} ({}) failed check {}/{}: {}",
                                acc.id, acc.wireguard.server_name, *count, FAILURES_BEFORE_ROTATE, e
                            );
                            if *count >= FAILURES_BEFORE_ROTATE {
                                failed_accounts.push(acc.clone());
                            }
                        }
                    }
                }

                // Fast port-25000 failover if current best account is unhealthy.
                if let Some(current_best) = health_router.get_best_account_id().await {
                    let best_is_healthy = healthy.iter().any(|(_, id)| id == &current_best);
                    if !best_is_healthy {
                        if let Some((_, fallback_id)) = healthy.iter().min_by_key(|(ms, _)| *ms) {
                            println!(
                                "[Health] Failover on Auto-Best port: {} -> {}",
                                current_best, fallback_id
                            );
                            health_router.set_best_account(Some(fallback_id.clone())).await;
                        }
                    }
                }

                // Rotate servers for accounts that failed consecutive checks.
                for mut acc in failed_accounts {
                    if acc.tokens.refresh_token.is_empty() {
                        continue; // .conf imports have no Proton API session
                    }
                    if Self::rotate_account_server(&health_config, &health_router, &mut acc).await {
                        failures.insert(acc.id.clone(), 0);
                    }
                }
            }
        });

        // 2. Scheduled 4-hour benchmark & Auto-Best optimization cycle.
        tokio::spawn(async move {
            loop {
                let settings = DaemonSettings::load_or_default(&self.config_dir);
                let interval_hours = if settings.benchmark_interval_hours == 0 {
                    4
                } else {
                    settings.benchmark_interval_hours
                };

                tokio::time::sleep(Duration::from_secs(interval_hours * 3600)).await;

                println!(
                    "[Daemon] Running scheduled {}-hour benchmark & optimization cycle...",
                    interval_hours
                );
                let accounts = AccountConfig::load_all(&self.config_dir);
                if accounts.is_empty() {
                    continue;
                }

                let test_speed = settings.auto_best_metric == "speed";
                let results = BenchmarkRunner::run_all(
                    &accounts,
                    settings.local_proxy_host(),
                    settings.socks_auth(),
                    test_speed,
                )
                .await;

                if let Some(winner_id) =
                    BenchmarkRunner::pick_winner(&results, &settings.auto_best_metric)
                {
                    println!("[Daemon] Optimization cycle complete! Winner: {}", winner_id);
                    self.router.set_best_account(Some(winner_id.clone())).await;

                    let mut updated_settings = settings.clone();
                    updated_settings.best_account_id = Some(winner_id);
                    let _ = updated_settings.save(&self.config_dir);
                }
            }
        });
    }

    async fn rotate_account_server(
        config_dir: &PathBuf,
        router: &ProxyRouter,
        acc: &mut AccountConfig,
    ) -> bool {
        let client = ProtonApiClient::new(config_dir).await;
        let now = unix_now();

        // Refresh access token if expired or nearing expiry.
        let needs_refresh = acc
            .expires_at
            .map(|exp| exp <= now + TOKEN_MARGIN_SECS)
            .unwrap_or(true);
        if needs_refresh {
            match client
                .refresh_session(&acc.tokens.uid, &acc.tokens.refresh_token)
                .await
            {
                Ok(session) => {
                    if let Some(token) = session.access_token {
                        acc.tokens.access_token = token;
                    }
                    if let Some(token) = session.refresh_token {
                        acc.tokens.refresh_token = token;
                    }
                    acc.expires_at = session
                        .expires_in
                        .and_then(|s| u64::try_from(s).ok())
                        .map(|s| now + s);
                    // Proton refresh tokens are single-use: persist immediately so a later failure cannot brick the session.
                    if let Err(e) = acc.save(config_dir) {
                        eprintln!("[Health] Failed to persist refreshed token for {}: {}", acc.id, e);
                    }
                }
                Err(e) => {
                    eprintln!("[Health] Token refresh failed before rotating {}: {}", acc.id, e);
                    return false;
                }
            }
        }

        let best = match client
            .get_best_logical_server(
                &acc.tokens.uid,
                &acc.tokens.access_token,
                &acc.country,
                acc.tier,
                Some(&acc.wireguard.server_endpoint),
            )
            .await
        {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[Health] Server lookup failed while rotating {}: {}", acc.id, e);
                return false;
            }
        };

        let Some(phys) = best
            .servers
            .and_then(|mut srvs| {
                srvs.drain(..)
                    .find(|s| s.public_key.as_ref().is_some_and(|k| !k.is_empty()))
            })
        else {
            return false;
        };

        let old_server = acc.wireguard.server_name.clone();
        acc.wireguard.server_name = best.name;
        acc.wireguard.server_endpoint = format!("{}:51820", phys.entry_ip);
        acc.wireguard.server_public_key = phys.public_key.unwrap_or_default();

        match AccountTunnel::start(acc.id.clone(), acc.wireguard.clone()).await {
            Ok(new_tunnel) => {
                router.register_tunnel(acc.port, new_tunnel).await;
                if let Err(e) = acc.save(config_dir) {
                    eprintln!("[Health] Rotated {} but failed to save config: {}", acc.id, e);
                }
                println!(
                    "[Health] Rotated {} from {} -> {} ({})",
                    acc.id, old_server, acc.wireguard.server_name, acc.wireguard.server_endpoint
                );
                true
            }
            Err(e) => {
                eprintln!("[Health] Failed to start replacement tunnel for {}: {}", acc.id, e);
                false
            }
        }
    }
}
