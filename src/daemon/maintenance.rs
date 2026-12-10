use crate::api::client::ProtonApiClient;
use crate::config::AccountConfig;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How often accounts are inspected.
const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 3600);
/// Refresh the access token this long before it expires.
const TOKEN_MARGIN: u64 = 30 * 60;
/// Re-issue the WireGuard certificate this long before the server drops it.
const CERT_MARGIN: u64 = 7 * 24 * 3600;
/// Wait for the tunnels to come up before the first pass.
const STARTUP_DELAY: Duration = Duration::from_secs(60);

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Keeps long-running accounts alive without ever asking for a password again:
///
/// * the access token (2 h) is rotated with the stored refresh token, and
/// * the WireGuard certificate is re-issued before it expires, because the VPN
///   server drops a peer whose certificate has lapsed.
///
/// Proton rotates the refresh token on every refresh, so the account file is
/// written back after each successful call.
pub struct AccountMaintenance {
    pub config_dir: PathBuf,
}

impl AccountMaintenance {
    pub fn new(config_dir: PathBuf) -> Self {
        Self { config_dir }
    }

    pub fn spawn(self) {
        tokio::spawn(async move {
            tokio::time::sleep(STARTUP_DELAY).await;
            loop {
                self.run_once().await;
                tokio::time::sleep(CHECK_INTERVAL).await;
            }
        });
    }

    pub async fn run_once(&self) {
        let accounts = AccountConfig::load_all(&self.config_dir);
        if accounts.is_empty() {
            return;
        }

        let client = ProtonApiClient::new(&self.config_dir).await;
        for mut account in accounts {
            if self.maintain(&client, &mut account).await {
                if let Err(e) = account.save(&self.config_dir) {
                    eprintln!(
                        "[Maintenance] Could not persist renewed account {}: {}",
                        account.id, e
                    );
                }
            }
        }
    }

    /// Returns true when the account changed and must be written back.
    async fn maintain(&self, client: &ProtonApiClient, account: &mut AccountConfig) -> bool {
        // `.conf` imports have no Proton session to renew.
        if account.tokens.refresh_token.is_empty() {
            return false;
        }

        let Some(expires_at) = account.expires_at else {
            eprintln!(
                "[Maintenance] {} predates automatic renewal; re-add it to enable token/certificate renewal.",
                account.id
            );
            return false;
        };

        let now = unix_now();
        let mut changed = false;

        // 1. Rotate the short-lived access token.
        if expires_at <= now + TOKEN_MARGIN {
            match client
                .refresh_session(&account.tokens.uid, &account.tokens.refresh_token)
                .await
            {
                Ok(session) => {
                    if let Some(token) = session.access_token {
                        account.tokens.access_token = token;
                    }
                    if let Some(token) = session.refresh_token {
                        account.tokens.refresh_token = token;
                    }
                    account.expires_at = session
                        .expires_in
                        .and_then(|s| u64::try_from(s).ok())
                        .map(|s| now + s);
                    changed = true;
                    println!("[Maintenance] Rotated API session for {}", account.id);
                }
                Err(e) => {
                    eprintln!(
                        "[Maintenance] Session refresh failed for {} ({}). Re-add the account if this persists.",
                        account.id, e
                    );
                    return changed;
                }
            }
        }

        // 2. Re-issue the certificate before the server drops the peer.
        let cert_due = match account.cert_refresh_at {
            Some(at) => at <= now + CERT_MARGIN,
            None => false,
        };
        if !cert_due {
            return changed;
        }

        if account.wireguard.public_key.is_empty() {
            eprintln!(
                "[Maintenance] {} has no stored client public key; re-add the account to enable certificate renewal.",
                account.id
            );
            return changed;
        }

        let device = format!("ProtonSocks-{}", account.country.to_lowercase());
        match client
            .register_wireguard_key(
                &account.tokens.uid,
                &account.tokens.access_token,
                &account.wireguard.public_key,
                &device,
            )
            .await
        {
            Ok(cert) => {
                let previous_ip = account.wireguard.client_ip.clone();
                account.cert_refresh_at = cert
                    .refresh_time
                    .or(cert.expiration_time)
                    .and_then(|t| u64::try_from(t).ok());
                if let Some(ip) = cert.ip {
                    account.wireguard.client_ip = ip;
                }
                if let Some(dns) = cert.dns {
                    account.wireguard.dns = dns;
                }
                changed = true;
                println!(
                    "[Maintenance] Renewed WireGuard certificate for {} (next renewal after {}).",
                    account.id,
                    account
                        .cert_refresh_at
                        .map(|t| t.to_string())
                        .unwrap_or_else(|| "unknown".to_string())
                );
                if account.wireguard.client_ip != previous_ip {
                    eprintln!(
                        "[Maintenance] Tunnel address changed for {} ({} -> {}); restart the daemon to apply.",
                        account.id, previous_ip, account.wireguard.client_ip
                    );
                }
            }
            Err(e) => {
                eprintln!(
                    "[Maintenance] Certificate renewal failed for {}: {}",
                    account.id, e
                );
            }
        }

        changed
    }
}
