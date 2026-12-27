use crate::api::client::{clear_cached_version, AuthError, AuthErrorKind, ProtonApiClient};
use crate::api::srp::ProtonSrp;
use crate::benchmark::BenchmarkRunner;
use crate::config::{AccountConfig, AuthTokens, DaemonSettings, WireguardConfig};
use crate::menu::views::MenuViews;
use colored::Colorize;
use inquire::{Confirm, CustomType, Password, Select, Text};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Local cooldown written after Proton reports the account as limited.
const AUTH_LOCK_FILE: &str = "auth-limited.json";
const AUTH_LOCK_HOURS: u64 = 24;

pub struct MenuPrompts {
    pub config_dir: PathBuf,
}

impl MenuPrompts {
    pub fn new(config_dir: PathBuf) -> Self {
        Self { config_dir }
    }

    pub async fn run_main_loop(&self) {
        loop {
            let mut settings = DaemonSettings::load_or_default(&self.config_dir);
            let accounts = AccountConfig::load_all(&self.config_dir);
            MenuViews::print_banner();
            MenuViews::print_status_bar(
                is_daemon_running(),
                accounts.len(),
                &settings.bind_address,
                settings.base_port,
            );

            let options = vec![
                "[1] Dashboard",
                "[2] Manage Accounts",
                "[3] Benchmark",
                "[4] Settings",
                "[5] Update",
                "[6] Exit",
            ];

            let ans = Select::new("Select an action:", options).prompt();
            match ans {
                Ok("[1] Dashboard") => {
                    MenuViews::render_dashboard(&settings, &accounts);
                    let _ = Text::new("Press Enter to return to menu...").prompt();
                }
                Ok("[2] Manage Accounts") => {
                    self.flow_manage_accounts(&mut settings, &accounts).await;
                }
                Ok("[3] Benchmark") => {
                    self.flow_benchmark(&settings, &accounts).await;
                }
                Ok("[4] Settings") => {
                    self.flow_settings(&mut settings).await;
                }
                Ok("[5] Update") => {
                    self.flow_update().await;
                }
                Ok("[6] Exit") | Err(_) => {
                    println!("{}", "Goodbye!".green());
                    break;
                }
                _ => {}
            }
        }
    }

    async fn flow_manage_accounts(&self, settings: &mut DaemonSettings, accounts: &[AccountConfig]) {
        let options = vec!["Add Account", "Rotate Server", "Remove Account", "Back"];
        match Select::new("Manage Accounts:", options).prompt() {
            Ok("Add Account") => self.flow_add_account(settings, accounts).await,
            Ok("Rotate Server") => self.flow_rotate_server(accounts).await,
            Ok("Remove Account") => self.flow_remove_account(accounts).await,
            _ => {}
        }
    }

    async fn flow_add_account(&self, settings: &mut DaemonSettings, accounts: &[AccountConfig]) {
        let methods = vec![
            "Automated API Login (Username + Password + 2FA)",
            "Import WireGuard .conf file",
        ];
        let method = match Select::new("Choose import method:", methods).prompt() {
            Ok(m) => m,
            Err(_) => return,
        };

        let next_port = AccountConfig::next_available_port(accounts, settings.base_port);

        if method.starts_with("Import") {
            let path_str = match Text::new("Enter path to WireGuard .conf file:").prompt() {
                Ok(p) => p,
                Err(_) => return,
            };
            let content = match fs::read_to_string(&path_str) {
                Ok(c) => c,
                Err(e) => {
                    println!("{}", format!("Failed to read file: {}", e).red());
                    let _ = Text::new("Press Enter to continue...").prompt();
                    return;
                }
            };
            let wg = match ProtonApiClient::parse_wg_conf(&content) {
                Ok(w) => w,
                Err(e) => {
                    println!("{}", format!("Parse error: {}", e).red());
                    let _ = Text::new("Press Enter to continue...").prompt();
                    return;
                }
            };

            let country = match Text::new("Enter Country Code (e.g. NL, US, JP):").prompt() {
                Ok(c) => c.trim().to_uppercase(),
                Err(_) => return,
            };

            let id = AccountConfig::next_id(accounts, &country);
            let account = AccountConfig {
                id: id.clone(),
                label: format!("Proton-{}", country),
                username: "imported_user".to_string(),
                country,
                tier: 0,
                port: next_port,
                tokens: AuthTokens {
                    access_token: String::new(),
                    refresh_token: String::new(),
                    uid: String::new(),
                },
                wireguard: wg,
                created_at: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
                // A .conf account has no API session and no Proton-issued
                // certificate expiry to track.
                expires_at: None,
                cert_refresh_at: None,
            };

            match account.save(&self.config_dir) {
                Ok(_) => {
                    println!("{}", format!("Account {} added successfully on Port {}!", id, next_port).green().bold());
                    restart_daemon_if_running();
                }
                Err(e) => println!("{}", format!("Failed to save account: {}", e).red()),
            }
            let _ = Text::new("Press Enter to continue...").prompt();
            return;
        }

        // Automated API Login
        let username = match Text::new("Proton Username:").prompt() {
            Ok(u) => u.trim().to_string(),
            Err(_) => return,
        };
        let password = match Password::new("Proton Password:")
            .without_confirmation()
            .prompt()
        {
            Ok(p) => p,
            Err(_) => return,
        };
        let country = match Text::new("Target Country (e.g. NL, US, JP, CH):").prompt() {
            Ok(c) => c.trim().to_uppercase(),
            Err(_) => return,
        };

        // Never retry an account that Proton has already limited: each extra
        // attempt is another failed login and can extend the restriction.
        if let Some(remaining) = read_auth_lock(&self.config_dir, &username) {
            println!(
                "{}",
                format!(
                    "This account is under a Proton restriction for another ~{}h.",
                    (remaining.as_secs() / 3600).max(1)
                )
                .red()
                .bold()
            );
            println!(
                "{}",
                "Do not retry. Work around it with menu [2] -> 'WireGuard .conf file', which needs no login.".yellow()
            );
            println!(
                "{}",
                format!("Delete {} to clear this local cooldown.", AUTH_LOCK_FILE).yellow()
            );
            let _ = Text::new("Press Enter to continue...").prompt();
            return;
        }

        println!("{}", "Resolving current Proton client version...".cyan());
        let client = ProtonApiClient::new(&self.config_dir).await;
        println!("{}", format!("Using {}", client.app_version).dimmed());

        println!("{}", "Connecting to Proton API & computing SRP-6a proofs...".cyan());

        let info = match client.fetch_auth_info(&username).await {
            Ok(i) => i,
            Err(e) => {
                report_auth_error(&self.config_dir, &username, &e);
                let _ = Text::new("Press Enter to continue...").prompt();
                return;
            }
        };

        let (Some(modulus), Some(server_ephemeral), Some(salt), Some(srp_session)) = (
            info.modulus.clone(),
            info.server_ephemeral.clone(),
            info.salt.clone(),
            info.srp_session.clone(),
        ) else {
            println!(
                "{}",
                "Proton did not return the SRP parameters. Refusing to guess them.".red()
            );
            let _ = Text::new("Press Enter to continue...").prompt();
            return;
        };
        let version = info.version.unwrap_or(4);

        // 2FA must be answered on the first /auth call for TOTP accounts.
        let mut totp_code: Option<String> = None;
        if let Some(two_factor) = &info.two_factor {
            if two_factor.enabled == 1 {
                if two_factor.totp != 1 {
                    println!(
                        "{}",
                        "This account uses a 2FA method this client cannot complete (security key / FIDO)."
                            .red()
                    );
                    println!("{}", "Import a WireGuard .conf instead.".yellow());
                    let _ = Text::new("Press Enter to continue...").prompt();
                    return;
                }
                match Text::new("Enter 6-digit 2FA code:").prompt() {
                    Ok(code) => totp_code = Some(code.trim().to_string()),
                    Err(_) => return,
                }
            }
        }

        let proofs = match ProtonSrp::compute_proofs(
            &username,
            &password,
            &modulus,
            &server_ephemeral,
            &salt,
            version,
        ) {
            Ok(p) => p,
            Err(e) => {
                println!("{}", format!("SRP computation failed: {}", e).red());
                println!(
                    "{}",
                    "Refusing to submit a proof that the server would count as a failed login.".yellow()
                );
                let _ = Text::new("Press Enter to continue...").prompt();
                return;
            }
        };

        let mut auth_resp = match client
            .authenticate(&username, &proofs, &srp_session, totp_code.as_deref())
            .await
        {
            Ok(r) => r,
            Err(e) => {
                report_auth_error(&self.config_dir, &username, &e);
                let _ = Text::new("Press Enter to continue...").prompt();
                return;
            }
        };

        // Some accounts log in with a reduced scope and need the 2FA step to
        // unlock the `vpn` scope.
        if !auth_resp.has_scope("vpn") && auth_resp.has_scope("twofactor") {
            let code = match totp_code.clone() {
                Some(code) => code,
                None => match Text::new("Enter 6-digit 2FA code:").prompt() {
                    Ok(code) => code.trim().to_string(),
                    Err(_) => return,
                },
            };
            let uid = auth_resp.uid.clone().unwrap_or_default();
            let token = auth_resp.access_token.clone().unwrap_or_default();
            match client.submit_2fa(&uid, &token, &code).await {
                Ok(upgraded) => {
                    if !upgraded.scopes.is_empty() {
                        auth_resp.scopes = upgraded.scopes;
                    }
                }
                Err(e) => {
                    report_auth_error(&self.config_dir, &username, &e);
                    let _ = Text::new("Press Enter to continue...").prompt();
                    return;
                }
            }
        }

        let uid = auth_resp.uid.clone().unwrap_or_default();
        let access_token = auth_resp.access_token.clone().unwrap_or_default();
        let refresh_token = auth_resp.refresh_token.clone().unwrap_or_default();

        if uid.is_empty() || access_token.is_empty() {
            println!("{}", "Proton returned no session tokens; aborting.".red());
            let _ = Text::new("Press Enter to continue...").prompt();
            return;
        }

        println!("{}", "Detecting subscription tier and logical servers...".cyan());
        let tier = match client.get_user_tier(&uid, &access_token).await {
            Ok(t) => t,
            Err(e) => {
                println!("{}", format!("Could not read the account tier: {}", e).red());
                println!(
                    "{}",
                    "If this persists the session is missing the 'vpn' scope — import a .conf instead.".yellow()
                );
                0
            }
        };
        let best_server = match client.get_best_logical_server(&uid, &access_token, &country, tier, None).await {
            Ok(s) => s,
            Err(e) => {
                println!("{}", format!("Server lookup failed: {}", e).red());
                let _ = Text::new("Press Enter to continue...").prompt();
                return;
            }
        };
        println!(
            "{}",
            format!(
                "Selected {} (IPv6: {})",
                best_server.name,
                if best_server.supports_ipv6() { "yes" } else { "no" }
            )
            .dimmed()
        );

        println!("{}", "Registering userspace WireGuard certificate...".cyan());
        let (priv_key, client_pub_pem) = ProtonApiClient::generate_proton_wireguard_keys();
        let device_name = format!("ProtonSocks-{}", country.to_lowercase());
        let cert_resp = match client.register_wireguard_key(&uid, &access_token, &client_pub_pem, &device_name).await {
            Ok(c) => c,
            Err(e) => {
                println!("{}", format!("Key registration failed: {}", e).red());
                let _ = Text::new("Press Enter to continue...").prompt();
                return;
            }
        };

        let server_physical = best_server.servers
            .and_then(|mut srvs| srvs.drain(..).find(|s| s.public_key.as_ref().map(|k| !k.is_empty()).unwrap_or(false)))
            .ok_or_else(|| "No valid physical server with public key found".to_string());
        let server_physical = match server_physical {
            Ok(p) => p,
            Err(e) => {
                println!("{}", format!("Physical server lookup failed: {}", e).red());
                let _ = Text::new("Press Enter to continue...").prompt();
                return;
            }
        };

        let server_endpoint = format!("{}:51820", server_physical.entry_ip);
        let server_pub_key = server_physical.public_key.unwrap_or_default();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        // The certificate is what authorises this key on the VPN servers; the
        // daemon re-issues it before it expires so the tunnel never drops.
        let cert_refresh_at = cert_resp
            .refresh_time
            .or(cert_resp.expiration_time)
            .and_then(|t| u64::try_from(t).ok());

        let id = AccountConfig::next_id(accounts, &country);
        let new_account = AccountConfig {
            id: id.clone(),
            label: format!("Proton-{}-Tier{}", country, tier),
            username,
            country,
            tier,
            port: next_port,
            tokens: AuthTokens {
                access_token,
                refresh_token,
                uid,
            },
            wireguard: WireguardConfig {
                private_key: priv_key,
                // Public key (PEM). Kept so the daemon can re-issue the
                // certificate later without a new login.
                public_key: client_pub_pem,
                client_ip: cert_resp.ip.unwrap_or_else(|| "10.2.0.2/32".to_string()),
                dns: cert_resp.dns.unwrap_or_else(|| "10.2.0.1".to_string()),
                server_name: best_server.name,
                server_public_key: server_pub_key,
                server_endpoint,
            },
            created_at: now,
            expires_at: auth_resp
                .expires_in
                .and_then(|s| u64::try_from(s).ok())
                .map(|s| now + s),
            cert_refresh_at,
        };

        match new_account.save(&self.config_dir) {
            Ok(_) => {
                println!("{}", format!("Account {} registered successfully on Port {}!", id, next_port).green().bold());
                restart_daemon_if_running();
            }
            Err(e) => println!("{}", format!("Failed to save account: {}", e).red()),
        }

        let _ = Text::new("Press Enter to continue...").prompt();
    }

    async fn flow_rotate_server(&self, accounts: &[AccountConfig]) {
        if accounts.is_empty() {
            println!("{}", "No accounts available to rotate.".yellow());
            let _ = Text::new("Press Enter to continue...").prompt();
            return;
        }

        let items: Vec<String> = accounts
            .iter()
            .map(|a| format!("{} - {} ({})", a.id, a.country, a.wireguard.server_name))
            .collect();
        let selected = match Select::new("Select account to rotate:", items).prompt() {
            Ok(s) => s,
            Err(_) => return,
        };

        let id = selected.split_whitespace().next().unwrap_or_default();
        let Some(mut acc) = accounts.iter().find(|a| a.id == id).cloned() else {
            return;
        };

        if acc.tokens.refresh_token.is_empty() {
            println!("{}", "This account was imported from a .conf file and has no Proton API session to rotate.".yellow());
            let _ = Text::new("Press Enter to continue...").prompt();
            return;
        }

        println!("{}", format!("Rotating server for {} ({})...", acc.id, acc.country).cyan());
        let client = ProtonApiClient::new(&self.config_dir).await;
        let now = unix_now();

        let needs_refresh = acc
            .expires_at
            .map(|exp| exp <= now + 1800)
            .unwrap_or(true);
        if needs_refresh {
            match client
                .refresh_session(&acc.tokens.uid, &acc.tokens.refresh_token)
                .await
            {
                Ok(session) => {
                    if let Some(t) = session.access_token {
                        acc.tokens.access_token = t;
                    }
                    if let Some(t) = session.refresh_token {
                        acc.tokens.refresh_token = t;
                    }
                    acc.expires_at = session
                        .expires_in
                        .and_then(|s| u64::try_from(s).ok())
                        .map(|s| now + s);
                    // Persist single-use rotated refresh token immediately before server lookup.
                    let _ = acc.save(&self.config_dir);
                }
                Err(e) => {
                    println!("{}", format!("Session refresh failed: {}", e).red());
                    let _ = Text::new("Press Enter to continue...").prompt();
                    return;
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
                println!("{}", format!("Server lookup failed: {}", e).red());
                let _ = Text::new("Press Enter to continue...").prompt();
                return;
            }
        };

        let ipv6_flag = best.supports_ipv6();
        let Some(phys) = best
            .servers
            .and_then(|mut srvs| {
                srvs.drain(..)
                    .find(|s| s.public_key.as_ref().is_some_and(|k| !k.is_empty()))
            })
        else {
            println!("{}", "No valid physical server found.".red());
            let _ = Text::new("Press Enter to continue...").prompt();
            return;
        };

        let old_name = acc.wireguard.server_name.clone();
        acc.wireguard.server_name = best.name;
        acc.wireguard.server_endpoint = format!("{}:51820", phys.entry_ip);
        acc.wireguard.server_public_key = phys.public_key.unwrap_or_default();

        match acc.save(&self.config_dir) {
            Ok(_) => {
                println!(
                    "{}",
                    format!(
                        "Rotated {}: {} -> {} (IPv6: {})",
                        acc.id,
                        old_name,
                        acc.wireguard.server_name,
                        if ipv6_flag { "yes" } else { "no" }
                    )
                    .green()
                    .bold()
                );
                restart_daemon_if_running();
            }
            Err(e) => println!("{}", format!("Failed to save rotated account: {}", e).red()),
        }
        let _ = Text::new("Press Enter to continue...").prompt();
    }

    async fn flow_remove_account(&self, accounts: &[AccountConfig]) {
        if accounts.is_empty() {
            println!("{}", "No accounts available to remove.".yellow());
            let _ = Text::new("Press Enter to continue...").prompt();
            return;
        }

        let items: Vec<String> = accounts.iter().map(|a| format!("{} - {} (Port {})", a.id, a.country, a.port)).collect();
        let selected = match Select::new("Select account to remove:", items).prompt() {
            Ok(s) => s,
            Err(_) => return,
        };

        let id = selected.split_whitespace().next().unwrap_or_default();
        if let Some(target) = accounts.iter().find(|a| a.id == id) {
            let confirm = Confirm::new(&format!("Are you sure you want to delete {}?", id))
                .with_default(false)
                .prompt();
            if confirm.unwrap_or(false) {
                let _ = target.delete(&self.config_dir);
                println!("{}", format!("Account {} deleted.", id).green());
                restart_daemon_if_running();
            }
        }
        let _ = Text::new("Press Enter to continue...").prompt();
    }

    async fn flow_benchmark(&self, settings: &DaemonSettings, accounts: &[AccountConfig]) {
        if accounts.is_empty() {
            println!("{}", "No accounts configured to test.".yellow());
            let _ = Text::new("Press Enter to continue...").prompt();
            return;
        }

        let test_speed = Confirm::new("Include throughput speed test (10MB payload)?")
            .with_default(true)
            .prompt()
            .unwrap_or(false);

        println!("{}", "Running live benchmarks across all active accounts...".cyan());
        let results = BenchmarkRunner::run_all(
            accounts,
            settings.local_proxy_host(),
            settings.socks_auth(),
            test_speed,
        )
        .await;

        MenuViews::render_benchmarks(&results);
        let _ = Text::new("Press Enter to continue...").prompt();
    }

    async fn flow_set_auto_best(&self, settings: &mut DaemonSettings) {
        let modes = vec!["Lowest Ping (ms)", "Highest Speed (Mbps)"];
        let choice = match Select::new("Select optimization metric for Port 25000:", modes).prompt() {
            Ok(c) => c,
            Err(_) => return,
        };

        settings.auto_best_metric = if choice.starts_with("Highest") {
            "speed".to_string()
        } else {
            "ping".to_string()
        };

        let _ = settings.save(&self.config_dir);
        println!("{}", format!("Auto-Best metric set to: {}", settings.auto_best_metric).green());
        let _ = Text::new("Press Enter to continue...").prompt();
    }

    async fn flow_settings(&self, settings: &mut DaemonSettings) {
        let options = vec![
            "Change Base Port",
            "Toggle Bind Address",
            "Set / Change SOCKS5 Credentials",
            "IP Version Preference (Happy Eyeballs / IPv6 / IPv4)",
            "Set Auto-Best Metric (Ping vs Speed)",
            "Set Optimization Interval (Hours)",
            "Back",
        ];

        let sel = match Select::new("Settings:", options).prompt() {
            Ok(s) if s != "Back" => s,
            _ => return,
        };

        if sel.starts_with("Change Base Port") {
            if let Ok(port) = CustomType::<u16>::new("Enter new Base Port:").with_default(settings.base_port).prompt() {
                settings.base_port = port;
            }
        } else if sel.starts_with("Toggle Bind Address") {
            let addrs = vec!["127.0.0.1 (Localhost only, safe)", "0.0.0.0 (Open to network, STRICT AUTH ENFORCED)"];
            if let Ok(choice) = Select::new("Select listening interface:", addrs).prompt() {
                if choice.starts_with("0.0.0.0") {
                    settings.bind_address = "0.0.0.0".to_string();
                    settings.auth_required = true;
                    println!("{}", "WARNING: When listening on 0.0.0.0, SOCKS5 authentication is MANDATORY.".yellow().bold());
                    if settings.auth_username.is_empty() {
                        settings.auth_username = Text::new("Create SOCKS5 Username:").prompt().unwrap_or_default();
                    }
                    if settings.auth_password.is_empty() {
                        settings.auth_password = Text::new("Create SOCKS5 Password:").prompt().unwrap_or_default();
                    }
                } else {
                    settings.bind_address = "127.0.0.1".to_string();
                }
            }
        } else if sel.starts_with("Set / Change SOCKS5 Credentials") {
            settings.auth_required = true;
            settings.auth_username = Text::new("SOCKS5 Username:").prompt().unwrap_or_default();
            settings.auth_password = Text::new("SOCKS5 Password:").prompt().unwrap_or_default();
        } else if sel.starts_with("IP Version Preference") {
            let modes = vec![
                "Happy Eyeballs (Prefer IPv6, auto-fallback to IPv4 after 250ms)",
                "IPv6 First (Query AAAA first, fall back to A)",
                "IPv4 First (Query A first, fall back to AAAA)",
            ];
            let prompt = format!("Select IP preference (current: {}):", settings.ip_preference);
            if let Ok(choice) = Select::new(&prompt, modes).prompt() {
                settings.ip_preference = if choice.starts_with("Happy Eyeballs") {
                    "happy_eyeballs".to_string()
                } else if choice.starts_with("IPv6") {
                    "ipv6".to_string()
                } else {
                    "ipv4".to_string()
                };
            }
        } else if sel.starts_with("Set Auto-Best Metric") {
            self.flow_set_auto_best(settings).await;
            return;
        } else if sel.starts_with("Set Optimization Interval") {
            if let Ok(hours) = CustomType::<u64>::new("Benchmark interval (hours):").with_default(settings.benchmark_interval_hours).prompt() {
                settings.benchmark_interval_hours = hours;
            }
        }

        let _ = settings.save(&self.config_dir);
        println!("{}", "Settings saved successfully!".green());
        restart_daemon_if_running();
        let _ = Text::new("Press Enter to continue...").prompt();
    }

    pub async fn flow_update(&self) {
        let current_ver = format!("v{}", env!("CARGO_PKG_VERSION"));
        println!("{}", "Checking GitHub for the latest release...".cyan());

        let asset_name = if cfg!(target_arch = "x86_64") {
            "ProtonSocks-linux-amd64"
        } else if cfg!(target_arch = "aarch64") {
            "ProtonSocks-linux-arm64"
        } else {
            ""
        };

        let latest = fetch_latest_release().await;
        println!("  Current version : {}", current_ver.yellow());
        let (target_label, up_to_date) = match &latest {
            Some(rel) => {
                let date = rel.published_at.get(..10).unwrap_or(&rel.published_at);
                println!("  Latest release  : {} ({})", rel.tag_name.green().bold(), date.dimmed());
                if !rel.name.is_empty() && rel.name != rel.tag_name {
                    println!("  Release notes   : {}", rel.name.dimmed());
                }
                let same = rel.tag_name.trim_start_matches('v') == env!("CARGO_PKG_VERSION");
                if same {
                    println!("{}", format!("\nYou are already on the latest version ({}).", current_ver).green());
                } else {
                    println!(
                        "{}",
                        format!("\nUpdate available: {} -> {}", current_ver, rel.tag_name)
                            .green()
                            .bold()
                    );
                }
                (rel.tag_name.clone(), same)
            }
            None => {
                println!("  Latest release  : {}", "unable to query GitHub API (will try latest download URL)".yellow());
                ("latest".to_string(), false)
            }
        };

        if !asset_name.is_empty() {
            let prompt = if up_to_date {
                format!("Reinstall {} anyway?", target_label)
            } else {
                format!("Download and install {} ({})?", target_label, asset_name)
            };
            let confirm = Confirm::new(&prompt)
                .with_default(!up_to_date)
                .prompt();

            if !confirm.unwrap_or(false) {
                println!("{}", "Update cancelled.".dimmed());
                let _ = Text::new("Press Enter to continue...").prompt();
                return;
            }

            println!("{}", format!("Downloading {}...", asset_name).cyan());
            let download_url = format!(
                "https://github.com/VindEi/ProtonSocks/releases/latest/download/{}",
                asset_name
            );
            let tmp_bin = "/usr/local/bin/ProtonSocks.tmp";
            let status = std::process::Command::new("curl")
                .args(["-sLf", &download_url, "-o", tmp_bin])
                .status();

            match status {
                Ok(s) if s.success() => {
                    let _ = std::process::Command::new("chmod").args(["755", tmp_bin]).status();
                    if let Err(e) = std::fs::rename(tmp_bin, "/usr/local/bin/ProtonSocks") {
                        let _ = std::fs::remove_file(tmp_bin);
                        println!("{}", format!("Failed to install binary: {}", e).red());
                        let _ = Text::new("Press Enter to continue...").prompt();
                        return;
                    }
                    let _ = std::process::Command::new("ln").args(["-sf", "/usr/local/bin/ProtonSocks", "/usr/local/bin/psocks"]).status();
                    let _ = std::process::Command::new("systemctl").args(["restart", "ProtonSocks"]).status();
                    println!(
                        "{}",
                        format!("ProtonSocks updated to {} and service restarted!", target_label)
                            .green()
                            .bold()
                    );
                    let _ = Text::new("Press Enter to continue...").prompt();
                    return;
                }
                _ => {
                    println!("{}", "Could not download pre-built release binary from GitHub.".yellow());
                }
            }
        }

        let candidate_dirs = [
            std::env::current_dir().unwrap_or_default(),
            PathBuf::from("/opt/ProtonSocks"),
        ];

        let mut repo_dir: Option<PathBuf> = None;
        for dir in &candidate_dirs {
            if dir.join(".git").exists() {
                repo_dir = Some(dir.clone());
                break;
            }
        }

        let repo_dir = match repo_dir {
            Some(d) => d,
            None => {
                println!("{}", "No local git repository found for source build.".red());
                let _ = Text::new("Press Enter to continue...").prompt();
                return;
            }
        };

        let fetch_res = std::process::Command::new("git")
            .arg("fetch")
            .current_dir(&repo_dir)
            .output();

        match fetch_res {
            Ok(output) if output.status.success() => {
                let local_head = std::process::Command::new("git")
                    .args(["rev-parse", "HEAD"])
                    .current_dir(&repo_dir)
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_default();

                let remote_head = std::process::Command::new("git")
                    .args(["rev-parse", "@{u}"])
                    .current_dir(&repo_dir)
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_default();

                if !local_head.is_empty() && local_head == remote_head {
                    println!("{}", "You are already on the latest git commit!".green());
                    let _ = Text::new("Press Enter to continue...").prompt();
                    return;
                }

                println!("{}", "A new git commit is available.".yellow().bold());
                let confirm = Confirm::new("Do you want to git pull and compile from source?")
                    .with_default(true)
                    .prompt();

                if !confirm.unwrap_or(false) {
                    return;
                }

                println!("{}", "Pulling latest code...".cyan());
                let pull_status = std::process::Command::new("git")
                    .arg("pull")
                    .current_dir(&repo_dir)
                    .status();

                if pull_status.is_err() || !pull_status.unwrap().success() {
                    println!("{}", "Failed to pull updates from git.".red());
                    let _ = Text::new("Press Enter to continue...").prompt();
                    return;
                }

                println!("{}", "Compiling release binary with cargo...".cyan());
                let build_status = std::process::Command::new("cargo")
                    .args(["build", "--release"])
                    .current_dir(&repo_dir)
                    .status();

                if build_status.is_err() || !build_status.unwrap().success() {
                    println!("{}", "Compilation failed. Ensure Rust and build dependencies are installed.".red());
                    let _ = Text::new("Press Enter to continue...").prompt();
                    return;
                }

                let src_bin = repo_dir.join("target/release/ProtonSocks");

                if src_bin.exists() {
                    let tmp_bin = "/usr/local/bin/ProtonSocks.tmp";
                    if let Err(e) = std::fs::copy(&src_bin, tmp_bin) {
                        println!("{}", format!("Failed to stage binary: {}", e).red());
                        let _ = Text::new("Press Enter to continue...").prompt();
                        return;
                    }
                    let _ = std::process::Command::new("chmod")
                        .args(["755", tmp_bin])
                        .status();
                    if let Err(e) = std::fs::rename(tmp_bin, "/usr/local/bin/ProtonSocks") {
                        let _ = std::fs::remove_file(tmp_bin);
                        println!("{}", format!("Failed to install binary: {}", e).red());
                        let _ = Text::new("Press Enter to continue...").prompt();
                        return;
                    }
                    let _ = std::process::Command::new("ln")
                        .args(["-sf", "/usr/local/bin/ProtonSocks", "/usr/local/bin/psocks"])
                        .status();

                    let _ = std::process::Command::new("systemctl")
                        .args(["restart", "ProtonSocks"])
                        .status();

                    println!("{}", "Update applied successfully! Service restarted.".green().bold());
                } else {
                    println!("{}", "Could not find compiled binary.".red());
                }
            }
            _ => {
                println!("{}", "Failed to fetch updates from git repository.".red());
            }
        }

        let _ = Text::new("Press Enter to continue...").prompt();
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct AuthLock {
    account: String,
    until: u64,
}

#[derive(serde::Deserialize)]
struct GitHubRelease {
    tag_name: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    published_at: String,
}

async fn fetch_latest_release() -> Option<GitHubRelease> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .user_agent(format!("ProtonSocks/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .ok()?;
    client
        .get("https://api.github.com/repos/VindEi/ProtonSocks/releases/latest")
        .send()
        .await
        .ok()?
        .json::<GitHubRelease>()
        .await
        .ok()
}

fn is_daemon_running() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("systemctl")
            .args(["is-active", "--quiet", "ProtonSocks"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn restart_daemon_if_running() {
    #[cfg(target_os = "linux")]
    {
        if is_daemon_running() {
            let ok = std::process::Command::new("systemctl")
                .args(["restart", "ProtonSocks"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                println!("{}", "Daemon reloaded with updated configuration.".dimmed());
            }
        }
    }
}

fn auth_lock_path(config_dir: &Path) -> PathBuf {
    config_dir.join(AUTH_LOCK_FILE)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Returns how long the local cooldown for this account still has to run.
fn read_auth_lock(config_dir: &Path, username: &str) -> Option<Duration> {
    let raw = fs::read_to_string(auth_lock_path(config_dir)).ok()?;
    let lock: AuthLock = serde_json::from_str(&raw).ok()?;
    if !lock.account.eq_ignore_ascii_case(username) {
        return None;
    }
    let now = unix_now();
    if lock.until > now {
        Some(Duration::from_secs(lock.until - now))
    } else {
        None
    }
}

fn write_auth_lock(config_dir: &Path, username: &str) {
    let lock = AuthLock {
        account: username.to_string(),
        until: unix_now() + AUTH_LOCK_HOURS * 3600,
    };
    let _ = fs::create_dir_all(config_dir);
    if let Ok(json) = serde_json::to_string_pretty(&lock) {
        let _ = fs::write(auth_lock_path(config_dir), json);
    }
}

fn report_auth_error(config_dir: &Path, username: &str, err: &AuthError) {
    println!("{}", format!("Login failed: {}", err).red());
    if err.kind == AuthErrorKind::StaleClient {
        clear_cached_version(config_dir);
    }
    if err.is_account_limited() {
        write_auth_lock(config_dir, username);
        println!(
            "{}",
            format!(
                "Recorded a {}-hour cooldown in {} so this client cannot keep hitting the API.",
                AUTH_LOCK_HOURS, AUTH_LOCK_FILE
            )
            .yellow()
        );
    }
}
