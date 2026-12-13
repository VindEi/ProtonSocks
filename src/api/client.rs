use crate::api::srp::SrpProofs;
use crate::config::WireguardConfig;
use base64::Engine as _;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, CONTENT_TYPE};
use serde::Deserialize;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

const PROTON_API_BASE: &str = "https://vpn-api.proton.me";

/// Proton rejects outdated clients and treats an unknown version string as a
/// suspicious fingerprint, so the version is resolved at startup the same way
/// the official GTK client advertises it.
const VERSIONS_URL: &str =
    "https://raw.githubusercontent.com/ProtonVPN/python-proton-vpn-api-core/master/versions.yml";

/// Used only when neither the local cache nor the network is reachable.
const FALLBACK_VERSION: &str = "6.3.0";
const APP_VERSION_TTL: u64 = 24 * 3600;
const APP_VERSION_FILE: &str = "appversion.json";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Deserialize, serde::Serialize)]
struct CachedVersion {
    ts: u64,
    // Field name distinct from legacy `version` so old 4.x gtk cache files auto-invalidate.
    core_version: String,
}

fn app_version_path(config_dir: &Path) -> PathBuf {
    config_dir.join(APP_VERSION_FILE)
}

pub fn clear_cached_version(config_dir: &Path) {
    let _ = std::fs::remove_file(app_version_path(config_dir));
}

fn read_cached_version(config_dir: &Path) -> Option<CachedVersion> {
    let raw = std::fs::read_to_string(app_version_path(config_dir)).ok()?;
    let cached: CachedVersion = serde_json::from_str(&raw).ok()?;
    if cached.core_version.trim().is_empty() {
        None
    } else {
        Some(cached)
    }
}

fn write_cached_version(config_dir: &Path, version: &str) {
    let _ = std::fs::create_dir_all(config_dir);
    let payload = serde_json::json!({ "ts": now_secs(), "core_version": version });
    let _ = std::fs::write(app_version_path(config_dir), payload.to_string());
}

/// Pulls the newest version number out of ProtonVPN's `versions.yml`
/// (the file lists releases newest first).
pub fn parse_app_version(body: &str) -> Option<String> {
    body.lines()
        .find_map(|line| line.trim().strip_prefix("version:").map(str::trim))
        .map(str::to_string)
        .filter(|v| v.chars().next().is_some_and(|c| c.is_ascii_digit()))
}

/// Resolve the Proton client version: fresh cache -> upstream -> stale cache ->
/// compiled-in fallback.
pub async fn resolve_proton_version(config_dir: &Path) -> String {
    let cached = read_cached_version(config_dir);
    if let Some(c) = &cached {
        if now_secs().saturating_sub(c.ts) < APP_VERSION_TTL {
            return c.core_version.clone();
        }
    }

    let fetched = async {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .ok()?;
        let body = http.get(VERSIONS_URL).send().await.ok()?.text().await.ok()?;
        parse_app_version(&body)
    }
    .await;

    if let Some(version) = fetched {
        write_cached_version(config_dir, &version);
        return version;
    }

    cached
        .map(|c| c.core_version)
        .unwrap_or_else(|| FALLBACK_VERSION.to_string())
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a Proton authentication call failed. Callers must distinguish these:
/// retrying an `AccountLimited` account is exactly what keeps it locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthErrorKind {
    /// 2028: Proton temporarily limited the account itself.
    AccountLimited,
    /// 9001: CAPTCHA / human verification required (NOT two-factor auth).
    HumanVerification,
    /// 10013: legacy two-password account.
    LegacyTwoPassword,
    /// 5003: client version rejected.
    StaleClient,
    /// 8001 / 8002: wrong password or a wrong SRP proof.
    InvalidCredentials,
    /// The SRP server proof did not match: wrong parameters or tampering.
    ServerProofMismatch,
    /// Anything else, including transport/parse failures.
    Protocol,
}

#[derive(Debug)]
pub struct AuthError {
    pub kind: AuthErrorKind,
    pub code: i32,
    pub message: String,
}

impl AuthError {
    pub fn new(kind: AuthErrorKind, code: i32, message: impl Into<String>) -> Self {
        Self {
            kind,
            code,
            message: message.into(),
        }
    }

    pub fn is_account_limited(&self) -> bool {
        self.kind == AuthErrorKind::AccountLimited
    }

    fn from_code(code: i32, error: Option<String>) -> Self {
        let kind = match code {
            2028 => AuthErrorKind::AccountLimited,
            9001 => AuthErrorKind::HumanVerification,
            10013 => AuthErrorKind::LegacyTwoPassword,
            5003 => AuthErrorKind::StaleClient,
            8001 | 8002 => AuthErrorKind::InvalidCredentials,
            _ => AuthErrorKind::Protocol,
        };
        Self::new(kind, code, error.unwrap_or_else(|| "no message".to_string()))
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hint = match self.kind {
            AuthErrorKind::AccountLimited => {
                "Proton has temporarily limited this account.\n  \
                 Do NOT retry: every additional attempt can extend the restriction.\n  \
                 Wait it out, or appeal at https://proton.me/support/appeal-abuse\n  \
                 In the meantime use menu [2] -> 'WireGuard .conf file', which needs no login."
            }
            AuthErrorKind::HumanVerification => {
                "Proton wants a CAPTCHA for this login (code 9001 is human verification, not 2FA).\n  \
                 It does not trust this network/IP. Try signing in once in a browser on this\n  \
                 machine, use a residential IP, or import a WireGuard .conf instead."
            }
            AuthErrorKind::LegacyTwoPassword => {
                "This is a legacy two-password account.\n  \
                 Switch it to single-password mode at account.proton.me, or import a .conf."
            }
            AuthErrorKind::StaleClient => {
                "Proton rejected this client version as too old.\n  \
                 The version is fetched at startup; check your network and retry."
            }
            AuthErrorKind::InvalidCredentials => {
                "Proton rejected the SRP proof: wrong password, or the SRP parameters did not match.\n  \
                 If the password is definitely correct, do not keep retrying — import a .conf instead."
            }
            AuthErrorKind::ServerProofMismatch => {
                "The SRP server proof did not match, so the exchange was aborted.\n  \
                 This means a wrong modulus or a tampered response — never retry blindly."
            }
            AuthErrorKind::Protocol => "Proton returned an unexpected response.",
        };

        if self.code == 0 {
            write!(f, "{}", self.message)?;
        } else {
            write!(f, "Proton API error (Code {}): {}", self.code, self.message)?;
        }
        write!(f, "\n  {}", hint)
    }
}

impl std::error::Error for AuthError {}

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct TwoFactorInfo {
    #[serde(rename = "Enabled", default)]
    pub enabled: u8,
    #[serde(rename = "TOTP", default)]
    pub totp: u8,
}

#[derive(Debug, Deserialize)]
pub struct AuthInfoResponse {
    #[serde(rename = "Code")]
    pub code: i32,
    #[serde(rename = "Error", default)]
    pub error: Option<String>,
    #[serde(rename = "Modulus", default)]
    pub modulus: Option<String>,
    #[serde(rename = "ServerEphemeral", default)]
    pub server_ephemeral: Option<String>,
    #[serde(rename = "Salt", default)]
    pub salt: Option<String>,
    #[serde(rename = "SRPSession", default)]
    pub srp_session: Option<String>,
    #[serde(rename = "Version", default)]
    pub version: Option<u8>,
    /// Present on recent API versions; tells us up front whether a TOTP code
    /// must be sent with the very first `/auth` request.
    #[serde(rename = "2FA", default)]
    pub two_factor: Option<TwoFactorInfo>,
}

#[derive(Debug, Deserialize)]
pub struct AuthResponse {
    #[serde(rename = "Code")]
    pub code: i32,
    #[serde(rename = "Error", default)]
    pub error: Option<String>,
    #[serde(rename = "UID", default)]
    pub uid: Option<String>,
    #[serde(rename = "AccessToken", default)]
    pub access_token: Option<String>,
    #[serde(rename = "RefreshToken", default)]
    pub refresh_token: Option<String>,
    #[serde(rename = "Scopes", default)]
    pub scopes: Vec<String>,
    #[serde(rename = "ServerProof", default)]
    pub server_proof: Option<String>,
    /// Lifetime of `AccessToken`, in seconds (Proton sends ~7200).
    #[serde(rename = "ExpiresIn", default)]
    pub expires_in: Option<i64>,
}

impl AuthResponse {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}

#[derive(Debug, Deserialize)]
pub struct VpnUserResponse {
    #[serde(rename = "Code", default)]
    pub code: Option<i32>,
    #[serde(rename = "VPN", default)]
    pub vpn: Option<VpnUserInfo>,
}

#[derive(Debug, Deserialize)]
pub struct VpnUserInfo {
    #[serde(rename = "MaxTier", default)]
    pub max_tier: Option<u8>,
    #[serde(rename = "Status", default)]
    pub status: Option<i32>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct LogicalServer {
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "EntryCountry", default)]
    pub entry_country: Option<String>,
    #[serde(rename = "ExitCountry")]
    pub exit_country: String,
    #[serde(rename = "Tier", default)]
    pub tier: Option<u8>,
    #[serde(rename = "Features", default)]
    pub features: Option<u32>,
    #[serde(rename = "Score", default)]
    pub score: Option<f64>,
    #[serde(rename = "Load", default)]
    pub load: Option<f64>,
    #[serde(rename = "Status", default)]
    pub status: Option<i32>,
    #[serde(rename = "Servers", default)]
    pub servers: Option<Vec<PhysicalServer>>,
}

impl LogicalServer {
    /// Proton ServerFeatureEnum::IPV6 = 1 << 4 (16).
    pub fn supports_ipv6(&self) -> bool {
        (self.features.unwrap_or(0) & 16) != 0
    }

    pub fn first_entry_ip(&self) -> Option<&str> {
        self.servers
            .as_ref()?
            .iter()
            .find(|s| s.public_key.as_ref().is_some_and(|k| !k.is_empty()))
            .map(|s| s.entry_ip.as_str())
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct PhysicalServer {
    #[serde(rename = "EntryIP")]
    pub entry_ip: String,
    #[serde(rename = "ExitIP", default)]
    pub exit_ip: Option<String>,
    #[serde(rename = "PublicKey", alias = "X25519PublicKey", default)]
    pub public_key: Option<String>,
    #[serde(rename = "Status", default)]
    pub status: Option<i32>,
}

#[derive(Debug, Deserialize)]
pub struct CertificateResponse {
    #[serde(rename = "Code", default)]
    pub code: Option<i32>,
    #[serde(rename = "Certificate", default)]
    pub certificate: Option<String>,
    #[serde(rename = "IP", default)]
    pub ip: Option<String>,
    #[serde(rename = "DNS", default)]
    pub dns: Option<String>,
    /// Unix timestamps, in seconds.
    #[serde(rename = "ExpirationTime", default)]
    pub expiration_time: Option<i64>,
    #[serde(rename = "RefreshTime", default)]
    pub refresh_time: Option<i64>,
}

pub struct ProtonApiClient {
    http: reqwest::Client,
    /// `linux-vpn@x.y.z` form, sent as `x-pm-appversion`.
    pub app_version: String,
}

impl ProtonApiClient {
    /// Builds a client with a current Proton VPN app version.
    pub async fn new(config_dir: &Path) -> Self {
        let version = resolve_proton_version(config_dir).await;
        Self::with_version(&version)
    }

    /// Builds a client pinned to a specific version (tests / offline use).
    pub fn with_version(version: &str) -> Self {
        let app_version = format!("linux-vpn-gui@{}", version);
        let user_agent = format!("ProtonVPN/{} (Linux; Ubuntu)", version);

        let mut headers = HeaderMap::new();
        if let Ok(v) = HeaderValue::try_from(app_version.as_str()) {
            headers.insert("x-pm-appversion", v);
        }
        if let Ok(v) = HeaderValue::try_from(user_agent.as_str()) {
            headers.insert(reqwest::header::USER_AGENT, v);
        }
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        let http = reqwest::Client::builder()
            .default_headers(headers)
            .build()
            .unwrap_or_default();

        Self {
            http,
            app_version,
        }
    }

    // -- authentication -----------------------------------------------------

    /// `/auth/info`: SRP parameters plus the account's 2FA capabilities.
    pub async fn fetch_auth_info(&self, username: &str) -> Result<AuthInfoResponse, AuthError> {
        let url = format!("{}/auth/info", PROTON_API_BASE);
        let payload = serde_json::json!({ "Username": username });

        let resp = self
            .http
            .post(&url)
            .json(&payload)
            .send()
            .await
            .map_err(|e| {
                AuthError::new(
                    AuthErrorKind::Protocol,
                    0,
                    format!("could not reach Proton /auth/info: {}", e),
                )
            })?;

        let status = resp.status();
        let body = resp.text().await.map_err(|e| {
            AuthError::new(
                AuthErrorKind::Protocol,
                0,
                format!("could not read /auth/info body: {}", e),
            )
        })?;

        let info: AuthInfoResponse = serde_json::from_str(&body).map_err(|e| {
            AuthError::new(
                AuthErrorKind::Protocol,
                0,
                format!(
                    "/auth/info returned HTTP {} but no usable JSON: {}",
                    status, e
                ),
            )
        })?;

        if info.code != 1000 {
            return Err(AuthError::from_code(info.code, info.error.clone()));
        }

        Ok(info)
    }

    /// `/auth`: submit the SRP proofs (and the TOTP code when the account has
    /// TOTP 2FA enabled).
    pub async fn authenticate(
        &self,
        username: &str,
        proofs: &SrpProofs,
        srp_session: &str,
        two_factor_code: Option<&str>,
    ) -> Result<AuthResponse, AuthError> {
        let url = format!("{}/auth", PROTON_API_BASE);
        let mut payload = serde_json::json!({
            "Username": username,
            "ClientEphemeral": proofs.client_ephemeral_b64,
            "ClientProof": proofs.client_proof_b64,
            "SRPSession": srp_session,
        });
        if let Some(code) = two_factor_code {
            payload["TwoFactorCode"] = serde_json::Value::String(code.to_string());
        }

        let resp = self
            .http
            .post(&url)
            .json(&payload)
            .send()
            .await
            .map_err(|e| {
                AuthError::new(
                    AuthErrorKind::Protocol,
                    0,
                    format!("could not submit /auth: {}", e),
                )
            })?;

        let status = resp.status();
        let body = resp.text().await.map_err(|e| {
            AuthError::new(
                AuthErrorKind::Protocol,
                0,
                format!("could not read /auth body: {}", e),
            )
        })?;

        let auth_resp: AuthResponse = serde_json::from_str(&body).map_err(|e| {
            AuthError::new(
                AuthErrorKind::Protocol,
                0,
                format!("/auth returned HTTP {} but no usable JSON: {}", status, e),
            )
        })?;

        if auth_resp.code != 1000 {
            return Err(AuthError::from_code(auth_resp.code, auth_resp.error.clone()));
        }

        verify_server_proof(&auth_resp, proofs)?;
        Ok(auth_resp)
    }

    /// `/auth/2fa`: upgrade a limited-scope session with a TOTP code.
    pub async fn submit_2fa(
        &self,
        uid: &str,
        access_token: &str,
        totp_code: &str,
    ) -> Result<AuthResponse, AuthError> {
        let url = format!("{}/auth/2fa", PROTON_API_BASE);
        let payload = serde_json::json!({ "TwoFactorCode": totp_code });

        let resp = self
            .http
            .post(&url)
            .header("x-pm-uid", uid)
            .bearer_auth(access_token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| {
                AuthError::new(
                    AuthErrorKind::Protocol,
                    0,
                    format!("could not submit /auth/2fa: {}", e),
                )
            })?;

        let status = resp.status();
        let body = resp.text().await.map_err(|e| {
            AuthError::new(
                AuthErrorKind::Protocol,
                0,
                format!("could not read /auth/2fa body: {}", e),
            )
        })?;

        let auth_resp: AuthResponse = serde_json::from_str(&body).map_err(|e| {
            AuthError::new(
                AuthErrorKind::Protocol,
                0,
                format!(
                    "/auth/2fa returned HTTP {} but no usable JSON: {}",
                    status, e
                ),
            )
        })?;

        if auth_resp.code != 1000 {
            let mut err = AuthError::from_code(auth_resp.code, auth_resp.error.clone());
            // On this endpoint 8002 specifically means a bad TOTP code.
            if auth_resp.code == 8002 {
                err = AuthError::new(
                    AuthErrorKind::InvalidCredentials,
                    8002,
                    "incorrect or expired 2FA code",
                );
            }
            return Err(err);
        }

        Ok(auth_resp)
    }

    /// `/auth/refresh`: rotates the access/refresh token pair using the stored
    /// refresh token as the bearer credential. No password, no SRP, no login.
    pub async fn refresh_session(
        &self,
        uid: &str,
        refresh_token: &str,
    ) -> Result<AuthResponse, AuthError> {
        let url = format!("{}/auth/refresh", PROTON_API_BASE);
        let resp = self
            .http
            .post(&url)
            .header("x-pm-uid", uid)
            .bearer_auth(refresh_token)
            .json(&serde_json::json!({}))
            .send()
            .await
            .map_err(|e| {
                AuthError::new(
                    AuthErrorKind::Protocol,
                    0,
                    format!("could not reach Proton /auth/refresh: {}", e),
                )
            })?;

        let status = resp.status();
        let body = resp.text().await.map_err(|e| {
            AuthError::new(
                AuthErrorKind::Protocol,
                0,
                format!("could not read /auth/refresh body: {}", e),
            )
        })?;

        let auth_resp: AuthResponse = serde_json::from_str(&body).map_err(|e| {
            AuthError::new(
                AuthErrorKind::Protocol,
                0,
                format!(
                    "/auth/refresh returned HTTP {} but no usable JSON: {}",
                    status, e
                ),
            )
        })?;

        if auth_resp.code != 1000 {
            return Err(AuthError::from_code(auth_resp.code, auth_resp.error.clone()));
        }

        Ok(auth_resp)
    }

    // -- VPN data -----------------------------------------------------------

    pub async fn get_user_tier(&self, uid: &str, access_token: &str) -> Result<u8, String> {
        let url = format!("{}/vpn/v2", PROTON_API_BASE);
        let resp = self
            .http
            .get(&url)
            .header("x-pm-uid", uid)
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| format!("Failed to fetch user tier: {}", e))?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| format!("Failed to read user tier response: {}", e))?;

        if !status.is_success() {
            return Err(format!(
                "Proton API /vpn/v2 error (HTTP {}): {}",
                status, body
            ));
        }

        let user_info: VpnUserResponse = serde_json::from_str(&body)
            .map_err(|e| format!("Failed to parse user tier response: {}", e))?;
        Ok(user_info
            .vpn
            .and_then(|v| v.max_tier)
            .unwrap_or(0))
    }

    pub async fn get_best_logical_server(
        &self,
        uid: &str,
        access_token: &str,
        target_country: &str,
        max_tier: u8,
        exclude_endpoint: Option<&str>,
    ) -> Result<LogicalServer, String> {
        let country_upper = target_country.trim().to_uppercase();
        let url = format!("{}/vpn/v1/logicals", PROTON_API_BASE);
        let resp = self
            .http
            .get(&url)
            .header("x-pm-uid", uid)
            .bearer_auth(access_token)
            .query(&[("Country", country_upper.as_str())])
            .send()
            .await
            .map_err(|e| format!("Failed to fetch logical servers: {}", e))?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| format!("Failed to read logical servers response: {}", e))?;

        if !status.is_success() {
            return Err(format!(
                "Proton API server list error (HTTP {}): {}",
                status, body
            ));
        }

        #[derive(Deserialize)]
        struct LogicalsWrapper {
            #[serde(rename = "LogicalServers", default)]
            logical_servers: Vec<LogicalServer>,
        }

        let data: LogicalsWrapper = serde_json::from_str(&body)
            .map_err(|e| format!("Failed to parse logical servers: {}. Response: {}", e, body))?;

        let mut candidates: Vec<LogicalServer> = data
            .logical_servers
            .into_iter()
            .filter(|s| {
                s.exit_country.to_uppercase() == country_upper
                    && s.tier.unwrap_or(0) <= max_tier
                    && s.status.unwrap_or(1) == 1
                    && s.first_entry_ip().is_some()
            })
            .collect();

        // If tier filter was too restrictive, fallback to any active server in target country
        if candidates.is_empty() {
            let any_country: Vec<LogicalServer> = serde_json::from_str::<LogicalsWrapper>(&body)
                .map(|w| w.logical_servers)
                .unwrap_or_default()
                .into_iter()
                .filter(|s| {
                    s.exit_country.to_uppercase() == country_upper
                        && s.status.unwrap_or(1) == 1
                        && s.first_entry_ip().is_some()
                })
                .collect();

            if !any_country.is_empty() {
                candidates = any_country;
            } else {
                return Err(format!(
                    "No available Proton servers found for country {}",
                    target_country
                ));
            }
        }

        // During rotation, avoid picking the same failed endpoint if alternatives exist.
        if let Some(excluded) = exclude_endpoint {
            let excluded_ip = excluded.split(':').next().unwrap_or(excluded);
            let filtered: Vec<LogicalServer> = candidates
                .iter()
                .filter(|s| s.first_entry_ip() != Some(excluded_ip))
                .cloned()
                .collect();
            if !filtered.is_empty() {
                candidates = filtered;
            }
        }

        // Prefer IPv6-capable servers when available in the country.
        let ipv6_pool: Vec<LogicalServer> = candidates
            .iter()
            .filter(|s| s.supports_ipv6())
            .cloned()
            .collect();
        if !ipv6_pool.is_empty() {
            candidates = ipv6_pool;
        }

        // Pre-sort by load/score, then probe TCP RTT on the top 8 to pick lowest latency.
        candidates.sort_by(|a, b| {
            let score_a = a.score.or(a.load).unwrap_or(50.0);
            let score_b = b.score.or(b.load).unwrap_or(50.0);
            score_a
                .partial_cmp(&score_b)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        let probe_count = candidates.len().min(8);
        let mut handles = Vec::with_capacity(probe_count);
        for (idx, srv) in candidates.iter().take(probe_count).enumerate() {
            let ip = srv.first_entry_ip().unwrap_or_default().to_string();
            handles.push(tokio::spawn(async move {
                (idx, probe_tcp_rtt(&ip, 443, Duration::from_millis(1500)).await)
            }));
        }

        let mut best_idx = 0usize;
        let mut best_rtt = Duration::MAX;
        for h in handles {
            if let Ok((idx, Some(rtt))) = h.await {
                if rtt < best_rtt {
                    best_rtt = rtt;
                    best_idx = idx;
                }
            }
        }

        Ok(candidates.remove(best_idx))
    }

    // -- WireGuard ----------------------------------------------------------

    pub fn generate_proton_wireguard_keys() -> (String, String) {
        use rand::RngCore;
        use sha2::{Digest, Sha512};

        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let pub_bytes = signing_key.verifying_key().to_bytes();

        // Ed25519 SPKI DER prefix (RFC 8410)
        let prefix: [u8; 12] = [
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        let mut der = Vec::with_capacity(44);
        der.extend_from_slice(&prefix);
        der.extend_from_slice(&pub_bytes);

        let b64_der = base64::engine::general_purpose::STANDARD.encode(&der);
        let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
        for chunk in b64_der.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap_or_default());
            pem.push('\n');
        }
        pem.push_str("-----END PUBLIC KEY-----\n");

        // WireGuard private key = clamp(sha512(seed)[..32])
        let h = Sha512::digest(seed);
        let mut wg_priv = [0u8; 32];
        wg_priv.copy_from_slice(&h[0..32]);
        wg_priv[0] &= 248;
        wg_priv[31] &= 127;
        wg_priv[31] |= 64;
        let priv_b64 = base64::engine::general_purpose::STANDARD.encode(wg_priv);

        (priv_b64, pem)
    }

    pub fn generate_wireguard_keypair() -> (String, String) {
        Self::generate_proton_wireguard_keys()
    }

    pub async fn register_wireguard_key(
        &self,
        uid: &str,
        access_token: &str,
        client_public_pem: &str,
        device_name: &str,
    ) -> Result<CertificateResponse, String> {
        let url = format!("{}/vpn/v1/certificate", PROTON_API_BASE);
        let payload = serde_json::json!({
            "ClientPublicKey": client_public_pem,
            "Mode": "persistent",
            "DeviceName": device_name,
            "Duration": "365d"
        });

        let resp = self
            .http
            .post(&url)
            .header("x-pm-uid", uid)
            .bearer_auth(access_token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| format!("Failed to register WireGuard certificate: {}", e))?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| format!("Failed to read certificate response: {}", e))?;

        if !status.is_success() {
            return Err(format!(
                "Proton API certificate error (HTTP {}): {}",
                status, body
            ));
        }

        let cert_resp: CertificateResponse = serde_json::from_str(&body)
            .map_err(|e| format!("Failed to parse certificate response: {}. Body: {}", e, body))?;

        Ok(cert_resp)
    }

    pub fn parse_wg_conf(conf_content: &str) -> Result<WireguardConfig, String> {
        let mut private_key = String::new();
        let mut address = String::new();
        let mut dns = "10.2.0.1".to_string();
        let mut public_key = String::new();
        let mut endpoint = String::new();
        let mut server_name = "Proton-Custom".to_string();

        for line in conf_content.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                let comment = line.trim_start_matches('#').trim();
                if !comment.is_empty() && !comment.contains('=') {
                    server_name = comment.to_string();
                }
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim().to_lowercase();
                let val = v.trim();
                match key.as_str() {
                    "privatekey" => private_key = val.to_string(),
                    "address" => {
                        // Take primary IPv4 address
                        let primary = val.split(',').next().unwrap_or(val).trim();
                        address = primary.to_string();
                    }
                    "dns" => {
                        let primary = val.split(',').next().unwrap_or(val).trim();
                        dns = primary.to_string();
                    }
                    "publickey" => public_key = val.to_string(),
                    "endpoint" => endpoint = val.to_string(),
                    _ => {}
                }
            }
        }

        if private_key.is_empty() || public_key.is_empty() || endpoint.is_empty() {
            return Err(
                "Missing required fields in WireGuard config (PrivateKey, PublicKey, Endpoint)"
                    .to_string(),
            );
        }

        if address.is_empty() {
            address = "10.2.0.2/32".to_string();
        }

        Ok(WireguardConfig {
            private_key,
            public_key: String::new(),
            client_ip: address,
            dns,
            server_name,
            server_public_key: public_key,
            server_endpoint: endpoint,
        })
    }
}

/// Constant-time check of the SRP server proof. A mismatch means the API did
/// not derive the same shared secret, i.e. a wrong modulus or a tampered reply.
fn verify_server_proof(resp: &AuthResponse, proofs: &SrpProofs) -> Result<(), AuthError> {
    let Some(server_proof) = resp.server_proof.as_deref() else {
        return Err(AuthError::new(
            AuthErrorKind::Protocol,
            resp.code,
            "Proton /auth response did not include ServerProof",
        ));
    };

    let got = base64::engine::general_purpose::STANDARD
        .decode(server_proof.trim())
        .map_err(|e| {
            AuthError::new(
                AuthErrorKind::Protocol,
                resp.code,
                format!("ServerProof is not valid base64: {}", e),
            )
        })?;

    let expected = &proofs.expected_server_proof;
    if got.len() != expected.len() || got.ct_eq(expected).unwrap_u8() != 1 {
        return Err(AuthError::new(
            AuthErrorKind::ServerProofMismatch,
            0,
            "SRP server proof mismatch",
        ));
    }

    Ok(())
}

/// Measures 1-RTT network latency to a candidate Proton server IP without root.
/// Both TCP SYN-ACK (Ok) and TCP RST (ConnectionRefused) take exactly 1 RTT.
async fn probe_tcp_rtt(ip: &str, port: u16, timeout: Duration) -> Option<Duration> {
    let addr: std::net::SocketAddr = format!("{}:{}", ip, port).parse().ok()?;
    let start = std::time::Instant::now();
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(_)) => Some(start.elapsed()),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => Some(start.elapsed()),
        _ => None,
    }
}

#[cfg(test)]
mod version_tests {
    use super::*;

    #[test]
    fn takes_the_newest_version_entry() {
        let yml = "version: 6.3.0\ntime: 2026/11/27 08:03\n---\nversion: 6.2.0\n";
        assert_eq!(parse_app_version(yml).as_deref(), Some("6.3.0"));
    }

    #[test]
    fn ignores_content_without_a_version() {
        assert_eq!(parse_app_version("hello\nworld\n"), None);
        assert_eq!(parse_app_version("version: beta\n"), None);
        assert_eq!(parse_app_version(""), None);
    }

    #[test]
    fn headers_use_the_proton_app_version_format() {
        let client = ProtonApiClient::with_version("6.3.0");
        assert_eq!(client.app_version, "linux-vpn-gui@6.3.0");
    }

    #[test]
    fn auth_errors_are_classified() {
        assert_eq!(
            AuthError::from_code(2028, None).kind,
            AuthErrorKind::AccountLimited
        );
        assert_eq!(
            AuthError::from_code(9001, None).kind,
            AuthErrorKind::HumanVerification
        );
        assert_eq!(
            AuthError::from_code(8002, None).kind,
            AuthErrorKind::InvalidCredentials
        );
        assert_eq!(
            AuthError::from_code(5003, None).kind,
            AuthErrorKind::StaleClient
        );
        assert!(AuthError::from_code(2028, None).is_account_limited());
    }

    #[test]
    fn ipv6_feature_flag_is_detected() {
        let with_v6: LogicalServer = serde_json::from_str(
            r#"{"Name":"NL-FREE#1","ExitCountry":"NL","Features":20}"#,
        )
        .unwrap();
        let without_v6: LogicalServer = serde_json::from_str(
            r#"{"Name":"NL-FREE#2","ExitCountry":"NL","Features":4}"#,
        )
        .unwrap();
        assert!(with_v6.supports_ipv6());
        assert!(!without_v6.supports_ipv6());
    }
}
