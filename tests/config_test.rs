use proton_socks::config::{AccountConfig, AuthTokens, DaemonSettings, WireguardConfig};
use tempfile::tempdir;

#[test]
fn test_settings_save_and_load() {
    let dir = tempdir().unwrap();
    let config_dir = dir.path();

    let mut settings = DaemonSettings::default();
    assert_eq!(settings.ip_preference, "happy_eyeballs");
    settings.base_port = 26000;
    settings.bind_address = "127.0.0.1".to_string();
    settings.auto_best_metric = "speed".to_string();
    settings.ip_preference = "ipv6".to_string();
    settings.save(config_dir).unwrap();

    let loaded = DaemonSettings::load_or_default(config_dir);
    assert_eq!(loaded.base_port, 26000);
    assert_eq!(loaded.bind_address, "127.0.0.1");
    assert_eq!(loaded.auto_best_metric, "speed");
    assert_eq!(loaded.ip_preference, "ipv6");

    // Legacy config.json without ip_preference must default to happy_eyeballs.
    let legacy = r#"{
        "base_port": 25000,
        "bind_address": "127.0.0.1",
        "auth_required": false,
        "auth_username": "",
        "auth_password": "",
        "benchmark_interval_hours": 4,
        "auto_best_metric": "ping",
        "best_account_id": null
    }"#;
    std::fs::write(config_dir.join("config.json"), legacy).unwrap();
    let legacy_loaded = DaemonSettings::load_or_default(config_dir);
    assert_eq!(legacy_loaded.ip_preference, "happy_eyeballs");
}

#[test]
fn test_security_validation_on_open_interface() {
    let mut settings = DaemonSettings::default();
    settings.bind_address = "0.0.0.0".to_string();
    settings.auth_username = String::new();
    settings.auth_password = String::new();

    // Must fail without credentials
    assert!(settings.validate_security().is_err());

    // Must succeed when credentials are provided
    settings.auth_username = "admin".to_string();
    settings.auth_password = "supersecretpassword".to_string();
    assert!(settings.validate_security().is_ok());
    assert!(settings.auth_required);
}

#[test]
fn test_modular_account_lifecycle() {
    let dir = tempdir().unwrap();
    let config_dir = dir.path();

    let account = AccountConfig {
        id: "acc_1_nl".to_string(),
        label: "Proton-NL".to_string(),
        username: "testuser".to_string(),
        country: "NL".to_string(),
        tier: 0,
        port: 25001,
        tokens: AuthTokens {
            access_token: "tok1".to_string(),
            refresh_token: "tok2".to_string(),
            uid: "uid123".to_string(),
        },
        wireguard: WireguardConfig {
            private_key: "priv".to_string(),
            public_key: "pub".to_string(),
            client_ip: "10.2.0.2/32".to_string(),
            dns: "10.2.0.1".to_string(),
            server_name: "NL-FREE#1".to_string(),
            server_public_key: "serverpub".to_string(),
            server_endpoint: "1.2.3.4:51820".to_string(),
        },
        created_at: 1700000000,
        expires_at: Some(1700007200),
        cert_refresh_at: Some(1701000000),
    };

    // Save
    account.save(config_dir).unwrap();

    // Load all
    let all = AccountConfig::load_all(config_dir);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].id, "acc_1_nl");
    assert_eq!(all[0].port, 25001);

    // Port allocation calculation
    let next = AccountConfig::next_available_port(&all, 25000);
    assert_eq!(next, 25002);

    // Account ID collision avoidance
    let mut acc2 = account.clone();
    acc2.id = "acc_2_nl".to_string();
    assert_eq!(AccountConfig::next_id(&[acc2], "NL"), "acc_1_nl");
    assert_eq!(AccountConfig::next_id(&all, "NL"), "acc_2_nl");

    // Delete
    account.delete(config_dir).unwrap();
    let remaining = AccountConfig::load_all(config_dir);
    assert_eq!(remaining.len(), 0);
}

#[test]
fn test_legacy_account_without_renewal_fields_still_loads() {
    let dir = tempdir().unwrap();
    let accounts_dir = dir.path().join("accounts");
    std::fs::create_dir_all(&accounts_dir).unwrap();

    // Account files written before automatic renewal existed.
    let legacy = r#"{
        "id": "acc_1_nl",
        "label": "Proton-NL",
        "username": "u",
        "country": "NL",
        "tier": 0,
        "port": 25001,
        "tokens": { "access_token": "a", "refresh_token": "r", "uid": "u" },
        "wireguard": {
            "private_key": "p",
            "public_key": "",
            "client_ip": "10.2.0.2/32",
            "dns": "10.2.0.1",
            "server_name": "NL#1",
            "server_public_key": "s",
            "server_endpoint": "1.2.3.4:51820"
        },
        "created_at": 1700000000
    }"#;
    std::fs::write(accounts_dir.join("acc_1_nl.json"), legacy).unwrap();

    let all = AccountConfig::load_all(dir.path());
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].expires_at, None);
    assert_eq!(all[0].cert_refresh_at, None);
}
