# ProtonSocks

Pure-Rust Linux daemon that exposes one or more Proton VPN connections as local SOCKS5 proxies using userspace WireGuard.

WireGuard runs entirely in userspace via `boringtun` and `smoltcp` (IPv4 and IPv6). It does not create kernel interfaces like `wg0`, does not touch host routing tables, and does not require `CAP_NET_ADMIN` (the systemd unit runs with an empty capability set).

## What it does

- **Userspace WireGuard tunnels**: One `boringtun` + `smoltcp` TCP stack per configured account, exposed over local SOCKS5 (`CONNECT` only, IPv4/IPv6/domain targets).
- **Multi-account port routing**:
  - `base_port` (default `25000`) routes to the current best account (`best_account_id`, or the first available tunnel).
  - Each account also gets its own dedicated port (`25001`, `25002`, ...).
- **Proton API login or `.conf` import**:
  - Supports Proton SRP-6a login with TOTP 2FA, detects account tier, prefers IPv6-capable servers, probes TCP RTT on top candidates, and registers a persistent WireGuard certificate.
  - Supports importing standard WireGuard `.conf` files without logging into Proton.
  - Caches the latest Proton client version (`appversion.json`) and enforces a 24-hour local cooldown (`auth-limited.json`) if Proton returns an account-limited error (code `2028`).
- **Background daemon tasks**:
  - **5-minute health check & auto-rotation**: Probes each account port every 5 minutes, immediately fails over the Auto-Best port if the current winner is down, and rotates API-backed accounts to a different server in the same country after 2 consecutive failures.
  - **Scheduled benchmark** (default every 4 hours): Measures latency (and 10 MB download speed when `auto_best_metric` is `"speed"`) plus IPv6 reachability, then updates `best_account_id`.
  - **6-hour session & certificate maintenance**: Refreshes Proton API access/refresh tokens and re-issues WireGuard certificates before expiry so API-backed accounts stay connected without re-logging in.
- **Bind security**: Listens on `127.0.0.1` by default. Binding to `0.0.0.0` or `::` forces SOCKS5 username/password authentication (RFC 1929).

> **Note**: Domain targets (`socks5h://`) are currently resolved via the host OS resolver rather than the tunnel DNS, and benchmarks/health checks currently assume no-auth SOCKS5 handshakes.

## Installation (Linux)

Install the latest pre-built release binary (`x86_64` or `arm64`):

```bash
curl -fsSL https://raw.githubusercontent.com/VindEi/ProtonSocks/main/install.sh | sudo bash
```

To compile from source instead (installs Rust if missing):

```bash
curl -fsSL https://raw.githubusercontent.com/VindEi/ProtonSocks/main/install.sh | sudo bash -s -- --build
```

The installer places the binary at `/usr/local/bin/ProtonSocks` (symlinked as `psocks` and `proton-socks`), initializes `/etc/ProtonSocks/` (symlinked as `/etc/proton-socks`), and enables `ProtonSocks.service`.

## Configuration layout

By default, config is stored in `/etc/ProtonSocks/` on Linux (override with `--config-dir <path>` or `PROTON_SOCKS_DIR`):

```text
/etc/ProtonSocks/
├── config.json          # Daemon settings
├── appversion.json      # 24h cache of Proton client version
├── auth-limited.json    # Created only if Proton rate-limits a login (24h cooldown)
└── accounts/
    ├── acc_1_nl.json
    └── acc_2_us.json
```

### `config.json`

```json
{
  "base_port": 25000,
  "bind_address": "127.0.0.1",
  "auth_required": false,
  "auth_username": "",
  "auth_password": "",
  "benchmark_interval_hours": 4,
  "auto_best_metric": "ping",
  "best_account_id": "acc_1_nl"
}
```

### `accounts/acc_1_nl.json`

```json
{
  "id": "acc_1_nl",
  "label": "Proton-NL-Tier0",
  "username": "user",
  "country": "NL",
  "tier": 0,
  "port": 25001,
  "tokens": {
    "access_token": "...",
    "refresh_token": "...",
    "uid": "..."
  },
  "wireguard": {
    "private_key": "...",
    "public_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
    "client_ip": "10.2.0.2/32",
    "dns": "10.2.0.1",
    "server_name": "NL-FREE#135",
    "server_public_key": "...",
    "server_endpoint": "169.150.218.65:51820"
  },
  "created_at": 1715000000,
  "expires_at": 1715007200,
  "cert_refresh_at": 1716000000
}
```

`expires_at` and `cert_refresh_at` are `null` for `.conf` imports (which do not have a Proton API session for auto-renewal or server rotation).

## Usage

### Interactive menu

```bash
sudo ProtonSocks
# or
sudo psocks
```

The menu displays a live status bar (version, daemon state, account count, gateway address) and 6 actions:

1. **Dashboard** — Shows current settings, Auto-Best winner, and all account ports/endpoints.
2. **Manage Accounts** — Add Account (API login or `.conf` import), Rotate Server (pick a new server using the stored API session), or Remove Account.
3. **Benchmark** — Tests latency (ms), optional 10 MB download speed (Mbps), and IPv6 connectivity per account.
4. **Settings** — Change base port, toggle bind address (`127.0.0.1` / `0.0.0.0`), set SOCKS5 credentials, choose Auto-Best metric (`ping` or `speed`), and set benchmark interval (hours).
5. **Update** — Checks the latest GitHub release and updates the binary (falls back to `git pull` + `cargo build --release` if a local repo is present).
6. **Exit**

Account and setting changes automatically restart `ProtonSocks.service` if it is running.

### CLI commands

```bash
# Open interactive menu (default)
sudo ProtonSocks [menu]

# Run the proxy + background scheduler/maintenance in the foreground
ProtonSocks --config-dir /path/to/config daemon

# List configured accounts and ports
sudo ProtonSocks list

# Run latency + IPv6 benchmark (add --speed for 10 MB throughput test)
sudo ProtonSocks benchmark --speed

# Check for and install updates
sudo ProtonSocks update
```

### Systemd service

```bash
sudo systemctl start ProtonSocks
sudo systemctl enable ProtonSocks
sudo systemctl status ProtonSocks
journalctl -u ProtonSocks -f
```

## Testing with `curl`

```bash
# Auto-Best gateway (port 25000)
curl -x socks5h://127.0.0.1:25000 https://ipinfo.io/json

# Dedicated account port (e.g. 25001)
curl -x socks5h://127.0.0.1:25001 https://ipinfo.io/json

# With authentication enabled
curl -x socks5h://username:password@127.0.0.1:25000 https://ipinfo.io/json
```
