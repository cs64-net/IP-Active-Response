<p align="center">
  <img src="static/logo.svg" alt="IP Active Response" width="120">
</p>

<h1 align="center">IP Active Response</h1>
<p align="center"><strong>Part of the Cyber Membrane Suite</strong></p>
<p align="center">
  Rapid-response IP blocking for SOC teams. Push blocks across your entire network in seconds, deploy honeypots that automatically block attackers, and enforce geo-level IP restrictions — all from one interface.
</p>

---

## Screenshots

| Dashboard | Honeypot Dashboard |
|:-:|:-:|
| ![Dashboard](demo/demo1-dashboard.png) | ![Honeypot Dashboard](demo/demo2-honeypot-dashboard.png) |

| Honeypot Findings | DNS & Geo Blocking |
|:-:|:-:|
| ![Honeypot Findings](demo/demo2.1-honeypot-findings.png) | ![DNS & Geo Blocking](demo/demo3-dns-geo.png) |

<p align="center">
  <img src="demo/demo4-add-device.png" alt="Add Device" width="700">
</p>

---

## Key Features

- **Instant Network-Wide IP Blocking** — Push IP blocks to every managed device simultaneously using concurrent execution
- **Honeypot Integration (OpenCanary)** — Deploy honeypots that report back and automatically block attackers across the entire network
- **Geo-Blocking** — Block traffic from entire countries using aggregated IP blocklists from ipdeny.com
- **External Threat Feeds** — Subscribe to community blocklists (Spamhaus DROP, Feodo Tracker, etc.) with automatic refresh
- **DNS-Based Blocking** — Resolve malicious domains and block resolved IPs on devices that don't support native DNS filtering
- **SIEM Forwarding** — Forward honeypot alerts to Elasticsearch or Syslog
- **Reconciliation Engine** — Automatically detects and fixes drift between the blocklist and device state
- **Operation Queue** — Reliable background processing with retry logic for all device operations
- **Audit Logging** — Full audit trail of all blocking actions, feed updates, and configuration changes

## Supported Devices

| Device | Status |
|---|---|
| pfSense | Supported |
| Cisco IOS | Supported |
| Cisco ASA | Alpha |
| Linux (SSH) | Supported |
| Fortinet FortiGate | Alpha |
| Palo Alto Networks | Alpha |
| Juniper SRX | Alpha |
| Juniper MX | Alpha |
| Check Point | Alpha |
| Ubiquiti UniFi | Beta |
| AWS WAF | Beta |
| Azure NSG | Alpha |
| GCP Firewall | Alpha |
| OCI NSG | Alpha |

## Install - Docker (Recommended) 

```bash
# Clone the repository
git clone https://github.com/cs64-net/IP-Active-Response && cd ip-active-response

# Generate a secret key
export SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))")

# Start
docker compose up -d

# Access the dashboard
open http://localhost:8000
```

Sign in as `admin`. A new installation prints a random one-time password to the console, which you must change at first sign-in. Read it with:

```bash
docker compose logs active-ip-defence
```

To choose the password yourself, set `ADMIN_PASSWORD` before the first start. Existing installations keep their accounts and passwords.

## Manual Setup (Not Recommended)

```bash
pip install -r requirements.in
python app.py
```

Runs on `http://localhost:5000` with debug mode.

The image installs `requirements.txt`, which pins every package and its file hashes for Linux and Python 3.12. After changing `requirements.in`, recompile it:

```bash
docker run --rm -v "${PWD}:/w" -w /w python:3.12-slim sh -c "pip install pip-tools && pip-compile --generate-hashes --strip-extras --output-file=requirements.txt requirements.in"
```

Add `--upgrade` to `pip-compile` to move indirect packages to newer versions.

Before a release, check the locked packages, the offline bundle's `pip` wheel
and `static/vendor` against the [OSV database](https://osv.dev):

```bash
python scripts/check_dependencies.py
```

It exits non-zero and names the component on any known vulnerability, and also
when OSV cannot be reached.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `SECRET_KEY` | `change-me-in-production` | Flask session secret |
| `DATABASE_PATH` | `/data/soc_ip_blocker.db` | SQLite database path |
| `ADMIN_PASSWORD` | empty | Password of the `admin` account created on a new installation. Empty prints a random one-time password. Ignored once an account exists |

---

<p align="center"><strong>Lab Edition</strong> — Not for commercial use.<br>

## Security settings and upgrade notes

- **First account:** there is no default password. A new installation uses `ADMIN_PASSWORD`, or prints a one-time password to the console and never to the log file. The container's console log keeps that line, but the password stops working once changed. An upgraded installation whose `admin` account still has the password `admin` must change it at the next sign-in.
- **Sign-in limits:** 10 wrong passwords for one account from one address within 15 minutes block that account for that address for 15 minutes. This includes the current password on a password change. More than 20 invalid API keys or honeypot tokens from one address within a minute get that address HTTP 429 on key and token requests for a minute. The counts are held in memory, so a restart clears them.
- **Honeypot tokens:** a token lasts 1 to 365 days, 30 by default. The Honey Pot page shows the time left and lets a Privileged SOC Operator or higher extend or regenerate it. Those Roles see a warning on the Dashboard and Honey Pot pages from 7 days before expiry. An expired token gets HTTP 401 until it is renewed. Tokens that existed before the upgrade last 365 days from it.
- **Behind a reverse proxy:** the app uses the address of the connection and ignores `X-Forwarded-For`, so all clients share the proxy's address. Anyone can then block an account for every user, or block the API and all honeypot alerts by sending invalid keys. Limit requests per client in the proxy.
- **Secret key:** if `SECRET_KEY` is not set, a random key is generated and stored next to the database.
- **HTTPS:** set `SESSION_COOKIE_SECURE=1` when the app is served over HTTPS, including behind a proxy that ends TLS. Session cookies are then marked Secure and HTTP Strict Transport Security is sent. An HTTPS Public URL (Settings, Single sign-on) does the same for requests addressed to its host and port, so the proxy must pass on the `Host` header.
- **Single sign-on:** enabled connections add a button to the login page. "Make SSO the primary sign-in" (off by default, on the same Settings page and on the connection form) shows those buttons as the main content and folds local sign-in behind a "Local login" link, while a connection is enabled and usable. An SSO user is separate from any local account, and the session ends after 8 hours or when the connection is disabled or removed. Disabling the identity provider's account does not end a running session. Map provider groups to Roles on the connection, or set the default access (No access for a new connection). Changing these rules signs out the connection's users. Group mappings are optional: without them the `groups` scope is not requested and the default access applies. Cloudflare Access needs a SaaS application of type OIDC. **Test sign-in** shows the identity and groups the provider sends, also for a disabled connection, without signing anyone in.
- **Content Security Policy:** only the app's own scripts and style blocks run. Inline `style` attributes are allowed.
- **Device identity checks:** off by default, so self-signed certificates and changed SSH host keys are accepted. Tick "Verify device identity" on a device to require a trusted certificate and to pin its SSH host key (stored in `known_hosts` next to the database).
- **Animations:** off by default. An Admin can turn them on for all users under Settings, General, Appearance. Loading spinners turn either way, and a browser that asks for reduced motion still gets none.
- **Old SSH devices:** SHA-1 (`ssh-rsa`, SHA-1 key exchange) is off. Enable it per device (Add or Edit Device) or for all devices under Settings, Connection security, where TLS and SSH host key verification can also be switched on.
- **Stored credentials:** device passwords, SSH private keys, cloud credentials and log forwarding keys are encrypted with a key derived from the secret key. A key file stored next to the database is part of any copy of the data volume, so set `SECRET_KEY` to keep it separate. Backups taken before the upgrade still hold readable credentials; delete them when you no longer need them.
- **Roles:** each Role includes everything the one before it can do. Other requests get HTTP 403.
  - **SOC Operator:** manage blocked IP addresses and DNS block entries; view the dashboard, operations and audit log.
  - **Privileged SOC Operator:** view the Honey Pot page, register honeypots, download the offline bundle, extend and regenerate tokens.
  - **Honeypot Admin:** remove honeypots, unblock honeypot-blocked addresses, build the offline bundle, and change the honeypot settings: block timeout, staleness threshold, SIEM forwarding and the honeypot server address.
  - **Admin:** everything, including devices, feeds, geo-blocking, users, API keys, single sign-on and engine settings.

  Accounts that existed before the upgrade become Admin, and new accounts are SOC Operators. Honeypot Admins can point log forwarding and its connection tests at any host the server can reach, so give the Role only to people you trust with that.

Run the tests with `pip install -r requirements-dev.txt` and `pytest tests`.

## Offline honeypot bundle

Build it from the Honey Pot page or with `python scripts/build_offline_bundle.py` on a machine with internet access (Python 3.11+). It carries Python 3.12 and every Python package for x86_64 and aarch64. The target needs glibc 2.17+, root and, for the service, systemd:

    mkdir oc && tar -xzf opencanary-offline.tar.gz -C oc
    sudo bash oc/install.sh --config "$PWD/opencanary.conf"

Not included, because they are distro packages: Samba (SMB honeypot) and iptables-legacy (port scan detection).

`tests/matrix.ps1` re-runs the offline install across distros using Docker.
