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

Default credentials: `admin` / `admin` — you'll be prompted to change the password on first login.

## Manual Setup (Not Recommended)

```bash
pip install -r requirements.txt
python app.py
```

Runs on `http://localhost:5000` with debug mode.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `SECRET_KEY` | `change-me-in-production` | Flask session secret |
| `DATABASE_PATH` | `/data/soc_ip_blocker.db` | SQLite database path |

---

<p align="center"><strong>Lab Edition</strong> — Not for commercial use.<br>

## Security settings and upgrade notes

- **Default password:** `admin`/`admin` must be changed before anything else can be done. Set `ADMIN_PASSWORD` to seed a different one on a new install.
- **Secret key:** if `SECRET_KEY` is not set, a random key is generated and stored next to the database.
- **HTTPS:** set `SESSION_COOKIE_SECURE=1` when the app is served over HTTPS.
- **Device identity checks:** off by default, so self-signed certificates and changed SSH host keys are accepted. Tick "Verify device identity" on a device to require a trusted certificate and to pin its SSH host key (stored in `known_hosts` next to the database).
- **Old SSH devices:** SHA-1 (`ssh-rsa`, SHA-1 key exchange) is off. Enable it per device (Add or Edit Device) or for all devices under Settings, Connection security, where TLS and SSH host key verification can also be switched on.
- **Not covered:** device credentials are stored unencrypted in the database, and all users have full rights. Restrict access to the data volume and to the web interface.

Run the tests with `pip install -r requirements-dev.txt` and `pytest tests`.

## Offline honeypot bundle

Build it from the Honey Pot page or with `python scripts/build_offline_bundle.py` on a machine with internet access (Python 3.11+). It carries Python 3.12 and every Python package for x86_64 and aarch64. The target needs glibc 2.17+, root and, for the service, systemd:

    mkdir oc && tar -xzf opencanary-offline.tar.gz -C oc
    sudo bash oc/install.sh --config "$PWD/opencanary.conf"

Not included, because they are distro packages: Samba (SMB honeypot) and iptables-legacy (port scan detection).

`tests/matrix.ps1` re-runs the offline install across distros using Docker.
