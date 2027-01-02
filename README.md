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
- **Slack (optional)** — Block, unblock and resynchronise with a slash command, and get a message when a honeypot blocks an address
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
| Aruba AOS-CX | Alpha |
| Aruba EdgeConnect | Alpha |
| AWS Transit Gateway | Alpha |
| AWS VPC Route Table | Alpha |
| Cisco Catalyst SD-WAN | Alpha |
| Cisco Meraki MX | Alpha |
| Cisco Nexus | Alpha |
| Cisco Secure Firewall Management Center | Alpha |
| Cradlepoint | Alpha |
| FortiManager | Alpha |
| Juniper SSR (Mist) | Alpha |
| MikroTik | Alpha |
| Netskope | Alpha |
| OPNsense | Alpha |
| SonicWall | Alpha |
| Sophos Firewall | Alpha |
| VMware NSX | Alpha |
| VyOS | Alpha |

Alpha types added from vendor documentation have been tested against simulated devices only. Test one address on your own platform before you rely on them.

Juniper Session Smart Router is supported only for routers managed by Juniper Mist. Routers managed by a Session Smart Conductor without Mist are not covered.

## Setup notes for the Alpha platforms

**Reference the object in a deny rule.** Where the application fills an object (address group, alias, list), that object blocks nothing until a deny rule or policy on the device uses it. The application does not create the rule. Route-based methods (blackhole or Null0 routes) need no rule.

| Device | What to reference, and other setup |
|---|---|
| Aruba AOS-CX | The address object group in a deny rule, or use blackhole routes (AOS-CX 10.17 or later). "Save the running configuration" also saves other unsaved changes. |
| Aruba EdgeConnect | Orchestrator 9.3 or later and an API key with write access. The address group in a deny rule, then push or apply that configuration from Orchestrator (see below). |
| AWS Transit Gateway | Blackhole routes in the route table associated with the attachments to protect. The application also creates managed prefix lists tagged `ip-active-response` to record which routes are its own. |
| AWS VPC Route Table | Create a sink network interface (below). |
| Cisco Catalyst SD-WAN | The data prefix list, and the `-v6` list for IPv6, in a drop sequence of a data policy in the active centralized policy. |
| Cisco Meraki MX | Every group named after yours with `_ipar_<number>` in a deny L3 firewall rule, including groups added later. Each holds 150 addresses. |
| Cisco Nexus | The object group in a deny ACL rule with `addrgroup` (IPv6 is in the `_v6` group), or use Null0 routes with a route tag no other route has. |
| Cisco Secure Firewall Management Center | The network group in a block rule of the access control policy. Use an API account of its own. Up to 1,000 entries. |
| Cradlepoint | The IP identity in a deny rule of a zone firewall filter policy that a forwarding uses. Needs the four NetCloud API v2 keys. |
| FortiManager | The address group and the `_V6` group in a deny policy of the package. |
| Juniper SSR (Mist) | Routers managed by Juniper Mist, with an organization API token with write access. Name the custom application as the destination of a Block application policy in each WAN Edge template or hub profile. |
| MikroTik | The address list as `src-address-list` in a drop rule, for IPv4 and IPv6, or use blackhole routes. RouterOS v7. |
| Netskope | The destination profile in a Real-time Protection or Cloud Firewall block policy. |
| OPNsense | The alias as the source of a block rule. |
| SonicWall | The address group and the `_v6` group in a deny access rule. Turn on the SonicOS API with RFC-2617 Basic authentication. |
| Sophos Firewall | The IP host group in a drop firewall rule. Turn on API access and allow this server's address. |
| VMware NSX | The security group in a deny rule. |
| VyOS | The network group in a drop rule, or use blackhole routes. Enable the HTTPS API with an API key; 1.5 also needs `service https api rest`. |

**AWS VPC sink interface.** VPC route tables have no blackhole target, so the application routes blocked addresses to a network interface that is attached to nothing. Create it once per device entry, in the same VPC (for IPv6, in a subnet with an IPv6 CIDR block):

```bash
aws ec2 create-network-interface --subnet-id subnet-... \
  --description "IP Active Response null route sink" \
  --tag-specifications "ResourceType=network-interface,Tags=[{Key=ip-active-response,Value=sink}]"
```

Never attach it or use it for anything else. A route stops traffic leaving the associated subnets towards the address; packets from the address still arrive. Addresses inside the VPC's own CIDR blocks cannot be blocked, and a route table holds 500 routes by default.

**Staged changes and deploy steps.** On Cisco Secure Firewall Management Center, FortiManager, Cisco Catalyst SD-WAN, Netskope and OPNsense, the deploy, install, activate or apply step can also put other people's pending changes in force. Automatic deployment is therefore off by default: the application saves the change, reports it as **staged**, and the address is not blocked until someone runs that step on the platform. An Admin can tick "Run ... automatically" on the device to have the application run it. SonicWall (commit) and VyOS (save) complete their step without an option.

Aruba EdgeConnect and Juniper SSR (Mist) changes are **always** reported as staged, and the application does not reconcile them. It cannot push an EdgeConnect address group to appliances: push or apply it from Orchestrator and check an appliance. Mist updates routers itself, but its API does not confirm that a particular change has arrived, so check the router.

TLS certificates are verified by default for the Alpha types. Untick "Verify device identity" for a device with a self-signed certificate.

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

## Slack integration (optional)

Off by default. It uses Socket Mode: the application opens an outbound connection to Slack, so it needs no public address or request URL. The server must be able to reach `slack.com` and `*.slack.com` over HTTPS. It has been tested against a simulated Slack only.

Setup (Admin, **Settings, Slack**):

1. At [api.slack.com/apps](https://api.slack.com/apps) choose **Create New App**, **From a manifest**, and paste the manifest shown on the settings page. It adds the `/ipblock` command and the bot scopes `commands` and `chat:write`.
2. Under **Basic Information**, **App-Level Tokens**, create a token with `connections:write` (`xapp-`).
3. Install the app and copy the **Bot User OAuth Token** (`xoxb-`).
4. Invite the app to the notification channel (`/invite @IP Active Response`).
5. Enter both tokens, the channel ID and the member IDs allowed to run commands, enable, save, and send the test message.

| Command | Effect |
|---|---|
| `/ipblock add <ip or CIDR> [more...] [note]` | Block addresses |
| `/ipblock remove <ip or CIDR> [more...]` | Unblock addresses |
| `/ipblock resync [device or all]` | Queue the blocklist for devices again (default: all) |
| `/ipblock status [ip]` | Blocklist and device state |
| `/ipblock help` | List the commands |

- Only listed member IDs can run commands; an empty list means nobody. A command channel restriction is optional. Refused commands are written to the audit log.
- Anyone listed has the blocking powers of a SOC Operator plus ReSync, without signing in to the application. Keep the list short and protect those Slack accounts.
- Commands use the same address validation and protected ranges as the web interface. Replies are visible only to the sender, and changes are audited as `slack:<member ID>`.
- Honeypot notifications are queued, so Slack being slow or unreachable does not delay a block. Repeats within 10 minutes are dropped, at most 10 messages are sent per minute and the rest are counted in one summary. Failed messages are logged and not retried.
- Tokens are encrypted with the application secret key and never shown again. A refused app-level token stops connection attempts until the settings are saved again.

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
