# Web UI inventory

Recorded from the templates before the UI change in tasks 30 to 34 (Requirements 26.2 and 26.3). Every function listed here must still work after the change. Task 34.2 fills in the **Result** column (Requirement 26.4).

Templates covered: `base.html`, `_security.html`, `login.html`, `dashboard.html`, `_dashboard_honeypot.html`, `_dashboard_alerts.html`, `_alert_detail.js`, `operations.html`, `feeds.html`, `dns_blocks.html`, `honeypot.html`, `_honeypot_wizard.html`, `devices.html`, `settings.html`, `about.html`.

## Verification run (task 34.2)

Run in headless Edge against the rebuilt container with three real devices (one Linux, two pfSense). "Throwaway instance" means a local copy of the app on a temporary database with the scheduler off. No JavaScript error and no native `confirm`, `alert` or `prompt` appeared.

| Check | Result |
|---|---|
| Keyboard | Pass: the confirm dialog starts on Cancel, Escape closes it and returns focus; a block can be entered and sent by keyboard. Honeypot service tiles accept Space and Enter |
| Reduced motion | Pass: no animation longer than 0.05 s on Dashboard and About |
| Disconnected network | Pass: the list keeps its rows and shows an error, a block reports "Request failed.", and the list recovers |
| State kept | Pass: theme, dismissed popups, and page, page size, search, sort and selection across polls |

## Shared (`base.html`, `_security.html`)

| ID | Function | Request or behavior | Result |
|---|---|---|---|
| S-1 | Navbar links: brand, Dashboard, Log, External Blocklists, Honey Pot, DNS / Geo Blocks, Devices, Settings, About; current page is highlighted | GET the page | Pass |
| S-2 | Navbar collapse button on narrow screens | Bootstrap collapse | Pass |
| S-3 | "Lab Edition" badge with hover text | Display only | Pass |
| S-4 | Theme toggle (dark/light), remembered in `localStorage` `soc-theme` | Client only | Pass |
| S-5 | Logout | GET `/logout` | Pass |
| S-6 | Dismissible flash messages, styled by category | Server flash | Pass |
| S-7 | Footer (suite name and author) | Display only | Pass |
| S-8 | CSRF token added to every same-origin `fetch` and POST form, including script `form.submit()` | `_security.html` | Pass |
| S-9 | HTML escaping helper `window.esc` used by page scripts | `_security.html` | Pass (throwaway instance): markup in names and notes shows as text |
| S-10 | 500 error page renders `base.html` | `app.py` | Pass (throwaway instance) |

### Change default password modal (shown when `must_change_password`)

Static backdrop; Escape is disabled.

| ID | Function | Request or behavior | Result |
|---|---|---|---|
| S-11 | New Password and Confirm Password fields; errors for under 10 characters, mismatch, server message, network error | Client check | Pass (throwaway instance) |
| S-12 | Change Password | POST `/users/change-password`, then reload | Pass (throwaway instance) |
| S-13 | Skip | Closes the modal | Pass (throwaway instance) |

### Welcome modal (shown when `show_welcome`)

| ID | Function | Request or behavior | Result |
|---|---|---|---|
| S-14 | Feature overview (Block IPs, Honeypots, Geo-Block, Threat Feeds, DNS Blocking); entrance animations when Animations is on (T-20) | Display only | Pass (throwaway instance) |
| S-15 | "Get Started", Escape or backdrop close; closing by any route records it as seen | POST `/welcome-seen` | Pass (throwaway instance) |

## Login (`login.html`, GET `/login`)

No navbar or footer.

| ID | Function | Request or behavior | Result |
|---|---|---|---|
| L-1 | Logo, product and suite names, credit line | Display only | Pass |
| L-2 | Sign-in form: Username, Password (both required, autocomplete), Sign In button and Enter key | AJAX POST `/login` with `X-Requested-With` | Pass |
| L-3 | Success: spinner, "Authenticated", card animation when Animations is on (T-20; off, there is no wait), redirect to `redirect` or `/dashboard` | Client | Pass |
| L-4 | Failure: server message (with a card shake when Animations is on), or "Connection error. Please try again." | Client | Pass |
| L-5 | "Sign in with <name>" link for each enabled SSO connection, under the form | GET `/sso/<id>/start` | Pass |
| L-6 | With SSO as the primary sign-in and a usable connection: large SSO buttons, and L-2 folded behind a "Local login" link (a `<details>` element, so no script is needed). `?local=1` opens it, which a refused sign-in without JavaScript redirects to | Server-drawn | Pass |

## Dashboard (`dashboard.html`, GET `/dashboard`)

Polls `GET /api/dashboard` every 5 s (before task 16.1 also `GET /api/operations`).

| ID | Function | Request or behavior | Result |
|---|---|---|---|
| D-1 | Cards: Blocked IPs, Total Devices, Online, Offline | Polled | Pass |
| D-2 | Total Devices card links to the Devices page | GET `/devices` | Pass |
| D-3 | Cards: Pending, In Progress, Operations Complete, Failed | Polled | Pass |
| D-4 | Tabs: Blocklist, Honeypot blocked IPs (with count badge), HoneyPot Alerts | Bootstrap tabs | Pass |
| D-5 | Block one IP or CIDR with optional note; inline result; fields clear on success | POST `/blocklist/add` | Pass |
| D-6 | Bulk Add panel toggle | Client | Pass |
| D-7 | Bulk textarea with live valid/invalid count and invalid list (up to 10) | Client | Fixed, then pass. 999.1.1.1 was counted as valid and the server rejected the whole batch |
| D-8 | Block All; confirms when invalid lines will be skipped (native `confirm`); note "Bulk add" | POST `/blocklist/add-bulk` | Fixed, then pass (see D-7) |
| D-9 | "Auto-refresh: 5s" indicator and Refresh Page button | Page reload | Pass |
| D-10 | Refresh All Devices with inline Yes/No confirmation and result | POST `/settings/refresh-all` | Pass |
| D-11 | Clear Stats (native `confirm`) with result | POST `/api/dashboard/clear-stats` | Pass |
| D-12 | Push status filter: All, Pending, In Progress, Failed | Client | Pass |
| D-13 | Search over IP, added by, timestamp, note | Client | Pass |
| D-14 | Sort by IP, Added By, Timestamp, Note; click again to reverse | Client | Pass |
| D-15 | Row content: feed source badges, DNS and OpenCanary source badges, per-device status badge (hover shows error or host and type), "Already blocked by a manual route" note | Display | Pass |
| D-16 | Remove one IP with inline Yes/No confirmation | POST `/blocklist/remove/<ip>` | Pass |
| D-17 | Row checkboxes and select-all for the page | Client | Pass |
| D-18 | Batch bar: selected count, Delete Selected (native `confirm`), Clear Selection, result | POST `/blocklist/remove-bulk` | Pass |
| D-19 | Pagination: previous, next, page numbers, range text; page size 25, 50, 100, 500 | Client | Pass |
| D-20 | Page, page size, search, filter, sort and selection survive a poll | Client | Pass |
| D-21 | Device Status panel: card per device (icon, name, hostname, type, block method, status, "n/m rules synced"); empty state links to Devices. Above the Summary_Threshold: online, offline and unknown counts and a link to the paged device list on the Devices page | Polled | Pass. The empty state is not reachable normally: /dashboard redirects to Devices when there are none |
| D-22 | Manage Devices button | GET `/devices` | Pass |
| D-23 | Empty state "No blocked IPs" | Display | Pass |

### Honeypot blocked IPs tab (`_dashboard_honeypot.html`)

Polls `GET /api/dashboard/honeypot` every 5 s.

| ID | Function | Request or behavior | Result |
|---|---|---|---|
| DH-1 | Table: attacker IP, reporting honeypots, detection (services, lateral movement, port scanner, detail), hit count with first and last seen, per-device status, "No longer blocked", "No devices" | Display | Pass |
| DH-2 | Search by IP, honeypot or service | Client | Pass |
| DH-3 | Tab count badge | Polled | Pass |
| DH-4 | Unblock (native `confirm`; failure shows native `alert`) | POST `/honeypot/unblock/<ip>` | Pass |
| DH-5 | Empty state | Display | Pass |

### HoneyPot Alerts tab (`_dashboard_alerts.html`)

Polls `GET /api/dashboard/honeypot-alerts?page=&search=` every 5 s.

| ID | Function | Request or behavior | Result |
|---|---|---|---|
| DA-1 | Table: attacker IP, service, instance, timestamp (UTC), status (Blocked, Updated, Skipped (Protected), Skipped (Invalid)) | Display | Pass |
| DA-2 | Server-side filter by IP, service or honeypot | GET with `search` | Pass |
| DA-3 | Previous, next, "page / pages", total count | GET with `page` | Pass |
| DA-4 | Click a row to expand or collapse alert detail; stays open across polls | `_alert_detail.js` | Pass |
| DA-5 | Empty state | Display | Pass |

### Alert detail renderer (`_alert_detail.js`, used by DA-4 and H-9)

| ID | Function | Request or behavior | Result |
|---|---|---|---|
| AD-1 | Source and destination IP and port, node id, log type, local and UTC time | Display, escaped | Pass |
| AD-2 | Username, password, session, fingerprint, path, user agent, hostname, domain, skin, then any other `logdata` keys (objects as JSON) | Display, escaped | Pass |
| AD-3 | "No additional detail available for this event." | Display | Not triggered in the browser (every test alert had fields) |

## Operations Log (`operations.html`, GET `/operations`)

Polls `GET /api/operations` every 5 s.

| ID | Function | Request or behavior | Result |
|---|---|---|---|
| O-1 | Summary pills: In Progress, Pending, Completed, Failed, Cancelled | Polled | Pass |
| O-2 | Manual Refresh button and "Auto-refresh: 5s" indicator | GET `/api/operations` | Pass |
| O-3 | Cancel All (native `confirm`) | POST `/api/operations/cancel-all` | Pass |
| O-4 | Dismiss All Failed (native `confirm`) | POST `/api/failures/dismiss` `{scope:"all"}` | Pass |
| O-5 | Status filter: All, In Progress, Pending, Completed, Failed, Cancelled | Client | Pass |
| O-6 | Search over ID, device, action, IPs, status, created time, error | Client | Pass |
| O-7 | Table: ID, device, action, IPs (first 3 and "+n more"), status, attempts, created, error | Display | Pass |
| O-8 | Note "Manual route left in place" with IPs | Display | Pass |
| O-9 | Failed IPs per row, first 3, with "Show all n failed" (stays expanded across polls) | Client | Pass |
| O-10 | Cancel one pending or in-progress row | POST `/api/operations/<id>/cancel` | Pass |
| O-11 | Retry one failed IP on a device | POST `/api/retry` `{scope:"item", device_id, ip, action}` | Pass |
| O-12 | Retry the failures of an operation | POST `/api/retry` `{scope:"operation", operation_id}` | Pass |
| O-13 | Retry all failures of a device | POST `/api/retry` `{scope:"device", device_id}` | Pass |
| O-14 | Dismiss one failed IP | POST `/api/failures/dismiss` `{scope:"item", device_id, ip, action}` | Pass |
| O-15 | Dismiss the failures of an operation | POST `/api/failures/dismiss` `{scope:"operation", operation_id}` | Pass |
| O-16 | Retry and dismiss result message | Display (`role="status"`) | Pass |
| O-17 | Pagination and page size 25, 50, 100, 500; kept across polls | Client | Pass |
| O-18 | Loading and empty states | Display | Pass for the empty state; loading state not captured |

## External Blocklists (`feeds.html`, GET `/feeds`)

| ID | Function | Request or behavior | Result |
|---|---|---|---|
| F-1 | Add feed form: name, URL, interval (60 to 86400, default 3600), Enabled | POST `/feeds/add` (`name`, `url`, `refresh_interval`, `enabled`) | Pass |
| F-2 | "Confirm Subscription" preview dialog before adding a feed, subscribing to a preset or changing a feed URL: shows the preview counts and device limit warnings; Confirm ("Proceed Anyway" when there is a warning) or Cancel; a failed preview shows an error toast and sends nothing | POST `/feeds/preview`, then the form's own POST | Pass |
| F-3 | Six preset feeds (Emerging Threats, Spamhaus DROP, TOR SecOps, TOR Official, Feodo Tracker, Spamhaus DROP v6) with Subscribe | POST `/feeds/add` | Pass. All six previewed and cancelled; only Feodo Tracker (5 entries) was subscribed and removed |
| F-4 | "Subscribed" badge and Unsubscribe on presets (native `confirm`) | POST `/feeds/<id>/delete` | Pass |
| F-5 | Warnings about pfSense null route mode and Cisco 1,000 entries | Display | Pass |
| F-6 | Feed table: name, URL, interval, enabled, last fetch, status, IP count; configured count; empty state | Display | Pass |
| F-7 | Refresh now | POST `/feeds/<id>/refresh` | Pass |
| F-8 | Enable or disable | POST `/feeds/<id>/toggle` | Pass |
| F-9 | Edit modal: name, URL, interval; Save Changes, Cancel | POST `/feeds/<id>/edit` | Pass |
| F-10 | Delete modal: Delete, Cancel | POST `/feeds/<id>/delete` | Pass |

## DNS / Geo Blocks (`dns_blocks.html`, GET `/dns-blocks`)

| ID | Function | Request or behavior | Result |
|---|---|---|---|
| G-1 | Add DNS entry: domain, DNS server, interval (min 30, default 300) with seconds/minutes, Stale IP Cleanup, Enabled | POST `/dns-blocks/add` (`domain`, `dns_server`, `refresh_interval`, `refresh_unit`, `stale_cleanup`, `enabled`) | Fixed, then pass. Intervals under 30 minutes were refused by the form |
| G-2 | Entry table: domain, server, interval, enabled, last refresh, status, resolved IP count; configured count; empty state | Display | Pass |
| G-3 | Refresh now | POST `/dns-blocks/<id>/refresh` | Pass |
| G-4 | Enable or disable | POST `/dns-blocks/<id>/toggle` | Pass |
| G-5 | Edit modal: server, interval and unit, Stale IP Cleanup, Enabled (domain is not editable) | POST `/dns-blocks/<id>/edit` | Fixed, then pass (see G-1) |
| G-6 | Delete modal: Delete, Cancel | POST `/dns-blocks/<id>/delete` | Pass |
| G-7 | Geo section intro with ipdeny.com link and two platform warnings (shown when countries are available) | Display | Pass |
| G-8 | Geo refresh interval (60 to 86400, clamped, default 86400) | Sent with G-11 | Pass |
| G-9 | IPv4 and IPv6 checkboxes (IPv4 on) | Sent with G-11 | Pass for IPv4; IPv6 was not subscribed |
| G-10 | Country search by name or code | Client | Pass |
| G-11 | Enable a country from "Popular Countries" or "All Other Countries"; previews it and confirms in the "Confirm Subscription" dialog; cancel or a failed preview reverts the switch | POST `/geo-blocks/preview`, then POST `/geo-blocks/enable` `{country_code, refresh_interval, ip_versions}` | Pass (Vatican City, IPv4), removed afterwards |
| G-12 | Disable a country | POST `/geo-blocks/disable` `{country_code}` | Pass |
| G-13 | Errors and "select at least one IP version" (native `alert`); failed switch reverts | Client | Pass |
| G-14 | Enabled countries are highlighted | Display | Pass |

## Honey Pot (`honeypot.html`, GET `/honeypot?page=&search=`)

Not polled.

| ID | Function | Request or behavior | Result |
|---|---|---|---|
| H-1 | First-visit intro modal with "Got it", remembered in `localStorage` `honeypot-intro-seen` | Client | Pass |
| H-2 | Refresh button | Page reload | Pass |
| H-3 | Cards: total instances, active instances, 24h alerts, blocked IPs | Display | Pass |
| H-4 | SIEM forwarding badges (Elasticsearch, Syslog, or none) | Display | Pass |
| H-5 | Instance table: name, IP, services, status (Active, Waiting, Pending), registered, last alert, alert count; empty state | Display | Pass |
| H-6 | Add honeypot (opens the wizard) | See below | Pass |
| H-7 | Delete instance (native `confirm`) | POST `/honeypot/instances/<id>/delete` | Pass |
| H-8 | Alert history search and Clear; total count; pagination; empty state | GET `/honeypot` | Pass |
| H-9 | Click an alert row to expand or collapse detail | `_alert_detail.js` | Pass |
| H-10 | Blocked IPs table: IP, instance, service, blocked at, lateral movement and port scanner indicators; empty state | Display | Pass |
| H-11 | Unblock (native `confirm`) | POST `/honeypot/unblock/<ip>` | Pass |
| H-12 | Settings: block timeout (0 to 2592000, tooltip), staleness threshold (tooltip) | POST `/honeypot/settings` (`honeypot_timeout`, `honeypot_staleness_threshold`) | Pass |
| H-13 | Elasticsearch: enable, host, index, API key (blank keeps saved key), verify TLS | Same form (`elastic_*`) | Pass |
| H-14 | Elasticsearch Test Connection with result | POST `/honeypot/test-elasticsearch` | Pass for the failure message (no Elasticsearch server available) |
| H-15 | Syslog: enable, host, port, protocol (UDP, TCP, TCP+TLS), facility | Same form (`syslog_*`) | Pass |
| H-16 | Syslog Test Connection with result | POST `/honeypot/test-syslog` | Pass for the failure message (no syslog server available) |
| H-17 | Save Settings | POST `/honeypot/settings` | Pass |
| H-18 | Offline bundle status (size, build date) with Rebuild or Build Bundle; failure shows native `alert` | POST `/api/v1/honeypot/offline/build` | Pass. Bundle rebuilt; a failed build shows a toast |

### Add honeypot wizard (`_honeypot_wizard.html`)

Static backdrop. Step rail: Details, Services, Install, Connect.

| ID | Function | Request or behavior | Result |
|---|---|---|---|
| W-1 | Close button, Back (steps 2 and 4), Next / Create honeypot / Finish, inline error | Client | Pass |
| W-2 | Details: name, IP address, distribution (Ubuntu, Debian, RHEL family, CentOS 7, other) | Required check on Next | Pass |
| W-3 | Advanced: server address the honeypot connects to; warning when browsing on a local address | Client | Pass |
| W-4 | Services: 16 tiles with editable ports, selectable by click, Space or Enter; SSH port 22 warning; at least one required | Client | Pass |
| W-5 | Create honeypot | POST `/honeypot/instances/add` `{name, ip_address, services, server_url}` | Pass |
| W-6 | Install: distribution note, server address, offline bundle warning with "Build it now" | POST `/api/v1/honeypot/offline/build` | Pass. "Build it now" was hidden because the bundle exists; it calls the same function as H-18 |
| W-7 | Tabs: Install command, No network to server, Docker, pip, Token | Bootstrap pills | Pass |
| W-8 | Copy buttons for command, offline command, compose file, pip commands, token, config (works on plain HTTP) | Client | Pass |
| W-9 | Download bundle | GET `/honeypot/offline/bundle.tar.gz` | Pass |
| W-10 | Download `opencanary.conf` | Client blob | Pass |
| W-11 | View the config | Display | Pass |
| W-12 | Connect: waits for the first message, turns green | GET `/honeypot/instances/<id>/status` every 3 s | Pass (boot message sent with the instance token) |
| W-13 | Closing after creation reloads the page | Client | Pass |

## Devices (`devices.html`, GET `/devices`)

Not polled.

Device types: pfSense, Linux, Cisco IOS, Cisco ASA, Fortinet, Palo Alto, UniFi, Juniper SRX, Juniper MX, Check Point, AWS WAF, Azure NSG, GCP Firewall, OCI NSG.

| ID | Function | Request or behavior | Result |
|---|---|---|---|
| V-1 | Add Device button (header and empty state) | Opens the wizard | Pass |
| V-2 | Refresh All: test then sync each device, with per-card results; above the Summary_Threshold also devices on other card pages, with a progress line | POST `/devices/test/<id>`, POST `/devices/sync/<id>` | Pass (3 devices). The progress line above the Summary_Threshold was not exercised |
| V-3 | Summary: total, online, offline | Display | Pass |
| V-4 | Device card: icon, name, hostname, type, block method, status badge, hint naming the alias, ACL, group, list or IP set; above the Summary_Threshold the cards (with their Edit and Remove dialogs) are searched and paged, 24 per page | Display | Pass. Added the missing alias hint on pfSense floating rule cards |
| V-5 | Empty state | Display | Pass (throwaway instance) |
| V-6 | Test connectivity; result and status badge update | POST `/devices/test/<id>` | Pass |
| V-7 | Sync blocklist; inline result | POST `/devices/sync/<id>` | Pass |
| V-8 | Edit (modal, see below) | POST `/devices/edit/<id>` | Pass |
| V-9 | Remove modal with cleanup checkbox (label depends on type, on by default), Cancel, Remove, result, reload | POST `/devices/remove/<id>` `{cleanup}` | Pass |

### Add Device wizard (steps Type, Details, Setup)

| ID | Function | Request or behavior | Result |
|---|---|---|---|
| V-10 | Type cards for all 14 types with Alpha/Beta badges and size notes | Client | Pass |
| V-11 | Back, Next, Cancel, close; closing resets every field | Client | Fixed, then pass. Closing left the SHA-1 and setup checkboxes as set |
| V-12 | Friendly Name (required) and Hostname/IP (hidden for cloud types, derived from the name) | Client | Pass |
| V-13 | pfSense: username, password, block method (Floating Rule, Null Route) | Client | Pass |
| V-14 | Linux: SSH port, username, key text, password, sudo password | Client | Pass |
| V-15 | Cisco IOS and ASA: port, username, password, enable password, ACL or object group name | Client | Fields and required messages pass; no device of this type to connect to |
| V-16 | Fortinet and Palo Alto: protocol HTTPS (API port, key) or SSH (port, username, password), group name | Client | Fields and required messages pass; no device of this type to connect to |
| V-17 | UniFi: API port, username, password, list name | Client | Fields and required messages pass; no device of this type to connect to |
| V-18 | Juniper SRX and MX: port, username, password, group name, block method (Address Group, Null Route) | Client | Fields and required messages pass; no device of this type to connect to |
| V-19 | Check Point: API port, username, password, domain, group name | Client | Fields and required messages pass; no device of this type to connect to |
| V-20 | AWS WAF: access key, secret key, region, IP set name, scope, IPv4 and IPv6 set names | Client | Fields and required messages pass; no device of this type to connect to |
| V-21 | Azure NSG: tenant, client id, client secret, subscription, resource group, NSG name | Client | Fields and required messages pass; no device of this type to connect to |
| V-22 | GCP: service account JSON, project id, VPC network name | Client | Fields and required messages pass; no device of this type to connect to |
| V-23 | OCI: tenancy OCID, user OCID, PEM key, fingerprint, region, NSG OCID | Client | Fields and required messages pass; no device of this type to connect to |
| V-24 | Required-field messages (native `alert`) | Client | Pass |
| V-25 | "Old SSH device: allow SHA-1" checkbox (shown on every step) | `ssh_legacy` in the payload | Pass |
| V-26 | Credential validation with spinner, message and Retest | POST `/devices/validate-credentials` | Pass for the failure path (unreachable test address); a successful validation was not run |
| V-27 | Setup options: create floating rules now (pfSense floating rule only), sync existing blocklist | Client | Pass (validation response supplied by the test) |
| V-28 | Save Device, then setup with per-step results, then Done | POST `/devices/add-json`, POST `/settings/setup-device/<id>` `{create_floating_rules, sync_blocklist}` | Pass with an unreachable test device (validation response supplied by the test); removed afterwards |

### Edit Device modal (one per device)

Cancel, close and Save Changes on all types. Blank secrets keep the stored value.

| ID | Function | Request or behavior | Result |
|---|---|---|---|
| ED-1 | Friendly name, hostname | `friendly_name`, `hostname` | Pass |
| ED-2 | pfSense: username, password, block method with change warning and "Remove old rules" checkbox | `web_username`, `web_password`; a changed method is saved by script, then POST `/settings/switch-block-method/<id>` `{new_method, cleanup_old}`, with per-step results | Fixed, then pass. No alias name field existed, so pfSense could not be renamed. Rename and both method switches verified on the device |
| ED-3 | Cisco IOS and ASA: SSH port, username, password, enable password, ACL or group name | `ssh_*`, `enable_password`, `group_name` | Fields show and save on placeholder devices (throwaway instance); not tried on hardware |
| ED-4 | Juniper: SSH port, username, password, group name, block method | `ssh_*`, `group_name`, `block_method` | Fields show and save on placeholder devices (throwaway instance); not tried on hardware |
| ED-5 | Check Point: API port, username, password, group name | `api_port`, `ssh_*`, `group_name` | Fields show and save on placeholder devices (throwaway instance); not tried on hardware |
| ED-6 | Fortinet and Palo Alto: protocol, SSH port, username, password, group name | `connection_protocol`, `ssh_*`, `group_name` | Fields show and save on placeholder devices (throwaway instance); not tried on hardware |
| ED-7 | UniFi: API port, username, password, list name | `api_port`, `ssh_*`, `group_name` | Fields show and save on placeholder devices (throwaway instance); not tried on hardware |
| ED-8 | AWS WAF: access key, secret key, region, IP set names | `edit_aws_waf_*`, `cloud_region`, `cloud_resource_id`, `ipv4_group_name`, `ipv6_group_name` | Fields show and save on placeholder devices (throwaway instance); not tried on hardware |
| ED-9 | Azure: tenant, client id, secret, subscription, resource group, NSG name | `edit_azure_*`, `cloud_resource_id` | Fields show and save on placeholder devices (throwaway instance); not tried on hardware |
| ED-10 | GCP: service account JSON, project id, network name | `edit_gcp_*`, `cloud_resource_id` | Fields show and save on placeholder devices (throwaway instance); not tried on hardware |
| ED-11 | OCI: tenancy, user, key, fingerprint, region, NSG OCID | `edit_oci_*`, `cloud_region`, `cloud_resource_id` | Fields show and save on placeholder devices (throwaway instance); not tried on hardware |
| ED-12 | Linux and other types: SSH port, username, password, key text, key path, sudo password | `ssh_*`, `sudo_password` | Pass (live Linux and throwaway instance) |
| ED-13 | Verify device identity (non-cloud types) and legacy SHA-1 SSH (hidden for pfSense, UniFi, Check Point) | `verify_identity`, `ssh_legacy` | Pass |

## Settings (`templates/settings/`, GET `/settings/<section>`)

Each section has its own page: General (`/settings/general`: default object name, T-7, T-20), Engine and health checks (`engine`: T-4, T-5, T-6, T-8 to T-10), Security (`security`: T-1, T-2, and a warning while `SECRET_KEY` is not set), Users (`users`: T-11 to T-14, with a Role select of SOC Operator, Privileged SOC Operator, Honeypot Admin and Admin), Single sign-on (`sso`: connections, with one group list per Role and a default access, the "Make SSO the primary sign-in" switch, which the add and edit forms also offer as a checkbox, and a "Not saved" box in the form when a submission is refused), Honeypot (`honeypot`: T-3) and API (`api`: T-15 to T-19). A saved form returns to its section. A SOC Operator and a Privileged SOC Operator have only `/settings/account`, which changes their own password. A Honeypot Admin has Account and Honeypot.

## Roles

A control is drawn only for a Role that can use it.

| Controls | Lowest Role |
|---|---|
| Dashboard honeypot tabs | SOC Operator |
| Honey Pot page (H-1 to H-3, H-5, H-6, H-8 to H-10, bundle status in H-18), wizard (W-1 to W-13), token extend and regenerate, token warnings | Privileged SOC Operator |
| H-4, H-7, H-11 to H-17, Rebuild and Build Bundle (H-18, W-6), Dashboard honeypot unblock, T-3 | Honeypot Admin |

| ID | Function | Request or behavior | Result |
|---|---|---|---|
| T-1 | Connection security switches: verify TLS, verify SSH host keys, legacy SHA-1 SSH; Save | POST `/settings/connection-security` | Pass |
| T-2 | Forget saved SSH host keys (native `confirm`) | POST `/settings/forget-host-keys` | Dialog shown and cancelled; host keys were not forgotten |
| T-3 | Honeypot server address; Save | POST `/settings/honeypot-server` | Pass |
| T-4 | Monitor Interval with help text | POST `/settings/update` | Pass |
| T-5 | Concurrency Limit with tooltip and help text | POST `/settings/update` | Pass |
| T-6 | Save Settings (Application Settings card) | POST `/settings/update` | Pass |
| T-7 | Protected IP ranges: list, add (button or Enter), remove, result message | GET `/settings/protected-ranges`, POST `.../add`, POST `.../remove` | Pass |
| T-8 | "Engine and health checks" card: every other engine setting with label, unit, explanation, default and range | Fields belong to `app-settings-form` | Pass |
| T-9 | Save Settings (engine card) | POST `/settings/update` | Pass |
| T-10 | Retry all failures, with result | POST `/api/retry` `{scope:"all"}` | Pass |
| T-11 | User table with "you" badge; loading, empty and error states | GET `/users` | Pass; the error state was not forced |
| T-12 | Add User modal: username (min 3), password (min 10) | POST `/users/add` | Pass |
| T-13 | Change Password modal; current password only for own account | POST `/users/change-password` | Pass |
| T-14 | Remove user, not yourself (native `confirm`; failure native `alert`) | POST `/users/remove` | Pass |
| T-15 | Generate API key: name, Create, Cancel | POST `/api/v1/keys` | Pass |
| T-16 | New key shown once with Copy | Client | Pass |
| T-17 | API key table: name, prefix, created by, created, last used; loading, empty and error states | GET `/api/v1/keys` | Pass; the error state was not forced |
| T-18 | Delete API key (native `confirm`; failure native `alert`) | DELETE `/api/v1/keys/<id>` | Pass |
| T-19 | API usage examples with the server's address | Display | Pass |
| T-20 | Animations switch (General, "Appearance" card), off by default, for all users; off: no entrance fade-in, hover movement, transitions, modal, tab or collapse fades, login or welcome animations. Loading spinners still turn. Reduced motion still applies when on. Changes are audited | POST `/settings/animations` | Automated test |

## About (`about.html`, GET `/about`)

| ID | Function | Request or behavior | Result |
|---|---|---|---|
| B-1 | Logo, name, version, description | Display | Pass |
| B-2 | Feature cards, Quick Start, other products; entrance animation when Animations is on (T-20) | Display | Pass |
| B-3 | Lab Edition disclaimer | Display | Pass |

## Native popups to replace (task 30.4)

No template calls `prompt`.

| Template | `confirm` | `alert` |
|---|---|---|
| `dashboard.html` | D-8, D-11, D-18 | none |
| `_dashboard_honeypot.html` | DH-4 | DH-4 |
| `operations.html` | O-3, O-4 | none |
| `feeds.html` | F-4 | none |
| `dns_blocks.html` | none | G-13 (5 calls) |
| `honeypot.html` | H-7, H-11 | none |
| `_honeypot_wizard.html` | none | H-18, W-6 (1 shared call) |
| `devices.html` | none | V-24 (13 calls) |
| `settings.html` | T-2, T-14, T-18 | T-14 (2 calls), T-18 |

## Existing defects seen while recording

These controls are drawn today but have no effect or a side effect. They are recorded so verification does not count them as regressions. Those marked Fixed were fixed later.

| ID | Observation |
|---|---|
| X-1 | Fixed. ED-8 to ED-11: new cloud credential values were not saved. The server now merges the `edit_*` inputs into the stored credentials; a blank input keeps the stored value. |
| X-2 | Fixed. ED-2: the "Remove old rules from pfSense" checkbox was not submitted, and a method change only updated the stored value. The dialog now calls the switch route, and `/devices/edit` no longer changes a pfSense block method. |
| X-3 | Fixed. S-11 and T-13 both used the id `changePasswordModal`. The forced dialog in `base.html` is now `forcePasswordModal`. |

## Routes with no Web UI control

`/dashboard/refresh`, `/dashboard/refresh-all`, `/devices/add` (form post), `/settings/engine-config`, `/settings/floating-rule/<id>`, `/settings/sync/<id>`, `/api/operations/<operation_id>` are not called from any template. They are outside this inventory's verification.

## Layout hand check at 1280 px (Requirement 27.4)

`tests/test_engine_ui_layouts.py` measures the Dashboard, Operations, Devices, Settings and Honey Pot pages with 1, 10, 100 and 1,000 fake devices in a headless browser. Check by hand, at a viewport 1280 px wide, what it does not cover. Use long device names and an IPv6 address.

| ID | Check | Result |
|---|---|---|
| LC-1 | Dashboard, Blocklist tab: the Actions column is visible and no badge or button overlaps, with 1 and 10 devices (badges) and 100 and 1,000 (count bars) | Pass at 1280 px (1, 10, 100, 1,000 devices, throwaway instance, and live) |
| LC-2 | Dashboard, Honeypot blocked IPs and HoneyPot Alerts tabs (shown only after a click) | Pass at 1280 px (live and throwaway instance) |
| LC-3 | Dashboard, selection bar at the bottom with rows selected | Pass at 1280 px (live and throwaway instance) |
| LC-4 | Dashboard count drill-down dialog | Pass at 1280 px (live and throwaway instance) |
| LC-5 | Operations: device rows and item drill-down below the list; Audit log tab | Pass at 1280 px (live and throwaway instance) |
| LC-6 | Devices: long names are cut with "..." inside their card and show in full on hover; Add and Edit Device dialogs | Pass at 1280 px (1, 10, 100, 1,000 devices, throwaway instance, and live) |
