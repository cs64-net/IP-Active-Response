CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL
);
CREATE TABLE block_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT UNIQUE NOT NULL,
    added_by TEXT NOT NULL,
    added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    note TEXT DEFAULT ''
);
CREATE TABLE managed_devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname TEXT NOT NULL,
    device_type TEXT NOT NULL CHECK(device_type IN (
        'pfsense', 'linux', 'cisco_ios', 'cisco_asa',
        'fortinet', 'palo_alto', 'unifi',
        'aws_waf', 'azure_nsg', 'gcp_firewall', 'oci_nsg',
        'juniper_srx', 'juniper_mx', 'checkpoint'
    )),
    status TEXT DEFAULT 'unknown',
    last_checked TIMESTAMP,
    web_username TEXT,
    web_password TEXT,
    block_method TEXT CHECK(block_method IN (
        'null_route', 'floating_rule', 'alias_only', 'cloud_api', 'address_group'
    )),
    ssh_port INTEGER DEFAULT 22,
    ssh_username TEXT,
    ssh_password TEXT,
    ssh_key_path TEXT,
    friendly_name TEXT DEFAULT '',
    ssh_key TEXT DEFAULT '',
    sudo_password TEXT DEFAULT '',
    enable_password TEXT DEFAULT '',
    group_name TEXT DEFAULT 'SOC_BLOCKLIST',
    api_port INTEGER DEFAULT 443,
    cloud_credentials TEXT DEFAULT '',
    cloud_region TEXT DEFAULT '',
    cloud_resource_id TEXT DEFAULT '',
    connection_protocol TEXT DEFAULT 'ssh',
    ipv4_group_name TEXT DEFAULT '',
    ipv6_group_name TEXT DEFAULT ''
, verify_identity INTEGER DEFAULT 0, ssh_legacy INTEGER DEFAULT 0, offline_since TIMESTAMP, next_check_at TIMESTAMP, last_scheduled_check_at TIMESTAMP, check_delay INTEGER DEFAULT 0, release_delay INTEGER DEFAULT 0, release_not_before TIMESTAMP, last_attempt_at TIMESTAMP, recovery_pending INTEGER DEFAULT 0, decommissioning INTEGER DEFAULT 0);
CREATE TABLE push_statuses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    block_entry_id INTEGER NOT NULL REFERENCES block_entries(id) ON DELETE CASCADE,
    device_id INTEGER NOT NULL REFERENCES managed_devices(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK(status IN ('pending', 'in_progress', 'success', 'failed', 'retrying')),
    error_message TEXT,
    retry_count INTEGER DEFAULT 0,
    pushed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, exclude_reason TEXT, cleared INTEGER DEFAULT 0, note TEXT,
    UNIQUE(block_entry_id, device_id)
);
CREATE TABLE app_settings (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    monitor_interval INTEGER DEFAULT 300,
    default_block_method TEXT DEFAULT 'floating_rule',
    protected_ranges TEXT DEFAULT '',
    concurrency_limit INTEGER DEFAULT 10,
    max_retry_attempts INTEGER DEFAULT 3,
    retry_backoff_base INTEGER DEFAULT 30,
    reconciliation_interval INTEGER DEFAULT 900,
    audit_retention_days INTEGER DEFAULT 90
, honeypot_timeout INTEGER DEFAULT 86400, honeypot_staleness_threshold INTEGER DEFAULT 3600, elastic_enabled INTEGER DEFAULT 0, elastic_host TEXT, elastic_index TEXT DEFAULT 'honeypot-alerts', elastic_api_key TEXT, elastic_tls_verify INTEGER DEFAULT 1, syslog_enabled INTEGER DEFAULT 0, syslog_host TEXT, syslog_port INTEGER DEFAULT 514, syslog_protocol TEXT DEFAULT 'udp', syslog_facility TEXT DEFAULT 'local0', verify_tls INTEGER DEFAULT 0, verify_ssh_host_key INTEGER DEFAULT 0, ssh_legacy_algorithms INTEGER DEFAULT 0, honeypot_server_url TEXT DEFAULT '', offline_max_check_interval INTEGER DEFAULT 3600, full_resync_after_offline_hours INTEGER DEFAULT 24, status_summary_threshold INTEGER DEFAULT 20);
CREATE TABLE operation_queue (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    operation_id TEXT NOT NULL,
    device_id INTEGER NOT NULL REFERENCES managed_devices(id),
    action TEXT NOT NULL CHECK(action IN ('add', 'remove')),
    ip_addresses TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK(status IN ('pending', 'in_progress', 'completed', 'failed', 'cancelled')),
    attempt_count INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    next_retry_at TIMESTAMP,
    error_message TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    started_at TIMESTAMP,
    completed_at TIMESTAMP,
    source TEXT DEFAULT 'api'
, pending_ips TEXT, held INTEGER DEFAULT 0, failure_kind TEXT, ip_errors TEXT, ip_count INTEGER, remaining_count INTEGER, superseded_count INTEGER DEFAULT 0, ip_notes TEXT);
CREATE INDEX idx_opq_status ON operation_queue(status);
CREATE INDEX idx_opq_operation_id ON operation_queue(operation_id);
CREATE INDEX idx_opq_device_id ON operation_queue(device_id);
CREATE INDEX idx_opq_next_retry ON operation_queue(next_retry_at);
CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    event_type TEXT NOT NULL,
    user TEXT,
    action TEXT NOT NULL,
    target_ips TEXT,
    device_id INTEGER,
    operation_id TEXT,
    details TEXT,
    FOREIGN KEY (device_id) REFERENCES managed_devices(id) ON DELETE SET NULL
);
CREATE INDEX idx_audit_timestamp ON audit_log(timestamp);
CREATE INDEX idx_audit_event_type ON audit_log(event_type);
CREATE INDEX idx_audit_operation_id ON audit_log(operation_id);
CREATE TABLE feeds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    url TEXT UNIQUE NOT NULL,
    refresh_interval INTEGER NOT NULL DEFAULT 3600,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_fetch_time TIMESTAMP,
    last_fetch_status TEXT DEFAULT 'pending',
    last_fetch_ip_count INTEGER DEFAULT 0,
    last_fetch_duration REAL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE feed_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_id INTEGER NOT NULL REFERENCES feeds(id) ON DELETE CASCADE,
    ip_address TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(feed_id, ip_address)
);
CREATE INDEX idx_feed_entries_feed_id ON feed_entries(feed_id);
CREATE INDEX idx_feed_entries_ip ON feed_entries(ip_address);
CREATE TABLE api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_used_at TIMESTAMP,
    is_active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE honeypot_instances (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    ip_address TEXT UNIQUE NOT NULL,
    services TEXT NOT NULL DEFAULT '[]',
    token_hash TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    registered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_alert_at TIMESTAMP,
    alert_count INTEGER DEFAULT 0
, service_ports TEXT DEFAULT '{}', server_url TEXT DEFAULT '');
CREATE TABLE honeypot_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    attacker_ip TEXT NOT NULL,
    service_name TEXT NOT NULL,
    instance_id INTEGER NOT NULL REFERENCES honeypot_instances(id) ON DELETE CASCADE,
    alert_timestamp TIMESTAMP NOT NULL,
    received_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    status TEXT NOT NULL DEFAULT 'processed'
        CHECK(status IN ('processed', 'blocked', 'skipped_protected', 'skipped_invalid', 'updated')),
    raw_payload TEXT
);
CREATE INDEX idx_honeypot_alerts_ip ON honeypot_alerts(attacker_ip);
CREATE INDEX idx_honeypot_alerts_instance ON honeypot_alerts(instance_id);
CREATE INDEX idx_honeypot_alerts_timestamp ON honeypot_alerts(received_at);
CREATE TABLE honeypot_block_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL,
    instance_id INTEGER NOT NULL REFERENCES honeypot_instances(id) ON DELETE CASCADE,
    service_name TEXT NOT NULL,
    blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    lateral_movement INTEGER DEFAULT 0,
    port_scanner INTEGER DEFAULT 0,
    UNIQUE(ip_address, instance_id, service_name)
);
CREATE INDEX idx_honeypot_blocks_ip ON honeypot_block_entries(ip_address);
CREATE TABLE dns_block_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT UNIQUE NOT NULL,
    dns_server TEXT NOT NULL,
    refresh_interval INTEGER NOT NULL DEFAULT 300,
    stale_cleanup INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_refresh_time TIMESTAMP,
    last_refresh_status TEXT DEFAULT 'pending',
    last_refresh_ip_count INTEGER DEFAULT 0,
    last_refresh_duration REAL,
    consecutive_failures INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE dns_resolved_ips (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dns_block_entry_id INTEGER NOT NULL REFERENCES dns_block_entries(id) ON DELETE CASCADE,
    ip_address TEXT NOT NULL,
    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(dns_block_entry_id, ip_address)
);
CREATE INDEX idx_dns_resolved_ips_entry_id ON dns_resolved_ips(dns_block_entry_id);
CREATE INDEX idx_dns_resolved_ips_ip ON dns_resolved_ips(ip_address);
CREATE INDEX idx_push_statuses_device_status ON push_statuses(device_id, status);
CREATE INDEX idx_opq_dispatch ON operation_queue(status, held, next_retry_at);
CREATE INDEX idx_opq_device_status ON operation_queue(device_id, status);
CREATE TABLE linux_tag_backlog (
                   device_id INTEGER NOT NULL REFERENCES managed_devices(id) ON DELETE CASCADE,
                   ip_address TEXT NOT NULL,
                   PRIMARY KEY (device_id, ip_address)
               );
