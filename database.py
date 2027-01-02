"""SQLite database initialization and connection helpers for SOC IP Blocker."""

import json
import logging
import os
import re
import secrets
import sqlite3
import threading
from contextlib import contextmanager

from werkzeug.security import check_password_hash, generate_password_hash

from clients import vendors
from config import Config
from services import clock, lifetime, stored_secrets
from services.ip_validation import parse_network

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    role TEXT NOT NULL DEFAULT 'soc_operator'
        CHECK (role IN ('admin', 'honeypot_admin', 'privileged_soc_operator', 'soc_operator'))
);

CREATE TABLE IF NOT EXISTS block_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT UNIQUE NOT NULL,
    added_by TEXT NOT NULL,
    added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    note TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS managed_devices (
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
);

CREATE TABLE IF NOT EXISTS push_statuses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    block_entry_id INTEGER NOT NULL REFERENCES block_entries(id) ON DELETE CASCADE,
    device_id INTEGER NOT NULL REFERENCES managed_devices(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK(status IN ('pending', 'in_progress', 'success', 'failed', 'retrying')),
    error_message TEXT,
    retry_count INTEGER DEFAULT 0,
    pushed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(block_entry_id, device_id)
);

CREATE TABLE IF NOT EXISTS app_settings (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    monitor_interval INTEGER DEFAULT 300,
    default_block_method TEXT DEFAULT 'floating_rule',
    protected_ranges TEXT DEFAULT '',
    concurrency_limit INTEGER DEFAULT 10,
    max_retry_attempts INTEGER DEFAULT 3,
    retry_backoff_base INTEGER DEFAULT 30,
    reconciliation_interval INTEGER DEFAULT 900,
    audit_retention_days INTEGER DEFAULT 90
);

CREATE TABLE IF NOT EXISTS operation_queue (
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
);

CREATE INDEX IF NOT EXISTS idx_opq_status ON operation_queue(status);
CREATE INDEX IF NOT EXISTS idx_opq_operation_id ON operation_queue(operation_id);
CREATE INDEX IF NOT EXISTS idx_opq_device_id ON operation_queue(device_id);
CREATE INDEX IF NOT EXISTS idx_opq_next_retry ON operation_queue(next_retry_at);

CREATE TABLE IF NOT EXISTS audit_log (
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

CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_event_type ON audit_log(event_type);
CREATE INDEX IF NOT EXISTS idx_audit_operation_id ON audit_log(operation_id);

CREATE TABLE IF NOT EXISTS feeds (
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

CREATE TABLE IF NOT EXISTS feed_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_id INTEGER NOT NULL REFERENCES feeds(id) ON DELETE CASCADE,
    ip_address TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(feed_id, ip_address)
);

CREATE INDEX IF NOT EXISTS idx_feed_entries_feed_id ON feed_entries(feed_id);
CREATE INDEX IF NOT EXISTS idx_feed_entries_ip ON feed_entries(ip_address);

-- AUTOINCREMENT: a removed connection's ID must never name another one, since
-- sessions, redirect addresses and secret ciphertext refer to it
CREATE TABLE IF NOT EXISTS sso_connections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    preset TEXT NOT NULL CHECK (preset IN ('entra', 'cloudflare', 'generic')),
    enabled INTEGER NOT NULL DEFAULT 0,
    issuer TEXT NOT NULL,
    client_id TEXT NOT NULL,
    secret_enc TEXT NOT NULL DEFAULT '',
    scopes TEXT NOT NULL,
    group_claim TEXT NOT NULL DEFAULT 'groups',
    default_access TEXT NOT NULL DEFAULT 'none'
        CHECK (default_access IN ('none', 'soc_operator', 'privileged_soc_operator', 'honeypot_admin', 'admin')),
    -- Raised on disable, so sessions from before stay ended after a new enable
    generation INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sso_group_mappings (
    connection_id INTEGER NOT NULL REFERENCES sso_connections(id) ON DELETE CASCADE,
    group_value TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'honeypot_admin', 'privileged_soc_operator', 'soc_operator')),
    PRIMARY KEY (connection_id, group_value)
);
CREATE TABLE IF NOT EXISTS sso_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    connection_id INTEGER NOT NULL REFERENCES sso_connections(id) ON DELETE CASCADE,
    subject TEXT NOT NULL,
    name TEXT,
    email TEXT,
    role TEXT NOT NULL CHECK (role IN ('admin', 'honeypot_admin', 'privileged_soc_operator', 'soc_operator')),
    last_login_at TIMESTAMP,
    UNIQUE (connection_id, subject)
);
CREATE TABLE IF NOT EXISTS sso_requests (
    state TEXT PRIMARY KEY,
    connection_id INTEGER NOT NULL REFERENCES sso_connections(id) ON DELETE CASCADE,
    nonce TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    browser TEXT NOT NULL,
    test INTEGER NOT NULL DEFAULT 0,
    expires_at TIMESTAMP NOT NULL
);
-- Token columns hold vault ciphertext
CREATE TABLE IF NOT EXISTS slack_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 0,
    bot_token TEXT NOT NULL DEFAULT '',
    app_token TEXT NOT NULL DEFAULT '',
    notify_channel TEXT NOT NULL DEFAULT '',
    allowed_members TEXT NOT NULL DEFAULT '',
    command_channel TEXT NOT NULL DEFAULT '',
    notify INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_used_at TIMESTAMP,
    is_active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS honeypot_instances (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    ip_address TEXT UNIQUE NOT NULL,
    services TEXT NOT NULL DEFAULT '[]',
    token_hash TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    registered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_alert_at TIMESTAMP,
    alert_count INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS honeypot_alerts (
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

CREATE INDEX IF NOT EXISTS idx_honeypot_alerts_ip ON honeypot_alerts(attacker_ip);
CREATE INDEX IF NOT EXISTS idx_honeypot_alerts_instance ON honeypot_alerts(instance_id);
CREATE INDEX IF NOT EXISTS idx_honeypot_alerts_timestamp ON honeypot_alerts(received_at);

CREATE TABLE IF NOT EXISTS honeypot_block_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL,
    instance_id INTEGER NOT NULL REFERENCES honeypot_instances(id) ON DELETE CASCADE,
    service_name TEXT NOT NULL,
    blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    lateral_movement INTEGER DEFAULT 0,
    port_scanner INTEGER DEFAULT 0,
    UNIQUE(ip_address, instance_id, service_name)
);

CREATE INDEX IF NOT EXISTS idx_honeypot_blocks_ip ON honeypot_block_entries(ip_address);

CREATE TABLE IF NOT EXISTS dns_block_entries (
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

CREATE TABLE IF NOT EXISTS dns_resolved_ips (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dns_block_entry_id INTEGER NOT NULL REFERENCES dns_block_entries(id) ON DELETE CASCADE,
    ip_address TEXT NOT NULL,
    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(dns_block_entry_id, ip_address)
);

CREATE INDEX IF NOT EXISTS idx_dns_resolved_ips_entry_id ON dns_resolved_ips(dns_block_entry_id);
CREATE INDEX IF NOT EXISTS idx_dns_resolved_ips_ip ON dns_resolved_ips(ip_address);
"""

# Columns added for the engine scale review: (table, column, definition)
ENGINE_COLUMNS = (
    ("operation_queue", "pending_ips", "TEXT"),
    ("managed_devices", "pending_name", "TEXT"),
    ("managed_devices", "previous_name", "TEXT"),
    ("managed_devices", "rename_state", "TEXT"),
    ("operation_queue", "held", "INTEGER DEFAULT 0"),
    ("operation_queue", "failure_kind", "TEXT"),
    ("operation_queue", "ip_errors", "TEXT"),
    ("operation_queue", "ip_count", "INTEGER"),
    ("operation_queue", "remaining_count", "INTEGER"),
    ("operation_queue", "superseded_count", "INTEGER DEFAULT 0"),
    ("push_statuses", "exclude_reason", "TEXT"),
    ("push_statuses", "cleared", "INTEGER DEFAULT 0"),
    ("push_statuses", "note", "TEXT"),
    ("operation_queue", "ip_notes", "TEXT"),
    ("operation_queue", "dismissed_at", "TIMESTAMP"),
    ("managed_devices", "offline_since", "TIMESTAMP"),
    ("managed_devices", "next_check_at", "TIMESTAMP"),
    ("managed_devices", "last_scheduled_check_at", "TIMESTAMP"),
    ("managed_devices", "check_delay", "INTEGER DEFAULT 0"),
    ("managed_devices", "release_delay", "INTEGER DEFAULT 0"),
    ("managed_devices", "release_not_before", "TIMESTAMP"),
    ("managed_devices", "last_attempt_at", "TIMESTAMP"),
    ("managed_devices", "recovery_pending", "INTEGER DEFAULT 0"),
    ("managed_devices", "decommissioning", "INTEGER DEFAULT 0"),
    ("app_settings", "offline_max_check_interval", "INTEGER DEFAULT 3600"),
    ("app_settings", "full_resync_after_offline_hours", "INTEGER DEFAULT 24"),
    ("app_settings", "status_summary_threshold", "INTEGER DEFAULT 20"),
    ("managed_devices", "last_full_push_at", "TIMESTAMP"),
    ("app_settings", "full_resync_interval_hours", "INTEGER DEFAULT 24"),
    ("app_settings", "check_timeout", "INTEGER DEFAULT 10"),
    ("app_settings", "offline_failure_threshold", "INTEGER DEFAULT 1"),
    ("managed_devices", "failed_checks", "INTEGER DEFAULT 0"),
    ("app_settings", "feed_warning_threshold", "INTEGER DEFAULT 500"),
    ("app_settings", "default_object_name", "TEXT DEFAULT 'SOC_BLOCKLIST'"),
    ("managed_devices", "protected_addresses", "TEXT DEFAULT ''"),
    # Marks that the pfSense names below have been set
    ("app_settings", "pfsense_names_kept", "INTEGER DEFAULT 1"),
    # Non-secret JSON settings of the vendor module types (clients/vendors)
    ("managed_devices", "vendor_settings", "TEXT DEFAULT ''"),
)


def _table_exists(conn, name):
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
    ).fetchone() is not None


def _seed_device_records(conn):
    """Record every IP that may be on a device, when upgrading an older database.

    This runs once per database, so it errs towards too many records: removing
    an absent IP does nothing, while a missing record leaves a block on a device
    that nothing will remove. Only a ``success`` push status with no outstanding
    removal gives a confirmed record.

    A push status alone is not enough. A failed Sync overwrites ``success`` with
    ``failed``, unblocking deletes the status, and Clear Stats deletes every
    status that is not ``success``. The queue rows, which earlier versions never
    purge, cover those cases.

    A pfSense device keeps null routes and the alias in separate places, and a
    method switch could leave entries under the old one. Its records therefore
    name both methods, and a completed removal, which ran under one of them,
    does not drop an IP from the add history.
    """
    pfsense = {device_id for (device_id,) in conn.execute(
        "SELECT id FROM managed_devices WHERE device_type = 'pfsense'")}
    records = {}  # (device_id, ip) -> confirmed
    last_add = {}  # (device_id, ip) -> latest time an add row was active
    last_removed = {}  # (device_id, ip) -> latest start of a completed removal
    outstanding = set()  # (device_id, ip) of removals that did not complete
    linux_removals = set()
    skipped = set()

    def keys(device_id, values):
        for value in values:
            try:
                yield device_id, str(parse_network(value))
            except ValueError:  # never send such a value to a device
                skipped.add(repr(value))

    def stored_list(text):
        try:
            values = json.loads(text)
        except (TypeError, ValueError):
            values = None
        if not isinstance(values, list):
            skipped.add(repr(text))
            return []
        return values

    for device_id, ip, status in conn.execute(
        """SELECT ps.device_id, be.ip_address, ps.status
           FROM push_statuses ps
           JOIN block_entries be ON be.id = ps.block_entry_id
           JOIN managed_devices d ON d.id = ps.device_id"""
    ):
        for key in keys(device_id, [ip]):
            records[key] = records.get(key, False) or status == "success"

    for (device_id, device_type, action, status, all_ips, pending_ips, superseded,
         created_at, started_at, completed_at) in conn.execute(
        """SELECT q.device_id, d.device_type, q.action, q.status, q.ip_addresses,
                  q.pending_ips, q.superseded_count,
                  q.created_at, q.started_at, q.completed_at
           FROM operation_queue q JOIN managed_devices d ON d.id = q.device_id"""
    ):
        if action == "add":
            active = max(str(t or "") for t in (created_at, started_at, completed_at))
            for key in keys(device_id, stored_list(all_ips)):
                last_add[key] = max(active, last_add.get(key, ""))
        elif status == "completed":
            # A compacted row completed without removing its superseded IPs
            if started_at and not superseded:
                for key in keys(device_id, stored_list(all_ips)):
                    last_removed[key] = max(str(started_at), last_removed.get(key, ""))
        else:
            remaining = stored_list(all_ips if pending_ips is None else pending_ips)
            for key in keys(device_id, remaining):
                outstanding.add(key)
                if device_type == "linux" and status != "cancelled":
                    linux_removals.add(key)

    # Except on pfSense, an add stays undone only if a removal started strictly after it. One batch
    # stamps all its rows with the same start, so a tie counts as still present.
    # A listed IP is recorded regardless: a removal row can complete without
    # having sent an IP that was blocked again in the meantime.
    listed = {key for (ip,) in conn.execute("SELECT ip_address FROM block_entries")
              for key in keys(None, [ip])}
    for key, active in last_add.items():
        if (key[0] in pfsense or (None, key[1]) in listed
                or not last_removed.get(key, "") > active):
            records.setdefault(key, False)

    # Routes still waiting for their ownership tag are on the device
    for device_id, ip in conn.execute(
        """SELECT b.device_id, b.ip_address FROM linux_tag_backlog b
           JOIN managed_devices d ON d.id = b.device_id"""
    ).fetchall():
        for key in keys(device_id, [ip]):
            records.setdefault(key, False)

    records.update(dict.fromkeys(outstanding, False))

    both = json.dumps(["null_route", "floating_rule"])
    conn.executemany(
        "INSERT INTO device_records (device_id, ip, confirmed, methods, seeded) "
        "VALUES (?, ?, ?, ?, 1)",
        ((device_id, ip, int(confirmed), both if device_id in pfsense else None)
         for (device_id, ip), confirmed in records.items()),
    )
    conn.executemany(
        "INSERT OR IGNORE INTO linux_tag_backlog (device_id, ip_address) VALUES (?, ?)",
        linux_removals,
    )
    if skipped:
        logging.getLogger(__name__).warning(
            "No device record for unreadable or unsafe values: %s", ", ".join(sorted(skipped)))


def _create_device_tables(conn):
    """Create ``device_records`` and ``failed_items``, seeding them on upgrade.

    The seeding happens only in the transaction that creates ``device_records``.
    It marks its records ``seeded``. A database seeded before that column existed
    gets the mark once, when the column is added, on the unconfirmed records that
    are pending removals.
    """
    seed = not _table_exists(conn, "device_records")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS device_records (
               device_id INTEGER NOT NULL REFERENCES managed_devices(id) ON DELETE CASCADE,
               ip TEXT NOT NULL,
               confirmed INTEGER NOT NULL DEFAULT 0,
               methods TEXT,
               PRIMARY KEY (device_id, ip)
           )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS failed_items (
               device_id INTEGER NOT NULL REFERENCES managed_devices(id) ON DELETE CASCADE,
               ip TEXT NOT NULL,
               action TEXT NOT NULL CHECK(action IN ('add', 'remove')),
               kind TEXT NOT NULL,
               message TEXT,
               operation_id TEXT,
               failed_at TIMESTAMP,
               resolved_at TIMESTAMP,
               dismissed_at TIMESTAMP,
               PRIMARY KEY (device_id, ip, action)
           )"""
    )
    # IPs left off a device because they cover a protected address (Requirement 22)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS lockout_skips (
               device_id INTEGER NOT NULL REFERENCES managed_devices(id) ON DELETE CASCADE,
               ip TEXT NOT NULL,
               address TEXT NOT NULL,
               PRIMARY KEY (device_id, ip)
           )"""
    )
    columns = {row[1] for row in conn.execute("PRAGMA table_info(device_records)")}
    if "updated_at" not in columns:
        conn.execute("ALTER TABLE device_records ADD COLUMN updated_at TIMESTAMP")
    if "seeded" not in columns:
        conn.execute("ALTER TABLE device_records ADD COLUMN seeded INTEGER DEFAULT 0")
        if not seed:
            conn.execute(
                """UPDATE device_records SET seeded = 1
                   WHERE confirmed = 0
                     AND (device_id IN (SELECT id FROM managed_devices WHERE decommissioning = 1)
                          OR ip NOT IN (SELECT ip_address FROM block_entries))"""
            )
    if not seed:
        return

    _seed_device_records(conn)

    # Left by the held-row model, which kept these on push statuses and queue rows
    conn.execute(
        """INSERT OR IGNORE INTO failed_items (device_id, ip, action, kind, message, failed_at)
           SELECT ps.device_id, be.ip_address, 'add', ps.exclude_reason,
                  ps.error_message, ps.pushed_at
           FROM push_statuses ps
           JOIN block_entries be ON be.id = ps.block_entry_id
           JOIN managed_devices d ON d.id = ps.device_id
           WHERE ps.exclude_reason IS NOT NULL AND ps.status != 'success'"""
    )
    conn.execute(
        """UPDATE operation_queue
           SET status = 'cancelled', failure_kind = 'offline',
               error_message = 'device offline', next_retry_at = NULL,
               completed_at = CURRENT_TIMESTAMP
           WHERE held = 1 AND status IN ('pending', 'in_progress', 'failed')"""
    )


def _migrate_engine_schema(conn):
    """Add the engine columns and indexes and fill them for existing rows.

    Additive and idempotent. Runs in one transaction, which the caller commits.
    """
    conn.commit()
    conn.execute("BEGIN IMMEDIATE")

    added = set()
    for table, column, definition in ENGINE_COLUMNS:
        if column not in {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
            added.add(column)

    # A person also wants an IP that a feed, DNS entry or honeypot listed first
    if "manual_hold" not in {row[1] for row in conn.execute("PRAGMA table_info(block_entries)")}:
        conn.execute("ALTER TABLE block_entries ADD COLUMN manual_hold INTEGER DEFAULT 0")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_push_statuses_device_status ON push_statuses(device_id, status)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_opq_dispatch ON operation_queue(status, held, next_retry_at)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_opq_device_status ON operation_queue(device_id, status)"
    )
    # Few statuses carry a note, and the operations page reads them on each poll
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_push_statuses_noted ON push_statuses(device_id) "
        "WHERE note <> ''"
    )
    # List views (Requirement 24)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user)")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_opq_created ON operation_queue(created_at, id)"
    )

    conn.execute(
        """UPDATE operation_queue
           SET ip_count = CASE WHEN json_valid(ip_addresses)
                               THEN json_array_length(ip_addresses) ELSE 0 END
           WHERE ip_count IS NULL"""
    )
    conn.execute(
        """UPDATE operation_queue
           SET remaining_count = CASE status WHEN 'completed' THEN 0 ELSE ip_count END
           WHERE remaining_count IS NULL"""
    )
    # Terminal rows from the previous version, classified with its keyword list
    conn.execute(
        """UPDATE operation_queue
           SET failure_kind = CASE
               WHEN instr(lower(error_message), 'authentication')
                 OR instr(lower(error_message), 'auth fail')
                 OR instr(lower(error_message), 'login fail')
                 OR instr(lower(error_message), '401')
                 OR instr(lower(error_message), '403')
                 OR instr(lower(error_message), 'permission denied') THEN 'auth'
               WHEN instr(lower(error_message), 'invalid config') THEN 'config'
               WHEN instr(lower(error_message), 'capacity limit reached')
                 OR instr(lower(error_message), 'networkaclentry') THEN 'capacity'
               ELSE 'rejected'
           END
           WHERE failure_kind IS NULL AND status = 'failed'
             AND (next_retry_at IS NULL OR attempt_count >= max_attempts)"""
    )
    # Only when the column is new, so that a later run never sets the flag again.
    # A cancelled cleanup left the device in service.
    if "decommissioning" in added:
        conn.execute(
            """UPDATE managed_devices SET decommissioning = 1
               WHERE id IN (SELECT device_id FROM operation_queue
                            WHERE source = 'decommission' AND status != 'cancelled')"""
        )

    # Earlier versions always used this alias on pfSense, whatever group_name held
    # (Requirement 20.5). Its own marker: default_object_name may already exist.
    if "pfsense_names_kept" in added:
        conn.execute(
            "UPDATE managed_devices SET group_name = 'soc_blocklist' WHERE device_type = 'pfsense'")

    # Linux routes added by the previous version carry no ownership tag. Record
    # them once, when the table is created: later success records are tagged routes,
    # and unblocking removes the records before the routes are tagged.
    if not _table_exists(conn, "linux_tag_backlog"):
        conn.execute(
            """CREATE TABLE linux_tag_backlog (
                   device_id INTEGER NOT NULL REFERENCES managed_devices(id) ON DELETE CASCADE,
                   ip_address TEXT NOT NULL,
                   PRIMARY KEY (device_id, ip_address)
               )"""
        )
        conn.execute(
            """INSERT INTO linux_tag_backlog (device_id, ip_address)
               SELECT ps.device_id, be.ip_address
               FROM push_statuses ps
               JOIN block_entries be ON be.id = ps.block_entry_id
               JOIN managed_devices d ON d.id = ps.device_id
               WHERE d.device_type = 'linux' AND ps.status = 'success'"""
        )

    _create_device_tables(conn)


def _add_password_change_flag(conn):
    """Add the flag once, setting it where the old default password is in use."""
    if "must_change_password" in {row[1] for row in conn.execute("PRAGMA table_info(users)")}:
        return
    conn.execute("ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0")
    row = conn.execute("SELECT id, password_hash FROM users WHERE username = ?",
                       (Config.DEFAULT_ADMIN_USER,)).fetchone()
    if row and check_password_hash(row[1], Config.LEGACY_ADMIN_PASSWORD):
        conn.execute("UPDATE users SET must_change_password = 1 WHERE id = ?", (row[0],))


# The values of the role CHECK constraints, and what they were with two Roles
_ROLE_CHECK = "('admin', 'honeypot_admin', 'privileged_soc_operator', 'soc_operator')"
_ACCESS_CHECK = ("('none', 'soc_operator', 'privileged_soc_operator', "
                 "'honeypot_admin', 'admin')")
_TWO_ROLE_CHECKS = (("('admin', 'soc_operator')", _ROLE_CHECK),
                    ("('none', 'soc_operator', 'admin')", _ACCESS_CHECK))


def _widen_role_checks(conn):
    """Let the role columns of an existing database hold all four Roles.

    SQLite cannot change a CHECK constraint, so each table is rebuilt from its own
    definition with rows and ID counter kept, in one transaction. Foreign keys are
    off meanwhile: dropping ``sso_connections`` would otherwise delete the rows
    that refer to it.
    """
    conn.commit()
    conn.execute("PRAGMA foreign_keys=OFF")
    try:
        conn.execute("BEGIN IMMEDIATE")
        for table in ("users", "sso_connections", "sso_group_mappings", "sso_users"):
            sql = conn.execute("SELECT sql FROM sqlite_master WHERE type = 'table' "
                               "AND name = ?", (table,)).fetchone()[0]
            wider = sql
            for old, new in _TWO_ROLE_CHECKS:
                wider = wider.replace(old, new)
            if wider == sql:
                continue
            counter = conn.execute("SELECT seq FROM sqlite_sequence WHERE name = ?",
                                   (table,)).fetchone() if "AUTOINCREMENT" in sql else None
            conn.execute(re.sub(r'^CREATE TABLE\s+"?\w+"?', f"CREATE TABLE {table}_new",
                                wider, count=1))
            conn.execute(f"INSERT INTO {table}_new SELECT * FROM {table}")
            conn.execute(f"DROP TABLE {table}")
            conn.execute(f"ALTER TABLE {table}_new RENAME TO {table}")
            if counter:  # a removed row's ID must not be given out again
                conn.execute("DELETE FROM sqlite_sequence WHERE name = ?", (table,))
                conn.execute("INSERT INTO sqlite_sequence (name, seq) VALUES (?, ?)",
                             (table, counter[0]))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.execute("PRAGMA foreign_keys=ON")


def _widen_device_checks(conn):
    """Let ``managed_devices`` hold the types and block methods of the vendor modules.

    Values are only ever added to the CHECK constraints. The table is rebuilt from
    its own definition, as in ``_widen_role_checks``, with its indexes.
    """
    specs = vendors.all_specs()
    wanted = (("device_type", [s.device_type for s in specs]),
              ("block_method", [m.value for s in specs for m in s.block_methods]))
    sql = conn.execute("SELECT sql FROM sqlite_master WHERE type = 'table' "
                       "AND name = 'managed_devices'").fetchone()[0]
    wider = sql
    for column, values in wanted:
        match = re.search(rf"CHECK\s*\(\s*{column}\s+IN\s*\(([^)]*)\)", wider)
        present = set(re.findall(r"'([^']*)'", match[1]))
        missing = [v for v in dict.fromkeys(values) if v not in present]
        if missing:  # registration limits the values to letters, digits and "_"
            added = ", ".join(f"'{v}'" for v in missing)
            wider = f"{wider[:match.start(1)]}{added}, {wider[match.start(1):]}"
    if wider == sql:
        return
    conn.commit()
    conn.execute("PRAGMA foreign_keys=OFF")
    try:
        # Dropping the table with foreign keys on would delete the rows that refer to it
        if conn.execute("PRAGMA foreign_keys").fetchone()[0]:
            raise RuntimeError("foreign keys could not be turned off")
        conn.execute("BEGIN IMMEDIATE")
        indexes = [row[0] for row in conn.execute(
            "SELECT sql FROM sqlite_master WHERE tbl_name = 'managed_devices' "
            "AND type IN ('index', 'trigger') AND sql IS NOT NULL")]
        counter = conn.execute(
            "SELECT seq FROM sqlite_sequence WHERE name = 'managed_devices'").fetchone()
        conn.execute(re.sub(r'^CREATE TABLE\s+"?\w+"?', "CREATE TABLE managed_devices_new",
                            wider, count=1))
        conn.execute("INSERT INTO managed_devices_new SELECT * FROM managed_devices")
        conn.execute("DROP TABLE managed_devices")
        conn.execute("ALTER TABLE managed_devices_new RENAME TO managed_devices")
        for statement in indexes:
            conn.execute(statement)
        if counter:  # a removed device's ID must not be given out again
            conn.execute("DELETE FROM sqlite_sequence WHERE name = 'managed_devices'")
            conn.execute("INSERT INTO sqlite_sequence (name, seq) VALUES "
                         "('managed_devices', ?)", (counter[0],))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.execute("PRAGMA foreign_keys=ON")


def _add_role_column(conn):
    """Add roles once. Every account that existed before them becomes an Admin.

    One transaction, so that no interruption leaves the accounts without an Admin.
    """
    conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    if "role" not in {row[1] for row in conn.execute("PRAGMA table_info(users)")}:
        conn.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL "
                     f"DEFAULT 'soc_operator' CHECK (role IN {_ROLE_CHECK})")
        conn.execute("UPDATE users SET role = 'admin'")
    conn.commit()


def _add_lifetime_columns(conn):
    """Add API key permissions and secret expiry once.

    Keys and honeypot tokens that existed before them keep what they could do and
    last the longest Lifetime from now. One transaction, so that no interruption
    leaves a column added and its rows empty.
    """
    conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    expiry = lifetime.expires_at(clock.now(), lifetime.MAX_DAYS)
    for table, column, definition, value in (
        ("api_keys", "permissions", "TEXT", "view,add_ips,delete_ips"),
        ("api_keys", "expires_at", "TIMESTAMP", expiry),
        ("honeypot_instances", "token_expires_at", "TIMESTAMP", expiry),
    ):
        if column not in {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
            conn.execute(f"UPDATE {table} SET {column} = ?", (value,))
    conn.commit()


def _seed_first_account(conn):
    """Create the first account of a new installation.

    Returns the generated one-time password, or None when no account was needed
    or the operator supplied ``ADMIN_PASSWORD``.
    """
    if conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
        return None
    supplied = os.environ.get("ADMIN_PASSWORD")
    password = supplied or secrets.token_urlsafe(15)
    must_change = not supplied or supplied == Config.LEGACY_ADMIN_PASSWORD
    conn.execute(
        "INSERT INTO users (username, password_hash, must_change_password, role)"
        " VALUES (?, ?, ?, 'admin')",
        (Config.DEFAULT_ADMIN_USER,
         generate_password_hash(password, method="pbkdf2:sha256"), int(must_change)),
    )
    return None if supplied else password


def _announce_password(password):
    """Show the one-time password on the console. It must never reach a logger."""
    print(f"\nFirst sign-in: username '{Config.DEFAULT_ADMIN_USER}', one-time password "
          f"'{password}'\nIt is shown only once and must be changed at first sign-in.\n",
          flush=True)


def init_db(db_path=None):
    """Initialize the database: create tables, seed the first account and app settings.

    Args:
        db_path: Path to the SQLite database file. Defaults to Config.DATABASE_PATH.
    """
    if db_path is None:
        db_path = Config.DATABASE_PATH

    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        conn.executescript(SCHEMA_SQL)

        # Migrate existing databases: add new columns if missing
        cursor = conn.execute("PRAGMA table_info(managed_devices)")
        existing_cols = {row[1] for row in cursor.fetchall()}
        if "friendly_name" not in existing_cols:
            conn.execute("ALTER TABLE managed_devices ADD COLUMN friendly_name TEXT DEFAULT ''")
        if "ssh_key" not in existing_cols:
            conn.execute("ALTER TABLE managed_devices ADD COLUMN ssh_key TEXT DEFAULT ''")
        if "sudo_password" not in existing_cols:
            conn.execute("ALTER TABLE managed_devices ADD COLUMN sudo_password TEXT DEFAULT ''")

        # Multi-device support: add new columns for new device types
        cursor = conn.execute("PRAGMA table_info(managed_devices)")
        existing_cols = {row[1] for row in cursor.fetchall()}
        if "enable_password" not in existing_cols:
            conn.execute("ALTER TABLE managed_devices ADD COLUMN enable_password TEXT DEFAULT ''")
        if "group_name" not in existing_cols:
            conn.execute("ALTER TABLE managed_devices ADD COLUMN group_name TEXT DEFAULT 'SOC_BLOCKLIST'")
        if "api_port" not in existing_cols:
            conn.execute("ALTER TABLE managed_devices ADD COLUMN api_port INTEGER DEFAULT 443")

        # Multi-device support: update CHECK constraints for device_type and block_method
        # SQLite doesn't support ALTER CONSTRAINT, so recreate the table
        # Check if migration is needed by inspecting the table definition
        table_sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='managed_devices'"
        ).fetchone()[0]
        needs_constraint_migration = "'cisco_ios'" not in table_sql

        if needs_constraint_migration:
            # Disable foreign keys during table recreation to avoid FK violations
            conn.execute("PRAGMA foreign_keys=OFF")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS managed_devices_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    hostname TEXT NOT NULL,
                    device_type TEXT NOT NULL CHECK(device_type IN (
                        'pfsense', 'linux', 'cisco_ios', 'cisco_asa',
                        'fortinet', 'palo_alto', 'unifi'
                    )),
                    status TEXT DEFAULT 'unknown',
                    last_checked TIMESTAMP,
                    web_username TEXT,
                    web_password TEXT,
                    block_method TEXT CHECK(block_method IN (
                        'null_route', 'floating_rule', 'alias_only'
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
                    api_port INTEGER DEFAULT 443
                )
            """)
            conn.execute("""
                INSERT INTO managed_devices_new (
                    id, hostname, device_type, status, last_checked,
                    web_username, web_password, block_method,
                    ssh_port, ssh_username, ssh_password, ssh_key_path,
                    friendly_name, ssh_key, sudo_password,
                    enable_password, group_name, api_port
                )
                SELECT
                    id, hostname, device_type, status, last_checked,
                    web_username, web_password, block_method,
                    ssh_port, ssh_username, ssh_password, ssh_key_path,
                    friendly_name, ssh_key, sudo_password,
                    enable_password, group_name, api_port
                FROM managed_devices
            """)
            conn.execute("DROP TABLE managed_devices")
            conn.execute("ALTER TABLE managed_devices_new RENAME TO managed_devices")
            conn.execute("PRAGMA foreign_keys=ON")

        # Cloud provider support: add new columns for cloud device types
        cursor = conn.execute("PRAGMA table_info(managed_devices)")
        existing_cols = {row[1] for row in cursor.fetchall()}
        if "cloud_credentials" not in existing_cols:
            conn.execute("ALTER TABLE managed_devices ADD COLUMN cloud_credentials TEXT DEFAULT ''")
        if "cloud_region" not in existing_cols:
            conn.execute("ALTER TABLE managed_devices ADD COLUMN cloud_region TEXT DEFAULT ''")
        if "cloud_resource_id" not in existing_cols:
            conn.execute("ALTER TABLE managed_devices ADD COLUMN cloud_resource_id TEXT DEFAULT ''")

        # Cloud provider support: update CHECK constraints to include cloud device types and cloud_api block method
        table_sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='managed_devices'"
        ).fetchone()[0]
        needs_cloud_migration = "'aws_waf'" not in table_sql

        if needs_cloud_migration:
            conn.execute("PRAGMA foreign_keys=OFF")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS managed_devices_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    hostname TEXT NOT NULL,
                    device_type TEXT NOT NULL CHECK(device_type IN (
                        'pfsense', 'linux', 'cisco_ios', 'cisco_asa',
                        'fortinet', 'palo_alto', 'unifi',
                        'aws_waf', 'azure_nsg', 'gcp_firewall', 'oci_nsg'
                    )),
                    status TEXT DEFAULT 'unknown',
                    last_checked TIMESTAMP,
                    web_username TEXT,
                    web_password TEXT,
                    block_method TEXT CHECK(block_method IN (
                        'null_route', 'floating_rule', 'alias_only', 'cloud_api'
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
                    cloud_resource_id TEXT DEFAULT ''
                )
            """)
            conn.execute("""
                INSERT INTO managed_devices_new (
                    id, hostname, device_type, status, last_checked,
                    web_username, web_password, block_method,
                    ssh_port, ssh_username, ssh_password, ssh_key_path,
                    friendly_name, ssh_key, sudo_password,
                    enable_password, group_name, api_port,
                    cloud_credentials, cloud_region, cloud_resource_id
                )
                SELECT
                    id, hostname, device_type, status, last_checked,
                    web_username, web_password, block_method,
                    ssh_port, ssh_username, ssh_password, ssh_key_path,
                    friendly_name, ssh_key, sudo_password,
                    enable_password, group_name, api_port,
                    cloud_credentials, cloud_region, cloud_resource_id
                FROM managed_devices
            """)
            conn.execute("DROP TABLE managed_devices")
            conn.execute("ALTER TABLE managed_devices_new RENAME TO managed_devices")
            conn.execute("PRAGMA foreign_keys=ON")


        # Expanded device support: add new columns if missing
        cursor = conn.execute("PRAGMA table_info(managed_devices)")
        existing_cols = {row[1] for row in cursor.fetchall()}
        if "connection_protocol" not in existing_cols:
            conn.execute("ALTER TABLE managed_devices ADD COLUMN connection_protocol TEXT DEFAULT 'ssh'")
        if "ipv4_group_name" not in existing_cols:
            conn.execute("ALTER TABLE managed_devices ADD COLUMN ipv4_group_name TEXT DEFAULT ''")
        if "ipv6_group_name" not in existing_cols:
            conn.execute("ALTER TABLE managed_devices ADD COLUMN ipv6_group_name TEXT DEFAULT ''")

        # Expanded device support: update CHECK constraints for new device types and block methods
        table_sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='managed_devices'"
        ).fetchone()[0]
        needs_expanded_migration = "'juniper_srx'" not in table_sql

        if needs_expanded_migration:
            conn.execute("PRAGMA foreign_keys=OFF")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS managed_devices_new (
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
                )
            """)
            conn.execute("""
                INSERT INTO managed_devices_new (
                    id, hostname, device_type, status, last_checked,
                    web_username, web_password, block_method,
                    ssh_port, ssh_username, ssh_password, ssh_key_path,
                    friendly_name, ssh_key, sudo_password,
                    enable_password, group_name, api_port,
                    cloud_credentials, cloud_region, cloud_resource_id,
                    connection_protocol, ipv4_group_name, ipv6_group_name
                )
                SELECT
                    id, hostname, device_type, status, last_checked,
                    web_username, web_password, block_method,
                    ssh_port, ssh_username, ssh_password, ssh_key_path,
                    friendly_name, ssh_key, sudo_password,
                    enable_password, group_name, api_port,
                    cloud_credentials, cloud_region, cloud_resource_id,
                    connection_protocol, ipv4_group_name, ipv6_group_name
                FROM managed_devices
            """)
            conn.execute("DROP TABLE managed_devices")
            conn.execute("ALTER TABLE managed_devices_new RENAME TO managed_devices")
            conn.execute("PRAGMA foreign_keys=ON")

        # Migrate app_settings: add missing columns for existing databases
        cursor = conn.execute("PRAGMA table_info(app_settings)")
        settings_cols = {row[1] for row in cursor.fetchall()}
        if "protected_ranges" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN protected_ranges TEXT DEFAULT ''")
        if "concurrency_limit" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN concurrency_limit INTEGER DEFAULT 10")
        if "max_retry_attempts" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN max_retry_attempts INTEGER DEFAULT 3")
        if "retry_backoff_base" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN retry_backoff_base INTEGER DEFAULT 30")
        if "reconciliation_interval" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN reconciliation_interval INTEGER DEFAULT 900")
        if "audit_retention_days" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN audit_retention_days INTEGER DEFAULT 90")
        if "honeypot_timeout" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN honeypot_timeout INTEGER DEFAULT 86400")
        if "honeypot_staleness_threshold" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN honeypot_staleness_threshold INTEGER DEFAULT 3600")

        # Set once no plaintext secret is left in the database files
        if "secrets_scrubbed" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN secrets_scrubbed INTEGER DEFAULT 0")

        # SIEM forwarding: add Elasticsearch and Syslog configuration columns
        if "elastic_enabled" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN elastic_enabled INTEGER DEFAULT 0")
        if "elastic_host" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN elastic_host TEXT")
        if "elastic_index" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN elastic_index TEXT DEFAULT 'honeypot-alerts'")
        if "elastic_api_key" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN elastic_api_key TEXT")
        if "elastic_tls_verify" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN elastic_tls_verify INTEGER DEFAULT 1")
        if "syslog_enabled" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN syslog_enabled INTEGER DEFAULT 0")
        if "syslog_host" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN syslog_host TEXT")
        if "syslog_port" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN syslog_port INTEGER DEFAULT 514")
        if "syslog_protocol" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN syslog_protocol TEXT DEFAULT 'udp'")
        if "syslog_facility" not in settings_cols:
            conn.execute("ALTER TABLE app_settings ADD COLUMN syslog_facility TEXT DEFAULT 'local0'")

        # Migrate honeypot_alerts: add raw_payload column for storing full event data
        cursor = conn.execute("PRAGMA table_info(honeypot_alerts)")
        ha_cols = {row[1] for row in cursor.fetchall()}
        if ha_cols and "raw_payload" not in ha_cols:
            conn.execute("ALTER TABLE honeypot_alerts ADD COLUMN raw_payload TEXT")

        # Migrate push_statuses: add retry_count column and update CHECK constraint
        cursor = conn.execute("PRAGMA table_info(push_statuses)")
        ps_cols = {row[1] for row in cursor.fetchall()}
        if "retry_count" not in ps_cols:
            # Recreate table to update CHECK constraint and add retry_count
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS push_statuses_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    block_entry_id INTEGER NOT NULL REFERENCES block_entries(id) ON DELETE CASCADE,
                    device_id INTEGER NOT NULL REFERENCES managed_devices(id) ON DELETE CASCADE,
                    status TEXT NOT NULL CHECK(status IN ('pending', 'in_progress', 'success', 'failed', 'retrying')),
                    error_message TEXT,
                    retry_count INTEGER DEFAULT 0,
                    pushed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(block_entry_id, device_id)
                );
                INSERT INTO push_statuses_new (id, block_entry_id, device_id, status, error_message, pushed_at)
                    SELECT id, block_entry_id, device_id, status, error_message, pushed_at FROM push_statuses;
                DROP TABLE push_statuses;
                ALTER TABLE push_statuses_new RENAME TO push_statuses;
            """)

        # Remove entries stored before validation rejected zone IDs and /0
        unsafe = "ip_address LIKE '%!%%' ESCAPE '!' OR ip_address LIKE '%/0'"
        for table in ("block_entries", "feed_entries", "dns_resolved_ips", "honeypot_block_entries"):
            for row in conn.execute(f"SELECT ip_address FROM {table} WHERE {unsafe}").fetchall():
                logging.getLogger(__name__).warning("Removing unsafe entry from %s: %r", table, row[0])
            conn.execute(f"DELETE FROM {table} WHERE {unsafe}")
        conn.execute("DELETE FROM operation_queue WHERE instr(ip_addresses, '%') > 0")

        # Per-device TLS certificate verification (opt-in)
        cursor = conn.execute("PRAGMA table_info(managed_devices)")
        if "verify_identity" not in {row[1] for row in cursor.fetchall()}:
            conn.execute("ALTER TABLE managed_devices ADD COLUMN verify_identity INTEGER DEFAULT 0")

        cursor = conn.execute("PRAGMA table_info(managed_devices)")
        if "ssh_legacy" not in {row[1] for row in cursor.fetchall()}:
            conn.execute("ALTER TABLE managed_devices ADD COLUMN ssh_legacy INTEGER DEFAULT 0")
        cursor = conn.execute("PRAGMA table_info(app_settings)")
        existing = {row[1] for row in cursor.fetchall()}
        for column in ("verify_tls", "verify_ssh_host_key", "ssh_legacy_algorithms"):
            if column not in existing:
                conn.execute(f"ALTER TABLE app_settings ADD COLUMN {column} INTEGER DEFAULT 0")

        cursor = conn.execute("PRAGMA table_info(honeypot_instances)")
        if "service_ports" not in {row[1] for row in cursor.fetchall()}:
            conn.execute("ALTER TABLE honeypot_instances ADD COLUMN service_ports TEXT DEFAULT '{}'")

        for table, column in (("app_settings", "honeypot_server_url"), ("honeypot_instances", "server_url"),
                              ("app_settings", "public_url")):
            if column not in {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} TEXT DEFAULT ''")

        if "sso_primary" not in {row[1] for row in conn.execute("PRAGMA table_info(app_settings)")}:
            conn.execute("ALTER TABLE app_settings ADD COLUMN sso_primary INTEGER DEFAULT 0")
        if "animations_enabled" not in {row[1] for row in conn.execute("PRAGMA table_info(app_settings)")}:
            conn.execute("ALTER TABLE app_settings ADD COLUMN animations_enabled INTEGER DEFAULT 0")
        if "generation" not in {row[1] for row in conn.execute("PRAGMA table_info(sso_connections)")}:
            conn.execute("ALTER TABLE sso_connections ADD COLUMN generation INTEGER NOT NULL DEFAULT 0")
        _add_password_change_flag(conn)
        _add_role_column(conn)
        _widen_role_checks(conn)
        _add_lifetime_columns(conn)
        one_time_password = _seed_first_account(conn)

        # Seed default app_settings if not exists
        existing_settings = conn.execute(
            "SELECT id FROM app_settings WHERE id = 1"
        ).fetchone()
        if existing_settings is None:
            conn.execute(
                "INSERT INTO app_settings (id, monitor_interval, default_block_method) VALUES (1, ?, ?)",
                (Config.MONITOR_INTERVAL, Config.DEFAULT_BLOCK_METHOD),
            )

        _migrate_engine_schema(conn)

        conn.commit()
        _widen_device_checks(conn)
        if one_time_password:
            _announce_password(one_time_password)
        # Last, on the final schema, and before the application starts its workers
        stored_secrets.encrypt_existing(conn, db_path)
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


class ConnectionPool:
    """Simple SQLite connection pool using a semaphore to limit concurrency.

    Each connection is created fresh with WAL mode, busy_timeout, and foreign keys enabled.
    """

    def __init__(self, db_path=None, max_connections=5):
        self.db_path = db_path or Config.DATABASE_PATH
        self._semaphore = threading.Semaphore(max_connections)

    @contextmanager
    def get_connection(self):
        """Acquire a pooled connection. Blocks if max_connections are in use."""
        self._semaphore.acquire()
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
            self._semaphore.release()


# Idle connections of a thread inside ``reuse_connections``
_reuse = threading.local()


@contextmanager
def reuse_connections(db_path=None):
    """Within the block, ``get_db`` on this thread reuses its connections.

    Opening a connection parses the schema, and closing the last one to a WAL
    database checkpoints it and deletes the WAL file, so a worker that commits
    thousands of short transactions spends most of its time on both.
    Transactions, pragmas and durability are those of a new connection: each
    ``get_db`` block still commits or rolls back on exit, and a nested block
    still gets a connection of its own.
    """
    if getattr(_reuse, "idle", None) is not None:
        yield
        return
    _reuse.path, _reuse.idle = db_path or Config.DATABASE_PATH, []
    try:
        yield
    finally:
        idle, _reuse.idle = _reuse.idle, None
        for conn in idle:
            conn.close()


@contextmanager
def get_db(db_path=None):
    """Context manager that yields a SQLite connection with transaction support.

    Commits on successful exit, rolls back on exception. Foreign keys are enabled.

    Args:
        db_path: Path to the SQLite database file. Defaults to Config.DATABASE_PATH.

    Yields:
        sqlite3.Connection with row_factory set to sqlite3.Row.
    """
    if db_path is None:
        db_path = Config.DATABASE_PATH

    idle = getattr(_reuse, "idle", None)
    if idle is not None and _reuse.path != db_path:
        idle = None

    if idle:
        conn = idle.pop()
    else:
        conn = sqlite3.connect(db_path)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA foreign_keys=ON")
    conn.row_factory = sqlite3.Row

    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        if conn.in_transaction:  # left by an exception that is not an Exception
            conn.rollback()
        if idle is None:
            conn.close()
        else:
            idle.append(conn)
