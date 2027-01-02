"""HoneypotManager service for OpenCanary honeypot integration.

Manages honeypot instance registration, token authentication, and instance
lifecycle. Coordinates with BlocklistService and RulesEngine for IP blocking,
and writes audit log entries for all management operations.
"""

import hashlib
import json
import logging
import math
import os
import secrets
import threading
from datetime import datetime, timezone
from typing import Optional

from clients.net_security import global_settings
from scripts.build_offline_bundle import default_output
from database import get_db
from services import stored_secrets, vault
from services import clock, lifetime, paging
from services.blocklist_service import BlocklistService
from services.rules_engine import RulesEngine, _write_audit_log
from services.slack import notifier as slack_notifier
from services.source_ownership import held_elsewhere

logger = logging.getLogger(__name__)

# Alerts and removals each take several transactions. An alert that lands between
# an unblock and the row delete would leave the two out of step. Module level
# because managers are created per request; the app runs as one process.
_block_lock = threading.RLock()


ALERT_VIEW = paging.View(
    sorts={"time": "ha.received_at", "ip": "ha.attacker_ip", "service": "ha.service_name",
           "instance": "hi.name", "status": "ha.status"},
    default_sort="-time",
    search=("ha.attacker_ip", "ha.service_name", "hi.name"),
    filters={"status": ("ha.status", ("processed", "blocked", "updated",
                                      "skipped_protected", "skipped_invalid"))},
    key="ha.id",
)

# One row per blocked IP
_BLOCKED_SOURCE = """(
    SELECT b.ip_address, b.honeypots, b.services, b.names_text, b.services_text,
           b.lateral_movement, b.port_scanner, b.blocked_at,
           COALESCE(a.hits, 0) AS hits, a.first_seen, a.last_seen
    FROM (SELECT e.ip_address,
                 json_group_array(DISTINCT i.name) AS honeypots,
                 json_group_array(DISTINCT e.service_name) AS services,
                 group_concat(i.name, ' ') AS names_text,
                 group_concat(e.service_name, ' ') AS services_text,
                 MAX(e.lateral_movement) AS lateral_movement,
                 MAX(e.port_scanner) AS port_scanner,
                 MAX(e.blocked_at) AS blocked_at
          FROM honeypot_block_entries e
          LEFT JOIN honeypot_instances i ON i.id = e.instance_id
          GROUP BY e.ip_address) b
    LEFT JOIN (SELECT attacker_ip, COUNT(*) AS hits,
                      MIN(received_at) AS first_seen, MAX(received_at) AS last_seen
               FROM honeypot_alerts GROUP BY attacker_ip) a ON a.attacker_ip = b.ip_address
)"""

BLOCKED_VIEW = paging.View(
    sorts={"last_seen": "last_seen", "ip": "ip_address", "hits": "hits", "blocked_at": "blocked_at"},
    default_sort="-last_seen",
    search=("ip_address", "names_text", "services_text"),
    key="ip_address",
)


class TokenExpired(Exception):
    """The token belongs to a honeypot but its Lifetime has passed."""


def _new_token() -> tuple:
    """A new token, the hash that is stored and the prefix that is shown."""
    raw_token = "hpt_" + secrets.token_urlsafe(32)
    return raw_token, hashlib.sha256(raw_token.encode()).hexdigest(), raw_token[:8]


class HoneypotManager:
    """Central service for honeypot instance management and alert processing."""

    def __init__(self, db_path=None, alert_forwarder=None):
        """Initialize with database path.

        Args:
            db_path: Path to the SQLite database file. Defaults to Config.DATABASE_PATH.
            alert_forwarder: Optional AlertForwarder instance for SIEM forwarding.
        """
        self.db_path = db_path
        self.blocklist_service = BlocklistService(db_path=db_path)
        self.rules_engine = RulesEngine(db_path=db_path)
        self.alert_forwarder = alert_forwarder

    def register_instance(self, name: str, ip_address: str, services: list,
                          ports: Optional[dict] = None, server_url: str = "",
                          lifetime_days: int = lifetime.DEFAULT_DAYS,
                          user: str = None) -> dict:
        """Register a new honeypot instance.

        Generates a unique API token, stores the SHA-256 hash, and creates
        the instance record. The raw token is returned once and never stored.

        Args:
            name: Unique instance name.
            ip_address: Unique IP address of the honeypot.
            services: List of emulated service names.

        Returns:
            Dict with instance details and the raw API token (shown once).

        Raises:
            ValueError: If name or IP address is already registered, or the
                Lifetime is not a whole number of days from 1 to 365.
        """
        expires_at = lifetime.expires_at(clock.now(), lifetime_days)
        raw_token, token_hash, token_prefix = _new_token()

        services_json = json.dumps(services) if isinstance(services, list) else services

        with get_db(self.db_path) as conn:
            # Check for duplicate name
            existing = conn.execute(
                "SELECT id FROM honeypot_instances WHERE name = ?", (name,)
            ).fetchone()
            if existing:
                raise ValueError(f"Instance name '{name}' is already registered.")

            # Check for duplicate IP
            existing = conn.execute(
                "SELECT id FROM honeypot_instances WHERE ip_address = ?", (ip_address,)
            ).fetchone()
            if existing:
                raise ValueError(f"IP address '{ip_address}' is already registered.")

            cursor = conn.execute(
                """INSERT INTO honeypot_instances
                   (name, ip_address, services, token_hash, token_prefix, service_ports, server_url,
                    token_expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (name, ip_address, services_json, token_hash, token_prefix, json.dumps(ports or {}), server_url,
                 expires_at),
            )
            instance_id = cursor.lastrowid

        _write_audit_log(
            self.db_path,
            event_type="honeypot_management",
            action=f"Registered honeypot instance '{name}' ({ip_address})",
            user=user,
            details={
                "instance_id": instance_id,
                "name": name,
                "ip_address": ip_address,
                "services": services if isinstance(services, list) else json.loads(services),
            },
        )

        logger.info("Registered honeypot instance '%s' (id=%d, ip=%s)", name, instance_id, ip_address)

        return {
            "id": instance_id,
            "name": name,
            "ip_address": ip_address,
            "services": services if isinstance(services, list) else json.loads(services),
            "token": raw_token,
            "token_prefix": token_prefix + "...",
            "token_expires_at": expires_at,
        }

    def extend_token(self, instance_id: int, lifetime_days: int, user: str = None) -> str:
        """Keep the token and set its expiry to *lifetime_days* from now.

        Returns the new expiry.

        Raises:
            ValueError: If the Lifetime is invalid.
            LookupError: If the instance does not exist.
        """
        expires_at = lifetime.expires_at(clock.now(), lifetime_days)
        self._renew_token(instance_id, {"token_expires_at": expires_at},
                          "Extended", lifetime_days, user)
        return expires_at

    def regenerate_token(self, instance_id: int, lifetime_days: int, user: str = None) -> dict:
        """Replace the token, which ends the previous one at once.

        Returns 'token', shown this once, and 'token_expires_at'. Raises as
        ``extend_token`` does.
        """
        expires_at = lifetime.expires_at(clock.now(), lifetime_days)
        raw_token, token_hash, token_prefix = _new_token()
        self._renew_token(instance_id, {"token_hash": token_hash, "token_prefix": token_prefix,
                                        "token_expires_at": expires_at},
                          "Regenerated", lifetime_days, user)
        return {"token": raw_token, "token_expires_at": expires_at}

    def _renew_token(self, instance_id, values, verb, lifetime_days, user):
        """Store token columns, whose names come from this class, and audit the change."""
        assignments = ", ".join(f"{column} = ?" for column in values)
        with get_db(self.db_path) as conn:
            row = conn.execute("SELECT name FROM honeypot_instances WHERE id = ?",
                               (instance_id,)).fetchone()
            if not row:
                raise LookupError(f"Honeypot instance with id {instance_id} not found.")
            conn.execute(f"UPDATE honeypot_instances SET {assignments} WHERE id = ?",
                         (*values.values(), instance_id))
        _write_audit_log(
            self.db_path,
            event_type="honeypot_management",
            action=f"{verb} the token of honeypot '{row['name']}' for {lifetime_days} days",
            user=user,
            details={"instance_id": instance_id, "name": row["name"],
                     "token_expires_at": values["token_expires_at"]},
        )

    def get_expiring_tokens(self) -> list:
        """Instances whose token has 7 days or less left or has expired, soonest first."""
        return sorted((i for i in self.get_all_instances() if i["expiring_soon"]),
                      key=lambda i: i["token_expires_at"] or "")

    def delete_instance(self, instance_id: int, user: str = None) -> None:
        """Delete a honeypot instance, revoke its token, and unblock associated IPs.

        Unblocks the IPs that nothing else holds, then deletes the instance. The
        ON DELETE CASCADE constraint removes its alerts and
        honeypot_block_entries, so a failed unblock keeps the instance for
        another attempt.

        Args:
            instance_id: ID of the instance to delete.

        Raises:
            ValueError: If the instance does not exist or the unblock fails.
        """
        with _block_lock:
            with get_db(self.db_path) as conn:
                row = conn.execute(
                    "SELECT name, ip_address FROM honeypot_instances WHERE id = ?",
                    (instance_id,),
                ).fetchone()
                if not row:
                    raise ValueError(f"Honeypot instance with id {instance_id} not found.")

                name = row["name"]
                ip_address = row["ip_address"]

                blocked = [r["ip_address"] for r in conn.execute(
                    "SELECT DISTINCT ip_address FROM honeypot_block_entries WHERE instance_id = ?",
                    (instance_id,),
                )]
                held = held_elsewhere(conn, blocked, excluding=("honeypot", instance_id))

            ips_to_unblock = [ip for ip in blocked if ip not in held]
            if ips_to_unblock:
                held = self._unblock(ips_to_unblock, f"honeypot:instance_deleted:{name}",
                                     ("honeypot", instance_id))["ips_held"]
                ips_to_unblock = [ip for ip in ips_to_unblock if ip not in held]

            with get_db(self.db_path) as conn:
                conn.execute(
                    "DELETE FROM honeypot_instances WHERE id = ?", (instance_id,)
                )

        _write_audit_log(
            self.db_path,
            event_type="honeypot_management",
            action=f"Deleted honeypot instance '{name}' ({ip_address})",
            user=user,
            details={
                "instance_id": instance_id,
                "name": name,
                "ip_address": ip_address,
                "unblocked_ips": ips_to_unblock,
            },
        )

        logger.info(
            "Deleted honeypot instance '%s' (id=%d), unblocked %d IPs",
            name, instance_id, len(ips_to_unblock),
        )

    def get_instance(self, instance_id: int) -> dict:
        """Get a single honeypot instance by ID.

        Args:
            instance_id: ID of the instance.

        Returns:
            Dict with instance details and computed status.

        Raises:
            ValueError: If the instance does not exist.
        """
        with get_db(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM honeypot_instances WHERE id = ?", (instance_id,)
            ).fetchone()
            if not row:
                raise ValueError(f"Honeypot instance with id {instance_id} not found.")

            settings = self._get_staleness_threshold(conn)
            return self._row_to_instance_dict(row, settings)

    def get_all_instances(self) -> list:
        """Return all registered honeypot instances with computed status.

        Status is computed based on last_alert_at and the staleness threshold:
        - pending: last_alert_at is NULL (no alerts received yet)
        - active: last_alert_at is within the staleness threshold
        - stale: last_alert_at is older than the staleness threshold

        Returns:
            List of instance dicts with computed status field.
        """
        with get_db(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM honeypot_instances ORDER BY registered_at DESC"
            ).fetchall()

            staleness_threshold = self._get_staleness_threshold(conn)
            return [self._row_to_instance_dict(row, staleness_threshold) for row in rows]

    def get_instance_by_token(self, raw_token: str) -> Optional[dict]:
        """Look up a honeypot instance by its raw API token.

        Hashes the provided token and compares against stored hashes.

        Args:
            raw_token: The raw API token string.

        Returns:
            Instance dict if found, None otherwise.

        Raises:
            TokenExpired: If the token is an instance's current one but expired.
        """
        token_hash = hashlib.sha256(raw_token.encode()).hexdigest()

        with get_db(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM honeypot_instances WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            if not row:
                return None
            if lifetime.is_expired(row["token_expires_at"], clock.now()):
                raise TokenExpired()

            staleness_threshold = self._get_staleness_threshold(conn)
            return self._row_to_instance_dict(row, staleness_threshold)

    def touch_instance(self, instance_id: int) -> None:
        """Update last_alert_at to mark the instance as active (heartbeat)."""
        with get_db(self.db_path) as conn:
            conn.execute(
                "UPDATE honeypot_instances SET last_alert_at = CURRENT_TIMESTAMP WHERE id = ?",
                (instance_id,),
            )

    def unblock_ip(self, ip_address: str) -> Optional[str]:
        """Remove an IP from the honeypot block list and unblock it.

        If a feed, DNS entry or manual block also holds the IP, only the
        honeypot_block_entries rows are removed. If the unblock fails, the rows
        stay so that it can be tried again.

        Args:
            ip_address: The IP address to unblock.

        Returns:
            The operation_id of the unblock, or None if the IP stays blocked.

        Raises:
            ValueError: If the IP is not in honeypot_block_entries or the
                unblock fails.
        """
        with _block_lock:
            with get_db(self.db_path) as conn:
                existing = conn.execute(
                    "SELECT id FROM honeypot_block_entries WHERE ip_address = ?",
                    (ip_address,),
                ).fetchone()
                if not existing:
                    raise ValueError(f"IP {ip_address} is not in the honeypot block list.")
                has_other_sources = bool(
                    held_elsewhere(conn, [ip_address], excluding=("honeypot", None)))

            operation_id = None
            if not has_other_sources:
                result = self._unblock([ip_address], "honeypot:manual_unblock",
                                       ("honeypot", None))
                has_other_sources = bool(result["ips_held"])
                if not has_other_sources:
                    operation_id = result["operation_id"]

            with get_db(self.db_path) as conn:
                conn.execute(
                    "DELETE FROM honeypot_block_entries WHERE ip_address = ?",
                    (ip_address,),
                )

        _write_audit_log(
            self.db_path,
            event_type="honeypot_management",
            action=f"Manually unblocked honeypot IP {ip_address}",
            target_ips=[ip_address],
            details={"ip_address": ip_address, "has_other_sources": has_other_sources},
        )
        logger.info("Manually unblocked honeypot IP %s", ip_address)
        return operation_id

    # ── Internal Helpers ──

    def _unblock(self, ips: list, user: str, releasing: tuple) -> dict:
        """Unblock what nothing else holds, raising if the RulesEngine reports a failure."""
        result = self.rules_engine.process_unblock(ips, user, releasing=releasing)
        if result.get("errors"):
            raise ValueError("; ".join(result["errors"]))
        return result

    def _get_staleness_threshold(self, conn) -> int:
        """Read the honeypot_staleness_threshold from app_settings.

        Args:
            conn: Active database connection.

        Returns:
            Staleness threshold in seconds (default 3600).
        """
        row = conn.execute(
            "SELECT honeypot_staleness_threshold FROM app_settings WHERE id = 1"
        ).fetchone()
        if row and row["honeypot_staleness_threshold"] is not None:
            return row["honeypot_staleness_threshold"]
        return 3600

    # ── Alert Processing ──

    def process_alert(self, instance_id: int, attacker_ip: str, service_name: str,
                      timestamp: str, raw_payload: str = None) -> dict:
        """Process a validated honeypot alert.

        Validates the attacker IP against protected ranges, stores the alert
        record, and either blocks the IP (new) or updates existing block info.
        Updates threat indicators after each alert.

        Args:
            instance_id: ID of the honeypot instance that generated the alert.
            attacker_ip: The attacker's IP address.
            service_name: Name of the triggered service (e.g. 'ssh', 'ftp').
            timestamp: Alert timestamp string from the honeypot.

        Returns:
            Dict with 'action' key: 'blocked', 'updated', or 'skipped_protected'.
        """
        import ipaddress as _ipaddress

        # Normalize the IP for consistent storage/lookup
        ip_str = attacker_ip.strip()
        if "/" in ip_str:
            network = _ipaddress.ip_network(ip_str, strict=False)
            normalized_ip = str(network)
        else:
            addr = _ipaddress.ip_address(ip_str)
            suffix = "/128" if isinstance(addr, _ipaddress.IPv6Address) else "/32"
            normalized_ip = str(addr) + suffix

        # Look up instance name outside the main transaction
        with get_db(self.db_path) as conn:
            instance_row = conn.execute(
                "SELECT name FROM honeypot_instances WHERE id = ?",
                (instance_id,),
            ).fetchone()
            instance_name = instance_row["name"] if instance_row else f"instance-{instance_id}"

        # Check protected ranges before opening the main transaction
        is_protected = False
        try:
            self.blocklist_service._check_protected_ranges(normalized_ip)
        except ValueError:
            is_protected = True

        if is_protected:
            with get_db(self.db_path) as conn:
                # Store alert with skipped_protected status
                conn.execute(
                    """INSERT INTO honeypot_alerts
                       (attacker_ip, service_name, instance_id, alert_timestamp, status, raw_payload)
                       VALUES (?, ?, ?, ?, 'skipped_protected', ?)""",
                    (normalized_ip, service_name, instance_id, timestamp, raw_payload),
                )
                # Update instance last_alert_at and alert_count
                conn.execute(
                    """UPDATE honeypot_instances
                       SET last_alert_at = CURRENT_TIMESTAMP, alert_count = alert_count + 1
                       WHERE id = ?""",
                    (instance_id,),
                )
            logger.warning(
                "Honeypot alert for protected IP %s from instance '%s' — skipped",
                normalized_ip, instance_name,
            )
            _write_audit_log(
                self.db_path,
                event_type="honeypot_alert",
                action=f"Skipped protected IP {normalized_ip} from honeypot '{instance_name}' ({service_name})",
                target_ips=[normalized_ip],
                details={
                    "instance_id": instance_id,
                    "instance_name": instance_name,
                    "service_name": service_name,
                    "status": "skipped_protected",
                },
            )
            if self.alert_forwarder is not None:
                self.alert_forwarder.forward_alert({
                    "attacker_ip": normalized_ip,
                    "service_name": service_name,
                    "instance_id": instance_id,
                    "instance_name": instance_name,
                    "alert_timestamp": timestamp,
                    "status": "skipped_protected",
                    "raw_payload": raw_payload,
                })
            return {"action": "skipped_protected"}

        with _block_lock:
            with get_db(self.db_path) as conn:
                # No removal may fall between the check and the reference row
                conn.execute("BEGIN IMMEDIATE")
                # Check if IP is already in block_entries
                existing_block = conn.execute(
                    "SELECT id FROM block_entries WHERE ip_address = ?",
                    (normalized_ip,),
                ).fetchone()

                added_by = f"honeypot:{instance_name}"
                note = f"Honeypot alert: {service_name} on {instance_name}"

                if existing_block is None:
                    # New IP — block it
                    conn.execute(
                        """INSERT INTO honeypot_alerts
                           (attacker_ip, service_name, instance_id, alert_timestamp, status, raw_payload)
                           VALUES (?, ?, ?, ?, 'blocked', ?)""",
                        (normalized_ip, service_name, instance_id, timestamp, raw_payload),
                    )
                    # Insert honeypot_block_entries
                    conn.execute(
                        """INSERT INTO honeypot_block_entries
                           (ip_address, instance_id, service_name)
                           VALUES (?, ?, ?)
                           ON CONFLICT (ip_address, instance_id, service_name)
                           DO UPDATE SET blocked_at = CURRENT_TIMESTAMP""",
                        (normalized_ip, instance_id, service_name),
                    )
                    # Update instance last_alert_at and alert_count
                    conn.execute(
                        """UPDATE honeypot_instances
                           SET last_alert_at = CURRENT_TIMESTAMP, alert_count = alert_count + 1
                           WHERE id = ?""",
                        (instance_id,),
                    )
                    # Update threat indicators
                    self._update_threat_indicators(conn, normalized_ip)

                else:
                    # Already blocked — update
                    conn.execute(
                        """INSERT INTO honeypot_alerts
                           (attacker_ip, service_name, instance_id, alert_timestamp, status, raw_payload)
                           VALUES (?, ?, ?, ?, 'updated', ?)""",
                        (normalized_ip, service_name, instance_id, timestamp, raw_payload),
                    )
                    # Upsert honeypot_block_entries for this instance/service combo
                    conn.execute(
                        """INSERT INTO honeypot_block_entries
                           (ip_address, instance_id, service_name)
                           VALUES (?, ?, ?)
                           ON CONFLICT (ip_address, instance_id, service_name)
                           DO UPDATE SET blocked_at = CURRENT_TIMESTAMP""",
                        (normalized_ip, instance_id, service_name),
                    )
                    # Update instance last_alert_at and alert_count
                    conn.execute(
                        """UPDATE honeypot_instances
                           SET last_alert_at = CURRENT_TIMESTAMP, alert_count = alert_count + 1
                           WHERE id = ?""",
                        (instance_id,),
                    )
                    # Update threat indicators
                    self._update_threat_indicators(conn, normalized_ip)

            # Perform blocking outside the main transaction for new IPs
            if existing_block is None:
                try:
                    result = self.rules_engine.process_block(
                        [attacker_ip], added_by, note
                    )
                except Exception:
                    logger.exception(
                        "Failed to push block for %s via RulesEngine", normalized_ip
                    )
                else:
                    if result and result.get("ips_added"):
                        slack_notifier.honeypot_block(  # queues only; never waits
                            self.db_path, normalized_ip, instance_name, service_name)

        if existing_block is None:
            _write_audit_log(
                self.db_path,
                event_type="honeypot_block",
                action=f"Blocked {normalized_ip} via honeypot '{instance_name}' ({service_name})",
                user=added_by,
                target_ips=[normalized_ip],
                details={
                    "instance_id": instance_id,
                    "instance_name": instance_name,
                    "service_name": service_name,
                },
            )
            logger.info(
                "Blocked IP %s from honeypot '%s' (service: %s)",
                normalized_ip, instance_name, service_name,
            )
            if self.alert_forwarder is not None:
                self.alert_forwarder.forward_alert({
                    "attacker_ip": normalized_ip,
                    "service_name": service_name,
                    "instance_id": instance_id,
                    "instance_name": instance_name,
                    "alert_timestamp": timestamp,
                    "status": "blocked",
                    "raw_payload": raw_payload,
                })
            return {"action": "blocked"}
        else:
            _write_audit_log(
                self.db_path,
                event_type="honeypot_alert",
                action=f"Repeat detection of {normalized_ip} from honeypot '{instance_name}' ({service_name})",
                user=added_by,
                target_ips=[normalized_ip],
                details={
                    "instance_id": instance_id,
                    "instance_name": instance_name,
                    "service_name": service_name,
                    "status": "updated",
                },
            )
            logger.info(
                "Updated existing block for IP %s from honeypot '%s' (service: %s)",
                normalized_ip, instance_name, service_name,
            )
            if self.alert_forwarder is not None:
                self.alert_forwarder.forward_alert({
                    "attacker_ip": normalized_ip,
                    "service_name": service_name,
                    "instance_id": instance_id,
                    "instance_name": instance_name,
                    "alert_timestamp": timestamp,
                    "status": "updated",
                    "raw_payload": raw_payload,
                })
            return {"action": "updated"}

    def _update_threat_indicators(self, conn, attacker_ip: str) -> None:
        """Recompute lateral_movement and port_scanner flags for an IP.

        Sets lateral_movement=1 if the IP has been seen on 2+ distinct instances.
        Sets port_scanner=1 if the IP has been seen on 3+ distinct services.

        Args:
            conn: Active database connection.
            attacker_ip: The normalized attacker IP address.
        """
        # Count distinct instances for this IP
        row = conn.execute(
            "SELECT COUNT(DISTINCT instance_id) AS cnt FROM honeypot_block_entries WHERE ip_address = ?",
            (attacker_ip,),
        ).fetchone()
        distinct_instances = row["cnt"] if row else 0

        # Count distinct services for this IP
        row = conn.execute(
            "SELECT COUNT(DISTINCT service_name) AS cnt FROM honeypot_block_entries WHERE ip_address = ?",
            (attacker_ip,),
        ).fetchone()
        distinct_services = row["cnt"] if row else 0

        lateral_movement = 1 if distinct_instances >= 2 else 0
        port_scanner = 1 if distinct_services >= 3 else 0

        # Update all rows for this IP
        conn.execute(
            """UPDATE honeypot_block_entries
               SET lateral_movement = ?, port_scanner = ?
               WHERE ip_address = ?""",
            (lateral_movement, port_scanner, attacker_ip),
        )

    # ── Expiry and Cleanup ──

    def run_expiry_check(self) -> dict:
        """Check for expired honeypot blocks and remove them.

        Reads honeypot_timeout from app_settings. If timeout is 0, blocks are
        permanent and no expiry is performed. An IP expires when none of its
        honeypot rows is newer than the timeout. For each expired IP:
        - If a feed, DNS entry or manual block holds it, only remove the
          honeypot_block_entries rows.
        - Otherwise call RulesEngine.process_unblock and remove the rows after
          it succeeds. If it fails, the rows stay for the next check.
        Writes audit_log entries with event_type 'honeypot_expiry' for each expired IP.

        Returns:
            Dict with 'expired_count' (int) and 'expired_ips' (list of str).
        """
        try:
            with _block_lock:
                with get_db(self.db_path) as conn:
                    # Read timeout from app_settings
                    settings_row = conn.execute(
                        "SELECT honeypot_timeout FROM app_settings WHERE id = 1"
                    ).fetchone()
                    timeout = settings_row["honeypot_timeout"] if settings_row and settings_row["honeypot_timeout"] is not None else 86400

                    # timeout=0 means permanent — skip expiry entirely
                    if timeout == 0:
                        return {"expired_count": 0, "expired_ips": []}

                    # IPs whose newest honeypot row has expired
                    expired_ips = [row["ip_address"] for row in conn.execute(
                        "SELECT ip_address FROM honeypot_block_entries GROUP BY ip_address"
                        " HAVING MAX(CAST(strftime('%s', blocked_at) AS INTEGER)) + ?"
                        " < CAST(strftime('%s', 'now') AS INTEGER)",
                        (timeout,),
                    )]

                    if not expired_ips:
                        return {"expired_count": 0, "expired_ips": []}

                    # No honeypot row of these IPs is current, so none of them counts
                    held = held_elsewhere(conn, expired_ips, excluding=("honeypot", None))

                ips_to_unblock = [ip for ip in expired_ips if ip not in held]
                if ips_to_unblock:
                    try:
                        kept = self._unblock(ips_to_unblock, "honeypot:expiry",
                                             ("honeypot", None))["ips_held"]
                        held.update(kept)
                        ips_to_unblock = [ip for ip in ips_to_unblock if ip not in kept]
                    except Exception:
                        logger.exception("Failed to process unblock for expired honeypot IPs: %s", ips_to_unblock)
                        expired_ips = [ip for ip in expired_ips if ip in held]
                        ips_to_unblock = []

                with get_db(self.db_path) as conn:
                    # Rows added since the check are newer and are left in place
                    conn.executemany(
                        "DELETE FROM honeypot_block_entries WHERE ip_address = ?"
                        " AND CAST(strftime('%s', blocked_at) AS INTEGER) + ? < CAST(strftime('%s', 'now') AS INTEGER)",
                        [(ip, timeout) for ip in expired_ips],
                    )

            audit_entries = [
                {"ip": ip, "timeout": timeout, "has_other_sources": ip in held}
                for ip in expired_ips
            ]

            # Write audit logs outside the main transaction to avoid locking
            for entry in audit_entries:
                _write_audit_log(
                    self.db_path,
                    event_type="honeypot_expiry",
                    action=f"Honeypot block expired for {entry['ip']} (timeout={entry['timeout']}s, retained={'yes' if entry['has_other_sources'] else 'no'})",
                    target_ips=[entry["ip"]],
                    details={
                        "ip_address": entry["ip"],
                        "timeout": entry["timeout"],
                        "has_other_sources": entry["has_other_sources"],
                    },
                )

            logger.info("Honeypot expiry check: expired %d IPs, unblocked %d", len(expired_ips), len(ips_to_unblock))
            return {"expired_count": len(expired_ips), "expired_ips": expired_ips}

        except Exception:
            logger.exception("Error during honeypot expiry check")
            return {"expired_count": 0, "expired_ips": []}

    def cleanup_old_alerts(self) -> int:
        """Delete alerts beyond the 10,000 record cap.

        Retains only the most recent 10,000 alerts by received_at timestamp.
        Older records are deleted.

        Returns:
            Count of deleted alert records.
        """
        try:
            with get_db(self.db_path) as conn:
                # Count total alerts
                count_row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM honeypot_alerts"
                ).fetchone()
                total = count_row["cnt"] if count_row else 0

                if total <= 10000:
                    return 0

                # Delete alerts beyond the 10,000 cap (keep most recent)
                cursor = conn.execute(
                    """DELETE FROM honeypot_alerts
                       WHERE id NOT IN (
                           SELECT id FROM honeypot_alerts
                           ORDER BY received_at DESC
                           LIMIT 10000
                       )"""
                )
                deleted = cursor.rowcount

            if deleted > 0:
                logger.info("Cleaned up %d old honeypot alerts (cap: 10,000)", deleted)

            return deleted

        except Exception:
            logger.exception("Error during honeypot alert cleanup")
            return 0





    # ── Configuration ──

    def get_settings(self) -> dict:
        """Return honeypot settings from app_settings.

        Returns:
            Dict with honeypot settings and SIEM forwarding configuration.
        """
        with get_db(self.db_path) as conn:
            row = conn.execute(
                "SELECT honeypot_timeout, honeypot_staleness_threshold,"
                " elastic_enabled, elastic_host, elastic_index, elastic_api_key, elastic_tls_verify,"
                " syslog_enabled, syslog_host, syslog_port, syslog_protocol, syslog_facility"
                " FROM app_settings WHERE id = 1"
            ).fetchone()
            if row:
                unreadable = {}
                try:
                    api_key = stored_secrets.open_elastic_key(
                        row["elastic_api_key"], self.db_path)
                except vault.DecryptError:
                    api_key, unreadable = "", {"elastic_api_key_unreadable": True}
                return {
                    **unreadable,
                    "honeypot_timeout": row["honeypot_timeout"] if row["honeypot_timeout"] is not None else 86400,
                    "honeypot_staleness_threshold": row["honeypot_staleness_threshold"] if row["honeypot_staleness_threshold"] is not None else 3600,
                    "elastic_enabled": row["elastic_enabled"] if row["elastic_enabled"] is not None else 0,
                    "elastic_host": row["elastic_host"] or "",
                    "elastic_index": row["elastic_index"] if row["elastic_index"] is not None else "honeypot-alerts",
                    "elastic_api_key": api_key,
                    "elastic_tls_verify": row["elastic_tls_verify"] if row["elastic_tls_verify"] is not None else 1,
                    "syslog_enabled": row["syslog_enabled"] if row["syslog_enabled"] is not None else 0,
                    "syslog_host": row["syslog_host"] or "",
                    "syslog_port": row["syslog_port"] if row["syslog_port"] is not None else 514,
                    "syslog_protocol": row["syslog_protocol"] if row["syslog_protocol"] is not None else "udp",
                    "syslog_facility": row["syslog_facility"] if row["syslog_facility"] is not None else "local0",
                }
            return {
                "honeypot_timeout": 86400,
                "honeypot_staleness_threshold": 3600,
                "elastic_enabled": 0,
                "elastic_host": "",
                "elastic_index": "honeypot-alerts",
                "elastic_api_key": "",
                "elastic_tls_verify": 1,
                "syslog_enabled": 0,
                "syslog_host": "",
                "syslog_port": 514,
                "syslog_protocol": "udp",
                "syslog_facility": "local0",
            }

    def update_settings(self, timeout=None, staleness_threshold=None,
                         elastic_enabled=None, elastic_host=None,
                         elastic_index=None, elastic_api_key=None,
                         elastic_tls_verify=None, syslog_enabled=None,
                         syslog_host=None, syslog_port=None,
                         syslog_protocol=None, syslog_facility=None) -> dict:
        """Update honeypot settings in app_settings.

        Validates timeout: must be 0 or in range [300, 2592000].
        Validates staleness_threshold: must be > 0.
        Validates SIEM fields when enabled.

        Args:
            timeout: New honeypot_timeout value, or None to leave unchanged.
            staleness_threshold: New honeypot_staleness_threshold value, or None to leave unchanged.
            elastic_enabled: 1 to enable Elasticsearch forwarding, 0 to disable.
            elastic_host: Elasticsearch host URL (must be http:// or https:// when enabled).
            elastic_index: Elasticsearch index name. Defaults to 'honeypot-alerts'.
            elastic_api_key: API key for Elasticsearch authentication.
            elastic_tls_verify: 1 to verify TLS certs, 0 to skip.
            syslog_enabled: 1 to enable Syslog forwarding, 0 to disable.
            syslog_host: Syslog server hostname (must be non-empty when enabled).
            syslog_port: Syslog server port (must be 1-65535 when enabled). Defaults to 514.
            syslog_protocol: Transport protocol ('udp', 'tcp', 'tcp+tls').
            syslog_facility: Syslog facility name. Defaults to 'local0'.

        Returns:
            Dict with updated settings.

        Raises:
            ValueError: If any setting value is invalid.
        """
        if timeout is not None:
            if not isinstance(timeout, int):
                raise ValueError("Timeout must be an integer.")
            if timeout != 0 and (timeout < 300 or timeout > 2592000):
                raise ValueError(
                    "Timeout must be 0 (permanent) or between 300 and 2592000 seconds."
                )

        if staleness_threshold is not None:
            if not isinstance(staleness_threshold, int):
                raise ValueError("Staleness threshold must be an integer.")
            if staleness_threshold <= 0:
                raise ValueError("Staleness threshold must be greater than 0.")

        # Apply defaults for SIEM fields
        if elastic_index is not None and not elastic_index:
            elastic_index = "honeypot-alerts"
        if syslog_port is None and syslog_enabled:
            syslog_port = 514
        if syslog_facility is not None and not syslog_facility:
            syslog_facility = "local0"

        # Validate Elasticsearch settings when enabled
        if elastic_enabled:
            host = elastic_host or ""
            if not (host.startswith("http://") or host.startswith("https://")):
                raise ValueError(
                    "Elasticsearch host must be a valid HTTP or HTTPS URL."
                )

        # Validate Syslog settings when enabled
        if syslog_enabled:
            if not syslog_host:
                raise ValueError(
                    "Syslog host must be a non-empty string when Syslog is enabled."
                )
            if syslog_port is not None:
                if not isinstance(syslog_port, int):
                    raise ValueError("Syslog port must be an integer.")
                if syslog_port < 1 or syslog_port > 65535:
                    raise ValueError(
                        "Syslog port must be between 1 and 65535."
                    )

        with get_db(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")  # the saved key and host cannot change underneath
            if elastic_host and elastic_api_key is None:
                saved = conn.execute(
                    "SELECT elastic_host, elastic_api_key FROM app_settings WHERE id = 1"
                ).fetchone()
                # A saved key belongs to the host it was entered for
                if saved and saved["elastic_api_key"] and elastic_host != saved["elastic_host"]:
                    raise ValueError(
                        "Enter the Elasticsearch API key again to change the host. The saved "
                        "key is not sent to a different host. For a host without a key, "
                        "save an empty host first.")
            if timeout is not None:
                conn.execute(
                    "UPDATE app_settings SET honeypot_timeout = ? WHERE id = 1",
                    (timeout,),
                )
            if staleness_threshold is not None:
                conn.execute(
                    "UPDATE app_settings SET honeypot_staleness_threshold = ? WHERE id = 1",
                    (staleness_threshold,),
                )
            if elastic_enabled is not None:
                conn.execute(
                    "UPDATE app_settings SET elastic_enabled = ? WHERE id = 1",
                    (elastic_enabled,),
                )
            if elastic_host is not None:
                conn.execute(
                    "UPDATE app_settings SET elastic_host = ? WHERE id = 1",
                    (elastic_host,),
                )
            if elastic_index is not None:
                conn.execute(
                    "UPDATE app_settings SET elastic_index = ? WHERE id = 1",
                    (elastic_index,),
                )
            if elastic_api_key is not None:
                conn.execute(
                    "UPDATE app_settings SET elastic_api_key = ? WHERE id = 1",
                    (stored_secrets.seal_elastic_key(elastic_api_key, self.db_path),),
                )
            if elastic_tls_verify is not None:
                conn.execute(
                    "UPDATE app_settings SET elastic_tls_verify = ? WHERE id = 1",
                    (elastic_tls_verify,),
                )
            if syslog_enabled is not None:
                conn.execute(
                    "UPDATE app_settings SET syslog_enabled = ? WHERE id = 1",
                    (syslog_enabled,),
                )
            if syslog_host is not None:
                conn.execute(
                    "UPDATE app_settings SET syslog_host = ? WHERE id = 1",
                    (syslog_host,),
                )
            if syslog_port is not None:
                conn.execute(
                    "UPDATE app_settings SET syslog_port = ? WHERE id = 1",
                    (syslog_port,),
                )
            if syslog_protocol is not None:
                conn.execute(
                    "UPDATE app_settings SET syslog_protocol = ? WHERE id = 1",
                    (syslog_protocol,),
                )
            if syslog_facility is not None:
                conn.execute(
                    "UPDATE app_settings SET syslog_facility = ? WHERE id = 1",
                    (syslog_facility,),
                )

        logger.info(
            "Updated honeypot settings: timeout=%s, staleness_threshold=%s, "
            "elastic_enabled=%s, syslog_enabled=%s",
            timeout, staleness_threshold, elastic_enabled, syslog_enabled,
        )
        return self.get_settings()

    # ── Query / Stats ──

    def get_alerts(self, page: int = 1, per_page: int = 50, search: str = None) -> dict:
        """Return paginated, filterable alert history sorted by received_at DESC.

        Search filters by attacker_ip, service_name, or instance name (case-insensitive).

        Args:
            page: Page number (1-based).
            per_page: Number of alerts per page.
            search: Optional search term to filter results.

        Returns:
            Dict with 'alerts' (list), 'total' (int), 'page' (int), 'pages' (int).
        """
        with get_db(self.db_path) as conn:
            base_query = """
                FROM honeypot_alerts ha
                LEFT JOIN honeypot_instances hi ON ha.instance_id = hi.id
            """
            params = []

            if search:
                search_term = f"%{search}%"
                base_query += """
                    WHERE (ha.attacker_ip LIKE ? COLLATE NOCASE
                           OR ha.service_name LIKE ? COLLATE NOCASE
                           OR hi.name LIKE ? COLLATE NOCASE)
                """
                params = [search_term, search_term, search_term]

            # Get total count
            count_row = conn.execute(
                f"SELECT COUNT(*) AS cnt {base_query}", params
            ).fetchone()
            total = count_row["cnt"] if count_row else 0

            pages = max(1, math.ceil(total / per_page))
            offset = (page - 1) * per_page

            # Get paginated results
            rows = conn.execute(
                f"""SELECT ha.id, ha.attacker_ip, ha.service_name, ha.instance_id,
                           ha.alert_timestamp, ha.received_at, ha.status,
                           ha.raw_payload,
                           hi.name AS instance_name
                    {base_query}
                    ORDER BY ha.received_at DESC
                    LIMIT ? OFFSET ?""",
                params + [per_page, offset],
            ).fetchall()

            alerts = []
            for row in rows:
                alerts.append({
                    "id": row["id"],
                    "attacker_ip": row["attacker_ip"],
                    "service_name": row["service_name"],
                    "instance_id": row["instance_id"],
                    "instance_name": row["instance_name"],
                    "alert_timestamp": row["alert_timestamp"],
                    "received_at": row["received_at"],
                    "status": row["status"],
                    "raw_payload": row["raw_payload"],
                })

            return {
                "alerts": alerts,
                "total": total,
                "page": page,
                "pages": pages,
            }

    def get_blocked_ips(self) -> list:
        """Return all currently honeypot-blocked IPs with instance/service/threat info.

        Joins honeypot_block_entries with honeypot_instances to include instance name.

        Returns:
            List of dicts with ip_address, instance_id, instance_name, service_name,
            blocked_at, lateral_movement, port_scanner.
        """
        with get_db(self.db_path) as conn:
            rows = conn.execute(
                """SELECT hbe.ip_address, hbe.instance_id, hbe.service_name,
                          hbe.blocked_at, hbe.lateral_movement, hbe.port_scanner,
                          hi.name AS instance_name
                   FROM honeypot_block_entries hbe
                   LEFT JOIN honeypot_instances hi ON hbe.instance_id = hi.id
                   ORDER BY hbe.blocked_at DESC"""
            ).fetchall()

            return [
                {
                    "ip_address": row["ip_address"],
                    "instance_id": row["instance_id"],
                    "instance_name": row["instance_name"],
                    "service_name": row["service_name"],
                    "blocked_at": row["blocked_at"],
                    "lateral_movement": bool(row["lateral_movement"]),
                    "port_scanner": bool(row["port_scanner"]),
                }
                for row in rows
            ]

    def get_alerts_page(self, query: paging.Request) -> dict:
        """One page of the alert history; ``query`` comes from ``ALERT_VIEW``."""
        with get_db(self.db_path) as conn:
            return paging.fetch(
                conn, query,
                columns="ha.id, ha.attacker_ip, ha.service_name, ha.instance_id,"
                        " ha.alert_timestamp, ha.received_at, ha.status, ha.raw_payload,"
                        " hi.name AS instance_name",
                source="honeypot_alerts ha"
                       " LEFT JOIN honeypot_instances hi ON ha.instance_id = hi.id",
            )

    def get_blocked_summary(self, query: paging.Request, push_status) -> dict:
        """One page with one item per honeypot-blocked IP: who reported it, how,
        and device status. ``query`` comes from ``BLOCKED_VIEW``.

        ``push_status(conn, entry_ids)`` returns the ``push_status`` fields of
        each blocklist entry. ``blocked_total`` counts all blocked IPs, whatever
        the search. The number of queries does not depend on the number of IPs.
        """
        with get_db(self.db_path) as conn:
            page = paging.fetch(conn, query, columns="*", source=_BLOCKED_SOURCE)
            page["blocked_total"] = conn.execute(
                "SELECT COUNT(DISTINCT ip_address) FROM honeypot_block_entries").fetchone()[0]
            ips = [item["ip_address"] for item in page["items"]]
            marks = ",".join("?" * len(ips))
            payloads = {row["attacker_ip"]: row["raw_payload"] for row in conn.execute(
                "SELECT attacker_ip, raw_payload FROM honeypot_alerts WHERE id IN"
                f" (SELECT MAX(id) FROM honeypot_alerts WHERE attacker_ip IN ({marks})"
                "  GROUP BY attacker_ip)", ips)}
            entries = {row["ip_address"]: row["id"] for row in conn.execute(
                f"SELECT id, ip_address FROM block_entries WHERE ip_address IN ({marks})", ips)}
            push = push_status(conn, list(entries.values()))
        for item in page["items"]:
            ip = item["ip_address"]
            del item["names_text"], item["services_text"]
            for key in ("honeypots", "services"):
                item[key] = [value for value in json.loads(item[key]) if value]
            item["lateral_movement"] = bool(item["lateral_movement"])
            item["port_scanner"] = bool(item["port_scanner"])
            item["detail"] = self._describe(payloads.get(ip))
            item["blocked"] = ip in entries
            item.update(push.get(entries.get(ip), {}))
        return page


    @staticmethod
    def _describe(raw_payload) -> str:
        """Short description of an alert. Attempted passwords are left out."""
        try:
            data = json.loads(raw_payload)
            logdata = data.get("logdata") or {}
            parts = []
            if data.get("dst_port") not in (None, -1):
                parts.append(f"port {data['dst_port']}")
            if logdata.get("USERNAME"):
                parts.append(f"tried user '{str(logdata['USERNAME'])[:60]}'")
            if logdata.get("PATH"):
                parts.append(f"requested {str(logdata['PATH'])[:80]}")
            return ", ".join(parts)
        except (TypeError, ValueError, AttributeError):
            return ""

    def get_stats(self) -> dict:
        """Return summary statistics for the honeypot system.

        Returns:
            Dict with total_instances, active_instances, alerts_24h, blocked_ips,
            offline_bundle_available, and offline_bundle_size_bytes.
        """
        with get_db(self.db_path) as conn:
            # Total instances
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM honeypot_instances"
            ).fetchone()
            total_instances = row["cnt"] if row else 0

            # Active instances (using staleness threshold logic)
            staleness_threshold = self._get_staleness_threshold(conn)
            row = conn.execute(
                """SELECT COUNT(*) AS cnt FROM honeypot_instances
                   WHERE last_alert_at IS NOT NULL
                     AND CAST(strftime('%%s', 'now') AS INTEGER)
                         - CAST(strftime('%%s', last_alert_at) AS INTEGER) <= ?""",
                (staleness_threshold,),
            ).fetchone()
            active_instances = row["cnt"] if row else 0

            # Alerts in last 24 hours
            row = conn.execute(
                """SELECT COUNT(*) AS cnt FROM honeypot_alerts
                   WHERE CAST(strftime('%%s', 'now') AS INTEGER)
                         - CAST(strftime('%%s', received_at) AS INTEGER) <= 86400"""
            ).fetchone()
            alerts_24h = row["cnt"] if row else 0

            # Distinct blocked IPs
            row = conn.execute(
                "SELECT COUNT(DISTINCT ip_address) AS cnt FROM honeypot_block_entries"
            ).fetchone()
            blocked_ips = row["cnt"] if row else 0

            # Offline bundle metadata
            bundle_info = self.get_offline_bundle_info()

            return {
                "total_instances": total_instances,
                "active_instances": active_instances,
                "alerts_24h": alerts_24h,
                "blocked_ips": blocked_ips,
                "offline_bundle_available": bundle_info["available"],
                "offline_bundle_size_bytes": bundle_info["size_bytes"] if bundle_info["size_bytes"] is not None else 0,
            }

    def _row_to_instance_dict(self, row, staleness_threshold: int) -> dict:
        """Convert a database row to an instance dict with computed status.

        Args:
            row: sqlite3.Row from honeypot_instances table.
            staleness_threshold: Seconds before an instance is considered stale.

        Returns:
            Dict with instance fields and computed 'status'.
        """
        last_alert_at = row["last_alert_at"]

        if last_alert_at is None:
            status = "pending"
        else:
            # Parse the timestamp — handle both string and datetime
            if isinstance(last_alert_at, str):
                try:
                    last_alert_dt = datetime.fromisoformat(last_alert_at)
                except ValueError:
                    last_alert_dt = datetime.strptime(last_alert_at, "%Y-%m-%d %H:%M:%S")
            else:
                last_alert_dt = last_alert_at

            # Make timezone-aware if naive
            if last_alert_dt.tzinfo is None:
                last_alert_dt = last_alert_dt.replace(tzinfo=timezone.utc)

            now = datetime.now(timezone.utc)
            age_seconds = (now - last_alert_dt).total_seconds()

            status = "active" if age_seconds <= staleness_threshold else "stale"

        services = row["services"]
        if isinstance(services, str):
            try:
                services = json.loads(services)
            except (json.JSONDecodeError, TypeError):
                services = []

        expires_at, now = row["token_expires_at"], clock.now()
        left = lifetime.remaining(expires_at, now)
        return {
            "id": row["id"],
            "token_expires_at": expires_at,
            "remaining_seconds": int(left.total_seconds()),
            "time_left": lifetime.describe(left),
            "expired": lifetime.is_expired(expires_at, now),
            "expiring_soon": lifetime.expiring_soon(expires_at, now),
            "name": row["name"],
            "ip_address": row["ip_address"],
            "services": services,
            "service_ports": json.loads(row["service_ports"] or "{}"),
            "server_url": row["server_url"] or "",
            "token_prefix": row["token_prefix"],
            "registered_at": row["registered_at"],
            "last_alert_at": last_alert_at,
            "alert_count": row["alert_count"],
            "status": status,
        }
    # Extra settings per service. Only selected services appear in a config.
    _SERVICE_DEFAULTS = {
        "ssh": {"ssh.version": "SSH-2.0-OpenSSH_5.1p1 Debian-4"},
        "ftp": {"ftp.banner": "FTP server ready"},
        "http": {"http.banner": "Apache/2.2.22 (Ubuntu)", "http.skin": "nasLogin"},
    }
    SERVICE_PORTS = {
        "ssh": 2222, "ftp": 21, "http": 80, "https": 443, "telnet": 23, "rdp": 3389,
        "vnc": 5900, "smb": 445, "mysql": 3306, "mssql": 1433, "redis": 6379,
        "httpproxy": 8080, "git": 9418, "snmp": 161, "tftp": 69, "sip": 5060,
    }

    def generate_instance_config(self, instance: dict, raw_token: str, soc_url: str) -> dict:
        """Generate an opencanary.conf dict for a specific instance.

        Args:
            instance: Instance dict from get_instance_by_token().
            raw_token: The raw API token (from the request header).
            soc_url: Base URL of the SOC server (e.g. https://soc.example.com).

        Returns:
            Dict representing the opencanary.conf JSON structure with:
            - device.node_id set to instance name
            - webhook handler URL pointing to soc_url/api/v1/honeypot/alert
            - X-Honeypot-Token header set to raw_token
            - Default service configuration based on instance services
        """
        config = {
            "device.node_id": instance.get("name", "opencanary"),
            "server.ip": "0.0.0.0",
            "ip.ignorelist": [],
            "logtype.ignorelist": [],
            "logger": {
                "class": "PyLogger",
                "kwargs": {
                    "formatters": {
                        "plain": {"format": "%(message)s"}
                    },
                    "handlers": {
                        "webhook": {
                            "class": "opencanary.logger.WebhookHandler",
                            "url": f"{soc_url}/api/v1/honeypot/alert",
                            "method": "POST",
                            "headers": {
                                "Content-Type": "application/json",
                                "X-Honeypot-Token": raw_token,
                            },
                            "status_code": 200,
                        }
                    },
                },
            },
        }

        # A self-signed SOC certificate would otherwise make every alert fail
        if soc_url.startswith("https://") and not global_settings()["verify_tls"]:
            config["logger"]["kwargs"]["handlers"]["webhook"]["verify"] = False

        ports = instance.get("service_ports") or {}
        for svc in instance.get("services") or []:
            svc = str(svc).strip().lower()
            if svc not in self.SERVICE_PORTS:
                continue
            config[f"{svc}.enabled"] = True
            if svc != "smb":
                config[f"{svc}.port"] = ports.get(svc, self.SERVICE_PORTS[svc])
            config.update(self._SERVICE_DEFAULTS.get(svc, {}))

        return config

    # Default bundle path (matches OFFLINE_BUNDLE_PATH in honeypot_routes.py)
    _DEFAULT_BUNDLE_PATH = default_output()

    def get_offline_bundle_info(self, bundle_path: str = None) -> dict:
        """Check if the offline bundle exists and return metadata.

        Args:
            bundle_path: Path to the bundle file. Defaults to
                ``offline_bundle/opencanary-offline.tar.gz``.

        Returns:
            Dict with keys: available (bool), size_bytes (int|None),
            last_built (str ISO timestamp|None), path (str).
        """
        if bundle_path is None:
            bundle_path = self._DEFAULT_BUNDLE_PATH

        if os.path.isfile(bundle_path):
            size_bytes = os.path.getsize(bundle_path)
            mtime = os.path.getmtime(bundle_path)
            last_built = datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat()
            return {
                "available": True,
                "size_bytes": size_bytes,
                "last_built": last_built,
                "path": bundle_path,
            }

        return {
            "available": False,
            "size_bytes": None,
            "last_built": None,
            "path": bundle_path,
        }


