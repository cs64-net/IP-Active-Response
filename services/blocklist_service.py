"""Blocklist service for managing the central IP blocklist."""

import ipaddress
import sqlite3
from contextlib import nullcontext
from typing import Dict, List, Tuple

from database import get_db
from services import device_records
from services.ip_validation import parse_network
from services.op_queue import chunked
from services.source_ownership import AUTOMATIC_PREFIXES

# Always protected, whatever the protected ranges setting holds
_LOOPBACK = tuple(map(ipaddress.ip_network,
                      ("127.0.0.0/8", "::1/128", "::ffff:127.0.0.0/104")))

# Always protected, whatever the protected ranges setting holds = (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))


class BlocklistService:
    """Core business logic for managing the central IP blocklist."""

    def __init__(self, db_path=None):
        self.db_path = db_path

    def _connection(self, conn=None):
        """Context for *conn*, left uncommitted, or for a new transaction."""
        return nullcontext(conn) if conn is not None else get_db(self.db_path)

    def validate_ip(self, ip_address: str) -> Tuple[bool, str]:
        """Validate IPv4/IPv6 address or CIDR network notation.

        Accepts:
            - Single IPs: 10.0.0.1 (treated as /32)
            - CIDR notation: 10.0.0.0/24

        Args:
            ip_address: String to validate as an IP address or CIDR network.

        Returns:
            Tuple of (is_valid, error_message). error_message is empty if valid.
        """
        try:
            parse_network(ip_address)
            return (True, "")
        except ValueError as e:
            return (False, str(e))

    def add_ip(self, ip_address: str, user: str, note: str = "") -> Dict:
        """Validate and add an IP to the blocklist.

        Args:
            ip_address: IPv4 or IPv6 address to block.
            user: Username of the person adding the block.
            note: Optional note for the entry.

        Returns:
            Dict with the new block entry data.

        Raises:
            ValueError: If IP is invalid, already exists, or falls within a protected range.
        """
        ip_str = ip_address.strip()
        valid, error_msg = self.validate_ip(ip_str)
        if not valid:
            raise ValueError(f"Invalid IP address: {error_msg}")

        # Normalize: always store with CIDR suffix
        if "/" in ip_str:
            network = ipaddress.ip_network(ip_str, strict=False)
            normalized = str(network)
        else:
            addr = ipaddress.ip_address(ip_str)
            suffix = "/128" if isinstance(addr, ipaddress.IPv6Address) else "/32"
            normalized = str(addr) + suffix

        # Check against protected ranges
        self._check_protected_ranges(normalized)

        with get_db(self.db_path) as conn:
            # Check for duplicate
            existing = conn.execute(
                "SELECT id FROM block_entries WHERE ip_address = ?",
                (normalized,),
            ).fetchone()
            if existing:
                raise ValueError(f"IP address {normalized} is already in the blocklist")

            conn.execute(
                "INSERT INTO block_entries (ip_address, added_by, note) VALUES (?, ?, ?)",
                (normalized, user, note),
            )
            row = conn.execute(
                "SELECT id, ip_address, added_by, added_at, note FROM block_entries WHERE ip_address = ?",
                (normalized,),
            ).fetchone()

        return dict(row)

    def add_ips_bulk(self, ip_addresses: List[str], user: str, note: str = "",
                     skip_invalid: bool = False, conn=None) -> Dict:
        """Validate and add multiple IPs to the blocklist.

        By default (skip_invalid=False) the batch is all-or-nothing: if any IP
        is invalid, duplicated, already blocked, or in a protected range the
        entire batch is rejected.

        When skip_invalid=True (used by feed syncs), bad IPs are silently
        filtered out and the remaining valid IPs are inserted.  Skipped IPs
        are reported in the returned ``skipped`` list for logging.

        Args:
            ip_addresses: List of IPv4/IPv6 addresses or CIDR notations to block.
            user: Username of the person adding the blocks.
            note: Optional note for the entries.
            skip_invalid: If True, skip bad IPs instead of rejecting the batch.
            conn: Open connection to work in. The caller commits or rolls back.

        Returns:
            Dict with "added" (list of added IP dicts), "errors" (list of error
            strings), "skipped" (list of skipped IP strings, only when
            skip_invalid=True) and "held" (listed IPs of an automatic source
            that now also carry a manual hold; not an error).
        """
        errors = []
        skipped = []
        normalized_ips = []

        # Phase 1: Validate all IPs and normalize
        for ip in ip_addresses:
            ip_str = ip.strip()
            valid, error_msg = self.validate_ip(ip_str)
            if not valid:
                if skip_invalid:
                    skipped.append(ip_str)
                    continue
                errors.append(f"Invalid IP address '{ip_str}': {error_msg}")
                continue

            if "/" in ip_str:
                network = ipaddress.ip_network(ip_str, strict=False)
                normalized = str(network)
            else:
                addr = ipaddress.ip_address(ip_str)
                suffix = "/128" if isinstance(addr, ipaddress.IPv6Address) else "/32"
                normalized = str(addr) + suffix

            normalized_ips.append(normalized)

        # Phase 2: Check for duplicates within the batch
        seen = set()
        deduped = []
        for norm_ip in normalized_ips:
            if norm_ip in seen:
                if skip_invalid:
                    skipped.append(norm_ip)
                else:
                    errors.append(f"Duplicate IP in batch: {norm_ip}")
            else:
                seen.add(norm_ip)
                deduped.append(norm_ip)
        normalized_ips = deduped

        with self._connection(conn) as db:
            # Phase 3: Check protected ranges
            protected = self._protected_networks(db)
            allowed = []
            for norm_ip in normalized_ips:
                try:
                    self._check_protected_ranges(norm_ip, protected)
                except ValueError as e:
                    if skip_invalid:
                        skipped.append(norm_ip)
                        continue
                    errors.append(str(e))
                allowed.append(norm_ip)
            normalized_ips = allowed

            # Phase 4: Check for existing entries in DB
            held = []
            if skip_invalid or not errors:
                existing = self._listed(db, normalized_ips)
                # A person blocking what only a source listed is a new hold
                if not str(user).startswith(AUTOMATIC_PREFIXES):
                    held = self._source_only(db, [ip for ip in normalized_ips if ip in existing])
                holdable = set(held)
                for norm_ip in normalized_ips:
                    if norm_ip in existing and norm_ip not in holdable:
                        if skip_invalid:
                            skipped.append(norm_ip)
                        else:
                            errors.append(
                                f"IP address {norm_ip} is already in the blocklist"
                            )
                normalized_ips = [ip for ip in normalized_ips if ip not in existing]

            # All-or-nothing when not skipping: if any errors, reject entire batch
            if not skip_invalid and errors:
                return {"added": [], "errors": errors, "skipped": [], "held": []}
            for chunk in chunked(held):
                db.execute(
                    "UPDATE block_entries SET manual_hold = 1 "
                    f"WHERE ip_address IN ({','.join('?' for _ in chunk)})",
                    chunk,
                )

            # Phase 5: Insert all valid IPs in a single transaction
            added = []
            for chunk in chunked(normalized_ips):
                db.execute(
                    "INSERT INTO block_entries (ip_address, added_by, note) VALUES "
                    + ",".join("(?, ?, ?)" for _ in chunk),
                    [value for ip in chunk for value in (ip, user, note)],
                )
                rows = db.execute(
                    "SELECT id, ip_address, added_by, added_at, note FROM block_entries "
                    f"WHERE ip_address IN ({','.join('?' for _ in chunk)})",
                    chunk,
                )
                by_ip = {row["ip_address"]: dict(row) for row in rows}
                added.extend(by_ip[ip] for ip in chunk)

        return {"added": added, "errors": errors, "skipped": skipped, "held": held}

    def _source_only(self, conn, ips: List[str]) -> list:
        """Return those of *ips* that only an automatic source has listed."""
        found = set()
        for chunk in chunked(ips):
            rows = conn.execute(
                "SELECT ip_address FROM block_entries "
                f"WHERE ip_address IN ({','.join('?' for _ in chunk)}) "
                "AND IFNULL(manual_hold, 0) = 0 AND ("
                + " OR ".join("added_by LIKE ?" for _ in AUTOMATIC_PREFIXES) + ")",
                [*chunk, *(f"{prefix}%" for prefix in AUTOMATIC_PREFIXES)],
            )
            found.update(row[0] for row in rows)
        return [ip for ip in ips if ip in found]

    def _listed(self, conn, ips: List[str]) -> set:
        """Return those of *ips* that are in the blocklist."""
        listed = set()
        for chunk in chunked(ips):
            rows = conn.execute(
                "SELECT ip_address FROM block_entries "
                f"WHERE ip_address IN ({','.join('?' for _ in chunk)})",
                chunk,
            )
            listed.update(row[0] for row in rows)
        return listed

    def _protected_networks(self, conn) -> list:
        """Read the protected ranges, skipping malformed entries."""
        row = conn.execute(
            "SELECT protected_ranges FROM app_settings WHERE id = 1"
        ).fetchone()
        networks = []
        for line in ((row and row[0]) or "").split("\n"):
            if not line.strip():
                continue
            try:
                networks.append(ipaddress.ip_network(line.strip(), strict=False))
            except ValueError:
                continue
        return networks

    def _check_protected_ranges(self, normalized_ip: str, protected=None) -> None:
        """Check if an IP/CIDR falls within any protected range.

        Args:
            normalized_ip: Normalized IP with CIDR suffix (e.g. '10.0.1.2/32').
            protected: Networks from ``_protected_networks``; read if omitted.

        Raises:
            ValueError: If the IP overlaps with a protected range.
        """
        if protected is None:
            with get_db(self.db_path) as conn:
                protected = self._protected_networks(conn)

        try:
            target = ipaddress.ip_network(normalized_ip, strict=False)
        except ValueError:
            return

        for protected_net in (*_LOOPBACK, *protected):
            if target.overlaps(protected_net):
                raise ValueError(
                    f"IP {normalized_ip} is within protected range {protected_net}"
                )

    def remove_ip(self, ip_address: str) -> None:
        """Remove an IP from the blocklist. Cascade deletes push_statuses.

        Args:
            ip_address: IPv4 or IPv6 address to remove.

        Raises:
            ValueError: If IP is not found in the blocklist.
        """
        ip_str = ip_address.strip()

        # Normalize to match stored form
        if "/" in ip_str:
            network = ipaddress.ip_network(ip_str, strict=False)
            normalized = str(network)
        else:
            addr = ipaddress.ip_address(ip_str)
            suffix = "/128" if isinstance(addr, ipaddress.IPv6Address) else "/32"
            normalized = str(addr) + suffix

        with get_db(self.db_path) as conn:
            existing = conn.execute(
                "SELECT id FROM block_entries WHERE ip_address = ?",
                (normalized,),
            ).fetchone()
            if not existing:
                raise ValueError(f"IP address {normalized} not found in the blocklist")

            conn.execute(
                "DELETE FROM block_entries WHERE ip_address = ?",
                (normalized,),
            )

    def remove_ips_bulk(self, ip_addresses: List[str], conn=None) -> Dict:
        """Remove multiple IPs from the blocklist atomically in a single transaction.

        All specified IPs are normalized and removed in one transaction.
        IPs that don't exist in the blocklist are silently skipped (not treated as errors).
        Associated push_statuses are cascade-deleted via foreign key constraint.

        Args:
            ip_addresses: List of IPv4/IPv6 addresses or CIDR notations to remove.
            conn: Open connection to work in. The caller commits or rolls back.

        Returns:
            Dict with "removed" (list of IP strings removed) and "errors" (list of error strings).
        """
        errors = []
        normalized_ips = []

        # Phase 1: Validate and normalize all IPs
        for ip in ip_addresses:
            ip_str = ip.strip()
            valid, error_msg = self.validate_ip(ip_str)
            if not valid:
                errors.append(f"Invalid IP address '{ip_str}': {error_msg}")
                continue

            if "/" in ip_str:
                network = ipaddress.ip_network(ip_str, strict=False)
                normalized = str(network)
            else:
                addr = ipaddress.ip_address(ip_str)
                suffix = "/128" if isinstance(addr, ipaddress.IPv6Address) else "/32"
                normalized = str(addr) + suffix

            normalized_ips.append(normalized)

        if errors:
            return {"removed": [], "errors": errors}

        # Phase 2: Remove all IPs in a single transaction (atomic).
        # Non-existent IPs are silently skipped.
        with self._connection(conn) as db:
            listed = self._listed(db, normalized_ips)
            removed = [ip for ip in dict.fromkeys(normalized_ips) if ip in listed]
            for chunk in chunked(removed):
                db.execute(
                    "DELETE FROM block_entries "
                    f"WHERE ip_address IN ({','.join('?' for _ in chunk)})",
                    chunk,
                )

        return {"removed": removed, "errors": []}



    def get_blocklist(self) -> List[Dict]:
        """Return all current blocklist entries with push status.

        Returns:
            List of dicts, each with block entry fields and a push_statuses list.
        """
        with get_db(self.db_path) as conn:
            entries = conn.execute(
                "SELECT id, ip_address, added_by, added_at, note FROM block_entries ORDER BY added_at DESC"
            ).fetchall()

            # One query for all entries; the number of entries can be very large
            statuses = {}
            for row in conn.execute(
                f"""SELECT ps.block_entry_id, ps.id, ps.device_id,
                           {device_records.push_columns('ps')},
                           ps.pushed_at, ps.note,
                           md.hostname, md.device_type, md.friendly_name
                    FROM push_statuses ps
                    JOIN managed_devices md ON ps.device_id = md.id
                    ORDER BY ps.block_entry_id, ps.device_id"""
            ):
                status = dict(row)
                statuses.setdefault(status.pop("block_entry_id"), []).append(status)
            return [dict(entry, push_statuses=statuses.get(entry["id"], []))
                    for entry in entries]
