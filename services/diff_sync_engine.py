"""Differential synchronization engine for external blocklist feeds.

Computes differential changes between feed refreshes and manages
feed_entries records for multi-feed overlap detection.
"""

from __future__ import annotations

import logging
import time

from database import get_db
from services.feed_types import DiffResult, SyncResult
from services.ip_validation import canonical_ip
from services.op_queue import chunked
from services.source_ownership import held_elsewhere

logger = logging.getLogger(__name__)


class DiffSyncEngine:
    """Computes differential changes and applies them via the RulesEngine."""

    CHUNK_SIZE = 1000

    def __init__(self, db_path: str = None, rules_engine=None):
        """Initialize with database path and optional RulesEngine.

        Args:
            db_path: Path to the SQLite database file. Defaults to Config.DATABASE_PATH.
            rules_engine: RulesEngine instance for bulk block/unblock operations.
        """
        self.db_path = db_path
        self.rules_engine = rules_engine

    def compute_diff(self, feed_id: int, new_ips: set[str]) -> DiffResult:
        """Compute IPs to add and IPs to remove for a feed.

        Compares the new IP set against the previously stored set for this feed.
        Spellings of the same address count as equal.

        Args:
            feed_id: The database ID of the feed.
            new_ips: The current set of IPs parsed from the feed.

        Returns:
            DiffResult with ips_to_add (new - previous, in canonical form) and
            ips_to_remove (previous - new, as stored).
        """
        new = {canonical_ip(ip) for ip in new_ips}
        previous = {ip: canonical_ip(ip) for ip in self._get_previous_ips(feed_id)}
        return DiffResult(
            ips_to_add=new - set(previous.values()),
            ips_to_remove={ip for ip, key in previous.items() if key not in new},
        )

    def apply_diff(self, feed_id: int, feed_name: str, diff: DiffResult) -> SyncResult:
        """Apply computed diff: bulk add new IPs, bulk remove stale IPs.

        Adds new IPs via RulesEngine.process_block() in chunks of CHUNK_SIZE.
        An IP enters feed_entries only when its chunk succeeded, so the next
        refresh retries a failed chunk. Removals go through release(). Only
        added and removed rows of feed_entries are written.

        Args:
            feed_id: The database ID of the feed.
            feed_name: The name of the feed (used for added_by tagging).
            diff: DiffResult containing ips_to_add and ips_to_remove sets.

        Returns:
            SyncResult with counts, operation_ids, and any errors.
        """
        start_time = time.time()
        result = SyncResult(ips_added=0, ips_removed=0, duration_seconds=0.0)
        added_by = f"feed:{feed_name}"

        for i, chunk in enumerate(chunked(sorted(diff.ips_to_add), self.CHUNK_SIZE)):
            try:
                # The rows include IPs already listed (this feed holds them too)
                # and commit with the block
                block = self.rules_engine.process_block(
                    chunk, added_by, skip_invalid=True,
                    record=lambda conn: self._insert_feed_entries(feed_id, chunk, conn))
                result.operation_ids.append(block["operation_id"])
                result.ips_added += len(block.get("ips_added", []))
                result.errors.extend(block.get("errors") or [])
            except Exception as e:
                logger.error("Error adding chunk %d for feed %s: %s", i, feed_name, e)
                result.errors.append(f"Add chunk {i} failed: {e}")

        result.errors.extend(self.release(feed_id, feed_name, diff.ips_to_remove, result))

        result.duration_seconds = time.time() - start_time
        logger.info(
            "Feed %s sync complete: %d added, %d removed in %.2fs",
            feed_name, result.ips_added, result.ips_removed, result.duration_seconds,
        )
        return result

    def release(self, feed_id: int, feed_name: str, ips: set[str],
                result: SyncResult) -> list[str]:
        """Drop IPs from a feed, unblocking those no other source holds.

        Rows of IPs held elsewhere are deleted at once. Other rows are deleted
        only after their unblock chunk succeeded, so a failed removal is tried
        again by the next refresh.

        Args:
            feed_id: The database ID of the feed.
            feed_name: The name of the feed (used for tagging).
            ips: IPs as stored in feed_entries.
            result: Removed count, operation_ids and RulesEngine errors are
                added to it.

        Returns:
            One message per failed unblock chunk.
        """
        if not ips:
            return []
        with get_db(self.db_path) as conn:
            held = held_elsewhere(conn, ips, excluding=("feed", feed_id))
        self._delete_feed_entries(feed_id, held)

        failures: list[str] = []
        for i, chunk in enumerate(chunked(sorted(set(ips) - held), self.CHUNK_SIZE)):
            try:
                unblock = self.rules_engine.process_unblock(
                    chunk, f"feed:{feed_name}", releasing=("feed", feed_id))
                result.operation_ids.append(unblock["operation_id"])
                result.ips_removed += len(unblock.get("ips_removed", []))
                if unblock.get("errors"):
                    raise ValueError("; ".join(unblock["errors"]))
                self._delete_feed_entries(feed_id, chunk)
            except Exception as e:
                logger.error("Error removing chunk %d for feed %s: %s", i, feed_name, e)
                failures.append(f"Remove chunk {i} failed: {e}")
        return failures

    def _get_previous_ips(self, feed_id: int) -> set[str]:
        """Load the previous IP set for a feed from feed_entries table.

        Args:
            feed_id: The database ID of the feed.

        Returns:
            Set of IP address strings previously associated with this feed.
        """
        with get_db(self.db_path) as conn:
            rows = conn.execute(
                "SELECT ip_address FROM feed_entries WHERE feed_id = ?",
                (feed_id,),
            ).fetchall()
            return {row["ip_address"] for row in rows}

    def _insert_feed_entries(self, feed_id: int, ips, conn) -> None:
        """Add rows for IPs to this feed, in the caller's transaction."""
        conn.executemany(
            "INSERT OR IGNORE INTO feed_entries (feed_id, ip_address) VALUES (?, ?)",
            [(feed_id, ip) for ip in ips],
        )

    def _delete_feed_entries(self, feed_id: int, ips) -> None:
        """Delete this feed's rows for IPs."""
        if not ips:
            return
        with get_db(self.db_path) as conn:
            conn.executemany(
                "DELETE FROM feed_entries WHERE feed_id = ? AND ip_address = ?",
                [(feed_id, ip) for ip in ips],
            )
