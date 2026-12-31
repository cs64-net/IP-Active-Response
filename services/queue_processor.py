"""Background queue processor that drives the PushOrchestrator on a schedule.

Uses APScheduler to poll the operation queue at a configurable interval
and dispatch pending operations to devices via PushOrchestrator.
"""

import logging
from typing import Optional

from apscheduler.schedulers.background import BackgroundScheduler

from services import recovery, route_tagging, seed_cleanup
from services.push_orchestrator import PushOrchestrator

logger = logging.getLogger(__name__)


class QueueProcessor:
    """Periodically polls the operation queue and dispatches pending operations."""

    def __init__(self, db_path=None, poll_interval: int = 5):
        """Initialize with database path and poll interval.

        Args:
            db_path: Path to the SQLite database file.
            poll_interval: Seconds between queue polling cycles.
        """
        self.db_path = db_path
        self.poll_interval = poll_interval
        self.orchestrator = PushOrchestrator(db_path)
        self.scheduler: Optional[BackgroundScheduler] = None
        self.running = False

    def poll(self) -> None:
        """Queue recovered devices' work, dispatch, and visit idle devices."""
        recovery.run(self.db_path, self.orchestrator)
        self.orchestrator.process_pending_operations(
            tag_only=[*route_tagging.idle_devices(self.db_path),
                      *seed_cleanup.due_devices(self.db_path)])

    def start(self) -> None:
        """Start polling the operation queue."""
        # Rows left in_progress by the previous process have no worker
        self.orchestrator.reset_in_progress()
        self.orchestrator.start()
        self.scheduler = BackgroundScheduler()
        self.scheduler.add_job(
            self.poll,
            "interval",
            seconds=self.poll_interval,
            id="queue_processor",
        )
        self.scheduler.start()
        self.running = True
        logger.info("QueueProcessor started with %ds poll interval", self.poll_interval)

    def stop(self) -> None:
        """Stop polling and claim no more rows; running device calls finish."""
        self.orchestrator.stop()
        if self.scheduler is not None:
            self.scheduler.shutdown(wait=False)
            self.scheduler = None
        self.running = False
        logger.info("QueueProcessor stopped")
