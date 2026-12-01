"""STUB — real lib escalates CRITICAL logs to the Scan Health Monitor."""
import logging


class CriticalHandler(logging.Handler):
    """Flags that a CRITICAL (or higher) record was emitted.

    The real handler forwards to the health monitor; locally we expose
    ``.escalated`` so a degraded scan is observable in tests/harness.
    """

    def __init__(self, *args, **kwargs):
        super(CriticalHandler, self).__init__(*args, **kwargs)
        self.escalated = False

    def emit(self, record):
        if record.levelno >= logging.CRITICAL:
            self.escalated = True
