"""Events for the future notifications panel. For now they only go to the log."""
from __future__ import annotations

import logging

log = logging.getLogger("rustfox.events")


def emit(name: str, **data) -> None:
    log.info("%s %s", name, data)
