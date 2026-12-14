"""Shipping events to Graylog's Event Shipper input (GELF TCP), as CoPilot's other modules do.

`asyncgelf` puts each event's JSON in `short_message`; the input's JSON extractor turns it into
fields. When it can't connect it returns a description of the error instead of raising, so the
answer is checked here: a run that couldn't ship must fail, or its events would be lost.
"""

from typing import Any
from typing import Dict
from typing import List

import asyncgelf
from loguru import logger


class ShipError(Exception):
    """The events didn't reach Graylog."""


async def ship(host: str, port: str, events: List[Dict[str, Any]]) -> None:
    if not events:
        return
    sender = asyncgelf.GelfTcp(host=host, port=int(port))
    problem = await sender.tcp_handler(events)
    if problem is not None:
        logger.error("Event Shipper connection failed: {}", str(problem)[:200])
        raise ShipError("Could not send the events to the Event Shipper input on Graylog")
