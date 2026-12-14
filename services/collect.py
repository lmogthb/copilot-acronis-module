"""One collection run for one customer: read Acronis since a time, skip what the customer's index
already holds, ship the rest.

EDR incidents and alerts are read and shipped apart, so one failing doesn't hold the other back;
the run still fails, naming what failed, so CoPilot's job reports it and its next window covers it.
"""

from dataclasses import dataclass
from typing import Any
from typing import Awaitable
from typing import Callable
from typing import Dict
from typing import List

from loguru import logger

from services.client import AcronisClient
from services.client import AcronisError
from services.client import alerts_since
from services.client import incident_detail
from services.client import incidents_since
from services.dedup import IndexerError
from services.dedup import known_values
from services.event_shipper import ShipError
from services.events import alert_event
from services.events import detection_events
from services.events import incident_event
from services.events import is_excluded_alert
from services.events import version_key

Ship = Callable[[List[Dict[str, Any]]], Awaitable[None]]


class CollectError(Exception):
    """A run that didn't ship everything it read."""


@dataclass
class Collected:
    incidents: int = 0
    detections: int = 0
    alerts: int = 0


def _unique(items: List[Dict[str, Any]], key: str) -> List[Dict[str, Any]]:
    seen = {}
    for item in items:
        if item.get(key):
            seen.setdefault(item[key], item)
    return list(seen.values())


async def _collect_incidents(customer_code: str, client: AcronisClient, indexer, ship: Ship, since_ns: int, result: Collected) -> None:
    listed = _unique(await incidents_since(client, since_ns), "incident_id")
    versions = {version_key(i["incident_id"], i.get("updated_at")): i for i in listed}
    sent = await known_values(indexer, customer_code, "edr_incident", "acronis_version_key", versions)
    changed = [i for key, i in versions.items() if key not in sent]
    if not changed:
        return
    known_ids = await known_values(indexer, customer_code, "edr_incident", "acronis_incident_id", [i["incident_id"] for i in changed])

    events: List[Dict[str, Any]] = []
    detections: List[Dict[str, Any]] = []
    for listed_incident in changed:
        detail = {**listed_incident, **await incident_detail(client, listed_incident["incident_id"])}
        change = "updated" if listed_incident["incident_id"] in known_ids else "new"
        events.append(incident_event(detail, change=change, customer_code=customer_code))
        detections.extend(detection_events(detail, customer_code=customer_code))

    detections = _unique(detections, "acronis_detection_key")
    shipped = await known_values(
        indexer, customer_code, "edr_detection", "acronis_detection_key", [d["acronis_detection_key"] for d in detections]
    )
    detections = [d for d in detections if d["acronis_detection_key"] not in shipped]

    await ship(events + detections)
    result.incidents += len(events)
    result.detections += len(detections)


async def _collect_alerts(customer_code: str, client: AcronisClient, indexer, ship: Ship, since_ns: int, result: Collected) -> None:
    listed = [a for a in await alerts_since(client, since_ns) if a.get("id") and not is_excluded_alert(a)]
    versions = {version_key(a["id"], a.get("updatedAt")): a for a in listed}
    sent = await known_values(indexer, customer_code, "alert", "acronis_version_key", versions)
    changed = [a for key, a in versions.items() if key not in sent]
    if not changed:
        return
    known_ids = await known_values(indexer, customer_code, "alert", "acronis_alert_id", [str(a["id"]) for a in changed])

    events = [alert_event(a, change="updated" if str(a["id"]) in known_ids else "new", customer_code=customer_code) for a in changed]
    await ship(events)
    result.alerts += len(events)


async def collect(customer_code: str, client: AcronisClient, indexer, ship: Ship, since_ns: int) -> Collected:
    result = Collected()
    failures = []
    for label, part in (("EDR incidents", _collect_incidents), ("Alerts", _collect_alerts)):
        try:
            await part(customer_code, client, indexer, ship, since_ns, result)
        except (AcronisError, IndexerError, ShipError) as exc:
            logger.error("{} for customer {}: {}", label, customer_code, exc)
            failures.append(f"{label}: {exc}")
    logger.info(
        "Customer {}: shipped {} incidents, {} detections, {} alerts",
        customer_code,
        result.incidents,
        result.detections,
        result.alerts,
    )
    if failures:
        raise CollectError("; ".join(failures))
    return result
