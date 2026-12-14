"""A collection run end to end: fake Acronis, fake indexer, shipped events recorded. Fictitious data."""

import asyncio

import httpx
import pytest
from acronis_fake import BASE
from acronis_fake import SECRET
from acronis_fake import FakeAcronis
from indexer_fake import FakeIndexer

from services.client import AcronisClient
from services.collect import CollectError
from services.collect import collect
from services.event_shipper import ShipError

INCIDENTS = "/api/mdr/v1/incidents"
ALERTS = "/api/alert_manager/v1/alerts"
SINCE = 1_796_976_000_000_000_000  # 2026-12-11T08:00:00Z


def incident(incident_id="i-1", updated_at="2026-12-11T09:00:00.000Z", detections=None):
    return {
        "incident_id": incident_id,
        "incident_short_id": 7,
        "created_at": "2026-12-11T08:30:00.000Z",
        "updated_at": updated_at,
        "state": "OPEN",
        "severity": "HIGH",
        "host_name": "WS-ACME-01",
        "detections": detections or [],
    }


def detection(event_id):
    return {"event_id": event_id, "engine": "behavior", "threat_name": "Trojan.Generic", "event_time": "2026-12-11T08:29:00.000Z"}


def alert(alert_id="a-1", category="Antimalware protection", updated_at="2026-12-11T08:10:00Z"):
    return {
        "id": alert_id,
        "type": "QuarantineFailed",
        "category": category,
        "severity": "error",
        "createdAt": "2026-12-11T08:05:00Z",
        "updatedAt": updated_at,
        "details": {"resourceName": "WS-ACME-01", "title": "Quarantine failed"},
    }


def acronis(incidents=(), details=None, alerts=(), alerts_status=200):
    routes = {
        INCIDENTS: [httpx.Response(200, json={"items": [{k: v for k, v in i.items() if k != "detections"} for i in incidents]})],
        ALERTS: [httpx.Response(alerts_status, json={"items": list(alerts)})],
    }
    for item in details if details is not None else incidents:
        routes[f"{INCIDENTS}/{item['incident_id']}"] = [httpx.Response(200, json=item)]
    return FakeAcronis(routes)


class Graylog:
    """Records what was shipped and, like Graylog, indexes it into the customer's index."""

    def __init__(self, indexer, fail=False):
        self.indexer = indexer
        self.fail = fail
        self.shipped = []

    async def __call__(self, events):
        if self.fail:
            raise ShipError("Could not send the events to the Event Shipper input on Graylog")
        self.shipped.extend(events)
        self.indexer.docs.extend(("acronis-acme_0", event) for event in events)


def run(fake, indexer=None, graylog=None):
    indexer = indexer if indexer is not None else FakeIndexer()
    graylog = graylog or Graylog(indexer)
    http = httpx.AsyncClient(transport=httpx.MockTransport(fake.handler))
    client = AcronisClient(BASE, "client-1", SECRET, http=http, clock=lambda: 0.0)
    result = asyncio.run(collect("acme", client, indexer, graylog, since_ns=SINCE))
    return result, graylog


def kinds(events):
    return [(e["acronis_event_type"], e.get("acronis_change")) for e in events]


def test_a_first_run_ships_the_incident_its_detections_and_the_alerts():
    fake = acronis(incidents=[incident(detections=[detection("e-1"), detection("e-2")])], alerts=[alert()])

    result, graylog = run(fake)

    assert kinds(graylog.shipped) == [("edr_incident", "new"), ("edr_detection", None), ("edr_detection", None), ("alert", "new")]
    assert (result.incidents, result.detections, result.alerts) == (1, 2, 1)
    assert all(e["customer_code"] == "acme" for e in graylog.shipped)
    (listed,) = fake.gets(INCIDENTS)
    assert listed.url.params["updated_at"] == "ge(2026-12-11T08:00:00.000Z)"
    (alerts_asked,) = fake.gets(ALERTS)
    assert alerts_asked.url.params["updated_at"] == f"ge({SINCE})"


def test_running_again_over_the_same_window_ships_nothing_and_reads_no_detail():
    fake = acronis(incidents=[incident(detections=[detection("e-1")])], alerts=[alert()])
    indexer = FakeIndexer()
    run(fake, indexer)
    fake.requests.clear()

    result, graylog = run(fake, indexer)

    assert graylog.shipped == []
    assert (result.incidents, result.detections, result.alerts) == (0, 0, 0)
    assert fake.gets(f"{INCIDENTS}/i-1") == []


def test_an_incident_that_changed_is_shipped_as_updated_with_only_its_new_detections():
    indexer = FakeIndexer()
    run(acronis(incidents=[incident(detections=[detection("e-1")])]), indexer)

    changed = incident(updated_at="2026-12-11T09:30:00.000Z", detections=[detection("e-1"), detection("e-2")])
    _, graylog = run(acronis(incidents=[changed]), indexer)

    assert kinds(graylog.shipped) == [("edr_incident", "updated"), ("edr_detection", None)]
    assert graylog.shipped[1]["acronis_detection_key"] == "e-2"


def test_an_alert_that_changed_is_shipped_as_updated():
    indexer = FakeIndexer()
    run(acronis(alerts=[alert()]), indexer)

    _, graylog = run(acronis(alerts=[alert(updated_at="2026-12-11T08:20:00Z")]), indexer)

    assert kinds(graylog.shipped) == [("alert", "updated")]


def test_alerts_outside_security_are_never_shipped():
    fake = acronis(alerts=[alert("a-1", "Detection and response"), alert("a-2", "System"), alert("a-3", "Backup"), alert("a-4")])

    _, graylog = run(fake)

    assert [e["acronis_alert_id"] for e in graylog.shipped] == ["a-4"]


def test_an_incident_listed_twice_is_shipped_once():
    fake = acronis(incidents=[incident(), incident()])

    _, graylog = run(fake)

    assert kinds(graylog.shipped) == [("edr_incident", "new")]


def test_the_incident_is_shipped_as_its_detail_reads():
    listed = incident(updated_at="2026-12-11T09:00:00.000Z")
    detailed = dict(incident(updated_at="2026-12-11T09:00:01.000Z"), verdict="MALICIOUS")
    fake = acronis(incidents=[listed], details=[detailed])

    _, graylog = run(fake)

    (event,) = graylog.shipped
    assert event["acronis_verdict"] == "MALICIOUS"
    assert event["acronis_version_key"] == "i-1|2026-12-11T09:00:01.000Z"


def test_an_alert_failure_still_ships_the_incidents_and_fails_the_run():
    fake = acronis(incidents=[incident()], alerts_status=403)
    indexer = FakeIndexer()
    graylog = Graylog(indexer)

    with pytest.raises(CollectError) as error:
        run(fake, indexer, graylog)

    assert kinds(graylog.shipped) == [("edr_incident", "new")]
    assert str(error.value) == "Alerts: Acronis answered HTTP 403 on /api/alert_manager/v1/alerts"


def test_an_unreadable_index_ships_nothing_and_fails_the_run():
    fake = acronis(incidents=[incident()], alerts=[alert()])
    indexer = FakeIndexer(fail=ConnectionError("down"))
    graylog = Graylog(indexer)

    with pytest.raises(CollectError) as error:
        run(fake, indexer, graylog)

    assert graylog.shipped == []
    assert str(error.value) == (
        "EDR incidents: Could not read the customer's Acronis index (ConnectionError); "
        "Alerts: Could not read the customer's Acronis index (ConnectionError)"
    )


def test_graylog_not_taking_the_events_fails_the_run():
    fake = acronis(incidents=[incident()])
    indexer = FakeIndexer()

    with pytest.raises(CollectError) as error:
        run(fake, indexer, Graylog(indexer, fail=True))

    assert str(error.value) == "EDR incidents: Could not send the events to the Event Shipper input on Graylog"
