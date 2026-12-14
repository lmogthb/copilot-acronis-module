"""The Acronis API client: token, retries and paging, against a fake Acronis (no network)."""

import asyncio
import base64
from urllib.parse import parse_qs

import httpx
import pytest
from acronis_fake import BASE
from acronis_fake import SECRET
from acronis_fake import FakeAcronis

from services.client import AcronisClient
from services.client import AcronisError
from services.client import alerts_since
from services.client import incident_detail
from services.client import incidents_since


def make_client(fake, now=1_000.0, sleeps=None):
    http = httpx.AsyncClient(transport=httpx.MockTransport(fake.handler))
    sleeps = [] if sleeps is None else sleeps

    async def sleep(seconds):
        sleeps.append(seconds)

    return AcronisClient(BASE, "client-1", SECRET, http=http, clock=lambda: now, sleep=sleep)


def run(coro):
    return asyncio.run(coro)


def test_it_asks_for_a_token_with_the_client_credentials_then_sends_it():
    fake = FakeAcronis({"/api/x": [httpx.Response(200, json={"ok": 1})]})

    answer = run(make_client(fake).get("/api/x", {"a": "b"}))

    assert answer == {"ok": 1}
    token_request, get_request = fake.requests
    assert token_request.method == "POST"
    assert token_request.headers["authorization"] == "Basic " + base64.b64encode(f"client-1:{SECRET}".encode()).decode()
    assert parse_qs(token_request.content.decode()) == {"grant_type": ["client_credentials"]}
    assert get_request.headers["authorization"] == "Bearer tok-1"
    assert get_request.url.params["a"] == "b"


def test_a_token_is_reused_until_shortly_before_it_expires():
    fake = FakeAcronis({"/api/x": [httpx.Response(200, json={})]}, expires_on=1_100.0)
    now = [1_000.0]
    http = httpx.AsyncClient(transport=httpx.MockTransport(fake.handler))
    client = AcronisClient(BASE, "client-1", SECRET, http=http, clock=lambda: now[0])

    run(client.get("/api/x"))
    run(client.get("/api/x"))
    assert fake.tokens_issued == 1

    now[0] = 1_000.0 + 100 - 30  # within the margin before `expires_on`
    run(client.get("/api/x"))
    assert fake.tokens_issued == 2


def test_a_rejected_token_is_replaced_once():
    fake = FakeAcronis({"/api/x": [httpx.Response(401), httpx.Response(200, json={"ok": 1})]})

    assert run(make_client(fake).get("/api/x")) == {"ok": 1}
    assert fake.tokens_issued == 2


def test_a_busy_or_failing_acronis_is_asked_again_after_waiting():
    sleeps = []
    fake = FakeAcronis(
        {"/api/x": [httpx.Response(429, headers={"Retry-After": "7"}), httpx.Response(503), httpx.Response(200, json={"ok": 1})]},
    )

    assert run(make_client(fake, sleeps=sleeps).get("/api/x")) == {"ok": 1}
    assert sleeps == [7, 4]


def test_it_gives_up_after_its_attempts_and_says_where():
    fake = FakeAcronis({"/api/x": [httpx.Response(503)]})

    with pytest.raises(AcronisError) as error:
        run(make_client(fake).get("/api/x"))

    assert len(fake.gets("/api/x")) == 4
    assert str(error.value) == "Acronis answered HTTP 503 on /api/x"


def test_a_refusal_never_relays_what_acronis_said():
    fake = FakeAcronis({"/api/x": [httpx.Response(400, text=f"bad filter near {SECRET}")]})

    with pytest.raises(AcronisError) as error:
        run(make_client(fake).get("/api/x"))

    assert str(error.value) == "Acronis answered HTTP 400 on /api/x"
    assert len(fake.gets("/api/x")) == 1


def test_rejected_credentials_are_named_without_the_secret():
    fake = FakeAcronis(token_status=401)

    with pytest.raises(AcronisError) as error:
        run(make_client(fake).get("/api/x"))

    assert str(error.value) == "Acronis refused the API client credentials (HTTP 401)"
    assert SECRET not in repr(error.value)


def test_an_unreachable_acronis_is_an_acronis_error():
    def unreachable(request):
        raise httpx.ConnectError("no route", request=request)

    http = httpx.AsyncClient(transport=httpx.MockTransport(unreachable))
    client = AcronisClient(BASE, "client-1", SECRET, http=http, clock=lambda: 0.0)

    with pytest.raises(AcronisError) as error:
        run(client.get("/api/x"))

    assert str(error.value) == "Could not reach Acronis (ConnectError)"


def test_incidents_are_read_from_a_time_on_every_page():
    page_1 = httpx.Response(200, json={"items": [{"incident_id": "i-1"}], "cursor": "c-2"})
    page_2 = httpx.Response(200, json={"items": [{"incident_id": "i-2"}]})
    fake = FakeAcronis({"/api/mdr/v1/incidents": [page_1, page_2]})

    items = run(incidents_since(make_client(fake), since_ns=1_765_444_500_123_000_000))

    assert [i["incident_id"] for i in items] == ["i-1", "i-2"]
    first, second = fake.gets("/api/mdr/v1/incidents")
    assert first.url.params["updated_at"] == "ge(2025-12-11T09:15:00.123Z)"
    assert "cursor" not in first.url.params
    assert second.url.params["updated_at"] == "ge(2025-12-11T09:15:00.123Z)"
    assert second.url.params["cursor"] == "c-2"


def test_more_incident_pages_than_allowed_is_an_error_not_a_silent_cut():
    endless = httpx.Response(200, json={"items": [{"incident_id": "i"}], "cursor": "again"})
    fake = FakeAcronis({"/api/mdr/v1/incidents": [endless]})

    with pytest.raises(AcronisError) as error:
        run(incidents_since(make_client(fake), since_ns=0, max_pages=3))

    assert str(error.value) == "More than 3 pages on /api/mdr/v1/incidents: shorten the collection interval"


def test_an_incident_is_read_with_its_detections_and_activities():
    fake = FakeAcronis({"/api/mdr/v1/incidents/i-1": [httpx.Response(200, json={"incident_id": "i-1", "detections": []})]})

    detail = run(incident_detail(make_client(fake), "i-1"))

    assert detail == {"incident_id": "i-1", "detections": []}
    (request,) = fake.gets("/api/mdr/v1/incidents/i-1")
    assert request.url.params["with_detections"] == "true"
    assert request.url.params["with_activities"] == "true"


def test_an_incident_id_cannot_leave_the_incidents_path():
    fake = FakeAcronis()

    with pytest.raises(AcronisError):
        run(incident_detail(make_client(fake), "../../2/users"))

    assert fake.requests == []


def _alert(alert_id, updated_at):
    return {"id": alert_id, "updatedAt": updated_at}


def test_alerts_are_read_from_a_time_in_nanoseconds_moving_the_time_forward():
    page_1 = httpx.Response(
        200,
        json={"items": [_alert("a-1", "2026-12-11T08:00:00.000000001Z"), _alert("a-2", "2026-12-11T08:00:00.000000005Z")]},
    )
    page_2 = httpx.Response(200, json={"items": [_alert("a-2", "2026-12-11T08:00:00.000000005Z"), _alert("a-3", "2026-12-11T08:01:00Z")]})
    fake = FakeAcronis({"/api/alert_manager/v1/alerts": [page_1, page_2]})

    items = run(alerts_since(make_client(fake), since_ns=1_000, page_size=2))

    assert [a["id"] for a in items] == ["a-1", "a-2", "a-3"]
    # A full page may not be the last; the third answer repeats what was read, so it is.
    first, second, third = fake.gets("/api/alert_manager/v1/alerts")
    assert first.url.params["updated_at"] == "ge(1000)"
    assert first.url.params["order"] == "updated_at"
    assert first.url.params["limit"] == "2"
    assert first.url.params["severity"] == "or(warning,error,critical)"
    # 2026-12-11T08:00:00Z is 1796976000 s after the epoch.
    assert second.url.params["updated_at"] == "ge(1796976000000000005)"
    assert third.url.params["updated_at"] == "ge(1796976060000000000)"


def test_a_short_alert_page_is_the_last():
    fake = FakeAcronis({"/api/alert_manager/v1/alerts": [httpx.Response(200, json={"items": [_alert("a-1", "2026-12-11T08:00:00Z")]})]})

    run(alerts_since(make_client(fake), since_ns=0, page_size=2))

    assert len(fake.gets("/api/alert_manager/v1/alerts")) == 1


def test_an_answer_that_is_not_json_is_an_acronis_error():
    fake = FakeAcronis({"/api/x": [httpx.Response(200, text="<html>maintenance</html>")]})

    with pytest.raises(AcronisError) as error:
        run(make_client(fake).get("/api/x"))

    assert str(error.value) == "Acronis answered something that is not JSON on /api/x"


def test_secrets_never_show_in_the_client_repr():
    fake = FakeAcronis()

    assert SECRET not in repr(make_client(fake))


def test_a_full_alert_page_that_cannot_move_the_time_forward_is_an_error():
    stuck = httpx.Response(200, json={"items": [_alert("a-1", "1970-01-01T00:00:00Z"), _alert("a-2", "1970-01-01T00:00:00Z")]})
    fake = FakeAcronis({"/api/alert_manager/v1/alerts": [stuck]})

    with pytest.raises(AcronisError) as error:
        run(alerts_since(make_client(fake), since_ns=5, page_size=2))

    assert str(error.value) == "More than 2 alerts share one update time on /api/alert_manager/v1/alerts"


def test_a_token_rejected_twice_is_not_renewed_again():
    fake = FakeAcronis({"/api/x": [httpx.Response(401)]})

    with pytest.raises(AcronisError) as error:
        run(make_client(fake).get("/api/x"))

    assert str(error.value) == "Acronis answered HTTP 401 on /api/x"
    assert fake.tokens_issued == 2
