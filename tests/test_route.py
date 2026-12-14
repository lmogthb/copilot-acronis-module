"""`POST /collect`: what CoPilot sends, what it gets back. Acronis, the indexer and Graylog are fakes."""

from contextlib import asynccontextmanager

import pytest
from fastapi.testclient import TestClient

import module
from routes import acronis as route
from services.collect import Collected
from services.collect import CollectError

SECRET = "s3cr3t-value-never-logged"
PASSWORD = "indexer-pa55word"


def body(**changes):
    base = {
        "integration": "acronis",
        "customer_code": "acme",
        "graylog_host": "192.0.2.20",
        "graylog_port": "12201",
        "wazuh_indexer_host": "https://192.0.2.30:9200",
        "wazuh_indexer_username": "admin",
        "wazuh_indexer_password": PASSWORD,
        "base_url": "https://us5-cloud.acronis.com",
        "client_id": "client-1",
        "client_secret": SECRET,
        "time_range": "-90m",
    }
    base.update(changes)
    return {k: v for k, v in base.items() if v is not None}


@pytest.fixture
def calls(monkeypatch):
    seen = {}

    @asynccontextmanager
    async def connections(request):
        seen["request"] = request
        yield "client", "indexer", "ship"

    async def collect(customer_code, client, indexer, ship, since_ns):
        seen.update(customer_code=customer_code, since_ns=since_ns, wired=(client, indexer, ship))
        if seen.get("fail"):
            raise CollectError("Alerts: Acronis answered HTTP 403 on /api/alert_manager/v1/alerts")
        return Collected(incidents=2, detections=5, alerts=1)

    monkeypatch.setattr(route, "open_connections", connections)
    monkeypatch.setattr(route, "collect", collect)
    monkeypatch.setattr(route, "now_ns", lambda: 10_000_000_000_000)
    return seen


def post(payload):
    return TestClient(module.app).post("/collect", json=payload)


def test_a_run_reads_the_window_asked_for_and_reports_what_it_shipped(calls):
    response = post(body())

    assert response.status_code == 200
    assert response.json() == {
        "success": True,
        "message": "Collected Acronis data for customer acme",
        "incidents": 2,
        "detections": 5,
        "alerts": 1,
    }
    assert calls["customer_code"] == "acme"
    assert calls["since_ns"] == 10_000_000_000_000 - 90 * 60 * 1_000_000_000
    assert calls["wired"] == ("client", "indexer", "ship")
    assert calls["request"].client_secret.get_secret_value() == SECRET


def test_without_a_time_range_the_last_day_is_read(calls):
    post(body(time_range=None))

    assert calls["since_ns"] == 10_000_000_000_000 - 24 * 3600 * 1_000_000_000


def test_a_failed_run_is_a_502_naming_what_failed(calls):
    calls["fail"] = True

    response = post(body())

    assert response.status_code == 502
    assert response.json() == {"detail": "Alerts: Acronis answered HTTP 403 on /api/alert_manager/v1/alerts"}


@pytest.mark.parametrize(
    "field, value",
    [
        ("integration", "huntress"),
        ("base_url", "http://us5-cloud.acronis.com"),
        ("base_url", "https://user:pw@us5-cloud.acronis.com"),
        ("base_url", "https://us5-cloud.acronis.com/api"),
        ("base_url", "https://us5-cloud.acronis.com?x=1"),
        ("base_url", "https://us5-cloud.acronis.com#x"),
        ("base_url", "https://"),
        ("time_range", "-25h"),
        ("time_range", "-0m"),
        ("time_range", "60m"),
        ("time_range", "-1d"),
        ("customer_code", ""),
    ],
)
def test_a_request_out_of_bounds_is_refused_naming_the_field_only(calls, field, value):
    response = post(body(**{field: value}))

    assert response.status_code == 422
    assert response.json() == {"detail": f"Invalid request: {field}"}
    assert "request" not in calls


def test_an_accepted_base_url_loses_its_trailing_slash(calls):
    post(body(base_url="https://us5-cloud.acronis.com/"))

    assert calls["request"].base_url == "https://us5-cloud.acronis.com"


def test_a_refused_request_never_echoes_its_secrets(calls):
    response = post(body(customer_code=None, base_url="ftp://x"))

    assert response.status_code == 422
    assert SECRET not in response.text
    assert PASSWORD not in response.text
    assert response.json() == {"detail": "Invalid request: base_url, customer_code"}


def test_the_request_never_shows_its_secrets(calls):
    post(body())

    shown = repr(calls["request"])
    assert SECRET not in shown
    assert PASSWORD not in shown
