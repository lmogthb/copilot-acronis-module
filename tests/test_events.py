"""Building the events shipped to Graylog from Acronis' answers. Fictitious data only."""

from services.events import alert_event
from services.events import detection_events
from services.events import incident_event
from services.events import is_excluded_alert

INCIDENT = {
    "incident_id": "6f1c2a90-0000-4000-8000-000000000001",
    "incident_short_id": 103,
    "incident_link": "https://us5-cloud.acronis.com/mc/app;group=edr/incidents/103",
    "customer_id": "a1b2c3d4-0000-4000-8000-0000000000aa",
    "created_at": "2026-12-11T09:15:02.123Z",
    "updated_at": "2026-12-11T10:01:44.500Z",
    "state": "OPEN",
    "verdict": "MALICIOUS",
    "severity": "HIGH",
    "priority": 2,
    "positivity": 0.95,
    "mitigation_state": "NOT_MITIGATED",
    "incident_categories": ["Execution", "Persistence"],
    "host_name": "WS-ACME-01",
    "host_domain": "acme.example",
    "host_address": "192.0.2.10",
    "agent_version": "24.10.1",
    "is_test": False,
    "workloads": [{"workload_id": "w-1", "host_name": "WS-ACME-01"}],
    "incident_actions": [{"name": "isolate"}],
    "activities": [
        {"type": "COMMENT", "status": "DONE", "user": {"name": "analyst@acme.example"}, "comment": "Looking at it"},
        {"type": "STATE_CHANGE", "status": "DONE", "user": {"name": "system"}, "comment": None},
    ],
    "detections": [
        {
            "workload_id": "w-1",
            "engine": "behavior",
            "event_id": "evt-0001",
            "event_time": "2026-12-11T09:14:58.000Z",
            "description": "Suspicious PowerShell",
            "threat_name": "Trojan.Generic",
            "verdict": "MALICIOUS",
            "is_trigger": True,
        },
        {
            "workload_id": "w-1",
            "engine": "static",
            "event_time": "2026-12-11T09:14:59.000Z",
            "description": "Dropped file",
            "threat_name": "Trojan.Dropper",
            "verdict": "SUSPICIOUS",
            "is_trigger": False,
        },
    ],
}

ALERT = {
    "id": "c0ffee00-0000-4000-8000-000000000042",
    "type": "ProtectionServiceNotWorking",
    "category": "Antimalware protection",
    "severity": "error",
    "createdAt": "2026-12-11T08:00:00.123456789Z",
    "updatedAt": "2026-12-11T08:05:00.987654321Z",
    "details": {"resourceName": "SRV-CONTOSO-02", "title": "Protection service is not running", "planName": "Default"},
    "tenant": {"id": "b2c3d4e5-0000-4000-8000-0000000000bb", "name": "Contoso"},
}


def test_a_new_incident_carries_its_identity_state_and_a_readable_title():
    event = incident_event(INCIDENT, change="new", customer_code="acme")

    assert event["integration"] == "acronis"
    assert event["customer_code"] == "acme"
    assert event["acronis_event_type"] == "edr_incident"
    assert event["acronis_change"] == "new"
    assert event["acronis_incident_id"] == "6f1c2a90-0000-4000-8000-000000000001"
    assert event["acronis_incident_short_id"] == 103
    assert event["acronis_updated_at"] == "2026-12-11T10:01:44.500Z"
    assert event["acronis_severity"] == "HIGH"
    assert event["acronis_host_name"] == "WS-ACME-01"
    assert event["acronis_tenant_id"] == "a1b2c3d4-0000-4000-8000-0000000000aa"
    assert event["acronis_event_time"] == "2026-12-11T09:15:02.123Z"
    assert event["message"] == "Acronis EDR: new incident #103 [HIGH] MALICIOUS on WS-ACME-01"


def test_an_updated_incident_says_so_and_dates_itself_by_the_update():
    event = incident_event(INCIDENT, change="updated", customer_code="acme")

    assert event["acronis_change"] == "updated"
    assert event["acronis_event_time"] == "2026-12-11T10:01:44.500Z"
    assert event["message"] == "Acronis EDR: incident #103 updated (state OPEN, mitigation NOT_MITIGATED) on WS-ACME-01"


def test_an_incident_summarises_its_detections_workloads_and_latest_activity():
    event = incident_event(INCIDENT, change="new", customer_code="acme")

    assert event["acronis_detections_count"] == 2
    assert event["acronis_threat_names"] == "Trojan.Dropper, Trojan.Generic"
    assert event["acronis_workloads_count"] == 1
    assert event["acronis_last_activity_type"] == "COMMENT"
    assert event["acronis_last_activity_user"] == "analyst@acme.example"
    assert event["acronis_last_activity_comment"] == "Looking at it"
    for nested in ("acronis_detections", "acronis_activities", "acronis_workloads", "acronis_incident_actions"):
        assert nested not in event


def test_values_are_written_the_way_graylog_stores_them():
    event = incident_event(INCIDENT, change="new", customer_code="acme")

    assert event["acronis_incident_categories"] == "Execution, Persistence"
    assert event["acronis_is_test"] == "false"
    assert event["acronis_positivity"] == 0.95
    assert event["acronis_priority"] == 2


def test_an_incident_without_its_own_host_takes_the_hosts_of_its_workloads():
    incident = {k: v for k, v in INCIDENT.items() if k != "host_name"}
    incident["workloads"] = [{"host_name": "WS-ACME-01"}, {"host_name": "WS-ACME-02"}, {"workload_id": "w-3"}]

    event = incident_event(incident, change="new", customer_code="acme")

    assert event["acronis_host_name"] == "WS-ACME-01, WS-ACME-02"


def test_an_event_never_sets_fields_graylog_or_copilot_read_another_way():
    events = [
        incident_event(INCIDENT, change="new", customer_code="acme"),
        alert_event(ALERT, change="new", customer_code="acme"),
        *detection_events(INCIDENT, customer_code="acme"),
    ]

    for event in events:
        for reserved in ("timestamp", "syslog_type", "id", "_id", "source", "host"):
            assert reserved not in event
        assert None not in event.values()
        assert "" not in event.values()


def test_each_detection_is_its_own_event_tied_to_its_incident():
    first, second = detection_events(INCIDENT, customer_code="acme")

    assert first["acronis_event_type"] == "edr_detection"
    assert first["acronis_incident_id"] == "6f1c2a90-0000-4000-8000-000000000001"
    assert first["acronis_incident_short_id"] == 103
    assert first["acronis_severity"] == "HIGH"
    assert first["acronis_host_name"] == "WS-ACME-01"
    assert first["acronis_detection_threat_name"] == "Trojan.Generic"
    assert first["acronis_detection_is_trigger"] == "true"
    assert first["acronis_event_time"] == "2026-12-11T09:14:58.000Z"
    assert first["message"] == "Acronis EDR detection: Trojan.Generic on WS-ACME-01 (behavior, MALICIOUS)"
    assert second["acronis_detection_engine"] == "static"


def test_a_detection_is_keyed_by_its_event_id_and_otherwise_by_what_it_is():
    first, second = detection_events(INCIDENT, customer_code="acme")

    assert first["acronis_detection_key"] == "evt-0001"
    # sha1 of "w-1|2026-12-11T09:14:59.000Z|static|Trojan.Dropper|Dropped file"
    assert second["acronis_detection_key"] == "33b92a8db3ca907610c0da13c84906b77a208ee0"


def test_an_alert_carries_its_identity_category_and_host():
    event = alert_event(ALERT, change="new", customer_code="contoso")

    assert event["integration"] == "acronis"
    assert event["customer_code"] == "contoso"
    assert event["acronis_event_type"] == "alert"
    assert event["acronis_change"] == "new"
    assert event["acronis_alert_id"] == "c0ffee00-0000-4000-8000-000000000042"
    assert event["acronis_alert_type"] == "ProtectionServiceNotWorking"
    assert event["acronis_alert_category"] == "Antimalware protection"
    assert event["acronis_alert_severity"] == "error"
    assert event["acronis_alert_updated_at"] == "2026-12-11T08:05:00.987654321Z"
    assert event["acronis_alert_details_title"] == "Protection service is not running"
    assert event["acronis_alert_details_plan_name"] == "Default"
    assert event["acronis_host_name"] == "SRV-CONTOSO-02"
    assert event["acronis_tenant_id"] == "b2c3d4e5-0000-4000-8000-0000000000bb"
    assert event["acronis_event_time"] == "2026-12-11T08:00:00.123456789Z"
    assert event["message"] == "Acronis alert [error] Antimalware protection: Protection service is not running on SRV-CONTOSO-02"


def test_an_updated_alert_is_dated_by_its_update():
    event = alert_event(ALERT, change="updated", customer_code="contoso")

    assert event["acronis_change"] == "updated"
    assert event["acronis_event_time"] == "2026-12-11T08:05:00.987654321Z"


def test_long_text_and_nested_objects_are_bounded():
    alert = dict(ALERT, details={"resourceName": "SRV", "title": "x" * 20000, "extra": {"a": {"b": {"c": {"d": "deep"}}}}})

    event = alert_event(alert, change="new", customer_code="contoso")

    assert len(event["acronis_alert_details_title"]) == 16000
    assert event["acronis_alert_details_extra_a_b_c"] == '{"d": "deep"}'


def test_alerts_outside_security_are_excluded():
    assert is_excluded_alert({"category": "Detection and response"})
    assert is_excluded_alert({"category": "system"})
    assert is_excluded_alert({"category": "Backup"})
    assert not is_excluded_alert({"category": "Antimalware protection"})
    assert not is_excluded_alert({})


def test_an_incident_and_an_alert_carry_the_version_they_were_sent_at():
    incident = incident_event(INCIDENT, change="updated", customer_code="acme")
    alert = alert_event(ALERT, change="updated", customer_code="contoso")

    assert incident["acronis_version_key"] == "6f1c2a90-0000-4000-8000-000000000001|2026-12-11T10:01:44.500Z"
    assert alert["acronis_version_key"] == "c0ffee00-0000-4000-8000-000000000042|2026-12-11T08:05:00.987654321Z"
