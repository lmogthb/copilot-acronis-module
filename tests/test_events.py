"""Building the events shipped to Graylog from Acronis' answers. Fictitious data only."""

import copy
import hashlib
import json

import pytest

from services import events
from services.events import alert_event
from services.events import detection_events
from services.events import detection_key
from services.events import incident_event
from services.events import incident_evidence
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


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


FILE_SHA = _sha("acme invoice dropper")
PROCESS_SHA = _sha("acme powershell")
PARENT_SHA = _sha("acme winword")
FILE_MD5 = hashlib.md5(b"acme invoice dropper").hexdigest()
FILE_SHA1 = hashlib.sha1(b"acme invoice dropper").hexdigest()
PROCESS_MD5 = hashlib.md5(b"acme powershell").hexdigest()
PARENT_MD5 = hashlib.md5(b"acme winword").hexdigest()
SIGNATURES = {
    "items": [
        {"thumbprint": "00aa", "signer": "Fabrikam Test Signing", "issuer": "Fabrikam CA", "is_valid": False},
        {"thumbprint": "00bb", "signer": "Contoso Code Signing", "issuer": "Contoso CA", "is_valid": True},
    ],
    "os": "windows",
}


def _evidence_detection(**overrides):
    detection = {
        "workload_id": "w-1",
        "engine": "behavior",
        "event_id": "evt-0100",
        "description": "Suspicious PowerShell started by an Office document",
        "confidence": 90,
        "threat_name": "Trojan.Generic",
        "verdict": "MALICIOUS",
        "is_blocked": True,
        "is_trigger": False,
        "mitre_id": "T1059.001",
        "process": {
            "image": {
                "name": "powershell.exe",
                "path": "C:\\Windows\\System32\\powershell.exe",
                "hash": {"sha256": PROCESS_SHA, "md5": PROCESS_MD5},
                "signatures": SIGNATURES,
            },
            "command_line": "powershell.exe -nop -w hidden -enc ZQBjAGgAbwA=",
            "account": "ACME\\jdoe",
            "pid": 4242,
            "is_elevated": False,
            "start_time": "2026-12-11T09:14:57.000Z",
        },
        "parent_process": {
            "image": {
                "name": "winword.exe",
                "path": "C:\\Program Files\\Microsoft Office\\winword.exe",
                "hash": {"sha256": PARENT_SHA, "md5": PARENT_MD5},
            },
            "command_line": "winword.exe /n invoice.docm",
            "account": "ACME\\jdoe",
            "pid": 4100,
        },
        "file": {
            "name": "invoice.exe",
            "path": "C:\\Users\\jdoe\\Downloads\\invoice.exe",
            "hash": {"sha256": FILE_SHA, "sha1": FILE_SHA1, "md5": FILE_MD5},
        },
    }
    detection.update(overrides)
    return detection


def _incident_with(detections):
    incident = copy.deepcopy(INCIDENT)
    incident["detections"] = detections
    return incident


EVIDENCE_INCIDENT = _incident_with(
    [
        {"workload_id": "w-1", "engine": "static", "event_id": "evt-0099", "threat_name": "Heuristic", "is_trigger": False},
        _evidence_detection(is_trigger=True),
    ]
)


def test_a_new_incident_carries_the_evidence_of_its_trigger_detection():
    event = incident_event(EVIDENCE_INCIDENT, change="new", customer_code="acme")

    assert event["acronis_trigger_threat_name"] == "Trojan.Generic"
    assert event["acronis_trigger_verdict"] == "MALICIOUS"
    assert event["acronis_trigger_engine"] == "behavior"
    assert event["acronis_trigger_is_blocked"] == "true"
    assert "acronis_trigger_dest_url" not in event
    assert event["acronis_trigger_mitre_id"] == "T1059.001"
    assert event["acronis_trigger_process_name"] == "powershell.exe"
    assert event["acronis_trigger_process_path"] == "C:\\Windows\\System32\\powershell.exe"
    assert event["acronis_trigger_process_command_line"] == "powershell.exe -nop -w hidden -enc ZQBjAGgAbwA="
    assert event["acronis_trigger_process_account"] == "ACME\\jdoe"
    assert event["acronis_trigger_process_pid"] == 4242
    assert event["acronis_trigger_process_is_elevated"] == "false"
    assert event["acronis_trigger_process_sha256"] == PROCESS_SHA
    assert event["acronis_trigger_parent_process_name"] == "winword.exe"
    assert event["acronis_trigger_parent_process_path"] == "C:\\Program Files\\Microsoft Office\\winword.exe"
    assert event["acronis_trigger_parent_process_command_line"] == "winword.exe /n invoice.docm"
    assert event["acronis_trigger_file_name"] == "invoice.exe"
    assert event["acronis_trigger_file_path"] == "C:\\Users\\jdoe\\Downloads\\invoice.exe"
    assert event["acronis_trigger_file_sha256"] == FILE_SHA
    assert event["acronis_ioc"] == FILE_SHA
    assert event["acronis_sha256s"] == FILE_SHA
    assert event["acronis_file_names"] == "invoice.exe"
    assert event["acronis_process_names"] == "powershell.exe"
    assert event["acronis_mitre_ids"] == "T1059.001"


def test_without_is_trigger_the_first_detection_with_a_process_or_file_is_used():
    incident = _incident_with(
        [
            {"engine": "static", "event_id": "evt-1", "threat_name": "Heuristic"},
            _evidence_detection(event_id="evt-2", file={"name": "second.exe"}, process={"image": {"name": "second-proc.exe"}}),
            _evidence_detection(event_id="evt-3", file={"name": "third.exe"}),
        ]
    )

    event = incident_event(incident, change="new", customer_code="acme")

    assert event["acronis_trigger_file_name"] == "second.exe"
    assert event["acronis_trigger_process_name"] == "second-proc.exe"


@pytest.mark.parametrize("flag", [True, "true", "True"])
def test_is_trigger_is_read_whatever_its_case(flag):
    incident = _incident_with(
        [
            _evidence_detection(event_id="evt-1", file={"name": "first.exe"}),
            _evidence_detection(event_id="evt-2", file={"name": "trigger.exe"}, is_trigger=flag),
        ]
    )

    event = incident_event(incident, change="new", customer_code="acme")

    assert event["acronis_trigger_file_name"] == "trigger.exe"


def test_detections_without_evidence_add_no_trigger_fields():
    incident = _incident_with([{"engine": "static", "event_id": "evt-1", "threat_name": "Heuristic"}])

    event = incident_event(incident, change="new", customer_code="acme")

    assert [key for key in event if key.startswith("acronis_trigger_")] == []
    assert "acronis_ioc" not in event


def test_a_trigger_detection_without_evidence_still_names_its_threat():
    incident = _incident_with(
        [
            {"engine": "static", "event_id": "evt-1", "threat_name": "Heuristic", "verdict": "SUSPICIOUS", "is_trigger": True},
            _evidence_detection(event_id="evt-2"),
        ]
    )

    event = incident_event(incident, change="new", customer_code="acme")

    assert event["acronis_trigger_threat_name"] == "Heuristic"
    assert event["acronis_trigger_verdict"] == "SUSPICIOUS"
    assert "acronis_trigger_file_name" not in event
    assert event["acronis_ioc"] == FILE_SHA


def test_an_incident_without_detections_adds_no_evidence():
    assert incident_evidence([]) == {}

    incident = copy.deepcopy(INCIDENT)
    del incident["detections"]
    event = incident_event(incident, change="updated", customer_code="acme")

    for field in ("acronis_sha256s", "acronis_file_names", "acronis_process_names", "acronis_mitre_ids", "acronis_ioc"):
        assert field not in event
    assert [key for key in event if key.startswith("acronis_trigger_")] == []


def test_the_lists_hold_each_value_once_in_order_and_at_most_20():
    hashes = [_sha(f"file {n}") for n in range(22)]
    detections = [
        _evidence_detection(event_id=f"evt-{n}", file={"name": f"file{n % 22}.exe", "hash": {"sha256": hashes[n % 22]}}, process={})
        for n in range(25)
    ]

    event = incident_event(_incident_with(detections), change="new", customer_code="acme")

    listed = event["acronis_sha256s"].split(", ")
    assert listed == hashes[:20]
    assert event["acronis_file_names"].split(", ") == [f"file{n}.exe" for n in range(20)]


def test_the_ioc_prefers_the_file_then_the_process_then_the_first_listed():
    with_file = incident_event(_incident_with([_evidence_detection(is_trigger=True)]), change="new", customer_code="acme")
    assert with_file["acronis_ioc"] == FILE_SHA

    unsigned = {"image": {"name": "dropper.exe", "hash": {"sha256": PROCESS_SHA}}}
    process_only = _incident_with([_evidence_detection(is_trigger=True, file={"name": "invoice.exe"}, process=unsigned)])
    assert incident_event(process_only, change="new", customer_code="acme")["acronis_ioc"] == PROCESS_SHA

    other_sha = _sha("another detection's file")
    trigger_without_hashes = _incident_with(
        [
            _evidence_detection(event_id="evt-1", is_trigger=True, file={"name": "invoice.exe"}, process={"image": {"name": "cmd.exe"}}),
            _evidence_detection(event_id="evt-2", file={"name": "other.exe", "hash": {"sha256": other_sha}}),
        ]
    )
    assert incident_event(trigger_without_hashes, change="new", customer_code="acme")["acronis_ioc"] == other_sha


def test_a_hash_that_is_not_a_sha256_is_never_used():
    padded = f"  {FILE_SHA.upper()}  "
    incident = _incident_with(
        [
            _evidence_detection(event_id="evt-1", is_trigger=True, file={"name": "a.exe", "hash": {"sha256": "ABC"}}, process={}),
            _evidence_detection(event_id="evt-2", file={"name": "b.exe", "hash": {"sha256": ""}}, process={}),
            _evidence_detection(event_id="evt-3", file={"name": "c.exe", "hash": {"sha256": padded}}, process={}),
        ]
    )

    event = incident_event(incident, change="new", customer_code="acme")

    assert "acronis_trigger_file_sha256" not in event
    assert event["acronis_sha256s"] == FILE_SHA
    assert event["acronis_ioc"] == FILE_SHA
    assert all("ABC" not in str(value) for key, value in event.items() if "sha256" in key)


def test_an_updated_incident_carries_the_evidence_too():
    event = incident_event(EVIDENCE_INCIDENT, change="updated", customer_code="acme")

    assert event["acronis_change"] == "updated"
    assert event["acronis_trigger_process_command_line"] == "powershell.exe -nop -w hidden -enc ZQBjAGgAbwA="
    assert event["acronis_ioc"] == FILE_SHA
    assert event["acronis_sha256s"] == FILE_SHA


def test_mitre_ids_from_lists_and_text_are_listed_once():
    incident = _incident_with(
        [
            _evidence_detection(event_id="evt-1", is_trigger=True, mitre_id=["T1059", "T1105"]),
            _evidence_detection(event_id="evt-2", mitre_id="T1059"),
        ]
    )

    event = incident_event(incident, change="new", customer_code="acme")

    assert event["acronis_mitre_ids"] == "T1059, T1105"
    assert event["acronis_trigger_mitre_id"] == "T1059, T1105"


# Graylog maps a string as one keyword term, and OpenSearch refuses a whole document holding a term
# over 32766 UTF-8 bytes ("immense term"): the event, and the alert it raises, would be lost.
OPENSEARCH_MAX_TERM_BYTES = 32766


def _immense_terms(event):
    return [key for key, value in event.items() if isinstance(value, str) and len(value.encode("utf-8")) > OPENSEARCH_MAX_TERM_BYTES]


def test_no_value_is_too_long_for_opensearch_whatever_its_characters():
    padded = "powershell.exe -c " + "漢" * 15000
    names = [f"{n}-" + "ü" * 250 + ".exe" for n in range(20)]
    detections = [
        _evidence_detection(event_id="evt-long", is_trigger=True, process={"image": {"name": "powershell.exe"}, "command_line": padded})
    ]
    detections += [_evidence_detection(event_id=f"evt-{n}", file={"name": name}, process={}) for n, name in enumerate(names)]
    incident = _incident_with(detections)
    incident["description"] = "Ω" * 16000

    events = [incident_event(incident, change="new", customer_code="acme"), *detection_events(incident, customer_code="acme")]

    assert [(e["acronis_event_type"], _immense_terms(e)) for e in events if _immense_terms(e)] == []
    assert events[0]["acronis_trigger_process_command_line"].startswith("powershell.exe -c 漢")


def test_many_detections_of_the_same_file_list_it_once():
    detections = [_evidence_detection(event_id=f"evt-{n}", is_trigger=n == 0) for n in range(3)]

    event = incident_event(_incident_with(detections), change="new", customer_code="acme")

    assert event["acronis_sha256s"] == FILE_SHA
    assert event["acronis_file_names"] == "invoice.exe"
    assert event["acronis_process_names"] == "powershell.exe"
    assert event["acronis_mitre_ids"] == "T1059.001"


def test_the_trigger_carries_its_description_hashes_signature_and_parent():
    event = incident_event(EVIDENCE_INCIDENT, change="new", customer_code="acme")

    assert event["acronis_trigger_description"] == "Suspicious PowerShell started by an Office document"
    assert event["acronis_trigger_confidence"] == 90
    assert event["acronis_trigger_process_md5"] == PROCESS_MD5
    assert event["acronis_trigger_process_start_time"] == "2026-12-11T09:14:57.000Z"
    assert event["acronis_trigger_process_signer"] == "Contoso Code Signing"
    assert event["acronis_trigger_process_signature_valid"] == "true"
    assert event["acronis_trigger_parent_process_sha256"] == PARENT_SHA
    assert event["acronis_trigger_parent_process_md5"] == PARENT_MD5
    assert event["acronis_trigger_parent_process_account"] == "ACME\\jdoe"
    assert event["acronis_trigger_parent_process_pid"] == 4100
    assert event["acronis_trigger_file_md5"] == FILE_MD5
    assert event["acronis_trigger_file_sha1"] == FILE_SHA1
    assert event["acronis_md5s"] == FILE_MD5
    # The parent process's hashes describe the trigger, they are not the incident's.
    assert PARENT_SHA not in event["acronis_sha256s"]


def _signed(signatures):
    process = copy.deepcopy(_evidence_detection()["process"])
    if signatures is None:
        del process["image"]["signatures"]
    else:
        process["image"]["signatures"] = signatures
    detection = _evidence_detection(is_trigger=True, process=process)
    event = incident_event(_incident_with([detection]), change="new", customer_code="acme")
    return event.get("acronis_trigger_process_signer"), event.get("acronis_trigger_process_signature_valid")


def test_the_signer_is_the_first_valid_signature_else_the_first():
    only_invalid = {"items": [{"signer": "Fabrikam Test Signing", "is_valid": False}, {"signer": "Other", "is_valid": False}]}

    assert _signed(SIGNATURES) == ("Contoso Code Signing", "true")
    assert _signed(only_invalid) == ("Fabrikam Test Signing", "false")
    assert _signed({"items": [{"is_valid": True}]}) == (None, "true")


@pytest.mark.parametrize(
    "signatures",
    [None, {}, {"items": []}, {"items": "not a list"}, {"items": ["not an object", 7]}, {"os": "windows"}],
)
def test_a_missing_or_odd_signature_list_adds_no_signature_fields(signatures):
    assert _signed(signatures) == (None, None)


def test_md5_and_sha1_values_must_be_digests():
    detection = _evidence_detection(
        is_trigger=True,
        file={"name": "a.exe", "hash": {"md5": "XYZ", "sha1": f" {FILE_SHA1.upper()} ", "sha256": FILE_SHA}},
        process={"image": {"name": "cmd.exe", "hash": {"md5": FILE_SHA}}},
    )

    event = incident_event(_incident_with([detection]), change="new", customer_code="acme")

    assert "acronis_trigger_file_md5" not in event
    assert "acronis_trigger_process_md5" not in event  # a SHA-256 is no MD5
    assert event["acronis_trigger_file_sha1"] == FILE_SHA1
    assert "acronis_md5s" not in event


def test_the_md5s_hold_each_value_once_and_at_most_20():
    hashes = [hashlib.md5(f"file {n}".encode()).hexdigest() for n in range(22)]
    detections = [
        _evidence_detection(event_id=f"evt-{n}", file={"name": "x.exe", "hash": {"md5": hashes[n % 22]}}, process={}) for n in range(25)
    ]
    detections.insert(1, _evidence_detection(event_id="evt-again", file={"name": "x.exe", "hash": {"md5": hashes[0]}}, process={}))

    event = incident_event(_incident_with(detections), change="new", customer_code="acme")

    assert event["acronis_md5s"].split(", ") == hashes[:20]


BROWSER_SHA = _sha("acme browser")


def _url_incident(dest, blocked=True):
    detection = {
        "engine": "URLF",
        "event_id": "evt-url",
        "threat_name": "Malicious URL",
        "verdict": "MALICIOUS",
        "is_trigger": True,
        "is_blocked": blocked,
        "dest_url": dest,
        "process": {
            "image": {
                "name": "msedge.exe",
                "path": "C:\\Program Files\\Edge\\msedge.exe",
                "hash": {"sha256": BROWSER_SHA},
                # As Acronis answers for an installed browser: its signer, not called valid.
                "signatures": {"items": [{"signer": "Contoso", "issuer": "Contoso CA", "is_valid": False}], "os": "WINDOWS"},
            },
        },
    }
    incident = _incident_with([detection])
    incident["incident_categories"] = ["URL_BLOCKED"]
    return incident


@pytest.mark.parametrize("dest", ["malicious.example", "198.51.100.7", "2001:db8::7", "https://malicious.example/payload"])
def test_a_blocked_url_is_the_incidents_ioc(dest):
    event = incident_event(_url_incident(dest), change="new", customer_code="acme")

    assert event["acronis_ioc"] == dest
    assert event["acronis_trigger_dest_url"] == dest


@pytest.mark.parametrize(
    "dest",
    ["malicious.example/path", "malicious.example:443", "https://malicious.example/" + "a" * 300, "MALICIOUS.example/path"],
)
def test_a_destination_copilot_cannot_store_gives_its_host(dest):
    event = incident_event(_url_incident(dest), change="new", customer_code="acme")

    assert event["acronis_ioc"] == "malicious.example"
    assert event["acronis_trigger_dest_url"] == dest


# incident_management_ioc.value is VARCHAR(250): CoPilot can't store a longer IoC.
TOO_LONG_DOMAIN = ("a" * 60 + ".") * 4 + "example"


@pytest.mark.parametrize(
    "dest", ["two words.example", "localhost", "malicious.example\nInjected: line", "\u202emalicious.example", TOO_LONG_DOMAIN]
)
def test_a_destination_without_a_host_copilot_can_store_is_no_ioc_and_neither_is_the_browser(dest):
    event = incident_event(_url_incident(dest), change="new", customer_code="acme")

    assert "acronis_ioc" not in event
    assert event["acronis_trigger_process_sha256"] == BROWSER_SHA
    assert event["acronis_trigger_dest_url"] == dest


def test_blocked_urls_in_one_browser_share_no_hash():
    event = incident_event(_url_incident("malicious.example"), change="new", customer_code="acme")

    assert "acronis_sha256s" not in event


def test_a_blocked_url_is_named_in_the_title():
    new = incident_event(_url_incident("malicious.example"), change="new", customer_code="acme")
    updated = incident_event(_url_incident("malicious.example"), change="updated", customer_code="acme")
    allowed = incident_event(_url_incident("malicious.example", blocked=False), change="new", customer_code="acme")

    assert new["message"] == "Acronis EDR: new incident #103 [HIGH] MALICIOUS on WS-ACME-01: URL blocked: malicious.example"
    assert updated["message"].endswith("on WS-ACME-01: URL blocked: malicious.example")
    assert updated["message"].startswith("Acronis EDR: incident #103 updated (")
    assert allowed["message"].endswith("on WS-ACME-01: URL: malicious.example")


def test_the_title_names_only_a_destinations_host():
    markup = incident_event(_url_incident("http://malicious.example/<svg/onload=alert(1)>"), change="new", customer_code="acme")
    long_url = incident_event(_url_incident("https://malicious.example/" + "a" * 300), change="new", customer_code="acme")

    assert markup["message"].endswith("on WS-ACME-01: URL blocked: malicious.example")
    assert long_url["message"].endswith("on WS-ACME-01: URL blocked: malicious.example")


@pytest.mark.parametrize("dest", ["two words.example", "malicious.example\nInjected: line", "\u202emalicious.example", TOO_LONG_DOMAIN])
def test_a_destination_without_a_clean_host_is_not_written_in_the_title(dest):
    event = incident_event(_url_incident(dest), change="new", customer_code="acme")

    assert event["message"] == "Acronis EDR: new incident #103 [HIGH] MALICIOUS on WS-ACME-01: URL blocked"


def test_an_unpaired_surrogate_never_stops_an_event():
    # Python's json (and httpx's response.json()) turn "\\udc80" into a lone surrogate; NTFS allows such names.
    detection = json.loads(
        b'{"event_id": "evt-s", "is_trigger": true, "threat_name": "Trojan.\\udc80", '
        b'"file": {"name": "invoice\\udc80.exe", "path": "C:\\\\Users\\\\invoice\\udc80.exe"}}'
    )
    event = incident_event(_incident_with([detection]), change="new", customer_code="acme")
    nameless = dict(detection, event_id=None)

    assert event["acronis_trigger_file_name"] == "invoice\\udc80.exe"
    json.dumps(event, ensure_ascii=False).encode("utf-8")
    assert len(detection_key(nameless)) == 40


@pytest.mark.parametrize("empty", ["0" * 64, hashlib.sha256(b"").hexdigest()])
def test_an_empty_or_zero_file_digest_is_no_evidence(empty):
    detection = _evidence_detection()
    detection["file"]["hash"]["sha256"] = empty
    event = incident_event(_incident_with([detection]), change="new", customer_code="acme")

    assert "acronis_trigger_file_sha256" not in event
    assert "acronis_ioc" not in event
    assert "acronis_sha256s" not in event


def test_an_incident_without_a_destination_keeps_its_title():
    event = incident_event(EVIDENCE_INCIDENT, change="new", customer_code="acme")

    assert event["message"] == "Acronis EDR: new incident #103 [HIGH] MALICIOUS on WS-ACME-01"


def test_the_ioc_rules_are_copilots():
    # Copied from CoPilot (incident_alert._DOMAIN_PATTERN and _URL_PATTERN; incident_management_ioc.value
    # is VARCHAR(250)), whose test_acronis_alert_evidence.py pins the same: change both together.
    assert events._IOC_DOMAIN.pattern == r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$"
    assert events._IOC_URL.pattern == r"^[a-zA-Z][a-zA-Z0-9+.-]*://\S+$"
    assert events.MAX_IOC_LENGTH == 250


# --- the hash of a legitimate program is no indicator ---

VALID = [{"thumbprint": "00aa", "signer": "Contoso", "issuer": "Contoso CA", "is_valid": True}]
# What Acronis answers for Windows's own programs: the signer, with a signature it doesn't call valid.
NOT_VALID = [{"thumbprint": "00aa", "signer": "Contoso", "issuer": "Contoso CA", "is_valid": False}]
SYSTEM32 = "C:\\Windows\\System32\\cscript.exe"
DOWNLOADS = "C:\\Users\\jdoe\\Downloads\\cscript.exe"


def _process(path, signatures, sha256=PROCESS_SHA, md5=PROCESS_MD5):
    # As Acronis answers: `path` is the folder alone, and `name` the program.
    folder, _, name = (path or "cscript.exe").replace("/", "\\").rpartition("\\")
    image = {"name": name, "path": folder or None, "hash": {"sha256": sha256, "md5": md5}}
    if signatures is not None:
        image["signatures"] = {"items": signatures, "os": "WINDOWS"}
    return {"image": image}


def _process_only(path, signatures, **overrides):
    detection = _evidence_detection(is_trigger=True, file={}, process=_process(path, signatures), **overrides)
    return incident_event(_incident_with([detection]), change="new", customer_code="acme")


@pytest.mark.parametrize(
    "path, signatures",
    [
        (DOWNLOADS, VALID),
        (None, VALID),
        (SYSTEM32, NOT_VALID),
        ("c:/windows/syswow64/cscript.exe", NOT_VALID),
        ("C:\\Windows\\explorer.exe", NOT_VALID),
        ("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", NOT_VALID),
        ("C:\\Windows\\SysWOW64\\wbem\\WMIC.exe", NOT_VALID),
        ("C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe", NOT_VALID),
        ("C:\\Program Files\\Browser\\browser.exe", NOT_VALID),
        ("D:\\Program Files (x86)\\Browser\\browser.exe", NOT_VALID),
    ],
)
def test_a_signed_programs_hash_is_no_indicator(path, signatures):
    event = _process_only(path, signatures)

    for field in ("acronis_ioc", "acronis_sha256s", "acronis_md5s"):
        assert field not in event
    # The analyst still has it.
    assert event["acronis_trigger_process_sha256"] == PROCESS_SHA
    assert event["acronis_trigger_process_md5"] == PROCESS_MD5


@pytest.mark.parametrize(
    "path, signatures",
    [
        (DOWNLOADS, NOT_VALID),  # a signature copied from a real program
        (DOWNLOADS, None),
        (SYSTEM32, None),
        (SYSTEM32, []),
        (SYSTEM32, [{"signer": " ", "is_valid": False}]),
        (SYSTEM32, "Contoso"),
        (None, NOT_VALID),
        ("C:\\Windows\\Temp\\cscript.exe", NOT_VALID),
        # Folders under Windows's own where any user can write, and a stream written beside a folder.
        ("C:\\Windows\\System32\\spool\\drivers\\color\\cscript.exe", NOT_VALID),
        ("C:\\Windows\\System32\\Tasks\\cscript.exe", NOT_VALID),
        ("C:\\Windows\\SysWOW64\\com\\dmp\\cscript.exe", NOT_VALID),
        ("C:\\Windows\\Temp:cscript.exe", NOT_VALID),
        ("C:\\Windows\\System32\\Tasks:cscript.exe", NOT_VALID),
        ("C:\\Program Files\\Browser:cscript.exe", NOT_VALID),
        ("C:\\Windows\\System32\\..\\Temp\\cscript.exe", NOT_VALID),
        ("C:\\Users\\jdoe\\Windows\\System32\\cscript.exe", NOT_VALID),
        ("C:\\Program Files Update\\cscript.exe", NOT_VALID),
    ],
)
def test_any_other_programs_hash_stays_an_indicator(path, signatures):
    event = _process_only(path, signatures)

    assert event["acronis_ioc"] == event["acronis_sha256s"] == PROCESS_SHA
    assert event["acronis_md5s"] == PROCESS_MD5


def test_a_file_is_an_indicator_whatever_opened_it():
    detection = _evidence_detection(is_trigger=True, process=_process(SYSTEM32, NOT_VALID))
    event = incident_event(_incident_with([detection]), change="new", customer_code="acme")

    assert event["acronis_ioc"] == event["acronis_sha256s"] == FILE_SHA
    assert event["acronis_md5s"] == FILE_MD5


def test_a_program_known_from_one_detection_is_known_in_all():
    detections = [
        _evidence_detection(event_id="evt-1", is_trigger=True, file={}, process=_process(None, None)),
        _evidence_detection(event_id="evt-2", file={}, process=_process(SYSTEM32, NOT_VALID)),
        _evidence_detection(event_id="evt-3", file={}, process=_process(DOWNLOADS, None, _sha("dropper"), "ab" * 16)),
    ]
    event = incident_event(_incident_with(detections), change="new", customer_code="acme")

    assert event["acronis_ioc"] == event["acronis_sha256s"] == _sha("dropper")
    assert event["acronis_md5s"] == "ab" * 16


@pytest.mark.parametrize("folder", ["C:\\Windows\\Temp", "C:\\Windows\\Tasks", "C:\\Windows\\System32", "C:\\Program Files\\Browser"])
def test_a_folder_without_a_programs_name_is_no_known_program(folder):
    image = {"path": folder, "hash": {"sha256": PROCESS_SHA}, "signatures": {"items": NOT_VALID, "os": "WINDOWS"}}
    detection = _evidence_detection(is_trigger=True, file={}, process={"image": image})
    event = incident_event(_incident_with([detection]), change="new", customer_code="acme")

    assert event["acronis_ioc"] == PROCESS_SHA


@pytest.mark.parametrize(
    "path, name, full",
    [
        ("C:\\Windows\\System32", "cscript.exe", "C:\\Windows\\System32\\cscript.exe"),
        ("C:\\", "cscript.exe", "C:\\cscript.exe"),
        ("C:\\Windows\\System32\\CScript.exe", "cscript.exe", "C:\\Windows\\System32\\CScript.exe"),
        ("/usr/bin", "python3", "/usr/bin/python3"),
        ("/", "init", "/init"),
        ("C:\\Windows\\System32", None, "C:\\Windows\\System32"),
        (None, "cscript.exe", None),
    ],
)
def test_the_triggers_paths_name_the_program_and_the_file(path, name, full):
    image = {"name": name, "path": path}
    detection = _evidence_detection(
        is_trigger=True, process={"image": image}, parent_process={"image": image}, file={"name": name, "path": path}
    )
    event = incident_event(_incident_with([detection]), change="new", customer_code="acme")

    for field in ("process_path", "parent_process_path", "file_path"):
        assert event.get(f"acronis_trigger_{field}") == full
