"""The events shipped to Graylog, built from Acronis' answers.

Graylog's Event Shipper input parses the JSON of each message into fields (a JSON extractor on
`message`, without flattening), so every event is already flat here: `acronis_` keys in snake_case,
lists of plain values joined with ", ", objects and lists of objects as JSON text. A `message` key
becomes the readable title CoPilot shows for an alert.

An event never names `timestamp` (Graylog stamps the reception time), `syslog_type` (CoPilot then
takes the alert source from `integration`), `source`/`host` (GELF's own) or `id`/`_id`.
"""

import hashlib
import json
import re
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

INTEGRATION = "acronis"

# Alert categories that are not security events, or that repeat the EDR incidents.
EXCLUDED_ALERT_CATEGORIES = frozenset({"detection and response", "system", "backup"})

MAX_TEXT = 16000
MAX_JSON = 8000
MAX_DEPTH = 3

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_NOT_FIELD = re.compile(r"[^A-Za-z0-9_]")
_REPEATED = re.compile(r"_+")


def _key(name: Any) -> str:
    key = _CAMEL.sub("_", str(name))
    key = _NOT_FIELD.sub("_", key).strip("_").lower()
    return _REPEATED.sub("_", key) or "field"


def _value(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, (list, tuple)):
        if all(not isinstance(item, (dict, list, tuple)) for item in value):
            return ", ".join(str(item) for item in value if item is not None)
        return json.dumps(value, ensure_ascii=False)[:MAX_JSON]
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False)[:MAX_JSON]
    return str(value)[:MAX_TEXT]


def _flatten(obj: Dict[str, Any], prefix: str, out: Dict[str, Any], depth: int = 0) -> Dict[str, Any]:
    for name, value in obj.items():
        key = f"{prefix}_{_key(name)}"
        if isinstance(value, dict) and depth < MAX_DEPTH:
            _flatten(value, key, out, depth + 1)
        else:
            _put(out, key, value)
    return out


def _put(out: Dict[str, Any], key: str, value: Any) -> None:
    value = _value(value)
    if value is None or value == "":
        out.pop(key, None)
    else:
        out[key] = value


def _base(event_type: str, customer_code: str, change: Optional[str] = None) -> Dict[str, Any]:
    event = {"integration": INTEGRATION, "customer_code": customer_code, "acronis_event_type": event_type}
    if change:
        event["acronis_change"] = change
    return event


def version_key(object_id: Any, updated_at: Any) -> str:
    """What one version of an incident or alert is known by in the index."""
    return f"{object_id}|{updated_at}"


def _host_of(incident: Dict[str, Any]) -> Optional[str]:
    if incident.get("host_name"):
        return incident["host_name"]
    hosts = [w.get("host_name") for w in incident.get("workloads") or [] if w.get("host_name")]
    return ", ".join(hosts) or None


def incident_event(incident: Dict[str, Any], change: str, customer_code: str) -> Dict[str, Any]:
    """An EDR incident; `change` is `new` or `updated`."""
    event = _base("edr_incident", customer_code, change)
    core = {k: v for k, v in incident.items() if k not in ("detections", "activities", "incident_actions", "workloads")}
    _flatten(core, "acronis", event)
    event.pop("acronis_customer_id", None)
    _put(event, "acronis_tenant_id", incident.get("customer_id"))
    event["acronis_version_key"] = version_key(incident.get("incident_id"), incident.get("updated_at"))

    workloads = incident.get("workloads") or []
    if workloads:
        _put(event, "acronis_workloads_count", len(workloads))
    activities = incident.get("activities") or []
    if activities:
        latest = activities[0]
        _put(event, "acronis_last_activity_type", latest.get("type"))
        _put(event, "acronis_last_activity_status", latest.get("status"))
        _put(event, "acronis_last_activity_user", (latest.get("user") or {}).get("name"))
        _put(event, "acronis_last_activity_comment", latest.get("comment"))
    detections = incident.get("detections") or []
    if detections:
        _put(event, "acronis_detections_count", len(detections))
        _put(event, "acronis_threat_names", sorted({d["threat_name"] for d in detections if d.get("threat_name")}))

    host = _host_of(incident)
    _put(event, "acronis_host_name", host)
    _put(event, "acronis_event_time", incident.get("created_at") if change == "new" else incident.get("updated_at"))

    number = incident.get("incident_short_id", "?")
    if change == "new":
        severity = (incident.get("severity") or "N/A").upper()
        verdict = f" {incident['verdict']}" if incident.get("verdict") else ""
        event["message"] = f"Acronis EDR: new incident #{number} [{severity}]{verdict} on {host or 'unknown host'}"
    else:
        event["message"] = (
            f"Acronis EDR: incident #{number} updated "
            f"(state {incident.get('state')}, mitigation {incident.get('mitigation_state')}) on {host or 'unknown host'}"
        )
    return event


def detection_key(detection: Dict[str, Any]) -> str:
    """What identifies a detection: its event id, else a digest of what it is."""
    if detection.get("event_id"):
        return str(detection["event_id"])
    raw = "|".join(str(detection.get(k)) for k in ("workload_id", "event_time", "engine", "threat_name", "description"))
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()


def detection_events(incident: Dict[str, Any], customer_code: str) -> List[Dict[str, Any]]:
    """One event per detection of an incident read with its detections."""
    host = _host_of(incident)
    events = []
    for detection in incident.get("detections") or []:
        event = _base("edr_detection", customer_code)
        _flatten(detection, "acronis_detection", event)
        event["acronis_detection_key"] = detection_key(detection)
        _put(event, "acronis_incident_id", incident.get("incident_id"))
        _put(event, "acronis_incident_short_id", incident.get("incident_short_id"))
        _put(event, "acronis_incident_link", incident.get("incident_link"))
        _put(event, "acronis_severity", incident.get("severity"))
        _put(event, "acronis_tenant_id", incident.get("customer_id"))
        _put(event, "acronis_host_name", host)
        _put(event, "acronis_event_time", detection.get("event_time"))
        what = detection.get("threat_name") or detection.get("description") or "detection"
        event["message"] = (
            f"Acronis EDR detection: {what} on {host or 'unknown host'} "
            f"({detection.get('engine') or '?'}, {detection.get('verdict') or '?'})"
        )
        events.append(event)
    return events


def is_excluded_alert(alert: Dict[str, Any]) -> bool:
    return (alert.get("category") or "").strip().lower() in EXCLUDED_ALERT_CATEGORIES


def alert_event(alert: Dict[str, Any], change: str, customer_code: str) -> Dict[str, Any]:
    """An alert of Acronis' alert manager; `change` is `new` or `updated`."""
    event = _base("alert", customer_code, change)
    details = alert.get("details") if isinstance(alert.get("details"), dict) else {}
    _flatten({k: v for k, v in alert.items() if k not in ("details", "tenant")}, "acronis_alert", event)
    _flatten(details, "acronis_alert_details", event)
    _put(event, "acronis_tenant_id", (alert.get("tenant") or {}).get("id"))
    event["acronis_version_key"] = version_key(alert.get("id"), alert.get("updatedAt"))

    host = details.get("resourceName")
    _put(event, "acronis_host_name", host)
    _put(event, "acronis_event_time", alert.get("createdAt") if change == "new" else alert.get("updatedAt"))
    severity = alert.get("severity") or "N/A"
    title = details.get("title") or alert.get("type") or ""
    event["message"] = f"Acronis alert [{severity}] {alert.get('category') or ''}: {title} on {host or 'unknown host'}"
    return event
