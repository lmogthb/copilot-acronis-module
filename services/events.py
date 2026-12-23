"""The events shipped to Graylog, built from Acronis' answers.

Graylog's Event Shipper input parses the JSON of each message into fields (a JSON extractor on
`message`, without flattening), so every event is already flat here: `acronis_` keys in snake_case,
lists of plain values joined with ", ", objects and lists of objects as JSON text. A `message` key
becomes the readable title CoPilot shows for an alert.

An event never names `timestamp` (Graylog stamps the reception time), `syslog_type` (CoPilot then
takes the alert source from `integration`), `source`/`host` (GELF's own) or `id`/`_id`.
"""

import hashlib
import ipaddress
import json
import re
from typing import Any
from typing import Callable
from typing import Dict
from typing import List
from typing import Optional
from typing import Set
from urllib.parse import urlsplit

INTEGRATION = "acronis"

# Alert categories that are not security events, or that repeat the EDR incidents.
EXCLUDED_ALERT_CATEGORIES = frozenset({"detection and response", "system", "backup"})

MAX_TEXT = 16000
MAX_JSON = 8000
MAX_DEPTH = 3
# Graylog maps a string as one keyword term, and OpenSearch refuses a whole document holding a term
# over 32766 UTF-8 bytes. A character limit doesn't hold that (16000 CJK characters are 48000 bytes),
# so every text is also cut to this many bytes, well under the term limit.
MAX_TEXT_BYTES = 16000

# How many hashes, file names, process names and MITRE ids an incident event lists at most.
MAX_LISTED = 20

# The incident's field for each field of its trigger detection, as `_flatten` names the latter.
TRIGGER_FIELDS = {
    "acronis_trigger_threat_name": "acronis_detection_threat_name",
    "acronis_trigger_description": "acronis_detection_description",
    "acronis_trigger_confidence": "acronis_detection_confidence",
    "acronis_trigger_verdict": "acronis_detection_verdict",
    "acronis_trigger_engine": "acronis_detection_engine",
    "acronis_trigger_is_blocked": "acronis_detection_is_blocked",
    "acronis_trigger_dest_url": "acronis_detection_dest_url",
    "acronis_trigger_mitre_id": "acronis_detection_mitre_id",
    "acronis_trigger_process_name": "acronis_detection_process_image_name",
    "acronis_trigger_process_path": "acronis_detection_process_image_path",
    "acronis_trigger_process_command_line": "acronis_detection_process_command_line",
    "acronis_trigger_process_account": "acronis_detection_process_account",
    "acronis_trigger_process_pid": "acronis_detection_process_pid",
    "acronis_trigger_process_is_elevated": "acronis_detection_process_is_elevated",
    "acronis_trigger_process_sha256": "acronis_detection_process_image_hash_sha256",
    "acronis_trigger_process_md5": "acronis_detection_process_image_hash_md5",
    "acronis_trigger_process_start_time": "acronis_detection_process_start_time",
    "acronis_trigger_parent_process_name": "acronis_detection_parent_process_image_name",
    "acronis_trigger_parent_process_path": "acronis_detection_parent_process_image_path",
    "acronis_trigger_parent_process_command_line": "acronis_detection_parent_process_command_line",
    "acronis_trigger_parent_process_account": "acronis_detection_parent_process_account",
    "acronis_trigger_parent_process_pid": "acronis_detection_parent_process_pid",
    "acronis_trigger_parent_process_sha256": "acronis_detection_parent_process_image_hash_sha256",
    "acronis_trigger_parent_process_md5": "acronis_detection_parent_process_image_hash_md5",
    "acronis_trigger_file_name": "acronis_detection_file_name",
    "acronis_trigger_file_path": "acronis_detection_file_path",
    "acronis_trigger_file_sha256": "acronis_detection_file_hash_sha256",
    "acronis_trigger_file_sha1": "acronis_detection_file_hash_sha1",
    "acronis_trigger_file_md5": "acronis_detection_file_hash_md5",
}
# The digests among them, by length: anything else in those fields is never used.
_DIGEST_LENGTHS = {"sha256": 64, "sha1": 40, "md5": 32}
_HASH_FIELDS = {field: _DIGEST_LENGTHS[field.rsplit("_", 1)[1]] for field in TRIGGER_FIELDS if field.rsplit("_", 1)[1] in _DIGEST_LENGTHS}
_FILE_SHA = "acronis_detection_file_hash_sha256"
_PROCESS_SHA = "acronis_detection_process_image_hash_sha256"
_FILE_MD5 = "acronis_detection_file_hash_md5"
_PROCESS_MD5 = "acronis_detection_process_image_hash_md5"
_PROCESS_DIGESTS = ((_PROCESS_SHA, 64), (_PROCESS_MD5, 32))
_PROCESS_PATH = "acronis_detection_process_image_path"
_PROCESS_NAME = "acronis_detection_process_image_name"
# Where, by default, only an administrator can write: the installed programs' folders, and Windows's own
# without the folders below them that any user can write to (System32\Tasks, spool\drivers\color, Temp…).
# No ":" after the drive's, which would name a stream. Matched on a lowercased path with backslashes.
_PROTECTED_FOLDER = re.compile(
    r"^[a-z]:\\(?:"
    r"program files(?: \(x86\))?\\[^:]+"
    r"|windows\\(?:(?:system32|syswow64)\\(?:(?:windowspowershell\\v1\.0|wbem|openssh)\\)?|microsoft\.net\\framework(?:64)?\\v[\d.]+\\)?[^\\:]+"
    r")$",
)
# Acronis's `path` is the folder alone: the trigger's paths get the name that goes with each.
_NAME_OF_PATH = {
    _PROCESS_PATH: _PROCESS_NAME,
    "acronis_detection_parent_process_image_path": "acronis_detection_parent_process_image_name",
    "acronis_detection_file_path": "acronis_detection_file_name",
}
# A detection has evidence when it names a process or a file.
_EVIDENCE = (
    "acronis_detection_process_image_name",
    "acronis_detection_process_image_path",
    "acronis_detection_file_name",
    "acronis_detection_file_path",
    _FILE_SHA,
)
_HEX = re.compile(r"^[0-9a-fA-F]+$")
# CoPilot types an alert's IoC with these (`incident_alert.get_ioc_type`): keep them equal, or a
# destination CoPilot can't type becomes the IoC and the alert gets none.
_IOC_DOMAIN = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")
_IOC_URL = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://\S+$")
# CoPilot stores an IoC in incident_management_ioc.value, a VARCHAR(250): a longer one fails its insert.
MAX_IOC_LENGTH = 250
# A host is read only from printable ASCII without spaces: no markup, line breaks or invisible characters.
_PLAIN = re.compile(r"^[\x21-\x7e]+$")
# Digests of nothing: the empty input, and zeros written where a hash wasn't known.
_EMPTY_DIGESTS = frozenset(
    {
        "d41d8cd98f00b204e9800998ecf8427e",  # md5("")
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",  # sha1("")
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # sha256("")
    },
)

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_NOT_FIELD = re.compile(r"[^A-Za-z0-9_]")
_REPEATED = re.compile(r"_+")


def _key(name: Any) -> str:
    key = _CAMEL.sub("_", str(name))
    key = _NOT_FIELD.sub("_", key).strip("_").lower()
    return _REPEATED.sub("_", key) or "field"


def _bounded(text: str, limit: int) -> str:
    """At most `limit` characters and MAX_TEXT_BYTES bytes of UTF-8, never a character cut in half.

    A lone surrogate (JSON's "\\udc80", which NTFS file names can hold) is kept visible as `\\udc80`.
    """
    return text[:limit].encode("utf-8", "backslashreplace")[:MAX_TEXT_BYTES].decode("utf-8", "ignore")


def _value(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, (list, tuple)):
        if all(not isinstance(item, (dict, list, tuple)) for item in value):
            return _bounded(", ".join(str(item) for item in value if item is not None), MAX_TEXT)
        return _bounded(json.dumps(value, ensure_ascii=False), MAX_JSON)
    if isinstance(value, dict):
        return _bounded(json.dumps(value, ensure_ascii=False), MAX_JSON)
    return _bounded(str(value), MAX_TEXT)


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


def _digest(value: Any, length: int) -> Optional[str]:
    """A hex digest of that length, lowercased; None for anything else and for a digest of nothing."""
    text = str(value).strip().lower() if value is not None else ""
    if len(text) != length or not _HEX.match(text) or text in _EMPTY_DIGESTS or not text.strip("0"):
        return None
    return text


def _sha256(value: Any) -> Optional[str]:
    return _digest(value, 64)


def _md5(value: Any) -> Optional[str]:
    return _digest(value, 32)


def _typed_host(text: str) -> Optional[str]:
    """`text` when CoPilot types it as an IP address or a domain and can store it; None otherwise."""
    if not text or len(text) > MAX_IOC_LENGTH:
        return None
    try:
        ipaddress.ip_address(text)
        return text
    except ValueError:
        return text if _IOC_DOMAIN.match(text) else None


def _destination_host(value: Any) -> Optional[str]:
    """The domain or IP address a destination names (`malicious.example` in `https://malicious.example/x`)."""
    text = str(value).strip() if value is not None else ""
    if not _PLAIN.match(text):
        return None
    if _typed_host(text):
        return text
    try:
        host = urlsplit(text if "://" in text else "//" + text).hostname
    except ValueError:
        return None
    return _typed_host(host or "")


def _ioc_destination(value: Any) -> Optional[str]:
    """The destination when CoPilot types it as an IP, a URL or a domain and can store it, else its host."""
    text = str(value).strip() if value is not None else ""
    if _IOC_URL.match(text) and len(text) <= MAX_IOC_LENGTH:
        return text
    return _destination_host(text)


def _signatures(detection: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The signatures of the process's image.

    Read from the detection itself: `_flatten` keeps `signatures.items`, a list of objects, as JSON text.
    """
    process = detection.get("process") if isinstance(detection.get("process"), dict) else {}
    image = process.get("image") if isinstance(process.get("image"), dict) else {}
    signatures = image.get("signatures") if isinstance(image.get("signatures"), dict) else {}
    items = signatures.get("items") if isinstance(signatures.get("items"), list) else []
    return [item for item in items if isinstance(item, dict)]


def _is_valid(signature: Dict[str, Any]) -> bool:
    return str(signature.get("is_valid")).lower() == "true"


def _signature(detection: Dict[str, Any]) -> Dict[str, Any]:
    """Who signed the process's image and whether a signature holds: the first valid one, else the first."""
    items = _signatures(detection)
    if not items:
        return {}
    valid = [item for item in items if _is_valid(item)]
    chosen = (valid or items)[0]
    signer = chosen.get("signer")
    return {
        "acronis_trigger_process_signer": signer if isinstance(signer, str) else None,
        "acronis_trigger_process_signature_valid": bool(valid),
    }


def _full_path(flat: Dict[str, Any], field: str) -> Optional[str]:
    """The path of a detection's program or file with its name, which Acronis sends apart from the folder."""
    folder, name = flat.get(field), flat.get(_NAME_OF_PATH[field])
    if not folder or not name:
        return folder
    separator = "/" if str(folder).startswith("/") else "\\"
    if str(folder).lower().endswith(f"{separator}{name}".lower()):
        return folder
    return f"{str(folder).rstrip(separator)}{separator}{name}"


def _is_known_program(detection: Dict[str, Any], flat: Dict[str, Any]) -> bool:
    """Whether the process is a legitimate program, whose hash says nothing about the incident.

    A valid signature says so. Acronis also names the signer of Windows's own programs, and of most
    installed ones, without calling the signature valid; that is enough only where an administrator
    alone can write, since anyone can copy a signature onto a file of their own.
    """
    signatures = _signatures(detection)
    if any(_is_valid(item) for item in signatures):
        return True
    if not flat.get(_PROCESS_NAME):
        return False
    path = str(_full_path(flat, _PROCESS_PATH) or "").replace("/", "\\").lower()
    named = any(isinstance(item.get("signer"), str) and item["signer"].strip() for item in signatures)
    return named and bool(_PROTECTED_FOLDER.match(path)) and "\\..\\" not in path


def _listed(values: List[Any]) -> List[Any]:
    """Each value once, in the order first seen, at most MAX_LISTED."""
    seen: Dict[Any, None] = {}
    for value in values:
        if value is not None and value != "":
            seen.setdefault(value, None)
    return list(seen)[:MAX_LISTED]


def _indicators(
    flat: List[Dict[str, Any]],
    file_field: str,
    process_field: str,
    digest: Callable[[Any], Optional[str]],
    known: Set[Optional[str]],
) -> List[str]:
    """The digests of the detections' files and of their processes, but for the known programs'."""
    found = []
    for detection in flat:
        found.append(digest(detection.get(file_field)))
        process = digest(detection.get(process_field))
        found.append(process if process not in known else None)
    return _listed(found)


def incident_evidence(detections: List[Dict[str, Any]]) -> Dict[str, Any]:
    """What an incident's detections say about it: its trigger detection's evidence, the hashes,
    files, processes and MITRE ids of all of them, and its IoC: the trigger's destination (a blocked
    URL), else its file's hash, else its process's, else the first hash listed. A legitimate program's
    hash is neither listed nor the IoC (`_is_known_program`); the trigger's own fields keep it."""
    pairs = [(d, _flatten(d, "acronis_detection", {})) for d in detections if isinstance(d, dict)]
    flat = [f for _, f in pairs]
    trigger = next((p for p in pairs if str(p[1].get("acronis_detection_is_trigger", "")).lower() == "true"), None)
    if trigger is None:
        trigger = next((p for p in pairs if any(field in p[1] for field in _EVIDENCE)), None)

    evidence: Dict[str, Any] = {}
    if trigger is not None:
        raw, flat_trigger = trigger
        for field, source in TRIGGER_FIELDS.items():
            value = _full_path(flat_trigger, source) if source in _NAME_OF_PATH else flat_trigger.get(source)
            _put(evidence, field, _digest(value, _HASH_FIELDS[field]) if field in _HASH_FIELDS else value)
        for field, value in _signature(raw).items():
            _put(evidence, field, value)

    # By digest, so a program known from one detection is known in all of them.
    known = {_digest(f.get(field), size) for d, f in pairs if _is_known_program(d, f) for field, size in _PROCESS_DIGESTS}
    hashes = _indicators(flat, _FILE_SHA, _PROCESS_SHA, _sha256, known)
    mitre_ids = [part.strip() for d in flat for part in str(d.get("acronis_detection_mitre_id") or "").split(",")]
    _put(evidence, "acronis_sha256s", hashes)
    _put(evidence, "acronis_md5s", _indicators(flat, _FILE_MD5, _PROCESS_MD5, _md5, known))
    _put(evidence, "acronis_file_names", _listed([d.get("acronis_detection_file_name") for d in flat]))
    _put(evidence, "acronis_process_names", _listed([d.get("acronis_detection_process_image_name") for d in flat]))
    _put(evidence, "acronis_mitre_ids", _listed(mitre_ids))

    process_sha256 = evidence.get("acronis_trigger_process_sha256")
    ioc = (
        _ioc_destination(evidence.get("acronis_trigger_dest_url"))
        or evidence.get("acronis_trigger_file_sha256")
        or (process_sha256 if process_sha256 not in known else None)
        or (hashes[0] if hashes else None)
    )
    _put(evidence, "acronis_ioc", ioc)
    return evidence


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
    event.update(incident_evidence(detections))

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
    if event.get("acronis_trigger_dest_url"):
        # Only the destination's host: an endpoint chooses the rest of it, markup included.
        host = _destination_host(event["acronis_trigger_dest_url"])
        blocked = str(event.get("acronis_trigger_is_blocked", "")).lower() == "true"
        event["message"] += (": URL blocked" if blocked else ": URL") + (f": {host}" if host else "")
    return event


def detection_key(detection: Dict[str, Any]) -> str:
    """What identifies a detection: its event id, else a digest of what it is."""
    if detection.get("event_id"):
        return str(detection["event_id"])
    raw = "|".join(str(detection.get(k)) for k in ("workload_id", "event_time", "engine", "threat_name", "description"))
    return hashlib.sha1(raw.encode("utf-8", "backslashreplace")).hexdigest()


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
