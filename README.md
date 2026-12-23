# CoPilot Acronis module

Collects Acronis Cyber Protect Cloud EDR incidents, their detections and security alerts for one
[SOCFortress CoPilot](https://github.com/socfortress/CoPilot) customer, and ships them to Graylog
through CoPilot's Event Shipper input. It follows the layout of CoPilot's other module containers
(`copilot-huntress-module`, …): CoPilot's scheduled job calls `POST /collect` on
`http://copilot-acronis-module`.

## What a run does

1. Reads, with the customer's own Acronis API client:
   - EDR incidents updated since the start of the window (`GET /api/mdr/v1/incidents`, following
     the cursor), and each changed incident with its detections and activities;
   - warning, error and critical alerts updated since then (`GET /api/alert_manager/v1/alerts`),
     leaving out the `Detection and response` (the EDR incidents again), `System` and `Backup`
     categories.
2. Asks the customer's index (`acronis-<customer_code>_*` on the Wazuh Indexer) what it already
   holds, and skips it: an incident or alert version (`acronis_version_key` = `<id>|<updated at>`)
   already there is not sent again; a known id with a new version is sent with
   `acronis_change=updated`; a detection is sent once (`acronis_detection_key`).
3. Ships the rest as GELF over TCP, one message per event, the event's JSON in the message.

EDR incidents and alerts are read and shipped separately: one failing doesn't hold back the other,
but the run answers 502 naming what failed, so CoPilot's job reports it and its next window, which
starts at its last successful run, covers it again.

## `POST /collect`

| Field | |
|---|---|
| `integration` | `acronis` |
| `customer_code` | the CoPilot customer |
| `graylog_host`, `graylog_port` | the Event Shipper connector (GELF TCP input) |
| `wazuh_indexer_host`, `wazuh_indexer_username`, `wazuh_indexer_password` | the Wazuh-Indexer connector |
| `base_url` | the customer's Acronis data center, `https://<host>` only |
| `client_id`, `client_secret` | an API client created in the customer's Acronis tenant |
| `time_range` | how far back to read: `-<n>m` or `-<n>h`, at most 24 hours (default `-24h`) |

Answer: `{"success": true, "message": …, "incidents": n, "detections": n, "alerts": n}`; 502 with a
fixed `detail` when something failed; 422 naming the refused fields only (never their values).

## Events

Flat keys, `acronis_` prefixed and in snake_case; lists of plain values joined with `, `; nested
objects as JSON text. Each event has `integration=acronis`, `customer_code`, `acronis_event_type`
(`edr_incident`, `edr_detection` or `alert`), `acronis_host_name`, `acronis_event_time` (when it
happened in Acronis) and a readable `message`, e.g.
`Acronis EDR: new incident #103 [HIGH] MALICIOUS on WS-ACME-01`. No event sets `timestamp` (Graylog
uses the reception time), `syslog_type`, `source` or `id`.
No `acronis_*` value is longer than 16,000 bytes (`MAX_TEXT_BYTES`), well short of the 32,766 bytes
over which OpenSearch refuses a whole document for one keyword; a lone surrogate is written `\udc80`.

An `edr_incident` also carries what its detections say, so the alert CoPilot raises for it does too.
The detection that triggered it (the one with `is_trigger`, else the first naming a process or a
file) gives `acronis_trigger_*`: its threat, description, confidence, verdict, engine, whether it
was blocked, MITRE id and destination; its process (name, path, command line, account, PID, whether
elevated, start time, SHA-256 and MD5, and who signed it and whether that signature is valid); its
parent process (name, path, command line, account, PID, SHA-256 and MD5); and its file (name, path,
SHA-256, SHA-1 and MD5). All of its detections give `acronis_sha256s`, `acronis_md5s`,
`acronis_file_names`, `acronis_process_names` and `acronis_mitre_ids`, each value once and at most
20 of each. A value that is not a digest of its kind is never used.

Acronis sends a path as the folder alone; the trigger's `_path` fields join the name to it.

A legitimate program's hash is not an indicator, so it is in neither list nor `acronis_ioc`; the
trigger's own fields keep it. That is a process whose signature is valid, or one with a named signer
in a folder only an administrator can write (`System32`, `Program Files`…): Acronis names the signer of
Windows's own programs, and of most installed ones, with `is_valid: false`. A signer alone is not
enough, since a signature can be copied onto any file, so a program installed in a user's folder
(`AppData`) stays an indicator unless its signature is valid. A detection's file is always listed.

`acronis_ioc` is the one indicator CoPilot takes as the alert's IoC: the trigger's destination (a
blocked URL's domain, IP or URL) when CoPilot can type it and store it (its IoC column holds 250
characters), else that destination's domain or IP (`malicious.example` for
`malicious.example/path`), else its file's SHA-256, else its process's, else the first listed; an
incident can have none. The
domain and URL rules are CoPilot's own, copied in `services/events.py`. A digest of nothing (of the
empty input, or all zeros) is never used. When the trigger has a destination, the title says so and
names only its domain or IP, since an endpoint chooses the rest of it:
`Acronis EDR: new incident #103 [HIGH] MALICIOUS on WS-ACME-01: URL blocked: malicious.example`
(`: URL:` when Acronis didn't block it, and no name when the destination has none).
The lists are for reading; to search for one hash, use the `edr_detection` events.

The Event Shipper input on Graylog needs its JSON extractor on `message` (not flattened, key
separator `_`, list separator `, `, no key prefix), as for CoPilot's other module containers.

## Security

- The client secret and the indexer password are `SecretStr` and never logged; logs carry counts
  and the customer code.
- Errors are fixed sentences: Acronis' answers are never relayed.
- `base_url` must be an https host without credentials, path, query or fragment; Acronis' TLS
  certificate is verified and redirects are not followed.
- The Wazuh Indexer is reached with `verify_certs=False`, like CoPilot's other modules (Wazuh ships a
  self-signed certificate).

## Development

```bash
python3.11 -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest
docker build -t copilot-acronis-module:dev .
```

The tests use a fake Acronis (`httpx.MockTransport`), a fake indexer and a real local TCP server for
GELF; they need no network. Dependencies are pinned in `requirements.txt`
(`uv pip compile requirements.in -o requirements.txt`), at the CoPilot backend's versions where
the library is shared.

To try it against a CoPilot stack, run the image on the stack's Docker network under the name
`copilot-acronis-module`.
