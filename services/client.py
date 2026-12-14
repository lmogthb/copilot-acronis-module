"""Acronis Cyber Protect Cloud's API, read with one customer's API client.

Errors are fixed sentences naming the status and the path, never what Acronis answered: an answer
can quote the request, and the request carries the credentials.
"""

import asyncio
import re
import time
from datetime import datetime
from datetime import timezone
from typing import Any
from typing import Awaitable
from typing import Callable
from typing import Dict
from typing import List
from typing import Optional

import httpx

TOKEN_PATH = "/api/2/idp/token"
INCIDENTS_PATH = "/api/mdr/v1/incidents"
ALERTS_PATH = "/api/alert_manager/v1/alerts"

ATTEMPTS = 4
MAX_WAIT_SECONDS = 20
TOKEN_MARGIN_SECONDS = 60
MAX_PAGES = 50
INCIDENT_PAGE_SIZE = 100
ALERT_PAGE_SIZE = 500
ALERT_SEVERITIES = "or(warning,error,critical)"

_INCIDENT_ID = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_ISO = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$")


class AcronisError(Exception):
    """A failure talking to Acronis, worded for the operator."""


class AcronisClient:
    def __init__(
        self,
        base_url: str,
        client_id: str,
        client_secret: str,
        http: httpx.AsyncClient,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ):
        self._base = base_url.rstrip("/")
        self._credentials = (client_id, client_secret)
        self._http = http
        self._clock = clock
        self._sleep = sleep
        self._token: Optional[str] = None
        self._token_expires = 0.0

    def __repr__(self) -> str:
        return f"AcronisClient({self._base!r})"

    async def _request(self, method: str, path: str, **kwargs) -> httpx.Response:
        try:
            return await self._http.request(method, f"{self._base}{path}", **kwargs)
        except httpx.HTTPError as exc:
            raise AcronisError(f"Could not reach Acronis ({type(exc).__name__})") from None

    async def _authenticate(self) -> None:
        response = await self._request(
            "POST",
            TOKEN_PATH,
            auth=self._credentials,
            data={"grant_type": "client_credentials"},
        )
        if response.status_code != 200:
            raise AcronisError(f"Acronis refused the API client credentials (HTTP {response.status_code})")
        body = _json(response, TOKEN_PATH)
        token = body.get("access_token") if isinstance(body, dict) else None
        if not token:
            raise AcronisError(f"Acronis answered without a token on {TOKEN_PATH}")
        self._token = token
        if body.get("expires_on"):
            self._token_expires = float(body["expires_on"])
        else:
            self._token_expires = self._clock() + float(body.get("expires_in", 3600))

    async def get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Any:
        status = None
        renewed = False
        for attempt in range(ATTEMPTS):
            if not self._token or self._clock() > self._token_expires - TOKEN_MARGIN_SECONDS:
                await self._authenticate()
            response = await self._request("GET", path, params=params, headers={"Authorization": f"Bearer {self._token}"})
            status = response.status_code
            if status == 401 and not renewed:
                self._token = None
                renewed = True
                continue
            if status == 429 or status >= 500:
                if attempt < ATTEMPTS - 1:
                    await self._sleep(_wait(response, attempt))
                continue
            if status >= 400:
                break
            return _json(response, path)
        raise AcronisError(f"Acronis answered HTTP {status} on {path}")


def _wait(response: httpx.Response, attempt: int) -> int:
    retry_after = response.headers.get("Retry-After", "")
    seconds = int(retry_after) if retry_after.isdigit() else 2 ** (attempt + 1)
    return min(seconds, MAX_WAIT_SECONDS)


def _json(response: httpx.Response, path: str) -> Any:
    if not response.content:
        return {}
    try:
        return response.json()
    except ValueError:
        raise AcronisError(f"Acronis answered something that is not JSON on {path}") from None


def iso_to_ns(value: Any) -> Optional[int]:
    """An ISO 8601 time with up to nine decimals, as nanoseconds since the epoch."""
    if not isinstance(value, str):
        return None
    match = _ISO.match(value.strip())
    if not match:
        return None
    base = datetime.strptime(f"{match.group(1)}T{match.group(2)}", "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    fraction = (match.group(3) or "0")[:9].ljust(9, "0")
    offset = 0
    zone = match.group(4)
    if zone and zone != "Z":
        sign = 1 if zone[0] == "+" else -1
        digits = zone[1:].replace(":", "")
        offset = sign * (int(digits[:2]) * 3600 + int(digits[2:4]) * 60)
    return (int(base.timestamp()) - offset) * 1_000_000_000 + int(fraction)


def ns_to_iso_ms(ns: int) -> str:
    moment = datetime.fromtimestamp(ns // 1_000_000_000, tz=timezone.utc)
    return f"{moment:%Y-%m-%dT%H:%M:%S}.{(ns % 1_000_000_000) // 1_000_000:03d}Z"


def _items(page: Any) -> List[Dict[str, Any]]:
    items = page.get("items") if isinstance(page, dict) else None
    return [item for item in items or [] if isinstance(item, dict)]


async def incidents_since(client: AcronisClient, since_ns: int, max_pages: int = MAX_PAGES) -> List[Dict[str, Any]]:
    """Every EDR incident updated since `since_ns`, following the cursor."""
    params = {"updated_at": f"ge({ns_to_iso_ms(since_ns)})", "limit": INCIDENT_PAGE_SIZE}
    items: List[Dict[str, Any]] = []
    page = await client.get(INCIDENTS_PATH, params)
    for _ in range(max_pages):
        items.extend(_items(page))
        cursor = page.get("cursor") if isinstance(page, dict) else None
        if not cursor:
            return items
        page = await client.get(INCIDENTS_PATH, dict(params, cursor=cursor))
    raise AcronisError(f"More than {max_pages} pages on {INCIDENTS_PATH}: shorten the collection interval")


async def incident_detail(client: AcronisClient, incident_id: str) -> Dict[str, Any]:
    """One incident with its detections and activities."""
    if not isinstance(incident_id, str) or not _INCIDENT_ID.match(incident_id):
        raise AcronisError("Acronis listed an incident whose id is not a plain identifier")
    detail = await client.get(f"{INCIDENTS_PATH}/{incident_id}", {"with_detections": "true", "with_activities": "true"})
    return detail if isinstance(detail, dict) else {}


async def alerts_since(
    client: AcronisClient,
    since_ns: int,
    page_size: int = ALERT_PAGE_SIZE,
    max_pages: int = MAX_PAGES,
) -> List[Dict[str, Any]]:
    """Every warning, error or critical alert updated since `since_ns`.

    The alert manager has no cursor: each page starts at the newest update of the one before, so an
    alert at that exact time comes twice and is kept once.
    """
    items: List[Dict[str, Any]] = []
    seen = set()
    cursor = since_ns
    for _ in range(max_pages):
        params = {"updated_at": f"ge({cursor})", "order": "updated_at", "limit": page_size, "severity": ALERT_SEVERITIES}
        batch = _items(await client.get(ALERTS_PATH, params))
        new = [a for a in batch if (a.get("id"), a.get("updatedAt")) not in seen]
        seen.update((a.get("id"), a.get("updatedAt")) for a in new)
        items.extend(new)
        if len(batch) < page_size or not new:
            return items
        latest = max(iso_to_ns(a.get("updatedAt")) or 0 for a in batch)
        if latest <= cursor:
            raise AcronisError(f"More than {page_size} alerts share one update time on {ALERTS_PATH}")
        cursor = latest
    raise AcronisError(f"More than {max_pages} pages on {ALERTS_PATH}: shorten the collection interval")
