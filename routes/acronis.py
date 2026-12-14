import time
from contextlib import asynccontextmanager
from functools import partial

import httpx
from fastapi import APIRouter
from fastapi import HTTPException
from loguru import logger

from schema.acronis import Request
from schema.acronis import Response
from services.client import AcronisClient
from services.collect import CollectError
from services.collect import collect
from services.event_shipper import ship
from utils import create_wazuh_indexer_client

VERSION = "0.1.0"
ACRONIS_TIMEOUT = httpx.Timeout(30.0, connect=10.0)

acronis_router = APIRouter()


def now_ns() -> int:
    return time.time_ns()


@asynccontextmanager
async def open_connections(request: Request):
    """The Acronis client, the Wazuh Indexer client and the shipper for one run."""
    http = httpx.AsyncClient(
        timeout=ACRONIS_TIMEOUT,
        follow_redirects=False,
        headers={"User-Agent": f"copilot-acronis-module/{VERSION}"},
    )
    indexer = create_wazuh_indexer_client(
        request.wazuh_indexer_host,
        request.wazuh_indexer_username,
        request.wazuh_indexer_password.get_secret_value(),
    )
    client = AcronisClient(request.base_url, request.client_id, request.client_secret.get_secret_value(), http=http)
    try:
        yield client, indexer, partial(ship, request.graylog_host, request.graylog_port)
    finally:
        await http.aclose()
        indexer.transport.close()


@acronis_router.post("/collect", response_model=Response)
async def collect_acronis(request: Request) -> Response:
    logger.info("Collecting Acronis data for customer {} ({})", request.customer_code, request.time_range)
    async with open_connections(request) as (client, indexer, shipper):
        try:
            result = await collect(request.customer_code, client, indexer, shipper, since_ns=now_ns() - request.window_ns)
        except CollectError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from None
    return Response(
        success=True,
        message=f"Collected Acronis data for customer {request.customer_code}",
        incidents=result.incidents,
        detections=result.detections,
        alerts=result.alerts,
    )
