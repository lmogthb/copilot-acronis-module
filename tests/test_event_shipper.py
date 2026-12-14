"""Shipping to Graylog's Event Shipper input (GELF TCP), against a real local TCP server."""

import asyncio
import json
import socket

import pytest

from services.event_shipper import ShipError
from services.event_shipper import ship


async def _receive(events):
    frames = []
    done = asyncio.Event()

    async def handle(reader, writer):
        data = await reader.read()  # until the sender closes
        frames.extend(f for f in data.split(b"\x00") if f)
        writer.close()
        done.set()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        await ship("127.0.0.1", str(port), events)
        await asyncio.wait_for(done.wait(), 5)
    return [json.loads(f) for f in frames]


def test_each_event_arrives_as_one_gelf_message_whose_text_is_the_events_json():
    events = [{"integration": "acronis", "customer_code": "acme", "message": "one"}, {"integration": "acronis", "message": "two"}]

    frames = asyncio.run(_receive(events))

    assert [json.loads(f["short_message"]) for f in frames] == events
    assert all("timestamp" not in f for f in frames)


def _closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return str(s.getsockname()[1])


def test_graylog_not_listening_is_an_error_not_a_success():
    with pytest.raises(ShipError) as error:
        asyncio.run(ship("127.0.0.1", _closed_port(), [{"integration": "acronis"}]))

    assert str(error.value) == "Could not send the events to the Event Shipper input on Graylog"


def test_nothing_to_send_opens_no_connection():
    asyncio.run(ship("127.0.0.1", _closed_port(), []))
