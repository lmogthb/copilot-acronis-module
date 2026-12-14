"""What the customer's index already holds, asked of a fake Wazuh Indexer."""

import asyncio

import pytest
from indexer_fake import FakeIndexer

from services.dedup import IndexerError
from services.dedup import customer_index
from services.dedup import known_values


def doc(customer_code="acme", event_type="edr_incident", **fields):
    return {"integration": "acronis", "customer_code": customer_code, "acronis_event_type": event_type, **fields}


def ask(indexer, values, customer_code="acme", event_type="edr_incident", field="acronis_incident_id"):
    return asyncio.run(known_values(indexer, customer_code, event_type, field, values))


def test_the_customers_index_pattern_matches_its_own_indices_only():
    assert customer_index("ACME") == "acronis-acme_*"


def test_it_finds_the_values_already_in_the_customers_index():
    indexer = FakeIndexer([("acronis-acme_0", doc(acronis_incident_id="i-1")), ("acronis-acme_1", doc(acronis_incident_id="i-2"))])

    assert ask(indexer, ["i-1", "i-2", "i-3"]) == {"i-1", "i-2"}


def test_another_customers_index_or_events_never_count():
    indexer = FakeIndexer(
        [
            ("acronis-acme2_0", doc(acronis_incident_id="i-1")),
            ("acronis-acme_0", doc(customer_code="contoso", acronis_incident_id="i-2")),
        ],
    )

    assert ask(indexer, ["i-1", "i-2"]) == set()


def test_only_events_of_the_kind_asked_count():
    # A detection names its incident too; it doesn't mean the incident itself was sent.
    indexer = FakeIndexer([("acronis-acme_0", doc(event_type="edr_detection", acronis_incident_id="i-1"))])

    assert ask(indexer, ["i-1"]) == set()


def test_many_values_are_asked_in_batches():
    values = [f"k-{n}" for n in range(1201)]
    indexer = FakeIndexer([("acronis-acme_0", doc(acronis_incident_id=v)) for v in values[::2]])

    assert ask(indexer, values) == set(values[::2])
    assert len(indexer.calls) == 3
    assert all(call["ignore_unavailable"] and call["allow_no_indices"] for call in indexer.calls)


def test_nothing_to_ask_asks_nothing():
    indexer = FakeIndexer()

    assert ask(indexer, []) == set()
    assert indexer.calls == []


def test_an_indexer_failure_stops_the_run_instead_of_resending_everything():
    indexer = FakeIndexer(fail=ConnectionError("refused at 192.0.2.20 with password hunter2"))

    with pytest.raises(IndexerError) as error:
        ask(indexer, ["i-1"])

    assert str(error.value) == "Could not read the customer's Acronis index (ConnectionError)"
