"""What the customer's Acronis index already holds, so nothing is shipped twice.

Graylog names an index set's indices `<prefix>_<n>`, so `acronis-acme_*` is customer `acme`'s
alone (`acronis-acme*` would also read `acme2`'s). The customer code and the event type are
filtered as well: a detection names its incident, which doesn't make the incident sent.
"""

import asyncio
from typing import Iterable
from typing import Set

from services.events import INTEGRATION

BATCH = 500


class IndexerError(Exception):
    """The index could not be read; shipping blind would send everything again."""


def customer_index(customer_code: str) -> str:
    return f"acronis-{customer_code.lower()}_*"


async def known_values(indexer, customer_code: str, event_type: str, field: str, values: Iterable[str]) -> Set[str]:
    """The `values` of `field` already in the customer's index for events of `event_type`."""
    wanted = sorted({str(v) for v in values})
    found: Set[str] = set()
    for start in range(0, len(wanted), BATCH):
        batch = wanted[start : start + BATCH]
        body = {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"integration": INTEGRATION}},
                        {"term": {"customer_code": customer_code}},
                        {"term": {"acronis_event_type": event_type}},
                        {"terms": {field: batch}},
                    ],
                },
            },
            "aggs": {"found": {"terms": {"field": field, "size": len(batch)}}},
        }
        try:
            answer = await asyncio.to_thread(
                indexer.search,
                index=customer_index(customer_code),
                body=body,
                ignore_unavailable=True,
                allow_no_indices=True,
            )
        except Exception as exc:
            raise IndexerError(f"Could not read the customer's Acronis index ({type(exc).__name__})") from None
        buckets = answer.get("aggregations", {}).get("found", {}).get("buckets", [])
        found.update(str(bucket["key"]) for bucket in buckets)
    return found
