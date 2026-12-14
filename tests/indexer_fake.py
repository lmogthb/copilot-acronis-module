"""An in-memory Wazuh Indexer that evaluates the query shapes the module sends.

It understands exactly: `bool.filter` of `term`/`terms`, and `terms` aggregations (with one nested
`terms` aggregation). Anything else raises, so a change to the query is noticed here first.
"""

from fnmatch import fnmatch


class FakeIndexer:
    def __init__(self, docs=None, fail=None):
        # docs: list of (index name, document)
        self.docs = list(docs or [])
        self.fail = fail
        self.calls = []

    def search(self, index, body, **kwargs):
        self.calls.append({"index": index, "body": body, **kwargs})
        if self.fail:
            raise self.fail
        hits = [doc for name, doc in self.docs if _index_matches(index, name) and _matches(body.get("query"), doc)]
        answer = {"hits": {"total": {"value": len(hits)}, "hits": []}}
        if "aggs" in body:
            answer["aggregations"] = {name: _aggregate(spec, hits) for name, spec in body["aggs"].items()}
        return answer


def _index_matches(pattern, name):
    return any(fnmatch(name, part) for part in pattern.split(","))


def _matches(query, doc):
    if query is None:
        return True
    ((kind, spec),) = query.items()
    if kind == "bool":
        unknown = set(spec) - {"filter"}
        if unknown:
            raise AssertionError(f"FakeIndexer does not evaluate bool.{unknown}")
        return all(_matches(clause, doc) for clause in spec["filter"])
    if kind == "term":
        ((field, value),) = spec.items()
        return doc.get(field) == value
    if kind == "terms":
        ((field, values),) = spec.items()
        return doc.get(field) in values
    raise AssertionError(f"FakeIndexer does not evaluate {kind}")


def _aggregate(spec, docs):
    spec = dict(spec)
    terms = spec.pop("terms")
    sub = spec.pop("aggs", {})
    if spec:
        raise AssertionError(f"FakeIndexer does not evaluate {set(spec)}")
    field = terms["field"]
    groups = {}
    for doc in docs:
        if field in doc:
            groups.setdefault(doc[field], []).append(doc)
    buckets = []
    for key, members in list(groups.items())[: terms.get("size", 10)]:
        bucket = {"key": key, "doc_count": len(members)}
        for name, sub_spec in sub.items():
            bucket[name] = _aggregate(sub_spec, members)
        buckets.append(bucket)
    return {"buckets": buckets}
