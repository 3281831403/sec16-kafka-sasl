"""Kafka SASL/SCRAM admission with resource ACLs and offsets.

Six ordered stages: config, sasl, acl, produce, fetch, commit. A deny rule
always wins over an allow rule, the first produced offset is the number of
records already on the partition, and committed offsets never move backwards.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid kafka request"
STAGES = ("config", "sasl", "acl", "produce", "fetch", "commit")
SCRAM = ("scram-sha-256", "scram-sha-512")
OPS = ("read", "write", "describe")
PATTERNS = ("literal", "prefixed")
ISOLATION = ("read_committed", "read_uncommitted")
CLUSTER = re.compile(r"^[a-z0-9][a-z0-9.-]*[a-z0-9]$")
APP = re.compile(r"^app_[a-z0-9]{3,16}$")
RESOURCE = re.compile(r"^[a-z][a-z0-9._-]{1,31}$")
NONCE = re.compile(r"^[0-9a-f]{16,64}$")
PROOF = re.compile(r"^scr_[0-9a-f]{32}$")
MAX_RULES = 4
MAX_OPS = 3
MAX_PARTITIONS = 8
MAX_BATCH = 100
MAX_OFFSET = 10 ** 9
KEYS = (
    "mechanism",
    "nonce",
    "proof",
    "principal",
    "topic",
    "op",
    "partition",
    "batch",
    "produced",
    "fetch_from",
    "committed",
    "commit",
    "uncommitted",
)


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _resource_match(entry, topic):
    if entry["pattern"] == "literal":
        return topic == entry["resource"]
    return topic.startswith(entry["resource"])


def profile():
    """Report the stage order, SCRAM table and numeric bounds."""
    return {
        "stages": list(STAGES),
        "mechanisms": list(SCRAM),
        "operations": list(OPS),
        "partitions": [1, MAX_PARTITIONS],
        "batch": [1, MAX_BATCH],
    }


def compile_cluster(document):
    """Validate one cluster document and freeze its ACL and limits."""
    raw = _exact(document, ("cluster", "mechanisms", "acl", "max_partitions", "max_batch", "isolation"))
    cluster = _text(raw["cluster"], 128)
    if CLUSTER.match(cluster) is None or cluster != cluster.lower():
        _fail()
    mechanisms = []
    for item in _items(raw["mechanisms"], 1, len(SCRAM)):
        if item not in SCRAM or item in mechanisms:
            _fail()
        mechanisms.append(item)
    rules = []
    seen = []
    for item in _items(raw["acl"], 1, MAX_RULES):
        entry = _exact(item, ("principal", "resource", "pattern", "allow", "deny"))
        principal = _text(entry["principal"], 32)
        if APP.match(principal) is None:
            _fail()
        resource = _text(entry["resource"], 32)
        if RESOURCE.match(resource) is None:
            _fail()
        if entry["pattern"] not in PATTERNS:
            _fail()
        batches = []
        for key in ("allow", "deny"):
            ops = []
            for op in _items(entry[key], 0, MAX_OPS):
                if op not in OPS or op in ops:
                    _fail()
                ops.append(op)
            batches.append(ops)
        if not batches[0] and not batches[1]:
            _fail()
        frozen = (principal, resource, entry["pattern"], tuple(batches[0]), tuple(batches[1]))
        if any(frozen == previous for previous in seen):
            _fail()
        seen.append(frozen)
        rules.append(
            {
                "principal": principal,
                "resource": resource,
                "pattern": entry["pattern"],
                "allow": batches[0],
                "deny": batches[1],
            }
        )
    partitions = _int(raw["max_partitions"], 1, MAX_PARTITIONS)
    batch = _int(raw["max_batch"], 1, MAX_BATCH)
    if raw["isolation"] not in ISOLATION:
        _fail()
    return {
        "state": "configured",
        "stage": "config",
        "stages": list(STAGES[:1]),
        "cluster": cluster,
        "mechanisms": mechanisms,
        "acl": rules,
        "max_partitions": partitions,
        "max_batch": batch,
        "isolation": raw["isolation"],
    }


def sasl_step(configured, request):
    """Check the SCRAM mechanism and the client proof."""
    if configured.get("state") != "configured":
        return configured
    body = _exact(request, KEYS)
    mechanism = _text(body["mechanism"], 16)
    if mechanism not in configured["mechanisms"]:
        return _skip("sasl", "mechanism")
    nonce = _text(body["nonce"], 64)
    if NONCE.match(nonce) is None:
        _fail()
    proof = _text(body["proof"], 64)
    expected = hashlib.sha256((mechanism + "|" + nonce).encode("ascii")).hexdigest()[:32]
    if PROOF.match(proof) is None or proof != "scr_" + expected:
        return _skip("sasl", "proof")
    principal = _text(body["principal"], 32)
    if APP.match(principal) is None:
        _fail()
    state = dict(configured)
    state.update(
        {
            "state": "authed",
            "stage": "sasl",
            "stages": list(STAGES[:2]),
            "mechanism": mechanism,
            "principal": principal,
        }
    )
    return state


def check_acl(authed, request):
    """Match the topic resource and let deny rules win."""
    if authed.get("state") != "authed":
        return authed
    body = _exact(request, KEYS)
    topic = _text(body["topic"], 96)
    op = body["op"]
    if op not in OPS:
        _fail()
    matched = []
    for entry in authed["acl"]:
        if entry["principal"] != authed["principal"]:
            continue
        if _resource_match(entry, topic):
            matched.append(entry)
    for entry in matched:
        if op in entry["deny"]:
            return _skip("acl", "deny")
    for entry in matched:
        if op in entry["allow"]:
            state = dict(authed)
            state.update(
                {
                    "state": "allowed",
                    "stage": "acl",
                    "stages": list(STAGES[:3]),
                    "topic": topic,
                    "op": op,
                    "resource": entry["resource"],
                }
            )
            return state
    return _skip("acl", "denied")


def produce_record(allowed, request):
    """Compute the base and end offsets for one produced batch."""
    if allowed.get("state") != "allowed":
        return allowed
    body = _exact(request, KEYS)
    partition = _int(body["partition"], 0, allowed["max_partitions"] - 1)
    batch = _int(body["batch"], 1, allowed["max_batch"])
    produced = _int(body["produced"], 0, MAX_OFFSET)
    base = produced
    state = dict(allowed)
    state.update(
        {
            "state": "produced",
            "stage": "produce",
            "stages": list(STAGES[:4]),
            "partition": partition,
            "batch": batch,
            "base": base,
            "end": base + batch,
        }
    )
    return state


def fetch_records(produced, request):
    """Cut a fetch window honouring the isolation level."""
    if produced.get("state") != "produced":
        return produced
    body = _exact(request, KEYS)
    start = _int(body["fetch_from"], 0, MAX_OFFSET)
    if start < produced["base"] or start >= produced["end"]:
        return _skip("fetch", "range")
    uncommitted = _int(body["uncommitted"], 0, produced["batch"])
    visible = produced["batch"]
    if produced["isolation"] == "read_committed":
        visible = produced["batch"] - uncommitted
    state = dict(produced)
    state.update(
        {
            "state": "fetched",
            "stage": "fetch",
            "stages": list(STAGES[:5]),
            "fetch_from": start,
            "visible": visible,
            "uncommitted": uncommitted,
        }
    )
    return state


def commit_offset(fetched, request):
    """Check the commit target against the fetched window and the floor."""
    if fetched.get("state") != "fetched":
        return fetched
    body = _exact(request, KEYS)
    floor = _int(body["committed"], 0, MAX_OFFSET)
    target = _int(body["commit"], 0, MAX_OFFSET)
    if target < floor or target > fetched["end"]:
        return _skip("commit", "range")
    material = "|".join(
        [
            fetched["cluster"],
            fetched["principal"],
            fetched["topic"],
            str(fetched["partition"]),
            str(fetched["base"]),
        ]
    )
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:20]
    return {
        "state": "committed",
        "stage": "commit",
        "stages": list(STAGES),
        "allowed": True,
        "handle": "kafka_" + digest,
        "digest": digest,
        "cluster": fetched["cluster"],
        "principal": fetched["principal"],
        "topic": fetched["topic"],
        "partition": fetched["partition"],
        "base": fetched["base"],
        "end": fetched["end"],
        "committed": target,
        "visible": fetched["visible"],
        "stamp": 0,
    }


def run_client(document, request, now):
    """Drive config, sasl, acl, produce, fetch and commit."""
    try:
        configured = compile_cluster(document)
    except (ValueError, TypeError, KeyError):
        return _rejected("config", "malformed_cluster")
    try:
        authed = sasl_step(configured, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("sasl", "malformed_sasl")
    if authed["state"] != "authed":
        return authed
    try:
        allowed = check_acl(authed, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("acl", "malformed_acl")
    if allowed["state"] != "allowed":
        return allowed
    try:
        produced = produce_record(allowed, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("produce", "malformed_produce")
    if produced["state"] != "produced":
        return produced
    try:
        fetched = fetch_records(produced, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("fetch", "malformed_fetch")
    if fetched["state"] != "fetched":
        return fetched
    try:
        result = commit_offset(fetched, request)
    except (ValueError, TypeError):
        return _rejected("commit", "malformed_commit")
    result["stamp"] = _int(now, 0, MAX_OFFSET) if result["state"] == "committed" else 0
    return result