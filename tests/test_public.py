"""Public acceptance tests for Kafka SASL admission."""

from __future__ import annotations

import hashlib

import pytest

from kafkasasl import (
    STAGES,
    check_acl,
    commit_offset,
    compile_cluster,
    fetch_records,
    produce_record,
    profile,
    run_client,
    sasl_step,
)

APP = "app_writer"
NONCE = "0123456789abcdef"


def proof(mechanism="scram-sha-256", nonce=NONCE):
    return "scr_" + hashlib.sha256((mechanism + "|" + nonce).encode("ascii")).hexdigest()[:32]


def doc(**over):
    raw = {
        "cluster": "kafka.example",
        "mechanisms": ["scram-sha-256", "scram-sha-512"],
        "acl": [
            {"principal": APP, "resource": "orders", "pattern": "literal", "allow": ["read", "write"], "deny": []},
            {"principal": APP, "resource": "logs.", "pattern": "prefixed", "allow": ["read"], "deny": ["write"]},
        ],
        "max_partitions": 4,
        "max_batch": 10,
        "isolation": "read_committed",
    }
    raw.update(over)
    return raw


def req(**over):
    raw = {
        "mechanism": "scram-sha-256",
        "nonce": NONCE,
        "proof": proof(),
        "principal": APP,
        "topic": "orders",
        "op": "read",
        "partition": 0,
        "batch": 3,
        "produced": 5,
        "fetch_from": 5,
        "committed": 3,
        "commit": 6,
        "uncommitted": 1,
    }
    raw.update(over)
    return raw


def configured(**over):
    return compile_cluster(doc(**over))


def authed(**over):
    return sasl_step(configured(), req(**over))


def allowed(**over):
    return check_acl(authed(), req(**over))


def produced(**over):
    return produce_record(allowed(), req(**over))


def fetched(**over):
    return fetch_records(produced(), req(**over))


def test_cluster_table_and_acl_bounds():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["partitions"] == [1, 8] and front["batch"] == [1, 100]
    assert compile_cluster(doc())["state"] == "configured"

    many = [dict(doc()["acl"][0], resource="topic%d" % i) for i in range(5)]
    with pytest.raises(ValueError):
        compile_cluster(doc(acl=many))
    with pytest.raises(ValueError):
        compile_cluster(doc(acl=[doc()["acl"][0], doc()["acl"][0]]))


def test_proof_must_match_the_nonce():
    state = sasl_step(configured(), req(proof="scr_" + "A" * 32))
    assert state["state"] == "skipped" and state["reason"] == "proof"
    assert state["stages"] == list(STAGES[:2])

    wrong = sasl_step(configured(), req(proof=proof(nonce="ffffffffffffffff")))
    assert wrong["state"] == "skipped" and wrong["reason"] == "proof"
    assert authed()["state"] == "authed"


def test_deny_rules_win_over_allow_rules():
    state = check_acl(authed(), req(topic="logs.api", op="write"))
    assert state["state"] == "skipped" and state["reason"] == "deny"

    read = check_acl(authed(), req(topic="logs.api", op="read"))
    assert read["state"] == "allowed" and read["resource"] == "logs."


def test_literal_resources_do_not_match_by_prefix():
    state = check_acl(authed(), req(topic="orders2", op="read"))
    assert state["state"] == "skipped" and state["reason"] == "denied"
    assert check_acl(authed(), req(topic="orders", op="read"))["state"] == "allowed"


def test_partition_and_offset_boundaries():
    with pytest.raises(ValueError):
        produce_record(allowed(), req(partition=4))

    state = produce_record(allowed(), req(partition=3, produced=5, batch=3))
    assert state["state"] == "produced"
    assert state["base"] == 5 and state["end"] == 8

    result = commit_offset(fetched(), req(commit=6))
    assert result["state"] == "committed" and result["stages"] == list(STAGES)
    assert result["visible"] == 2 and result["handle"].startswith("kafka_")
    whole = run_client(doc(), req(), 900)
    assert whole["state"] == "committed" and whole["stamp"] == 900