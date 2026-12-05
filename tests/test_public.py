"""Public checks for the CoAP OSCORE message path."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from oscoreguard import (
    STAGES,
    associated_data,
    build_nonce,
    classify,
    make_tag,
    open_record,
    parse_message,
    profile,
    replay_check,
    seal,
)

KEY = "aa" * 32
SALT = "0f0e"
SENDER = "c1"
SEQ = 258
PAYLOAD = "dead"


def message(seq=SEQ, code=2, payload=PAYLOAD, extra=(), protected=True, tag=None):
    options = []
    if protected:
        options.append({"number": 6, "value": "%04x" % seq})
        options.append({"number": 9, "value": "00"})
    options.extend(extra)
    options.sort(key=lambda item: item["number"])
    document = {"code": code, "options": options, "payload": payload}
    if tag is not None:
        document["tag"] = tag
    return document


def fresh():
    return {"state": "ready", "sender": SENDER, "salt": SALT, "seen": {}}


def expected_tag(document, sequence=SEQ, key=KEY, sender=SENDER):
    parsed = parse_message(document)
    aad = associated_data(parsed["code"], parsed["numbers"], len(parsed["payload"]) // 2)
    nonce = build_nonce(sender, sequence, SALT)
    return make_tag(key, nonce, aad, parsed["payload"])


def test_option_order_and_payload_limits():
    front = profile()
    assert front["oscore_option"] == 9 and front["partial_iv_option"] == 6
    assert front["window"] == 64 and front["stages"] == list(STAGES)

    parsed = parse_message(message(extra=({"number": 1, "value": "aa"},)))
    assert parsed["state"] == "parsed" and parsed["stages"] == ["parse"]
    assert parsed["code"] == 2 and parsed["numbers"] == [1, 6, 9]
    assert parsed["payload"] == PAYLOAD

    descending = {"code": 2, "options": [{"number": 9, "value": "00"}, {"number": 6, "value": "0102"}], "payload": "dead"}
    twice = {"code": 2, "options": [{"number": 6, "value": "0102"}, {"number": 6, "value": "0103"}], "payload": "dead"}
    with pytest.raises(ValueError):
        parse_message(descending)
    with pytest.raises(ValueError):
        parse_message(twice)
    with pytest.raises(ValueError):
        parse_message(message(payload="aa" * 513))
    with pytest.raises(ValueError):
        parse_message({"code": 0, "options": [], "payload": "aa"})
    with pytest.raises(ValueError):
        parse_message({"code": 2, "options": [], "payload": "a"})
    with pytest.raises(ValueError):
        parse_message({"code": 2, "options": [], "payload": "aa", "more": 1})


def test_classification_of_plain_and_protected_messages():
    plain = parse_message(message(protected=False, extra=({"number": 1, "value": "aa"},)))
    classified = classify(plain)
    assert classified["protected"] is False and classified["sequence"] == 0
    assert classified["stages"] == list(STAGES[:2])

    protected = classify(parse_message(message()))
    assert protected["protected"] is True and protected["sequence"] == SEQ

    for broken in (
        message(extra=({"number": 11, "value": "aa"},)),
        message(protected=False, extra=({"number": 11, "value": "aa"}, {"number": 12, "value": "bb"})),
        message(seq=SEQ, payload=""),
        {"code": 2, "options": [{"number": 9, "value": "00"}], "payload": "dead"},
    ):
        with pytest.raises(ValueError):
            classify(parse_message(broken))
    with pytest.raises(ValueError):
        classify({"state": "other"})


def test_associated_data_and_nonce_shape():
    one = associated_data(2, [1, 6, 9], 2)
    assert one == bytes([2, 1, 6, 9, 0, 2])
    assert associated_data(2, [9, 6, 1], 2) == one
    assert associated_data(2, [1, 11], 2) == bytes([2, 1, 0, 2])
    assert associated_data(5, [], 0) == bytes([5, 0, 0])
    with pytest.raises(ValueError):
        associated_data(0, [], 1)
    with pytest.raises(ValueError):
        associated_data(2, [], 1024)

    nonce = build_nonce(SENDER, SEQ, SALT)
    seed = bytes.fromhex(SENDER) + SEQ.to_bytes(2, "little") + bytes.fromhex(SALT)
    assert nonce == hashlib.sha256(seed).hexdigest()[:16]
    assert len(nonce) == 16
    assert build_nonce("c2", SEQ, SALT) != nonce
    assert build_nonce(SENDER, SEQ + 1, SALT) != nonce
    assert build_nonce(SENDER, 0x0102, SALT) == nonce
    assert build_nonce(SENDER, 0x0201, SALT) != nonce
    with pytest.raises(ValueError):
        build_nonce("c", SEQ, SALT)
    with pytest.raises(ValueError):
        build_nonce(SENDER, 0x10000, SALT)


def test_tag_and_open_path():
    document = message()
    tag = expected_tag(document)
    assert len(tag) == 16
    nonce = build_nonce(SENDER, SEQ, SALT)
    aad = associated_data(2, [6, 9], 2)
    assert make_tag(KEY, nonce, aad, PAYLOAD) == tag
    assert make_tag(KEY, nonce, aad, "beef") != tag
    assert make_tag(KEY, nonce, bytes([3, 0, 2]), PAYLOAD) != tag
    assert make_tag("bb" * 32, nonce, aad, PAYLOAD) != tag

    opened = open_record(fresh(), message(tag=tag), KEY)
    assert opened["state"] == "opened" and opened["stages"] == list(STAGES)
    assert opened["payload"] == PAYLOAD and opened["sequence"] == SEQ
    assert opened["window"] == str(SEQ)

    broken = open_record(fresh(), message(tag="0" * 16), KEY)
    assert broken["state"] == "rejected" and broken["stage"] == "protect"
    assert broken["reason"] == "bad_tag" and broken["stages"] == list(STAGES[:2])
    tail = tag[:-2] + ("00" if tag[-2:] != "00" else "11")
    assert open_record(fresh(), message(tag=tail), KEY)["reason"] == "bad_tag"
    assert open_record(fresh(), message(tag=tag.upper()), KEY)["reason"] == "malformed_record"


def test_seal_report_window_and_staleness():
    sealed = seal(fresh(), message(), KEY)
    assert sealed["state"] == "sealed" and sealed["stages"] == list(STAGES)
    assert sealed["record"] == PAYLOAD + ":" + expected_tag(message())
    assert sealed["window"] == str(SEQ)

    state = sealed["out"]
    second = seal(state, message(seq=257), KEY)
    assert second["window"] == "%d,%d" % (SEQ, 257)
    assert seal(second["out"], message(seq=257), KEY)["reason"] == "replay"
    state = second["out"]
    assert seal(state, message(seq=SEQ + 1), KEY)["window"] == "%d,%d,%d" % (SEQ + 1, SEQ, SEQ - 1)
    stale = seal(state, message(seq=SEQ - 64), KEY)
    assert stale["state"] == "rejected" and stale["reason"] == "stale"
    assert stale["stages"] == list(STAGES[:3]) and stale["record"] == ""
    assert stale["out"]["seen"] == state["seen"]
    assert seal(state, message(seq=SEQ - 63), KEY)["state"] == "sealed"

    assert replay_check(fresh(), SENDER, 5)["window"] == "5"
    with pytest.raises(ValueError):
        replay_check(fresh(), SENDER, 0x10000)

    report = seal(fresh(), message(), KEY)
    assert report["state"] == "sealed" and report["record"] == sealed["record"]
    assert report["stages"] == list(STAGES)
    assert seal(fresh(), message(), KEY) == report