"""CoAP OSCORE: option order, class rules, nonce, associated data, replay.

A message is a code, a list of options and a hex payload.  Options are numbered
and arrive in ascending order without repeats, and there are never more than
eight of them.  Number nine marks a protected message, number six carries the
partial IV whose hex value is the sequence number of that message, and options
eleven and fifteen belong inside the ciphertext, so seeing either of them
readable means the message is mislabelled.  The associated data is the code
byte, then every readable option number in ascending order, then the payload
length as two big endian bytes; the nonce is the SHA-256 of the sender
identifier, the sequence number in little endian and the salt, cut to sixteen
hex characters.  A tag authenticates the associated data, the nonce and the
payload, and a record is the payload, a colon and the tag.  Each sender owns a
window that keeps the last sixty four accepted numbers from high to low, so a
number already there is a replay and a number more than sixty three below the
highest is stale.  The walk is parse, classify, protect, replay and report, and
a refusal carries no record, no tag, no payload and no window.
"""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid oscore message"
STAGES = ("parse", "classify", "protect", "replay", "report")
OSCORE_OPTION = 9
PARTIAL_IV_OPTION = 6
CODE_MAX = 255
MAX_OPTIONS = 8
MAX_PAYLOAD = 512
MAX_OPTION_VALUE = 16
NONCE_HEX = 16
TAG_HEX = 16
WINDOW = 64
MAX_SENDERS = 8
MAX_SEQUENCE = 0xFFFF
HEX_CHARS = "0123456789abcdef"
PLAIN_OPTIONS = (1, 3, 4, 6, 9)
SECRET_OPTIONS = (11, 15)


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, low, high):
    if not isinstance(value, str) or not low <= len(value) <= high:
        raise ValueError(ERROR)
    if len(value) % 2 or any(char not in HEX_CHARS for char in value):
        raise ValueError(ERROR)
    return value


def profile():
    """Report the option numbers, the classes and the stage list."""
    return {
        "oscore_option": OSCORE_OPTION,
        "partial_iv_option": PARTIAL_IV_OPTION,
        "plain_options": list(PLAIN_OPTIONS),
        "secret_options": list(SECRET_OPTIONS),
        "nonce_hex": NONCE_HEX,
        "tag_hex": TAG_HEX,
        "window": WINDOW,
        "max_options": MAX_OPTIONS,
        "stages": list(STAGES),
    }


def parse_message(document):
    """Check the code, the option order and the payload envelope."""
    if not isinstance(document, dict) or not {"code", "options", "payload"} <= set(document):
        raise ValueError(ERROR)
    if not set(document) <= {"code", "options", "payload", "tag"}:
        raise ValueError(ERROR)
    code = _int(document["code"], 1, CODE_MAX)
    options = document["options"]
    if not isinstance(options, list) or len(options) > MAX_OPTIONS:
        raise ValueError(ERROR)
    clean = []
    numbers = []
    for entry in options:
        if not isinstance(entry, dict) or set(entry) != {"number", "value"}:
            raise ValueError(ERROR)
        number = _int(entry["number"], 1, 255)
        value = _hex(entry["value"], 2, 2 * MAX_OPTION_VALUE)
        if numbers and number <= numbers[-1]:
            raise ValueError(ERROR)
        clean.append({"number": number, "value": value})
        numbers.append(number)
    payload = document["payload"]
    if not isinstance(payload, str):
        raise ValueError(ERROR)
    payload = _hex(payload, 0, 2 * MAX_PAYLOAD) if payload else ""
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "code": code,
        "options": clean,
        "numbers": numbers,
        "payload": payload,
    }


def classify(state):
    """Label the message plain or protected and read the partial IV."""
    if not isinstance(state, dict) or state.get("state") != "parsed":
        raise ValueError(ERROR)
    numbers = state["numbers"]
    protected = OSCORE_OPTION in numbers
    secret = [number for number in numbers if number in SECRET_OPTIONS]
    if secret:
        raise ValueError(ERROR)
    if not state["payload"]:
        raise ValueError(ERROR)
    sequence = 0
    if protected:
        if numbers.count(PARTIAL_IV_OPTION) != 1:
            raise ValueError(ERROR)
        value = state["options"][numbers.index(PARTIAL_IV_OPTION)]["value"]
        if len(value) > 8:
            raise ValueError(ERROR)
        sequence = int(value, 16)
        if sequence > MAX_SEQUENCE:
            raise ValueError(ERROR)
    out = dict(state)
    out.update(
        state="classified",
        stage="classify",
        stages=list(STAGES[:2]),
        protected=protected,
        secret=secret,
        sequence=sequence,
    )
    return out


def associated_data(code, numbers, length):
    """Join the code byte, the readable option numbers and the size."""
    code = _int(code, 1, CODE_MAX)
    length = _int(length, 0, MAX_PAYLOAD)
    if not isinstance(numbers, (list, tuple)):
        raise ValueError(ERROR)
    for number in numbers:
        _int(number, 1, 255)
    ordered = sorted({number for number in numbers if number in PLAIN_OPTIONS})
    parts = [bytes([code])]
    for number in ordered:
        parts.append(bytes([number]))
    parts.append(length.to_bytes(2, "big"))
    return b"".join(parts)


def build_nonce(sender, sequence, salt):
    """Mix the sender, the little endian sequence and the salt."""
    if not isinstance(sender, str) or not 2 <= len(sender) <= 16:
        raise ValueError(ERROR)
    sender = _hex(sender, 2, 16)
    sequence = _int(sequence, 0, MAX_SEQUENCE)
    salt = _hex(salt, 2, 32)
    head = bytes.fromhex(sender)
    seed = head + sequence.to_bytes(2, "little") + bytes.fromhex(salt)
    return hashlib.sha256(seed).hexdigest()[:NONCE_HEX]


def make_tag(key, nonce, aad, payload):
    """Authenticate the associated data, the nonce and the payload."""
    key = _hex(key, 64, 64)
    nonce = _hex(nonce, NONCE_HEX, NONCE_HEX)
    if not isinstance(aad, (bytes, bytearray)):
        raise ValueError(ERROR)
    payload = _hex(payload, 0, 2 * MAX_PAYLOAD) if payload else ""
    body = aad + bytes.fromhex(nonce) + bytes.fromhex(payload)
    digest = hmac.new(bytes.fromhex(key), body, hashlib.sha256).hexdigest()
    return digest[:TAG_HEX]


def _window_text(numbers):
    return ",".join("%d" % number for number in numbers)


def replay_check(state, sender, sequence):
    """Admit one sequence number against the window kept for its sender."""
    if not isinstance(state, dict) or not isinstance(state.get("seen"), dict):
        return {"state": "rejected", "reason": "malformed_state", "out": {}, "window": ""}
    sender = _hex(sender, 2, 16)
    sequence = _int(sequence, 0, MAX_SEQUENCE)
    seen = {name: list(numbers) for name, numbers in state["seen"].items()}
    numbers = seen.get(sender, [])
    if sequence in numbers:
        return {"state": "rejected", "reason": "replay", "out": {}, "window": ""}
    if numbers and sequence <= numbers[0] - WINDOW:
        return {"state": "rejected", "reason": "stale", "out": {}, "window": ""}
    if len(seen) >= MAX_SENDERS and sender not in seen:
        return {"state": "rejected", "reason": "sender_limit", "out": {}, "window": ""}
    kept = sorted(set(numbers + [sequence]), reverse=True)[:WINDOW]
    seen[sender] = kept
    out = dict(state)
    out["seen"] = seen
    return {"state": "ok", "reason": "", "out": out, "window": _window_text(kept)}


def _refuse(stage, reason, state):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage)]),
        "record": "",
        "tag": "",
        "payload": "",
        "window": "",
        "out": dict(state) if isinstance(state, dict) else state,
    }


def seal(state, document, key):
    """Parse, classify, build the tag over the associated data, then admit."""
    if not isinstance(state, dict) or state.get("state") != "ready":
        return _refuse("parse", "malformed_state", state)
    try:
        parsed = parse_message(document)
    except ValueError:
        return _refuse("parse", "malformed_message", state)
    try:
        classified = classify(parsed)
    except ValueError:
        return _refuse("classify", "class_refused", state)
    if not classified["protected"]:
        return _refuse("classify", "not_protected", state)
    try:
        aad = associated_data(classified["code"], classified["numbers"], len(classified["payload"]) // 2)
        nonce = build_nonce(state["sender"], classified["sequence"], state["salt"])
        tag = make_tag(key, nonce, aad, classified["payload"])
    except (KeyError, ValueError):
        return _refuse("protect", "malformed_key", state)
    verdict = replay_check(state, state["sender"], classified["sequence"])
    if verdict["state"] != "ok":
        return _refuse("replay", verdict["reason"], state)
    return {
        "state": "sealed",
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "record": classified["payload"] + ":" + tag,
        "tag": tag,
        "payload": classified["payload"],
        "sequence": classified["sequence"],
        "window": verdict["window"],
        "out": verdict["out"],
    }


def open_record(state, document, key):
    """Check the tag, then admit the sequence, then hand back the payload."""
    if not isinstance(state, dict) or state.get("state") != "ready":
        return _refuse("parse", "malformed_state", state)
    try:
        parsed = parse_message(document)
    except ValueError:
        return _refuse("parse", "malformed_message", state)
    try:
        classified = classify(parsed)
    except ValueError:
        return _refuse("classify", "class_refused", state)
    if not classified["protected"]:
        return _refuse("classify", "not_protected", state)
    body = classified["payload"]
    given = document.get("tag", "")
    try:
        aad = associated_data(classified["code"], classified["numbers"], len(body) // 2)
        nonce = build_nonce(state["sender"], classified["sequence"], state["salt"])
        expected = make_tag(key, nonce, aad, body)
        given = _hex(given, TAG_HEX, TAG_HEX)
    except (KeyError, ValueError):
        return _refuse("protect", "malformed_record", state)
    if given != expected:
        return _refuse("protect", "bad_tag", state)
    verdict = replay_check(state, state["sender"], classified["sequence"])
    if verdict["state"] != "ok":
        return _refuse("replay", verdict["reason"], state)
    return {
        "state": "opened",
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "payload": body,
        "tag": given,
        "sequence": classified["sequence"],
        "window": verdict["window"],
        "out": verdict["out"],
    }
