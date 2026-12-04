#!/usr/bin/env python3
"""Independent v5 lease transcript and wake-frame conformance checks."""
import base64
import copy
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from jsonschema import Draft202012Validator, ValidationError

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("encrypted_push_v1", ROOT.parent / "v1/tools/conformance.py")
V1 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V1)


def compact(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def validate_lease(payload):
    if len(payload) + 32 > 8192:
        raise ValueError("lease too large")
    obj = V1.parse(payload)
    V1.no_floats(obj, "integer tokens required")
    schema = V1.parse((ROOT / "lease.schema.json").read_bytes())
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(obj)
    for key in ("handle", "wake_key", "lease_key"):
        V1.b64(obj[key], 32)
    point = V1.b64(obj["p256dh"], 65)
    if point[0] != 4:
        raise ValueError("invalid P-256 point")
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
    V1.b64(obj["auth"], 16)
    V1.origin(obj["endpoint"])
    return obj


def reject(operation):
    try:
        operation()
    except (ValueError, ValidationError, InvalidTag, V1.ContractError):
        return
    raise AssertionError("negative case unexpectedly accepted")


def main():
    vector = V1.parse((ROOT / "fixtures/lease-vector.json").read_bytes())
    key = V1.b64(vector["bootstrap_key"], 32)
    boot = V1.b64(vector["boot"], 32)
    tag = V1.b64(vector["tag"], 32)
    payload = vector["payload_utf8"].encode("utf-8")
    lease = validate_lease(payload)
    actual = hmac.new(key, b"CollieSocket-v5-lease" + boot + payload, hashlib.sha256).digest()
    assert hmac.compare_digest(actual, tag)
    assert not hmac.compare_digest(hmac.new(key, b"CollieSocket-v5-lease" + bytes(32) + payload, hashlib.sha256).digest(), tag)

    cases = [
        ("handle", lease["handle"] + "="), ("wake_key", "A" * 42 + "B"),
        ("lease_key", "a"), ("account_id", lease["account_id"].upper()),
        ("device_id", 0), ("device_id", 4294967296), ("password", "contains space"),
        ("endpoint", "https://user@push.example.test/device"), ("p256dh", "A" * 87),
        ("auth", "A" * 21), ("epoch", 0), ("sequence", 0), ("ttl", 3601),
        ("ttl", True), ("ttl", 1.0),
    ]
    for field, value in cases:
        bad = copy.deepcopy(lease)
        bad[field] = value
        reject(lambda bad=bad: validate_lease(compact(bad)))
    missing = copy.deepcopy(lease)
    del missing["lease_key"]
    reject(lambda: validate_lease(compact(missing)))
    unknown = dict(lease, extra="not allowed")
    reject(lambda: validate_lease(compact(unknown)))
    reject(lambda: validate_lease(b'{"ttl":1,"ttl":2}'))
    reject(lambda: validate_lease(b'\xef\xbb\xbf' + payload))
    reject(lambda: validate_lease(payload + b'{}'))
    reject(lambda: validate_lease(b' ' * 8192 + payload))

    wake = V1.parse((ROOT / "fixtures/wake-vector.json").read_bytes())
    wake_key = V1.b64(wake["wake_key"], 32)
    frame = V1.b64(wake["frame"], 128)
    plaintext = V1.b64(wake["plaintext"], 100)
    assert plaintext[0] == 2 and wake["kind"] == "call_wake"
    assert AESGCM(wake_key).decrypt(frame[:12], frame[12:], b"CollieSocket-v5-wake") == plaintext
    damaged = frame[:-1] + bytes([frame[-1] ^ 1])
    reject(lambda: AESGCM(wake_key).decrypt(damaged[:12], damaged[12:], b"CollieSocket-v5-wake"))
    reject(lambda: AESGCM(bytes(32)).decrypt(frame[:12], frame[12:], b"CollieSocket-v5-wake"))
    reject(lambda: AESGCM(wake_key).decrypt(frame[:12], frame[12:], b"wrong domain"))
    print(json.dumps({"result": "PASS", "lease_negative_cases": len(cases) + 5,
                      "wake_negative_cases": 3,
                      "scope": "offline schema, independent HMAC and AES-GCM vectors; not destination policy or client acceptance"}))


if __name__ == "__main__":
    main()
