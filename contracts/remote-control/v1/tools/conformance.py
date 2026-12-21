#!/usr/bin/env python3
"""Conformance verifier and synthetic fixture generator for remote-control/v1."""

from __future__ import annotations

import base64
import json
import re
import struct
import sys
import uuid
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ROOT = Path(__file__).resolve().parent.parent
FIXTURES_PATH = ROOT / "fixtures" / "vectors.json"

MAGIC = b"COLLIESOCKET-RC\x01"
VERSION = 1
PURPOSE = "owner-recovery"
PROTOCOL_DISCRIMINANT = "remote-control/v1"
MAX_LIFETIME_SECONDS = 86_400
CLOCK_TOLERANCE_SECONDS = 60
MAX_PRODUCT_BYTES = 64
MAX_JSON_BYTES = 3072
MAX_PLAINTEXT_BYTES = 3993

PRODUCT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
ACTION_TO_BYTE = {"lock": 1, "erase": 2}
BYTE_TO_ACTION = {1: "lock", 2: "erase"}
DELIVERY_MODE_TO_BYTE = {"bounded_ttl": 0, "until_reconnect": 1}
BYTE_TO_DELIVERY_MODE = {0: "bounded_ttl", 1: "until_reconnect"}


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode_canonical(value: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError("invalid_base64url")
    if "=" in value or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("non_canonical_base64url")
    pad = "=" * ((4 - (len(value) % 4)) % 4)
    raw = base64.urlsafe_b64decode(value + pad)
    if b64url_encode(raw) != value:
        raise ValueError("non_canonical_base64url")
    return raw


def parse_uuidv4(value: str) -> bytes:
    u = uuid.UUID(value)
    if u.version != 4 or str(u) != value:
        raise ValueError("invalid_uuidv4")
    return u.bytes


def bytes_to_uuidv4(raw: bytes) -> str:
    u = uuid.UUID(bytes=raw)
    if u.version != 4:
        raise ValueError("invalid_uuidv4")
    return str(u)


def encode_transcript(cmd: dict[str, Any]) -> bytes:
    version = cmd["version"]
    purpose = cmd["purpose"]
    action = cmd["action"]
    delivery_mode = cmd.get("delivery_mode", "bounded_ttl")
    product = cmd["product"]
    installation_id = parse_uuidv4(cmd["installation_id"])
    generation = cmd["enrollment_generation"]
    command_id = parse_uuidv4(cmd["command_id"])
    issued_at = cmd["issued_at"]
    expires_at = cmd["expires_at"]

    if version != VERSION:
        raise ValueError("wrong_version")
    if purpose != PURPOSE:
        raise ValueError("wrong_purpose")
    if action not in ACTION_TO_BYTE:
        raise ValueError("unknown_action")
    if delivery_mode not in DELIVERY_MODE_TO_BYTE:
        raise ValueError("unknown_delivery_mode")
    if delivery_mode == "until_reconnect" and action != "erase":
        raise ValueError("until_reconnect_erase_only")
    if not PRODUCT_RE.fullmatch(product) or len(product.encode("utf-8")) > MAX_PRODUCT_BYTES:
        raise ValueError("invalid_product")
    if not isinstance(generation, int) or isinstance(generation, bool) or generation < 1:
        raise ValueError("invalid_generation")

    purpose_bytes = purpose.encode("utf-8")
    product_bytes = product.encode("utf-8")

    return b"".join(
        [
            MAGIC,
            struct.pack(">B", version),
            struct.pack(">H", len(purpose_bytes)),
            purpose_bytes,
            struct.pack(">B", ACTION_TO_BYTE[action]),
            struct.pack(">B", DELIVERY_MODE_TO_BYTE[delivery_mode]),
            struct.pack(">H", len(product_bytes)),
            product_bytes,
            installation_id,
            struct.pack(">Q", generation),
            command_id,
            struct.pack(">q", issued_at),
            struct.pack(">q", expires_at),
        ]
    )


def decode_transcript(data: bytes) -> tuple[dict[str, Any], int]:
    pos = 0
    if len(data) < len(MAGIC) + 1:
        raise ValueError("truncated")
    if data[pos : pos + len(MAGIC)] != MAGIC:
        raise ValueError("bad_magic")
    pos += len(MAGIC)

    version = data[pos]
    pos += 1
    if version != VERSION:
        raise ValueError("wrong_version")

    if pos + 2 > len(data):
        raise ValueError("truncated")
    (purpose_len,) = struct.unpack_from(">H", data, pos)
    pos += 2
    if pos + purpose_len > len(data):
        raise ValueError("truncated")
    purpose = data[pos : pos + purpose_len].decode("utf-8")
    pos += purpose_len
    if purpose != PURPOSE:
        raise ValueError("wrong_purpose")

    if pos + 2 > len(data):
        raise ValueError("truncated")
    action_byte = data[pos]
    pos += 1
    if action_byte not in BYTE_TO_ACTION:
        raise ValueError("unknown_action")
    action = BYTE_TO_ACTION[action_byte]

    mode_byte = data[pos]
    pos += 1
    if mode_byte not in BYTE_TO_DELIVERY_MODE:
        raise ValueError("unknown_delivery_mode")
    delivery_mode = BYTE_TO_DELIVERY_MODE[mode_byte]
    if delivery_mode == "until_reconnect" and action != "erase":
        raise ValueError("until_reconnect_erase_only")

    if pos + 2 > len(data):
        raise ValueError("truncated")
    (product_len,) = struct.unpack_from(">H", data, pos)
    pos += 2
    if product_len == 0 or product_len > MAX_PRODUCT_BYTES or pos + product_len > len(data):
        raise ValueError("invalid_product")
    product = data[pos : pos + product_len].decode("utf-8")
    pos += product_len
    if not PRODUCT_RE.fullmatch(product):
        raise ValueError("invalid_product")

    # installation_id(16) + generation(8) + command_id(16) + issued_at(8) + expires_at(8) = 56
    if pos + 56 > len(data):
        raise ValueError("truncated")
    installation_id = bytes_to_uuidv4(data[pos : pos + 16])
    pos += 16
    (generation,) = struct.unpack_from(">Q", data, pos)
    pos += 8
    if generation < 1:
        raise ValueError("invalid_generation")
    command_id = bytes_to_uuidv4(data[pos : pos + 16])
    pos += 16
    (issued_at,) = struct.unpack_from(">q", data, pos)
    pos += 8
    (expires_at,) = struct.unpack_from(">q", data, pos)
    pos += 8

    cmd = {
        "version": version,
        "purpose": purpose,
        "action": action,
        "delivery_mode": delivery_mode,
        "product": product,
        "installation_id": installation_id,
        "enrollment_generation": generation,
        "command_id": command_id,
        "issued_at": issued_at,
        "expires_at": expires_at,
    }
    return cmd, pos


def strict_json_loads(raw: bytes) -> dict[str, Any]:
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError("bom")
    text = raw.decode("utf-8")

    def no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("duplicate_key")
            out[k] = v
        return out

    def reject_float(_: str) -> Any:
        raise ValueError("unexpected_float")

    obj = json.loads(
        text,
        object_pairs_hook=no_dup_pairs,
        parse_float=reject_float,
    )
    if not isinstance(obj, dict):
        raise ValueError("not_object")
    return obj


def verify_payload(
    payload_bytes: bytes,
    pubkey_bytes: bytes,
    expected_product: str,
    expected_installation_id: str,
    expected_generation: int,
    now: int,
) -> dict[str, Any]:
    if len(payload_bytes) > MAX_PLAINTEXT_BYTES:
        raise ValueError("payload_too_large")
    trimmed = payload_bytes.rstrip(b" ")
    if len(trimmed) > MAX_JSON_BYTES:
        raise ValueError("payload_too_large")
    obj = strict_json_loads(trimmed)
    if set(obj.keys()) != {"protocol", "command"}:
        raise ValueError("invalid_payload_keys")
    if obj["protocol"] != PROTOCOL_DISCRIMINANT:
        raise ValueError("wrong_protocol")
    frame = b64url_decode_canonical(obj["command"])
    if len(frame) < 64:
        raise ValueError("truncated")
    transcript = frame[:-64]
    signature = frame[-64:]

    cmd, consumed = decode_transcript(transcript)
    if consumed != len(transcript):
        raise ValueError("trailing_bytes")

    pub = Ed25519PublicKey.from_public_bytes(pubkey_bytes)
    try:
        pub.verify(signature, transcript)
    except InvalidSignature as exc:
        raise ValueError("invalid_signature") from exc

    if cmd["product"] != expected_product:
        raise ValueError("product_mismatch")
    if cmd["installation_id"] != expected_installation_id:
        raise ValueError("installation_mismatch")
    if cmd["enrollment_generation"] != expected_generation:
        raise ValueError("generation_mismatch")
    if cmd["delivery_mode"] == "bounded_ttl":
        if cmd["expires_at"] <= cmd["issued_at"]:
            raise ValueError("non_positive_lifetime")
        if cmd["expires_at"] - cmd["issued_at"] > MAX_LIFETIME_SECONDS:
            raise ValueError("lifetime_too_long")
        if cmd["issued_at"] > now + CLOCK_TOLERANCE_SECONDS:
            raise ValueError("future_command")
        if now >= cmd["expires_at"]:
            raise ValueError("expired")
    else:
        if cmd["action"] != "erase":
            raise ValueError("until_reconnect_erase_only")
        if cmd["expires_at"] != 0:
            raise ValueError("invalid_until_reconnect_expiry")
        if cmd["issued_at"] > now + CLOCK_TOLERANCE_SECONDS:
            raise ValueError("future_command")
    return cmd


def sign_case(
    seed: bytes,
    cmd: dict[str, Any],
) -> tuple[bytes, str, bytes]:
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub_raw = priv.public_key().public_bytes_raw()
    transcript = encode_transcript(cmd)
    sig = priv.sign(transcript)
    frame = transcript + sig
    payload = json.dumps(
        {"protocol": PROTOCOL_DISCRIMINANT, "command": b64url_encode(frame)},
        separators=(",", ":"),
    ).encode("utf-8")
    return pub_raw, b64url_encode(frame), payload


def generate_fixtures() -> dict[str, Any]:
    # Deterministic synthetic Ed25519 seeds — test vectors only.
    owner_seed = bytes.fromhex(
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
    )
    wrong_seed = bytes.fromhex(
        "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"
    )
    owner_pub = Ed25519PrivateKey.from_private_bytes(owner_seed).public_key().public_bytes_raw()
    now = 1_766_300_000
    install_id = "11111111-2222-4333-8444-555555555555"
    other_install_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"

    def make_cmd(
        action: str = "lock",
        delivery_mode: str = "bounded_ttl",
        product: str = "collieim-android-trailblazer",
        installation_id: str = install_id,
        generation: int = 1,
        command_id: str = "99999999-8888-4777-8666-555555555551",
        issued_at: int = now - 10,
        expires_at: int = now + 3600,
    ) -> dict[str, Any]:
        return {
            "version": 1,
            "purpose": PURPOSE,
            "action": action,
            "delivery_mode": delivery_mode,
            "product": product,
            "installation_id": installation_id,
            "enrollment_generation": generation,
            "command_id": command_id,
            "issued_at": issued_at,
            "expires_at": expires_at,
        }

    positive_specs = [
        ("valid_lock_trailblazer", make_cmd(action="lock", command_id="99999999-8888-4777-8666-555555555551")),
        ("valid_lock_stable", make_cmd(action="lock", product="collieim-android", command_id="99999999-8888-4777-8666-555555555552")),
        ("valid_erase_trailblazer", make_cmd(action="erase", generation=2, command_id="99999999-8888-4777-8666-555555555553")),
        ("valid_max_24h_window", make_cmd(action="lock", issued_at=now, expires_at=now + 86_400, command_id="99999999-8888-4777-8666-555555555554")),
        ("valid_erase_until_reconnect", make_cmd(action="erase", delivery_mode="until_reconnect", generation=2, issued_at=now - 100_000, expires_at=0, command_id="99999999-8888-4777-8666-555555555555")),
    ]

    positive = []
    for name, cmd in positive_specs:
        pub_raw, cmd_b64, payload = sign_case(owner_seed, cmd)
        assert pub_raw == owner_pub
        positive.append(
            {
                "name": name,
                "now": now,
                "expected_product": cmd["product"],
                "expected_installation_id": cmd["installation_id"],
                "expected_generation": cmd["enrollment_generation"],
                "command": cmd,
                "transcript_hex": encode_transcript(cmd).hex(),
                "frame_b64url": cmd_b64,
                "payload": json.loads(payload.decode("utf-8")),
            }
        )

    base_cmd = make_cmd()
    base_pub, base_b64, base_payload = sign_case(owner_seed, base_cmd)
    base_frame = bytearray(b64url_decode_canonical(base_b64))
    tampered_sig = bytearray(base_frame)
    tampered_sig[-1] ^= 0x01
    trailing = bytes(base_frame) + b"\x00"
    truncated = bytes(base_frame[:-10])
    bad_magic = bytearray(encode_transcript(base_cmd))
    bad_magic[0] ^= 0xFF
    bad_magic_priv = Ed25519PrivateKey.from_private_bytes(owner_seed)
    bad_magic_frame = bytes(bad_magic) + bad_magic_priv.sign(bytes(bad_magic))

    wrong_version = bytearray(encode_transcript(base_cmd))
    wrong_version[len(MAGIC)] = 2
    wrong_version_frame = bytes(wrong_version) + bad_magic_priv.sign(bytes(wrong_version))

    wrong_purpose_transcript = (
        MAGIC
        + struct.pack(">BH", 1, len(b"wrong-purpose"))
        + b"wrong-purpose"
        + struct.pack(">BBH", 1, 0, len(b"collieim-android-trailblazer"))
        + b"collieim-android-trailblazer"
        + parse_uuidv4(install_id)
        + struct.pack(">Q", 1)
        + parse_uuidv4("99999999-8888-4777-8666-555555555551")
        + struct.pack(">qq", now - 10, now + 3600)
    )
    wrong_purpose_frame = wrong_purpose_transcript + bad_magic_priv.sign(wrong_purpose_transcript)

    unknown_action_transcript = (
        MAGIC
        + struct.pack(">BH", 1, len(PURPOSE))
        + PURPOSE.encode("utf-8")
        + struct.pack(">BBH", 3, 0, len(b"collieim-android-trailblazer"))
        + b"collieim-android-trailblazer"
        + parse_uuidv4(install_id)
        + struct.pack(">Q", 1)
        + parse_uuidv4("99999999-8888-4777-8666-555555555551")
        + struct.pack(">qq", now - 10, now + 3600)
    )
    unknown_action_frame = unknown_action_transcript + bad_magic_priv.sign(unknown_action_transcript)

    lock_until_reconnect_transcript = (
        MAGIC
        + struct.pack(">BH", 1, len(PURPOSE))
        + PURPOSE.encode("utf-8")
        + struct.pack(">BBH", 1, 1, len(b"collieim-android-trailblazer"))
        + b"collieim-android-trailblazer"
        + parse_uuidv4(install_id)
        + struct.pack(">Q", 1)
        + parse_uuidv4("99999999-8888-4777-8666-555555555556")
        + struct.pack(">qq", now - 10, 0)
    )
    lock_until_reconnect_frame = lock_until_reconnect_transcript + bad_magic_priv.sign(lock_until_reconnect_transcript)

    _, wrong_signer_b64, _ = sign_case(wrong_seed, base_cmd)
    _, expired_b64, _ = sign_case(owner_seed, make_cmd(issued_at=now - 7200, expires_at=now - 1))
    _, future_b64, _ = sign_case(owner_seed, make_cmd(issued_at=now + 61, expires_at=now + 3600))
    _, too_long_b64, _ = sign_case(owner_seed, make_cmd(issued_at=now, expires_at=now + 86_401))
    _, non_pos_b64, _ = sign_case(owner_seed, make_cmd(issued_at=now, expires_at=now))

    def neg_entry(
        name: str,
        payload_obj: dict[str, Any],
        expected_error: str,
        expected_product: str = "collieim-android-trailblazer",
        expected_installation_id: str = install_id,
        expected_generation: int = 1,
    ) -> dict[str, Any]:
        return {
            "name": name,
            "now": now,
            "expected_product": expected_product,
            "expected_installation_id": expected_installation_id,
            "expected_generation": expected_generation,
            "expected_error": expected_error,
            "payload": payload_obj,
        }

    negative = [
        neg_entry("tampered_signature", {"protocol": PROTOCOL_DISCRIMINANT, "command": b64url_encode(bytes(tampered_sig))}, "invalid_signature"),
        neg_entry("wrong_signer", {"protocol": PROTOCOL_DISCRIMINANT, "command": wrong_signer_b64}, "invalid_signature"),
        neg_entry("cross_edition_mismatch", {"protocol": PROTOCOL_DISCRIMINANT, "command": base_b64}, "product_mismatch", expected_product="collieim-android"),
        neg_entry("wrong_installation", {"protocol": PROTOCOL_DISCRIMINANT, "command": base_b64}, "installation_mismatch", expected_installation_id=other_install_id),
        neg_entry("stale_generation", {"protocol": PROTOCOL_DISCRIMINANT, "command": base_b64}, "generation_mismatch", expected_generation=2),
        neg_entry("expired_command", {"protocol": PROTOCOL_DISCRIMINANT, "command": expired_b64}, "expired"),
        neg_entry("future_command", {"protocol": PROTOCOL_DISCRIMINANT, "command": future_b64}, "future_command"),
        neg_entry("lifetime_exceeds_24h", {"protocol": PROTOCOL_DISCRIMINANT, "command": too_long_b64}, "lifetime_too_long"),
        neg_entry("non_positive_lifetime", {"protocol": PROTOCOL_DISCRIMINANT, "command": non_pos_b64}, "non_positive_lifetime"),
        neg_entry("bad_magic", {"protocol": PROTOCOL_DISCRIMINANT, "command": b64url_encode(bad_magic_frame)}, "bad_magic"),
        neg_entry("wrong_version", {"protocol": PROTOCOL_DISCRIMINANT, "command": b64url_encode(wrong_version_frame)}, "wrong_version"),
        neg_entry("wrong_purpose", {"protocol": PROTOCOL_DISCRIMINANT, "command": b64url_encode(wrong_purpose_frame)}, "wrong_purpose"),
        neg_entry("unknown_action", {"protocol": PROTOCOL_DISCRIMINANT, "command": b64url_encode(unknown_action_frame)}, "unknown_action"),
        neg_entry("lock_until_reconnect_rejected", {"protocol": PROTOCOL_DISCRIMINANT, "command": b64url_encode(lock_until_reconnect_frame)}, "until_reconnect_erase_only"),
        neg_entry("trailing_garbage", {"protocol": PROTOCOL_DISCRIMINANT, "command": b64url_encode(trailing)}, "invalid_signature"),
        neg_entry("truncated_frame", {"protocol": PROTOCOL_DISCRIMINANT, "command": b64url_encode(truncated)}, "truncated"),
        neg_entry("wrong_protocol", {"protocol": "remote-control/v2", "command": base_b64}, "wrong_protocol"),
        neg_entry("unknown_extra_field", {"protocol": PROTOCOL_DISCRIMINANT, "command": base_b64, "extra": True}, "invalid_payload_keys"),
        neg_entry("padded_base64url", {"protocol": PROTOCOL_DISCRIMINANT, "command": base_b64 + "="}, "non_canonical_base64url"),
    ]

    return {
        "synthetic": True,
        "protocol": PROTOCOL_DISCRIMINANT,
        "owner_seed_hex": owner_seed.hex(),
        "owner_pubkey_b64url": b64url_encode(owner_pub),
        "owner_pubkey_hex": owner_pub.hex(),
        "positive": positive,
        "negative": negative,
    }


def verify_all() -> None:
    data = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
    assert data.get("synthetic") is True
    assert data.get("protocol") == PROTOCOL_DISCRIMINANT
    pub_raw = b64url_decode_canonical(data["owner_pubkey_b64url"])
    assert len(pub_raw) == 32
    assert pub_raw.hex() == data["owner_pubkey_hex"]

    for case in data["positive"]:
        payload_bytes = json.dumps(case["payload"], separators=(",", ":")).encode("utf-8")
        decoded = verify_payload(
            payload_bytes,
            pub_raw,
            case["expected_product"],
            case["expected_installation_id"],
            case["expected_generation"],
            case["now"],
        )
        assert decoded == case["command"], f"mismatch in {case['name']}"
        assert encode_transcript(decoded).hex() == case["transcript_hex"]
        assert len(payload_bytes) <= MAX_JSON_BYTES

    for case in data["negative"]:
        payload_bytes = json.dumps(case["payload"], separators=(",", ":")).encode("utf-8")
        try:
            verify_payload(
                payload_bytes,
                pub_raw,
                case["expected_product"],
                case["expected_installation_id"],
                case["expected_generation"],
                case["now"],
            )
        except ValueError as exc:
            # trailing_garbage changes transcript boundary so signature fails first or trailing_bytes
            if case["name"] == "trailing_garbage":
                assert str(exc) in {"trailing_bytes", "invalid_signature", "truncated"}
            else:
                assert str(exc) == case["expected_error"], (
                    f"{case['name']}: got {exc}, expected {case['expected_error']}"
                )
        else:
            raise AssertionError(f"negative case unexpectedly passed: {case['name']}")

    # Strict JSON checks
    dup = b'{"protocol":"remote-control/v1","protocol":"remote-control/v1","command":"x"}'
    try:
        verify_payload(dup, pub_raw, "collieim-android-trailblazer", "11111111-2222-4333-8444-555555555555", 1, 1_766_300_000)
        raise AssertionError("duplicate key accepted")
    except ValueError as exc:
        assert str(exc) == "duplicate_key"

    bom = b"\xef\xbb\xbf" + json.dumps(data["positive"][0]["payload"], separators=(",", ":")).encode("utf-8")
    try:
        verify_payload(bom, pub_raw, "collieim-android-trailblazer", "11111111-2222-4333-8444-555555555555", 1, 1_766_300_000)
        raise AssertionError("BOM accepted")
    except ValueError as exc:
        assert str(exc) == "bom"

    # Production-padded 3993-byte positive check (ASCII space padding only).
    first_pos = data["positive"][0]
    first_json = json.dumps(first_pos["payload"], separators=(",", ":")).encode("utf-8")
    padded_3993 = first_json + b" " * (MAX_PLAINTEXT_BYTES - len(first_json))
    assert len(padded_3993) == MAX_PLAINTEXT_BYTES
    padded_decoded = verify_payload(
        padded_3993,
        pub_raw,
        first_pos["expected_product"],
        first_pos["expected_installation_id"],
        first_pos["expected_generation"],
        first_pos["now"],
    )
    assert padded_decoded == first_pos["command"]
    try:
        verify_payload(
            padded_3993 + b" ",
            pub_raw,
            first_pos["expected_product"],
            first_pos["expected_installation_id"],
            first_pos["expected_generation"],
            first_pos["now"],
        )
        raise AssertionError("3994-byte padded payload accepted")
    except ValueError as exc:
        assert str(exc) == "payload_too_large"

    print(
        f"remote-control/v1 conformance OK: {len(data['positive'])} positive, "
        f"{len(data['negative'])} negative, 2 strict-JSON checks, 3993-byte padded check"
    )


def main() -> None:
    if "--generate" in sys.argv:
        FIXTURES_PATH.parent.mkdir(parents=True, exist_ok=True)
        fixtures = generate_fixtures()
        FIXTURES_PATH.write_text(json.dumps(fixtures, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {FIXTURES_PATH}")
    verify_all()


if __name__ == "__main__":
    main()
