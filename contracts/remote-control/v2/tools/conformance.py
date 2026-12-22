#!/usr/bin/env python3
"""Check the remote-control/v2 vectors with an implementation independent of Rust.

The server tests also use `Phone` and `Owner` from this file. All keys are
synthetic.
"""

import base64
import hashlib
import json
from pathlib import Path
import struct
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PROTOCOL = "remote-control/v2"
FRESH_SECONDS = 6 * 3600
TOLERANCE = 60
ACTIONS = {1: "lock", 2: "erase"}


class Rejected(Exception):
    pass


def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def unb64(value):
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if b64(raw) != value:
        raise Rejected("non_canonical_base64url")
    return raw


def compact(value):
    return json.dumps(value, separators=(",", ":")).encode()


def text(value):
    raw = value.encode()
    return struct.pack(">H", len(raw)) + raw


def public(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def fingerprint(device_public):
    digits = device_public[:12].hex().upper()
    return "-".join(digits[i:i + 4] for i in range(0, 24, 4))


def offer_transcript(offer):
    return b"".join([
        b"COLLIESOCKET-RC-OFFER\0\0\x02",
        uuid.UUID(offer["account_id"]).bytes, text(offer["product"]),
        uuid.UUID(offer["installation_id"]).bytes,
        struct.pack(">QQ", offer["generation"], offer["sequence"]), text(offer["label"]),
        unb64(offer["controller_public_key"]), unb64(offer["device_public_key"]),
        unb64(offer["pairing_secret"]),
        bytes([offer["lock_allowed"], offer["erase_allowed"]]), text(offer["endpoint"]),
        unb64(offer["p256dh"]), unb64(offer["auth"]),
    ])


def commitment(secret, action, product, installation, generation, controller):
    return hashlib.sha256(
        b"COLLIESOCKET-RC-PAIR\0\0\0\x02" + secret + bytes([action]) + text(product)
        + installation + struct.pack(">Q", generation) + controller).digest()


def sealed_offer(offer, bridge_device, receiver_id, control_key, nonce):
    """The frame that carries an offer to the relay's linked Signal device."""
    header = (b"COLLIESOCKET-RCTL\x02" + uuid.UUID(offer["account_id"]).bytes
              + struct.pack(">I", bridge_device) + uuid.UUID(receiver_id).bytes)
    return header + nonce + AESGCM(control_key).encrypt(nonce, compact(offer), header)


class Owner:
    def __init__(self, seed):
        self.key = Ed25519PrivateKey.from_private_bytes(seed)
        self.public = public(self.key)

    def command(self, offer, action, now, lifetime=None, command_id=None):
        """`lifetime=None` keeps the command valid until it is cancelled."""
        command_id = command_id or str(uuid.uuid4())
        transcript = b"".join([
            b"COLLIESOCKET-RC\x01", b"\x01", text("owner-recovery"),
            bytes([{"lock": 1, "erase": 2}[action], lifetime is None]), text(offer["product"]),
            uuid.UUID(offer["installation_id"]).bytes, struct.pack(">Q", offer["generation"]),
            uuid.UUID(command_id).bytes,
            struct.pack(">qq", now, 0 if lifetime is None else now + lifetime),
        ])
        return command_id, transcript + self.key.sign(transcript)


class Phone:
    """Keeps only what the real app may store outside its encrypted database."""

    def __init__(self, offer):
        controller = unb64(offer["controller_public_key"])
        self.commitments = {
            action: commitment(unb64(offer["pairing_secret"]), action, offer["product"],
                               uuid.UUID(offer["installation_id"]).bytes, offer["generation"], controller)
            for action in ACTIONS if offer[f"{ACTIONS[action]}_allowed"]
        }

    def receive(self, plaintext, now):
        try:
            value = json.loads(plaintext.rstrip(b" "))
        except ValueError as error:
            raise Rejected("invalid_json") from error
        if set(value) != {"protocol", "command", "controller_public_key", "pairing_secret", "sent_at"}:
            raise Rejected("invalid_json")
        if value["protocol"] != PROTOCOL:
            raise Rejected("wrong_protocol")
        frame = unb64(value["command"])
        transcript, signature = frame[:-64], frame[-64:]
        prefix = b"COLLIESOCKET-RC\x01\x01" + text("owner-recovery")
        if not transcript.startswith(prefix):
            raise Rejected("wrong_protocol")
        rest = transcript[len(prefix):]
        action, until_cancelled, length = rest[0], rest[1], struct.unpack(">H", rest[2:4])[0]
        product, rest = rest[4:4 + length].decode(), rest[4 + length:]
        if len(rest) != 56 or action not in ACTIONS or until_cancelled > (action == 2):
            raise Rejected("invalid_command")
        generation, = struct.unpack(">Q", rest[16:24])
        issued, expires = struct.unpack(">qq", rest[40:])
        controller = unb64(value["controller_public_key"])
        if self.commitments.get(action) != commitment(
                unb64(value["pairing_secret"]), action, product, rest[:16], generation, controller):
            raise Rejected("installation_mismatch")
        try:
            Ed25519PublicKey.from_public_bytes(controller).verify(signature, transcript)
        except InvalidSignature as error:
            raise Rejected("invalid_signature") from error
        if issued > now + TOLERANCE:
            raise Rejected("future_command")
        if until_cancelled:
            if value["sent_at"] > now + TOLERANCE:
                raise Rejected("future_command")
            if now - value["sent_at"] > FRESH_SECONDS + TOLERANCE:
                raise Rejected("expired")
        elif now >= expires:
            raise Rejected("expired")
        return {"action": ACTIONS[action], "command_id": str(uuid.UUID(bytes=rest[24:40]))}


def main():
    vectors = json.loads((Path(__file__).parents[1] / "fixtures/vectors.json").read_text())
    assert vectors["synthetic"] is True and vectors["protocol"] == PROTOCOL
    offer = vectors["offer"]
    device = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vectors["device_seed_hex"]))
    transcript = offer_transcript(offer)
    assert transcript.hex() == vectors["offer_transcript_hex"]
    assert b64(device.sign(transcript)) == offer["signature"]
    assert fingerprint(public(device)) == vectors["device_fingerprint"]
    assert public(Owner(bytes.fromhex(vectors["owner_seed_hex"])).key) == unb64(offer["controller_public_key"])
    assert vectors["confirmation"] == {
        "protocol": PROTOCOL, "confirmed_generation": offer["generation"],
        "confirmed_sequence": offer["sequence"], "pairing_secret": offer["pairing_secret"]}
    phone = Phone(offer)
    assert phone.commitments[1].hex() == vectors["lock_commitment_hex"]
    assert phone.commitments[2].hex() == vectors["erase_commitment_hex"]
    accepted = {item["name"]: item for item in vectors["accept"]}
    for item in accepted.values():
        padded = compact(item["delivery"]).ljust(3993, b" ")
        assert phone.receive(padded, item["now"])["action"] == item["action"], item["name"]
    for item in vectors["reject"]:
        base = accepted[item["base"]]
        body = compact({**base["delivery"], **item.get("replace", {})})
        try:
            phone.receive(body, item.get("now", base["now"]))
        except Rejected as error:
            assert str(error) == item["error"], (item, error)
        else:
            raise AssertionError(f"accepted a delivery that must be rejected: {item}")
    print(f"remote-control/v2: {len(accepted)} accepted, {len(vectors['reject'])} rejected as expected")


if __name__ == "__main__":
    main()
