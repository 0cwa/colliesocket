#!/usr/bin/env python3
"""Check the backup-offer/v1 fixtures without using any server code.

The server test also uses `Phone` from this file. All data is synthetic. The
requirements are those of contracts/pairing/v1/tools/requirements.txt.
"""

import base64
from datetime import datetime, timezone
import hashlib
import importlib.util
import ipaddress
import json
from pathlib import Path
import re

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from jsonschema import Draft202012Validator, ValidationError

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
PROTOCOL = "backup-offer/v1"
LIFETIME = 600
TOLERANCE = 60
SEND_MARGIN = 10
MAX_JSON = 3072
PADDED = 3993
MAX_RETAINED = 32
NETWORKS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")]


class Rejected(Exception):
    pass


def unique(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate field")
    return value


def whole(_):
    raise ValueError("only integers are allowed")


def strict_json(text):
    return json.loads(text, object_pairs_hook=unique, parse_float=whole, parse_constant=whole)


def schema(name):
    value = json.loads((ROOT / f"{name}.schema.json").read_text())
    Draft202012Validator.check_schema(value)
    return Draft202012Validator(value)


OFFER, MESSAGE = schema("offer"), schema("message")


def certificate_code(offer):
    digest = hashlib.sha256(base64.b64decode(offer["certificate"])).hexdigest().upper()
    return "-".join(digest[i:i + 4] for i in range(0, 24, 4))


def check_offer(line):
    """Return the parsed offer and its expiry. Time is checked by the caller."""
    try:
        if not re.fullmatch(r"\{[ -~]*\}", line):
            raise ValueError("one printable ASCII JSON object is required")
        offer = strict_json(line)
        OFFER.validate(offer)
        if type(offer["collie_barkup_pairing"]) is not int or offer["routes"][0] != offer["url"]:
            raise ValueError("wrong version or first route")
        for route in offer["routes"]:
            address = ipaddress.IPv4Address(route[len("https://"):-len(":18083")])
            if not any(address in network for network in NETWORKS):
                raise ValueError("public route")
        if "tunnel" in offer:
            host, _, port = offer["tunnel"][len("https://"):].partition(":")
            if len(host) > 253 or int(port or 0) > 65535:
                raise ValueError("invalid tunnel")
        der = base64.b64decode(offer["certificate"], validate=True)
        if base64.b64encode(der).decode() != offer["certificate"]:
            raise ValueError("non-canonical base64")
        # This parser rejects trailing data itself.
        certificate = x509.load_der_x509_certificate(der)
        names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if "barkup.invalid" not in names.get_values_for_type(x509.DNSName):
            raise ValueError("wrong certificate name")
        certificate.verify_directly_issued_by(certificate)
        expires = datetime.strptime(offer["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return offer, int(expires.timestamp())
    except (ValueError, TypeError, ValidationError, InvalidSignature, x509.ExtensionNotFound) as error:
        raise Rejected("invalid_offer") from error


def sender_check(line, now):
    """What the server requires before it sends."""
    _, expires = check_offer(line)
    if expires > now + LIFETIME:
        raise Rejected("invalid_offer")
    if expires - SEND_MARGIN <= now:
        raise Rejected("offer_expired")
    return expires


class Phone:
    """The receiving rules of the README, with its state in memory."""

    def __init__(self, receiver_id, instance, subscription_epoch, import_id, clock_high_water=0):
        self.identity = {"receiver_id": receiver_id, "instance": instance,
                         "subscription_epoch": subscription_epoch, "import_id": import_id}
        self.clock_high_water = clock_high_water
        self.seen = {}
        self.locked = False
        self.on_screen = False
        self.pending = None

    def receive(self, plaintext, now):
        """Accept a message for the owner to confirm. This never connects."""
        if self.locked:
            raise Rejected("locked")
        text = plaintext.rstrip(b" ")
        if len(plaintext) > PADDED or len(text) > MAX_JSON:
            raise Rejected("invalid_message")
        try:
            message = strict_json(text.decode("utf-8", "strict"))
            if isinstance(message, dict) and message.get("protocol") != PROTOCOL:
                raise Rejected("wrong_protocol")
            MESSAGE.validate(message)
        except (ValueError, ValidationError) as error:
            raise Rejected("invalid_message") from error
        if any(message[key] != value for key, value in self.identity.items()):
            raise Rejected("receiver_mismatch")
        issued, expires = message["issued_at"], message["expires_at"]
        if not 1 <= expires - issued <= LIFETIME or issued > now + TOLERANCE:
            raise Rejected("invalid_time")
        if expires <= now:
            raise Rejected("expired")
        if now < self.clock_high_water:
            raise Rejected("clock_rollback")
        retained = {key: end for key, end in self.seen.items() if end + TOLERANCE > now}
        if message["offer_id"] in retained:
            raise Rejected("duplicate")
        if len(retained) >= MAX_RETAINED:
            raise Rejected("too_many_offers")
        offer, offer_expires = check_offer(message["offer"])
        if offer_expires != expires:
            raise Rejected("invalid_offer")
        if self.pending and self.on_screen and now < self.pending["expires_at"]:
            raise Rejected("busy")
        self.seen = {**retained, message["offer_id"]: expires}
        self.clock_high_water = now
        self.pending = message
        self.on_screen = False
        return {"address": offer["url"], "tunnel": offer.get("tunnel"), "code": certificate_code(offer)}

    def lock(self):
        self.locked, self.pending, self.on_screen = True, None, False

    def confirm(self, now):
        """The owner agreed. Return the text for the existing pairing code."""
        message, self.pending, self.on_screen = self.pending, None, False
        if self.locked or message is None:
            raise Rejected("nothing_to_confirm")
        if now < self.clock_high_water:
            raise Rejected("clock_rollback")
        if now >= message["expires_at"]:
            raise Rejected("expired")
        if any(message[key] != value for key, value in self.identity.items()):
            raise Rejected("receiver_mismatch")
        return message["offer"]


def compact(value):
    return json.dumps(value, separators=(",", ":")).encode()


def change(base, case):
    value = {**base, **case.get("set", {})}
    value.pop(case.get("remove"), None)
    return compact(value).decode()


def rejected(operation, expected, name):
    try:
        operation()
    except Rejected as error:
        assert str(error) == expected, f"{name}: expected {expected}, got {error}"
    else:
        raise AssertionError(f"{name}: accepted")


def load_v4():
    spec = importlib.util.spec_from_file_location(
        "encrypted_push_v4", ROOT.parents[1] / "encrypted-push/v4/tools/conformance.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rejected_by_v4(plaintext):
    """The event check of a phone that does not know backup-offer/v1."""
    v4 = load_v4()
    try:
        v4.validate("event", plaintext)
    except (ValueError, ValidationError):
        return True
    return False


def main():
    line = (FIXTURES / "offer.json").read_text().removesuffix("\n")
    cases = json.loads((FIXTURES / "offer-cases.json").read_text())
    now = cases["now"]
    assert sender_check(line, now) == cases["expires_at"]
    assert certificate_code(json.loads(line)) == cases["certificate_code"]
    for case in cases["cases"]:
        text = case["raw"].replace("$OFFER", line) if "raw" in case else change(json.loads(line), case)
        run = lambda: sender_check(text, case.get("now", now))
        rejected(run, case["error"], case["name"]) if case["error"] else run()

    base = json.loads((FIXTURES / "message.json").read_text())
    assert base["offer"] == line, "the message must carry Barkup's line unchanged"
    identity = [base[key] for key in ("receiver_id", "instance", "subscription_epoch", "import_id")]
    padded = compact(base).ljust(PADDED, b" ")
    assert rejected_by_v4(padded), "an older phone must refuse this message"
    messages = json.loads((FIXTURES / "message-cases.json").read_text())["cases"]
    for case in messages:
        text = case["raw"].replace("$MESSAGE", compact(base).decode()) if "raw" in case else change(base, case)
        phone = Phone(*identity)
        run = lambda: phone.receive(text.encode(), case.get("now", now))
        if case["error"]:
            rejected(run, case["error"], case["name"])
            assert phone.pending is None and not phone.seen and not phone.clock_high_water, case["name"]
        else:
            run()

    phone = Phone(*identity)
    assert phone.receive(padded, now)["code"] == cases["certificate_code"]
    assert phone.confirm(now + 5) == line
    rejected(lambda: phone.confirm(now + 5), "nothing_to_confirm", "second confirmation")
    rejected(lambda: phone.receive(padded, now + 5), "duplicate", "repeated push")
    rejected(lambda: phone.receive(padded, now - 1), "clock_rollback", "clock set back")
    other = {**base, "offer_id": "99999999-9999-4999-8999-999999999999"}
    phone.receive(compact(other), now + 6)
    phone.on_screen = True
    third = compact({**base, "offer_id": "99999999-9999-4999-8999-999999999998"})
    rejected(lambda: phone.receive(third, now + 7), "busy", "swap behind an open prompt")
    rejected(lambda: phone.confirm(base["expires_at"]), "expired", "late confirmation")
    phone.receive(third, now + 8)
    phone.lock()
    rejected(lambda: phone.receive(padded, now + 9), "locked", "locked app")
    phone.locked = False
    rejected(lambda: phone.confirm(now + 9), "nothing_to_confirm", "prompt kept across a lock")
    phone = Phone(*identity)
    for number in range(MAX_RETAINED):
        phone.receive(compact({**base, "offer_id": f"00000000-0000-4000-8000-{number:012x}"}), now)
    rejected(lambda: phone.receive(padded, now), "too_many_offers", "flood")
    phone = Phone(*identity)
    phone.receive(padded, now)
    phone.identity["subscription_epoch"] += 1
    rejected(lambda: phone.confirm(now), "receiver_mismatch", "receiver replaced before confirmation")

    # The largest offer Barkup and Pack can make: eight routes and a tunnel.
    label = "a" * 63
    largest = json.loads(line)
    largest["routes"] = [f"https://100.127.255.{n}:18083" for n in range(248, 256)]
    largest.update(url=largest["routes"][0], tunnel=f"https://{label}.{label}.{label}.{'a' * 61}:65535")
    text = compact(largest).decode()
    sender_check(text, now)
    size = len(compact({**base, "instance": "i" * 128, "subscription_epoch": 2 ** 53 - 1, "offer": text}))
    assert size <= MAX_JSON
    print(f"PASS {PROTOCOL}: {len(cases['cases'])} offer cases, {len(messages)} message cases, 12 phone state checks; "
          f"largest offer {len(text)} bytes in {size} of {MAX_JSON} bytes")


if __name__ == "__main__":
    main()
