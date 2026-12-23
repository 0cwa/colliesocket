#!/usr/bin/env python3
"""Exercise a real Signal envelope -> encrypted HTTP push using loopback fakes.

Build with `cargo build --locked --features test-signal`, then run
`python3 tests/signal_e2e.py`. The existing independent Python/OpenSSL verifier
decrypts the captured push. No CLI wake command or direct queue insert is used.
Only temporary TLS keys and public synthetic enrollment keys are used.
"""

import argparse
import base64
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import queue
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from fake_signal import (
    FakeProvisioning, FakeSignal, FakeSignalError, create_tls_material, signal_envelope,
)
from server_cli import (
    ACCOUNT, ENDPOINT_PATH, NOT_RUN, OTHER_ACCOUNT, PASSWORD, ROOT, CheckFailure, Harness, Provider,
    compact, encoded, fresh_port, private_file, require,
    load_contract,
)

PAIR_FRAME_PREFIX = b"COLLIESOCKET-PAIR\0\x01"
VAPID_PRIVATE = "DSqYuWchrB6yIMYJtidvqANeRQic4uWy34afzZRsZnI"


def event_key_id(enrollment):
    """Independently derive the canonical v3 control-key identity."""
    account = uuid.UUID(enrollment["account_id"]).bytes
    device = enrollment["device_id"].to_bytes(4, "big")
    instance = enrollment["subscription"]["instance"].encode("ascii")
    control_key = base64.urlsafe_b64decode(
        enrollment["control_key"] + "=" * (-len(enrollment["control_key"]) % 4)
    )
    message = (
        b"COLLIESOCKET-EVENT-KEY-ID\0\x03"
        + account
        + device
        + len(instance).to_bytes(2, "big")
        + instance
    )
    digest = hmac.new(control_key, message, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def pairing_account_tag(server_public_key, session_id, bridge_device_id, account_id):
    """Independently compute the transport-3 add_receiver account_tag."""
    key = base64.urlsafe_b64decode(server_public_key + "=" * (-len(server_public_key) % 4))
    require(len(key) == 32, "server_public_key must be 32 bytes")
    message = (
        b"colliesocket-pairing-account-check-v1\x00"
        + uuid.UUID(session_id).bytes
        + bridge_device_id.to_bytes(4, "big")
        + uuid.UUID(account_id).bytes
    )
    require(len(message) == 74, "account_tag message must be 74 bytes")
    digest = hmac.new(key, message, hashlib.sha256).digest()[:16]
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


class Listener:
    """One `pairing listen-signal` process; JSON-line events are read with deadlines."""

    def __init__(self, harness, config, *arguments):
        self.harness = harness
        self.process = subprocess.Popen(
            [str(harness.binary), "--config", str(config), "pairing", "listen-signal",
             "--host-label", "Collie lab", "--cancel-on-stdin-close", *arguments],
            cwd=harness.directory, env=harness.env, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.lines = queue.Queue()
        self.stdout = []
        self.stderr = []
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=lambda: self.stderr.extend(self.process.stderr), daemon=True).start()

    def _read_stdout(self):
        for line in self.process.stdout:
            self.stdout.append(line)
            self.lines.put(line)
        self.lines.put(None)

    def event(self, expected, timeout=20):
        """Return the next event, which must be of the expected kind."""
        try:
            line = self.lines.get(timeout=timeout)
        except queue.Empty as failure:
            raise CheckFailure(f"{self.harness.stage}: no {expected} event from listen-signal") from failure
        require(line is not None, f"{self.harness.stage}: listen-signal exited before its {expected} event")
        value = json.loads(line)
        require(isinstance(value, dict) and value.get("event") == expected,
                f"{self.harness.stage}: expected a {expected} event, received {value.get('event')}")
        return value

    def cancel(self):
        """Close stdin, which --cancel-on-stdin-close turns into a cancellation."""
        self.process.stdin.close()

    def finish(self, returncode):
        """Require a prompt exit with the documented code and keep the output for redaction checks."""
        try:
            observed = self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            observed = None
        self.close()
        require(observed == returncode, f"{self.harness.stage}: listen-signal exited with {observed}")
        require(self.lines.get(timeout=5) is None, f"{self.harness.stage}: listen-signal printed after its result")

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=5)
        self.harness.outputs.extend([b"".join(self.stdout), b"".join(self.stderr)])


class SignalHarness(Harness):
    """Trace synthetic envelopes through the real worker to independently decrypted pushes."""

    def start_signal_worker(self, signal, ca_path=None, legacy_wake_until=0, **overrides):
        """Launch the real worker against the fake WSS peer with captured trace logs."""
        config = self.make_config(
            push_only=False, webserver=False, ready_port=fresh_port(),
            test_signal_url=signal.url, test_signal_ca=str(ca_path or signal.ca_path),
            legacy_wake_until=legacy_wake_until, **overrides,
        )
        self.worker_config = config
        stdout = (self.directory / f"worker-{self.config_serial}.stdout").open("w+b")
        stderr = (self.directory / f"worker-{self.config_serial}.stderr").open("w+b")
        self.worker_files = (stdout, stderr)
        self.worker = subprocess.Popen(
            [str(self.binary), "--config", str(config), "server"],
            cwd=self.directory, env=self.env, stdin=subprocess.DEVNULL,
            stdout=stdout, stderr=stderr,
        )

    def require_no_push(self, timeout=1.25):
        """Observe a quiet provider window, an empty queue and a live server process."""
        try:
            self.provider.requests.get(timeout=timeout)
        except queue.Empty:
            pass
        else:
            raise CheckFailure("unexpected push from a non-waking Signal input")
        require(self.queued() == 0, "non-waking input left a queued encrypted push")
        require(self.worker.poll() is None, "Signal worker exited unexpectedly")

    def event_ids(self):
        """Read the durable ledger, whose IDs survive removal from the send queue."""
        return {row[0] for row in self.rows("SELECT event_id FROM encrypted_push_event_ids")}

    @staticmethod
    def barrier(signal):
        """Wait for a later nonurgent ACK to establish ordered processing of earlier input."""
        # The server processes requests in order. ACKing this later nonurgent
        # envelope proves processing of the preceding input has completed.
        signal.wait_ack(signal.send_envelope(signal_envelope(urgent=False)))

    def require_suppressed(self, signal, envelope):
        """Prove an acknowledged input creates neither a durable event nor a provider POST."""
        previous = self.event_ids()
        signal.wait_ack(signal.send_envelope(envelope))
        self.barrier(signal)
        self.require_no_push()
        # The durable ID ledger outlives queue consumption, so a worker cannot
        # hide an incorrectly enqueued event by discarding it before inspection.
        require(self.event_ids() == previous, "non-waking input recorded a durable event ID")

    def send_wake(self, signal, envelope, request_id=None, accepted=True):
        """Correlate one envelope with one new ledger ID and its decrypted provider event."""
        previous = self.event_ids()
        sent_at = int(time.time())
        signal.wait_ack(signal.send_envelope(envelope, request_id=request_id))
        self.barrier(signal)
        created = self.event_ids() - previous
        require(len(created) == 1, "Signal envelope did not record exactly one new durable event")
        event_id = created.pop()
        return event_id, self.capture_signal_wake(sent_at, event_id, accepted=accepted)

    def capture_signal_wake(self, sent_at, expected_event_id, accepted=True):
        """Verify encrypted transport, v1 event fields and bounded provider acceptance."""
        path, headers, body = self.provider.take(timeout=8)
        require(path == ENDPOINT_PATH, "Signal wake reached the wrong provider endpoint")
        require(len(body) == 4096, "Signal wake is not a fixed-size encrypted push")
        require(headers.get("content-type") == "application/octet-stream", "Signal wake lacks binary media type")
        require(headers.get("content-encoding") == "aes128gcm", "Signal wake lacks encrypted content encoding")
        require(headers.get("content-length") == "4096", "Signal wake has incorrect Content-Length")
        require(headers.get("urgency") == "normal" and "topic" not in headers,
                "Signal wake exposed unexpected clear routing metadata")
        require(1 <= int(headers.get("ttl", "0")) <= 300, "Signal wake has unbounded provider TTL")
        for marker in [PASSWORD, self.metadata["auth"], self.metadata["p256dh"], ACCOUNT,
                       "cli-fixture-instance", "SYNTHETIC-SIGNAL-CONTENT-CANARY"]:
            require(marker not in json.dumps(headers) and marker.encode() not in body,
                    "Signal wake exposed private material outside encryption")
        # This verifier derives RFC 8291 keys with Python/OpenSSL, independently
        # of the Rust sender. It checks the record framing and AES-GCM tag too.
        plaintext = self.checker.decrypt(body, self.private, self.auth)
        encoded_event = plaintext.rstrip(b" ")
        require(len(plaintext) == 3993 and len(encoded_event) <= 3072
                and plaintext == encoded_event.ljust(3993, b" "),
                "Signal wake violated fixed application padding")
        event = json.loads(encoded_event)
        require(set(event) == {"version", "event_id", "instance", "subscription_epoch", "kind", "issued_at", "expires_at"},
                "Signal wake has an unexpected event schema")
        require(type(event["version"]) is int and event["version"] == 1
                and type(event["subscription_epoch"]) is int and event["subscription_epoch"] == 1,
                "Signal wake has the wrong contract version or enrollment epoch")
        require(event["instance"] == "cli-fixture-instance" and event["kind"] == "wake",
                "Signal envelope did not produce the enrolled instance's wake event")
        require(event["event_id"] == expected_event_id,
                "captured Signal wake does not match the newly recorded durable event")
        event_id = uuid.UUID(event["event_id"])
        require(event_id.version == 4 and str(event_id) == event["event_id"],
                "Signal wake event ID is not canonical UUIDv4")
        require(type(event["issued_at"]) is int and type(event["expires_at"]) is int,
                "Signal wake timestamps are not JSON integers")
        require(sent_at <= event["issued_at"] <= int(time.time()),
                "wake timestamp is outside the Signal envelope delivery window")
        require(event["expires_at"] - event["issued_at"] == 300,
                "Signal wake lifetime differs from the contract")
        if accepted:
            deadline = time.monotonic() + 5
            while self.queued() and time.monotonic() < deadline:
                time.sleep(0.02)
            require(self.queued() == 0 and self.current()["state"] == "active",
                    "provider acceptance did not finish the encrypted wake attempt")
        return body

    def capture_v3_provider_request(
        self, enrollment, sent_at, expected_event_id, expected_kind, expected_code=None
    ):
        """Decrypt one actual provider POST and verify its v3 import/key identity."""
        path, headers, body = self.provider.take(timeout=5)
        require(path == ENDPOINT_PATH, "v3 event reached the wrong provider endpoint")
        require(len(body) == 4096, "v3 event is not a fixed-size encrypted push")
        require(body[20] == 65 and body[21] == 4, "v3 event has invalid sender-key framing")
        require(headers.get("content-type") == "application/octet-stream",
                "v3 event lacks binary media type")
        require(headers.get("content-encoding") == "aes128gcm",
                "v3 event lacks encrypted content encoding")
        require(headers.get("content-length") == "4096", "v3 event has incorrect Content-Length")
        require(headers.get("urgency") == "normal" and "topic" not in headers,
                "v3 event exposed unexpected clear routing metadata")
        require(1 <= int(headers.get("ttl", "0")) <= 300,
                "v3 event has unbounded provider TTL")
        clear_headers = json.dumps(headers)
        expected_key_id = event_key_id(enrollment)
        for marker in [
            PASSWORD,
            enrollment["account_id"],
            enrollment["password"],
            enrollment["subscription"]["instance"],
            enrollment["subscription"]["p256dh"],
            enrollment["subscription"]["auth"],
            enrollment["control_key"],
            expected_key_id,
        ]:
            require(marker not in clear_headers and marker.encode() not in body,
                    "v3 event exposed private material outside encryption")

        auth = self.checker.b64(enrollment["subscription"]["auth"])
        plaintext = self.checker.decrypt(body, self.private, auth)
        encoded_event = plaintext.rstrip(b" ")
        require(len(plaintext) == 3993 and len(encoded_event) <= 3072
                and plaintext == encoded_event.ljust(3993, b" "),
                "v3 event violated fixed application padding")
        event = json.loads(encoded_event)
        required = {
            "version", "event_id", "instance", "subscription_epoch", "kind",
            "issued_at", "expires_at", "key_id", "import_id",
        }
        if expected_kind == "status":
            required.add("code")
        require(set(event) == required, "v3 event has an unexpected schema")
        require(type(event["version"]) is int and event["version"] == 3
                and type(event["subscription_epoch"]) is int
                and event["subscription_epoch"] == enrollment["subscription"]["subscription_epoch"],
                "v3 event has the wrong version or enrollment epoch")
        require(event["instance"] == enrollment["subscription"]["instance"]
                and event["kind"] == expected_kind,
                "v3 event has the wrong instance or kind")
        require(event["event_id"] == expected_event_id,
                "decrypted v3 event differs from its durable event ID")
        event_uuid = uuid.UUID(event["event_id"])
        import_uuid = uuid.UUID(event["import_id"])
        require(event_uuid.version == 4 and str(event_uuid) == event["event_id"],
                "v3 event ID is not canonical UUIDv4")
        require(import_uuid.version == 4
                and event["import_id"] == enrollment["request_id"],
                "v3 event does not identify the imported request")
        require(event["key_id"] == expected_key_id,
                "v3 event key identity does not match the imported control key/context")
        if expected_code is not None:
            require(event["code"] == expected_code, "v3 status code differs from expectation")
        require(type(event["issued_at"]) is int and type(event["expires_at"]) is int,
                "v3 event timestamps are not JSON integers")
        require(sent_at <= event["issued_at"] <= int(time.time()),
                "v3 event timestamp is outside the import/wake window")
        require(event["expires_at"] - event["issued_at"] == 300,
                "v3 event lifetime differs from the contract")

        deadline = time.monotonic() + 5
        while self.queued() and time.monotonic() < deadline:
            time.sleep(0.02)
        require(self.queued() == 0 and self.current()["state"] == "active",
                "provider acceptance did not finish the v3 event attempt")
        self.captured_v3_bodies.append({
            "kind": expected_kind,
            "code": event.get("code"),
            "body_base64": base64.b64encode(body).decode("ascii"),
            "body_length": len(body),
            "body_sha256": hashlib.sha256(body).hexdigest(),
            "event": event,
            "transport": {
                "headers": {
                    name: headers[name]
                    for name in ("content-type", "content-encoding", "content-length", "urgency", "ttl")
                    if name in headers
                },
            },
        })
        return body, event

    def send_v3_wake(self, signal, enrollment):
        """Have the real Signal worker queue and deliver one identity-bound v3 wake."""
        previous = self.event_ids()
        sent_at = int(time.time())
        signal.wait_ack(signal.send_envelope(
            signal_envelope(urgent=True), request_id=(1 << 40) + 3
        ))
        self.barrier(signal)
        created = self.event_ids() - previous
        require(len(created) == 1, "v3 Signal wake did not record exactly one event ID")
        event_id = created.pop()
        return self.capture_v3_provider_request(
            enrollment, sent_at, event_id, "wake"
        )

    def v3_private_import_and_worker_events(self):
        """Exercise import status and Signal wake through real encrypted HTTP sends."""
        self.stage = "synthetic v3 private import and worker delivery"
        current = self.current()
        require(current["state"] == "active" and current["subscription_epoch"] == 1,
                "v3 test did not begin from the active v1 fixture")
        enrollment = json.loads(json.dumps(self.enrollment))
        control_key = bytes(range(32))
        enrollment.update(
            enrollment_version=3,
            request_id=str(uuid.uuid4()),
            import_seq=1,
            control_key=base64.urlsafe_b64encode(control_key).rstrip(b"=").decode("ascii"),
        )
        enrollment["subscription"].update(
            subscription_epoch=current["subscription_epoch"] + 1,
            supported_event_versions=[1, 2, 3],
        )
        expected_key_id = event_key_id(enrollment)
        self.captured_v3_bodies = []
        self.v3_control_key = enrollment["control_key"]
        self.stage = "v3 private import receipt and enrollment_imported queue"
        sent_at = int(time.time())
        receipt = self.import_value(enrollment)
        require(receipt["enrollment_version"] == 3
                and receipt["request_id"] == enrollment["request_id"]
                and receipt["subscription_epoch"] == 2
                and receipt["selected_event_version"] == 3
                and receipt["status"] == "accepted"
                and receipt["replayed"] is False,
                "v3 private import returned an unexpected receipt")
        require("key_id" not in receipt and "import_seq" not in receipt,
                "v3 import receipt exposed internal key or sequence metadata")
        queued_events = self.rows(
            "SELECT event_id FROM encrypted_push_queue WHERE account_id=?", (ACCOUNT,)
        )
        ledger_count = self.rows(
            "SELECT count(*) FROM encrypted_push_event_ids WHERE account_id=?", (ACCOUNT,)
        )[0][0]
        require(len(queued_events) == 1 and self.current()["event_version"] == 3,
                f"v3 import did not activate a single v3 status event (queued={len(queued_events)}, ledger={ledger_count})")
        status_event_id = queued_events[0][0]
        credentials = f"{ACCOUNT}.{enrollment['device_id']}:{PASSWORD}"

        with FakeSignal(self.directory / "v3-signal-tls", credentials) as signal:
            try:
                self.start_signal_worker(signal)
                signal.wait_connected()
                self.mark("real worker authenticates the synthetic Signal device after v3 private import")
                self.capture_v3_provider_request(
                    enrollment, sent_at, status_event_id, "status", "enrollment_imported"
                )
                self.mark("real worker sends encrypted enrollment_imported; independent decrypt matches import_id and HMAC key_id")
                self.require_no_push()

                self.stage = "authenticated Signal wake produces v3 encrypted provider request"
                _, wake_event = self.send_v3_wake(signal, enrollment)
                require(wake_event["key_id"] == expected_key_id
                        and wake_event["import_id"] == enrollment["request_id"],
                        "v3 wake did not retain the active import identity")
                self.mark("urgent Signal envelope produces an independently decrypted v3 wake with the active import identity")
                self.require_no_push()
            finally:
                self.stop_worker()

    def pair_receivers(self, config, targets, signal=None):
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        spec = importlib.util.spec_from_file_location(
            "pairing_signal_client", ROOT / "contracts/pairing/v1/tools/conformance.py")
        pairing = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pairing)
        fixture = ROOT / "contracts/encrypted-push/v4/fixtures/receiver.json"
        routes = []
        for letter, byte in targets:
            receiver = json.loads(fixture.read_text())
            path = f"/SYNTHETIC-SIGNAL-V4-{letter}"
            receiver.update(receiver_id=str(uuid.uuid4()), request_id=str(uuid.uuid4()),
                            control_key=encoded(bytes([byte] * 32)))
            receiver["subscription"].update(endpoint=self.provider.origin + path,
                                            p256dh=self.metadata["p256dh"],
                                            auth=encoded(bytes([byte] * 16)))
            offer = self.cli("pairing", "create", "--intent", "add_receiver",
                             "--account-id", ACCOUNT, "--host-label", "Signal receiver", config=config)
            client = X25519PrivateKey.generate()
            request = pairing.seal_request(offer, client, os.urandom(12), compact(receiver))
            if signal is None:
                response = self.cli("pairing", "submit", "--stdin", data=compact(request), config=config)
                require(pairing.open_receipt(offer, request, response, client)["receiver_id"] == receiver["receiver_id"],
                        "Signal receiver pairing returned the wrong ID")
            else:
                frame = PAIR_FRAME_PREFIX + compact(request)
                self.require_suppressed(signal, signal_envelope(content=frame, source_service_id=OTHER_ACCOUNT))
                signal.wait_ack(signal.send_envelope(signal_envelope(content=frame, source_service_id=ACCOUNT)))
                require(self.cli("pairing", "status", offer["session_id"], config=config)["state"] == "consumed",
                        "Signal pairing did not consume the receiver offer")
            routes.append((path, receiver))
        return routes

    def molly_primary(self):
        """One synthetic air-gapped Molly registration, no encrypted primary."""
        self.stage = "Molly air-gapped registration"
        policy = dict(molly_primary=True, allowed_uuids=[ACCOUNT], vapid_privkey=VAPID_PRIVATE)
        credentials = f"{ACCOUNT}.2:{PASSWORD}"

        def check_molly(request):
            path, headers, body = request
            require(path == ENDPOINT_PATH and body == b'{"urgent":true}'
                    and "content-encoding" not in headers, "unexpected Molly wake")

        with FakeSignal(self.directory / "molly-tls", credentials) as signal:
            config = self.make_config(**policy)
            line = f"connection add {ACCOUNT} 2 {PASSWORD} {self.provider.origin}{ENDPOINT_PATH}\n".encode()
            command = ("connection", "import-molly")
            self.cli(*command, data=line, error="molly_disabled")
            for override in (dict(allowed_uuids=["*"]), dict(allowed_uuids=[]),
                             dict(allowed_endpoints=["*"]), dict(webserver=True),
                             dict(legacy_wake_until=int(time.time()) + 60)):
                self.cli(*command, config=self.make_config(**(policy | override)), data=line,
                         plain_error="invalid_molly_policy")
            self.cli(*command, config=config, data=line.replace(ACCOUNT.encode(), OTHER_ACCOUNT.encode()),
                     error="invalid_enrollment")
            self.cli(*command, config=config, data=line + line, error="invalid_enrollment")
            self.cli(*command, config=config, data=line.replace(self.provider.origin.encode(), b"https://other.invalid"),
                     error="invalid_endpoint")
            self.mark("persistent Molly requires private input, explicit account and provider, and no webserver")
            qr = self.cli("qr-code", "molly-primary", config=config, raw=True)
            require(b"type=airgapped" in qr, "Molly QR was not air-gapped")
            self.cli("qr-code", "airgapped", config=config, error="legacy_disabled")
            self.cli(*command, config=config, data=line)
            check_molly(self.provider.take())
            self.cli(*command, config=config, data=line, error="epoch_conflict")
            self.stage = "replace Molly with identical credentials"
            offer = self.cli("pairing", "create", "--intent", "add_receiver", "--account-id", ACCOUNT,
                             "--host-label", "Mixed proof", config=config)
            self.pair_receivers(config, [("OLD", 70)])
            previous = self.rows("SELECT generation FROM receiver_bridges")
            states = self.cli("enrollment", "status", ACCOUNT, config=config)["enrollments"]
            require({row["mode"] for row in states} == {"molly_primary", "encrypted_v4"}
                    and ENDPOINT_PATH not in json.dumps(states), "incorrect mixed status or endpoint disclosure")
            self.cli(*command, "--replace", config=config, data=line)
            check_molly(self.provider.take())
            require(previous != self.rows("SELECT generation FROM receiver_bridges")
                    and not self.rows("SELECT 1 FROM push_receivers")
                    and not self.rows("SELECT 1 FROM receiver_push_queue")
                    and self.rows("SELECT state,private_key FROM pairing_sessions WHERE session_id=?",
                                  (offer["session_id"],)) == [("cancelled", None)],
                    "relink retained a receiver, queue, offer key or bridge identity")
            self.mark("identical relink rotates bridge identity and removes old receivers, offers and queued wakes")
            self.stage = "pair Collie receiver with Molly bridge"
            def check_collie(request, kind):
                target, headers, body = request
                require(target == path and headers.get("content-encoding") == "aes128gcm"
                        and len(body) == 4096, "incorrect Collie route or encryption")
                event = json.loads(self.checker.decrypt(body, self.private, auth))
                require(event["version"] == 4 and event["kind"] == kind
                        and event["receiver_id"] == receiver["receiver_id"]
                        and event["import_id"] == receiver["request_id"], "wrong Collie event")

            try:
                self.start_signal_worker(signal, **policy)
                signal.wait_connected()
                [(path, receiver)] = self.pair_receivers(config, [("MIXED", 71)], signal)
                auth = self.checker.b64(receiver["subscription"]["auth"])
                check_collie(self.provider.take(timeout=5), "status")
                self.mark("Molly bridge rejects a different Signal account and accepts sealed v4 pairing over Signal")
                self.stage = "one urgent Signal envelope to both routes"
                self.require_suppressed(signal, signal_envelope(urgent=False))

                def expect_both():
                    signal.wait_ack(signal.send_envelope(signal_envelope(urgent=True)))
                    first, second = self.provider.take(), self.provider.take()
                    if first[0] == path:
                        first, second = second, first
                    check_molly(first)
                    check_collie(second, "wake")
                    self.require_no_push()

                expect_both()
                self.mark("one urgent envelope produced exactly one generic Molly wake and one decrypted v4 wake")
                self.stage = "Molly endpoint unavailable"
                self.provider.respond_by_path[ENDPOINT_PATH] = lambda: 503
                try:
                    expect_both()
                finally:
                    del self.provider.respond_by_path[ENDPOINT_PATH]
                self.mark("Molly endpoint HTTP 503 did not suppress the encrypted Collie wake")
                self.stage = "revoke Collie while Molly stays active"
                self.cli("enrollment", "revoke", "--account-id", ACCOUNT,
                         "--receiver-id", receiver["receiver_id"], config=config)
                signal.wait_ack(signal.send_envelope(signal_envelope(urgent=True)))
                check_molly(self.provider.take(timeout=5))
                self.require_no_push()
                require(signal.connection_count == 1, "expected one Signal connection")
                self.mark("revoking Collie leaves Molly active on the same socket")
            finally:
                self.stop_worker()

        self.stage = "disable Molly wakes and restart"
        [(path, receiver)] = self.pair_receivers(config, [("STILL-ENCRYPTED", 72)])
        auth = self.checker.b64(receiver["subscription"]["auth"])
        with FakeSignal(self.directory / "disabled-molly-tls", credentials) as signal:
            try:
                self.start_signal_worker(signal, **(policy | {"molly_primary": False}))
                signal.wait_connected()
                check_collie(self.provider.take(), "status")
                signal.wait_ack(signal.send_envelope(signal_envelope(urgent=True)))
                check_collie(self.provider.take(), "wake")
                self.require_no_push()
                self.mark("disabling Molly on restart suppresses generic wakes and preserves encrypted delivery")
            finally:
                self.stop_worker()

        self.stage = "replace Molly credentials and endpoint"
        rotated = line.replace(PASSWORD.encode(), b"synthetic-new-password").replace(
            ENDPOINT_PATH.encode(), b"/SYNTHETIC-NEW-MOLLY")
        self.cli(*command, "--replace", config=config, data=rotated)
        require(self.provider.take()[0] == "/SYNTHETIC-NEW-MOLLY", "replacement woke the old endpoint")
        self.cli("connection", "remove", ACCOUNT, config=config)
        require(not self.rows("SELECT 1 FROM receiver_bridges") and not self.rows("SELECT 1 FROM connections"),
                "removed Molly credentials remain")
        require(all(marker not in output for output in self.outputs for marker in
                    (PASSWORD.encode(), ENDPOINT_PATH.encode(), b"synthetic-new-password", b"/SYNTHETIC-NEW-MOLLY")),
                "mixed registration exposed private material")
        self.mark("credential rotation, removal and trace redaction")

    def remote_offer_over_signal(self, signal, revoked, receiver):
        """The running worker pairs a phone from Signal and then needs only its own address."""
        contract = load_contract("remote-control/v2")
        owner = contract.Owner(bytes([97] * 32))
        path = "/SYNTHETIC-REMOTE-SIGNAL"
        offer = self.remote_offer(contract, path, 1)

        def deliver(value, sender, key):
            frame = contract.sealed_offer(value, sender["device_id"], sender["receiver_id"],
                                          self.checker.b64(key), os.urandom(12))
            self.require_suppressed(signal, signal_envelope(content=frame, urgent=True))

        def phones():
            return self.cli("remote", "list", config=self.worker_config)["phones"]

        deliver(offer, receiver, revoked["control_key"])
        deliver(offer, revoked, revoked["control_key"])
        other = self.remote_offer(contract, path, 1, account=OTHER_ACCOUNT)
        frame = contract.sealed_offer({**other, "account_id": ACCOUNT}, receiver["device_id"],
                                      receiver["receiver_id"], self.checker.b64(receiver["control_key"]), os.urandom(12))
        self.require_suppressed(signal, signal_envelope(content=frame, urgent=True))
        require(phones() == [], "an offer with the wrong key, a revoked receiver or a changed account was stored")
        deliver(offer, receiver, receiver["control_key"])
        require([phone["state"] for phone in phones()] == ["waiting"], "the Signal offer is not waiting for the owner")
        target = ("--installation-id", offer["installation_id"])
        self.cli("remote", "approve", *target, "--fingerprint", phones()[0]["fingerprint"], config=self.worker_config)
        require(b"confirmed_sequence" in self.capture_remote(path)[1], "the worker did not confirm the pairing")
        now = int(time.time())
        command_id, erase = owner.command(offer, "erase", now)
        self.cli("remote", "send", *target, "--stdin", data=encoded(erase).encode(), config=self.worker_config)
        received = contract.Phone(offer).receive(self.capture_remote(path)[1], now)
        require(received == {"action": "erase", "command_id": command_id}, "the phone refused the erase")
        self.cli("remote", "remove", *target, config=self.worker_config)
        require(all(marker.encode() not in output for marker in (path, offer["pairing_secret"]) for output in self.outputs),
                "remote pairing over Signal logged an address or secret")
        self.mark("a sealed Signal offer pairs a phone without waking it; forged offers are ignored and the worker confirms and erases")

    def receiver_control_and_wake(self):
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        self.stage = "Signal v4 receiver rotation and revocation"
        config = self.make_config(vapid_privkey=VAPID_PRIVATE)
        routes = self.pair_receivers(config, [("A", 71), ("B", 72)])
        (path_a, a), (path_b, b) = routes
        rotated_path = "/SYNTHETIC-SIGNAL-V4-ROTATED"
        rotated_auth = bytes([73] * 16)

        def capture(expected, kind, code=None):
            events = {}
            for _ in expected:
                path, headers, body = self.provider.take(timeout=5)
                require(path in expected and path not in events, "Signal missed or repeated a receiver")
                require(headers.get("content-encoding") == "aes128gcm", "Signal sent an unencrypted receiver event")
                receiver, auth, epoch = expected[path]
                event = json.loads(self.checker.decrypt(body, self.private, auth))
                require(event["kind"] == kind and event.get("code") == code, "unexpected Signal receiver event")
                if receiver is None:
                    require(event["version"] == 3 and event["subscription_epoch"] == 2,
                            "v4 control changed the v3 primary")
                else:
                    require(event["version"] == 4 and event["receiver_id"] == receiver["receiver_id"]
                            and event["subscription_epoch"] == epoch and event["import_id"] == receiver["request_id"],
                            "Signal event disagrees with the target's receiver state")
                    if path == rotated_path:
                        try:
                            self.checker.decrypt(body, self.private, self.checker.b64(a["subscription"]["auth"]))
                        except InvalidTag:
                            pass
                        else:
                            raise CheckFailure("rotated receiver ciphertext accepted the old auth secret")
                events[path] = event["event_id"]
            require(len(set(events.values())) == len(events), "Signal fan-out reused an event ID")

        a_target = (a, self.checker.b64(a["subscription"]["auth"]), 1)
        b_target = (b, self.checker.b64(b["subscription"]["auth"]), 1)
        legacy_target = (None, self.auth, 2)

        def control(signal, epoch, key):
            header = (b"COLLIESOCKET-CTRL\x04" + uuid.UUID(ACCOUNT).bytes
                      + a["device_id"].to_bytes(4, "big") + uuid.UUID(a["receiver_id"]).bytes
                      + epoch.to_bytes(8, "big"))
            nonce = os.urandom(12)
            payload = {"endpoint": self.provider.origin + rotated_path,
                       "p256dh": self.metadata["p256dh"], "auth": encoded(rotated_auth)}
            frame = header + nonce + AESGCM(self.checker.b64(key)).encrypt(nonce, compact(payload), header)
            signal.wait_ack(signal.send_envelope(signal_envelope(content=frame, urgent=True)))
            self.barrier(signal)

        def wake(signal):
            signal.wait_ack(signal.send_envelope(signal_envelope(urgent=True)))
            self.barrier(signal)

        credentials = f"{ACCOUNT}.{self.enrollment['device_id']}:{PASSWORD}"
        with FakeSignal(self.directory / "v4-signal-tls", credentials) as signal:
            try:
                self.start_signal_worker(signal)
                signal.wait_connected()
                capture({path_a: a_target, path_b: b_target}, "status", "enrollment_imported")
                control(signal, 2, b["control_key"])
                self.require_no_push()
                wake(signal)
                capture({ENDPOINT_PATH: legacy_target, path_a: a_target, path_b: b_target}, "wake")
                control(signal, 3, a["control_key"])
                rotated_target = (a, rotated_auth, 3)
                capture({rotated_path: rotated_target}, "status", "subscription_updated")
                self.require_no_push()
                wake(signal)
                capture({ENDPOINT_PATH: legacy_target, rotated_path: rotated_target, path_b: b_target}, "wake")
                self.mark("real Signal wake fans out to v3 and both v4 receivers; wrong receiver key is silent and authenticated control rotates only its route")
                self.cli("enrollment", "revoke", "--account-id", ACCOUNT, "--receiver-id", a["receiver_id"])
                control(signal, 4, a["control_key"])
                self.require_no_push()
                wake(signal)
                capture({ENDPOINT_PATH: legacy_target, path_b: b_target}, "wake")
                self.require_no_push()
                self.mark("revoked control over Signal creates no wake or confirmation; legacy primary and remaining receiver keep delivering")
                self.remote_offer_over_signal(signal, a, b)
            finally:
                self.stop_worker()
        markers = [path_a, path_b, rotated_path, a["control_key"], b["control_key"], encoded(rotated_auth)]
        require(all(marker.encode() not in output for marker in markers for output in self.outputs),
                "v4 Signal trace contained an endpoint or key")

    @staticmethod
    def pairing_contract():
        spec = importlib.util.spec_from_file_location(
            "pairing_transport_client", ROOT / "contracts/pairing/v1/tools/conformance.py")
        pairing = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pairing)
        return pairing

    def provisioning_pairing_transport(self):
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        self.stage = "pair_bridge over a fake Signal provisioning socket"
        pairing = self.pairing_contract()
        contract = ROOT / "contracts/pairing/v1"
        database = self.directory / "provisioning-state" / "state.db"
        enrollment = json.loads((ROOT / "contracts/encrypted-push/v3/fixtures/enrollment-keyed-v3.json").read_text())
        enrollment.update(account_id=OTHER_ACCOUNT, password="SYNTHETIC-PROVISIONING-PASSWORD-CANARY")
        enrollment["subscription"]["endpoint"] = self.provider.origin + "/SYNTHETIC-PROVISIONING-ENDPOINT"

        def seal(offer, value):
            client = X25519PrivateKey.generate()
            return pairing.seal_request(offer, client, os.urandom(12), compact(value)), client

        def state(config, session):
            return self.cli("pairing", "status", session, config=config)["state"]

        unused_ca, _, _ = create_tls_material(self.directory / "unused-provisioning-ca")
        unreachable = self.make_config(
            db=str(database), vapid_privkey=VAPID_PRIVATE, test_signal_ca=str(unused_ca),
            test_signal_url=f"wss://127.0.0.1:{fresh_port()}/v1/websocket/")
        self.cli("migrate", config=unreachable)
        listener = Listener(self, unreachable)
        try:
            require(listener.event("result") == {"event": "result", "ok": False, "error": "signal_unavailable"},
                    "unreachable Signal did not end with signal_unavailable")
            listener.finish(1)
        finally:
            listener.close()
        require(self.rows("SELECT count(*) FROM pairing_sessions", database=database) == [(0,)],
                "a session was created without a Signal provisioning address")
        self.mark("unreachable Signal provisioning ends with signal_unavailable before any pairing session exists")

        offer_keys = {"event", "intent", "session_id", "expires_at", "offer_json",
                      "signal_provisioning_uuid", "qr_payload"}
        with FakeProvisioning(self.directory / "provisioning-tls") as signal:
            config = self.make_config(db=str(database), vapid_privkey=VAPID_PRIVATE,
                                      test_signal_url=signal.url, test_signal_ca=str(signal.ca_path))
            listener = Listener(self, config)
            try:
                signal.wait_connected()
                announced = listener.event("offer")
                signal.wait_ack(signal.address_request_ids[-1])
                offer = json.loads(announced["offer_json"])
                session = offer["session_id"]
                address = signal.addresses[-1]
                require(set(announced) == offer_keys and announced["intent"] == "pair_bridge"
                        and announced["session_id"] == session and announced["expires_at"] == offer["expires_at"]
                        and announced["signal_provisioning_uuid"] == address,
                        "provisioning offer event fields differ from the interface")
                require(announced["qr_payload"] == '{"collie_pairing_transport":2,"signal_provisioning_uuid":'
                        + json.dumps(address) + ',"offer":' + announced["offer_json"] + "}",
                        "QR payload does not wrap the exact offer bytes")
                pairing.validate("offer", announced["offer_json"].encode(), {"offer": pairing.schema(contract, "offer")})
                require(state(config, session) == "active", "announced session is not active")
                self.mark("listen-signal announces the exact pairing/v1 offer with Signal's provisioning address in a transport-2 QR payload")

                def next_address(previous):
                    signal.wait_connected()
                    rotated = listener.event("offer")
                    signal.wait_ack(signal.address_request_ids[-1])
                    require(rotated["signal_provisioning_uuid"] == signal.addresses[-1] != previous
                            and rotated["offer_json"] == announced["offer_json"]
                            and rotated["session_id"] == session,
                            "a new provisioning address did not re-announce the same offer")
                    return rotated["signal_provisioning_uuid"]

                signal.expire()
                address = next_address(address)
                self.mark("Signal's provisioning timeout rotates to a new address for the same offer")

                request, client = seal(offer, enrollment)
                forged, _ = seal({**offer, "host_label": "Other lab"}, enrollment)
                for body, status, code in [
                    (b" " * 11265, 413, "input_too_large"),
                    (compact(forged), 200, "invalid_envelope"),
                    (compact({**request, "intent": "add_receiver"}), 200, "unsupported_intent"),
                    (compact({**request, "session_id": str(uuid.uuid4())}), 200, "invalid_session"),
                ]:
                    response = signal.wait_response(signal.deliver(body))
                    require(response.get(2) == status, "provisioning message acknowledgement status differs")
                    require(listener.event("rejected") == {"event": "rejected", "session_id": session, "error": code},
                            f"relayed request was not rejected with {code}")
                    address = next_address(address)
                require(state(config, session) == "active", "a rejected relayed request closed the session")
                self.mark("oversize, unauthenticated, add_receiver and other-session relays are rejected with pairing codes; the session stays active under a new address")

                signal.wait_ack(signal.deliver(compact(request)))
                result = listener.event("result")
                listener.finish(0)
                require(set(result) == {"event", "ok", "session_id", "intent", "response"} and result["ok"] is True
                        and result["session_id"] == session and result["intent"] == "pair_bridge",
                        "accepted provisioning result differs from the interface")
                receipt = pairing.open_receipt(offer, request, result["response"], client)
                pairing.schema(pairing.V3, "response").validate(receipt)
                require(state(config, session) == "consumed", "accepted request did not consume the session")
                require(self.rows("SELECT count(*) FROM encrypted_push_queue", database=database) == [(1,)],
                        "accepted provisioning pairing did not queue one enrollment confirmation")
                self.mark("relayed sealed bytes reach pairing::submit; the authenticated receipt opens and the session is consumed")
            finally:
                listener.close()

        with FakeProvisioning(self.directory / "provisioning-cancel-tls") as signal:
            config = self.make_config(db=str(database), vapid_privkey=VAPID_PRIVATE,
                                      test_signal_url=signal.url, test_signal_ca=str(signal.ca_path))
            listener = Listener(self, config)
            try:
                session = listener.event("offer")["session_id"]
                listener.cancel()
                require(listener.event("result") == {"event": "result", "ok": False, "error": "cancelled",
                                                     "session_id": session}, "stdin close did not cancel")
                listener.finish(1)
            finally:
                listener.close()
            require(state(config, session) == "cancelled", "cancelled listener left its session open")
            self.mark("closing stdin cancels the session and ends with error cancelled")

            # A cancellation that cannot take the writer lock must not claim the session ended.
            listener = Listener(self, config)
            try:
                session = listener.event("offer")["session_id"]
                lock = sqlite3.connect(database, timeout=0, isolation_level=None)
                try:
                    lock.execute("BEGIN IMMEDIATE")
                    listener.cancel()
                    result = listener.event("result", timeout=90)
                finally:
                    lock.execute("ROLLBACK")
                    lock.close()
                require(result == {"event": "result", "ok": False, "error": "state_unavailable",
                                   "session_id": session}, "an unstored cancellation was reported as cancelled")
                listener.finish(1)
            finally:
                listener.close()
            require(state(config, session) == "active", "an unstored cancellation changed the session")
            self.cli("pairing", "cancel", session, config=config)
            self.mark("a cancellation blocked by the SQLite writer lock ends with state_unavailable; the session stays active")

            # A cancellation after another path consumed the session reports that instead,
            # at once and not as an expiry, even when the session would expire shortly after.
            listener = Listener(self, config, "--ttl-seconds", "4")
            try:
                offer = json.loads(listener.event("offer")["offer_json"])
                session = offer["session_id"]
                # A reaffirmation of the enrollment imported above.
                request, _ = seal(offer, {**enrollment, "request_id": str(uuid.uuid4()),
                                          "import_seq": enrollment["import_seq"] + 1})
                self.cli("pairing", "submit", "--stdin", config=config, data=compact(request))
                require(time.time() < offer["expires_at"], "the pasted request was not accepted before expiry")
                listener.cancel()
                cancelled = time.monotonic()
                require(listener.event("result") == {"event": "result", "ok": False, "error": "session_consumed",
                                                     "session_id": session},
                        "a cancellation after consumption was not reported as session_consumed")
                require(time.monotonic() - cancelled < 2, "a cancellation after consumption waited for expiry")
                listener.finish(1)
            finally:
                listener.close()
            require(state(config, session) == "consumed", "a late cancellation changed a consumed session")
            self.mark("a cancellation after a pasted request consumed a short session ends at once with session_consumed")
        markers = [enrollment["password"], enrollment["control_key"], "SYNTHETIC-PROVISIONING-ENDPOINT"]
        require(all(marker.encode() not in output for marker in markers for output in self.outputs),
                "provisioning pairing output exposed an enrollment secret")

    def bridge_pairing_transport(self):
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        self.stage = "add_receiver over the bridge's Signal socket"
        pairing = self.pairing_contract()
        receiver = json.loads((ROOT / "contracts/encrypted-push/v4/fixtures/receiver.json").read_text())
        path = "/SYNTHETIC-SIGNAL-PAIRED-RECEIVER"
        auth = bytes([92] * 16)
        receiver.update(receiver_id=str(uuid.uuid4()), request_id=str(uuid.uuid4()),
                        control_key=encoded(bytes([91] * 32)), label="Signal paired phone",
                        device_id=self.enrollment["device_id"])
        receiver["subscription"].update(endpoint=self.provider.origin + path,
                                        p256dh=self.metadata["p256dh"], auth=encoded(auth))
        arguments = ("--intent", "add_receiver", "--account-id", ACCOUNT)
        sessions = self.rows("SELECT count(*) FROM pairing_sessions")
        down = self.make_config(vapid_privkey=VAPID_PRIVATE, push_only=False, ready_port=fresh_port())
        listener = Listener(self, down, *arguments)
        try:
            require(listener.event("result") == {"event": "result", "ok": False, "error": "bridge_unavailable"},
                    "add_receiver without a running bridge did not end with bridge_unavailable")
            listener.finish(1)
        finally:
            listener.close()
        require(self.rows("SELECT count(*) FROM pairing_sessions") == sessions,
                "a session was created without a running bridge")
        self.mark("add_receiver without a running bridge ends with bridge_unavailable before any session exists")

        credentials = f"{ACCOUNT}.{self.enrollment['device_id']}:{PASSWORD}"
        listener = None
        sent_control_frames = 0

        def verify_and_send_bridge(signal, qr_payload, client_account_id, receiver_value):
            nonlocal sent_control_frames
            parsed = json.loads(qr_payload)
            transport = parsed["collie_pairing_transport"]
            offer_obj = parsed["offer"]
            if transport == 3:
                tag = parsed.get("account_tag", "")
                raw_tag = base64.urlsafe_b64decode(tag + "=" * (-len(tag) % 4))
                require(len(tag) == 22 and len(raw_tag) == 16 and encoded(raw_tag) == tag,
                        "transport-3 add_receiver QR omitted a canonical 22-char account_tag")
                expected_raw = base64.urlsafe_b64decode(
                    pairing_account_tag(
                        offer_obj["server_public_key"],
                        offer_obj["session_id"],
                        parsed["bridge_device_id"],
                        client_account_id,
                    ) + "=="
                )
                if not hmac.compare_digest(raw_tag, expected_raw):
                    return "account_mismatch"
            elif transport == 2:
                require("account_tag" not in parsed, "legacy transport-2 QR unexpectedly included account_tag")
            else:
                raise CheckFailure(f"unexpected add_receiver transport {transport}")
            client = X25519PrivateKey.generate()
            request = pairing.seal_request(offer_obj, client, os.urandom(12), compact(receiver_value))
            frame = PAIR_FRAME_PREFIX + compact(request)
            sent_control_frames += 1
            signal.wait_ack(signal.send_envelope(signal_envelope(content=frame, source_service_id=client_account_id)))
            return None

        with FakeSignal(self.directory / "pairing-signal-tls", credentials) as signal:
            try:
                self.start_signal_worker(signal, vapid_privkey=VAPID_PRIVATE)
                signal.wait_connected()
                deadline = time.monotonic() + 15
                while subprocess.run([str(self.binary), "--config", str(self.worker_config), "ready"],
                                     env=self.env, cwd=self.directory, capture_output=True).returncode != 0:
                    require(time.monotonic() < deadline, "Signal worker did not become ready")
                    time.sleep(0.2)
                listener = Listener(self, self.worker_config, *arguments)
                announced = listener.event("offer")
                offer = json.loads(announced["offer_json"])
                session = offer["session_id"]
                expected_tag = pairing_account_tag(
                    offer["server_public_key"], session, self.enrollment["device_id"], ACCOUNT
                )
                require(set(announced) == {"event", "intent", "session_id", "expires_at", "offer_json",
                                           "bridge_device_id", "account_tag", "qr_payload"}
                        and announced["intent"] == "add_receiver" and announced["session_id"] == session
                        and announced["bridge_device_id"] == self.enrollment["device_id"]
                        and announced["account_tag"] == expected_tag,
                        "add_receiver offer event fields differ from the interface")
                require(announced["qr_payload"] == '{"collie_pairing_transport":3,"bridge_device_id":'
                        + str(self.enrollment["device_id"]) + ',"signal_bridge_submit":true,"account_tag":'
                        + json.dumps(expected_tag) + ',"offer":'
                        + announced["offer_json"] + "}", "QR payload does not match transport-3 interface")
                require(ACCOUNT not in announced["qr_payload"].lower()
                        and OTHER_ACCOUNT not in announced["qr_payload"].lower(),
                        "transport-3 QR payload leaked raw account UUID")
                self.mark("listen-signal reports bridge_device_id, account_tag, and a transport-3 QR payload without raw ACI")

                # Case 1: Wrong account sharing bridge_device_id=2 rejects pre-send with zero Signal frames.
                frames_before = sent_control_frames
                require(verify_and_send_bridge(signal, announced["qr_payload"], OTHER_ACCOUNT, receiver)
                        == "account_mismatch",
                        "wrong account did not reject transport-3 account_tag mismatch")
                require(sent_control_frames == frames_before,
                        "account_tag mismatch sent a Signal control frame before rejecting")
                self.require_no_push()
                require(self.cli("pairing", "status", session, config=self.worker_config)["state"] == "active",
                        "pre-send account_tag rejection changed the session")
                self.mark("wrong account sharing bridge_device_id rejects account_tag mismatch before sending any Signal frame")

                client = X25519PrivateKey.generate()
                request = pairing.seal_request(offer, client, os.urandom(12), compact(receiver))
                frame = PAIR_FRAME_PREFIX + compact(request)
                for envelope in [
                    signal_envelope(content=frame, source_service_id=OTHER_ACCOUNT),
                    signal_envelope(content=frame),
                    signal_envelope(content=frame, source_service_id=b"\x01" + uuid.UUID(ACCOUNT).bytes),
                    signal_envelope(content=frame, legacy_source_service_id=ACCOUNT),
                    signal_envelope(content=PAIR_FRAME_PREFIX + compact({**request, "intent": "pair_bridge"}),
                                    source_service_id=ACCOUNT),
                    signal_envelope(content=PAIR_FRAME_PREFIX + b" " * 11265, source_service_id=ACCOUNT),
                    signal_envelope(content=b"COLLIESOCKET-PAIR\0\x02" + compact(request), source_service_id=ACCOUNT),
                ]:
                    self.require_suppressed(signal, envelope)
                require(self.cli("pairing", "status", session, config=self.worker_config)["state"] == "active",
                        "a rejected pairing frame changed the session")
                self.mark("the bridge ignores pairing frames from another sender, sealed sender, the account's PNI or only the retired string source, pair_bridge requests, oversize and unknown versions, without a wake")

                # Case 2: Same account verifies account_tag, sends COLLIESOCKET-PAIR, and succeeds.
                require(verify_and_send_bridge(signal, announced["qr_payload"], ACCOUNT, receiver) is None,
                        "matching account unexpectedly failed account_tag verification")
                require(sent_control_frames == frames_before + 1,
                        "matching account did not send the COLLIESOCKET-PAIR frame")
                require(listener.event("result") == {"event": "result", "ok": True, "session_id": session,
                                                     "intent": "add_receiver", "state": "consumed"},
                        "accepted bridge frame did not end the listener with success")
                listener.finish(0)
                received, _, body = self.provider.take(timeout=5)
                require(received == path, "bridge pairing confirmation went to the wrong endpoint")
                event = json.loads(self.checker.decrypt(body, self.private, auth))
                require(event["version"] == 4 and event["kind"] == "status" and event.get("code") == "enrollment_imported"
                        and event["receiver_id"] == receiver["receiver_id"],
                        "bridge pairing did not confirm the new receiver")
                self.require_no_push()
                self.mark("matching account verifies account_tag, sends COLLIESOCKET-PAIR, and is confirmed by push")

                # Case 3: Legacy transport-2 add_receiver (without account_tag) still works end-to-end.
                listener2 = Listener(self, self.worker_config, *arguments)
                try:
                    announced2 = listener2.event("offer")
                    offer2 = json.loads(announced2["offer_json"])
                    session2 = offer2["session_id"]
                    legacy_qr = (
                        '{"collie_pairing_transport":2,"bridge_device_id":'
                        + str(self.enrollment["device_id"])
                        + ',"signal_bridge_submit":true,"offer":'
                        + announced2["offer_json"]
                        + "}"
                    )
                    path2 = "/SYNTHETIC-SIGNAL-PAIRED-RECEIVER-LEGACY-T2"
                    auth2 = bytes([93] * 16)
                    receiver2 = json.loads((ROOT / "contracts/encrypted-push/v4/fixtures/receiver.json").read_text())
                    receiver2.update(receiver_id=str(uuid.uuid4()), request_id=str(uuid.uuid4()),
                                     control_key=encoded(bytes([94] * 32)), label="Legacy T2 phone",
                                     device_id=self.enrollment["device_id"])
                    receiver2["subscription"].update(endpoint=self.provider.origin + path2,
                                                     p256dh=self.metadata["p256dh"], auth=encoded(auth2))
                    require(verify_and_send_bridge(signal, legacy_qr, ACCOUNT, receiver2) is None,
                            "legacy transport-2 add_receiver failed")
                    require(listener2.event("result") == {"event": "result", "ok": True, "session_id": session2,
                                                          "intent": "add_receiver", "state": "consumed"},
                            "legacy transport-2 bridge frame did not end the listener with success")
                    listener2.finish(0)
                    received2, _, body2 = self.provider.take(timeout=5)
                    require(received2 == path2, "legacy transport-2 confirmation went to the wrong endpoint")
                    event2 = json.loads(self.checker.decrypt(body2, self.private, auth2))
                    require(event2["version"] == 4 and event2["kind"] == "status"
                            and event2.get("code") == "enrollment_imported"
                            and event2["receiver_id"] == receiver2["receiver_id"],
                            "legacy transport-2 bridge pairing did not confirm the new receiver")
                    self.require_no_push()
                    self.mark("legacy transport-2 add_receiver without account_tag remains interoperable end-to-end")
                finally:
                    listener2.close()
            finally:
                if listener is not None:
                    listener.close()
                self.stop_worker()

        # Second synthetic account sharing the same bridge_device_id=2 produces a distinct account_tag
        # and rejects the first account pre-send while succeeding for its own account.
        other_dir = self.directory / "other-account-bridge"
        other_dir.mkdir(mode=0o700)
        other_harness = SignalHarness(other_dir, self.binary, self.provider, self.checker, self.metadata)
        other_harness.stage = "two synthetic accounts sharing bridge_device_id=2"
        other_enrollment = json.loads(
            (ROOT / "contracts/encrypted-push/v3/fixtures/enrollment-keyed-v3.json").read_text()
        )
        other_enrollment.update(
            account_id=OTHER_ACCOUNT,
            device_id=self.enrollment["device_id"],
            password=PASSWORD,
            request_id=str(uuid.uuid4()),
        )
        other_enrollment["subscription"].update(
            endpoint=self.provider.origin + ENDPOINT_PATH,
            p256dh=self.metadata["p256dh"],
            auth=self.metadata["auth"],
        )
        other_harness.import_value(other_enrollment)
        other_credentials = f"{OTHER_ACCOUNT}.{self.enrollment['device_id']}:{PASSWORD}"
        other_listener = None
        try:
            with FakeSignal(other_dir / "other-pairing-signal-tls", other_credentials) as other_signal:
                try:
                    other_harness.start_signal_worker(other_signal, vapid_privkey=VAPID_PRIVATE)
                    other_signal.wait_connected()
                    self.provider.take(timeout=5)
                    deadline = time.monotonic() + 15
                    while subprocess.run([str(self.binary), "--config", str(other_harness.worker_config), "ready"],
                                         env=other_harness.env, cwd=other_dir, capture_output=True).returncode != 0:
                        require(time.monotonic() < deadline, "Second account Signal worker did not become ready")
                        time.sleep(0.2)
                    other_listener = Listener(other_harness, other_harness.worker_config,
                                              "--intent", "add_receiver", "--account-id", OTHER_ACCOUNT)
                    other_announced = other_listener.event("offer")
                    other_offer = json.loads(other_announced["offer_json"])
                    other_session = other_offer["session_id"]
                    require(other_announced["bridge_device_id"] == self.enrollment["device_id"] == 2,
                            "second synthetic account did not share bridge_device_id=2")
                    tag_other = pairing_account_tag(
                        other_offer["server_public_key"], other_session, 2, OTHER_ACCOUNT
                    )
                    tag_first = pairing_account_tag(
                        other_offer["server_public_key"], other_session, 2, ACCOUNT
                    )
                    require(other_announced["account_tag"] == tag_other and tag_other != tag_first,
                            "two accounts sharing bridge_device_id=2 did not produce distinct account_tags")
                    frames_before = sent_control_frames
                    require(verify_and_send_bridge(other_signal, other_announced["qr_payload"], ACCOUNT, receiver)
                            == "account_mismatch",
                            "first account did not reject second account's transport-3 account_tag")
                    require(sent_control_frames == frames_before,
                            "wrong account sent a Signal frame against second account's offer")
                    other_receiver = json.loads((ROOT / "contracts/encrypted-push/v4/fixtures/receiver.json").read_text())
                    other_path = "/SYNTHETIC-OTHER-ACCOUNT-RECEIVER"
                    other_auth = bytes([95] * 16)
                    other_receiver.update(account_id=OTHER_ACCOUNT, receiver_id=str(uuid.uuid4()),
                                          request_id=str(uuid.uuid4()),
                                          control_key=encoded(bytes([96] * 32)), label="Other account phone",
                                          device_id=2)
                    other_receiver["subscription"].update(endpoint=self.provider.origin + other_path,
                                                          p256dh=self.metadata["p256dh"], auth=encoded(other_auth))
                    require(verify_and_send_bridge(other_signal, other_announced["qr_payload"], OTHER_ACCOUNT, other_receiver) is None,
                            "second account failed its own transport-3 check")
                    require(other_listener.event("result") == {"event": "result", "ok": True,
                                                               "session_id": other_session,
                                                               "intent": "add_receiver", "state": "consumed"},
                            "second account bridge frame did not consume its session")
                    other_listener.finish(0)
                    received_other, _, body_other = self.provider.take(timeout=5)
                    require(received_other == other_path, "second account confirmation went to wrong endpoint")
                    event_other = json.loads(self.checker.decrypt(body_other, self.private, other_auth))
                    require(event_other["version"] == 4 and event_other["kind"] == "status"
                            and event_other.get("code") == "enrollment_imported"
                            and event_other["receiver_id"] == other_receiver["receiver_id"],
                            "second account bridge pairing did not confirm the new receiver")
                    other_harness.require_no_push()
                    self.mark("two accounts sharing bridge_device_id=2 produce distinct account_tags and isolate pre-send checks end-to-end")
                finally:
                    if other_listener is not None:
                        other_listener.close()
                    other_harness.stop_worker()
        finally:
            self.outputs.extend(other_harness.outputs)
        markers = [path, receiver["control_key"], encoded(auth)]
        require(all(marker.encode() not in output for marker in markers for output in self.outputs),
                "bridge pairing output exposed a receiver endpoint or key")

    def provider_failure_cases(self):
        """Exercise failures in a separate enrollment so stale state does not affect other cases."""
        self.stage = "provider failure fixture enrollment"
        self.import_value(self.enrollment)
        credentials = f"{ACCOUNT}.{self.enrollment['device_id']}:{PASSWORD}"
        with FakeSignal(self.directory / "signal-tls", credentials) as signal:
            try:
                self.start_signal_worker(signal, legacy_wake_until=int(time.time()) + 3600)
                signal.wait_connected()
                self.stage = "Signal-originated provider retry"
                original_connections = self.rows("SELECT * FROM connections WHERE uuid=?", (ACCOUNT,))
                self.provider.statuses.put(503)
                sent_at = int(time.time())
                retry_id, first_attempt = self.send_wake(
                    signal, signal_envelope(urgent=True), accepted=False
                )
                ledger = self.event_ids()
                retried = self.capture_signal_wake(sent_at, retry_id)
                require(self.checker.decrypt(first_attempt, self.private, self.auth)
                        == self.checker.decrypt(retried, self.private, self.auth),
                        "provider retry changed the encrypted event plaintext")
                require(first_attempt[:16] != retried[:16]
                        and first_attempt[21:86] != retried[21:86],
                        "provider retry reused encryption salt or sender key")
                require(self.event_ids() == ledger
                        and self.rows("SELECT * FROM connections WHERE uuid=?", (ACCOUNT,)) == original_connections,
                        "provider retry created another event or changed Signal credentials")
                self.mark("Signal wake receives HTTP 503 then retries the same event with fresh encryption material")
                self.require_no_push()

                self.stage = "Signal-originated stale provider and suppression"
                self.provider.statuses.put(410)
                self.send_wake(signal, signal_envelope(urgent=True), accepted=False)
                deadline = time.monotonic() + 5
                while (self.current()["state"] != "stale" or self.queued()) and time.monotonic() < deadline:
                    time.sleep(0.02)
                require(self.current()["state"] == "stale" and self.queued() == 0,
                        "HTTP 410 did not stale the subscription and clear its queue")
                # Wait beyond the wake throttle so suppression cannot be explained by it.
                self.require_no_push()
                self.require_suppressed(signal, signal_envelope(urgent=True))
                require(self.rows("SELECT * FROM connections WHERE uuid=?", (ACCOUNT,)) == original_connections,
                        "HTTP 410 changed Signal credentials")
                self.mark("HTTP 410 stales the subscription; a later urgent Signal envelope has no encrypted or plaintext fallback")
            finally:
                self.stop_worker()

    def run(self, molly_primary=False):
        """Exercise dispatch, suppression, TLS verification and redaction with synthetic peers."""
        self.stage = "test-signal build preflight (cargo build --locked --features test-signal)"
        # Ordinary/release binaries ignore the compiled-out fields. Refuse them
        # before starting a server, so a mistaken test invocation cannot connect
        # to real Signal using the synthetic enrollment.
        probe = self.make_config(
            test_signal_url="wss://127.0.0.1:1/v1/websocket/",
            test_signal_ca=str(self.directory / "missing-test-ca.pem"),
        )
        self.cli("migrate", config=probe, plain_error="invalid_test_signal_configuration")
        if molly_primary:
            return self.molly_primary()
        self.stage = "synthetic enrollment"
        receipt = self.import_value(self.enrollment)
        require(receipt["status"] == "accepted" and self.queued() == 0,
                "synthetic enrollment did not start with an empty push queue")
        credentials = f"{ACCOUNT}.{self.enrollment['device_id']}:{PASSWORD}"
        self.stage = "authenticated TLS websocket and Signal envelope dispatch"
        with FakeSignal(self.directory / "signal-tls", credentials) as signal:
            try:
                self.start_signal_worker(signal)
                signal.wait_connected()
                self.mark("real server connects through TLS and authenticates the synthetic linked device")

                self.require_suppressed(signal, signal_envelope(urgent=False))
                self.mark("nonurgent Signal envelope and later ACK barrier leave no durable event or provider push")

                self.require_suppressed(signal, b"\xff")
                self.mark("malformed Signal envelope and later ACK barrier leave no durable event or provider push")

                first_id, first_body = self.send_wake(
                    signal, signal_envelope(urgent=True), request_id=(1 << 40) + 1
                )
                self.mark("urgent envelope and matching uint64 ACK produce a durable event and matching encrypted provider POST")
                self.mark("independent RFC 8291 decryption verifies wake schema, instance, epoch, UUID, timestamps and padding")
                self.require_no_push()

                # The no-extra-push observation above also clears the real
                # one-second wake throttle; no test-only clock is needed.
                second_id, second_body = self.send_wake(signal, signal_envelope(urgent=None))
                require(first_id != second_id and first_body[:16] != second_body[:16]
                        and first_body[21:86] != second_body[21:86],
                        "separate Signal wakes reused event ID, encryption salt or sender key")
                self.mark("omitted urgent field preserves proto2 default true with a fresh encrypted wake")
                self.require_no_push()

            finally:
                self.stop_worker()

        self.stage = "untrusted Signal CA rejection"
        unrelated_ca, _, _ = create_tls_material(self.directory / "unrelated-ca")
        with FakeSignal(self.directory / "untrusted-signal", credentials) as signal:
            try:
                self.start_signal_worker(signal, ca_path=unrelated_ca)
                signal.wait_tls_rejection()
                self.require_no_push(timeout=0.1)
                self.mark("wrong CA causes an observed TLS rejection before credentials or websocket upgrade")
            finally:
                self.stop_worker()

        self.stage = "Signal hostname verification"
        with FakeSignal(self.directory / "wrong-host", credentials,
                        certificate_name="wrong-host.example.invalid") as signal:
            try:
                self.start_signal_worker(signal)
                signal.wait_tls_rejection()
                self.require_no_push(timeout=0.1)
                self.mark("trusted certificate for another hostname is rejected before websocket upgrade")
            finally:
                self.stop_worker()

        self.v3_private_import_and_worker_events()
        self.receiver_control_and_wake()
        self.provisioning_pairing_transport()
        self.bridge_pairing_transport()

        failure_directory = self.directory / "provider-failures"
        failure_directory.mkdir(mode=0o700)
        failures = SignalHarness(failure_directory, self.binary, self.provider, self.checker, self.metadata)
        try:
            failures.provider_failure_cases()
        finally:
            self.stage = failures.stage
            self.checks.extend(failures.checks)
            self.outputs.extend(failures.outputs)

        self.stage = "Signal transport log redaction"
        joined = b"\n".join(self.outputs)
        for marker in [PASSWORD, base64.b64encode(credentials.encode()).decode(),
                       "SYNTHETIC-SIGNAL-CONTENT-CANARY", "SYNTHETIC-ENDPOINT-CANARY",
                       "SYNTHETIC-QUERY-CANARY", self.metadata["auth"],
                       self.metadata["p256dh"], self.metadata["receiver_private"],
                       self.v3_control_key]:
            require(marker.encode() not in joined, "Signal transport logs exposed a synthetic secret canary")
        self.mark("trace logging keeps Signal credentials, frame content and push secrets redacted")


def main():
    """Run the isolated synthetic suite and emit a redacted, nonempty result record."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--molly-primary", action="store_true", help="run only the mixed bridge proof")
    parser.add_argument("--binary", type=Path, default=ROOT / "target/debug/mollysocket")
    parser.add_argument("--output", type=Path, help="optional redacted JSON result path")
    parser.add_argument(
        "--capture-v3-body", type=Path,
        help="optional private base64 artifact with synthetic v3 provider ciphertext bodies",
    )
    arguments = parser.parse_args()
    if arguments.molly_primary and arguments.capture_v3_body:
        parser.error("the Molly proof produces no v3 bodies")
    binary = arguments.binary.resolve()
    if not binary.is_file():
        parser.error("build first with cargo build --locked --features test-signal")
    checker_path = ROOT / "crates/colliesocket-push/tools/check_fixtures.py"
    spec = importlib.util.spec_from_file_location("independent_push_checker", checker_path)
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    metadata = json.loads((ROOT / "crates/colliesocket-push/fixtures/metadata.json").read_text())
    require(metadata.get("synthetic") is True, "only public synthetic enrollment fixtures are permitted")
    previous_umask = os.umask(0o077)
    result = {
        "result": "FAIL", "scope": "fake Signal TLS websocket to encrypted loopback provider; not device delivery",
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "python": sys.version.split()[0], "cryptography": checker.cryptography.__version__,
        "openssl": checker.backend.openssl_version_text(), "checks": [], "not_run": NOT_RUN,
    }
    if arguments.molly_primary:
        result["scope"] = "fake Signal TLS websocket to Molly and encrypted v4 loopback routes; not device delivery"
    provider = Provider()
    harness = None
    try:
        with tempfile.TemporaryDirectory(prefix="colliesocket-signal-") as temporary:
            directory = Path(temporary)
            directory.chmod(0o700)
            harness = SignalHarness(directory, binary, provider, checker, metadata)
            try:
                harness.run(arguments.molly_primary)
                require(harness.checks, "zero Signal integration checks ran")
                result["result"] = "PASS"
            except (CheckFailure, FakeSignalError) as failure:
                result["failure"] = str(failure)
                result["stage"] = harness.stage
            except Exception as failure:
                result["failure"] = type(failure).__name__
                result["stage"] = harness.stage
            finally:
                try:
                    harness.stop_worker()
                except CheckFailure:
                    result["result"] = "FAIL"
                    result.setdefault("failure", "Signal worker cleanup failed")
                result["checks"] = harness.checks
                result["checks_passed"] = len(harness.checks)
    finally:
        provider.close()
        os.umask(previous_umask)
    if arguments.capture_v3_body and result["result"] == "PASS":
        try:
            require(harness is not None and len(harness.captured_v3_bodies) == 2,
                    "v3 body capture did not observe both status and wake")
            artifact_path = arguments.capture_v3_body.resolve()
            artifact_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            artifact = {
                "synthetic_only": True,
                "scope": "captured loopback provider POST bodies; not device delivery",
                "events": harness.captured_v3_bodies,
            }
            private_file(artifact_path, json.dumps(artifact, indent=2).encode() + b"\n")
            result["v3_capture_artifact"] = str(artifact_path)
            result["v3_captured_bodies"] = [
                {key: event[key] for key in ("kind", "code", "body_length", "body_sha256")}
                for event in harness.captured_v3_bodies
            ]
        except (CheckFailure, OSError) as failure:
            result["result"] = "FAIL"
            result["failure"] = str(failure) if isinstance(failure, CheckFailure) else type(failure).__name__
            result["stage"] = "v3 body artifact capture"
    rendered = json.dumps(result, indent=2) + "\n"
    if arguments.output:
        private_file(arguments.output, rendered.encode())
    print(rendered, end="")
    return 0 if result["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
