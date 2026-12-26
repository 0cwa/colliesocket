#!/usr/bin/env python3
"""Run the real CollieSocket CLI and worker against a synthetic loopback provider.

Build first with `cargo build --locked`, then run `python3 tests/server_cli.py`.
The independent Python/OpenSSL decryptor is shared with the sender conformance
check; no sender-library roundtrip or real Signal/Android/distributor is used.
Only public RFC test keys and unmistakably synthetic credentials are used.
"""

import argparse
import base64
import copy
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import http.server
import importlib.util
import json
import os
from pathlib import Path
import queue
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
ACCOUNT = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
OTHER_ACCOUNT = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
LEGACY_ACCOUNT = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
PASSWORD = "SYNTHETIC-CLI-PASSWORD-REDACTION-CANARY"
ENDPOINT_PATH = "/SYNTHETIC-ENDPOINT-CANARY?token=SYNTHETIC-QUERY-CANARY"
LEGACY_SCHEMA = """CREATE TABLE connections(
    uuid TEXT UNIQUE ON CONFLICT REPLACE, device_id INTEGER, password TEXT, endpoint TEXT,
    forbidden BOOLEAN NOT NULL CHECK(forbidden IN(0,1)), last_registration INTEGER)"""
NOT_RUN = [
    "real Signal connection or linked-device credentials",
    "Android connector, physical device, or lock-state acceptance",
    "real UnifiedPush distributor or deployment acceptance",
    "production enrollment, VAPID acceptance, or security audit",
]


class CheckFailure(Exception):
    """All messages are redacted test labels, never subprocess output."""


def require(condition, message):
    if not condition:
        raise CheckFailure(message)


def encoded(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def compact(value):
    return json.dumps(value, separators=(",", ":")).encode()


def load_contract(name):
    spec = importlib.util.spec_from_file_location(
        name.replace("/", "_"), ROOT / f"contracts/{name}/tools/conformance.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def private_file(path, data):
    path.write_bytes(data)
    path.chmod(0o600)
    return path


def identifier(number):
    return f"00000000-0000-4000-8000-{number:012x}"


def fresh_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def json_line(data):
    for line in reversed(data.decode(errors="replace").splitlines()):
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict):
            return value
    return None


class Provider:
    def __init__(self):
        self.requests = queue.Queue()
        self.statuses = queue.Queue()
        self.count = 0
        self.respond_by_path = {}
        provider = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 <= length <= 4096:
                    self.send_error(413)
                    return
                body = self.rfile.read(length)
                headers = {key.lower(): value for key, value in self.headers.items()}
                provider.count += 1
                provider.requests.put((self.path, headers, body))
                responder = provider.respond_by_path.get(self.path)
                if responder:
                    status = responder()
                else:
                    try:
                        status = provider.statuses.get_nowait()
                    except queue.Empty:
                        status = 202
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

            def log_message(self, *_):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.origin = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(
            target=lambda: self.server.serve_forever(poll_interval=0.05), daemon=True
        )
        self.thread.start()

    def take(self, timeout=5):
        try:
            return self.requests.get(timeout=timeout)
        except queue.Empty as error:
            raise CheckFailure("expected a synthetic loopback provider request") from error

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


class Harness:
    def __init__(self, directory, binary, provider, checker, metadata):
        self.directory = directory
        self.binary = binary
        self.provider = provider
        self.checker = checker
        self.metadata = metadata
        self.private = checker.secret(metadata["receiver_private"])
        self.auth = checker.b64(metadata["auth"])
        self.new_auth = bytes(range(16))
        self.recovered_auth = bytes([85] * 16)
        self.checks = []
        self.outputs = []
        self.stage = "initialization"
        self.worker = None
        self.worker_files = None
        self.db = directory / "state" / "mollysocket.db"
        self.config_serial = 0
        self.config = self.make_config()
        self.env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("COLLIESOCKET_", "MOLLY_", "ROCKET_")) and key not in ("RUST_LOG", "STATE_DIRECTORY")
        }
        # Long dependency selectors used to override later base-module Off
        # rules. Exercise real HTTP/worker paths with that configuration too.
        self.env["RUST_LOG"] = ",".join([
            "trace", "mollysocket=trace", "reqwest::async_impl::client=trace",
            "reqwest::connect=trace", "hyper::proto::h1::io=trace",
            "hyper_util::client::legacy::connect::http=trace", "h2::proto::streams=trace",
            "rustls::client::hs=trace", "tungstenite::handshake::client=trace",
            "tungstenite::protocol=trace", "tokio_tungstenite::compat=trace",
            "trust_dns_resolver::name_server=trace", "rocket::server=trace",
        ])
        self.env["TMPDIR"] = str(directory)
        self.enrollment = json.loads(
            (ROOT / "contracts/encrypted-push/v1/fixtures/enrollment-valid.json").read_text()
        )
        self.enrollment.update(account_id=ACCOUNT, password=PASSWORD, request_id=identifier(1))
        self.enrollment["subscription"].update(
            endpoint=provider.origin + ENDPOINT_PATH,
            instance="cli-fixture-instance",
            p256dh=metadata["p256dh"],
            auth=metadata["auth"],
        )

    def mark(self, label):
        self.checks.append(label)

    def make_config(self, **overrides):
        values = {
            "db": str(self.db),
            "host": "127.0.0.1",
            "port": 8020,
            "ready_port": 8021,
            "webserver": False,
            "push_only": True,
            "signal_env": "Staging",
            "allowed_uuids": ["*"],
            "allowed_endpoints": [self.provider.origin],
            "legacy_wake_until": 0,
        }
        values.update(overrides)
        values = {key: value for key, value in values.items() if value is not None}
        self.config_serial += 1
        path = self.directory / f"config-{self.config_serial}.toml"
        return private_file(
            path, "".join(f"{key} = {json.dumps(value)}\n" for key, value in values.items()).encode()
        )

    def cli(self, *arguments, config=None, data=None, error=None, plain_error=None, raw=False, cwd=None, env=None):
        config_args = [] if config is False else ["--config", str(config or self.config)]
        command = [str(self.binary), *config_args, *arguments]
        try:
            result = subprocess.run(
                command, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                cwd=cwd or self.directory, env={**self.env, **(env or {})}, timeout=15, check=False,
            )
        except subprocess.TimeoutExpired as failure:
            raise CheckFailure(f"{self.stage}: CLI exceeded 15-second test bound") from failure
        self.outputs.extend([result.stdout, result.stderr])
        if error is not None:
            value = json_line(result.stderr)
            observed = value.get("error") if value else "no-json-error"
            require(result.returncode != 0, f"{self.stage}: rejected operation unexpectedly succeeded")
            require(observed == error, f"{self.stage}: expected {error}, received {observed}")
            return value
        if plain_error is not None:
            require(result.returncode != 0, f"{self.stage}: invalid configuration succeeded")
            require(plain_error.encode() in result.stderr, f"{self.stage}: missing fixed configuration error")
            return None
        require(result.returncode == 0, f"{self.stage}: CLI failed ({(json_line(result.stderr) or {}).get('error', 'no-json-error')})")
        if raw:
            return result.stdout
        value = json_line(result.stdout)
        require(value is not None, f"{self.stage}: missing JSON CLI response")
        return value

    def import_value(self, value, **options):
        return self.cli("enrollment", "import", "--stdin", data=compact(value), **options)

    def rows(self, query, parameters=(), database=None):
        with sqlite3.connect(database or self.db) as connection:
            return connection.execute(query, parameters).fetchall()

    def snapshot(self, database=None):
        with sqlite3.connect(database or self.db) as connection:
            tables = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            # Recovery also uses WITHOUT ROWID tables. Compare all rows in a stable order.
            contents = [
                (name, sorted(connection.execute(f'SELECT * FROM "{name}"'), key=repr))
                for (name,) in tables
            ]
        return hashlib.sha256(repr(contents).encode()).hexdigest()

    def queued(self):
        return self.rows("SELECT count(*) FROM encrypted_push_queue")[0][0]

    def current(self):
        return self.cli("enrollment", "status", ACCOUNT)

    def drain(self):
        return self.cli("push", "drain", "--once")

    def capture_event(self, queued, kind, epoch, auth, timeout=5):
        path, headers, body = self.provider.take(timeout)
        require(path == ENDPOINT_PATH, "provider endpoint changed unexpectedly")
        require(len(body) == 4096 and int.from_bytes(body[16:20], "big") == 4096,
                "encrypted body must be binary4096 with standard rs4096")
        require(body[20] == 65 and body[21] == 4, "encrypted body has invalid sender-key framing")
        require(headers.get("content-type") == "application/octet-stream", "missing binary media type")
        require(headers.get("content-encoding") == "aes128gcm", "missing standard content encoding")
        require(headers.get("content-length") == "4096", "incorrect encrypted Content-Length")
        require(headers.get("urgency") == "normal", "unexpected clear urgency")
        require(1 <= int(headers.get("ttl", "0")) <= 300, "unbounded HTTP TTL")
        require("topic" not in headers, "encrypted events must not expose Topic")
        clear_headers = json.dumps(headers)
        for marker in [PASSWORD, self.metadata["auth"], self.metadata["p256dh"], ACCOUNT, "cli-fixture-instance"]:
            require(marker not in clear_headers, "sensitive event material appeared in a clear header")
        plaintext = self.checker.decrypt(body, self.private, auth)
        require(len(plaintext) == 3993, "application padding is not fixed length")
        compact_json = plaintext.rstrip(b" ")
        require(len(compact_json) <= 3072 and plaintext == compact_json.ljust(3993, b" "),
                "application JSON or trailing-space padding violates profile")
        event = json.loads(compact_json)
        require(set(event) == {"version", "event_id", "instance", "subscription_epoch", "kind", "issued_at", "expires_at"},
                "wake/test event contains unexpected fields")
        require(event["version"] == 1 and event["subscription_epoch"] == epoch, "event version or epoch mismatch")
        require(event["instance"] == "cli-fixture-instance" and event["kind"] == kind, "event kind or instance mismatch")
        require(event["event_id"] == queued["event_id"], "queue receipt and ciphertext event ID differ")
        event_id = uuid.UUID(event["event_id"])
        require(event_id.version == 4 and str(event_id) == event["event_id"], "event ID is not a canonical UUIDv4")
        require(type(event["issued_at"]) is int and type(event["expires_at"]) is int, "event times must be JSON integers")
        require(event["expires_at"] - event["issued_at"] == 300, "event lifetime is not bounded300 seconds")
        require(abs(event["issued_at"] - int(time.time())) <= 60, "event issuance clock exceeds profile tolerance")
        return body

    def enrollment_status(self):
        self.stage = "read-only enrollment status with missing and empty databases"
        output_start = len(self.outputs)
        empty = {"enrollments": []}
        require(self.cli("enrollment", "status") == empty, "missing database should report no registrations")
        self.cli("enrollment", "status", ACCOUNT, error="not_found")
        require(not self.db.parent.exists(), "status created a state directory for a missing database")
        self.db.parent.mkdir(mode=0o700)
        require(self.cli("enrollment", "status") == empty, "missing file should report no registrations")
        require(not list(self.db.parent.iterdir()), "status created a missing database")
        database = private_file(self.db.parent / "status.db", b"")
        config = self.make_config(db=str(database))

        def snapshot_files():
            return {
                path.name: (path.read_bytes(), path.stat().st_mode, path.stat().st_mtime_ns)
                for path in database.parent.iterdir()
            }

        def report(config=config):
            before = snapshot_files()
            sent = self.provider.count
            result = self.cli("enrollment", "status", config=config)
            require(snapshot_files() == before, "status modified the database or its sidecars")
            require(self.provider.count == sent, "status contacted the provider")
            return result

        require(report() == empty, "empty SQLite database should report no registrations")
        self.mark("missing and empty enrollment status leaves database files and schema untouched")

        self.stage = "read-only enrollment status for legacy schemas"
        invalid_endpoint = "https:/SYNTHETIC-STATUS-INVALID-URL/redirect://example.invalid"
        legacy_url = (
            "https://SYNTHETIC-STATUS-USER:SYNTHETIC-STATUS-USERINFO@PUSH.example.invalid:443"
            "/SYNTHETIC-STATUS-PATH?key=SYNTHETIC-STATUS-QUERY#SYNTHETIC-STATUS-FRAGMENT"
        )
        legacy_password = "SYNTHETIC-STATUS-LEGACY-PASSWORD"
        invalid_account = identifier(10)
        for version in (0, 1):
            with sqlite3.connect(database) as connection:
                if version == 0:
                    connection.execute(LEGACY_SCHEMA)
                    connection.executemany("INSERT INTO connections VALUES(?,?,?,?,?,?)", [
                        (LEGACY_ACCOUNT, 7, legacy_password, legacy_url, 0, 123),
                        (invalid_account, 3, legacy_password, invalid_endpoint, 1, 123),
                    ])
                connection.execute(f"PRAGMA user_version={version}")
            legacy = {
                "account_id": LEGACY_ACCOUNT, "device_id": 7, "mode": "legacy_unkeyed", "receiver_id": None,
                "enrollment_version": None, "selected_event_version": None, "has_control_key": False,
                "subscription_epoch": None, "instance": None,
                "endpoint_origin": "https://push.example.invalid", "active": True,
            }
            invalid = dict(legacy, account_id=invalid_account, device_id=3, endpoint_origin=None, active=False)
            require(report() == {"enrollments": [invalid, legacy]}, "legacy status metadata or origin differs")
            self.cli("enrollment", "status", LEGACY_ACCOUNT, config=config, error="not_found")
            require(self.rows("PRAGMA user_version", database=database) == [(version,)],
                    "status migrated an upstream schema")
        legacy_report = {"enrollments": [invalid, legacy]}
        literal = private_file(self.directory / "file:status.db", database.read_bytes())
        alternate = private_file(self.directory / "status.db", b"")
        require(report(self.make_config(db=literal.name)) == legacy_report,
                "status interpreted a literal file: database name as a URI")
        require(alternate.read_bytes() == b"", "status modified the alternate URI database")
        ancestor = self.directory / "status-ancestor"
        ancestor.symlink_to(self.directory, target_is_directory=True)
        require(report(self.make_config(db=str(ancestor / "state" / database.name))) == legacy_report,
                "status rejected a database under a symlinked ancestor")
        self.mark("status reads upstream schemas 0 and 1, redacts valid origins and handles invalid endpoints")

        self.stage = "read-only enrollment status for encrypted protocol versions"
        password = "SYNTHETIC-STATUS-SIGNAL-PASSWORD"
        encrypted_path = "/SYNTHETIC-STATUS-ENCRYPTED-PATH?token=SYNTHETIC-STATUS-ENCRYPTED-QUERY"
        auth = encoded(b"status-auth-test")
        key = encoded(b"status-control-key-test-32-bytes")
        sequence = 7123498601742651
        expected = [invalid, legacy]
        for index, (version, keyed), in enumerate([(1, False), (2, False), (2, True), (3, True)], start=20):
            account = identifier(index)
            value = copy.deepcopy(self.enrollment)
            value.update(account_id=account, request_id=identifier(index + 10), device_id=4,
                         password=password, enrollment_version=version)
            event_version = version if keyed else 1
            value["subscription"].update(
                endpoint=self.provider.origin + encrypted_path, auth=auth,
                supported_event_versions=list(range(1, event_version + 1)),
            )
            if keyed:
                value["control_key"] = key
            if version == 3:
                value["import_seq"] = sequence
            self.import_value(value, config=config)
            if version == 3:
                with sqlite3.connect(database) as connection:
                    connection.execute(
                        "UPDATE encrypted_subscriptions SET state='provider_rejected' WHERE account_id=?",
                        (account,),
                    )
            expected.append({
                "account_id": account, "device_id": 4, "mode": f"encrypted_v{event_version}", "receiver_id": None,
                "enrollment_version": version if keyed else None, "selected_event_version": event_version,
                "has_control_key": keyed, "subscription_epoch": 1, "instance": "cli-fixture-instance",
                "endpoint_origin": self.provider.origin, "active": version != 3,
            })
        require(report() == {"enrollments": sorted(expected, key=lambda row: row["account_id"])},
                "mixed enrollment status fields differ")
        before = snapshot_files()
        require(self.cli("enrollment", "status", account, config=config) == {
            "instance": "cli-fixture-instance", "subscription_epoch": 1,
            "state": "provider_rejected", "event_version": 3,
        }, "positional status response changed")
        require(snapshot_files() == before, "positional status modified persistent state")
        database.chmod(0o400)
        database.parent.chmod(0o500)
        try:
            require(report() == {"enrollments": sorted(expected, key=lambda row: row["account_id"])},
                    "status could not read a protected database without write permissions")
        finally:
            database.parent.chmod(0o700)
            database.chmod(0o600)
        self.mark("imported encrypted v1, unkeyed/keyed v2 and v3 status use stored metadata and preserve positional output")

        self.stage = "read-only enrollment status errors under trace logging"
        invalid_json = "SYNTHETIC-STATUS-MALFORMED-JSON"
        with sqlite3.connect(database) as connection:
            connection.execute(
                "UPDATE encrypted_subscriptions SET subscription_json=? WHERE account_id=?",
                (invalid_json, account),
            )
        before = snapshot_files()
        self.cli("enrollment", "status", config=config, error="state_unavailable")
        self.cli("enrollment", "status", account, config=config, error="state_unavailable")
        require(snapshot_files() == before, "status changed state after an invalid SQLite row")
        with sqlite3.connect(database) as connection:
            require(connection.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",),
                    "could not create a WAL database fixture")
        connection.close()
        before = snapshot_files()
        self.cli("enrollment", "status", config=config, error="state_unavailable")
        require(snapshot_files() == before, "status modified SQLite WAL mode or sidecars")
        outputs = self.outputs[output_start:]
        markers = [
            password, legacy_password, auth, self.metadata["p256dh"], key, str(sequence), invalid_json,
            *[f"SYNTHETIC-STATUS-{suffix}" for suffix in (
                "INVALID-URL", "USER", "USERINFO", "PATH", "QUERY", "FRAGMENT",
                "ENCRYPTED-PATH", "ENCRYPTED-QUERY",
            )],
            '"password"', '"p256dh"', '"auth"', '"control_key"', '"import_seq"',
        ]
        require(all(marker.encode() not in output for marker in markers for output in outputs),
                "status CLI stdout or stderr exposed a secret marker under trace logging")
        self.mark("status leaves errors and WAL sidecars untouched and redacts stdout and stderr at trace level")

    def migrations(self):
        self.stage = "migration and protected state modes"
        require(self.cli("migrate") == {"schema_version": 8}, "migration did not select schema 8")
        require(stat.S_IMODE(self.db.parent.stat().st_mode) == 0o700, "state directory is not0700")
        require(stat.S_IMODE(self.db.stat().st_mode) == 0o600, "state database is not0600")
        require(self.rows("PRAGMA user_version") == [(8,)], "SQLite schema marker differs from CLI")
        require(self.cli("migrate") == {"schema_version": 8}, "migration is not idempotent")
        before = self.snapshot()

        def expect_startup_hint(hint, mode):
            require(self.cli("server", error="unsafe_file") == {"error": "unsafe_file"},
                    "server error JSON changed")
            stdout, stderr = self.outputs[-2:]
            require(not stdout and hint.encode() in stderr and mode.encode() in stderr,
                    "server did not print the expected SQLite startup hint")
            require(str(self.directory).encode() not in stderr,
                    "startup hint disclosed a local path")

        self.db.chmod(0o644)
        try:
            self.cli("migrate", error="unsafe_file")
            expect_startup_hint("SQLite database file rejected", "0600")
        finally:
            self.db.chmod(0o600)
        self.db.parent.chmod(0o755)
        try:
            self.cli("migrate", error="unsafe_file")
            expect_startup_hint("SQLite state directory rejected", "0700")
        finally:
            self.db.parent.chmod(0o700)
        sidecar = private_file(self.db.with_name(self.db.name + "-wal"), b"")
        sidecar.chmod(0o644)
        try:
            expect_startup_hint("SQLite sidecar rejected", "0600")
        finally:
            sidecar.unlink()
        self.mark("startup distinguishes unsafe directory, database, and sidecar without leaking paths")
        link = self.db.parent / "symlink.db"
        link.symlink_to(self.db)
        self.cli("migrate", config=self.make_config(db=str(link)), error="unsafe_file")
        require(self.snapshot() == before, "mode rejection changed persistent state")
        self.mark("fresh/idempotent migration;0700directory0600database;unsafe modes and state symlink rejected")

        for version in [0, 1, 99]:
            directory = self.directory / f"old-schema-{version}"
            directory.mkdir(mode=0o700)
            database = private_file(directory / "state.db", b"")
            original = (OTHER_ACCOUNT, 2, PASSWORD, "https://fixture.example.invalid/legacy", 1, 123)
            with sqlite3.connect(database) as connection:
                connection.execute(LEGACY_SCHEMA)
                connection.execute("INSERT INTO connections VALUES(?,?,?,?,?,?)", original)
                connection.execute(f"PRAGMA user_version={version}")
            config = self.make_config(db=str(database))
            if version == 99:
                self.cli("migrate", config=config, error="state_unavailable")
                require(self.rows("PRAGMA user_version", database=database) == [(99,)], "future schema was downgraded")
            else:
                require(self.cli("migrate", config=config) == {"schema_version": 8}, "upstream schema migration failed")
            require(self.rows("SELECT * FROM connections", database=database) == [original], "migration changed legacy credentials or forbidden state")
        self.mark("upstream schemas0/1 preserve connection tuple and forbidden flag;future schema fails closed")

        alternate = self.directory / "uri-state.db"
        with sqlite3.connect(alternate) as connection:
            connection.execute(LEGACY_SCHEMA)
        alternate.chmod(0o644)
        original = alternate.read_bytes()
        literal = self.directory / "file:uri-state.db"
        config = self.make_config(db=literal.name, legacy_wake_until=int(time.time()) + 120)
        require(self.cli("migrate", config=config) == {"schema_version": 8}, "literal filename did not migrate")
        self.cli("connection", "add", LEGACY_ACCOUNT, "2", PASSWORD, self.provider.origin + ENDPOINT_PATH,
                 config=config)
        self.provider.take()
        require(self.rows("SELECT uuid FROM connections", database=literal) == [(LEGACY_ACCOUNT,)],
                "the second writable SQLite connection ignored the literal filename")
        require(alternate.read_bytes() == original, "writable SQLite opened an unchecked URI target")
        self.mark("both writable SQLite opens use the protected literal filename and leave the URI target untouched")


    def default_database_path(self):
        self.stage = "default database path without a state directory"
        for unit_name, state_dir in [
            ("mollysocket.service", "StateDirectory=mollysocket"),
            ("colliesocket.service", "StateDirectory=colliesocket"),
        ]:
            unit = (ROOT / unit_name).read_text().splitlines()
            for line in [state_dir, "StateDirectoryMode=0700"]:
                require(line in unit, f"{unit_name} does not declare its private state directory")
            require(not any(line.startswith("WorkingDirectory=") for line in unit),
                    f"{unit_name} changes how explicit relative database paths resolve")

        def directory(name, mode=0o700):
            path = self.directory / name
            path.mkdir()
            path.chmod(mode)
            return path

        def migrate(database, **options):
            require(self.cli("migrate", **options) == {"schema_version": 8}, f"{self.stage}: migration failed")
            require(stat.S_IMODE(database.stat().st_mode) == 0o600, f"{self.stage}: database is not 0600")

        omitted = self.make_config(db=None)
        shared = directory("shared-config", 0o755)
        require(self.cli("server", config=omitted, cwd=shared, error="unsafe_file") == {"error": "unsafe_file"},
                "server error JSON changed")
        require(b"starts at the working directory" in self.outputs[-1],
                "startup hint did not explain where a relative database path starts")
        require(not list(shared.iterdir()), "rejected default path created state")
        private = directory("private-working-directory")
        migrate(private / "mollysocket.db", config=omitted, cwd=private)

        self.stage = "default database path in the systemd state directory"
        for index, cwd in enumerate([shared, Path("/")]):
            state = directory(f"state-directory-{index}")
            migrate(state / "mollysocket.db", config=omitted, cwd=cwd, env={"STATE_DIRECTORY": str(state)})
        first = directory("first-state-directory")
        second = directory("second-state-directory")
        migrate(first / "mollysocket.db", config=omitted, cwd=shared,
                env={"STATE_DIRECTORY": f"{first}:{second}"})
        require(not list(second.iterdir()), "a later state directory was used")
        self.cli("migrate", config=omitted, cwd=private, env={"STATE_DIRECTORY": str(shared)},
                 error="unsafe_file")
        require(not list(shared.iterdir()), "a shared state directory was accepted")

        self.stage = "explicit database paths with a state directory"
        unused = directory("unused-state-directory")
        state_env = {"STATE_DIRECTORY": str(unused)}
        absolute = directory("absolute-database") / "ms.db"
        migrate(absolute, config=self.make_config(db=str(absolute)), cwd=shared, env=state_env)
        base = directory("relative-base", 0o755)
        for name in ["from-config", "from-environment"]:
            (base / name).mkdir(mode=0o700)
        migrate(base / "from-config" / "ms.db", config=self.make_config(db="from-config/ms.db"),
                cwd=base, env=state_env)
        migrate(base / "from-environment" / "ms.db", config=omitted, cwd=base,
                env={**state_env, "MOLLY_DB": "from-environment/ms.db"})
        collie_state = directory("colliesocket-env-db")
        collie_db = collie_state / "colliesocket.db"
        migrate(
            collie_db,
            config=omitted,
            cwd=shared,
            env={
                **state_env,
                "MOLLY_DB": str(unused / "ignored.db"),
                "COLLIESOCKET_DB": str(collie_db),
            },
        )
        collie_conf_state = directory("colliesocket-conf-env")
        collie_conf_db = collie_conf_state / "colliesocket.db"
        collie_conf = self.make_config(db=str(collie_conf_db))
        migrate(
            collie_conf_db,
            config=False,
            cwd=shared,
            env={
                **state_env,
                "MOLLY_CONF": str(omitted),
                "COLLIESOCKET_CONF": str(collie_conf),
            },
        )
        for config, extra in [
            (self.make_config(db="./mollysocket.db"), {}),
            (omitted, {"MOLLY_DB": "./mollysocket.db"}),
            (omitted, {"COLLIESOCKET_DB": "./colliesocket.db"}),
        ]:
            self.cli("migrate", config=config, cwd=shared, env={**state_env, **extra}, error="unsafe_file")
        require(not list(unused.iterdir()), "STATE_DIRECTORY overrode an explicit database path")
        require(not list(shared.iterdir()), "rejected explicit path created state")
        self.mark("omitted db uses STATE_DIRECTORY, else the working directory;explicit relative paths unchanged")

    def pairing(self):
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        self.stage = "protected pairing"
        contract = ROOT / "contracts/pairing/v1"
        spec = importlib.util.spec_from_file_location("pairing_conformance", contract / "tools/conformance.py")
        pairing = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pairing)
        database = self.directory / "pairing-state" / "state.db"
        vapid_private = "DSqYuWchrB6yIMYJtidvqANeRQic4uWy34afzZRsZnI"
        vapid_public = "BOniQ9xHBPNY9gnQW4o-16vHqOb40pEIMifyUdFsxAgyzVkFMguxw0QrdbZcq8hRjN2zpeInRvKVPlkzABvuTnI"
        settings = {"db": str(database), "vapid_privkey": vapid_private}
        config = self.make_config(**settings)
        enrollment = json.loads((ROOT / "contracts/encrypted-push/v3/fixtures/enrollment-keyed-v3.json").read_text())
        enrollment.update(account_id=OTHER_ACCOUNT, password="SYNTHETIC-PAIRING-PASSWORD-CANARY")
        enrollment["subscription"]["endpoint"] = self.provider.origin + ENDPOINT_PATH

        def command(*args, active_config=config, **options):
            return self.cli("pairing", *args, config=active_config, **options)

        def offer(*args, **options):
            return command("create", "--host-label", "Collie lab", *args, **options)

        def seal(advertised, value):
            client = X25519PrivateKey.generate()
            request = pairing.seal_request(advertised, client, os.urandom(12), compact(value))
            return request, client

        def submit(request, **options):
            return command("submit", "--stdin", data=compact(request), **options)

        offered = offer("--qr")
        session = offered["session_id"]
        require(offered["provider_origin"] == self.provider.origin and offered["vapid_public_key"] == vapid_public,
                "QR offer does not display the configured origin and VAPID key")
        require("█".encode() in self.outputs[-1], "CLI did not render the offer QR")
        pairing.validate("offer", compact(offered), {"offer": pairing.schema(contract, "offer")})
        row = self.rows("SELECT expires_at-created_at,private_key FROM pairing_sessions WHERE session_id=?",
                        (session,), database)[0]
        require(row[0] == 300 and len(row[1]) == 32, "pairing defaults or private key storage differ")
        require(command("status", session)["state"] == "active", "new session is not active")
        request, client = seal(offered, enrollment)
        before = self.snapshot(database)
        offer("--intent", "add_receiver", error="invalid_offer")
        submit({**request, "intent": "add_receiver"}, error="invalid_envelope")
        submit({**request, "intent": "unknown"}, error="invalid_request")
        submit({**request, "intent": {"pair_bridge": None}}, error="invalid_request")
        submit([request[name] for name in ("pairing_version", "session_id", "intent", "client_public_key", "nonce", "ciphertext")],
               error="invalid_request")
        sub = enrollment["subscription"]
        positional_sub = [sub[name] for name in ("endpoint", "p256dh", "auth", "instance",
                          "subscription_epoch", "encryption_required", "supported_event_versions", "capabilities")]
        positional = [enrollment[name] for name in ("enrollment_version", "request_id", "import_seq",
                      "account_id", "device_id", "password", "control_key", "subscription")]
        submit(seal(offered, positional)[0], error="invalid_enrollment")
        submit(seal(offered, {**enrollment, "subscription": positional_sub})[0], error="invalid_enrollment")
        duplicate = b'{"password":"synthetic-duplicate",' + compact(enrollment)[1:]
        submit(pairing.seal_request(offered, client, os.urandom(12), duplicate), error="invalid_json")
        submit({**request, "pairing_version": 2}, error="unsupported_version")
        submit({**request, "session_id": identifier(270)}, error="invalid_session")
        command("submit", "--stdin", data=b" " * 11265, error="input_too_large")
        command("submit", "--stdin", data=b'{"pairing_version":1,' + compact(request)[1:],
                error="invalid_request")
        command("submit", "--file", str(self.directory / "no-pairing-file"), error="unsafe_file")
        for field, value in {"host_label": "Different host", "expires_at": offered["expires_at"] + 1,
                             "provider_origin": "https://different.example.test",
                             "vapid_public_key": self.metadata["p256dh"]}.items():
            tampered, _ = seal({**offered, field: value}, enrollment)
            submit(tampered, error="invalid_envelope")
        submit({**request, "ciphertext": pairing.flipped(request["ciphertext"], 17, 8208)},
               error="invalid_envelope")
        legacy = self.enrollment
        submit(seal(offered, legacy)[0], error="unsupported_version")
        no_encryption = copy.deepcopy(enrollment)
        no_encryption["subscription"]["encryption_required"] = False
        submit(seal(offered, no_encryption)[0], error="encryption_required")
        disallowed = self.make_config(**settings, allowed_uuids=[ACCOUNT])
        submit(request, active_config=disallowed, error="invalid_enrollment")
        require(self.snapshot(database) == before, "rejected pairing changed persistent state")
        self.mark("QR offer and TTL defaults; strict envelope and transcript checks; cross-intent and disallowed enrollment leave state untouched")

        other_origin = f"http://127.0.0.1:{fresh_port()}"
        multi = self.make_config(**settings, allowed_endpoints=[self.provider.origin, other_origin])
        other_endpoint = copy.deepcopy(enrollment)
        other_endpoint["subscription"]["endpoint"] = other_origin + ENDPOINT_PATH
        submit(seal(offered, other_endpoint)[0], active_config=multi, error="invalid_endpoint")
        query_policy = self.make_config(**settings, required_endpoint_queries=[self.provider.origin + "?required=token"])
        submit(request, active_config=query_policy, error="invalid_endpoint")
        wildcard = self.make_config(**settings, allowed_endpoints=["*"])
        unspecified = offer(active_config=wildcard)
        require("provider_origin" not in unspecified, "wildcard config advertised a specific provider")
        private_destination = copy.deepcopy(enrollment)
        private_destination["subscription"]["endpoint"] = "https://127.0.0.1:1/private"
        submit(seal(unspecified, private_destination)[0], active_config=wildcard, error="invalid_endpoint")
        command("cancel", unspecified["session_id"])
        require(self.rows("SELECT count(*) FROM encrypted_subscriptions", database=database) == [(0,)],
                "disallowed endpoint enrolled a registration")
        self.mark("pairing enforces scanned provider origin, configured query policy, and wildcard address restrictions")

        # Force a failure at the session update after enrollment has written its rows.
        with sqlite3.connect(database) as connection:
            connection.execute("""CREATE TRIGGER test_pairing_abort BEFORE UPDATE ON pairing_sessions
                                  WHEN NEW.state='consumed' BEGIN SELECT RAISE(ABORT,'synthetic'); END""")
        before = self.snapshot(database)
        submit(request, error="state_unavailable")
        require(self.snapshot(database) == before, "failed session update left partial enrollment")
        with sqlite3.connect(database) as connection:
            connection.execute("DROP TRIGGER test_pairing_abort")

        with ThreadPoolExecutor(max_workers=2) as executor:
            args = [str(self.binary), "--config", str(config), "pairing", "submit", "--stdin"]
            results = list(executor.map(lambda _: subprocess.run(
                args, input=compact(request), capture_output=True, timeout=20,
                cwd=self.directory, env=self.env, check=False), range(2)))
        self.outputs.extend(output for result in results for output in (result.stdout, result.stderr))
        require(sorted(result.returncode for result in results) == [0, 1],
                "concurrent sealed submission must yield one receipt")
        accepted = next(result for result in results if result.returncode == 0)
        failed = next(result for result in results if result.returncode == 1)
        require(json_line(failed.stderr) == {"error": "session_consumed"}, "race loser returned wrong error")
        # Receipt authentication is performed by the independent client.
        receipt = pairing.open_receipt(offered, request, json_line(accepted.stdout), client)
        pairing.schema(pairing.V3, "response").validate(receipt)
        require(receipt["request_id"] == enrollment["request_id"] and receipt["status"] == "accepted"
                and receipt["replayed"] is False, "receipt does not describe the installed v3 import")
        require(command("status", session)["state"] == "consumed", "consumed state did not survive CLI exit")
        submit(request, error="session_consumed")
        submit(seal(offered, enrollment)[0], error="session_consumed")
        require(self.rows("SELECT offer_json,private_key FROM pairing_sessions WHERE session_id=?",
                          (session,), database) == [(None, None)], "consumed session retained key material")
        require(self.rows("SELECT count(*) FROM encrypted_push_queue", database=database) == [(1,)],
                "accepted pairing must queue one enrollment confirmation")
        self.mark("session consumption and enrollment roll back together; two concurrent submissions yield one bound receipt and one replay error")

        manual = private_file(self.directory / "pairing-manual-enrollment.json", compact(enrollment))
        unchanged = self.cli("enrollment", "import", "--file", str(manual), config=config)
        require(unchanged["status"] == "unchanged" and unchanged["replayed"] is True,
                "manual import did not recognize the pairing enrollment")
        repeat = offer()
        repeat_request, repeat_client = seal(repeat, enrollment)
        sealed_file = private_file(self.directory / "sealed-pairing-request.json", compact(repeat_request))
        result = command("submit", "--file", str(sealed_file))
        require(pairing.open_receipt(repeat, repeat_request, result, repeat_client) == unchanged,
                "pairing and manual import receipts disagree for an exact v3 replay")
        self.mark("mode-0600 sealed file and stdin both work; v3 manual file import retains matching receipt semantics")

        offer("--ttl-seconds", "601", error="invalid_offer")
        expired = offer("--ttl-seconds", "1")
        exp_request, _ = seal(expired, enrollment)
        with sqlite3.connect(database) as connection:
            connection.execute("UPDATE pairing_sessions SET created_at=created_at-2,expires_at=expires_at-2 WHERE session_id=?",
                               (expired["session_id"],))
        submit(exp_request, error="session_expired")
        require(command("status", expired["session_id"])["state"] == "expired", "expired state missing")
        require(self.rows("SELECT private_key FROM pairing_sessions WHERE session_id=?", (expired["session_id"],),
                          database) == [(None,)], "expired session retained private key")
        cancelled = offer("--ttl-seconds", "600")
        cancel_request, _ = seal(cancelled, enrollment)
        require(command("cancel", cancelled["session_id"])["state"] == "cancelled", "cancel did not close session")
        command("cancel", cancelled["session_id"], error="invalid_session")
        submit(cancel_request, error="invalid_session")
        with sqlite3.connect(database) as connection:
            connection.execute("UPDATE pairing_sessions SET created_at=created_at-87000,expires_at=expires_at-87000 WHERE session_id=?",
                               (session,))
        submit(request, error="invalid_session")
        require(self.rows("SELECT count(*) FROM pairing_sessions WHERE session_id=?", (session,), database) == [(0,)],
                "terminal row survived its replay-retention window")
        for _ in range(8):
            offer()
        offer(error="capacity_exceeded")
        self.mark("TTL, expiry, cancellation and replay retention erase keys; active session cap is enforced")

        joined = b"\n".join(self.outputs)
        canaries = [vapid_private, enrollment["password"], enrollment["control_key"],
                    enrollment["subscription"]["endpoint"], encoded(row[1]), row[1].hex(),
                    encoded(client.private_bytes_raw())]
        require(all(canary.encode() not in joined for canary in canaries), "pairing trace exposed a secret")
        self.mark("QR, responses and trace logs exclude pairing key, VAPID key, enrollment and endpoint secrets")

    def protected_imports(self):
        self.stage = "protected import and malformed enrollment"
        before = self.snapshot()
        path = private_file(self.directory / "enrollment.json", compact(self.enrollment))
        path.chmod(0o644)
        self.cli("enrollment", "import", "--file", str(path), error="unsafe_file")
        path.chmod(0o600)
        link = self.directory / "enrollment-link.json"
        link.symlink_to(path)
        self.cli("enrollment", "import", "--file", str(link), error="unsafe_file")
        hardlink = self.directory / "enrollment-hardlink.json"
        os.link(path, hardlink)
        self.cli("enrollment", "import", "--file", str(hardlink), error="unsafe_file")
        hardlink.unlink()
        fifo = self.directory / "enrollment-fifo"
        os.mkfifo(fifo, 0o600)
        self.cli("enrollment", "import", "--file", str(fifo), error="unsafe_file")
        for data, error in [(b"x" * 8193, "input_too_large"), (b"\xff", "invalid_json"), (b"{}", "invalid_enrollment")]:
            self.cli("enrollment", "import", "--stdin", data=data, error=error)
        oversized = private_file(self.directory / "oversize.json", b" " * 8193)
        self.cli("enrollment", "import", "--file", str(oversized), error="input_too_large")
        mutations = [
            ({"auth": encoded(bytes(15))}, "invalid_key"),
            ({"auth": self.metadata["auth"] + "="}, "invalid_key"),
            ({"p256dh": encoded(b"\4" + bytes(64))}, "invalid_key"),
            ({"p256dh": encoded(b"\3" + bytes(64))}, "invalid_key"),
            ({"p256dh": self.metadata["p256dh"][:-1]}, "invalid_key"),
            ({"supported_event_versions": [2]}, "unsupported_version"),
            ({"capabilities": ["wake", "test"]}, "capability_required"),
            ({"capabilities": ["test", "wake", "status"]}, "capability_required"),
            ({"encryption_required": False}, "encryption_required"),
        ]
        for changed, error in mutations:
            value = copy.deepcopy(self.enrollment)
            value["subscription"].update(changed)
            self.import_value(value, error=error)
            require(self.snapshot() == before, "invalid enrollment partially changed durable state")
        require(self.snapshot() == before, "unsafe import partially changed durable state")
        self.mark("file/stdin bounds;symlink/hardlink/FIFO/mode refusal;malformed keys/capabilities/downgrade leave no partial state")

        self.receipt = self.cli("enrollment", "import", "--file", str(path))
        expected = {
            "enrollment_version": 1, "request_id": self.enrollment["request_id"],
            "instance": "cli-fixture-instance", "subscription_epoch": 1,
            "selected_event_version": 1, "capabilities": ["wake", "test", "status"], "status": "accepted",
        }
        require(self.receipt == expected, "accepted enrollment receipt differs from contract")
        registered = self.snapshot()
        require(self.import_value(self.enrollment) == self.receipt, "identical request receipt changed")
        require(self.snapshot() == registered, "identical receipt replay changed state")
        conflict = copy.deepcopy(self.enrollment)
        conflict["subscription"]["auth"] = encoded(self.new_auth)
        self.import_value(conflict, error="idempotency_conflict")
        require(self.snapshot() == registered, "conflicting request reused its ID with partial state")
        require(self.current()["state"] == "active", "successful import is not active")
        self.mark("protected file acceptance and pipe replay;exact receipt/version/capabilities;request-ID conflict is atomic")

    def encrypted_events_and_rotation(self):
        self.stage = "real encrypted HTTP dispatch and same-URL rotation"
        self.provider.statuses.put(201)
        first = self.cli("push", "test", ACCOUNT)
        require(first.get("queued") is True and self.drain() == {"processed": True}, "test event was not processed")
        first_body = self.capture_event(first, "test", 1, self.auth)
        second = self.cli("push", "wake", ACCOUNT)
        require(self.drain() == {"processed": True}, "wake event was not processed")
        second_body = self.capture_event(second, "wake", 1, self.auth)
        require(first_body[:16] != second_body[:16] and first_body[21:86] != second_body[21:86], "sender reused salt or ephemeral public key")
        require(self.queued() == 0 and self.current()["state"] == "active", "provider acceptance changed registration state or retained delivered attempt")
        require(set(first) == {"event_id", "queued"}, "queue receipt incorrectly implies device delivery")
        self.mark("real test/wake POST binary4096;standard headers/noTopic;independent OpenSSL decrypt;fresh salt/key;no device-delivery claim")

        self.cli("push", "wake", ACCOUNT)
        require(self.queued() == 1, "rotation precondition did not create old-epoch queue")
        self.rotated = copy.deepcopy(self.enrollment)
        self.rotated["request_id"] = identifier(2)
        self.rotated["subscription"].update(subscription_epoch=2, auth=encoded(self.new_auth))
        self.rotated_receipt = self.import_value(self.rotated)
        require(self.rotated_receipt["subscription_epoch"] == 2 and self.queued() == 0, "same-URL auth rotation did not advance epoch and purge queue")
        require(self.drain() == {"processed": False}, "old epoch survived rotation")
        require(self.import_value(self.enrollment) == self.receipt, "old idempotency receipt was not retained")
        require(self.current()["subscription_epoch"] == 2, "old receipt reverted active epoch")
        stale_epoch = copy.deepcopy(self.rotated)
        stale_epoch["request_id"] = identifier(3)
        stale_epoch["subscription"]["subscription_epoch"] = 1
        self.import_value(stale_epoch, error="epoch_conflict")
        third = self.cli("push", "wake", ACCOUNT)
        self.drain()
        third_body = self.capture_event(third, "wake", 2, self.new_auth)
        self.checker.must_reject(lambda: self.checker.decrypt(third_body, self.private, self.auth), "old-auth-after-rotation")
        self.mark("same-URL auth/epoch rotation purges old queue;old receipt cannot roll back;old auth cannot decrypt new event")

    def stale_and_recovery(self):
        self.stage = "stale endpoint and authenticated recovery"
        original = self.rows("SELECT * FROM connections WHERE uuid=?", (ACCOUNT,))
        self.provider.statuses.put(410)
        queued = self.cli("push", "wake", ACCOUNT)
        self.drain()
        self.capture_event(queued, "wake", 2, self.new_auth)
        require(self.current()["state"] == "stale", "HTTP410 did not mark subscription stale")
        require(self.rows("SELECT * FROM connections WHERE uuid=?", (ACCOUNT,)) == original, "provider410 modified Signal connection")
        require(original[0][4] == 0 and self.queued() == 0, "provider410 forbade Signal credentials or retained queue")
        self.cli("push", "wake", ACCOUNT, error="subscription_inactive")
        require(self.import_value(self.rotated) == self.rotated_receipt, "stale request replay changed original receipt")
        require(self.current()["state"] == "stale", "old receipt reactivated stale subscription")
        same_epoch = copy.deepcopy(self.rotated)
        same_epoch["request_id"] = identifier(4)
        self.import_value(same_epoch, error="epoch_conflict")
        self.recovered = copy.deepcopy(self.rotated)
        self.recovered["request_id"] = identifier(5)
        self.recovered["subscription"].update(subscription_epoch=3, auth=encoded(self.recovered_auth))
        self.import_value(self.recovered)
        require(self.current()["state"] == "active" and self.current()["subscription_epoch"] == 3, "next-epoch protected import did not recover stale endpoint")
        require(self.rows("SELECT forbidden FROM connections WHERE uuid=?", (ACCOUNT,)) == [(0,)], "recovery changed unrelated Signal forbidden state")
        self.mark("HTTP410 stops push without unlink/forbid;old request/same epoch cannot reactivate;next epoch recovers")

    def authorization_and_receipts(self):
        self.stage = "account allowlist and receipt recovery without destination revalidation"
        self.cli("push", "wake", ACCOUNT)
        sent = self.provider.count
        narrow = self.make_config(allowed_uuids=[OTHER_ACCOUNT])
        require(self.cli("push", "drain", "--once", config=narrow) == {"processed": True}, "revoked queued item was not consumed")
        require(self.provider.count == sent and self.queued() == 0, "revoked account reached provider")
        self.cli("push", "wake", ACCOUNT, config=narrow, error="invalid_enrollment")
        self.cli("connection", "ping", ACCOUNT, config=narrow, error="invalid_enrollment")
        target = ["--account-id", ACCOUNT, "--receiver-id", identifier(7)]
        self.cli("recovery", "relay", *target, "--stdin", config=narrow,
                 data=b"{}", error="invalid_enrollment")
        self.cli("recovery", "check-pending", *target, "--installation-id", identifier(8),
                 "--generation", "1", "--nonce", "synthetic", "--device-signature", "synthetic",
                 config=narrow, error="invalid_enrollment")
        self.cli("recovery", "drain", "--once")
        now = int(time.time())
        self.rows("""INSERT INTO recovery_commands
                   (command_id, account_id, receiver_id, receiver_generation, subscription_epoch,
                    envelope_json, issued_at, expires_at, state, updated_at)
                   VALUES (?, ?, ?, ?, 1, '{}', ?, ?, 'queued', ?)""",
                  (identifier(9), ACCOUNT, identifier(7), identifier(8), now, now + 300, now))
        self.cli("recovery", "drain", "--once", config=narrow, error="invalid_enrollment")
        require(self.rows("SELECT state, envelope_json FROM recovery_commands WHERE command_id=?",
                          (identifier(9),)) == [("failed", None)], "disallowed recovery retained its envelope")
        self.mark("account allowlist blocks recovery enqueue, pending retrieval and queued delivery")
        self.import_value(self.recovered, config=narrow, error="invalid_enrollment")
        require(self.provider.count == sent, "revoked new operation reached provider")
        self.mark("narrow account allowlist blocks existing queue,new wake/ping,and enrollment receipt access")

        receipt_only = copy.deepcopy(self.enrollment)
        receipt_only.update(account_id=OTHER_ACCOUNT, request_id=identifier(6))
        receipt_only["subscription"]["endpoint"] = "https://receipt.example.invalid/SYNTHETIC-RECEIPT-CANARY"
        initial_config = self.make_config(allowed_endpoints=["https://receipt.example.invalid/"])
        receipt = self.import_value(receipt_only, config=initial_config)
        # An explicit origin permits initial import without DNS. Empty current
        # policy rejects all new destinations, yet recovery of the same stored
        # receipt needs neither DNS nor endpoint authorization and changes no state.
        denied_config = self.make_config(allowed_endpoints=[])
        before = self.snapshot()
        require(self.import_value(receipt_only, config=denied_config) == receipt, "stored receipt depended on current destination availability/policy")
        require(self.snapshot() == before, "receipt-only recovery mutated state")
        receipt_only["request_id"] = identifier(7)
        self.import_value(receipt_only, config=denied_config, error="invalid_endpoint")
        self.cli("connection", "remove", OTHER_ACCOUNT)
        self.mark("stored receipt recovery bypasses unavailable .invalid destination/current destination policy;new request remains denied")

    def molly_boundaries(self):
        self.stage = "persistent Molly cannot replace encrypted enrollment"
        config = self.make_config(molly_primary=True, allowed_uuids=[ACCOUNT, OTHER_ACCOUNT])
        command = ("connection", "import-molly")
        line = f"connection add {ACCOUNT} 2 {PASSWORD} {self.provider.origin}{ENDPOINT_PATH}".encode()
        before = self.snapshot()
        self.cli(*command, config=config, data=line, error="epoch_conflict")
        self.cli(*command, "--replace", config=config, data=line, error="not_found")
        require(self.snapshot() == before, "Molly import changed encrypted account")
        self.stage = "Molly bridge resists implicit conversion"
        other = line.replace(ACCOUNT.encode(), OTHER_ACCOUNT.encode())
        self.cli(*command, config=config, data=other)
        require(self.provider.take()[2] == b'{"urgent":true}', "unexpected initial Molly payload")
        bridge = json.loads((ROOT / "contracts/encrypted-push/v4/fixtures/bridge.json").read_text())
        bridge["account_id"] = OTHER_ACCOUNT
        bridge["subscription"]["endpoint"] = self.provider.origin + "/OTHER-ENCRYPTED"
        self.import_value(bridge, config=config, error="epoch_conflict")
        self.cli("connection", "add", OTHER_ACCOUNT, "2", PASSWORD, self.provider.origin + ENDPOINT_PATH,
                 config=self.make_config(legacy_wake_until=int(time.time()) + 60), error="encryption_required")
        self.cli("connection", "remove", OTHER_ACCOUNT, config=config)
        self.mark("Molly and encrypted primary imports cannot overwrite one another or downgrade to legacy")

    def legacy_boundaries(self):
        self.stage = "explicit bounded legacy wake and downgrade refusal"
        arguments = ("connection", "add", LEGACY_ACCOUNT, "2", PASSWORD, self.provider.origin + ENDPOINT_PATH)
        self.cli(*arguments, error="legacy_disabled")
        expired = self.make_config(legacy_wake_until=int(time.time()) - 1)
        self.cli(*arguments, config=expired, error="legacy_disabled")
        too_long = self.make_config(legacy_wake_until=int(time.time()) + 90_000)
        self.cli("migrate", config=too_long, plain_error="invalid_legacy_deadline")
        allowed = self.make_config(legacy_wake_until=int(time.time()) + 60)
        self.cli("connection", "add", ACCOUNT, "2", PASSWORD, self.provider.origin + ENDPOINT_PATH,
                 config=allowed, error="encryption_required")
        require(self.cli(*arguments, config=allowed) == {"registered": True, "mode": "legacy_wake"}, "explicit legacy registration failed")
        _, headers, body = self.provider.take()
        require(body == b'{"urgent":true}' and headers.get("content-type") == "application/json", "legacy mode gained richer caller-selected content")
        require("content-encoding" not in headers and "topic" not in headers and int(headers["ttl"]) <= 300,
                "legacy mode falsely advertises encryption or has unbounded TTL")
        self.cli("connection", "remove", LEGACY_ACCOUNT)
        self.cli("qr-code", "airgapped", error="legacy_disabled")
        self.cli("qr-code", "url", "https://discovery.example.invalid/", config=allowed, error="legacy_disabled")
        self.mark("legacy disabled/expired/overlong gates;explicit fixed wake only;encrypted account cannot downgrade;edge QR enrollment refused")

    def http(self, port, method, path, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
        try:
            connection.request(method, path, body=body, headers={"Content-Type": "application/json"} if body else {})
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def worker_and_discovery(self):
        self.stage = "push-only worker and private readiness/discovery"
        public_port, ready_port = fresh_port(), fresh_port()
        while ready_port == public_port:
            ready_port = fresh_port()
        config = self.make_config(webserver=True, port=public_port, ready_port=ready_port)
        expired_session = identifier(271)
        now = int(time.time())
        with sqlite3.connect(self.db) as connection:
            connection.execute("INSERT INTO pairing_sessions VALUES (?,?,?,'active',?,?)",
                               (expired_session, now - 600, now - 300, "{}", bytes(32)))
        stdout = (self.directory / "worker.stdout").open("w+b")
        stderr = (self.directory / "worker.stderr").open("w+b")
        self.worker_files = (stdout, stderr)
        self.worker = subprocess.Popen(
            [str(self.binary), "--config", str(config), "server"],
            cwd=self.directory, env=self.env, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
        )
        deadline = time.monotonic() + 10
        ready = False
        while time.monotonic() < deadline:
            require(self.worker.poll() is None, "push-only worker exited before readiness")
            try:
                status, body = self.http(ready_port, "GET", "/readyz")
                public_status, _ = self.http(public_port, "GET", "/discover")
                ready = status == 200 and json.loads(body) == {"ready": True} and public_status == 200
                if ready and self.rows("SELECT state,private_key FROM pairing_sessions WHERE session_id=?",
                                       (expired_session,)) == [("expired", None)]:
                    break
                ready = False
            except (OSError, ValueError, http.client.HTTPException):
                pass
            time.sleep(0.05)
        require(ready, "server did not become ready, expose discovery, and reap the expired pairing")
        require(self.cli("ready", config=config) == {"ready": True}, "private CLI readiness probe failed")
        # Linux is the supported runtime. Verify the actual listening address,
        # not merely that a request to loopback happened to succeed.
        with open("/proc/net/tcp", encoding="ascii") as sockets:
            bound = [line.split()[1].split(":")[0] for line in sockets.readlines()[1:]
                     if line.split()[1].endswith(f":{ready_port:04X}") and line.split()[3] == "0A"]
        require(bound == ["0100007F"], "readiness listener is not exclusively127.0.0.1")
        require(self.http(public_port, "GET", "/readyz")[0] == 404, "readiness leaked to discovery listener")
        discovery_status, discovery = self.http(public_port, "GET", "/discover")
        require(discovery_status == 200 and json.loads(discovery)["colliesocket"]["enrollment"] == "private_import", "discovery does not advertise private enrollment")
        page_status, page = self.http(public_port, "GET", "/")
        require(page_status == 200 and b"protected private import" in page, "discovery page lacks private-import guidance")
        require(all(marker not in page.lower() for marker in [b"<svg", b"<img", b"mollysocket://", b"qrcode"]), "public discovery exposes QR enrollment")
        before = self.snapshot()
        require(self.http(public_port, "POST", "/", compact(self.enrollment))[0] == 404, "public HTTP accepted enrollment credentials")
        require(self.http(public_port, "POST", "/pairing/v1/submit", b"{}")[0] == 404,
                "public HTTP exposes a pairing submission path")
        require(self.snapshot() == before, "public HTTP modified enrollment state")
        self.mark("real push-only server;readiness bound127.0.0.1;CLI probe;public ready404/POST404;discovery has no QR credential path")

        queued = self.cli("push", "wake", ACCOUNT)
        self.capture_event(queued, "wake", 3, self.recovered_auth, timeout=5)
        deadline = time.monotonic() + 5
        while self.queued() and time.monotonic() < deadline:
            time.sleep(0.02)
        require(self.queued() == 0, "worker did not complete provider acceptance")
        self.stop_worker()
        self.mark("actual background worker sends independently decrypted wake;SIGTERM exits cleanly")

    def stop_worker(self):
        if self.worker is None:
            return
        worker, self.worker = self.worker, None
        if worker.poll() is None:
            worker.terminate()
        try:
            returncode = worker.wait(timeout=5)
        except subprocess.TimeoutExpired:
            worker.kill()
            worker.wait(timeout=5)
            returncode = -1
        for stream in self.worker_files:
            stream.seek(0)
            self.outputs.append(stream.read())
            stream.close()
        self.worker_files = None
        require(returncode == 0, "push-only server did not shut down cleanly")

    def receiver_fanout(self):
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.asymmetric import ec, x25519
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        self.stage = "v4 active-bridge pairing and migration"
        contract = ROOT / "contracts/pairing/v1"
        spec = importlib.util.spec_from_file_location("pairing_v4_client", contract / "tools/conformance.py")
        pairing = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pairing)
        fixtures = ROOT / "contracts/encrypted-push/v4/fixtures"
        database = self.directory / "receiver-state" / "state.db"
        config = self.make_config(db=str(database),
                                  vapid_privkey="DSqYuWchrB6yIMYJtidvqANeRQic4uWy34afzZRsZnI")

        def call(*args, **options):
            return self.cli(*args, config=config, **options)

        def offer(add=True, **options):
            args = ("--intent", "add_receiver", "--account-id", ACCOUNT) if add else ()
            return call("pairing", "create", "--host-label", "Receiver lab", *args, **options)

        def pair(offered, value, **options):
            client = x25519.X25519PrivateKey.generate()
            request = pairing.seal_request(offered, client, os.urandom(12), compact(value))
            receipt = call("pairing", "submit", "--stdin", data=compact(request), **options)
            if "error" not in options:
                return pairing.open_receipt(offered, request, receipt, client)

        def status(read_only=True):
            before = self.snapshot(database) if read_only else None
            result = call("enrollment", "status", ACCOUNT)["enrollments"]
            if read_only:
                require(self.snapshot(database) == before, "v4 status modified the database")
            return {row["receiver_id"]: row for row in result}

        def revoke(receiver, expected):
            require(call("enrollment", "revoke", "--account-id", ACCOUNT,
                         "--receiver-id", receiver["receiver_id"]) == {"revoked": expected},
                    "v4 revoke reported the wrong change")

        offer(error="not_found")
        legacy = json.loads((ROOT / "contracts/encrypted-push/v3/fixtures/enrollment-keyed-v3.json").read_text())
        legacy["password"] = "SYNTHETIC-V4-BRIDGE-PASSWORD"
        legacy["subscription"].update(endpoint=self.provider.origin + ENDPOINT_PATH,
                                      p256dh=self.metadata["p256dh"], auth=self.metadata["auth"])
        self.import_value(legacy, config=config)
        legacy_lease = self.rows("SELECT * FROM encrypted_push_queue", database=database)
        session = offer(add=False)["session_id"]
        pairing_rows = self.rows("SELECT * FROM pairing_sessions", database=database)
        with sqlite3.connect(database) as db:
            db.executescript("""
                DROP TABLE receiver_pairing_targets;
                DROP TABLE receiver_push_queue;
                DROP TABLE receiver_enrollment_requests;
                DROP TABLE receiver_bridges;
                DROP TABLE push_receivers;
                DROP TRIGGER receiver_bridge_insert_guard;
                DROP TRIGGER receiver_bridge_update_guard;
                DROP TRIGGER receiver_bridge_delete_guard;
                PRAGMA user_version=6;
            """)
        require(call("migrate") == {"schema_version": 8}, "schema 6 did not migrate")
        require(self.rows("SELECT * FROM encrypted_push_queue", database=database) == legacy_lease and
                self.rows("SELECT * FROM pairing_sessions", database=database) == pairing_rows,
                "schema 8 migration changed legacy queue or pairing sessions")
        call("pairing", "cancel", session)
        with sqlite3.connect(database) as db:
            db.execute("UPDATE connections SET forbidden=1")
        offer(error="not_found")
        with sqlite3.connect(database) as db:
            db.execute("UPDATE connections SET forbidden=0")
        self.mark("schema6 migration preserves pending v3 event and pairing session; add_receiver requires a non-forbidden encrypted bridge")

        paths = ["/SYNTHETIC-V4-SECONDARY-PATH", "/SYNTHETIC-V4-THIRD-PATH"]
        receivers, keys = [], []
        for index, path in enumerate(paths, 1):
            receiver = json.loads((fixtures / "receiver.json").read_text())
            private = ec.generate_private_key(ec.SECP256R1())
            auth = bytes([220 + index] * 16)
            public = private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
            receiver.update(receiver_id=identifier(460 + index), request_id=identifier(470 + index),
                            control_key=encoded(bytes([136 + index] * 32)), label=f"Phone {index}")
            receiver["subscription"].update(endpoint=self.provider.origin + path,
                                            p256dh=encoded(public), auth=encoded(auth))
            receivers.append(receiver)
            keys.append((private, auth))
        a, b = receivers
        invite = offer()
        before = self.snapshot(database)
        pair(invite, {**a, "account_id": OTHER_ACCOUNT}, error="invalid_enrollment")
        pair(invite, {**a, "device_id": a["device_id"] + 1}, error="invalid_session")
        pair(invite, {**a, "password": legacy["password"]}, error="invalid_enrollment")
        require(self.snapshot(database) == before, "rejected receiver import changed state")
        bridge_only = offer(add=False)
        pair(bridge_only, a, error="invalid_enrollment")
        call("pairing", "cancel", bridge_only["session_id"])
        require(call("pairing", "status", invite["session_id"])["state"] == "active",
                "invalid receiver import consumed its invitation")
        require(self.rows("SELECT count(*) FROM push_receivers", database=database) == [(0,)],
                "invalid receiver import created a route")
        receipt = pair(invite, a)
        require(receipt["receiver_id"] == a["receiver_id"] and receipt["request_id"] == a["request_id"]
                and receipt["replayed"] is False, "add_receiver did not return its authenticated v4 receipt")
        pair(invite, b, error="session_consumed")
        extra_invite = offer()
        pair(extra_invite, {**b, "receiver_id": a["receiver_id"]}, error="epoch_conflict")
        pair(extra_invite, {**b, "control_key": a["control_key"]}, error="invalid_enrollment")
        bad_endpoint = copy.deepcopy(b)
        bad_endpoint["subscription"]["endpoint"] = "https://other.example.invalid/private"
        pair(extra_invite, bad_endpoint, error="invalid_endpoint")
        pair(extra_invite, b)
        statuses = status()
        require(list(statuses) == [None, a["receiver_id"], b["receiver_id"]]
                and statuses[None]["mode"] == "encrypted_v3"
                and statuses[a["receiver_id"]]["label"] == a["label"]
                and statuses[b["receiver_id"]]["mode"] == "encrypted_v4",
                "status lost a legacy or v4 route")
        self.mark("sealed add_receiver binds account, device, intent and provider; receiver IDs and control keys are independent")

        def capture(expected, kind, code=None):
            events = {}
            for _ in expected:
                path, headers, body = self.provider.take(timeout=5)
                require(path in expected and path not in events, "fan-out missed or repeated a route")
                require(headers.get("content-encoding") == "aes128gcm" and len(body) == 4096,
                        "fan-out route did not use encrypted Web Push")
                if path == ENDPOINT_PATH:
                    event = json.loads(self.checker.decrypt(body, self.private, self.auth))
                    require(event["version"] == 3 and event["import_id"] == legacy["request_id"],
                            "v3 primary lost its legacy event identity")
                else:
                    index = paths.index(path)
                    private, auth = keys[index]
                    event = json.loads(self.checker.decrypt(body, private, auth))
                    target = receivers[index]
                    require(event["version"] == 4 and event["receiver_id"] == target["receiver_id"]
                            and event["import_id"] == target["request_id"]
                            and event["instance"] == target["subscription"]["instance"]
                            and event["subscription_epoch"] == 1,
                            "v4 ciphertext has the wrong receiver state")
                    wrong_private, wrong_auth = keys[1 - index]
                    try:
                        self.checker.decrypt(body, wrong_private, wrong_auth)
                    except InvalidTag:
                        pass
                    else:
                        raise CheckFailure("v4 ciphertext authenticated under the other receiver's keys")
                require(event["kind"] == kind and event.get("code") == code,
                        "fan-out produced an unexpected event")
                events[path] = event["event_id"]
            require(len(set(events.values())) == len(events), "fan-out reused event IDs")
            return events

        for _ in range(3):
            call("push", "drain", "--once")
        capture([ENDPOINT_PATH, *paths], "status", "enrollment_imported")
        self.stage = "concurrent v4 provider attempts and failure isolation"
        ready_port = fresh_port()
        worker_config = self.make_config(db=str(database), ready_port=ready_port)
        self.worker_files = tuple((self.directory / f"v4-worker.{name}").open("w+b")
                                  for name in ("stdout", "stderr"))
        self.worker = subprocess.Popen(
            [str(self.binary), "--config", str(worker_config), "server"],
            cwd=self.directory, env=self.env, stdin=subprocess.DEVNULL,
            stdout=self.worker_files[0], stderr=self.worker_files[1],
        )
        release = threading.Event()

        def slow_rejection():
            release.wait(8)
            return 410

        self.provider.respond_by_path[paths[0]] = slow_rejection
        try:
            queue_receipt = call("push", "wake", ACCOUNT)
            events = capture([ENDPOINT_PATH, *paths], "wake")
            require(set(events.values()) == set(queue_receipt["event_ids"]), "fan-out receipt mismatched ciphertext")
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                queued = self.rows("SELECT (SELECT count(*) FROM encrypted_push_queue) + "
                                   "(SELECT count(*) FROM receiver_push_queue)", database=database)
                if queued == [(1,)]:
                    break
                time.sleep(0.02)
            require(queued == [(1,)], "slow provider blocked another receiver")
        finally:
            release.set()
            del self.provider.respond_by_path[paths[0]]
        deadline = time.monotonic() + 5
        while status(read_only=False)[a["receiver_id"]]["state"] == "active" and time.monotonic() < deadline:
            time.sleep(0.02)
        self.stop_worker()
        require(status()[a["receiver_id"]]["state"] == "stale"
                and status()[b["receiver_id"]]["state"] == "active" and status()[None]["active"],
                "provider failure changed the bridge or another receiver")
        self.mark("three concurrent routes decrypt with only their own keys; slow HTTP410 does not block or retire healthy routes")

        self.stage = "v4 primary upgrade and target-only revocation"
        invite = offer()
        new_primary = json.loads((fixtures / "bridge.json").read_text())
        new_primary["password"] = legacy["password"]
        new_primary["subscription"].update(
            subscription_epoch=2, endpoint=self.provider.origin + "/SYNTHETIC-V4-PRIMARY-PATH")
        bridge_offer = offer(add=False)
        pair(bridge_offer, {**new_primary, "device_id": legacy["device_id"] + 1}, error="epoch_conflict")
        pair(bridge_offer, new_primary)
        pending = json.loads((fixtures / "receiver.json").read_text())
        pending["subscription"]["endpoint"] = self.provider.origin + paths[1]
        pair(invite, pending, error="invalid_session")
        require(status()[b["receiver_id"]]["subscription_epoch"] == 1 and None not in status(),
                "primary upgrade disturbed a sibling or kept the legacy route live")
        require(self.rows("SELECT device_id,password FROM connections", database=database)
                == [(legacy["device_id"], legacy["password"])], "primary upgrade re-linked Signal")
        require(self.import_value(legacy, config=config)["replayed"], "primary upgrade discarded a v3 receipt")
        call("push", "wake", ACCOUNT)
        revoke(b, True)
        revoke(b, False)
        require(status()[b["receiver_id"]]["state"] == "revoked"
                and not status()[b["receiver_id"]]["has_control_key"]
                and status()[new_primary["receiver_id"]]["active"],
                "revocation affected a sibling or retained the target key")
        require(self.rows("SELECT count(*) FROM receiver_push_queue WHERE receiver_id=?",
                          (b["receiver_id"],), database) == [(0,)], "revoked queue was retained")
        pair(offer(), {**b, "request_id": identifier(490)}, error="epoch_conflict")
        # Replacing a revoked primary requires an unused receiver identity.
        revoke(new_primary, True)
        replacement = copy.deepcopy(new_primary)
        replacement.update(receiver_id=identifier(491), request_id=identifier(492),
                           control_key=encoded(bytes([211] * 32)), password="SYNTHETIC-V4-NEW-PASSWORD")
        replacement["subscription"]["subscription_epoch"] = 1
        replacement_offer = offer(add=False)
        with sqlite3.connect(database) as db:
            db.execute("UPDATE connections SET forbidden=1")
        before = self.snapshot(database)
        pair(replacement_offer, {**replacement, "password": legacy["password"]},
             error="invalid_enrollment")
        require(self.snapshot(database) == before,
                "rejected Signal credentials changed state or consumed the pairing session")
        pair(replacement_offer, replacement)
        require(self.rows("SELECT forbidden FROM connections", database=database) == [(0,)],
                "corrected bridge credentials did not clear the rejection")
        require(status()[new_primary["receiver_id"]]["state"] == "revoked"
                and status()[replacement["receiver_id"]]["active"], "primary replacement revived a revoked UUID")
        require(call("connection", "remove", ACCOUNT) == {"removed": True, "signal_unlinked": False},
                "account removal did not clear its v4 routes")
        self.mark("v4 pair_bridge upgrades v3 without re-linking; old invitations cannot submit; revoke and primary replacement preserve sibling state")
        self.mark("known-rejected Signal credentials leave v4 bridge pairing available for correction")

        canaries = [legacy["password"], replacement["password"], replacement["control_key"],
                    "SYNTHETIC-V4-PRIMARY-PATH", *paths]
        for receiver in receivers:
            canaries += [receiver["control_key"], receiver["subscription"]["auth"],
                         receiver["subscription"]["p256dh"]]
        require(all(canary.encode() not in output for canary in canaries for output in self.outputs),
                "v4 CLI or worker trace exposed a credential")
        self.mark("v4 worker and pairing trace redact receiver endpoints, keys, auth secrets and bridge passwords")

    def redaction_and_removal(self):
        self.stage = "trace redaction and explicit local removal"
        self.cli("connection", "list")
        self.cli("test", "endpoint", self.provider.origin + ENDPOINT_PATH, raw=True)
        joined = b"\n".join(self.outputs)
        canaries = [
            PASSWORD, "SYNTHETIC-ENDPOINT-CANARY", "SYNTHETIC-QUERY-CANARY",
            "SYNTHETIC-RECEIPT-CANARY", self.metadata["auth"], self.metadata["p256dh"],
            self.metadata["receiver_private"], encoded(self.new_auth), encoded(self.recovered_auth),
        ]
        require(all(marker.encode() not in joined for marker in canaries), "CLI or worker trace output exposed a synthetic secret canary")
        self.mark("trace plus specific dependency selectors cannot expose endpoint,password,auth,or receiver-key canaries in CLI/worker output")
        sent = self.provider.count
        require(self.cli("connection", "remove", ACCOUNT) == {"removed": True, "signal_unlinked": False}, "local removal implies Signal unlink")
        require(self.cli("connection", "remove", ACCOUNT) == {"removed": False, "signal_unlinked": False}, "local removal is not idempotent")
        require(self.rows("SELECT count(*) FROM connections") == [(0,)] and self.queued() == 0, "local removal retained account or queue")
        self.cli("enrollment", "status", ACCOUNT, error="not_found")
        require(self.provider.count == sent, "local removal unexpectedly contacted provider")
        self.mark("explicit idempotent local removal clears state and reports signal_unlinkedfalse")

    def remote_offer(self, contract, path, sequence, account=ACCOUNT, previous=None):
        """A phone's signed offer, built by code independent of the server."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        device = Ed25519PrivateKey.from_private_bytes(bytes([98] * 32))
        offer = {**(previous or {
            "protocol": contract.PROTOCOL, "account_id": account,
            "product": "collieim-android-trailblazer", "installation_id": str(uuid.uuid4()),
            "generation": 1, "label": "Synthetic phone",
            "controller_public_key": encoded(contract.Owner(bytes([97] * 32)).public),
            "device_public_key": encoded(contract.public(device)),
            "pairing_secret": encoded(bytes([99] * 32)), "lock_allowed": True, "erase_allowed": True,
            "p256dh": self.metadata["p256dh"], "auth": self.metadata["auth"],
        }), "sequence": sequence, "endpoint": self.provider.origin + path}
        offer["signature"] = encoded(device.sign(contract.offer_transcript(offer)))
        return offer

    def capture_remote(self, path):
        observed, headers, body = self.provider.take(timeout=15)
        require(observed == path and len(body) == 4096, "remote push used the wrong address or size")
        return int(headers["ttl"]), self.checker.decrypt(body, self.private, self.auth)

    def remote_erase(self):
        self.stage = "remote lock and erase without a Signal account"
        contract = load_contract("remote-control/v2")
        owner = contract.Owner(bytes([97] * 32))
        require(self.rows("SELECT count(*) FROM connections") == [(0,)], "this stage needs an unlinked account")
        first_path, second_path = "/SYNTHETIC-REMOTE-A", "/SYNTHETIC-REMOTE-B"
        offer = self.remote_offer(contract, first_path, 1)
        phone, target = contract.Phone(offer), ("--installation-id", offer["installation_id"])
        waiting = self.cli("remote", "offer", "--stdin", data=compact(offer))
        require(waiting["result"] == "waiting", "a new phone was not held for confirmation")
        now = int(time.time())
        lock_id, lock = owner.command(offer, "lock", now, 600)
        self.cli("remote", "send", *target, "--stdin", data=encoded(lock).encode(), error="phone_not_approved")
        self.cli("remote", "approve", *target, "--fingerprint", "0000-0000-0000-0000-0000-0000",
                 error="fingerprint_mismatch")
        expected = contract.fingerprint(contract.unb64(offer["device_public_key"]))
        require(waiting["fingerprint"] == expected, "server and phone show different fingerprints")
        narrow = self.make_config(allowed_uuids=[OTHER_ACCOUNT])
        closed = self.make_config(allowed_endpoints=[])
        self.cli("remote", "approve", *target, "--fingerprint", expected, config=narrow, error="invalid_enrollment")
        self.cli("remote", "approve", *target, "--fingerprint", expected, config=closed, error="invalid_endpoint")
        self.cli("remote", "approve", *target, "--fingerprint", expected)
        require(self.cli("remote", "drain", "--once") == {"processed": True}, "approval was not confirmed to the phone")
        _, confirmation = self.capture_remote(first_path)
        require(json.loads(confirmation)["confirmed_sequence"] == 1, "wrong confirmation")
        require(self.cli("remote", "drain", "--once") == {"processed": False}, "confirmation was repeated")
        self.mark("an unlinked account can pair a phone after a fingerprint check;account and address rules still apply")

        self.cli("remote", "send", *target, "--stdin", data=encoded(lock).encode(), config=narrow,
                 error="invalid_enrollment")
        sent = self.cli("remote", "send", *target, "--stdin", data=encoded(lock).encode())
        require(sent["state"] == "sent" and not sent["device_receipt_verified"], "lock was not sent once")
        ttl, plaintext = self.capture_remote(first_path)
        require(590 <= ttl <= 600, "a timed command outlives its deadline at the provider")
        require(phone.receive(plaintext, now) == {"action": "lock", "command_id": lock_id}, "phone refused the lock")

        erase_id, erase = owner.command(offer, "erase", now)
        self.provider.statuses.put(410)
        gone = self.cli("remote", "send", *target, "--stdin", data=encoded(erase).encode())
        self.capture_remote(first_path)
        require(gone["state"] == "queued" and gone["http_status"] == 410, "a gone address dropped the erase")
        require(self.cli("remote", "list")["phones"][0]["address_gone"], "a gone address was not reported")
        moved = self.remote_offer(contract, second_path, 2, previous=offer)
        require(self.cli("remote", "offer", "--stdin", data=compact(moved))["result"] == "updated",
                "a known phone could not change its address")
        self.cli("remote", "offer", "--stdin", data=compact(offer), error="offer_outdated")
        for expected_count in (1, 2):
            self.cli("remote", "drain", "--once")
            ttl, plaintext = self.capture_remote(second_path)
            require(6 * 3600 - 10 <= ttl <= 6 * 3600, "wrong provider lifetime for an erase")
            require(phone.receive(plaintext, int(time.time())) == {"action": "erase", "command_id": erase_id},
                    "phone refused the erase")
            state = self.cli("remote", "status", "--command-id", erase_id)
            require(state["state"] == "queued" and state["sent_count"] == expected_count, "erase was not kept")
            require(state["next_attempt_at"] == state["last_sent_at"] + 6 * 3600, "erase is not repeated every 6 hours")
            # Stands in for the six-hour wait.
            self.rows("UPDATE remote_commands SET next_attempt_at=0 WHERE command_id=?", (erase_id,))
        cancelled = self.cli("remote", "cancel", "--command-id", erase_id)
        require(cancelled["state"] == "cancelled" and cancelled["may_run_until"] > time.time() + 6 * 3600 - 10,
                "cancel hid that the last push can still run")
        try:
            phone.receive(plaintext, cancelled["may_run_until"] + 2)
        except contract.Rejected:
            pass
        else:
            raise CheckFailure("a replayed erase outlived the time shown to the owner")
        self.cli("remote", "drain", "--once")
        require(b"confirmed_sequence" in self.capture_remote(second_path)[1], "address change was not confirmed")
        require(self.cli("remote", "drain", "--once") == {"processed": False}, "a cancelled erase was sent")
        self.mark("lock and erase work with no Signal account;erase survives a gone address,follows a new one,repeats and cancels")

        self.cli("remote", "remove", *target)
        newer = self.remote_offer(contract, second_path, 3, previous=offer)
        self.cli("remote", "offer", "--stdin", data=compact(newer), error="phone_removed")
        require(self.cli("remote", "list") == {"phones": []}, "a removed phone is still listed")
        raw = b"\n".join(self.outputs)
        require(all(marker.encode() not in raw for marker in (first_path, second_path, offer["pairing_secret"])),
                "remote commands printed an address or pairing secret")
        self.mark("removal is final and remote output has no address or pairing secret")

    def backup_offer(self):
        from cryptography.hazmat.primitives.asymmetric import ec, x25519
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        self.stage = "backup offer to one connected phone"
        contract, pairing = load_contract("backup-offer/v1"), load_contract("pairing/v1")
        fixtures = ROOT / "contracts/encrypted-push/v4/fixtures"
        state = self.directory / "backup-state"
        database = state / "state.db"
        config = self.make_config(db=str(database),
                                  vapid_privkey="DSqYuWchrB6yIMYJtidvqANeRQic4uWy34afzZRsZnI")
        first_output = len(self.outputs)
        template = (ROOT / "contracts/backup-offer/v1/fixtures/offer.json").read_text()
        printed = json.loads(template)

        def line(lifetime=590, **changes):
            """Barkup's real output with a new expiry time."""
            expires = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + lifetime))
            if changes:
                return compact({**printed, "expires_at": expires, **changes}) + b"\n"
            return template.replace(printed["expires_at"], expires).encode()

        def send(*arguments, data=None, config=config, account=ACCOUNT, **options):
            return self.cli("backup", "offer", "--account-id", account, *arguments, "--stdin",
                            data=line() if data is None else data, config=config, **options)

        def refused(code, *arguments, **options):
            """Nothing may be sent, and nothing may change."""
            sent, before = self.provider.count, self.snapshot(database)
            error = send(*arguments, error=code, **options)
            require(self.provider.count == sent, f"{code}: a push was sent")
            require(self.snapshot(database) == before, f"{code}: the database changed")
            return error

        def receiver(source, number, path, private, auth):
            value = json.loads((fixtures / f"{source}.json").read_text())
            public = private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
            value.update(receiver_id=identifier(700 + number), request_id=identifier(710 + number),
                         control_key=encoded(bytes([150 + number] * 32)), label=f"Backup phone {number}")
            value["subscription"].update(endpoint=self.provider.origin + path, p256dh=encoded(public),
                                         auth=encoded(auth), instance=f"backup-instance-{number}")
            subscription = value["subscription"]
            phone = contract.Phone(ACCOUNT, value["receiver_id"], subscription["instance"],
                                   subscription["subscription_epoch"], value["request_id"])
            return value, phone

        paths = ["/SYNTHETIC-BACKUP-PATH-1", "/SYNTHETIC-BACKUP-PATH-2"]
        second_key, second_auth = ec.generate_private_key(ec.SECP256R1()), bytes([91] * 16)
        primary, phone = receiver("bridge", 1, paths[0], self.private, self.auth)
        second, second_phone = receiver("receiver", 2, paths[1], second_key, second_auth)
        self.import_value(primary, config=config)
        self.cli("push", "drain", "--once", config=config)
        self.provider.take()

        def capture(path, private, auth):
            observed, headers, body = self.provider.take()
            require(observed == path and len(body) == 4096, "backup offer used the wrong address or size")
            require(headers["content-encoding"] == "aes128gcm" and headers["urgency"] == "normal"
                    and "topic" not in headers, "backup offer does not look like other encrypted pushes")
            return int(headers["ttl"]), self.checker.decrypt(body, private, auth)

        # Barkup's full ten minutes, and a CollieSocket clock that is 30 seconds behind.
        offer, before, sent = line(630), self.snapshot(database), self.provider.count
        result = send(data=offer)
        ttl, plaintext = capture(paths[0], self.private, self.auth)
        now = int(time.time())
        require(set(result) == {"offer_id", "expires_at", "confirmation_code", "provider_accepted",
                                "device_receipt_verified"}
                and result["provider_accepted"] is True and result["device_receipt_verified"] is False,
                "unexpected backup offer output")
        require(295 <= ttl <= 300, "a fresh offer has an unusual provider lifetime")
        offer_id = phone.receive(plaintext, now)
        shown = phone.open(offer_id, now)
        require(offer_id == result["offer_id"]
                and phone.pending["expires_at"] == result["expires_at"], "output and message differ")
        require(shown["address"] == printed["url"], "the phone shows a different backup server")
        attempt, received = phone.confirm(offer_id, result["confirmation_code"], now)
        require(received.encode() + b"\n" == offer, "Barkup's line changed on the way")
        phone.finish(attempt, "synthetic connection")
        try:
            phone.receive(plaintext, now)
        except contract.Rejected as error:
            require(str(error) == "duplicate", "repeated push was refused for the wrong reason")
        else:
            raise CheckFailure("a repeated push asked the owner again")
        require(contract.rejected_by_v4(plaintext), "an older phone would accept the message as an event")
        require(self.snapshot(database) == before and self.provider.count == sent + 1,
                "one offer changed the database or was sent more than once")
        require(self.cli("push", "drain", "--once", config=config) == {"processed": False}, "the offer was queued")
        self.mark("Barkup's line reaches an independent phone byte for byte;repeats,older phones and the queue get nothing")

        send(data=line(60))
        require(45 <= capture(paths[0], self.private, self.auth)[0] <= 50, "the push lifetime is not bound to the offer")
        with_tunnel = line(tunnel="https://push.example.org").rstrip(b"\n") + b"\r\n"
        result, now = send(data=with_tunnel), int(time.time())
        offer_id = phone.receive(capture(paths[0], self.private, self.auth)[1], now)
        phone.open(offer_id, now)
        require(phone.confirm(offer_id, result["confirmation_code"], now)[1].encode() == with_tunnel.rstrip(),
                "tunnel offer changed")
        self.mark("provider lifetime follows the offer;an offer with a tunnel passes unchanged")

        self.stage = "backup offer refusals"
        refused("offer_expired", data=line(-5))
        refused("offer_expired", data=line(9))
        for data in (b"", b"[]", line(700), line() * 2, line(url="http://192.168.1.10:18083"),
                     line(note="x"), compact({key: printed[key] for key in ("url", "token")})):
            refused("invalid_offer", data=data)
        refused("offer_too_large", data=b"{" + b" " * 4096 + b"}")
        refused("no_such_receiver", account=OTHER_ACCOUNT)
        refused("no_such_receiver", "--receiver-id", second["receiver_id"])
        refused("no_such_receiver", account="not-an-account")
        refused("account_not_allowed", config=self.make_config(db=str(database), allowed_uuids=[OTHER_ACCOUNT]))
        refused("destination_not_allowed", config=self.make_config(db=str(database), allowed_endpoints=["*"]))
        database.chmod(0o644)
        refused("state_unavailable")
        database.chmod(0o600)
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))  # Bound but not listening: connections are refused.
            closed = f"http://127.0.0.1:{unused.getsockname()[1]}"
            with sqlite3.connect(database) as db:
                saved = db.execute("SELECT subscription_json FROM push_receivers").fetchone()[0]
                db.execute("UPDATE push_receivers SET subscription_json=?",
                           (saved.replace(self.provider.origin, closed),))
            refused("provider_unreachable", config=self.make_config(db=str(database), allowed_endpoints=[closed]))
            with sqlite3.connect(database) as db:
                db.execute("UPDATE push_receivers SET subscription_json=?", (saved,))
        before = self.snapshot(database)
        for status in (302, 400, 401, 404, 410, 429, 503):
            self.provider.statuses.put(status)
            sent = self.provider.count
            error = send(error="provider_refused")
            require(error["http_status"] == status and self.provider.count == sent + 1,
                    "a refused offer was repeated or its status hidden")
            self.provider.take()
        require(self.snapshot(database) == before, "a refused offer changed the database")
        text, account = line().decode().strip(), ("--account-id", ACCOUNT)
        escaped = text.replace("collie_barkup_pairing", "collie\\u005fbarkup_pairing")
        require(escaped != text and json.loads(escaped) == json.loads(text), "the escaped offer is not the same offer")
        for arguments in (("backup", "offer", *account), ("backup", "offer", *account, "--stdin", text),
                          ("backup", "offer", *account, f"--stdin={text}"), ("backup", "offer", *account, "--offer", text),
                          ("backup", text), ("ba", "off", text), ("backup", "offer", printed["token"]), (text,),
                          ("backups", text), ("push", "drain", text), (escaped,), ("push", f"--offer={escaped}")):
            result = subprocess.run([str(self.binary), "--config", str(config), *arguments],
                                    input=b"", capture_output=True, env=self.env, timeout=15, check=False)
            require(result.returncode == 2 and not result.stdout, "an offer was accepted outside standard input")
            require(b"standard input only" in result.stderr, "a misplaced offer has no explanation")
            for secret in (printed["token"], printed["url"], printed["certificate"][:40]):
                require(secret.encode() not in result.stdout + result.stderr, "a misplaced offer was repeated")
        for arguments in (("push", "SYNTHETIC-TYPO"), ("backup", "offer", "--help")):
            result = subprocess.run([str(self.binary), *arguments], input=b"", capture_output=True, env=self.env,
                                    timeout=15, check=False)
            require(b"SYNTHETIC-TYPO" in result.stderr or b"--receiver-id" in result.stdout,
                    "ordinary usage errors or help changed")
        self.mark("expired,invalid,oversized and misdirected offers are never sent;provider refusals are reported once and change nothing")

        self.stage = "backup offer receiver selection"
        invite = self.cli("pairing", "create", "--host-label", "Backup lab", "--intent", "add_receiver",
                          "--account-id", ACCOUNT, config=config)
        request = pairing.seal_request(invite, x25519.X25519PrivateKey.generate(), os.urandom(12), compact(second))
        self.cli("pairing", "submit", "--stdin", data=compact(request), config=config)
        self.cli("push", "drain", "--once", config=config)
        self.provider.take()
        choices = refused("receiver_id_required")
        require(choices["receivers"] == [{"receiver_id": value["receiver_id"], "label": value["label"]}
                                         for value in (primary, second)], "wrong choices for two phones")
        damage = "UPDATE push_receivers SET subscription_json=? WHERE receiver_id=?"
        saved = self.rows("SELECT subscription_json FROM push_receivers WHERE receiver_id=?",
                          (second["receiver_id"],), database)[0][0]
        self.rows(damage, ("{}", second["receiver_id"]), database)
        refused("state_unavailable", "--receiver-id", second["receiver_id"])
        send("--receiver-id", primary["receiver_id"])
        capture(paths[0], self.private, self.auth)
        self.rows(damage, (saved, second["receiver_id"]), database)
        send("--receiver-id", second["receiver_id"])
        plaintext = capture(paths[1], second_key, second_auth)[1]
        try:
            phone.receive(plaintext, int(time.time()))
        except contract.Rejected as error:
            require(str(error) == "receiver_mismatch", "the other phone refused for the wrong reason")
        else:
            raise CheckFailure("a phone accepted another phone's offer")
        second_phone.receive(plaintext, int(time.time()))
        self.cli("enrollment", "revoke", "--account-id", ACCOUNT, "--receiver-id", second["receiver_id"], config=config)
        refused("receiver_inactive", "--receiver-id", second["receiver_id"])
        send()
        capture(paths[0], self.private, self.auth)
        for table, column, value, restored in (("push_receivers", "state", "stale", "active"),
                                               ("push_receivers", "state", "provider_rejected", "active"),
                                               ("connections", "forbidden", 1, 0)):
            where = f" WHERE {column}!='revoked'"
            self.rows(f"UPDATE {table} SET {column}=?{where}", (value,), database)
            refused("receiver_inactive")
            self.rows(f"UPDATE {table} SET {column}=?{where}", (restored,), database)
        older = ["v1/fixtures/enrollment-valid", "v2/fixtures/enrollment-keyed", "v3/fixtures/enrollment-keyed-v3"]
        for index, source in enumerate(older):
            value = json.loads((ROOT / f"contracts/encrypted-push/{source}.json").read_text())
            value["account_id"] = identifier(720 + index)
            value["subscription"]["endpoint"] = self.provider.origin + "/SYNTHETIC-OLDER"
            self.import_value(value, config=config)
            refused("receiver_not_encrypted_v4", account=value["account_id"])
        legacy = self.make_config(db=str(database), legacy_wake_until=int(time.time()) + 60)
        self.cli("connection", "add", LEGACY_ACCOUNT, "2", PASSWORD, self.provider.origin + ENDPOINT_PATH, config=legacy)
        self.provider.take()
        refused("receiver_not_encrypted_v4", account=LEGACY_ACCOUNT, config=legacy)
        molly = self.make_config(db=str(database), molly_primary=True, allowed_uuids=[OTHER_ACCOUNT])
        self.cli("connection", "import-molly", config=molly, data=(
            f"connection add {OTHER_ACCOUNT} 2 {PASSWORD} {self.provider.origin}{ENDPOINT_PATH}").encode())
        self.provider.take()
        refused("receiver_not_encrypted_v4", account=OTHER_ACCOUNT, config=molly)
        self.mark("one phone is chosen,two must be named;revoked,stale,rejected,older encrypted,plaintext and Molly routes are refused")

        self.stage = "backup offer secrets"
        secrets = [printed["token"], printed["certificate"][:40], *paths, primary["password"],
                   primary["subscription"]["auth"], primary["control_key"], printed["url"]]
        written = b"\n".join(self.outputs[first_output:])
        stored = b"".join(path.read_bytes() for path in state.iterdir())
        require(b"collie_barkup_pairing" not in written + stored, "part of an offer was printed or stored")
        for secret in secrets:
            require(secret.encode() not in written, "backup offer output or trace log contains a secret")
        for secret in secrets[:2]:
            require(secret.encode() not in stored, "the database contains part of an offer")
        require([path.name for path in state.iterdir()] == [database.name], "an extra state file was left behind")
        self.mark("trace logs,errors,output and state files contain no part of an offer,address or key")

    def run(self):
        self.enrollment_status()
        self.migrations()
        self.default_database_path()
        self.pairing()
        self.protected_imports()
        self.encrypted_events_and_rotation()
        self.stale_and_recovery()
        self.authorization_and_receipts()
        self.molly_boundaries()
        self.legacy_boundaries()
        self.worker_and_discovery()
        self.redaction_and_removal()
        self.remote_erase()
        self.receiver_fanout()
        self.backup_offer()
        self.init_bootstrap()

    def init_bootstrap(self):
        self.stage = "init command bootstraps private config, VAPID key, state dir, and user unit"
        init_root = self.directory / "init-bootstrap"
        init_root.mkdir(mode=0o700)
        xdg_config = init_root / "xdg-config"
        xdg_data = init_root / "xdg-data"
        xdg_config.mkdir(mode=0o700)
        xdg_data.mkdir(mode=0o700)
        xdg_env = {"XDG_CONFIG_HOME": str(xdg_config), "XDG_DATA_HOME": str(xdg_data)}
        port = 18021
        first = self.cli(
            "init",
            "--ready-port", str(port),
            "--systemd-user",
            config=False,
            env=xdg_env,
        )
        require(first["created"] == ["config_dir", "state_dir", "vapid_key_file", "config_file", "systemd_user_unit"],
                f"unexpected init created list: {first}")
        require(first["kept"] == [], f"unexpected init kept list: {first}")
        config_dir = Path(first["config_dir"])
        state_dir = Path(first["state_dir"])
        conf_path = Path(first["config_file"])
        vapid_path = Path(first["vapid_key_file"])
        unit_path = Path(first["systemd_user_unit"])
        require(conf_path.name == "config.toml", f"expected config.toml, got {conf_path}")
        require(stat.S_IMODE(config_dir.stat().st_mode) == 0o700, "init config dir must be 0700")
        require(stat.S_IMODE(state_dir.stat().st_mode) == 0o700, "init state dir must be 0700")
        require(stat.S_IMODE(conf_path.stat().st_mode) == 0o600, "init config.toml must be 0600")
        require(stat.S_IMODE(vapid_path.stat().st_mode) == 0o600, "init vapid.key must be 0600")
        require(unit_path.is_file(), "init must create systemd user unit")
        conf_text = conf_path.read_text()
        require("webserver = false" in conf_text and f"ready_port = {port}" in conf_text,
                "init config.toml missing expected defaults")
        vapid_secret = vapid_path.read_text().strip()
        require(len(vapid_secret) >= 32, "init must write a valid VAPID private key")
        for blob in self.outputs:
            require(vapid_secret.encode() not in blob, "init leaked VAPID private key in output")
        # Bare migrate (without -c) must discover XDG config.toml and create colliesocket.db in state_dir.
        migrated = self.cli("migrate", config=False, env=xdg_env)
        require(migrated["schema_version"] == 8, f"unexpected schema_version: {migrated}")
        db_path = Path(first["db"])
        require(db_path.is_file() and stat.S_IMODE(db_path.stat().st_mode) == 0o600, "migrate must create 0600 db")
        require(not (self.directory / "mollysocket.db").exists(), "bare migrate fell back to ./mollysocket.db")
        # Re-running init with default ready_port must preserve existing files and report the kept config's port.
        second = self.cli(
            "init",
            "--systemd-user",
            config=False,
            env=xdg_env,
        )
        require(second["created"] == [], f"second init unexpectedly created items: {second}")
        require(second["ready_port"] == port, f"second init did not report kept ready_port: {second}")
        require("vapid_key_file" in second["kept"] and "config_file" in second["kept"] and "db" in second["kept"],
                f"second init did not preserve existing files: {second}")
        require(vapid_path.read_text().strip() == vapid_secret, "second init overwrote vapid.key")
        require(conf_path.read_text() == conf_text, "second init overwrote config.toml")
        self.mark("init creates 0700/0600 config, VAPID key, state dir, and user unit idempotently without leaking secrets")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "target/debug/mollysocket")
    parser.add_argument("--output", type=Path, help="optional redacted JSON result path")
    arguments = parser.parse_args()
    binary = arguments.binary.resolve()
    if not binary.is_file():
        parser.error("build the server first with cargo build --locked")
    checker_path = ROOT / "crates/colliesocket-push/tools/check_fixtures.py"
    module = importlib.util.spec_from_file_location("independent_push_checker", checker_path)
    checker = importlib.util.module_from_spec(module)
    module.loader.exec_module(checker)
    metadata = json.loads((ROOT / "crates/colliesocket-push/fixtures/metadata.json").read_text())
    require(metadata.get("synthetic") is True, "this test permits only public synthetic fixtures")
    previous_umask = os.umask(0o077)
    result = {
        "result": "FAIL", "scope": "synthetic server CLI and loopback worker; not device/deployment acceptance",
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "python": sys.version.split()[0], "cryptography": checker.cryptography.__version__,
        "openssl": checker.backend.openssl_version_text(), "checks": [], "not_run": NOT_RUN,
    }
    provider = Provider()
    try:
        with tempfile.TemporaryDirectory(prefix="colliesocket-cli-") as temporary:
            directory = Path(temporary)
            directory.chmod(0o700)
            harness = Harness(directory, binary, provider, checker, metadata)
            try:
                harness.run()
                result["result"] = "PASS"
            except CheckFailure as failure:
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
                    result.setdefault("failure", "worker cleanup failed")
                result["checks"] = harness.checks
                result["checks_passed"] = len(harness.checks)
    finally:
        provider.close()
        os.umask(previous_umask)
    rendered = json.dumps(result, indent=2) + "\n"
    if arguments.output:
        private_file(arguments.output, rendered.encode())
    print(rendered, end="")
    return 0 if result["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
