#!/usr/bin/env python3
"""Local process test for v5 lease authentication; no external Signal connection."""
import base64
import concurrent.futures
import hashlib
import hmac
import json
import os
import pathlib
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
BIN = ROOT / "target/debug/mollysocket"
SCRATCH = pathlib.Path.home() / "agent-scratch/colliesocket/v5-process-tests"
SCRATCH.mkdir(parents=True, exist_ok=True)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def request(url, data=None):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data), timeout=3) as result:
            return result.status, result.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def main():
    directory = pathlib.Path(tempfile.mkdtemp(dir=SCRATCH))
    os.chmod(directory, 0o700)
    process = None
    try:
        key = bytes(range(32))
        secret = directory / "key"
        secret.write_bytes(key)
        os.chmod(secret, 0o600)
        seed = directory / "oprf-seed"
        seed.write_bytes(b"s" * 32)
        os.chmod(seed, 0o600)
        handle_file = directory / "oprf-handle"
        handle_file.write_bytes(b"a" * 32)
        os.chmod(handle_file, 0o600)
        provision = directory / "oprf-provision"
        provision.write_bytes(b"a" * 32 + b"b" * 32)
        os.chmod(provision, 0o600)
        web_port, ready_port = port(), port()
        while ready_port == web_port:
            ready_port = port()
        config = directory / "config.toml"
        config.write_text(f'''host = "127.0.0.1"
port = {web_port}
ready_port = {ready_port}
webserver = true
push_only = true
signal_env = "Staging"
db = "{directory}/state/db"
v5_key_file = "{secret}"
oprf_seed_file = "{seed}"
allowed_uuids = ["*"]
allowed_endpoints = ["https://8.8.8.8"]
''')
        os.chmod(config, 0o600)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("MOLLY_", "ROCKET_"))}
        subprocess.run([str(BIN), "--config", str(config), "oprf-provision", "--file", str(provision)], env=env, check=True, stdout=subprocess.DEVNULL)
        url = f"http://127.0.0.1:{web_port}"
        def start():
            child = subprocess.Popen([str(BIN), "--config", str(config), "server"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
            for _ in range(100):
                if child.poll() is not None:
                    raise RuntimeError("server exited before startup")
                try:
                    status, payload = request(url + "/v5/boot")
                    if status == 200:
                        return child, base64.urlsafe_b64decode(json.loads(payload)["boot"] + "=")
                except (OSError, urllib.error.URLError):
                    time.sleep(0.05)
            child.terminate()
            child.wait(timeout=5)
            raise RuntimeError("server failed to start")
        process, boot = start()
        # A second v5 service must not advance the shared floor behind the
        # first service's in-memory registry.
        duplicate_config = directory / "duplicate.toml"
        duplicate_port, duplicate_ready = port(), port()
        while duplicate_port in (web_port, ready_port) or duplicate_ready in (web_port, ready_port, duplicate_port):
            duplicate_port, duplicate_ready = port(), port()
        lines = config.read_text().splitlines()
        lines = [f"port = {duplicate_port}" if line.startswith("port = ") else
                 f"ready_port = {duplicate_ready}" if line.startswith("ready_port = ") else line
                 for line in lines]
        duplicate_config.write_text("\n".join(lines) + "\nv5_min_valid_epoch = 2\n")
        os.chmod(duplicate_config, 0o600)
        duplicate = subprocess.Popen([str(BIN), "--config", str(duplicate_config), "server"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        try:
            assert duplicate.wait(timeout=10) != 0
        finally:
            if duplicate.poll() is None:
                duplicate.terminate(); duplicate.wait(timeout=10)
        with sqlite3.connect(directory / "state/db") as db:
            assert db.execute("SELECT floor FROM v5_epoch_floor").fetchall() == [(1,)]
        fixture = json.loads((ROOT / "contracts/encrypted-push/v4/fixtures/receiver.json").read_text())
        sub = fixture["subscription"]
        obj = {"handle": b64(b"h" * 32), "account_id": fixture["account_id"], "device_id": 2,
               "password": "synthetic-password", "endpoint": "https://8.8.8.8/test",
               "p256dh": sub["p256dh"], "auth": sub["auth"], "wake_key": b64(b"w" * 32), "lease_key": b64(b"l" * 32),
               "epoch": 1, "sequence": 1, "ttl": 60}
        payload = json.dumps(obj, separators=(",", ":")).encode()
        mac = hmac.new(key, b"CollieSocket-v5-lease" + boot + payload, hashlib.sha256).digest()
        assert request(url + "/v5/lease", b"x" * 32 + payload)[0] == 400
        assert request(url + "/v5/lease", mac + payload)[0] == 204
        assert request(url + "/v5/lease", mac + payload)[0] == 400
        obj["sequence"] = 2
        updated = json.dumps(obj, separators=(",", ":")).encode()
        root_mac = hmac.new(key, b"CollieSocket-v5-lease" + boot + updated, hashlib.sha256).digest()
        assert request(url + "/v5/lease", root_mac + updated)[0] == 400
        lease_mac = hmac.new(b"l" * 32, b"CollieSocket-v5-lease" + boot + updated, hashlib.sha256).digest()
        assert request(url + "/v5/lease", lease_mac + updated)[0] == 400  # reused wake key
        obj["wake_key"] = b64(b"x" * 32)
        updated = json.dumps(obj, separators=(",", ":")).encode()
        lease_mac = hmac.new(b"l" * 32, b"CollieSocket-v5-lease" + boot + updated, hashlib.sha256).digest()
        assert request(url + "/v5/lease", lease_mac + updated)[0] == 204
        assert request(url + "/v5/lease", lease_mac + updated)[0] == 400
        other = dict(obj, handle=b64(b"j" * 32), account_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", lease_key=b64(b"m" * 32), wake_key=obj["wake_key"], sequence=1)
        duplicated = json.dumps(other, separators=(",", ":")).encode()
        duplicated_mac = hmac.new(key, b"CollieSocket-v5-lease" + boot + duplicated, hashlib.sha256).digest()
        assert request(url + "/v5/lease", duplicated_mac + duplicated)[0] == 400
        # The previous generation's key must also remain unavailable while
        # old frames can still exist, even after its owner rotates again.
        other["wake_key"] = b64(b"w" * 32)
        historical = json.dumps(other, separators=(",", ":")).encode()
        historical_mac = hmac.new(key, b"CollieSocket-v5-lease" + boot + historical, hashlib.sha256).digest()
        assert request(url + "/v5/lease", historical_mac + historical)[0] == 400
        other["wake_key"] = b64(b"n" * 32)
        other_bytes = json.dumps(other, separators=(",", ":")).encode()
        other_mac = hmac.new(key, b"CollieSocket-v5-lease" + boot + other_bytes, hashlib.sha256).digest()
        assert request(url + "/v5/lease", other_mac + other_bytes)[0] == 204
        assert request(url + "/v5/lease", other_mac + other_bytes)[0] == 400
        # Invalid authenticated requests must not reserve a handle or alter a
        # live route; a corrected request for the same handle can succeed.
        candidate = dict(obj, handle=b64(b"p" * 32), lease_key=b64(b"r" * 32), wake_key=b64(b"q" * 32), sequence=1)
        def signed(body):
            tag = hmac.new(key, b"CollieSocket-v5-lease" + boot + body, hashlib.sha256).digest()
            return tag + body
        invalids = [dict(candidate, ttl=0), dict(candidate, ttl=1.0),
                    dict(candidate, epoch=-1), dict(candidate, device_id=0),
                    dict(candidate, password="invalid space"), dict(candidate, extra=True),
                    dict(candidate, wake_key=candidate["wake_key"] + "="),
                    dict(candidate, wake_key=candidate["lease_key"]),
                    dict(candidate, lease_key=b64(b"l" * 32)),
                    dict(candidate, wake_key=b64(b"l" * 32)),
                    dict(candidate, lease_key=obj["wake_key"])]
        for invalid in invalids:
            raw = json.dumps(invalid, separators=(",", ":")).encode()
            assert request(url + "/v5/lease", signed(raw))[0] == 400
        raw = json.dumps(candidate, separators=(",", ":")).encode()
        duplicate = raw[:-1] + b',"ttl":1}'
        assert request(url + "/v5/lease", signed(duplicate))[0] == 400
        assert request(url + "/v5/lease", signed(raw) + b" " * 8192)[0] == 400
        assert request(url + "/v5/lease", signed(raw))[0] == 204
        # Competing imports cannot claim the same wake key under distinct
        # handles, even if they both pass validation before insertion.
        gate = threading.Barrier(2)
        def competing_import(handle, lease_key):
            value = dict(candidate, handle=b64(handle * 32), lease_key=b64(lease_key * 32),
                         wake_key=b64(b"k" * 32))
            body = json.dumps(value, separators=(",", ":")).encode()
            gate.wait(timeout=5)
            return request(url + "/v5/lease", signed(body))[0]
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            a = pool.submit(competing_import, b"s", b"u")
            b = pool.submit(competing_import, b"t", b"v")
            assert sorted([a.result(timeout=10), b.result(timeout=10)]) == [204, 400]
        point = bytes.fromhex("609a0ae68c15a3cf6903766461307e5c8bb2f95e7e6550e1ffa2dc99e412803c")
        oprf_request = b"a" * 32 + b"b" * 32 + point
        first_status, first_output = request(url + "/v5/oprf/evaluate", oprf_request)
        with sqlite3.connect(directory / "state/db") as db:
            db.execute("UPDATE v5_oprf_limits SET next_at=? WHERE handle=?", (2**62, b"a" * 32))
        next_status, next_output = request(url + "/v5/oprf/evaluate", oprf_request)
        invalid_status, invalid_output = request(url + "/v5/oprf/evaluate", b"short")
        assert (first_status, next_status, invalid_status) == (200, 200, 200)
        assert len(first_output) == len(next_output) == len(invalid_output) == 32
        assert first_output != next_output
        reset = subprocess.run([str(BIN), "--config", str(config), "oprf-reset", "--file", str(handle_file)], env=env, check=True, stdout=subprocess.PIPE)
        assert json.loads(reset.stdout) == {"reset": True}
        reset_status, reset_output = request(url + "/v5/oprf/evaluate", oprf_request)
        assert reset_status == 200 and reset_output == first_output
        revoked = subprocess.run([str(BIN), "--config", str(config), "oprf-revoke", "--file", str(handle_file)], env=env, check=True, stdout=subprocess.PIPE)
        assert json.loads(revoked.stdout) == {"revoked": True}
        reset_revoked = subprocess.run([str(BIN), "--config", str(config), "oprf-reset", "--file", str(handle_file)], env=env, check=True, stdout=subprocess.PIPE)
        assert json.loads(reset_revoked.stdout) == {"reset": False}
        data = (directory / "state/db").read_bytes()
        assert fixture["account_id"].encode() not in data
        assert b"synthetic-password" not in data
        assert other["account_id"].encode() not in data
        with sqlite3.connect(directory / "state/db") as db:
            assert not db.execute("SELECT 1 FROM connections WHERE uuid=?", (fixture["account_id"],)).fetchone()
        process.terminate(); process.wait(timeout=10); process = None
        seed.write_bytes(b"t" * 32)
        failed = subprocess.run([str(BIN), "--config", str(config), "server"], env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        assert failed.returncode != 0
        seed.write_bytes(b"s" * 32)
        process, new_boot = start()
        assert new_boot != boot
        assert request(url + "/v5/lease", mac + payload)[0] == 400
        process.terminate(); process.wait(timeout=10); process = None
        original_config = config.read_text()
        config.write_text(original_config + "v5_min_valid_epoch = 2\n")
        process, floor_boot = start()
        assert json.loads(request(url + "/v5/boot")[1])["min_valid_epoch"] == 2
        below = json.dumps(dict(obj, epoch=1, sequence=3), separators=(",", ":")).encode()
        below_mac = hmac.new(key, b"CollieSocket-v5-lease" + floor_boot + below, hashlib.sha256).digest()
        assert request(url + "/v5/lease", below_mac + below)[0] == 400
        current = json.dumps(dict(obj, epoch=2, sequence=1, wake_key=b64(b"z" * 32)), separators=(",", ":")).encode()
        current_mac = hmac.new(key, b"CollieSocket-v5-lease" + floor_boot + current, hashlib.sha256).digest()
        assert request(url + "/v5/lease", current_mac + current)[0] == 204
        with sqlite3.connect(directory / "state/db") as db:
            assert db.execute("SELECT floor FROM v5_epoch_floor").fetchall() == [(2,)]
        process.terminate(); process.wait(timeout=10); process = None
        config.write_text(original_config)
        failed = subprocess.run([str(BIN), "--config", str(config), "server"], env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        assert failed.returncode != 0
        print("PASS: v5 leases, restart and durable epoch floor, no persisted accounts and OPRF recovery")
    finally:
        if process is not None:
            process.terminate()
            process.wait(timeout=10)
        shutil.rmtree(directory)

if __name__ == "__main__":
    main()
