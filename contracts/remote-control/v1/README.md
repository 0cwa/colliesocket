# `remote-control/v1` — Owner-Authorized Lost-Device Recovery

Status: Draft v1 (additive, opt-in; existing `encrypted-push/v1..v4`, `pairing/v1`, and experimental `v5` are unchanged).

This contract defines a separate, domain-separated, owner-signed payload carried inside the existing padded RFC 8291 (`aes128gcm`) encrypted UnifiedPush transport (4096-byte HTTP body, 3993-byte space-padded plaintext, 3072-byte max JSON).

## Separation from `encrypted-push/v1..v4`

- `remote-control/v1` does **not** bump the push protocol version and does **not** alter `encrypted-push/v1..v4` event schemas or parsers.
- The outer JSON payload uses its own discriminant:
  ```json
  {
    "protocol": "remote-control/v1",
    "command": "<canonical unpadded base64url of signed binary frame>"
  }
  ```
- Ordinary `encrypted-push/v4` event parsers reject this payload cleanly (missing `version`, unknown fields `protocol` and `command`, fail-closed with no fallback to wake/test/status).
- JSON parsing on receivers must be strict: valid UTF-8, no BOM, no trailing bytes, no duplicate keys, no unknown fields, and trailing ASCII space (`0x20`) padding up to 3993 bytes.

## Capability Negotiation & Routing

The ordinary v4 enrollment and pairing receipt keep exactly `["wake", "test", "status"]`. Advertise `remote-control/v1` only in the separate recovery receipt. During opt-in, bind it to a single confirmed, active v4 receiver and verify the controller and phone identities locally. A signature checked against a key supplied by the same receipt cannot establish the device's identity on its own.

Use the messaging route for encrypted delivery only while that route is active. Never fan out, use a legacy or Molly-primary route, or substitute a chat message or ordinary wake. After unlink, only an independently enrolled phone can fetch an explicit `until_reconnect` erase. Reject new timed requests without a messaging route. Never convert a timed request into an indefinite authorization.

## Authorization & Key Custody

- A separate **owner-held Ed25519 key** authorizes recovery commands. Only the 32-byte verifying (public) key belongs on the target device.
- The owner private key lives solely on the trusted local controller client. Relays, supervisors, web UIs, headless servers, and remote administration endpoints must never hold the private key or expose signing operations.
- A relay that possesses the full push enrollment database must remain unable to forge, retarget, extend, or replay any command.
- Keep controller private keys out of server state, logs, command-line arguments, backups, and crash reports.

## Signed Binary Transcript (`COLLIESOCKET-RC\x01`)

Signatures are computed over a fixed, unambiguous, length-prefixed binary transcript — **never** over JSON serialization or mutable endpoints.

All multi-byte integers are big-endian.

| Field | Encoding | Value / Constraint |
|---|---|---|
| `magic` | 16 raw bytes | ASCII `COLLIESOCKET-RC` + `0x01` |
| `version` | `u8` | `1` |
| `purpose` | `u16` length + UTF-8 bytes | Fixed `"owner-recovery"` |
| `action` | `u8` | `1` = `lock`, `2` = `erase` (reject all others) |
| `delivery_mode` | `u8` | `0` = `bounded_ttl` (`lock` or `erase`), `1` = `until_reconnect` (**`erase` only**; reject with `lock`) |
| `product` | `u16` length + UTF-8 bytes | Non-empty ASCII identifier (`collieim-android`, `collieim-android-trailblazer`); reject mismatches across editions |
| `installation_id` | 16 raw bytes | Opaque UUIDv4 bytes generated on the device during recovery enrollment |
| `enrollment_generation` | `u64` | Strictly monotonically increasing (`>= 1`); increments on rotation, re-enrollment, restore, disable/re-enable, or account replacement |
| `command_id` | 16 raw bytes | Unique UUIDv4 bytes per command (replay protection) |
| `issued_at` | `i64` | Unix timestamp in seconds (UTC) |
| `expires_at` | `i64` | For `bounded_ttl` (`0`): Unix seconds UTC satisfying `issued_at < expires_at <= issued_at + 86400`. For `until_reconnect` (`1`): `0` (authorization remains pending until executed, explicitly cancelled, revoked, or retired; transport wake TTL stays bounded separately). |

### Signed Binary Frame

```text
frame = transcript || ed25519_signature(64 bytes)
```

`command` is the canonical unpadded base64url (RFC 4648 §5) encoding of `frame`.

Verification must use strict RFC 8032 Ed25519 verification against the enrolled 32-byte public key.

## Device receipts and reconnect requests

The phone has its own signing key. The controller and relay receive only its public key. Use the three encoders in [the recovery crate](../../../crates/colliesocket-recovery/src/lib.rs) for the following Ed25519 transcripts. Each starts with the listed ASCII label padded on the right with zero bytes to 23 bytes, followed by one version byte `0x01`. Encode UUIDs as 16 raw bytes, generation as a big-endian u64, flags as one byte each (0 or 1), and text as a big-endian u16 byte length followed by UTF-8 bytes.

| Operation | Label | Fields in signing order |
|---|---|---|
| Opt-in receipt | `COLLIESOCKET-RC-RCPT` | account UUID, receiver UUID, product text, installation UUID, enrollment generation, controller public key (32 bytes), erase permission, post-unlink consent, reachability text |
| Check pending | `COLLIESOCKET-RC-CHEK` | account UUID, receiver UUID, installation UUID, enrollment generation, fresh 16-byte nonce |
| Acknowledge | `COLLIESOCKET-RC-ACK` | command UUID, installation UUID, enrollment generation, outcome text |

The local `recovery grant-status` command reports active messaging, pending
command IDs and the last authenticated phone check separately. A local
listener check uses `GET /local/recovery-ready` on loopback only. Never
forward this route through the HTTPS proxy. When the listener is unavailable,
new until-reconnect requests are refused. Existing requests remain available
for status and cancellation. A failed push hint leaves the request queued.

The relay's optional `recovery_port` listens on loopback. A deployment must provide the enrolled phone with a reachable HTTPS origin for the two device POST requests. Keep administration private. A listening port or a response for an unknown grant cannot establish that the phone can reconnect.

Import the signed receipt first. The relay reports `unreachable` until its device listener receives a valid signed check for that grant revision. A receipt that declares `armed` or a local CLI check alone cannot establish reachability. The relay stores the observation separately, so importing the same receipt preserves the result. A new grant revision requires a new check. A receipt that declares `unsupported` stays unsupported. A successful check establishes past contact only. The phone must receive the response before displaying a successful connection.

- `/v1/recovery/check-pending` takes `account_id`, `receiver_id`, `installation_id`, `generation`, `nonce` and `device_signature`. A successful fetch leaves the intent pending. The phone must independently verify the owner signature, current grant, target, permissions and replay state before acting.
- `/v1/recovery/ack` takes `command_id`, `installation_id`, `generation`, `outcome` and `device_signature`. The relay accepts `locked` for lock, `erased` for erase, and `accepted`, `rejected` or `failed` for either. Use `accepted` only after durable local commitment. An acknowledgment ends retrieval. Never acknowledge an erase as completed before clearing data.

Use canonical unpadded base64url for signatures, public keys and nonces. The receipt calls the generation field `enrollment_generation`. Both POST bodies call it `generation`.

## Validity and delivery

| Mode | Authorization | Transport |
|---|---|---|
| `bounded_ttl` | Lock or erase for at most 24 hours. Require `issued_at < expires_at <= issued_at + 86400` and `now < expires_at`. | Retry the same signed intent within the original deadline. Recheck route, lease and remaining time before sending. |
| `until_reconnect` | Erase only. Require `expires_at == 0` and explicit owner confirmation that no expiry applies. | A short-lived push can prompt retrieval. Provider acceptance, push failure and exhausted push retries must leave the intent retrievable while authorized. |

For both modes reject an issue time more than 60 seconds in the future, clock rollback beyond 60 seconds from the recorded high-water mark, and commands already accepted by the phone. Ordinary wake, test and status events retain their 300-second limit. Delivery is best effort.

Clear terminal envelopes immediately. After 30 days the relay can prune terminal metadata, retaining the random ID of each retired reconnect command to prevent replay.

## Unlink, Erase-Only Recovery, and `until_reconnect` Tradeoffs

- **Ordinary unlink** always ends messaging/account access immediately and succeeds even if the relay is completely offline. No messaging credentials or ordinary notifications are retained.
- **No automatic erase on unlink.**
- **Only prior explicit erase enrollment with informed post-unlink consent** can survive account unlink, automatically downgrading scope from `lock_and_erase` to `erase_only`. A `lock`-only grant is **never** upgraded on unlink — it is revoked immediately.
- **Both orders are supported**: unlink first while offline then send erase later, OR send erase while linked then unlink before delivery.
- **No new public admin API** and **no assumption that every bridge has an inbound URL**. Verify a supported reachability path at opt-in and distinguish `armed`, `unreachable`, and `unsupported`.
- **Trust limit on cancellation**: an untrusted relay cannot attest that cancellation never happened. Cancellation is **best-effort until the device commits**, and the UI must show that limit before signing. Persist signed revocations/cancellations and prevent replay or rollback once observed. Do not report cancellation on the phone without evidence.
- **`until_reconnect` durability**: the signed intent stays durable on the relay across provider acceptance or fetch interruption until executed, explicitly cancelled, revoked, or retired. Never silently extend or replay expired `bounded_ttl` commands.
- **Relink / replacement / reinstall**: changes or clears `installation_id` or `enrollment_generation` so a pending erase can never act on a replacement installation.

- **Endpoint refresh** (updating push URL, `p256dh`, `auth`, or `subscription_epoch` through the verified control channel without changing device identity or controller key): **preserves** the existing recovery grant and `enrollment_generation`. Route refresh must never grant or move authority to another installation or account.
- **Owner key rotation** (replacing the controller Ed25519 verifying key), re-enrollment, disable/re-enable, restore, explicit recovery revocation, or account replacement: **invalidates** old grants immediately and strictly increments `enrollment_generation`.

## Local owner confirmation

The trusted local controller requires the following checks.
- A locally verified enrollment receipt advertising `"remote-control/v1"`.
- Protected local key custody (never plaintext seeds in server state, logs, arguments, backups, or crash reports).
- Fresh local authentication before signing.
- An explicit preview showing exact target (product, installation, generation), action (`lock` or `erase`), and either the signed deadline or the explicit absence of expiry before confirmation. For `erase`, a separate destructive confirmation naming the phone is mandatory.

The shipped `mollysocket` binary is relay-only (grant management, relay, delivery, status, cancellation and device requests) and does not include any keygen or raw signing command. Owner signing belongs exclusively in the trusted local controller library/client.

## Delivery States

A push provider `2xx` response means only that the provider accepted the message for delivery — **not** that the device received, verified, or executed it.

User-facing and API states distinguish:

- `queued` — accepted locally by the relay queue, not yet handed to the push provider.
- `accepted_by_provider` — push provider returned HTTP `2xx` (device receipt unconfirmed).
- `expired` — delivery window elapsed before provider acceptance.
- `provider_rejected` — push provider returned `401` / `403`.
- `gone` — push provider returned `404` / `410` (route marked stale).
- `failed` — permanent delivery failure or malformed envelope.
- `acked` — the relay verified a device response. Read `ack_outcome` to distinguish rejection or failure from a reported action. Wipe completion remains unverified.
- `cancelled` — the relay stopped delivery. This cannot recall a command already received.
- `unknown` — no record of `command_id` in the local store.

Never claim successful erasure based on a push provider response or missing device.

## Receiver Invariants (Android)

1. Opt-in only; `lock` and `erase` are enrolled separately.
2. `lock` requires an app passphrase to be enabled; disabling passphrase lock revokes dependent recovery grants and bumps `enrollment_generation`.
3. Strong local authentication (`BiometricPrompt` / device credential) is required to pair a controller, enable/disable `lock` or `erase`, rotate keys, or revoke grants.
4. Recovery state lives in Keystore-protected, backup-excluded storage independent of the chat database and ordinary wake replay state. Never restore grants from backups.
5. Distinguish app lock (where `lock` can be validated and executed without opening the chat database) from Android Direct Boot (before first unlock, fail closed without crashing or erasing).
6. Serialize validation and execution with push lifecycle transitions; fail closed on missing state, replay-store capacity exhaustion, or clock rollback.
7. Persist a durable pending-erase record containing the exact authorization frame **before** calling OS app-data clearing. On crash recovery, revalidate the exact pending authorization, installation ID, generation, signature, and expiry before retrying — never erase from a bare boolean flag.
8. Only `lock` and `erase` are permitted. Never implement a general remote command executor.
