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

- A receiver advertises support locally inside its verified enrollment receipt by including `"remote-control/v1"` in `capabilities` (alongside `["wake", "test", "status"]`).
- A sender must only target a **single confirmed active `encrypted_v4` receiver** for the chosen `(account_id, receiver_id)`.
- Never fan out across an account's receivers.
- Never target legacy unkeyed routes, unconfirmed/stale/revoked routes, or Molly-primary routes.
- Never fall back to a wake, status text, or chat message.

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

## Validity & Delivery Window

- Ordinary wake/test/status events keep their existing 5-minute (`300` s) TTL unchanged.
- `remote-control/v1` has its own bounded offline delivery window of at most **24 hours** (`86400` s).
- The signed `expires_at` must be shown explicitly to the owner before confirmation and must never be extended by relays or retries.
- Relays persist bounded pending delivery state (including the exact pre-authorized signed envelope, `attempts`, `next_attempt_at`, and lease token) so interrupted requests and transient push outages can make best-effort bounded retries of the **same signed intent** within its original deadline. Delivery is never guaranteed.
- Terminal envelopes are cleared immediately, and terminal status metadata is pruned after a bounded retention period (30 days in the default relay implementation). For a reconnect command with no expiry, the relay retains only the random command ID after pruning so that replay cannot restore a cancelled or completed request.
- On every dispatch attempt, recheck target routing (single confirmed active `encrypted_v4` receiver, unchanged generation/epoch, `connections.forbidden == 0`) and expiry (`now < expires_at`). Expire stale queued rows cleanly and clear stored envelopes once terminal.
- Reject commands if:
  - `issued_at > now + 60` (future skew tolerance: 60 seconds),
  - `now >= expires_at` (expired),
  - `expires_at <= issued_at` or `expires_at - issued_at > 86400`,
  - `command_id` was already accepted (replay), or
  - local monotonic clock high-water exceeds `now + 60` (clock rollback).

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
- **Owner key rotation** (replacing the controller Ed25519 verifying key), re-enrollment, disable/re-enable, restore, unlink, or account replacement: **invalidates** old grants immediately and strictly increments `enrollment_generation`.

## Released Owner Flow vs. Offline Signing CLI

The released owner flow (trusted local desktop controller) requires:
- A locally verified enrollment receipt advertising `"remote-control/v1"`.
- Protected local key custody (never plaintext seeds in server state, logs, arguments, backups, or crash reports).
- Fresh local authentication before signing.
- An explicit preview showing exact target (product, installation, generation), action (`lock` or `erase`), and signed deadline (`expires_at`) before confirmation. For `erase`, a separate destructive confirmation naming the phone is mandatory.

The shipped `mollysocket` binary is relay-only (`recovery relay`, `recovery drain --once`, `recovery status`) and does not include any keygen or raw signing command. Owner signing belongs exclusively in the trusted local controller library/client.

## Delivery States

A push provider `2xx` response means only that the provider accepted the message for delivery — **not** that the device received, verified, or executed it.

User-facing and API states distinguish:

- `queued` — accepted locally by the relay queue, not yet handed to the push provider.
- `accepted_by_provider` — push provider returned HTTP `2xx` (device receipt unconfirmed).
- `expired` — delivery window elapsed before provider acceptance.
- `provider_rejected` — push provider returned `401` / `403`.
- `gone` — push provider returned `404` / `410` (route marked stale).
- `failed` — permanent delivery failure or malformed envelope.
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
