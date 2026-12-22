# Signal pairing transport: host interface

This page pins the interface that Collie Pack and the Collie IM Android app
build against for the [Signal-native pairing transport](signal-provisioning-pairing-transport.md).
It covers the `pairing listen-signal` command, its output, the QR payloads and
the bridge frame. The [pairing/v1](../contracts/pairing/v1/README.md) offer,
sealed request, response and error codes are unchanged; this interface only
moves the sealed request bytes over Signal.

Interface version: 2. A change to anything on this page that a consumer can
observe needs a new interface version and a migration note here.

Migration from 1 to 2: `add_receiver` QR payloads now emit
`collie_pairing_transport: 3` with a required `account_tag` member, and the
`add_receiver` `offer` event includes `account_tag`. `pair_bridge` stays on
`collie_pairing_transport: 2`. The `pairing/v1` offer, sealed request,
response and bridge frame (`COLLIESOCKET-PAIR\0\x01`) are unchanged.
Phones that only accept transports 1 and 2, including Collie IM 8.40.2-1,
reject the new `add_receiver` QR. Release phone support before shipping a
CollieSocket that emits it.

## Command

Run it as the CollieSocket service account with the service's configuration,
like the other `pairing` commands. Do not pass an endpoint-policy override such
as `MOLLY_ALLOWED_ENDPOINTS=["*"]` to `listen-signal`: this process itself
submits the `pair_bridge` request, so the override would bypass the service's
endpoint policy.

```sh
mollysocket -c CONFIG pairing listen-signal --host-label LABEL \
  [--intent pair_bridge|add_receiver] [--account-id ACI] \
  [--provider-origin ORIGIN] [--ttl-seconds N] [--cancel-on-stdin-close] [--qr]
```

| Argument | Meaning |
| --- | --- |
| `--host-label LABEL` | Required. Same rules as `pairing create`: 1–64 ASCII letters, digits, space, `.`, `_`, `:` or `-`, starting and ending with a letter or digit. |
| `--intent` | `pair_bridge` (default) for a primary phone, `add_receiver` for a linked device. |
| `--account-id ACI` | Required for `add_receiver`, refused for `pair_bridge` (`invalid_offer`). The account whose bridge receives the frame. |
| `--provider-origin ORIGIN` | As in `pairing create`. Without it, a configuration with exactly one allowed endpoint origin advertises that origin. |
| `--ttl-seconds N` | Offer lifetime, 1–600, default 300. |
| `--cancel-on-stdin-close` | Cancel the session when standard input reaches end of file. Recommended for Pack (see [Cancellation](#cancellation)). |
| `--qr` | Also show each code on standard error, for a person at a terminal (see [below](#showing-the-code-in-a-terminal)). Standard output does not change. Hosts that parse the events leave it out. |

There is no option to change the Signal URL. The service's `signal_env`
selects `wss://chat.signal.org/v1/websocket/provisioning/` (Production) or
`wss://chat.staging.signal.org/v1/websocket/provisioning/` (Staging), with
the same pinned Signal root CA as the service's Signal connection. Only debug
builds with the `test-signal` feature can point it at a loopback test server.

## Output

Standard output carries JSON objects, one per line, each ending in `\n` and
flushed as it is written. Standard error carries only logs, and with `--qr` the
picture and its text; never parse it.
Pack already runs CollieSocket with `RUST_LOG=off`.

A run prints, in order:

1. zero or more `offer` events (always at least one unless the run fails
   before a session exists),
2. interleaved with zero or more `rejected` events (`pair_bridge` only),
3. exactly one `result` event, as the last line.

Consumers must ignore members they do not know and events whose `event`
value they do not know.

### `offer`

For `pair_bridge`:

```json
{"event":"offer","intent":"pair_bridge","session_id":"…","expires_at":1767225600,
 "offer_json":"{…}","signal_provisioning_uuid":"q-_9Zz0aB1cD2eF3gH4iJw==",
 "qr_payload":"{\"collie_pairing_transport\":2,…}"}
```

For `add_receiver`:

```json
{"event":"offer","intent":"add_receiver","session_id":"…","expires_at":1767225600,
 "offer_json":"{…}","bridge_device_id":2,"account_tag":"vvchh2DxEwEcYMDjA-pAtQ",
 "qr_payload":"{\"collie_pairing_transport\":3,…}"}
```

| Member | Meaning |
| --- | --- |
| `session_id`, `expires_at` | The offer's session ID and expiry (Unix seconds). |
| `offer_json` | The exact pairing/v1 offer text, byte for byte what `pairing create` prints. |
| `signal_provisioning_uuid` | `pair_bridge` only. Signal's temporary provisioning address. Despite the name it is an opaque token, not a UUID: today 24 characters of padded base64url, such as `q-_9Zz0aB1cD2eF3gH4iJw==`. It is 1–64 characters from `A–Z a–z 0–9 - _ =`. |
| `bridge_device_id` | `add_receiver` only. The linked-device ID (2 or more) of the account's encrypted bridge that the session is bound to. |
| `account_tag` | `add_receiver` only. 22-character canonical unpadded base64url tag that lets a phone notice it is signed in to a different account. It prevents mistakes and is not authentication: its key is public, so anyone who knows the ACI can compute it. |
| `qr_payload` | The exact text to put in the QR code. Render it as is; do not re-serialize it. |

Signal closes a provisioning socket after 90 seconds, after delivering a
message, or on error. A `pair_bridge` listener then opens a new socket and
prints another `offer` event for the same session with a new
`signal_provisioning_uuid` and `qr_payload`; `session_id`, `expires_at` and
`offer_json` stay the same. Always show the latest `qr_payload`. A phone that
scans an older QR gets HTTP 404 from Signal and falls back to sharing the
sealed request. A session uses at most 32 addresses.

An `add_receiver` run prints one `offer` event.

Recommendation: a host that has no `offer` after 20 seconds (Collie Pack's
value) should cancel the run and offer Paste.

### `rejected`

```json
{"event":"rejected","session_id":"…","error":"invalid_endpoint"}
```

`pair_bridge` only. Signal delivered a request that pairing/v1 rejected, or
one over 11,264 bytes (`input_too_large`; a WebSocket message over 32 KiB
closes the socket instead, see the [sequence](#pair_bridge-sequence)). The
session stays active, so the phone can correct the problem and send again;
another `offer` event with a new address follows. `error` is any pairing/v1 request or v3 import code
other than `session_expired` and `session_consumed`. It can be
`invalid_session` when the request names another session (for example a QR
from an older run): that does not end this session. Show it to the user.

### `result`

Accepted `pair_bridge` request:

```json
{"event":"result","ok":true,"session_id":"…","intent":"pair_bridge",
 "response":{"pairing_version":1,"session_id":"…","intent":"pair_bridge","nonce":"…","ciphertext":"…"}}
```

`response` is the sealed pairing/v1 response that `pairing submit` would
print. Signal's provisioning channel is one-way, so it never reaches the
phone; the phone completes on the encrypted v3 confirmation push.

Accepted `add_receiver` request:

```json
{"event":"result","ok":true,"session_id":"…","intent":"add_receiver","state":"consumed"}
```

The bridge imported the receiver and queued its v4 confirmation push.

Failure:

```json
{"event":"result","ok":false,"session_id":"…","error":"session_expired"}
```

`session_id` is present only when a session was created.

| `error` | Meaning | Session afterwards |
| --- | --- | --- |
| `signal_unavailable` | Signal could not be reached or kept closing, or 32 addresses were used. | None if no `offer` was printed; otherwise still active until expiry, so Paste still works. Cancel it if Paste is not offered. |
| `signal_protocol_error` | Signal's server sent an unexpected first frame. Treat as `signal_unavailable`. | None. |
| `bridge_unavailable` | `add_receiver`: the service is not running and ready, runs with `push_only`, or the account is not in `allowed_uuids`. | None. |
| `cancelled` | This run was cancelled, or someone ran `pairing cancel` on the session. | Cancelled. A cancellation that came too late reports the session's real state instead (see [Cancellation](#cancellation)). |
| `session_expired` | The offer expired. | Expired. |
| `session_consumed` | Another path used the session, for example `pairing submit` with a pasted request. If Pack submitted it, use that receipt and ignore this result. | Consumed. |
| `invalid_session` | This listener's own session is unknown or was replaced. A delivered request for another session is a `rejected` event instead. | Unusable. |
| other codes | A `pairing create` error, such as `invalid_offer`, `not_found` (no encrypted bridge for the account), `capacity_exceeded` or `state_unavailable`. | None, except `state_unavailable` with a `session_id`: the session may still be active, so run `pairing cancel SESSION_ID`. |

## Showing the code in a terminal

`--qr` on `pairing listen-signal` or `pairing create` writes to standard error,
for each offer, the text to paste into Collie IM and then a QR code. It is off
by default, so the interface version stays 2.

- The text is the [short form](#optional-clipboard-encoding-for-transport-2-and-transport-3)
  where there is one, and the payload itself otherwise.
- The code holds `qr_payload` when its picture fits the terminal, and the short
  form when only that fits. Collie IM scans both.
- It is drawn black on white with explicit colours, so it is not inverted on a
  dark theme. When neither text fits, no picture is drawn and the message says
  how many columns are needed. The width is read from the terminal, or from
  `COLUMNS`; without either, 80 is assumed.
- A `pair_bridge` listener marks each later code as new. Scan only the latest.
- If Signal fails after a `pair_bridge` offer, it shows the offer for
  `pairing submit`.
- `pairing create --qr` shows the offer for `pairing submit`. For
  `add_receiver` the code is the transport-1 form
  `{"collie_pairing_transport":1,"bridge_device_id":N,"offer":…}`, because
  Collie IM refuses a bare `add_receiver` offer. Standard output is still the
  bare offer.

The code and text are as private as `qr_payload`. Do not redirect standard
error to a log.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The last line is a `result` with `"ok":true`. |
| 1 | The last line is a `result` with `"ok":false`. |
| 1 without a `result` line | Configuration failure before the run started. Standard error may carry a fixed code such as `invalid_configuration`. |
| 2 | Invalid arguments. A usage message is on standard error and there is no `result` line. |

A binary without `listen-signal` also exits 2 with no `result` line. Hosts
should treat that as `signal_unavailable` and offer Paste.

If the process ends any other way (killed, crashed), treat it as
`state_unavailable` and run `pairing cancel SESSION_ID` for the last
announced session.

## Cancellation

The listener cancels the session (the same as `pairing cancel`) and prints
`result` with `cancelled` when it receives SIGTERM, SIGINT or SIGHUP, or,
with `--cancel-on-stdin-close`, when standard input reaches end of file.

The result reports what the cancellation actually did. If the session had
already left `active` when the request arrived, the result is the one the
listener would have printed for that state: a success `result` when the
request was imported first (for `pair_bridge`, with its `response`, or
`session_consumed` if another path consumed it), `session_expired`, or
`cancelled` if another process cancelled it. If the cancellation could not
be stored, the result is `state_unavailable` and the session may still be
active: run `pairing cancel SESSION_ID` again.

Pack should start it with standard input piped and keep the write end open
for the whole session, then close it to cancel. If Pack exits or crashes, the
pipe closes and the session is cancelled.

The listener also checks the session state every second, so `pairing cancel`
from another process or an accepted `pairing submit` ends it within about one
second.

## `pair_bridge` sequence

1. The listener connects to Signal's provisioning socket without credentials
   and waits for Signal's `PUT /v1/address`, whose body is a
   `ProvisioningAddress` protobuf (`optional string address = 1`). It
   acknowledges it with status 200. No session exists before this point.
2. It creates the session as `pairing create` does and prints `offer`.
3. The phone scans the QR, validates and approves the offer, seals its v3
   enrollment and sends an authenticated `PUT /v1/provisioning/{address}` to
   Signal, with the address percent-encoded (`=` becomes `%3D`) and the JSON
   body `{"body":"<standard base64 of the sealed request JSON>"}`. Signal
   answers 204 when a listener was connected, 404 when the address is gone, 400
   over 256 KiB and 429 when rate limited.
4. Signal decodes the base64 and sends the raw bytes to the listener as one
   `PUT /v1/message`. The listener refuses more than 11,264 bytes before
   parsing, passes the exact bytes to pairing/v1 bound to this session and
   intent, then acknowledges with status 200 (413 when too large) and closes.
   The listener reads at most 32 KiB per WebSocket message before decoding
   it. A larger message closes the socket without an acknowledgement and
   without a `rejected` event; the listener moves to a new address and prints
   `offer`, as after Signal's timeout. Only a request between 11,265 bytes and
   that limit gets 413 and `input_too_large`.
   A request for another session gets `invalid_session`, and one with intent
   `add_receiver` gets `unsupported_intent`, before any lookup; both are
   `rejected` events and the session stays active.
5. The listener prints `result`, or `rejected` and a new `offer`.

The listener answers keepalives and sends `GET /v1/keepalive` every 30
seconds. It never logs addresses, frames or request bytes.

## `add_receiver` sequence

1. Before creating a session the listener checks that the bridge can receive
   the frame: the service answers its loopback readiness probe on
   `ready_port`, `push_only` is off, and the account is in `allowed_uuids`.
   `pairing create` then requires an active encrypted bridge for the account
   and binds the session to that bridge's device ID and current private
   generation. Otherwise the run fails with `bridge_unavailable` or the
   create error, and no session exists.
2. It prints `offer` with `bridge_device_id` and `account_tag`.
3. The linked device scans the QR, verifies `account_tag` in constant time
   against its own Signal account ACI (failing with an actionable account
   mismatch error before sending any Signal message if it differs), seals its
   v4 receiver enrollment and sends the [bridge frame](#bridge-frame) to device
   `bridge_device_id` of its own account, following
   [Sending the bridge frame](#sending-the-bridge-frame).
   It must not use sealed sender: Signal sets the envelope's binary
   `source_service_id` from the sender's credentials, and the bridge
   requires it.
4. The running bridge imports the receiver, queues its confirmation push and
   only then acknowledges the Signal message.
5. The listener sees the session become `consumed` and prints `result`.

### Sending the bridge frame

The phone sends the frame exactly as it sends a `ControlFrameV4` endpoint
update today (Collie IM's `sendControlMessage`, described for the control
frame under "Placing the blob in the Signal send" in
[encrypted-push/v2](../contracts/encrypted-push/v2/README.md)). Signal's
server treats a send to the sender's own account as a sync send and checks it
against every device of the account except the sending device; a request
that lists only the bridge gets 409 (mismatched devices).

1. One authenticated `PUT /v1/messages/{own ACI}`, not sealed sender, with
   `urgent: false` and `online: false`.
2. The `messages` array has exactly one entry for each device of the account
   except the sending device: the primary phone (device 1), every other
   linked device, and the bridge.
3. The bridge's entry: `type` 1, `destinationDeviceId` equal to
   `bridge_device_id`, `destinationRegistrationId` equal to the bridge
   device's current registration ID, and `content` equal to the standard
   padded base64 (RFC 4648, with `=`) of the frame bytes, with no further
   encryption. The registration ID is the remote registration ID of the
   sender's Signal session with that device; with no session, create one from
   its pre-key bundle (`GET /v2/keys/{ACI}/{bridge_device_id}`, field
   `registrationId`). Nothing is ever encrypted to that session.
4. Every other entry: an ordinary Signal ciphertext for that device (type 1,
   or 3 for a new session) of a `Content` holding a sync message with only
   random padding, with that device's own registration ID. The frame never goes to any device but
   the bridge.
5. On 409, archive the sessions of extra devices and fetch pre-key bundles
   for missing ones; on 410, archive the stale devices' sessions and refetch
   their bundles. Then rebuild the recipient list and resend. The bridge's
   entry keeps the same device ID and identical frame bytes; only its
   registration ID may change. Entries for the other devices are rebuilt as
   in step 4 for the devices that now exist. If the bridge device no longer exists,
   the send fails: show the Share pairing request fallback.

A successful send only means Signal accepted it; the phone completes on the
v4 confirmation push.

### Rejected frames

The bridge does not report rejected frames to the listener. It acknowledges
them, drops them without waking the phone, and logs the fixed text
`pairing_frame_rejected` with the code. The session stays active until it
expires, so the listener keeps waiting.

## QR payloads

Both payloads are compact JSON objects with exactly these members in this
order, and `offer` is the exact `offer_json` text. Phones must parse the
payload as strict JSON and validate `offer` with the unchanged pairing/v1
offer rules.

`pair_bridge`:

```json
{"collie_pairing_transport":2,"signal_provisioning_uuid":"<address>","offer":<offer_json>}
```

`add_receiver`:

```json
{"collie_pairing_transport":3,"bridge_device_id":<2..2147483647>,"signal_bridge_submit":true,"account_tag":"<22-char base64url>","offer":<offer_json>}
```

The offer's `intent` must be `pair_bridge` in the first form and
`add_receiver` in the second; a phone rejects any other combination.
`account_tag` is required on `collie_pairing_transport: 3` for `add_receiver`
and rejected on `pair_bridge`. CollieSocket emits `pair_bridge` only as
transport 2. A phone or host may also accept the same `pair_bridge` form with
`collie_pairing_transport: 3`, without `account_tag`. Neither `qr_payload` nor `offer_json` ever
contains the raw `account_id` / ACI.
CollieSocket never adds `submit_url`. Pack may add an HTTPS `submit_url`
member to the `pair_bridge` form only, after `collie_pairing_transport`, when
it also runs its own HTTPS fallback. It is optional; a phone rejects it on
`add_receiver`. When it is present, the phone discloses that origin in its
consent dialog and uses it only as a fallback after a Signal failure.

### `account_tag` calculation

For `add_receiver` transport 3, `account_tag` is computed as the first 16 bytes
(128 bits) of HMAC-SHA256 encoded as 22-character canonical unpadded base64url
(`URL_SAFE_NO_PAD`, RFC 4648 §5):

- **HMAC key (32 bytes):** raw `offer.server_public_key` decoded from its
  canonical unpadded base64url representation.
- **Message (74 bytes):**
  `b"colliesocket-pairing-account-check-v1\0"` (38 bytes)
  `|| session_id` (16 bytes, `offer.session_id` UUID in big-endian/network byte order)
  `|| bridge_device_id` (4 bytes, unsigned 32-bit integer in big-endian order)
  `|| account_id` (16 bytes, canonical ACI UUID in big-endian/network byte order).
- **Output:** `URL_SAFE_NO_PAD(HMAC-SHA256(server_public_key_32B, message)[0..16])`.

Receivers must decode `account_tag` strictly as 16 canonical unpadded
base64url bytes (22 characters, no `=` padding or noncanonical trailing bits)
and compare it against the locally computed 16-byte tag for their own Signal
account ACI in constant time before sending any Signal message.

### Privacy and interoperability

- **No raw ACI disclosure:** Neither `qr_payload`, `offer_json`, nor the
  compact clipboard form includes the account's ACI in plaintext.
- **Tags are unlinkable across sessions:** Each pairing session generates a fresh
  ephemeral X25519 `server_public_key` (used as the HMAC key) and a fresh
  random UUID v4 `session_id`, so `account_tag` values from two sessions for
  the same account cannot be linked without knowing the account's ACI. The QR
  payloads can still be linked: each one also carries the installation's
  long-lived `vapid_public_key` and `host_label`. Anyone who matches one tag to
  an account has identified the account behind every QR from that installation.
- **Offline candidate testing:** Because the linked device verifies
  `account_tag` locally before sending any Signal message, any holder of the QR
  payload can test a specific known candidate ACI offline against `account_tag`
  (searching an unknown 128-bit UUID v4 remains infeasible).
- **Transport 2 interoperability:** `pair_bridge` continues to use
  `collie_pairing_transport: 2` without `account_tag`. Existing transport 2
  `add_receiver` QR payloads (without `account_tag`) continue to be accepted by
  bridges using the unchanged `COLLIESOCKET-PAIR\0\x01` frame format; clients
  that accept legacy transport 2 `add_receiver` payloads skip the pre-send
  `account_tag` check when `collie_pairing_transport == 2` and require it when
  `collie_pairing_transport == 3`.

## Bridge frame

| Bytes | Value |
| --- | --- |
| 0–16 | ASCII `COLLIESOCKET-PAIR` (hex `43 4f 4c 4c 49 45 53 4f 43 4b 45 54 2d 50 41 49 52`) |
| 17 | `00` |
| 18 | Frame version `01` |
| 19… | The sealed pairing/v1 request JSON, UTF-8, at most 11,264 bytes |

The whole frame is at most 11,283 bytes. (The draft spec said 11,282; the
prefix is 19 bytes, not 18.)

The bridge treats any content that starts with `COLLIESOCKET-PAIR` as a
pairing frame and never as an urgent message. It accepts a frame only when
all of these hold, checked in this order before any JSON parsing:

1. Its Signal connection is in encrypted mode and its account is allowed.
2. The envelope's binary `source_service_id` (field 19 of Signal-Server's
   `Envelope`) is 16 bytes equal to the account's ACI. A missing source
   (sealed sender), a PNI (`0x01` and 16 bytes), any other length, or only the
   retired string field 11 is refused.
3. The frame is at most 11,283 bytes and starts with the exact 19-byte prefix
   (other versions are refused).
4. The request is valid UTF-8.
5. The request's `intent` is `add_receiver`; `pair_bridge` is refused before
   any session lookup.
6. The session is active and bound to this account and this bridge's current
   private generation.
7. pairing/v1 authentication, the v4 receiver import and destination checks
   pass.

A rejected frame is acknowledged and dropped. A temporary storage failure
(`state_unavailable` or `queue_full`) is left unacknowledged so Signal
redelivers it; the session's expiry bounds those retries.

## Security notes

- The full QR payload is a short-lived bearer credential. Its `offer` carries
  the session ID and the session's ephemeral `server_public_key`, and that is
  all a sender needs: anyone who has the QR before the session ends can seal
  an enrollment of their own and, if host policy (`allowed_uuids`, allowed
  endpoint origins) accepts its account and endpoint, consume the session.
  Show the QR only on the host's own screen; do not log, screenshot, send or
  store it, and cancel the session as soon as pairing is abandoned. Its expiry
  (at most 600 seconds) and single use bound the exposure. For `add_receiver`
  over Signal the bridge also requires the sender to be the account's own
  ACI, but a request pasted into `pairing submit` has no such check.
- What the pairing/v1 transcript verifies: the request is AES-GCM sealed under
  a key agreed with this session's `server_public_key`, with the exact offer
  (version, session ID, intent, expiry, host label, provider origin, VAPID
  key, server key) and the sender's `client_public_key` as associated data.
  An accepted request was therefore made by someone holding this offer, for
  this session and intent, and was not altered in transit. It does not
  identify the sender or show that the sender is the user's phone. The phone,
  in turn, trusts the host only after the encrypted confirmation push.
- Signal's provisioning service and message relay see only pairing/v1
  ciphertext. The provisioning address alone, without the offer, cannot
  produce an acceptable request. The listener's session binding and the
  bridge's sender, intent and session checks narrow what a stray request can
  reach, but they do not replace the transcript check.
- A failed delivery never ends a `pair_bridge` session, so a stranger who
  learns the address cannot use up the session with a bad request; they can
  make the listener move to a new address, at most 32 times per session.
- Arguments, events and logs never contain enrollment credentials or private
  keys. `response` is ciphertext.

## Tests

- Unit tests in `src/ws/provisioning.rs` run a loopback provisioning peer:
  exact-bytes delivery, acknowledgement then close, address rotation after
  Signal's timeout close, rejection handling, the size limit, the deadline,
  keepalives and invalid address frames.
- Unit tests in `src/pairing_transport.rs` cover the frame prefix, the
  11,283-byte bound, the sender check, the `account_tag` test vector,
  constant-time verification and the QR payload text; tests in
  `src/cli/pairing.rs` cover the arguments.
- `tests/signal_e2e.py` (with a `test-signal` build) runs the real binary
  against fake Signal TLS servers: a phone-sealed `pair_bridge` request relayed
  through the provisioning socket into pairing/v1, rotation, rejections
  (including a request for another session), cancellation (including one
  blocked by the SQLite writer lock and one after a pasted request consumed
  the session) and an unreachable Signal; and an `add_receiver` frame through
  the running bridge, sent with only the binary `source_service_id` as
  current Signal servers send it, with two-account `bridge_device_id` collision
  (`account_tag` mismatch rejected pre-send with zero Signal frames, matching
  account succeeding, and legacy transport 2 `add_receiver` compatibility),
  sender (another ACI, sealed sender, PNI, retired string field), intent,
  size and version rejections and the confirmation push.

## Optional clipboard encoding for transport 2 and transport 3

Pack can copy a transport 2 offer as `collie-pair-2:` or a transport 3 offer
as `collie-pair-3:`, each followed by canonical, unpadded base64url
(RFC 4648 §5). CollieSocket's `--qr` prints the same text, and draws its QR
code from it in a terminal too narrow for the payload's. Older clients can scan
the payload's QR. Bare pairing offers and transport 1 still use JSON. Treat the
text as private and single-use.

Read unsigned integers in big-endian order. Lengths count bytes. Fields
appear in this order, without compression or trailing bytes.

| Field | Encoding |
| --- | --- |
| Version | One byte: `2` for `collie-pair-2:`, `3` for `collie-pair-3:` |
| Flags | One byte. Bit 0 selects `add_receiver` when set and `pair_bridge` otherwise. Bits 1 and 2 indicate provider origin and submit URL respectively. Bits 3–7 must be zero. |
| Session ID | 16 raw UUID v4 bytes in network order |
| Expiry | u64 epoch seconds, 1 through 9,007,199,254,740,991 |
| VAPID public key | 65 bytes, uncompressed P-256 point |
| Server public key | 32 bytes, X25519 u-coordinate in its original byte order |
| Route | For `pair_bridge`, u8 length then 1–64 ASCII bytes of `signal_provisioning_uuid` matching `[A-Za-z0-9_=-]+`. For `add_receiver`, u32 `bridge_device_id` from 2 through 2,147,483,647, implying `signal_bridge_submit: true`; for version `3` with bit 0 set, 16 raw bytes of `account_tag` immediately follow `bridge_device_id`. |
| Host label | u8 length then 1–64 UTF-8 bytes |
| Provider origin, if present | u16 length then 1–2,048 UTF-8 bytes |
| Submit URL, if present | u16 length then 1–2,048 UTF-8 bytes, only for `pair_bridge` |

Reject padding, noncanonical trailing bits and inputs longer than 4,096
characters including the prefix. Reconstruct the transport 2 or transport 3
wrapper (`"account_tag"` encoded as 22-character canonical unpadded base64url
when version is `3` and bit 0 is set) and pairing v1 offer, then apply the
same validation, expiry and confirmation rules as for a scan.
