# CollieSocket encrypted push v5: experimental contract

V5 adds in-memory multi-account bridge leases and fixed-size encrypted wakes.
V1–v4 and pairing/v1 are unchanged. V5 is experimental: clients, migrations,
rollback-resistant storage across the complete device lifecycle, and a
security review are not yet provided. Do not treat this draft
as a frozen interoperability contract.

## Privacy and operation

A device may use one UnifiedPush endpoint for multiple accounts. Each bridge
has an independently random 32-byte handle and wake key. The server sees the
linked-device credentials and the shared endpoint while leases are active and
can correlate those accounts in memory. The distributor and observers can also
correlate endpoint use, addresses, timing and traffic volume. Handles do not
hide those relationships. V5 stores no account lease, queue or revocation
history in SQLite; process restart loses all leases. Protect logs, swap, crash
dumps and backups separately. Expired bridge credentials and wake keys leave
the registry when it is next scanned; already running workers can retain them
until cancelled. A provider 2xx means acceptance, not device delivery.

The device tries the wake against unlocked account keys. A locked or shredded
account drops a wake and makes no server revocation call. Keep wakes generic at
the OS layer. V5 does not automatically migrate or retire v1–v4 registrations:
operators must arrange a separate linked device or retire the old route. A
`push_only` server does not start Signal workers.

## Establishing and renewing leases

Enable the experimental listener by configuring `v5_key_file` (or
`MOLLY_V5_KEY_FILE`) to a protected file containing 32 random binary bytes.
This key is an **operator bootstrap secret**: anyone who holds it can create
new bridge leases. Keep the listener behind authenticated TLS and distribute
bootstrap authority only through a confidential, authenticated operator path.
Each new account uses independent random 32-byte handle, lease key and wake
key. The handle is an opaque identifier, not an account identifier.

`GET /v5/boot` returns JSON with `boot`, the unpadded base64url encoding of a
fresh random 32-byte challenge chosen on each server start, and the integer
`min_valid_epoch`, the server-wide epoch floor. Send `POST
/v5/lease` with a binary body of a 32-byte HMAC-SHA256 tag followed by a UTF-8
JSON object, at most 8192 bytes total. HMAC input is the ASCII bytes
`CollieSocket-v5-lease`, followed by the decoded boot challenge, followed by
the exact JSON bytes. Initial creation uses the operator bootstrap key. For an
existing handle, including one whose lease has expired, use its current
per-handle lease key; the bootstrap key cannot replace it during that process
lifetime. A successful update installs the supplied lease key for the next
update. Authentication is checked again after endpoint validation and under
the registry lock. Within one server process, the server rejects wake keys
that match any previously registered wake or lease key, and rejects lease keys
that match a previous wake key or another handle's previous lease key. Both
keys must also differ from each other and from the bootstrap key. A handle may
reuse its own lease key. The server keeps SHA-256 fingerprints of these keys
and lease-key ownership in RAM, including after expiry; no account key history
is written to disk. It accepts at most 4096 distinct fingerprints per handle
and 1048576 across the server in one process lifetime. At either limit new
leases or updates that require additional history fail closed; existing leases
continue until expiry. Restart clears this history and all leases. The server
cannot check randomness or detect reuse from an earlier process, so clients
must generate independent random keys and never reuse a prior wake key,
including after restart.

The strict JSON object contains exactly these members:

| Member | Meaning |
| --- | --- |
| `handle`, `wake_key`, `lease_key` | Canonical unpadded base64url of 32 bytes each. |
| `account_id`, `device_id`, `password` | Signal linked-device credentials; UUID is canonical lowercase, device ID is positive, password is 1–256 printable non-space ASCII bytes. |
| `endpoint`, `p256dh`, `auth` | UnifiedPush endpoint and RFC 8291 subscription keys, validated using the existing endpoint policy and canonical key rules. |
| `epoch`, `sequence` | Positive unsigned 64-bit integers. Epoch must meet the server-wide floor. Within this server process, an update must increase the epoch or increase the sequence at the same epoch. |
| `ttl` | Integer lease duration in seconds, 1–3600. |

Success returns 204; invalid, unauthenticated, stale or policy-rejected input
returns 400. A lease is a complete replacement and creates a new worker
generation. Endpoint DNS and address policy are rechecked on delivery, with no
redirects; the worker rechecks that its generation is current after resolving
the destination and before sending. A request already authorized can finish
in flight. The server retries transient provider failures at most twice in
memory, rechecking the lease on each attempt. It honors Retry-After up to five
seconds; longer delays, process restarts and lease expiry discard the wake.
The registry remembers up to 4096 handles and their replay counters in RAM
until process exit, including expired handles. A restart changes the challenge
and rejects captured requests from earlier boots. A client must reprovision
through the operator bootstrap path after restart.

The operator may set `v5_min_valid_epoch` (or `MOLLY_V5_MIN_VALID_EPOCH`) to a
positive integer up to 9223372036854775807; the default is 1. The server stores
one server-wide floor in SQLite, without account identifiers or per-account
history. At startup it atomically raises the stored floor to the configured
value, and refuses to start if the configuration would lower it. Raising the
floor requires a restart and invalidates **all** leases below that floor, so
coordinate every affected device before raising it. Linux v5 startup holds an
exclusive advisory lock on the protected database inode: a second v5 server
using that database fails to start. Use a local filesystem; do not replace the
database inode while the server is running. V5 startup fails on platforms
without this Linux lock. Restoring an older database can lower the stored floor,
and an authorized bootstrap holder can submit an older per-account epoch that
still meets the global floor. A rollback-resistant external authority and
per-account rollback protection remain unimplemented; do not interpret this
server-wide floor as a duress revocation mechanism.

## Wake frame

The inner frame is exactly 128 bytes: random 12-byte nonce, 100-byte
AES-256-GCM ciphertext and 16-byte tag. AAD is ASCII
`CollieSocket-v5-wake`. Plaintext byte 0 is 1 for wake or 2 for call wake;
the other 99 bytes are random. Generate a fresh independent wake key for each
lease, including after server restart; a client must reject repeated nonces
for the key for its entire lifetime and discard its replay cache only when it
destroys the key. The Rust `WakeReplayGuard` fails closed at capacity. Its
`accept_persisted` operation invokes the caller's atomic durable write before
returning a wake. On write failure it retains the nonce in memory and returns
an error: the caller must destroy the key or durably persist the current
snapshot before restart. Store the snapshot with the account's private state.

A snapshot is ASCII `CollieSocket-v5-replay` followed by byte `01`, a
four-byte big-endian nonce count, that many lexicographically sorted distinct
12-byte nonces, and a 32-byte HMAC-SHA256 over all preceding bytes using the
wake key. A snapshot holds at most 100000 nonces. Restore verifies its exact
length, order, capacity and tag before accepting it. It rejects a different
key, but cannot detect restoration of an older valid snapshot; clients need
rollback-resistant storage or must destroy the key when rollback cannot be
excluded. Clients must reject invalid tags and unknown kinds. Random
nonce uniqueness is probabilistic; keep the lease and key lifetime bounded.

For UnifiedPush, the frame is encrypted again as a single RFC 8291
`aes128gcm` record, producing a fixed 231-byte HTTP body. The distributor
removes that layer and delivers the 128-byte frame. The current Signal worker
emits kind 1 for urgent envelopes. Kind 2 is defined in the frame helper, but
the worker does not infer a call from encrypted Signal content; priority call
classification and end-to-end client support are not implemented. Signal's
[envelope definition](https://github.com/signalapp/Signal-Android/blob/main/lib/libsignal-service/src/main/protowire/SignalService.proto)
describes `content` as encrypted and `urgent` as a general timeliness flag,
not a call indicator. A generic wake only asks the client to fetch messages.

## Optional blinded unlock evaluation

The experimental OPRF endpoint is disabled unless `oprf_seed_file` (or
`MOLLY_OPRF_SEED_FILE`) names a protected 32-byte binary seed file. Keep the
seed with the database; changing it changes every output. The database records
a seed fingerprint and the server rejects an accidental mismatch. The listener
must be behind TLS with a trusted endpoint. A privileged operator provisions a random
32-byte handle and independent random 32-byte token, concatenated in a
protected binary file, with `mollysocket oprf-provision --file FILE`. A
protected 32-byte handle file passed to `mollysocket oprf-revoke --file FILE`
permanently retires the handle. A retired handle cannot be reused. Transfer
credentials to the client through a confidential authenticated channel; never
put them in logs.

`POST /v5/oprf/evaluate` accepts exactly 96 raw bytes: handle, token and RFC
9497 `ristretto255-SHA512` blinded element, each 32 bytes. A successful
response is exactly the 32-byte RFC 9497 evaluation element. Wrong credentials,
malformed points, throttled requests, and malformed bodies return a freshly
sampled random, valid non-identity Ristretto element encoded in 32 bytes with
status 200. A client must detect an unusable output through its
protected vault authentication; these response bytes do not themselves signal
success. Database and request-read failures also return a dummy group element;
randomness failure returns 503. Equal-size responses do not guarantee
constant timing, concealment from a traffic observer, or availability.

The server charges authenticated attempts in a SQLite immediate transaction
before evaluation, including an invalid point. The delay begins at 1 second,
doubles for each permitted evaluation, and caps at 65536 seconds. Requests
made before the deadline do not increase the delay. Before charging an eligible
request, the server subtracts one from the prior attempt count for each full
86400 seconds since the last permitted evaluation, down to zero, then charges
one attempt. This decay applies equally to correct and incorrect guesses and
allows a regularly used account to avoid accumulating an ever-growing delay;
it also allows a slow attacker to recover budget over time. The server cannot
verify which PIN was correct and provides no client-triggered success reset.
The deadline and prior delay reconstruct the last permitted evaluation time
from the durable state; a backward clock change fails closed until the deadline,
while an attacker who can move the server clock forward can weaken the limit. After
independently verifying an authorized recovery request, the operator may run
`mollysocket oprf-reset --file FILE` using the protected 32-byte handle file.
This resets an active handle's budget without changing its token or OPRF key;
it cannot reactivate a revoked handle. The command logs a fixed reset result,
without the handle. Anyone with service-account access or database write access
can bypass the limit, so an operator must not reset a budget merely because an
unauthenticated client requests it. Stop client evaluations during recovery:
an evaluation committed just before the operator reset is cleared by that
reset. Revocation is permanent for a handle in the current database, and provisioning another handle is an operator action.
Database snapshot rollback protection and automated account recovery are not
implemented; restoring a database can restore an earlier budget or a revoked
handle. A malicious or faulty client can send unblinded
input. Do not rely on this experimental endpoint for short-PIN protection
without resolving those limits and reviewing the client.

## Conformance fixtures

`lease.schema.json` describes the lease JSON shape; canonical base64url, P-256
point validation, exact integer tokens, endpoint syntax, authenticated
transcript and deployment destination policy require additional checks. The
synthetic `fixtures/lease-vector.json` pins the exact UTF-8 bytes and HMAC for
one bootstrap request. `fixtures/wake-vector.json` pins an AES-256-GCM frame
with a test-only fixed nonce and padding. Fixed nonces are solely for this
fixture and must not be used by production senders.

Run `python3 contracts/encrypted-push/v5/tools/conformance.py` with the same
Python dependencies as the existing contract checkers. This verifies the
fixture, schema and negative cases independently; it does not prove DNS policy,
client integration or call classification.
