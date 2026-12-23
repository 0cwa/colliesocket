# `backup-offer/v1`: offer a backup to a phone that is already connected

Status: draft. `encrypted-push/v1` to `v4` are not changed.

[Collie Barkup](https://github.com/0cwa/collie-barkup) pairs a phone with a
one-time offer, normally shown as a QR code. This contract carries that offer
to a phone that already has an active encrypted push v4 receiver, so its owner
does not need to scan a second code. The phone asks its owner before it
connects.

MUST, MUST NOT and MAY describe required behavior. The
[message schema](message.schema.json), the [offer schema](offer.schema.json),
the [fixtures](fixtures) and the [independent checker](tools/conformance.py)
belong to the contract.

## Message

The message travels in the same RFC 8291 body as every encrypted push: 4096
bytes, with 3993 bytes of plaintext. The plaintext is one JSON object of at most
3072 bytes followed by ASCII spaces. It has exactly these fields:

| Field | Value |
|---|---|
| `protocol` | `"backup-offer/v1"` |
| `offer_id` | New random UUIDv4 for each send, lowercase |
| `receiver_id` | Receiver ID of the v4 enrollment |
| `instance` | Instance of the v4 enrollment |
| `subscription_epoch` | Current epoch of the v4 enrollment |
| `import_id` | Request ID of the current v4 import |
| `issued_at` | Unix seconds when the sender built the message |
| `expires_at` | Unix seconds, equal to `expires_at` inside `offer` and at most 600 after `issued_at` |
| `offer` | Barkup's JSON line as a string, unchanged and without its line ending |

There is no `version`, `event_id` or `kind`, so a v1 to v4 event check refuses
the message. `subscription_epoch` also lets Collie on Android recognize it as a
refused encrypted event instead of a plaintext wake.

### The offer inside

`offer` MUST be one line of printable ASCII holding a JSON object without
unknown, repeated or null fields. Only Barkup's phone offer is allowed:

| Field | Rule |
|---|---|
| `collie_barkup_pairing` | Integer 1 |
| `url` | Equal to the first route |
| `routes` | 1 to 8 different `https://A.B.C.D:18083` addresses in 10/8, 172.16/12, 192.168/16 or 100.64/10, without leading zeros |
| `certificate` | Canonical padded base64 of one DER certificate, with nothing after it, that names `barkup.invalid` as a DNS name and is signed by its own key |
| `token` | `[A-Za-z0-9._~+/-]{1,512}={0,2}` |
| `expires_at` | A real UTC time written `YYYY-MM-DDTHH:MM:SSZ` |
| `tunnel` | Optional. `https://` and a lowercase DNS name with a dot whose last label starts with a letter, at most 253 characters, with an optional port other than 443. No path, not even `/` |

The largest offer that Barkup and Collie Pack make, with eight routes and a
253-character tunnel name, has 1267 bytes. Its message has 1729 bytes, also with
the longest `instance`, so it fits the 3072-byte limit.

## Sender

`mollysocket backup offer --account-id ACCOUNT [--receiver-id RECEIVER] --stdin`

```sh
docker exec barkup /collie-barkup pair create --phone |
  docker exec -i colliesocket mollysocket -c CONFIG backup offer --account-id ACCOUNT --stdin
```

The sender:

1. reads at most 4096 bytes from standard input, never from an argument or a
   terminal, and removes one final line ending;
2. checks the offer by the rules above and that it is valid for more than 10
   and at most 600 seconds;
3. picks the named receiver, or the only active one. It MUST be an active v4
   receiver of that account whose Signal connection has not been rejected;
4. applies the usual address, DNS, redirect and allowed-provider rules, then
   checks again that the receiver has not been replaced or revoked;
5. sends once. It never retries, queues, stores or logs the offer, and never
   uses an older receiver or plaintext. It does not change the receiver's state,
   whatever the provider answers.

HTTP headers are those of an ordinary encrypted event. `TTL` is the time left
minus 10 seconds, and at most 300. The 10 seconds cover a slow request, so the
provider's copy cannot outlive the offer.

Success prints one JSON line:

```json
{"certificate_code":"9A1B-…","device_receipt_verified":false,"expires_at":1800000590,"offer_id":"…","provider_accepted":true}
```

**`provider_accepted` means only that the push provider took the message. It
does not show that the phone received, understood or showed it.**
`device_receipt_verified` is always false. `certificate_code` is explained
[below](#what-the-phone-must-show).

A failure prints `{"error":"CODE"}` on standard error and exits with status 1:

| Code | Meaning |
|---|---|
| `pipe_required` | Standard input is a terminal or cannot be read |
| `offer_too_large` | More than 4096 bytes, or the message would exceed 3072 |
| `invalid_offer` | Not a Barkup phone offer, or valid for more than ten minutes |
| `offer_expired` | Expired, or 10 seconds or less are left |
| `account_not_allowed` | `allowed_uuids` excludes the account |
| `no_such_receiver` | Unknown account, or no such receiver in this account |
| `receiver_id_required` | Several phones are active. `receivers` lists each `receiver_id` and `label` |
| `receiver_inactive` | Revoked, stale or rejected by the provider, or Signal rejected the connection |
| `receiver_not_encrypted_v4` | The account has only a plaintext, Molly or older encrypted registration |
| `receiver_changed` | Replaced or revoked just before the send. Nothing was sent |
| `destination_not_allowed` | The push address is not allowed or its name could not be resolved |
| `provider_refused` | The provider answered with `http_status`, not 2xx |
| `provider_unreachable` | No answer. After a timeout the provider may still have the message |
| `state_unavailable` | The local database or keys could not be used |

After any failure, create a new offer. Do not resend the old one.

## Phone

A phone handles the message in this order. A failed step drops it silently: no
notification, no connection, no reply and no change to stored state.

1. **Locked app.** While the app is locked or locking, drop the message without
   opening the database. Do not keep it for later. It is lost, and the owner
   must unlock Collie and ask for a new one.
2. **Decryption.** Accept only a message the push connector decrypted with the
   active receiver's keys.
3. **Format.** At most 3993 bytes. Remove trailing spaces, then at most 3072
   bytes. Strict UTF-8 JSON as in
   [encrypted push v1](../../encrypted-push/v1/protocol.md): no byte-order mark,
   repeated, unknown or null fields, no fractions and no trailing data. The
   message MUST match its schema.
4. **Receiver.** `receiver_id`, `instance`, `subscription_epoch` and `import_id`
   MUST all equal those of the confirmed, active v4 receiver. A pending import
   or an older registration does not count.
5. **Time.** With the phone's own clock as `now`: `issued_at <= now + 60`,
   `1 <= expires_at - issued_at <= 600` and `expires_at > now`. `now` MUST NOT
   be below the `clock_high_water` that v1 defines.
6. **Repeats.** Drop an `offer_id` seen before. Keep each accepted ID until
   `expires_at + 60`, across restarts, in a list separate from ordinary events.
   Keep at most 32. When all 32 are still needed, drop the new message.
7. **Offer.** Check `offer` by the rules above. Its `expires_at` MUST be the
   same moment as the outer one.
8. **One at a time.** While a request is on screen, drop a new one. Never change
   what the owner is looking at. A waiting request that is not on screen is
   replaced.
9. **Commit.** Check the lock again. Store `offer_id` and `expires_at` and raise
   `clock_high_water` to `now` in one durable step. Only then notify the owner.

The phone keeps the offer in memory only. It MUST forget it when the owner
declines or confirms, when it expires, when the app locks and when the receiver
changes. The offer MUST NOT appear in a log, backup, crash report or saved
screen state.

### What the phone must show

The notification says only that a backup is offered. It MUST NOT contain an
address or any part of the offer, and it MUST NOT have a button that accepts.

Opening it shows a request inside the unlocked app, with:

- that it came through this phone's notification server, which cannot prove who
  made it, and that the owner should decline unless they just asked for it;
- the backup server's address (`url`) and, if present, the `tunnel` name with a
  note that this server is reached over the internet;
- the **certificate code**: the first 12 bytes of the SHA-256 of the DER
  certificate in uppercase hexadecimal, in groups of four joined by `-`. The
  owner compares it with the code shown where the backup was offered. Pack
  SHOULD compute it from Barkup's own output, not take it from CollieSocket;
- the current backup server, if there is one, and that it would be replaced.

Nothing is accepted by default, by a timeout or by an earlier choice. When the
owner confirms, check again that the app is unlocked, that `now` is not below
`clock_high_water` and is before `expires_at`, and that the receiver is the same.
Then pass `offer` to the existing Barkup pairing code, once, with all of its own
checks.

## Security

The offer's token lets whoever holds it first connect to the backup server as a
new device, once, before it expires, if they can reach one of its addresses.
Unless the offer was made with `--isolated`, that device shares its storage with
the other devices of that server. It could download encrypted backups and add its
own, which makes the server drop older ones. Reading them needs the owner's recovery key, which is not part of an
offer.

| Who | Can | Cannot |
|---|---|---|
| **Push provider** | Drop or delay a message, repeat it, see when it was sent and to which address | Read or change it, or get the token. Size and headers match an ordinary event |
| **Someone with only the push address** | Send data that fails to decrypt | Make a request appear or read an offer |
| **Someone with a copy of CollieSocket's database** | Write a valid message with an offer for their own server, because RFC 8291 does not identify the sender and the database holds every value the phone compares | Read real offers sent to the phone, which need the phone's private key |
| **A compromised CollieSocket** | All of that, and read each real offer that passes through it, use its token first, replace the offer, or report success without sending | Connect the phone without the owner, or read backups |
| **A repeated message** | Nothing. `offer_id` is known until it has expired, and then the time check refuses it. The clock rule stops both from being undone by setting the clock back | |

Known weak points:

- **The offer is not signed by Barkup.** Only the owner's confirmation and the
  certificate code separate a real offer from a forged one. An owner who confirms
  a forged offer sends encrypted backups to a stranger, who then sees their size
  and timing and can delete or withhold them.
- **The code helps only if it is compared**, and with a source the attacker does
  not control. `certificate_code` in the command's output comes from CollieSocket.
  It protects against someone who copied the database, not against a compromised
  CollieSocket. To check independently, take the SHA-256 of `certificate` from
  Barkup's output.
- **Each new `offer_id` can ask again.** Someone who can write messages can annoy
  the owner until they agree by mistake. The app SHOULD let the owner turn these
  requests off.
- **If a token was used by someone else first**, the phone's pairing fails. The
  owner should then look for an unknown device with Barkup's `devices list` and
  remove it with `devices revoke`.
- **The sender cannot tell whether a phone supports this contract.** Older
  phones drop the message without a trace. A locked, offline or older phone and a
  provider that drops the message all look the same.
- A phone whose clock is more than a minute behind refuses fresh offers. One that
  is ahead has less time to confirm.

## Conformance

```sh
python3 -m pip install -r contracts/pairing/v1/tools/requirements.txt
python3 contracts/backup-offer/v1/tools/conformance.py
```

`fixtures/offer.json` is the output of a real `pair create --phone`, from a
temporary server with made-up addresses that no longer exists. The case files
list single changes to it and to `message.json`, with the expected reason. The
reason names are for tests; a phone does not show or send them. The same offer
cases run against the Rust sender. `tests/server_cli.py` sends an offer through a
local fake provider to the checker's phone.
