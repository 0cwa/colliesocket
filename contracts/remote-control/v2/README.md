# `remote-control/v2`: remote lock and erase without Signal registration

Status: draft. `remote-control/v1` keeps working and is not changed.

In v1 a phone was reached through its messaging receiver, so unlinking Signal
cut the push route and the phone needed an extra HTTPS address. In v2 the phone
registers a separate push address used only for lock and erase. Neither
unlinking Signal nor replacing a messaging receiver affects it.

v2 reuses the [v1 signed command frame](../v1/README.md#signed-binary-transcript-colliesocket-rcx01)
without changes. [The Rust reference](../../../crates/colliesocket-recovery/src/v2.rs),
[vectors](fixtures/vectors.json) and [independent checker](tools/conformance.py)
define the exact bytes.

## Pairing

1. The phone scans or imports the owner's public key. It creates a new
   installation ID, an Ed25519 device key, a random 32-byte pairing secret and a
   dedicated UnifiedPush registration.
2. It signs an **offer** with the device key. The offer holds those values, the
   allowed actions, a label, a `generation` and a `sequence`.
3. The offer reaches the relay in a sealed Signal frame or by local copy and
   paste. It then waits. The owner compares the device key's fingerprint with
   the phone's screen and approves it.
4. The relay sends a **confirmation** push, which also proves the address works.
   The phone repeats its offer until it has seen one.

The account that carried the offer must match the offer. At most eight offers
per account wait for approval. The oldest is dropped first.

Later offers signed by the same device key need no new approval:

| Change | Rule |
|---|---|
| New push address | Higher `sequence`, same `generation`. Waiting commands are tried at once. |
| New permissions or secret | Higher `generation` and `sequence`. Commands for the old generation end as `superseded`. |
| Everything turned off | An offer with both permissions false. |
| Different account, product, owner key or device key | Rejected. The phone needs a new installation ID. |

If the owner removes the phone, its installation ID is never accepted again.

### Sealed Signal frame

The bridge cannot read messages encrypted for Signal sessions. The phone uses
the control key of its active v4 receiver instead.

| Bytes | Value |
|---|---|
| 17 | ASCII `COLLIESOCKET-RCTL` |
| 1 | `0x02` |
| 16 | Account UUID |
| 4 | Bridge device ID, big-endian |
| 16 | Receiver UUID |
| 12 | Random nonce |
| 1 to 3072, then 16 | AES-256-GCM ciphertext of the offer JSON and tag. All preceding header bytes except the nonce are authenticated. |

Such a frame never wakes the phone. It is stored before the relay acknowledges it.

## What the phone keeps outside its encrypted database

A locked phone must recognize a command without opening its database. For each
allowed action it keeps one digest:

```text
SHA-256("COLLIESOCKET-RC-PAIR" || 00 00 00 02 || pairing secret || action
        || u16 length || product || installation ID || u64 generation || owner public key)
```

An action that is not allowed gets random bytes. The secret is random and is
not stored next to the digest, so the digest reveals neither the account, the
owner's key nor the permissions. Every push carries the values needed to
recompute it. The phone also keeps a clock high-water mark and recent command
IDs. The label, account, device key, secret and push subscription stay in the
encrypted database.

## Delivery

The padded RFC 8291 body holds exactly `protocol`, `command`,
`controller_public_key`, `pairing_secret` and `sent_at`. The receiver:

1. parses strictly and rejects unknown fields;
2. compares the digest for the command's action;
3. checks the owner's signature with the key the digest covers;
4. checks the time, then its list of handled command IDs.

- **With a deadline** (lock or erase, at most 24 hours): sent until the push
  provider accepts it once.
- **Erase until cancelled**: sent every 6 hours with a 6-hour provider lifetime,
  without a limit on attempts. The phone refuses one whose `sent_at` is more
  than 6 hours and 60 seconds old. After a cancel, the last push can therefore
  still run for about 6 hours. The relay reports that moment as `may_run_until`.

A `404` or `410` marks the address as gone but keeps the command. If the phone's
push address changes after it was unlinked, it has no channel to announce the
new one, except copy and paste.

## Limits

- A provider's `2xx` does not show that the phone received or ran a command.
  `device_receipt_verified` is always false. An erased phone cannot report back.
- The relay holds the pairing secret and push address but no owner key, so it
  cannot create a command. It can withhold one.
- Anyone who can stop the phone from going online can prevent both actions.

## Local commands

`mollysocket remote offer|approve|list|send|status|cancel|remove|drain`. Output
never includes the push address or pairing secret. The account and destination
rules of the configuration apply on approval and on every send.
