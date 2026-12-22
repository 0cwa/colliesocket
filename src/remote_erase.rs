//! Durable phone pairings and command queue for `remote-control/v2`.
//!
//! A pairing is keyed by the phone's installation ID and holds the phone's own
//! push address. Nothing here reads `connections` or `push_receivers` to decide
//! whether to deliver, so unlinking Signal, replacing messaging receivers or
//! removing a connection cannot stop a lock or erase. Only the phone changing
//! its permissions, or the owner removing the phone, ends a pairing.
//!
//! See `contracts/remote-control/v2/README.md`.

use crate::config;
use crate::push::{encrypt_recovery_payload, now};
use crate::push_store::{canonical_uuid, PushStore, Subscription};
use crate::recovery::{retry_backoff_seconds, RECOVERY_LEASE_SECONDS, TERMINAL_RETENTION_SECONDS};
use crate::utils::post_allowed;
use colliesocket_recovery::v2::{verify_for_offer, Confirmation, Delivery, Offer, RESEND_SECONDS};
use colliesocket_recovery::{
    format_uuidv4, random_uuidv4, Action, DeliveryMode, CLOCK_TOLERANCE_SECONDS,
};
use rusqlite::{params, OptionalExtension, Row, Transaction, TransactionBehavior};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

/// Offers the owner has not confirmed yet. A sender that knows a receiver's
/// control key can create them, so they must not grow without bound.
pub const MAX_WAITING_OFFERS_PER_ACCOUNT: usize = 8;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS remote_pairings(
 installation_id TEXT PRIMARY KEY,
 account_id TEXT NOT NULL,
 generation INTEGER NOT NULL,
 sequence INTEGER NOT NULL,
 offer_json TEXT,
 state TEXT NOT NULL CHECK(state IN ('waiting','approved','removed')),
 address_gone INTEGER NOT NULL DEFAULT 0,
 last_accepted_at INTEGER,
 confirm_at INTEGER,
 confirm_attempts INTEGER NOT NULL DEFAULT 0,
 created_at INTEGER NOT NULL,
 updated_at INTEGER NOT NULL,
 CHECK((state='removed')=(offer_json IS NULL)));
CREATE TABLE IF NOT EXISTS remote_commands(
 command_id TEXT PRIMARY KEY,
 installation_id TEXT NOT NULL,
 generation INTEGER NOT NULL,
 action TEXT NOT NULL,
 until_cancelled INTEGER NOT NULL,
 frame BLOB,
 issued_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('queued','sent','cancelled','expired','superseded','failed')),
 attempts INTEGER NOT NULL DEFAULT 0,
 next_attempt_at INTEGER NOT NULL,
 lease_token TEXT,
 lease_until INTEGER,
 sent_count INTEGER NOT NULL DEFAULT 0,
 last_sent_at INTEGER,
 http_status INTEGER,
 updated_at INTEGER NOT NULL,
 CHECK((state='queued')=(frame IS NOT NULL)));
CREATE INDEX IF NOT EXISTS remote_commands_due ON remote_commands(state,next_attempt_at);
";

type Result<T> = std::result::Result<T, &'static str>;

fn db_error<E>(_: E) -> &'static str {
    "state_unavailable"
}

fn open(db: &Path) -> Result<PushStore> {
    let store = PushStore::open(db).map_err(|error| error.code())?;
    store.connection().execute_batch(SCHEMA).map_err(db_error)?;
    Ok(store)
}

fn write<T>(db: &Path, change: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
    let mut store = open(db)?;
    let tx = store
        .connection_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(db_error)?;
    let value = change(&tx)?;
    tx.commit().map_err(db_error)?;
    Ok(value)
}

fn subscription(offer: &Offer) -> Subscription {
    Subscription {
        endpoint: offer.endpoint.clone(),
        p256dh: offer.p256dh.clone(),
        auth: offer.auth.clone(),
        instance: "remote-control".into(),
        subscription_epoch: 1,
        encryption_required: true,
        supported_event_versions: vec![1],
        capabilities: ["wake", "test", "status"].map(String::from).to_vec(),
        event_identity: None,
    }
}

struct Pairing {
    offer: Option<Offer>,
    state: String,
}

fn pairing(tx: &rusqlite::Connection, installation_id: &str) -> Result<Option<Pairing>> {
    let row: Option<(Option<String>, String)> = tx
        .query_row(
            "SELECT offer_json,state FROM remote_pairings WHERE installation_id=?1",
            [installation_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(db_error)?;
    row.map(|(json, state)| {
        let offer = json
            .map(|json| serde_json::from_str(&json).map_err(db_error))
            .transpose()?;
        Ok(Pairing { offer, state })
    })
    .transpose()
}

fn retire_commands(
    tx: &Transaction<'_>,
    installation_id: &str,
    state: &str,
    current: i64,
) -> Result<usize> {
    tx.execute(
        "UPDATE remote_commands SET state=?2,frame=NULL,updated_at=?3
         WHERE installation_id=?1 AND state='queued'",
        params![installation_id, state, current],
    )
    .map_err(db_error)
}

/// Stores an offer signed by the phone.
///
/// The first offer waits until the owner compares the phone's fingerprint. The
/// same phone can then announce a new push address (higher `sequence`) or new
/// permissions (higher `generation`) without another confirmation, because each
/// is signed by the key the owner confirmed.
///
/// `account` is the account whose authenticated channel carried the offer, or
/// `None` when the owner pasted it into the protected local command.
pub fn receive_offer(
    db: &Path,
    bytes: &[u8],
    account: Option<&str>,
    current: i64,
) -> Result<Value> {
    let offer = Offer::parse_signed(bytes).map_err(|error| error.code())?;
    if account.is_some_and(|account| account != offer.account_id) {
        return Err("invalid_enrollment");
    }
    // Shape only. The configured destination rules are applied on approval and
    // again on every send, so a DNS outage cannot lose an address change.
    subscription(&offer).validate().map_err(|e| e.code())?;
    // `parse_signed` limits both counters to `i64::MAX`, so the casts are exact.
    let stored = serde_json::to_string(&offer).map_err(db_error)?;
    let result = |status: &str| {
        Ok(json!({
            "installation_id": offer.installation_id,
            "fingerprint": offer.device_fingerprint().map_err(|e| e.code())?,
            "result": status,
        }))
    };
    write(db, |tx| {
        let Some(existing) = pairing(tx, &offer.installation_id)? else {
            if offer.is_revocation() {
                return Err("not_found");
            }
            tx.execute(
                "INSERT INTO remote_pairings
                 (installation_id,account_id,generation,sequence,offer_json,state,created_at,updated_at)
                 VALUES(?1,?2,?3,?4,?5,'waiting',?6,?6)",
                params![
                    offer.installation_id,
                    offer.account_id,
                    offer.generation as i64,
                    offer.sequence as i64,
                    stored,
                    current
                ],
            )
            .map_err(db_error)?;
            tx.execute(
                "DELETE FROM remote_pairings WHERE state='waiting' AND account_id=?1
                 AND installation_id NOT IN (SELECT installation_id FROM remote_pairings
                   WHERE state='waiting' AND account_id=?1
                   ORDER BY updated_at DESC,rowid DESC LIMIT ?2)",
                params![offer.account_id, MAX_WAITING_OFFERS_PER_ACCOUNT as i64],
            )
            .map_err(db_error)?;
            return result("waiting");
        };
        let Some(old) = existing.offer else {
            return Err("phone_removed");
        };
        if old.device_public_key != offer.device_public_key
            || old.controller_public_key != offer.controller_public_key
            || old.account_id != offer.account_id
            || old.product != offer.product
        {
            return Err("pairing_mismatch");
        }
        let approved = existing.state == "approved";
        if offer.generation == old.generation {
            if offer.pairing_secret != old.pairing_secret
                || offer.lock_allowed != old.lock_allowed
                || offer.erase_allowed != old.erase_allowed
            {
                return Err("pairing_mismatch");
            }
            if offer.sequence == old.sequence {
                if offer.endpoint != old.endpoint
                    || offer.p256dh != old.p256dh
                    || offer.auth != old.auth
                {
                    return Err("pairing_mismatch");
                }
                // The phone repeats an offer until it has seen a confirmation.
                if approved {
                    confirm_soon(tx, &offer.installation_id, current)?;
                }
                return result("unchanged");
            }
        }
        if offer.generation < old.generation || offer.sequence <= old.sequence {
            return Err("offer_outdated");
        }
        if offer.generation > old.generation {
            // The phone's stored digest changed, so it would refuse these.
            retire_commands(tx, &offer.installation_id, "superseded", current)?;
        }
        tx.execute(
            "UPDATE remote_pairings SET generation=?2,sequence=?3,offer_json=?4,
             address_gone=0,updated_at=?5 WHERE installation_id=?1",
            params![
                offer.installation_id,
                offer.generation as i64,
                offer.sequence as i64,
                stored,
                current
            ],
        )
        .map_err(db_error)?;
        tx.execute(
            "UPDATE remote_commands SET next_attempt_at=?2,attempts=0
             WHERE installation_id=?1 AND state='queued'",
            params![offer.installation_id, current],
        )
        .map_err(db_error)?;
        if approved {
            confirm_soon(tx, &offer.installation_id, current)?;
        }
        result(if approved { "updated" } else { "waiting" })
    })
}

fn confirm_soon(tx: &Transaction<'_>, installation_id: &str, current: i64) -> Result<()> {
    tx.execute(
        "UPDATE remote_pairings SET confirm_at=?2,confirm_attempts=0 WHERE installation_id=?1",
        params![installation_id, current],
    )
    .map_err(db_error)?;
    Ok(())
}

/// The owner compared the fingerprint shown by the phone.
pub async fn approve(db: &Path, installation_id: &str, fingerprint: &str) -> Result<Value> {
    let found = pairing(open(db)?.connection(), installation_id)?.ok_or("not_found")?;
    let offer = found.offer.ok_or("phone_removed")?;
    if offer.device_fingerprint().map_err(|e| e.code())? != fingerprint {
        return Err("fingerprint_mismatch");
    }
    if !config::is_uuid_valid(&offer.account_id) {
        return Err("invalid_enrollment");
    }
    if !config::is_endpoint_valid(&offer.endpoint).await {
        return Err("invalid_endpoint");
    }
    let current = now();
    write(db, |tx| {
        // An installation's device key never changes, so the comparison above
        // still holds even if the phone sent a newer address meanwhile.
        let changed = tx
            .execute(
                "UPDATE remote_pairings SET state='approved',updated_at=?2
                 WHERE installation_id=?1 AND state!='removed'",
                params![installation_id, current],
            )
            .map_err(db_error)?;
        if changed == 0 {
            return Err("phone_removed");
        }
        confirm_soon(tx, installation_id, current)
    })?;
    Ok(json!({"installation_id": installation_id, "state": "approved"}))
}

/// Ends a pairing for good. The phone needs a new installation ID to return.
pub fn remove(db: &Path, installation_id: &str, current: i64) -> Result<Value> {
    write(db, |tx| {
        if pairing(tx, installation_id)?.is_none() {
            return Err("not_found");
        }
        let may_run_until = latest_possible_run(tx, "installation_id", installation_id, current)?;
        let cancelled = retire_commands(tx, installation_id, "cancelled", current)?;
        tx.execute(
            "UPDATE remote_pairings SET state='removed',offer_json=NULL,confirm_at=NULL,updated_at=?2
             WHERE installation_id=?1",
            params![installation_id, current],
        )
        .map_err(db_error)?;
        Ok(
            json!({"installation_id": installation_id, "state": "removed",
                  "cancelled_commands": cancelled, "may_run_until": may_run_until}),
        )
    })
}

/// Queues a command signed by the owner's key. The relay cannot create one.
pub fn enqueue(db: &Path, installation_id: &str, frame: &[u8], current: i64) -> Result<Value> {
    write(db, |tx| {
        let found = pairing(tx, installation_id)?.ok_or("not_found")?;
        let offer = found.offer.ok_or("phone_removed")?;
        if found.state != "approved" {
            return Err("phone_not_approved");
        }
        let command = verify_for_offer(frame, &offer, current).map_err(|e| e.code())?;
        if !offer.allows(command.action) {
            return Err("action_not_allowed");
        }
        let id = format_uuidv4(&command.command_id);
        let known: Option<Option<Vec<u8>>> = tx
            .query_row(
                "SELECT frame FROM remote_commands WHERE command_id=?1",
                [&id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_error)?;
        match known {
            Some(Some(stored)) if stored == frame => return status_in(tx, &id, current),
            Some(_) => return Err("command_id_conflict"),
            None => {}
        }
        let until_cancelled = command.delivery_mode == DeliveryMode::UntilReconnect;
        if until_cancelled {
            let pending: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM remote_commands WHERE installation_id=?1
                     AND state='queued' AND until_cancelled=1)",
                    [installation_id],
                    |r| r.get(0),
                )
                .map_err(db_error)?;
            if pending {
                return Err("erase_already_pending");
            }
        }
        tx.execute(
            "INSERT INTO remote_commands
             (command_id,installation_id,generation,action,until_cancelled,frame,issued_at,
              expires_at,state,next_attempt_at,updated_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'queued',?9,?9)",
            params![
                id,
                installation_id,
                offer.generation as i64,
                command.action.as_str(),
                until_cancelled,
                frame,
                command.issued_at,
                command.expires_at,
                current
            ],
        )
        .map_err(db_error)?;
        status_in(tx, &id, current)
    })
}

/// The last moment at which the phone could still act on something already
/// handed to the push provider, or possibly being handed over right now.
fn latest_possible_run(
    db: &rusqlite::Connection,
    column: &str,
    value: &str,
    current: i64,
) -> Result<Option<i64>> {
    db.query_row(
        &format!(
            "SELECT MAX(CASE WHEN until_cancelled=1
                THEN MAX(COALESCE(last_sent_at,0),CASE WHEN lease_until>?2 THEN ?2 ELSE 0 END)+?3
                ELSE expires_at+?4 END)
             FROM remote_commands WHERE {column}=?1
             AND (last_sent_at IS NOT NULL OR lease_until>?2)"
        ),
        params![
            value,
            current,
            RESEND_SECONDS + CLOCK_TOLERANCE_SECONDS,
            CLOCK_TOLERANCE_SECONDS
        ],
        |r| r.get::<_, Option<i64>>(0),
    )
    .map(|until| until.filter(|until| *until > current))
    .map_err(db_error)
}

/// Stops further sends. A push already with the provider can still arrive.
pub fn cancel(db: &Path, command_id: &str, current: i64) -> Result<Value> {
    write(db, |tx| {
        tx.execute(
            "UPDATE remote_commands SET state='cancelled',frame=NULL,updated_at=?2
             WHERE command_id=?1 AND state='queued'",
            params![command_id, current],
        )
        .map_err(db_error)?;
        status_in(tx, command_id, current)
    })
}

const COMMAND_COLUMNS: &str = "command_id,installation_id,action,until_cancelled,state,issued_at,
    expires_at,sent_count,last_sent_at,next_attempt_at,http_status";

fn command_json(r: &Row<'_>) -> rusqlite::Result<Value> {
    let until_cancelled: bool = r.get(3)?;
    let state: String = r.get(4)?;
    let expires_at: Option<i64> = if until_cancelled {
        None
    } else {
        Some(r.get(6)?)
    };
    let next: Option<i64> = if state == "queued" {
        Some(r.get(9)?)
    } else {
        None
    };
    Ok(json!({
        "command_id": r.get::<_, String>(0)?,
        "installation_id": r.get::<_, String>(1)?,
        "action": r.get::<_, String>(2)?,
        "until_cancelled": until_cancelled,
        "state": state,
        "issued_at": r.get::<_, i64>(5)?,
        "expires_at": expires_at,
        "sent_count": r.get::<_, i64>(7)?,
        "last_sent_at": r.get::<_, Option<i64>>(8)?,
        "next_attempt_at": next,
        "http_status": r.get::<_, Option<i64>>(10)?,
        // A push provider's answer never shows that the phone received it.
        "device_receipt_verified": false,
    }))
}

fn status_in(db: &rusqlite::Connection, command_id: &str, current: i64) -> Result<Value> {
    let mut value = db
        .query_row(
            &format!("SELECT {COMMAND_COLUMNS} FROM remote_commands WHERE command_id=?1"),
            [command_id],
            command_json,
        )
        .optional()
        .map_err(db_error)?
        .ok_or("not_found")?;
    value["may_run_until"] = json!(latest_possible_run(db, "command_id", command_id, current)?);
    Ok(value)
}

pub fn status(db: &Path, command_id: &str, current: i64) -> Result<Value> {
    status_in(open(db)?.connection(), command_id, current)
}

/// Phones and their recent commands. Never includes the push address or secret.
pub fn list(db: &Path) -> Result<Value> {
    let store = open(db)?;
    let conn = store.connection();
    let mut phones = conn
        .prepare(
            "SELECT p.offer_json,p.state,p.address_gone,p.last_accepted_at,p.confirm_at,p.updated_at,
             EXISTS(SELECT 1 FROM connections c WHERE c.uuid=p.account_id AND c.forbidden=0)
             FROM remote_pairings p WHERE p.state!='removed' ORDER BY p.created_at,p.rowid",
        )
        .map_err(db_error)?;
    let rows = phones
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, bool>(2)?,
                r.get::<_, Option<i64>>(3)?,
                r.get::<_, Option<i64>>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, bool>(6)?,
            ))
        })
        .map_err(db_error)?;
    let mut commands = conn
        .prepare(&format!(
            "SELECT {COMMAND_COLUMNS} FROM remote_commands WHERE installation_id=?1
             ORDER BY state='queued' DESC,updated_at DESC,rowid DESC LIMIT 10"
        ))
        .map_err(db_error)?;
    let mut output = Vec::new();
    for row in rows {
        let (json, state, gone, accepted, confirm_at, updated_at, linked) =
            row.map_err(db_error)?;
        let offer: Offer = serde_json::from_str(&json).map_err(db_error)?;
        let recent = commands
            .query_map([&offer.installation_id], command_json)
            .map_err(db_error)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(db_error)?;
        output.push(json!({
            "installation_id": offer.installation_id,
            "account_id": offer.account_id,
            "product": offer.product,
            "label": offer.label,
            "generation": offer.generation,
            "controller_public_key": offer.controller_public_key,
            "device_public_key": offer.device_public_key,
            "fingerprint": offer.device_fingerprint().map_err(|e| e.code())?,
            "lock_allowed": offer.lock_allowed,
            "erase_allowed": offer.erase_allowed,
            "state": state,
            "signal_linked": linked,
            "address_gone": gone,
            "last_accepted_at": accepted,
            "confirmation_pending": confirm_at.is_some(),
            "updated_at": updated_at,
            "commands": recent,
        }));
    }
    Ok(json!({ "phones": output }))
}

struct Claim {
    command_id: String,
    installation_id: String,
    generation: u64,
    action: Action,
    until_cancelled: bool,
    frame: Vec<u8>,
    expires_at: i64,
    attempts: u32,
    lease: String,
}

fn claim(db: &Path, only: Option<&str>, current: i64) -> Result<Option<Claim>> {
    write(db, |tx| {
        tx.execute(
            "UPDATE remote_commands SET state='expired',frame=NULL,updated_at=?1
             WHERE state='queued' AND until_cancelled=0 AND expires_at<=?1",
            [current],
        )
        .map_err(db_error)?;
        tx.execute(
            "DELETE FROM remote_commands WHERE state!='queued' AND updated_at<?1",
            [current - TERMINAL_RETENTION_SECONDS],
        )
        .map_err(db_error)?;
        let found = tx
            .query_row(
                "SELECT command_id,installation_id,generation,action,until_cancelled,frame,
                 expires_at,attempts FROM remote_commands
                 WHERE state='queued' AND next_attempt_at<=?1
                 AND (lease_until IS NULL OR lease_until<=?1)
                 AND (?2 IS NULL OR command_id=?2)
                 ORDER BY next_attempt_at,rowid LIMIT 1",
                params![current, only],
                |r| {
                    Ok(Claim {
                        command_id: r.get(0)?,
                        installation_id: r.get(1)?,
                        generation: r.get::<_, i64>(2)? as u64,
                        action: if r.get::<_, String>(3)? == "lock" {
                            Action::Lock
                        } else {
                            Action::Erase
                        },
                        until_cancelled: r.get(4)?,
                        frame: r.get(5)?,
                        expires_at: r.get(6)?,
                        attempts: r.get::<_, u32>(7)?.saturating_add(1),
                        lease: format_uuidv4(&random_uuidv4()),
                    })
                },
            )
            .optional()
            .map_err(db_error)?;
        if let Some(claim) = &found {
            tx.execute(
                "UPDATE remote_commands SET attempts=?2,lease_token=?3,lease_until=?4
                 WHERE command_id=?1",
                params![
                    claim.command_id,
                    claim.attempts,
                    claim.lease,
                    current + RECOVERY_LEASE_SECONDS
                ],
            )
            .map_err(db_error)?;
        }
        Ok(found)
    })
}

/// Rechecked after DNS and immediately before the request leaves.
fn still_wanted(db: &Path, claim: &Claim) -> Result<bool> {
    open(db)?
        .connection()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM remote_commands c
             JOIN remote_pairings p ON p.installation_id=c.installation_id
             WHERE c.command_id=?1 AND c.state='queued' AND c.lease_token=?2
             AND p.state='approved' AND p.generation=c.generation)",
            params![claim.command_id, claim.lease],
            |r| r.get(0),
        )
        .map_err(db_error)
}

enum Sent {
    Accepted(u16),
    Gone(u16),
    Retry(Option<u16>),
}

fn finish(db: &Path, claim: &Claim, endpoint: &str, sent: Sent, sent_at: i64) -> Result<()> {
    let current = now();
    let retry = current + retry_backoff_seconds(claim.attempts);
    write(db, |tx| {
        let (state, status, next, attempts) = match sent {
            Sent::Accepted(status) if claim.until_cancelled => {
                ("queued", Some(status), sent_at + RESEND_SECONDS, 0)
            }
            Sent::Accepted(status) => ("sent", Some(status), current, claim.attempts),
            Sent::Gone(status) => ("queued", Some(status), retry, claim.attempts),
            Sent::Retry(status) => ("queued", status, retry, claim.attempts),
        };
        if matches!(sent, Sent::Accepted(_)) {
            // Recorded even if the owner cancelled meanwhile: it may still run.
            tx.execute(
                "UPDATE remote_commands SET sent_count=sent_count+1,last_sent_at=?2
                 WHERE command_id=?1",
                params![claim.command_id, sent_at],
            )
            .map_err(db_error)?;
        }
        tx.execute(
            "UPDATE remote_commands SET state=?3,http_status=?4,next_attempt_at=?5,attempts=?6,
             frame=CASE WHEN ?3='queued' THEN frame END,updated_at=?7
             WHERE command_id=?1 AND lease_token=?2 AND state='queued'",
            params![
                claim.command_id,
                claim.lease,
                state,
                status,
                next,
                attempts,
                current
            ],
        )
        .map_err(db_error)?;
        // An address that arrived during the request must be tried at once.
        let address_changed = pairing(tx, &claim.installation_id)?
            .and_then(|found| found.offer)
            .is_some_and(|offer| offer.endpoint != endpoint);
        if address_changed && !matches!(sent, Sent::Accepted(_)) {
            tx.execute(
                "UPDATE remote_commands SET next_attempt_at=?2 WHERE command_id=?1",
                params![claim.command_id, current],
            )
            .map_err(db_error)?;
        }
        tx.execute(
            "UPDATE remote_commands SET lease_token=NULL,lease_until=NULL
             WHERE command_id=?1 AND lease_token=?2",
            params![claim.command_id, claim.lease],
        )
        .map_err(db_error)?;
        if !address_changed {
            record_address(tx, &claim.installation_id, &sent, sent_at)?;
        }
        Ok(())
    })
}

fn record_address(
    tx: &Transaction<'_>,
    installation_id: &str,
    sent: &Sent,
    sent_at: i64,
) -> Result<()> {
    let sql = match sent {
        Sent::Accepted(_) => {
            "UPDATE remote_pairings SET address_gone=0,last_accepted_at=?2 WHERE installation_id=?1"
        }
        Sent::Gone(_) => {
            "UPDATE remote_pairings SET address_gone=1 WHERE installation_id=?1 AND ?2 IS NOT NULL"
        }
        Sent::Retry(_) => return Ok(()),
    };
    tx.execute(sql, params![installation_id, sent_at])
        .map_err(db_error)?;
    Ok(())
}

async fn post(
    offer: &Offer,
    plaintext: &[u8],
    expires_at: i64,
    wanted: impl FnOnce() -> Result<bool>,
) -> Result<Option<Sent>> {
    let url = url::Url::parse(&offer.endpoint).map_err(|_| "invalid_endpoint")?;
    let body = encrypt_recovery_payload(plaintext, &subscription(offer))?;
    Ok(
        match post_allowed::post_recovery_encrypted_at(url, body, Some(expires_at), wanted).await {
            Ok(None) => None,
            Ok(Some(response)) => Some(match response.status().as_u16() {
                status @ 200..=299 => Sent::Accepted(status),
                status @ (404 | 410) => Sent::Gone(status),
                status => Sent::Retry(Some(status)),
            }),
            Err(_) => Some(Sent::Retry(None)),
        },
    )
}

async fn deliver(db: &Path, claim: &Claim) -> Result<()> {
    let end = |state: &str| {
        write(db, |tx| {
            tx.execute(
                "UPDATE remote_commands SET state=?3,frame=NULL,lease_token=NULL,lease_until=NULL,
                 updated_at=?4 WHERE command_id=?1 AND lease_token=?2 AND state='queued'",
                params![claim.command_id, claim.lease, state, now()],
            )
            .map_err(db_error)?;
            Ok(())
        })
    };
    let found = pairing(open(db)?.connection(), &claim.installation_id)?;
    let Some(offer) = found
        .filter(|found| found.state == "approved")
        .and_then(|found| found.offer)
        .filter(|offer| offer.generation == claim.generation && offer.allows(claim.action))
    else {
        return end("superseded");
    };
    if !config::is_uuid_valid(&offer.account_id) {
        return end("failed");
    }
    let sent_at = now();
    let expires_at = if claim.until_cancelled {
        sent_at + RESEND_SECONDS
    } else {
        claim.expires_at
    };
    let plaintext = Delivery::new(&offer, &claim.frame, sent_at)
        .to_bytes()
        .map_err(|error| error.code())?;
    match post(&offer, &plaintext, expires_at, || still_wanted(db, claim)).await? {
        Some(sent) => finish(db, claim, &offer.endpoint, sent, sent_at),
        // Cancelled, removed or superseded while the address was resolved.
        None => write(db, |tx| {
            tx.execute(
                "UPDATE remote_commands SET lease_token=NULL,lease_until=NULL
                 WHERE command_id=?1 AND lease_token=?2",
                params![claim.command_id, claim.lease],
            )
            .map_err(db_error)?;
            Ok(())
        }),
    }
}

/// Tells the phone that its current address and permissions are stored.
async fn send_confirmation(db: &Path, current: i64) -> Result<bool> {
    let due: Option<(String, u32)> = write(db, |tx| {
        let due: Option<(String, u32)> = tx
            .query_row(
                "SELECT offer_json,confirm_attempts FROM remote_pairings
                 WHERE state='approved' AND confirm_at<=?1 ORDER BY confirm_at LIMIT 1",
                [current],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(db_error)?;
        Ok(due)
    })?;
    let Some((json, attempts)) = due else {
        return Ok(false);
    };
    let offer: Offer = serde_json::from_str(&json).map_err(db_error)?;
    let attempts = attempts + 1;
    // The phone repeats its offer while unconfirmed, so giving up is safe.
    let next =
        (attempts < 8 && !offer.is_revocation()).then(|| current + retry_backoff_seconds(attempts));
    let (id, sequence) = (offer.installation_id.clone(), offer.sequence as i64);
    let schedule = |at: Option<i64>, sent: Option<&Sent>| {
        write(db, |tx| {
            let changed = tx
                .execute(
                    "UPDATE remote_pairings SET confirm_at=?3,confirm_attempts=?4
                     WHERE installation_id=?1 AND sequence=?2",
                    params![id, sequence, at, attempts],
                )
                .map_err(db_error)?;
            if let (1, Some(sent)) = (changed, sent) {
                record_address(tx, &id, sent, current)?;
            }
            Ok(())
        })
    };
    // Rescheduled before the network request, so a crash cannot cause a loop.
    schedule(next, None)?;
    if offer.is_revocation() || !config::is_uuid_valid(&offer.account_id) {
        return Ok(true);
    }
    let plaintext = Confirmation::new(&offer)
        .to_bytes()
        .map_err(|error| error.code())?;
    if let Some(sent) = post(&offer, &plaintext, current + 86_400, || Ok(true)).await? {
        let at = if matches!(sent, Sent::Accepted(_)) {
            None
        } else {
            next
        };
        schedule(at, Some(&sent))?;
    }
    Ok(true)
}

/// Sends one due command, or else one due confirmation.
pub async fn drain_once(db: &Path) -> Result<bool> {
    if let Some(claim) = claim(db, None, now())? {
        deliver(db, &claim).await?;
        return Ok(true);
    }
    send_confirmation(db, now()).await
}

/// Queues a command and tries it at once instead of waiting for the worker.
pub async fn send(db: &Path, installation_id: &str, frame: &[u8]) -> Result<Value> {
    let account = pairing(open(db)?.connection(), installation_id)?
        .ok_or("not_found")?
        .offer
        .ok_or("phone_removed")?
        .account_id;
    if !config::is_uuid_valid(&account) {
        return Err("invalid_enrollment");
    }
    let queued = enqueue(db, installation_id, frame, now())?;
    let id = queued["command_id"].as_str().ok_or("state_unavailable")?;
    if let Some(claim) = claim(db, Some(id), now())? {
        // The command is stored, so a failure here only delays it.
        if deliver(db, &claim).await.is_err() {
            log::warn!("remote_send_deferred");
        }
    }
    status(db, id, now())
}

pub async fn run() {
    let db = Path::new(config::get_db());
    loop {
        let pause = match drain_once(db).await {
            Ok(true) => 1,
            Ok(false) => 10,
            Err(_) => {
                log::warn!("remote_drain_failed");
                10
            }
        };
        tokio::time::sleep(Duration::from_secs(pause)).await;
    }
}

/// Only canonical installation and command IDs reach SQL or error messages.
pub fn valid_id(value: &str) -> bool {
    canonical_uuid(value, true)
}

#[cfg(test)]
mod tests;
