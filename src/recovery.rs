//! Relay-only durable queue, background worker, dispatch, and status tracking
//! for `remote-control/v1`.
//!
//! All SQLite access goes through `PushStore::open` so protected file
//! permissions, `busy_timeout`, `foreign_keys`, `secure_delete`, and
//! `synchronous=FULL` apply uniformly — including `recovery status`.
//!
//! Imported active `encrypted_v4` status alone is NOT device confirmation:
//! dispatch requires a separate confirmed recovery opt-in receipt stored in
//! `recovery_grants`, binding `(account_id, receiver_id)` to the authorized
//! product, opaque installation ID, enrollment generation, and verifying key.

use crate::config;
use crate::push::{encrypt_recovery_payload, now};
use crate::push_store::{PushStore, Subscription};
use crate::utils::post_allowed;
use colliesocket_recovery::{
    format_uuidv4, parse_envelope_for_relay, parse_uuidv4, random_uuidv4, MAX_LIFETIME_SECONDS,
};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

/// Bounded best-effort retry cap aligned to cover up to the full 24-hour
/// offline window (86,400s). Cumulative delay:
///   15 + 30 + 60 + 120 + 240 + 480 + 900 + 1800 = 3,645s (attempts 1..=8)
///   + 23 * 3,600s = 82,800s (attempts 9..=31)
///   = 86,445s (> 24 hours).
/// Delivery is best-effort only and never guaranteed.
pub const MAX_RECOVERY_ATTEMPTS: u32 = 32;
pub const RECOVERY_LEASE_SECONDS: i64 = 30;
pub const MAX_RECOVERY_BACKOFF_SECONDS: i64 = 3600;
/// Terminal metadata retention bound (30 days); envelopes are cleared immediately
/// on terminal transition.
pub const TERMINAL_RETENTION_SECONDS: i64 = 30 * 86_400;

pub fn retry_backoff_seconds(attempts: u32) -> i64 {
    match attempts {
        0 | 1 => 15,
        2 => 30,
        3 => 60,
        4 => 120,
        5 => 240,
        6 => 480,
        7 => 900,
        8 => 1800,
        _ => MAX_RECOVERY_BACKOFF_SECONDS,
    }
}

pub const RECOVERY_TABLE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS recovery_grants(
    account_id TEXT NOT NULL,
    receiver_id TEXT NOT NULL,
    receiver_generation TEXT NOT NULL,
    subscription_epoch INTEGER NOT NULL,
    product TEXT NOT NULL,
    installation_id TEXT NOT NULL,
    enrollment_generation INTEGER NOT NULL CHECK(enrollment_generation >= 1),
    controller_public_key TEXT NOT NULL,
    confirmed_at INTEGER NOT NULL,
    PRIMARY KEY(account_id, receiver_id)
);
CREATE TABLE IF NOT EXISTS recovery_commands(
    command_id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL,
    receiver_id TEXT NOT NULL,
    receiver_generation TEXT NOT NULL,
    subscription_epoch INTEGER NOT NULL,
    envelope_json TEXT,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 32),
    next_attempt_at INTEGER NOT NULL DEFAULT 0,
    lease_until INTEGER,
    lease_token TEXT,
    state TEXT NOT NULL CHECK(state IN (
        'queued',
        'accepted_by_provider',
        'expired',
        'provider_rejected',
        'gone',
        'failed'
    )),
    http_status INTEGER,
    updated_at INTEGER NOT NULL
)";

#[derive(Debug, Clone)]
pub struct ActiveV4Receiver {
    pub account_id: String,
    pub receiver_id: String,
    pub generation: String,
    pub subscription_epoch: i64,
    pub subscription: Subscription,
    pub installation_id: String,
    pub enrollment_generation: u64,
    pub product: String,
}

#[derive(Debug, Clone)]
pub struct ClaimedRecovery {
    pub command_id: String,
    pub account_id: String,
    pub receiver_id: String,
    pub receiver_generation: String,
    pub subscription_epoch: i64,
    pub envelope_json: String,
    pub expires_at: i64,
    pub attempts: u32,
    pub lease_token: String,
}

fn open_store(db_path: &Path) -> Result<PushStore, &'static str> {
    let store = PushStore::open(db_path).map_err(|_| "db_unavailable")?;
    store
        .connection()
        .execute_batch(RECOVERY_TABLE_SCHEMA)
        .map_err(|_| "db_unavailable")?;
    Ok(store)
}

/// Records a separate, verified recovery opt-in receipt binding an active
/// `encrypted_v4` route to the authorized installation and grant. Does not
/// modify the frozen `encrypted-push/v4` receipt.
pub fn confirm_recovery_grant(
    db_path: &Path,
    account_id: &str,
    receiver_id: &str,
    product: &str,
    installation_id: &str,
    enrollment_generation: u64,
    controller_public_key: &str,
    confirmed_at: i64,
) -> Result<(), &'static str> {
    if parse_uuidv4(account_id).is_err()
        || parse_uuidv4(receiver_id).is_err()
        || parse_uuidv4(installation_id).is_err()
        || enrollment_generation < 1
    {
        return Err("invalid_grant");
    }
    let store = open_store(db_path)?;
    let conn = store.connection();
    let route: Option<(String, i64)> = conn
        .query_row(
            "SELECT r.generation, r.subscription_epoch
             FROM push_receivers r
             JOIN connections c ON c.uuid = r.account_id
             WHERE r.account_id = ?1
               AND r.receiver_id = ?2
               AND r.state = 'active'
               AND r.subscription_json IS NOT NULL
               AND c.forbidden = 0",
            params![account_id, receiver_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| "db_unavailable")?;
    let Some((generation, subscription_epoch)) = route else {
        return Err("receiver_not_active_v4");
    };
    conn.execute(
        "INSERT INTO recovery_grants (
            account_id, receiver_id, receiver_generation, subscription_epoch,
            product, installation_id, enrollment_generation, controller_public_key, confirmed_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
        ON CONFLICT(account_id, receiver_id) DO UPDATE SET
            receiver_generation = excluded.receiver_generation,
            subscription_epoch = excluded.subscription_epoch,
            product = excluded.product,
            installation_id = excluded.installation_id,
            enrollment_generation = excluded.enrollment_generation,
            controller_public_key = excluded.controller_public_key,
            confirmed_at = excluded.confirmed_at",
        params![
            account_id,
            receiver_id,
            generation,
            subscription_epoch,
            product,
            installation_id,
            enrollment_generation as i64,
            controller_public_key,
            confirmed_at
        ],
    )
    .map_err(|_| "db_unavailable")?;
    Ok(())
}

/// Revokes a confirmed recovery opt-in grant for `(account_id, receiver_id)`
/// and immediately invalidates any still-queued recovery commands for that
/// route (clearing their stored envelopes).
pub fn revoke_recovery_grant(
    db_path: &Path,
    account_id: &str,
    receiver_id: &str,
    current_time: i64,
) -> Result<Value, &'static str> {
    if parse_uuidv4(account_id).is_err() || parse_uuidv4(receiver_id).is_err() {
        return Err("invalid_target");
    }
    let store = open_store(db_path)?;
    let conn = store.connection();
    let deleted = conn
        .execute(
            "DELETE FROM recovery_grants WHERE account_id = ?1 AND receiver_id = ?2",
            params![account_id, receiver_id],
        )
        .map_err(|_| "db_unavailable")?;
    let invalidated = conn
        .execute(
            "UPDATE recovery_commands
             SET state = 'failed',
                 envelope_json = NULL,
                 lease_token = NULL,
                 lease_until = NULL,
                 updated_at = ?1
             WHERE account_id = ?2
               AND receiver_id = ?3
               AND state = 'queued'",
            params![current_time, account_id, receiver_id],
        )
        .map_err(|_| "db_unavailable")?;
    Ok(json!({
        "account_id": account_id,
        "receiver_id": receiver_id,
        "grant_revoked": deleted > 0,
        "invalidated_pending_commands": invalidated,
    }))
}

/// Validates and records a separate `remote-control/v1` recovery opt-in receipt
/// JSON without altering the frozen `encrypted-push/v4` receipt.
pub fn confirm_recovery_receipt_json(
    db_path: &Path,
    receipt_bytes: &[u8],
    confirmed_at: i64,
) -> Result<Value, &'static str> {
    if receipt_bytes.len() > 3072 {
        return Err("receipt_too_large");
    }
    let obj: Value = serde_json::from_slice(receipt_bytes).map_err(|_| "invalid_receipt")?;
    let map = obj.as_object().ok_or("invalid_receipt")?;
    if map.get("protocol").and_then(Value::as_str) != Some("remote-control/v1") {
        return Err("wrong_protocol");
    }
    let account_id = map
        .get("account_id")
        .and_then(Value::as_str)
        .ok_or("invalid_receipt")?;
    let receiver_id = map
        .get("receiver_id")
        .and_then(Value::as_str)
        .ok_or("invalid_receipt")?;
    let product = map
        .get("product")
        .and_then(Value::as_str)
        .ok_or("invalid_receipt")?;
    let installation_id = map
        .get("installation_id")
        .and_then(Value::as_str)
        .ok_or("invalid_receipt")?;
    let enrollment_generation = map
        .get("enrollment_generation")
        .and_then(Value::as_u64)
        .ok_or("invalid_receipt")?;
    let controller_public_key = map
        .get("controller_public_key")
        .and_then(Value::as_str)
        .ok_or("invalid_receipt")?;
    let pk_bytes = colliesocket_recovery::b64url_decode_canonical(controller_public_key)
        .map_err(|_| "invalid_public_key")?;
    if pk_bytes.len() != colliesocket_recovery::PUBLIC_KEY_BYTES {
        return Err("invalid_public_key");
    }
    let caps = map
        .get("capabilities")
        .and_then(Value::as_array)
        .ok_or("invalid_receipt")?;
    if !caps.iter().any(|v| v.as_str() == Some("remote-control/v1")) {
        return Err("capability_missing");
    }

    confirm_recovery_grant(
        db_path,
        account_id,
        receiver_id,
        product,
        installation_id,
        enrollment_generation,
        controller_public_key,
        confirmed_at,
    )?;

    Ok(json!({
        "protocol": "remote-control/v1",
        "account_id": account_id,
        "receiver_id": receiver_id,
        "product": product,
        "installation_id": installation_id,
        "enrollment_generation": enrollment_generation,
        "status": "confirmed",
    }))
}

/// Looks up exactly one confirmed active `encrypted_v4` receiver for
/// `(account_id, receiver_id)` **that also has a separate confirmed recovery
/// opt-in receipt in `recovery_grants`**. Rejects legacy, unconfirmed, stale,
/// revoked, forbidden-connection, and Molly-primary routes. Never fans out.
pub fn lookup_active_v4_receiver(
    db_path: &Path,
    account_id: &str,
    receiver_id: &str,
) -> Result<ActiveV4Receiver, &'static str> {
    if parse_uuidv4(account_id).is_err() || parse_uuidv4(receiver_id).is_err() {
        return Err("invalid_target");
    }
    let store = open_store(db_path)?;
    let conn = store.connection();
    let row: Option<(String, i64, String)> = conn
        .query_row(
            "SELECT r.generation, r.subscription_epoch, r.subscription_json
             FROM push_receivers r
             JOIN connections c ON c.uuid = r.account_id
             WHERE r.account_id = ?1
               AND r.receiver_id = ?2
               AND r.state = 'active'
               AND r.subscription_json IS NOT NULL
               AND c.forbidden = 0",
            params![account_id, receiver_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|_| "db_unavailable")?;

    let Some((generation, subscription_epoch, sub_json)) = row else {
        return Err("receiver_not_active_v4");
    };

    // Active v4 alone is NOT device confirmation: require a separate confirmed
    // recovery opt-in receipt bound to this route.
    let grant: Option<(String, String, i64)> = conn
        .query_row(
            "SELECT product, installation_id, enrollment_generation
             FROM recovery_grants
             WHERE account_id = ?1 AND receiver_id = ?2",
            params![account_id, receiver_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|_| "db_unavailable")?;

    let Some((product, installation_id, enrollment_generation)) = grant else {
        return Err("recovery_not_confirmed");
    };

    let subscription: Subscription =
        serde_json::from_str(&sub_json).map_err(|_| "invalid_subscription")?;
    Ok(ActiveV4Receiver {
        account_id: account_id.to_owned(),
        receiver_id: receiver_id.to_owned(),
        generation,
        subscription_epoch,
        subscription,
        installation_id,
        enrollment_generation: enrollment_generation as u64,
        product,
    })
}

/// Final pre-send guard executed after DNS resolution and HTTP request build.
/// Rechecks route identity, confirmed recovery grant, held lease, and signed
/// deadline (`now < expires_at`).
fn final_send_guard(
    db_path: &Path,
    claim: &ClaimedRecovery,
    current_time: i64,
) -> Result<bool, &'static str> {
    if current_time >= claim.expires_at {
        return Err("expired");
    }
    let store = open_store(db_path)?;
    let conn = store.connection();
    let route_ok: Option<i64> = conn
        .query_row(
            "SELECT 1
             FROM push_receivers r
             JOIN connections c ON c.uuid = r.account_id
             JOIN recovery_grants g ON g.account_id = r.account_id AND g.receiver_id = r.receiver_id
             WHERE r.account_id = ?1
               AND r.receiver_id = ?2
               AND r.state = 'active'
               AND r.generation = ?3
               AND r.subscription_epoch = ?4
               AND c.forbidden = 0",
            params![
                claim.account_id,
                claim.receiver_id,
                claim.receiver_generation,
                claim.subscription_epoch
            ],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| "db_unavailable")?;
    if route_ok.is_none() {
        return Ok(false);
    }
    let lease_ok: Option<i64> = conn
        .query_row(
            "SELECT 1
             FROM recovery_commands
             WHERE command_id = ?1
               AND state = 'queued'
               AND lease_token = ?2
               AND lease_until > ?3
               AND expires_at > ?3",
            params![claim.command_id, claim.lease_token, current_time],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| "db_unavailable")?;
    Ok(lease_ok.is_some())
}

/// Conditional stale-route transition on HTTP 404/410: only marks the receiver
/// stale if its `(generation, subscription_epoch)` still match the dispatch,
/// preserving any concurrent rotation.
pub fn mark_receiver_stale_if_current(
    db_path: &Path,
    account_id: &str,
    receiver_id: &str,
    generation: &str,
    subscription_epoch: i64,
) -> Result<bool, &'static str> {
    let store = open_store(db_path)?;
    let updated = store
        .connection()
        .execute(
            "UPDATE push_receivers
             SET state = 'stale'
             WHERE account_id = ?1
               AND receiver_id = ?2
               AND state = 'active'
               AND generation = ?3
               AND subscription_epoch = ?4",
            params![account_id, receiver_id, generation, subscription_epoch],
        )
        .map_err(|_| "db_unavailable")?;
    Ok(updated > 0)
}

/// Expires stale queued recovery commands, resolves any final interrupted
/// attempt whose lease has expired, and prunes terminal metadata older than
/// `TERMINAL_RETENTION_SECONDS`.
pub fn expire_stale_recovery(db_path: &Path, current_time: i64) -> Result<usize, &'static str> {
    let store = open_store(db_path)?;
    let conn = store.connection();
    let expired = conn
        .execute(
            "UPDATE recovery_commands
             SET state = 'expired',
                 envelope_json = NULL,
                 lease_until = NULL,
                 lease_token = NULL,
                 updated_at = ?1
             WHERE state = 'queued' AND expires_at <= ?1",
            params![current_time],
        )
        .map_err(|_| "db_unavailable")?;
    let stranded = conn
        .execute(
            "UPDATE recovery_commands
             SET state = 'failed',
                 envelope_json = NULL,
                 lease_until = NULL,
                 lease_token = NULL,
                 updated_at = ?1
             WHERE state = 'queued'
               AND attempts >= ?2
               AND (lease_until IS NULL OR lease_until <= ?1)",
            params![current_time, MAX_RECOVERY_ATTEMPTS],
        )
        .map_err(|_| "db_unavailable")?;
    let prune_before = current_time.saturating_sub(TERMINAL_RETENTION_SECONDS);
    let _ = conn.execute(
        "DELETE FROM recovery_commands
         WHERE state != 'queued' AND updated_at <= ?1",
        params![prune_before],
    );
    Ok(expired + stranded)
}

/// Durably enqueues a pre-authorized `remote-control/v1` envelope for bounded
/// delivery within its exact signed deadline. Never extends `expires_at`.
pub fn enqueue_recovery_envelope(
    db_path: &Path,
    account_id: &str,
    receiver_id: &str,
    payload_bytes: &[u8],
    current_time: i64,
) -> Result<Value, &'static str> {
    let cmd = parse_envelope_for_relay(payload_bytes, current_time).map_err(|e| e.code())?;
    let command_id = format_uuidv4(&cmd.command_id);
    let target = lookup_active_v4_receiver(db_path, account_id, receiver_id)?;
    let install_str = format_uuidv4(&cmd.installation_id);
    if cmd.product != target.product
        || install_str != target.installation_id
        || cmd.enrollment_generation != target.enrollment_generation
    {
        return Err("grant_target_mismatch");
    }
    let envelope_json = std::str::from_utf8(payload_bytes).map_err(|_| "invalid_utf8")?;

    let store = open_store(db_path)?;
    let inserted = store
        .connection()
        .execute(
            "INSERT OR IGNORE INTO recovery_commands (
                command_id, account_id, receiver_id, receiver_generation,
                subscription_epoch, envelope_json, issued_at, expires_at,
                attempts, next_attempt_at, lease_until, lease_token,
                state, http_status, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9, NULL, NULL, 'queued', NULL, ?9)",
            params![
                command_id,
                target.account_id,
                target.receiver_id,
                target.generation,
                target.subscription_epoch,
                envelope_json,
                cmd.issued_at,
                cmd.expires_at,
                current_time
            ],
        )
        .map_err(|_| "db_unavailable")?;

    if inserted == 0 {
        return Err("duplicate_command_id");
    }

    Ok(json!({
        "command_id": command_id,
        "account_id": account_id,
        "receiver_id": receiver_id,
        "action": cmd.action.as_str(),
        "issued_at": cmd.issued_at,
        "expires_at": cmd.expires_at,
        "state": "queued",
        "device_receipt_verified": false,
    }))
}

fn claim_query(
    db_path: &Path,
    command_id: Option<&str>,
    current_time: i64,
) -> Result<Option<ClaimedRecovery>, &'static str> {
    let _ = expire_stale_recovery(db_path, current_time)?;
    let mut store = open_store(db_path)?;
    let tx = store
        .connection_mut()
        .transaction()
        .map_err(|_| "db_unavailable")?;

    let row: Option<(String, String, String, String, i64, String, i64, u32)> =
        if let Some(target_id) = command_id {
            tx.query_row(
                "SELECT command_id, account_id, receiver_id, receiver_generation,
                        subscription_epoch, envelope_json, expires_at, attempts
                 FROM recovery_commands
                 WHERE command_id = ?1
                   AND state = 'queued'
                   AND envelope_json IS NOT NULL
                   AND expires_at > ?2
                   AND next_attempt_at <= ?2
                   AND (lease_until IS NULL OR lease_until <= ?2)
                   AND attempts < ?3",
                params![target_id, current_time, MAX_RECOVERY_ATTEMPTS],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| "db_unavailable")?
        } else {
            tx.query_row(
                "SELECT command_id, account_id, receiver_id, receiver_generation,
                        subscription_epoch, envelope_json, expires_at, attempts
                 FROM recovery_commands
                 WHERE state = 'queued'
                   AND envelope_json IS NOT NULL
                   AND expires_at > ?1
                   AND next_attempt_at <= ?1
                   AND (lease_until IS NULL OR lease_until <= ?1)
                   AND attempts < ?2
                 ORDER BY next_attempt_at ASC, issued_at ASC
                 LIMIT 1",
                params![current_time, MAX_RECOVERY_ATTEMPTS],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| "db_unavailable")?
        };

    let Some((
        claimed_id,
        account_id,
        receiver_id,
        receiver_generation,
        subscription_epoch,
        envelope_json,
        expires_at,
        prev_attempts,
    )) = row
    else {
        tx.commit().map_err(|_| "db_unavailable")?;
        return Ok(None);
    };

    let next_attempts = prev_attempts.saturating_add(1);
    let lease_token = format_uuidv4(&random_uuidv4());
    let lease_until = current_time.saturating_add(RECOVERY_LEASE_SECONDS);
    let updated = tx
        .execute(
            "UPDATE recovery_commands
             SET attempts = ?1, lease_token = ?2, lease_until = ?3, updated_at = ?4
             WHERE command_id = ?5 AND state = 'queued'",
            params![
                next_attempts,
                lease_token,
                lease_until,
                current_time,
                claimed_id
            ],
        )
        .map_err(|_| "db_unavailable")?;
    tx.commit().map_err(|_| "db_unavailable")?;

    if updated == 0 {
        return Ok(None);
    }

    Ok(Some(ClaimedRecovery {
        command_id: claimed_id,
        account_id,
        receiver_id,
        receiver_generation,
        subscription_epoch,
        envelope_json,
        expires_at,
        attempts: next_attempts,
        lease_token,
    }))
}

pub fn claim_due_recovery(
    db_path: &Path,
    current_time: i64,
) -> Result<Option<ClaimedRecovery>, &'static str> {
    claim_query(db_path, None, current_time)
}

pub fn claim_recovery_by_id(
    db_path: &Path,
    command_id: &str,
    current_time: i64,
) -> Result<Option<ClaimedRecovery>, &'static str> {
    claim_query(db_path, Some(command_id), current_time)
}

fn finish_recovery_claim(
    db_path: &Path,
    claim: &ClaimedRecovery,
    state: &str,
    http_status: Option<u16>,
    clear_envelope: bool,
    next_attempt_at: Option<i64>,
    current_time: i64,
) -> Result<(), &'static str> {
    let store = open_store(db_path)?;
    let conn = store.connection();
    if clear_envelope {
        conn.execute(
            "UPDATE recovery_commands
             SET state = ?1,
                 http_status = ?2,
                 envelope_json = NULL,
                 lease_token = NULL,
                 lease_until = NULL,
                 updated_at = ?3
             WHERE command_id = ?4 AND lease_token = ?5",
            params![
                state,
                http_status.map(i64::from),
                current_time,
                claim.command_id,
                claim.lease_token
            ],
        )
    } else {
        conn.execute(
            "UPDATE recovery_commands
             SET state = ?1,
                 http_status = ?2,
                 next_attempt_at = ?3,
                 lease_token = NULL,
                 lease_until = NULL,
                 updated_at = ?4
             WHERE command_id = ?5 AND lease_token = ?6",
            params![
                state,
                http_status.map(i64::from),
                next_attempt_at.unwrap_or(current_time),
                current_time,
                claim.command_id,
                claim.lease_token
            ],
        )
    }
    .map_err(|_| "db_unavailable")?;
    Ok(())
}

pub fn query_status(db_path: &Path, command_id: &str) -> Result<Value, &'static str> {
    if parse_uuidv4(command_id).is_err() {
        return Err("invalid_command_id");
    }
    let _ = expire_stale_recovery(db_path, now())?;
    let store = open_store(db_path)?;
    let row: Option<(String, String, i64, i64, u32, String, Option<i64>, i64)> = store
        .connection()
        .query_row(
            "SELECT account_id, receiver_id, issued_at, expires_at, attempts, state, http_status, updated_at
             FROM recovery_commands WHERE command_id = ?1",
            params![command_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            },
        )
        .optional()
        .map_err(|_| "db_unavailable")?;
    match row {
        Some((
            account_id,
            receiver_id,
            issued_at,
            expires_at,
            attempts,
            state,
            http_status,
            updated_at,
        )) => Ok(json!({
            "command_id": command_id,
            "account_id": account_id,
            "receiver_id": receiver_id,
            "issued_at": issued_at,
            "expires_at": expires_at,
            "attempts": attempts,
            "state": state,
            "http_status": http_status,
            "updated_at": updated_at,
            "device_receipt_verified": false,
        })),
        None => Ok(json!({
            "command_id": command_id,
            "state": "unknown",
            "device_receipt_verified": false,
        })),
    }
}

pub fn map_http_status_to_state(status: u16) -> &'static str {
    match status {
        200..=299 => "accepted_by_provider",
        401 | 403 => "provider_rejected",
        404 | 410 => "gone",
        408 | 429 | 500..=599 => "retry",
        _ => "failed",
    }
}

async fn dispatch_claim(db_path: &Path, claim: ClaimedRecovery) -> Result<Value, &'static str> {
    let current_time = now();
    if current_time >= claim.expires_at {
        finish_recovery_claim(db_path, &claim, "expired", None, true, None, current_time)?;
        return Ok(json!({
            "command_id": claim.command_id,
            "state": "expired",
            "expires_at": claim.expires_at,
            "attempts": claim.attempts,
            "device_receipt_verified": false,
        }));
    }

    let target = match lookup_active_v4_receiver(db_path, &claim.account_id, &claim.receiver_id) {
        Ok(t)
            if t.generation == claim.receiver_generation
                && t.subscription_epoch == claim.subscription_epoch =>
        {
            t
        }
        // Preserve queued envelope on transient DB errors during route lookup.
        Err("db_unavailable") => {
            let retry_at = now().saturating_add(retry_backoff_seconds(claim.attempts));
            if claim.attempts < MAX_RECOVERY_ATTEMPTS && retry_at < claim.expires_at {
                let _ = finish_recovery_claim(
                    db_path,
                    &claim,
                    "queued",
                    None,
                    false,
                    Some(retry_at),
                    now(),
                );
            }
            return Err("db_unavailable");
        }
        // Confirmed route/grant change or invalid state is terminal.
        _ => {
            finish_recovery_claim(db_path, &claim, "failed", None, true, None, current_time)?;
            return Err("receiver_changed");
        }
    };

    let body = match encrypt_recovery_payload(claim.envelope_json.as_bytes(), &target.subscription)
    {
        Ok(b) => b,
        Err(code) => {
            finish_recovery_claim(db_path, &claim, "failed", None, true, None, now())?;
            return Err(code);
        }
    };

    let ttl = claim.expires_at.saturating_sub(now());
    if ttl <= 0 {
        finish_recovery_claim(db_path, &claim, "expired", None, true, None, now())?;
        return Ok(json!({
            "command_id": claim.command_id,
            "state": "expired",
            "expires_at": claim.expires_at,
            "attempts": claim.attempts,
            "device_receipt_verified": false,
        }));
    }

    let url = url::Url::parse(&target.subscription.endpoint).map_err(|_| "invalid_endpoint")?;
    let db_for_check = db_path.to_path_buf();
    let claim_for_check = claim.clone();
    match post_allowed::post_recovery_encrypted_if(
        url,
        body,
        ttl.clamp(1, MAX_LIFETIME_SECONDS) as u32,
        move || final_send_guard(&db_for_check, &claim_for_check, now()),
    )
    .await
    {
        Ok(Some(response)) => {
            let status = response.status().as_u16();
            let mapped = map_http_status_to_state(status);
            if mapped == "gone" {
                let _ = mark_receiver_stale_if_current(
                    db_path,
                    &claim.account_id,
                    &claim.receiver_id,
                    &claim.receiver_generation,
                    claim.subscription_epoch,
                );
            }
            if mapped == "retry" {
                let retry_at = now().saturating_add(retry_backoff_seconds(claim.attempts));
                if claim.attempts < MAX_RECOVERY_ATTEMPTS && retry_at < claim.expires_at {
                    finish_recovery_claim(
                        db_path,
                        &claim,
                        "queued",
                        Some(status),
                        false,
                        Some(retry_at),
                        now(),
                    )?;
                    return Ok(json!({
                        "command_id": claim.command_id,
                        "state": "queued",
                        "http_status": status,
                        "attempts": claim.attempts,
                        "next_attempt_at": retry_at,
                        "expires_at": claim.expires_at,
                        "device_receipt_verified": false,
                    }));
                }
                let terminal = if now() >= claim.expires_at {
                    "expired"
                } else {
                    "failed"
                };
                finish_recovery_claim(db_path, &claim, terminal, Some(status), true, None, now())?;
                return Ok(json!({
                    "command_id": claim.command_id,
                    "state": terminal,
                    "http_status": status,
                    "attempts": claim.attempts,
                    "expires_at": claim.expires_at,
                    "device_receipt_verified": false,
                }));
            }
            finish_recovery_claim(db_path, &claim, mapped, Some(status), true, None, now())?;
            Ok(json!({
                "command_id": claim.command_id,
                "account_id": claim.account_id,
                "receiver_id": claim.receiver_id,
                "expires_at": claim.expires_at,
                "attempts": claim.attempts,
                "state": mapped,
                "http_status": status,
                "device_receipt_verified": false,
            }))
        }
        Ok(None) => {
            if now() >= claim.expires_at {
                finish_recovery_claim(db_path, &claim, "expired", None, true, None, now())?;
                return Ok(json!({
                    "command_id": claim.command_id,
                    "state": "expired",
                    "expires_at": claim.expires_at,
                    "attempts": claim.attempts,
                    "device_receipt_verified": false,
                }));
            }
            finish_recovery_claim(db_path, &claim, "failed", None, true, None, now())?;
            Err("receiver_changed")
        }
        Err(err) if err.to_string().contains("expired") || now() >= claim.expires_at => {
            finish_recovery_claim(db_path, &claim, "expired", None, true, None, now())?;
            Ok(json!({
                "command_id": claim.command_id,
                "state": "expired",
                "expires_at": claim.expires_at,
                "attempts": claim.attempts,
                "device_receipt_verified": false,
            }))
        }
        Err(_) => {
            let retry_at = now().saturating_add(retry_backoff_seconds(claim.attempts));
            if claim.attempts < MAX_RECOVERY_ATTEMPTS && retry_at < claim.expires_at {
                finish_recovery_claim(
                    db_path,
                    &claim,
                    "queued",
                    None,
                    false,
                    Some(retry_at),
                    now(),
                )?;
                return Ok(json!({
                    "command_id": claim.command_id,
                    "state": "queued",
                    "attempts": claim.attempts,
                    "next_attempt_at": retry_at,
                    "expires_at": claim.expires_at,
                    "device_receipt_verified": false,
                }));
            }
            let terminal = if now() >= claim.expires_at {
                "expired"
            } else {
                "failed"
            };
            finish_recovery_claim(db_path, &claim, terminal, None, true, None, now())?;
            Err("delivery_failed")
        }
    }
}

pub async fn drain_recovery_once() -> Result<Value, &'static str> {
    let db_path = Path::new(config::get_db());
    let Some(claim) = claim_due_recovery(db_path, now())? else {
        return Ok(json!({ "drained": false }));
    };
    let result = dispatch_claim(db_path, claim).await?;
    Ok(json!({ "drained": true, "result": result }))
}

pub async fn run() {
    loop {
        let sleep_secs = match drain_recovery_once().await {
            Ok(val) if val["drained"] == true => 1,
            Ok(_) => 10,
            Err(_) => {
                log::warn!("recovery_drain_failed");
                10
            }
        };
        tokio::time::sleep(Duration::from_secs(sleep_secs)).await;
    }
}

pub async fn relay_envelope(
    account_id: &str,
    receiver_id: &str,
    payload_bytes: &[u8],
) -> Result<Value, &'static str> {
    let db_path = Path::new(config::get_db());
    let current_time = now();
    let enqueued = enqueue_recovery_envelope(
        db_path,
        account_id,
        receiver_id,
        payload_bytes,
        current_time,
    )?;
    let command_id = enqueued["command_id"]
        .as_str()
        .ok_or("invalid_command_id")?;
    let Some(claim) = claim_recovery_by_id(db_path, command_id, current_time)? else {
        return Ok(enqueued);
    };
    dispatch_claim(db_path, claim).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push_store::Event;
    use colliesocket_recovery::{
        encode_payload, generate_keypair, random_uuidv4, sign_command, Action, Command,
    };

    fn make_test_db(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "colliesocket-rc-{tag}-{}",
            format_uuidv4(&random_uuidv4())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let db = dir.join("test.db");
        let _ = open_store(&db).unwrap();
        (dir, db)
    }

    fn seed_active_v4_route(
        db: &Path,
        account_id: &str,
        receiver_id: &str,
        generation: &str,
        epoch: i64,
    ) {
        let store = open_store(db).unwrap();
        let conn = store.connection();
        conn.execute(
            "INSERT OR IGNORE INTO connections (uuid, forbidden) VALUES (?1, 0)",
            params![account_id],
        )
        .unwrap();
        let sub_json = format!(
            r#"{{"endpoint":"https://push.example.org/test","p256dh":"BG5l_7G5","auth":"AAAAAAAAAAAAAAAAAAAAAA","instance":"inst-1","subscription_epoch":{epoch},"encryption_required":true,"supported_event_versions":[4],"capabilities":["wake","test","status"]}}"#
        );
        conn.execute(
            "INSERT OR REPLACE INTO push_receivers (
                account_id, receiver_id, label, instance, subscription_epoch,
                subscription_json, control_key, state, import_id, import_seq, generation
            ) VALUES (?1, ?2, 'Phone', 'inst-1', ?3, ?4, 'ctrl-key', 'active', 'imp-1', 1, ?5)",
            params![account_id, receiver_id, epoch, sub_json, generation],
        )
        .unwrap();
    }

    fn insert_queued_row(db: &Path, cmd_id: &str, payload: &str, issued_at: i64, expires_at: i64) {
        let store = open_store(db).unwrap();
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        store
            .connection()
            .execute(
                "INSERT INTO recovery_commands (
                    command_id, account_id, receiver_id, receiver_generation,
                    subscription_epoch, envelope_json, issued_at, expires_at,
                    attempts, next_attempt_at, lease_until, lease_token,
                    state, http_status, updated_at
                ) VALUES (?1, ?2, ?3, 'gen-1', 1, ?4, ?5, ?6, 0, ?5, NULL, NULL, 'queued', NULL, ?5)",
                params![cmd_id, acct, recv, payload, issued_at, expires_at],
            )
            .unwrap();
    }

    #[test]
    fn ordinary_v4_event_parser_rejects_remote_control_payload() {
        let (seed, _pk) = generate_keypair();
        let t = 1_766_300_000;
        let cmd = Command::new(
            Action::Lock,
            "collieim-android-trailblazer".to_owned(),
            random_uuidv4(),
            1,
            random_uuidv4(),
            t,
            t + 3600,
        )
        .unwrap();
        let payload = encode_payload(&sign_command(&seed, &cmd).unwrap()).unwrap();
        assert!(serde_json::from_slice::<Event>(&payload).is_err());
    }

    #[test]
    fn active_v4_without_confirmed_recovery_grant_is_rejected() {
        let (dir, db) = make_test_db("unconfirmed");
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        seed_active_v4_route(&db, &acct, &recv, "gen-1", 1);

        // Without confirm_recovery_grant, lookup must fail closed.
        assert_eq!(
            lookup_active_v4_receiver(&db, &acct, &recv).unwrap_err(),
            "recovery_not_confirmed"
        );

        // After confirming the separate recovery opt-in receipt, lookup succeeds.
        let install = format_uuidv4(&random_uuidv4());
        confirm_recovery_grant(
            &db,
            &acct,
            &recv,
            "collieim-android-trailblazer",
            &install,
            1,
            "pk-b64",
            1_766_300_000,
        )
        .unwrap();
        let target = lookup_active_v4_receiver(&db, &acct, &recv).unwrap();
        assert_eq!(target.installation_id, install);
        assert_eq!(target.enrollment_generation, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_db_permissions_are_refused_even_by_status() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, db) = make_test_db("perms");
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
        let cmd_id = format_uuidv4(&random_uuidv4());
        assert_eq!(query_status(&db, &cmd_id).unwrap_err(), "db_unavailable");
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o600)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_transition_404_410_does_not_clobber_concurrent_rotation() {
        let (dir, db) = make_test_db("rotation");
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        seed_active_v4_route(&db, &acct, &recv, "gen-2", 2);

        // Stale transition from older gen-1 / epoch 1 must not clobber gen-2 / epoch 2.
        assert!(!mark_receiver_stale_if_current(&db, &acct, &recv, "gen-1", 1).unwrap());
        let store = open_store(&db).unwrap();
        let state: String = store
            .connection()
            .query_row(
                "SELECT state FROM push_receivers WHERE account_id = ?1 AND receiver_id = ?2",
                params![acct, recv],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(state, "active");

        // Matching gen-2 / epoch 2 does mark stale.
        assert!(mark_receiver_stale_if_current(&db, &acct, &recv, "gen-2", 2).unwrap());
        let state: String = store
            .connection()
            .query_row(
                "SELECT state FROM push_receivers WHERE account_id = ?1 AND receiver_id = ?2",
                params![acct, recv],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(state, "stale");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn receipt_confirm_endpoint_refresh_preserves_grant_and_revoke_invalidates_pending() {
        let (dir, db) = make_test_db("lifecycle");
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        let install = format_uuidv4(&random_uuidv4());
        let (seed, pk) = generate_keypair();
        let pk_b64 = colliesocket_recovery::b64url_encode(&pk);
        let t0 = 1_766_300_000;

        seed_active_v4_route(&db, &acct, &recv, "gen-1", 1);

        // Confirm via the production receipt JSON validator (no direct SQLite grant insert).
        let receipt = json!({
            "protocol": "remote-control/v1",
            "account_id": acct,
            "receiver_id": recv,
            "product": "collieim-android-trailblazer",
            "installation_id": install,
            "enrollment_generation": 1,
            "controller_public_key": pk_b64,
            "capabilities": ["wake", "test", "status", "remote-control/v1"]
        });
        let receipt_bytes = serde_json::to_vec(&receipt).unwrap();
        let confirmed = confirm_recovery_receipt_json(&db, &receipt_bytes, t0).unwrap();
        assert_eq!(confirmed["status"], "confirmed");

        // Enqueue a valid lock command against epoch 1.
        let cmd1_id = format_uuidv4(&random_uuidv4());
        let cmd1 = Command::new(
            Action::Lock,
            "collieim-android-trailblazer".to_owned(),
            parse_uuidv4(&install).unwrap(),
            1,
            parse_uuidv4(&cmd1_id).unwrap(),
            t0,
            t0 + 3600,
        )
        .unwrap();
        let payload1 = encode_payload(&sign_command(&seed, &cmd1).unwrap()).unwrap();
        let enq1 = enqueue_recovery_envelope(&db, &acct, &recv, &payload1, t0).unwrap();
        assert_eq!(enq1["state"], "queued");

        // Legitimate endpoint refresh (epoch 1 -> 2, generation updated) preserves the grant.
        seed_active_v4_route(&db, &acct, &recv, "gen-1-refreshed", 2);
        let refreshed_target = lookup_active_v4_receiver(&db, &acct, &recv).unwrap();
        assert_eq!(refreshed_target.installation_id, install);
        assert_eq!(refreshed_target.enrollment_generation, 1);
        assert_eq!(refreshed_target.subscription_epoch, 2);

        // Revoking the grant removes confirmation and immediately invalidates pending cmd1.
        let revoked = revoke_recovery_grant(&db, &acct, &recv, t0 + 10).unwrap();
        assert_eq!(revoked["grant_revoked"], true);
        assert_eq!(revoked["invalidated_pending_commands"], 1);
        assert_eq!(
            lookup_active_v4_receiver(&db, &acct, &recv).unwrap_err(),
            "recovery_not_confirmed"
        );

        let store = open_store(&db).unwrap();
        let (state, env): (String, Option<String>) = store
            .connection()
            .query_row(
                "SELECT state, envelope_json FROM recovery_commands WHERE command_id = ?1",
                params![cmd1_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(state, "failed");
        assert!(env.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scheduler_retries_from_t0_through_past_five_minutes_then_recovers_with_unchanged_deadline() {
        let (dir, db) = make_test_db("sched");
        let (seed, _pk) = generate_keypair();
        let t0 = 1_766_300_000;
        let expires = t0 + 3600;
        let cmd_id = format_uuidv4(&random_uuidv4());
        let cmd = Command::new(
            Action::Lock,
            "collieim-android-trailblazer".to_owned(),
            random_uuidv4(),
            1,
            parse_uuidv4(&cmd_id).unwrap(),
            t0,
            expires,
        )
        .unwrap();
        let payload =
            String::from_utf8(encode_payload(&sign_command(&seed, &cmd).unwrap()).unwrap())
                .unwrap();
        insert_queued_row(&db, &cmd_id, &payload, t0, expires);

        let mut clock = t0;
        let mut saw_past_five_minutes = false;
        for expected_attempt in 1..=6 {
            let claim = claim_due_recovery(&db, clock)
                .unwrap()
                .expect("expected claimable recovery command");
            assert_eq!(claim.attempts, expected_attempt);
            assert_eq!(claim.expires_at, expires);
            if clock - t0 > 300 {
                saw_past_five_minutes = true;
                finish_recovery_claim(
                    &db,
                    &claim,
                    "accepted_by_provider",
                    Some(200),
                    true,
                    None,
                    clock,
                )
                .unwrap();
                break;
            }
            let next_at = clock + retry_backoff_seconds(claim.attempts);
            finish_recovery_claim(
                &db,
                &claim,
                "queued",
                Some(503),
                false,
                Some(next_at),
                clock,
            )
            .unwrap();
            assert!(claim_due_recovery(&db, next_at - 1).unwrap().is_none());
            clock = next_at;
        }
        assert!(saw_past_five_minutes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn full_day_command_retries_into_last_hour_with_unchanged_deadline() {
        let (dir, db) = make_test_db("full24h");
        let (seed, _pk) = generate_keypair();
        let t0 = 1_766_300_000;
        let expires = t0 + MAX_LIFETIME_SECONDS;
        let cmd_id = format_uuidv4(&random_uuidv4());
        let cmd = Command::new(
            Action::Lock,
            "collieim-android-trailblazer".to_owned(),
            random_uuidv4(),
            1,
            parse_uuidv4(&cmd_id).unwrap(),
            t0,
            expires,
        )
        .unwrap();
        let payload =
            String::from_utf8(encode_payload(&sign_command(&seed, &cmd).unwrap()).unwrap())
                .unwrap();
        insert_queued_row(&db, &cmd_id, &payload, t0, expires);

        let mut clock = t0;
        let last_hour_start = expires - 3600;
        let mut recovered_in_last_hour = false;

        for attempt in 1..=MAX_RECOVERY_ATTEMPTS {
            let claim = claim_due_recovery(&db, clock)
                .unwrap()
                .expect("command must remain claimable throughout 24h window");
            assert_eq!(claim.attempts, attempt);
            assert_eq!(claim.expires_at, expires);
            if clock >= last_hour_start && clock < expires {
                recovered_in_last_hour = true;
                finish_recovery_claim(
                    &db,
                    &claim,
                    "accepted_by_provider",
                    Some(200),
                    true,
                    None,
                    clock,
                )
                .unwrap();
                break;
            }
            let next_at = clock + retry_backoff_seconds(claim.attempts);
            finish_recovery_claim(
                &db,
                &claim,
                "queued",
                Some(503),
                false,
                Some(next_at),
                clock,
            )
            .unwrap();
            clock = next_at;
        }
        assert!(recovered_in_last_hour);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn claim_by_id_never_steals_an_unrelated_pending_command() {
        let (dir, db) = make_test_db("byid");
        let (seed, _pk) = generate_keypair();
        let t0 = 1_766_300_000;
        let expires = t0 + 3600;
        let id_a = format_uuidv4(&random_uuidv4());
        let id_b = format_uuidv4(&random_uuidv4());
        let cmd_a = Command::new(
            Action::Lock,
            "collieim-android-trailblazer".to_owned(),
            random_uuidv4(),
            1,
            parse_uuidv4(&id_a).unwrap(),
            t0,
            expires,
        )
        .unwrap();
        let cmd_b = Command::new(
            Action::Lock,
            "collieim-android-trailblazer".to_owned(),
            random_uuidv4(),
            1,
            parse_uuidv4(&id_b).unwrap(),
            t0,
            expires,
        )
        .unwrap();
        let pay_a =
            String::from_utf8(encode_payload(&sign_command(&seed, &cmd_a).unwrap()).unwrap())
                .unwrap();
        let pay_b =
            String::from_utf8(encode_payload(&sign_command(&seed, &cmd_b).unwrap()).unwrap())
                .unwrap();
        insert_queued_row(&db, &id_a, &pay_a, t0, expires);
        insert_queued_row(&db, &id_b, &pay_b, t0 + 1, expires);

        let claim_b = claim_recovery_by_id(&db, &id_b, t0 + 1)
            .unwrap()
            .expect("must claim requested id_b");
        assert_eq!(claim_b.command_id, id_b);

        let store = open_store(&db).unwrap();
        let (attempts_a, lease_a): (u32, Option<String>) = store
            .connection()
            .query_row(
                "SELECT attempts, lease_token FROM recovery_commands WHERE command_id = ?1",
                params![id_a],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(attempts_a, 0);
        assert!(lease_a.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn expired_lease_after_final_interrupted_attempt_transitions_to_failed() {
        let (dir, db) = make_test_db("finallease");
        let (seed, _pk) = generate_keypair();
        let t0 = 1_766_300_000;
        let expires = t0 + 3600;
        let cmd_id = format_uuidv4(&random_uuidv4());
        let cmd = Command::new(
            Action::Lock,
            "collieim-android-trailblazer".to_owned(),
            random_uuidv4(),
            1,
            parse_uuidv4(&cmd_id).unwrap(),
            t0,
            expires,
        )
        .unwrap();
        let payload =
            String::from_utf8(encode_payload(&sign_command(&seed, &cmd).unwrap()).unwrap())
                .unwrap();
        insert_queued_row(&db, &cmd_id, &payload, t0, expires);

        let store = open_store(&db).unwrap();
        store
            .connection()
            .execute(
                "UPDATE recovery_commands
                 SET attempts = ?1, lease_token = 'crashed-lease', lease_until = ?2
                 WHERE command_id = ?3",
                params![MAX_RECOVERY_ATTEMPTS, t0 + RECOVERY_LEASE_SECONDS, cmd_id],
            )
            .unwrap();
        drop(store);

        let resolved = expire_stale_recovery(&db, t0 + RECOVERY_LEASE_SECONDS).unwrap();
        assert_eq!(resolved, 1);

        let store = open_store(&db).unwrap();
        let (state, env, lease): (String, Option<String>, Option<String>) = store
            .connection()
            .query_row(
                "SELECT state, envelope_json, lease_token FROM recovery_commands WHERE command_id = ?1",
                params![cmd_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(state, "failed");
        assert!(env.is_none());
        assert!(lease.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
