//! Relay-only durable queue, background worker, dispatch, and status tracking
//! for `remote-control/v1`.
//!
//! This module never holds, accepts, or reads an owner signing private key
//! inside the relay path. It validates only envelope structure and expiry,
//! selects a single confirmed active `encrypted_v4` receiver (never legacy,
//! unconfirmed, revoked, or Molly-primary routes), persists bounded pending
//! delivery state so interrupted POSTs and transient outages retry the exact
//! same signed intent within its original deadline (never extended), encrypts
//! inside the same padded RFC 8291 transport, and records delivery state
//! without ever treating a push provider 2xx as device receipt or execution.

use crate::config;
use crate::push::{encrypt_recovery_payload, now};
use crate::push_store::{PushStore, Subscription};
use crate::utils::post_allowed;
use colliesocket_recovery::{
    format_uuidv4, parse_envelope_for_relay, parse_uuidv4, random_uuidv4, MAX_LIFETIME_SECONDS,
};
use rusqlite::{params, Connection, OptionalExtension};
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

/// Exponential backoff schedule (in seconds):
/// 15, 30, 60, 120, 240, 480, 900, 1800, 3600, ...
/// Cumulative delay after 4 failures is 15 + 30 + 60 + 120 = 225s, and after
/// 5 failures is 465s (> 5 minutes ordinary wake TTL).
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

fn ensure_table(conn: &Connection) -> Result<(), &'static str> {
    conn.execute_batch(RECOVERY_TABLE_SCHEMA)
        .map_err(|_| "db_unavailable")
}

/// Looks up exactly one confirmed active `encrypted_v4` receiver for
/// `(account_id, receiver_id)`. Rejects legacy, unconfirmed, stale, revoked,
/// forbidden-connection, and Molly-primary routes. Never fans out.
pub fn lookup_active_v4_receiver(
    db_path: &Path,
    account_id: &str,
    receiver_id: &str,
) -> Result<ActiveV4Receiver, &'static str> {
    if !config::is_uuid_valid(account_id) || parse_uuidv4(receiver_id).is_err() {
        return Err("invalid_target");
    }
    let _ = PushStore::open(db_path).map_err(|e| e.code())?;
    let conn = Connection::open(db_path).map_err(|_| "db_unavailable")?;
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
    let subscription: Subscription =
        serde_json::from_str(&sub_json).map_err(|_| "invalid_subscription")?;
    Ok(ActiveV4Receiver {
        account_id: account_id.to_owned(),
        receiver_id: receiver_id.to_owned(),
        generation,
        subscription_epoch,
        subscription,
    })
}

fn receiver_still_current(
    db_path: &Path,
    account_id: &str,
    receiver_id: &str,
    generation: &str,
    subscription_epoch: i64,
) -> Result<bool, &'static str> {
    let conn = Connection::open(db_path).map_err(|_| "db_unavailable")?;
    let current: Option<(String, i64)> = conn
        .query_row(
            "SELECT r.generation, r.subscription_epoch
             FROM push_receivers r
             JOIN connections c ON c.uuid = r.account_id
             WHERE r.account_id = ?1
               AND r.receiver_id = ?2
               AND r.state = 'active'
               AND c.forbidden = 0",
            params![account_id, receiver_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| "db_unavailable")?;
    Ok(current.is_some_and(|(gen, epoch)| gen == generation && epoch == subscription_epoch))
}

/// Expires stale queued recovery commands and resolves any final interrupted
/// attempt whose lease has expired so queued rows can never be stranded.
pub fn expire_stale_recovery(db_path: &Path, current_time: i64) -> Result<usize, &'static str> {
    let conn = Connection::open(db_path).map_err(|_| "db_unavailable")?;
    ensure_table(&conn)?;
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
    let envelope_json = std::str::from_utf8(payload_bytes).map_err(|_| "invalid_utf8")?;

    let conn = Connection::open(db_path).map_err(|_| "db_unavailable")?;
    ensure_table(&conn)?;
    let inserted = conn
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
    let mut conn = Connection::open(db_path).map_err(|_| "db_unavailable")?;
    ensure_table(&conn)?;
    let tx = conn.transaction().map_err(|_| "db_unavailable")?;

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
    let conn = Connection::open(db_path).map_err(|_| "db_unavailable")?;
    ensure_table(&conn)?;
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
    let conn = Connection::open(db_path).map_err(|_| "db_unavailable")?;
    ensure_table(&conn)?;
    let row: Option<(String, String, i64, i64, u32, String, Option<i64>, i64)> = conn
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
    let acct = claim.account_id.clone();
    let recv = claim.receiver_id.clone();
    let gen = claim.receiver_generation.clone();
    let epoch = claim.subscription_epoch;
    match post_allowed::post_recovery_encrypted_if(
        url,
        body,
        ttl.clamp(1, MAX_LIFETIME_SECONDS) as u32,
        move || receiver_still_current(&db_for_check, &acct, &recv, &gen, epoch),
    )
    .await
    {
        Ok(Some(response)) => {
            let status = response.status().as_u16();
            let mapped = map_http_status_to_state(status);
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
            finish_recovery_claim(db_path, &claim, "failed", None, true, None, now())?;
            Err("receiver_changed")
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

/// Drains one due queued recovery command with lease, routing recheck, expiry
/// enforcement, and bounded retries.
pub async fn drain_recovery_once() -> Result<Value, &'static str> {
    let db_path = Path::new(config::get_db());
    let Some(claim) = claim_due_recovery(db_path, now())? else {
        return Ok(json!({ "drained": false }));
    };
    let result = dispatch_claim(db_path, claim).await?;
    Ok(json!({ "drained": true, "result": result }))
}

/// Normal background worker run by `server::run()` so queued recovery commands
/// and interrupted POSTs retry automatically across restarts without manual CLI.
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

/// Relay-only entrypoint: durably enqueues the pre-authorized signed envelope
/// and immediately claims **that exact command_id** for first dispatch (never
/// an unrelated queued row). Interrupted or transient failures remain durably
/// queued for the background worker (`recovery::run`) within the original
/// signed deadline.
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
        let db = dir.join("test.db");
        let conn = Connection::open(&db).unwrap();
        ensure_table(&conn).unwrap();
        drop(conn);
        (dir, db)
    }

    fn insert_queued_row(db: &Path, cmd_id: &str, payload: &str, issued_at: i64, expires_at: i64) {
        let conn = Connection::open(db).unwrap();
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        conn.execute(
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
    fn http_status_mapping_distinguishes_provider_acceptance_from_failure() {
        assert_eq!(map_http_status_to_state(200), "accepted_by_provider");
        assert_eq!(map_http_status_to_state(201), "accepted_by_provider");
        assert_eq!(map_http_status_to_state(401), "provider_rejected");
        assert_eq!(map_http_status_to_state(403), "provider_rejected");
        assert_eq!(map_http_status_to_state(404), "gone");
        assert_eq!(map_http_status_to_state(410), "gone");
        assert_eq!(map_http_status_to_state(429), "retry");
        assert_eq!(map_http_status_to_state(503), "retry");
        assert_eq!(map_http_status_to_state(400), "failed");
    }

    #[test]
    fn unknown_command_status_is_reported_explicitly() {
        let (dir, db) = make_test_db("unknown");
        let cmd_id = format_uuidv4(&random_uuidv4());
        let status = query_status(&db, &cmd_id).unwrap();
        assert_eq!(status["state"], "unknown");
        assert_eq!(status["device_receipt_verified"], false);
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

        // Drive normal scheduler starting at t0 with consecutive transient 503s.
        let mut clock = t0;
        let mut saw_past_five_minutes = false;
        for expected_attempt in 1..=6 {
            let claim = claim_due_recovery(&db, clock)
                .unwrap()
                .expect("expected claimable recovery command");
            assert_eq!(claim.command_id, cmd_id);
            assert_eq!(claim.attempts, expected_attempt);
            assert_eq!(claim.expires_at, expires, "deadline must never change");
            if clock - t0 > 300 {
                saw_past_five_minutes = true;
                // On the first attempt past 5 minutes, provider recovers with 200.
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
            let backoff = retry_backoff_seconds(claim.attempts);
            let next_at = clock + backoff;
            assert!(next_at < expires);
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
            // Must not be claimable before next_attempt_at.
            assert!(claim_due_recovery(&db, next_at - 1).unwrap().is_none());
            clock = next_at;
        }
        assert!(
            saw_past_five_minutes,
            "retry schedule must survive beyond 5 minutes (clock delta = {})",
            clock - t0
        );

        let conn = Connection::open(&db).unwrap();
        let (state, env, exp): (String, Option<String>, i64) = conn
            .query_row(
                "SELECT state, envelope_json, expires_at FROM recovery_commands WHERE command_id = ?1",
                params![cmd_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(state, "accepted_by_provider");
        assert!(env.is_none());
        assert_eq!(exp, expires);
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

        // id_a must remain untouched with attempts = 0 and no lease.
        let conn = Connection::open(&db).unwrap();
        let (attempts_a, lease_a): (u32, Option<String>) = conn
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

        let conn = Connection::open(&db).unwrap();
        conn.execute(
            "UPDATE recovery_commands
             SET attempts = ?1, lease_token = 'crashed-lease', lease_until = ?2
             WHERE command_id = ?3",
            params![MAX_RECOVERY_ATTEMPTS, t0 + RECOVERY_LEASE_SECONDS, cmd_id],
        )
        .unwrap();
        drop(conn);

        // After lease expires, expire_stale_recovery marks it failed and clears envelope.
        let resolved = expire_stale_recovery(&db, t0 + RECOVERY_LEASE_SECONDS).unwrap();
        assert_eq!(resolved, 1);

        let conn = Connection::open(&db).unwrap();
        let (state, env, lease): (String, Option<String>, Option<String>) = conn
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
            assert_eq!(claim.expires_at, expires, "deadline must never be extended");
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
            assert!(next_at < expires, "next retry must stay inside 24h window");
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
        assert!(
            recovered_in_last_hour,
            "retry budget must reach the final hour of a 24h command (stopped at +{}s)",
            clock - t0
        );

        let conn = Connection::open(&db).unwrap();
        let (state, env, exp): (String, Option<String>, i64) = conn
            .query_row(
                "SELECT state, envelope_json, expires_at FROM recovery_commands WHERE command_id = ?1",
                params![cmd_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(state, "accepted_by_provider");
        assert!(env.is_none());
        assert_eq!(exp, expires);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
