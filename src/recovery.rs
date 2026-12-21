//! Relay-only durable queue, dispatch, and status tracking for `remote-control/v1`.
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

pub const MAX_RECOVERY_ATTEMPTS: u32 = 4;
pub const RECOVERY_LEASE_SECONDS: i64 = 30;
pub const MAX_RECOVERY_BACKOFF_SECONDS: i64 = 120;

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
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 4),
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

/// Expires any queued recovery commands whose signed `expires_at` has elapsed,
/// clearing their stored envelope so stale commands are never retained.
pub fn expire_stale_recovery(db_path: &Path, current_time: i64) -> Result<usize, &'static str> {
    let conn = Connection::open(db_path).map_err(|_| "db_unavailable")?;
    ensure_table(&conn)?;
    conn.execute(
        "UPDATE recovery_commands
         SET state = 'expired',
             envelope_json = NULL,
             lease_until = NULL,
             lease_token = NULL,
             updated_at = ?1
         WHERE state = 'queued' AND expires_at <= ?1",
        params![current_time],
    )
    .map_err(|_| "db_unavailable")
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

/// Claims one due queued recovery command with a bounded lease so interrupted
/// dispatches can be recovered without losing the signed intent or exceeding
/// `MAX_RECOVERY_ATTEMPTS`.
pub fn claim_due_recovery(
    db_path: &Path,
    current_time: i64,
) -> Result<Option<ClaimedRecovery>, &'static str> {
    let _ = expire_stale_recovery(db_path, current_time)?;
    let mut conn = Connection::open(db_path).map_err(|_| "db_unavailable")?;
    ensure_table(&conn)?;
    let tx = conn.transaction().map_err(|_| "db_unavailable")?;

    let row: Option<(String, String, String, String, i64, String, i64, u32)> = tx
        .query_row(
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
        .map_err(|_| "db_unavailable")?;

    let Some((
        command_id,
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
                command_id
            ],
        )
        .map_err(|_| "db_unavailable")?;
    tx.commit().map_err(|_| "db_unavailable")?;

    if updated == 0 {
        return Ok(None);
    }

    Ok(Some(ClaimedRecovery {
        command_id,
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

fn retry_backoff_seconds(attempts: u32) -> i64 {
    let exp = 1i64.checked_shl(attempts.min(6)).unwrap_or(64);
    (10 * exp).min(MAX_RECOVERY_BACKOFF_SECONDS)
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

/// Relay-only entrypoint: durably enqueues the pre-authorized signed envelope
/// and immediately attempts its first dispatch. Interrupted or transient
/// failures remain durably queued for `recovery drain --once` within the
/// original signed deadline.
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
    let Some(claim) = claim_due_recovery(db_path, current_time)? else {
        return Ok(enqueued);
    };
    if claim.command_id != command_id {
        return Ok(enqueued);
    }
    dispatch_claim(db_path, claim).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push_store::Event;
    use colliesocket_recovery::{
        encode_payload, generate_keypair, random_uuidv4, sign_command, Action, Command,
    };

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
        let frame = sign_command(&seed, &cmd).unwrap();
        let payload = encode_payload(&frame).unwrap();

        let err = serde_json::from_slice::<Event>(&payload);
        assert!(
            err.is_err(),
            "ordinary encrypted-push/v4 Event parser must reject remote-control/v1 payload"
        );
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
        let dir = std::env::temp_dir().join(format!(
            "colliesocket-rc-test-{}",
            format_uuidv4(&random_uuidv4())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("test.db");
        let cmd_id = format_uuidv4(&random_uuidv4());
        let status = query_status(&db, &cmd_id).unwrap();
        assert_eq!(status["state"], "unknown");
        assert_eq!(status["device_receipt_verified"], false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn durable_queue_retries_offline_beyond_five_minutes_and_expires_at_deadline() {
        let dir = std::env::temp_dir().join(format!(
            "colliesocket-rc-offline-{}",
            format_uuidv4(&random_uuidv4())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("test.db");
        let conn = Connection::open(&db).unwrap();
        ensure_table(&conn).unwrap();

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
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());

        // Insert durable queued row at t0 (simulating interrupted POST or offline relay).
        conn.execute(
            "INSERT INTO recovery_commands (
                command_id, account_id, receiver_id, receiver_generation,
                subscription_epoch, envelope_json, issued_at, expires_at,
                attempts, next_attempt_at, lease_until, lease_token,
                state, http_status, updated_at
            ) VALUES (?1, ?2, ?3, 'gen-1', 1, ?4, ?5, ?6, 0, ?5, NULL, NULL, 'queued', NULL, ?5)",
            params![cmd_id, acct, recv, payload, t0, expires],
        )
        .unwrap();
        drop(conn);

        // 7 minutes later (> 300s ordinary wake TTL!), the exact same signed intent is still claimable.
        let claim = claim_due_recovery(&db, t0 + 420)
            .unwrap()
            .expect("must remain claimable beyond 5 minutes");
        assert_eq!(claim.command_id, cmd_id);
        assert_eq!(claim.expires_at, expires, "deadline must never be extended");
        assert_eq!(claim.attempts, 1);

        // Simulate transient failure -> requeued with bounded backoff, envelope retained.
        finish_recovery_claim(
            &db,
            &claim,
            "queued",
            Some(503),
            false,
            Some(t0 + 440),
            t0 + 420,
        )
        .unwrap();

        // At deadline (expires), stale entry expires and clears envelope_json.
        let expired_count = expire_stale_recovery(&db, expires).unwrap();
        assert_eq!(expired_count, 1);
        assert!(claim_due_recovery(&db, expires).unwrap().is_none());

        let conn = Connection::open(&db).unwrap();
        let (state, env): (String, Option<String>) = conn
            .query_row(
                "SELECT state, envelope_json FROM recovery_commands WHERE command_id = ?1",
                params![cmd_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(state, "expired");
        assert!(
            env.is_none(),
            "terminal expired command must clear stored envelope"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
