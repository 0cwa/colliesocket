//! Relay-only dispatch and status tracking for `remote-control/v1`.
//!
//! This module never holds, accepts, or reads an owner signing private key
//! inside the relay path. It validates only envelope structure and expiry,
//! selects a single confirmed active `encrypted_v4` receiver (never legacy,
//! unconfirmed, revoked, or Molly-primary routes), encrypts inside the same
//! padded RFC 8291 transport, and records delivery state without ever treating
//! a push provider 2xx as device receipt or execution.

use crate::config;
use crate::push::{encrypt_recovery_payload, now};
use crate::push_store::{PushStore, Subscription};
use crate::utils::post_allowed;
use colliesocket_recovery::{format_uuidv4, parse_envelope_for_relay, parse_uuidv4};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::path::Path;

pub const RECOVERY_TABLE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS recovery_commands(
    command_id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL,
    receiver_id TEXT NOT NULL,
    receiver_generation TEXT NOT NULL,
    subscription_epoch INTEGER NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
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
    expected: &ActiveV4Receiver,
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
            params![expected.account_id, expected.receiver_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| "db_unavailable")?;
    Ok(current.is_some_and(|(gen, epoch)| {
        gen == expected.generation && epoch == expected.subscription_epoch
    }))
}

fn record_status(
    db_path: &Path,
    command_id: &str,
    target: &ActiveV4Receiver,
    issued_at: i64,
    expires_at: i64,
    state: &str,
    http_status: Option<u16>,
    updated_at: i64,
) -> Result<(), &'static str> {
    let conn = Connection::open(db_path).map_err(|_| "db_unavailable")?;
    ensure_table(&conn)?;
    conn.execute(
        "INSERT INTO recovery_commands (
            command_id, account_id, receiver_id, receiver_generation,
            subscription_epoch, issued_at, expires_at, state, http_status, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
        ON CONFLICT(command_id) DO UPDATE SET
            state = excluded.state,
            http_status = excluded.http_status,
            updated_at = excluded.updated_at",
        params![
            command_id,
            target.account_id,
            target.receiver_id,
            target.generation,
            target.subscription_epoch,
            issued_at,
            expires_at,
            state,
            http_status.map(i64::from),
            updated_at
        ],
    )
    .map_err(|_| "db_unavailable")?;
    Ok(())
}

pub fn query_status(db_path: &Path, command_id: &str) -> Result<Value, &'static str> {
    if parse_uuidv4(command_id).is_err() {
        return Err("invalid_command_id");
    }
    let conn = Connection::open(db_path).map_err(|_| "db_unavailable")?;
    ensure_table(&conn)?;
    let row: Option<(String, String, i64, i64, String, Option<i64>, i64)> = conn
        .query_row(
            "SELECT account_id, receiver_id, issued_at, expires_at, state, http_status, updated_at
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
                ))
            },
        )
        .optional()
        .map_err(|_| "db_unavailable")?;
    match row {
        Some((account_id, receiver_id, issued_at, expires_at, state, http_status, updated_at)) => {
            Ok(json!({
                "command_id": command_id,
                "account_id": account_id,
                "receiver_id": receiver_id,
                "issued_at": issued_at,
                "expires_at": expires_at,
                "state": state,
                "http_status": http_status,
                "updated_at": updated_at,
                "device_receipt_verified": false,
            }))
        }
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
        _ => "failed",
    }
}

/// Relay-only dispatch of an already-authorized `remote-control/v1` envelope.
pub async fn relay_envelope(
    account_id: &str,
    receiver_id: &str,
    payload_bytes: &[u8],
) -> Result<Value, &'static str> {
    let db_path = Path::new(config::get_db());
    let current_time = now();
    let cmd = parse_envelope_for_relay(payload_bytes, current_time).map_err(|e| e.code())?;
    let command_id = format_uuidv4(&cmd.command_id);
    let target = lookup_active_v4_receiver(db_path, account_id, receiver_id)?;

    record_status(
        db_path,
        &command_id,
        &target,
        cmd.issued_at,
        cmd.expires_at,
        "queued",
        None,
        current_time,
    )?;

    let body = match encrypt_recovery_payload(payload_bytes, &target.subscription) {
        Ok(b) => b,
        Err(code) => {
            record_status(
                db_path,
                &command_id,
                &target,
                cmd.issued_at,
                cmd.expires_at,
                "failed",
                None,
                now(),
            )?;
            return Err(code);
        }
    };

    let ttl = cmd.expires_at.saturating_sub(now());
    if ttl <= 0 {
        record_status(
            db_path,
            &command_id,
            &target,
            cmd.issued_at,
            cmd.expires_at,
            "expired",
            None,
            now(),
        )?;
        return Ok(json!({
            "command_id": command_id,
            "state": "expired",
            "expires_at": cmd.expires_at,
            "device_receipt_verified": false,
        }));
    }

    let url = url::Url::parse(&target.subscription.endpoint).map_err(|_| "invalid_endpoint")?;
    let db_for_check = db_path.to_path_buf();
    let target_for_check = target.clone();
    match post_allowed::post_recovery_encrypted_if(
        url,
        body,
        ttl.clamp(1, colliesocket_recovery::MAX_LIFETIME_SECONDS) as u32,
        move || receiver_still_current(&db_for_check, &target_for_check),
    )
    .await
    {
        Ok(Some(response)) => {
            let status = response.status().as_u16();
            let state = map_http_status_to_state(status);
            record_status(
                db_path,
                &command_id,
                &target,
                cmd.issued_at,
                cmd.expires_at,
                state,
                Some(status),
                now(),
            )?;
            Ok(json!({
                "command_id": command_id,
                "account_id": account_id,
                "receiver_id": receiver_id,
                "action": cmd.action.as_str(),
                "expires_at": cmd.expires_at,
                "state": state,
                "http_status": status,
                "device_receipt_verified": false,
            }))
        }
        Ok(None) => {
            record_status(
                db_path,
                &command_id,
                &target,
                cmd.issued_at,
                cmd.expires_at,
                "failed",
                None,
                now(),
            )?;
            Err("receiver_changed")
        }
        Err(_) => {
            record_status(
                db_path,
                &command_id,
                &target,
                cmd.issued_at,
                cmd.expires_at,
                "failed",
                None,
                now(),
            )?;
            Err("delivery_failed")
        }
    }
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
        let now = 1_766_300_000;
        let cmd = Command::new(
            Action::Lock,
            "collieim-android-trailblazer".to_owned(),
            random_uuidv4(),
            1,
            random_uuidv4(),
            now,
            now + 3600,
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
        assert_eq!(map_http_status_to_state(500), "failed");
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
}
