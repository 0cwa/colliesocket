//! Relay-only durable queue, background worker, dispatch, and status tracking
//! for `remote-control/v1`.
//!
//! All SQLite access goes through `PushStore::open` so protected file
//! permissions, `busy_timeout`, `foreign_keys`, `secure_delete`, and
//! `synchronous=FULL` apply uniformly — including `recovery status`.
//!
//! Supports both `bounded_ttl` (lock or erase, <= 24h) and `until_reconnect`
//! (erase-only, durable across provider acceptance or fetch interruption until
//! executed, cancelled, revoked, or retired).
//!
//! Only prior explicit erase enrollment with informed post-unlink consent can
//! survive account unlink as `erase_only`; lock-only grants are never upgraded.

use crate::config;
use crate::push::{encrypt_recovery_payload, now};
use crate::push_store::{PushStore, Subscription};
use crate::utils::post_allowed;
use colliesocket_recovery::{
    b64url_decode_canonical, encode_ack_transcript, encode_check_transcript,
    encode_receipt_transcript, format_uuidv4, parse_uuidv4, random_uuidv4, strip_validated_padding,
    verify_bytes, verify_payload, Action, DeliveryMode, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

pub const MAX_RECOVERY_ATTEMPTS: u32 = 32;
pub const RECOVERY_LEASE_SECONDS: i64 = 30;
pub const MAX_RECOVERY_BACKOFF_SECONDS: i64 = 3600;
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
CREATE TABLE IF NOT EXISTS recovery_listener(
    id INTEGER PRIMARY KEY CHECK(id=1),
    instance TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS recovery_grants(
    account_id TEXT NOT NULL,
    receiver_id TEXT NOT NULL,
    receiver_generation TEXT NOT NULL,
    subscription_epoch INTEGER NOT NULL,
    grant_revision INTEGER NOT NULL DEFAULT 1 CHECK(grant_revision >= 1),
    product TEXT NOT NULL,
    installation_id TEXT NOT NULL,
    enrollment_generation INTEGER NOT NULL CHECK(enrollment_generation >= 1),
    controller_public_key TEXT NOT NULL,
    device_public_key TEXT NOT NULL DEFAULT '',
    erase_allowed INTEGER NOT NULL DEFAULT 0 CHECK(erase_allowed IN (0, 1)),
    erase_after_unlink_consented INTEGER NOT NULL DEFAULT 0 CHECK(erase_after_unlink_consented IN (0, 1)),
    link_state TEXT NOT NULL DEFAULT 'linked' CHECK(link_state IN ('linked', 'unlinked')),
    scope TEXT NOT NULL DEFAULT 'lock_and_erase' CHECK(scope IN ('lock_and_erase', 'erase_only')),
    reachability TEXT NOT NULL DEFAULT 'unreachable' CHECK(reachability IN ('armed', 'unreachable', 'unsupported')),
    revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0, 1)),
    confirmed_at INTEGER NOT NULL,
    PRIMARY KEY(account_id, receiver_id)
);
CREATE TABLE IF NOT EXISTS recovery_phone_checks(
    account_id TEXT NOT NULL,
    receiver_id TEXT NOT NULL,
    grant_revision INTEGER NOT NULL,
    PRIMARY KEY(account_id, receiver_id),
    FOREIGN KEY(account_id,receiver_id) REFERENCES recovery_grants(account_id,receiver_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS recovery_commands(
    command_id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL,
    receiver_id TEXT NOT NULL,
    receiver_generation TEXT NOT NULL,
    subscription_epoch INTEGER NOT NULL,
    grant_revision INTEGER NOT NULL DEFAULT 1,
    action TEXT NOT NULL DEFAULT 'lock' CHECK(action IN ('lock', 'erase')),
    delivery_mode INTEGER NOT NULL DEFAULT 0 CHECK(delivery_mode IN (0, 1)),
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
        'acked',
        'expired',
        'provider_rejected',
        'gone',
        'cancelled',
        'failed'
    )),
    http_status INTEGER,
    ack_outcome TEXT,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS recovery_retired_ids(
    command_id TEXT PRIMARY KEY NOT NULL
) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS retire_reconnect_command
BEFORE DELETE ON recovery_commands WHEN OLD.delivery_mode = 1
BEGIN
    INSERT OR IGNORE INTO recovery_retired_ids(command_id) VALUES (OLD.command_id);
END;";

#[derive(Debug, Clone)]
pub struct RecoveryTarget {
    pub account_id: String,
    pub receiver_id: String,
    pub generation: String,
    pub subscription_epoch: i64,
    pub grant_revision: u64,
    pub subscription: Option<Subscription>,
    pub installation_id: String,
    pub enrollment_generation: u64,
    pub product: String,
    pub controller_public_key: [u8; PUBLIC_KEY_BYTES],
    pub erase_allowed: bool,
    pub erase_after_unlink_consented: bool,
    #[allow(dead_code)]
    pub link_state: String,
    pub scope: String,
    #[allow(dead_code)]
    pub reachability: String,
}

#[derive(Debug, Clone)]
pub struct ClaimedRecovery {
    pub command_id: String,
    pub account_id: String,
    pub receiver_id: String,
    pub receiver_generation: String,
    pub subscription_epoch: i64,
    pub grant_revision: u64,
    pub action: String,
    pub delivery_mode: DeliveryMode,
    pub envelope_json: String,
    pub expires_at: i64,
    pub attempts: u32,
    pub lease_token: String,
}

fn has_column(conn: &rusqlite::Connection, table: &str, col: &str) -> Result<bool, &'static str> {
    let sql = format!("PRAGMA table_info({table})");
    let mut stmt = conn.prepare(&sql).map_err(|_| "db_unavailable")?;
    let names = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|_| "db_unavailable")?;
    for name in names {
        if name.map_err(|_| "db_unavailable")? == col {
            return Ok(true);
        }
    }
    Ok(false)
}

fn verify_recovery_schema(conn: &rusqlite::Connection) -> Result<(), &'static str> {
    if !has_column(conn, "recovery_grants", "device_public_key")?
        || !has_column(conn, "recovery_grants", "revoked")?
        || !has_column(conn, "recovery_commands", "grant_revision")?
        || !has_column(conn, "recovery_commands", "delivery_mode")?
        || !has_column(conn, "recovery_commands", "ack_outcome")?
    {
        return Err("incompatible_recovery_schema");
    }
    Ok(())
}

fn open_store(db_path: &Path) -> Result<PushStore, &'static str> {
    let store = PushStore::open(db_path).map_err(|_| "db_unavailable")?;
    store
        .connection()
        .execute_batch(RECOVERY_TABLE_SCHEMA)
        .map_err(|_| "db_unavailable")?;
    verify_recovery_schema(store.connection())?;
    Ok(store)
}

fn parse_pk(pk_b64: &str) -> Result<[u8; PUBLIC_KEY_BYTES], &'static str> {
    let bytes = b64url_decode_canonical(pk_b64).map_err(|_| "invalid_public_key")?;
    bytes.try_into().map_err(|_| "invalid_public_key")
}

fn parse_sig(sig_b64: &str) -> Result<[u8; SIGNATURE_BYTES], &'static str> {
    let bytes = b64url_decode_canonical(sig_b64).map_err(|_| "invalid_signature")?;
    bytes.try_into().map_err(|_| "invalid_signature")
}

/// Records or rotates a separate verified `remote-control/v1` recovery opt-in
/// receipt bound to an active `encrypted_v4` route.
///
/// Prevents rollback (enrollment_generation cannot decrease) and silent key
/// replacement: if `controller_public_key` changes, `grant_revision` bumps and
/// all previously queued recovery commands for that route are atomically
/// invalidated inside the same SQLite transaction.
#[allow(clippy::too_many_arguments)]
pub fn confirm_recovery_grant(
    db_path: &Path,
    account_id: &str,
    receiver_id: &str,
    product: &str,
    installation_id: &str,
    enrollment_generation: u64,
    controller_public_key: &str,
    device_public_key: &str,
    erase_allowed: bool,
    erase_after_unlink_consented: bool,
    reachability: &str,
    confirmed_at: i64,
) -> Result<u64, &'static str> {
    if parse_uuidv4(account_id).is_err()
        || parse_uuidv4(receiver_id).is_err()
        || parse_uuidv4(installation_id).is_err()
        || enrollment_generation < 1
    {
        return Err("invalid_grant");
    }
    if !matches!(reachability, "armed" | "unreachable" | "unsupported") {
        return Err("invalid_reachability");
    }
    let _ = parse_pk(controller_public_key)?;
    let _ = parse_pk(device_public_key)?;
    if erase_after_unlink_consented && !erase_allowed {
        return Err("unlink_consent_requires_erase");
    }

    let mut store = open_store(db_path)?;
    let tx = store
        .connection_mut()
        .transaction()
        .map_err(|_| "db_unavailable")?;

    let route: Option<(String, i64)> = tx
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

    #[allow(clippy::type_complexity)]
    let existing: Option<(
        u64,
        String,
        String,
        String,
        String,
        i64,
        i64,
        u64,
        i64,
        String,
        String,
        i64,
        String,
    )> = tx
        .query_row(
            "SELECT enrollment_generation, controller_public_key, device_public_key,
                    installation_id, product, erase_allowed, erase_after_unlink_consented,
                    grant_revision, revoked, link_state, receiver_generation, subscription_epoch,
                    reachability
             FROM recovery_grants
             WHERE account_id = ?1 AND receiver_id = ?2",
            params![account_id, receiver_id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)? as u64,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get::<_, i64>(7)? as u64,
                    row.get(8)?,
                    row.get(9)?,
                    row.get(10)?,
                    row.get(11)?,
                    row.get(12)?,
                ))
            },
        )
        .optional()
        .map_err(|_| "db_unavailable")?;

    let (next_revision, invalidate_queue) = match existing {
        Some((
            prev_gen,
            prev_pk,
            prev_dev_pk,
            prev_install,
            prev_product,
            prev_erase,
            prev_post_unlink,
            prev_rev,
            prev_revoked,
            prev_link_state,
            prev_receiver_gen,
            prev_epoch,
            prev_reachability,
        )) => {
            if prev_revoked == 1 && enrollment_generation <= prev_gen {
                return Err("grant_revoked_replay_rejected");
            }
            if prev_link_state == "unlinked" && enrollment_generation <= prev_gen {
                return Err("cannot_relink_unlinked_grant");
            }
            if enrollment_generation < prev_gen {
                return Err("generation_rollback");
            }
            if enrollment_generation == prev_gen
                && (prev_receiver_gen != generation || prev_epoch != subscription_epoch)
            {
                return Err("stale_receipt_cannot_rebind_replacement");
            }
            let identity_or_consent_changed = prev_pk != controller_public_key
                || prev_dev_pk != device_public_key
                || prev_install != installation_id
                || prev_product != product
                || prev_erase != i64::from(erase_allowed)
                || prev_post_unlink != i64::from(erase_after_unlink_consented)
                || prev_reachability != reachability
                || prev_revoked == 1;
            if identity_or_consent_changed || enrollment_generation > prev_gen {
                if enrollment_generation <= prev_gen {
                    return Err("grant_change_requires_new_generation");
                }
                (prev_rev.saturating_add(1), true)
            } else {
                (prev_rev, false)
            }
        }
        None => (1, false),
    };

    let scope = "lock_and_erase";

    tx.execute(
        "INSERT INTO recovery_grants (
            account_id, receiver_id, receiver_generation, subscription_epoch,
            grant_revision, product, installation_id, enrollment_generation,
            controller_public_key, device_public_key, erase_allowed,
            erase_after_unlink_consented, link_state, scope, reachability, confirmed_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'linked', ?13, ?14, ?15)
        ON CONFLICT(account_id, receiver_id) DO UPDATE SET
            receiver_generation = excluded.receiver_generation,
            subscription_epoch = excluded.subscription_epoch,
            grant_revision = excluded.grant_revision,
            product = excluded.product,
            installation_id = excluded.installation_id,
            enrollment_generation = excluded.enrollment_generation,
            controller_public_key = excluded.controller_public_key,
            device_public_key = excluded.device_public_key,
            erase_allowed = excluded.erase_allowed,
            erase_after_unlink_consented = excluded.erase_after_unlink_consented,
            link_state = 'linked',
            scope = excluded.scope,
            reachability = excluded.reachability,
            revoked = 0,
            confirmed_at = excluded.confirmed_at",
        params![
            account_id,
            receiver_id,
            generation,
            subscription_epoch,
            next_revision as i64,
            product,
            installation_id,
            enrollment_generation as i64,
            controller_public_key,
            device_public_key,
            i64::from(erase_allowed),
            i64::from(erase_after_unlink_consented),
            scope,
            reachability,
            confirmed_at
        ],
    )
    .map_err(|_| "db_unavailable")?;

    if invalidate_queue {
        tx.execute(
            "UPDATE recovery_commands
             SET state = 'failed',
                 envelope_json = NULL,
                 lease_token = NULL,
                 lease_until = NULL,
                 updated_at = ?1
             WHERE account_id = ?2
               AND receiver_id = ?3
               AND state IN ('queued', 'accepted_by_provider')",
            params![confirmed_at, account_id, receiver_id],
        )
        .map_err(|_| "db_unavailable")?;
    }

    tx.commit().map_err(|_| "db_unavailable")?;
    Ok(next_revision)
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
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Receipt {
        protocol: String,
        account_id: String,
        receiver_id: String,
        product: String,
        installation_id: String,
        enrollment_generation: u64,
        controller_public_key: String,
        device_public_key: Option<String>,
        device_signature: Option<String>,
        erase_allowed: bool,
        erase_after_unlink_consented: bool,
        reachability: String,
        capabilities: Vec<String>,
        // Pack may include a display label. Never use it for authorization.
        #[serde(rename = "label")]
        _label: Option<String>,
    }

    if receipt_bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err("invalid_receipt");
    }
    let receipt: Receipt = serde_json::from_slice(receipt_bytes).map_err(|_| "invalid_receipt")?;
    if receipt.protocol != "remote-control/v1" {
        return Err("wrong_protocol");
    }
    let account_id = receipt.account_id.as_str();
    let receiver_id = receipt.receiver_id.as_str();
    let product = receipt.product.as_str();
    let installation_id = receipt.installation_id.as_str();
    let enrollment_generation = receipt.enrollment_generation;
    let controller_public_key = receipt.controller_public_key.as_str();
    let device_public_key = receipt
        .device_public_key
        .as_deref()
        .ok_or("device_key_required")?;
    let device_signature = receipt
        .device_signature
        .as_deref()
        .ok_or("device_signature_required")?;
    let erase_allowed = receipt.erase_allowed;
    let erase_after_unlink_consented = receipt.erase_after_unlink_consented;
    let reachability = receipt.reachability.as_str();
    if !receipt
        .capabilities
        .iter()
        .any(|v| v == "remote-control/v1")
    {
        return Err("capability_missing");
    }

    // Authenticate the phone enrollment receipt itself — never trust bare booleans.
    let acct_b = parse_uuidv4(account_id).map_err(|e| e.code())?;
    let recv_b = parse_uuidv4(receiver_id).map_err(|e| e.code())?;
    let inst_b = parse_uuidv4(installation_id).map_err(|e| e.code())?;
    let ctrl_pk = parse_pk(controller_public_key)?;
    let dev_pk = parse_pk(device_public_key)?;
    let dev_sig = parse_sig(device_signature)?;
    let transcript = encode_receipt_transcript(
        &acct_b,
        &recv_b,
        product,
        &inst_b,
        enrollment_generation,
        &ctrl_pk,
        erase_allowed,
        erase_after_unlink_consented,
        reachability,
    )
    .map_err(|e| e.code())?;
    verify_bytes(&dev_pk, &transcript, &dev_sig).map_err(|_| "invalid_device_signature")?;

    let grant_revision = confirm_recovery_grant(
        db_path,
        account_id,
        receiver_id,
        product,
        installation_id,
        enrollment_generation,
        controller_public_key,
        device_public_key,
        erase_allowed,
        erase_after_unlink_consented,
        reachability,
        confirmed_at,
    )?;

    let store = open_store(db_path)?;
    let reachability = observed_reachability(
        store.connection(),
        account_id,
        receiver_id,
        grant_revision as i64,
    )?;
    Ok(json!({
        "protocol": "remote-control/v1",
        "account_id": account_id,
        "receiver_id": receiver_id,
        "product": product,
        "installation_id": installation_id,
        "enrollment_generation": enrollment_generation,
        "grant_revision": grant_revision,
        "erase_allowed": erase_allowed,
        "erase_after_unlink_consented": erase_after_unlink_consented,
        "reachability": reachability,
        "status": "confirmed",
    }))
}

/// Applies account unlink semantics atomically in one transaction:
/// - ONLY if `erase_allowed == 1 && erase_after_unlink_consented == 1` does the
///   grant survive as `link_state = 'unlinked'`, `scope = 'erase_only'`. Queued
///   `lock` commands are immediately invalidated; pending `erase` commands stay.
/// - Lock-only grants (or grants without post-unlink consent) are NEVER
///   upgraded. Keep their revocation record so the old receipt cannot re-enroll them.
pub fn unlink_recovery_grant(
    db_path: &Path,
    account_id: &str,
    receiver_id: &str,
    current_time: i64,
) -> Result<Value, &'static str> {
    if parse_uuidv4(account_id).is_err() || parse_uuidv4(receiver_id).is_err() {
        return Err("invalid_target");
    }
    let mut store = open_store(db_path)?;
    let tx = store
        .connection_mut()
        .transaction()
        .map_err(|_| "db_unavailable")?;

    let outcome = unlink_grant_in_tx(&tx, account_id, receiver_id, current_time)?;
    tx.commit().map_err(|_| "db_unavailable")?;
    let mut result = match outcome {
        UnlinkOutcome::NoGrant => json!({"outcome": "no_grant"}),
        UnlinkOutcome::EraseOnly(count) => json!({
            "outcome": "downgraded_to_erase_only",
            "link_state": "unlinked",
            "scope": "erase_only",
            "invalidated_lock_commands": count,
        }),
        UnlinkOutcome::Revoked(count) => json!({
            "outcome": "revoked_no_post_unlink_consent",
            "invalidated_pending_commands": count,
        }),
    };
    result["account_id"] = json!(account_id);
    result["receiver_id"] = json!(receiver_id);
    Ok(result)
}

/// Atomically revokes a confirmed recovery opt-in grant and invalidates all
/// queued recovery commands for `(account_id, receiver_id)`.
pub fn revoke_recovery_grant(
    db_path: &Path,
    account_id: &str,
    receiver_id: &str,
    current_time: i64,
) -> Result<Value, &'static str> {
    if parse_uuidv4(account_id).is_err() || parse_uuidv4(receiver_id).is_err() {
        return Err("invalid_target");
    }
    let mut store = open_store(db_path)?;
    let tx = store
        .connection_mut()
        .transaction()
        .map_err(|_| "db_unavailable")?;
    let deleted = tx
        .execute(
            "UPDATE recovery_grants
             SET revoked = 1,
                 grant_revision = grant_revision + 1
             WHERE account_id = ?1 AND receiver_id = ?2 AND revoked = 0",
            params![account_id, receiver_id],
        )
        .map_err(|_| "db_unavailable")?;
    let invalidated = tx
        .execute(
            "UPDATE recovery_commands
             SET state = 'failed',
                 envelope_json = NULL,
                 lease_token = NULL,
                 lease_until = NULL,
                 updated_at = ?1
             WHERE account_id = ?2
               AND receiver_id = ?3
               AND state IN ('queued', 'accepted_by_provider')",
            params![current_time, account_id, receiver_id],
        )
        .map_err(|_| "db_unavailable")?;
    tx.commit().map_err(|_| "db_unavailable")?;
    Ok(json!({
        "account_id": account_id,
        "receiver_id": receiver_id,
        "grant_revoked": deleted > 0,
        "invalidated_pending_commands": invalidated,
    }))
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum CheckSource {
    DeviceListener,
    LocalCli,
}

/// Independent authenticated device reconnect check. Works EVEN AFTER the
/// messaging route (`push_receivers` / `connections`) has been completely
/// removed and even after a push provider `2xx` already happened (so durable
/// `until_reconnect` erase intents remain fetchable). Never restores any
/// messaging credentials or ordinary notifications.
#[allow(clippy::too_many_arguments)]
pub(crate) fn device_check_pending(
    source: CheckSource,
    db_path: &Path,
    account_id: &str,
    receiver_id: &str,
    installation_id: &str,
    enrollment_generation: u64,
    nonce_b64: &str,
    device_signature_b64: &str,
) -> Result<Value, &'static str> {
    let acct_b = parse_uuidv4(account_id).map_err(|e| e.code())?;
    let recv_b = parse_uuidv4(receiver_id).map_err(|e| e.code())?;
    let inst_b = parse_uuidv4(installation_id).map_err(|e| e.code())?;
    let nonce_vec = b64url_decode_canonical(nonce_b64).map_err(|_| "invalid_nonce")?;
    let nonce: [u8; 16] = nonce_vec.try_into().map_err(|_| "invalid_nonce")?;
    let sig = parse_sig(device_signature_b64)?;

    let store = open_store(db_path)?;
    let conn = store.connection();
    let grant: Option<(String, String, i64, i64, i64)> = conn
        .query_row(
            "SELECT device_public_key, installation_id, enrollment_generation, grant_revision, revoked
             FROM recovery_grants
             WHERE account_id = ?1 AND receiver_id = ?2",
            params![account_id, receiver_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(|_| "db_unavailable")?;
    let Some((dev_pk_b64, stored_install, stored_gen, grant_rev, revoked)) = grant else {
        return Ok(json!({ "pending": false, "reason": "no_active_grant" }));
    };
    if revoked == 1 {
        return Ok(json!({ "pending": false, "reason": "grant_revoked" }));
    }
    if stored_install != installation_id || stored_gen as u64 != enrollment_generation {
        return Err("installation_or_generation_mismatch");
    }
    let dev_pk = parse_pk(&dev_pk_b64)?;
    let check_transcript =
        encode_check_transcript(&acct_b, &recv_b, &inst_b, enrollment_generation, &nonce);
    verify_bytes(&dev_pk, &check_transcript, &sig).map_err(|_| "invalid_device_signature")?;

    // The signed receipt is immutable for this generation. A local CLI check
    // cannot demonstrate that the device listener is reachable.
    if source == CheckSource::DeviceListener {
        conn.execute(
            "INSERT INTO recovery_phone_checks(account_id,receiver_id,grant_revision)
             SELECT account_id,receiver_id,grant_revision FROM recovery_grants
             WHERE account_id=?1 AND receiver_id=?2 AND grant_revision=?3
               AND device_public_key=?4 AND installation_id=?5 AND enrollment_generation=?6
               AND revoked=0 AND reachability!='unsupported'
             ON CONFLICT(account_id,receiver_id) DO UPDATE SET grant_revision=excluded.grant_revision
             WHERE recovery_phone_checks.grant_revision!=excluded.grant_revision",
            params![account_id,receiver_id,grant_rev,dev_pk_b64,installation_id,stored_gen],
        ).map_err(|_| "db_unavailable")?;
    }
    let reachability = observed_reachability(conn, account_id, receiver_id, grant_rev)?;

    let row: Option<(String, String, String)> = conn
        .query_row(
            "SELECT command_id, action, envelope_json
             FROM recovery_commands
             WHERE account_id = ?1
               AND receiver_id = ?2
               AND grant_revision = ?3
               AND delivery_mode = 1
               AND action = 'erase'
               AND state IN ('queued', 'accepted_by_provider')
               AND envelope_json IS NOT NULL
             ORDER BY issued_at ASC
             LIMIT 1",
            params![account_id, receiver_id, grant_rev],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|_| "db_unavailable")?;

    match row {
        Some((command_id, action, envelope_json)) => {
            let envelope: Value =
                serde_json::from_str(&envelope_json).map_err(|_| "invalid_envelope")?;
            Ok(json!({
                "pending": true,
                "command_id": command_id,
                "action": action,
                "delivery_mode": "until_reconnect",
                "envelope": envelope,
                "reachability": reachability,
                "messaging_access_restored": false,
            }))
        }
        None => Ok(json!({
            "pending": false,
            "reachability": reachability,
            "messaging_access_restored": false,
        })),
    }
}

fn observed_reachability(
    conn: &rusqlite::Connection,
    account_id: &str,
    receiver_id: &str,
    revision: i64,
) -> Result<String, &'static str> {
    conn.query_row(
        "SELECT CASE WHEN g.reachability='unsupported' THEN 'unsupported'
                     WHEN p.grant_revision IS NOT NULL THEN 'armed'
                     ELSE 'unreachable' END
         FROM recovery_grants g LEFT JOIN recovery_phone_checks p
         USING(account_id,receiver_id,grant_revision)
         WHERE g.account_id=?1 AND g.receiver_id=?2 AND g.grant_revision=?3 AND g.revoked=0",
        params![account_id, receiver_id, revision],
        |row| row.get(0),
    )
    .optional()
    .map_err(|_| "db_unavailable")?
    .ok_or("grant_revoked_or_superseded")
}

/// Updates `recovery_grants` binding atomically on **authenticated endpoint
/// refresh only** (never on reimport). Only updates `linked`, non-revoked
/// grants so unlinked or revoked grants never migrate to a replacement route.
pub(crate) fn refresh_grant_binding_in_tx(
    tx: &rusqlite::Transaction<'_>,
    account_id: &str,
    receiver_id: &str,
    previous: (&str, i64),
    new_generation: &str,
    new_epoch: i64,
) -> Result<(), &'static str> {
    let exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_grants'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| "db_unavailable")?;
    if exists.is_none() {
        return Ok(());
    }
    let updated_grant = tx
        .execute(
            "UPDATE recovery_grants
             SET receiver_generation = ?3, subscription_epoch = ?4
             WHERE account_id = ?1
               AND receiver_id = ?2
               AND link_state = 'linked'
               AND revoked = 0
               AND receiver_generation = ?5 AND subscription_epoch = ?6",
            params![
                account_id,
                receiver_id,
                new_generation,
                new_epoch,
                previous.0,
                previous.1
            ],
        )
        .map_err(|_| "db_unavailable")?;
    if updated_grant > 0 {
        tx.execute(
            "UPDATE recovery_commands
             SET receiver_generation = ?3,
                 subscription_epoch = ?4,
                 lease_token = NULL,
                 lease_until = NULL
             WHERE account_id = ?1
               AND receiver_id = ?2
               AND receiver_generation = ?5
               AND subscription_epoch = ?6
               AND state IN ('queued', 'accepted_by_provider')
               AND grant_revision = (
                   SELECT grant_revision FROM recovery_grants
                   WHERE account_id = ?1 AND receiver_id = ?2
               )",
            params![
                account_id,
                receiver_id,
                new_generation,
                new_epoch,
                previous.0,
                previous.1
            ],
        )
        .map_err(|_| "db_unavailable")?;
    }
    Ok(())
}

/// Retires any prior recovery grant and invalidates pending commands atomically
/// when a replacement receiver is imported for `(account_id, receiver_id)`.
pub(crate) fn retire_grant_on_reimport_in_tx(
    tx: &rusqlite::Transaction<'_>,
    account_id: &str,
    receiver_id: &str,
    current_time: i64,
) -> Result<(), &'static str> {
    let exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_grants'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| "db_unavailable")?;
    if exists.is_none() {
        return Ok(());
    }
    tx.execute(
        "UPDATE recovery_grants
         SET revoked = 1, grant_revision = grant_revision + 1
         WHERE account_id = ?1 AND receiver_id = ?2 AND revoked = 0",
        params![account_id, receiver_id],
    )
    .map_err(|_| "db_unavailable")?;
    tx.execute(
        "UPDATE recovery_commands
         SET state = 'failed', envelope_json = NULL, lease_token = NULL, lease_until = NULL, updated_at = ?1
         WHERE account_id = ?2 AND receiver_id = ?3 AND state IN ('queued', 'accepted_by_provider')",
        params![current_time, account_id, receiver_id],
    )
    .map_err(|_| "db_unavailable")?;
    Ok(())
}

pub(crate) enum UnlinkOutcome {
    NoGrant,
    EraseOnly(usize),
    Revoked(usize),
}

/// Shared by the recovery CLI, messaging receiver removal and Signal unlink.
pub(crate) fn unlink_grant_in_tx(
    tx: &rusqlite::Transaction<'_>,
    account_id: &str,
    receiver_id: &str,
    current_time: i64,
) -> Result<UnlinkOutcome, &'static str> {
    let exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_grants'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| "db_unavailable")?;
    if exists.is_none() {
        return Ok(UnlinkOutcome::NoGrant);
    }
    let grant: Option<(i64, i64)> = tx
        .query_row(
            "SELECT erase_allowed, erase_after_unlink_consented
             FROM recovery_grants
             WHERE account_id = ?1 AND receiver_id = ?2 AND revoked = 0",
            params![account_id, receiver_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|_| "db_unavailable")?;
    let Some((erase_allowed, post_unlink)) = grant else {
        return Ok(UnlinkOutcome::NoGrant);
    };
    if erase_allowed == 1 && post_unlink == 1 {
        tx.execute(
            "UPDATE recovery_grants
             SET link_state = 'unlinked', scope = 'erase_only'
             WHERE account_id = ?1 AND receiver_id = ?2",
            params![account_id, receiver_id],
        )
        .map_err(|_| "db_unavailable")?;
        let count = tx.execute(
            "UPDATE recovery_commands
             SET state = 'failed', envelope_json = NULL, lease_token = NULL, lease_until = NULL, updated_at = ?1
             WHERE account_id = ?2 AND receiver_id = ?3 AND state IN ('queued', 'accepted_by_provider') AND action = 'lock'",
            params![current_time, account_id, receiver_id],
        )
        .map_err(|_| "db_unavailable")?;
        Ok(UnlinkOutcome::EraseOnly(count))
    } else {
        tx.execute(
            "UPDATE recovery_grants
             SET revoked = 1, grant_revision = grant_revision + 1
             WHERE account_id = ?1 AND receiver_id = ?2",
            params![account_id, receiver_id],
        )
        .map_err(|_| "db_unavailable")?;
        let count = tx.execute(
            "UPDATE recovery_commands
             SET state = 'failed', envelope_json = NULL, lease_token = NULL, lease_until = NULL, updated_at = ?1
             WHERE account_id = ?2 AND receiver_id = ?3 AND state IN ('queued', 'accepted_by_provider')",
            params![current_time, account_id, receiver_id],
        )
        .map_err(|_| "db_unavailable")?;
        Ok(UnlinkOutcome::Revoked(count))
    }
}

/// Authenticated device acknowledgment for a fetched/executed command.
/// Clears the stored envelope and marks the command `acked` so it is never
/// replayed again.
pub fn device_ack_command(
    db_path: &Path,
    command_id: &str,
    installation_id: &str,
    enrollment_generation: u64,
    outcome: &str,
    device_signature_b64: &str,
    current_time: i64,
) -> Result<Value, &'static str> {
    if !matches!(
        outcome,
        "accepted" | "erased" | "locked" | "rejected" | "failed"
    ) {
        return Err("invalid_ack_outcome");
    }
    let cmd_b = parse_uuidv4(command_id).map_err(|e| e.code())?;
    let inst_b = parse_uuidv4(installation_id).map_err(|e| e.code())?;
    let sig = parse_sig(device_signature_b64)?;

    let store = open_store(db_path)?;
    let conn = store.connection();
    let row: Option<(String, String, i64, String, String)> = conn
        .query_row(
            "SELECT account_id, receiver_id, grant_revision, state, action FROM recovery_commands WHERE command_id = ?1",
            params![command_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(|_| "db_unavailable")?;
    let Some((account_id, receiver_id, cmd_rev, cmd_state, cmd_action)) = row else {
        return Err("command_not_found");
    };
    if !matches!(cmd_state.as_str(), "queued" | "accepted_by_provider") {
        return Err("command_already_terminal");
    }
    let valid_for_action = match cmd_action.as_str() {
        "erase" => matches!(outcome, "accepted" | "erased" | "rejected" | "failed"),
        "lock" => matches!(outcome, "accepted" | "locked" | "rejected" | "failed"),
        _ => false,
    };
    if !valid_for_action {
        return Err("ack_outcome_action_mismatch");
    }
    let grant: Option<(String, String, i64, i64, i64)> = conn
        .query_row(
            "SELECT device_public_key, installation_id, enrollment_generation, grant_revision, revoked
             FROM recovery_grants
             WHERE account_id = ?1 AND receiver_id = ?2",
            params![account_id, receiver_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(|_| "db_unavailable")?;
    let Some((dev_pk_b64, stored_install, stored_gen, grant_rev, revoked)) = grant else {
        return Err("grant_not_found");
    };
    if revoked == 1 || grant_rev != cmd_rev {
        return Err("grant_revoked_or_superseded");
    }
    if stored_install != installation_id || stored_gen as u64 != enrollment_generation {
        return Err("installation_or_generation_mismatch");
    }
    let dev_pk = parse_pk(&dev_pk_b64)?;
    let ack_transcript = encode_ack_transcript(&cmd_b, &inst_b, enrollment_generation, outcome);
    verify_bytes(&dev_pk, &ack_transcript, &sig).map_err(|_| "invalid_device_signature")?;

    let updated = conn
        .execute(
            "UPDATE recovery_commands
             SET state = 'acked',
                 ack_outcome = ?3,
                 envelope_json = NULL,
                 lease_token = NULL,
                 lease_until = NULL,
                 updated_at = ?1
             WHERE command_id = ?2 AND state IN ('queued', 'accepted_by_provider')",
            params![current_time, command_id, outcome],
        )
        .map_err(|_| "db_unavailable")?;
    if updated == 0 {
        return Err("command_already_terminal");
    }

    Ok(json!({
        "command_id": command_id,
        "state": "acked",
        "outcome": outcome,
        "device_receipt_verified": true,
        "wipe_completion_verified": false,
    }))
}

/// Best-effort cancellation of a pending command on the relay. An untrusted
/// relay cannot attest that cancellation never happened; cancellation is
/// best-effort until the device commits.
pub fn cancel_recovery_command(
    db_path: &Path,
    command_id: &str,
    current_time: i64,
) -> Result<Value, &'static str> {
    if parse_uuidv4(command_id).is_err() {
        return Err("invalid_command_id");
    }
    let store = open_store(db_path)?;
    let updated = store
        .connection()
        .execute(
            "UPDATE recovery_commands
             SET state = 'cancelled',
                 envelope_json = NULL,
                 lease_token = NULL,
                 lease_until = NULL,
                 updated_at = ?1
             WHERE command_id = ?2 AND state IN ('queued', 'accepted_by_provider')",
            params![current_time, command_id],
        )
        .map_err(|_| "db_unavailable")?;
    Ok(json!({
        "command_id": command_id,
        "cancelled_on_relay": updated > 0,
        "device_cancelled_verified": false,
        "warning": "cancellation_is_best_effort_until_device_commits",
    }))
}

/// Looks up exactly one target for `(account_id, receiver_id)` backed by a
/// confirmed `recovery_grants` row. For linked targets, requires active v4
/// route with `connections.forbidden = 0`. For `unlinked` + `erase_only`
/// targets, allows lookup using the separate scoped recovery subscription
/// without requiring live messaging access.
pub fn lookup_active_v4_receiver(
    db_path: &Path,
    account_id: &str,
    receiver_id: &str,
) -> Result<RecoveryTarget, &'static str> {
    if parse_uuidv4(account_id).is_err() || parse_uuidv4(receiver_id).is_err() {
        return Err("invalid_target");
    }
    let store = open_store(db_path)?;
    let conn = store.connection();

    type RecoveryGrantRow = (
        String,
        i64,
        i64,
        String,
        String,
        i64,
        String,
        i64,
        i64,
        String,
        String,
        i64,
    );
    let grant: Option<RecoveryGrantRow> = conn
        .query_row(
            "SELECT receiver_generation, subscription_epoch, grant_revision, product,
                    installation_id, enrollment_generation, controller_public_key,
                    erase_allowed, erase_after_unlink_consented, link_state, scope,
                    revoked
             FROM recovery_grants
             WHERE account_id = ?1 AND receiver_id = ?2",
            params![account_id, receiver_id],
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
                    row.get(8)?,
                    row.get(9)?,
                    row.get(10)?,
                    row.get(11)?,
                ))
            },
        )
        .optional()
        .map_err(|_| "db_unavailable")?;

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

    let Some((
        grant_gen,
        grant_epoch,
        grant_revision,
        product,
        installation_id,
        enrollment_generation,
        pk_b64,
        erase_allowed,
        erase_after_unlink_consented,
        link_state,
        scope,
        revoked,
    )) = grant
    else {
        return match row {
            Some(_) => Err("recovery_not_confirmed"),
            None => Err("receiver_not_active_v4"),
        };
    };

    if revoked == 1 {
        return Err("recovery_not_confirmed");
    }

    let reachability = observed_reachability(conn, account_id, receiver_id, grant_revision)?;
    let controller_public_key = parse_pk(&pk_b64)?;
    let (generation, subscription_epoch, subscription) = if link_state == "unlinked" {
        if scope == "erase_only" && erase_allowed == 1 && erase_after_unlink_consented == 1 {
            // An unlinked grant must never forward to a replacement active route.
            (grant_gen, grant_epoch, None)
        } else {
            return Err("recovery_not_confirmed");
        }
    } else {
        match row {
            Some((gen, epoch, sub_json)) => {
                if gen != grant_gen || epoch != grant_epoch {
                    return Err("receiver_generation_mismatch");
                }
                let sub: Subscription =
                    serde_json::from_str(&sub_json).map_err(|_| "invalid_subscription")?;
                (gen, epoch, Some(sub))
            }
            None => return Err("receiver_not_active_v4"),
        }
    };

    Ok(RecoveryTarget {
        account_id: account_id.to_owned(),
        receiver_id: receiver_id.to_owned(),
        generation,
        subscription_epoch,
        grant_revision: grant_revision as u64,
        subscription,
        installation_id,
        enrollment_generation: enrollment_generation as u64,
        product,
        controller_public_key,
        erase_allowed: erase_allowed == 1,
        erase_after_unlink_consented: erase_after_unlink_consented == 1,
        link_state,
        scope,
        reachability,
    })
}

/// Atomic pre-send guard executed after DNS resolution. Returns fresh remaining
/// TTL computed after DB work, or `Err("expired")` if the signed deadline passed.
fn final_send_guard(db_path: &Path, claim: &ClaimedRecovery) -> Result<bool, &'static str> {
    let store = open_store(db_path)?;
    let conn = store.connection();
    let ok: Option<i64> = conn
        .query_row(
            "SELECT 1
             FROM push_receivers r
             JOIN connections c ON c.uuid = r.account_id
             JOIN recovery_grants g ON g.account_id = r.account_id AND g.receiver_id = r.receiver_id
             JOIN recovery_commands q ON q.command_id = ?5
             WHERE r.account_id = ?1
               AND r.receiver_id = ?2
               AND r.state = 'active'
               AND r.generation = ?3
               AND r.subscription_epoch = ?4
               AND c.forbidden = 0
               AND g.grant_revision = ?6
               AND q.state = 'queued'
               AND q.lease_token = ?7
               AND q.lease_until > ?8",
            params![
                claim.account_id,
                claim.receiver_id,
                claim.receiver_generation,
                claim.subscription_epoch,
                claim.command_id,
                claim.grant_revision as i64,
                claim.lease_token,
                now()
            ],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| "db_unavailable")?;
    if claim.delivery_mode == DeliveryMode::BoundedTtl && now() >= claim.expires_at {
        return Err("expired");
    }
    Ok(ok.is_some())
}

/// Conditional stale transition and `gone` completion in ONE SQLite transaction
/// so concurrent rotation is never clobbered and failures are surfaced.
pub fn mark_gone_and_stale_if_current(
    db_path: &Path,
    claim: &ClaimedRecovery,
    http_status: u16,
    current_time: i64,
) -> Result<bool, &'static str> {
    let mut store = open_store(db_path)?;
    let tx = store
        .connection_mut()
        .transaction()
        .map_err(|_| "db_unavailable")?;
    let marked_stale = tx
        .execute(
            "UPDATE push_receivers
             SET state = 'stale'
             WHERE account_id = ?1
               AND receiver_id = ?2
               AND state = 'active'
               AND generation = ?3
               AND subscription_epoch = ?4",
            params![
                claim.account_id,
                claim.receiver_id,
                claim.receiver_generation,
                claim.subscription_epoch
            ],
        )
        .map_err(|_| "db_unavailable")?;
    tx.execute(
        "UPDATE recovery_commands
         SET state = 'gone',
             http_status = ?1,
             envelope_json = NULL,
             lease_token = NULL,
             lease_until = NULL,
             updated_at = ?2
         WHERE command_id = ?3 AND lease_token = ?4 AND state IN ('queued', 'accepted_by_provider')",
        params![
            i64::from(http_status),
            current_time,
            claim.command_id,
            claim.lease_token
        ],
    )
    .map_err(|_| "db_unavailable")?;
    tx.commit().map_err(|_| "db_unavailable")?;
    Ok(marked_stale > 0)
}

/// Expires stale `bounded_ttl` queued commands, resolves any final interrupted
/// attempt whose lease has expired, and prunes terminal metadata older than
/// `TERMINAL_RETENTION_SECONDS`. Never expires `until_reconnect` (`delivery_mode = 1`).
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
             WHERE state = 'queued'
               AND delivery_mode = 0
               AND expires_at <= ?1",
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
               AND delivery_mode = 0
               AND attempts >= ?2
               AND (lease_until IS NULL OR lease_until <= ?1)",
            params![current_time, MAX_RECOVERY_ATTEMPTS],
        )
        .map_err(|_| "db_unavailable")?;
    let prune_before = current_time.saturating_sub(TERMINAL_RETENTION_SECONDS);
    conn.execute(
        "DELETE FROM recovery_commands
         WHERE state NOT IN ('queued', 'accepted_by_provider') AND updated_at <= ?1",
        params![prune_before],
    )
    .map_err(|_| "db_unavailable")?;
    Ok(expired + stranded)
}

/// Durably enqueues a pre-authorized `remote-control/v1` envelope after
/// **verifying its Ed25519 signature against the stored controller key** and
/// checking grant scope (`erase_only` rejects `lock`).
#[cfg(test)]
pub fn enqueue_recovery_envelope(
    db_path: &Path,
    account_id: &str,
    receiver_id: &str,
    payload_bytes: &[u8],
    current_time: i64,
) -> Result<Value, &'static str> {
    enqueue_checked(
        db_path,
        account_id,
        receiver_id,
        payload_bytes,
        current_time,
        true,
    )
}

fn enqueue_checked(
    db_path: &Path,
    account_id: &str,
    receiver_id: &str,
    payload_bytes: &[u8],
    current_time: i64,
    listener_available: bool,
) -> Result<Value, &'static str> {
    let target = lookup_active_v4_receiver(db_path, account_id, receiver_id)?;
    let install_bytes = parse_uuidv4(&target.installation_id).map_err(|e| e.code())?;
    let cmd = verify_payload(
        payload_bytes,
        &target.controller_public_key,
        &target.product,
        install_bytes,
        target.enrollment_generation,
        current_time,
    )
    .map_err(|e| e.code())?;

    if cmd.action == Action::Erase && !target.erase_allowed {
        return Err("erase_not_enrolled");
    }
    if target.scope == "erase_only" && cmd.action != Action::Erase {
        return Err("grant_is_erase_only");
    }
    // The reconnect inbox accepts only explicitly non-expiring erase intents.
    if target.subscription.is_none() && cmd.delivery_mode == DeliveryMode::BoundedTtl {
        return Err("messaging_route_unavailable");
    }
    if cmd.delivery_mode == DeliveryMode::UntilReconnect && !target.erase_after_unlink_consented {
        return Err("until_reconnect_requires_consent");
    }
    if cmd.delivery_mode == DeliveryMode::UntilReconnect && target.reachability != "armed" {
        return Err("reachability_not_armed");
    }

    if cmd.delivery_mode == DeliveryMode::UntilReconnect && !listener_available {
        return Err("recovery_listener_unavailable");
    }
    let command_id = format_uuidv4(&cmd.command_id);
    let stripped = strip_validated_padding(payload_bytes).map_err(|e| e.code())?;
    let envelope_json = std::str::from_utf8(stripped).map_err(|_| "invalid_utf8")?;

    let store = open_store(db_path)?;
    let inserted = store
        .connection()
        .execute(
            "INSERT OR IGNORE INTO recovery_commands (
                command_id, account_id, receiver_id, receiver_generation,
                subscription_epoch, grant_revision, action, delivery_mode,
                envelope_json, issued_at, expires_at, attempts, next_attempt_at,
                lease_until, lease_token, state, http_status, updated_at
            ) SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0, ?12, NULL, NULL, 'queued', NULL, ?12
              WHERE NOT EXISTS (SELECT 1 FROM recovery_retired_ids WHERE command_id = ?1)",
            params![
                command_id,
                target.account_id,
                target.receiver_id,
                target.generation,
                target.subscription_epoch,
                target.grant_revision as i64,
                cmd.action.as_str(),
                i64::from(cmd.delivery_mode.as_byte()),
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
        "delivery_mode": cmd.delivery_mode.as_str(),
        "grant_revision": target.grant_revision,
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

    type RecoveryCommandRow = (
        String,
        String,
        String,
        String,
        i64,
        i64,
        String,
        i64,
        String,
        i64,
        u32,
    );
    let row: Option<RecoveryCommandRow> = if let Some(target_id) = command_id {
        tx.query_row(
            "SELECT command_id, account_id, receiver_id, receiver_generation,
                        subscription_epoch, grant_revision, action, delivery_mode,
                        envelope_json, expires_at, attempts
                 FROM recovery_commands
                 WHERE command_id = ?1
                   AND state = 'queued'
                   AND envelope_json IS NOT NULL
                   AND (delivery_mode = 1 OR expires_at > ?2)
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
                    row.get(8)?,
                    row.get(9)?,
                    row.get(10)?,
                ))
            },
        )
        .optional()
        .map_err(|_| "db_unavailable")?
    } else {
        tx.query_row(
            "SELECT command_id, account_id, receiver_id, receiver_generation,
                        subscription_epoch, grant_revision, action, delivery_mode,
                        envelope_json, expires_at, attempts
                 FROM recovery_commands
                 WHERE state = 'queued'
                   AND envelope_json IS NOT NULL
                   AND (delivery_mode = 1 OR expires_at > ?1)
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
                    row.get(8)?,
                    row.get(9)?,
                    row.get(10)?,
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
        grant_revision,
        action,
        mode_i64,
        envelope_json,
        expires_at,
        prev_attempts,
    )) = row
    else {
        tx.commit().map_err(|_| "db_unavailable")?;
        return Ok(None);
    };

    let delivery_mode =
        DeliveryMode::from_byte(mode_i64 as u8).map_err(|_| "unknown_delivery_mode")?;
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
        grant_revision: grant_revision as u64,
        action,
        delivery_mode,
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

/// Read-only observed recovery grant status for a specific `(account_id, receiver_id)`.
/// Returns `observed_reachability` (`armed` / `unreachable` / `unsupported`) strictly
/// for this grant's current revision so a check on phone A can never arm phone B.
pub fn query_grant_status(
    db_path: &Path,
    account_id: &str,
    receiver_id: &str,
) -> Result<Value, &'static str> {
    if parse_uuidv4(account_id).is_err() || parse_uuidv4(receiver_id).is_err() {
        return Err("invalid_target");
    }
    let store = open_store(db_path)?;
    let conn = store.connection();
    #[allow(clippy::type_complexity)]
    let row: Option<(String, String, i64, i64, i64, i64, String, String, i64, i64)> = conn
        .query_row(
            "SELECT product, installation_id, enrollment_generation, grant_revision,
                    erase_allowed, erase_after_unlink_consented, link_state, scope,
                    revoked, confirmed_at
             FROM recovery_grants
             WHERE account_id = ?1 AND receiver_id = ?2",
            params![account_id, receiver_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                ))
            },
        )
        .optional()
        .map_err(|_| "db_unavailable")?;
    let Some((
        product,
        installation_id,
        enrollment_generation,
        grant_revision,
        erase_allowed,
        erase_after_unlink_consented,
        link_state,
        scope,
        revoked,
        confirmed_at,
    )) = row
    else {
        return Ok(json!({
            "account_id": account_id,
            "receiver_id": receiver_id,
            "enrolled": false,
            "reachability": "unsupported",
        }));
    };
    let reachability = if revoked == 1 {
        "unsupported".to_owned()
    } else {
        observed_reachability(conn, account_id, receiver_id, grant_revision)?
    };
    let mut stmt = conn
        .prepare(
            "SELECT command_id, action, delivery_mode, expires_at, state FROM recovery_commands
         WHERE account_id=?1 AND receiver_id=?2 AND grant_revision=?3
           AND state IN ('queued','accepted_by_provider') AND (delivery_mode=1 OR expires_at>?4)
         ORDER BY issued_at, command_id",
        )
        .map_err(|_| "db_unavailable")?;
    let pending = stmt.query_map(params![account_id,receiver_id,grant_revision,now()], |r| {
        Ok(json!({
            "command_id": r.get::<_, String>(0)?, "action": r.get::<_, String>(1)?,
            "delivery_mode": if r.get::<_, i64>(2)? == 1 { "until_reconnect" } else { "bounded_ttl" },
            "expires_at": r.get::<_, i64>(3)?, "state": r.get::<_, String>(4)?,
        }))
    }).map_err(|_| "db_unavailable")?.collect::<Result<Vec<_>,_>>().map_err(|_| "db_unavailable")?;
    let messaging_active = lookup_active_v4_receiver(db_path, account_id, receiver_id)
        .is_ok_and(|target| target.subscription.is_some());
    Ok(json!({
        "account_id": account_id,
        "receiver_id": receiver_id,
        "enrolled": revoked == 0,
        "revoked": revoked == 1,
        "product": product,
        "installation_id": installation_id,
        "enrollment_generation": enrollment_generation,
        "grant_revision": grant_revision,
        "erase_allowed": erase_allowed == 1,
        "erase_after_unlink_consented": erase_after_unlink_consented == 1,
        "link_state": link_state,
        "scope": scope,
        "confirmed_at": confirmed_at,
        "messaging_active": messaging_active,
        "pending": pending,
        "reachability": reachability,
    }))
}

pub fn query_status(db_path: &Path, command_id: &str) -> Result<Value, &'static str> {
    if parse_uuidv4(command_id).is_err() {
        return Err("invalid_command_id");
    }
    let _ = expire_stale_recovery(db_path, now())?;
    let store = open_store(db_path)?;
    #[allow(clippy::type_complexity)]
    let row: Option<(
        String,
        String,
        String,
        i64,
        i64,
        i64,
        u32,
        String,
        Option<i64>,
        Option<String>,
        i64,
    )> = store
        .connection()
        .query_row(
            "SELECT account_id, receiver_id, action, delivery_mode, issued_at, expires_at,
                    attempts, state, http_status, ack_outcome, updated_at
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
                    row.get(8)?,
                    row.get(9)?,
                    row.get(10)?,
                ))
            },
        )
        .optional()
        .map_err(|_| "db_unavailable")?;
    match row {
        Some((
            account_id,
            receiver_id,
            action,
            mode_i64,
            issued_at,
            expires_at,
            attempts,
            state,
            http_status,
            ack_outcome,
            updated_at,
        )) => {
            let mode = if mode_i64 == 1 {
                "until_reconnect"
            } else {
                "bounded_ttl"
            };
            let receipt_verified = state == "acked";
            Ok(json!({
                "command_id": command_id,
                "account_id": account_id,
                "receiver_id": receiver_id,
                "action": action,
                "delivery_mode": mode,
                "issued_at": issued_at,
                "expires_at": expires_at,
                "attempts": attempts,
                "state": state,
                "http_status": http_status,
                "ack_outcome": ack_outcome,
                "updated_at": updated_at,
                "device_receipt_verified": receipt_verified,
                "wipe_completion_verified": false,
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
        408 | 429 | 500..=599 => "retry",
        _ => "failed",
    }
}

async fn dispatch_claim(db_path: &Path, claim: ClaimedRecovery) -> Result<Value, &'static str> {
    if !config::is_uuid_valid(&claim.account_id) {
        finish_recovery_claim(db_path, &claim, "failed", None, true, None, now())?;
        return Err("invalid_enrollment");
    }
    let current_time = now();
    if claim.delivery_mode == DeliveryMode::BoundedTtl && current_time >= claim.expires_at {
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
                && t.subscription_epoch == claim.subscription_epoch
                && t.grant_revision == claim.grant_revision =>
        {
            t
        }
        Err("db_unavailable") => {
            let retry_at = now().saturating_add(retry_backoff_seconds(claim.attempts));
            let can_retry = claim.attempts < MAX_RECOVERY_ATTEMPTS
                && (claim.delivery_mode == DeliveryMode::UntilReconnect
                    || retry_at < claim.expires_at);
            if can_retry {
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
        _ => {
            finish_recovery_claim(db_path, &claim, "failed", None, true, None, current_time)?;
            return Err("receiver_changed");
        }
    };

    if target.scope == "erase_only" && claim.action != "erase" {
        finish_recovery_claim(db_path, &claim, "failed", None, true, None, now())?;
        return Err("grant_is_erase_only");
    }

    // Strip validated ASCII-space padding before encrypt_padded (Sol fix #4).
    let stripped = match strip_validated_padding(claim.envelope_json.as_bytes()) {
        Ok(s) => s,
        Err(e) => {
            finish_recovery_claim(db_path, &claim, "failed", None, true, None, now())?;
            return Err(e.code());
        }
    };

    let Some(subscription) = target.subscription.as_ref() else {
        // Unlink may have happened after a timed command was queued.
        if claim.delivery_mode == DeliveryMode::BoundedTtl {
            finish_recovery_claim(db_path, &claim, "failed", None, true, None, now())?;
            return Err("messaging_route_unavailable");
        }
        finish_recovery_claim(
            db_path,
            &claim,
            "queued",
            None,
            false,
            Some(now().saturating_add(MAX_RECOVERY_BACKOFF_SECONDS)),
            now(),
        )?;
        return Ok(json!({
            "command_id": claim.command_id,
            "state": "queued",
            "delivery_mode": "until_reconnect",
            "device_receipt_verified": false,
        }));
    };

    let body = match encrypt_recovery_payload(stripped, subscription) {
        Ok(b) => b,
        Err(code) => {
            finish_recovery_claim(db_path, &claim, "failed", None, true, None, now())?;
            return Err(code);
        }
    };

    let expires_opt = match claim.delivery_mode {
        DeliveryMode::BoundedTtl => Some(claim.expires_at),
        DeliveryMode::UntilReconnect => None,
    };

    let url = url::Url::parse(&subscription.endpoint).map_err(|_| "invalid_endpoint")?;
    let db_for_check = db_path.to_path_buf();
    let claim_for_check = claim.clone();
    match post_allowed::post_recovery_encrypted_at(url, body, expires_opt, move || {
        final_send_guard(&db_for_check, &claim_for_check)
    })
    .await
    {
        Ok(Some(response)) => {
            let status = response.status().as_u16();
            let mapped = map_http_status_to_state(status);
            if mapped == "gone" {
                if claim.delivery_mode == DeliveryMode::UntilReconnect {
                    // Wake hint failed with 404/410; keep durable until_reconnect intent intact.
                    finish_recovery_claim(
                        db_path,
                        &claim,
                        "queued",
                        Some(status),
                        false,
                        Some(now().saturating_add(MAX_RECOVERY_BACKOFF_SECONDS)),
                        now(),
                    )?;
                    return Ok(json!({
                        "command_id": claim.command_id,
                        "state": "queued",
                        "http_status": status,
                        "delivery_mode": "until_reconnect",
                        "wake_hint_state": "gone",
                        "device_receipt_verified": false,
                    }));
                }
                let _ = mark_gone_and_stale_if_current(db_path, &claim, status, now())?;
                return Ok(json!({
                    "command_id": claim.command_id,
                    "account_id": claim.account_id,
                    "receiver_id": claim.receiver_id,
                    "expires_at": claim.expires_at,
                    "attempts": claim.attempts,
                    "state": "gone",
                    "http_status": status,
                    "device_receipt_verified": false,
                }));
            }
            if mapped == "retry" {
                let retry_at = now().saturating_add(retry_backoff_seconds(claim.attempts));
                let can_retry = claim.attempts < MAX_RECOVERY_ATTEMPTS
                    && (claim.delivery_mode == DeliveryMode::UntilReconnect
                        || retry_at < claim.expires_at);
                if can_retry {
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
                if claim.delivery_mode == DeliveryMode::UntilReconnect {
                    finish_recovery_claim(
                        db_path,
                        &claim,
                        "queued",
                        Some(status),
                        false,
                        Some(now().saturating_add(MAX_RECOVERY_BACKOFF_SECONDS)),
                        now(),
                    )?;
                    return Ok(json!({
                        "command_id": claim.command_id,
                        "state": "queued",
                        "http_status": status,
                        "delivery_mode": "until_reconnect",
                        "wake_hint_state": "exhausted",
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
            // For until_reconnect, keep durable envelope on wake-hint responses
            // (including accepted_by_provider, provider_rejected, or failed)
            // until device acks, owner cancels, or grant is revoked.
            let (next_state, clear_env) = if claim.delivery_mode == DeliveryMode::UntilReconnect {
                let st = if mapped == "accepted_by_provider" {
                    "accepted_by_provider"
                } else {
                    "queued"
                };
                (st, false)
            } else {
                (mapped, true)
            };
            finish_recovery_claim(
                db_path,
                &claim,
                next_state,
                Some(status),
                clear_env,
                if next_state == "queued" {
                    Some(now().saturating_add(MAX_RECOVERY_BACKOFF_SECONDS))
                } else {
                    None
                },
                now(),
            )?;
            Ok(json!({
                "command_id": claim.command_id,
                "account_id": claim.account_id,
                "receiver_id": claim.receiver_id,
                "action": claim.action,
                "delivery_mode": claim.delivery_mode.as_str(),
                "expires_at": claim.expires_at,
                "attempts": claim.attempts,
                "state": next_state,
                "wake_hint_state": mapped,
                "http_status": status,
                "device_receipt_verified": false,
            }))
        }
        Ok(None) => {
            if claim.delivery_mode == DeliveryMode::UntilReconnect {
                // Route/link changed between lookup and final guard; preserve durable intent.
                finish_recovery_claim(
                    db_path,
                    &claim,
                    "queued",
                    None,
                    false,
                    Some(now().saturating_add(MAX_RECOVERY_BACKOFF_SECONDS)),
                    now(),
                )?;
                return Ok(json!({
                    "command_id": claim.command_id,
                    "state": "queued",
                    "delivery_mode": "until_reconnect",
                    "wake_hint_state": "deferred",
                    "device_receipt_verified": false,
                }));
            }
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
        Err(err)
            if claim.delivery_mode == DeliveryMode::BoundedTtl
                && (err.to_string().contains("expired") || now() >= claim.expires_at) =>
        {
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
            let can_retry = claim.attempts < MAX_RECOVERY_ATTEMPTS
                && (claim.delivery_mode == DeliveryMode::UntilReconnect
                    || retry_at < claim.expires_at);
            if can_retry {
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
            if claim.delivery_mode == DeliveryMode::UntilReconnect {
                finish_recovery_claim(
                    db_path,
                    &claim,
                    "queued",
                    None,
                    false,
                    Some(now().saturating_add(MAX_RECOVERY_BACKOFF_SECONDS)),
                    now(),
                )?;
                return Ok(json!({
                    "command_id": claim.command_id,
                    "state": "queued",
                    "delivery_mode": "until_reconnect",
                    "wake_hint_state": "transport_error",
                    "device_receipt_verified": false,
                }));
            }
            finish_recovery_claim(db_path, &claim, "failed", None, true, None, now())?;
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

/// Public instance label, never a credential. A different database on the
/// configured port must not make this relay report that it can deliver.
pub(crate) fn register_listener(db: &Path) -> Result<String, &'static str> {
    let id = format_uuidv4(&random_uuidv4());
    open_store(db)?
        .connection()
        .execute(
            "INSERT OR REPLACE INTO recovery_listener(id,instance) VALUES(1,?1)",
            [&id],
        )
        .map_err(|_| "db_unavailable")?;
    Ok(id)
}

fn listener_instance(db: &Path) -> Option<String> {
    open_store(db)
        .ok()?
        .connection()
        .query_row(
            "SELECT instance FROM recovery_listener WHERE id=1",
            [],
            |r| r.get(0),
        )
        .ok()
}

pub async fn listener_available() -> bool {
    let Some(port) = config::get_recovery_port() else {
        return false;
    };
    let Some(expected) = listener_instance(Path::new(config::get_db())) else {
        return false;
    };
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(1))
        .build()
    else {
        return false;
    };
    let Ok(response) = client
        .get(format!("http://127.0.0.1:{port}/local/recovery-ready"))
        .send()
        .await
    else {
        return false;
    };
    response.status().is_success()
        && response.content_length() == Some(expected.len() as u64)
        && response.text().await.is_ok_and(|text| text == expected)
}

pub async fn relay_envelope(
    account_id: &str,
    receiver_id: &str,
    payload_bytes: &[u8],
) -> Result<Value, &'static str> {
    let db_path = Path::new(config::get_db());
    let current_time = now();
    let enqueued = enqueue_checked(
        db_path,
        account_id,
        receiver_id,
        payload_bytes,
        current_time,
        listener_available().await,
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
        b64url_encode, encode_payload, generate_keypair, random_uuidv4, sign_command, Action,
        Command, MAX_PLAINTEXT_BYTES,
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

    fn check_phone(
        db: &Path,
        acct: &str,
        recv: &str,
        install: &str,
        seed: &[u8; 32],
        source: CheckSource,
    ) -> Value {
        let nonce = random_uuidv4();
        let msg = encode_check_transcript(
            &parse_uuidv4(acct).unwrap(),
            &parse_uuidv4(recv).unwrap(),
            &parse_uuidv4(install).unwrap(),
            1,
            &nonce,
        );
        let sig = colliesocket_recovery::sign_bytes(seed, &msg).unwrap();
        device_check_pending(
            source,
            db,
            acct,
            recv,
            install,
            1,
            &b64url_encode(&nonce),
            &b64url_encode(&sig),
        )
        .unwrap()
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

    #[test]
    fn local_listener_identity_is_per_database_and_per_start() {
        let (dir, db) = make_test_db("listener");
        let other = dir.join("second.db");
        let id = register_listener(&db).unwrap();
        assert_eq!(listener_instance(&db), Some(id.clone()));
        assert_ne!(register_listener(&other).unwrap(), id);
        assert_ne!(register_listener(&db).unwrap(), id);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn forged_command_rejected_before_enqueue() {
        let (dir, db) = make_test_db("forged");
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        let install = format_uuidv4(&random_uuidv4());
        let (_owner_seed, owner_pk) = generate_keypair();
        let (_dev_seed, dev_pk) = generate_keypair();
        let (wrong_seed, _) = generate_keypair();
        let t0 = 1_766_300_000;

        seed_active_v4_route(&db, &acct, &recv, "gen-1", 1);
        confirm_recovery_grant(
            &db,
            &acct,
            &recv,
            "collieim-android-trailblazer",
            &install,
            1,
            &b64url_encode(&owner_pk),
            &b64url_encode(&dev_pk),
            true,
            true,
            "armed",
            t0,
        )
        .unwrap();

        let cmd = Command::new(
            Action::Lock,
            "collieim-android-trailblazer".to_owned(),
            parse_uuidv4(&install).unwrap(),
            1,
            random_uuidv4(),
            t0,
            t0 + 3600,
        )
        .unwrap();
        let forged = encode_payload(&sign_command(&wrong_seed, &cmd).unwrap()).unwrap();
        assert_eq!(
            enqueue_recovery_envelope(&db, &acct, &recv, &forged, t0).unwrap_err(),
            "invalid_signature"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlink_downgrades_consented_erase_and_never_upgrades_lock_only() {
        let (dir, db) = make_test_db("unlink");
        let acct = format_uuidv4(&random_uuidv4());
        let recv_erase = format_uuidv4(&random_uuidv4());
        let recv_lock = format_uuidv4(&random_uuidv4());
        let install_erase = format_uuidv4(&random_uuidv4());
        let install_lock = format_uuidv4(&random_uuidv4());
        let (seed, pk) = generate_keypair();
        let (dev_seed, dev_pk) = generate_keypair();
        let pk_b64 = b64url_encode(&pk);
        let dev_pk_b64 = b64url_encode(&dev_pk);
        let t0 = 1_766_300_000;

        seed_active_v4_route(&db, &acct, &recv_erase, "gen-1", 1);
        seed_active_v4_route(&db, &acct, &recv_lock, "gen-1", 1);

        // Consented erase-after-unlink device.
        confirm_recovery_grant(
            &db,
            &acct,
            &recv_erase,
            "collieim-android-trailblazer",
            &install_erase,
            1,
            &pk_b64,
            &dev_pk_b64,
            true,
            true,
            "armed",
            t0,
        )
        .unwrap();
        // Lock-only device (no erase, no post-unlink consent).
        confirm_recovery_grant(
            &db,
            &acct,
            &recv_lock,
            "collieim-android-trailblazer",
            &install_lock,
            1,
            &pk_b64,
            &dev_pk_b64,
            false,
            false,
            "armed",
            t0,
        )
        .unwrap();

        check_phone(
            &db,
            &acct,
            &recv_erase,
            &install_erase,
            &dev_seed,
            CheckSource::DeviceListener,
        );
        // Unlink both.
        let r1 = unlink_recovery_grant(&db, &acct, &recv_erase, t0).unwrap();
        assert_eq!(r1["outcome"], "downgraded_to_erase_only");
        let r2 = unlink_recovery_grant(&db, &acct, &recv_lock, t0).unwrap();
        assert_eq!(r2["outcome"], "revoked_no_post_unlink_consent");

        // The messaging route is still present when the CLI runs first.
        // A repeated unlink must not remove the revocation record.
        assert_eq!(
            unlink_recovery_grant(&db, &acct, &recv_lock, t0).unwrap()["outcome"],
            "no_grant"
        );
        assert_eq!(
            confirm_recovery_grant(
                &db,
                &acct,
                &recv_lock,
                "collieim-android-trailblazer",
                &install_lock,
                1,
                &pk_b64,
                &dev_pk_b64,
                false,
                false,
                "armed",
                t0 + 1,
            )
            .unwrap_err(),
            "grant_revoked_replay_rejected"
        );
        assert_eq!(
            lookup_active_v4_receiver(&db, &acct, &recv_lock).unwrap_err(),
            "recovery_not_confirmed"
        );

        // Unlinked consented device rejects lock, accepts until_reconnect erase.
        let lock_cmd = Command::new(
            Action::Lock,
            "collieim-android-trailblazer".to_owned(),
            parse_uuidv4(&install_erase).unwrap(),
            1,
            random_uuidv4(),
            t0,
            t0 + 3600,
        )
        .unwrap();
        let lock_pay = encode_payload(&sign_command(&seed, &lock_cmd).unwrap()).unwrap();
        assert_eq!(
            enqueue_recovery_envelope(&db, &acct, &recv_erase, &lock_pay, t0).unwrap_err(),
            "grant_is_erase_only"
        );

        // A timed erase cannot use the independent reconnect inbox.
        let timed = Command {
            action: Action::Erase,
            ..lock_cmd
        };
        let timed_pay = encode_payload(&sign_command(&seed, &timed).unwrap()).unwrap();
        assert_eq!(
            enqueue_recovery_envelope(&db, &acct, &recv_erase, &timed_pay, t0).unwrap_err(),
            "messaging_route_unavailable"
        );

        let erase_cmd = Command::new_with_mode(
            Action::Erase,
            DeliveryMode::UntilReconnect,
            "collieim-android-trailblazer".to_owned(),
            parse_uuidv4(&install_erase).unwrap(),
            1,
            random_uuidv4(),
            t0,
            0,
        )
        .unwrap();
        let erase_pay = encode_payload(&sign_command(&seed, &erase_cmd).unwrap()).unwrap();
        assert_eq!(
            enqueue_checked(&db, &acct, &recv_erase, &erase_pay, t0, false).unwrap_err(),
            "recovery_listener_unavailable"
        );
        let enq = enqueue_recovery_envelope(&db, &acct, &recv_erase, &erase_pay, t0).unwrap();
        let status = query_grant_status(&db, &acct, &recv_erase).unwrap();
        assert_eq!(status["pending"][0]["command_id"], enq["command_id"]);
        assert_eq!(status["messaging_active"], false);
        assert_eq!(enq["delivery_mode"], "until_reconnect");
        assert_eq!(enq["state"], "queued");

        // Cancellation is best-effort and clears relay envelope.
        let cancel =
            cancel_recovery_command(&db, enq["command_id"].as_str().unwrap(), t0 + 5).unwrap();
        assert_eq!(cancel["cancelled_on_relay"], true);
        assert_eq!(cancel["device_cancelled_verified"], false);

        // Status can expire, but the signed reconnect intent has no expiry.
        let later = t0 + TERMINAL_RETENTION_SECONDS + 6;
        expire_stale_recovery(&db, later).unwrap();
        let store = open_store(&db).unwrap();
        let count: i64 = store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM recovery_commands WHERE command_id = ?1",
                [enq["command_id"].as_str().unwrap()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
        drop(store);
        assert_eq!(
            enqueue_recovery_envelope(&db, &acct, &recv_erase, &erase_pay, later).unwrap_err(),
            "duplicate_command_id"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn padded_3993_bytes_strips_cleanly_before_enqueue_and_rotation_invalidates_queue() {
        let (dir, db) = make_test_db("padrot");
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        let install = format_uuidv4(&random_uuidv4());
        let (seed1, pk1) = generate_keypair();
        let (_seed2, pk2) = generate_keypair();
        let (_dev_seed, dev_pk) = generate_keypair();
        let dev_pk_b64 = b64url_encode(&dev_pk);
        let t0 = now();

        seed_active_v4_route(&db, &acct, &recv, "gen-1", 1);
        let rev1 = confirm_recovery_grant(
            &db,
            &acct,
            &recv,
            "collieim-android-trailblazer",
            &install,
            1,
            &b64url_encode(&pk1),
            &dev_pk_b64,
            true,
            false,
            "armed",
            t0,
        )
        .unwrap();
        assert_eq!(rev1, 1);

        let cmd_id = format_uuidv4(&random_uuidv4());
        let cmd = Command::new(
            Action::Lock,
            "collieim-android-trailblazer".to_owned(),
            parse_uuidv4(&install).unwrap(),
            1,
            parse_uuidv4(&cmd_id).unwrap(),
            t0,
            t0 + 3600,
        )
        .unwrap();
        let mut padded = encode_payload(&sign_command(&seed1, &cmd).unwrap()).unwrap();
        padded.resize(MAX_PLAINTEXT_BYTES, b' ');

        let enq = enqueue_recovery_envelope(&db, &acct, &recv, &padded, t0).unwrap();
        assert_eq!(enq["state"], "queued");

        // Owner key rotation with generation bump invalidates queued command atomically.
        let rev2 = confirm_recovery_grant(
            &db,
            &acct,
            &recv,
            "collieim-android-trailblazer",
            &install,
            2,
            &b64url_encode(&pk2),
            &dev_pk_b64,
            true,
            false,
            "armed",
            t0 + 10,
        )
        .unwrap();
        assert_eq!(rev2, 2);

        let status = query_status(&db, &cmd_id).unwrap();
        assert_eq!(status["state"], "failed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gone_and_stale_transition_is_atomic_and_preserves_rotation() {
        let (dir, db) = make_test_db("gone");
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        let t0 = 1_766_300_000;
        seed_active_v4_route(&db, &acct, &recv, "gen-2", 2);

        let claim = ClaimedRecovery {
            command_id: format_uuidv4(&random_uuidv4()),
            account_id: acct.clone(),
            receiver_id: recv.clone(),
            receiver_generation: "gen-1".to_owned(),
            subscription_epoch: 1,
            grant_revision: 1,
            action: "lock".to_owned(),
            delivery_mode: DeliveryMode::BoundedTtl,
            envelope_json: "{}".to_owned(),
            expires_at: t0 + 3600,
            attempts: 1,
            lease_token: "tok-1".to_owned(),
        };

        // Older gen-1 / epoch 1 must not mark rotated gen-2 / epoch 2 stale.
        assert!(!mark_gone_and_stale_if_current(&db, &claim, 410, t0).unwrap());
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
        let _ = std::fs::remove_dir_all(&dir);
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
    fn unauthenticated_bare_boolean_receipt_rejected() {
        let (dir, db) = make_test_db("bare_rcpt");
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        let install = format_uuidv4(&random_uuidv4());
        let (_seed, pk) = generate_keypair();
        seed_active_v4_route(&db, &acct, &recv, "gen-1", 1);

        let bare = json!({
            "protocol": "remote-control/v1",
            "account_id": acct,
            "receiver_id": recv,
            "product": "collieim-android-trailblazer",
            "installation_id": install,
            "enrollment_generation": 1,
            "controller_public_key": b64url_encode(&pk),
            "erase_allowed": true,
            "erase_after_unlink_consented": true,
            "reachability": "armed",
            "capabilities": ["wake", "test", "status", "remote-control/v1"]
        });
        assert_eq!(
            confirm_recovery_receipt_json(&db, &serde_json::to_vec(&bare).unwrap(), now())
                .unwrap_err(),
            "device_key_required"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn authenticated_receipt_check_ack_survives_route_removal_and_provider_acceptance() {
        let (dir, db) = make_test_db("e2e_check");
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        let sibling_recv = format_uuidv4(&random_uuidv4());
        let install = format_uuidv4(&random_uuidv4());
        let sibling_install = format_uuidv4(&random_uuidv4());
        let (ctrl_seed, ctrl_pk) = generate_keypair();
        let (dev_seed, dev_pk) = generate_keypair();
        let t0 = now();

        seed_active_v4_route(&db, &acct, &recv, "gen-1", 1);
        seed_active_v4_route(&db, &acct, &sibling_recv, "gen-1", 1);

        let sign_receipt = |r_id: &str, inst_id: &str| {
            let transcript = encode_receipt_transcript(
                &parse_uuidv4(&acct).unwrap(),
                &parse_uuidv4(r_id).unwrap(),
                "collieim-android-trailblazer",
                &parse_uuidv4(inst_id).unwrap(),
                1,
                &ctrl_pk,
                true,
                true,
                "armed",
            )
            .unwrap();
            let sig = colliesocket_recovery::sign_bytes(&dev_seed, &transcript).unwrap();
            serde_json::to_vec(&json!({
                "protocol": "remote-control/v1",
                "account_id": acct,
                "receiver_id": r_id,
                "product": "collieim-android-trailblazer",
                "installation_id": inst_id,
                "enrollment_generation": 1,
                "controller_public_key": b64url_encode(&ctrl_pk),
                "device_public_key": b64url_encode(&dev_pk),
                "device_signature": b64url_encode(&sig),
                "erase_allowed": true,
                "erase_after_unlink_consented": true,
                "reachability": "armed",
                "capabilities": ["wake", "test", "status", "remote-control/v1"]
            }))
            .unwrap()
        };

        let signed = String::from_utf8(sign_receipt(&recv, &install)).unwrap();
        let armed = r#""reachability":"armed""#;
        assert!(signed.contains(armed));
        for invalid in [
            signed.replace(&format!("{armed},"), ""),
            signed.replace(armed, r#""reachability":true"#),
            signed.replace(armed, &format!("{armed},{armed}")),
            signed.replace(armed, &format!(r#"{armed},"unexpected":true"#)),
        ] {
            assert_eq!(
                confirm_recovery_receipt_json(&db, invalid.as_bytes(), t0).unwrap_err(),
                "invalid_receipt"
            );
        }
        confirm_recovery_receipt_json(&db, &sign_receipt(&recv, &install), t0).unwrap();
        confirm_recovery_receipt_json(&db, &sign_receipt(&sibling_recv, &sibling_install), t0)
            .unwrap();

        check_phone(
            &db,
            &acct,
            &recv,
            &install,
            &dev_seed,
            CheckSource::DeviceListener,
        );
        // Owner sends until_reconnect erase while linked, then provider accepts (2xx)
        // but push delivery is lost before device receives it.
        let cmd_id = format_uuidv4(&random_uuidv4());
        let erase_cmd = Command::new_with_mode(
            Action::Erase,
            DeliveryMode::UntilReconnect,
            "collieim-android-trailblazer".to_owned(),
            parse_uuidv4(&install).unwrap(),
            1,
            parse_uuidv4(&cmd_id).unwrap(),
            t0,
            0,
        )
        .unwrap();
        let erase_pay = encode_payload(&sign_command(&ctrl_seed, &erase_cmd).unwrap()).unwrap();
        enqueue_recovery_envelope(&db, &acct, &recv, &erase_pay, t0).unwrap();

        // Simulate provider 200 acceptance (still keeping durable envelope for until_reconnect).
        let claim = claim_recovery_by_id(&db, &cmd_id, t0).unwrap().unwrap();
        finish_recovery_claim(
            &db,
            &claim,
            "accepted_by_provider",
            Some(200),
            false,
            None,
            t0,
        )
        .unwrap();

        // Now unlink AND completely remove the messaging route from push_receivers!
        unlink_recovery_grant(&db, &acct, &recv, t0 + 5).unwrap();
        let store = open_store(&db).unwrap();
        store
            .connection()
            .execute(
                "DELETE FROM push_receivers WHERE account_id = ?1 AND receiver_id = ?2",
                params![acct, recv],
            )
            .unwrap();
        drop(store);

        // Device reconnects later (no messaging route, past provider acceptance) and checks in.
        let nonce = random_uuidv4();
        let check_msg = encode_check_transcript(
            &parse_uuidv4(&acct).unwrap(),
            &parse_uuidv4(&recv).unwrap(),
            &parse_uuidv4(&install).unwrap(),
            1,
            &nonce,
        );
        let check_sig = colliesocket_recovery::sign_bytes(&dev_seed, &check_msg).unwrap();
        let checked = device_check_pending(
            CheckSource::DeviceListener,
            &db,
            &acct,
            &recv,
            &install,
            1,
            &b64url_encode(&nonce),
            &b64url_encode(&check_sig),
        )
        .unwrap();
        assert_eq!(checked["pending"], true);
        assert_eq!(checked["command_id"], cmd_id);
        assert_eq!(checked["messaging_access_restored"], false);

        // Sibling sees NO pending erase.
        let sib_msg = encode_check_transcript(
            &parse_uuidv4(&acct).unwrap(),
            &parse_uuidv4(&sibling_recv).unwrap(),
            &parse_uuidv4(&sibling_install).unwrap(),
            1,
            &nonce,
        );
        let sib_sig = colliesocket_recovery::sign_bytes(&dev_seed, &sib_msg).unwrap();
        let sib_checked = device_check_pending(
            CheckSource::DeviceListener,
            &db,
            &acct,
            &sibling_recv,
            &sibling_install,
            1,
            &b64url_encode(&nonce),
            &b64url_encode(&sib_sig),
        )
        .unwrap();
        assert_eq!(sib_checked["pending"], false);

        // Device acks execution -> command clears envelope and cannot replay.
        let ack_msg = encode_ack_transcript(
            &parse_uuidv4(&cmd_id).unwrap(),
            &parse_uuidv4(&install).unwrap(),
            1,
            "erased",
        );
        let ack_sig = colliesocket_recovery::sign_bytes(&dev_seed, &ack_msg).unwrap();
        let acked = device_ack_command(
            &db,
            &cmd_id,
            &install,
            1,
            "erased",
            &b64url_encode(&ack_sig),
            t0 + 20,
        )
        .unwrap();
        assert_eq!(acked["state"], "acked");
        assert_eq!(acked["device_receipt_verified"], true);

        let rechecked = device_check_pending(
            CheckSource::DeviceListener,
            &db,
            &acct,
            &recv,
            &install,
            1,
            &b64url_encode(&nonce),
            &b64url_encode(&check_sig),
        )
        .unwrap();
        assert_eq!(rechecked["pending"], false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scheduler_and_full_day_retry_and_lease_regressions() {
        let (dir, db) = make_test_db("sched_reg");
        let (seed, _pk) = generate_keypair();
        let t0 = now();
        let expires = t0 + colliesocket_recovery::MAX_LIFETIME_SECONDS;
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

        let store = open_store(&db).unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO recovery_commands (
                    command_id, account_id, receiver_id, receiver_generation,
                    subscription_epoch, grant_revision, action, delivery_mode,
                    envelope_json, issued_at, expires_at, attempts, next_attempt_at,
                    lease_until, lease_token, state, http_status, updated_at
                ) VALUES (?1, ?2, ?3, 'gen-1', 1, 1, 'lock', 0, ?4, ?5, ?6, 0, ?5, NULL, NULL, 'queued', NULL, ?5)",
                params![
                    cmd_id,
                    format_uuidv4(&random_uuidv4()),
                    format_uuidv4(&random_uuidv4()),
                    payload,
                    t0,
                    expires
                ],
            )
            .unwrap();
        drop(store);

        let mut clock = t0;
        let mut saw_past_5m = false;
        let mut saw_last_hour = false;
        for attempt in 1..=MAX_RECOVERY_ATTEMPTS {
            let claim = claim_due_recovery(&db, clock).unwrap().unwrap();
            assert_eq!(claim.attempts, attempt);
            assert_eq!(claim.expires_at, expires);
            if clock - t0 > 300 {
                saw_past_5m = true;
            }
            if clock >= expires - 3600 && clock < expires {
                saw_last_hour = true;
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
        assert!(saw_past_5m && saw_last_hour);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn order_a_unlink_and_delete_route_before_enqueue_and_revoke_blocks_replay() {
        let (dir, db) = make_test_db("order_a");
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        let install = format_uuidv4(&random_uuidv4());
        let (ctrl_seed, ctrl_pk) = generate_keypair();
        let (dev_seed, dev_pk) = generate_keypair();
        let t0 = now();

        seed_active_v4_route(&db, &acct, &recv, "gen-1", 1);
        let transcript = encode_receipt_transcript(
            &parse_uuidv4(&acct).unwrap(),
            &parse_uuidv4(&recv).unwrap(),
            "collieim-android-trailblazer",
            &parse_uuidv4(&install).unwrap(),
            1,
            &ctrl_pk,
            true,
            true,
            "armed",
        )
        .unwrap();
        let sig = colliesocket_recovery::sign_bytes(&dev_seed, &transcript).unwrap();
        let receipt_bytes = serde_json::to_vec(&json!({
            "protocol": "remote-control/v1",
            "account_id": acct,
            "receiver_id": recv,
            "product": "collieim-android-trailblazer",
            "installation_id": install,
            "enrollment_generation": 1,
            "controller_public_key": b64url_encode(&ctrl_pk),
            "device_public_key": b64url_encode(&dev_pk),
            "device_signature": b64url_encode(&sig),
            "erase_allowed": true,
            "erase_after_unlink_consented": true,
            "reachability": "armed",
            "capabilities": ["wake", "test", "status", "remote-control/v1"]
        }))
        .unwrap();
        confirm_recovery_receipt_json(&db, &receipt_bytes, t0).unwrap();

        check_phone(
            &db,
            &acct,
            &recv,
            &install,
            &dev_seed,
            CheckSource::DeviceListener,
        );
        // Order A: unlink AND delete messaging route FIRST (while offline).
        unlink_recovery_grant(&db, &acct, &recv, t0 + 1).unwrap();
        let store = open_store(&db).unwrap();
        store
            .connection()
            .execute(
                "DELETE FROM push_receivers WHERE account_id = ?1 AND receiver_id = ?2",
                params![acct, recv],
            )
            .unwrap();
        drop(store);

        // THEN owner sends until_reconnect erase AFTER route is gone.
        let cmd_id = format_uuidv4(&random_uuidv4());
        let cmd = Command::new_with_mode(
            Action::Erase,
            DeliveryMode::UntilReconnect,
            "collieim-android-trailblazer".to_owned(),
            parse_uuidv4(&install).unwrap(),
            1,
            parse_uuidv4(&cmd_id).unwrap(),
            t0 + 2,
            0,
        )
        .unwrap();
        let pay = encode_payload(&sign_command(&ctrl_seed, &cmd).unwrap()).unwrap();
        let enq = enqueue_recovery_envelope(&db, &acct, &recv, &pay, t0 + 2).unwrap();
        assert_eq!(enq["state"], "queued");

        // Device reconnects and fetches pending erase via authenticated check.
        let nonce = random_uuidv4();
        let check_msg = encode_check_transcript(
            &parse_uuidv4(&acct).unwrap(),
            &parse_uuidv4(&recv).unwrap(),
            &parse_uuidv4(&install).unwrap(),
            1,
            &nonce,
        );
        let check_sig = colliesocket_recovery::sign_bytes(&dev_seed, &check_msg).unwrap();
        let checked = device_check_pending(
            CheckSource::DeviceListener,
            &db,
            &acct,
            &recv,
            &install,
            1,
            &b64url_encode(&nonce),
            &b64url_encode(&check_sig),
        )
        .unwrap();
        assert_eq!(checked["pending"], true);
        assert_eq!(checked["command_id"], cmd_id);

        // Revoke grant -> replay of the exact same signed receipt must be rejected!
        revoke_recovery_grant(&db, &acct, &recv, t0 + 3).unwrap();
        seed_active_v4_route(&db, &acct, &recv, "gen-1", 2);
        assert_eq!(
            confirm_recovery_receipt_json(&db, &receipt_bytes, t0 + 4).unwrap_err(),
            "grant_revoked_replay_rejected"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn incompatible_dev_schema_fails_closed_without_data_loss() {
        let dir = std::env::temp_dir().join(format!(
            "colliesocket-rc-compat-{}",
            format_uuidv4(&random_uuidv4())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let db = dir.join("old.db");
        let store = PushStore::open(&db).unwrap();
        store
            .connection()
            .execute_batch(
                "CREATE TABLE recovery_grants(account_id TEXT PRIMARY KEY, legacy_col TEXT);
                 INSERT INTO recovery_grants VALUES ('keep-me', 'data');",
            )
            .unwrap();
        drop(store);

        assert_eq!(open_store(&db).err(), Some("incompatible_recovery_schema"));

        // Existing row must remain untouched.
        let store = PushStore::open(&db).unwrap();
        let val: String = store
            .connection()
            .query_row(
                "SELECT legacy_col FROM recovery_grants WHERE account_id = 'keep-me'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(val, "data");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ack_rejects_invalid_outcome_and_terminal_overwrite_and_reports_wipe_unverified() {
        let (dir, db) = make_test_db("ack_guard");
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        let install = format_uuidv4(&random_uuidv4());
        let (ctrl_seed, ctrl_pk) = generate_keypair();
        let (dev_seed, dev_pk) = generate_keypair();
        let t0 = now();

        seed_active_v4_route(&db, &acct, &recv, "gen-1", 1);
        let rcpt_msg = encode_receipt_transcript(
            &parse_uuidv4(&acct).unwrap(),
            &parse_uuidv4(&recv).unwrap(),
            "collieim-android-trailblazer",
            &parse_uuidv4(&install).unwrap(),
            1,
            &ctrl_pk,
            true,
            true,
            "armed",
        )
        .unwrap();
        let rcpt_sig = colliesocket_recovery::sign_bytes(&dev_seed, &rcpt_msg).unwrap();
        let rcpt = serde_json::to_vec(&json!({
            "protocol": "remote-control/v1",
            "account_id": acct,
            "receiver_id": recv,
            "product": "collieim-android-trailblazer",
            "installation_id": install,
            "enrollment_generation": 1,
            "controller_public_key": b64url_encode(&ctrl_pk),
            "device_public_key": b64url_encode(&dev_pk),
            "device_signature": b64url_encode(&rcpt_sig),
            "erase_allowed": true,
            "erase_after_unlink_consented": true,
            "reachability": "armed",
            "capabilities": ["wake", "test", "status", "remote-control/v1"]
        }))
        .unwrap();
        confirm_recovery_receipt_json(&db, &rcpt, t0).unwrap();

        check_phone(
            &db,
            &acct,
            &recv,
            &install,
            &dev_seed,
            CheckSource::DeviceListener,
        );
        let cmd_id = format_uuidv4(&random_uuidv4());
        let cmd = Command::new_with_mode(
            Action::Erase,
            DeliveryMode::UntilReconnect,
            "collieim-android-trailblazer".to_owned(),
            parse_uuidv4(&install).unwrap(),
            1,
            parse_uuidv4(&cmd_id).unwrap(),
            t0,
            0,
        )
        .unwrap();
        let pay = encode_payload(&sign_command(&ctrl_seed, &cmd).unwrap()).unwrap();
        enqueue_recovery_envelope(&db, &acct, &recv, &pay, t0).unwrap();

        // Invalid outcome rejected.
        let bad_sig = colliesocket_recovery::sign_bytes(
            &dev_seed,
            &encode_ack_transcript(
                &parse_uuidv4(&cmd_id).unwrap(),
                &parse_uuidv4(&install).unwrap(),
                1,
                "magic",
            ),
        )
        .unwrap();
        assert_eq!(
            device_ack_command(
                &db,
                &cmd_id,
                &install,
                1,
                "magic",
                &b64url_encode(&bad_sig),
                t0 + 1
            )
            .unwrap_err(),
            "invalid_ack_outcome"
        );

        // Cancel first, then ACK must NOT overwrite terminal cancelled state.
        cancel_recovery_command(&db, &cmd_id, t0 + 2).unwrap();
        let ok_sig = colliesocket_recovery::sign_bytes(
            &dev_seed,
            &encode_ack_transcript(
                &parse_uuidv4(&cmd_id).unwrap(),
                &parse_uuidv4(&install).unwrap(),
                1,
                "erased",
            ),
        )
        .unwrap();
        assert_eq!(
            device_ack_command(
                &db,
                &cmd_id,
                &install,
                1,
                "erased",
                &b64url_encode(&ok_sig),
                t0 + 3
            )
            .unwrap_err(),
            "command_already_terminal"
        );

        // Ordinary revoke_receiver downgrades consented grant automatically (no manual unlink-grant).
        let mut store = PushStore::open(&db).unwrap();
        assert!(store.revoke_receiver(&acct, &recv).unwrap());
        drop(store);
        assert_eq!(
            confirm_recovery_receipt_json(&db, &rcpt, t0 + 4).unwrap_err(),
            "receiver_not_active_v4"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn same_generation_device_install_or_consent_change_is_rejected() {
        let (dir, db) = make_test_db("samegen");
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        let install1 = format_uuidv4(&random_uuidv4());
        let install2 = format_uuidv4(&random_uuidv4());
        let (_ctrl_seed, ctrl_pk) = generate_keypair();
        let (_dev_seed1, dev_pk1) = generate_keypair();
        let (_dev_seed2, dev_pk2) = generate_keypair();
        let ctrl_b64 = b64url_encode(&ctrl_pk);
        let dev1_b64 = b64url_encode(&dev_pk1);
        let dev2_b64 = b64url_encode(&dev_pk2);
        let t0 = now();

        seed_active_v4_route(&db, &acct, &recv, "gen-1", 1);
        confirm_recovery_grant(
            &db,
            &acct,
            &recv,
            "collieim-android-trailblazer",
            &install1,
            1,
            &ctrl_b64,
            &dev1_b64,
            true,
            false,
            "armed",
            t0,
        )
        .unwrap();

        // Same generation with changed device key -> rejected.
        assert_eq!(
            confirm_recovery_grant(
                &db,
                &acct,
                &recv,
                "collieim-android-trailblazer",
                &install1,
                1,
                &ctrl_b64,
                &dev2_b64,
                true,
                false,
                "armed",
                t0 + 1,
            )
            .unwrap_err(),
            "grant_change_requires_new_generation"
        );

        // Same generation with changed installation_id -> rejected.
        assert_eq!(
            confirm_recovery_grant(
                &db,
                &acct,
                &recv,
                "collieim-android-trailblazer",
                &install2,
                1,
                &ctrl_b64,
                &dev1_b64,
                true,
                false,
                "armed",
                t0 + 1,
            )
            .unwrap_err(),
            "grant_change_requires_new_generation"
        );

        // Same generation with changed consent flag -> rejected.
        assert_eq!(
            confirm_recovery_grant(
                &db,
                &acct,
                &recv,
                "collieim-android-trailblazer",
                &install1,
                1,
                &ctrl_b64,
                &dev1_b64,
                true,
                true,
                "armed",
                t0 + 1,
            )
            .unwrap_err(),
            "grant_change_requires_new_generation"
        );

        // Incrementing generation succeeds and bumps grant_revision to 2.
        let rev2 = confirm_recovery_grant(
            &db,
            &acct,
            &recv,
            "collieim-android-trailblazer",
            &install1,
            2,
            &ctrl_b64,
            &dev1_b64,
            true,
            true,
            "armed",
            t0 + 2,
        )
        .unwrap();
        assert_eq!(rev2, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reimport_generation_mismatch_rejected_and_refresh_updates_binding() {
        let (dir, db) = make_test_db("reimp");
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        let install = format_uuidv4(&random_uuidv4());
        let (_ctrl_seed, ctrl_pk) = generate_keypair();
        let (_dev_seed, dev_pk) = generate_keypair();
        let t0 = now();

        seed_active_v4_route(&db, &acct, &recv, "gen-1", 1);
        confirm_recovery_grant(
            &db,
            &acct,
            &recv,
            "collieim-android-trailblazer",
            &install,
            1,
            &b64url_encode(&ctrl_pk),
            &b64url_encode(&dev_pk),
            true,
            true,
            "armed",
            t0,
        )
        .unwrap();

        let refresh = |previous, next, epoch| {
            seed_active_v4_route(&db, &acct, &recv, next, epoch);
            let mut store = open_store(&db).unwrap();
            let tx = store.connection_mut().transaction().unwrap();
            refresh_grant_binding_in_tx(&tx, &acct, &recv, previous, next, epoch).unwrap();
            tx.commit().unwrap();
        };
        refresh(("gen-1", 1), "gen-2", 2);
        let target = lookup_active_v4_receiver(&db, &acct, &recv).unwrap();
        assert_eq!(target.generation, "gen-2");
        assert_eq!(target.subscription_epoch, 2);

        // A replacement can authenticate its own refresh, but cannot move the old grant.
        seed_active_v4_route(&db, &acct, &recv, "gen-reimport", 2);
        assert_eq!(
            lookup_active_v4_receiver(&db, &acct, &recv).unwrap_err(),
            "receiver_generation_mismatch"
        );
        refresh(("gen-reimport", 2), "gen-next", 3);
        assert_eq!(
            lookup_active_v4_receiver(&db, &acct, &recv).unwrap_err(),
            "receiver_generation_mismatch"
        );

        // Unlinked grant never forwards to a replacement active route.
        unlink_recovery_grant(&db, &acct, &recv, t0 + 1).unwrap();
        seed_active_v4_route(&db, &acct, &recv, "gen-replacement", 3);
        let unlinked_target = lookup_active_v4_receiver(&db, &acct, &recv).unwrap();
        assert!(unlinked_target.subscription.is_none());
        assert_eq!(unlinked_target.generation, "gen-2");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn until_reconnect_requires_armed_reachability() {
        let (dir, db) = make_test_db("reach");
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        let install = format_uuidv4(&random_uuidv4());
        let (ctrl_seed, ctrl_pk) = generate_keypair();
        let (dev_seed, dev_pk) = generate_keypair();
        let t0 = now();

        seed_active_v4_route(&db, &acct, &recv, "gen-1", 1);
        confirm_recovery_grant(
            &db,
            &acct,
            &recv,
            "collieim-android-trailblazer",
            &install,
            1,
            &b64url_encode(&ctrl_pk),
            &b64url_encode(&dev_pk),
            true,
            true,
            "armed",
            t0,
        )
        .unwrap();
        let erase_cmd = Command::new_with_mode(
            Action::Erase,
            DeliveryMode::UntilReconnect,
            "collieim-android-trailblazer".to_owned(),
            parse_uuidv4(&install).unwrap(),
            1,
            random_uuidv4(),
            t0,
            0,
        )
        .unwrap();
        let pay = encode_payload(&sign_command(&ctrl_seed, &erase_cmd).unwrap()).unwrap();
        assert_eq!(
            enqueue_recovery_envelope(&db, &acct, &recv, &pay, t0).unwrap_err(),
            "reachability_not_armed"
        );
        assert_eq!(
            check_phone(
                &db,
                &acct,
                &recv,
                &install,
                &dev_seed,
                CheckSource::LocalCli
            )["reachability"],
            "unreachable"
        );
        assert_eq!(
            check_phone(
                &db,
                &acct,
                &recv,
                &install,
                &dev_seed,
                CheckSource::DeviceListener
            )["reachability"],
            "armed"
        );
        enqueue_recovery_envelope(&db, &acct, &recv, &pay, t0).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn authenticated_refresh_preserves_pending_command_and_reimport_retires_it() {
        let (dir, db) = make_test_db("ref_pend");
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        let install = format_uuidv4(&random_uuidv4());
        let (ctrl_seed, ctrl_pk) = generate_keypair();
        let (dev_seed, dev_pk) = generate_keypair();
        let t0 = now();

        seed_active_v4_route(&db, &acct, &recv, "gen-1", 1);
        confirm_recovery_grant(
            &db,
            &acct,
            &recv,
            "collieim-android-trailblazer",
            &install,
            1,
            &b64url_encode(&ctrl_pk),
            &b64url_encode(&dev_pk),
            true,
            true,
            "armed",
            t0,
        )
        .unwrap();

        check_phone(
            &db,
            &acct,
            &recv,
            &install,
            &dev_seed,
            CheckSource::DeviceListener,
        );
        let cmd_id = format_uuidv4(&random_uuidv4());
        let cmd = Command::new_with_mode(
            Action::Erase,
            DeliveryMode::UntilReconnect,
            "collieim-android-trailblazer".to_owned(),
            parse_uuidv4(&install).unwrap(),
            1,
            parse_uuidv4(&cmd_id).unwrap(),
            t0,
            0,
        )
        .unwrap();
        let pay = encode_payload(&sign_command(&ctrl_seed, &cmd).unwrap()).unwrap();
        enqueue_recovery_envelope(&db, &acct, &recv, &pay, t0).unwrap();

        // Authenticated refresh updates BOTH grant and pending queued command atomically.
        seed_active_v4_route(&db, &acct, &recv, "gen-refreshed", 2);
        let mut store = open_store(&db).unwrap();
        let tx = store.connection_mut().transaction().unwrap();
        refresh_grant_binding_in_tx(&tx, &acct, &recv, ("gen-1", 1), "gen-refreshed", 2).unwrap();
        tx.commit().unwrap();
        drop(store);

        let claim = claim_recovery_by_id(&db, &cmd_id, t0 + 1).unwrap().unwrap();
        assert_eq!(claim.receiver_generation, "gen-refreshed");
        assert_eq!(claim.subscription_epoch, 2);

        // Replacement import atomically retires the grant and invalidates pending commands.
        let mut store = open_store(&db).unwrap();
        let tx = store.connection_mut().transaction().unwrap();
        retire_grant_on_reimport_in_tx(&tx, &acct, &recv, t0 + 2).unwrap();
        tx.commit().unwrap();
        drop(store);

        assert_eq!(
            lookup_active_v4_receiver(&db, &acct, &recv).unwrap_err(),
            "recovery_not_confirmed"
        );
        assert_eq!(query_status(&db, &cmd_id).unwrap()["state"], "failed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ack_rejects_wrong_action_outcome_and_persists_outcome_in_status() {
        let (dir, db) = make_test_db("ack_act");
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        let install = format_uuidv4(&random_uuidv4());
        let (ctrl_seed, ctrl_pk) = generate_keypair();
        let (dev_seed, dev_pk) = generate_keypair();
        let t0 = now();

        seed_active_v4_route(&db, &acct, &recv, "gen-1", 1);
        confirm_recovery_grant(
            &db,
            &acct,
            &recv,
            "collieim-android-trailblazer",
            &install,
            1,
            &b64url_encode(&ctrl_pk),
            &b64url_encode(&dev_pk),
            true,
            true,
            "armed",
            t0,
        )
        .unwrap();

        check_phone(
            &db,
            &acct,
            &recv,
            &install,
            &dev_seed,
            CheckSource::DeviceListener,
        );
        let cmd_id = format_uuidv4(&random_uuidv4());
        let cmd = Command::new_with_mode(
            Action::Erase,
            DeliveryMode::UntilReconnect,
            "collieim-android-trailblazer".to_owned(),
            parse_uuidv4(&install).unwrap(),
            1,
            parse_uuidv4(&cmd_id).unwrap(),
            t0,
            0,
        )
        .unwrap();
        let pay = encode_payload(&sign_command(&ctrl_seed, &cmd).unwrap()).unwrap();
        enqueue_recovery_envelope(&db, &acct, &recv, &pay, t0).unwrap();

        let wrong_sig = colliesocket_recovery::sign_bytes(
            &dev_seed,
            &encode_ack_transcript(
                &parse_uuidv4(&cmd_id).unwrap(),
                &parse_uuidv4(&install).unwrap(),
                1,
                "locked",
            ),
        )
        .unwrap();
        assert_eq!(
            device_ack_command(
                &db,
                &cmd_id,
                &install,
                1,
                "locked",
                &b64url_encode(&wrong_sig),
                t0 + 1
            )
            .unwrap_err(),
            "ack_outcome_action_mismatch"
        );

        let ok_sig = colliesocket_recovery::sign_bytes(
            &dev_seed,
            &encode_ack_transcript(
                &parse_uuidv4(&cmd_id).unwrap(),
                &parse_uuidv4(&install).unwrap(),
                1,
                "erased",
            ),
        )
        .unwrap();
        device_ack_command(
            &db,
            &cmd_id,
            &install,
            1,
            "erased",
            &b64url_encode(&ok_sig),
            t0 + 2,
        )
        .unwrap();
        let status = query_status(&db, &cmd_id).unwrap();
        assert_eq!(status["state"], "acked");
        assert_eq!(status["ack_outcome"], "erased");
        assert_eq!(status["device_receipt_verified"], true);
        assert_eq!(status["wipe_completion_verified"], false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn same_generation_reachability_change_is_rejected() {
        let (dir, db) = make_test_db("reach_chg");
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        let install = format_uuidv4(&random_uuidv4());
        let (_ctrl_seed, ctrl_pk) = generate_keypair();
        let (dev_seed, dev_pk) = generate_keypair();
        let t0 = now();

        seed_active_v4_route(&db, &acct, &recv, "gen-1", 1);
        let confirm = |generation, declared| {
            confirm_recovery_grant(
                &db,
                &acct,
                &recv,
                "collieim-android-trailblazer",
                &install,
                generation,
                &b64url_encode(&ctrl_pk),
                &b64url_encode(&dev_pk),
                true,
                true,
                declared,
                t0,
            )
        };
        let first = confirm(1, "unreachable").unwrap();
        assert_eq!(
            confirm(1, "armed").unwrap_err(),
            "grant_change_requires_new_generation"
        );
        check_phone(
            &db,
            &acct,
            &recv,
            &install,
            &dev_seed,
            CheckSource::DeviceListener,
        );
        assert_eq!(confirm(1, "unreachable").unwrap(), first);
        assert_eq!(
            lookup_active_v4_receiver(&db, &acct, &recv)
                .unwrap()
                .reachability,
            "armed"
        );
        assert!(confirm(2, "unreachable").unwrap() > first);
        assert_eq!(
            lookup_active_v4_receiver(&db, &acct, &recv)
                .unwrap()
                .reachability,
            "unreachable"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn claim_then_refresh_then_late_failure_leaves_pending_command_intact() {
        let (dir, db) = make_test_db("fence");
        let acct = format_uuidv4(&random_uuidv4());
        let recv = format_uuidv4(&random_uuidv4());
        let install = format_uuidv4(&random_uuidv4());
        let (ctrl_seed, ctrl_pk) = generate_keypair();
        let (dev_seed, dev_pk) = generate_keypair();
        let t0 = now();

        seed_active_v4_route(&db, &acct, &recv, "gen-1", 1);
        confirm_recovery_grant(
            &db,
            &acct,
            &recv,
            "collieim-android-trailblazer",
            &install,
            1,
            &b64url_encode(&ctrl_pk),
            &b64url_encode(&dev_pk),
            true,
            true,
            "armed",
            t0,
        )
        .unwrap();

        check_phone(
            &db,
            &acct,
            &recv,
            &install,
            &dev_seed,
            CheckSource::DeviceListener,
        );
        let cmd_id = format_uuidv4(&random_uuidv4());
        let cmd = Command::new_with_mode(
            Action::Erase,
            DeliveryMode::UntilReconnect,
            "collieim-android-trailblazer".to_owned(),
            parse_uuidv4(&install).unwrap(),
            1,
            parse_uuidv4(&cmd_id).unwrap(),
            t0,
            0,
        )
        .unwrap();
        let pay = encode_payload(&sign_command(&ctrl_seed, &cmd).unwrap()).unwrap();
        enqueue_recovery_envelope(&db, &acct, &recv, &pay, t0).unwrap();

        // Worker claims command against old gen-1 / epoch 1.
        let stale_claim = claim_recovery_by_id(&db, &cmd_id, t0).unwrap().unwrap();
        assert_eq!(stale_claim.receiver_generation, "gen-1");

        // Authenticated refresh runs concurrently -> bumps binding AND clears stale lease.
        seed_active_v4_route(&db, &acct, &recv, "gen-2", 2);
        let mut store = open_store(&db).unwrap();
        let tx = store.connection_mut().transaction().unwrap();
        refresh_grant_binding_in_tx(&tx, &acct, &recv, ("gen-1", 1), "gen-2", 2).unwrap();
        tx.commit().unwrap();
        drop(store);

        // Late failure from stale worker MUST NOT clear or fail the refreshed pending command.
        finish_recovery_claim(&db, &stale_claim, "failed", None, true, None, t0 + 1).unwrap();

        let status = query_status(&db, &cmd_id).unwrap();
        assert_eq!(status["state"], "queued");
        let fresh_claim = claim_recovery_by_id(&db, &cmd_id, t0 + 2).unwrap().unwrap();
        assert_eq!(fresh_claim.receiver_generation, "gen-2");
        assert_eq!(fresh_claim.subscription_epoch, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn grant_status_is_per_target_so_phone_a_never_arms_phone_b() {
        let (dir, db) = make_test_db("two_tgt");
        let acct = format_uuidv4(&random_uuidv4());
        let recv_a = format_uuidv4(&random_uuidv4());
        let recv_b = format_uuidv4(&random_uuidv4());
        let inst_a = format_uuidv4(&random_uuidv4());
        let inst_b = format_uuidv4(&random_uuidv4());
        let (_ctrl_seed, ctrl_pk) = generate_keypair();
        let (dev_seed_a, dev_pk_a) = generate_keypair();
        let (_dev_seed_b, dev_pk_b) = generate_keypair();
        let t0 = now();

        seed_active_v4_route(&db, &acct, &recv_a, "gen-1", 1);
        seed_active_v4_route(&db, &acct, &recv_b, "gen-1", 1);
        confirm_recovery_grant(
            &db,
            &acct,
            &recv_a,
            "collieim-android-trailblazer",
            &inst_a,
            1,
            &b64url_encode(&ctrl_pk),
            &b64url_encode(&dev_pk_a),
            true,
            true,
            "unreachable",
            t0,
        )
        .unwrap();
        confirm_recovery_grant(
            &db,
            &acct,
            &recv_b,
            "collieim-android-trailblazer",
            &inst_b,
            1,
            &b64url_encode(&ctrl_pk),
            &b64url_encode(&dev_pk_b),
            true,
            true,
            "unreachable",
            t0,
        )
        .unwrap();

        // Phone A completes an authenticated check-pending round trip.
        let nonce = random_uuidv4();
        let check_msg = encode_check_transcript(
            &parse_uuidv4(&acct).unwrap(),
            &parse_uuidv4(&recv_a).unwrap(),
            &parse_uuidv4(&inst_a).unwrap(),
            1,
            &nonce,
        );
        let sig_a = colliesocket_recovery::sign_bytes(&dev_seed_a, &check_msg).unwrap();
        device_check_pending(
            CheckSource::DeviceListener,
            &db,
            &acct,
            &recv_a,
            &inst_a,
            1,
            &b64url_encode(&nonce),
            &b64url_encode(&sig_a),
        )
        .unwrap();

        let status_a = query_grant_status(&db, &acct, &recv_a).unwrap();
        let status_b = query_grant_status(&db, &acct, &recv_b).unwrap();
        assert_eq!(status_a["reachability"], "armed");
        assert_eq!(status_b["reachability"], "unreachable");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
