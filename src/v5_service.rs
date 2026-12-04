//! In-memory v5 bridge leases. No v5 registration is written to SQLite.
use crate::v5::{Handle, WakeKind};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use colliesocket_push::SubscriptionKeys;
use openssl::{hash::MessageDigest, memcmp, pkey::PKey, sign::Signer};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

static REGISTRY: OnceLock<Arc<Registry>> = OnceLock::new();
pub fn install_global(registry: Arc<Registry>) -> Result<(), &'static str> {
    REGISTRY.set(registry).map_err(|_| "state_unavailable")
}
pub fn global() -> Option<&'static Arc<Registry>> {
    REGISTRY.get()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Import {
    handle: String,
    account_id: String,
    device_id: u32,
    password: String,
    endpoint: String,
    p256dh: String,
    auth: String,
    wake_key: String,
    lease_key: String,
    epoch: u64,
    sequence: u64,
    ttl: u32,
}
#[derive(Clone)]
pub struct Route {
    pub handle: Handle,
    pub generation: u64,
    pub account_id: String,
    pub device_id: u32,
    pub password: String,
    pub endpoint: String,
    pub keys: SubscriptionKeys,
    pub wake_key: [u8; 32],
    pub expires: Instant,
}
struct Record {
    auth_key: [u8; 32],
    epoch: u64,
    sequence: u64,
    route: Option<Route>,
}
const MAX_KEY_HISTORY: usize = 1_048_576;
const MAX_KEY_HISTORY_PER_HANDLE: usize = 4096;
struct KeyHistory {
    wakes: HashSet<[u8; 32]>,
    leases: HashMap<[u8; 32], Handle>,
    counts: HashMap<Handle, usize>,
    limit: usize,
    per_handle_limit: usize,
}
impl KeyHistory {
    fn new(limit: usize, per_handle_limit: usize) -> Self {
        Self {
            wakes: HashSet::new(),
            leases: HashMap::new(),
            counts: HashMap::new(),
            limit,
            per_handle_limit,
        }
    }
    fn register(
        &mut self,
        handle: Handle,
        wake: [u8; 32],
        lease: [u8; 32],
    ) -> Result<(), &'static str> {
        if wake == lease
            || self.wakes.contains(&wake)
            || self.wakes.contains(&lease)
            || self.leases.contains_key(&wake)
            || self
                .leases
                .get(&lease)
                .is_some_and(|owner| *owner != handle)
        {
            return Err("invalid_lease");
        }
        let additional = 1 + usize::from(!self.leases.contains_key(&lease));
        let handle_count = self.counts.get(&handle).copied().unwrap_or(0);
        if handle_count.saturating_add(additional) > self.per_handle_limit {
            return Err("state_unavailable");
        }
        if self
            .wakes
            .len()
            .saturating_add(self.leases.len())
            .saturating_add(additional)
            > self.limit
        {
            return Err("state_unavailable");
        }
        self.wakes.insert(wake);
        self.leases.insert(lease, handle);
        self.counts.insert(handle, handle_count + additional);
        Ok(())
    }
}
struct Records {
    entries: HashMap<Handle, Record>,
    keys: KeyHistory,
    generation: u64,
}
pub struct Registry {
    boot: [u8; 32],
    key: [u8; 32],
    min_epoch: u64,
    // Keep the database flock held until the v5 server exits.
    _exclusive_lock: Option<std::fs::File>,
    records: Mutex<Records>,
}
/// Linux flock is independent of SQLite's fcntl locks. Holding it on the
/// already protected database inode prevents two v5 servers from using
/// different in-memory floors against the same database.
#[cfg(target_os = "linux")]
pub fn acquire_exclusive_lock(path: &std::path::Path) -> Result<std::fs::File, &'static str> {
    use std::os::fd::AsRawFd;
    let file = crate::push_store::protected_state_file(path, true)
        .map_err(|_| "state_unavailable")?
        .ok_or("state_unavailable")?;
    // SAFETY: the File owns a valid descriptor for this call and is retained
    // by the registry for the entire server lifetime.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("v5_already_running");
    }
    Ok(file)
}
#[cfg(not(target_os = "linux"))]
pub fn acquire_exclusive_lock(_: &std::path::Path) -> Result<std::fs::File, &'static str> {
    Err("v5_lock_unsupported")
}

/// Persist one server-wide floor, never individual accounts or leases. A
/// lower operator value fails closed; restoring an older DB is outside this
/// protection and requires an external rollback-resistant authority.
pub fn enforce_epoch_floor(
    db: &mut rusqlite::Connection,
    requested: u64,
) -> Result<u64, &'static str> {
    use rusqlite::{params, OptionalExtension, TransactionBehavior};
    let value = i64::try_from(requested).map_err(|_| "invalid_v5_epoch")?;
    if value <= 0 {
        return Err("invalid_v5_epoch");
    }
    db.pragma_update(None, "synchronous", "FULL")
        .map_err(|_| "state_unavailable")?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| "state_unavailable")?;
    tx.execute_batch("CREATE TABLE IF NOT EXISTS v5_epoch_floor (id INTEGER PRIMARY KEY CHECK(id=1), floor INTEGER NOT NULL CHECK(floor>0))").map_err(|_| "state_unavailable")?;
    let old: Option<i64> = tx
        .query_row("SELECT floor FROM v5_epoch_floor WHERE id=1", [], |row| {
            row.get(0)
        })
        .optional()
        .map_err(|_| "state_unavailable")?;
    if old.is_some_and(|floor| floor <= 0 || floor > value) {
        return Err("invalid_v5_epoch");
    }
    tx.execute("INSERT INTO v5_epoch_floor(id, floor) VALUES(1, ?1) ON CONFLICT(id) DO UPDATE SET floor=excluded.floor", params![value]).map_err(|_| "state_unavailable")?;
    tx.commit().map_err(|_| "state_unavailable")?;
    Ok(requested)
}
fn decode32(s: &str) -> Option<[u8; 32]> {
    let v = URL_SAFE_NO_PAD.decode(s).ok()?;
    if URL_SAFE_NO_PAD.encode(&v) != s {
        return None;
    }
    v.try_into().ok()
}
fn sign(key: &[u8; 32], boot: &[u8; 32], bytes: &[u8]) -> Result<[u8; 32], &'static str> {
    let pkey = PKey::hmac(key).map_err(|_| "state_unavailable")?;
    let mut signer =
        Signer::new(MessageDigest::sha256(), &pkey).map_err(|_| "state_unavailable")?;
    for value in [b"CollieSocket-v5-lease".as_slice(), boot, bytes] {
        signer.update(value).map_err(|_| "state_unavailable")?;
    }
    signer
        .sign_to_vec()
        .map_err(|_| "state_unavailable")?
        .try_into()
        .map_err(|_| "state_unavailable")
}
impl Registry {
    pub fn new(
        key: [u8; 32],
        min_epoch: u64,
        exclusive_lock: Option<std::fs::File>,
    ) -> Result<Self, &'static str> {
        if min_epoch == 0 {
            return Err("invalid_v5_epoch");
        }
        let mut boot = [0; 32];
        openssl::rand::rand_bytes(&mut boot).map_err(|_| "state_unavailable")?;
        Ok(Self {
            boot,
            key,
            min_epoch,
            _exclusive_lock: exclusive_lock,
            records: Mutex::new(Records {
                entries: HashMap::new(),
                keys: KeyHistory::new(MAX_KEY_HISTORY, MAX_KEY_HISTORY_PER_HANDLE),
                generation: 0,
            }),
        })
    }
    pub fn min_epoch(&self) -> u64 {
        self.min_epoch
    }
    pub fn boot(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.boot)
    }
    pub async fn import(&self, request: &[u8]) -> Result<(), &'static str> {
        if request.len() <= 32 || request.len() > 8192 {
            return Err("invalid_lease");
        }
        let (mac, bytes) = request.split_at(32);
        let import: Import = serde_json::from_slice(bytes).map_err(|_| "invalid_lease")?;
        let handle = Handle(decode32(&import.handle).ok_or("invalid_lease")?);
        let wake_key = decode32(&import.wake_key).ok_or("invalid_lease")?;
        let lease_key = decode32(&import.lease_key).ok_or("invalid_lease")?;
        {
            let records = self.records.lock().map_err(|_| "state_unavailable")?;
            let auth = records
                .entries
                .get(&handle)
                .map(|record| &record.auth_key)
                .unwrap_or(&self.key);
            if !memcmp::eq(mac, &sign(auth, &self.boot, bytes)?) {
                return Err("invalid_lease");
            }
        }
        if !crate::push_store::canonical_uuid(&import.account_id, false)
            || !crate::config::is_uuid_valid(&import.account_id)
            || import.device_id == 0
            || import.password.is_empty()
            || import.password.len() > 256
            || !import.password.bytes().all(|b| (33..=126).contains(&b))
            || import.epoch < self.min_epoch
            || import.sequence == 0
            || import.ttl == 0
            || import.ttl > 3600
        {
            return Err("invalid_lease");
        }
        let keys = SubscriptionKeys::from_base64url(&import.p256dh, &import.auth)
            .map_err(|_| "invalid_lease")?;
        if !crate::config::is_endpoint_valid(&import.endpoint).await {
            return Err("invalid_lease");
        }
        let expires = Instant::now()
            .checked_add(Duration::from_secs(import.ttl.into()))
            .ok_or("invalid_lease")?;
        let mut records = self.records.lock().map_err(|_| "state_unavailable")?;
        let auth = records
            .entries
            .get(&handle)
            .map(|record| &record.auth_key)
            .unwrap_or(&self.key);
        if !memcmp::eq(mac, &sign(auth, &self.boot, bytes)?) {
            return Err("invalid_lease");
        }
        // A shared wake key makes one frame match multiple accounts; a
        // shared lease key lets one account authenticate another's updates.
        // Recheck under the same lock as insertion to close concurrent races.
        let wake_digest = openssl::sha::sha256(&wake_key);
        let lease_digest = openssl::sha::sha256(&lease_key);
        if memcmp::eq(&wake_key, &lease_key)
            || memcmp::eq(&wake_key, &self.key)
            || memcmp::eq(&lease_key, &self.key)
        {
            return Err("invalid_lease");
        }
        if let Some(record) = records.entries.get(&handle) {
            if import.epoch < record.epoch
                || (import.epoch == record.epoch && import.sequence <= record.sequence)
            {
                return Err("invalid_lease");
            }
        } else if records.entries.len() >= 4096 {
            return Err("state_unavailable");
        }
        let next_generation = records
            .generation
            .checked_add(1)
            .ok_or("state_unavailable")?;
        records.keys.register(handle, wake_digest, lease_digest)?;
        records.generation = next_generation;
        let route = Route {
            handle,
            generation: records.generation,
            account_id: import.account_id,
            device_id: import.device_id,
            password: import.password,
            endpoint: import.endpoint,
            keys,
            wake_key,
            expires,
        };
        records.entries.insert(
            handle,
            Record {
                auth_key: lease_key,
                epoch: import.epoch,
                sequence: import.sequence,
                route: Some(route),
            },
        );
        Ok(())
    }
    pub fn snapshot(&self) -> Vec<Route> {
        let Ok(mut records) = self.records.lock() else {
            return Vec::new();
        };
        let now = Instant::now();
        let mut out = Vec::new();
        for record in records.entries.values_mut() {
            if record
                .route
                .as_ref()
                .is_some_and(|route| route.expires <= now)
            {
                record.route = None;
            }
            if let Some(route) = &record.route {
                out.push(route.clone());
            }
        }
        out
    }
    pub fn current(&self, handle: Handle, generation: u64) -> bool {
        self.records
            .lock()
            .ok()
            .and_then(|records| {
                records
                    .entries
                    .get(&handle)
                    .and_then(|r| r.route.as_ref())
                    .map(|r| r.generation == generation && r.expires > Instant::now())
            })
            .unwrap_or(false)
    }
    pub async fn send(&self, handle: Handle, generation: u64) -> Result<bool, &'static str> {
        let route = self
            .records
            .lock()
            .map_err(|_| "state_unavailable")?
            .entries
            .get(&handle)
            .and_then(|record| record.route.as_ref())
            .filter(|route| route.generation == generation && route.expires > Instant::now())
            .cloned();
        let Some(route) = route else {
            return Ok(false);
        };
        let frame = crate::v5::seal_wake(&route.wake_key, WakeKind::Wake)?;
        let body = route
            .keys
            .encrypt(&frame)
            .map_err(|_| "encryption_failed")?;
        let url = url::Url::parse(&route.endpoint).map_err(|_| "invalid_endpoint")?;
        // The Signal envelope has already been acknowledged. Keep a bounded
        // in-memory retry budget for transient provider failures; never retain
        // a wake beyond its lease or retry after a generation replacement.
        for attempt in 0..3 {
            let ttl = route
                .expires
                .saturating_duration_since(Instant::now())
                .as_secs()
                .min(300) as u32;
            if ttl == 0 || !self.current(handle, generation) {
                return Ok(false);
            }
            let response = crate::utils::post_allowed::post_v5_encrypted_if(
                url.clone(),
                body.clone(),
                ttl,
                || Ok(self.current(handle, generation)),
            )
            .await;
            let retry_after = match response {
                Ok(None) => return Ok(false),
                Ok(Some(response)) if response.status().is_success() => return Ok(true),
                Ok(Some(response)) => {
                    let retry = response
                        .headers()
                        .get("Retry-After")
                        .and_then(|value| value.to_str().ok());
                    match crate::push::response_outcome(response.status().as_u16(), retry) {
                        crate::push_store::DeliveryOutcome::Retry { retry_after } => {
                            retry_after.unwrap_or(0)
                        }
                        _ => return Ok(false),
                    }
                }
                Err(_) => 0,
            };
            if attempt == 2 {
                return Ok(false);
            }
            let delay = u64::from(retry_after).max(1 << attempt);
            // Avoid holding the Signal callback for an unbounded Retry-After.
            if delay > 5
                || route.expires.saturating_duration_since(Instant::now())
                    <= Duration::from_secs(delay)
            {
                return Ok(false);
            }
            tokio::time::sleep(Duration::from_secs(delay)).await;
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticates_the_independent_lease_vector() {
        let vector: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../contracts/encrypted-push/v5/fixtures/lease-vector.json"
        ))
        .unwrap();
        let key = decode32(vector["bootstrap_key"].as_str().unwrap()).unwrap();
        let boot = decode32(vector["boot"].as_str().unwrap()).unwrap();
        let expected = decode32(vector["tag"].as_str().unwrap()).unwrap();
        let payload = vector["payload_utf8"].as_str().unwrap().as_bytes();
        let import: Import = serde_json::from_slice(payload).unwrap();
        assert_eq!(import.epoch, 3);
        assert_eq!(sign(&key, &boot, payload).unwrap(), expected);
        let mut tampered = payload.to_vec();
        tampered[0] ^= 1;
        assert_ne!(sign(&key, &boot, &tampered).unwrap(), expected);
    }

    #[test]
    fn key_history_rejects_reuse_and_fails_closed_at_capacity() {
        let a = Handle([1; 32]);
        let b = Handle([2; 32]);
        let mut history = KeyHistory::new(4, 4);
        assert_eq!(history.register(a, [3; 32], [4; 32]), Ok(()));
        assert_eq!(history.register(b, [3; 32], [5; 32]), Err("invalid_lease"));
        assert_eq!(history.register(b, [5; 32], [4; 32]), Err("invalid_lease"));
        assert_eq!(history.register(a, [5; 32], [4; 32]), Ok(()));
        assert_eq!(
            history.register(b, [6; 32], [7; 32]),
            Err("state_unavailable")
        );
        assert_eq!(history.register(a, [6; 32], [4; 32]), Ok(()));
        assert_eq!(
            history.register(a, [7; 32], [4; 32]),
            Err("state_unavailable")
        );
        // Saturating one handle must not consume another handle's quota.
        let mut history = KeyHistory::new(8, 2);
        assert_eq!(history.register(a, [3; 32], [4; 32]), Ok(()));
        assert_eq!(
            history.register(a, [5; 32], [4; 32]),
            Err("state_unavailable")
        );
        assert_eq!(history.register(b, [6; 32], [7; 32]), Ok(()));
    }

    #[test]
    fn global_floor_advances_atomically_and_rejects_downgrades() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        assert_eq!(enforce_epoch_floor(&mut db, 0), Err("invalid_v5_epoch"));
        assert_eq!(enforce_epoch_floor(&mut db, 1), Ok(1));
        assert_eq!(enforce_epoch_floor(&mut db, 4), Ok(4));
        assert_eq!(enforce_epoch_floor(&mut db, 2), Err("invalid_v5_epoch"));
        assert_eq!(enforce_epoch_floor(&mut db, 4), Ok(4));
        assert_eq!(
            enforce_epoch_floor(&mut db, u64::MAX),
            Err("invalid_v5_epoch")
        );
        let stored: i64 = db
            .query_row("SELECT floor FROM v5_epoch_floor", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, 4);
    }
}
