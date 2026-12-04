//! Experimental OPRF evaluator and durable attempt accounting; not an HTTP API.
use openssl::{memcmp, sha::sha256};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use voprf::{BlindedElement, OprfServer, Ristretto255};

/// A fresh valid non-identity group element for rejected requests.
/// Random 32-byte strings are distinguishable because many are invalid points.
pub fn dummy_response() -> Result<[u8; 32], &'static str> {
    loop {
        let mut uniform = [0u8; 64];
        openssl::rand::rand_bytes(&mut uniform).map_err(|_| "random_unavailable")?;
        let encoded = curve25519_dalek::ristretto::RistrettoPoint::from_uniform_bytes(&uniform)
            .compress()
            .to_bytes();
        if encoded != [0; 32] {
            return Ok(encoded);
        }
    }
}

const DECAY_INTERVAL_SECONDS: i64 = 86_400;
const MAX_ATTEMPTS: i64 = 21;

fn attempt_delay(attempts: i64) -> i64 {
    1_i64 << (attempts - 1).min(16)
}

pub struct Evaluator {
    server: OprfServer<Ristretto255>,
}
impl Evaluator {
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, &'static str> {
        Ok(Self {
            server: OprfServer::new_from_seed(seed, b"CollieSocket-v5-OPRF")
                .map_err(|_| "invalid_key")?,
        })
    }
    /// A valid request consumes its budget before evaluating; invalid group
    /// elements also consume an attempt. Provisioning must be privileged.
    pub fn evaluate(
        &self,
        db: &mut Connection,
        handle: &[u8; 32],
        token: &[u8; 32],
        blinded: &[u8; 32],
        now: i64,
    ) -> Result<Option<[u8; 32]>, &'static str> {
        db.pragma_update(None, "synchronous", "FULL")
            .map_err(|_| "state_unavailable")?;
        if now < 0 {
            return Err("invalid_time");
        }
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| "state_unavailable")?;
        let row: Option<(Vec<u8>, i64, i64)> = tx
            .query_row(
                "SELECT token_hash, attempts, next_at FROM v5_oprf_limits WHERE handle=?1",
                params![handle.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|_| "state_unavailable")?;
        let Some((hash, attempts, next_at)) = row else {
            return Ok(None);
        };
        if attempts == -1 {
            return Ok(None);
        }
        if hash.len() != 32
            || !(0..=MAX_ATTEMPTS).contains(&attempts)
            || next_at < 0
            || (attempts == 0 && next_at != 0)
        {
            return Err("state_unavailable");
        }
        if !memcmp::eq(&hash, &sha256(token)) || now < next_at {
            return Ok(None);
        }
        // The last permitted evaluation is encoded by its deadline and the
        // previous delay. Decay never depends on a client's claim of success.
        let decayed = if attempts == 0 {
            0
        } else {
            let last_at = next_at
                .checked_sub(attempt_delay(attempts))
                .filter(|value| *value >= 0)
                .ok_or("state_unavailable")?;
            let idle_days = now.saturating_sub(last_at) / DECAY_INTERVAL_SECONDS;
            attempts.saturating_sub(idle_days).max(0)
        };
        let attempts = decayed.saturating_add(1).min(MAX_ATTEMPTS);
        let deadline = now
            .checked_add(attempt_delay(attempts))
            .ok_or("state_unavailable")?;
        tx.execute(
            "UPDATE v5_oprf_limits SET attempts=?1, next_at=?2 WHERE handle=?3",
            params![attempts, deadline, handle.as_slice()],
        )
        .map_err(|_| "state_unavailable")?;
        tx.commit().map_err(|_| "state_unavailable")?;
        let Ok(element) = BlindedElement::<Ristretto255>::deserialize(blinded) else {
            return Ok(None);
        };
        Ok(Some(
            self.server.blind_evaluate(&element).serialize().into(),
        ))
    }
}
/// Initialize in a protected database; callers own permissions and backups.
pub fn initialize(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS v5_oprf_limits (handle BLOB PRIMARY KEY NOT NULL, token_hash BLOB NOT NULL, attempts INTEGER NOT NULL, next_at INTEGER NOT NULL) WITHOUT ROWID;")
}
/// Bind the database to its OPRF seed, failing closed on accidental rotation.
pub fn bind_seed(db: &mut Connection, seed: &[u8; 32]) -> rusqlite::Result<bool> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch("CREATE TABLE IF NOT EXISTS v5_oprf_meta (id INTEGER PRIMARY KEY CHECK(id=1), seed_hash BLOB NOT NULL)")?;
    let fingerprint = sha256(seed);
    let old: Option<Vec<u8>> = tx
        .query_row("SELECT seed_hash FROM v5_oprf_meta WHERE id=1", [], |r| {
            r.get(0)
        })
        .optional()?;
    let valid = match old {
        None => {
            tx.execute(
                "INSERT INTO v5_oprf_meta VALUES (1,?1)",
                params![fingerprint.as_slice()],
            )?;
            true
        }
        Some(existing) => existing.len() == 32 && memcmp::eq(&existing, &fingerprint),
    };
    tx.commit()?;
    Ok(valid)
}
/// Call only from a protected enrollment path with CSPRNG handle and token.
pub fn provision(db: &Connection, handle: &[u8; 32], token: &[u8; 32]) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO v5_oprf_limits (handle,token_hash,attempts,next_at) VALUES (?1,?2,0,0)",
        params![handle.as_slice(), sha256(token).as_slice()],
    )?;
    Ok(())
}
/// Operator-only recovery. Revoked or malformed records never become active.
/// SQLite serializes this update with evaluations and revocations.
pub fn reset_budget(db: &Connection, handle: &[u8; 32]) -> rusqlite::Result<bool> {
    Ok(db.execute(
        "UPDATE v5_oprf_limits SET attempts=0, next_at=0 WHERE handle=?1 AND attempts BETWEEN 0 AND 21 AND next_at>=0 AND length(token_hash)=32",
        params![handle.as_slice()],
    )? == 1)
}
/// Permanently retire a handle; its identifier cannot be provisioned again.
pub fn revoke(db: &Connection, handle: &[u8; 32]) -> rusqlite::Result<bool> {
    Ok(db.execute("UPDATE v5_oprf_limits SET attempts=-1, token_hash=zeroblob(32) WHERE handle=?1 AND attempts>=0", params![handle.as_slice()])? == 1)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn hex(s: &str) -> [u8; 32] {
        let mut out = [0; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }
    #[test]
    fn dummy_responses_are_valid_fresh_evaluation_elements() {
        let a = dummy_response().unwrap();
        let b = dummy_response().unwrap();
        assert_ne!(a, b);
        assert!(voprf::EvaluationElement::<Ristretto255>::deserialize(&a).is_ok());
        assert!(voprf::EvaluationElement::<Ristretto255>::deserialize(&b).is_ok());
    }
    #[test]
    fn client_blinds_pin_and_finalizes_the_evaluation() {
        let pin = b"183729";
        let seed = [4; 32];
        let handle = [1; 32];
        let token = [2; 32];
        let mut db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        provision(&db, &handle, &token).unwrap();
        let evaluator = Evaluator::from_seed(&seed).unwrap();
        let reference = OprfServer::<Ristretto255>::new_from_seed(&seed, b"CollieSocket-v5-OPRF")
            .unwrap()
            .evaluate(pin)
            .unwrap();
        let mut previous = None;
        for now in [100, 101] {
            let blinded =
                voprf::OprfClient::<Ristretto255>::blind(pin, &mut rand_core::OsRng).unwrap();
            let request = blinded.message.serialize();
            // The server input is the blinded group encoding, never the PIN.
            assert!(!request.windows(pin.len()).any(|part| part == pin));
            let input: [u8; 32] = request.into();
            if let Some(first) = previous {
                assert_ne!(first, input);
            }
            previous = Some(input);
            let response = evaluator
                .evaluate(&mut db, &handle, &token, &input, now)
                .unwrap()
                .unwrap();
            let element = voprf::EvaluationElement::<Ristretto255>::deserialize(&response).unwrap();
            assert_eq!(blinded.state.finalize(pin, &element).unwrap(), reference);
        }
    }
    #[test]
    fn rfc9497_vector() {
        let server = OprfServer::<Ristretto255>::new_from_seed(&[0xa3; 32], b"test key").unwrap();
        let element = BlindedElement::<Ristretto255>::deserialize(&hex(
            "609a0ae68c15a3cf6903766461307e5c8bb2f95e7e6550e1ffa2dc99e412803c",
        ))
        .unwrap();
        assert_eq!(
            &server.blind_evaluate(&element).serialize()[..],
            &hex("7ec6578ae5120958eb2db1745758ff379e77cb64fe77b0b2d8cc917ea0869c7e")
        );
    }
    #[test]
    fn budget_is_per_handle_and_uses_exponential_backoff() {
        let mut db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let h = [1; 32];
        let h2 = [2; 32];
        let token = [3; 32];
        provision(&db, &h, &token).unwrap();
        provision(&db, &h2, &token).unwrap();
        assert!(bind_seed(&mut db, &[4; 32]).unwrap());
        assert!(bind_seed(&mut db, &[4; 32]).unwrap());
        assert!(!bind_seed(&mut db, &[5; 32]).unwrap());
        let evaluator = Evaluator::from_seed(&[4; 32]).unwrap();
        let element = hex("609a0ae68c15a3cf6903766461307e5c8bb2f95e7e6550e1ffa2dc99e412803c");
        assert!(evaluator
            .evaluate(&mut db, &h, &[9; 32], &element, 100)
            .unwrap()
            .is_none());
        assert!(evaluator
            .evaluate(&mut db, &h, &token, &element, 100)
            .unwrap()
            .is_some());
        assert!(evaluator
            .evaluate(&mut db, &h, &token, &element, 100)
            .unwrap()
            .is_none());
        assert!(evaluator
            .evaluate(&mut db, &h2, &token, &element, 100)
            .unwrap()
            .is_some());
        assert!(evaluator
            .evaluate(&mut db, &h, &token, &element, 101)
            .unwrap()
            .is_some());
        assert!(evaluator
            .evaluate(&mut db, &h, &token, &element, 102)
            .unwrap()
            .is_none());
        assert!(evaluator
            .evaluate(&mut db, &h, &token, &element, 103)
            .unwrap()
            .is_some());
        // Identity is not a valid blinded element, but consumes a slot.
        assert!(evaluator
            .evaluate(&mut db, &h2, &token, &[0; 32], 101)
            .unwrap()
            .is_none());
        assert!(evaluator
            .evaluate(&mut db, &h2, &token, &element, 102)
            .unwrap()
            .is_none());
        assert!(reset_budget(&db, &h).unwrap());
        assert!(evaluator
            .evaluate(&mut db, &h, &token, &element, 103)
            .unwrap()
            .is_some());
        assert!(!reset_budget(&db, &[99; 32]).unwrap());
        assert!(revoke(&db, &h2).unwrap());
        assert!(!reset_budget(&db, &h2).unwrap());
        assert!(!revoke(&db, &h2).unwrap());
        assert!(provision(&db, &h2, &token).is_err());
        assert!(evaluator
            .evaluate(&mut db, &h2, &token, &element, 100000)
            .unwrap()
            .is_none());
    }
    #[test]
    fn backoff_decays_only_after_full_days_without_an_evaluation() {
        let mut db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let handle = [11; 32];
        let token = [12; 32];
        provision(&db, &handle, &token).unwrap();
        let evaluator = Evaluator::from_seed(&[4; 32]).unwrap();
        let point = hex("609a0ae68c15a3cf6903766461307e5c8bb2f95e7e6550e1ffa2dc99e412803c");
        let state = |db: &Connection| -> (i64, i64) {
            db.query_row(
                "SELECT attempts,next_at FROM v5_oprf_limits WHERE handle=?1",
                params![handle.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
        };
        for now in [100, 101, 103, 107] {
            assert!(evaluator
                .evaluate(&mut db, &handle, &token, &point, now)
                .unwrap()
                .is_some());
        }
        assert_eq!(state(&db), (4, 115));
        assert!(evaluator
            .evaluate(&mut db, &handle, &token, &point, 114)
            .unwrap()
            .is_none());
        assert!(evaluator
            .evaluate(&mut db, &handle, &[99; 32], &point, 1_000_000)
            .unwrap()
            .is_none());
        assert_eq!(state(&db), (4, 115));
        let after_one_day = 107 + DECAY_INTERVAL_SECONDS;
        assert!(evaluator
            .evaluate(&mut db, &handle, &token, &point, after_one_day)
            .unwrap()
            .is_some());
        assert_eq!(state(&db), (4, after_one_day + 8));
        let after_three_days = after_one_day + 3 * DECAY_INTERVAL_SECONDS;
        assert!(evaluator
            .evaluate(&mut db, &handle, &token, &point, after_three_days)
            .unwrap()
            .is_some());
        assert_eq!(state(&db), (2, after_three_days + 2));
        assert!(evaluator
            .evaluate(&mut db, &handle, &token, &point, 100)
            .unwrap()
            .is_none());
        assert_eq!(state(&db), (2, after_three_days + 2));
        for day in 1..=12 {
            let now = after_three_days + day * DECAY_INTERVAL_SECONDS;
            assert!(evaluator
                .evaluate(&mut db, &handle, &token, &point, now)
                .unwrap()
                .is_some());
            assert_eq!(state(&db), (2, now + 2));
        }
        let second_handle = [13; 32];
        provision(&db, &second_handle, &token).unwrap();
        for now in [100, 101, 103, 107] {
            assert!(evaluator
                .evaluate(&mut db, &second_handle, &token, &point, now)
                .unwrap()
                .is_some());
        }
        let short_of_day = 107 + DECAY_INTERVAL_SECONDS - 1;
        assert!(evaluator
            .evaluate(&mut db, &second_handle, &token, &point, short_of_day)
            .unwrap()
            .is_some());
        let second_state: (i64, i64) = db
            .query_row(
                "SELECT attempts,next_at FROM v5_oprf_limits WHERE handle=?1",
                params![second_handle.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(second_state, (5, short_of_day + 16));
        let long_idle = after_three_days + 42 * DECAY_INTERVAL_SECONDS;
        assert!(evaluator
            .evaluate(&mut db, &handle, &token, &point, long_idle)
            .unwrap()
            .is_some());
        assert_eq!(state(&db), (1, long_idle + 1));
        assert_eq!(
            evaluator.evaluate(&mut db, &handle, &token, &point, i64::MAX),
            Err("state_unavailable")
        );
        assert_eq!(state(&db), (1, long_idle + 1));
    }

    #[test]
    fn competing_requests_charge_once_and_persist_across_reopen() {
        use std::{
            sync::{Arc, Barrier},
            thread,
            time::Duration,
        };
        let root = std::path::PathBuf::from(std::env::var_os("HOME").unwrap())
            .join("agent-scratch/colliesocket/v5-oprf-test")
            .join(format!("{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("limits.sqlite");
        let db = Connection::open(&path).unwrap();
        initialize(&db).unwrap();
        let handle = [17; 32];
        let token = [18; 32];
        provision(&db, &handle, &token).unwrap();
        drop(db);
        let gate = Arc::new(Barrier::new(4));
        let mut threads = Vec::new();
        for _ in 0..4 {
            let gate = gate.clone();
            let path = path.clone();
            threads.push(thread::spawn(move || {
                let mut db = Connection::open(path).unwrap();
                db.busy_timeout(Duration::from_secs(5)).unwrap();
                let evaluator = Evaluator::from_seed(&[4; 32]).unwrap();
                let point = hex("609a0ae68c15a3cf6903766461307e5c8bb2f95e7e6550e1ffa2dc99e412803c");
                gate.wait();
                evaluator
                    .evaluate(&mut db, &handle, &token, &point, 100)
                    .unwrap()
                    .is_some()
            }));
        }
        assert_eq!(
            threads
                .into_iter()
                .map(|t| t.join().unwrap())
                .filter(|v| *v)
                .count(),
            1
        );
        let mut db = Connection::open(&path).unwrap();
        let evaluator = Evaluator::from_seed(&[4; 32]).unwrap();
        let point = hex("609a0ae68c15a3cf6903766461307e5c8bb2f95e7e6550e1ffa2dc99e412803c");
        assert!(evaluator
            .evaluate(&mut db, &handle, &token, &point, 100)
            .unwrap()
            .is_none());
        assert!(evaluator
            .evaluate(&mut db, &handle, &token, &point, 101)
            .unwrap()
            .is_some());
        drop(db);
        // Reopening reconstructs the last attempt from the durable deadline;
        // a full idle day reduces the prior count before charging again.
        let mut db = Connection::open(&path).unwrap();
        let after_day = 101 + DECAY_INTERVAL_SECONDS;
        assert!(evaluator
            .evaluate(&mut db, &handle, &token, &point, after_day)
            .unwrap()
            .is_some());
        let saved: (i64, i64) = db
            .query_row(
                "SELECT attempts,next_at FROM v5_oprf_limits WHERE handle=?1",
                params![handle.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(saved, (2, after_day + 2));
        drop(db);
        let gate = Arc::new(Barrier::new(2));
        let reset_path = path.clone();
        let reset_gate = gate.clone();
        let reset = thread::spawn(move || {
            let db = Connection::open(reset_path).unwrap();
            db.busy_timeout(Duration::from_secs(5)).unwrap();
            reset_gate.wait();
            reset_budget(&db, &handle).unwrap()
        });
        let revoke_path = path.clone();
        let revoke_gate = gate.clone();
        let revocation = thread::spawn(move || {
            let db = Connection::open(revoke_path).unwrap();
            db.busy_timeout(Duration::from_secs(5)).unwrap();
            revoke_gate.wait();
            revoke(&db, &handle).unwrap()
        });
        let _ = reset.join().unwrap();
        assert!(revocation.join().unwrap());
        let db = Connection::open(&path).unwrap();
        let attempts: i64 = db
            .query_row(
                "SELECT attempts FROM v5_oprf_limits WHERE handle=?1",
                params![handle.as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(attempts, -1);
        assert!(!reset_budget(&db, &handle).unwrap());
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }
}
