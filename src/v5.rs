//! Experimental v5 encrypted wake frame primitives.
use openssl::{
    hash::MessageDigest,
    memcmp,
    pkey::PKey,
    rand::rand_bytes,
    sign::Signer,
    symm::{decrypt_aead, encrypt_aead, Cipher},
};

pub const FRAME_LEN: usize = 128;
const PLAIN_LEN: usize = 100;
const AAD: &[u8] = b"CollieSocket-v5-wake";
const REPLAY_MAGIC: &[u8] = b"CollieSocket-v5-replay\x01";
const MAX_REPLAY_ENTRIES: usize = 100_000;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Handle(pub [u8; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeKind {
    Wake,
    CallWake,
}

/// The nonce must never repeat under the same key. The caller must enforce replay
/// protection and key lifetime limits; this function generates a random nonce.
pub fn seal_wake(key: &[u8; 32], kind: WakeKind) -> Result<[u8; FRAME_LEN], &'static str> {
    let mut plain = [0u8; PLAIN_LEN];
    let mut nonce = [0u8; 12];
    rand_bytes(&mut plain).map_err(|_| "random_unavailable")?;
    rand_bytes(&mut nonce).map_err(|_| "random_unavailable")?;
    plain[0] = match kind {
        WakeKind::Wake => 1,
        WakeKind::CallWake => 2,
    };
    let mut tag = [0u8; 16];
    let cipher = encrypt_aead(
        Cipher::aes_256_gcm(),
        key,
        Some(&nonce),
        AAD,
        &plain,
        &mut tag,
    )
    .map_err(|_| "encryption_failed")?;
    let mut frame = [0u8; FRAME_LEN];
    frame[..12].copy_from_slice(&nonce);
    frame[12..112].copy_from_slice(&cipher);
    frame[112..].copy_from_slice(&tag);
    Ok(frame)
}

pub fn open_wake(key: &[u8; 32], frame: &[u8; FRAME_LEN]) -> Option<WakeKind> {
    let plain = decrypt_aead(
        Cipher::aes_256_gcm(),
        key,
        Some(&frame[..12]),
        AAD,
        &frame[12..112],
        &frame[112..],
    )
    .ok()?;
    match plain[0] {
        1 => Some(WakeKind::Wake),
        2 => Some(WakeKind::CallWake),
        _ => None,
    }
}

/// Tracks authenticated nonces for one wake key. The guard deliberately does
/// not evict: reaching capacity fails closed until the key is replaced. A
/// caller must persist the nonce set or destroy the key before a restart;
/// constructing a new guard for an existing key would allow old frames again.
pub struct WakeReplayGuard {
    key: [u8; 32],
    seen: std::collections::HashSet<[u8; 12]>,
    capacity: usize,
}
impl WakeReplayGuard {
    pub fn new(key: [u8; 32], capacity: usize) -> Self {
        Self {
            key,
            seen: std::collections::HashSet::new(),
            capacity: capacity.min(MAX_REPLAY_ENTRIES),
        }
    }
    /// Serialize a key-bound, authenticated snapshot. Store it privately and
    /// atomically with the key. Restoring an older snapshot permits replay.
    pub fn snapshot(&self) -> Result<Vec<u8>, &'static str> {
        if self.seen.len() > MAX_REPLAY_ENTRIES {
            return Err("replay_capacity");
        }
        let mut nonces: Vec<_> = self.seen.iter().copied().collect();
        nonces.sort_unstable();
        let mut bytes = REPLAY_MAGIC.to_vec();
        bytes.extend_from_slice(&(nonces.len() as u32).to_be_bytes());
        for nonce in nonces {
            bytes.extend_from_slice(&nonce);
        }
        let tag = replay_mac(&self.key, &bytes)?;
        bytes.extend_from_slice(&tag);
        Ok(bytes)
    }

    /// Restore a complete authenticated snapshot for this key. Capacity cannot
    /// be less than the stored set. Rollback detection requires external state.
    pub fn restore(key: [u8; 32], capacity: usize, snapshot: &[u8]) -> Result<Self, &'static str> {
        let capacity = capacity.min(MAX_REPLAY_ENTRIES);
        let header = REPLAY_MAGIC.len() + 4;
        if snapshot.len() < header + 32 || !snapshot.starts_with(REPLAY_MAGIC) {
            return Err("invalid_replay_snapshot");
        }
        let count = u32::from_be_bytes(
            snapshot[REPLAY_MAGIC.len()..header]
                .try_into()
                .map_err(|_| "invalid_replay_snapshot")?,
        ) as usize;
        if count > MAX_REPLAY_ENTRIES
            || count > capacity
            || snapshot.len() != header + count * 12 + 32
        {
            return Err("invalid_replay_snapshot");
        }
        let (body, tag) = snapshot.split_at(snapshot.len() - 32);
        if !memcmp::eq(tag, &replay_mac(&key, body)?) {
            return Err("invalid_replay_snapshot");
        }
        let mut seen = std::collections::HashSet::with_capacity(count);
        let mut previous: Option<[u8; 12]> = None;
        for chunk in body[header..].chunks_exact(12) {
            let nonce: [u8; 12] = chunk.try_into().map_err(|_| "invalid_replay_snapshot")?;
            if previous.is_some_and(|p| p >= nonce) {
                return Err("invalid_replay_snapshot");
            }
            seen.insert(nonce);
            previous = Some(nonce);
        }
        Ok(Self {
            key,
            seen,
            capacity,
        })
    }

    /// Authenticate and durably record a frame before returning its kind. The
    /// callback must atomically persist and flush the complete snapshot. If it
    /// fails, this guard retains the nonce and the caller must destroy the key
    /// or successfully persist a snapshot before allowing a restart.
    pub fn accept_persisted<E>(
        &mut self,
        frame: &[u8; FRAME_LEN],
        persist: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<Option<WakeKind>, &'static str> {
        let Some(kind) = self.accept(frame) else {
            return Ok(None);
        };
        let snapshot = self.snapshot()?;
        persist(&snapshot).map_err(|_| "replay_persist_failed")?;
        Ok(Some(kind))
    }

    pub fn accept(&mut self, frame: &[u8; FRAME_LEN]) -> Option<WakeKind> {
        let kind = open_wake(&self.key, frame)?;
        let nonce: [u8; 12] = frame[..12].try_into().ok()?;
        if self.seen.contains(&nonce) || self.seen.len() >= self.capacity {
            return None;
        }
        self.seen.insert(nonce);
        Some(kind)
    }
}

fn replay_mac(key: &[u8; 32], bytes: &[u8]) -> Result<[u8; 32], &'static str> {
    let key = PKey::hmac(key).map_err(|_| "replay_crypto_failed")?;
    let mut signer =
        Signer::new(MessageDigest::sha256(), &key).map_err(|_| "replay_crypto_failed")?;
    signer.update(bytes).map_err(|_| "replay_crypto_failed")?;
    signer
        .sign_to_vec()
        .map_err(|_| "replay_crypto_failed")?
        .try_into()
        .map_err(|_| "replay_crypto_failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replay_guard_only_charges_authenticated_frames_and_fails_closed_at_capacity() {
        let key = [7; 32];
        let first = seal_wake(&key, WakeKind::Wake).unwrap();
        let second = seal_wake(&key, WakeKind::CallWake).unwrap();
        let mut forged = first;
        forged[40] ^= 1;
        let mut guard = WakeReplayGuard::new(key, 1);
        assert_eq!(guard.accept(&forged), None);
        assert_eq!(guard.accept(&first), Some(WakeKind::Wake));
        assert_eq!(guard.accept(&first), None);
        assert_eq!(guard.accept(&second), None);
        let mut rotated = WakeReplayGuard::new([8; 32], 1);
        assert_eq!(rotated.accept(&first), None);
        let new_frame = seal_wake(&[8; 32], WakeKind::CallWake).unwrap();
        assert_eq!(rotated.accept(&new_frame), Some(WakeKind::CallWake));
    }
    #[test]
    fn replay_snapshot_survives_restart_and_rejects_tampering() {
        let key = [7; 32];
        let first = seal_wake(&key, WakeKind::Wake).unwrap();
        let second = seal_wake(&key, WakeKind::CallWake).unwrap();
        let mut guard = WakeReplayGuard::new(key, 2);
        let mut stored = Vec::new();
        assert_eq!(
            guard
                .accept_persisted(&first, |bytes| {
                    stored = bytes.to_vec();
                    Ok::<_, ()>(())
                })
                .unwrap(),
            Some(WakeKind::Wake)
        );
        let mut restored = WakeReplayGuard::restore(key, 2, &stored).unwrap();
        assert_eq!(restored.accept(&first), None);
        assert_eq!(restored.accept(&second), Some(WakeKind::CallWake));
        assert!(WakeReplayGuard::restore([8; 32], 2, &stored).is_err());
        assert!(WakeReplayGuard::restore(key, 0, &stored).is_err());
        let mut tampered = stored.clone();
        tampered[REPLAY_MAGIC.len() + 4] ^= 1;
        assert!(WakeReplayGuard::restore(key, 2, &tampered).is_err());
        assert!(WakeReplayGuard::restore(key, 2, &stored[..stored.len() - 1]).is_err());
    }
    #[test]
    fn failed_replay_persistence_never_delivers_and_retains_nonce() {
        let key = [9; 32];
        let frame = seal_wake(&key, WakeKind::Wake).unwrap();
        let mut guard = WakeReplayGuard::new(key, 1);
        assert_eq!(
            guard.accept_persisted(&frame, |_| Err::<(), ()>(())),
            Err("replay_persist_failed")
        );
        assert_eq!(guard.accept(&frame), None);
        let stored = guard.snapshot().unwrap();
        let mut restored = WakeReplayGuard::restore(key, 1, &stored).unwrap();
        assert_eq!(restored.accept(&frame), None);
    }
    #[test]
    fn decrypts_the_independent_call_wake_vector() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let vector: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../contracts/encrypted-push/v5/fixtures/wake-vector.json"
        ))
        .unwrap();
        let key: [u8; 32] = URL_SAFE_NO_PAD
            .decode(vector["wake_key"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let mut frame: [u8; FRAME_LEN] = URL_SAFE_NO_PAD
            .decode(vector["frame"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(open_wake(&key, &frame), Some(WakeKind::CallWake));
        frame[FRAME_LEN - 1] ^= 1;
        assert_eq!(open_wake(&key, &frame), None);
    }
    #[test]
    fn frame_round_trip_and_tamper() {
        let key = [7; 32];
        for kind in [WakeKind::Wake, WakeKind::CallWake] {
            let mut frame = seal_wake(&key, kind).unwrap();
            assert_eq!(frame.len(), 128);
            assert_eq!(open_wake(&key, &frame), Some(kind));
            assert_eq!(open_wake(&[8; 32], &frame), None);
            frame[35] ^= 1;
            assert_eq!(open_wake(&key, &frame), None);
        }
    }
}
