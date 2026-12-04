//! Experimental v5 encrypted wake frame primitives.
use openssl::{
    rand::rand_bytes,
    symm::{decrypt_aead, encrypt_aead, Cipher},
};

pub const FRAME_LEN: usize = 128;
const PLAIN_LEN: usize = 100;
const AAD: &[u8] = b"CollieSocket-v5-wake";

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
            capacity,
        }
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
