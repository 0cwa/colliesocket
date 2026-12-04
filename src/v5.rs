//! Building blocks for the proposed v5 protocol; not connected to the service.
use openssl::{
    memcmp,
    rand::rand_bytes,
    symm::{decrypt_aead, encrypt_aead, Cipher},
};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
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

/// A process-local authenticated lease registry. Provisioning and actual push
/// dispatch are deliberately outside this type. Restart loses all state.
pub struct Leases {
    entries: HashMap<Handle, Lease>,
    limit: usize,
}
struct Lease {
    key: [u8; 32],
    wake_key: [u8; 32],
    epoch: u64,
    sequence: u64,
    expires: Instant,
}
impl Leases {
    pub fn new(limit: usize) -> Self {
        Self {
            entries: HashMap::new(),
            limit,
        }
    }
    /// Register a fresh handle from an already authenticated provisioning path.
    pub fn provision(
        &mut self,
        handle: Handle,
        key: [u8; 32],
        wake_key: [u8; 32],
        epoch: u64,
        now: Instant,
        lifetime: Duration,
    ) -> bool {
        if epoch == 0
            || lifetime.is_zero()
            || lifetime > Duration::from_secs(3600)
            || self.entries.contains_key(&handle)
            || self.entries.len() >= self.limit
        {
            return false;
        }
        let Some(expires) = now.checked_add(lifetime) else {
            return false;
        };
        self.entries.insert(
            handle,
            Lease {
                key,
                wake_key,
                epoch,
                sequence: 0,
                expires,
            },
        );
        true
    }
    /// MAC: HMAC-SHA256(key, domain || handle || epoch || sequence || ttl),
    /// with all integers big-endian and ttl in seconds.
    pub fn renew(
        &mut self,
        handle: Handle,
        epoch: u64,
        sequence: u64,
        ttl: u32,
        mac: &[u8; 32],
        now: Instant,
    ) -> bool {
        let Some(lease) = self.entries.get_mut(&handle) else {
            return false;
        };
        if now >= lease.expires
            || epoch != lease.epoch
            || sequence <= lease.sequence
            || ttl == 0
            || ttl > 3600
        {
            return false;
        }
        let Ok(expected) = renewal_mac(&lease.key, handle, epoch, sequence, ttl) else {
            return false;
        };
        if !memcmp::eq(&expected, mac) {
            return false;
        }
        let Some(expires) = now.checked_add(Duration::from_secs(ttl.into())) else {
            return false;
        };
        lease.sequence = sequence;
        lease.expires = expires;
        true
    }
    /// Create a wake only for an active route; delivery is the caller's job.
    pub fn frame_for(
        &self,
        handle: Handle,
        kind: WakeKind,
        now: Instant,
    ) -> Result<Option<[u8; FRAME_LEN]>, &'static str> {
        match self
            .entries
            .get(&handle)
            .filter(|lease| now < lease.expires)
        {
            Some(lease) => seal_wake(&lease.wake_key, kind).map(Some),
            None => Ok(None),
        }
    }
    pub fn contains(&self, handle: Handle, now: Instant) -> bool {
        self.entries.get(&handle).is_some_and(|v| now < v.expires)
    }
    pub fn reap(&mut self, now: Instant) {
        self.entries.retain(|_, v| now < v.expires);
    }
}

pub fn renewal_mac(
    key: &[u8; 32],
    handle: Handle,
    epoch: u64,
    sequence: u64,
    ttl: u32,
) -> Result<[u8; 32], &'static str> {
    use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
    let key = PKey::hmac(key).map_err(|_| "mac_failed")?;
    let mut signer = Signer::new(MessageDigest::sha256(), &key).map_err(|_| "mac_failed")?;
    for value in [
        b"CollieSocket-v5-renew".as_slice(),
        &handle.0,
        &epoch.to_be_bytes(),
        &sequence.to_be_bytes(),
        &ttl.to_be_bytes(),
    ] {
        signer.update(value).map_err(|_| "mac_failed")?;
    }
    signer
        .sign_to_vec()
        .map_err(|_| "mac_failed")?
        .try_into()
        .map_err(|_| "mac_failed")
}

#[cfg(test)]
mod tests {
    use super::*;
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
    #[test]
    fn lease_auth_replay_expiry_and_capacity() {
        let now = Instant::now();
        let h = Handle([1; 32]);
        let key = [2; 32];
        let mut leases = Leases::new(1);
        assert!(leases.provision(h, key, [5; 32], 1, now, Duration::from_secs(10)));
        assert!(!leases.provision(
            Handle([3; 32]),
            key,
            [5; 32],
            1,
            now,
            Duration::from_secs(10)
        ));
        let mac = renewal_mac(&key, h, 1, 1, 30).unwrap();
        assert!(!leases.renew(h, 1, 1, 31, &mac, now));
        assert!(leases.renew(h, 1, 1, 30, &mac, now));
        assert!(!leases.renew(h, 1, 1, 30, &mac, now));
        assert!(!leases.renew(h, 1, 2, 30, &mac, now));
        let frame = leases
            .frame_for(h, WakeKind::CallWake, now)
            .unwrap()
            .unwrap();
        assert_eq!(open_wake(&[5; 32], &frame), Some(WakeKind::CallWake));
        assert_eq!(open_wake(&key, &frame), None);
        assert!(leases
            .frame_for(h, WakeKind::Wake, now + Duration::from_secs(30))
            .unwrap()
            .is_none());
        assert!(leases.contains(h, now + Duration::from_secs(29)));
        assert!(!leases.contains(h, now + Duration::from_secs(30)));
        leases.reap(now + Duration::from_secs(30));
        assert!(leases.provision(
            Handle([3; 32]),
            key,
            [5; 32],
            1,
            now,
            Duration::from_secs(10)
        ));
    }
}
