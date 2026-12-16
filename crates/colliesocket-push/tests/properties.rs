use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use colliesocket_push::{
    Error, SubscriptionKeys, MAX_BODY_BYTES, MAX_JSON_BYTES, MAX_PLAINTEXT_BYTES, RECORD_SIZE,
};
use web_push_native::p256::{self, elliptic_curve::sec1::ToEncodedPoint};

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() % bound as u64) as usize
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

fn property_seed() -> u64 {
    std::env::var("COLLIE_PROPERTY_SEED")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0x5eed_c011_1e03)
}

fn property_runs(default: usize) -> usize {
    std::env::var("COLLIE_PROPERTY_RUNS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

fn gen_valid_keypair(rng: &mut SplitMix64) -> (String, String) {
    loop {
        let mut secret = [0_u8; 32];
        rng.fill_bytes(&mut secret);
        if let Ok(sk) = p256::SecretKey::from_slice(&secret) {
            let pk = sk.public_key().to_encoded_point(false);
            let mut auth = [0_u8; 16];
            rng.fill_bytes(&mut auth);
            return (
                URL_SAFE_NO_PAD.encode(pk.as_bytes()),
                URL_SAFE_NO_PAD.encode(auth),
            );
        }
    }
}

#[test]
fn property_valid_keys_always_encrypt_padded_to_exact_rfc8291_frame() {
    let seed = property_seed();
    let runs = property_runs(200);
    let mut rng = SplitMix64::new(seed);

    for case in 0..runs {
        let (p256dh, auth) = gen_valid_keypair(&mut rng);
        let keys = SubscriptionKeys::from_base64url(&p256dh, &auth)
            .unwrap_or_else(|e| panic!("seed={seed} case={case}: valid key rejected: {e}"));
        assert_eq!(format!("{keys:?}"), "SubscriptionKeys([REDACTED])");

        let payload_len = match case % 5 {
            0 => 0,
            1 => MAX_JSON_BYTES,
            _ => rng.gen_range(MAX_JSON_BYTES + 1),
        };
        let mut payload = vec![b'{'; payload_len];
        for b in &mut payload {
            *b = b'a' + (rng.next_u64() % 26) as u8;
        }

        let body_a = keys
            .encrypt_padded(&payload)
            .unwrap_or_else(|e| panic!("seed={seed} case={case}: encrypt_padded failed: {e}"));
        let body_b = keys.encrypt_padded(&payload).unwrap_or_else(|e| {
            panic!("seed={seed} case={case}: second encrypt_padded failed: {e}")
        });

        assert_eq!(body_a.len(), MAX_BODY_BYTES, "seed={seed} case={case}");
        assert_eq!(body_b.len(), MAX_BODY_BYTES, "seed={seed} case={case}");
        assert_eq!(
            &body_a[16..20],
            &RECORD_SIZE.to_be_bytes(),
            "seed={seed} case={case}"
        );
        assert_eq!(body_a[20], 65, "seed={seed} case={case}");
        assert_eq!(body_a[21], 4, "seed={seed} case={case}");
        assert_ne!(&body_a[..16], &body_b[..16], "seed={seed} case={case}");
        assert_ne!(&body_a[21..86], &body_b[21..86], "seed={seed} case={case}");
        assert_ne!(body_a, body_b, "seed={seed} case={case}");

        let oversize = vec![b' '; MAX_JSON_BYTES + 1 + rng.gen_range(64)];
        assert_eq!(
            keys.encrypt_padded(&oversize),
            Err(Error::PayloadTooLarge),
            "seed={seed} case={case}"
        );
    }
}

#[test]
fn property_encrypt_size_boundaries_hold() {
    let seed = property_seed().wrapping_add(1);
    let runs = property_runs(200);
    let mut rng = SplitMix64::new(seed);
    let (p256dh, auth) = gen_valid_keypair(&mut rng);
    let keys = SubscriptionKeys::from_base64url(&p256dh, &auth).unwrap();

    for case in 0..runs {
        let len = match case % 4 {
            0 => 0,
            1 => MAX_PLAINTEXT_BYTES,
            _ => rng.gen_range(MAX_PLAINTEXT_BYTES + 1),
        };
        let mut plaintext = vec![0_u8; len];
        rng.fill_bytes(&mut plaintext);

        let body = keys
            .encrypt(&plaintext)
            .unwrap_or_else(|e| panic!("seed={seed} case={case}: encrypt failed: {e}"));
        assert_eq!(body.len(), len + 103, "seed={seed} case={case}");
        assert!(body.len() <= MAX_BODY_BYTES, "seed={seed} case={case}");
        assert_eq!(
            &body[16..20],
            &RECORD_SIZE.to_be_bytes(),
            "seed={seed} case={case}"
        );
        assert_eq!(body[20], 65, "seed={seed} case={case}");
        assert_eq!(body[21], 4, "seed={seed} case={case}");

        let too_large = vec![0_u8; MAX_PLAINTEXT_BYTES + 1 + rng.gen_range(128)];
        assert_eq!(
            keys.encrypt(&too_large),
            Err(Error::PayloadTooLarge),
            "seed={seed} case={case}"
        );
    }
}

#[test]
fn property_malformed_keys_never_panic_or_leak_input() {
    let seed = property_seed().wrapping_add(2);
    let runs = property_runs(300);
    let mut rng = SplitMix64::new(seed);
    let (valid_pk, valid_auth) = gen_valid_keypair(&mut rng);

    for case in 0..runs {
        let mut bad_pk = valid_pk.clone();
        let mut bad_auth = valid_auth.clone();

        match case % 6 {
            0 => {
                // Wrong length for p256dh
                let n = rng.gen_range(120);
                if n == 87 {
                    bad_pk.push('A');
                } else {
                    bad_pk = "A".repeat(n);
                }
            }
            1 => {
                // Wrong length for auth
                let n = rng.gen_range(40);
                if n == 22 {
                    bad_auth.push('A');
                } else {
                    bad_auth = "A".repeat(n);
                }
            }
            2 => {
                // Non-base64url or standard base64 chars
                let mut bytes = bad_pk.into_bytes();
                let idx = rng.gen_range(bytes.len());
                bytes[idx] = [b'=', b'+', b'/', b' ', b'!'][rng.gen_range(5)];
                bad_pk = String::from_utf8(bytes).unwrap();
            }
            3 => {
                // Wrong uncompressed SEC1 prefix byte
                let mut raw = URL_SAFE_NO_PAD.decode(&valid_pk).unwrap();
                raw[0] = [0_u8, 1, 2, 3, 5, 255][rng.gen_range(6)];
                bad_pk = URL_SAFE_NO_PAD.encode(raw);
            }
            4 => {
                // Non-canonical trailing bits in auth (22 chars = 132 bits for 128-bit secret)
                let mut bytes = bad_auth.into_bytes();
                bytes[21] = b'B'; // sets low unused bits for canonical zero-padded last char
                let candidate = String::from_utf8(bytes).unwrap();
                if let Ok(decoded) = URL_SAFE_NO_PAD.decode(&candidate) {
                    if URL_SAFE_NO_PAD.encode(&decoded) == candidate {
                        // Flip last char to guarantee non-canonical encoding.
                        bad_auth = format!("{}=", &valid_auth[..21]);
                    } else {
                        bad_auth = candidate;
                    }
                } else {
                    bad_auth = candidate;
                }
            }
            _ => {
                // Random 65-byte point with 0x04 prefix (off-curve with overwhelming probability)
                let mut raw = [0_u8; 65];
                rng.fill_bytes(&mut raw);
                raw[0] = 4;
                if p256::PublicKey::from_sec1_bytes(&raw).is_ok() {
                    raw[64] ^= 1;
                }
                bad_pk = URL_SAFE_NO_PAD.encode(raw);
            }
        }

        let err = SubscriptionKeys::from_base64url(&bad_pk, &bad_auth)
            .expect_err(&format!("seed={seed} case={case}: malformed key accepted"));
        let rendered = format!("{err} / {err:?}");
        if bad_pk.len() >= 12 {
            assert!(
                !rendered.contains(&bad_pk),
                "seed={seed} case={case}: error leaked p256dh"
            );
        }
        if bad_auth.len() >= 12 {
            assert!(
                !rendered.contains(&bad_auth),
                "seed={seed} case={case}: error leaked auth"
            );
        }
    }
}
