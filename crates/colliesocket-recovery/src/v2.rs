//! `remote-control/v2`: a phone pairing that does not depend on Signal registration.
//!
//! v2 reuses the owner-signed v1 command frame. The differences are the pairing
//! offer the phone signs, and the encrypted push body, which carries everything
//! the phone needs to recognize a command from a single stored digest.
//! See `contracts/remote-control/v2/README.md`.

use super::*;
use sha2::{Digest, Sha256};

pub const PROTOCOL: &str = "remote-control/v2";
pub const OFFER_MAGIC: &[u8; 24] = b"COLLIESOCKET-RC-OFFER\x00\x00\x02";
pub const COMMITMENT_MAGIC: &[u8; 24] = b"COLLIESOCKET-RC-PAIR\x00\x00\x00\x02";
pub const SECRET_BYTES: usize = 32;
pub const COMMITMENT_BYTES: usize = 32;
pub const MAX_ENDPOINT_BYTES: usize = 2048;
pub const MAX_LABEL_BYTES: usize = 64;
/// An erase without expiry is resent at this interval. The phone refuses a push
/// older than this, so a cancelled erase cannot be replayed later.
pub const RESEND_SECONDS: i64 = 6 * 3600;

/// What the phone stores to recognize a command. One per allowed action.
/// The random secret makes the digest useless to anyone who only has the phone.
pub fn pairing_commitment(
    secret: &[u8; SECRET_BYTES],
    action: Action,
    product: &str,
    installation_id: &[u8; 16],
    generation: u64,
    controller: &[u8; PUBLIC_KEY_BYTES],
) -> Result<[u8; COMMITMENT_BYTES], RecoveryError> {
    if !is_valid_product(product) {
        return Err(RecoveryError::InvalidProduct);
    }
    let mut hash = Sha256::new();
    hash.update(COMMITMENT_MAGIC);
    hash.update(secret);
    hash.update([action.as_byte()]);
    hash.update((product.len() as u16).to_be_bytes());
    hash.update(product.as_bytes());
    hash.update(installation_id);
    hash.update(generation.to_be_bytes());
    hash.update(controller);
    Ok(hash.finalize().into())
}

/// Phone-signed pairing. The same document announces later changes: a higher
/// `sequence` replaces the push address, a higher `generation` the permissions.
/// No `Debug`: it holds the pairing secret and private push address.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub protocol: String,
    pub account_id: String,
    pub product: String,
    pub installation_id: String,
    pub generation: u64,
    pub sequence: u64,
    pub label: String,
    pub controller_public_key: String,
    pub device_public_key: String,
    pub pairing_secret: String,
    pub lock_allowed: bool,
    pub erase_allowed: bool,
    pub endpoint: String,
    pub p256dh: String,
    pub auth: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature: String,
}

fn key32(value: &str) -> Result<[u8; 32], RecoveryError> {
    b64url_decode_canonical(value)?
        .try_into()
        .map_err(|_| RecoveryError::NonCanonicalBase64Url)
}

/// Signal account IDs are not required to be version 4 UUIDs.
fn account_bytes(value: &str) -> Result<[u8; 16], RecoveryError> {
    let hex: String = value.split('-').collect();
    let shape: Vec<usize> = value.split('-').map(str::len).collect();
    if shape != [8, 4, 4, 4, 12] {
        return Err(RecoveryError::InvalidUuidV4);
    }
    let mut out = [0u8; 16];
    for (byte, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
        let high = hex_nibble_lower(pair[0]).ok_or(RecoveryError::InvalidUuidV4)?;
        let low = hex_nibble_lower(pair[1]).ok_or(RecoveryError::InvalidUuidV4)?;
        *byte = (high << 4) | low;
    }
    Ok(out)
}

impl Offer {
    pub fn transcript(&self) -> Result<Vec<u8>, RecoveryError> {
        if self.protocol != PROTOCOL {
            return Err(RecoveryError::WrongProtocol);
        }
        if !is_valid_product(&self.product) {
            return Err(RecoveryError::InvalidProduct);
        }
        let max = i64::MAX as u64;
        if !(1..=max).contains(&self.generation) || !(1..=max).contains(&self.sequence) {
            return Err(RecoveryError::InvalidGeneration);
        }
        if self.label.len() > MAX_LABEL_BYTES
            || self.label.chars().any(char::is_control)
            || self.endpoint.is_empty()
            || self.endpoint.len() > MAX_ENDPOINT_BYTES
        {
            return Err(RecoveryError::InvalidPayloadKeys);
        }
        let p256dh = b64url_decode_canonical(&self.p256dh)?;
        let auth = b64url_decode_canonical(&self.auth)?;
        if p256dh.len() != 65 || auth.len() != 16 {
            return Err(RecoveryError::InvalidPayloadKeys);
        }
        let mut out = Vec::with_capacity(400 + self.endpoint.len());
        out.extend_from_slice(OFFER_MAGIC);
        out.extend_from_slice(&account_bytes(&self.account_id)?);
        let text = |out: &mut Vec<u8>, value: &str| {
            out.extend_from_slice(&(value.len() as u16).to_be_bytes());
            out.extend_from_slice(value.as_bytes());
        };
        text(&mut out, &self.product);
        out.extend_from_slice(&parse_uuidv4(&self.installation_id)?);
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        text(&mut out, &self.label);
        out.extend_from_slice(&key32(&self.controller_public_key)?);
        out.extend_from_slice(&key32(&self.device_public_key)?);
        out.extend_from_slice(&key32(&self.pairing_secret)?);
        out.push(u8::from(self.lock_allowed));
        out.push(u8::from(self.erase_allowed));
        text(&mut out, &self.endpoint);
        out.extend_from_slice(&p256dh);
        out.extend_from_slice(&auth);
        Ok(out)
    }

    /// Parses an offer and checks the phone's own signature. The signature only
    /// proves the offer is consistent. The owner establishes trust in the phone
    /// by comparing `device_fingerprint`.
    pub fn parse_signed(bytes: &[u8]) -> Result<Self, RecoveryError> {
        if bytes.len() > MAX_JSON_BYTES {
            return Err(RecoveryError::PayloadTooLarge);
        }
        // Serde also accepts arrays for structs. Require an object.
        if bytes.first() != Some(&b'{') {
            return Err(RecoveryError::InvalidJson);
        }
        let offer: Self = serde_json::from_slice(bytes).map_err(|_| RecoveryError::InvalidJson)?;
        let signature: [u8; SIGNATURE_BYTES] = b64url_decode_canonical(&offer.signature)?
            .try_into()
            .map_err(|_| RecoveryError::InvalidSignature)?;
        verify_bytes(
            &key32(&offer.device_public_key)?,
            &offer.transcript()?,
            &signature,
        )?;
        Ok(offer)
    }

    pub fn sign(&mut self, device_seed: &[u8; SEED_BYTES]) -> Result<(), RecoveryError> {
        self.signature = b64url_encode(&sign_bytes(device_seed, &self.transcript()?)?);
        Ok(())
    }

    pub fn device_fingerprint(&self) -> Result<String, RecoveryError> {
        Ok(public_key_fingerprint(&key32(&self.device_public_key)?))
    }

    pub fn allows(&self, action: Action) -> bool {
        match action {
            Action::Lock => self.lock_allowed,
            Action::Erase => self.erase_allowed,
        }
    }

    pub fn is_revocation(&self) -> bool {
        !self.lock_allowed && !self.erase_allowed
    }
}

/// Plaintext of one encrypted push. `sent_at` is set by the sender for every
/// attempt. RFC 8291 encryption keeps the push provider from changing it.
/// No `Debug`: it holds the pairing secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delivery {
    pub protocol: String,
    pub command: String,
    pub controller_public_key: String,
    pub pairing_secret: String,
    pub sent_at: i64,
}

impl Delivery {
    pub fn new(offer: &Offer, frame: &[u8], sent_at: i64) -> Self {
        Self {
            protocol: PROTOCOL.to_owned(),
            command: b64url_encode(frame),
            controller_public_key: offer.controller_public_key.clone(),
            pairing_secret: offer.pairing_secret.clone(),
            sent_at,
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, RecoveryError> {
        let bytes = serde_json::to_vec(self).map_err(|_| RecoveryError::InvalidJson)?;
        if bytes.len() > MAX_JSON_BYTES {
            return Err(RecoveryError::PayloadTooLarge);
        }
        Ok(bytes)
    }
}

/// Tells the phone which of its offers the owner's computer has stored and
/// approved. Carries the pairing secret as proof that the owner's relay sent it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirmation {
    pub protocol: String,
    pub confirmed_generation: u64,
    pub confirmed_sequence: u64,
    pub pairing_secret: String,
}

impl Confirmation {
    pub fn new(offer: &Offer) -> Self {
        Self {
            protocol: PROTOCOL.to_owned(),
            confirmed_generation: offer.generation,
            confirmed_sequence: offer.sequence,
            pairing_secret: offer.pairing_secret.clone(),
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, RecoveryError> {
        serde_json::to_vec(self).map_err(|_| RecoveryError::InvalidJson)
    }
}

/// The receiver's decision. `stored` maps an action to its saved commitment.
/// Kept here as the reference for the Android implementation and shared vectors.
pub fn verify_delivery(
    plaintext: &[u8],
    stored: impl Fn(Action) -> [u8; COMMITMENT_BYTES],
    now: i64,
) -> Result<Command, RecoveryError> {
    let body = strip_validated_padding(plaintext)?;
    if body.first() != Some(&b'{') {
        return Err(RecoveryError::InvalidJson);
    }
    let delivery: Delivery =
        serde_json::from_slice(body).map_err(|_| RecoveryError::InvalidJson)?;
    if delivery.protocol != PROTOCOL {
        return Err(RecoveryError::WrongProtocol);
    }
    let frame = b64url_decode_canonical(&delivery.command)?;
    let (command, transcript, signature) = split_frame(&frame)?;
    let controller = key32(&delivery.controller_public_key)?;
    let expected = pairing_commitment(
        &key32(&delivery.pairing_secret)?,
        command.action,
        &command.product,
        &command.installation_id,
        command.enrollment_generation,
        &controller,
    )?;
    let saved = stored(command.action);
    let difference = expected
        .iter()
        .zip(saved.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    if difference != 0 {
        return Err(RecoveryError::InstallationMismatch);
    }
    verify_bytes(&controller, transcript, &signature)?;
    command.validate_time(now)?;
    if command.delivery_mode == DeliveryMode::UntilReconnect {
        if delivery.sent_at > now.saturating_add(CLOCK_TOLERANCE_SECONDS) {
            return Err(RecoveryError::FutureCommand);
        }
        if now.saturating_sub(delivery.sent_at) > RESEND_SECONDS + CLOCK_TOLERANCE_SECONDS {
            return Err(RecoveryError::Expired);
        }
    }
    Ok(command)
}

fn split_frame(frame: &[u8]) -> Result<(Command, &[u8], [u8; SIGNATURE_BYTES]), RecoveryError> {
    if frame.len() < SIGNATURE_BYTES {
        return Err(RecoveryError::Truncated);
    }
    let (transcript, signature) = frame.split_at(frame.len() - SIGNATURE_BYTES);
    let (command, consumed) = decode_transcript(transcript)?;
    if consumed != transcript.len() {
        return Err(RecoveryError::TrailingBytes);
    }
    let signature = signature
        .try_into()
        .map_err(|_| RecoveryError::InvalidSignature)?;
    Ok((command, transcript, signature))
}

/// Checks a signed command against a paired phone before queueing it.
pub fn verify_for_offer(frame: &[u8], offer: &Offer, now: i64) -> Result<Command, RecoveryError> {
    let (command, transcript, signature) = split_frame(frame)?;
    verify_bytes(
        &key32(&offer.controller_public_key)?,
        transcript,
        &signature,
    )?;
    if command.product != offer.product {
        return Err(RecoveryError::ProductMismatch);
    }
    if command.installation_id != parse_uuidv4(&offer.installation_id)? {
        return Err(RecoveryError::InstallationMismatch);
    }
    if command.enrollment_generation != offer.generation {
        return Err(RecoveryError::GenerationMismatch);
    }
    command.validate_time(now)?;
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const NOW: i64 = 1_766_300_000;
    const OWNER: [u8; 32] = [1; 32];
    const DEVICE: [u8; 32] = [2; 32];
    const FIXTURE: &str =
        include_str!("../../../contracts/remote-control/v2/fixtures/vectors.json");

    fn offer() -> Offer {
        let mut offer = Offer {
            protocol: PROTOCOL.into(),
            account_id: "aaaaaaaa-bbbb-1ccc-8ddd-eeeeeeeeeeee".into(),
            product: "collieim-android-trailblazer".into(),
            installation_id: "11111111-2222-4333-8444-555555555555".into(),
            generation: 3,
            sequence: 7,
            label: "Synthetic phone".into(),
            controller_public_key: b64url_encode(&public_key_from_seed(&OWNER)),
            device_public_key: b64url_encode(&public_key_from_seed(&DEVICE)),
            pairing_secret: b64url_encode(&[9; 32]),
            lock_allowed: true,
            erase_allowed: true,
            endpoint: "https://push.example.org/up/synthetic".into(),
            p256dh: b64url_encode(&[&[4u8][..], &[5; 64]].concat()),
            auth: b64url_encode(&[6; 16]),
            signature: String::new(),
        };
        offer.sign(&DEVICE).unwrap();
        offer
    }

    fn frame(offer: &Offer, action: Action, mode: DeliveryMode) -> Vec<u8> {
        let expires = if mode == DeliveryMode::BoundedTtl {
            NOW + 3600
        } else {
            0
        };
        let command = Command::new_with_mode(
            action,
            mode,
            offer.product.clone(),
            parse_uuidv4(&offer.installation_id).unwrap(),
            offer.generation,
            parse_uuidv4("99999999-8888-4777-8666-555555555551").unwrap(),
            NOW - 10,
            expires,
        )
        .unwrap();
        sign_command(&OWNER, &command).unwrap()
    }

    fn stored(offer: &Offer) -> impl Fn(Action) -> [u8; 32] + '_ {
        move |action| {
            if !offer.allows(action) {
                return [0xEE; 32];
            }
            pairing_commitment(
                &key32(&offer.pairing_secret).unwrap(),
                action,
                &offer.product,
                &parse_uuidv4(&offer.installation_id).unwrap(),
                offer.generation,
                &key32(&offer.controller_public_key).unwrap(),
            )
            .unwrap()
        }
    }

    fn vectors() -> Value {
        let offer = offer();
        let accept = |name: &str, action, mode, now: i64| {
            let bytes = Delivery::new(&offer, &frame(&offer, action, mode), NOW)
                .to_bytes()
                .unwrap();
            json!({"name": name, "now": now, "action": action.as_str(),
                   "delivery": serde_json::from_slice::<Value>(&bytes).unwrap()})
        };
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        json!({
            "synthetic": true,
            "protocol": PROTOCOL,
            "owner_seed_hex": hex(&OWNER),
            "device_seed_hex": hex(&DEVICE),
            "offer": offer.clone(),
            "confirmation": Confirmation::new(&offer),
            "offer_transcript_hex": hex(&offer.transcript().unwrap()),
            "device_fingerprint": offer.device_fingerprint().unwrap(),
            "lock_commitment_hex": hex(&stored(&offer)(Action::Lock)),
            "erase_commitment_hex": hex(&stored(&offer)(Action::Erase)),
            "accept": [
                accept("lock", Action::Lock, DeliveryMode::BoundedTtl, NOW),
                accept("erase_with_deadline", Action::Erase, DeliveryMode::BoundedTtl, NOW),
                accept("erase_until_cancelled", Action::Erase, DeliveryMode::UntilReconnect, NOW),
                accept("erase_until_cancelled_last_second", Action::Erase,
                       DeliveryMode::UntilReconnect, NOW + RESEND_SECONDS + CLOCK_TOLERANCE_SECONDS),
            ],
            "reject": [
                {"base": "erase_until_cancelled", "error": "expired",
                 "now": NOW + RESEND_SECONDS + CLOCK_TOLERANCE_SECONDS + 1},
                {"base": "erase_until_cancelled", "error": "future_command",
                 "now": NOW - CLOCK_TOLERANCE_SECONDS - 1},
                {"base": "lock", "error": "expired", "now": NOW + 3600},
                {"base": "lock", "error": "installation_mismatch",
                 "replace": {"pairing_secret": b64url_encode(&[8; 32])}},
                {"base": "lock", "error": "installation_mismatch",
                 "replace": {"controller_public_key": b64url_encode(&public_key_from_seed(&[3; 32]))}},
                {"base": "lock", "error": "wrong_protocol", "replace": {"protocol": PROTOCOL_DISCRIMINANT}},
                {"base": "lock", "error": "invalid_json", "replace": {"extra": 1}},
            ],
        })
    }

    /// `UPDATE_VECTORS=1 cargo test` rewrites the fixture after a reviewed change.
    #[test]
    fn shared_vectors_are_current() {
        let current = vectors();
        if std::env::var_os("UPDATE_VECTORS").is_some() {
            let path = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../contracts/remote-control/v2/fixtures/vectors.json"
            );
            let text = serde_json::to_string_pretty(&current).unwrap() + "\n";
            std::fs::write(path, text).unwrap();
            return;
        }
        assert_eq!(serde_json::from_str::<Value>(FIXTURE).unwrap(), current);
    }

    #[test]
    fn deliveries_follow_the_vectors() {
        let offer = offer();
        let vectors = vectors();
        let accepted = vectors["accept"].as_array().unwrap();
        for case in accepted {
            let mut bytes = serde_json::to_vec(&case["delivery"]).unwrap();
            bytes.resize(MAX_PLAINTEXT_BYTES, b' ');
            let command =
                verify_delivery(&bytes, stored(&offer), case["now"].as_i64().unwrap()).unwrap();
            assert_eq!(command.action.as_str(), case["action"]);
        }
        for case in vectors["reject"].as_array().unwrap() {
            let base = accepted.iter().find(|a| a["name"] == case["base"]).unwrap();
            let mut delivery = base["delivery"].clone();
            for (key, value) in case["replace"].as_object().into_iter().flatten() {
                delivery[key] = value.clone();
            }
            let now = case["now"].as_i64().unwrap_or(NOW);
            let error =
                verify_delivery(&serde_json::to_vec(&delivery).unwrap(), stored(&offer), now)
                    .unwrap_err();
            assert_eq!(error.code(), case["error"], "{case}");
        }
    }

    #[test]
    fn a_disabled_action_and_a_forged_signature_are_refused() {
        let mut offer = offer();
        let mut signed = frame(&offer, Action::Lock, DeliveryMode::BoundedTtl);
        offer.lock_allowed = false;
        let bytes = Delivery::new(&offer, &signed, NOW).to_bytes().unwrap();
        assert_eq!(
            verify_delivery(&bytes, stored(&offer), NOW),
            Err(RecoveryError::InstallationMismatch)
        );
        offer.lock_allowed = true;
        *signed.last_mut().unwrap() ^= 1;
        let bytes = Delivery::new(&offer, &signed, NOW).to_bytes().unwrap();
        assert_eq!(
            verify_delivery(&bytes, stored(&offer), NOW),
            Err(RecoveryError::InvalidSignature)
        );
    }

    #[test]
    fn every_offer_field_is_signed() {
        let signed = serde_json::to_value(offer()).unwrap();
        assert!(Offer::parse_signed(&serde_json::to_vec(&signed).unwrap()).is_ok());
        for (key, value) in [
            ("account_id", json!("aaaaaaaa-bbbb-1ccc-8ddd-eeeeeeeeeeef")),
            ("product", json!("collieim-android")),
            (
                "installation_id",
                json!("11111111-2222-4333-8444-555555555556"),
            ),
            ("generation", json!(4)),
            ("sequence", json!(8)),
            ("label", json!("Another phone")),
            ("controller_public_key", json!(b64url_encode(&[7; 32]))),
            (
                "device_public_key",
                json!(b64url_encode(&public_key_from_seed(&[3; 32]))),
            ),
            ("pairing_secret", json!(b64url_encode(&[8; 32]))),
            ("lock_allowed", json!(false)),
            ("erase_allowed", json!(false)),
            ("endpoint", json!("https://push.example.org/up/other")),
            ("p256dh", json!(b64url_encode(&[4; 65]))),
            ("auth", json!(b64url_encode(&[7; 16]))),
        ] {
            let mut changed = signed.clone();
            changed[key] = value;
            assert!(
                Offer::parse_signed(&serde_json::to_vec(&changed).unwrap()).is_err(),
                "{key} was not covered by the signature"
            );
        }
        assert_eq!(
            signed.as_object().unwrap().len(),
            16,
            "cover new fields above"
        );
    }

    #[test]
    fn queueing_checks_the_paired_phone() {
        let offer = offer();
        let signed = frame(&offer, Action::Erase, DeliveryMode::UntilReconnect);
        assert!(verify_for_offer(&signed, &offer, NOW).is_ok());
        let mut newer = offer.clone();
        newer.generation += 1;
        assert_eq!(
            verify_for_offer(&signed, &newer, NOW),
            Err(RecoveryError::GenerationMismatch)
        );
        let mut other = offer;
        other.controller_public_key = b64url_encode(&public_key_from_seed(&[3; 32]));
        assert_eq!(
            verify_for_offer(&signed, &other, NOW),
            Err(RecoveryError::InvalidSignature)
        );
    }
}
