use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_compact::{KeyPair, PublicKey, Seed, Signature};
use serde::{Deserialize, Deserializer as _, Serialize};
use std::collections::BTreeSet;
use std::fmt;

pub mod v2;

pub const PROTOCOL_DISCRIMINANT: &str = "remote-control/v1";
pub const MAGIC: &[u8; 16] = b"COLLIESOCKET-RC\x01";
pub const RECEIPT_MAGIC: &[u8; 24] = b"COLLIESOCKET-RC-RCPT\x00\x00\x00\x01";
pub const CHECK_MAGIC: &[u8; 24] = b"COLLIESOCKET-RC-CHEK\x00\x00\x00\x01";
pub const ACK_MAGIC: &[u8; 24] = b"COLLIESOCKET-RC-ACK\x00\x00\x00\x00\x01";
pub const VERSION: u8 = 1;
pub const PURPOSE: &str = "owner-recovery";
pub const MAX_LIFETIME_SECONDS: i64 = 86_400;
pub const CLOCK_TOLERANCE_SECONDS: i64 = 60;
pub const MAX_PRODUCT_BYTES: usize = 64;
pub const MAX_JSON_BYTES: usize = 3072;
pub const MAX_PLAINTEXT_BYTES: usize = 3993;
pub const SIGNATURE_BYTES: usize = 64;
pub const PUBLIC_KEY_BYTES: usize = 32;
pub const SEED_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Lock = 1,
    Erase = 2,
}

impl Action {
    pub fn as_byte(self) -> u8 {
        self as u8
    }

    pub fn from_byte(b: u8) -> Result<Self, RecoveryError> {
        match b {
            1 => Ok(Self::Lock),
            2 => Ok(Self::Erase),
            _ => Err(RecoveryError::UnknownAction),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lock => "lock",
            Self::Erase => "erase",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryMode {
    BoundedTtl = 0,
    UntilReconnect = 1,
}

impl DeliveryMode {
    pub fn as_byte(self) -> u8 {
        self as u8
    }

    pub fn from_byte(b: u8) -> Result<Self, RecoveryError> {
        match b {
            0 => Ok(Self::BoundedTtl),
            1 => Ok(Self::UntilReconnect),
            _ => Err(RecoveryError::UnknownDeliveryMode),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::BoundedTtl => "bounded_ttl",
            Self::UntilReconnect => "until_reconnect",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub version: u8,
    pub purpose: String,
    pub action: Action,
    pub delivery_mode: DeliveryMode,
    pub product: String,
    pub installation_id: [u8; 16],
    pub enrollment_generation: u64,
    pub command_id: [u8; 16],
    pub issued_at: i64,
    pub expires_at: i64,
}

impl Command {
    pub fn new(
        action: Action,
        product: String,
        installation_id: [u8; 16],
        enrollment_generation: u64,
        command_id: [u8; 16],
        issued_at: i64,
        expires_at: i64,
    ) -> Result<Self, RecoveryError> {
        Self::new_with_mode(
            action,
            DeliveryMode::BoundedTtl,
            product,
            installation_id,
            enrollment_generation,
            command_id,
            issued_at,
            expires_at,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_mode(
        action: Action,
        delivery_mode: DeliveryMode,
        product: String,
        installation_id: [u8; 16],
        enrollment_generation: u64,
        command_id: [u8; 16],
        issued_at: i64,
        expires_at: i64,
    ) -> Result<Self, RecoveryError> {
        let cmd = Self {
            version: VERSION,
            purpose: PURPOSE.to_owned(),
            action,
            delivery_mode,
            product,
            installation_id,
            enrollment_generation,
            command_id,
            issued_at,
            expires_at,
        };
        cmd.validate_fields()?;
        Ok(cmd)
    }

    pub fn validate_fields(&self) -> Result<(), RecoveryError> {
        if self.version != VERSION {
            return Err(RecoveryError::WrongVersion);
        }
        if self.purpose != PURPOSE {
            return Err(RecoveryError::WrongPurpose);
        }
        if self.delivery_mode == DeliveryMode::UntilReconnect && self.action != Action::Erase {
            return Err(RecoveryError::UntilReconnectEraseOnly);
        }
        if !is_valid_product(&self.product) {
            return Err(RecoveryError::InvalidProduct);
        }
        if !is_uuidv4_bytes(&self.installation_id) || !is_uuidv4_bytes(&self.command_id) {
            return Err(RecoveryError::InvalidUuidV4);
        }
        if self.enrollment_generation < 1 {
            return Err(RecoveryError::InvalidGeneration);
        }
        match self.delivery_mode {
            DeliveryMode::BoundedTtl => {
                if self.expires_at <= self.issued_at {
                    return Err(RecoveryError::NonPositiveLifetime);
                }
                if self
                    .expires_at
                    .checked_sub(self.issued_at)
                    .map_or(true, |d| d > MAX_LIFETIME_SECONDS)
                {
                    return Err(RecoveryError::LifetimeTooLong);
                }
            }
            DeliveryMode::UntilReconnect => {
                if self.expires_at != 0 {
                    return Err(RecoveryError::InvalidUntilReconnectExpiry);
                }
            }
        }
        Ok(())
    }

    pub fn validate_time(&self, now: i64) -> Result<(), RecoveryError> {
        match self.delivery_mode {
            DeliveryMode::BoundedTtl => {
                if self.expires_at <= self.issued_at {
                    return Err(RecoveryError::NonPositiveLifetime);
                }
                if self
                    .expires_at
                    .checked_sub(self.issued_at)
                    .map_or(true, |d| d > MAX_LIFETIME_SECONDS)
                {
                    return Err(RecoveryError::LifetimeTooLong);
                }
                if self.issued_at > now.saturating_add(CLOCK_TOLERANCE_SECONDS) {
                    return Err(RecoveryError::FutureCommand);
                }
                if now >= self.expires_at {
                    return Err(RecoveryError::Expired);
                }
            }
            DeliveryMode::UntilReconnect => {
                if self.action != Action::Erase {
                    return Err(RecoveryError::UntilReconnectEraseOnly);
                }
                if self.expires_at != 0 {
                    return Err(RecoveryError::InvalidUntilReconnectExpiry);
                }
                if self.issued_at > now.saturating_add(CLOCK_TOLERANCE_SECONDS) {
                    return Err(RecoveryError::FutureCommand);
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryError {
    PayloadTooLarge,
    Bom,
    InvalidUtf8,
    DuplicateKey,
    InvalidJson,
    InvalidPayloadKeys,
    WrongProtocol,
    NonCanonicalBase64Url,
    Truncated,
    TrailingBytes,
    BadMagic,
    WrongVersion,
    WrongPurpose,
    UnknownAction,
    UnknownDeliveryMode,
    UntilReconnectEraseOnly,
    InvalidUntilReconnectExpiry,
    InvalidProduct,
    InvalidUuidV4,
    InvalidGeneration,
    InvalidSignature,
    ProductMismatch,
    InstallationMismatch,
    GenerationMismatch,
    NonPositiveLifetime,
    LifetimeTooLong,
    FutureCommand,
    Expired,
}

impl RecoveryError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::PayloadTooLarge => "payload_too_large",
            Self::Bom => "bom",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::DuplicateKey => "duplicate_key",
            Self::InvalidJson => "invalid_json",
            Self::InvalidPayloadKeys => "invalid_payload_keys",
            Self::WrongProtocol => "wrong_protocol",
            Self::NonCanonicalBase64Url => "non_canonical_base64url",
            Self::Truncated => "truncated",
            Self::TrailingBytes => "trailing_bytes",
            Self::BadMagic => "bad_magic",
            Self::WrongVersion => "wrong_version",
            Self::WrongPurpose => "wrong_purpose",
            Self::UnknownAction => "unknown_action",
            Self::UnknownDeliveryMode => "unknown_delivery_mode",
            Self::UntilReconnectEraseOnly => "until_reconnect_erase_only",
            Self::InvalidUntilReconnectExpiry => "invalid_until_reconnect_expiry",
            Self::InvalidProduct => "invalid_product",
            Self::InvalidUuidV4 => "invalid_uuidv4",
            Self::InvalidGeneration => "invalid_generation",
            Self::InvalidSignature => "invalid_signature",
            Self::ProductMismatch => "product_mismatch",
            Self::InstallationMismatch => "installation_mismatch",
            Self::GenerationMismatch => "generation_mismatch",
            Self::NonPositiveLifetime => "non_positive_lifetime",
            Self::LifetimeTooLong => "lifetime_too_long",
            Self::FutureCommand => "future_command",
            Self::Expired => "expired",
        }
    }
}

impl fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for RecoveryError {}

fn is_valid_product(product: &str) -> bool {
    let bytes = product.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PRODUCT_BYTES {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_uuidv4_bytes(raw: &[u8; 16]) -> bool {
    (raw[6] & 0xF0) == 0x40 && (raw[8] & 0xC0) == 0x80
}

pub fn parse_uuidv4(s: &str) -> Result<[u8; 16], RecoveryError> {
    if s.len() != 36 {
        return Err(RecoveryError::InvalidUuidV4);
    }
    let b = s.as_bytes();
    if b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
        return Err(RecoveryError::InvalidUuidV4);
    }
    let mut out = [0u8; 16];
    let mut idx = 0usize;
    let mut i = 0usize;
    while i < 36 {
        if b[i] == b'-' {
            i += 1;
            continue;
        }
        let hi = hex_nibble_lower(b[i]).ok_or(RecoveryError::InvalidUuidV4)?;
        let lo = hex_nibble_lower(b[i + 1]).ok_or(RecoveryError::InvalidUuidV4)?;
        out[idx] = (hi << 4) | lo;
        idx += 1;
        i += 2;
    }
    if !is_uuidv4_bytes(&out) {
        return Err(RecoveryError::InvalidUuidV4);
    }
    Ok(out)
}

pub fn format_uuidv4(raw: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        raw[0], raw[1], raw[2], raw[3],
        raw[4], raw[5],
        raw[6], raw[7],
        raw[8], raw[9],
        raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    )
}

fn hex_nibble_lower(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

pub fn random_uuidv4() -> [u8; 16] {
    let mut raw = [0u8; 16];
    let seed = Seed::generate();
    raw.copy_from_slice(&seed[..16]);
    raw[6] = (raw[6] & 0x0F) | 0x40;
    raw[8] = (raw[8] & 0x3F) | 0x80;
    raw
}

pub fn b64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub fn b64url_decode_canonical(value: &str) -> Result<Vec<u8>, RecoveryError> {
    if value.is_empty() {
        return Err(RecoveryError::NonCanonicalBase64Url);
    }
    if value
        .bytes()
        .any(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    {
        return Err(RecoveryError::NonCanonicalBase64Url);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(value.as_bytes())
        .map_err(|_| RecoveryError::NonCanonicalBase64Url)?;
    if b64url_encode(&decoded) != value {
        return Err(RecoveryError::NonCanonicalBase64Url);
    }
    Ok(decoded)
}

pub fn encode_transcript(cmd: &Command) -> Result<Vec<u8>, RecoveryError> {
    cmd.validate_fields()?;
    let purpose = cmd.purpose.as_bytes();
    let product = cmd.product.as_bytes();
    let mut out =
        Vec::with_capacity(MAGIC.len() + 1 + 2 + purpose.len() + 2 + 2 + product.len() + 56);
    out.extend_from_slice(MAGIC);
    out.push(cmd.version);
    out.extend_from_slice(&(purpose.len() as u16).to_be_bytes());
    out.extend_from_slice(purpose);
    out.push(cmd.action.as_byte());
    out.push(cmd.delivery_mode.as_byte());
    out.extend_from_slice(&(product.len() as u16).to_be_bytes());
    out.extend_from_slice(product);
    out.extend_from_slice(&cmd.installation_id);
    out.extend_from_slice(&cmd.enrollment_generation.to_be_bytes());
    out.extend_from_slice(&cmd.command_id);
    out.extend_from_slice(&cmd.issued_at.to_be_bytes());
    out.extend_from_slice(&cmd.expires_at.to_be_bytes());
    Ok(out)
}

pub fn decode_transcript(data: &[u8]) -> Result<(Command, usize), RecoveryError> {
    let mut pos = 0usize;
    if data.len() < MAGIC.len() + 1 {
        return Err(RecoveryError::Truncated);
    }
    if &data[pos..pos + MAGIC.len()] != MAGIC {
        return Err(RecoveryError::BadMagic);
    }
    pos += MAGIC.len();

    let version = data[pos];
    pos += 1;
    if version != VERSION {
        return Err(RecoveryError::WrongVersion);
    }

    if pos + 2 > data.len() {
        return Err(RecoveryError::Truncated);
    }
    let purpose_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    if pos + purpose_len > data.len() {
        return Err(RecoveryError::Truncated);
    }
    let purpose = std::str::from_utf8(&data[pos..pos + purpose_len])
        .map_err(|_| RecoveryError::InvalidUtf8)?;
    pos += purpose_len;
    if purpose != PURPOSE {
        return Err(RecoveryError::WrongPurpose);
    }

    if pos + 2 > data.len() {
        return Err(RecoveryError::Truncated);
    }
    let action = Action::from_byte(data[pos])?;
    pos += 1;
    let delivery_mode = DeliveryMode::from_byte(data[pos])?;
    pos += 1;
    if delivery_mode == DeliveryMode::UntilReconnect && action != Action::Erase {
        return Err(RecoveryError::UntilReconnectEraseOnly);
    }

    if pos + 2 > data.len() {
        return Err(RecoveryError::Truncated);
    }
    let product_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    if product_len == 0 || product_len > MAX_PRODUCT_BYTES || pos + product_len > data.len() {
        return Err(RecoveryError::InvalidProduct);
    }
    let product = std::str::from_utf8(&data[pos..pos + product_len])
        .map_err(|_| RecoveryError::InvalidUtf8)?;
    pos += product_len;
    if !is_valid_product(product) {
        return Err(RecoveryError::InvalidProduct);
    }

    if pos + 56 > data.len() {
        return Err(RecoveryError::Truncated);
    }
    let mut installation_id = [0u8; 16];
    installation_id.copy_from_slice(&data[pos..pos + 16]);
    pos += 16;
    if !is_uuidv4_bytes(&installation_id) {
        return Err(RecoveryError::InvalidUuidV4);
    }

    let enrollment_generation = u64::from_be_bytes(data[pos..pos + 8].try_into().unwrap());
    pos += 8;
    if enrollment_generation < 1 {
        return Err(RecoveryError::InvalidGeneration);
    }

    let mut command_id = [0u8; 16];
    command_id.copy_from_slice(&data[pos..pos + 16]);
    pos += 16;
    if !is_uuidv4_bytes(&command_id) {
        return Err(RecoveryError::InvalidUuidV4);
    }

    let issued_at = i64::from_be_bytes(data[pos..pos + 8].try_into().unwrap());
    pos += 8;
    let expires_at = i64::from_be_bytes(data[pos..pos + 8].try_into().unwrap());
    pos += 8;

    let cmd = Command {
        version,
        purpose: purpose.to_owned(),
        action,
        delivery_mode,
        product: product.to_owned(),
        installation_id,
        enrollment_generation,
        command_id,
        issued_at,
        expires_at,
    };
    Ok((cmd, pos))
}

pub fn generate_keypair() -> ([u8; SEED_BYTES], [u8; PUBLIC_KEY_BYTES]) {
    let kp = KeyPair::generate();
    let mut seed = [0u8; SEED_BYTES];
    seed.copy_from_slice(kp.sk.seed().as_ref());
    let mut pk = [0u8; PUBLIC_KEY_BYTES];
    pk.copy_from_slice(kp.pk.as_ref());
    (seed, pk)
}

pub fn public_key_from_seed(seed: &[u8; SEED_BYTES]) -> [u8; PUBLIC_KEY_BYTES] {
    let s = Seed::from_slice(seed).expect("32-byte seed");
    let kp = KeyPair::from_seed(s);
    let mut pk = [0u8; PUBLIC_KEY_BYTES];
    pk.copy_from_slice(kp.pk.as_ref());
    pk
}

/// Human-comparable fingerprint derived from the Ed25519 verifying key bytes.
/// Uses the canonical hex prefix grouped for easy out-of-band confirmation.
pub fn public_key_fingerprint(pubkey: &[u8; PUBLIC_KEY_BYTES]) -> String {
    let hex: String = pubkey.iter().take(12).map(|b| format!("{b:02X}")).collect();
    let mut parts = Vec::with_capacity(6);
    for chunk in hex.as_bytes().chunks(4) {
        parts.push(std::str::from_utf8(chunk).unwrap_or(""));
    }
    parts.join("-")
}

pub fn sign_command(seed: &[u8; SEED_BYTES], cmd: &Command) -> Result<Vec<u8>, RecoveryError> {
    let transcript = encode_transcript(cmd)?;
    let s = Seed::from_slice(seed).map_err(|_| RecoveryError::InvalidSignature)?;
    let kp = KeyPair::from_seed(s);
    let sig = kp.sk.sign(&transcript, None);
    let mut frame = Vec::with_capacity(transcript.len() + SIGNATURE_BYTES);
    frame.extend_from_slice(&transcript);
    frame.extend_from_slice(sig.as_ref());
    Ok(frame)
}

pub fn encode_payload(frame: &[u8]) -> Result<Vec<u8>, RecoveryError> {
    let json = serde_json::json!({
        "protocol": PROTOCOL_DISCRIMINANT,
        "command": b64url_encode(frame),
    });
    let bytes = serde_json::to_vec(&json).map_err(|_| RecoveryError::InvalidJson)?;
    if bytes.len() > MAX_JSON_BYTES {
        return Err(RecoveryError::PayloadTooLarge);
    }
    Ok(bytes)
}

/// Bounds padded plaintext at 3993 bytes, strips only trailing ASCII spaces
/// (`0x20`), and enforces the 3072-byte JSON cap before encryption or parsing.
pub fn strip_validated_padding(payload_bytes: &[u8]) -> Result<&[u8], RecoveryError> {
    if payload_bytes.len() > MAX_PLAINTEXT_BYTES {
        return Err(RecoveryError::PayloadTooLarge);
    }
    let mut end = payload_bytes.len();
    while end > 0 && payload_bytes[end - 1] == b' ' {
        end -= 1;
    }
    let trimmed_bytes = &payload_bytes[..end];
    if trimmed_bytes.len() > MAX_JSON_BYTES {
        return Err(RecoveryError::PayloadTooLarge);
    }
    Ok(trimmed_bytes)
}

fn parse_strict_wrapper(payload_bytes: &[u8]) -> Result<Vec<u8>, RecoveryError> {
    let trimmed_bytes = strip_validated_padding(payload_bytes)?;
    if trimmed_bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(RecoveryError::Bom);
    }
    let trimmed = std::str::from_utf8(trimmed_bytes).map_err(|_| RecoveryError::InvalidUtf8)?;

    // Reject duplicate keys in the top-level JSON object before deserializing.
    let mut de = serde_json::Deserializer::from_str(trimmed);
    struct WrapperVisitor;
    impl<'de> serde::de::Visitor<'de> for WrapperVisitor {
        type Value = (String, String);

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a remote-control/v1 JSON object")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut seen = BTreeSet::new();
            let mut protocol: Option<String> = None;
            let mut command: Option<String> = None;
            while let Some(key) = map.next_key::<String>()? {
                if !seen.insert(key.clone()) {
                    return Err(serde::de::Error::custom("duplicate_key"));
                }
                match key.as_str() {
                    "protocol" => protocol = Some(map.next_value::<String>()?),
                    "command" => command = Some(map.next_value::<String>()?),
                    _ => return Err(serde::de::Error::custom("invalid_payload_keys")),
                }
            }
            match (protocol, command) {
                (Some(p), Some(c)) => Ok((p, c)),
                _ => Err(serde::de::Error::custom("invalid_payload_keys")),
            }
        }
    }

    let (protocol, command) = de.deserialize_map(WrapperVisitor).map_err(|e| {
        let msg = e.to_string();
        if msg.contains("duplicate_key") {
            RecoveryError::DuplicateKey
        } else if msg.contains("invalid_payload_keys") {
            RecoveryError::InvalidPayloadKeys
        } else {
            RecoveryError::InvalidJson
        }
    })?;
    de.end().map_err(|_| RecoveryError::TrailingBytes)?;

    if protocol != PROTOCOL_DISCRIMINANT {
        return Err(RecoveryError::WrongProtocol);
    }
    b64url_decode_canonical(&command)
}

/// Validates envelope structure and time bounds for relay forwarding without
/// needing or holding the owner's signing key.
pub fn parse_envelope_for_relay(payload_bytes: &[u8], now: i64) -> Result<Command, RecoveryError> {
    let frame = parse_strict_wrapper(payload_bytes)?;
    if frame.len() < SIGNATURE_BYTES {
        return Err(RecoveryError::Truncated);
    }
    let transcript = &frame[..frame.len() - SIGNATURE_BYTES];
    let (cmd, consumed) = decode_transcript(transcript)?;
    if consumed != transcript.len() {
        return Err(RecoveryError::TrailingBytes);
    }
    cmd.validate_time(now)?;
    Ok(cmd)
}

/// Fully verifies a remote-control/v1 payload on the target device against the
/// enrolled owner verifying key and exact local identity binding.
pub fn verify_payload(
    payload_bytes: &[u8],
    pubkey_bytes: &[u8; PUBLIC_KEY_BYTES],
    expected_product: &str,
    expected_installation_id: [u8; 16],
    expected_generation: u64,
    now: i64,
) -> Result<Command, RecoveryError> {
    let frame = parse_strict_wrapper(payload_bytes)?;
    if frame.len() < SIGNATURE_BYTES {
        return Err(RecoveryError::Truncated);
    }
    let (transcript, sig_bytes) = frame.split_at(frame.len() - SIGNATURE_BYTES);
    let (cmd, consumed) = decode_transcript(transcript)?;
    if consumed != transcript.len() {
        return Err(RecoveryError::TrailingBytes);
    }

    let pk = PublicKey::from_slice(pubkey_bytes).map_err(|_| RecoveryError::InvalidSignature)?;
    let sig = Signature::from_slice(sig_bytes).map_err(|_| RecoveryError::InvalidSignature)?;
    pk.verify(transcript, &sig)
        .map_err(|_| RecoveryError::InvalidSignature)?;

    if cmd.product != expected_product {
        return Err(RecoveryError::ProductMismatch);
    }
    if cmd.installation_id != expected_installation_id {
        return Err(RecoveryError::InstallationMismatch);
    }
    if cmd.enrollment_generation != expected_generation {
        return Err(RecoveryError::GenerationMismatch);
    }
    cmd.validate_time(now)?;
    Ok(cmd)
}

/// Canonical domain-separated transcript for device-signed opt-in receipt.
#[allow(clippy::too_many_arguments)]
pub fn encode_receipt_transcript(
    account_id: &[u8; 16],
    receiver_id: &[u8; 16],
    product: &str,
    installation_id: &[u8; 16],
    enrollment_generation: u64,
    controller_pubkey: &[u8; PUBLIC_KEY_BYTES],
    erase_allowed: bool,
    erase_after_unlink_consented: bool,
    reachability: &str,
) -> Result<Vec<u8>, RecoveryError> {
    if !is_valid_product(product) || enrollment_generation < 1 {
        return Err(RecoveryError::InvalidProduct);
    }
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(RECEIPT_MAGIC);
    out.extend_from_slice(account_id);
    out.extend_from_slice(receiver_id);
    out.extend_from_slice(&(product.len() as u16).to_be_bytes());
    out.extend_from_slice(product.as_bytes());
    out.extend_from_slice(installation_id);
    out.extend_from_slice(&enrollment_generation.to_be_bytes());
    out.extend_from_slice(controller_pubkey);
    out.push(u8::from(erase_allowed));
    out.push(u8::from(erase_after_unlink_consented));
    out.extend_from_slice(&(reachability.len() as u16).to_be_bytes());
    out.extend_from_slice(reachability.as_bytes());
    Ok(out)
}

pub fn encode_check_transcript(
    account_id: &[u8; 16],
    receiver_id: &[u8; 16],
    installation_id: &[u8; 16],
    enrollment_generation: u64,
    nonce: &[u8; 16],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(CHECK_MAGIC);
    out.extend_from_slice(account_id);
    out.extend_from_slice(receiver_id);
    out.extend_from_slice(installation_id);
    out.extend_from_slice(&enrollment_generation.to_be_bytes());
    out.extend_from_slice(nonce);
    out
}

pub fn encode_ack_transcript(
    command_id: &[u8; 16],
    installation_id: &[u8; 16],
    enrollment_generation: u64,
    outcome: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(80);
    out.extend_from_slice(ACK_MAGIC);
    out.extend_from_slice(command_id);
    out.extend_from_slice(installation_id);
    out.extend_from_slice(&enrollment_generation.to_be_bytes());
    out.extend_from_slice(&(outcome.len() as u16).to_be_bytes());
    out.extend_from_slice(outcome.as_bytes());
    out
}

pub fn sign_bytes(
    seed: &[u8; SEED_BYTES],
    msg: &[u8],
) -> Result<[u8; SIGNATURE_BYTES], RecoveryError> {
    let s = Seed::from_slice(seed).map_err(|_| RecoveryError::InvalidSignature)?;
    let kp = KeyPair::from_seed(s);
    let sig = kp.sk.sign(msg, None);
    let mut out = [0u8; SIGNATURE_BYTES];
    out.copy_from_slice(sig.as_ref());
    Ok(out)
}

pub fn verify_bytes(
    pubkey: &[u8; PUBLIC_KEY_BYTES],
    msg: &[u8],
    sig_bytes: &[u8; SIGNATURE_BYTES],
) -> Result<(), RecoveryError> {
    let pk = PublicKey::from_slice(pubkey).map_err(|_| RecoveryError::InvalidSignature)?;
    let sig = Signature::from_slice(sig_bytes).map_err(|_| RecoveryError::InvalidSignature)?;
    pk.verify(msg, &sig)
        .map_err(|_| RecoveryError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn shared_contract_vectors_match() {
        let raw = include_str!("../../../contracts/remote-control/v1/fixtures/vectors.json");
        let v: serde_json::Value = serde_json::from_str(raw).unwrap();
        assert_eq!(v["synthetic"].as_bool(), Some(true));

        let pub_vec = hex_decode(v["owner_pubkey_hex"].as_str().unwrap());
        let pubkey: [u8; 32] = pub_vec.try_into().unwrap();

        let seed_vec = hex_decode(v["owner_seed_hex"].as_str().unwrap());
        let seed: [u8; 32] = seed_vec.try_into().unwrap();
        assert_eq!(public_key_from_seed(&seed), pubkey);

        let positive = v["positive"].as_array().unwrap();
        assert!(!positive.is_empty());
        for case in positive {
            let payload_bytes = serde_json::to_vec(&case["payload"]).unwrap();
            let now = case["now"].as_i64().unwrap();
            let expected_product = case["expected_product"].as_str().unwrap();
            let expected_install =
                parse_uuidv4(case["expected_installation_id"].as_str().unwrap()).unwrap();
            let expected_gen = case["expected_generation"].as_u64().unwrap();

            let cmd = verify_payload(
                &payload_bytes,
                &pubkey,
                expected_product,
                expected_install,
                expected_gen,
                now,
            )
            .unwrap_or_else(|e| panic!("{}: unexpected error {e}", case["name"]));

            assert_eq!(
                cmd.action.as_str(),
                case["command"]["action"].as_str().unwrap()
            );
            let transcript = encode_transcript(&cmd).unwrap();
            assert_eq!(
                transcript,
                hex_decode(case["transcript_hex"].as_str().unwrap()),
                "transcript mismatch for {}",
                case["name"]
            );

            // Confirm relay validation also accepts without signing key.
            let relay_cmd = parse_envelope_for_relay(&payload_bytes, now).unwrap();
            assert_eq!(relay_cmd, cmd);
        }

        let negative = v["negative"].as_array().unwrap();
        assert!(!negative.is_empty());
        for case in negative {
            let name = case["name"].as_str().unwrap();
            let payload_bytes = serde_json::to_vec(&case["payload"]).unwrap();
            let now = case["now"].as_i64().unwrap();
            let expected_product = case["expected_product"].as_str().unwrap();
            let expected_install =
                parse_uuidv4(case["expected_installation_id"].as_str().unwrap()).unwrap();
            let expected_gen = case["expected_generation"].as_u64().unwrap();
            let expected_err = case["expected_error"].as_str().unwrap();

            let err = verify_payload(
                &payload_bytes,
                &pubkey,
                expected_product,
                expected_install,
                expected_gen,
                now,
            )
            .expect_err(&format!("negative case unexpectedly passed: {name}"));

            if name == "trailing_garbage" {
                assert!(
                    matches!(
                        err,
                        RecoveryError::TrailingBytes
                            | RecoveryError::InvalidSignature
                            | RecoveryError::Truncated
                    ),
                    "{name}: got {err}"
                );
            } else {
                assert_eq!(
                    err.code(),
                    expected_err,
                    "{name}: got {err}, expected {expected_err}"
                );
            }
        }
    }

    #[test]
    fn keygen_sign_and_verify_roundtrip() {
        let (seed, pk) = generate_keypair();
        assert_eq!(public_key_from_seed(&seed), pk);
        let install = random_uuidv4();
        let cmd_id = random_uuidv4();
        let now = 1_766_300_000;
        let cmd = Command::new(
            Action::Lock,
            "collieim-android-trailblazer".to_owned(),
            install,
            1,
            cmd_id,
            now,
            now + 3600,
        )
        .unwrap();
        let frame = sign_command(&seed, &cmd).unwrap();
        let payload = encode_payload(&frame).unwrap();
        let verified = verify_payload(
            &payload,
            &pk,
            "collieim-android-trailblazer",
            install,
            1,
            now,
        )
        .unwrap();
        assert_eq!(verified, cmd);
        assert!(public_key_fingerprint(&pk).contains('-'));
    }

    #[test]
    fn strict_json_rejects_duplicate_keys_and_bom() {
        let (_, pk) = generate_keypair();
        let dup =
            br#"{"protocol":"remote-control/v1","protocol":"remote-control/v1","command":"x"}"#;
        assert_eq!(
            verify_payload(
                dup,
                &pk,
                "collieim-android-trailblazer",
                random_uuidv4(),
                1,
                1_766_300_000
            )
            .unwrap_err(),
            RecoveryError::DuplicateKey
        );
        let bom = b"\xef\xbb\xbf{\"protocol\":\"remote-control/v1\",\"command\":\"x\"}";
        assert_eq!(
            verify_payload(
                bom,
                &pk,
                "collieim-android-trailblazer",
                random_uuidv4(),
                1,
                1_766_300_000
            )
            .unwrap_err(),
            RecoveryError::Bom
        );
    }

    #[test]
    fn accepts_production_padded_3993_bytes_and_rejects_3994() {
        let (seed, pk) = generate_keypair();
        let install = random_uuidv4();
        let now = 1_766_300_000;
        let cmd = Command::new(
            Action::Lock,
            "collieim-android-trailblazer".to_owned(),
            install,
            1,
            random_uuidv4(),
            now,
            now + 3600,
        )
        .unwrap();
        let mut padded = encode_payload(&sign_command(&seed, &cmd).unwrap()).unwrap();
        assert!(padded.len() <= MAX_JSON_BYTES);
        padded.resize(MAX_PLAINTEXT_BYTES, b' ');
        assert_eq!(padded.len(), MAX_PLAINTEXT_BYTES);

        let verified = verify_payload(
            &padded,
            &pk,
            "collieim-android-trailblazer",
            install,
            1,
            now,
        )
        .unwrap();
        assert_eq!(verified, cmd);

        padded.push(b' ');
        assert_eq!(
            verify_payload(
                &padded,
                &pk,
                "collieim-android-trailblazer",
                install,
                1,
                now
            )
            .unwrap_err(),
            RecoveryError::PayloadTooLarge
        );
    }
}
