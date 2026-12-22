//! Signal-native delivery of pairing/v1 sealed requests.
//!
//! Only the outer transport lives here; every request still goes through
//! [`pairing::submit_via`]. The Pack-facing interface is pinned in
//! `docs/signal-pairing-transport-interface.md`.
use std::{cell::RefCell, future::Future};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use openssl::{hash::MessageDigest, memcmp, pkey::PKey, sign::Signer};
use serde_json::{json, Value};
use tokio::time::{self, Duration, Instant};

use crate::{
    config,
    pairing::{self, Channel, Intent, Offer, MAX_REQUEST_BYTES},
    push,
    push_store::canonical_uuid,
    ws::{provisioning, tls},
};

/// Marks a sealed-request frame sent from the account's own ACI to its bridge.
/// The 17-byte magic shares no prefix with control frames (`COLLIESOCKET-CTRL`).
pub(crate) const FRAME_MAGIC: &[u8; 17] = b"COLLIESOCKET-PAIR";
/// Magic, a zero byte, then frame version 1. UTF-8 `sealed.json` follows.
pub(crate) const FRAME_PREFIX: &[u8; 19] = b"COLLIESOCKET-PAIR\0\x01";
/// The prefix plus the pairing/v1 request limit: 19 + 11,264 bytes.
pub(crate) const MAX_FRAME_BYTES: usize = FRAME_PREFIX.len() + MAX_REQUEST_BYTES as usize;

/// Any content starting with the magic is a pairing frame, valid or not, so a
/// forged or unknown-version frame is never treated as an urgent message.
pub(crate) fn is_frame(content: &[u8]) -> bool {
    content.starts_with(FRAME_MAGIC)
}

/// The text form of a binary ACI (16 bytes). A PNI (`0x01` and 16 bytes) or
/// any other length has none.
fn aci_text(binary: &[u8]) -> Option<String> {
    let bytes: &[u8; 16] = binary.try_into().ok()?;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    Some(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

/// Check the sender, size and framing of a bridge frame before any parsing and
/// return the exact sealed request bytes. `source` is the envelope's binary
/// `source_service_id` (field 19), which Signal's server sets from the
/// sender's credentials; it is absent for sealed-sender envelopes. The retired
/// string field 11 is never consulted. The pairing/v1 transcript is still what
/// authenticates the request.
pub(crate) fn bridge_request<'a>(
    source: Option<&[u8]>,
    content: &'a [u8],
    account: &str,
) -> Result<&'a [u8], &'static str> {
    if !source
        .and_then(aci_text)
        .is_some_and(|source| source.eq_ignore_ascii_case(account))
    {
        return Err("invalid_sender");
    }
    if content.len() > MAX_FRAME_BYTES {
        return Err("input_too_large");
    }
    let Some(request) = content.strip_prefix(FRAME_PREFIX.as_slice()) else {
        return Err("unsupported_version");
    };
    if std::str::from_utf8(request).is_err() {
        return Err("invalid_request");
    }
    Ok(request)
}

pub(crate) struct Listen<'a> {
    pub intent: Intent,
    pub host_label: &'a str,
    pub provider_origin: Option<&'a str>,
    pub ttl: i64,
    pub account: Option<&'a str>,
}

fn failed(session_id: Option<&str>, code: &str) -> Value {
    let mut result = json!({"event": "result", "ok": false, "error": code});
    if let Some(id) = session_id {
        result["session_id"] = json!(id);
    }
    result
}

fn offer_json(offer: &Offer) -> Result<String, &'static str> {
    // The same bytes `pairing create` prints.
    serde_json::to_value(offer)
        .map(|value| value.to_string())
        .map_err(|_| "state_unavailable")
}

fn provisioning_payload(address: &str, offer_json: &str) -> String {
    format!(
        "{{\"collie_pairing_transport\":2,\"signal_provisioning_uuid\":{},\"offer\":{offer_json}}}",
        Value::from(address)
    )
}

/// Domain separator for the transport-3 `add_receiver` account verification tag.
const ACCOUNT_TAG_PREFIX: &[u8; 38] = b"colliesocket-pairing-account-check-v1\0";

fn uuid_bytes(value: &str) -> Result<[u8; 16], &'static str> {
    if !canonical_uuid(value, false) {
        return Err("invalid_offer");
    }
    let mut out = [0u8; 16];
    let mut idx = 0;
    for chunk in value.split('-') {
        for pair in chunk.as_bytes().chunks_exact(2) {
            let hex = std::str::from_utf8(pair).map_err(|_| "invalid_offer")?;
            out[idx] = u8::from_str_radix(hex, 16).map_err(|_| "invalid_offer")?;
            idx += 1;
        }
    }
    Ok(out)
}

fn decode_b64_fixed<const N: usize>(value: &str) -> Result<[u8; N], &'static str> {
    let bytes = B64.decode(value).map_err(|_| "invalid_offer")?;
    let fixed: [u8; N] = bytes.try_into().map_err(|_| "invalid_offer")?;
    if B64.encode(fixed) != value {
        return Err("invalid_offer");
    }
    Ok(fixed)
}

/// Compute the raw 16-byte `account_tag` for transport-3 `add_receiver`.
pub(crate) fn account_tag_bytes(
    server_public_key: &[u8; 32],
    session_id: &[u8; 16],
    bridge_device_id: u32,
    account_id: &[u8; 16],
) -> Result<[u8; 16], &'static str> {
    let mut message = Vec::with_capacity(74);
    message.extend_from_slice(ACCOUNT_TAG_PREFIX);
    message.extend_from_slice(session_id);
    message.extend_from_slice(&bridge_device_id.to_be_bytes());
    message.extend_from_slice(account_id);
    debug_assert_eq!(message.len(), 74);

    let key = PKey::hmac(server_public_key).map_err(|_| "state_unavailable")?;
    let digest = Signer::new(MessageDigest::sha256(), &key)
        .and_then(|mut signer| signer.sign_oneshot_to_vec(&message))
        .map_err(|_| "state_unavailable")?;
    digest
        .get(..16)
        .and_then(|slice| slice.try_into().ok())
        .ok_or("state_unavailable")
}

fn account_tag_raw(
    server_public_key: &str,
    session_id: &str,
    bridge_device_id: u32,
    account_id: &str,
) -> Result<[u8; 16], &'static str> {
    let server_public_key = decode_b64_fixed::<32>(server_public_key)?;
    let session_id = uuid_bytes(session_id)?;
    let account_id = uuid_bytes(account_id)?;
    account_tag_bytes(
        &server_public_key,
        &session_id,
        bridge_device_id,
        &account_id,
    )
}

/// Compute the 22-character canonical unpadded base64url `account_tag` for
/// transport-3 `add_receiver`.
pub(crate) fn account_tag(
    server_public_key: &str,
    session_id: &str,
    bridge_device_id: u32,
    account_id: &str,
) -> Result<String, &'static str> {
    let tag = account_tag_raw(server_public_key, session_id, bridge_device_id, account_id)?;
    Ok(B64.encode(tag))
}

/// Constant-time verification of a 22-character canonical unpadded base64url
/// `account_tag` against a candidate account.
#[allow(dead_code)]
pub(crate) fn verify_account_tag(
    tag: &str,
    server_public_key: &str,
    session_id: &str,
    bridge_device_id: u32,
    account_id: &str,
) -> bool {
    let Ok(decoded) = decode_b64_fixed::<16>(tag) else {
        return false;
    };
    let Ok(expected) = account_tag_raw(server_public_key, session_id, bridge_device_id, account_id)
    else {
        return false;
    };
    memcmp::eq(&decoded, &expected)
}

fn bridge_payload(device: u32, account_tag: &str, offer_json: &str) -> String {
    format!(
        "{{\"collie_pairing_transport\":3,\"bridge_device_id\":{device},\"signal_bridge_submit\":true,\"account_tag\":{},\"offer\":{offer_json}}}",
        Value::from(account_tag)
    )
}

/// The QR text for adding a linked device when the request will be shared by
/// hand instead of sent over Signal. Collie IM refuses a bare `add_receiver`
/// offer, so this carries the bridge's device ID (transport 1, as Collie Pack).
pub(crate) fn offline_bridge_payload(device: u32, offer_json: &str) -> String {
    format!(
        "{{\"collie_pairing_transport\":1,\"bridge_device_id\":{device},\"offer\":{offer_json}}}"
    )
}

fn provisioning_offer(offer: &Offer, offer_json: &str, address: &str) -> Value {
    json!({
        "event": "offer",
        "intent": "pair_bridge",
        "session_id": offer.session_id(),
        "expires_at": offer.expires_at(),
        "offer_json": offer_json,
        "signal_provisioning_uuid": address,
        "qr_payload": provisioning_payload(address, offer_json),
    })
}

fn deadline_for(expires_at: i64) -> Instant {
    let remaining = u64::try_from(expires_at.saturating_sub(push::now())).unwrap_or(0);
    Instant::now() + Duration::from_secs(remaining)
}

/// Resolve when the session leaves `active`, with a pairing/v1 code (or
/// `consumed` / `cancelled`). Another process may consume or cancel it.
async fn watch_session(id: &str, expires_at: i64) -> &'static str {
    let mut ticks = time::interval(Duration::from_secs(1));
    loop {
        ticks.tick().await;
        match pairing::status(id, false) {
            Ok(status) => match status["state"].as_str() {
                Some("active") => (),
                Some("consumed") => return "consumed",
                Some("expired") => return "session_expired",
                Some("cancelled") => return "cancelled",
                _ => return "state_unavailable",
            },
            // A busy database is retried; the deadline still ends the wait.
            Err(pairing_error) if pairing_error.0 == "state_unavailable" => (),
            Err(pairing_error) => return pairing_error.0,
        }
        if push::now() > expires_at.saturating_add(5) {
            return "session_expired";
        }
    }
}

/// Cancel the session (as `pairing cancel` does), then report the state it is
/// really in: an import may have committed first, or the writer lock may have
/// been unavailable. `consumed` and `cancelled` mean what `watch_session` says;
/// `state_unavailable` means the session may still be active.
fn cancel_session(id: &str) -> &'static str {
    if pairing::status(id, true).is_ok() {
        return "cancelled";
    }
    match pairing::status(id, false) {
        Ok(status) => match status["state"].as_str() {
            Some("consumed") => "consumed",
            Some("expired") => "session_expired",
            Some("cancelled") => "cancelled",
            _ => "state_unavailable",
        },
        Err(error) => error.0,
    }
}

/// Run one session. `emit` receives every `offer` and `rejected` event; the
/// returned value is the final `result` event. `cancel` resolving cancels the
/// session (when one exists) and ends with error `cancelled`, unless the
/// session had already left `active`; then the result reports that state.
pub(crate) async fn listen(
    options: Listen<'_>,
    emit: &mut dyn FnMut(Value),
    cancel: impl Future<Output = ()>,
) -> Value {
    match options.intent {
        Intent::PairBridge => listen_provisioning(options, emit, cancel).await,
        Intent::AddReceiver => listen_bridge(options, emit, cancel).await,
    }
}

async fn listen_provisioning(
    options: Listen<'_>,
    emit: &mut dyn FnMut(Value),
    cancel: impl Future<Output = ()>,
) -> Value {
    tokio::pin!(cancel);
    if options.account.is_some() {
        return failed(None, "invalid_offer");
    }
    let Ok(connector) = tls::build_tls_connector() else {
        return failed(None, "signal_unavailable");
    };
    let url = provisioning::url_for(config::get_ws_endpoint());
    // No session exists until Signal has issued an address.
    let socket = tokio::select! {
        socket = provisioning::ProvisioningSocket::open(&url, connector.clone()) => match socket {
            Ok(socket) => socket,
            Err(error) => return failed(None, error.code()),
        },
        _ = &mut cancel => return failed(None, "cancelled"),
    };
    let offer = match pairing::create(
        Intent::PairBridge,
        options.host_label,
        options.provider_origin,
        options.ttl,
        None,
    ) {
        Ok(offer) => offer,
        Err(error) => return failed(None, error.0),
    };
    let id = offer.session_id().to_owned();
    let Ok(exact) = offer_json(&offer) else {
        let _ = pairing::status(&id, true);
        return failed(Some(&id), "state_unavailable");
    };
    emit(provisioning_offer(&offer, &exact, socket.address()));

    let session_id = id.as_str();
    // The sealed response once this listener commits a request, so a consumed
    // session can be attributed. `submit_via` commits synchronously right
    // before it returns (its only `.await` comes earlier), and this is set in
    // the same poll: while it is `None`, this listener has committed nothing.
    let committed: &RefCell<Option<Value>> = &RefCell::new(None);
    let drive = provisioning::drive(
        &url,
        &connector,
        socket,
        deadline_for(offer.expires_at()),
        |body| async move {
            let result = pairing::submit_via(&body, Channel::SignalProvisioning { session_id })
                .await
                .map_err(|error| error.0);
            if let Ok(response) = &result {
                *committed.borrow_mut() = Some(response.clone());
            }
            result
        },
        |event| match event {
            provisioning::Event::Address(address) => {
                emit(provisioning_offer(&offer, &exact, address))
            }
            provisioning::Event::Rejected(code) => emit(json!({
                "event": "rejected", "session_id": session_id, "error": code
            })),
        },
    );
    tokio::pin!(drive);
    let watch = watch_session(&id, offer.expires_at());
    tokio::pin!(watch);
    let state = tokio::select! {
        biased;
        outcome = &mut drive => Ok(outcome),
        // Once this listener has committed, there is nothing left to cancel.
        _ = &mut cancel => Err(if committed.borrow().is_some() {
            "consumed"
        } else {
            cancel_session(&id)
        }),
        state = &mut watch => Err(state),
    };
    let outcome = match state {
        // The drive's deadline is the session's expiry, but another path may
        // have consumed or cancelled the session just before it.
        Ok(provisioning::Outcome::Failed("session_expired")) => {
            match pairing::status(&id, false)
                .as_ref()
                .map(|status| status["state"].as_str())
            {
                Ok(Some("consumed")) => provisioning::Outcome::Failed("session_consumed"),
                Ok(Some("cancelled")) => provisioning::Outcome::Failed("cancelled"),
                _ => provisioning::Outcome::Failed("session_expired"),
            }
        }
        Ok(outcome) => outcome,
        // This listener committed it and is still acknowledging the message:
        // let it finish so Signal gets its ACK, and report its sealed response
        // whatever the watch or a cancellation saw meanwhile.
        Err(_) if committed.borrow().is_some() => {
            match time::timeout(Duration::from_secs(5), &mut drive).await {
                Ok(provisioning::Outcome::Accepted(response)) => {
                    provisioning::Outcome::Accepted(response)
                }
                _ => committed.take().map_or(
                    provisioning::Outcome::Failed("session_consumed"),
                    provisioning::Outcome::Accepted,
                ),
            }
        }
        // Another path (such as a pasted request) consumed it.
        Err("consumed") => provisioning::Outcome::Failed("session_consumed"),
        Err(code) => provisioning::Outcome::Failed(code),
    };
    match outcome {
        provisioning::Outcome::Accepted(response) => json!({
            "event": "result", "ok": true, "session_id": id,
            "intent": "pair_bridge", "response": response
        }),
        provisioning::Outcome::Failed(code) => failed(Some(&id), code),
    }
}

async fn listen_bridge(
    options: Listen<'_>,
    emit: &mut dyn FnMut(Value),
    cancel: impl Future<Output = ()>,
) -> Value {
    tokio::pin!(cancel);
    let Some(account) = options.account else {
        return failed(None, "invalid_offer");
    };
    // The bridge only reads frames for allowed accounts while it holds Signal
    // connections, and the readiness probe shows its service is running.
    if config::push_only()
        || !config::is_uuid_valid(account)
        || crate::server::ready::probe().await.is_err()
    {
        return failed(None, "bridge_unavailable");
    }
    let (offer, device) = match pairing::create_with_bridge(
        Intent::AddReceiver,
        options.host_label,
        options.provider_origin,
        options.ttl,
        Some(account),
    ) {
        Ok((offer, Some(device))) => (offer, device),
        Ok((offer, None)) => {
            let _ = pairing::status(offer.session_id(), true);
            return failed(Some(offer.session_id()), "state_unavailable");
        }
        Err(error) => return failed(None, error.0),
    };
    let id = offer.session_id().to_owned();
    let Ok(exact) = offer_json(&offer) else {
        let _ = pairing::status(&id, true);
        return failed(Some(&id), "state_unavailable");
    };
    let tag = match account_tag(offer.server_public_key(), &id, device, account) {
        Ok(tag) => tag,
        Err(code) => {
            let _ = pairing::status(&id, true);
            return failed(Some(&id), code);
        }
    };
    emit(json!({
        "event": "offer",
        "intent": "add_receiver",
        "session_id": id,
        "expires_at": offer.expires_at(),
        "offer_json": exact,
        "bridge_device_id": device,
        "account_tag": tag,
        "qr_payload": bridge_payload(device, &tag, &exact),
    }));
    let state = tokio::select! {
        _ = &mut cancel => cancel_session(&id),
        state = watch_session(&id, offer.expires_at()) => state,
    };
    match state {
        "consumed" => json!({
            "event": "result", "ok": true, "session_id": id,
            "intent": "add_receiver", "state": "consumed"
        }),
        code => failed(Some(&id), code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    /// `ACCOUNT` as Signal-Server's binary ACI.
    const ACI: [u8; 16] = [
        0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0x4a, 0xaa, 0x8a, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
        0xaa,
    ];

    fn frame(body: &[u8]) -> Vec<u8> {
        [FRAME_PREFIX.as_slice(), body].concat()
    }

    #[test]
    fn frame_prefix_is_distinct_from_control_frames() {
        assert_eq!(FRAME_PREFIX.len(), 19);
        assert_eq!(MAX_FRAME_BYTES, 11_283);
        assert!(FRAME_PREFIX.starts_with(FRAME_MAGIC));
        assert!(!crate::control::is_candidate(FRAME_PREFIX));
        assert!(!is_frame(crate::control::MAGIC));
        assert!(is_frame(&frame(b"{}")));
        assert!(is_frame(b"COLLIESOCKET-PAIR\0\x02future"));
        assert!(!is_frame(b"COLLIESOCKET-PAI"));
        assert!(!is_frame(b"ordinary Signal ciphertext"));
    }

    #[test]
    fn only_the_accounts_own_aci_may_send_a_frame() {
        let content = frame(b"{\"sealed\":true}");
        assert_eq!(
            bridge_request(Some(&ACI), &content, ACCOUNT),
            Ok(b"{\"sealed\":true}".as_slice())
        );
        assert_eq!(
            bridge_request(Some(&ACI), &content, &ACCOUNT.to_uppercase()),
            Ok(b"{\"sealed\":true}".as_slice())
        );
        let mut other = ACI;
        other[0] = 0xbb;
        let pni = [[1].as_slice(), &ACI].concat();
        let prefixed_aci = [[0].as_slice(), &ACI].concat();
        for source in [
            None,
            Some(other.as_slice()),
            Some(&pni),
            Some(&prefixed_aci),
            Some(&ACI[..15]),
            // The retired string form is not a binary service ID.
            Some(ACCOUNT.as_bytes()),
            Some(b"".as_slice()),
        ] {
            assert_eq!(
                bridge_request(source, &content, ACCOUNT),
                Err("invalid_sender")
            );
        }
    }

    #[test]
    fn frames_are_bounded_and_versioned_before_parsing() {
        let largest = frame(&vec![b' '; MAX_REQUEST_BYTES as usize]);
        assert_eq!(largest.len(), MAX_FRAME_BYTES);
        assert!(bridge_request(Some(&ACI), &largest, ACCOUNT).is_ok());
        let oversize = frame(&vec![b' '; MAX_REQUEST_BYTES as usize + 1]);
        assert_eq!(
            bridge_request(Some(&ACI), &oversize, ACCOUNT),
            Err("input_too_large")
        );
        for unsupported in [
            b"COLLIESOCKET-PAIR\0\x02{}".as_slice(),
            b"COLLIESOCKET-PAIR\x01\x01{}",
            b"COLLIESOCKET-PAIR",
        ] {
            assert_eq!(
                bridge_request(Some(&ACI), unsupported, ACCOUNT),
                Err("unsupported_version")
            );
        }
        assert_eq!(
            bridge_request(Some(&ACI), &frame(b"{\"x\":\"\xff\"}"), ACCOUNT),
            Err("invalid_request")
        );
    }

    #[test]
    fn qr_payloads_embed_the_exact_offer_bytes() {
        let offer = r#"{"b":1,"a":"x"}"#;
        let payload = provisioning_payload("q-_9Zz0aB1cD2eF3gH4iJw==", offer);
        assert_eq!(
            payload,
            r#"{"collie_pairing_transport":2,"signal_provisioning_uuid":"q-_9Zz0aB1cD2eF3gH4iJw==","offer":{"b":1,"a":"x"}}"#
        );
        serde_json::from_str::<Value>(&payload).unwrap();
        let tag = "vvchh2DxEwEcYMDjA-pAtQ";
        let bridge = bridge_payload(2, tag, offer);
        assert_eq!(
            bridge,
            r#"{"collie_pairing_transport":3,"bridge_device_id":2,"signal_bridge_submit":true,"account_tag":"vvchh2DxEwEcYMDjA-pAtQ","offer":{"b":1,"a":"x"}}"#
        );
        serde_json::from_str::<Value>(&bridge).unwrap();
        assert!(!bridge.contains(ACCOUNT));
        assert!(!bridge.to_lowercase().contains(&ACCOUNT.to_lowercase()));
    }

    #[test]
    fn account_tag_matches_deterministic_vector_and_separates_accounts() {
        let server_public_key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
        let session_id = "11111111-2222-4333-8444-555555555555";
        let other_account = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

        let tag_a = account_tag(server_public_key, session_id, 2, ACCOUNT).unwrap();
        assert_eq!(tag_a, "vvchh2DxEwEcYMDjA-pAtQ");
        assert_eq!(tag_a.len(), 22);

        // Two different accounts sharing the same bridge_device_id produce distinct tags.
        let tag_b = account_tag(server_public_key, session_id, 2, other_account).unwrap();
        assert_eq!(tag_b.len(), 22);
        assert_ne!(tag_a, tag_b);

        // Same account passes constant-time check; wrong account, device, session, key, or malformed tag fail.
        assert!(verify_account_tag(
            &tag_a,
            server_public_key,
            session_id,
            2,
            ACCOUNT
        ));
        assert!(!verify_account_tag(
            &tag_a,
            server_public_key,
            session_id,
            2,
            other_account
        ));
        assert!(!verify_account_tag(
            &tag_a,
            server_public_key,
            session_id,
            3,
            ACCOUNT
        ));
        assert!(!verify_account_tag(
            &tag_a,
            server_public_key,
            "11111111-2222-4333-8444-555555555556",
            2,
            ACCOUNT
        ));
        assert!(!verify_account_tag(
            &tag_a,
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHhA",
            session_id,
            2,
            ACCOUNT
        ));
        assert!(!verify_account_tag(
            "vvchh2DxEwEcYMDjA-pAtQ==",
            server_public_key,
            session_id,
            2,
            ACCOUNT
        ));
        // Non-canonical base64url trailing bits on the 22nd character ('R' vs 'Q') must fail.
        assert!(!verify_account_tag(
            "vvchh2DxEwEcYMDjA-pAtR",
            server_public_key,
            session_id,
            2,
            ACCOUNT
        ));
        // Non-canonical UUIDs and public keys are rejected.
        assert!(account_tag(server_public_key, session_id, 2, &ACCOUNT.to_uppercase()).is_err());
        assert!(account_tag("AAEC", session_id, 2, ACCOUNT).is_err());
    }

    #[test]
    fn results_name_the_session_only_once_it_exists() {
        assert_eq!(
            failed(None, "signal_unavailable"),
            json!({"event":"result","ok":false,"error":"signal_unavailable"})
        );
        assert_eq!(
            failed(Some("s"), "cancelled"),
            json!({"event":"result","ok":false,"error":"cancelled","session_id":"s"})
        );
    }
}
