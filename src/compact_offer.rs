//! The short `collie-pair-2:` and `collie-pair-3:` text forms of a
//! `collie_pairing_transport` 2 or 3 QR payload. The layout is pinned in
//! `docs/signal-pairing-transport-interface.md`; Collie IM decodes it and Collie
//! Pack builds the same text for its copy button.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use serde_json::Value;

const MAX_TEXT_CHARS: usize = 4096;
const MAX_JSON_INTEGER: u64 = 9_007_199_254_740_991;

/// `None` for a payload that has no short form: a bare offer, transport 1, or
/// anything that does not match the pinned layout.
pub(crate) fn encode(payload: &str) -> Option<String> {
    let root: Value = serde_json::from_str(payload).ok()?;
    let version = u8::try_from(root["collie_pairing_transport"].as_u64()?)
        .ok()
        .filter(|version| matches!(version, 2 | 3))?;
    let offer = &root["offer"];
    let linked = match offer["intent"].as_str()? {
        "pair_bridge" => false,
        "add_receiver" => true,
        _ => return None,
    };
    if offer["pairing_version"] != 1 {
        return None;
    }
    let origin = offer.get("provider_origin");
    let submit = root.get("submit_url");
    let expires_at = offer["expires_at"]
        .as_u64()
        .filter(|at| (1..=MAX_JSON_INTEGER).contains(at))?;

    let mut bytes = vec![
        version,
        u8::from(linked) | u8::from(origin.is_some()) << 1 | u8::from(submit.is_some()) << 2,
    ];
    bytes.extend(session_bytes(offer["session_id"].as_str()?)?);
    bytes.extend(expires_at.to_be_bytes());
    let vapid = fixed(&offer["vapid_public_key"], 65)?;
    if vapid[0] != 4 {
        return None;
    }
    bytes.extend(vapid);
    bytes.extend(fixed(&offer["server_public_key"], 32)?);

    if linked {
        if root["signal_bridge_submit"] != true
            || root.get("signal_provisioning_uuid").is_some()
            || submit.is_some()
        {
            return None;
        }
        let device = root["bridge_device_id"]
            .as_u64()
            .filter(|id| (2..=0x7fff_ffff).contains(id))?;
        bytes.extend(u32::try_from(device).ok()?.to_be_bytes());
        match (version, root.get("account_tag")) {
            (3, Some(tag)) => bytes.extend(fixed(tag, 16)?),
            (2, None) => (),
            _ => return None,
        }
    } else {
        if ["bridge_device_id", "signal_bridge_submit", "account_tag"]
            .iter()
            .any(|member| root.get(member).is_some())
        {
            return None;
        }
        let address = root["signal_provisioning_uuid"]
            .as_str()
            .filter(|address| {
                address
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_=-".contains(&b))
            })?;
        field(&mut bytes, address, 64)?;
    }
    field(&mut bytes, offer["host_label"].as_str()?, 64)?;
    for url in [origin, submit].into_iter().flatten() {
        field(&mut bytes, url.as_str()?, 2048)?;
    }
    let text = format!("collie-pair-{version}:{}", B64.encode(bytes));
    (text.len() <= MAX_TEXT_CHARS).then_some(text)
}

/// A length, then 1 to `limit` bytes. The length takes two bytes when the
/// limit does not fit in one.
fn field(bytes: &mut Vec<u8>, text: &str, limit: usize) -> Option<()> {
    if !(1..=limit).contains(&text.len()) {
        return None;
    }
    let length = u16::try_from(text.len()).ok()?.to_be_bytes();
    bytes.extend(&length[usize::from(limit <= 255)..]);
    bytes.extend(text.as_bytes());
    Some(())
}

/// Exactly `length` bytes in canonical unpadded base64url.
fn fixed(value: &Value, length: usize) -> Option<Vec<u8>> {
    let bytes = B64.decode(value.as_str()?).ok()?;
    (bytes.len() == length).then_some(bytes)
}

/// The 16 bytes of a hyphenated version 4 UUID.
fn session_bytes(id: &str) -> Option<[u8; 16]> {
    const HYPHENS: [usize; 4] = [8, 13, 18, 23];
    let id = id.as_bytes();
    if id.len() != 36
        || HYPHENS.iter().any(|&at| id[at] != b'-')
        || id[14] != b'4'
        || !b"89abAB".contains(&id[19])
    {
        return None;
    }
    let mut digits = id
        .iter()
        .enumerate()
        .filter(|(at, _)| !HYPHENS.contains(at))
        .map(|(_, &digit)| char::from(digit).to_digit(16));
    let mut bytes = [0u8; 16];
    for byte in &mut bytes {
        *byte = u8::try_from(digits.next()?? * 16 + digits.next()??).ok()?;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::encode;

    /// Expected texts come from Collie Pack's `clipboardOffer` for the same input.
    #[test]
    fn matches_collie_pack_for_both_transports() {
        for (payload, expected) in [
            (
                r#"{"collie_pairing_transport":2,"signal_provisioning_uuid":"q-_9Zz0aB1cD2eF3gH4iJw==","offer":{"expires_at":1767225600,"host_label":"Home bridge","intent":"pair_bridge","pairing_version":1,"provider_origin":"https://push.example.org","server_public_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","session_id":"00000000-0000-4000-8000-000000000001","vapid_public_key":"BAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"}}"#,
                "collie-pair-2:AgIAAAAAAABAAIAAAAAAAAABAAAAAGlVuQAEAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-PwABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fGHEtXzlaejBhQjFjRDJlRjNnSDRpSnc9PQtIb21lIGJyaWRnZQAYaHR0cHM6Ly9wdXNoLmV4YW1wbGUub3Jn",
            ),
            (
                r#"{"collie_pairing_transport":2,"submit_url":"https://pack.example.test/pairing/v1/submit","signal_provisioning_uuid":"q-_9Zz0aB1cD2eF3gH4iJw==","offer":{"expires_at":1767225600,"host_label":"Home bridge","intent":"pair_bridge","pairing_version":1,"server_public_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","session_id":"00000000-0000-4000-8000-000000000001","vapid_public_key":"BAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"}}"#,
                "collie-pair-2:AgQAAAAAAABAAIAAAAAAAAABAAAAAGlVuQAEAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-PwABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fGHEtXzlaejBhQjFjRDJlRjNnSDRpSnc9PQtIb21lIGJyaWRnZQAraHR0cHM6Ly9wYWNrLmV4YW1wbGUudGVzdC9wYWlyaW5nL3YxL3N1Ym1pdA",
            ),
            (
                r#"{"collie_pairing_transport":2,"bridge_device_id":2,"signal_bridge_submit":true,"offer":{"expires_at":1767225600,"host_label":"Home bridge","intent":"add_receiver","pairing_version":1,"server_public_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","session_id":"00000000-0000-4000-8000-000000000001","vapid_public_key":"BAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"}}"#,
                "collie-pair-2:AgEAAAAAAABAAIAAAAAAAAABAAAAAGlVuQAEAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-PwABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fAAAAAgtIb21lIGJyaWRnZQ",
            ),
            (
                r#"{"collie_pairing_transport":3,"bridge_device_id":2,"signal_bridge_submit":true,"account_tag":"vvchh2DxEwEcYMDjA-pAtQ","offer":{"expires_at":1767225600,"host_label":"Home bridge","intent":"add_receiver","pairing_version":1,"provider_origin":"https://push.example.org","server_public_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","session_id":"00000000-0000-4000-8000-000000000001","vapid_public_key":"BAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"}}"#,
                "collie-pair-3:AwMAAAAAAABAAIAAAAAAAAABAAAAAGlVuQAEAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-PwABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fAAAAAr73IYdg8RMBHGDA4wPqQLULSG9tZSBicmlkZ2UAGGh0dHBzOi8vcHVzaC5leGFtcGxlLm9yZw",
            ),
        ] {
            assert_eq!(encode(payload).as_deref(), Some(expected), "{payload}");
        }
    }

    #[test]
    fn payloads_without_a_short_form_are_left_alone() {
        let linked = r#"{"collie_pairing_transport":1,"bridge_device_id":2,"offer":{}}"#;
        for payload in [linked, r#"{"pairing_version":1}"#, "not json"] {
            assert_eq!(encode(payload), None, "{payload}");
        }
    }
}
