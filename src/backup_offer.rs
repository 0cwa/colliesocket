//! Hands one Collie Barkup pairing offer to one phone (`backup-offer/v1`).
//!
//! The offer contains a token that lets its holder connect to the owner's
//! backup server. It lives in memory for one send: never store it, log it or
//! put any part of it in an error or in the output.
use crate::{
    config, push,
    push_store::{canonical_uuid, present_string, receivers::ActiveReceiver, PushStore},
    utils::post_allowed,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use openssl::x509::X509;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::HashSet, net::Ipv4Addr};

pub(crate) const PROTOCOL: &str = "backup-offer/v1";
pub(crate) const MAX_INPUT_BYTES: u64 = 4096;
/// Barkup's ten minutes, and one more for a clock that is behind Barkup's.
const MAX_LIFETIME_SECONDS: i64 = 660;
/// The push lifetime starts when the provider gets the request, which can be
/// one request timeout after the header was computed.
const SEND_MARGIN_SECONDS: i64 = 10;
const CERTIFICATE_NAME: &str = "barkup.invalid";
const CONFIRMATION_DOMAIN: &[u8] = b"collie-backup-offer/v1:confirm\0";

/// Every variant is safe to print.
pub(crate) enum Failure {
    Code(&'static str),
    /// Several phones could be meant; the caller must name one.
    Choose(Vec<Value>),
    Refused(u16),
}

impl From<&'static str> for Failure {
    fn from(code: &'static str) -> Self {
        Self::Code(code)
    }
}

impl Failure {
    pub fn json(self) -> Value {
        match self {
            Self::Code(code) => json!({"error": code}),
            Self::Choose(receivers) => {
                json!({"error": "receiver_id_required", "receivers": receivers})
            }
            Self::Refused(status) => json!({"error": "provider_refused", "http_status": status}),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    collie_barkup_pairing: u32,
    url: String,
    token: String,
    expires_at: String,
    certificate: String,
    routes: Vec<String>,
    #[serde(default, deserialize_with = "present_string")]
    tunnel: Option<String>,
}

#[derive(Serialize)]
struct Message<'a> {
    protocol: &'static str,
    offer_id: &'a str,
    receiver_id: &'a str,
    instance: &'a str,
    subscription_epoch: u64,
    import_id: &'a str,
    issued_at: i64,
    expires_at: i64,
    offer: &'a str,
}

/// The one line Barkup printed, without its line ending.
fn offer_line(input: &[u8]) -> Option<&str> {
    let line = input.strip_suffix(b"\n").unwrap_or(input);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    // serde also reads a struct from a JSON array, so require an object.
    (line.starts_with(b"{")
        && line.ends_with(b"}")
        && line.iter().all(|byte| (0x20..=0x7e).contains(byte)))
    .then(|| std::str::from_utf8(line).ok())
    .flatten()
}

/// Seconds since 1970 for exactly `YYYY-MM-DDTHH:MM:SSZ`.
fn unix_seconds(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() != 20
        || !bytes.iter().enumerate().all(|(index, byte)| match index {
            4 | 7 => *byte == b'-',
            10 => *byte == b'T',
            13 | 16 => *byte == b':',
            19 => *byte == b'Z',
            _ => byte.is_ascii_digit(),
        })
    {
        return None;
    }
    let number = |from: usize, to: usize| value[from..to].parse::<i64>().ok();
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        2 => 28 + i64::from(leap),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    if !(1..=days_in_month).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    // Count years from March, so that a leap day is the last day of its year.
    let (year, month) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days = 365 * year + year.div_euclid(4) - year.div_euclid(100)
        + year.div_euclid(400)
        + (153 * month + 2) / 5
        + day
        - 1
        - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Barkup's phone listener on a private or shared (Tailscale) IPv4 address.
fn private_route(route: &str) -> bool {
    route
        .strip_prefix("https://")
        .and_then(|rest| rest.strip_suffix(":18083"))
        .and_then(|host| host.parse::<Ipv4Addr>().ok())
        .is_some_and(|ip| ip.is_private() || matches!(ip.octets(), [100, 64..=127, _, _]))
}

/// A lowercase HTTPS origin with a DNS name, written without the default port.
fn tunnel_origin(origin: &str) -> bool {
    let Some(rest) = origin.strip_prefix("https://") else {
        return false;
    };
    let (host, port) = match rest.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (rest, None),
    };
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    host.len() <= 253
        && host.split('.').all(label)
        && host
            .rsplit_once('.')
            .is_some_and(|(_, last)| last.as_bytes()[0].is_ascii_lowercase())
        && port.is_none_or(|port| {
            !port.starts_with('0')
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|port| port != 443)
        })
}

/// Collie's bearer token syntax.
fn bearer(token: &str) -> bool {
    let body = token.trim_end_matches('=');
    token.len() - body.len() <= 2
        && (1..=512).contains(&body.len())
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~+/-".contains(&b))
}

/// Barkup's own self-signed certificate, which the phone pins.
fn barkup_certificate(encoded: &str) -> bool {
    let Ok(der) = STANDARD.decode(encoded) else {
        return false;
    };
    let Ok(certificate) = X509::from_der(&der) else {
        return false;
    };
    // Reject trailing data and any encoding the phone would not reproduce.
    STANDARD.encode(&der) == encoded
        && certificate.to_der().is_ok_and(|again| again == der)
        && certificate.subject_alt_names().is_some_and(|names| {
            names
                .iter()
                .any(|name| name.dnsname() == Some(CERTIFICATE_NAME))
        })
        && certificate
            .public_key()
            .and_then(|key| certificate.verify(&key))
            .unwrap_or(false)
}

/// The number that the owner types on the phone. The phone computes it from the
/// line it received, so a forged offer matches only by chance.
fn confirmation_code(line: &str) -> String {
    let digest = openssl::sha::sha256(&[CONFIRMATION_DOMAIN, line.as_bytes()].concat());
    let mut number = [0; 8];
    number.copy_from_slice(&digest[..8]);
    format!("{:06}", u64::from_be_bytes(number) % 1_000_000)
}

/// Accept only what `barkup pair create --phone` prints, with the optional
/// tunnel, and return its expiry time.
fn check_offer(line: &str, now: i64) -> Result<i64, &'static str> {
    const INVALID: &str = "invalid_offer";
    let offer: Offer = serde_json::from_str(line).map_err(|_| INVALID)?;
    let expires_at = unix_seconds(&offer.expires_at).ok_or(INVALID)?;
    if offer.collie_barkup_pairing != 1
        || !(1..=8).contains(&offer.routes.len())
        || offer.routes[0] != offer.url
        || !offer.routes.iter().all(|route| private_route(route))
        || offer.routes.iter().collect::<HashSet<_>>().len() != offer.routes.len()
        || !offer.tunnel.as_deref().is_none_or(tunnel_origin)
        || !bearer(&offer.token)
        || !barkup_certificate(&offer.certificate)
        || expires_at > now.saturating_add(MAX_LIFETIME_SECONDS)
    {
        return Err(INVALID);
    }
    if expires_at - SEND_MARGIN_SECONDS <= now {
        return Err("offer_expired");
    }
    Ok(expires_at)
}

/// Every database problem has the same code, whatever the store calls it.
fn query<T>(
    read: impl FnOnce(&PushStore) -> Result<T, crate::push_store::StoreError>,
) -> Result<T, &'static str> {
    PushStore::open(config::get_db())
        .and_then(|store| read(&store))
        .map_err(|_| "state_unavailable")
}

fn choose(account: &str, wanted: Option<&str>) -> Result<ActiveReceiver, Failure> {
    if !canonical_uuid(account, false) || wanted.is_some_and(|id| !canonical_uuid(id, true)) {
        return Err("no_such_receiver".into());
    }
    if !config::is_uuid_valid(account) {
        return Err("account_not_allowed".into());
    }
    let mut receivers = query(|store| store.active_receivers(account, wanted))?;
    if receivers.len() > 1 {
        return Err(Failure::Choose(
            receivers
                .iter()
                .map(|receiver| json!({"receiver_id": receiver.receiver_id, "label": receiver.label}))
                .collect(),
        ));
    }
    match receivers.pop() {
        Some(receiver) => Ok(receiver),
        None => {
            let (inactive, account_known) =
                query(|store| store.inactive_receiver(account, wanted))?;
            Err(if inactive {
                "receiver_inactive"
            } else if account_known && wanted.is_none() {
                // Only a plaintext or older encrypted registration exists.
                "receiver_not_encrypted_v4"
            } else {
                "no_such_receiver"
            }
            .into())
        }
    }
}

fn message(
    receiver: &ActiveReceiver,
    offer_id: &str,
    issued_at: i64,
    expires_at: i64,
    offer: &str,
) -> Result<Vec<u8>, &'static str> {
    let bytes = serde_json::to_vec(&Message {
        protocol: PROTOCOL,
        offer_id,
        receiver_id: &receiver.receiver_id,
        instance: &receiver.subscription.instance,
        subscription_epoch: receiver.subscription.subscription_epoch,
        import_id: &receiver.import_id,
        issued_at,
        expires_at,
        offer,
    })
    .map_err(|_| "invalid_offer")?;
    if bytes.len() > colliesocket_push::MAX_JSON_BYTES {
        return Err("offer_too_large");
    }
    Ok(bytes)
}

fn transport_failure(error: &str) -> &'static str {
    match error {
        "expired" => "offer_expired",
        "invalid_endpoint" | "destination_not_allowed" => "destination_not_allowed",
        "transport_failed" | "transport_timeout" | "transport_unavailable" => {
            "provider_unreachable"
        }
        _ => "state_unavailable",
    }
}

/// Send `input` once. Nothing is queued, retried or written to the database.
pub(crate) async fn send(
    account: &str,
    wanted: Option<&str>,
    input: &[u8],
) -> Result<Value, Failure> {
    let issued_at = push::now();
    let line = offer_line(input).ok_or("invalid_offer")?;
    let expires_at = check_offer(line, issued_at)?;
    let receiver = choose(account, wanted)?;
    let offer_id = push::uuid_v4()?;
    let plaintext = message(&receiver, &offer_id, issued_at, expires_at, line)?;
    let body = push::encrypt_backup_offer(&plaintext, &receiver.subscription)?;
    let url =
        url::Url::parse(&receiver.subscription.endpoint).map_err(|_| "destination_not_allowed")?;
    let response =
        post_allowed::post_backup_offer(url, body, expires_at - SEND_MARGIN_SECONDS, || {
            query(|store| store.is_current(account, &receiver))
        })
        .await
        .map_err(|error| transport_failure(&error.to_string()))?
        .ok_or("receiver_changed")?;
    if !response.status().is_success() {
        return Err(Failure::Refused(response.status().as_u16()));
    }
    Ok(json!({
        "offer_id": offer_id,
        "expires_at": expires_at,
        "confirmation_code": confirmation_code(line),
        "provider_accepted": true,
        "device_receipt_verified": false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OFFER: &str = include_str!("../contracts/backup-offer/v1/fixtures/offer.json");
    const CASES: &str = include_str!("../contracts/backup-offer/v1/fixtures/offer-cases.json");
    const CODES: &str =
        include_str!("../contracts/backup-offer/v1/fixtures/confirmation-codes.json");

    #[test]
    fn shared_offer_cases_agree_with_the_contract() {
        let cases: Value = serde_json::from_str(CASES).unwrap();
        let now = cases["now"].as_i64().unwrap();
        let line = offer_line(OFFER.as_bytes()).unwrap();
        assert_eq!(
            check_offer(line, now),
            Ok(cases["expires_at"].as_i64().unwrap())
        );
        for case in cases["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let text = match case.get("raw") {
                Some(raw) => raw.as_str().unwrap().replace("$OFFER", line),
                None => {
                    let mut offer: Value = serde_json::from_str(line).unwrap();
                    for (key, value) in case["set"].as_object().unwrap() {
                        offer[key] = value.clone();
                    }
                    if let Some(key) = case.get("remove") {
                        offer.as_object_mut().unwrap().remove(key.as_str().unwrap());
                    }
                    offer.to_string()
                }
            };
            let now = case.get("now").map_or(now, |now| now.as_i64().unwrap());
            let result = offer_line(text.as_bytes())
                .ok_or("invalid_offer")
                .and_then(|line| check_offer(line, now));
            match case["error"].as_str() {
                Some(error) => assert_eq!(result, Err(error), "{name}"),
                None => assert!(result.is_ok(), "{name}: {result:?}"),
            }
        }
    }

    #[test]
    fn confirmation_codes_match_the_shared_vectors() {
        let vectors: Value = serde_json::from_str(CODES).unwrap();
        for vector in vectors["vectors"].as_array().unwrap() {
            assert_eq!(
                confirmation_code(vector["offer"].as_str().unwrap()),
                vector["confirmation_code"].as_str().unwrap(),
                "{}",
                vector["name"]
            );
        }
        assert_eq!(vectors["vectors"][0]["offer"], OFFER.trim_end());
    }

    #[test]
    fn dates_match_known_unix_times() {
        for (text, seconds) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2000-02-29T23:59:59Z", 951_868_799),
            ("2027-01-15T08:00:00Z", 1_800_000_000),
            ("2100-03-01T00:00:00Z", 4_107_542_400),
        ] {
            assert_eq!(unix_seconds(text), Some(seconds), "{text}");
        }
    }

    #[test]
    fn only_the_final_line_ending_is_removed() {
        assert_eq!(offer_line(b"{}\r\n"), Some("{}"));
        assert_eq!(offer_line(b"{}"), Some("{}"));
        for input in [
            &b"{}\n\n"[..],
            b" {}",
            b"{} ",
            b"{\n}",
            b"[]",
            b"",
            b"{\xc3\xa9}",
        ] {
            assert_eq!(offer_line(input), None);
        }
    }

    #[test]
    fn transport_errors_map_to_fixed_codes() {
        assert_eq!(transport_failure("expired"), "offer_expired");
        assert_eq!(
            transport_failure("transport_timeout"),
            "provider_unreachable"
        );
        assert_eq!(transport_failure("SECRET"), "state_unavailable");
    }
}
