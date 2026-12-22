use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use colliesocket_recovery::{
    b64url_encode, parse_uuidv4, public_key_from_seed, sign_command, v2::PROTOCOL, Command,
};

const OWNER: [u8; 32] = [1; 32];
const DEVICE: [u8; 32] = [2; 32];
const ACCOUNT: &str = "aaaaaaaa-bbbb-1ccc-8ddd-eeeeeeeeeeee";

struct Db(std::path::PathBuf);
impl Db {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "colliesocket-remote-{}",
            format_uuidv4(&random_uuidv4())
        ));
        std::fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(directory)
    }
    fn path(&self) -> std::path::PathBuf {
        self.0.join("state.db")
    }
    fn sql(&self, sql: &str) {
        open(&self.path())
            .unwrap()
            .connection()
            .execute_batch(sql)
            .unwrap();
    }
}
impl Drop for Db {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn p256dh() -> String {
    // The P-256 generator: a valid public point nobody uses as a real key.
    URL_SAFE_NO_PAD.encode(
        [
            &[4u8][..],
            &hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
            &hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
        ]
        .concat(),
    )
}

fn hex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}

fn offer(id: &str) -> Offer {
    Offer {
        protocol: PROTOCOL.into(),
        account_id: ACCOUNT.into(),
        product: "collieim-android-trailblazer".into(),
        installation_id: id.into(),
        generation: 1,
        sequence: 1,
        label: "Synthetic phone".into(),
        controller_public_key: b64url_encode(&public_key_from_seed(&OWNER)),
        device_public_key: b64url_encode(&public_key_from_seed(&DEVICE)),
        pairing_secret: b64url_encode(&[9; 32]),
        lock_allowed: true,
        erase_allowed: true,
        endpoint: "https://push.example.org/up/one".into(),
        p256dh: p256dh(),
        auth: b64url_encode(&[6; 16]),
        signature: String::new(),
    }
}

fn new_id() -> String {
    format_uuidv4(&random_uuidv4())
}

fn give_signed(db: &Db, offer: &Offer, seed: &[u8; 32]) -> Result<Value> {
    let mut offer = offer.clone();
    offer.sign(seed).unwrap();
    receive_offer(
        &db.path(),
        &serde_json::to_vec(&offer).unwrap(),
        Some(ACCOUNT),
        now(),
    )
}

fn give(db: &Db, offer: &Offer) -> Result<Value> {
    give_signed(db, offer, &DEVICE)
}

fn paired(db: &Db) -> Offer {
    let offer = offer(&new_id());
    assert_eq!(give(db, &offer).unwrap()["result"], "waiting");
    db.sql("UPDATE remote_pairings SET state='approved'");
    offer
}

fn frame(offer: &Offer, action: Action, mode: DeliveryMode, lifetime: i64) -> Vec<u8> {
    let command = Command::new_with_mode(
        action,
        mode,
        offer.product.clone(),
        parse_uuidv4(&offer.installation_id).unwrap(),
        offer.generation,
        random_uuidv4(),
        now(),
        if mode == DeliveryMode::BoundedTtl {
            now() + lifetime
        } else {
            0
        },
    )
    .unwrap();
    sign_command(&OWNER, &command).unwrap()
}

fn queue(db: &Db, offer: &Offer, action: Action, mode: DeliveryMode) -> Result<String> {
    let queued = enqueue(
        &db.path(),
        &offer.installation_id,
        &frame(offer, action, mode, 3600),
        now(),
    )?;
    Ok(queued["command_id"].as_str().unwrap().into())
}

fn queue_erase(db: &Db, offer: &Offer) -> String {
    queue(db, offer, Action::Erase, DeliveryMode::UntilReconnect).unwrap()
}

fn state(db: &Db, id: &str) -> Value {
    status(&db.path(), id, now()).unwrap()
}

/// Claims the due command and applies a provider outcome.
fn attempt(db: &Db, offer: &Offer, at: i64, sent: Sent) -> bool {
    let Some(claim) = claim(&db.path(), None, at).unwrap() else {
        return false;
    };
    assert!(still_wanted(&db.path(), &claim).unwrap());
    finish(&db.path(), &claim, &offer.endpoint, sent, at).unwrap();
    true
}

#[test]
fn erase_repeats_until_cancelled_and_reports_when_it_can_no_longer_run() {
    let db = Db::new();
    let offer = paired(&db);
    let id = queue_erase(&db, &offer);
    let start = now();
    for round in 0..40 {
        let at = start + round * RESEND_SECONDS;
        assert!(
            attempt(&db, &offer, at, Sent::Accepted(201)),
            "round {round}"
        );
        assert!(!attempt(
            &db,
            &offer,
            at + RESEND_SECONDS - 1,
            Sent::Accepted(201)
        ));
    }
    let current = state(&db, &id);
    assert_eq!(current["state"], "queued");
    assert_eq!(current["sent_count"], 40);
    assert_eq!(current["device_receipt_verified"], false);
    let last = start + 39 * RESEND_SECONDS;
    let cancelled = cancel(&db.path(), &id, last + 5).unwrap();
    assert_eq!(cancelled["state"], "cancelled");
    assert_eq!(cancelled["may_run_until"], last + RESEND_SECONDS + 60);
    assert!(!attempt(
        &db,
        &offer,
        last + 100 * RESEND_SECONDS,
        Sent::Accepted(201)
    ));
    let later = status(&db.path(), &id, last + RESEND_SECONDS + 61).unwrap();
    assert_eq!(later["may_run_until"], Value::Null);
}

#[test]
fn pairing_and_erase_do_not_depend_on_signal_or_messaging_receivers() {
    let db = Db::new();
    let offer = paired(&db);
    let linked = |db: &Db| list(&db.path()).unwrap()["phones"][0]["signal_linked"].clone();
    db.sql(&format!(
        "INSERT INTO connections(uuid,forbidden) VALUES('{ACCOUNT}',0)"
    ));
    assert_eq!(linked(&db), true);
    db.sql("UPDATE connections SET forbidden=1");
    assert_eq!(linked(&db), false);
    let lock = queue(&db, &offer, Action::Lock, DeliveryMode::BoundedTtl).unwrap();
    assert!(attempt(&db, &offer, now(), Sent::Accepted(200)));
    assert_eq!(state(&db, &lock)["state"], "sent");
    db.sql("DELETE FROM connections; DELETE FROM push_receivers;");
    let erase = queue_erase(&db, &offer);
    assert!(attempt(&db, &offer, now(), Sent::Accepted(200)));
    assert_eq!(state(&db, &erase)["sent_count"], 1);
}

#[test]
fn a_gone_address_keeps_the_erase_and_a_new_address_is_tried_at_once() {
    let db = Db::new();
    let mut offer = paired(&db);
    let id = queue_erase(&db, &offer);
    let phone = |db: &Db| list(&db.path()).unwrap()["phones"][0].clone();
    for _ in 0..50 {
        db.sql("UPDATE remote_commands SET next_attempt_at=0");
        assert!(attempt(&db, &offer, now(), Sent::Gone(410)));
    }
    assert_eq!(phone(&db)["address_gone"], true);
    assert_eq!(state(&db, &id)["state"], "queued");
    assert!(claim(&db.path(), None, now()).unwrap().is_none());
    offer.sequence = 2;
    offer.endpoint = "https://push.example.org/up/two".into();
    assert_eq!(give(&db, &offer).unwrap()["result"], "updated");
    assert_eq!(phone(&db)["address_gone"], false);
    assert_eq!(phone(&db)["confirmation_pending"], true);
    assert!(attempt(&db, &offer, now(), Sent::Accepted(201)));
    assert_eq!(phone(&db)["address_gone"], false);
}

#[test]
fn an_address_change_during_a_failed_send_is_not_delayed_or_marked_gone() {
    let db = Db::new();
    let old = paired(&db);
    let id = queue_erase(&db, &old);
    let claimed = claim(&db.path(), None, now()).unwrap().unwrap();
    let mut newer = old.clone();
    newer.sequence = 2;
    newer.endpoint = "https://push.example.org/up/two".into();
    give(&db, &newer).unwrap();
    finish(&db.path(), &claimed, &old.endpoint, Sent::Gone(410), now()).unwrap();
    assert_eq!(
        list(&db.path()).unwrap()["phones"][0]["address_gone"],
        false
    );
    assert!(attempt(&db, &newer, now(), Sent::Accepted(201)));
    assert_eq!(state(&db, &id)["sent_count"], 1);
}

#[test]
fn offers_need_confirmation_and_cannot_be_forged_replayed_or_redirected() {
    let db = Db::new();
    let first = offer(&new_id());
    give(&db, &first).unwrap();
    assert_eq!(
        queue(&db, &first, Action::Lock, DeliveryMode::BoundedTtl),
        Err("phone_not_approved")
    );
    db.sql("UPDATE remote_pairings SET state='approved'");
    let pending = queue_erase(&db, &first);

    let mut other_device = first.clone();
    other_device.sequence = 5;
    other_device.device_public_key = b64url_encode(&public_key_from_seed(&[7; 32]));
    assert_eq!(
        give_signed(&db, &other_device, &[7; 32]),
        Err("pairing_mismatch")
    );
    let mut forged = first.clone();
    forged.sequence = 5;
    assert_eq!(
        give_signed(&db, &forged, &[7; 32]),
        Err("invalid_signature")
    );
    let mut same_sequence = first.clone();
    same_sequence.endpoint = "https://push.example.org/up/evil".into();
    assert_eq!(give(&db, &same_sequence), Err("pairing_mismatch"));
    let mut quiet_permission = first.clone();
    quiet_permission.sequence = 2;
    quiet_permission.lock_allowed = false;
    assert_eq!(give(&db, &quiet_permission), Err("pairing_mismatch"));
    let mut signed = first.clone();
    signed.sign(&DEVICE).unwrap();
    assert_eq!(
        receive_offer(
            &db.path(),
            &serde_json::to_vec(&signed).unwrap(),
            Some("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
            now()
        ),
        Err("invalid_enrollment")
    );
    assert_eq!(give(&db, &first).unwrap()["result"], "unchanged");
    assert_eq!(state(&db, &pending)["state"], "queued");

    let mut second = first.clone();
    second.sequence = 2;
    give(&db, &second).unwrap();
    assert_eq!(give(&db, &first), Err("offer_outdated"));
}

#[test]
fn permission_changes_end_old_commands_and_turning_everything_off_blocks_new_ones() {
    let db = Db::new();
    let mut offer = paired(&db);
    let erase = queue_erase(&db, &offer);
    offer.generation = 2;
    offer.sequence = 2;
    offer.erase_allowed = false;
    give(&db, &offer).unwrap();
    assert_eq!(state(&db, &erase)["state"], "superseded");
    assert_eq!(
        queue(&db, &offer, Action::Erase, DeliveryMode::UntilReconnect),
        Err("action_not_allowed")
    );
    queue(&db, &offer, Action::Lock, DeliveryMode::BoundedTtl).unwrap();
    offer.generation = 3;
    offer.sequence = 3;
    offer.lock_allowed = false;
    give(&db, &offer).unwrap();
    assert!(claim(&db.path(), None, now()).unwrap().is_none());
}

#[test]
fn removal_is_final_and_erases_the_stored_pairing() {
    let db = Db::new();
    let mut offer = paired(&db);
    let id = queue_erase(&db, &offer);
    let claimed = claim(&db.path(), None, now()).unwrap().unwrap();
    let removed = remove(&db.path(), &offer.installation_id, now()).unwrap();
    assert_eq!(removed["cancelled_commands"], 1);
    // The request may already be on its way, so the owner is told about it.
    assert!(removed["may_run_until"].as_i64().unwrap() > now());
    assert!(!still_wanted(&db.path(), &claimed).unwrap());
    finish(
        &db.path(),
        &claimed,
        &offer.endpoint,
        Sent::Accepted(201),
        now(),
    )
    .unwrap();
    assert_eq!(state(&db, &id)["state"], "cancelled");
    assert_eq!(state(&db, &id)["sent_count"], 1);
    offer.generation = 9;
    offer.sequence = 9;
    assert_eq!(give(&db, &offer), Err("phone_removed"));
    assert_eq!(list(&db.path()).unwrap()["phones"], json!([]));
    let kept: Option<String> = open(&db.path())
        .unwrap()
        .connection()
        .query_row("SELECT offer_json FROM remote_pairings", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kept, None);
}

#[test]
fn commands_are_checked_deduplicated_and_expire() {
    let db = Db::new();
    let offer = paired(&db);
    let bytes = frame(&offer, Action::Erase, DeliveryMode::UntilReconnect, 0);
    let send = |bytes: &[u8]| enqueue(&db.path(), &offer.installation_id, bytes, now());
    let first = send(&bytes).unwrap();
    assert_eq!(send(&bytes).unwrap()["command_id"], first["command_id"]);
    assert_eq!(
        send(&frame(
            &offer,
            Action::Erase,
            DeliveryMode::UntilReconnect,
            0
        )),
        Err("erase_already_pending")
    );
    let mut forged = bytes.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(send(&forged), Err("invalid_signature"));
    let mut wrong_phone = offer.clone();
    wrong_phone.installation_id = new_id();
    assert_eq!(
        send(&frame(
            &wrong_phone,
            Action::Lock,
            DeliveryMode::BoundedTtl,
            60
        )),
        Err("installation_mismatch")
    );
    cancel(&db.path(), first["command_id"].as_str().unwrap(), now()).unwrap();
    assert_eq!(send(&bytes), Err("command_id_conflict"));

    let timed = queue(&db, &offer, Action::Lock, DeliveryMode::BoundedTtl).unwrap();
    for _ in 0..50 {
        db.sql("UPDATE remote_commands SET next_attempt_at=0");
        assert!(attempt(&db, &offer, now(), Sent::Retry(None)));
    }
    assert_eq!(state(&db, &timed)["state"], "queued");
    assert!(claim(&db.path(), None, now() + 3601).unwrap().is_none());
    assert_eq!(state(&db, &timed)["state"], "expired");
}

#[test]
fn a_crash_during_a_send_retries_after_the_lease_and_ignores_the_late_result() {
    let db = Db::new();
    let offer = paired(&db);
    let id = queue_erase(&db, &offer);
    let start = now();
    let lost = claim(&db.path(), None, start).unwrap().unwrap();
    assert!(claim(&db.path(), None, start + 29).unwrap().is_none());
    let retry = claim(&db.path(), None, start + 30).unwrap().unwrap();
    assert!(!still_wanted(&db.path(), &lost).unwrap());
    finish(&db.path(), &lost, &offer.endpoint, Sent::Gone(410), start).unwrap();
    assert!(still_wanted(&db.path(), &retry).unwrap());
    assert_eq!(state(&db, &id)["state"], "queued");
}

#[test]
fn waiting_offers_are_bounded_without_touching_approved_phones() {
    let db = Db::new();
    let approved = paired(&db);
    let mut last = String::new();
    for _ in 0..MAX_WAITING_OFFERS_PER_ACCOUNT + 5 {
        last = new_id();
        give(&db, &offer(&last)).unwrap();
    }
    let phones = list(&db.path()).unwrap();
    let phones = phones["phones"].as_array().unwrap().clone();
    assert_eq!(phones.len(), MAX_WAITING_OFFERS_PER_ACCOUNT + 1);
    for id in [&approved.installation_id, &last] {
        assert!(phones.iter().any(|phone| phone["installation_id"] == **id));
    }
    let shown = serde_json::to_string(&phones).unwrap();
    assert!(!shown.contains("push.example.org") && !shown.contains(&approved.pairing_secret));
}
