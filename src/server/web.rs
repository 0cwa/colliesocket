//! Compatibility discovery and device-authenticated recovery check/ack.
//!
//! No registration credentials or admin operations enter through HTTP.
//! The `/v1/recovery/check-pending` and `/v1/recovery/ack` endpoints authenticate
//! strictly with the enrolled device's Ed25519 signature over domain-separated
//! transcripts (`COLLIESOCKET-RC-CHEK` / `COLLIESOCKET-RC-ACK`), never restore
//! messaging access, and expose no signing or administrative capability.
use crate::{config, push::now, recovery};
use rocket::{
    get,
    http::Status,
    post,
    response::content::RawHtml,
    routes,
    serde::json::{json, Json, Value},
};
use serde::Deserialize;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckPendingBody {
    account_id: String,
    receiver_id: String,
    installation_id: String,
    generation: u64,
    nonce: String,
    device_signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckBody {
    command_id: String,
    installation_id: String,
    generation: u64,
    outcome: String,
    device_signature: String,
}

#[get("/")]
fn index() -> RawHtml<&'static str> {
    RawHtml("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>CollieSocket</title><h1>CollieSocket</h1><p>Encrypted UnifiedPush enrollment uses a protected private import through the service account.</p><p>This discovery listener accepts no registration credentials. Keep readiness private.</p></html>")
}

#[get("/discover")]
fn discover() -> Json<Value> {
    Json(
        json!({"mollysocket":{"version":env!("CARGO_PKG_VERSION")},"colliesocket":{"enrollment":"private_import","enrollment_versions":[1,2,3,4],"event_versions":[1,2,3,4],"encryption_required":true,"recovery_protocol":"remote-control/v1"}}),
    )
}

#[post("/v1/recovery/check-pending", data = "<body>")]
fn check_pending(body: Json<CheckPendingBody>) -> (Status, Json<Value>) {
    if !config::is_uuid_valid(&body.account_id) {
        return (Status::Forbidden, Json(json!({ "error": "unauthorized" })));
    }
    let db_path = Path::new(config::get_db());
    match recovery::device_check_pending(
        crate::recovery::CheckSource::DeviceListener,
        db_path,
        &body.account_id,
        &body.receiver_id,
        &body.installation_id,
        body.generation,
        &body.nonce,
        &body.device_signature,
    ) {
        Ok(val) => (Status::Ok, Json(val)),
        Err("invalid_device_signature") | Err("installation_or_generation_mismatch") => {
            (Status::Forbidden, Json(json!({ "error": "unauthorized" })))
        }
        Err(code) => (Status::BadRequest, Json(json!({ "error": code }))),
    }
}

#[post("/v1/recovery/ack", data = "<body>")]
fn ack_command(body: Json<AckBody>) -> (Status, Json<Value>) {
    let db_path = Path::new(config::get_db());
    match recovery::device_ack_command(
        db_path,
        &body.command_id,
        &body.installation_id,
        body.generation,
        &body.outcome,
        &body.device_signature,
        now(),
    ) {
        Ok(val) => (Status::Ok, Json(val)),
        Err("invalid_device_signature") | Err("installation_or_generation_mismatch") => {
            (Status::Forbidden, Json(json!({ "error": "unauthorized" })))
        }
        Err("command_not_found") | Err("grant_not_found") => {
            (Status::NotFound, Json(json!({ "error": "not_found" })))
        }
        Err(code) => (Status::BadRequest, Json(json!({ "error": code }))),
    }
}

pub fn build_rocket() -> rocket::Rocket<rocket::Build> {
    rocket::build().mount("/", routes![index, discover])
}

// Local operator check only. Do not proxy this route to phones.
#[get("/local/recovery-ready")]
fn recovery_ready(instance: &rocket::State<String>) -> &str {
    instance.inner().as_str()
}

pub fn build_recovery_rocket() -> rocket::Rocket<rocket::Build> {
    rocket::build().mount("/", routes![check_pending, ack_command, recovery_ready])
}

/// Explicit opt-in loopback-only listener serving strictly the Ed25519
/// device-authenticated recovery check/ack endpoints (no discovery, no admin,
/// separate from messaging readiness). Closed by default unless `recovery_port` / `MOLLY_RECOVERY_PORT`
/// is explicitly configured.
pub async fn launch_recovery() -> Result<(), &'static str> {
    let Some(port) = config::get_recovery_port() else {
        std::future::pending::<()>().await;
        return Ok(());
    };
    if port == 0 || (config::should_start_webserver() && port == config::get_port()) {
        return Err("invalid_recovery_port");
    }
    let figment = rocket::Config::figment()
        .merge(("address", "127.0.0.1"))
        .merge(("port", port))
        .merge(("log_level", "off"));
    build_recovery_rocket()
        .manage(recovery::register_listener(Path::new(config::get_db()))?)
        .configure(figment)
        .launch()
        .await
        .map(|_| ())
        .map_err(|_| "state_unavailable")
}

pub async fn launch() -> Result<(), &'static str> {
    if !config::should_start_webserver() {
        std::future::pending::<()>().await;
        return Ok(());
    }
    let figment = rocket::Config::figment()
        .merge(("address", config::get_host()))
        .merge(("port", config::get_port()))
        .merge(("log_level", "off"));
    build_rocket()
        .configure(figment)
        .launch()
        .await
        .map(|_| ())
        .map_err(|_| "state_unavailable")
}
