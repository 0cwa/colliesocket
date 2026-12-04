//! Compatibility discovery only: credentials never enter through HTTP.
use crate::config;
use rocket::{
    data::ToByteUnit,
    get, post,
    response::content::RawHtml,
    routes,
    serde::json::{json, Json, Value},
    Data, State,
};

#[get("/")]
fn index() -> RawHtml<&'static str> {
    RawHtml("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>CollieSocket</title><h1>CollieSocket</h1><p>Encrypted UnifiedPush enrollment uses a protected private import through the service account.</p><p>This discovery listener accepts no registration credentials. Keep readiness private.</p></html>")
}
#[get("/discover")]
fn discover() -> Json<Value> {
    Json(
        json!({"mollysocket":{"version":env!("CARGO_PKG_VERSION")},"colliesocket":{"enrollment":"private_import","enrollment_versions":[1,2,3,4],"event_versions":[1,2,3,4],"encryption_required":true}}),
    )
}
// The route is mounted only when explicitly configured. It never logs request
// bytes; all 96-byte requests return one fixed-size body.
struct OprfState {
    evaluator: std::sync::Arc<crate::oprf_v5::Evaluator>,
    slots: std::sync::Arc<tokio::sync::Semaphore>,
    db: String,
}
#[post("/v5/oprf/evaluate", data = "<body>")]
async fn oprf_evaluate(
    state: &State<OprfState>,
    body: Data<'_>,
) -> Result<Vec<u8>, rocket::http::Status> {
    let mut output =
        crate::oprf_v5::dummy_response().map_err(|_| rocket::http::Status::ServiceUnavailable)?;
    let Ok(bytes) = body.open(97.bytes()).into_bytes().await else {
        return Ok(output.to_vec());
    };
    if bytes.is_complete() && bytes.value.len() == 96 {
        let data = bytes.value;
        let handle: [u8; 32] = data[0..32].try_into().unwrap();
        let token: [u8; 32] = data[32..64].try_into().unwrap();
        let point: [u8; 32] = data[64..96].try_into().unwrap();
        let Ok(permit) = state.slots.clone().try_acquire_owned() else {
            return Ok(output.to_vec());
        };
        let db_path = state.db.clone();
        let evaluator = state.evaluator.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut db = crate::push_store::open_state_connection(std::path::Path::new(&db_path))
                .map_err(|_| ())?;
            db.busy_timeout(std::time::Duration::from_secs(5))
                .map_err(|_| ())?;
            evaluator
                .evaluate(&mut db, &handle, &token, &point, crate::push::now())
                .map_err(|_| ())
        })
        .await;
        match result {
            Ok(Ok(Some(result))) => output = result,
            Ok(Ok(None)) => {}
            _ => log::warn!("oprf_evaluation_unavailable"),
        }
    }
    Ok(output.to_vec())
}
#[get("/v5/boot")]
fn v5_boot(registry: &State<std::sync::Arc<crate::v5_service::Registry>>) -> Json<Value> {
    Json(json!({"boot": registry.boot(), "min_valid_epoch": registry.min_epoch()}))
}
#[post("/v5/lease", data = "<body>")]
async fn v5_lease(
    registry: &State<std::sync::Arc<crate::v5_service::Registry>>,
    body: Data<'_>,
) -> rocket::http::Status {
    let Ok(bytes) = body.open(8193.bytes()).into_bytes().await else {
        return rocket::http::Status::BadRequest;
    };
    if !bytes.is_complete() {
        return rocket::http::Status::BadRequest;
    }
    match registry.import(&bytes.value).await {
        Ok(()) => rocket::http::Status::NoContent,
        Err(_) => rocket::http::Status::BadRequest,
    }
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
    let mut app = rocket::build()
        .configure(figment)
        .mount("/", routes![index, discover]);
    if let Some(path) = config::get_oprf_seed_file() {
        let seed = crate::enrollment::read_protected_file(std::path::Path::new(path), 32)
            .map_err(|_| "invalid_oprf_seed")?;
        let seed: [u8; 32] = seed.try_into().map_err(|_| "invalid_oprf_seed")?;
        let evaluator = crate::oprf_v5::Evaluator::from_seed(&seed)?;
        let db_path = config::get_db();
        let mut db = crate::push_store::open_state_connection(std::path::Path::new(db_path))
            .map_err(|_| "state_unavailable")?;
        crate::oprf_v5::initialize(&db).map_err(|_| "state_unavailable")?;
        if !crate::oprf_v5::bind_seed(&mut db, &seed).map_err(|_| "state_unavailable")? {
            return Err("invalid_oprf_seed");
        }
        app = app
            .manage(OprfState {
                evaluator: std::sync::Arc::new(evaluator),
                slots: std::sync::Arc::new(tokio::sync::Semaphore::new(32)),
                db: db_path.to_owned(),
            })
            .mount("/", routes![oprf_evaluate]);
    }
    if let Some(path) = config::get_v5_key_file() {
        let key = crate::enrollment::read_protected_file(std::path::Path::new(path), 32)
            .map_err(|_| "invalid_v5_key")?;
        let key: [u8; 32] = key.try_into().map_err(|_| "invalid_v5_key")?;
        let exclusive_lock =
            crate::v5_service::acquire_exclusive_lock(std::path::Path::new(config::get_db()))?;
        let mut db =
            crate::push_store::open_state_connection(std::path::Path::new(config::get_db()))
                .map_err(|_| "state_unavailable")?;
        db.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| "state_unavailable")?;
        let floor =
            crate::v5_service::enforce_epoch_floor(&mut db, config::get_v5_min_valid_epoch())?;
        let registry = std::sync::Arc::new(crate::v5_service::Registry::new(
            key,
            floor,
            Some(exclusive_lock),
        )?);
        crate::v5_service::install_global(registry.clone())?;
        app = app.manage(registry).mount("/", routes![v5_boot, v5_lease]);
    }
    app.launch()
        .await
        .map(|_| ())
        .map_err(|_| "state_unavailable")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rocket::{http::Status, local::asynchronous::Client};
    use std::os::unix::fs::PermissionsExt;
    #[rocket::async_test]
    async fn oprf_route_accepts_blinded_points_and_keeps_response_shape() {
        let dir = std::path::PathBuf::from(std::env::var_os("HOME").unwrap())
            .join("agent-scratch/colliesocket/v5-oprf-web-test")
            .join(std::process::id().to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("state.sqlite");
        let db = crate::push_store::open_state_connection(&path).unwrap();
        crate::oprf_v5::initialize(&db).unwrap();
        crate::oprf_v5::provision(&db, &[1; 32], &[2; 32]).unwrap();
        drop(db);
        let state = OprfState {
            evaluator: std::sync::Arc::new(crate::oprf_v5::Evaluator::from_seed(&[4; 32]).unwrap()),
            slots: std::sync::Arc::new(tokio::sync::Semaphore::new(32)),
            db: path.to_str().unwrap().to_owned(),
        };
        let client = Client::tracked(
            rocket::build()
                .manage(state)
                .mount("/", routes![oprf_evaluate]),
        )
        .await
        .unwrap();
        let point: [u8; 32] = [
            0x60, 0x9a, 0x0a, 0xe6, 0x8c, 0x15, 0xa3, 0xcf, 0x69, 0x03, 0x76, 0x64, 0x61, 0x30,
            0x7e, 0x5c, 0x8b, 0xb2, 0xf9, 0x5e, 0x7e, 0x65, 0x50, 0xe1, 0xff, 0xa2, 0xdc, 0x99,
            0xe4, 0x12, 0x80, 0x3c,
        ];
        let mut request = vec![1; 32];
        request.extend_from_slice(&[2; 32]);
        request.extend_from_slice(&point);
        let expected = voprf::OprfServer::<voprf::Ristretto255>::new_from_seed(
            &[4; 32],
            b"CollieSocket-v5-OPRF",
        )
        .unwrap()
        .blind_evaluate(&voprf::BlindedElement::deserialize(&point).unwrap())
        .serialize();
        let first = client
            .post("/v5/oprf/evaluate")
            .body(request.clone())
            .dispatch()
            .await;
        assert_eq!(first.status(), Status::Ok);
        assert_eq!(first.into_bytes().await.unwrap(), &expected[..]);
        for body in [request, vec![0; 96], vec![0; 5]] {
            let response = client.post("/v5/oprf/evaluate").body(body).dispatch().await;
            assert_eq!(response.status(), Status::Ok);
            let response = response.into_bytes().await.unwrap();
            assert_eq!(response.len(), 32);
            assert!(
                voprf::EvaluationElement::<voprf::Ristretto255>::deserialize(&response).is_ok()
            );
        }
        let db = crate::push_store::open_state_connection(&path).unwrap();
        db.execute("DROP TABLE v5_oprf_limits", []).unwrap();
        drop(db);
        let response = client
            .post("/v5/oprf/evaluate")
            .body(vec![1; 96])
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        assert_eq!(response.into_bytes().await.unwrap().len(), 32);
        drop(client);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
