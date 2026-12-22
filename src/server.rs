use crate::{config, db::MollySocketDb, push_store::PushStore, server::metrics::Metrics};
use lazy_static::lazy_static;
use tokio::signal;
#[cfg(unix)]
use tokio::signal::unix::{self, SignalKind};
mod connections;
mod metrics;
pub mod ready;
mod web;
lazy_static! {
    static ref DB: MollySocketDb = MollySocketDb::new().expect("state_unavailable");
    static ref METRICS: Metrics = Metrics::new().expect("state_unavailable");
}
pub async fn run() -> Result<(), &'static str> {
    PushStore::open(config::get_db()).map_err(|error| {
        if let Some(hint) = error.state_path_hint() {
            log::error!("{hint}");
        }
        error.code()
    })?;
    #[cfg(unix)]
    let mut terms = unix::signal(SignalKind::terminate()).map_err(|_| "state_unavailable")?;
    #[cfg(unix)]
    let sigterm = terms.recv();
    #[cfg(not(unix))]
    let sigterm = std::future::pending::<()>();
    // Claim READY_LISTEN_FD (or bind ready_port) before launching Rocket or any
    // other socket-opening task so a closed inherited FD number cannot be reused
    // by another listener and double-owned by from_raw_fd.
    let ready_listener = ready::bind().await.map_err(|_| "state_unavailable")?;
    tokio::select! {
        _=signal::ctrl_c()=>Ok(()),
        _=sigterm=>Ok(()),
        result=ready::serve(ready_listener)=>result.map_err(|_|"state_unavailable"),
        result=web::launch()=>result,
        _=async {
            if let Err(reason) = web::launch_recovery().await {
                log::error!("Optional recovery listener unavailable: {reason}");
            }
            std::future::pending::<()>().await
        }=>unreachable!(),
        _=connections::run()=>Err("state_unavailable"),
        _=crate::push::run()=>Err("state_unavailable"),
        _=crate::recovery::run()=>Err("state_unavailable"),
        _=crate::remote_erase::run()=>Err("state_unavailable"),
        _=reap_pairings()=>Err("state_unavailable"),
    }
}

async fn reap_pairings() {
    use tokio::time::{interval, Duration, MissedTickBehavior};

    let mut ticks = interval(Duration::from_secs(30));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        ticks.tick().await;
        let result =
            tokio::task::spawn_blocking(|| PushStore::open(config::get_db())?.reap_pairings())
                .await;
        if !matches!(result, Ok(Ok(()))) {
            log::warn!("pairing_cleanup_failed");
        }
    }
}
