use clap::Subcommand;
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::PathBuf;

/// Relay-only CLI for `remote-control/v1`.
///
/// The shipped `mollysocket` binary never generates, holds, or accepts owner
/// signing private keys and exposes no raw signing command. Owner signing
/// belongs exclusively in the trusted local controller with verified receipt
/// checks, protected key custody, fresh local authentication, and explicit
/// target/action/deadline preview.
#[derive(Subcommand)]
pub enum RecoveryCommand {
    /// Relay a pre-authorized remote-control/v1 envelope to one confirmed active v4 receiver.
    Relay {
        #[arg(long)]
        account_id: String,
        #[arg(long)]
        receiver_id: String,
        #[arg(long, value_name = "FILE", conflicts_with = "stdin")]
        envelope_file: Option<PathBuf>,
        #[arg(long, conflicts_with = "envelope_file")]
        stdin: bool,
    },
    /// Drain one due queued recovery command within its original signed deadline.
    Drain {
        #[arg(long)]
        once: bool,
    },
    /// Inspect local relay delivery status for a command_id.
    Status {
        #[arg(long)]
        command_id: String,
    },
}

pub async fn run(command: &RecoveryCommand) -> Result<Value, &'static str> {
    match command {
        RecoveryCommand::Relay {
            account_id,
            receiver_id,
            envelope_file,
            stdin,
        } => {
            let payload_bytes = if let Some(path) = envelope_file {
                fs::read(path).map_err(|_| "envelope_read_failed")?
            } else if *stdin {
                let mut buf = Vec::new();
                std::io::stdin()
                    .take(4096)
                    .read_to_end(&mut buf)
                    .map_err(|_| "envelope_read_failed")?;
                buf
            } else {
                return Err("missing_envelope_input");
            };
            crate::recovery::relay_envelope(account_id, receiver_id, &payload_bytes).await
        }
        RecoveryCommand::Drain { once } => {
            if !once {
                return Err("once_required");
            }
            crate::recovery::drain_recovery_once().await
        }
        RecoveryCommand::Status { command_id } => {
            crate::recovery::query_status(std::path::Path::new(crate::config::get_db()), command_id)
        }
    }
}
