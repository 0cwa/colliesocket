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
    /// Confirm a separate verified remote-control/v1 recovery opt-in receipt
    /// for an active v4 receiver without altering the frozen v4 receipt.
    ConfirmGrant {
        #[arg(long, value_name = "FILE", conflicts_with = "stdin")]
        receipt_file: Option<PathBuf>,
        #[arg(long, conflicts_with = "receipt_file")]
        stdin: bool,
    },
    /// Apply account unlink semantics to a recovery grant: downgrades only
    /// consented erase-enabled grants to erase_only; revokes lock-only grants.
    UnlinkGrant {
        #[arg(long)]
        account_id: String,
        #[arg(long)]
        receiver_id: String,
    },
    /// Authenticate an unlinked device's reconnect check for pending erase-only commands.
    CheckPending {
        #[arg(long)]
        account_id: String,
        #[arg(long)]
        receiver_id: String,
        #[arg(long)]
        installation_id: String,
        #[arg(long)]
        generation: u64,
        #[arg(long)]
        nonce: String,
        #[arg(long)]
        device_signature: String,
    },
    /// Record an authenticated device acknowledgment for a recovery command.
    Ack {
        #[arg(long)]
        command_id: String,
        #[arg(long)]
        installation_id: String,
        #[arg(long)]
        generation: u64,
        #[arg(long)]
        outcome: String,
        #[arg(long)]
        device_signature: String,
    },
    /// Best-effort cancellation of a pending command on the relay.
    Cancel {
        #[arg(long)]
        command_id: String,
    },
    /// Revoke a confirmed recovery opt-in grant and invalidate queued commands.
    RevokeGrant {
        #[arg(long)]
        account_id: String,
        #[arg(long)]
        receiver_id: String,
    },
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
    /// Inspect read-only observed recovery grant status and reachability for one target.
    GrantStatus {
        #[arg(long)]
        account_id: String,
        #[arg(long)]
        receiver_id: String,
    },
    /// Inspect local relay delivery status for a command_id.
    Status {
        #[arg(long)]
        command_id: String,
    },
}

pub async fn run(command: &RecoveryCommand) -> Result<Value, &'static str> {
    match command {
        RecoveryCommand::Relay { account_id, .. }
        | RecoveryCommand::CheckPending { account_id, .. }
            if !crate::config::is_uuid_valid(account_id) =>
        {
            Err("invalid_enrollment")
        }
        RecoveryCommand::ConfirmGrant {
            receipt_file,
            stdin,
        } => {
            let receipt_bytes = if let Some(path) = receipt_file {
                fs::read(path).map_err(|_| "receipt_read_failed")?
            } else if *stdin {
                let mut buf = Vec::new();
                std::io::stdin()
                    .take(4096)
                    .read_to_end(&mut buf)
                    .map_err(|_| "receipt_read_failed")?;
                buf
            } else {
                return Err("missing_receipt_input");
            };
            crate::recovery::confirm_recovery_receipt_json(
                std::path::Path::new(crate::config::get_db()),
                &receipt_bytes,
                crate::push::now(),
            )
        }
        RecoveryCommand::UnlinkGrant {
            account_id,
            receiver_id,
        } => crate::recovery::unlink_recovery_grant(
            std::path::Path::new(crate::config::get_db()),
            account_id,
            receiver_id,
            crate::push::now(),
        ),
        RecoveryCommand::CheckPending {
            account_id,
            receiver_id,
            installation_id,
            generation,
            nonce,
            device_signature,
        } => crate::recovery::device_check_pending(
            crate::recovery::CheckSource::LocalCli,
            std::path::Path::new(crate::config::get_db()),
            account_id,
            receiver_id,
            installation_id,
            *generation,
            nonce,
            device_signature,
        ),
        RecoveryCommand::Ack {
            command_id,
            installation_id,
            generation,
            outcome,
            device_signature,
        } => crate::recovery::device_ack_command(
            std::path::Path::new(crate::config::get_db()),
            command_id,
            installation_id,
            *generation,
            outcome,
            device_signature,
            crate::push::now(),
        ),
        RecoveryCommand::Cancel { command_id } => crate::recovery::cancel_recovery_command(
            std::path::Path::new(crate::config::get_db()),
            command_id,
            crate::push::now(),
        ),
        RecoveryCommand::RevokeGrant {
            account_id,
            receiver_id,
        } => crate::recovery::revoke_recovery_grant(
            std::path::Path::new(crate::config::get_db()),
            account_id,
            receiver_id,
            crate::push::now(),
        ),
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
        RecoveryCommand::GrantStatus {
            account_id,
            receiver_id,
        } => {
            let mut result = crate::recovery::query_grant_status(
                std::path::Path::new(crate::config::get_db()),
                account_id,
                receiver_id,
            )?;
            result["listener_available"] = Value::Bool(crate::recovery::listener_available().await);
            Ok(result)
        }
        RecoveryCommand::Status { command_id } => {
            crate::recovery::query_status(std::path::Path::new(crate::config::get_db()), command_id)
        }
    }
}
