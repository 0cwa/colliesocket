use clap::Subcommand;
use colliesocket_recovery::b64url_decode_canonical;
use serde_json::{json, Value};
use std::{io::Read, path::Path};

use crate::{config, push::now, remote_erase};

/// Remote lock and erase (`remote-control/v2`).
///
/// This program holds no owner key and cannot create a command. It stores
/// phones the owner confirmed and delivers commands signed elsewhere.
#[derive(Subcommand)]
pub enum RemoteCommand {
    /// Store pairing details copied from a phone, read from standard input.
    Offer {
        #[arg(long, required = true)]
        stdin: bool,
    },
    /// Confirm a phone after comparing the fingerprint on its screen.
    Approve {
        #[arg(long)]
        installation_id: String,
        #[arg(long)]
        fingerprint: String,
    },
    /// List phones and their recent commands.
    List {},
    /// Send a signed command (base64url frame on standard input) to one phone.
    Send {
        #[arg(long)]
        installation_id: String,
        #[arg(long, required = true)]
        stdin: bool,
    },
    /// Show one command.
    Status {
        #[arg(long)]
        command_id: String,
    },
    /// Stop sending a command. One already handed over can still run.
    Cancel {
        #[arg(long)]
        command_id: String,
    },
    /// Remove a phone for good and cancel its waiting commands.
    Remove {
        #[arg(long)]
        installation_id: String,
    },
    /// Send one due command or confirmation.
    Drain {
        #[arg(long, required = true)]
        once: bool,
    },
}

fn stdin() -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(4096)
        .read_to_end(&mut bytes)
        .map_err(|_| "input_read_failed")?;
    Ok(bytes.trim_ascii().to_vec())
}

pub async fn run(command: &RemoteCommand) -> Result<Value, &'static str> {
    let db = Path::new(config::get_db());
    match command {
        RemoteCommand::Approve {
            installation_id: id,
            ..
        }
        | RemoteCommand::Send {
            installation_id: id,
            ..
        }
        | RemoteCommand::Remove {
            installation_id: id,
        }
        | RemoteCommand::Status { command_id: id }
        | RemoteCommand::Cancel { command_id: id }
            if !remote_erase::valid_id(id) =>
        {
            Err("invalid_id")
        }
        RemoteCommand::Offer { .. } => remote_erase::receive_offer(db, &stdin()?, None, now()),
        RemoteCommand::Approve {
            installation_id,
            fingerprint,
        } => remote_erase::approve(db, installation_id, fingerprint).await,
        RemoteCommand::List {} => remote_erase::list(db),
        RemoteCommand::Send {
            installation_id, ..
        } => {
            let input = String::from_utf8(stdin()?).map_err(|_| "invalid_command")?;
            let frame = b64url_decode_canonical(&input).map_err(|_| "invalid_command")?;
            remote_erase::send(db, installation_id, &frame).await
        }
        RemoteCommand::Status { command_id } => remote_erase::status(db, command_id, now()),
        RemoteCommand::Cancel { command_id } => remote_erase::cancel(db, command_id, now()),
        RemoteCommand::Remove { installation_id } => {
            remote_erase::remove(db, installation_id, now())
        }
        RemoteCommand::Drain { .. } => {
            Ok(json!({"processed": remote_erase::drain_once(db).await?}))
        }
    }
}
