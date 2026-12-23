use crate::{
    backup_offer::{self, Failure},
    enrollment::read_bounded_stdin,
};
use clap::Subcommand;
use serde_json::Value;

/// Printed instead of clap's message, which would repeat an offer that was passed
/// as an argument, for a malformed `backup` call and any with JSON in it.
pub const USAGE_ERROR: &str =
    "error: invalid arguments; they are not repeated here because they may contain a secret

To offer a backup: mollysocket backup offer --account-id ACCOUNT [--receiver-id RECEIVER] --stdin

A backup offer is read from standard input only. If you passed one as an argument,
other users of this computer may have seen it: create a new offer.";

/// Collie Barkup pairing for phones that are already connected (`backup-offer/v1`).
#[derive(Subcommand)]
pub enum BackupCommand {
    /// Send the line from `barkup pair create --phone` to one connected phone.
    ///
    /// Reads the line from standard input only. It is sent once and not stored.
    /// The phone asks its owner for the printed `confirmation_code` before it
    /// connects. A result of
    /// `provider_accepted` does not show that the phone received it.
    Offer {
        #[arg(long)]
        account_id: String,
        /// Needed only when the account has more than one active encrypted phone.
        #[arg(long)]
        receiver_id: Option<String>,
        #[arg(long, required = true)]
        stdin: bool,
    },
}

pub async fn run(command: &BackupCommand) -> Result<Value, Failure> {
    let BackupCommand::Offer {
        account_id,
        receiver_id,
        ..
    } = command;
    let input = read_bounded_stdin(backup_offer::MAX_INPUT_BYTES).map_err(|error| {
        // The other cause is a terminal, where a pasted token would stay visible.
        if error.0 == "input_too_large" {
            "offer_too_large"
        } else {
            "pipe_required"
        }
    })?;
    backup_offer::send(account_id, receiver_id.as_deref(), &input).await
}
