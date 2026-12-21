use clap::Subcommand;
use colliesocket_recovery::{
    b64url_decode_canonical, b64url_encode, encode_payload, format_uuidv4, generate_keypair,
    parse_uuidv4, public_key_fingerprint, public_key_from_seed, random_uuidv4, sign_command,
    Action, Command, MAX_LIFETIME_SECONDS, PUBLIC_KEY_BYTES, SEED_BYTES,
};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum RecoveryCommand {
    /// Generate a local owner Ed25519 signing key (mode 0600). Keep offline on the trusted client.
    Keygen {
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Display the public key and human-comparable fingerprint for out-of-band verification.
    Fingerprint {
        #[arg(long, value_name = "FILE", conflicts_with = "public_key")]
        key_file: Option<PathBuf>,
        #[arg(long, value_name = "BASE64URL", conflicts_with = "key_file")]
        public_key: Option<String>,
    },
    /// Sign a remote-control/v1 command locally for offline testing only.
    /// Production owner signing must use the trusted controller with receipt
    /// verification, protected key custody, fresh local authentication, and
    /// explicit target/action/deadline preview.
    Sign {
        #[arg(long, value_name = "FILE")]
        key_file: PathBuf,
        #[arg(long, value_parser = ["lock", "erase"])]
        action: String,
        #[arg(long)]
        product: String,
        #[arg(long)]
        installation_id: String,
        #[arg(long)]
        generation: u64,
        #[arg(long, default_value_t = 3600)]
        ttl_seconds: i64,
        #[arg(long)]
        command_id: Option<String>,
        /// Required acknowledgement that raw CLI signing bypasses the trusted controller flow.
        #[arg(long)]
        unsafe_offline_test_only: bool,
        /// Required explicit confirmation matching installation_id when action is erase.
        #[arg(long)]
        confirm_erase: Option<String>,
    },
    /// Relay a pre-authorized remote-control/v1 envelope to one confirmed active v4 receiver.
    /// Does not accept or hold any owner signing key.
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

fn read_seed(path: &PathBuf) -> Result<[u8; SEED_BYTES], &'static str> {
    let raw = fs::read_to_string(path).map_err(|_| "key_read_failed")?;
    let bytes = b64url_decode_canonical(raw.trim()).map_err(|_| "invalid_key_file")?;
    let seed: [u8; SEED_BYTES] = bytes.try_into().map_err(|_| "invalid_key_file")?;
    Ok(seed)
}

fn write_private_file(path: &PathBuf, content: &[u8]) -> Result<(), &'static str> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|_| "key_write_failed")?;
    file.write_all(content).map_err(|_| "key_write_failed")?;
    file.sync_all().map_err(|_| "key_write_failed")?;
    Ok(())
}

pub async fn run(command: &RecoveryCommand) -> Result<Value, &'static str> {
    match command {
        RecoveryCommand::Keygen { out } => {
            let (seed, pk) = generate_keypair();
            let encoded = format!("{}\n", b64url_encode(&seed));
            write_private_file(out, encoded.as_bytes())?;
            Ok(json!({
                "public_key": b64url_encode(&pk),
                "fingerprint": public_key_fingerprint(&pk),
            }))
        }
        RecoveryCommand::Fingerprint {
            key_file,
            public_key,
        } => {
            let pk: [u8; PUBLIC_KEY_BYTES] = if let Some(path) = key_file {
                let seed = read_seed(path)?;
                public_key_from_seed(&seed)
            } else if let Some(pk_b64) = public_key {
                let bytes = b64url_decode_canonical(pk_b64).map_err(|_| "invalid_public_key")?;
                bytes.try_into().map_err(|_| "invalid_public_key")?
            } else {
                return Err("missing_key_input");
            };
            Ok(json!({
                "public_key": b64url_encode(&pk),
                "fingerprint": public_key_fingerprint(&pk),
            }))
        }
        RecoveryCommand::Sign {
            key_file,
            action,
            product,
            installation_id,
            generation,
            ttl_seconds,
            command_id,
            unsafe_offline_test_only,
            confirm_erase,
        } => {
            if !unsafe_offline_test_only {
                return Err("use_trusted_controller_or_pass_unsafe_offline_test_only");
            }
            let parsed_action = match action.as_str() {
                "lock" => Action::Lock,
                "erase" => {
                    if confirm_erase.as_deref() != Some(installation_id.as_str()) {
                        return Err("erase_confirmation_required");
                    }
                    Action::Erase
                }
                _ => return Err("unknown_action"),
            };
            if !(1..=MAX_LIFETIME_SECONDS).contains(ttl_seconds) {
                return Err("lifetime_too_long");
            }
            let seed = read_seed(key_file)?;
            let install_bytes = parse_uuidv4(installation_id).map_err(|e| e.code())?;
            let cmd_bytes = match command_id {
                Some(id) => parse_uuidv4(id).map_err(|e| e.code())?,
                None => random_uuidv4(),
            };
            let issued_at = crate::push::now();
            let expires_at = issued_at.saturating_add(*ttl_seconds);
            let cmd = Command::new(
                parsed_action,
                product.clone(),
                install_bytes,
                *generation,
                cmd_bytes,
                issued_at,
                expires_at,
            )
            .map_err(|e| e.code())?;
            let frame = sign_command(&seed, &cmd).map_err(|e| e.code())?;
            let payload_bytes = encode_payload(&frame).map_err(|e| e.code())?;
            let payload: Value =
                serde_json::from_slice(&payload_bytes).map_err(|_| "invalid_json")?;
            Ok(json!({
                "command_id": format_uuidv4(&cmd_bytes),
                "action": parsed_action.as_str(),
                "product": product,
                "installation_id": installation_id,
                "enrollment_generation": generation,
                "issued_at": issued_at,
                "expires_at": expires_at,
                "envelope": payload,
            }))
        }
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
