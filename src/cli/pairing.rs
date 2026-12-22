use crate::{compact_offer, enrollment, pairing, pairing_transport, push, qrcode};
use clap::{Args, Subcommand, ValueEnum};
use serde_json::Value;
use std::{io::Write, path::PathBuf};
use tokio::io::AsyncReadExt;

#[derive(Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
pub(crate) enum PairingIntent {
    PairBridge,
    AddReceiver,
}

#[derive(Subcommand)]
pub(crate) enum PairingCommand {
    /// Start a local pairing session and print the QR offer as JSON.
    Create {
        #[arg(long)]
        host_label: String,
        #[arg(long)]
        provider_origin: Option<String>,
        #[arg(long, default_value_t = pairing::DEFAULT_TTL)]
        ttl_seconds: i64,
        #[arg(long, value_enum, default_value = "pair_bridge")]
        intent: PairingIntent,
        #[arg(long)]
        account_id: Option<String>,
        /// Also show the pairing code on stderr, as a QR code and text to copy.
        #[arg(long)]
        qr: bool,
    },
    /// Show the state and expiry of a local pairing session.
    Status { session_id: String },
    /// Cancel an active local pairing session.
    Cancel { session_id: String },
    /// Run one session whose sealed request arrives over Signal, printing one
    /// JSON event per line. See docs/signal-pairing-transport-interface.md.
    ListenSignal(ListenSignalArgs),
    /// Accept a sealed request through the protected service account.
    Submit {
        #[arg(long, required_unless_present = "stdin", conflicts_with = "stdin")]
        file: Option<PathBuf>,
        #[arg(long, required_unless_present = "file")]
        stdin: bool,
    },
}

#[derive(Args)]
pub(crate) struct ListenSignalArgs {
    #[arg(long)]
    host_label: String,
    #[arg(long)]
    provider_origin: Option<String>,
    #[arg(long, default_value_t = pairing::DEFAULT_TTL)]
    ttl_seconds: i64,
    #[arg(long, value_enum, default_value = "pair_bridge")]
    intent: PairingIntent,
    /// Required for add_receiver: the account whose bridge receives the frame.
    #[arg(long)]
    account_id: Option<String>,
    /// Also cancel the session when standard input reaches end of file.
    #[arg(long)]
    cancel_on_stdin_close: bool,
    /// Also show each pairing code on stderr, as a QR code and text to copy.
    #[arg(long)]
    qr: bool,
}

impl From<PairingIntent> for pairing::Intent {
    fn from(intent: PairingIntent) -> Self {
        match intent {
            PairingIntent::PairBridge => pairing::Intent::PairBridge,
            PairingIntent::AddReceiver => pairing::Intent::AddReceiver,
        }
    }
}

/// Show a pairing code on standard error for someone at the terminal: the text
/// to copy, then the QR code. Standard output is left to programs.
fn show_code(heading: &str, expires_at: i64, payload: &str) {
    let compact = compact_offer::encode(payload);
    // The short form also makes a smaller code, for narrow terminals.
    let mut texts = vec![payload];
    texts.extend(compact.as_deref());
    let copy = compact.as_deref().unwrap_or(payload);
    let picture = qrcode::printable_qr(&texts, &qrcode::Terminal::stderr(), "the text above");
    let seconds = expires_at.saturating_sub(push::now()).max(0);
    let _ = write!(
        std::io::stderr(),
        "\n{heading}\nPrivate and single-use. Expires in {seconds} seconds.\n\
         Copy into Collie IM:\n{copy}\n\n{picture}"
    );
}

fn note(text: &str) {
    let _ = writeln!(std::io::stderr(), "{text}");
}

/// What `--qr` adds to a `listen-signal` run.
#[derive(Default)]
struct Shown {
    /// The latest offer's `offer_json` and `expires_at`.
    offer: Option<(String, i64)>,
}

impl Shown {
    fn event(&mut self, event: &Value) {
        match event["event"].as_str() {
            Some("offer") => {
                let (Some(payload), Some(offer_json), Some(expires_at)) = (
                    event["qr_payload"].as_str(),
                    event["offer_json"].as_str(),
                    event["expires_at"].as_i64(),
                ) else {
                    return;
                };
                let heading = if self.offer.is_none() {
                    "Scan this code in Collie IM."
                } else {
                    "NEW CODE: Signal's address changed. Scan only this one, not a code above."
                };
                show_code(heading, expires_at, payload);
                self.offer = Some((offer_json.to_owned(), expires_at));
            }
            Some("rejected") => note(&format!(
                "CollieSocket rejected a pairing request ({}). The pairing is still open.",
                event["error"].as_str().unwrap_or("invalid_request")
            )),
            _ => (),
        }
    }

    /// Offer the way that does not need Signal when Signal fails.
    fn result(&self, result: &Value) {
        if !matches!(
            result["error"].as_str(),
            Some("signal_unavailable" | "signal_protocol_error")
        ) {
            return;
        }
        let active = result["session_id"].as_str().is_some_and(|id| {
            pairing::status(id, false).is_ok_and(|status| status["state"] == "active")
        });
        match &self.offer {
            // Only pair_bridge talks to Signal here, and it takes a bare offer.
            Some((offer_json, expires_at)) if active => show_code(
                "Signal delivery stopped. This code still works: in Collie IM choose \
                 Share pairing request, then give that text to `pairing submit --stdin`.",
                *expires_at,
                offer_json,
            ),
            _ => note(
                "No code: Signal could not be reached. `pairing create --qr` makes one \
                 that works with `pairing submit`.",
            ),
        }
    }
}

fn print_line(value: &serde_json::Value) {
    let mut stdout = std::io::stdout().lock();
    // A closed stdout must not abort the session before its cleanup.
    let _ = writeln!(stdout, "{value}");
    let _ = stdout.flush();
}

async fn cancelled(watch_stdin: bool) {
    let stdin_closed = async {
        if !watch_stdin {
            return std::future::pending::<()>().await;
        }
        let mut stdin = tokio::io::stdin();
        let mut buffer = [0u8; 256];
        while matches!(stdin.read(&mut buffer).await, Ok(n) if n > 0) {}
    };
    #[cfg(unix)]
    let terminated = async {
        use tokio::signal::unix::{signal, SignalKind};
        match (
            signal(SignalKind::terminate()),
            signal(SignalKind::hangup()),
        ) {
            (Ok(mut term), Ok(mut hangup)) => {
                tokio::select! {
                    _ = term.recv() => (),
                    _ = hangup.recv() => (),
                }
            }
            _ => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminated = std::future::pending::<()>();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => (),
        _ = terminated => (),
        _ = stdin_closed => (),
    }
}

/// Stream events, then exit 0 for an accepted request and 1 otherwise.
pub(super) async fn listen_signal(args: &ListenSignalArgs) -> ! {
    let options = pairing_transport::Listen {
        intent: args.intent.into(),
        host_label: &args.host_label,
        provider_origin: args.provider_origin.as_deref(),
        ttl: args.ttl_seconds,
        account: args.account_id.as_deref(),
    };
    let mut shown = Shown::default();
    let result = pairing_transport::listen(
        options,
        &mut |event| {
            print_line(&event);
            if args.qr {
                shown.event(&event);
            }
        },
        cancelled(args.cancel_on_stdin_close),
    )
    .await;
    print_line(&result);
    if args.qr {
        shown.result(&result);
    }
    std::process::exit(if result["ok"] == true { 0 } else { 1 });
}

pub(super) async fn run(command: &PairingCommand) -> Result<serde_json::Value, enrollment::Error> {
    match command {
        PairingCommand::Create {
            host_label,
            provider_origin,
            ttl_seconds,
            intent,
            account_id,
            qr,
        } => {
            let (offer, bridge) = pairing::create_with_bridge(
                (*intent).into(),
                host_label,
                provider_origin.as_deref(),
                *ttl_seconds,
                account_id.as_deref(),
            )?;
            let offer =
                serde_json::to_value(offer).map_err(|_| enrollment::Error("state_unavailable"))?;
            if !*qr {
                return Ok(offer);
            }
            // The JSON goes first so that the code ends up at the bottom.
            print_line(&offer);
            let offer_json = offer.to_string();
            let payload = match bridge {
                Some(device) => pairing_transport::offline_bridge_payload(device, &offer_json),
                None => offer_json,
            };
            show_code(
                "Scan this code in Collie IM, choose Share pairing request, then give that \
                 text to `pairing submit --stdin`.",
                offer["expires_at"].as_i64().unwrap_or_default(),
                &payload,
            );
            std::process::exit(0)
        }
        PairingCommand::Status { session_id } => pairing::status(session_id, false),
        PairingCommand::Cancel { session_id } => pairing::status(session_id, true),
        PairingCommand::ListenSignal(args) => listen_signal(args).await,
        PairingCommand::Submit { file, stdin: _ } => {
            let data = match file {
                Some(path) => enrollment::read_protected_file(path, pairing::MAX_REQUEST_BYTES)?,
                None => enrollment::read_bounded_stdin(pairing::MAX_REQUEST_BYTES)?,
            };
            pairing::submit(&data).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Pairing {
        #[command(subcommand)]
        command: PairingCommand,
    }

    fn listen(arguments: &[&str]) -> Result<ListenSignalArgs, clap::Error> {
        let mut argv = vec!["pairing", "listen-signal"];
        argv.extend_from_slice(arguments);
        match Pairing::try_parse_from(argv)?.command {
            PairingCommand::ListenSignal(args) => Ok(args),
            _ => panic!("parsed another pairing command"),
        }
    }

    #[test]
    fn listen_signal_defaults_to_a_pair_bridge_session() {
        let args = listen(&["--host-label", "Home bridge"]).unwrap();
        assert_eq!(args.host_label, "Home bridge");
        assert!(matches!(args.intent, PairingIntent::PairBridge));
        assert_eq!(args.ttl_seconds, pairing::DEFAULT_TTL);
        assert_eq!(args.provider_origin, None);
        assert_eq!(args.account_id, None);
        assert!(!args.cancel_on_stdin_close);
        assert!(!args.qr);
    }

    #[test]
    fn listen_signal_accepts_the_documented_options() {
        let args = listen(&[
            "--host-label",
            "Home bridge",
            "--intent",
            "add_receiver",
            "--account-id",
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "--provider-origin",
            "https://push.example.test",
            "--ttl-seconds",
            "120",
            "--cancel-on-stdin-close",
            "--qr",
        ])
        .unwrap();
        assert!(matches!(args.intent, PairingIntent::AddReceiver));
        assert_eq!(
            args.account_id.as_deref(),
            Some("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
        );
        assert_eq!(
            args.provider_origin.as_deref(),
            Some("https://push.example.test")
        );
        assert_eq!(args.ttl_seconds, 120);
        assert!(args.cancel_on_stdin_close);
        assert!(args.qr);
    }

    #[test]
    fn listen_signal_rejects_missing_or_unknown_arguments() {
        for arguments in [
            &[][..],
            &["--host-label", "Home", "--intent", "pair-bridge"],
            &["--host-label", "Home", "--signal-url", "wss://127.0.0.1/"],
            &["--host-label", "Home", "--ttl-seconds", "soon"],
        ] {
            assert!(listen(arguments).is_err(), "{arguments:?}");
        }
    }
}
