use crate::{qrcode, vapid};
use clap::Subcommand;
use url::Url;

#[derive(Subcommand)]
pub enum QrcodeCommand {
    /// Generate link QR code for the associated URL
    Url {
        /// URL of mollysocket
        url: String,
    },

    /// Generate link QR code for mollysocket used in airgapped mode
    Airgapped {},
    /// Generate a private air-gapped link for persistent Molly primary mode.
    MollyPrimary,
}

/// Print mollysocket link URL and show the associated QR Code
pub fn qrcode(command: &QrcodeCommand) {
    if matches!(command, QrcodeCommand::MollyPrimary) {
        if !crate::config::molly_primary() {
            return crate::cli::print_result(Err("molly_disabled"));
        }
        let Ok(url) = qrcode::gen_url_airgapped() else {
            return crate::cli::print_result(Err("invalid_vapid_key"));
        };
        println!("{}\n{}\n{}", qrcode::INTRO, url, picture(&url));
        return;
    }
    if matches!(command, QrcodeCommand::Url { .. }) || !crate::config::legacy_wake_enabled() {
        crate::cli::print_result(Err("legacy_disabled"));
        return;
    }
    let url = match command {
        QrcodeCommand::Url { url } => qrcode::gen_url(url),
        _ => qrcode::gen_url_airgapped(),
    };
    if let Err(e) = &url {
        if let Some(vapid::Error::VapidKeyError) = e.downcast_ref::<vapid::Error>() {
            println!("{}", e);
            return;
        }
    }
    let url = url.unwrap();
    println!("{}\n{}", qrcode::INTRO, picture(&url))
}

fn picture(url: &Url) -> String {
    qrcode::printable_qr(&[url.as_str()], &qrcode::Terminal::stdout(), "the link")
}
