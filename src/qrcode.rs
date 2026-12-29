use eyre::Result;
use qrcodegen::{QrCode, QrCodeEcc};
use url::Url;

use crate::vapid;

pub const INTRO: &str = "Scan the following QR code to link mollysocket:";

/// Generate deep link to link mollysocket to molly with url
pub fn gen_url(ms_url: &str) -> Result<Url> {
    let mut url = Url::parse("mollysocket://link")?;
    let vapid = vapid::get_vapid_pubkey()?;
    url.query_pairs_mut().append_pair("vapid", vapid);
    url.query_pairs_mut().append_pair("url", ms_url);
    url.query_pairs_mut().append_pair("type", "webserver");
    Ok(url)
}

/// Generate deep link to link mollysocket to molly in airgapped mode
pub fn gen_url_airgapped() -> Result<Url> {
    let mut url = Url::parse("mollysocket://link")?;
    let vapid = vapid::get_vapid_pubkey()?;
    url.query_pairs_mut().append_pair("vapid", vapid);
    url.query_pairs_mut().append_pair("type", "airgapped");
    Ok(url)
}

/// Black on white, set on every line, so a dark theme cannot invert the code.
/// The 256-colour codes name fixed colours that themes leave alone; the basic
/// pair before them serves terminals without 256 colours.
const COLOURS: &str = "\x1b[30;47;38;5;16;48;5;231m";
const RESET: &str = "\x1b[0m";
/// Assumed when the width cannot be read, as under `compose exec -T`.
const DEFAULT_COLUMNS: usize = 80;
/// The standard quiet zone, then a narrower one scanners still accept.
const BORDERS: [i32; 2] = [4, 2];

pub(crate) struct Terminal {
    pub columns: Option<usize>,
    pub rows: Option<usize>,
}

impl Terminal {
    /// The size of the terminal that standard error or standard output goes to.
    /// `COLUMNS` and `LINES` override it.
    pub fn stderr() -> Self {
        Self::of(2)
    }

    pub fn stdout() -> Self {
        Self::of(1)
    }

    fn of(descriptor: i32) -> Self {
        let (columns, rows) = window_size(descriptor);
        let from_env = |name| {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
                .filter(|&size| size > 0)
        };
        Self {
            columns: from_env("COLUMNS").or(columns),
            rows: from_env("LINES").or(rows),
        }
    }
}

#[cfg(unix)]
fn window_size(descriptor: i32) -> (Option<usize>, Option<usize>) {
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCGWINSZ only writes a `winsize` through the pointer, which is
    // valid for the whole call. A descriptor that is not a terminal fails.
    if unsafe { libc::ioctl(descriptor, libc::TIOCGWINSZ, &mut size) } != 0 {
        return (None, None);
    }
    let known = |value: u16| (value > 0).then_some(usize::from(value));
    (known(size.ws_col), known(size.ws_row))
}

#[cfg(not(unix))]
fn window_size(_descriptor: i32) -> (Option<usize>, Option<usize>) {
    (None, None)
}

/// Draw the first of `texts` whose code fits the terminal, preferring one that
/// also fits its height. When none does, say so instead of drawing a broken
/// picture; `instead` names what the user can use and is already on screen.
pub(crate) fn printable_qr(texts: &[&str], terminal: &Terminal, instead: &str) -> String {
    let codes: Vec<QrCode> = texts
        .iter()
        .filter_map(|text| QrCode::encode_text(text, QrCodeEcc::Low).ok())
        .collect();
    let columns = terminal.columns.unwrap_or(DEFAULT_COLUMNS);
    let width = |code: &QrCode, border: i32| (code.size() + 2 * border) as usize;
    // One row stays free for the cursor under the picture.
    let fits_height = |code: &QrCode, border: i32| {
        terminal
            .rows
            .is_none_or(|rows| width(code, border).div_ceil(2) < rows)
    };
    // A narrower border is the last resort: every text gets the full one first.
    let candidates = || {
        BORDERS
            .iter()
            .flat_map(|&border| codes.iter().map(move |code| (code, border)))
    };
    let Some(narrowest) = candidates().map(|(code, border)| width(code, border)).min() else {
        return format!("This is too long for a QR code. Use {instead} instead.\n");
    };
    let fits = || candidates().filter(|&(code, border)| width(code, border) <= columns);
    let best = fits()
        .find(|&(code, border)| fits_height(code, border))
        .or_else(|| fits().next());
    let Some((code, border)) = best else {
        let have = match terminal.columns {
            Some(columns) => format!("this terminal has {columns}"),
            None => format!(
                "the terminal width is unknown, so {DEFAULT_COLUMNS} is assumed (set COLUMNS if it is wider)"
            ),
        };
        return format!(
            "No QR code: it needs {narrowest} columns and {have}. Use {instead} instead, \
             or widen the window or zoom out and run the command again.\n"
        );
    };
    let mut result = draw(code, border);
    if !fits_height(code, border) {
        result += &format!(
            "The code is {} rows tall. Zoom out or make the window taller until all of it shows.\n",
            width(code, border).div_ceil(2)
        );
    }
    result
}

/// Two rows of modules per line, drawn with half blocks.
fn draw(qr: &QrCode, border: i32) -> String {
    let mut result = String::new();
    for y in (-border..qr.size() + border).step_by(2) {
        result.push_str(COLOURS);
        for x in -border..qr.size() + border {
            result.push(match (qr.get_module(x, y), qr.get_module(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        result.push_str(RESET);
        result.push('\n');
    }
    result
}

/// Return QRCode in svg format
#[allow(dead_code)]
pub fn url_to_svg_qr(url: &Url) -> String {
    let qr = QrCode::encode_text(url.as_str(), QrCodeEcc::Low).unwrap();
    let mut result = String::new();
    let border: i32 = 4;
    result += "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
    result += "<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd\">\n";
    let dimension = qr
        .size()
        .checked_add(border.checked_mul(2).unwrap())
        .unwrap();
    result += &format!(
		"<svg xmlns=\"http://www.w3.org/2000/svg\" version=\"1.1\" viewBox=\"0 0 {0} {0}\" stroke=\"none\">\n", dimension);
    result += "\t<rect width=\"100%\" height=\"100%\" fill=\"#FFFFFF\"/>\n";
    result += "\t<path d=\"";
    for y in 0..qr.size() {
        for x in 0..qr.size() {
            if qr.get_module(x, y) {
                if x != 0 || y != 0 {
                    result += " ";
                }
                result += &format!("M{},{}h1v1h-1z", x + border, y + border);
            }
        }
    }
    result += "\" fill=\"#000000\"/>\n";
    result += "</svg>\n";
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn terminal(columns: Option<usize>, rows: Option<usize>) -> Terminal {
        Terminal { columns, rows }
    }

    /// The modules a picture shows, one `Vec` per module row.
    fn modules(picture: &str) -> Vec<Vec<bool>> {
        let mut rows = Vec::new();
        for line in picture.lines() {
            let Some(line) = line.strip_prefix(COLOURS) else {
                continue;
            };
            let line = line.strip_suffix(RESET).expect("colours are reset");
            rows.push(line.chars().map(|c| "█▀".contains(c)).collect());
            rows.push(line.chars().map(|c| "█▄".contains(c)).collect());
        }
        rows
    }

    fn assert_draws(picture: &str, text: &str, border: i32) {
        let code = QrCode::encode_text(text, QrCodeEcc::Low).unwrap();
        let shown = modules(picture);
        let side = (code.size() + 2 * border) as usize;
        assert_eq!(shown.len(), side.div_ceil(2) * 2);
        for (y, row) in shown.iter().enumerate() {
            assert_eq!(row.len(), side);
            for (x, &dark) in row.iter().enumerate() {
                assert_eq!(dark, code.get_module(x as i32 - border, y as i32 - border));
            }
        }
    }

    fn side(text: &str) -> usize {
        QrCode::encode_text(text, QrCodeEcc::Low).unwrap().size() as usize
    }

    #[test]
    fn draws_the_first_text_that_fits_and_narrows_the_border_only_as_a_last_resort() {
        let long = "x".repeat(500);
        let short = "y".repeat(200);
        let both = |columns| printable_qr(&[&long, &short], &terminal(columns, None), "the text");
        assert_draws(&both(Some(200)), &long, 4);
        assert_draws(&both(Some(side(&long) + 8)), &long, 4);
        assert_draws(&both(Some(side(&long) + 7)), &short, 4);
        // An unknown width counts as 80 columns, too narrow for the long text.
        assert_draws(&both(None), &short, 4);
        assert_draws(&both(Some(side(&short) + 7)), &short, 2);
        let alone = printable_qr(&[&long], &terminal(Some(side(&long) + 4), None), "it");
        assert_draws(&alone, &long, 2);
    }

    #[test]
    fn a_short_window_prefers_the_smaller_code_and_is_told_to_zoom_out_otherwise() {
        let long = "x".repeat(500);
        let short = "y".repeat(200);
        let picture = printable_qr(&[&long, &short], &terminal(Some(200), Some(35)), "it");
        assert_draws(&picture, &short, 4);
        assert!(!picture.contains("Zoom out"));
        let picture = printable_qr(&[&long, &short], &terminal(Some(200), Some(10)), "it");
        assert_draws(&picture, &long, 4);
        assert!(picture.contains("Zoom out"));
    }

    #[test]
    fn explains_instead_of_drawing_a_broken_picture() {
        let narrow = printable_qr(&["hello"], &terminal(Some(20), None), "the link above");
        assert!(modules(&narrow).is_empty());
        assert!(narrow.contains("needs 25 columns and this terminal has 20"));
        assert!(narrow.contains("the link above"));
        let oversized = printable_qr(&[&"x".repeat(4000)], &terminal(Some(200), None), "it");
        assert!(oversized.starts_with("This is too long for a QR code."));
    }
}
