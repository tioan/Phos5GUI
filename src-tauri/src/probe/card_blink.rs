//! LED blink on the PM5 when a scan has found a card.
//!
//! The GUI sets the antenna RGB LED with CMD_PM5_RGB_SET (0x0178, payload
//! `[r, g, b]`): green for 200 ms, then `[0, 0, 0]`, which hands the LED back
//! to the firmware's power indicator, 150 ms of that, and so on, three
//! flashes in all. The last frame is always `[0, 0, 0]`.
//!
//! The blink is a courtesy and never part of the scan: it runs in its own
//! task after the result is decided, skips when the port is busy (a running
//! `proxmark3` owns the link; NG has no multiplexing), and every failure is
//! only logged (`log::debug!` and the session log). It writes to USB serial
//! ports only, once: it never waits for the port and is never repeated.
//!
//! "Busy" means two things: the per-port lock is taken (a one-shot or
//! streaming client is running), or the interactive session's client has the
//! port open (`ManagedPm5Session::is_active_on`; that session holds the lock
//! only while it spawns).
//!
//! Setting: `$XDG_CONFIG_HOME/phos5gui/card-blink` (`~/.config/phos5gui/
//! card-blink`, on macOS too). The blink is opt-in: it is off without the
//! file, with an empty file and with an unknown word. Only a file whose first
//! word is `on`, `1`, `true`, `yes` or `enabled` turns it on. `#` starts a
//! comment.
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::Duration;

use tokio::time::sleep;

use crate::error::AppError;
use crate::pm3::connection;
use crate::pm5::commands::CMD_PM5_RGB_SET;
use crate::probe::ng_protocol::{build_ng_frame, port_serial_lock, read_ng_response};

/// Colour shown while the card is on the reader.
const BLINK_RGB: [u8; 3] = [0, 255, 0];
/// All zero hands the LED back to the firmware.
const RELEASE_RGB: [u8; 3] = [0, 0, 0];
/// How many green flashes a blink shows.
const FLASHES: u32 = 3;
/// How long each flash stays on.
const FLASH_ON: Duration = Duration::from_millis(200);
/// Pause between two flashes (the LED belongs to the firmware then).
const FLASH_OFF: Duration = Duration::from_millis(150);
/// USB timeout of the exchange, as for the other direct NG commands.
const IO_TIMEOUT: Duration = Duration::from_millis(2000);
const BAUDRATE: u32 = 115200;
/// Same pause after releasing the port as the other direct NG commands: on
/// Windows a following `proxmark3` spawn fails while the handle is closing.
const RELEASE_PAUSE: Duration = Duration::from_millis(150);

/// Settings file below the XDG config directory.
const SETTING_FILE: &str = "phos5gui/card-blink";

/// NG request frame that sets the LED to `rgb`.
pub fn rgb_frame(rgb: [u8; 3]) -> Vec<u8> {
    build_ng_frame(CMD_PM5_RGB_SET, &rgb)
}

/// Whether the settings file text turns the blink on. Empty text, an unknown
/// word and a missing file all mean off.
pub fn parse_setting(text: &str) -> bool {
    let word = text
        .lines()
        .map(|line| line.split('#').next().unwrap_or("").trim())
        .find(|line| !line.is_empty())
        .and_then(|line| line.split_whitespace().next())
        .map(str::to_ascii_lowercase);
    matches!(
        word.as_deref(),
        Some("on" | "1" | "true" | "yes" | "enabled")
    )
}

/// Path of the settings file: `$XDG_CONFIG_HOME/phos5gui/card-blink`, else
/// `$HOME/.config/phos5gui/card-blink`. Relative values count as unset.
pub fn setting_file_path(xdg_config_home: Option<&str>, home: Option<&str>) -> Option<PathBuf> {
    let absolute = |v: &&str| PathBuf::from(*v).is_absolute();
    let base = match xdg_config_home.filter(absolute) {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(home.filter(absolute)?).join(".config"),
    };
    Some(base.join(SETTING_FILE))
}

fn enabled_in_config() -> bool {
    setting_file_path(
        std::env::var("XDG_CONFIG_HOME").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
    )
    .and_then(|path| std::fs::read_to_string(path).ok())
    .is_some_and(|text| parse_setting(&text))
}

/// The frontend treats a model as a PM5 when it contains "PM5" or
/// "PROXMARK5" (the client reports "Proxmark5"); the backend does the same.
pub fn is_pm5_model(model: &str) -> bool {
    let upper = model.to_ascii_uppercase();
    upper.contains("PM5") || upper.contains("PROXMARK5")
}

/// Whether a blink applies to this device and link: a PM5 on a USB serial
/// port.
pub fn applies_to(model: &str, port: &str) -> bool {
    is_pm5_model(model) && connection::is_usb_serial_port(port)
}

/// All conditions known before the port is tried. A session whose client has
/// the port open rules the blink out: the GUI would write on its own handle.
pub fn should_blink(model: &str, port: &str, session_active: bool, enabled: bool) -> bool {
    enabled && applies_to(model, port) && !session_active
}

/// Per flash: send green, wait `on`, send the release frame, each with its
/// response; wait `off` between flashes. The release is attempted even when
/// the green exchange failed, so the LED is not left green, and the sequence
/// stops at the first error, which is returned.
fn blink_on<S: Read + Write + ?Sized>(
    stream: &mut S,
    flashes: u32,
    on: Duration,
    off: Duration,
) -> Result<(), AppError> {
    let mut exchange = |rgb: [u8; 3]| -> Result<(), AppError> {
        stream.write_all(&rgb_frame(rgb)).map_err(|e| {
            AppError::CommandFailed(format!("Failed to write CMD_PM5_RGB_SET: {e}"))
        })?;
        let resp = read_ng_response(stream)?;
        if resp.status != 0 {
            return Err(AppError::CommandFailed(format!(
                "CMD_PM5_RGB_SET rejected with status {} reason {}",
                resp.status, resp.reason
            )));
        }
        Ok(())
    };
    let mut failure = None;
    for flash in 0..flashes {
        let shown = exchange(BLINK_RGB);
        let shown_ok = shown.is_ok();
        failure = failure.or(shown.err());
        if shown_ok {
            std::thread::sleep(on);
        }
        failure = failure.or(exchange(RELEASE_RGB).err());
        if failure.is_some() {
            break;
        }
        if flash + 1 < flashes {
            std::thread::sleep(off);
        }
    }
    match failure {
        None => Ok(()),
        Some(error) => Err(error),
    }
}

/// Write a blink failure where a tester can find it: the debug log (shown
/// with `RUST_LOG=debug`) and the session log file.
fn note(text: &str) {
    log::debug!("{text}");
    crate::logging::line(text);
}

/// Blink once on the USB serial `port` if nothing else uses it: the port lock
/// is not waited for, and a failed blink is not repeated.
async fn blink_usb(port: &str) -> Result<(), AppError> {
    let guard = port_serial_lock(port)
        .try_lock_owned()
        .map_err(|_| AppError::CommandFailed("port is busy, no blink".into()))?;
    let port = port.to_string();
    let result = tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        let mut serial = serialport::new(port.as_str(), BAUDRATE)
            .timeout(IO_TIMEOUT)
            .open()
            .map_err(|e| {
                AppError::CommandFailed(format!("Failed to open serial port {port}: {e}"))
            })?;
        blink_on(&mut *serial, FLASHES, FLASH_ON, FLASH_OFF)
    })
    .await
    .map_err(|e| AppError::CommandFailed(format!("blink task failed: {e}")))?;
    sleep(RELEASE_PAUSE).await;
    drop(guard);
    result
}

/// Blink once on `port` if nothing else uses it.
async fn blink(port: &str) -> Result<(), AppError> {
    blink_usb(port).await
}

/// Called when a scan found a card. Returns at once; the blink runs on its
/// own task and cannot change the scan result.
pub fn on_card_found(model: &str, port: &str, session_active: bool) {
    if !should_blink(model, port, session_active, enabled_in_config()) {
        return;
    }
    let port = port.to_string();
    tauri::async_runtime::spawn(async move {
        if let Err(e) = blink(&port).await {
            note(&format!("Card blink on {port} failed or skipped: {e}"));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn green_frame_bytes() {
        assert_eq!(
            rgb_frame([0, 255, 0]),
            [0x50, 0x4d, 0x33, 0x61, 0x03, 0x80, 0x78, 0x01, 0x00, 0xff, 0x00, 0xcd, 0x42]
        );
    }

    #[test]
    fn release_frame_bytes() {
        assert_eq!(
            rgb_frame([0, 0, 0]),
            [0x50, 0x4d, 0x33, 0x61, 0x03, 0x80, 0x78, 0x01, 0x00, 0x00, 0x00, 0x32, 0x82]
        );
    }

    #[test]
    fn setting_defaults_to_off_and_reads_on_words() {
        assert!(!parse_setting(""));
        assert!(!parse_setting("off\n"));
        assert!(!parse_setting("# on\n"));
        assert!(!parse_setting("maybe"));
        assert!(!parse_setting("0"));
        assert!(!parse_setting("false"));
        assert!(parse_setting("on\n"));
        assert!(parse_setting("# blink\n  ON  # please\n"));
        assert!(parse_setting("1"));
        assert!(parse_setting("true"));
        assert!(parse_setting("yes"));
        assert!(parse_setting("enabled"));
    }

    #[test]
    fn a_missing_setting_file_means_off() {
        let dir = std::env::temp_dir().join("phos5gui-card-blink-missing-test");
        let path = setting_file_path(dir.to_str(), Some("/nonexistent-home"));
        let read = path.and_then(|p| std::fs::read_to_string(p).ok());
        assert!(!read.is_some_and(|text| parse_setting(&text)));
    }

    #[test]
    fn setting_file_follows_xdg_then_home() {
        assert_eq!(
            setting_file_path(Some("/x/cfg"), Some("/h")),
            Some(PathBuf::from("/x/cfg/phos5gui/card-blink"))
        );
        assert_eq!(
            setting_file_path(Some("rel"), Some("/h")),
            Some(PathBuf::from("/h/.config/phos5gui/card-blink"))
        );
        assert_eq!(setting_file_path(None, None), None);
    }

    #[test]
    fn applies_to_pm5_on_usb() {
        assert!(applies_to("Proxmark5", "/dev/ttyACM0"));
        assert!(applies_to("PM5 RDV", "COM3"));
        assert!(!applies_to("Proxmark3 RDV4", "/dev/ttyACM0"));
        assert!(!applies_to("Proxmark5", "not a port"));
    }

    #[test]
    fn no_blink_while_a_session_client_has_the_port_open() {
        assert!(should_blink("Proxmark5", "/dev/ttyACM0", false, true));
        assert!(!should_blink("Proxmark5", "/dev/ttyACM0", true, true));
        assert!(!should_blink("Proxmark5", "/dev/ttyACM0", false, false));
        assert!(!should_blink("Proxmark3 RDV4", "/dev/ttyACM0", false, true));
    }

    #[tokio::test]
    async fn blink_leaves_a_busy_port_alone() {
        // No such device: an open attempt would fail with another error, so
        // the message proves the lock was checked first.
        let port = "/dev/ttyACM99";
        let _held = port_serial_lock(port).lock_owned().await;
        let err = blink_usb(port).await.expect_err("busy").to_string();
        assert!(err.contains("busy"), "{err}");
    }

    /// What a complete blink sends: green and release, once per flash.
    fn full_sequence() -> Vec<u8> {
        [rgb_frame([0, 255, 0]), rgb_frame([0, 0, 0])]
            .concat()
            .repeat(FLASHES as usize)
    }

    /// Reader and writer in one, like a link to a device.
    struct Link {
        reply: Cursor<Vec<u8>>,
        sent: Vec<u8>,
    }
    impl Read for Link {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reply.read(buf)
        }
    }
    impl Write for Link {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.sent.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn ok_response() -> Vec<u8> {
        // Header of a status-0 reply to 0x0178 without payload; the firmware
        // answers USB frames with the postamble magic "b3" instead of a CRC.
        let mut frame = Vec::new();
        frame.extend_from_slice(b"PM3b");
        frame.extend_from_slice(&0x8000u16.to_le_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&CMD_PM5_RGB_SET.to_le_bytes());
        frame.extend_from_slice(b"b3");
        frame
    }

    #[test]
    fn blink_flashes_green_three_times_and_ends_with_the_release() {
        let mut link = Link {
            reply: Cursor::new(vec![ok_response(); 2 * FLASHES as usize].concat()),
            sent: Vec::new(),
        };
        blink_on(&mut link, FLASHES, Duration::ZERO, Duration::ZERO).expect("blink");
        assert_eq!(FLASHES, 3);
        assert_eq!(link.sent, full_sequence());
        assert!(link.sent.ends_with(&rgb_frame([0, 0, 0])));
    }

    #[test]
    fn the_flash_timing_is_clearly_visible() {
        assert_eq!(FLASH_ON, Duration::from_millis(200));
        assert_eq!(FLASH_OFF, Duration::from_millis(150));
    }

    #[test]
    fn blink_still_releases_when_the_first_reply_fails() {
        let mut link = Link {
            reply: Cursor::new(Vec::new()),
            sent: Vec::new(),
        };
        blink_on(&mut link, FLASHES, Duration::ZERO, Duration::ZERO).expect_err("no reply");
        assert_eq!(
            link.sent,
            [rgb_frame([0, 255, 0]), rgb_frame([0, 0, 0])].concat()
        );
    }

    #[test]
    fn a_blink_stops_at_the_first_failure() {
        // Green is acknowledged, then the link dies: the release was sent and
        // no further flash follows.
        let mut link = Link {
            reply: Cursor::new(ok_response()),
            sent: Vec::new(),
        };
        blink_on(&mut link, FLASHES, Duration::ZERO, Duration::ZERO).expect_err("link died");
        assert_eq!(
            link.sent,
            [rgb_frame([0, 255, 0]), rgb_frame([0, 0, 0])].concat()
        );
    }
}
