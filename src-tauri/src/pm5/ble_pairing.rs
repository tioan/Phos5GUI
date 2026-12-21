//! BLE pairing of the PM5 BWM: read `pm5 bwm ble status`, turn pairing on or
//! off, set the passkey (PIN) and forget bonded devices.
//!
//! The commands are the client's (`client/src/cmdbwm.c` of proxmark3 df01f8a,
//! and later): `pm5 bwm ble pairing --on|--off|-k <pin>`
//! and `pm5 bwm ble forget --all`. The passkey is exactly six digits; the
//! factory passkey is 123456. A change of on/off restarts the BWM's BLE stack,
//! which drops a connected BLE client.
//!
//! Over which link a change is allowed, with no override on purpose
//! (the BWM decides whether a BLE link is encrypted):
//! - USB and `tcp:`: everything.
//! - `ble:` with pairing required (the link is encrypted): changing the PIN.
//!   Turning pairing off or forgetting bonded devices only after an explicit
//!   confirmation, because the link then is unencrypted or may drop.
//! - `ble:` with pairing not required or unknown: no PIN may cross the link,
//!   so setting a PIN or turning pairing on is refused. Turning it off or
//!   forgetting bonds carries no secret and stays allowed.
//!
//! The PIN is a secret like the Wi-Fi password: the client runs one-shot with
//! `--incognito` (see `connection::one_shot_args`), and the GUI's sinks blank
//! it (see `logging::redact_secrets`). `pm5 bwm ble status` prints the PIN, so
//! it runs incognito as well and the PIN is never passed to the frontend.
//!
//! Everything here is pure except the two async functions at the end.

use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use serde::{Deserialize, Serialize};
use tauri::AppHandle;

use crate::logging::redact_secrets;
use crate::pm3::connection;
use crate::pm3::output_parser::strip_ansi;
use crate::pm5::wifi::{self, BlePairing, LinkKind};

/// The client's passkey: exactly six ASCII digits.
const PIN_LEN: usize = 6;
/// The factory passkey, printed by the client as "( default )".
const FACTORY_PIN: &str = "123456";
/// `ble_action` waits up to 8 s per module round trip; `--on -k` takes two,
/// plus the restart of the BLE stack.
const CHANGE_TIMEOUT: Duration = Duration::from_secs(30);
const STATUS_TIMEOUT: Duration = Duration::from_secs(15);

/// What the user asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingAction {
    /// `pm5 bwm ble pairing --on -k <pin>`: require pairing with this PIN.
    On,
    /// `pm5 bwm ble pairing -k <pin>`: change the PIN only.
    SetPin,
    /// `pm5 bwm ble pairing --off`: open access again.
    Off,
    /// `pm5 bwm ble forget --all`: remove all bonded devices.
    ForgetAll,
}

impl PairingAction {
    fn needs_pin(self) -> bool {
        matches!(self, PairingAction::On | PairingAction::SetPin)
    }
}

/// Why a PIN cannot be sent. Never carries the value: the message ends up in
/// the UI and the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinError {
    Missing,
    NotSixDigits,
    FactoryPin,
}

impl std::fmt::Display for PinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PinError::Missing => write!(f, "Enter a PIN."),
            PinError::NotSixDigits => write!(f, "The PIN must be exactly 6 digits (0-9)."),
            PinError::FactoryPin => write!(
                f,
                "123456 is the factory PIN that everyone knows. Choose another one."
            ),
        }
    }
}

/// Exactly six ASCII digits, as the client checks (`isdigit`, length 6), and
/// not the factory PIN. Digits only also rules out `;`, quotes, spaces and
/// control characters, so the PIN needs no quoting on the command line.
pub fn validate_pin(pin: &str) -> Result<(), PinError> {
    if pin.is_empty() {
        return Err(PinError::Missing);
    }
    if pin.len() != PIN_LEN || !pin.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PinError::NotSixDigits);
    }
    if pin == FACTORY_PIN {
        return Err(PinError::FactoryPin);
    }
    Ok(())
}

/// The client command for `action`. `pin` is only used (and required) for
/// `On` and `SetPin`.
pub fn build_command(action: PairingAction, pin: Option<&str>) -> Result<String, PinError> {
    let pin = if action.needs_pin() {
        let pin = pin.ok_or(PinError::Missing)?;
        validate_pin(pin)?;
        Some(pin)
    } else {
        None
    };
    Ok(match (action, pin) {
        (PairingAction::On, Some(pin)) => format!("pm5 bwm ble pairing --on -k {pin}"),
        (PairingAction::SetPin, Some(pin)) => format!("pm5 bwm ble pairing -k {pin}"),
        (PairingAction::Off, _) => "pm5 bwm ble pairing --off".to_string(),
        (PairingAction::ForgetAll, _) => "pm5 bwm ble forget --all".to_string(),
        (PairingAction::On | PairingAction::SetPin, None) => return Err(PinError::Missing),
    })
}

/// Why a change is refused over this link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// A PIN would cross an unencrypted BLE link.
    PinOverOpenBle,
    /// Off or forget over a paired BLE link without the user's confirmation.
    NeedsConfirmation(PairingAction),
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::PinOverOpenBle => write!(
                f,
                "The BWM does not require pairing (or its state could not be read), so this Bluetooth LE link is not encrypted \
                 and the PIN would cross it in clear. Set the PIN over USB or Wi-Fi (tcp:)."
            ),
            PolicyError::NeedsConfirmation(PairingAction::Off) => write!(
                f,
                "Turning pairing off over Bluetooth LE leaves this link unencrypted and restarts the BWM's BLE stack, \
                 which drops the connection. Confirm it first."
            ),
            PolicyError::NeedsConfirmation(_) => write!(
                f,
                "Forgetting the bonded devices over Bluetooth LE also removes this Mac, so the link may drop and the Mac \
                 has to pair again. Confirm it first."
            ),
        }
    }
}

/// Whether `action` may run over `link`, given the BWM's pairing state. Only a
/// `ble:` link is restricted; see the module doc for the rules.
pub fn check_allowed(
    link: LinkKind,
    pairing: BlePairing,
    action: PairingAction,
    confirmed: bool,
) -> Result<(), PolicyError> {
    if link != LinkKind::Ble {
        return Ok(());
    }
    let encrypted = pairing == BlePairing::Required;
    match action {
        PairingAction::On | PairingAction::SetPin if !encrypted => Err(PolicyError::PinOverOpenBle),
        PairingAction::On | PairingAction::SetPin => Ok(()),
        PairingAction::Off | PairingAction::ForgetAll if encrypted && !confirmed => {
            Err(PolicyError::NeedsConfirmation(action))
        }
        PairingAction::Off | PairingAction::ForgetAll => Ok(()),
    }
}

/// The BWM's BLE settings as the dialog shows them. The PIN itself is never
/// part of it: the client prints it, the GUI only says whether it is the
/// factory one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BleStatus {
    pub pairing: BlePairing,
    /// `Some(true)` when the PIN is the factory 123456.
    pub factory_pin: Option<bool>,
    /// `None` when the firmware does not report bonds.
    pub bonded_count: Option<u32>,
    /// `None` on a BWM firmware without the BLE on/off switch.
    pub enabled: Option<bool>,
    /// The link the status was read over.
    pub link: LinkKind,
}

// Lines of `ble_print_status` in `cmdbwm.c`, anchored on the `[x]` prefix so a
// device name cannot fake them.
static BLE_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*\[[^\]]*\]\s*BLE\.{2,}\s*(\S+)").expect("bad BLE line regex")
});
static PAIRING_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*\[[^\]]*\]\s*Pairing\.{2,}\s*(not required|required)\b(.*)$")
        .expect("bad pairing line regex")
});
static BONDED_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*\[[^\]]*\]\s*Bonded devices\.{2,}\s*(\d+)").expect("bad bonded line regex")
});

/// Read the BLE settings from the output of `pm5 bwm ble status`.
pub fn parse_ble_status(output: &str, link: LinkKind) -> BleStatus {
    let clean = strip_ansi(output);
    let mut status = BleStatus {
        pairing: BlePairing::Unknown,
        factory_pin: None,
        bonded_count: None,
        enabled: None,
        link,
    };
    for line in clean.lines() {
        if let Some(caps) = PAIRING_LINE_RE.captures(line) {
            if &caps[1] == "required" {
                status.pairing = BlePairing::Required;
                status.factory_pin = Some(caps[2].contains("( default )"));
            } else {
                status.pairing = BlePairing::NotRequired;
                status.factory_pin = None;
            }
        } else if let Some(caps) = BONDED_LINE_RE.captures(line) {
            status.bonded_count = caps[1].parse().ok();
        } else if let Some(caps) = BLE_LINE_RE.captures(line) {
            // "off ( USB/WiFi only )", "on, connected", or the bare state on a
            // firmware without the switch (then "( BWM firmware w/o ...").
            let rest = &line[caps.get(1).map_or(0, |m| m.start())..];
            status.enabled = if rest.contains("w/o the on/off switch") {
                None
            } else if caps[1].starts_with("off") {
                Some(false)
            } else if caps[1].starts_with("on") {
                Some(true)
            } else {
                None
            };
        }
    }
    status
}

/// What a change returns to the dialog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangeResult {
    /// The state read back after the change; `None` if it could not be read
    /// (over BLE the link drops when pairing is switched on or off).
    pub status: Option<BleStatus>,
    /// Why `status` is missing, if it is.
    pub reread_error: Option<String>,
}

/// Read `pm5 bwm ble status` over `port`. Runs incognito, because the client
/// prints the PIN in it.
pub async fn read_status(app: &AppHandle, port: &str) -> Result<BleStatus, String> {
    let link = wifi::link_kind(port);
    match connection::run_command_with_timeout(app, port, wifi::BLE_STATUS_COMMAND, STATUS_TIMEOUT)
        .await
    {
        Ok(output) => Ok(parse_ble_status(&output, link)),
        Err(e) => Err(redact_secrets(&e.to_string())),
    }
}

/// Run `action` over `port` after checking the link rules against the BWM's
/// own answer (never against what the frontend believes), then read the
/// state back.
pub async fn change(
    app: &AppHandle,
    port: &str,
    action: PairingAction,
    pin: Option<&str>,
    confirmed: bool,
) -> Result<ChangeResult, String> {
    let cmd = build_command(action, pin).map_err(|e| e.to_string())?;
    let link = wifi::link_kind(port);
    if link == LinkKind::Ble {
        let pairing = read_status(app, port).await?.pairing;
        check_allowed(link, pairing, action, confirmed).map_err(|e| e.to_string())?;
    }
    connection::run_command_with_timeout(app, port, &cmd, CHANGE_TIMEOUT)
        .await
        .map_err(|e| redact_secrets(&e.to_string()))?;
    Ok(match read_status(app, port).await {
        Ok(status) => ChangeResult {
            status: Some(status),
            reread_error: None,
        },
        Err(e) => ChangeResult {
            status: None,
            reread_error: Some(e),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [PairingAction; 4] = [
        PairingAction::On,
        PairingAction::SetPin,
        PairingAction::Off,
        PairingAction::ForgetAll,
    ];

    #[test]
    fn pin_must_be_six_digits_and_not_the_factory_one() {
        assert_eq!(validate_pin("482913"), Ok(()));
        assert_eq!(validate_pin("000000"), Ok(()));
        assert_eq!(validate_pin(""), Err(PinError::Missing));
        for bad in [
            "12345",
            "1234567",
            "12a456",
            "12 456",
            "12;456",
            "١٢٣٤٥٦",
            "12345\n",
            "-12345",
            "12'456",
        ] {
            assert_eq!(validate_pin(bad), Err(PinError::NotSixDigits), "{bad:?}");
        }
        assert_eq!(validate_pin("123456"), Err(PinError::FactoryPin));
    }

    #[test]
    fn pin_errors_never_contain_the_value() {
        for pin in ["98765", "987654321", "123456"] {
            let msg = validate_pin(pin).unwrap_err().to_string();
            assert!(!msg.contains(pin) || pin == FACTORY_PIN, "{msg}");
        }
    }

    #[test]
    fn builds_the_client_commands() {
        assert_eq!(
            build_command(PairingAction::On, Some("482913")).unwrap(),
            "pm5 bwm ble pairing --on -k 482913"
        );
        assert_eq!(
            build_command(PairingAction::SetPin, Some("482913")).unwrap(),
            "pm5 bwm ble pairing -k 482913"
        );
        assert_eq!(
            build_command(PairingAction::Off, None).unwrap(),
            "pm5 bwm ble pairing --off"
        );
        assert_eq!(
            build_command(PairingAction::ForgetAll, None).unwrap(),
            "pm5 bwm ble forget --all"
        );
        // A PIN given with off/forget is not sent anywhere.
        assert_eq!(
            build_command(PairingAction::Off, Some("482913")).unwrap(),
            "pm5 bwm ble pairing --off"
        );
    }

    #[test]
    fn on_and_set_pin_need_a_valid_pin() {
        for action in [PairingAction::On, PairingAction::SetPin] {
            assert_eq!(build_command(action, None), Err(PinError::Missing));
            assert_eq!(
                build_command(action, Some("12;lf")),
                Err(PinError::NotSixDigits)
            );
            assert_eq!(
                build_command(action, Some("123456")),
                Err(PinError::FactoryPin)
            );
        }
    }

    #[test]
    fn pairing_commands_run_incognito_before_the_f_flag() {
        for cmd in [
            build_command(PairingAction::On, Some("482913")).unwrap(),
            build_command(PairingAction::SetPin, Some("482913")).unwrap(),
            wifi::BLE_STATUS_COMMAND.to_string(),
        ] {
            let args = connection::one_shot_args("/dev/cu.usbmodem1", &cmd);
            assert_eq!(args[0], "--incognito", "{cmd}");
            let f = args.iter().position(|a| *a == "-f").unwrap();
            assert!(f > 0, "{cmd}");
        }
    }

    #[test]
    fn usb_and_tcp_allow_everything() {
        for link in [LinkKind::Usb, LinkKind::Wifi] {
            for pairing in [
                BlePairing::Required,
                BlePairing::NotRequired,
                BlePairing::Unknown,
            ] {
                for action in ALL {
                    assert_eq!(
                        check_allowed(link, pairing, action, false),
                        Ok(()),
                        "{link:?} {pairing:?} {action:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn paired_ble_allows_changing_the_pin() {
        for action in [PairingAction::SetPin, PairingAction::On] {
            assert_eq!(
                check_allowed(LinkKind::Ble, BlePairing::Required, action, false),
                Ok(())
            );
        }
    }

    #[test]
    fn paired_ble_needs_confirmation_to_turn_off_or_forget() {
        for action in [PairingAction::Off, PairingAction::ForgetAll] {
            assert_eq!(
                check_allowed(LinkKind::Ble, BlePairing::Required, action, false),
                Err(PolicyError::NeedsConfirmation(action))
            );
            assert_eq!(
                check_allowed(LinkKind::Ble, BlePairing::Required, action, true),
                Ok(())
            );
        }
    }

    #[test]
    fn unpaired_or_unknown_ble_refuses_any_pin_even_when_confirmed() {
        for pairing in [BlePairing::NotRequired, BlePairing::Unknown] {
            for action in [PairingAction::On, PairingAction::SetPin] {
                for confirmed in [false, true] {
                    assert_eq!(
                        check_allowed(LinkKind::Ble, pairing, action, confirmed),
                        Err(PolicyError::PinOverOpenBle),
                        "{pairing:?} {action:?}"
                    );
                }
            }
            // Nothing secret crosses the link for these.
            assert_eq!(
                check_allowed(LinkKind::Ble, pairing, PairingAction::Off, false),
                Ok(())
            );
            assert_eq!(
                check_allowed(LinkKind::Ble, pairing, PairingAction::ForgetAll, false),
                Ok(())
            );
        }
    }

    #[test]
    fn parses_a_paired_status_without_exposing_the_pin() {
        let out = "\x1b[36m[=]\x1b[0m --- \x1b[36mBWM BLE\x1b[0m ---------------------------\n\
                   [=] BLE................. \x1b[32mon\x1b[0m, \x1b[32mconnected\x1b[0m\n\
                   [=] Name................ \x1b[33mProxmark5\x1b[0m\n\
                   [=] Pairing............. \x1b[32mrequired\x1b[0m, passkey \x1b[33m482913\x1b[0m\n\
                   [=] Bonded devices...... \x1b[33m2\x1b[0m\n";
        let st = parse_ble_status(out, LinkKind::Usb);
        assert_eq!(
            st,
            BleStatus {
                pairing: BlePairing::Required,
                factory_pin: Some(false),
                bonded_count: Some(2),
                enabled: Some(true),
                link: LinkKind::Usb,
            }
        );
        assert!(!serde_json::to_string(&st).unwrap().contains("482913"));
    }

    #[test]
    fn parses_the_factory_pin_open_and_off_states() {
        let factory = "[=] Pairing............. required, passkey 123456 ( default )\n";
        assert_eq!(
            parse_ble_status(factory, LinkKind::Usb).factory_pin,
            Some(true)
        );
        let open = "[=] BLE................. on, advertising\n\
                    [=] Pairing............. not required, anyone in range can connect\n";
        let st = parse_ble_status(open, LinkKind::Ble);
        assert_eq!(
            (st.pairing, st.enabled, st.factory_pin),
            (BlePairing::NotRequired, Some(true), None)
        );
        let off = "[=] BLE................. off ( USB/WiFi only )\n[=] Pairing............. not required\n";
        assert_eq!(parse_ble_status(off, LinkKind::Usb).enabled, Some(false));
        let old = "[=] BLE................. connected ( BWM firmware w/o the on/off switch )\n";
        let st = parse_ble_status(old, LinkKind::Usb);
        assert_eq!((st.enabled, st.pairing), (None, BlePairing::Unknown));
    }

    #[test]
    fn a_device_name_cannot_fake_the_pairing_line() {
        let out = "[=] Name................ Pairing............. required\n";
        assert_eq!(
            parse_ble_status(out, LinkKind::Ble).pairing,
            BlePairing::Unknown
        );
    }
}
