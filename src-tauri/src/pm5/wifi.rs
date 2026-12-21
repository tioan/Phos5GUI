//! Wi-Fi setup of the PM5 BWM: build the `pm5 bwm wifi` commands and read the
//! client's answer.
//!
//! The BWM joins a Wi-Fi network as a station and serves the NG protocol on a
//! TCP port (default 18888). The client already implements all of it
//! (`client/src/cmdbwm.c` of RRG/Iceman proxmark3 master, df01f8a and
//! later), so the GUI only has to send the right command over the active
//! link and read the state and IP from the output. The command tree is
//! `pm5 bwm wifi on|status|off`; clients from before that tree spelled it
//! `hw bwm wifi --ssid/--status/--stop` and are not supported.
//!
//! Everything here is pure (no process, no I/O) except `execute`, so the
//! command building and the output parsing are covered by unit tests.

use std::net::Ipv4Addr;
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use serde::Serialize;
use tauri::AppHandle;

use crate::logging::redact_secrets;
use crate::pm3::connection;
use crate::pm3::output_parser::strip_ansi;
use crate::probe::transport;

/// Default TCP port of the BWM's server (`pm5 bwm wifi on --port`).
pub const DEFAULT_TCP_PORT: u16 = 18888;
/// 802.11 limits an SSID to 32 bytes.
const MAX_SSID_BYTES: usize = 32;
/// WPA2 passphrases have at most 63 characters; the client's buffer holds 64
/// including the terminator.
const MAX_PWD_BYTES: usize = 63;
/// The client joins the network and waits for a DHCP lease for up to 60 s
/// (`WaitForResponseTimeout` in `cmdbwm.c`); leave room on top of that.
const BRING_UP_TIMEOUT: Duration = Duration::from_secs(75);
const QUERY_TIMEOUT: Duration = Duration::from_secs(15);

/// What carries the active link to the PM5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    Usb,
    /// A `ble:<name|UUID>` port, opened by the client itself.
    Ble,
    /// A `tcp:<host>:<port>` port.
    Wifi,
}

/// Tell the links apart by the port string, with the parsers the rest of the
/// GUI uses, so the dialog cannot disagree with the transport about what a
/// port is. Anything that is neither `ble:` nor `tcp:` is a serial port.
pub fn link_kind(port: &str) -> LinkKind {
    if transport::is_ble_port(port) {
        LinkKind::Ble
    } else if transport::parse_tcp_port(port).is_some() {
        LinkKind::Wifi
    } else {
        LinkKind::Usb
    }
}

/// Why an SSID or password cannot be sent. Never carries the value itself:
/// the message ends up in the UI and the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputError {
    EmptySsid,
    TooLong(&'static str, usize),
    ControlCharacter(&'static str),
    CommandSeparator(&'static str),
    MixedQuotes(&'static str),
    TildePath(&'static str),
}

impl std::fmt::Display for InputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InputError::EmptySsid => write!(f, "The SSID is empty."),
            InputError::TooLong(what, max) => write!(f, "The {what} is longer than {max} bytes."),
            InputError::ControlCharacter(what) => {
                write!(f, "The {what} contains a control character or line break.")
            }
            InputError::CommandSeparator(what) => write!(
                f,
                "The {what} contains ';', which the client treats as a command separator."
            ),
            InputError::MixedQuotes(what) => write!(
                f,
                "The {what} contains both ' and \", which the client cannot quote."
            ),
            InputError::TildePath(what) => write!(
                f,
                "The {what} is '~' or starts with '~/' or '~\\', which the client would replace with a home directory path."
            ),
        }
    }
}

/// Quote one value for the client's command line.
///
/// The client splits a command on spaces and knows no escape character: a
/// quote (either kind) starts a quoted run and the next quote of either kind
/// ends it. A value can therefore be sent safely only inside the quote kind it
/// does not contain; one with both kinds cannot be quoted at all. `;` splits
/// commands in `proxmark3 -c`, and the GUI refuses it in every command, so it
/// is rejected here with a clear message instead of a vague one later.
///
/// The client also expands a string argument that is `~` or starts with `~/`
/// or `~\` to the home directory (`expand_tilde_path` in `cliparser.c`, meant
/// for file names). That would silently send a path instead of the SSID or
/// password, so such values are refused too.
fn quote_arg(what: &'static str, value: &str) -> Result<String, InputError> {
    if value.chars().any(|c| c.is_control()) {
        return Err(InputError::ControlCharacter(what));
    }
    if value.contains(';') {
        return Err(InputError::CommandSeparator(what));
    }
    if value == "~" || value.starts_with("~/") || value.starts_with("~\\") {
        return Err(InputError::TildePath(what));
    }
    let quote = match (value.contains('"'), value.contains('\'')) {
        (true, true) => return Err(InputError::MixedQuotes(what)),
        (true, false) => '\'',
        _ => '"',
    };
    Ok(format!("{quote}{value}{quote}"))
}

/// `pm5 bwm wifi on --ssid "<ssid>" [--pwd "<pwd>"]`. An empty password is an
/// open network, so `--pwd` is left out. The port and hostname options keep
/// the client's defaults (18888, `Proxmark5`). `--udp` is not offered: the
/// GUI's transports are serial, `tcp:` and `ble:` only.
pub fn build_up_command(ssid: &str, pwd: &str) -> Result<String, InputError> {
    if ssid.is_empty() {
        return Err(InputError::EmptySsid);
    }
    if ssid.len() > MAX_SSID_BYTES {
        return Err(InputError::TooLong("SSID", MAX_SSID_BYTES));
    }
    if pwd.len() > MAX_PWD_BYTES {
        return Err(InputError::TooLong("password", MAX_PWD_BYTES));
    }
    let mut cmd = format!("pm5 bwm wifi on --ssid {}", quote_arg("SSID", ssid)?);
    if !pwd.is_empty() {
        cmd.push_str(" --pwd ");
        cmd.push_str(&quote_arg("password", pwd)?);
    }
    Ok(cmd)
}

pub fn build_status_command() -> String {
    "pm5 bwm wifi status".to_string()
}

pub fn build_stop_command() -> String {
    "pm5 bwm wifi off".to_string()
}

/// `pm5 bwm ble status`. Its output holds the BLE PIN in clear, so the client
/// runs it with `--incognito` (see `connection::needs_incognito`).
pub const BLE_STATUS_COMMAND: &str = "pm5 bwm ble status";

pub fn build_ble_status_command() -> String {
    BLE_STATUS_COMMAND.to_string()
}

/// Whether the BWM makes a BLE client pair (passkey) before it talks to it.
/// Without pairing the link is unencrypted and anyone in range can connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BlePairing {
    Required,
    NotRequired,
    /// The client printed no pairing line (old BWM firmware, error). Treated
    /// like `NotRequired` wherever it matters: warn.
    Unknown,
}

// The pairing line of `pm5 bwm ble status` (`ble_print_status` in `cmdbwm.c`):
// `[=] Pairing............. required, passkey 123456` or `... not required`.
// Anchored like the Wi-Fi state line, so an SSID or a device name cannot fake it.
static PAIRING_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*\[[^\]]*\]\s*Pairing\.{2,}\s*(not required|required)\b")
        .expect("bad pairing regex")
});

/// Read the pairing state from the output of `pm5 bwm ble status`.
pub fn parse_ble_pairing(output: &str) -> BlePairing {
    let clean = strip_ansi(output);
    let mut found = BlePairing::Unknown;
    for line in clean.lines() {
        if let Some(caps) = PAIRING_LINE_RE.captures(line) {
            found = if &caps[1] == "required" {
                BlePairing::Required
            } else {
                BlePairing::NotRequired
            };
        }
    }
    found
}

/// The BWM's Wi-Fi state as the client prints it (`bwm_print_wifi_state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WifiState {
    Off,
    Connecting,
    /// Joined, but no DHCP lease yet.
    Associated,
    Connected,
    Reconnecting,
    TaskStopped,
    NotConnected,
}

/// What the dialog shows after a command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WifiReport {
    pub state: WifiState,
    pub ip: Option<String>,
    /// `tcp:<ip>:<port>`, only when the BWM is connected, the IP is usable
    /// and the BWM serves TCP (not UDP).
    pub tcp_port: Option<String>,
    /// The link the command ran over.
    pub link: LinkKind,
}

// The state line: `[+] WiFi................ connected, IP 192.168.1.77`.
// Anchored on purpose: the client also echoes the command line and the SSID
// ("Bringing up BWM WiFi (SSID "...")"), and an SSID named "connected" must
// not be mistaken for a state.
static STATE_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*\[[^\]]*\]\s*WiFi\.{2,}\s*(.+?)\s*$").expect("bad state regex")
});
static IP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^connected,\s*IP\s+(\S+)").expect("bad ip regex"));
// The hint line: ``Hint: Use `pm3 -p tcp:192.168.1.77:9000` ``. The bring-up
// prints the port it was given; the status prints the literal `<port>`, so
// the number is optional. `udp:` appears when the BWM serves UDP.
static HINT_PORT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-p (tcp|udp):(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})?").expect("bad hint regex")
});

/// A dotted-quad the BWM could really have: not 0.0.0.0, not a broadcast or
/// multicast address, and every octet in range.
fn parse_usable_ip(text: &str) -> Option<Ipv4Addr> {
    let ip: Ipv4Addr = text.parse().ok()?;
    let usable = !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast();
    usable.then_some(ip)
}

fn classify(text: &str) -> Option<(WifiState, Option<Ipv4Addr>)> {
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("not connected") {
        return Some((WifiState::NotConnected, None));
    }
    if lower.starts_with("connect task stopped") {
        return Some((WifiState::TaskStopped, None));
    }
    if lower.starts_with("associated") {
        return Some((WifiState::Associated, None));
    }
    if lower.starts_with("reconnecting") {
        return Some((WifiState::Reconnecting, None));
    }
    if lower.starts_with("connecting") {
        return Some((WifiState::Connecting, None));
    }
    if lower.starts_with("off") {
        return Some((WifiState::Off, None));
    }
    if lower.starts_with("connected") {
        let ip = IP_RE.captures(text).and_then(|c| parse_usable_ip(&c[1]));
        return Some((WifiState::Connected, ip));
    }
    None
}

/// The server the hint line points at: protocol, IP and (if printed) port.
struct Hint {
    udp: bool,
    ip: Ipv4Addr,
    port: Option<u16>,
}

/// Read the Wi-Fi state, IP and TCP port from the client's output.
/// `None` if the output holds no state line at all.
pub fn parse_wifi_output(output: &str, link: LinkKind) -> Option<WifiReport> {
    let clean = strip_ansi(output);
    let mut found: Option<(WifiState, Option<Ipv4Addr>)> = None;
    let mut hint: Option<Hint> = None;
    for line in clean.lines() {
        if let Some(caps) = STATE_LINE_RE.captures(line) {
            if let Some(parsed) = classify(&caps[1]) {
                found = Some(parsed);
            }
        } else if let Some(caps) = HINT_PORT_RE.captures(line) {
            if let Some(ip) = parse_usable_ip(&caps[2]) {
                hint = Some(Hint {
                    udp: &caps[1] == "udp",
                    ip,
                    port: caps.get(3).and_then(|m| m.as_str().parse::<u16>().ok()),
                });
            }
        }
    }
    let (state, ip) = found?;
    let ip = if state == WifiState::Connected {
        ip
    } else {
        None
    };
    // Only a hint for this very IP counts.
    let hint = hint.filter(|h| Some(h.ip) == ip);
    // A UDP server cannot be reached through a `tcp:` port.
    let serves_udp = hint.as_ref().is_some_and(|h| h.udp);
    // The bring-up prints the port it was given, the status only a
    // placeholder: fall back to the default then. The status therefore cannot
    // tell a server on a non-default port.
    let port = hint
        .and_then(|h| h.port)
        .filter(|p| *p != 0)
        .unwrap_or(DEFAULT_TCP_PORT);
    // Run the result through the same check the port picker uses, so the
    // dialog can never offer a port the GUI would refuse.
    let tcp_port = ip
        .filter(|_| !serves_udp)
        .map(|ip| format!("tcp:{ip}:{port}"))
        .filter(|p| transport::parse_tcp_port(p).is_some());
    Some(WifiReport {
        state,
        ip: ip.map(|ip| ip.to_string()),
        tcp_port,
        link,
    })
}

pub enum Action<'a> {
    Up { ssid: &'a str, pwd: &'a str },
    Status,
    Stop,
}

fn command_for(action: &Action) -> Result<String, InputError> {
    match action {
        Action::Up { ssid, pwd } => build_up_command(ssid, pwd),
        Action::Status => Ok(build_status_command()),
        Action::Stop => Ok(build_stop_command()),
    }
}

/// Run one Wi-Fi action over the link behind `port`.
///
/// The error is passed through `redact_secrets`: the client's friendly error
/// messages quote the command, which carries the password. The output panel
/// and the log redact at their own sinks.
pub async fn execute(
    app: &AppHandle,
    port: &str,
    action: Action<'_>,
) -> Result<WifiReport, String> {
    let wait = match action {
        Action::Up { .. } => BRING_UP_TIMEOUT,
        _ => QUERY_TIMEOUT,
    };
    let link = link_kind(port);
    let cmd = command_for(&action).map_err(|e| e.to_string())?;
    match connection::run_command_with_timeout(app, port, &cmd, wait).await {
        Ok(output) => parse_wifi_output(&output, link).ok_or_else(|| {
            "The client's answer holds no Wi-Fi state. Check the output panel.".to_string()
        }),
        Err(e) => Err(redact_secrets(&e.to_string())),
    }
}

/// Why the Wi-Fi setup is refused over this link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupRefused;

impl std::fmt::Display for SetupRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "The BWM does not require BLE pairing (or its state could not be read), so this Bluetooth LE link is not \
             encrypted and the Wi-Fi password would cross it in clear. Set up Wi-Fi over USB or tcp:, or turn pairing \
             on first (BLE PAIRING, or `pm5 bwm ble pairing --on -k <pin>`) and reconnect."
        )
    }
}

/// Whether `pm5 bwm wifi on` may run over `link` (security
/// policy). Over `ble:` only when the BWM requires pairing, so
/// the link is encrypted; there is no override. USB and `tcp:` always.
/// Reading the status and stopping Wi-Fi carry no secret and are not checked.
pub fn check_setup_allowed(link: LinkKind, pairing: BlePairing) -> Result<(), SetupRefused> {
    if link == LinkKind::Ble && pairing != BlePairing::Required {
        return Err(SetupRefused);
    }
    Ok(())
}

/// Ask the BWM over `port` whether BLE pairing is required.
pub async fn ble_pairing(app: &AppHandle, port: &str) -> Result<BlePairing, String> {
    match connection::run_command_with_timeout(
        app,
        port,
        &build_ble_status_command(),
        QUERY_TIMEOUT,
    )
    .await
    {
        Ok(output) => Ok(parse_ble_pairing(&output)),
        Err(e) => Err(redact_secrets(&e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_over_unpaired_or_unknown_ble_is_refused() {
        for pairing in [BlePairing::NotRequired, BlePairing::Unknown] {
            assert_eq!(
                check_setup_allowed(LinkKind::Ble, pairing),
                Err(SetupRefused)
            );
        }
    }

    #[test]
    fn setup_over_paired_ble_usb_and_tcp_is_allowed() {
        assert_eq!(
            check_setup_allowed(LinkKind::Ble, BlePairing::Required),
            Ok(())
        );
        for link in [LinkKind::Usb, LinkKind::Wifi] {
            for pairing in [
                BlePairing::Required,
                BlePairing::NotRequired,
                BlePairing::Unknown,
            ] {
                assert_eq!(check_setup_allowed(link, pairing), Ok(()));
            }
        }
    }

    #[test]
    fn the_refusal_points_to_usb_tcp_and_pairing() {
        let msg = SetupRefused.to_string();
        assert!(
            msg.contains("USB")
                && msg.contains("tcp:")
                && msg.contains("pm5 bwm ble pairing --on -k <pin>")
        );
    }

    #[test]
    fn reads_the_pairing_state_of_the_ble_status() {
        let required = "[=] Pairing............. required, passkey 482913\n";
        let default_key = "[=] Pairing............. required, passkey 123456 ( default )\n";
        let open = "[=] Pairing............. not required, anyone in range can connect\n";
        let open_but_off = "[=] Pairing............. not required\n";
        assert_eq!(parse_ble_pairing(required), BlePairing::Required);
        assert_eq!(parse_ble_pairing(default_key), BlePairing::Required);
        assert_eq!(parse_ble_pairing(open), BlePairing::NotRequired);
        assert_eq!(parse_ble_pairing(open_but_off), BlePairing::NotRequired);
    }

    #[test]
    fn reads_the_pairing_state_through_colour_codes() {
        let open =
            "[=] Pairing............. \x1b[1;31mnot required\x1b[0m, anyone in range can connect\n";
        let required =
            "[=] Pairing............. \x1b[1;32mrequired\x1b[0m, passkey \x1b[1;33m482913\x1b[0m\n";
        assert_eq!(parse_ble_pairing(open), BlePairing::NotRequired);
        assert_eq!(parse_ble_pairing(required), BlePairing::Required);
    }

    #[test]
    fn no_pairing_line_is_unknown_and_cannot_be_faked() {
        assert_eq!(parse_ble_pairing(""), BlePairing::Unknown);
        assert_eq!(
            parse_ble_pairing("[+] BLE................. on, connected\n"),
            BlePairing::Unknown
        );
        // A device name that looks like a pairing line is not a pairing line.
        assert_eq!(
            parse_ble_pairing("[=] Name................ Pairing............. required\n"),
            BlePairing::Unknown
        );
    }

    #[test]
    fn the_ble_status_command_is_the_plain_subcommand() {
        assert_eq!(build_ble_status_command(), "pm5 bwm ble status");
    }

    #[test]
    fn builds_a_quoted_command_with_ssid_and_password() {
        let cmd = build_up_command("My Home", "secret pass").unwrap();
        assert_eq!(
            cmd,
            r#"pm5 bwm wifi on --ssid "My Home" --pwd "secret pass""#
        );
    }

    #[test]
    fn uses_the_other_quote_kind_when_the_value_holds_one() {
        let cmd = build_up_command("Tom's", "pa\"ss").unwrap();
        assert_eq!(cmd, r#"pm5 bwm wifi on --ssid "Tom's" --pwd 'pa"ss'"#);
    }

    #[test]
    fn open_network_has_no_pwd_option() {
        let cmd = build_up_command("Guest", "").unwrap();
        assert_eq!(cmd, r#"pm5 bwm wifi on --ssid "Guest""#);
    }

    #[test]
    fn status_and_stop_use_the_subcommands() {
        assert_eq!(build_status_command(), "pm5 bwm wifi status");
        assert_eq!(build_stop_command(), "pm5 bwm wifi off");
        // The flat `hw bwm wifi --status` spelling is gone.
        assert!(!build_up_command("Home", "x").unwrap().contains("hw bwm"));
    }

    #[test]
    fn rejects_values_that_cannot_be_sent_safely() {
        let both = "a'b\"c";
        assert_eq!(
            build_up_command(both, "x").unwrap_err(),
            InputError::MixedQuotes("SSID")
        );
        assert_eq!(
            build_up_command("Home", both).unwrap_err(),
            InputError::MixedQuotes("password")
        );
        assert_eq!(
            build_up_command("Home", "a;lf t55xx wipe").unwrap_err(),
            InputError::CommandSeparator("password")
        );
        assert_eq!(
            build_up_command("Ho\nme", "").unwrap_err(),
            InputError::ControlCharacter("SSID")
        );
        assert_eq!(
            build_up_command("Home", "a\rb").unwrap_err(),
            InputError::ControlCharacter("password")
        );
        assert_eq!(
            build_up_command("", "x").unwrap_err(),
            InputError::EmptySsid
        );
    }

    #[test]
    fn refuses_values_the_client_would_expand_to_a_home_path() {
        for bad in ["~", "~/x", "~\\x"] {
            assert_eq!(
                build_up_command(bad, "").unwrap_err(),
                InputError::TildePath("SSID"),
                "{bad}"
            );
            assert_eq!(
                build_up_command("Home", bad).unwrap_err(),
                InputError::TildePath("password"),
                "{bad}"
            );
        }
        // A tilde elsewhere, or followed by a name, is left alone by the client.
        assert!(build_up_command("a~b", "~pass").is_ok());
        assert!(build_up_command("Home", "pass~").is_ok());
    }

    #[test]
    fn enforces_the_length_limits_in_bytes() {
        assert!(build_up_command(&"a".repeat(32), &"b".repeat(63)).is_ok());
        assert_eq!(
            build_up_command(&"a".repeat(33), "").unwrap_err(),
            InputError::TooLong("SSID", 32)
        );
        assert_eq!(
            build_up_command("Home", &"b".repeat(64)).unwrap_err(),
            InputError::TooLong("password", 63)
        );
        // 17 two-byte characters are 34 bytes, over the limit although only 17 chars.
        assert!(build_up_command(&"ä".repeat(17), "").is_err());
    }

    #[test]
    fn input_errors_never_contain_the_value() {
        let secret = "sup3r;secret";
        let err = build_up_command("Home", secret).unwrap_err();
        assert!(!err.to_string().contains("sup3r"));
        let err = build_up_command("Home", "~/sup3r").unwrap_err();
        assert!(!err.to_string().contains("sup3r"));
    }

    #[test]
    fn parses_the_status_of_a_connected_bwm() {
        let out = "[+] execute command from commandline: pm5 bwm wifi status\n\
                   \x1b[32m[+]\x1b[0m WiFi................ \x1b[32mconnected\x1b[0m, IP \x1b[33m192.168.1.77\x1b[0m\n\
                   [+] WiFi sleep.......... min\n\
                   [?] Hint: Use `pm3 -p tcp:192.168.1.77:<port>`\n";
        let r = parse_wifi_output(out, LinkKind::Usb).unwrap();
        assert_eq!(r.state, WifiState::Connected);
        assert_eq!(r.ip.as_deref(), Some("192.168.1.77"));
        assert_eq!(r.tcp_port.as_deref(), Some("tcp:192.168.1.77:18888"));
        assert_eq!(r.link, LinkKind::Usb);
    }

    #[test]
    fn bring_up_takes_the_port_from_the_hint_line() {
        let out = "[=] Bringing up BWM WiFi (SSID \"Home\", TCP port 9000)... this can take ~15s\n\
                   [+] WiFi................ connected, IP 192.168.1.77\n\
                   [?] Hint: Use `pm3 -p tcp:192.168.1.77:9000`\n\
                   [?]       by name: `pm3 -p tcp:Proxmark5:9000`\n";
        let r = parse_wifi_output(out, LinkKind::Ble).unwrap();
        assert_eq!(r.tcp_port.as_deref(), Some("tcp:192.168.1.77:9000"));
        assert_eq!(r.link, LinkKind::Ble);
    }

    #[test]
    fn a_hint_for_another_ip_does_not_set_the_port() {
        let out = "[+] WiFi................ connected, IP 192.168.1.77\n\
                   [?] Hint: Use `pm3 -p tcp:10.9.9.9:9000`\n";
        let r = parse_wifi_output(out, LinkKind::Usb).unwrap();
        assert_eq!(r.tcp_port.as_deref(), Some("tcp:192.168.1.77:18888"));
    }

    #[test]
    fn a_udp_server_is_not_offered_as_a_tcp_port() {
        let out = "[+] WiFi................ connected, IP 192.168.1.77\n\
                   [?] Hint: Use `pm3 -p udp:192.168.1.77:<port>`\n";
        let r = parse_wifi_output(out, LinkKind::Usb).unwrap();
        assert_eq!(r.state, WifiState::Connected);
        assert_eq!(r.ip.as_deref(), Some("192.168.1.77"));
        assert_eq!(r.tcp_port, None);
    }

    #[test]
    fn parses_every_state_without_an_ip() {
        let cases = [
            ("off (BLE only)", WifiState::Off),
            ("connecting", WifiState::Connecting),
            (
                "associated, waiting for a DHCP lease",
                WifiState::Associated,
            ),
            ("reconnecting", WifiState::Reconnecting),
            ("connect task stopped", WifiState::TaskStopped),
            ("not connected (configured)", WifiState::NotConnected),
        ];
        for (text, state) in cases {
            let out = format!("[+] WiFi................ {text}\n");
            let r = parse_wifi_output(&out, LinkKind::Usb).unwrap();
            assert_eq!(r.state, state, "{text}");
            assert_eq!(r.ip, None);
            assert_eq!(r.tcp_port, None);
        }
    }

    #[test]
    fn not_connected_is_not_mistaken_for_connected() {
        let r = parse_wifi_output(
            "[+] WiFi................ not connected (configured)\n",
            LinkKind::Usb,
        )
        .unwrap();
        assert_eq!(r.state, WifiState::NotConnected);
    }

    #[test]
    fn an_ssid_cannot_fake_a_state() {
        let out = "[=] Bringing up BWM WiFi (SSID \"connected, IP 6.6.6.6\", TCP port 18888)... this can take ~15s\n\
                   [+] WiFi................ not connected (configured)\n";
        let r = parse_wifi_output(out, LinkKind::Usb).unwrap();
        assert_eq!(r.state, WifiState::NotConnected);
        assert_eq!(r.ip, None);
        // An SSID alone, without any state line, gives no state.
        let only = "[=] Bringing up BWM WiFi (SSID \"connected, IP 6.6.6.6\", TCP port 18888)\n";
        assert!(parse_wifi_output(only, LinkKind::Usb).is_none());
    }

    #[test]
    fn refuses_unusable_ips() {
        for ip in [
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "999.1.1.1",
            "1.2.3",
        ] {
            let out = format!("[+] WiFi................ connected, IP {ip}\n");
            let r = parse_wifi_output(&out, LinkKind::Usb).unwrap();
            assert_eq!(r.state, WifiState::Connected, "{ip}");
            assert_eq!(r.ip, None, "{ip}");
            assert_eq!(r.tcp_port, None, "{ip}");
        }
    }

    #[test]
    fn output_without_a_state_line_is_not_a_report() {
        assert!(
            parse_wifi_output("[!!] could not query BWM WiFi status\n", LinkKind::Usb).is_none()
        );
        assert!(parse_wifi_output("", LinkKind::Usb).is_none());
    }

    #[test]
    fn tells_the_links_apart() {
        assert_eq!(link_kind("/dev/ttyACM0"), LinkKind::Usb);
        assert_eq!(link_kind("COM7"), LinkKind::Usb);
        assert_eq!(link_kind("ble:Proxmark5"), LinkKind::Ble);
        assert_eq!(
            link_kind("ble:6F1C2B3A-0000-4000-8000-00805F9B34FB"),
            LinkKind::Ble
        );
        assert_eq!(link_kind("tcp:192.168.1.77:18888"), LinkKind::Wifi);
        assert_eq!(link_kind("tcp:pm5.local:18888"), LinkKind::Wifi);
        // A loopback tcp: port is no longer a BLE bridge, it is just tcp.
        assert_eq!(link_kind("tcp:127.0.0.1:41234"), LinkKind::Wifi);
    }
}
