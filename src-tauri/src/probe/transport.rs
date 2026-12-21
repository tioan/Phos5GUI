//! Transport selection for direct NG access: USB serial, `tcp:<host>:<port>`
//! or `ble:<name|UUID>`.
//!
//! The PM5 BWM serves the same NG protocol over Wi-Fi (TCP, default port 18888)
//! that it speaks over USB-CDC, and the `proxmark3` client takes
//! `-p tcp:<host>:<port>` for it. This module is the single place that decides
//! what a port string means, so the client spawns in `pm3::connection` and the
//! direct NG queries in `probe::ng_protocol` cannot disagree about it.
//!
//! `ble:` ports are opened by the `proxmark3` client only (CoreBluetooth on
//! macOS, BlueZ on Linux). The GUI has no BLE stack of its own, so a direct NG
//! query on such a port is relayed through a client process, see `client_ng`.
//!
//! macOS and Linux only (`#[cfg(unix)]` in `probe/mod.rs`): the Windows build
//! has no wireless ports and keeps the USB-only code paths unchanged.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use regex::Regex;

use crate::error::AppError;
use crate::probe::client_ng;

/// USB serial port names the GUI accepts: COM1-COM256+ (Windows),
/// /dev/ttyACM0-99 and /dev/ttyUSB0-99 (Linux), /dev/tty.usbmodem* and
/// /dev/cu.usbmodem* (macOS; port enumeration returns both).
///
/// The allow-list doubles as argument validation: the port ends up in the
/// argv of a spawned `proxmark3`, so nothing outside it may pass.
static SERIAL_PORT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(COM[1-9]\d*|/dev/tty(ACM|USB)\d{1,2}|/dev/(tty|cu)\.usbmodem\w+)$")
        .expect("bad port regex")
});

/// Prefix of a network port, the same spelling the `proxmark3` client uses.
const TCP_PREFIX: &str = "tcp:";

/// Prefix of a BLE port, the same spelling the `proxmark3` client uses
/// (`-p ble:Proxmark5`, or the peripheral UUID on macOS).
const BLE_PREFIX: &str = "ble:";

/// Longest BLE name or UUID accepted. A UUID is 36 characters; BLE names
/// (advertising data) are at most 29 bytes.
const BLE_TARGET_MAX_LEN: usize = 64;

/// Lock key shared by every `ble:` port. The BWM takes one BLE client at a
/// time, and a name and a UUID can refer to the same device, so the GUI treats
/// the whole BLE side as a single link instead of trying to tell them apart.
const BLE_LOCK_KEY: &str = "ble:";

/// Network links (Wi-Fi, a BLE bridge) are slower and jittery compared to USB,
/// and a BWM that wakes from sleep needs a moment to answer. Every timeout
/// that was tuned for USB is multiplied by this on a `tcp:` port.
const NETWORK_TIMEOUT_FACTOR: u32 = 3;

/// Environment variable listing `tcp:` and `ble:` ports to try during device
/// detection, separated by commas or whitespace. Network and BLE devices
/// cannot be enumerated like serial ports, and scanning for BLE on every
/// detection would trigger the system's Bluetooth prompt and slow the scan
/// down, so detection needs to be told where to look.
pub const TCP_PORTS_ENV: &str = "PHOSPHOR_TCP_PORTS";

/// Config file with the same list, relative to the config directory. An app
/// started from Finder, Spotlight or a desktop launcher has no wrapper script
/// and no environment, so the variable alone would be unusable there.
const TCP_PORTS_FILE: &str = "phos5gui/tcp-ports";

/// How long the reachability check waits before a `tcp:` candidate is skipped.
/// A powered-off BWM drops the SYN instead of refusing it, so without this the
/// full (tripled) detect timeout would be spent on every scan.
pub const REACHABILITY_TIMEOUT: Duration = Duration::from_millis(1500);

/// Extra time the reachability check allows for resolving a host name. On
/// macOS `getaddrinfo` for an mDNS name such as `Proxmark5.local` took 4-5 s
/// on a reachable BWM, so a bound of only twice `REACHABILITY_TIMEOUT` made
/// every `.local` candidate look unreachable. IPv4 literals do not get it.
pub const RESOLVE_TIMEOUT: Duration = Duration::from_secs(6);

/// What a port string refers to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortKind {
    /// A USB serial port (any name `SERIAL_PORT_RE` accepts).
    Serial,
    /// A network endpoint reached through `tcp:<host>:<port>`.
    Tcp { host: String, port: u16 },
    /// A BLE device reached through `ble:<name|UUID>`, by the client only.
    Ble { target: String },
}

/// Parse `tcp:<host>:<port>` into host and port.
///
/// Only DNS names and IPv4 addresses are accepted: the client's own `tcp:`
/// parser splits at the colons and cannot take an IPv6 literal, and the
/// strict character set keeps the string safe to hand to a subprocess.
pub fn parse_tcp_port(port: &str) -> Option<(String, u16)> {
    let rest = port.strip_prefix(TCP_PREFIX)?;
    let (host, num) = rest.rsplit_once(':')?;
    if !is_valid_host(host) {
        return None;
    }
    // `u16::from_str` would also take a leading '+'; require plain digits.
    if num.is_empty() || num.len() > 5 || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let number: u16 = num.parse().ok()?;
    if number == 0 {
        return None;
    }
    Some((host.to_string(), number))
}

/// Parse `ble:<name|UUID>` into the device name or UUID.
///
/// The target ends up in the argv of a spawned `proxmark3` and in the `-p`
/// option, so it is limited to letters, digits, `.`, `_` and `-` (this covers
/// the default name `Proxmark5` and UUIDs). A leading `-` would be read as an
/// option by the client and is refused, like a leading `.` or `_`.
pub fn parse_ble_port(port: &str) -> Option<String> {
    let target = port.strip_prefix(BLE_PREFIX)?;
    if target.is_empty() || target.len() > BLE_TARGET_MAX_LEN {
        return None;
    }
    let first_ok = target
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric());
    let all_ok = target
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    (first_ok && all_ok).then(|| target.to_string())
}

fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let edge_ok = |c: char| c.is_ascii_alphanumeric();
    let first = host.chars().next().map(edge_ok).unwrap_or(false);
    let last = host.chars().last().map(edge_ok).unwrap_or(false);
    first
        && last
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && !host.contains("..")
}

/// Classify a port string; `None` if it is neither a USB serial port nor a
/// valid `tcp:` endpoint.
pub fn classify_port(port: &str) -> Option<PortKind> {
    if SERIAL_PORT_RE.is_match(port) {
        return Some(PortKind::Serial);
    }
    if let Some((host, port)) = parse_tcp_port(port) {
        return Some(PortKind::Tcp { host, port });
    }
    parse_ble_port(port).map(|target| PortKind::Ble { target })
}

/// The port check of `pm3::connection` (`PORT_RE.is_match`) on macOS and
/// Linux: the USB serial names plus the wireless ports, see `is_valid_port`.
pub struct PortPattern;

impl PortPattern {
    pub fn is_match(&self, port: &str) -> bool {
        is_valid_port(port)
    }
}

/// Whether `port` may be passed to the client and to direct NG queries.
pub fn is_valid_port(port: &str) -> bool {
    classify_port(port).is_some()
}

/// Whether `port` is a network endpoint.
pub fn is_network_port(port: &str) -> bool {
    matches!(classify_port(port), Some(PortKind::Tcp { .. }))
}

/// Whether reaching a `tcp:` port needs a name lookup first (its host is not
/// an IPv4 literal). False for USB ports.
pub fn needs_name_resolution(port: &str) -> bool {
    match parse_tcp_port(port) {
        Some((host, _)) => host.parse::<std::net::Ipv4Addr>().is_err(),
        None => false,
    }
}

/// Whether `port` is a BLE device.
pub fn is_ble_port(port: &str) -> bool {
    matches!(classify_port(port), Some(PortKind::Ble { .. }))
}

/// Whether `port` is any wireless link (Wi-Fi or BLE), as opposed to USB.
pub fn is_wireless_port(port: &str) -> bool {
    is_network_port(port) || is_ble_port(port)
}

/// Refuse operations that must only run over USB.
///
/// A flash that loses its link halfway leaves the device without a working
/// bootloader path, and a wireless link can drop at any time. Bootrom,
/// fullimage and FPGA writes therefore stay on USB.
pub fn require_usb_for_flashing(port: &str, what: &str) -> Result<(), AppError> {
    if is_wireless_port(port) {
        return Err(AppError::CommandFailed(format!(
            "{what} is only allowed over USB, not over {port}. Connect the Proxmark5 with a USB cable."
        )));
    }
    Ok(())
}

/// Key of the per-port lock. Host names are case-insensitive, so `tcp:PM5.local:18888`
/// and `tcp:pm5.local:18888` must share one lock: the BWM serves one client at a time.
/// Every `ble:` port maps to the same key, see `BLE_LOCK_KEY`.
pub fn lock_key(port: &str) -> String {
    if is_ble_port(port) {
        return BLE_LOCK_KEY.to_string();
    }
    match parse_tcp_port(port) {
        Some((host, number)) => format!("{TCP_PREFIX}{}:{number}", host.to_ascii_lowercase()),
        None => port.to_string(),
    }
}

/// Scale a USB-tuned timeout for the link behind `port`.
pub fn scale_timeout(port: &str, base: Duration) -> Duration {
    if is_wireless_port(port) {
        base * NETWORK_TIMEOUT_FACTOR
    } else {
        base
    }
}

/// Extract the valid `tcp:` and `ble:` ports from a separator-delimited list.
/// Invalid entries are dropped, and duplicates kept once. `ble:` entries are
/// compared as written (a name and a UUID cannot be told apart here), `tcp:`
/// entries by lock key.
pub fn parse_wireless_port_list(list: &str) -> Vec<String> {
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for entry in list.split(|c: char| c == ',' || c.is_whitespace()) {
        if entry.is_empty() || !(parse_tcp_port(entry).is_some() || is_ble_port(entry)) {
            continue;
        }
        let key = if is_ble_port(entry) {
            entry.to_ascii_lowercase()
        } else {
            lock_key(entry)
        };
        if !seen.contains(&key) {
            seen.push(key);
            out.push(entry.to_string());
        }
    }
    out
}

/// Path of the `tcp-ports` file: `$XDG_CONFIG_HOME/phos5gui/tcp-ports`, else
/// `$HOME/.config/phos5gui/tcp-ports`. macOS uses the same `~/.config` layout
/// (not `~/Library/Application Support`), so one documented path works on
/// every Unix and no extra crate is needed to look up platform directories.
/// The XDG spec treats an unset, empty or relative `XDG_CONFIG_HOME` as unset,
/// so all three fall back to `$HOME/.config`. A relative `HOME` is refused too:
/// the file would otherwise resolve against whatever the working directory
/// happens to be, and Finder or Spotlight starts have an arbitrary one.
pub fn tcp_ports_file_path(xdg_config_home: Option<&str>, home: Option<&str>) -> Option<PathBuf> {
    let absolute = |v: &&str| PathBuf::from(*v).is_absolute();
    let base = match xdg_config_home.filter(absolute) {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(home.filter(absolute)?).join(".config"),
    };
    Some(base.join(TCP_PORTS_FILE))
}

/// Drop `#` comments (to the end of the line) so the file can explain itself.
fn strip_comments(text: &str) -> String {
    text.lines()
        .map(|line| line.split('#').next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Combine the environment value and the file content into one list.
/// The environment comes first, so it wins the order when both name a port.
pub fn merge_tcp_port_sources(env: Option<&str>, file: Option<&str>) -> Vec<String> {
    let mut all = String::new();
    if let Some(env) = env {
        all.push_str(env);
    }
    all.push('\n');
    if let Some(file) = file {
        all.push_str(&strip_comments(file));
    }
    parse_wireless_port_list(&all)
}

/// `tcp:` and `ble:` ports configured through `PHOSPHOR_TCP_PORTS` and the
/// `tcp-ports` file, for the port picker. A missing or unreadable file is not an error.
pub fn configured_tcp_ports() -> Vec<String> {
    let env = std::env::var(TCP_PORTS_ENV).ok();
    let file = tcp_ports_file_path(
        std::env::var("XDG_CONFIG_HOME").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
    )
    .and_then(|path| std::fs::read_to_string(path).ok());
    let mut ports = merge_tcp_port_sources(env.as_deref(), file.as_deref());
    // Ports adopted in this run (Wi-Fi setup dialog) come last in the list,
    // after the ones the user wrote down, but still ahead of every USB port.
    for port in session_tcp_ports() {
        if !ports.iter().any(|p| lock_key(p) == lock_key(&port)) {
            ports.push(port);
        }
    }
    ports
}

/// `tcp:` ports added while the GUI runs. Memory only: a config file is the
/// user's to edit, and the BWM's IP can change with the next DHCP lease.
static SESSION_TCP_PORTS: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn session_tcp_ports() -> Vec<String> {
    SESSION_TCP_PORTS
        .lock()
        .map(|ports| ports.clone())
        .unwrap_or_default()
}

/// Remember `port` for device detection until the GUI exits. Returns false
/// (and remembers nothing) if it is not a valid `tcp:` port.
pub fn add_session_tcp_port(port: &str) -> bool {
    if parse_tcp_port(port).is_none() {
        return false;
    }
    if let Ok(mut ports) = SESSION_TCP_PORTS.lock() {
        if !ports.iter().any(|p| lock_key(p) == lock_key(port)) {
            ports.push(port.to_string());
        }
    }
    true
}

/// Quick check whether a `tcp:` endpoint accepts connections at all. Other
/// ports (USB) are reported reachable: they have no network to wait for.
///
/// Blocking: resolving a name can take longer than `timeout`, so async callers
/// run it through `spawn_blocking` and bound it themselves.
pub fn is_reachable(port: &str, timeout: Duration) -> bool {
    let Some((host, number)) = parse_tcp_port(port) else {
        return true;
    };
    let Ok(addrs) = resolve(&host, number) else {
        return false;
    };
    let ok = addrs
        .iter()
        .any(|addr| TcpStream::connect_timeout(addr, timeout).is_ok());
    if !ok {
        forget_resolution(&host, number);
    }
    ok
}

/// How long a resolved address is reused. The panels poll every few seconds
/// and each poll opens a new connection; on macOS a lookup of an mDNS name
/// took 4-5 s, longer than the poll interval, so without the cache the BWM
/// panel discarded every answer as stale and never showed one.
const RESOLVE_CACHE_TTL: Duration = Duration::from_secs(60);

/// Resolved addresses and when they were looked up, per (host, port).
type ResolveEntries = HashMap<(String, u16), (Vec<SocketAddr>, Instant)>;

static RESOLVE_CACHE: LazyLock<Mutex<ResolveEntries>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn cache_key(host: &str, port: u16) -> (String, u16) {
    (host.to_ascii_lowercase(), port)
}

/// Resolve `host:port`, reusing a recent answer. IPv4 literals skip the cache.
fn resolve(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return Ok(vec![SocketAddr::from((ip, port))]);
    }
    let key = cache_key(host, port);
    if let Ok(cache) = RESOLVE_CACHE.lock() {
        if let Some((addrs, at)) = cache.get(&key) {
            if at.elapsed() < RESOLVE_CACHE_TTL {
                return Ok(addrs.clone());
            }
        }
    }
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no address found",
        ));
    }
    if let Ok(mut cache) = RESOLVE_CACHE.lock() {
        cache.insert(key, (addrs.clone(), Instant::now()));
    }
    Ok(addrs)
}

/// Drop a cached answer after a failed connection: the device may have a new
/// address (DHCP), so the next attempt looks the name up again.
fn forget_resolution(host: &str, port: u16) {
    if let Ok(mut cache) = RESOLVE_CACHE.lock() {
        cache.remove(&cache_key(host, port));
    }
}

/// Whether a persistent client session currently holds the BLE link.
///
/// The BWM takes one BLE client at a time. While the interactive session is
/// connected, a second client (a one-shot spawn or a one-shot relay) could
/// only fail or steal the link, so it is refused instead. NG queries do not
/// need a second client then: they go through the session.
static BLE_SESSION_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Record that a persistent client session holds (or released) the BLE link.
pub fn set_ble_session_active(active: bool) {
    BLE_SESSION_ACTIVE.store(active, Ordering::SeqCst);
}

/// Refuse a second client process while the persistent session holds the link.
/// Other ports are never affected.
pub fn require_ble_link_free(port: &str) -> Result<(), AppError> {
    if is_ble_port(port) && BLE_SESSION_ACTIVE.load(Ordering::SeqCst) {
        return Err(AppError::CommandFailed(
            "The PM5 session is using the BLE link, and the BWM takes one BLE client at a time. Stop the session first.".into(),
        ));
    }
    Ok(())
}

/// Serializes tests that read or set `BLE_SESSION_ACTIVE`.
#[cfg(test)]
pub(crate) static BLE_STATE_TEST_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A byte stream carrying NG frames, independent of what is behind it.
pub trait NgStream: Read + Write + Send {}

impl<T: Read + Write + Send + ?Sized> NgStream for T {}

/// Open the link behind `port`. `timeout` is the USB timeout; it is scaled for
/// network links. `baudrate` only applies to serial ports. A `ble:` port gets a
/// stream that relays each frame through a `proxmark3` client process.
///
/// The caller holds the per-port lock (`ng_protocol::port_serial_lock`), as
/// before: this function only opens the link.
pub fn open_stream(
    port: &str,
    baudrate: u32,
    timeout: Duration,
) -> Result<Box<dyn NgStream>, AppError> {
    match classify_port(port) {
        Some(PortKind::Tcp { host, port: number }) => {
            let timeout = timeout * NETWORK_TIMEOUT_FACTOR;
            let fail = |e: &dyn std::fmt::Display| {
                AppError::CommandFailed(format!("Failed to connect to {host}:{number}: {e}"))
            };
            let addr = *resolve(&host, number)
                .map_err(|e| fail(&e))?
                .first()
                .ok_or_else(|| fail(&"no address found"))?;
            let stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| {
                forget_resolution(&host, number);
                fail(&e)
            })?;
            stream
                .set_read_timeout(Some(timeout))
                .map_err(|e| fail(&e))?;
            stream
                .set_write_timeout(Some(timeout))
                .map_err(|e| fail(&e))?;
            // NG frames are small request/response pairs; Nagle would delay them.
            stream.set_nodelay(true).map_err(|e| fail(&e))?;
            Ok(Box::new(stream))
        }
        Some(PortKind::Ble { .. }) => {
            // No session check here: with a session running, the relay goes
            // through it, see `client_ng`.
            Ok(Box::new(client_ng::ClientNgStream::open(
                port,
                timeout * NETWORK_TIMEOUT_FACTOR,
            )?))
        }
        _ => {
            let serial = serialport::new(port, baudrate)
                .timeout(timeout)
                .open()
                .map_err(|e| {
                    AppError::CommandFailed(format!("Failed to open serial port {port}: {e}"))
                })?;
            Ok(Box::new(serial))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn session_ports_join_detection_once_and_only_when_valid() {
        let port = "tcp:10.250.250.7:18888";
        assert!(!add_session_tcp_port("tcp:not a host:1"));
        assert!(!add_session_tcp_port("/dev/ttyACM0"));
        assert!(!add_session_tcp_port("ble:Proxmark5"));
        assert!(add_session_tcp_port(port));
        // Adding the same endpoint again (any case) must not duplicate it.
        assert!(add_session_tcp_port("tcp:10.250.250.7:18888"));
        let listed = configured_tcp_ports();
        assert_eq!(
            listed
                .iter()
                .filter(|p| lock_key(p) == lock_key(port))
                .count(),
            1
        );
        assert!(!listed.iter().any(|p| p.contains("not a host")));
    }

    #[test]
    fn serial_ports_keep_working() {
        for p in [
            "COM3",
            "COM256",
            "/dev/ttyACM0",
            "/dev/ttyUSB12",
            "/dev/tty.usbmodemiceman1",
            "/dev/cu.usbmodem1101",
        ] {
            assert_eq!(classify_port(p), Some(PortKind::Serial), "{p}");
        }
    }

    #[test]
    fn rejects_what_was_rejected_before() {
        for p in [
            "",
            "COM0",
            "/dev/ttyACM123",
            "/dev/pts/3",
            "/dev/ttyACM0;ls",
            "COM3 -f",
        ] {
            assert!(!is_valid_port(p), "{p}");
        }
    }

    #[test]
    fn accepts_tcp_host_and_port() {
        assert_eq!(
            classify_port("tcp:192.168.4.1:18888"),
            Some(PortKind::Tcp {
                host: "192.168.4.1".into(),
                port: 18888
            })
        );
        assert_eq!(
            parse_tcp_port("tcp:pm5.local:1"),
            Some(("pm5.local".into(), 1))
        );
        assert_eq!(
            parse_tcp_port("tcp:my-pm5:65535"),
            Some(("my-pm5".into(), 65535))
        );
    }

    #[test]
    fn rejects_malformed_tcp_ports() {
        for p in [
            "tcp:",
            "tcp::18888",
            "tcp:host",
            "tcp:host:",
            "tcp:host:0",
            "tcp:host:65536",
            "tcp:host:+80",
            "tcp:host:8o",
            "tcp:host:123456",
            "TCP:host:18888",
            "tcp:[::1]:18888",
            "tcp:-host:18888",
            "tcp:host.:18888",
            "tcp:a..b:18888",
            "tcp:host:18888;ls",
            "tcp:ho st:18888",
            "tcp:host:18888 -f",
            "tcp:host:18888\n",
            "tcp:ho$st:18888",
        ] {
            assert!(!is_valid_port(p), "{p:?} must be rejected");
        }
    }

    #[test]
    fn accepts_ble_names_and_uuids() {
        assert_eq!(
            classify_port("ble:Proxmark5"),
            Some(PortKind::Ble {
                target: "Proxmark5".into()
            })
        );
        assert_eq!(
            parse_ble_port("ble:6B1E7C2A-9D3F-4A7B-8C21-5E0F4D7A1B33"),
            Some("6B1E7C2A-9D3F-4A7B-8C21-5E0F4D7A1B33".into())
        );
        assert!(is_ble_port("ble:pm5_bwm.1"));
        assert!(!is_ble_port("tcp:pm5.local:18888"));
        assert!(!is_ble_port("COM3"));
    }

    #[test]
    fn rejects_malformed_ble_ports() {
        let too_long = format!("ble:{}", "a".repeat(BLE_TARGET_MAX_LEN + 1));
        for p in [
            "ble:",
            "BLE:Proxmark5",
            "ble:-Proxmark5",
            ".ble:Proxmark5",
            "ble:.hidden",
            "ble:_x",
            "ble:Prox mark5",
            "ble:Proxmark5;ls",
            "ble:Proxmark5 -f",
            "ble:Proxmark5\n",
            "ble:Prox$mark",
            "ble:Prox/mark",
            "ble:Proxmärk",
            too_long.as_str(),
        ] {
            assert!(!is_valid_port(p), "{p:?} must be rejected");
        }
        let longest = format!("ble:{}", "a".repeat(BLE_TARGET_MAX_LEN));
        assert!(is_valid_port(&longest));
    }

    #[test]
    fn flashing_is_refused_over_ble() {
        for port in ["ble:Proxmark5", "ble:6B1E7C2A-9D3F-4A7B-8C21-5E0F4D7A1B33"] {
            let err = require_usb_for_flashing(port, "Firmware flashing")
                .expect_err("ble must be refused");
            assert!(err.to_string().contains("only allowed over USB"), "{port}");
        }
    }

    #[test]
    fn ble_links_get_longer_timeouts() {
        let base = Duration::from_millis(2000);
        assert_eq!(scale_timeout("ble:Proxmark5", base), base * 3);
    }

    #[test]
    fn every_ble_port_shares_one_lock() {
        // The BWM takes one BLE client at a time, and a name and a UUID can be
        // the same device: they must queue behind each other.
        assert_eq!(
            lock_key("ble:Proxmark5"),
            lock_key("ble:6B1E7C2A-9D3F-4A7B-8C21-5E0F4D7A1B33")
        );
        assert_ne!(lock_key("ble:Proxmark5"), lock_key("COM3"));
        assert_ne!(lock_key("ble:Proxmark5"), lock_key("tcp:pm5.local:18888"));
    }

    #[test]
    fn ble_ports_are_not_network_ports() {
        // `is_network_port` gates the TCP reachability check; a BLE port has
        // no socket to probe and must pass that gate untouched.
        assert!(!is_network_port("ble:Proxmark5"));
        assert!(is_wireless_port("ble:Proxmark5"));
        assert!(is_wireless_port("tcp:pm5.local:18888"));
        assert!(!is_wireless_port("/dev/ttyACM0"));
        assert!(is_reachable("ble:Proxmark5", Duration::from_millis(1)));
    }

    #[test]
    fn wireless_port_list_keeps_tcp_and_ble_once_each() {
        let got = parse_wireless_port_list(
            "ble:Proxmark5, tcp:a.local:18888 BLE:nope ble:proxmark5 ble:-x tcp:A.local:18888",
        );
        assert_eq!(got, vec!["ble:Proxmark5", "tcp:a.local:18888"]);
    }

    #[test]
    fn a_session_keeps_one_shot_clients_off_the_ble_link_but_not_ng_streams() {
        let _serial = BLE_STATE_TEST_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set_ble_session_active(true);
        let refused = require_ble_link_free("ble:Proxmark5");
        // A stream is only a handle: its queries go through the session.
        let opened = open_stream("ble:Proxmark5", 115200, Duration::from_millis(100));
        set_ble_session_active(false);
        let err = refused.expect_err("one-shot client refused");
        assert!(err.to_string().contains("one BLE client at a time"));
        assert!(opened.is_ok());
        assert!(require_ble_link_free("COM3").is_ok());
    }

    #[test]
    fn flashing_is_refused_over_tcp_only() {
        let err = require_usb_for_flashing("tcp:192.168.4.1:18888", "Firmware flashing")
            .expect_err("tcp must be refused");
        assert!(err.to_string().contains("only allowed over USB"));
        assert!(require_usb_for_flashing("COM3", "Firmware flashing").is_ok());
        assert!(require_usb_for_flashing("/dev/ttyACM0", "Firmware flashing").is_ok());
    }

    #[test]
    fn network_links_get_longer_timeouts() {
        let base = Duration::from_millis(2000);
        assert_eq!(scale_timeout("COM3", base), base);
        assert_eq!(scale_timeout("/dev/ttyACM0", base), base);
        assert_eq!(scale_timeout("tcp:pm5.local:18888", base), base * 3);
    }

    #[test]
    fn lock_key_ignores_host_case_only_for_tcp() {
        assert_eq!(
            lock_key("tcp:PM5.local:18888"),
            lock_key("tcp:pm5.LOCAL:18888")
        );
        assert_ne!(
            lock_key("tcp:pm5.local:18888"),
            lock_key("tcp:pm5.local:18889")
        );
        assert_eq!(lock_key("COM3"), "COM3");
    }

    #[test]
    fn tcp_port_list_keeps_valid_unique_entries() {
        let got =
            parse_wireless_port_list("tcp:a.local:18888, bogus tcp:A.local:18888\ntcp:10.0.0.2:1");
        assert_eq!(got, vec!["tcp:a.local:18888", "tcp:10.0.0.2:1"]);
        assert!(parse_wireless_port_list("").is_empty());
    }

    #[test]
    fn open_stream_talks_over_tcp_and_reports_refused_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let number = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 4];
            conn.read_exact(&mut buf).expect("server read");
            conn.write_all(&buf).expect("server write");
        });

        let port = format!("tcp:127.0.0.1:{number}");
        let mut link = open_stream(&port, 115200, Duration::from_millis(500)).expect("connect");
        link.write_all(b"ping").expect("write");
        let mut echo = [0u8; 4];
        link.read_exact(&mut echo).expect("read");
        assert_eq!(&echo, b"ping");
        server.join().expect("server thread");

        // A refused connect must fail with a readable error. A port freed by
        // dropping its listener can be taken by a test running in parallel, so
        // try a few fresh ones instead of relying on one.
        let refused = (0..5).find_map(|_| {
            let number = TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .expect("free port")
                .port();
            open_stream(
                &format!("tcp:127.0.0.1:{number}"),
                115200,
                Duration::from_millis(200),
            )
            .err()
        });
        let err = refused.expect("a connect to a freed port must fail");
        assert!(err.to_string().contains("Failed to connect to 127.0.0.1"));
    }

    #[test]
    fn tcp_ports_file_follows_xdg_then_home() {
        let p = |x, h| tcp_ports_file_path(x, h).map(|p| p.to_string_lossy().into_owned());
        assert_eq!(
            p(Some("/cfg"), Some("/home/u")).as_deref(),
            Some("/cfg/phos5gui/tcp-ports")
        );
        assert_eq!(
            p(None, Some("/home/u")).as_deref(),
            Some("/home/u/.config/phos5gui/tcp-ports")
        );
        // A relative XDG_CONFIG_HOME is invalid and falls back to HOME.
        assert_eq!(
            p(Some("rel"), Some("/home/u")).as_deref(),
            Some("/home/u/.config/phos5gui/tcp-ports")
        );
        assert_eq!(
            p(Some(""), Some("/Users/u")).as_deref(),
            Some("/Users/u/.config/phos5gui/tcp-ports")
        );
        // Empty and "./x" style values count as unset too.
        assert_eq!(
            p(Some("./cfg"), Some("/home/u")).as_deref(),
            Some("/home/u/.config/phos5gui/tcp-ports")
        );
        // Without an absolute base there is no file: never read from the cwd.
        assert_eq!(p(Some("rel"), Some("relhome")), None);
        assert_eq!(p(None, Some("")), None);
        assert_eq!(p(None, None), None);
        assert_eq!(p(None, None), None);
        assert_eq!(p(None, Some("")), None);
    }

    #[test]
    fn tcp_ports_file_allows_comments_and_merges_with_env() {
        let file = "# my BWM\ntcp:192.168.1.77:18888  # kitchen\n\ntcp:pm5-lab.local:9000\nbogus\n";
        assert_eq!(
            merge_tcp_port_sources(None, Some(file)),
            vec!["tcp:192.168.1.77:18888", "tcp:pm5-lab.local:9000"]
        );
        // Environment first; the same endpoint in both places is kept once.
        assert_eq!(
            merge_tcp_port_sources(Some("tcp:PM5-LAB.local:9000"), Some(file)),
            vec!["tcp:PM5-LAB.local:9000", "tcp:192.168.1.77:18888",]
        );
        assert!(merge_tcp_port_sources(None, None).is_empty());
    }

    #[test]
    fn resolution_is_cached_and_forgotten() {
        let first = resolve("localhost", 18888).expect("resolve localhost");
        assert!(RESOLVE_CACHE
            .lock()
            .unwrap()
            .contains_key(&cache_key("LOCALHOST", 18888)));
        assert_eq!(resolve("LocalHost", 18888).unwrap(), first);
        forget_resolution("localhost", 18888);
        assert!(!RESOLVE_CACHE
            .lock()
            .unwrap()
            .contains_key(&cache_key("localhost", 18888)));
        // IPv4 literals are never cached.
        resolve("127.0.0.1", 18888).unwrap();
        assert!(!RESOLVE_CACHE
            .lock()
            .unwrap()
            .contains_key(&cache_key("127.0.0.1", 18888)));
    }

    #[test]
    fn only_host_names_need_resolution() {
        assert!(needs_name_resolution("tcp:Proxmark5.local:18888"));
        assert!(!needs_name_resolution("tcp:192.168.194.171:18888"));
        assert!(!needs_name_resolution("/dev/cu.usbmodem1101"));
        assert!(!needs_name_resolution("COM3"));
    }

    #[test]
    fn reachability_check_tells_a_listener_from_a_closed_port() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let open = format!("tcp:127.0.0.1:{}", listener.local_addr().unwrap().port());
        assert!(is_reachable(&open, Duration::from_millis(500)));

        let closed = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            format!("tcp:127.0.0.1:{}", l.local_addr().unwrap().port())
        };
        assert!(!is_reachable(&closed, Duration::from_millis(500)));
        // USB ports have nothing to check.
        assert!(is_reachable("/dev/ttyACM0", Duration::from_millis(500)));
    }
}
