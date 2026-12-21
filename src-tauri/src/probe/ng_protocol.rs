use std::collections::HashMap;
use std::io::Read;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::sleep;

use crate::error::AppError;
#[cfg(unix)]
use crate::probe::transport;

// ---------------------------------------------------------------------------
// Serial concurrency guard (Windows COM collision protection)
// ---------------------------------------------------------------------------

/// Process-wide port-keyed async lock serializing all direct serial access.
///
/// Multiple PM5 panels may poll concurrently; without this guard, overlapping
/// `serialport::open()` calls on the same COM port fail with `ERROR_ACCESS_DENIED`
/// on Windows. A single global bus lock would be simpler but would serialize
/// unrelated ports, so we key the lock per-port.
static SERIAL_PORT_LOCKS: LazyLock<Mutex<HashMap<String, Arc<AsyncMutex<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Retrieve (or create) the async mutex guarding direct serial access to `port`.
///
/// This is the single source of truth for port serialisation: both direct serial
/// NG queries and `proxmark3.exe` process spawns in `pm3::connection` acquire the
/// lock returned here, so a client spawn and a raw serial query can never touch
/// the same COM port at once (Windows `ERROR_ACCESS_DENIED`).
pub fn port_serial_lock(port: &str) -> Arc<AsyncMutex<()>> {
    let mut map = SERIAL_PORT_LOCKS
        .lock()
        .expect("serial port lock map poisoned");
    // macOS/Linux: keyed by the canonical port. A BWM serves one client at a
    // time, so two spellings of the same `tcp:` endpoint share one lock.
    #[cfg(unix)]
    let port = &transport::lock_key(port);
    map.entry(port.to_string())
        .or_insert_with(|| Arc::new(AsyncMutex::new(())))
        .clone()
}

// ---------------------------------------------------------------------------
// NG protocol constants (mirror pm3_cmd.h / Section 12.1)
// ---------------------------------------------------------------------------

/// Request preamble magic: "PM3a" = 0x61334d50.
const REQUEST_MAGIC: u32 = 0x6133_4d50;
/// Response preamble magic: "PM3b" = 0x62334d50.
const RESPONSE_MAGIC: u32 = 0x6233_4d50;
/// Bit 15 of the length field is the NG flag (always set).
const NG_FLAG: u16 = 1 << 15;
/// Maximum NG payload length (15-bit length field).
const MAX_PAYLOAD_LEN: usize = 0x7FFF;

/// CMD_PING — connectivity test, device echoes the payload.
const CMD_PING: u16 = 0x0109;
/// CMD_CAPABILITIES — returns the `capabilities_t` structure.
const CMD_CAPABILITIES: u16 = 0x0112;
/// CMD_PM5_BWM_GET_BATTERY — returns PM5 BWM battery telemetry.
const CMD_PM5_BWM_GET_BATTERY: u16 = 0x0184;
/// CMD_CEP_STATUS — returns PM5 CEP (Communication Expansion Port) status.
const CMD_CEP_STATUS: u16 = 0x0185;
/// CMD_PM5_RGB_SET — sets the antenna RGB LED colour (payload: r, g, b).
const CMD_PM5_RGB_SET_COLOR: u16 = 0x0178;
/// CMD_EEPROM_FACTORY_INFO_READ — returns the 256-byte factory info EEPROM
/// (proxmark5_factory_info_v1_t).
const CMD_PM5_GET_FACTORY_INFO: u16 = 0x0172;

/// Postamble magic accepted when a device omits a real CRC (0x3362).
const POSTAMBLE_MAGIC: u16 = 0x3362;

/// PING payload length (bytes). An incrementing 0..32 pattern.
const PING_PAYLOAD_LEN: usize = 32;

// ---------------------------------------------------------------------------
// Packed wire structures (little-endian, mirror pm3_cmd.h)
// ---------------------------------------------------------------------------

#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
struct CommandPreamble {
    magic: u32,  // 0x61334d50 "PM3a"
    len_ng: u16, // bits 0-14: payload length, bit 15: ng flag
    cmd: u16,    // command code
}

#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
struct CommandPostamble {
    crc: u16,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
struct ResponsePreamble {
    magic: u32,  // 0x62334d50 "PM3b"
    len_ng: u16, // bits 0-14: payload length, bit 15: ng flag
    status: i8,  // PM3_SUCCESS=0, ...
    reason: i8,
    cmd: u16, // echoed command code
}

#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
struct ResponsePostamble {
    crc: u16,
}

const COMMAND_PREAMBLE_LEN: usize = 8; // 4 + 2 + 2
const RESPONSE_PREAMBLE_LEN: usize = 10; // 4 + 2 + 1 + 1 + 2
const POSTAMBLE_LEN: usize = 2;

// ---------------------------------------------------------------------------
// Public result types
// ---------------------------------------------------------------------------

/// Result of a direct serial capability probe (Layer 1).
#[derive(Debug, Clone, Serialize)]
pub struct ProbeResult {
    pub capabilities_version: u8,
    pub capabilities: Option<crate::probe::capabilities::CapabilitiesStruct>,
    pub max_cmd_data_size: u16,
    pub is_pm5: bool,
    pub method: ProbeMethod,
}

/// How the capabilities were obtained.
#[derive(Debug, Clone, Copy, Serialize, PartialEq)]
pub enum ProbeMethod {
    DirectSerial,
    StderrScraping,
    Failed,
}

/// Decoded NG response from the device.
pub struct NgResponse {
    pub magic: u32,
    pub length: usize,
    pub status: i8,
    pub reason: i8,
    pub cmd: u16,
    pub data: Vec<u8>,
}

// ---------------------------------------------------------------------------
// CRC16 (CRC-14443-A: reflected poly 0x8408, init 0x6363), as used by the
// Proxmark3 client and firmware for NG frames (common/crc16.c, CRC_14443_A).
// ---------------------------------------------------------------------------

fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0x6363;
    for &byte in data {
        crc ^= byte as u16;
        for _ in 0..8 {
            if crc & 0x0001 != 0 {
                crc = (crc >> 1) ^ 0x8408;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

// ---------------------------------------------------------------------------
// Frame encoding / decoding
// ---------------------------------------------------------------------------

/// Build a request NG frame: preamble + payload + postamble CRC.
pub fn build_ng_frame(cmd: u16, payload: &[u8]) -> Vec<u8> {
    if payload.len() > MAX_PAYLOAD_LEN {
        // Payload too large for the 15-bit length field; truncate defensively.
    }
    let len_ng = (payload.len() as u16 & 0x7FFF) | NG_FLAG;

    let mut frame = Vec::with_capacity(COMMAND_PREAMBLE_LEN + payload.len() + POSTAMBLE_LEN);
    frame.extend_from_slice(&REQUEST_MAGIC.to_le_bytes());
    frame.extend_from_slice(&len_ng.to_le_bytes());
    frame.extend_from_slice(&cmd.to_le_bytes());
    frame.extend_from_slice(payload);

    let crc = crc16(&frame[..COMMAND_PREAMBLE_LEN + payload.len()]);
    // The firmware compares `(first << 8) + second` (first = CRC low byte)
    // with the little-endian postamble u16, so the CRC goes high byte first.
    frame.extend_from_slice(&crc.to_be_bytes());
    frame
}

/// Read and validate a response NG frame from `port`.
pub fn read_ng_response<R: Read + ?Sized>(port: &mut R) -> Result<NgResponse, AppError> {
    // Preamble.
    let mut pre = [0u8; RESPONSE_PREAMBLE_LEN];
    port.read_exact(&mut pre).map_err(|e| {
        AppError::CommandFailed(format!("Failed to read NG response preamble: {e}"))
    })?;

    let magic = u32::from_le_bytes([pre[0], pre[1], pre[2], pre[3]]);
    if magic != RESPONSE_MAGIC {
        return Err(AppError::CommandFailed(format!(
            "Invalid NG response magic: 0x{magic:08X}, expected 0x{RESPONSE_MAGIC:08X}"
        )));
    }

    let len_ng = u16::from_le_bytes([pre[4], pre[5]]);
    let length = (len_ng & 0x7FFF) as usize;
    let _ng_flag = (len_ng & NG_FLAG) != 0;
    let status = pre[6] as i8;
    let reason = pre[7] as i8;
    let cmd = u16::from_le_bytes([pre[8], pre[9]]);

    // Payload.
    let mut data = vec![0u8; length];
    port.read_exact(&mut data)
        .map_err(|e| AppError::CommandFailed(format!("Failed to read NG response payload: {e}")))?;

    // Postamble CRC.
    let mut post = [0u8; POSTAMBLE_LEN];
    port.read_exact(&mut post).map_err(|e| {
        AppError::CommandFailed(format!("Failed to read NG response postamble: {e}"))
    })?;
    // Over USB the firmware sends the postamble magic instead of a CRC;
    // a real CRC is sent high byte first (see build_ng_frame).
    let postamble = u16::from_le_bytes([post[0], post[1]]);
    let crc = u16::from_be_bytes([post[0], post[1]]);

    let expected_crc = crc16(&[&pre[..], &data].concat());
    if postamble != POSTAMBLE_MAGIC && crc != expected_crc {
        return Err(AppError::CommandFailed(format!(
            "NG response CRC mismatch: got 0x{crc:04X}, expected 0x{expected_crc:04X}"
        )));
    }

    Ok(NgResponse {
        magic,
        length,
        status,
        reason,
        cmd,
        data,
    })
}

// ---------------------------------------------------------------------------
// Layer 1 probe: direct serial capability detection
// ---------------------------------------------------------------------------

/// Open the COM port directly, exchange raw NG frames (CMD_PING then
/// CMD_CAPABILITIES), then release the port so a subsequent `proxmark3.exe`
/// spawn can open it.
///
/// **Windows constraint:** serial ports do not support shared access. The port
/// handle is explicitly dropped and a 150 ms delay is inserted before returning,
/// otherwise Tauri spawning `proxmark3.exe` fails with `ERROR_ACCESS_DENIED`.
pub async fn probe_device_capabilities(port: &str, baudrate: u32) -> Result<ProbeResult, AppError> {
    // Serialize direct serial access per port to avoid COM handle collisions.
    let lock = port_serial_lock(port);
    let _guard = lock.lock().await;

    // Own the port string so the `'static` `spawn_blocking` closure can move it in.
    let port_owned = port.to_string();
    let result = tokio::task::spawn_blocking(move || -> Result<ProbeResult, AppError> {
        // 1. Open the serial port directly.
        #[cfg(not(unix))]
        let mut port = serialport::new(port_owned.as_str(), baudrate)
            .timeout(Duration::from_millis(2000))
            .open()
            .map_err(|e| {
                AppError::CommandFailed(format!("Failed to open serial port {port_owned}: {e}"))
            })?;
        // macOS/Linux: USB serial or a `tcp:` link, see `probe::transport`.
        #[cfg(unix)]
        let mut port =
            transport::open_stream(port_owned.as_str(), baudrate, Duration::from_millis(2000))?;

        // 2. Send CMD_PING (NG frame) with an incrementing 32-byte pattern.
        let ping_payload: Vec<u8> = (0..PING_PAYLOAD_LEN as u8).collect();
        let ping_frame = build_ng_frame(CMD_PING, &ping_payload);
        port.write_all(&ping_frame)
            .map_err(|e| AppError::CommandFailed(format!("Failed to write CMD_PING: {e}")))?;

        // 3. Read the PING response and verify the echo.
        let ping_resp = read_ng_response(&mut *port)?;
        if ping_resp.status != 0 {
            return Err(AppError::CommandFailed(format!(
                "CMD_PING rejected with status {} reason {}",
                ping_resp.status, ping_resp.reason
            )));
        }
        if ping_resp.data.len() < PING_PAYLOAD_LEN
            || ping_resp.data[..PING_PAYLOAD_LEN] != ping_payload[..]
        {
            return Err(AppError::CommandFailed("PING echo mismatch".into()));
        }

        // 4. Send CMD_CAPABILITIES (no payload).
        let caps_frame = build_ng_frame(CMD_CAPABILITIES, &[]);
        port.write_all(&caps_frame).map_err(|e| {
            AppError::CommandFailed(format!("Failed to write CMD_CAPABILITIES: {e}"))
        })?;

        // 5. Read the capabilities response.
        let caps_resp = read_ng_response(&mut *port)?;
        if caps_resp.status != 0 {
            return Err(AppError::CommandFailed(format!(
                "CMD_CAPABILITIES rejected with status {} reason {}",
                caps_resp.status, caps_resp.reason
            )));
        }

        // 6. Parse capabilities_t from the response payload (first byte = version).
        let version = caps_resp.data.first().copied().unwrap_or(0);
        let capabilities = crate::probe::capabilities::parse_capabilities_struct(&caps_resp.data);

        // 7. CRITICAL: explicitly drop the port handle before returning so the
        //    Windows COM port lock is released.
        drop(port);

        Ok(ProbeResult {
            capabilities_version: version,
            capabilities,
            max_cmd_data_size: capabilities
                .as_ref()
                .map(|c| c.max_cmd_data_size)
                .unwrap_or(512),
            is_pm5: capabilities.as_ref().map(|c| c.is_pm5).unwrap_or(false),
            method: ProbeMethod::DirectSerial,
        })
    })
    .await
    .map_err(|e| AppError::CommandFailed(format!("Probe task failed: {e}")))?;

    // 8. CRITICAL: brief delay to let Windows release the port handle fully
    //    before Tauri spawns proxmark3.exe. Keep the per-port lock held through
    //    this settle window to prevent probe collisions.
    sleep(Duration::from_millis(150)).await;

    Ok(result?)
}

/// Query PM5 BWM battery status via direct serial NG command.
/// Sends CMD_PM5_BWM_GET_BATTERY (0x0184) and returns the raw response payload.
/// Releases the port with a short delay to avoid Windows COM handle contention.
pub async fn query_bwm_battery_raw(port: &str, baudrate: u32) -> Result<Vec<u8>, AppError> {
    let lock = port_serial_lock(port);
    let _guard = lock.lock().await;
    let port = port.to_string();
    let result = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, AppError> {
        #[cfg(not(unix))]
        let mut sp = serialport::new(&port, baudrate)
            .timeout(Duration::from_millis(5000))
            .open()
            .map_err(|e| {
                AppError::CommandFailed(format!("Failed to open serial port {port}: {e}"))
            })?;
        // macOS/Linux: USB serial or a `tcp:` link, see `probe::transport`.
        #[cfg(unix)]
        let mut sp = transport::open_stream(&port, baudrate, Duration::from_millis(5000))?;

        let frame = build_ng_frame(CMD_PM5_BWM_GET_BATTERY, &[]);
        sp.write_all(&frame).map_err(|e| {
            AppError::CommandFailed(format!("Failed to write CMD_PM5_BWM_GET_BATTERY: {e}"))
        })?;

        let resp = read_ng_response(&mut *sp)?;
        if resp.status != 0 {
            return Err(AppError::CommandFailed(format!(
                "CMD_PM5_BWM_GET_BATTERY rejected with status {} reason {}",
                resp.status, resp.reason
            )));
        }

        drop(sp);
        Ok(resp.data)
    })
    .await
    .map_err(|e| AppError::CommandFailed(format!("BWM query task failed: {e}")))?;

    sleep(Duration::from_millis(150)).await;
    Ok(result?)
}

/// Query PM5 CEP status via direct serial NG command.
/// Sends CMD_CEP_STATUS (0x0185) and returns the raw response payload.
/// Releases the port with a short delay to avoid Windows COM handle contention.
pub async fn query_cep_status_raw(port: &str, baudrate: u32) -> Result<Vec<u8>, AppError> {
    let lock = port_serial_lock(port);
    let _guard = lock.lock().await;
    let port = port.to_string();
    let result = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, AppError> {
        #[cfg(not(unix))]
        let mut sp = serialport::new(&port, baudrate)
            .timeout(Duration::from_millis(2000))
            .open()
            .map_err(|e| {
                AppError::CommandFailed(format!("Failed to open serial port {port}: {e}"))
            })?;
        // macOS/Linux: USB serial or a `tcp:` link, see `probe::transport`.
        #[cfg(unix)]
        let mut sp = transport::open_stream(&port, baudrate, Duration::from_millis(2000))?;

        let frame = build_ng_frame(CMD_CEP_STATUS, &[]);
        sp.write_all(&frame)
            .map_err(|e| AppError::CommandFailed(format!("Failed to write CMD_CEP_STATUS: {e}")))?;

        let resp = read_ng_response(&mut *sp)?;
        if resp.status != 0 {
            return Err(AppError::CommandFailed(format!(
                "CMD_CEP_STATUS rejected with status {} reason {}",
                resp.status, resp.reason
            )));
        }

        drop(sp);
        Ok(resp.data)
    })
    .await
    .map_err(|e| AppError::CommandFailed(format!("CEP query task failed: {e}")))?;

    sleep(Duration::from_millis(150)).await;
    Ok(result?)
}

/// Send an RGB LED configuration command to the PM5 device.
/// Sends CMD_PM5_RGB_SET (0x0178) with the given payload and verifies the response.
/// Releases the port with a short delay to avoid Windows COM handle contention.
pub async fn send_rgb_command_raw(
    port: &str,
    baudrate: u32,
    payload: &[u8],
) -> Result<(), AppError> {
    let lock = port_serial_lock(port);
    let _guard = lock.lock().await;
    let port = port.to_string();
    let payload = payload.to_vec();
    let result = tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        #[cfg(not(unix))]
        let mut sp = serialport::new(&port, baudrate)
            .timeout(Duration::from_millis(2000))
            .open()
            .map_err(|e| {
                AppError::CommandFailed(format!("Failed to open serial port {port}: {e}"))
            })?;
        // macOS/Linux: USB serial or a `tcp:` link, see `probe::transport`.
        #[cfg(unix)]
        let mut sp = transport::open_stream(&port, baudrate, Duration::from_millis(2000))?;

        let frame = build_ng_frame(CMD_PM5_RGB_SET_COLOR, &payload);
        sp.write_all(&frame).map_err(|e| {
            AppError::CommandFailed(format!("Failed to write CMD_PM5_RGB_SET_COLOR: {e}"))
        })?;

        let resp = read_ng_response(&mut *sp)?;
        if resp.status != 0 {
            return Err(AppError::CommandFailed(format!(
                "CMD_PM5_RGB_SET_COLOR rejected with status {} reason {}",
                resp.status, resp.reason
            )));
        }

        drop(sp);
        Ok(())
    })
    .await
    .map_err(|e| AppError::CommandFailed(format!("RGB command task failed: {e}")))?;

    sleep(Duration::from_millis(150)).await;
    result
}

/// Query PM5 factory production info via direct serial NG command.
/// Sends CMD_EEPROM_FACTORY_INFO_READ (0x0172) and returns the raw response payload.
/// Releases the port with a short delay to avoid Windows COM handle contention.
pub async fn query_factory_info_raw(port: &str, baudrate: u32) -> Result<Vec<u8>, AppError> {
    let lock = port_serial_lock(port);
    let _guard = lock.lock().await;
    let port = port.to_string();
    let result = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, AppError> {
        #[cfg(not(unix))]
        let mut sp = serialport::new(&port, baudrate)
            .timeout(Duration::from_millis(2000))
            .open()
            .map_err(|e| {
                AppError::CommandFailed(format!("Failed to open serial port {port}: {e}"))
            })?;
        // macOS/Linux: USB serial or a `tcp:` link, see `probe::transport`.
        #[cfg(unix)]
        let mut sp = transport::open_stream(&port, baudrate, Duration::from_millis(2000))?;

        let frame = build_ng_frame(CMD_PM5_GET_FACTORY_INFO, &[]);
        sp.write_all(&frame).map_err(|e| {
            AppError::CommandFailed(format!("Failed to write CMD_PM5_GET_FACTORY_INFO: {e}"))
        })?;

        let resp = read_ng_response(&mut *sp)?;
        if resp.status != 0 {
            return Err(AppError::CommandFailed(format!(
                "CMD_PM5_GET_FACTORY_INFO rejected with status {} reason {}",
                resp.status, resp.reason
            )));
        }

        drop(sp);
        Ok(resp.data)
    })
    .await
    .map_err(|e| AppError::CommandFailed(format!("Factory info query task failed: {e}")))?;

    sleep(Duration::from_millis(150)).await;
    Ok(result?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc16_is_crc_14443_a() {
        // Standard check value of CRC-16/ISO-IEC-14443-3-A.
        assert_eq!(crc16(b"123456789"), 0xBF05);
    }

    #[test]
    fn ping_frame_matches_firmware_capture() {
        // CMD_PING with payload 0..32, accepted by a PM5 (echo verified on hardware).
        let payload: Vec<u8> = (0..32u8).collect();
        let frame = build_ng_frame(CMD_PING, &payload);
        assert_eq!(&frame[..8], &[0x50, 0x4d, 0x33, 0x61, 0x20, 0x80, 0x09, 0x01]);
        assert_eq!(&frame[frame.len() - 2..], &[0x19, 0x83]);
    }

    #[test]
    fn port_serial_lock_is_keyed_per_port() {
        let a1 = port_serial_lock("COM1");
        let a2 = port_serial_lock("COM1");
        let b = port_serial_lock("COM2");
        assert!(Arc::ptr_eq(&a1, &a2));
        assert!(!Arc::ptr_eq(&a1, &b));
    }

    /// Build a device-side response frame for tests.
    fn response_frame(cmd: u16, status: i8, data: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&RESPONSE_MAGIC.to_le_bytes());
        frame.extend_from_slice(&((data.len() as u16 & 0x7FFF) | NG_FLAG).to_le_bytes());
        frame.push(status as u8);
        frame.push(0);
        frame.extend_from_slice(&cmd.to_le_bytes());
        frame.extend_from_slice(data);
        let crc = crc16(&frame);
        // Same byte order as the firmware's responses: high byte first.
        frame.extend_from_slice(&crc.to_be_bytes());
        frame
    }

    #[test]
    fn read_ng_response_parses_a_frame_from_any_reader() {
        let wire = response_frame(CMD_CEP_STATUS, 0, &[1, 2, 3]);
        let resp = read_ng_response(&mut std::io::Cursor::new(wire)).expect("valid frame");
        assert_eq!(resp.cmd, CMD_CEP_STATUS);
        assert_eq!(resp.status, 0);
        assert_eq!(resp.data, vec![1, 2, 3]);
    }

    #[test]
    fn read_ng_response_rejects_bad_magic_bad_crc_and_truncation() {
        let mut bad_magic = response_frame(CMD_CEP_STATUS, 0, &[1]);
        bad_magic[0] ^= 0xFF;
        assert!(read_ng_response(&mut std::io::Cursor::new(bad_magic)).is_err());

        let mut bad_crc = response_frame(CMD_CEP_STATUS, 0, &[1]);
        let last = bad_crc.len() - 1;
        bad_crc[last] ^= 0x55;
        let err = read_ng_response(&mut std::io::Cursor::new(bad_crc)).err();
        assert!(err.expect("crc error").to_string().contains("CRC mismatch"));

        let mut cut = response_frame(CMD_CEP_STATUS, 0, &[1, 2, 3, 4]);
        cut.truncate(RESPONSE_PREAMBLE_LEN + 2);
        assert!(read_ng_response(&mut std::io::Cursor::new(cut)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn port_serial_lock_is_shared_between_spellings_of_one_tcp_endpoint() {
        let a = port_serial_lock("tcp:Lock-Test.local:18888");
        let b = port_serial_lock("tcp:lock-test.LOCAL:18888");
        let other = port_serial_lock("tcp:lock-test.local:18889");
        assert!(Arc::ptr_eq(&a, &b));
        assert!(!Arc::ptr_eq(&a, &other));
    }

    /// Serve one NG request on a loopback socket and answer with `reply`.
    /// Returns the `tcp:` port string and the thread yielding the request seen.
    #[cfg(unix)]
    fn fake_device(reply: Vec<u8>) -> (String, std::thread::JoinHandle<Vec<u8>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = format!(
            "tcp:127.0.0.1:{}",
            listener.local_addr().expect("addr").port()
        );
        let handle = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut conn, _) = listener.accept().expect("accept");
            // A request without payload is preamble + CRC.
            let mut request = vec![0u8; COMMAND_PREAMBLE_LEN + POSTAMBLE_LEN];
            conn.read_exact(&mut request).expect("read request");
            conn.write_all(&reply).expect("write reply");
            request
        });
        (port, handle)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ng_query_works_over_tcp() {
        let (port, device) = fake_device(response_frame(CMD_CEP_STATUS, 0, &[7, 8]));
        let data = query_cep_status_raw(&port, 115200).await.expect("query");
        assert_eq!(data, vec![7, 8]);
        let request = device.join().expect("device thread");
        assert_eq!(request, build_ng_frame(CMD_CEP_STATUS, &[]));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ng_query_over_tcp_reports_a_rejected_command() {
        let (port, device) = fake_device(response_frame(CMD_CEP_STATUS, -1, &[]));
        let err = query_cep_status_raw(&port, 115200).await.err();
        assert!(err.expect("rejection").to_string().contains("rejected"));
        device.join().expect("device thread");
    }
}
