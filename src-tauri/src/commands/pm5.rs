use crate::flasher;
use crate::pm3::connection::ManagedPm5Session;
#[cfg(unix)]
use crate::pm5::ble_pairing::{self, BleStatus, ChangeResult, PairingAction};
use crate::pm5::bwm::{parse_battery_status, BwmBatteryStatus};
use crate::pm5::cep::{parse_cep_status, CepStatus};
use crate::pm5::fpga::FpgaStatus;
use crate::pm5::hardware::{parse_factory_info, AntennaStatus, FactoryInfo};
use crate::pm5::rgb_power::{PowerStatus, RgbStatus};
use crate::pm5::update_pipeline::{self, UpdateCheckResult};
#[cfg(unix)]
use crate::pm5::wifi::{self, BlePairing, LinkKind, WifiReport};
use crate::probe::ng_protocol;
use tauri::{AppHandle, State};

/// Message for PM5 panels whose command the firmware does not implement.
/// The opcodes upstream used for these collide with real, unrelated firmware
/// commands (0x0170 CMD_ANT_CONTROL_WRITE, 0x0180 CMD_PM5_POWERSAVE,
/// 0x0501 CMD_FPGA_BITSTREAM_CONFIG_START), so nothing is sent.
fn not_in_firmware(what: &str, hint: &str) -> String {
    format!("{what} is not available: the PM5 firmware has no command for it. {hint}")
}

/// Query PM5 BWM battery telemetry (CMD_PM5_BWM_GET_BATTERY, opcode 0x0184).
#[tauri::command]
pub async fn get_bwm_battery_status(port: String) -> Result<BwmBatteryStatus, String> {
    let raw = ng_protocol::query_bwm_battery_raw(&port, 115200)
        .await
        .map_err(|e| e.to_string())?;

    parse_battery_status(&raw).ok_or_else(|| {
        if raw.len() >= 2 && (raw[0] == 0 || raw[1] == 0) {
            "No BWM battery data: no BWM fitted or the fuel gauge did not answer".to_string()
        } else {
            format!("Failed to parse BWM battery telemetry ({} bytes)", raw.len())
        }
    })
}

/// Query PM5 CEP status (CMD_CEP_STATUS, opcode 0x0185).
///
/// Sends the NG command directly over serial, parses the payload with
/// `pm5::cep::parse_cep_status`, and returns the structured status.
#[tauri::command]
pub async fn get_cep_status(port: String) -> Result<CepStatus, String> {
    let raw = ng_protocol::query_cep_status_raw(&port, 115200)
        .await
        .map_err(|e| e.to_string())?;

    parse_cep_status(&raw).ok_or_else(|| {
        format!(
            "Failed to parse CEP status: payload too short ({} bytes)",
            raw.len()
        )
    })
}

/// FPGA status: the firmware has no status query. `hw version` reports the
/// FPGA usercode.
#[tauri::command]
pub async fn get_fpga_status(port: String) -> Result<FpgaStatus, String> {
    let _ = port;
    Err(not_in_firmware("FPGA status", "Run `hw version` to see the FPGA usercode."))
}

/// RGB LED status: the firmware can only set the colour (CMD_PM5_RGB_SET).
#[tauri::command]
pub async fn get_rgb_status(port: String) -> Result<RgbStatus, String> {
    let _ = port;
    Err(not_in_firmware("Reading the RGB LED state", "Setting a colour works."))
}

/// Set the PM5 antenna RGB LED colour (CMD_PM5_RGB_SET, opcode 0x0178,
/// payload r, g, b). The firmware has no modes; brightness (0-100) scales the
/// colour. All zero hands the LED back to the firmware's power indicator.
#[tauri::command]
pub async fn set_rgb_config(
    port: String,
    red: u8,
    green: u8,
    blue: u8,
    mode: u8,
    brightness: u8,
) -> Result<(), String> {
    let _ = mode;
    let scale = |c: u8| ((c as u16 * brightness.min(100) as u16) / 100) as u8;
    let payload = [scale(red), scale(green), scale(blue)];
    ng_protocol::send_rgb_command_raw(&port, 115200, &payload)
        .await
        .map_err(|e| e.to_string())
}

/// Power rail telemetry: not implemented by the firmware.
#[tauri::command]
pub async fn get_power_status(port: String) -> Result<PowerStatus, String> {
    let _ = port;
    Err(not_in_firmware("Power rail telemetry", "Battery data is on the BWM tab."))
}

/// Switching power rails: not implemented by the firmware.
#[tauri::command]
pub async fn set_power_rail(port: String, rail: String, enabled: bool) -> Result<(), String> {
    let _ = (port, rail, enabled);
    Err(not_in_firmware("Switching power rails", ""))
}

/// Query PM5 factory info (CMD_EEPROM_FACTORY_INFO_READ, opcode 0x0172).
#[tauri::command]
pub async fn get_factory_info(port: String) -> Result<FactoryInfo, String> {
    let raw = ng_protocol::query_factory_info_raw(&port, 115200)
        .await
        .map_err(|e| e.to_string())?;

    parse_factory_info(&raw).ok_or_else(|| {
        format!(
            "No factory info stored on this device ({} bytes read)",
            raw.len()
        )
    })
}

/// Antenna telemetry: the firmware only exposes raw antenna switch registers
/// (CMD_ANT_CONTROL_*); tuning values come from `hf tune` / `lf tune`.
#[tauri::command]
pub async fn get_antenna_status(port: String) -> Result<AntennaStatus, String> {
    let _ = port;
    Err(not_in_firmware("Antenna telemetry", "Use `hf tune` or `lf tune`."))
}

/// Run the complete PM5 provisioning pipeline (bootloader -> MCU flash -> FPGA -> verify).
/// Emits `flash-progress` events with stage/percent/message updates.
#[tauri::command]
pub async fn flash_pm5_complete(
    app: AppHandle,
    port: String,
    variant: String,
) -> Result<String, String> {
    // The firmware changes: the kept capabilities probe is stale from here on.
    let _probe_cache = crate::pm3::connection::ProbeCacheGuard::new(&port);
    flasher::pm5_provision(&app, &port, &variant)
        .await
        .map_err(|e| e.to_string())
}

/// Check the independent sandbox for upstream PM5 commits ahead of local HEAD.
///
/// Runs `git fetch origin master` inside `.build-env/pm3-src` and compares
/// `HEAD` against `origin/master`, returning the commit diff and changelog.
#[tauri::command]
pub async fn check_pm5_updates(app: AppHandle) -> Result<UpdateCheckResult, String> {
    update_pipeline::check_updates(&app)
        .await
        .map_err(|e| e.to_string())
}

/// Run the full 1-click upstream update & flash pipeline for the PM5.
///
/// Emits `pm5-update-progress` events at every stage (merge, patch, firmware
/// compile, client compile, hot-swap, flash). Returns the provisioning summary.
#[tauri::command]
pub async fn execute_pm5_update(app: AppHandle, port: String) -> Result<String, String> {
    update_pipeline::execute_update_pipeline(app, port)
        .await
        .map_err(|e| e.to_string())
}

/// Start (or replace) a persistent interactive PM3 session on `port`.
#[tauri::command]
pub async fn pm5_session_start(
    state: State<'_, ManagedPm5Session>,
    port: String,
) -> Result<(), String> {
    state.start(&port).await.map_err(|e| e.to_string())
}

/// Send one command to the active interactive PM3 session and return its output.
#[tauri::command]
pub async fn pm5_session_send(
    state: State<'_, ManagedPm5Session>,
    cmd: String,
) -> Result<String, String> {
    state.send(&cmd).await.map_err(|e| e.to_string())
}

/// Terminate the active interactive PM3 session, if any.
#[tauri::command]
pub async fn pm5_session_stop(state: State<'_, ManagedPm5Session>) -> Result<(), String> {
    state.stop().await;
    Ok(())
}

// BWM Wi-Fi setup and BLE pairing (macOS and Linux only).

/// The kind of link behind `port`, so the Wi-Fi dialog can tell BLE from USB
/// before the user types a password.
#[cfg(unix)]
#[tauri::command]
pub fn bwm_wifi_link(port: String) -> LinkKind {
    wifi::link_kind(&port)
}

/// Whether the BWM requires pairing on its BLE link (`pm5 bwm ble status`).
/// Without pairing the BLE link is unencrypted.
#[cfg(unix)]
#[tauri::command]
pub async fn bwm_ble_pairing(app: AppHandle, port: String) -> Result<BlePairing, String> {
    wifi::ble_pairing(&app, &port).await
}

/// Join the BWM to a Wi-Fi network (`pm5 bwm wifi on --ssid ... --pwd ...`) over
/// the active link.
///
/// The password only lives in this call and in the argument list of a one-shot
/// client that runs with `--incognito`, so the client writes neither its
/// history nor its session log. It is never logged by the GUI either (see
/// `logging::redact_secrets`). While the client runs, the argument list is
/// visible to other local users of this Mac (`ps`).
///
/// Over BLE the link is unencrypted unless the BWM requires pairing, so the
/// setup is refused then, with no override (security policy). The BWM is
/// asked here, not trusted from the frontend; a state that cannot be read
/// counts as "not required".
#[cfg(unix)]
#[tauri::command]
pub async fn bwm_wifi_start(
    app: AppHandle,
    port: String,
    ssid: String,
    pwd: String,
) -> Result<WifiReport, String> {
    let link = wifi::link_kind(&port);
    if link == LinkKind::Ble {
        let pairing = wifi::ble_pairing(&app, &port)
            .await
            .unwrap_or(BlePairing::Unknown);
        wifi::check_setup_allowed(link, pairing).map_err(|e| e.to_string())?;
    }
    wifi::execute(
        &app,
        &port,
        wifi::Action::Up {
            ssid: &ssid,
            pwd: &pwd,
        },
    )
    .await
}

/// The BWM's BLE settings (`pm5 bwm ble status`): pairing, whether the PIN is
/// the factory one, bonded devices. The PIN itself is never returned.
#[cfg(unix)]
#[tauri::command]
pub async fn bwm_ble_status(app: AppHandle, port: String) -> Result<BleStatus, String> {
    ble_pairing::read_status(&app, &port).await
}

/// Turn BLE pairing on with a PIN, change the PIN, turn pairing off or forget
/// the bonded devices, then read the state back. Which of these may run over
/// a `ble:` link is decided in `ble_pairing::check_allowed` against the BWM's
/// own answer. `confirmed` is the user's consent for turning pairing off or
/// forgetting bonds over a paired BLE link.
#[cfg(unix)]
#[tauri::command]
pub async fn bwm_ble_pairing_change(
    app: AppHandle,
    port: String,
    action: PairingAction,
    pin: Option<String>,
    confirmed: bool,
) -> Result<ChangeResult, String> {
    ble_pairing::change(&app, &port, action, pin.as_deref(), confirmed).await
}

/// Ask the BWM for its Wi-Fi state and IP (`pm5 bwm wifi status`).
#[cfg(unix)]
#[tauri::command]
pub async fn bwm_wifi_status(app: AppHandle, port: String) -> Result<WifiReport, String> {
    wifi::execute(&app, &port, wifi::Action::Status).await
}

/// Tear down Wi-Fi on the BWM (`pm5 bwm wifi off`), back to BLE only.
#[cfg(unix)]
#[tauri::command]
pub async fn bwm_wifi_stop(app: AppHandle, port: String) -> Result<WifiReport, String> {
    wifi::execute(&app, &port, wifi::Action::Stop).await
}

/// Let device detection try `tcp_port` (the BWM's Wi-Fi address), so the GUI
/// can reconnect over it. Not persisted: add it to the `tcp-ports` file for
/// that.
#[cfg(unix)]
#[tauri::command]
pub fn bwm_wifi_adopt_port(tcp_port: String) -> Result<(), String> {
    if crate::probe::transport::add_session_tcp_port(&tcp_port) {
        Ok(())
    } else {
        Err("Not a valid tcp:<host>:<port> address.".to_string())
    }
}
