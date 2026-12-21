use crate::flasher;
use crate::pm3::connection::ManagedPm5Session;
use crate::pm5::bwm::{parse_battery_status, BwmBatteryStatus};
use crate::pm5::cep::{parse_cep_status, CepStatus};
use crate::pm5::fpga::FpgaStatus;
use crate::pm5::hardware::{parse_factory_info, AntennaStatus, FactoryInfo};
use crate::pm5::rgb_power::{PowerStatus, RgbStatus};
use crate::pm5::update_pipeline::{self, UpdateCheckResult};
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
