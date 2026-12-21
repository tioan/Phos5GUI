use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};
use tokio::time::sleep;

use crate::error::AppError;
use crate::flasher::client_flasher;
use crate::pm5::bwm::parse_battery_status;
use crate::probe::ng_protocol;
#[cfg(unix)]
use crate::probe::transport;

#[derive(Debug, Clone, Serialize)]
struct FlashProgress {
    stage: String,
    percent: u8,
    message: String,
}

fn emit(app: &AppHandle, stage: &str, percent: u8, message: impl Into<String>) {
    let _ = app.emit(
        "flash-progress",
        FlashProgress {
            stage: stage.to_string(),
            percent,
            message: message.into(),
        },
    );
}

fn strip_win_prefix(path: PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        path
    }
}

fn resolve_pm5_firmware(app: &AppHandle, variant: &str) -> Result<(PathBuf, PathBuf), AppError> {
    let resource_dir = app
        .path()
        .resource_dir()
        .map_err(|e| AppError::CommandFailed(format!("Failed to resolve resource dir: {}", e)))?;

    let candidates = [
        resource_dir.join("firmware").join("pm5").join(variant),
        resource_dir.join("firmware").join(variant),
    ];

    candidates
        .iter()
        .find_map(|base| {
            let bootrom = base.join("bootrom.elf");
            let fullimage = base.join("fullimage.elf");
            if bootrom.exists() && fullimage.exists() {
                Some((
                    strip_win_prefix(bootrom),
                    strip_win_prefix(fullimage),
                ))
            } else {
                None
            }
        })
        .ok_or_else(|| {
            AppError::CommandFailed(format!(
                "Bundled PM5 firmware not found for variant '{}'. Expected bootrom.elf and fullimage.elf.",
                variant
            ))
        })
}

/// Complete PM5 provisioning pipeline:
/// 1) Bootloader transition
/// 2) Flash bootrom + fullimage (MCU)
/// 3) FPGA bitstream load
/// 4) Verify BWM + FPGA status
pub async fn pm5_provision(app: &AppHandle, port: &str, variant: &str) -> Result<String, AppError> {
    // Flashing must not run over a link that can drop mid-write.
    #[cfg(unix)]
    transport::require_usb_for_flashing(port, "PM5 provisioning")?;
    let variant = variant.to_lowercase();
    if variant != "standard" && variant != "bwm" {
        return Err(AppError::CommandFailed(format!(
            "Invalid PM5 variant '{}'. Expected 'standard' or 'bwm'.",
            variant
        )));
    }

    let (bootrom_path, fullimage_path) = resolve_pm5_firmware(app, &variant)?;

    // Stage 1: Bootloader transition
    emit(app, "bootloader", 5, "[1/4] Entering bootloader");
    emit(
        app,
        "bootloader",
        10,
        "Attempting software bootloader entry (CMD_START_FLASH)...",
    );
    match client_flasher::enter_bootloader_software(port).await {
        Ok(_) => {
            emit(
                app,
                "bootloader",
                20,
                "Software bootloader command sent. Waiting for re-enumeration...",
            );
            sleep(Duration::from_secs(3)).await;
        }
        Err(e) => {
            emit(
                app,
                "bootloader",
                20,
                format!(
                    "Software bootloader entry unavailable ({}). Proceeding with flasher over current USB-CDC port; if needed, hold PM5 button while plugging in.",
                    e
                ),
            );
            sleep(Duration::from_secs(1)).await;
        }
    }

    // Stage 2: MCU flash (bootrom + fullimage)
    emit(app, "mcu_flash", 30, "[2/4] Flashing bootrom & fullimage");
    emit(
        app,
        "mcu_flash",
        35,
        format!(
            "Flashing PM5 {}: {} + {}",
            variant,
            bootrom_path.display(),
            fullimage_path.display()
        ),
    );
    flash_mcu(app, port, &bootrom_path, &fullimage_path).await?;
    emit(
        app,
        "mcu_flash",
        55,
        "MCU flash complete. Waiting for application firmware...",
    );
    sleep(Duration::from_secs(4)).await;

    // Stage 3: FPGA bitstream
    emit(app, "fpga", 65, "[3/4] Flashing FPGA bitstream");
    let fpga_msg = load_fpga_bitstream(app, port).await;
    emit(app, "fpga", 75, fpga_msg);
    sleep(Duration::from_secs(5)).await;

    // Stage 4: Verification
    emit(app, "verify", 85, "[4/4] Verifying BWM & FPGA");
    let verification = verify_pm5_state(app, port, &variant).await?;
    emit(app, "verify", 100, verification.clone());

    Ok(verification)
}

async fn flash_mcu(
    app: &AppHandle,
    port: &str,
    bootrom_path: &Path,
    fullimage_path: &Path,
) -> Result<(), AppError> {
    emit(
        app,
        "mcu_flash",
        40,
        "Running proxmark3.exe --flash --unlock-bootloader...",
    );
    match client_flasher::flash_with_proxmark3(app, port, bootrom_path, fullimage_path).await {
        Ok(_) => Ok(()),
        Err(e) => {
            emit(
                app,
                "mcu_flash",
                45,
                format!(
                    "proxmark3 flasher failed ({}). Trying pm3-flash-all fallback...",
                    e
                ),
            );
            client_flasher::flash_with_pm3_flash_all(app, port, bootrom_path, fullimage_path).await
        }
    }
}

/// Write the FPGA image to the PM5's FPGA flash through the client, which runs
/// the firmware's CMD_FPGA_BITSTREAM_CONFIG_START/WRITE/FINISH sequence in
/// chunks and checks the image's SHA-512. `fpga_pm5` is the image in the
/// client's resources, built from the same source as the firmware.
/// Current clients call this `pm5 fpga upgrade`; older ones `hw fpga config`.
async fn load_fpga_bitstream(app: &AppHandle, port: &str) -> String {
    let attempts = [
        ("pm5 fpga upgrade -f fpga_pm5", "FPGA firmware upgrade"),
        ("hw fpga config -f fpga_pm5", "FPGA configuration"),
    ];
    let mut last = String::new();
    for (cmd, marker) in attempts {
        emit(app, "fpga", 70, format!("Writing FPGA image via `{cmd}`"));
        match crate::pm3::connection::run_command(app, port, cmd).await {
            Ok(out) => {
                if out.lines().any(|l| l.contains(marker) && l.contains("successful")) {
                    return "FPGA image written.".to_string();
                }
                last = out
                    .lines()
                    .rev()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("")
                    .to_string();
                // Only a client that does not know the command at all may be
                // retried with the old name. Any output that mentions the FPGA
                // means the command ran, so a write may have started: never
                // start a second write.
                if may_have_written_fpga(&out) {
                    break;
                }
            }
            // Timed out or killed: the write may have started. Don't retry.
            Err(e) => {
                last = e.to_string();
                break;
            }
        }
    }
    format!("FPGA image write did not report success ({last}). Verification will confirm FPGA state.")
}

/// True unless the client's output shows it did not know the FPGA command at
/// all (an unknown command only prints the command table, which names no FPGA).
fn may_have_written_fpga(out: &str) -> bool {
    out.to_ascii_lowercase().contains("fpga")
}

async fn verify_pm5_state(app: &AppHandle, port: &str, variant: &str) -> Result<String, AppError> {
    // Allow a longer settle time after flash/bitstream operations.
    // PM5 BWM needs time for battery management circuit to initialize.
    sleep(Duration::from_secs(6)).await;

    let mut fpga_ok = false;
    let mut fpga_detail = "unknown".to_string();
    let mut bwm_ok = false;
    let mut bwm_detail = "unknown".to_string();

    // Verify the FPGA: `hw version` prints its usercode and marks it
    // "outdated" when it does not match the client's image.
    for attempt in 1..=3 {
        match crate::pm3::connection::run_command(app, port, "hw version").await {
            Ok(out) => match out.lines().find(|l| l.contains("Usercode...")) {
                Some(line) => {
                    fpga_detail = line.trim().to_string();
                    fpga_ok = line.contains("0x") && !line.contains("outdated");
                    if fpga_ok {
                        break;
                    }
                }
                None => fpga_detail = "no FPGA usercode in `hw version`".to_string(),
            },
            Err(e) => {
                fpga_detail = format!("`hw version` failed (attempt {attempt}/3): {e}");
            }
        }
        if attempt < 3 {
            sleep(Duration::from_secs(2)).await;
        }
    }

    // The standard variant has no BWM, so there is no battery to check.
    if variant != "bwm" {
        bwm_ok = true;
        bwm_detail = "not fitted (standard variant)".to_string();
    }

    // Verify BWM telemetry operational
    for attempt in 1..=3 {
        if bwm_ok {
            break;
        }
        match ng_protocol::query_bwm_battery_raw(port, 115200).await {
            Ok(raw) => {
                if let Some(status) = parse_battery_status(&raw) {
                    bwm_ok = true;
                    bwm_detail = format!(
                        "{}% / {} mV{}",
                        status.battery_percent,
                        status.voltage_mv,
                        if status.is_charging {
                            " (charging)"
                        } else {
                            ""
                        }
                    );
                    break;
                } else {
                    bwm_detail = format!("unparseable payload ({} bytes)", raw.len());
                }
            }
            Err(e) => {
                bwm_detail = format!("query failed (attempt {attempt}/3): {e}");
            }
        }
        if attempt < 3 {
            sleep(Duration::from_secs(2)).await;
        }
    }

    if fpga_ok && bwm_ok {
        Ok(format!(
            "Provisioning complete. FPGA: LOADED ({fpga_detail}). BWM telemetry: OK ({bwm_detail})."
        ))
    } else {
        Err(AppError::CommandFailed(format!(
            "Provisioning verification failed. FPGA: {} ({}). BWM: {} ({}).",
            if fpga_ok { "OK" } else { "NOT READY" },
            fpga_detail,
            if bwm_ok { "OK" } else { "NOT READY" },
            bwm_detail
        )))
    }
}

#[cfg(test)]
mod fpga_fallback_tests {
    use super::may_have_written_fpga;

    #[test]
    fn fpga_fallback_only_for_unknown_command() {
        // Old client, `pm5` unknown: only the top-level command table.
        assert!(!may_have_written_fpga(
            "[=] help             This help\n[=] hw               { Hardware commands... }\n"
        ));
        // A client that ran the command and failed: no second write.
        assert!(may_have_written_fpga("[=] FPGA upgrade: sending 4096 bytes\n[!!] Error\n"));
        assert!(may_have_written_fpga("[!] fpga image hash mismatch\n"));
    }
}
