use tauri::{AppHandle, State};
use crate::cards::types::CardType;
use crate::error::AppError;
use crate::pm3::{command_builder, connection};
use crate::pm3::connection::HfOperationState;
use crate::pm3::connection::get_dumps_dir;
use tauri_plugin_shell::ShellExt;

#[tauri::command]
pub async fn start_emulation(
    app: AppHandle,
    card_type: CardType,
    card_data: crate::cards::types::CardData,
    port: String,
    hf_state: State<'_, HfOperationState>,
) -> Result<(), AppError> {
    use crate::pm3::command_builder;
    let dumps_dir = get_dumps_dir();

    if let Some(ref dump) = card_data.dump_file {
        let dump_path = if std::path::Path::new(dump).is_absolute() {
            std::path::PathBuf::from(dump)
        } else {
            dumps_dir.join(dump)
        };
        if !dump_path.exists() {
            return Err(AppError::CommandFailed(format!("Emulation dump file not found: {:?}", dump_path)));
        }
    }

    let cmd = match card_type {
        CardType::MifareClassic1K | CardType::MifareClassic4K | CardType::MifareClassicMini
        | CardType::MifareClassicPlus2K | CardType::MifareClassicPossible => {
            if let Some(ref dump) = card_data.dump_file {
                // Load the dump into emulator memory asynchronously (uses the
                // correct port + dumps CWD) instead of a blocking sidecar spawn.
                let eload_cmd = format!("hf mf eload -f {}", dump);
                let _ = connection::run_command(&app, &port, &eload_cmd).await;
            }
            command_builder::build_mf_sim(None, Some(&card_data.uid))
        }
        CardType::MifareUltralight | CardType::MifareUltralightC | CardType::MifareUltralightEV1
        | CardType::NTAG | CardType::NTAG213 | CardType::NTAG215 | CardType::NTAG216 => {
            command_builder::build_hf_mfu_sim(&card_data.uid)
        }
        CardType::IClass | CardType::IClassElite => {
            if let Some(ref dump) = card_data.dump_file {
                // v4.23346 `hf iclass sim` has no -f flag: upload the dump to
                // emulator memory, then run a full 2k simulation from it.
                let eload_cmd = format!("hf iclass eload -f {}", dump);
                let _ = connection::run_command(&app, &port, &eload_cmd).await;
                "hf iclass sim -t 3".to_string()
            } else {
                // No dump: simulate from the card's CSN (8-byte hex).
                let csn = if !card_data.raw.is_empty() {
                    &card_data.raw
                } else {
                    &card_data.uid
                };
                format!("hf iclass sim -t 0 --csn {}", csn)
            }
        }
        CardType::Felica => {
            let dump = card_data.dump_file.clone().unwrap_or_default();
            command_builder::build_hf_felica_sim(&dump)
        }
        CardType::EM4100 => {
            command_builder::build_lf_em410x_sim(&card_data.uid)
        }
        CardType::HIDProx => {
            let val = if !card_data.raw.is_empty() { &card_data.raw } else { &card_data.uid };
            command_builder::build_lf_hid_sim(val)
        }
        CardType::Indala => {
            let val = if !card_data.raw.is_empty() { &card_data.raw } else { &card_data.uid };
            command_builder::build_lf_indala_sim(val)
        }
        CardType::AWID => {
            let val = if !card_data.raw.is_empty() { &card_data.raw } else { &card_data.uid };
            command_builder::build_lf_awid_sim(val)
        }
        CardType::IOProx => {
            let val = if !card_data.raw.is_empty() { &card_data.raw } else { &card_data.uid };
            command_builder::build_lf_io_sim(val)
        }
        CardType::Pyramid => {
            let val = if !card_data.raw.is_empty() { &card_data.raw } else { &card_data.uid };
            let fc = card_data.decoded.get("fc").cloned().unwrap_or_default();
            let cn = card_data.decoded.get("cn").cloned().unwrap_or_default();
            if fc.is_empty() || cn.is_empty() {
                command_builder::build_lf_pyramid_sim(val, val)
            } else {
                command_builder::build_lf_pyramid_sim(&fc, &cn)
            }
        }
        CardType::Viking => {
            let val = if !card_data.raw.is_empty() { &card_data.raw } else { &card_data.uid };
            let cn = card_data.decoded.get("cn").cloned().unwrap_or_else(|| val.to_string());
            command_builder::build_lf_viking_sim(&cn)
        }
        CardType::Gallagher => {
            let val = if !card_data.raw.is_empty() { &card_data.raw } else { &card_data.uid };
            command_builder::build_lf_gallagher_sim(val)
        }
        CardType::Paradox => {
            let val = if !card_data.raw.is_empty() { &card_data.raw } else { &card_data.uid };
            command_builder::build_lf_paradox_sim(val)
        }
        CardType::SecuraKey => {
            let val = if !card_data.raw.is_empty() { &card_data.raw } else { &card_data.uid };
            command_builder::build_lf_securakey_sim(val)
        }
        CardType::Jablotron => {
            let val = if !card_data.raw.is_empty() { &card_data.raw } else { &card_data.uid };
            let cn = card_data.decoded.get("cn").cloned().unwrap_or_else(|| val.to_string());
            command_builder::build_lf_jablotron_sim(&cn)
        }
        CardType::Noralsy => {
            let val = if !card_data.raw.is_empty() { &card_data.raw } else { &card_data.uid };
            let cn = card_data.decoded.get("cn").cloned().unwrap_or_else(|| val.to_string());
            let year = card_data.decoded.get("year").cloned().unwrap_or_else(|| "0".to_string());
            command_builder::build_lf_noralsy_sim(&cn, &year)
        }
        CardType::Presco => {
            let val = if !card_data.raw.is_empty() { &card_data.raw } else { &card_data.uid };
            command_builder::build_lf_presco_sim(val)
        }
        CardType::Visa2000 => {
            let val = if !card_data.raw.is_empty() { &card_data.raw } else { &card_data.uid };
            command_builder::build_lf_visa2000_sim(val)
        }
        CardType::PAC => {
            let cn = card_data.decoded.get("cn").cloned().unwrap_or_else(|| card_data.uid.clone());
            command_builder::build_lf_pac_sim(&cn)
        }
        CardType::NexWatch => {
            let val = if !card_data.raw.is_empty() { &card_data.raw } else { &card_data.uid };
            command_builder::build_lf_nexwatch_sim(val)
        }
        CardType::Keri => {
            command_builder::build_lf_keri_sim(&card_data.uid)
        }
        CardType::Nedap => {
            let st = card_data.decoded.get("st").cloned().unwrap_or_default();
            let cc = card_data.decoded.get("cc").cloned().unwrap_or_default();
            let id = card_data.decoded.get("id").cloned().unwrap_or_else(|| card_data.uid.clone());
            command_builder::build_lf_nedap_sim(&st, &cc, &id)
        }
        CardType::FDX_B => {
            let country = card_data.decoded.get("country").cloned().unwrap_or_default();
            let national = card_data.decoded.get("national").cloned().unwrap_or_default();
            command_builder::build_lf_fdxb_sim(&country, &national)
        }
        CardType::Hitag2 | CardType::PaxtonNet2 | CardType::PaxtonSwitch2 => {
            command_builder::build_lf_hitag_sim()
        }
        CardType::GProxII => {
            let val = if !card_data.raw.is_empty() { &card_data.raw } else { &card_data.uid };
            command_builder::build_lf_gproxii_sim(val)
        }
        CardType::ISO15693ICODE | CardType::ISO15693ST => {
            command_builder::build_hf_15_sim()
        }
        CardType::Legic => {
            command_builder::build_hf_legic_sim()
        }
        CardType::ISO14443B => {
            command_builder::build_hf_14b_sim()
        }
        CardType::T55xx | CardType::EM4305 => {
            return Err(AppError::CommandFailed("Direct chip emulation unsupported on T5577/EM4305. Clone to a blank tag instead.".to_string()));
        }
        _ => {
            return Err(AppError::CommandFailed("Emulation not supported for this card type".to_string()));
        }
    };

    #[cfg(not(unix))]
    let args = ["-p", port.as_str(), "-c", cmd.as_str()];
    // The client gets the address of a `tcp:` host name, made current before
    // the spawn (`connection::prepare_port`).
    #[cfg(unix)]
    connection::prepare_port(&port).await;
    #[cfg(unix)]
    let client_port = crate::probe::transport::client_port(&port);
    #[cfg(unix)]
    let args = ["-p", client_port.as_str(), "-c", cmd.as_str()];
    let child = app
        .shell()
        .command("proxmark3")
        .args(&args)
        .current_dir(&dumps_dir)
        .spawn()
        .map_err(|e| AppError::CommandFailed(format!("Failed to spawn emulation: {}", e)))?;
    let child = child.1;
    let mut lock = hf_state.child.lock().map_err(|e| AppError::CommandFailed(format!("HF state lock poisoned: {}", e)))?;
    *lock = Some(child);
    Ok(())
}

#[tauri::command]
pub async fn stop_emulation(
    hf_state: State<'_, HfOperationState>,
) -> Result<(), AppError> {
    {
        let mut lock = hf_state
            .child
            .lock()
            .map_err(|e| AppError::CommandFailed(format!("Lock poisoned: {}", e)))?;
        if let Some(c) = lock.take() {
            let _ = c.kill();
        }
    } // MutexGuard dropped here, before the async cooldown.

    // Allow the OS and serial driver 150ms to cleanly release the COM port.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    Ok(())
}
