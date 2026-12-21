use std::sync::Mutex;
use std::sync::atomic::Ordering;

use tauri::{AppHandle, Emitter, State};
use tauri_plugin_shell::ShellExt;

use crate::cards::types::{CardType, RecoveryAction};
use crate::cards::capabilities::get_capabilities;
use crate::pm3::connection::get_dumps_dir;
use crate::error::AppError;
use crate::pm3::{command_builder, connection, output_parser};
use crate::pm3::connection::HfOperationState;
use crate::state::{WizardAction, WizardMachine, WizardState};

#[derive(serde::Serialize, Clone)]
struct ScanProgressPayload {
    step: u8,
    total_steps: u8,
    step_name: String,
    percentage: u8,
}

#[tauri::command]
pub async fn scan_card(
    app: AppHandle,
    machine: State<'_, Mutex<WizardMachine>>,
    hf_state: State<'_, HfOperationState>,
    session: State<'_, crate::pm3::connection::ManagedPm5Session>,
    quick_scan: Option<bool>,
) -> Result<WizardState, AppError> {
    // Get the port from current state, then transition to ScanningCard
    let (port, model) = {
        let mut m = machine
            .lock()
            .map_err(|e| AppError::CommandFailed(format!("State lock poisoned: {}", e)))?;
        let (port, model) = match &m.current {
            WizardState::DeviceConnected { port, model, .. } => (port.clone(), model.clone()),
            _ => {
                return Err(AppError::InvalidTransition(
                    "Must be in DeviceConnected to scan".to_string(),
                ));
            }
        };
        m.transition(WizardAction::StartScan)?;
        (port, model)
    };

    // Bootstrap dumps directory
    let _ = get_dumps_dir();
    hf_state.abort.store(false, Ordering::SeqCst);

    // Abort helper
    let aborted = || hf_state.abort.load(Ordering::SeqCst);

    let mut found: Option<(CardType, crate::cards::types::CardData)> = None;
    // Output of the step 1 `hf 14a info` when it found the card, reused by the
    // HF enrichment instead of running the same command again.
    let mut hf14a_info: Option<String> = None;

    let is_quick = quick_scan.unwrap_or(false);

    // Step 1: hf 14a info (4s)
    if !is_quick && !aborted() {
        app.emit("scan-progress", ScanProgressPayload { step: 1, total_steps: 6, step_name: "hf 14a info".into(), percentage: 23 }).ok();
        match connection::run_command_streaming(&app, &port, "hf 14a info", 4, &hf_state, |_| {}).await {
            Ok(out) => {
                let lower = out.to_lowercase();
                if lower.contains("collision") || lower.contains("multiple tags") {
                    return Err(AppError::CommandFailed("Multiple tags detected on reader. Please present only one tag.".to_string()));
                }
                if let Some(r) = output_parser::parse_hf14a_info_output(&out) {
                    found = Some(r);
                    hf14a_info = Some(out);
                }
            }
            Err(_) => {}
        }
    }

    // Step 2: lf search (14s)
    if found.is_none() && !aborted() {
        app.emit("scan-progress", ScanProgressPayload { step: 2, total_steps: 6, step_name: "lf search".into(), percentage: 33 }).ok();
        match connection::run_command_streaming(&app, &port, "lf search", 14, &hf_state, |_| {}).await {
            Ok(out) => {
                if let Some((ct, data)) = output_parser::parse_lf_search(&out) {
                    // A bare T55xx chipset detection is not a valid credential identity
                    if ct != CardType::T55xx {
                        found = Some((ct, data));
                    }
                }
            }
            Err(_) => {}
        }
    }

    // Step 3: hf search (14s)
    if found.is_none() && !aborted() {
        app.emit("scan-progress", ScanProgressPayload { step: 3, total_steps: 6, step_name: "hf search".into(), percentage: 53 }).ok();
        match connection::run_command_streaming(&app, &port, "hf search", 14, &hf_state, |_| {}).await {
            Ok(out) => {
                if let Some((ct, data)) = output_parser::parse_hf_search(&out) {
                    found = Some((ct, data));
                }
            }
            Err(_) => {}
        }
    }

    // Step 4: lf t55xx detect (4s)
    if !is_quick && found.is_none() && !aborted() {
        app.emit("scan-progress", ScanProgressPayload { step: 4, total_steps: 6, step_name: "lf t55xx detect".into(), percentage: 67 }).ok();
        match connection::run_command_streaming(&app, &port, "lf t55xx detect", 4, &hf_state, |_| {}).await {
            Ok(out) => {
                let status = output_parser::parse_t5577_detect(&out);
                if status.detected {
                    found = Some((
                        CardType::T55xx,
                        crate::cards::types::CardData {
                            uid: "T55xx".to_string(),
                            raw: String::new(),
                            decoded: std::collections::HashMap::new(),
                            subtype: Some("Blank (unprogrammed)".to_string()),
                            ..Default::default()
                        },
                    ));
                }
            }
            Err(_) => {}
        }
    }

    // Step 5: lf em 4x05 info (4s)
    if !is_quick && found.is_none() && !aborted() {
        app.emit("scan-progress", ScanProgressPayload { step: 5, total_steps: 6, step_name: "lf em 4x05 info".into(), percentage: 83 }).ok();
        match connection::run_command_streaming(&app, &port, "lf em 4x05 info", 4, &hf_state, |_| {}).await {
            Ok(out) => {
                if output_parser::parse_em4305_info(&out) {
                    found = Some((
                        CardType::EM4305,
                        crate::cards::types::CardData {
                            uid: "EM4305".to_string(),
                            raw: String::new(),
                            decoded: std::collections::HashMap::new(),
                            ..Default::default()
                        },
                    ));
                }
            }
            Err(_) => {}
        }
    }

    // Step 6: hf felica reader (4s)
    if !is_quick && found.is_none() && !aborted() {
        app.emit("scan-progress", ScanProgressPayload { step: 6, total_steps: 6, step_name: "hf felica reader".into(), percentage: 90 }).ok();
        match connection::run_command_streaming(&app, &port, "hf felica reader", 4, &hf_state, |_| {}).await {
            Ok(out) => {
                if let Some(r) = output_parser::parse_felica_reader_output(&out) {
                    found = Some(r);
                }
            }
            Err(_) => {}
        }
    }

    if aborted() {
        let mut m = machine
            .lock()
            .map_err(|e| AppError::CommandFailed(format!("State lock poisoned: {}", e)))?;
        m.transition(WizardAction::ReportError {
            message: "Scan cancelled".to_string(),
            user_message: "Scan cancelled.".to_string(),
            recoverable: true,
            recovery_action: Some(RecoveryAction::Retry),
        })?;
        return Ok(m.current.clone());
    }

    app.emit("scan-progress", ScanProgressPayload { step: 6, total_steps: 6, step_name: "complete".into(), percentage: 100 }).ok();

    match found {
        Some((mut card_type, mut card_data)) => {
            use crate::cards::types::Frequency;
            // T55xx enrichment
            let has_t55xx_block =
                card_type == CardType::T55xx || card_data.decoded.contains_key("t55xx_chipset");
            if has_t55xx_block {
                enrich_t55xx_data(&app, &port, &mut card_data).await;
            }
            // Static LF handling: serialize to dumps/<uid>.json
            if card_type.frequency() == Frequency::LF && card_type != CardType::T55xx {
                let dumps_dir = get_dumps_dir();
                let filename = format!("{}.json", card_data.uid);
                let dump_path = dumps_dir.join(&filename);
                if let Ok(json) = serde_json::to_string_pretty(&card_data) {
                    let _ = std::fs::write(&dump_path, json);
                    if dump_path.exists() {
                        card_data.dump_file = Some(dump_path.to_string_lossy().to_string());
                    }
                }
            }
            // Hitag2 / Paxton probe (LF) with decoded credential merge
            if card_type == CardType::Hitag {
                if let Ok(out) = connection::run_command(&app, &port, "lf hitag read --ht2 -k BDF5E846").await {
                    if let Some((ct, d)) = output_parser::parse_hitag_paxton_output(&out, "BDF5E846") {
                        if ct != CardType::Hitag2 {
                            card_type = CardType::PaxtonNet2;
                            card_data.subtype = Some("PaxtonNet2".to_string());
                            card_data.raw = d.raw;
                            card_data.uid = d.uid;
                            for (k, v) in d.decoded {
                                card_data.decoded.insert(k, v);
                            }
                        }
                    }
                }
                if card_type == CardType::Hitag {
                    if let Ok(out) = connection::run_command(&app, &port, "lf hitag read --ht2 -k 4D494B52").await {
                        if let Some((ct, d)) = output_parser::parse_hitag_paxton_output(&out, "4D494B52") {
                            if ct != CardType::Hitag2 {
                                card_type = CardType::PaxtonSwitch2;
                                card_data.subtype = Some("PaxtonSwitch2".to_string());
                                card_data.raw = d.raw;
                                card_data.uid = d.uid;
                                for (k, v) in d.decoded {
                                    card_data.decoded.insert(k, v);
                                }
                            }
                        }
                    }
                }
                if card_type == CardType::Hitag {
                    card_type = CardType::Hitag2;
                    card_data.subtype = Some("Hitag2".to_string());
                }
            }
            // HF enrichment
            if card_type.frequency() == Frequency::HF {
                enrich_hf_data(
                    &app,
                    &port,
                    &card_type,
                    &mut card_data,
                    hf14a_info.as_deref(),
                )
                .await;
                // MIFARE Classic subtype -> card_type resolution
                if card_type == CardType::MifareClassic1K || card_type == CardType::MifareClassic4K {
                    if let Some(sub) = card_data.subtype.clone() {
                        if sub == "Mini (320B)" {
                            card_type = CardType::MifareClassicMini;
                        } else if sub == "Plus 2K" {
                            card_type = CardType::MifareClassicPlus2K;
                        }
                    }
                }
                // iCLASS subtype
                if card_type == CardType::IClass {
                    if let Ok(out) = connection::run_command(&app, &port, command_builder::build_hf_iclass_info()).await {
                        let ct = output_parser::parse_hficlass_info_output(&out);
                        if ct == CardType::IClassSE {
                            card_type = CardType::IClassSE;
                            card_data.card_type = Some(CardType::IClassSE);
                            card_data.subtype = Some("iCLASS SE".to_string());
                        } else {
                            card_data.subtype = Some(ct.display_name().to_string());
                        }
                    }
                    // Authenticated read of Block 7 (AA1 debit key) → decode H10301 26-bit Wiegand.
                    // Best-effort: a failed read (Elite/SE keys) must not abort the scan.
                    if let Ok(blk7) = connection::run_command(&app, &port, "hf iclass rdbl --blk 7 -k AEA684A6DAB23278").await {
                        let re = regex::Regex::new(r"block\s+7/0x07\s*:\s*([0-9A-Fa-f\s]{23})").unwrap();
                        if let Some(caps) = re.captures(&blk7) {
                            let hex_bytes: Vec<u8> = caps[1]
                                .split_whitespace()
                                .filter_map(|b| u8::from_str_radix(b, 16).ok())
                                .collect();
                            if hex_bytes.len() == 8 {
                                let cred = u32::from_be_bytes([hex_bytes[4], hex_bytes[5], hex_bytes[6], hex_bytes[7]]);
                                let raw26 = cred & 0x03FF_FFFF;
                                let fc = (raw26 >> 17) & 0xFF;
                                let id = (raw26 >> 1) & 0xFFFF;
                                card_data.decoded.insert("facility_code".to_string(), fc.to_string());
                                card_data.decoded.insert("card_id".to_string(), id.to_string());
                                card_data.decoded.insert("wiegand_format".to_string(), "H10301 (26-bit)".to_string());
                            }
                        }
                    }
                }
                // DESFire subtype resolution
                if card_type == CardType::DESFire {
                    if let Ok(out) = connection::run_command(&app, &port, "hf mfdes info").await {
                        let lower = out.to_lowercase();
                        if lower.contains("ev3") {
                            card_data.subtype = Some("DESFire EV3".to_string());
                        } else if lower.contains("ev2") {
                            card_data.subtype = Some("DESFire EV2".to_string());
                        } else if lower.contains("ev1") {
                            card_data.subtype = Some("DESFire EV1".to_string());
                        } else {
                            card_data.subtype = Some("DESFire".to_string());
                        }
                    } else {
                        card_data.subtype = Some("DESFire".to_string());
                    }
                    card_data.can_write = false;
                    card_data.non_cloneable_reason = Some("DESFire write/clone not supported (AES/DES secured)".to_string());
                }
                // UL/NTAG auto-dump if unprotected
                if card_type == CardType::MifareUltralight || card_type == CardType::NTAG {
                    if let Ok(out) = connection::run_command(&app, &port, &format!("hf mfu dump -f {}", card_data.uid)).await {
                        let dumps_dir = get_dumps_dir();
                        if let Some(path_str) = output_parser::extract_dump_file_path(&out) {
                            let p = std::path::PathBuf::from(&path_str);
                            let canonical = if p.is_absolute() { p } else { dumps_dir.join(p) };
                            if canonical.exists() {
                                card_data.dump_file = Some(canonical.to_string_lossy().to_string());
                            }
                        } else {
                            let fallback = dumps_dir.join(format!("{}.bin", card_data.uid));
                            if fallback.exists() {
                                card_data.dump_file = Some(fallback.to_string_lossy().to_string());
                            }
                        }
                    }
                }
            }
            let caps = get_capabilities(&card_type);
            card_data.can_read = caps.can_read;
            card_data.can_write = caps.can_write;
            card_data.can_emulate = caps.can_emulate;
            if card_data.recommended_blank.is_none() {
                card_data.recommended_blank = Some(caps.recommended_blank);
            }
            if !caps.can_write {
                card_data.non_cloneable_reason = caps.write_reason.clone();
            }
            // Blank chip handling: a T55xx/EM4305 with no decoded credential payload.
            let is_blank_t55 = card_type == CardType::T55xx && (
                card_data.decoded.is_empty() ||
                card_data.decoded.get("blocks").map_or(false, |b| b.contains("none") || b.contains("blank"))
            );
            let is_blank_em = card_type == CardType::EM4305 && card_data.decoded.is_empty();

            if is_blank_t55 || is_blank_em {
                card_data.can_read = false;
                card_data.can_write = true;
                card_data.can_emulate = false;
                card_data.non_cloneable_reason = if card_type == CardType::T55xx {
                    Some("Blank T5577 chip — no credential payload to emulate or read.".to_string())
                } else {
                    Some("Blank EM4305 chip — no credential payload to emulate or read.".to_string())
                };
            }
            // The scan is over: blink the PM5 LED unless an interactive
            // session's client still has the port open. Fire and forget, it
            // cannot change the result.
            crate::probe::card_blink::on_card_found(&model, &port, session.is_active_on(&port));
            finish_scan(&machine, card_type, card_data)
        }
        None => {
            let mut m = machine
                .lock()
                .map_err(|e| AppError::CommandFailed(format!("State lock poisoned: {}", e)))?;
            m.transition(WizardAction::ReportError {
                message: "No card detected".to_string(),
                user_message: "No card found. Place the card on the reader and try again."
                    .to_string(),
                recoverable: true,
                recovery_action: Some(RecoveryAction::Retry),
            })?;
            Ok(m.current.clone())
        }
    }
}

#[tauri::command]
pub async fn cancel_scan(
    hf_state: State<'_, HfOperationState>,
) -> Result<(), AppError> {
    hf_state.abort.store(true, Ordering::SeqCst);
    // kill in-flight child
    let child = {
        let mut lock = hf_state.child.lock().map_err(|e| {
            AppError::CommandFailed(format!("HF state lock poisoned: {}", e))
        })?;
        lock.take()
    };
    if let Some(c) = child {
        let _ = c.kill();
    }
    // port release delay
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    Ok(())
}

// keep existing helpers below

/// Read a detected T55xx's functional config blocks (0-7) so the card can
/// actually be cloned onto a blank.
async fn enrich_t55xx_data(
    app: &AppHandle,
    port: &str,
    card_data: &mut crate::cards::types::CardData,
) {
    use crate::pm3::command_builder::T55XX_BLOCK_KEY_PREFIX;

    const BLOCKS: std::ops::Range<u8> = 0..8;
    let mut captured = 0u32;

    for block in BLOCKS {
        let cmd = match command_builder::build_t55xx_read(block) {
            Ok(c) => c,
            Err(_) => break,
        };

        let out = match connection::run_t55xx_memory_command(app, port, &cmd).await {
            Ok(o) => o,
            Err(_) => continue,
        };

        if let Some(hex) = output_parser::parse_t55xx_read_block(&out) {
            card_data
                .decoded
                .insert(format!("{}{}", T55XX_BLOCK_KEY_PREFIX, block), hex);
            captured += 1;
        }
    }

    if captured == 0 {
        card_data.decoded.insert(
            "blocks".to_string(),
            "none (blank or unprogrammed chip)".to_string(),
        );
    } else {
        card_data
            .decoded
            .insert("blocks".to_string(), captured.to_string());
    }
}

/// Which client commands the MIFARE Classic enrichment still needs.
#[derive(Debug, PartialEq, Eq)]
struct ClassicEnrichPlan {
    /// `hf 14a info` is run again. Not when the scan already has its output.
    run_14a_info: bool,
    /// The PRNG quality is read from the `hf 14a info` output.
    read_prng: bool,
    /// `hf mf info` is run for the magic card generation.
    run_mf_info: bool,
}

impl ClassicEnrichPlan {
    /// The commands, in the order they run (what the tests compare).
    #[cfg(test)]
    fn commands(&self) -> Vec<&'static str> {
        let mut commands = Vec::new();
        if self.run_14a_info {
            commands.push(command_builder::build_hf_14a_info());
        }
        if self.run_mf_info {
            commands.push(command_builder::build_hf_mf_info());
        }
        commands
    }
}

fn classic_enrich_plan(
    decoded: &std::collections::HashMap<String, String>,
    have_14a_info: bool,
) -> ClassicEnrichPlan {
    let read_prng = !decoded.contains_key("prng");
    ClassicEnrichPlan {
        run_14a_info: read_prng && !have_14a_info,
        read_prng,
        run_mf_info: !decoded.contains_key("magic"),
    }
}

/// PRNG quality ("WEAK", "HARD" or "STATIC") from `hf 14a info` output.
fn prng_from_14a_info(output: &str) -> Option<String> {
    let clean = output_parser::strip_ansi(output);
    regex::Regex::new(r"(?i)Prng\s+detection[\s.:]+(WEAK|HARD|STATIC)")
        .ok()
        .and_then(|re| re.captures(&clean))
        .map(|caps| caps[1].to_uppercase())
}

/// Enrich HF card data with protocol-specific info commands.
/// `hf14a_info` is the output of the scan's own `hf 14a info`, if it has one.
async fn enrich_hf_data(
    app: &AppHandle,
    port: &str,
    card_type: &CardType,
    card_data: &mut crate::cards::types::CardData,
    hf14a_info: Option<&str>,
) {
    match card_type {
        CardType::MifareClassic1K | CardType::MifareClassic4K => {
            // UID length subtype
            let uid_len = card_data.uid.chars().count();
            if uid_len == 14 {
                card_data.subtype = Some("7-byte UID".to_string());
            } else if uid_len == 8 {
                card_data.subtype = Some("4-byte UID".to_string());
            }
            // SAK inspection
            if let Some(sak) = card_data.decoded.get("sak").cloned().or_else(|| card_data.decoded.get("SAK").cloned()) {
                let sak_lower = sak.to_lowercase();
                if sak_lower.contains("09") {
                    card_data.subtype = Some("Mini (320B)".to_string());
                } else if sak_lower.contains("10") || sak_lower.contains("11") {
                    card_data.subtype = Some("Plus 2K".to_string());
                }
            }
            let plan = classic_enrich_plan(&card_data.decoded, hf14a_info.is_some());
            if plan.read_prng {
                let info_output = if plan.run_14a_info {
                    connection::run_command(app, port, command_builder::build_hf_14a_info())
                        .await
                        .ok()
                } else {
                    hf14a_info.map(str::to_string)
                };
                if let Some(prng) = info_output.as_deref().and_then(prng_from_14a_info) {
                    card_data.decoded.insert("prng".to_string(), prng);
                }
            }
            if plan.run_mf_info {
                if let Ok(mf_output) =
                    connection::run_command(app, port, command_builder::build_hf_mf_info()).await
                {
                    let clean = output_parser::strip_ansi(&mf_output);
                    if let Some(caps) = regex::Regex::new(r"(?i)(?:Magic|Gen(?:eration)?)\s*(?:capabilities)?[\s.:]*(?::[\s.]*)?(Gen\s*1[ab]?|CUID|USCUID|Gen\s*2|Gen\s*3|APDU|UFUID|GDM|Gen\s*4\s*(?:GTU|GDM)?|[Uu]ltimate)")
                        .ok()
                        .and_then(|re| re.captures(&clean))
                    {
                        card_data
                            .decoded
                            .insert("magic".to_string(), caps[1].to_string());
                    }
                }
            }
        }
        CardType::MifareUltralight | CardType::NTAG => {
            if let Ok(mfu_output) =
                connection::run_command(app, port, command_builder::build_hf_mfu_info()).await
            {
                let clean = output_parser::strip_ansi(&mfu_output);
                if let Some(caps) = regex::Regex::new(r"(?i)NTAG\s*(\d{3})")
                    .ok()
                    .and_then(|re| re.captures(&clean))
                {
                    card_data
                        .decoded
                        .insert("ntag_type".to_string(), format!("NTAG{}", &caps[1]));
                }
                if let Some(caps) =
                    regex::Regex::new(r"(?i)(?:MIFARE\s+)?Ultralight(?:\s+(EV1|C|Nano|AES))?")
                        .ok()
                        .and_then(|re| re.captures(&clean))
                {
                    if let Some(ul_variant) = caps.get(1) {
                        card_data.decoded.insert(
                            "ul_type".to_string(),
                            format!("Ultralight {}", ul_variant.as_str()),
                        );
                    } else if *card_type == CardType::MifareUltralight {
                        card_data.subtype = Some("Ultralight".to_string());
                        card_data
                            .decoded
                            .insert("ul_type".to_string(), "Standard Ultralight".to_string());
                    }
                }
            }
        }
        _ => {}
    }
}

/// Common finish: transition FSM to CardFound with detected card info.
fn finish_scan(
    machine: &Mutex<WizardMachine>,
    card_type: CardType,
    card_data: crate::cards::types::CardData,
) -> Result<WizardState, AppError> {
    let frequency = card_type.frequency();
    let cloneable = card_type.is_cloneable();
    let recommended_blank = card_type.recommended_blank();

    let mut m = machine
        .lock()
        .map_err(|e| AppError::CommandFailed(format!("State lock poisoned: {}", e)))?;
    m.transition(WizardAction::CardFound {
        frequency,
        card_type,
        card_data,
        cloneable,
        recommended_blank,
    })?;
    Ok(m.current.clone())
}


#[tauri::command]
pub async fn read_lf_memory_card(
    app: AppHandle,
    card_type: CardType,
    card_data: crate::cards::types::CardData,
    port: String,
    hf_state: State<'_, HfOperationState>,
) -> Result<String, AppError> {
    use crate::cards::types::Frequency;
    let uid = card_data.uid.clone();
    let dumps_dir = get_dumps_dir();

    // Static LF bypass: never run a physical read; return serialized dump.
    if card_type.frequency() == Frequency::LF
        && card_type != CardType::T55xx
        && card_type != CardType::EM4305
        && card_type != CardType::Hitag2
        && card_type != CardType::PaxtonNet2
        && card_type != CardType::PaxtonSwitch2
    {
        if let Some(df) = &card_data.dump_file {
            return Ok(df.clone());
        }
        let fallback = dumps_dir.join(format!("{}.json", uid));
        if fallback.exists() {
            return Ok(fallback.to_string_lossy().to_string());
        }
        return Err(AppError::CommandFailed("No serialized dump found".to_string()));
    }

    match card_type {
        CardType::T55xx => {
            let cmd = format!("lf t55xx dump -f {}", uid);
            let _ = connection::run_command(&app, &port, &cmd).await?;
            let dump_file = format!("{}.bin", uid);
            let path = dumps_dir.join(&dump_file);
            if path.exists() {
                Ok(path.to_string_lossy().to_string())
            } else {
                Err(AppError::CommandFailed("T55xx dump file not written".to_string()))
            }
        }
        CardType::EM4305 => {
            let cmd = format!("lf em 4x05 dump -f {}", uid);
            let _ = connection::run_command(&app, &port, &cmd).await?;
            let dump_file = format!("{}.bin", uid);
            let path = dumps_dir.join(&dump_file);
            if path.exists() {
                Ok(path.to_string_lossy().to_string())
            } else {
                Err(AppError::CommandFailed("EM4305 dump file not written".to_string()))
            }
        }
        CardType::PaxtonNet2 => {
            read_hitag_dump(&app, &port, "lf hitag read --ht2 -k BDF5E846", &uid, &dumps_dir).await
        }
        CardType::PaxtonSwitch2 => {
            read_hitag_dump(&app, &port, "lf hitag read --ht2 -k 4D494B52", &uid, &dumps_dir).await
        }
        CardType::Hitag2 => {
            read_hitag_dump(&app, &port, "lf hitag read --ht2", &uid, &dumps_dir).await
        }
        _ => Err(AppError::CommandFailed("Not an LF memory card".to_string())),
    }
}

/// Run a `lf hitag read --ht2 [-k <key>]` and serialize the recovered page
/// data into `dumps_dir/<uid>.bin`.
///
/// `lf hitag read` is stdout-only (no `-f` option), so the runner parses the
/// page table (`  <n>/0x<addr> | xx xx xx xx`) into a byte buffer and writes it
/// itself. If no page rows are present the raw stdout bytes are written instead
/// so a dump file always exists for the write/verify phases.
async fn read_hitag_dump(
    app: &AppHandle,
    port: &str,
    cmd: &str,
    uid: &str,
    dumps_dir: &std::path::Path,
) -> Result<String, AppError> {
    let output = connection::run_command(app, port, cmd).await?;

    let page_re = regex::Regex::new(r"(?m)^\s*\d+/0x[0-9A-Fa-f]+\s*\|\s*((?:[0-9A-Fa-f]{2}\s*)+)")
        .map_err(|e| AppError::CommandFailed(format!("Hitag2 page regex error: {}", e)))?;

    let mut bytes: Vec<u8> = Vec::new();
    for cap in page_re.captures_iter(&output) {
        for pair in cap[1].split_whitespace() {
            if let Ok(b) = u8::from_str_radix(pair, 16) {
                bytes.push(b);
            }
        }
    }

    let data = if bytes.is_empty() {
        output.into_bytes()
    } else {
        bytes
    };

    let path = dumps_dir.join(format!("{}.bin", uid));
    std::fs::write(&path, &data).map_err(|e| {
        AppError::CommandFailed(format!(
            "Failed to write Hitag2 dump '{}': {}",
            path.to_string_lossy(),
            e
        ))
    })?;

    Ok(path.to_string_lossy().to_string())
}


#[tauri::command]
pub async fn read_iclass_card(
    app: AppHandle,
    port: String,
    card_data: crate::cards::types::CardData,
    custom_key: Option<String>,
) -> Result<String, AppError> {
    let dumps_dir = get_dumps_dir();
    let uid = card_data.uid.clone();

    // Build key rotation list: custom key first (if provided), then standard dictionary
    let mut keys: Vec<String> = Vec::new();
    if let Some(ref k) = custom_key {
        if !k.trim().is_empty() {
            keys.push(format!("-k {}", k.trim()));
        }
    }
    keys.push("--ki 0".to_string());
    keys.push("-k AEA684A6DAB23278".to_string());
    keys.push("-k 2020666666668888".to_string());

    for k in &keys {
        let cmd = format!("hf iclass dump {}", k);
        if connection::run_command(&app, &port, &cmd).await.is_ok() {
            // verify dump file on disk
            for ext in ["bin", "json", "eml"] {
                let p = dumps_dir.join(format!("{}.{}", uid, ext));
                if p.exists() {
                    return Ok(p.to_string_lossy().to_string());
                }
            }
            return Ok(uid.clone());
        }
    }
    Err(AppError::CommandFailed("KeyRequired".to_string()))
}




#[tauri::command]
pub async fn scan_for_type(
    app: AppHandle,
    port: String,
    card_type: CardType,
    hf_state: State<'_, HfOperationState>,
) -> Result<crate::cards::types::CardData, AppError> {
    let dumps_dir = get_dumps_dir();
    let _ = std::fs::create_dir_all(&dumps_dir);
    hf_state.abort.store(false, std::sync::atomic::Ordering::SeqCst);

    let caps = get_capabilities(&card_type);
    let cmd = if caps.read_commands.is_empty() {
        match card_type.frequency() {
            crate::cards::types::Frequency::LF => "lf search".to_string(),
            crate::cards::types::Frequency::HF => "hf search".to_string(),
        }
    } else {
        caps.read_commands[0].clone()
    };

    let output = connection::run_command_streaming(&app, &port, &cmd, 15, &hf_state, |_| {}).await?;

    let mut card_data = match card_type.frequency() {
        crate::cards::types::Frequency::LF => {
            output_parser::parse_lf_search(&output).map(|(_, d)| d)
        }
        crate::cards::types::Frequency::HF => {
            output_parser::parse_hf_search(&output).map(|(_, d)| d)
        }
    }
    .ok_or_else(|| AppError::CommandFailed("Card not found".to_string()))?;

    card_data.can_read = caps.can_read;
    card_data.can_write = caps.can_write;
    card_data.can_emulate = caps.can_emulate;
    card_data.recommended_blank = Some(caps.recommended_blank);
    if card_data.non_cloneable_reason.is_none() {
        card_data.non_cloneable_reason = caps.write_reason.clone();
    }
    let _ = dumps_dir;
    Ok(card_data)
}

#[cfg(test)]
mod tests {
    use super::{classic_enrich_plan, prng_from_14a_info, ClassicEnrichPlan};
    use crate::pm3::{command_builder, output_parser};
    use std::collections::HashMap;

    /// Typical `hf 14a info` output of a MIFARE Classic 1K card.
    const CLASSIC_14A_INFO: &str = "\
[+]  UID: 3A 7F 21 9C\n\
[+] ATQA: 00 04\n\
[+]  SAK: 08 [2]\n\
[+] Possible types:\n\
[+]    MIFARE Classic 1K\n\
[=] proprietary non iso14443-4 card found, RATS not supported\n\
[+] Prng detection....... weak\n";

    /// The `hf` commands of a full scan of this card, in order: the scan's
    /// step 1 (the card is found by `hf 14a info`), then the enrichment.
    fn scan_commands(
        card_data_decoded: &HashMap<String, String>,
        step1_output: &str,
    ) -> Vec<&'static str> {
        let (_, data) =
            output_parser::parse_hf14a_info_output(step1_output).expect("step 1 finds the card");
        let mut decoded = data.decoded;
        decoded.extend(card_data_decoded.clone());
        let mut commands = vec![command_builder::build_hf_14a_info()];
        commands.extend(classic_enrich_plan(&decoded, true).commands());
        commands
    }

    #[test]
    fn a_classic_scan_runs_hf_14a_info_once() {
        let commands = scan_commands(&HashMap::new(), CLASSIC_14A_INFO);
        assert_eq!(commands, vec!["hf 14a info", "hf mf info"]);
    }

    #[test]
    fn the_enrichment_reuses_the_scan_output_for_the_prng() {
        let plan = classic_enrich_plan(&HashMap::new(), true);
        assert_eq!(
            plan,
            ClassicEnrichPlan {
                run_14a_info: false,
                read_prng: true,
                run_mf_info: true
            }
        );
        assert_eq!(
            prng_from_14a_info(CLASSIC_14A_INFO).as_deref(),
            Some("WEAK")
        );
    }

    #[test]
    fn without_the_scan_output_the_enrichment_runs_hf_14a_info_itself() {
        // Quick scan: the card came from `hf search`, step 1 never ran.
        let plan = classic_enrich_plan(&HashMap::new(), false);
        assert_eq!(plan.commands(), vec!["hf 14a info", "hf mf info"]);
    }

    #[test]
    fn known_values_are_not_read_again() {
        let mut decoded = HashMap::new();
        decoded.insert("prng".to_string(), "HARD".to_string());
        decoded.insert("magic".to_string(), "Gen 1a".to_string());
        let plan = classic_enrich_plan(&decoded, false);
        assert!(!plan.read_prng);
        assert!(plan.commands().is_empty());
    }

    #[test]
    fn no_prng_line_gives_no_value() {
        assert_eq!(prng_from_14a_info("[+]  UID: 3A 7F 21 9C\n"), None);
    }
}
