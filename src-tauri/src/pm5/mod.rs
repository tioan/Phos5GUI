// BWM Wi-Fi setup and BLE pairing, macOS and Linux only.
#[cfg(unix)]
pub mod ble_pairing;
pub mod bwm;
pub mod capabilities;
pub mod cep;
pub mod commands;
pub mod device;
pub mod firmware;
pub mod fpga;
pub mod hardware;
pub mod rgb_power;
pub mod update_pipeline;
pub mod version;
#[cfg(unix)]
pub mod wifi;
