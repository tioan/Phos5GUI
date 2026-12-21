pub mod capabilities;
pub mod card_blink;
// Wireless ports (tcp:, ble:), macOS and Linux only.
#[cfg(unix)]
pub mod client_ng;
pub mod ng_protocol;
#[cfg(unix)]
pub mod transport;
