pub mod capabilities;
pub mod card_blink;
pub mod ng_protocol;
// Wireless ports (tcp:), macOS and Linux only.
#[cfg(unix)]
pub mod transport;
