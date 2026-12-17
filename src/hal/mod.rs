//! 硬件抽象层，用于 FIDO HID、Rescue APDU 和 CCID applet。

pub mod apdu;
pub mod applets;
pub mod common;
pub mod fido;
pub mod firmwares;
pub mod io;
pub mod offboard;
pub mod rescue;
pub mod transport;
pub mod types;
