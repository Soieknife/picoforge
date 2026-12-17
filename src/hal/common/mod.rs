//! 共享的 COSE 常量、固件版本解析与 LED 状态辅助工具。

pub mod cose;
pub mod led;
pub mod version;

pub use led::parse_led_block;
pub use version::FirmwareVersion;
