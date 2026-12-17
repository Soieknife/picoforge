//! 用于硬件配置、状态和设备控制的 Rescue applet 客户端。

pub mod constants;
pub mod ops;

use crate::error::PFError;
use crate::hal::transport::pcsc::PcscTransport;
use crate::hal::types::*;
use ops::RescueOperations;

/// 通过 Rescue applet 读取完整设备状态（PC/SC 传输层）。
pub fn read_device_details() -> Result<FullDeviceStatus, PFError> {
    PcscTransport::open()?.read_device_details()
}

/// 通过 Rescue applet 向设备写入 PHY 配置。
pub fn write_config(config: AppConfigInput) -> Result<String, PFError> {
    PcscTransport::open()?.write_config(config)
}

/// 通过 Rescue applet 重启设备（正常模式或 BOOTSEL 模式）。
pub fn reboot_device(to_bootsel: bool) -> Result<String, PFError> {
    PcscTransport::open()?.reboot_device(to_bootsel)
}

/// 通过 Rescue applet 启用或锁定安全启动。
pub fn enable_secure_boot(lock: bool) -> Result<String, PFError> {
    PcscTransport::open()?.enable_secure_boot(lock)
}

/// 从厂商 LED applet 读取 LED 状态配置（仅 RS-Key）。
pub fn read_led_config() -> Result<LedStatusConfig, PFError> {
    PcscTransport::open_with_aid(constants::VENDOR_LED_AID)?.read_led_config()
}

/// 通过厂商 LED applet 写入单个 LED 状态（颜色 + 亮度）（仅 RS-Key）。
pub fn write_led_status(
    status: u8,
    color: u8,
    brightness: u8,
    steady: bool,
) -> Result<String, PFError> {
    PcscTransport::open_with_aid(constants::VENDOR_LED_AID)?
        .write_led_status(status, color, brightness, steady)
}

/// 从 Management applet 读取 USB 接口配置（仅 RS-Key）。
pub fn read_management_config() -> Result<ManagementAppConfig, PFError> {
    PcscTransport::open_with_aid(constants::MANAGEMENT_AID)?.read_management_config()
}

/// 向 Management applet 写入 USB 接口启用掩码（仅 RS-Key）。
pub fn write_management_config(enabled_mask: u16) -> Result<String, PFError> {
    PcscTransport::open_with_aid(constants::MANAGEMENT_AID)?.write_management_config(enabled_mask)
}
