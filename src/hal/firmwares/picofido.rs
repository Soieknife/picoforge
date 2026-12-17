//! pico-fido 固件能力配置。

use crate::hal::common::FirmwareVersion;
use crate::hal::firmwares::FirmwareTrait;
use crate::hal::types::FirmwareType;

/// pico-fido / pico-keys-sdk 设备的固件实现。
#[derive(Debug, Clone)]
pub struct PicoFidoFirmware {
    version: FirmwareVersion,
    /// 设备是否对旧版 VendorPrototype 0xFF 探测（PicoForge CONFIG_PHY_* 命令）作出了肯定响应。
    has_legacy_vendor: bool,
}

impl PicoFidoFirmware {
    /// 创建一个新的 pico-fido 固件状态，不设置旧版厂商标志。
    pub fn new(version: FirmwareVersion) -> Self {
        Self {
            version,
            has_legacy_vendor: false,
        }
    }

    pub fn with_legacy_vendor(mut self, legacy: bool) -> Self {
        self.has_legacy_vendor = legacy;
        self
    }
}

impl FirmwareTrait for PicoFidoFirmware {
    fn firmware_type(&self) -> FirmwareType {
        FirmwareType::PicoFido
    }

    fn version(&self) -> &FirmwareVersion {
        &self.version
    }

    fn supports_legacy_fido_hardware_config(&self) -> bool {
        self.has_legacy_vendor
            || self.version.major < 7
            || (self.version.major == 7 && self.version.minor <= 2)
    }

    fn supports_fido_config_write(&self) -> bool {
        self.has_legacy_vendor || self.version.major >= 7
    }

    fn supports_rs_key_vendor_command(&self) -> bool {
        false
    }

    fn supports_rescue_channel(&self) -> bool {
        true
    }
}
