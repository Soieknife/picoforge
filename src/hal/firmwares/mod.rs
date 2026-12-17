#![allow(dead_code)]

//! 固件类型抽象层与各固件的能力门控。

pub mod applets;
pub mod picofido;
pub mod rskey;

pub use picofido::*;
pub use rskey::*;

use crate::hal::common::FirmwareVersion;
use crate::hal::types::*;

/// 封装具体固件实现的分发枚举。
#[derive(Debug, Clone)]
pub enum AnyFirmware {
    PicoFido(PicoFidoFirmware),
    RSKey(RSKeyFirmware),
}

/// 各固件变体的能力门控。
pub trait FirmwareTrait {
    fn firmware_type(&self) -> FirmwareType;
    fn version(&self) -> &FirmwareVersion;
    fn major_minor(&self) -> (u16, u16) {
        (self.version().major, self.version().minor)
    }
    fn version_str(&self) -> &str {
        &self.version().raw
    }

    /// 固件是否接受旧版 FIDO 硬件配置命令。
    fn supports_legacy_fido_hardware_config(&self) -> bool;
    /// 固件是否接受 FIDO 配置写入。
    fn supports_fido_config_write(&self) -> bool;
    /// 是否提供 RS-Key 专用的厂商命令。
    fn supports_rs_key_vendor_command(&self) -> bool;
    /// 是否可以激活 PC/SC 恢复通道。
    fn supports_rescue_channel(&self) -> bool;
}

impl AnyFirmware {
    /// 根据认证器的 AAGUID 十六进制字符串检测固件类型。
    pub fn detect_by_aaguid(aaguid: &str) -> FirmwareType {
        if aaguid == crate::hal::types::RSKEY_AAGUID {
            FirmwareType::RSKey
        } else if aaguid == crate::hal::types::PICOFIDO_AAGUID
            || aaguid == crate::hal::types::LKONE_AAGUID
        {
            FirmwareType::PicoFido
        } else {
            FirmwareType::Unknown
        }
    }

    /// 根据已知的固件类型和版本字符串构造 `AnyFirmware`。
    pub fn new(firmware_variant: FirmwareType, version: &str) -> Self {
        let firmware_version = FirmwareVersion::parse(version).unwrap_or_default();
        match firmware_variant {
            FirmwareType::PicoFido => Self::PicoFido(PicoFidoFirmware::new(firmware_version)),
            FirmwareType::RSKey => Self::RSKey(RSKeyFirmware::new(firmware_version)),
            FirmwareType::LkOne | FirmwareType::Unknown => {
                Self::PicoFido(PicoFidoFirmware::new(firmware_version))
            }
        }
    }

    /// 为 pico-fido 构造一个带显式旧版厂商标志的 `AnyFirmware`。
    pub fn new_with_legacy(
        firmware_variant: FirmwareType,
        version: &str,
        has_legacy_vendor: bool,
    ) -> Self {
        let firmware_version = FirmwareVersion::parse(version).unwrap_or_default();
        match firmware_variant {
            FirmwareType::PicoFido => Self::PicoFido(
                PicoFidoFirmware::new(firmware_version).with_legacy_vendor(has_legacy_vendor),
            ),
            FirmwareType::RSKey => Self::RSKey(RSKeyFirmware::new(firmware_version)),
            FirmwareType::LkOne | FirmwareType::Unknown => {
                Self::PicoFido(PicoFidoFirmware::new(firmware_version))
            }
        }
    }

    /// 委托给内部固件的版本。
    pub fn version(&self) -> &FirmwareVersion {
        match self {
            Self::PicoFido(fw) => fw.version(),
            Self::RSKey(fw) => fw.version(),
        }
    }

    /// 返回内部固件的具体 [`FirmwareType`]。
    pub fn firmware_type(&self) -> FirmwareType {
        match self {
            Self::PicoFido(_) => FirmwareType::PicoFido,
            Self::RSKey(_) => FirmwareType::RSKey,
        }
    }

    /// 内部固件是否支持旧版 FIDO 硬件配置命令。
    pub fn supports_legacy_fido_hardware_config(&self) -> bool {
        match self {
            Self::PicoFido(fw) => fw.supports_legacy_fido_hardware_config(),
            Self::RSKey(fw) => fw.supports_legacy_fido_hardware_config(),
        }
    }

    /// 内部固件是否支持 FIDO 配置写入。
    pub fn supports_fido_config_write(&self) -> bool {
        match self {
            Self::PicoFido(fw) => fw.supports_fido_config_write(),
            Self::RSKey(fw) => fw.supports_fido_config_write(),
        }
    }

    /// 内部固件是否支持新式（v7.2 之后）FIDO 硬件配置路径。
    pub fn supports_new_fido_hardware_config(&self) -> bool {
        match self {
            Self::PicoFido(fw) => !fw.supports_legacy_fido_hardware_config(),
            Self::RSKey(_) => false,
        }
    }

    /// 内部固件是否提供 RS-Key 专用的厂商命令。
    pub fn supports_rs_key_vendor_command(&self) -> bool {
        match self {
            Self::PicoFido(_) => false,
            Self::RSKey(fw) => fw.supports_rs_key_vendor_command(),
        }
    }

    /// 内部固件是否可以使用 PC/SC 恢复通道。
    pub fn supports_rescue_channel(&self) -> bool {
        match self {
            Self::PicoFido(_) => true,
            Self::RSKey(_) => true,
        }
    }
}
