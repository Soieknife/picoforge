//! 设备发现以及 USB/CCID 传输层的实现。

use std::fmt;

use crate::error::PFError;
use crate::hal::types::FirmwareType;

#[cfg(any(target_os = "macos", test))]
mod hid_worker;

pub mod fido;
use fido::HidTransport;

pub mod pcsc;
use pcsc::PcscTransport;

pub mod ccid;
pub(crate) mod ctap;
mod ctap_ccid;
pub(crate) mod usb;

/// 已连接的设备句柄，可能基于 FIDO 或 Rescue 传输层。
pub enum DeviceHandle {
    /// 通过 CTAPHID（USB HID）连接。
    Fido(HidTransport),
    /// 通过 PC/SC（ISO 7816-4 APDU，Rescue/引导加载程序模式）连接。
    Rescue(PcscTransport),
}

impl fmt::Debug for DeviceHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fido(t) => f.debug_tuple("Fido").field(t).finish(),
            Self::Rescue(t) => f.debug_tuple("Rescue").field(&t.firmware_type).finish(),
        }
    }
}

/// 发现后提供给使用方的设备身份标识（不透明）。
#[derive(Debug)]
#[allow(dead_code)]
pub struct DeviceIdentity {
    /// USB 厂商 ID（Rescue/PC/SC 下为 0）。
    pub vid: u16,
    /// USB 产品 ID（Rescue/PC/SC 下为 0）。
    pub pid: u16,
    /// 便于阅读的产品名称。
    pub product_name: String,
    /// 检测到的固件类型（FIDO HID 在调用 GetInfo 前为未知）。
    pub firmware_type: FirmwareType,
}

impl DeviceHandle {
    /// 返回 Rescue 句柄的固件类型；对于 FIDO 则返回 `Unknown`。
    pub fn firmware_type(&self) -> FirmwareType {
        match self {
            Self::Fido(_) => FirmwareType::Unknown,
            Self::Rescue(t) => t.firmware_type.clone(),
        }
    }

    /// 提取内部的 FIDO 传输层，并消耗该句柄。
    #[allow(dead_code)]
    pub fn into_fido(self) -> Option<HidTransport> {
        match self {
            Self::Fido(t) => Some(t),
            _ => None,
        }
    }

    /// 先尝试通过 Rescue PC/SC 发现设备，若失败则回退到 FIDO HID。
    #[allow(dead_code)]
    pub fn discover() -> Result<(Self, DeviceIdentity), PFError> {
        match Self::try_rescue() {
            Ok(Some((handle, identity))) => {
                log::info!("已通过 Rescue PC/SC 传输层发现设备");
                return Ok((handle, identity));
            }
            Ok(None) => log::info!("未发现 Rescue PC/SC 设备"),
            Err(e) => log::warn!("Rescue PC/SC 发现设备失败：{}", e),
        }

        match Self::try_fido() {
            Ok(Some((handle, identity))) => {
                log::info!("已通过 FIDO HID 传输层发现设备");
                return Ok((handle, identity));
            }
            Ok(None) => log::info!("未发现 FIDO HID 设备"),
            Err(e) => log::warn!("FIDO HID 发现设备失败：{}", e),
        }

        Err(PFError::NoDevice)
    }

    /// 尝试通过 FIDO HID 传输层连接。
    pub fn try_fido() -> Result<Option<(Self, DeviceIdentity)>, PFError> {
        let transport = HidTransport::open()?;
        let identity = DeviceIdentity {
            vid: transport.vid,
            pid: transport.pid,
            product_name: transport.product_name.clone(),
            firmware_type: FirmwareType::Unknown,
        };
        Ok(Some((Self::Fido(transport), identity)))
    }

    /// 尝试通过 Rescue PC/SC 传输层连接。
    pub fn try_rescue() -> Result<Option<(Self, DeviceIdentity)>, PFError> {
        match PcscTransport::open() {
            Ok(transport) => {
                let identity = DeviceIdentity {
                    vid: 0,
                    pid: 0,
                    product_name: "Rescue 设备".into(),
                    firmware_type: transport.firmware_type.clone(),
                };
                Ok(Some((Self::Rescue(transport), identity)))
            }
            Err(PFError::NoDevice) => Ok(None),
            Err(e) => Err(e),
        }
    }
}
