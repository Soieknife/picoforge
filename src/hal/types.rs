//! FIDO 与 Rescue 设备通信的共享数据类型。

#![allow(unused)]

use serde::{Deserialize, Serialize};
use std::fmt;

// ── 应用层类型 ───────────────────────────────────────────────────────────────

/// 保存当前会话设备信息的内部应用状态。
struct PForgeState {
    device_info: DeviceInfo,
}

/// 固件上报的基本设备标识和闪存使用情况。
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInfo {
    pub serial: String,
    pub flash_used: Option<u32>,
    pub flash_total: Option<u32>,
    pub firmware_version: String,
    /// 有描述符时的 USB bcdDevice。RS-Key 的真实构建 ID，区别于模拟的 CTAP `firmware_version`。
    #[serde(default)]
    pub bcd_device: Option<u16>,
    /// USB 制造商字符串，从 HID 或连接的 PC/SC 读卡器读取。仅用于显示；RS-Key 根据有效 VID 派生其默认值。
    #[serde(default)]
    pub manufacturer: Option<String>,
    /// KV 文件系统中存储的对象数量（RS-Key rescue FlashInfo）。
    #[serde(default)]
    pub flash_files: Option<u32>,
    /// 来自 RS-Key rescue FlashInfo 的板载闪存总大小（字节），区别于 KV 分区大小。
    #[serde(default)]
    pub flash_chip_size: Option<u32>,
}

/// 完整设备配置（USB 描述符、LED、触摸、加密选项）。
#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AppConfig {
    pub vid: String,
    pub pid: String,
    pub product_name: String,
    /// USB iManufacturer 覆盖值（phy 标签 0x0F）。空值 = 由 VID 派生的默认值（Yubico VID → "Yubico"，否则为构建时的制造商常量）。
    #[serde(default)]
    pub manufacturer_name: String,
    /// USB iManufacturer 覆盖值（phy 标签 0x0F）；空值使用由 VID 派生的默认值。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub led_gpio: Option<u8>,
    /// 全局 LED 亮度上限。`None` = 无 phy 覆盖值（固件默认）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub led_brightness: Option<u8>,
    /// 触摸按键按下超时时间（秒）。`None` = 无 phy 覆盖值；此时固件使用其内置默认值（30 秒），`0` 含义相同。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub touch_timeout: Option<u8>,
    /// LED 驱动类型标识符（例如 PWM 直驱与外部驱动）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub led_driver: Option<u8>,
    pub led_dimmable: bool,
    pub power_cycle_on_reset: bool,
    /// 设置后，LED 在触摸/处理状态下保持常亮（而非闪烁）。
    pub led_steady: bool,
    pub enable_secp256k1: bool,
    /// 固件支持的原始（未包装）曲线标识符的位掩码。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_curves_mask: Option<u32>,
    /// 状态切换期间 LED 颜色依次变化的顺序。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub led_order: Option<u8>,
    /// 已启用的 USB 接口端点的位掩码。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled_usb_itf: Option<u8>,
    /// 设备上独立 LED 的数量。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub led_num: Option<u8>,
    /// 启动时解析出的有效 phy 值，通过 CONFIG_READ 键 2 上报（RS-Key 0x0852+）；`None` = 未上报。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_led_gpio: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_led_driver: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_touch_timeout: Option<u8>,
}

/// 部分配置更新；`None` 字段在设备上保持不变。
#[derive(Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct AppConfigInput {
    pub vid: Option<String>,
    pub pid: Option<String>,
    pub product_name: Option<String>,
    pub manufacturer_name: Option<String>,
    pub led_gpio: Option<u8>,
    pub led_brightness: Option<u8>,
    pub touch_timeout: Option<u8>,
    pub led_driver: Option<u8>,
    pub led_dimmable: Option<bool>,
    pub power_cycle_on_reset: Option<bool>,
    pub led_steady: Option<bool>,
    pub enable_secp256k1: Option<bool>,
    pub raw_curves_mask: Option<u32>,
    pub led_order: Option<u8>,
    pub enabled_usb_itf: Option<u8>,
    pub led_num: Option<u8>,
}

/// 设备信息、配置和安全状态的聚合快照。
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FullDeviceStatus {
    /// 基本设备标识和闪存使用情况。
    pub info: DeviceInfo,
    /// 完整设备配置（USB 描述符、LED、触摸、加密）。
    pub config: AppConfig,
    /// 设备上是否启用了安全启动。
    pub secure_boot: bool,
    /// 设备的安全配置是否已锁定（重置前只读）。
    pub secure_lock: bool,
    /// 最后一次成功通信所使用的协议通道。
    pub method: DeviceMethod,
    /// 检测到的固件变体。
    pub firmware_type: FirmwareType,
}

/// 与设备通信使用的协议通道。
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum DeviceMethod {
    /// 在选定的 HID 或 CCID 绑定上发送的 CTAP 命令。
    #[serde(rename = "FIDO")]
    Fido,
    /// 通过 PC/SC rescue 通道通信（ISO 7816-4 APDU）。
    Rescue,
}

/// 可识别的固件变体。在应用程序中控制 UI 功能、连接方法和兼容性检查。
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
pub enum FirmwareType {
    /// 基于 Pol Henarejos 的 pico-fido / pico-keys-sdk 的固件。
    PicoFido,
    /// TheMaxMur 的 RS-Key 固件（SDK 5.x+）。
    RSKey,
    /// LibreKeys LK-ONE（pico-fido 分支，与 pico-fido 使用相同的 AAGUID）。
    LkOne,
    /// 无法识别或未检测到的固件。
    #[default]
    Unknown,
}

impl fmt::Display for FirmwareType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PicoFido => write!(f, "pico-fido"),
            Self::RSKey => write!(f, "RS-Key"),
            Self::LkOne => write!(f, "LK-ONE"),
            Self::Unknown => write!(f, "未知"),
        }
    }
}

// ── Rescue (PC/SC) 类型 ─────────────────────────────────────────────────────

/// 来自 Vendor/LED applet 的 LED 状态配置：每种设备状态对应一组 `(颜色, 亮度)`。
#[derive(Serialize, Debug, Default, Clone, PartialEq)]
pub struct LedStatusConfig {
    /// LED 是保持常亮（true）还是闪烁（false）。
    pub steady: bool,
    /// 按设备状态索引的 `(颜色, 亮度)` 固定数组：空闲、处理中、触摸、启动。
    pub statuses: [(u8, u8); 4],
}

/// 来自 Management applet 的 USB 应用端点位掩码：支持的和已启用的 applet。
#[derive(Serialize, Debug, Default, Clone, PartialEq)]
pub struct ManagementAppConfig {
    pub usb_supported: u16,
    pub usb_enabled: u16,
}

// ── FIDO2 类型 ──────────────────────────────────────────────────────────────

/// 来自 CTAP2 GetInfo 的认证器元数据。
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FidoDeviceInfo {
    /// 认证器上报的受支持 CTAP 版本。
    pub versions: Vec<String>,
    /// 支持的 CTAP 扩展。
    pub extensions: Vec<String>,
    /// 认证器 Attestation GUID（十六进制编码、大写、无连字符）。
    pub aaguid: String,
    /// 来自 `authenticatorGetInfo` 的认证器选项映射。
    pub options: std::collections::HashMap<String, bool>,
    pub max_msg_size: i128,
    /// 支持的 PIN/UV 协议版本。
    pub pin_protocols: Vec<u32>,
    pub remaining_discoverable_credentials: Option<i128>,
    pub min_pin_length: i128,
    /// 认证器上报的固件版本（可能与 HAL 解析出的版本不同）。
    pub firmware_version: String,
    /// 支持的供应商配置命令（可读名称），从 CTAP GetInfo 解析。
    pub vendor_config_commands: Vec<String>,
    /// 固件将设备认证信息与供应商命令分开暴露时的设备认证信息。
    pub certifications: std::collections::HashMap<String, bool>,
    pub max_credential_count_in_list: Option<i128>,
    pub max_credential_id_length: Option<i128>,
    /// 支持的 COSE 算法显示名称列表。
    pub algorithms: Vec<String>,
    pub max_serialized_large_blob_array: Option<i128>,
    pub force_pin_change: Option<bool>,
    pub max_cred_blob_length: Option<i128>,
}

/// 设备上存储的一条 FIDO2 凭据。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredCredential {
    pub rp_id: String,
    pub rp_name: String,
    pub user_name: String,
    pub user_display_name: String,
    pub user_id: String,
    pub credential_id: String,
}

// ── 常量 ─────────────────────────────────────────────────────────────────────

/// 重新导出曲线位标志，供 UI 组件使用。
pub use crate::hal::rescue::constants::RescueCurves;

/// 分配给 RS-Key 硬件的 AAGUID。
pub const RSKEY_AAGUID: &str = "2479C7BF6B3056839EC80E8171A918B7";
/// 分配给 Pico-Fido 硬件的 AAGUID。
pub const PICOFIDO_AAGUID: &str = "89FB94B706C936739B7E30526D968145";
/// 分配给 LibreKeys LK-ONE 硬件的 AAGUID（与 pico-fido 分支相同）。
pub const LKONE_AAGUID: &str = "89FB94B706C936739B7E30526D968145";
/// 由 OpenMoko 分配的 LibreKeys USB VID:PID。
pub const LKONE_VID: u16 = 0x1D50;
pub const LKONE_PID: u16 = 0x619B;
