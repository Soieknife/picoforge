//! pico-fido 与 RS-Key 的 Rescue 及厂商 applet 协议常量。
#![allow(unused)]

// use serde::{Deserialize, Serialize};
// use std::fmt;

// --- 1. ISO 7816-4 标准常量 ---

/// 标准命令的 ISO 7816-4 类字节（CLA）。
pub const APDU_CLA_ISO: u8 = 0x00;

/// 专有命令的 ISO 7816-4 类字节（CLA）。
pub const APDU_CLA_PROPRIETARY: u8 = 0x80;

/// ISO 7816-4 SELECT 指令字节（INS）。
pub const APDU_INS_SELECT: u8 = 0xA4;

/// SELECT P1 参数：按 DF 名称（Application Identifier，应用标识符）选择。
pub const APDU_P1_SELECT_BY_DF_NAME: u8 = 0x04;

/// SELECT P2 参数：返回文件控制信息（FCI）。
pub const APDU_P2_RETURN_FCI: u8 = 0x04;

/// 命令成功执行时的 ISO 7816-4 状态字。
pub const SW_SUCCESS: [u8; 2] = [0x90, 0x00];

// --- 2. Rescue applet 常量 ---

/// Rescue applet 应用标识符（AID）。
pub const RESCUE_AID: &[u8] = &[0xA0, 0x58, 0x3F, 0xC1, 0x9B, 0x7E, 0x4F, 0x21];

/// Rescue applet 指令码。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RescueInstruction {
    /// 密码学操作：签名数据、获取公钥、上传证书。
    KeyDevSign = 0x10,

    /// 将硬件配置写入闪存。
    Write = 0x1C,

    /// 锁定或解锁设备访问（仅 pico-fido，不适用于 RS-Key）。
    Secure = 0x1D,

    /// 从闪存读取硬件配置。
    Read = 0x1E,

    /// 重启设备。
    Reboot = 0x1F,
}

/// `RescueInstruction::Read`（0x1E）的 P1 参数。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadParam {
    /// 读取完整 PHY 配置（VID/PID、LED 设置、曲线等）。
    PhyConfig = 0x01,

    /// 读取闪存信息（大小、已用、空闲）。
    FlashInfo = 0x02,

    /// 读取安全启动状态和验证结果。
    SecureBootStatus = 0x03,
}

/// `RescueInstruction::Write`（0x1C）的 P1 参数。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteParam {
    /// 写入完整 PHY 配置（VID/PID、LED 设置、曲线等）。
    PhyConfig = 0x01,
}

/// `RescueInstruction::KeyDevSign`（0x10）的 P1 参数。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignParam {
    /// 使用设备的证明密钥签名数据。
    SignData = 0x01,

    /// 获取设备的证明公钥。
    GetPublicKey = 0x02,

    /// 上传证明密钥的证书。
    UploadCert = 0x03,
}

/// `RescueInstruction::Reboot`（0x1F）的 P1 参数。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RebootParam {
    /// 正常重启：重新启动当前固件。
    Normal = 0x00,

    /// BOOTSEL 重启：进入 RP2040 引导加载程序以更新固件。
    Bootsel = 0x01,
}

/// `RescueInstruction::Secure`（0x1D）的 P2 参数。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SecureLockParam {
    /// 解锁设备：允许 PHY 配置命令。
    #[default]
    Unlock = 0x00,

    /// 锁定设备：拒绝 PHY 配置命令。
    Lock = 0x01,
}

/// APDU 命令未使用 P2 时的默认值。
pub const P2_UNUSED: u8 = 0x00;

// --- 3. PHY 配置标签与标志 ---

/// PHY 配置标签标识符。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhyTag {
    /// USB 厂商 ID 和产品 ID。
    VidPid = 0x00,

    /// LED GPIO 引脚配置。
    LedGpio = 0x04,

    /// LED 亮度等级。
    LedBrightness = 0x05,

    /// 设备配置选项（位标志）。
    Opts = 0x06,

    /// 触摸存在检测超时。
    PresenceTimeout = 0x08,

    /// USB 产品字符串。
    UsbProduct = 0x09,

    /// 已启用的密码学曲线（位标志）。
    Curves = 0x0A,

    /// 已启用的 USB 接口（位标志）。
    EnabledUsbItf = 0x0B,

    /// LED 驱动器类型。
    LedDriver = 0x0C,

    /// RGB LED 的颜色顺序。
    LedOrder = 0x0D,

    /// 设备上的 LED 数量（RS-Key 扩展）。
    LedNum = 0x0E,
    /// USB iManufacturer 字符串（以空字符结尾），RS-Key 扩展。
    UsbManufacturer = 0x0F,
}

impl PhyTag {
    /// 将原始 u8 值转换为 PhyTag 枚举变体。
    pub fn from_u8(tag_value: u8) -> Option<Self> {
        match tag_value {
            0x00 => Some(Self::VidPid),
            0x04 => Some(Self::LedGpio),
            0x05 => Some(Self::LedBrightness),
            0x06 => Some(Self::Opts),
            0x08 => Some(Self::PresenceTimeout),
            0x09 => Some(Self::UsbProduct),
            0x0A => Some(Self::Curves),
            0x0B => Some(Self::EnabledUsbItf),
            0x0C => Some(Self::LedDriver),
            0x0D => Some(Self::LedOrder),
            0x0E => Some(Self::LedNum),
            0x0F => Some(Self::UsbManufacturer),
            _ => None,
        }
    }
}

/// 设备配置选项位标志。
bitflags::bitflags! {
    pub struct RescueOptions: u16 {
        /// 支持 Windows 兼容 ID（WCID）。
        const WCID = 0x01;

        /// LED 支持调光（PWM 控制）。
        const LED_DIMMABLE = 0x02;

        /// 在重置期间禁用已配置的断电重启行为。
        const DISABLE_POWER_RESET = 0x04;

        /// LED 保持常亮（不闪烁）。
        const LED_STEADY = 0x08;
    }
}

/// 已启用的密码学曲线位标志。
bitflags::bitflags! {
    pub struct RescueCurves: u32 {
        /// SECP256R1 曲线（NIST P-256）。
        const SECP256R1 = 0x01;
        /// SECP384R1 曲线（NIST P-384）。
        const SECP384R1 = 0x02;
        /// SECP521R1 曲线（NIST P-521）。
        const SECP521R1 = 0x04;
        /// SECP256K1 曲线（比特币/以太坊）。
        const SECP256K1 = 0x08;
        /// BrainpoolP256R1 曲线。
        const BP256R1 = 0x10;
        /// BrainpoolP384R1 曲线。
        const BP384R1 = 0x20;
        /// BrainpoolP512R1 曲线。
        const BP512R1 = 0x40;
        /// Ed25519 曲线。
        const ED25519 = 0x80;
        /// Ed448 曲线。
        const ED448 = 0x100;
        /// Curve25519（X25519 密钥交换）。
        const CURVE25519 = 0x200;
        /// Curve448（X448 密钥交换）。
        const CURVE448 = 0x400;
    }
}

/// 已启用的 USB 接口位标志。
bitflags::bitflags! {
    pub struct UsbInterfaces: u8 {
        /// CCID 接口（智能卡读卡器）。
        const CCID = 0x01;

        /// WCID 接口（Windows 兼容 ID）。
        const WCID = 0x02;

        /// HID 接口（FIDO2/CTAP2）。
        const HID = 0x04;

        /// 键盘接口（HID 键盘）。
        const KB = 0x08;

        /// LWIP 接口（TCP/IP 协议栈）。
        const LWIP = 0x10;
    }
}

// --- 4. 厂商/LED applet（RS-Key 专用）---

/// 厂商 LED applet 应用标识符（AID）。
pub const VENDOR_LED_AID: &[u8] = &[0xF0, 0x00, 0x00, 0x00, 0x01];

/// 厂商 LED applet 指令码。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VendorLedInstruction {
    /// 为特定状态指示灯设置 LED 颜色。
    SetLed = 0x10,

    /// 获取状态指示灯当前的 LED 颜色。
    GetLed = 0x11,
}

/// 厂商 LED applet 的 LED 颜色定义。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedColor {
    /// LED 熄灭（无光）。
    Off = 0,

    /// 红色 LED。
    Red = 1,

    /// 绿色 LED。
    Green = 2,

    /// 蓝色 LED。
    Blue = 3,

    /// 黄色 LED（红 + 绿）。
    Yellow = 4,

    /// 品红色 LED（红 + 蓝）。
    Magenta = 5,

    /// 青色 LED（绿 + 蓝）。
    Cyan = 6,

    /// 白色 LED（红 + 绿 + 蓝）。
    White = 7,
}

impl LedColor {
    /// 将原始 u8 值转换为 LedColor 枚举变体。
    pub fn from_u8(color_value: u8) -> Option<Self> {
        match color_value {
            0 => Some(Self::Off),
            1 => Some(Self::Red),
            2 => Some(Self::Green),
            3 => Some(Self::Blue),
            4 => Some(Self::Yellow),
            5 => Some(Self::Magenta),
            6 => Some(Self::Cyan),
            7 => Some(Self::White),
            _ => None,
        }
    }

    /// 获取该颜色便于阅读的标签。
    pub fn label(&self) -> &'static str {
        match self {
            Self::Off => "关闭",
            Self::Red => "红色",
            Self::Green => "绿色",
            Self::Blue => "蓝色",
            Self::Yellow => "黄色",
            Self::Magenta => "品红",
            Self::Cyan => "青色",
            Self::White => "白色",
        }
    }

    /// 获取所有可用的 LED 颜色。
    pub fn all() -> &'static [Self] {
        &[
            Self::Off,
            Self::Red,
            Self::Green,
            Self::Blue,
            Self::Yellow,
            Self::Magenta,
            Self::Cyan,
            Self::White,
        ]
    }
}

/// LED 状态指示灯定义。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedStatus {
    /// 空闲状态：设备正在等待用户交互。
    Idle = 0,

    /// 处理状态：设备正在执行操作。
    Processing = 1,

    /// 需要触摸：设备正在等待用户触摸。
    Touch = 2,

    /// 启动状态：设备正在启动。
    Boot = 3,
}

impl LedStatus {
    /// 获取该状态便于阅读的标签。
    pub fn label(&self) -> &'static str {
        match self {
            Self::Idle => "空闲",
            Self::Processing => "处理中",
            Self::Touch => "触摸",
            Self::Boot => "启动",
        }
    }

    /// 获取所有可用的 LED 状态。
    pub fn all() -> &'static [Self] {
        &[Self::Idle, Self::Processing, Self::Touch, Self::Boot]
    }
}

// --- 5. Management applet（Yubico 兼容，RS-Key）---

/// Management applet 应用标识符（AID）。
pub const MANAGEMENT_AID: &[u8] = &[0xA0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17];

/// Management applet 指令码。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagementInstruction {
    /// 读取设备配置。
    ReadConfig = 0x1D,

    /// 写入设备配置。
    WriteConfig = 0x1C,
}

/// USB 支持标志的 TLV Tag。
pub const MGMT_TAG_USB_SUPPORTED: u8 = 0x01;

/// 设备序列号的 TLV Tag。
pub const MGMT_TAG_SERIAL: u8 = 0x02;

/// 已启用 USB 接口的 TLV Tag。
pub const MGMT_TAG_USB_ENABLED: u8 = 0x03;

/// 设备外形规格的 TLV Tag。
pub const MGMT_TAG_FORM_FACTOR: u8 = 0x04;

/// 固件版本的 TLV Tag。
pub const MGMT_TAG_VERSION: u8 = 0x05;

/// 设备标志的 TLV Tag。
pub const MGMT_TAG_DEVICE_FLAGS: u8 = 0x08;

/// 配置锁定状态的 TLV Tag。
pub const MGMT_TAG_CONFIG_LOCK: u8 = 0x0A;

/// USB 能力：OTP（一次性密码）接口。
pub const USB_CAP_OTP: u16 = 0x0001;

/// USB 能力：U2F（通用第二因素）接口。
pub const USB_CAP_U2F: u16 = 0x0002;

/// USB 能力：OpenPGP 卡片接口。
pub const USB_CAP_OPENPGP: u16 = 0x0008;

/// USB 能力：PIV（个人身份验证）接口。
pub const USB_CAP_PIV: u16 = 0x0010;

/// USB 能力：OATH（一次性认证）接口。
pub const USB_CAP_OATH: u16 = 0x0020;

/// USB 能力：FIDO2/CTAP2 接口。
pub const USB_CAP_FIDO2: u16 = 0x0200;
