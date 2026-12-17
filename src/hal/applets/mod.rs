//! 与固件无关的 CCID applet 客户端（OATH、OTP、PIV、OpenPGP）。

pub mod oath;
pub mod openpgp;
pub mod otp;
pub mod piv;

/// 固件暴露的 OATH applet 功能，用于显示或禁用账户界面的控件。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OathFeatures {
    /// RENAME (`0x05`) —— YubiKey 5.3+ / RS-Key。
    pub rename: bool,
    /// 凭据的触摸要求属性。
    pub touch: bool,
    /// SHA-512 凭据（线上可接受；某些主机将其隐藏）。
    pub sha512: bool,
    /// 访问码（密码）保护。
    pub password: bool,
}

/// 固件暴露的 PIV applet 功能，由 PIV 界面读取。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PivFeatures {
    /// 设备端密钥生成。
    pub generate: bool,
    /// 证书导入（PUT DATA）。
    pub import_cert: bool,
    /// 对生成的密钥进行证明。
    pub attestation: bool,
    /// 20 个已退役的密钥槽位（82..95）。
    pub retired_slots: bool,
}

/// 固件暴露的 OpenPGP applet 功能，由 OpenPGP 界面读取。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenPgpFeatures {
    /// 设备端密钥生成。
    pub generate: bool,
    /// 每个密钥的触摸（UIF）策略。
    pub touch: bool,
    /// 重置码 —— 无需管理员 PIN 即可解锁 PW1。
    pub reset_code: bool,
    /// RSA 之外的椭圆曲线密钥（ECDSA / EdDSA / ECDH）。
    pub ecc: bool,
}

/// 固件暴露的 OTP applet 功能，由槽位界面读取。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtpFeatures {
    /// 该固件配置所暴露的可烧录槽位数量。
    pub slots: u8,
    /// HMAC-SHA1 挑战-响应烧录。
    pub chalresp: bool,
    /// OATH-HOTP 烧录。
    pub hotp: bool,
    /// 静态密码烧录。
    pub static_pw: bool,
    /// Yubico-OTP 烧录。
    pub yubiotp: bool,
    /// 交换槽位 1↔2。
    pub swap: bool,
}
