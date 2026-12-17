//! 各固件的 CCID 小程序能力配置。

use crate::hal::applets::{OathFeatures, OpenPgpFeatures, OtpFeatures, PivFeatures};
use crate::hal::firmwares::{AnyFirmware, PicoFidoFirmware, RSKeyFirmware};

/// 每个小程序的功能答复；`None` 表示固件不提供该小程序，界面显示空状态。
pub trait AppletProfile {
    fn oath(&self) -> Option<OathFeatures> {
        None
    }
    fn otp(&self) -> Option<OtpFeatures> {
        None
    }
    fn piv(&self) -> Option<PivFeatures> {
        None
    }
    fn openpgp(&self) -> Option<OpenPgpFeatures> {
        None
    }
}

impl AppletProfile for RSKeyFirmware {
    fn oath(&self) -> Option<OathFeatures> {
        // 依据 RS-Key rsk-oath 的线路审计：与 Yubico-Authenticator 完全对等。
        Some(OathFeatures {
            rename: true,
            touch: true,
            sha512: true,
            password: true,
        })
    }

    fn otp(&self) -> Option<OtpFeatures> {
        // rsk-otp 在四个槽位上实现了全部四种槽位类型（3/4 = 扩展）。
        Some(OtpFeatures {
            slots: 4,
            chalresp: true,
            hotp: true,
            static_pw: true,
            yubiotp: true,
            swap: true,
        })
    }

    fn piv(&self) -> Option<PivFeatures> {
        Some(PivFeatures {
            generate: true,
            import_cert: true,
            attestation: true,
            retired_slots: true,
        })
    }

    fn openpgp(&self) -> Option<OpenPgpFeatures> {
        // rsk-openpgp 实现 OpenPGP Card 3.4，支持 RSA + 完整 EC 曲线集
        // （Weierstrass / Ed25519 / X25519）、每密钥触摸以及重置码。
        Some(OpenPgpFeatures {
            generate: true,
            touch: true,
            reset_code: true,
            ecc: true,
        })
    }
}

impl AppletProfile for PicoFidoFirmware {
    fn oath(&self) -> Option<OathFeatures> {
        Some(OathFeatures {
            rename: true,
            touch: true,
            sha512: true,
            password: true,
        })
    }

    fn otp(&self) -> Option<OtpFeatures> {
        Some(OtpFeatures {
            slots: 4,
            chalresp: true,
            hotp: true,
            static_pw: true,
            yubiotp: true,
            swap: true,
        })
    }
}

impl AnyFirmware {
    /// 内部固件的 OATH 功能配置。
    pub fn oath_features(&self) -> Option<OathFeatures> {
        match self {
            Self::PicoFido(fw) => fw.oath(),
            Self::RSKey(fw) => fw.oath(),
        }
    }

    /// 内部固件的 OTP 功能配置。
    pub fn otp_features(&self) -> Option<OtpFeatures> {
        match self {
            Self::PicoFido(fw) => fw.otp(),
            Self::RSKey(fw) => fw.otp(),
        }
    }

    /// 内部固件的 PIV 功能配置。
    pub fn piv_features(&self) -> Option<PivFeatures> {
        match self {
            Self::PicoFido(fw) => fw.piv(),
            Self::RSKey(fw) => fw.piv(),
        }
    }

    /// 内部固件的 OpenPGP 功能配置。
    pub fn openpgp_features(&self) -> Option<OpenPgpFeatures> {
        match self {
            Self::PicoFido(fw) => fw.openpgp(),
            Self::RSKey(fw) => fw.openpgp(),
        }
    }
}
