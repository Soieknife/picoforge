//! CTAP2 使用的 COSE 算法、曲线与密钥参数常量。

#![allow(dead_code)]

use std::fmt;

/// IANA COSE 算法注册表中定义的 COSE 算法标识符。
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoseAlgorithm {
    /// 在 P-256 上使用 SHA-256 的 ECDSA（NIST P-256 / secp256r1）。
    ES256 = -7,
    /// EdDSA（爱德华曲线数字签名算法）。
    EdDSA = -8,
    /// 使用 P-256 曲线和 SHA-256 的 ECDSA。
    ESP256 = -9,
    /// Ed25519 签名算法（Curve25519 上的 EdDSA）。
    Ed25519 = -19,
    /// 使用 HKDF-256 的 ECDH-ES 密钥协商。
    EcdhEsHkdf256 = -25,
    /// 在 P-384 上使用 SHA-384 的 ECDSA。
    ES384 = -35,
    /// 在 P-521 上使用 SHA-512 的 ECDSA。
    ES512 = -36,
    /// 在 secp256k1（Koblitz 曲线）上使用 SHA-256 的 ECDSA。
    ES256K = -47,
    /// 使用 P-384 曲线和 SHA-384 的 ECDSA。
    ESP384 = -51,
    /// 使用 P-521 曲线和 SHA-512 的 ECDSA。
    ESP512 = -52,
    /// Ed448 签名算法。
    Ed448 = -53,
    /// 使用 SHA-256 的 RSASSA-PKCS1-v1_5。
    RS256 = -257,
    /// 使用 SHA-384 的 RSASSA-PKCS1-v1_5。
    RS384 = -258,
    /// 使用 SHA-512 的 RSASSA-PKCS1-v1_5。
    RS512 = -259,
    /// 使用 BrainpoolP256r1 曲线和 SHA-256 的 ECDSA。
    ESB256 = -265,
    /// 使用 BrainpoolP384r1 曲线和 SHA-384 的 ECDSA。
    ESB384 = -267,
    /// 使用 BrainpoolP512r1 曲线和 SHA-512 的 ECDSA。
    ESB512 = -268,
    /// ML-DSA-44（CRYSTALS-Dilithium，NIST 2 级）。
    MLDSA44 = -48,
    /// ML-DSA-65（CRYSTALS-Dilithium，NIST 3 级）。
    MLDSA65 = -49,
    /// ML-DSA-87（CRYSTALS-Dilithium，NIST 5 级）。
    MLDSA87 = -50,
}

impl CoseAlgorithm {
    /// 从 CTAP2 `authenticatorGetInfo` 或凭据公钥数据中的 `i128` 值解码 COSE 算法标识符。
    pub fn from_i128(val: i128) -> Option<Self> {
        match val as i32 {
            -7 => Some(Self::ES256),
            -8 => Some(Self::EdDSA),
            -9 => Some(Self::ESP256),
            -19 => Some(Self::Ed25519),
            -25 => Some(Self::EcdhEsHkdf256),
            -35 => Some(Self::ES384),
            -36 => Some(Self::ES512),
            -47 => Some(Self::ES256K),
            -51 => Some(Self::ESP384),
            -52 => Some(Self::ESP512),
            -53 => Some(Self::Ed448),
            -257 => Some(Self::RS256),
            -258 => Some(Self::RS384),
            -259 => Some(Self::RS512),
            -265 => Some(Self::ESB256),
            -267 => Some(Self::ESB384),
            -268 => Some(Self::ESB512),
            -48 => Some(Self::MLDSA44),
            -49 => Some(Self::MLDSA65),
            -50 => Some(Self::MLDSA87),
            _ => None,
        }
    }
}

impl fmt::Display for CoseAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ES256 => write!(f, "ES256"),
            Self::EdDSA => write!(f, "EdDSA"),
            Self::ESP256 => write!(f, "ESP256"),
            Self::Ed25519 => write!(f, "Ed25519"),
            Self::EcdhEsHkdf256 => write!(f, "ECDH-ES-HKDF-256"),
            Self::ES384 => write!(f, "ES384"),
            Self::ES512 => write!(f, "ES512"),
            Self::ES256K => write!(f, "ES256K"),
            Self::ESP384 => write!(f, "ESP384"),
            Self::ESP512 => write!(f, "ESP512"),
            Self::Ed448 => write!(f, "Ed448"),
            Self::RS256 => write!(f, "RS256"),
            Self::RS384 => write!(f, "RS384"),
            Self::RS512 => write!(f, "RS512"),
            Self::ESB256 => write!(f, "ESB256"),
            Self::ESB384 => write!(f, "ESB384"),
            Self::ESB512 => write!(f, "ESB512"),
            Self::MLDSA44 => write!(f, "ML-DSA-44"),
            Self::MLDSA65 => write!(f, "ML-DSA-65"),
            Self::MLDSA87 => write!(f, "ML-DSA-87"),
        }
    }
}

/// COSE 密钥和固件响应中使用的椭圆曲线标识符。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoseCurve {
    /// NIST P-256（secp256r1）。
    P256 = 1,
    /// NIST P-384（secp384r1）。
    P384 = 2,
    /// NIST P-521（secp521r1）。
    P521 = 3,
    /// X25519 密钥交换曲线。
    X25519 = 4,
    /// X448 密钥交换曲线。
    X448 = 5,
    /// Ed25519 签名曲线。
    Ed25519 = 6,
    /// Ed448 签名曲线。
    Ed448 = 7,
    /// secp256k1（Koblitz 曲线，用于 ES256K）。
    P256K1 = 8,
    /// BrainpoolP256r1 曲线（固件曲线 ID `9`）。
    BP256R1 = 9,
    /// BrainpoolP384r1 曲线（固件曲线 ID `10`）。
    BP384R1 = 10,
    /// BrainpoolP512r1 曲线（固件曲线 ID `11`）。
    BP512R1 = 11,
}

/// 来自 RFC 8152 §7.1 / IANA 的 COSE 密钥参数标签。
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoseKeyParam {
    /// 密钥类型（kty）。
    Kty = 1,
    /// 密钥标识符（kid）。
    Kid = 2,
    /// 算法（alg）。
    Alg = 3,
    /// 密钥操作（key_ops）。
    KeyOps = 4,
    /// 基础初始化向量（Base IV）。
    BaseIV = 5,
    /// 曲线 / 子群（crv）。
    Crv = -1,
    /// X 坐标。
    X = -2,
    /// Y 坐标。
    Y = -3,
    /// 私钥（d）。
    D = -4,
}
