//! CTAP2、pico-fido 和 RS-Key 的协议常量与枚举。
#![allow(unused)]

use std::fmt;

pub use crate::hal::common::cose::{CoseAlgorithm, CoseCurve, CoseKeyParam};

// ══════════════════════════════════════════════════════════════════════════════
// CTAP2 标准 —— FIDO Alliance 规范 §8.1
// ══════════════════════════════════════════════════════════════════════════════

// ── CTAP2 命令码（§8.1）──────────────────────────────────────────────

/// CTAP2 CBOR 命令码（CTAP2 规范 §8.1）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtapCommand {
    /// 创建新凭据（§11.5.1）。
    MakeCredential = 0x01,
    /// 生成认证断言（§11.5.2）。
    GetAssertion = 0x02,
    /// 返回认证器元数据（§11.5.3）。
    GetInfo = 0x04,
    /// PIN/UV 令牌管理（§11.5.4）。
    ClientPin = 0x06,
    /// 恢复出厂设置，清除所有凭据和 PIN（§11.5.5）。
    Reset = 0x07,
    /// 当多个凭据匹配时获取下一个断言（§11.5.6）。
    GetNextAssertion = 0x08,
    /// 凭据管理操作（§11.5.8）。
    CredentialMgmt = 0x0A,
    /// 使认证器进入可被发现状态（§11.5.7）。
    Selection = 0x0B,
    /// 读/写大 blob 存储（§11.5.9）。
    LargeBlobs = 0x0C,
    /// 认证器配置（企业证明、最小 PIN 长度等）（§11.5.10）。
    Config = 0x0D,
}

/// CTAP1/U2F 命令码（旧版协议，U2F Raw Messages 规范）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum U2fCommand {
    /// U2F 注册命令。
    Register = 0x01,
    /// U2F 认证命令。
    Authenticate = 0x02,
    /// U2F 版本查询。
    Version = 0x03,
}

// ── CBOR 映射键枚举（§11.5.x）──────────────────────────────────────────
//
// 每条 CTAP2 命令将其参数编码为以整数为键的 CBOR 映射。
// 这些枚举将可读名称映射到线路格式中的键字节。

/// `authenticatorClientPIN` 子命令的 CBOR 映射键（§11.5.4）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientPinSubCommand {
    /// 获取剩余 PIN 尝试次数。
    GetPinRetries = 0x01,
    /// 获取 ECDH 密钥协商公钥。
    GetKeyAgreement = 0x02,
    /// 设置新 PIN（首次设置）。
    SetPin = 0x03,
    /// 修改现有 PIN。
    ChangePin = 0x04,
    /// 获取用于受权限控制操作的 PIN 令牌。
    GetPinToken = 0x05,
    /// 使用生物识别/其他 UV 获取 UV 认证令牌（§11.5.4.1）。
    GetPinUvAuthTokenUsingUvWithPermissions = 0x06,
    /// 获取剩余 UV 尝试次数。
    GetUvRetries = 0x07,
    /// 获取具有特定权限的 PIN 认证令牌。
    GetPinUvAuthTokenUsingPinWithPermissions = 0x09,
}

/// `authenticatorMakeCredential` 的 CBOR 映射键（§11.5.1）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MakeCredentialParam {
    /// 客户端数据的 SHA-256 哈希（必填）。
    ClientDataHash = 0x01,
    /// 依赖方对象 `{ id, name, icon }`（必填）。
    Rp = 0x02,
    /// 用户对象 `{ id, name, displayName, icon }`（必填）。
    User = 0x03,
    /// 支持的凭据算法，优先项在前（必填）。
    PubKeyCredParams = 0x04,
    /// 要排除的凭据（防止重复）。
    ExcludeList = 0x05,
    /// 扩展输入。
    Extensions = 0x06,
    /// 诸如 `rk`、`up`、`uv` 的选项。
    Options = 0x07,
    /// 来自 PIN/UV 令牌、用于用户验证的 HMAC。
    PinUvAuthParam = 0x08,
    /// PIN/UV 协议版本（当前为 1）。
    PinUvAuthProtocol = 0x09,
    /// 企业证明模式（0=关闭，1=宽松，2=严格）。
    EnterpriseAttestation = 0x0A,
}

/// `authenticatorGetAssertion` 的 CBOR 映射键（§11.5.2）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GetAssertionParam {
    /// 依赖方标识符（必填）。
    RpId = 0x01,
    /// 客户端数据的 SHA-256 哈希（必填）。
    ClientDataHash = 0x02,
    /// 允许的凭据；若存在，则只能使用这些凭据。
    AllowList = 0x03,
    /// 扩展输入。
    Extensions = 0x04,
    /// 诸如 `up`、`uv`、`pin` 的选项。
    Options = 0x05,
    /// 来自 PIN/UV 令牌的 HMAC。
    PinUvAuthParam = 0x06,
    /// PIN/UV 协议版本。
    PinUvAuthProtocol = 0x07,
}

/// `authenticatorClientPIN` 请求体的 CBOR 映射键（§11.5.4）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientPinParam {
    /// PIN/UV 协议版本（必须为 1）。
    PinUvAuthProtocol = 0x01,
    /// 要执行的子命令（见 [`ClientPinSubCommand`]）。
    SubCommand = 0x02,
    /// 平台的 ECDH 公钥（COSE_Key）。
    KeyAgreement = 0x03,
    /// 加密后的 PIN 或客户端数据的 HMAC。
    PinUvAuthParam = 0x04,
    /// 经 AES-256-CBC 加密的新 PIN。
    NewPinEnc = 0x05,
    /// 经 AES-256-CBC 加密的 PIN 哈希的前 16 字节。
    PinHashEnc = 0x06,
    /// `getPinUvAuthTokenUsingPinWithPermissions` 的权限位。
    Permissions = 0x09,
    /// 所请求权限的 RP ID 范围。
    PermissionsRpId = 0x0A,
}

/// `authenticatorClientPIN` 响应体的 CBOR 映射键（§11.5.4）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientPinResponseParam {
    /// 认证器的 ECDH 公钥（COSE_Key）。
    KeyAgreement = 0x01,
    /// 加密后的 PIN/UV 认证令牌。
    PinToken = 0x02,
    /// 剩余 PIN 尝试次数。
    PinRetries = 0x03,
    /// 大数据负载的续传消息。
    NextMsg = 0x04,
    /// 剩余 UV 尝试次数。
    UvRetries = 0x05,
}

/// `authenticatorConfig` 的 CBOR 映射键（§11.5.10）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigParam {
    /// 配置子命令（见 [`ConfigSubCommand`]）。
    SubCommand = 0x01,
    /// 子命令参数（CBOR 映射）。
    SubCommandParams = 0x02,
    /// PIN/UV 协议版本。
    PinUvAuthProtocol = 0x03,
    /// 子命令参数的 HMAC。
    PinUvAuthParam = 0x04,
}

/// `authenticatorConfig` 的子命令（§11.5.10）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigSubCommand {
    /// 为此认证器启用企业证明。
    EnableEnterpriseAttestation = 0x01,
    /// 切换“始终 UV”策略（需要重新设置 PIN）。
    ToggleAlwaysUv = 0x02,
    /// 设置最小 PIN 长度要求。
    SetMinPinLength = 0x03,
    /// 厂商定义的原型配置命令（pico-fido/RS-Key 扩展）。
    VendorPrototype = 0xFF,
}

/// `authenticatorCredentialManagement` 的子命令（§11.5.8）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialMgmtSubCommand {
    /// 获取凭据/RP 总数及剩余空间。
    GetCredsMetadata = 0x01,
    /// 开始枚举依赖方。
    EnumerateRpsBegin = 0x02,
    /// 获取枚举中的下一个 RP。
    EnumerateRpsGetNextRp = 0x03,
    /// 开始枚举指定 RP 的凭据。
    EnumerateCredentialsBegin = 0x04,
    /// 获取枚举中的下一个凭据。
    EnumerateCredentialsGetNextCredential = 0x05,
    /// 删除已存储的凭据。
    DeleteCredential = 0x06,
    /// 更新凭据的用户信息。
    UpdateUserInformation = 0x07,
}

/// `authenticatorCredentialManagement` 请求的 CBOR 映射键（§11.5.8）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialMgmtParam {
    /// 要执行的子命令（见 [`CredentialMgmtSubCommand`]）。
    SubCommand = 0x01,
    /// 子命令参数（CBOR 映射）。
    SubCommandParams = 0x02,
    /// PIN/UV 协议版本。
    PinUvAuthProtocol = 0x03,
    /// 用于认证的 HMAC。
    PinUvAuthParam = 0x04,
}

/// `authenticatorCredentialManagement` 响应的 CBOR 映射键（§11.5.8）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialMgmtResponseParam {
    /// 依赖方对象。
    Rp = 0x03,
    /// RP ID 的 SHA-256 哈希。
    RpIdHash = 0x04,
    /// 已存储的 RP 总数。
    TotalRps = 0x05,
    /// 用户对象。
    User = 0x06,
    /// 凭据描述符。
    CredentialId = 0x07,
    /// 凭据公钥（COSE_Key）。
    PublicKey = 0x08,
    /// 当前 RP 的凭据总数。
    TotalCredentials = 0x09,
}

/// `authenticatorConfig` 的子命令参数（§11.5.10）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigSubCommandParam {
    /// 新的最小 PIN 长度。
    NewMinPinLength = 0x01,
    /// 允许读取最小 PIN 长度的 RP ID。
    MinPinLengthRPIDs = 0x02,
    /// 下次使用时强制修改 PIN。
    ForceChangePin = 0x03,
}

/// U2F Authenticate 的控制字节（仅检查 vs. 强制存在检测）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthenticateControl {
    /// 要求用户存在检测。
    EnforceUserPresence = 0x03,
    /// 检查密钥句柄是否有效（无需用户交互）。
    CheckOnly = 0x07,
}

// ── 位标志（§11.3.2、§11.5.x）───────────────────────────────────────────

/// `getPinUvAuthTokenUsingPinWithPermissions` 的权限位（§11.5.4.1）。
bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PinUvAuthTokenPermissions: u8 {
        /// 创建凭据的权限（MakeCredential）。
        const MAKE_CREDENTIAL = 0x01;
        /// 生成断言的权限（GetAssertion）。
        const GET_ASSERTION = 0x02;
        /// 枚举/删除凭据的权限。
        const CREDENTIAL_MANAGEMENT = 0x04;
        /// 生物识别注册的权限。
        const BIO_ENROLLMENT = 0x08;
        /// 写入大 blob 存储的权限。
        const LARGE_BLOB_WRITE = 0x10;
        /// 修改认证器配置的权限（企业证明、最小 PIN 长度）。
        const AUTHENTICATOR_CONFIG = 0x20;
        /// 只读凭据管理（不可删除/更新）。
        const PER_CREDENTIAL_MGMT_READONLY = 0x40;
    }
}

/// CTAP2 响应消息中的标志字节（§11.3.2）。
bitflags::bitflags! {
    pub struct AuthenticatorFlags: u8 {
        /// 已检测并确认用户存在。
        const USER_PRESENT = 0x01;
        /// 已执行用户验证（生物识别或 PIN）。
        const USER_VERIFIED = 0x04;
        /// 响应包含已证明的凭据数据。
        const ATTESTED_CREDENTIAL_DATA = 0x40;
        /// 响应包含扩展输出数据。
        const EXTENSION_DATA = 0x80;
    }
}

/// 可在 `MakeCredential` 或 `GetAssertion` 中传递的选项（§11.5.1/2）。
bitflags::bitflags! {
    pub struct AuthenticatorOptions: u8 {
        /// 请求企业证明（仅限 MakeCredential）。
        const ENTERPRISE_ATTESTATION = 0x01;
        /// 要求用户验证（PIN 或生物识别）。
        const USER_VERIFICATION = 0x02;
    }
}

// ── CTAP2 错误（§8.2）───────────────────────────────────────────────────

/// CTAP2 错误码（§8.2）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ctap2Error {
    /// 操作成功完成。
    Success = 0x00,
    /// CBOR 值的类型不符合预期。
    CborUnexpectedType = 0x11,
    /// CBOR 结构格式错误。
    InvalidCbor = 0x12,
    /// 缺少必填参数。
    MissingParameter = 0x14,
    /// 超出限制（例如凭据过多）。
    LimitExceeded = 0x15,
    /// 内部指纹数据库已满。
    FpDatabaseFull = 0x17,
    /// 大 blob 存储已满。
    LargeBlobStorageFull = 0x18,
    /// 凭据已存在（排除列表匹配）。
    CredentialExcluded = 0x19,
    /// 操作仍在处理中。
    Processing = 0x21,
    /// 凭据 ID 无效或未找到。
    InvalidCredential = 0x22,
    /// 用户操作（触摸）待处理。
    UserActionPending = 0x23,
    /// 另一操作正在进行中。
    OperationPending = 0x24,
    /// 没有更多待处理的操作。
    NoOperations = 0x25,
    /// 认证器不支持该算法。
    UnsupportedAlgorithm = 0x26,
    /// 操作被拒绝（用户拒绝或策略限制）。
    OperationDenied = 0x27,
    /// 密钥存储已满。
    KeyStoreFull = 0x28,
    /// 选项无法识别或不受支持。
    UnsupportedOption = 0x2B,
    /// 选项值无效。
    InvalidOption = 0x2C,
    /// Keepalive 已取消。
    KeepaliveCancel = 0x2D,
    /// 未找到匹配的凭据。
    NoCredentials = 0x2E,
    /// 用户操作超时。
    UserActionTimeout = 0x2F,
    /// 不允许该操作（例如重置不在上电周期内）。
    NotAllowed = 0x30,
    /// PIN 无效。
    PinInvalid = 0x31,
    /// PIN 已锁定（失败尝试次数过多）。
    PinBlocked = 0x32,
    /// PIN 认证令牌无效。
    PinAuthInvalid = 0x33,
    /// PIN 认证已被锁定。
    PinAuthBlocked = 0x34,
    /// 尚未设置 PIN。
    PinNotSet = 0x35,
    /// 需要 PIN/UV 认证令牌但未提供。
    PuatRequired = 0x36,
    /// 违反 PIN 策略（例如未达到最小长度）。
    PinPolicyViolation = 0x37,
    /// 请求负载过大。
    RequestTooLarge = 0x39,
    /// 操作超时。
    ActionTimeout = 0x3A,
    /// 需要用户存在检测（触摸）。
    UpRequired = 0x3B,
    /// 用户验证已被锁定。
    UvBlocked = 0x3C,
    /// 密码学完整性校验失败。
    IntegrityFailure = 0x3D,
    /// 子命令无法识别。
    InvalidSubcommand = 0x3E,
    /// 用户验证无效。
    UvInvalid = 0x3F,
    /// 所请求的权限未获授权。
    UnauthorizedPermission = 0x40,
}

// ══════════════════════════════════════════════════════════════════════════════
// PICO-FIDO 厂商扩展
// ══════════════════════════════════════════════════════════════════════════════
//
// 以下类型不属于 CTAP2 标准。它们是 pico-fido 固件使用的自定义扩展
//（RS-Key 也使用相同的厂商命令接口）。

/// Pico-fido 厂商 CBOR 子命令。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VendorCommand {
    /// 加密的备份 / 恢复操作。
    Backup = 0x01,
    /// 管理安全环境（密钥协商）。
    ManageSecurityEnvironment = 0x02,
    /// 解锁已锁定的设备。
    Unlock = 0x03,
    /// 企业证明 CSR 生成。
    EnterpriseAttestation = 0x04,
    /// 物理选项（LED、电源等）——旧版 TLV 编码。
    PhysicalOptions = 0x05,
    /// 闪存统计信息（空闲/已用/总计）。
    Memory = 0x06,
    /// 管理员 PIN 操作（pico-fido v7.6 新增）。
    AdminPin = 0x08,
}

/// Pico-fido 厂商配置命令 ID（64 位）。
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VendorConfigCommand {
    /// 为安全通信启用认证加密。
    AuthEncryptionEnable = 0x03e43f56b34285e2,
    /// 禁用认证加密。
    AuthEncryptionDisable = 0x1831a40f04a25ed9,
    /// 上传企业证明证书。
    EnterpriseAttestationUpload = 0x66f2a674c29a8dcf,
    /// 配置 PIN 复杂度策略。
    PinComplexityPolicy = 0x6c07d70fe96c3897,
    /// 设置 USB 厂商 ID 和产品 ID。
    PhysicalVidPid = 0x6fcb19b0cbe3acfa,
    /// 设置 LED 亮度级别。
    PhysicalLedBrightness = 0x76a85945985d02fd,
    /// 设置 LED GPIO 引脚分配。
    PhysicalLedGpio = 0x7b392a394de9f948,
    /// 物理选项位掩码（可调光、电源复位、常亮 LED）。
    PhysicalOptions = 0x269f3b09eceb805f,
}

impl VendorConfigCommand {
    /// 将原始 64 位值转换为 [`VendorConfigCommand`]。
    pub fn from_u64(val: u64) -> Option<Self> {
        match val {
            0x03e43f56b34285e2 => Some(Self::AuthEncryptionEnable),
            0x1831a40f04a25ed9 => Some(Self::AuthEncryptionDisable),
            0x66f2a674c29a8dcf => Some(Self::EnterpriseAttestationUpload),
            0x6c07d70fe96c3897 => Some(Self::PinComplexityPolicy),
            0x6fcb19b0cbe3acfa => Some(Self::PhysicalVidPid),
            0x76a85945985d02fd => Some(Self::PhysicalLedBrightness),
            0x7b392a394de9f948 => Some(Self::PhysicalLedGpio),
            0x269f3b09eceb805f => Some(Self::PhysicalOptions),
            _ => None,
        }
    }
}

/// pico-fido/RS-Key 固件报告的认证标识。
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FidoCertification {
    /// 已启用并通过认证的加密。
    AuthEncryption = 0x03E43F56B34285E2,
    /// 认证加密已锁定（不可禁用）。
    AuthEncryptionLock = 0x1831A40F04A25ED9,
    /// 企业证明已认证。
    EnterpriseAttestation = 0x66F2A674C29A8DCF,
    /// 已强制实施 PIN 复杂度策略。
    PinComplexity = 0x6C07D70FE96C3897,
    /// 物理 VID/PID 配置已认证。
    PhysicalVidPid = 0x6FCB19B0CBE3ACFA,
    /// LED 亮度控制已认证。
    LedBrightness = 0x76A85945985D02FD,
    /// LED GPIO 分配已认证。
    LedGpio = 0x7B392A394DE9F948,
    /// 物理选项（可调光、电源复位、常亮）已认证。
    PhysicalOptions = 0x269F3B09ECEB805F,
}

impl FidoCertification {
    /// 将原始 64 位值转换为 [`FidoCertification`]。
    pub fn from_u64(val: u64) -> Option<Self> {
        match val {
            0x03E43F56B34285E2 => Some(Self::AuthEncryption),
            0x1831A40F04A25ED9 => Some(Self::AuthEncryptionLock),
            0x66F2A674C29A8DCF => Some(Self::EnterpriseAttestation),
            0x6C07D70FE96C3897 => Some(Self::PinComplexity),
            0x6FCB19B0CBE3ACFA => Some(Self::PhysicalVidPid),
            0x76A85945985D02FD => Some(Self::LedBrightness),
            0x7B392A394DE9F948 => Some(Self::LedGpio),
            0x269F3B09ECEB805F => Some(Self::PhysicalOptions),
            _ => None,
        }
    }

    /// 将十六进制字符串（可带或不带 `0x` 前缀）解析为 [`FidoCertification`]。
    pub fn from_str(val: &str) -> Option<Self> {
        let val = val.strip_prefix("0x").unwrap_or(val);
        u64::from_str_radix(val, 16).ok().and_then(Self::from_u64)
    }
}

impl fmt::Display for FidoCertification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthEncryption => write!(f, "认证加密"),
            Self::AuthEncryptionLock => write!(f, "认证加密（锁定）"),
            Self::EnterpriseAttestation => write!(f, "企业证明"),
            Self::PinComplexity => write!(f, "PIN 复杂度"),
            Self::PhysicalVidPid => write!(f, "物理 VID/PID"),
            Self::LedBrightness => write!(f, "LED 亮度"),
            Self::LedGpio => write!(f, "LED GPIO"),
            Self::PhysicalOptions => write!(f, "物理选项"),
        }
    }
}

impl fmt::Display for VendorConfigCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthEncryptionEnable => write!(f, "AuthEncryptionEnable"),
            Self::AuthEncryptionDisable => write!(f, "AuthEncryptionDisable"),
            Self::EnterpriseAttestationUpload => write!(f, "EnterpriseAttestationUpload"),
            Self::PinComplexityPolicy => write!(f, "PinComplexityPolicy"),
            Self::PhysicalVidPid => write!(f, "PhysicalVidPid"),
            Self::PhysicalLedBrightness => write!(f, "PhysicalLedBrightness"),
            Self::PhysicalLedGpio => write!(f, "PhysicalLedGpio"),
            Self::PhysicalOptions => write!(f, "PhysicalOptions"),
        }
    }
}

// ── 厂商子命令 ─────────────────────────────────────────────────────────

/// pico-fido 厂商原型命令的 CBOR 映射键。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VendorParam {
    /// 厂商命令标识符（64 位）。
    VendorCommand = 0x01,
    /// 嵌套的厂商子参数。
    VendorSubParams = 0x02,
    /// PIN/UV 协议版本。
    PinUvAuthProtocol = 0x03,
    /// 用于认证的 HMAC。
    PinUvAuthParam = 0x04,
}

/// 厂商原型负载中的子参数键。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VendorSubParam {
    /// 原始厂商参数值。
    VendorParam = 0x01,
    /// COSE 编码的公钥。
    CoseKey = 0x02,
    /// 整数厂商参数。
    VendorParamInt = 0x03,
    /// 文本厂商参数。
    VendorParamText = 0x04,
}

/// 备份子命令（加密备份/恢复）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupSubCommand {
    /// 导出加密的备份数据块。
    GetEncryptedBackup = 0x01,
    /// 导入并恢复加密备份。
    RestoreEncryptedBackup = 0x02,
}

/// 管理安全环境子命令。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MseSubCommand {
    /// 执行 ECDH 密钥协商以建立安全通道。
    KeyAgreement = 0x01,
}

/// 企业证明子命令。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnterpriseAttestationSubCommand {
    /// 生成证书签名请求。
    GenerateCsr = 0x01,
}

/// 物理选项子命令（旧版厂商命令 0x05）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhysicalOptionsSubCommand {
    /// 读取当前物理选项位掩码。
    GetOptions = 0x01,
}

/// 内存子命令（厂商命令 0x06）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemorySubCommand {
    /// 获取闪存使用统计信息。
    GetStats = 0x01,
}

/// `Memory::GetStats` 的响应键。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryResponseKey {
    /// 空闲空间（字节）。
    FreeSpace = 0x01,
    /// 已用空间（字节）。
    UsedSpace = 0x02,
    /// 闪存总容量（字节）。
    TotalSpace = 0x03,
    /// 已存储文件/凭据的数量。
    NumFiles = 0x04,
    /// 闪存芯片的原始容量。
    FlashSize = 0x05,
}

// ══════════════════════════════════════════════════════════════════════════════
// RS-KEY 专用扩展
// ══════════════════════════════════════════════════════════════════════════════
//
// 以下常量专用于 RS-Key 固件。部分与 pico-fido 重叠（RS-Key 是 pico-fido 的 Rust 重写版），
// 但 Rescue 小程序 AID 和 CTAPHID 0x41 厂商命令是 RS-Key 新增的。

/// 厂商 CBOR 命令操作码（pico-fido/RS-Key 扩展）。
pub const CTAP_VENDOR_CBOR_CMD: u8 = 0xC1;

/// 厂商配置命令操作码（pico-fido/RS-Key 扩展）。
pub const CTAP_VENDOR_CONFIG_CMD: u8 = 0xC2;

/// RS-Key CTAPHID 厂商命令（0x41）。
pub const RSKEY_CTAPHID_VENDOR_CMD: u8 = 0x41;

/// RS-Key CONFIG_READ 子命令 ID（0x0D）。
pub const RSKEY_CONFIG_READ: u8 = 0x0D;

/// RS-Key CONFIG_WRITE 子命令 ID（0x0C）。
pub const RSKEY_CONFIG_WRITE: u8 = 0x0C;

// RS-Key 0x41 厂商子命令，用于种子备份、软锁定和审计日志。备份导出/加载以及审计读取/检查点
// 受 ACFG 门控（需要 PIN 令牌；无 PIN 时需要物理触摸）；MSE / STATE / UNLOCK 不受门控。
/// MSE —— 用于备份导出/恢复和解锁的临时 ECDH 通道建立。
pub const RSKEY_VENDOR_MSE: u8 = 1;
/// EXPORT —— 读取加密的主种子（一次性窗口）。
pub const RSKEY_VENDOR_EXPORT: u8 = 2;
/// LOAD —— 从备份恢复种子。
pub const RSKEY_VENDOR_LOAD: u8 = 3;
/// FINALIZE —— 封闭一次性导出窗口。
pub const RSKEY_VENDOR_FINALIZE: u8 = 4;
/// STATE —— `{1: sealed, 2: has_seed, 3: locked, 4: unlocked}`。
pub const RSKEY_VENDOR_STATE: u8 = 5;
/// UNLOCK —— 将软锁定的种子加载到 RAM 中，仅供本次上电周期使用。
pub const RSKEY_VENDOR_UNLOCK: u8 = 6;
/// AUDIT_READ —— 导出日志窗口。
pub const RSKEY_VENDOR_AUDIT_READ: u8 = 7;
/// AUDIT_CHECKPOINT —— 针对主机挑战对链头签名。
pub const RSKEY_VENDOR_AUDIT_CHECKPOINT: u8 = 8;
/// ATT_IMPORT —— 安装组织证明 P-256 密钥 + 证书链（经 MSE 封装）。
pub const RSKEY_VENDOR_ATT_IMPORT: u8 = 9;
/// ATT_CLEAR —— 移除组织证明（恢复为自签名证书）。
pub const RSKEY_VENDOR_ATT_CLEAR: u8 = 10;
/// ATT_STATE —— `{1: installed, 2: chain_hash}`。
pub const RSKEY_VENDOR_ATT_STATE: u8 = 11;
/// AUDIT_CONFIG —— target 0 禁用，1 启用，2 读取状态；响应 `{1: bool}` 为日志状态。
pub const RSKEY_VENDOR_AUDIT_CONFIG: u8 = 14;

// 用于静态软锁定的 authenticatorConfig VendorPrototype (0xFF) 64 位 ID：它们封装/恢复
// FIDO 种子，因此通过 authenticatorConfig 运行（需要 PIN），而不是 0x41 通道。
/// AUT_ENABLE —— 使用主机锁定密钥封装种子并擦除明文。
pub const RSKEY_AUT_ENABLE: u64 = 0x03E4_3F56_B342_85E2;
/// AUT_DISABLE —— 恢复明文种子（需要先解锁）。
pub const RSKEY_AUT_DISABLE: u64 = 0x1831_A40F_04A2_5ED9;

/// RS-Key 配置目标：设备配置（VID、PID、序列号、产品名称）。
pub const RSKEY_CFG_TARGET_DEV_CONF: u8 = 0x00;
/// RS-Key 配置目标：物理配置（LED GPIO、亮度、选项）。
pub const RSKEY_CFG_TARGET_PHY: u8 = 0x01;
/// RS-Key 配置目标：LED 状态配置。
pub const RSKEY_CFG_TARGET_LED: u8 = 0x02;

// ══════════════════════════════════════════════════════════════════════════════
// 共享协议常量
// ══════════════════════════════════════════════════════════════════════════════

/// 依赖方标识符哈希的大小（SHA-256）。
pub const CTAP_APPID_SIZE: usize = 32;
/// 挑战哈希的大小（SHA-256）。
pub const CTAP_CHAL_SIZE: usize = 32;
/// EC 公钥坐标的大小（P-256）。
pub const CTAP_EC_KEY_SIZE: usize = 32;
/// 非压缩 EC 公钥点的大小（0x04 + X + Y）。
pub const CTAP_EC_POINT_SIZE: usize = 65;
/// 设备上存储的密钥句柄最大长度。
pub const CTAP_MAX_KH_SIZE: usize = 128;
/// 凭据序列化时密钥句柄的默认长度。
pub const KEY_HANDLE_LEN: usize = 64;
/// EC 签名的最大长度（DER 编码）。
pub const CTAP_MAX_EC_SIG_SIZE: usize = 72;
/// 事务计数器字段的大小。
pub const CTAP_CTR_SIZE: usize = 4;

/// 锁定前允许的最大 PIN 输入尝试次数。
pub const MAX_PIN_RETRIES: u8 = 8;
/// 单个 `GetAssertion` 响应中返回的最大凭据数。
pub const MAX_CREDENTIAL_COUNT_IN_LIST: usize = 16;
/// 凭据 ID 的最大长度（字节）。
pub const MAX_CRED_ID_LENGTH: usize = 1024;
/// 可发现（常驻）凭据的最大数量。
pub const MAX_RESIDENT_CREDENTIALS: usize = 256;
/// 凭据 blob 扩展的最大长度。
pub const MAX_CREDBLOB_LENGTH: usize = 128;
/// CTAP2 消息的最大长度（字节）。
pub const MAX_MSG_SIZE: usize = 1024;
/// 分片的最大长度（消息长度减去 CTAPHID 头）。
pub const MAX_FRAGMENT_LENGTH: usize = MAX_MSG_SIZE - 64;
/// 大 blob 数组的最大长度（字节）。
pub const MAX_LARGE_BLOB_SIZE: usize = 2048;

/// pico-fido 固件的默认 AAGUID。
pub const AAGUID: [u8; 16] = [
    0x89, 0xFB, 0x94, 0xB7, 0x06, 0xC9, 0x36, 0x73, 0x9B, 0x7E, 0x30, 0x52, 0x6D, 0x96, 0x81, 0x45,
];

/// CTAP 2.1 GetInfo 响应映射键（§11.5.3）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ctap2GetInfoKey {
    Versions = 0x01,
    Extensions = 0x02,
    Aaguid = 0x03,
    Options = 0x04,
    MaxMsgSize = 0x05,
    PinUvAuthProtocols = 0x06,
    MaxCredentialCountInList = 0x07,
    MaxCredentialIdLength = 0x08,
    RemainingDiscoverableCredentials = 0x14,
    FirmwareVersion = 0x0E,
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── CTAP2 命令码 ──────────────────────────────────────────────────
    // 参考： pico-fido src/fido/ctap.h: #define CTAP_MAKE_CREDENTIAL 0x01
    //                                               CTAP_GET_ASSERTION   0x02
    //                                               CTAP_GET_INFO        0x04
    //                                               CTAP_CLIENT_PIN      0x06
    //                                               CTAP_RESET           0x07
    //                                               CTAP_GET_NEXT_ASSERTION 0x08
    //                                               CTAP_CREDENTIAL_MGMT 0x0A
    //                                               CTAP_SELECTION       0x0B
    //                                               CTAP_LARGE_BLOBS     0x0C
    //                                               CTAP_CONFIG          0x0D

    #[test]
    fn test_ctap_command_values_match_firmware() {
        assert_eq!(CtapCommand::MakeCredential as u8, 0x01);
        assert_eq!(CtapCommand::GetAssertion as u8, 0x02);
        assert_eq!(CtapCommand::GetInfo as u8, 0x04);
        assert_eq!(CtapCommand::ClientPin as u8, 0x06);
        assert_eq!(CtapCommand::Reset as u8, 0x07);
        assert_eq!(CtapCommand::GetNextAssertion as u8, 0x08);
        assert_eq!(CtapCommand::CredentialMgmt as u8, 0x0A);
        assert_eq!(CtapCommand::Selection as u8, 0x0B);
        assert_eq!(CtapCommand::LargeBlobs as u8, 0x0C);
        assert_eq!(CtapCommand::Config as u8, 0x0D);
    }

    // ── U2F 命令码 ────────────────────────────────────────────────────
    // 参考： pico-fido src/fido/ctap.h: #define CTAP_REGISTER    0x01
    //                                               CTAP_AUTHENTICATE 0x02
    //                                               CTAP_VERSION      0x03

    #[test]
    fn test_u2f_command_values_match_firmware() {
        assert_eq!(U2fCommand::Register as u8, 0x01);
        assert_eq!(U2fCommand::Authenticate as u8, 0x02);
        assert_eq!(U2fCommand::Version as u8, 0x03);
    }

    // ── AuthenticateControl ──────────────────────────────────────────────────
    // 参考： pico-fido src/fido/ctap.h: #define CTAP_AUTH_ENFORCE    0x03
    //                                               CTAP_AUTH_CHECK_ONLY 0x07

    #[test]
    fn test_authenticate_control_values_match_firmware() {
        assert_eq!(AuthenticateControl::EnforceUserPresence as u8, 0x03);
        assert_eq!(AuthenticateControl::CheckOnly as u8, 0x07);
    }

    // ── Client PIN 子命令 ──────────────────────────────────────────────
    // 参考： CTAP 2.1 §11.5.4

    #[test]
    fn test_client_pin_sub_command_values_match_spec() {
        assert_eq!(ClientPinSubCommand::GetPinRetries as u8, 0x01);
        assert_eq!(ClientPinSubCommand::GetKeyAgreement as u8, 0x02);
        assert_eq!(ClientPinSubCommand::SetPin as u8, 0x03);
        assert_eq!(ClientPinSubCommand::ChangePin as u8, 0x04);
        assert_eq!(ClientPinSubCommand::GetPinToken as u8, 0x05);
        assert_eq!(
            ClientPinSubCommand::GetPinUvAuthTokenUsingUvWithPermissions as u8,
            0x06
        );
        assert_eq!(ClientPinSubCommand::GetUvRetries as u8, 0x07);
        assert_eq!(
            ClientPinSubCommand::GetPinUvAuthTokenUsingPinWithPermissions as u8,
            0x09
        );
    }

    // ── Config 子命令 ──────────────────────────────────────────────────
    // 参考： CTAP 2.1 §11.5.10

    #[test]
    fn test_config_sub_command_values_match_spec() {
        assert_eq!(ConfigSubCommand::EnableEnterpriseAttestation as u8, 0x01);
        assert_eq!(ConfigSubCommand::ToggleAlwaysUv as u8, 0x02);
        assert_eq!(ConfigSubCommand::SetMinPinLength as u8, 0x03);
        assert_eq!(ConfigSubCommand::VendorPrototype as u8, 0xFF);
    }

    // ── AuthenticatorFlags ───────────────────────────────────────────────────
    // 参考： pico-fido src/fido/fido.h:
    //   #define FIDO2_AUT_FLAG_UP 0x1
    //   #define FIDO2_AUT_FLAG_UV 0x4
    //   #define FIDO2_AUT_FLAG_AT 0x40
    //   #define FIDO2_AUT_FLAG_ED 0x80

    #[test]
    fn test_authenticator_flags_values_match_firmware() {
        assert_eq!(AuthenticatorFlags::USER_PRESENT.bits(), 0x01);
        assert_eq!(AuthenticatorFlags::USER_VERIFIED.bits(), 0x04);
        assert_eq!(AuthenticatorFlags::ATTESTED_CREDENTIAL_DATA.bits(), 0x40);
        assert_eq!(AuthenticatorFlags::EXTENSION_DATA.bits(), 0x80);
    }

    #[test]
    fn test_authenticator_flags_combine_correctly() {
        let up_uv = AuthenticatorFlags::USER_PRESENT | AuthenticatorFlags::USER_VERIFIED;
        assert_eq!(up_uv.bits(), 0x05);
        let full = up_uv
            | AuthenticatorFlags::ATTESTED_CREDENTIAL_DATA
            | AuthenticatorFlags::EXTENSION_DATA;
        assert_eq!(full.bits(), 0xC5);
    }

    // ── AuthenticatorOptions ─────────────────────────────────────────────────
    // 参考： pico-fido src/fido/fido.h:
    //   #define FIDO2_OPT_EA   0x01
    //   #define FIDO2_OPT_AUV  0x02

    #[test]
    fn test_authenticator_options_values_match_firmware() {
        assert_eq!(AuthenticatorOptions::ENTERPRISE_ATTESTATION.bits(), 0x01);
        assert_eq!(AuthenticatorOptions::USER_VERIFICATION.bits(), 0x02);
    }

    // ── PinUvAuthTokenPermissions ────────────────────────────────────────────
    // 参考： pico-fido src/fido/ctap.h:
    //   #define CTAP_PERMISSION_MC    0x01
    //   #define CTAP_PERMISSION_GA    0x02
    //   #define CTAP_PERMISSION_CM    0x04
    //   #define CTAP_PERMISSION_BE    0x08
    //   #define CTAP_PERMISSION_LBW   0x10
    //   #define CTAP_PERMISSION_ACFG  0x20
    //   #define CTAP_PERMISSION_PCMR  0x40

    #[test]
    fn test_pin_uv_auth_token_permissions_values_match_firmware() {
        assert_eq!(PinUvAuthTokenPermissions::MAKE_CREDENTIAL.bits(), 0x01);
        assert_eq!(PinUvAuthTokenPermissions::GET_ASSERTION.bits(), 0x02);
        assert_eq!(
            PinUvAuthTokenPermissions::CREDENTIAL_MANAGEMENT.bits(),
            0x04
        );
        assert_eq!(PinUvAuthTokenPermissions::BIO_ENROLLMENT.bits(), 0x08);
        assert_eq!(PinUvAuthTokenPermissions::LARGE_BLOB_WRITE.bits(), 0x10);
        assert_eq!(PinUvAuthTokenPermissions::AUTHENTICATOR_CONFIG.bits(), 0x20);
        assert_eq!(
            PinUvAuthTokenPermissions::PER_CREDENTIAL_MGMT_READONLY.bits(),
            0x40
        );
    }

    #[test]
    fn test_pin_uv_auth_token_permissions_combine() {
        let mc_ga =
            PinUvAuthTokenPermissions::MAKE_CREDENTIAL | PinUvAuthTokenPermissions::GET_ASSERTION;
        assert_eq!(mc_ga.bits(), 0x03);
        let all = mc_ga
            | PinUvAuthTokenPermissions::CREDENTIAL_MANAGEMENT
            | PinUvAuthTokenPermissions::AUTHENTICATOR_CONFIG;
        assert_eq!(all.bits(), 0x27);
    }

    // ── COSE 算法 ──────────────────────────────────────────────────────
    // 参考： pico-fido src/fido/fido.h: #define FIDO2_ALG_* defines

    #[test]
    fn test_cose_algorithm_values_match_firmware() {
        assert_eq!(CoseAlgorithm::ES256 as i32, -7);
        assert_eq!(CoseAlgorithm::EdDSA as i32, -8);
        assert_eq!(CoseAlgorithm::ESP256 as i32, -9);
        assert_eq!(CoseAlgorithm::Ed25519 as i32, -19);
        assert_eq!(CoseAlgorithm::EcdhEsHkdf256 as i32, -25);
        assert_eq!(CoseAlgorithm::ES384 as i32, -35);
        assert_eq!(CoseAlgorithm::ES512 as i32, -36);
        assert_eq!(CoseAlgorithm::ES256K as i32, -47);
        assert_eq!(CoseAlgorithm::ESP384 as i32, -51);
        assert_eq!(CoseAlgorithm::ESP512 as i32, -52);
        assert_eq!(CoseAlgorithm::Ed448 as i32, -53);
        assert_eq!(CoseAlgorithm::RS256 as i32, -257);
        assert_eq!(CoseAlgorithm::RS384 as i32, -258);
        assert_eq!(CoseAlgorithm::RS512 as i32, -259);
        assert_eq!(CoseAlgorithm::ESB256 as i32, -265);
        assert_eq!(CoseAlgorithm::ESB384 as i32, -267);
        assert_eq!(CoseAlgorithm::ESB512 as i32, -268);
    }

    #[test]
    fn test_cose_algorithm_from_i128_roundtrip() {
        let test_cases = [
            -7, -8, -9, -19, -25, -35, -36, -47, -51, -52, -53, -257, -258, -259, -265, -267, -268,
            -48, -49, -50,
        ];
        for val in test_cases {
            let alg = CoseAlgorithm::from_i128(val as i128)
                .unwrap_or_else(|| panic!("from_i128({}) 失败", val));
            assert_eq!(alg as i32, val);
        }
    }

    #[test]
    fn test_cose_algorithm_unknown_returns_none() {
        assert!(CoseAlgorithm::from_i128(0).is_none());
        assert!(CoseAlgorithm::from_i128(1).is_none());
        assert!(CoseAlgorithm::from_i128(-1).is_none());
        assert!(CoseAlgorithm::from_i128(-100).is_none());
        assert!(CoseAlgorithm::from_i128(-300).is_none());
    }

    #[test]
    fn test_cose_algorithm_display() {
        assert_eq!(CoseAlgorithm::ES256.to_string(), "ES256");
        assert_eq!(CoseAlgorithm::EdDSA.to_string(), "EdDSA");
        assert_eq!(CoseAlgorithm::MLDSA44.to_string(), "ML-DSA-44");
    }

    // ── COSE 曲线 ──────────────────────────────────────────────────────────
    // 参考： pico-fido src/fido/fido.h:
    //   #define FIDO2_CURVE_P256     1    #define FIDO2_CURVE_BP256R1  9
    //   #define FIDO2_CURVE_P384     2    #define FIDO2_CURVE_BP384R1 10
    //   #define FIDO2_CURVE_P521     3    #define FIDO2_CURVE_BP512R1 11
    //   #define FIDO2_CURVE_X25519   4
    //   #define FIDO2_CURVE_X448     5
    //   #define FIDO2_CURVE_ED25519  6
    //   #define FIDO2_CURVE_ED448    7
    //   #define FIDO2_CURVE_P256K1   8

    #[test]
    fn test_cose_curve_values_match_firmware() {
        assert_eq!(CoseCurve::P256 as u8, 1);
        assert_eq!(CoseCurve::P384 as u8, 2);
        assert_eq!(CoseCurve::P521 as u8, 3);
        assert_eq!(CoseCurve::X25519 as u8, 4);
        assert_eq!(CoseCurve::X448 as u8, 5);
        assert_eq!(CoseCurve::Ed25519 as u8, 6);
        assert_eq!(CoseCurve::Ed448 as u8, 7);
        assert_eq!(CoseCurve::P256K1 as u8, 8);
        assert_eq!(CoseCurve::BP256R1 as u8, 9);
        assert_eq!(CoseCurve::BP384R1 as u8, 10);
        assert_eq!(CoseCurve::BP512R1 as u8, 11);
    }

    // ── CTAP2 错误码 ────────────────────────────────────────────────────
    // 参考： pico-fido src/fido/ctap.h: #define CTAP2_ERR_* defines

    #[test]
    fn test_ctap2_error_values_match_firmware() {
        assert_eq!(Ctap2Error::Success as u8, 0x00);
        assert_eq!(Ctap2Error::CborUnexpectedType as u8, 0x11);
        assert_eq!(Ctap2Error::InvalidCbor as u8, 0x12);
        assert_eq!(Ctap2Error::MissingParameter as u8, 0x14);
        assert_eq!(Ctap2Error::LimitExceeded as u8, 0x15);
        assert_eq!(Ctap2Error::FpDatabaseFull as u8, 0x17);
        assert_eq!(Ctap2Error::LargeBlobStorageFull as u8, 0x18);
        assert_eq!(Ctap2Error::CredentialExcluded as u8, 0x19);
        assert_eq!(Ctap2Error::Processing as u8, 0x21);
        assert_eq!(Ctap2Error::InvalidCredential as u8, 0x22);
        assert_eq!(Ctap2Error::UserActionPending as u8, 0x23);
        assert_eq!(Ctap2Error::OperationPending as u8, 0x24);
        assert_eq!(Ctap2Error::NoOperations as u8, 0x25);
        assert_eq!(Ctap2Error::UnsupportedAlgorithm as u8, 0x26);
        assert_eq!(Ctap2Error::OperationDenied as u8, 0x27);
        assert_eq!(Ctap2Error::KeyStoreFull as u8, 0x28);
        assert_eq!(Ctap2Error::UnsupportedOption as u8, 0x2B);
        assert_eq!(Ctap2Error::InvalidOption as u8, 0x2C);
        assert_eq!(Ctap2Error::KeepaliveCancel as u8, 0x2D);
        assert_eq!(Ctap2Error::NoCredentials as u8, 0x2E);
        assert_eq!(Ctap2Error::UserActionTimeout as u8, 0x2F);
        assert_eq!(Ctap2Error::NotAllowed as u8, 0x30);
        assert_eq!(Ctap2Error::PinInvalid as u8, 0x31);
        assert_eq!(Ctap2Error::PinBlocked as u8, 0x32);
        assert_eq!(Ctap2Error::PinAuthInvalid as u8, 0x33);
        assert_eq!(Ctap2Error::PinAuthBlocked as u8, 0x34);
        assert_eq!(Ctap2Error::PinNotSet as u8, 0x35);
        assert_eq!(Ctap2Error::PuatRequired as u8, 0x36);
        assert_eq!(Ctap2Error::PinPolicyViolation as u8, 0x37);
        assert_eq!(Ctap2Error::RequestTooLarge as u8, 0x39);
        assert_eq!(Ctap2Error::ActionTimeout as u8, 0x3A);
        assert_eq!(Ctap2Error::UpRequired as u8, 0x3B);
        assert_eq!(Ctap2Error::UvBlocked as u8, 0x3C);
        assert_eq!(Ctap2Error::IntegrityFailure as u8, 0x3D);
        assert_eq!(Ctap2Error::InvalidSubcommand as u8, 0x3E);
        assert_eq!(Ctap2Error::UvInvalid as u8, 0x3F);
        assert_eq!(Ctap2Error::UnauthorizedPermission as u8, 0x40);
    }

    // ── VendorCommand 命令码 ──────────────────────────────────────────────────
    // 参考： pico-fido src/fido/ctap.h:
    //   #define CTAP_VENDOR_BACKUP     0x01
    //   #define CTAP_VENDOR_MSE        0x02
    //   #define CTAP_VENDOR_UNLOCK     0x03
    //   #define CTAP_VENDOR_EA         0x04
    //   #define CTAP_VENDOR_ADMIN_PIN  0x08
    // 注：PhysicalOptions(0x05) 和 Memory(0x06) 属于旧版（<=v7.2），
    // 在后续固件版本中已移除。

    #[test]
    fn test_vendor_command_values_match_firmware() {
        assert_eq!(VendorCommand::Backup as u8, 0x01);
        assert_eq!(VendorCommand::ManageSecurityEnvironment as u8, 0x02);
        assert_eq!(VendorCommand::Unlock as u8, 0x03);
        assert_eq!(VendorCommand::EnterpriseAttestation as u8, 0x04);
        // PhysicalOptions(0x05) 和 Memory(0x06) 为旧版 <=v7.2
        assert_eq!(VendorCommand::PhysicalOptions as u8, 0x05);
        assert_eq!(VendorCommand::Memory as u8, 0x06);
        assert_eq!(VendorCommand::AdminPin as u8, 0x08);
    }

    // ── RS-Key 厂商命令 ────────────────────────────────────────────────
    // 参考： RS-Key protocol docs §9

    #[test]
    fn test_rskey_vendor_cmd_value() {
        assert_eq!(RSKEY_CTAPHID_VENDOR_CMD, 0x41);
    }

    // ── 共享协议常量 ────────────────────────────────────────────
    // 参考： pico-fido src/fido/fido.h, src/fido/ctap.h

    #[test]
    fn test_size_constants_match_firmware() {
        assert_eq!(CTAP_APPID_SIZE, 32);
        assert_eq!(CTAP_CHAL_SIZE, 32);
        assert_eq!(CTAP_EC_KEY_SIZE, 32);
        assert_eq!(CTAP_EC_POINT_SIZE, 65);
        assert_eq!(CTAP_MAX_KH_SIZE, 128);
        assert_eq!(KEY_HANDLE_LEN, 64);
        assert_eq!(CTAP_MAX_EC_SIG_SIZE, 72);
        assert_eq!(CTAP_CTR_SIZE, 4);
        assert_eq!(MAX_PIN_RETRIES, 8);
        assert_eq!(MAX_CREDENTIAL_COUNT_IN_LIST, 16);
        assert_eq!(MAX_CRED_ID_LENGTH, 1024);
        assert_eq!(MAX_RESIDENT_CREDENTIALS, 256);
        assert_eq!(MAX_CREDBLOB_LENGTH, 128);
        assert_eq!(MAX_MSG_SIZE, 1024);
        assert_eq!(MAX_FRAGMENT_LENGTH, 960);
        assert_eq!(MAX_LARGE_BLOB_SIZE, 2048);
    }

    // ── 厂商配置命令 ID ────────────────────────────────────────────
    // 参考： pico-fido src/fido/ctap.h (tagged releases v3.0–v7.6)
    //            RS-Key 协议文档 §11（针对物理配置命令）
    //
    // PicoForge 的取值与所有已打标签的版本（v3.0–v7.6）一致。`main`
    // 分支将这些值重构为 0x000X... 前缀（未发布）——与当前目标版本无关。
    //
    // v3.0+: AuthEncryptionEnable(0x03e4...), AuthEncryptionDisable(0x1831...)
    // v7.0+: EnterpriseAttestationUpload(0x66f2...), PinComplexityPolicy(0x6c07...)
    // v7.0+：PhysicalOptions 从 0x969f...（v6.0–6.4）改为 0x269f...（v7.0+）
    // main（未发布）：全部改为 0x000X... 前缀，移除了 PHY 选项

    #[test]
    fn test_vendor_config_command_from_u64() {
        assert_eq!(
            VendorConfigCommand::from_u64(0x03e43f56b34285e2),
            Some(VendorConfigCommand::AuthEncryptionEnable)
        );
        assert_eq!(
            VendorConfigCommand::from_u64(0x1831a40f04a25ed9),
            Some(VendorConfigCommand::AuthEncryptionDisable)
        );
        assert_eq!(
            VendorConfigCommand::from_u64(0x66f2a674c29a8dcf),
            Some(VendorConfigCommand::EnterpriseAttestationUpload)
        );
        assert_eq!(
            VendorConfigCommand::from_u64(0x6c07d70fe96c3897),
            Some(VendorConfigCommand::PinComplexityPolicy)
        );
    }

    #[test]
    fn test_physical_vendor_config_ids_match_rskey_protocol() {
        // 这 4 个取值已对照 RS-Key 协议文档 §11 验证
        assert_eq!(
            VendorConfigCommand::from_u64(0x6fcb19b0cbe3acfa),
            Some(VendorConfigCommand::PhysicalVidPid)
        );
        assert_eq!(
            VendorConfigCommand::from_u64(0x7b392a394de9f948),
            Some(VendorConfigCommand::PhysicalLedGpio)
        );
        assert_eq!(
            VendorConfigCommand::from_u64(0x76a85945985d02fd),
            Some(VendorConfigCommand::PhysicalLedBrightness)
        );
        assert_eq!(
            VendorConfigCommand::from_u64(0x269f3b09eceb805f),
            Some(VendorConfigCommand::PhysicalOptions)
        );
    }

    #[test]
    fn test_vendor_config_command_unknown_returns_none() {
        assert!(VendorConfigCommand::from_u64(0).is_none());
        assert!(VendorConfigCommand::from_u64(0xDEADBEEF).is_none());
    }

    #[test]
    fn test_vendor_config_command_display() {
        assert_eq!(
            VendorConfigCommand::AuthEncryptionEnable.to_string(),
            "AuthEncryptionEnable"
        );
        assert_eq!(
            VendorConfigCommand::PhysicalVidPid.to_string(),
            "PhysicalVidPid"
        );
    }

    // ── FidoCertification ────────────────────────────────────────────────────

    #[test]
    fn test_fido_certification_from_str() {
        assert_eq!(
            FidoCertification::from_str("0x03E43F56B34285E2"),
            Some(FidoCertification::AuthEncryption)
        );
        assert_eq!(
            FidoCertification::from_str("03E43F56B34285E2"),
            Some(FidoCertification::AuthEncryption)
        );
        assert_eq!(
            FidoCertification::from_str("0x6FCB19B0CBE3ACFA"),
            Some(FidoCertification::PhysicalVidPid)
        );
        assert!(FidoCertification::from_str("unknown").is_none());
    }

    #[test]
    fn test_fido_certification_display() {
        assert_eq!(FidoCertification::AuthEncryption.to_string(), "认证加密");
        assert_eq!(
            FidoCertification::PhysicalVidPid.to_string(),
            "物理 VID/PID"
        );
        assert_eq!(FidoCertification::PinComplexity.to_string(), "PIN 复杂度");
    }

    // ── 凭据管理子命令 ────────────────────────────────────

    #[test]
    fn test_credential_mgmt_sub_command_values() {
        assert_eq!(CredentialMgmtSubCommand::GetCredsMetadata as u8, 0x01);
        assert_eq!(CredentialMgmtSubCommand::EnumerateRpsBegin as u8, 0x02);
        assert_eq!(CredentialMgmtSubCommand::EnumerateRpsGetNextRp as u8, 0x03);
        assert_eq!(
            CredentialMgmtSubCommand::EnumerateCredentialsBegin as u8,
            0x04
        );
        assert_eq!(
            CredentialMgmtSubCommand::EnumerateCredentialsGetNextCredential as u8,
            0x05
        );
        assert_eq!(CredentialMgmtSubCommand::DeleteCredential as u8, 0x06);
        assert_eq!(CredentialMgmtSubCommand::UpdateUserInformation as u8, 0x07);
    }

    // ── AAGUID ───────────────────────────────────────────────────────────────

    #[test]
    fn test_aaguid_is_pico_fido_default() {
        let expected: [u8; 16] = [
            0x89, 0xFB, 0x94, 0xB7, 0x06, 0xC9, 0x36, 0x73, 0x9B, 0x7E, 0x30, 0x52, 0x6D, 0x96,
            0x81, 0x45,
        ];
        assert_eq!(AAGUID, expected);
        assert_eq!(AAGUID.len(), 16);
    }

    // ── 厂商命令常量 ─────────────────────────────────────────────

    #[test]
    fn test_vendor_cbor_and_config_cmds() {
        assert_eq!(CTAP_VENDOR_CBOR_CMD, 0xC1);
        assert_eq!(CTAP_VENDOR_CONFIG_CMD, 0xC2);
    }

    // ── GetInfo 响应键常量 ───────────────────────────────────────
    // 这些是 CTAP 2.1 GetInfo 响应键

    #[test]
    fn test_get_info_response_keys() {
        assert_eq!(Ctap2GetInfoKey::Versions as u8, 0x01);
        assert_eq!(Ctap2GetInfoKey::Extensions as u8, 0x02);
        assert_eq!(Ctap2GetInfoKey::Aaguid as u8, 0x03);
        assert_eq!(Ctap2GetInfoKey::Options as u8, 0x04);
        assert_eq!(Ctap2GetInfoKey::MaxMsgSize as u8, 0x05);
        assert_eq!(Ctap2GetInfoKey::PinUvAuthProtocols as u8, 0x06);
        assert_eq!(Ctap2GetInfoKey::MaxCredentialCountInList as u8, 0x07);
        assert_eq!(Ctap2GetInfoKey::MaxCredentialIdLength as u8, 0x08);
        assert_eq!(Ctap2GetInfoKey::FirmwareVersion as u8, 0x0E);
        assert_eq!(
            Ctap2GetInfoKey::RemainingDiscoverableCredentials as u8,
            0x14
        );
    }

    // ── MakeCredential 参数键 ────────────────────────────────────────────

    #[test]
    fn test_make_credential_param_keys() {
        assert_eq!(MakeCredentialParam::ClientDataHash as u8, 0x01);
        assert_eq!(MakeCredentialParam::Rp as u8, 0x02);
        assert_eq!(MakeCredentialParam::User as u8, 0x03);
        assert_eq!(MakeCredentialParam::PubKeyCredParams as u8, 0x04);
        assert_eq!(MakeCredentialParam::ExcludeList as u8, 0x05);
        assert_eq!(MakeCredentialParam::EnterpriseAttestation as u8, 0x0A);
    }
}
