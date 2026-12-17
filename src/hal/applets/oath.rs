//! 用于 TOTP/HOTP 账号管理的 YKOATH applet 客户端。

// 账号页面使用账号列表与重命名操作；内联测试覆盖那些没有直接页面调用点的协议辅助函数。
#![allow(dead_code)]

use crate::error::PFError;
use crate::hal::apdu::{Apdu, CLA_ISO, tlv};
use crate::hal::transport::ccid::CcidSession;
use ring::rand::{SecureRandom, SystemRandom};
use ring::{hmac, pbkdf2};
use std::num::NonZeroU32;
use std::time::{SystemTime, UNIX_EPOCH};

/// 标准的 Yubico OATH applet AID。
pub const OATH_AID: &[u8] = &[0xA0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01];

// 指令。
const INS_PUT: u8 = 0x01;
const INS_DELETE: u8 = 0x02;
const INS_SET_CODE: u8 = 0x03;
const INS_RESET: u8 = 0x04;
const INS_RENAME: u8 = 0x05;
const INS_LIST: u8 = 0xA1;
const INS_CALCULATE: u8 = 0xA2;
const INS_VALIDATE: u8 = 0xA3;
const INS_CALCULATE_ALL: u8 = 0xA4;

// 数据对象标签。
const TAG_NAME: u32 = 0x71;
const TAG_NAME_LIST: u32 = 0x72;
const TAG_KEY: u32 = 0x73;
const TAG_CHALLENGE: u32 = 0x74;
const TAG_RESPONSE_FULL: u32 = 0x75;
const TAG_RESPONSE_TRUNC: u32 = 0x76;
const TAG_NO_RESPONSE: u32 = 0x77;
const TAG_PROPERTY: u32 = 0x78;
const TAG_VERSION: u32 = 0x79;
const TAG_IMF: u32 = 0x7A;
const TAG_TOUCH_RESPONSE: u32 = 0x7C;

const PROP_TOUCH: u8 = 0x02;
const DEFAULT_PERIOD: u32 = 30;
const ACCESS_KEY_LEN: usize = 16;
const PBKDF2_ITERS: u32 = 1000;
const YKOATH_MIN_KEY_LEN: usize = 14;

/// OATH 凭据类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OathType {
    Totp,
    Hotp,
}

impl OathType {
    fn wire(self) -> u8 {
        match self {
            Self::Hotp => 0x10,
            Self::Totp => 0x20,
        }
    }
    fn from_wire(b: u8) -> Self {
        if b & 0xF0 == 0x10 {
            Self::Hotp
        } else {
            Self::Totp
        }
    }
}

/// 凭据使用的 HMAC 哈希算法。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgo {
    Sha1,
    Sha256,
    Sha512,
}

impl HashAlgo {
    fn wire(self) -> u8 {
        match self {
            Self::Sha1 => 0x01,
            Self::Sha256 => 0x02,
            Self::Sha512 => 0x03,
        }
    }
    fn from_wire(b: u8) -> Self {
        match b & 0x0F {
            0x02 => Self::Sha256,
            0x03 => Self::Sha512,
            _ => Self::Sha1,
        }
    }
    /// `otpauth://` URI 中使用的标签。
    pub fn label(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

/// CALCULATE ALL 之后单个凭据的当前验证码状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeState {
    /// 已计算出的 TOTP 验证码，从其窗口起点起在 `period` 秒内有效。
    Code { value: String, period: u32 },
    /// HOTP —— 基于计数器；使用 [`calculate`] 按需计算。
    Hotp,
    /// 需要物理触摸后设备才会计算验证码。
    Touch,
}

/// 解析后的 OATH 账号（身份标识 + 当前验证码状态）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// 设备上存储的原始凭据 ID（线上的 `0x71` 名称）。
    pub id: String,
    pub issuer: Option<String>,
    pub account: String,
    pub oath_type: OathType,
    pub period: u32,
    pub state: CodeState,
}

/// 要通过 [`put`] 注册的新凭据。
#[derive(Debug, Clone)]
pub struct NewCredential {
    pub issuer: Option<String>,
    pub account: String,
    pub secret: Vec<u8>,
    pub oath_type: OathType,
    pub algorithm: HashAlgo,
    pub digits: u8,
    pub period: u32,
    pub counter: u32,
    pub touch: bool,
}

/// 从 SELECT 响应中解析出的 applet 身份标识。
#[derive(Debug, Clone)]
pub struct OathInfo {
    pub version: [u8; 3],
    /// 用于派生访问密钥的 PBKDF2 盐（设备 ID）。
    pub device_id: Vec<u8>,
    /// SELECT 挑战值 —— 仅在设置了访问码时才存在。
    pub challenge: Option<Vec<u8>>,
}

impl OathInfo {
    pub fn password_set(&self) -> bool {
        self.challenge.is_some()
    }
}

/// 解析 OATH SELECT 响应。
pub fn parse_select(resp: &[u8]) -> OathInfo {
    let mut version = [0u8; 3];
    if let Some(v) = tlv::find(resp, TAG_VERSION) {
        for (i, b) in v.iter().take(3).enumerate() {
            version[i] = *b;
        }
    }
    OathInfo {
        version,
        device_id: tlv::find(resp, TAG_NAME).unwrap_or(&[]).to_vec(),
        challenge: tlv::find(resp, TAG_CHALLENGE).map(|c| c.to_vec()),
    }
}

/// 打开 OATH 会话（SELECT applet）。
pub fn open() -> Result<(CcidSession, OathInfo), PFError> {
    let session = CcidSession::open(OATH_AID)?;
    let info = parse_select(&session.select_resp);
    Ok((session, info))
}

/// 根据密码和设备 ID（盐）派生 16 字节访问密钥。
pub fn derive_access_key(password: &str, device_id: &[u8]) -> [u8; ACCESS_KEY_LEN] {
    let mut key = [0u8; ACCESS_KEY_LEN];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA1,
        NonZeroU32::new(PBKDF2_ITERS).unwrap(),
        device_id,
        password.as_bytes(),
        &mut key,
    );
    key
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    hmac::sign(&k, msg).as_ref().to_vec()
}

fn random8() -> Result<[u8; 8], PFError> {
    let mut c = [0u8; 8];
    SystemRandom::new()
        .fill(&mut c)
        .map_err(|_| PFError::Device("RNG 失败".into()))?;
    Ok(c)
}

/// 使用派生出的访问密钥与 SELECT 挑战值，通过 YKOATH 双向认证解锁受密码保护的 applet。
pub fn validate(session: &CcidSession, key: &[u8], select_challenge: &[u8]) -> Result<(), PFError> {
    let response = hmac_sha1(key, select_challenge);
    let host_challenge = random8()?;
    let mut data = Vec::new();
    tlv::write(&mut data, TAG_RESPONSE_FULL, &response);
    tlv::write(&mut data, TAG_CHALLENGE, &host_challenge);
    session.transceive_full(&Apdu::read(CLA_ISO, INS_VALIDATE, 0, 0, &data))?;
    Ok(())
}

/// 设置（或替换）applet 访问码。设备存储密钥，并在下次 SELECT 时重新锁定。
pub fn set_code(session: &CcidSession, key: &[u8]) -> Result<(), PFError> {
    let challenge = random8()?;
    let response = hmac_sha1(key, &challenge);
    let mut key_tlv = vec![HashAlgo::Sha1.wire()];
    key_tlv.extend_from_slice(key);
    let mut data = Vec::new();
    tlv::write(&mut data, TAG_KEY, &key_tlv);
    tlv::write(&mut data, TAG_CHALLENGE, &challenge);
    tlv::write(&mut data, TAG_RESPONSE_FULL, &response);
    session.transceive_full(&Apdu::write(CLA_ISO, INS_SET_CODE, 0, 0, &data))?;
    Ok(())
}

/// 移除访问码（一个空的密钥 TLV）。
pub fn clear_code(session: &CcidSession) -> Result<(), PFError> {
    let mut data = Vec::new();
    tlv::write(&mut data, TAG_KEY, &[]);
    session.transceive_full(&Apdu::write(CLA_ISO, INS_SET_CODE, 0, 0, &data))?;
    Ok(())
}

fn normalize_ykoath_secret(secret: &[u8]) -> Vec<u8> {
    let mut normalized = secret.to_vec();
    if normalized.len() < YKOATH_MIN_KEY_LEN {
        normalized.resize(YKOATH_MIN_KEY_LEN, 0);
    }
    normalized
}

/// 添加或覆盖凭据。
pub fn put(session: &CcidSession, cred: &NewCredential) -> Result<(), PFError> {
    let id = build_cred_id(
        cred.issuer.as_deref(),
        &cred.account,
        cred.oath_type,
        cred.period,
    );
    let mut key_tlv = vec![cred.oath_type.wire() | cred.algorithm.wire(), cred.digits];
    key_tlv.extend_from_slice(&normalize_ykoath_secret(&cred.secret));

    let mut data = Vec::new();
    tlv::write(&mut data, TAG_NAME, id.as_bytes());
    tlv::write(&mut data, TAG_KEY, &key_tlv);
    if cred.touch {
        // Yubico 的怪癖：属性对象是一个没有长度字节的裸值。
        data.push(TAG_PROPERTY as u8);
        data.push(PROP_TOUCH);
    }
    if cred.oath_type == OathType::Hotp && cred.counter != 0 {
        tlv::write(&mut data, TAG_IMF, &cred.counter.to_be_bytes());
    }
    session.transceive_full(&Apdu::write(CLA_ISO, INS_PUT, 0, 0, &data))?;
    Ok(())
}

/// 根据原始 ID 删除凭据。
pub fn delete(session: &CcidSession, id: &str) -> Result<(), PFError> {
    let mut data = Vec::new();
    tlv::write(&mut data, TAG_NAME, id.as_bytes());
    session.transceive_full(&Apdu::write(CLA_ISO, INS_DELETE, 0, 0, &data))?;
    Ok(())
}

/// 重命名凭据（YubiKey 5.3+ / RS-Key）。
pub fn rename(session: &CcidSession, old_id: &str, new_id: &str) -> Result<(), PFError> {
    let mut data = Vec::new();
    tlv::write(&mut data, TAG_NAME, old_id.as_bytes());
    tlv::write(&mut data, TAG_NAME, new_id.as_bytes());
    session.transceive_full(&Apdu::write(CLA_ISO, INS_RENAME, 0, 0, &data))?;
    Ok(())
}

/// 恢复 applet 出厂设置（销毁所有凭据和访问码）。
pub fn reset(session: &CcidSession) -> Result<(), PFError> {
    session.transceive_full(&Apdu::write(CLA_ISO, INS_RESET, 0xDE, 0xAD, &[]))?;
    Ok(())
}

/// 计算给定周期内单个凭据的验证码（用于 HOTP 以及周期不为 30 秒的 TOTP 凭据）。
pub fn calculate(session: &CcidSession, id: &str, period: u32) -> Result<String, PFError> {
    let counter = time_counter(period.max(1));
    let mut data = Vec::new();
    tlv::write(&mut data, TAG_NAME, id.as_bytes());
    tlv::write(&mut data, TAG_CHALLENGE, &counter.to_be_bytes());
    // P2 = 1 → 截断响应。
    let resp = session.transceive_full(&Apdu::read(CLA_ISO, INS_CALCULATE, 0, 1, &data))?;
    let (_, value) = tlv::TlvIter::new(&resp)
        .next()
        .ok_or_else(|| PFError::Device("空的 CALCULATE 响应".into()))?;
    format_response(value)
}

/// 通过一次 CALCULATE ALL 往返列出所有 OATH 凭据及其当前验证码。
pub fn calculate_all(session: &CcidSession) -> Result<Vec<Account>, PFError> {
    let counter = time_counter(DEFAULT_PERIOD);
    let mut req = Vec::new();
    tlv::write(&mut req, TAG_CHALLENGE, &counter.to_be_bytes());
    let resp = session.transceive_oath(&Apdu::read(CLA_ISO, INS_CALCULATE_ALL, 0, 1, &req))?;

    let mut accounts = Vec::new();
    let mut pending: Option<(String, OathType)> = None;
    for (tag, value) in tlv::TlvIter::new(&resp) {
        if tag == TAG_NAME {
            let id = String::from_utf8_lossy(value).to_string();
            pending = Some((id, OathType::Totp));
            continue;
        }
        let Some((id, _)) = pending.take() else {
            continue;
        };
        let (issuer, account, period) = parse_cred_id(&id);
        let (oath_type, state) = match tag {
            TAG_NO_RESPONSE => (OathType::Hotp, CodeState::Hotp),
            TAG_TOUCH_RESPONSE => (OathType::Totp, CodeState::Touch),
            TAG_RESPONSE_TRUNC | TAG_RESPONSE_FULL => {
                let value_str = format_response(value)?;
                (
                    OathType::Totp,
                    CodeState::Code {
                        value: value_str,
                        period,
                    },
                )
            }
            _ => continue,
        };
        accounts.push(Account {
            id,
            issuer,
            account,
            oath_type,
            period,
            state,
        });
    }

    // 上面计算的非 30 秒 TOTP 验证码使用了 30 秒窗口 —— 需要修正它们。
    for acc in accounts.iter_mut() {
        if acc.oath_type == OathType::Totp
            && acc.period != DEFAULT_PERIOD
            && matches!(acc.state, CodeState::Code { .. })
            && let Ok(code) = calculate(session, &acc.id, acc.period)
        {
            acc.state = CodeState::Code {
                value: code,
                period: acc.period,
            };
        }
    }
    Ok(accounts)
}

/// 给定周期在当前窗口内的剩余秒数。
pub fn seconds_remaining(period: u32) -> u32 {
    let p = period.max(1);
    let now = unix_now();
    p - (now % p as u64) as u32
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn time_counter(period: u32) -> u64 {
    unix_now() / period.max(1) as u64
}

/// 将 CALCULATE/CALCULATE ALL 的响应值格式化为数字形式的 OATH 验证码，可为截断值或完整值。
fn format_response(value: &[u8]) -> Result<String, PFError> {
    let digits = *value
        .first()
        .ok_or_else(|| PFError::Device("验证码响应过短".into()))?;
    let body = &value[1..];
    let num = if body.len() == 4 {
        u32::from_be_bytes([body[0], body[1], body[2], body[3]]) & 0x7FFF_FFFF
    } else if body.len() >= 20 {
        // 完整 HMAC 的动态截断（RFC 4226）。
        let offset = (body[body.len() - 1] & 0x0F) as usize;
        u32::from_be_bytes([
            body[offset],
            body[offset + 1],
            body[offset + 2],
            body[offset + 3],
        ]) & 0x7FFF_FFFF
    } else {
        return Err(PFError::Device("验证码响应格式错误".into()));
    };
    let modulo = 10u32.pow(digits.min(9) as u32);
    Ok(format!("{:0width$}", num % modulo, width = digits as usize))
}

/// 构建 Yubico 凭据 ID：`[<period>/]<issuer>:<account>`，仅对周期非 30 秒的 TOTP 凭据加上周期前缀。
pub fn build_cred_id(
    issuer: Option<&str>,
    account: &str,
    oath_type: OathType,
    period: u32,
) -> String {
    let base = match issuer {
        Some(i) if !i.is_empty() => format!("{i}:{account}"),
        _ => account.to_string(),
    };
    if oath_type == OathType::Totp && period != DEFAULT_PERIOD && period != 0 {
        format!("{period}/{base}")
    } else {
        base
    }
}

/// 将凭据 ID 拆回 `(issuer, account, period)`。
pub fn parse_cred_id(id: &str) -> (Option<String>, String, u32) {
    let (period, rest) = match id.split_once('/') {
        Some((p, r)) if p.parse::<u32>().is_ok() => (p.parse().unwrap(), r),
        _ => (DEFAULT_PERIOD, id),
    };
    match rest.split_once(':') {
        Some((issuer, account)) => (Some(issuer.to_string()), account.to_string(), period),
        None => (None, rest.to_string(), period),
    }
}

/// 将 `otpauth://` URI 解析为 [`NewCredential`]。
pub fn parse_otpauth(uri: &str) -> Result<NewCredential, String> {
    let rest = uri
        .strip_prefix("otpauth://")
        .ok_or("不是 otpauth:// URI")?;
    let (type_part, after) = rest.split_once('/').ok_or("缺少凭据类型")?;
    let oath_type = match type_part.to_ascii_lowercase().as_str() {
        "totp" => OathType::Totp,
        "hotp" => OathType::Hotp,
        _ => return Err("类型必须是 totp 或 hotp".into()),
    };
    let (label, query) = match after.split_once('?') {
        Some((l, q)) => (l, q),
        None => (after, ""),
    };
    let label = url_decode(label);
    let (mut issuer, account) = match label.split_once(':') {
        Some((i, a)) => (Some(i.trim().to_string()), a.trim().to_string()),
        None => (None, label.trim().to_string()),
    };

    let mut secret_b32 = None;
    let mut algorithm = HashAlgo::Sha1;
    let mut digits = 6u8;
    let mut period = DEFAULT_PERIOD;
    let mut counter = 0u32;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = url_decode(v);
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret_b32 = Some(v),
            "issuer" => {
                if !v.is_empty() {
                    issuer = Some(v);
                }
            }
            "algorithm" => {
                algorithm = match v.to_ascii_uppercase().as_str() {
                    "SHA256" => HashAlgo::Sha256,
                    "SHA512" => HashAlgo::Sha512,
                    _ => HashAlgo::Sha1,
                }
            }
            "digits" => digits = v.parse().unwrap_or(6),
            "period" => period = v.parse().unwrap_or(DEFAULT_PERIOD),
            "counter" => counter = v.parse().unwrap_or(0),
            _ => {}
        }
    }

    let secret = base32_decode(&secret_b32.ok_or("缺少密钥")?).ok_or("无效的 base32 密钥")?;
    if secret.is_empty() {
        return Err("密钥为空".into());
    }
    if account.is_empty() {
        return Err("缺少账号名称".into());
    }
    Ok(NewCredential {
        issuer,
        account,
        secret,
        oath_type,
        algorithm,
        digits: digits.clamp(6, 8),
        period,
        counter,
        touch: false,
    })
}

/// 解码 RFC 4648 base32（不区分大小写，忽略填充和空格）。
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits = 0u32;
    let mut nbits = 0u32;
    let mut out = Vec::new();
    for c in s.chars() {
        if c == '=' || c.is_whitespace() || c == '-' {
            continue;
        }
        let up = (c as u8).to_ascii_uppercase();
        let v = ALPHABET.iter().position(|&x| x == up)? as u32;
        bits = (bits << 5) | v;
        nbits += 5;
        if nbits >= 8 {
            nbits -= 8;
            out.push((bits >> nbits) as u8);
        }
    }
    Some(out)
}

/// 用于 URI 标签/参数的最小百分比解码（`+` → 空格，`%XX` → 字节）。
fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push((h * 16 + l) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

/// 将裸 LIST 响应解析为凭据 ID + 类型（在不需要验证码时使用）。`0x72` 值 = `[type|algo, name…]`。
pub fn parse_list(resp: &[u8]) -> Vec<(String, OathType, HashAlgo)> {
    let mut out = Vec::new();
    for (tag, value) in tlv::TlvIter::new(resp) {
        if tag == TAG_NAME_LIST && !value.is_empty() {
            let props = value[0];
            let name = String::from_utf8_lossy(&value[1..]).to_string();
            out.push((name, OathType::from_wire(props), HashAlgo::from_wire(props)));
        }
    }
    out
}

/// 列出设备上的所有凭据 ID（通过 SEND REMAINING 链式获取）。
pub fn list(session: &CcidSession) -> Result<Vec<(String, OathType, HashAlgo)>, PFError> {
    let resp = session.transceive_oath(&Apdu::read(CLA_ISO, INS_LIST, 0, 0, &[]))?;
    Ok(parse_list(&resp))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_decodes_known_vectors() {
        assert_eq!(
            base32_decode("JBSWY3DPEHPK3PXP").unwrap(),
            b"Hello!\xde\xad\xbe\xef"
        );
        assert_eq!(base32_decode("").unwrap(), Vec::<u8>::new());
        // 容忍小写、空格和填充。
        assert_eq!(base32_decode("nb sw y3=dp").unwrap(), b"hello");
        assert!(base32_decode("0189").is_none()); // 无效符号
    }

    #[test]
    fn short_ykoath_secret_is_zero_padded() {
        let secret: Vec<u8> = (0xA0..0xAA).collect();
        let normalized = normalize_ykoath_secret(&secret);

        assert_eq!(normalized.len(), 14);
        assert_eq!(&normalized[..10], secret.as_slice());
        assert_eq!(&normalized[10..], &[0u8; 4]);
    }

    #[test]
    fn ykoath_secret_padding_preserves_boundary_lengths() {
        let thirteen = vec![0x13; 13];
        assert_eq!(
            normalize_ykoath_secret(&thirteen),
            [thirteen, vec![0]].concat()
        );

        let fourteen: Vec<u8> = (0..14).collect();
        assert_eq!(normalize_ykoath_secret(&fourteen), fourteen);

        let longer: Vec<u8> = (0..16).collect();
        assert_eq!(normalize_ykoath_secret(&longer), longer);
    }

    #[test]
    fn short_base32_secret_is_normalized_without_changing_decode_errors() {
        let credential = parse_otpauth("otpauth://totp/example?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(credential.secret, b"Hello!\xde\xad\xbe\xef");
        assert_eq!(normalize_ykoath_secret(&credential.secret).len(), 14);

        assert_eq!(
            parse_otpauth("otpauth://totp/example?secret=0189").unwrap_err(),
            "无效的 base32 密钥"
        );
        assert_eq!(
            parse_otpauth("otpauth://totp/example?secret=").unwrap_err(),
            "密钥为空"
        );
    }

    #[test]
    fn short_key_zero_padding_preserves_hmac_sha1_otp() {
        let short_key = b"1234567890";
        let normalized_key = normalize_ykoath_secret(short_key);
        let time_step = 42u64.to_be_bytes();

        let short_hmac = hmac_sha1(short_key, &time_step);
        let normalized_hmac = hmac_sha1(&normalized_key, &time_step);
        assert_eq!(short_hmac, normalized_hmac);

        let mut short_response = vec![6u8];
        short_response.extend_from_slice(&short_hmac);
        let mut normalized_response = vec![6u8];
        normalized_response.extend_from_slice(&normalized_hmac);
        assert_eq!(format_response(&short_response).unwrap(), "055299");
        assert_eq!(
            format_response(&short_response).unwrap(),
            format_response(&normalized_response).unwrap()
        );
    }

    #[test]
    fn cred_id_roundtrips() {
        assert_eq!(
            build_cred_id(Some("GitHub"), "alice", OathType::Totp, 30),
            "GitHub:alice"
        );
        assert_eq!(
            build_cred_id(Some("AWS"), "bob", OathType::Totp, 60),
            "60/AWS:bob"
        );
        assert_eq!(build_cred_id(None, "solo", OathType::Hotp, 30), "solo");

        assert_eq!(
            parse_cred_id("GitHub:alice"),
            (Some("GitHub".into()), "alice".into(), 30)
        );
        assert_eq!(
            parse_cred_id("60/AWS:bob"),
            (Some("AWS".into()), "bob".into(), 60)
        );
        assert_eq!(parse_cred_id("solo"), (None, "solo".into(), 30));
        // 不是周期前缀的斜杠仍属于账号的一部分。
        assert_eq!(parse_cred_id("a/b:c"), (Some("a/b".into()), "c".into(), 30));
    }

    #[test]
    fn parses_otpauth_uri() {
        let c = parse_otpauth(
            "otpauth://totp/ACME%20Co:john@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60",
        )
        .unwrap();
        assert_eq!(c.issuer.as_deref(), Some("ACME Co"));
        assert_eq!(c.account, "john@example.com");
        assert_eq!(c.oath_type, OathType::Totp);
        assert_eq!(c.algorithm, HashAlgo::Sha256);
        assert_eq!(c.digits, 8);
        assert_eq!(c.period, 60);
        assert_eq!(c.secret, b"Hello!\xde\xad\xbe\xef");
    }

    #[test]
    fn otpauth_requires_secret_and_type() {
        assert!(parse_otpauth("otpauth://totp/x").is_err());
        assert!(parse_otpauth("https://totp/x?secret=AA").is_err());
        assert!(parse_otpauth("otpauth://sms/x?secret=AA").is_err());
    }

    #[test]
    fn truncated_response_formats_code() {
        // digits=6，截断整数 0x0000_04F0 = 1264 → "001264"。
        let value = [6u8, 0x00, 0x00, 0x04, 0xF0];
        assert_eq!(format_response(&value).unwrap(), "001264");
    }

    #[test]
    fn full_hmac_response_dynamic_truncation() {
        // RFC 4226 §5.4 标准 HMAC → 6 位验证码 872921。
        let hmac = [
            0x1f, 0x86, 0x98, 0x69, 0x0e, 0x02, 0xca, 0x16, 0x61, 0x85, 0x50, 0xef, 0x7f, 0x19,
            0xda, 0x8e, 0x94, 0x5b, 0x55, 0x5a,
        ];
        let mut value = vec![6u8];
        value.extend_from_slice(&hmac);
        assert_eq!(format_response(&value).unwrap(), "872921");
    }

    #[test]
    fn list_parses_type_and_algo() {
        let mut resp = Vec::new();
        // 0x72: [0x21, "A:b"] → TOTP + SHA1.
        tlv::write(&mut resp, TAG_NAME_LIST, &[0x21, b'A', b':', b'b']);
        tlv::write(&mut resp, TAG_NAME_LIST, &[0x12, b'h']); // HOTP + SHA256
        let list = parse_list(&resp);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0], ("A:b".to_string(), OathType::Totp, HashAlgo::Sha1));
        assert_eq!(list[1], ("h".to_string(), OathType::Hotp, HashAlgo::Sha256));
    }
}
