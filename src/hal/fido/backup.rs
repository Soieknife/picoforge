//! 用于 FIDO 种子备份、恢复和 BIP-39 生成的密码学辅助函数。

use ring::aead;
use ring::hkdf;
use std::str::FromStr;

/// 由厂商 STATE 子命令报告的软锁定 / 备份状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupStatus {
    pub sealed: bool,
    pub has_seed: bool,
    pub locked: bool,
    pub unlocked: bool,
}

struct Len32;
impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

/// 派生 32 字节通道密钥：`HKDF-SHA256(salt="", ikm=z, info=aad)`。`aad` 是设备的非压缩 P-256 点（`0x04 ‖ x ‖ y`）。
pub fn derive_channel_key(z: &[u8], aad: &[u8]) -> [u8; 32] {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, b"").extract(z);
    let info: [&[u8]; 1] = [aad];
    let okm = prk.expand(&info, Len32).expect("hkdf expand");
    let mut key = [0u8; 32];
    okm.fill(&mut key).expect("hkdf fill");
    key
}

/// 解密绑定到 `aad` 的 `nonce(12) ‖ ciphertext‖tag`，返回明文。
pub fn chacha_open(key: &[u8; 32], nonce_and_ct: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    if nonce_and_ct.len() < 12 + 16 {
        return Err("密文过短".into());
    }
    let (nonce_b, ct) = nonce_and_ct.split_at(12);
    let ubk =
        aead::UnboundKey::new(&aead::CHACHA20_POLY1305, key).map_err(|_| "密钥错误".to_string())?;
    let lk = aead::LessSafeKey::new(ubk);
    let nonce = aead::Nonce::assume_unique_for_key(nonce_b.try_into().unwrap());
    let mut buf = ct.to_vec();
    let pt = lk
        .open_in_place(nonce, aead::Aad::from(aad), &mut buf)
        .map_err(|_| "解密失败（通道错误 / 数据被篡改）".to_string())?;
    Ok(pt.to_vec())
}

/// 用 `nonce`+`aad` 加密 `plaintext`，返回 `nonce(12) ‖ ciphertext‖tag`。
pub fn chacha_seal(
    key: &[u8; 32],
    nonce_b: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    let ubk =
        aead::UnboundKey::new(&aead::CHACHA20_POLY1305, key).map_err(|_| "密钥错误".to_string())?;
    let lk = aead::LessSafeKey::new(ubk);
    let nonce = aead::Nonce::assume_unique_for_key(*nonce_b);
    let mut buf = plaintext.to_vec();
    lk.seal_in_place_append_tag(nonce, aead::Aad::from(aad), &mut buf)
        .map_err(|_| "加密失败".to_string())?;
    let mut blob = nonce_b.to_vec();
    blob.extend(buf);
    Ok(blob)
}

/// 将 32 字节种子呈现为 24 词 BIP-39 助记词。
pub fn seed_to_mnemonic(seed: &[u8; 32]) -> Result<String, String> {
    bip39::Mnemonic::from_entropy(seed)
        .map(|m| m.to_string())
        .map_err(|e| e.to_string())
}

/// 将 24 词 BIP-39 助记词解析回 32 字节种子。
pub fn mnemonic_to_seed(phrase: &str) -> Result<[u8; 32], String> {
    let m = bip39::Mnemonic::from_str(phrase.trim())
        .map_err(|e| format!("无效的 BIP-39 助记词：{e}"))?;
    let (entropy, len) = m.to_entropy_array();
    if len != 32 {
        return Err(format!("助记词编码了 {len} 字节，应为 32 字节"));
    }
    Ok(entropy[..32].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_key_is_deterministic_and_32_bytes() {
        let z = [3u8; 32];
        let aad = [0x04u8; 65];
        let k1 = derive_channel_key(&z, &aad);
        assert_eq!(k1, derive_channel_key(&z, &aad));
        // 不同的 AAD 必须改变密钥。
        let mut aad2 = aad;
        aad2[1] ^= 1;
        assert_ne!(k1, derive_channel_key(&z, &aad2));
    }

    #[test]
    fn chacha_roundtrip_and_aad_binding() {
        let key = [7u8; 32];
        let nonce = [9u8; 12];
        let aad = b"\x04aad-point";
        let seed = [0x42u8; 32];
        let blob = chacha_seal(&key, &nonce, &seed, aad).unwrap();
        assert_eq!(&blob[..12], &nonce);
        assert_eq!(chacha_open(&key, &blob, aad).unwrap(), seed);
        // 错误的 AAD 必须安全地失败（fail closed）。
        assert!(chacha_open(&key, &blob, b"other").is_err());
    }

    #[test]
    fn mnemonic_roundtrip_is_24_words() {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let phrase = seed_to_mnemonic(&seed).unwrap();
        assert_eq!(phrase.split_whitespace().count(), 24);
        assert_eq!(mnemonic_to_seed(&phrase).unwrap(), seed);
        assert!(mnemonic_to_seed("not a valid phrase").is_err());
    }
}
