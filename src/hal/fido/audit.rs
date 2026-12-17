//! 用于 RS-Key 防篡改审计日志的解析与校验辅助函数。

use ring::{digest, signature};

/// 线路上每条日志条目的字节数。
pub const ENTRY_LEN: usize = 20;

/// 置于已签名检查点消息之前的域分隔标签。
const CKPT_TAG: &[u8] = b"RSK-AUDIT-CKPT-v1";

/// `EV_RESET` —— 恢复出厂设置事件（注销回执要求此事件存在）。
pub const EVT_RESET: u8 = 0x04;

/// 一条解码后的 20 字节审计日志条目：序号、运行时长、事件、辅助字节和 8 字节详情。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u32,
    pub uptime_ms: u32,
    pub event: u8,
    pub aux: u8,
    pub detail: [u8; 8],
}

impl AuditEntry {
    pub fn event_label(&self) -> String {
        match event_name(self.event) {
            Some(name) => name.to_string(),
            None => format!("0x{:02x}", self.event),
        }
    }
    pub fn uptime_s(&self) -> f64 {
        self.uptime_ms as f64 / 1000.0
    }
    pub fn detail_hex(&self) -> String {
        hex::encode(self.detail)
    }
}

/// 一个日志窗口及其在本地重新计算的链头。
#[derive(Debug, Clone)]
pub struct AuditJournal {
    /// 首个有效序号（`start` 之前的旧条目已折叠进 epoch）。
    pub start: u32,
    /// 最后一个序号加一。
    pub seq_next: u32,
    pub epoch: [u8; 32],
    /// 对导出窗口折叠计算得到的链头（`fold_chain`）。
    pub head: [u8; 32],
    pub entries: Vec<AuditEntry>,
}

/// `audit verify` 的结果：日志加上检查点校验结果。也通过 `expected_match` 用于身份核验（`inventory verify`）。
#[derive(Debug, Clone)]
pub struct AuditVerification {
    pub journal: AuditJournal,
    /// 使用返回的公钥校验的 DEVK 检查点签名。
    pub signature_ok: bool,
    /// 已签名链头与本地折叠链头一致（不存在读取/签名竞态）。
    pub head_matches: bool,
    pub pubkey_hex: String,
    pub fingerprint: String,
    pub seq_signed: u32,
    /// 已签名的链头（十六进制）和 DER 签名（十六进制）——用于注销回执。
    pub signed_head_hex: String,
    pub signature_hex: String,
    /// 提供了预期密钥时为 `Some(true/false)`，否则为 `None`。
    pub expected_match: Option<bool>,
}

impl AuditVerification {
    /// 日志是否可信：签名与链头绑定，且固定的密钥（如有）匹配。
    pub fn authentic(&self) -> bool {
        self.signature_ok && self.head_matches && self.expected_match != Some(false)
    }
}

/// 事件 ID 的可读名称，未知 ID 返回 `None`。
pub fn event_name(event: u8) -> Option<&'static str> {
    Some(match event {
        0x01 => "BOOT",
        0x02 => "MAKE_CREDENTIAL",
        0x03 => "GET_ASSERTION",
        0x04 => "RESET",
        0x05 => "PIN_SET",
        0x06 => "PIN_CHANGE",
        0x07 => "PIN_LOCKOUT",
        0x08 => "CFG_MIN_PIN",
        0x09 => "CFG_ENTERPRISE_ATT",
        0x0A => "LOCK_ENGAGE",
        0x0B => "LOCK_RELEASE",
        0x0C => "BACKUP_EXPORT",
        0x0D => "BACKUP_LOAD",
        0x0E => "BACKUP_FINALIZE",
        0x0F => "U2F_REGISTER",
        0x10 => "U2F_AUTH",
        0x11 => "CHECKPOINT",
        0x12 => "ATT_IMPORT",
        0x13 => "ATT_CLEAR",
        0x14 => "CFG_ALWAYS_UV",
        0x15 => "CONFIG_WRITE",
        _ => return None,
    })
}

/// 解析由 20 字节条目拼接而成的数据；末尾不足一条条目的字节将被忽略。
pub fn parse_entries(bytes: &[u8]) -> Vec<AuditEntry> {
    bytes
        .as_chunks::<ENTRY_LEN>()
        .0
        .iter()
        .map(|e| AuditEntry {
            seq: u32::from_le_bytes([e[0], e[1], e[2], e[3]]),
            uptime_ms: u32::from_le_bytes([e[4], e[5], e[6], e[7]]),
            event: e[8],
            aux: e[9],
            detail: e[10..18].try_into().unwrap(),
        })
        .collect()
}

/// 在窗口上折叠 epoch 累加器：每条条目执行 `h = SHA256(h || entry)`。
pub fn fold_chain(epoch: &[u8; 32], entries: &[u8]) -> [u8; 32] {
    let mut h = *epoch;
    for chunk in entries.chunks(ENTRY_LEN) {
        let mut buf = [0u8; 32 + ENTRY_LEN];
        buf[..32].copy_from_slice(&h);
        buf[32..32 + chunk.len()].copy_from_slice(chunk);
        let d = digest::digest(&digest::SHA256, &buf[..32 + chunk.len()]);
        h.copy_from_slice(d.as_ref());
    }
    h
}

/// 16 个十六进制字符的证明密钥指纹（`sha256(pubkey)[..8]`）。
pub fn fingerprint(pubkey: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, pubkey);
    hex::encode(&d.as_ref()[..8])
}

/// 校验对 `head ‖ seq ‖ challenge` 的 DEVK 检查点签名。
pub fn verify_checkpoint(
    head: &[u8],
    seq: u32,
    sig: &[u8],
    pubkey: &[u8],
    challenge: &[u8],
) -> bool {
    let mut msg = Vec::with_capacity(CKPT_TAG.len() + head.len() + 4 + challenge.len());
    msg.extend_from_slice(CKPT_TAG);
    msg.extend_from_slice(head);
    msg.extend_from_slice(&seq.to_le_bytes());
    msg.extend_from_slice(challenge);
    let vk = signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, pubkey);
    vk.verify(&msg, sig).is_ok()
}

/// 组装日志窗口，检查其长度是否与 `[start, seq_next)` 匹配。
pub fn build_journal(
    start: u32,
    seq_next: u32,
    epoch: [u8; 32],
    entries_bytes: &[u8],
) -> Result<AuditJournal, String> {
    let expected = (seq_next.saturating_sub(start) as usize) * ENTRY_LEN;
    if !entries_bytes.len().is_multiple_of(ENTRY_LEN) || entries_bytes.len() != expected {
        return Err("导出长度与窗口不匹配——日志是否已损坏？".into());
    }
    Ok(AuditJournal {
        start,
        seq_next,
        epoch,
        head: fold_chain(&epoch, entries_bytes),
        entries: parse_entries(entries_bytes),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    fn entry(seq: u32, event: u8) -> Vec<u8> {
        let mut e = vec![0u8; ENTRY_LEN];
        e[0..4].copy_from_slice(&seq.to_le_bytes());
        e[8] = event;
        e
    }

    #[test]
    fn parses_and_labels_entries() {
        let mut bytes = entry(5, 0x01);
        bytes.extend(entry(6, 0xAB)); // 未知 ID
        let parsed = parse_entries(&bytes);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].seq, 5);
        assert_eq!(parsed[0].event_label(), "BOOT");
        assert_eq!(parsed[1].event_label(), "0xab");
    }

    #[test]
    fn fold_is_deterministic_and_chained() {
        let epoch = [7u8; 32];
        let mut w = entry(1, 0x01);
        w.extend(entry(2, 0x03));
        let h1 = fold_chain(&epoch, &w);
        // 再折叠一条条目必须改变链头（链式特性）。
        let mut w2 = w.clone();
        w2.extend(entry(3, 0x04));
        assert_ne!(h1, fold_chain(&epoch, &w2));
        // 相同输入 → 相同输出。
        assert_eq!(h1, fold_chain(&epoch, &w));
    }

    #[test]
    fn build_journal_rejects_length_mismatch() {
        assert!(build_journal(0, 3, [0u8; 32], &entry(0, 0x01)).is_err());
        let mut w = entry(0, 0x01);
        w.extend(entry(1, 0x01));
        assert!(build_journal(0, 2, [0u8; 32], &w).is_ok());
    }

    #[test]
    fn checkpoint_roundtrip_verifies_and_rejects_tamper() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pubkey = kp.public_key().as_ref().to_vec();

        let head = [0x11u8; 32];
        let seq = 42u32;
        let challenge = [0x22u8; 16];
        let mut msg = Vec::new();
        msg.extend_from_slice(CKPT_TAG);
        msg.extend_from_slice(&head);
        msg.extend_from_slice(&seq.to_le_bytes());
        msg.extend_from_slice(&challenge);
        let sig = kp.sign(&rng, &msg).unwrap();

        assert!(verify_checkpoint(
            &head,
            seq,
            sig.as_ref(),
            &pubkey,
            &challenge
        ));
        // 不同的挑战必须校验失败（新鲜性），错误的密钥也一样。
        assert!(!verify_checkpoint(
            &head,
            seq,
            sig.as_ref(),
            &pubkey,
            &[0x23u8; 16]
        ));
        assert!(!verify_checkpoint(
            &head,
            seq + 1,
            sig.as_ref(),
            &pubkey,
            &challenge
        ));
    }

    #[test]
    fn fingerprint_is_16_hex_chars() {
        assert_eq!(fingerprint(&[0x04u8; 65]).len(), 16);
    }
}
