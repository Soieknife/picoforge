//! ISO 7816-4 APDU 编码、状态字解码和 BER-TLV 辅助工具。

// 分阶段构建的 applet 基础：一些辅助函数（链式类、重试解码）供后续 applet
// 阶段使用，而非仅用于 OATH 界面。
#![allow(dead_code)]

use crate::error::PFError;

pub mod tlv;

/// GET RESPONSE —— 在 `61xx` 状态后拉取下一块数据（`00 C0 00 00 Le`）。
pub const INS_GET_RESPONSE: u8 = 0xC0;
/// 按 DF 名称 SELECT（`00 A4 04 00`）。
pub const INS_SELECT: u8 = 0xA4;
/// YKOATH SEND REMAINING（`00 A5 00 00 Le`），OATH 用它获取下一页 `61xx` 数据，而非 GET RESPONSE。
pub const INS_SEND_REMAINING: u8 = 0xA5;
/// 我们所通信的 applet 的 ISO 类字节（均使用 `0x00`）。
pub const CLA_ISO: u8 = 0x00;
/// 命令链式类位 —— 除最后一个分片外，每个分片都要设置。
pub const CLA_CHAIN: u8 = 0x10;

/// 命令 APDU；`le` 指定请求的响应长度，`None` 表示纯写入。
#[derive(Debug, Clone)]
pub struct Apdu {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    pub data: Vec<u8>,
    pub le: Option<u16>,
}

impl Apdu {
    /// 期望响应的命令（`Le = 0` 短格式）。
    pub fn read(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Self {
        Self {
            cla,
            ins,
            p1,
            p2,
            data: data.to_vec(),
            le: Some(0),
        }
    }

    /// 纯写入（无 `Le`），适用于仅以状态字响应的命令。
    pub fn write(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Self {
        Self {
            cla,
            ins,
            p1,
            p2,
            data: data.to_vec(),
            le: None,
        }
    }

    /// 编码为线上数据。数据体 ≤255 字节时使用短格式 Lc/Le，更长时使用扩展格式（3 字节 Lc、2 字节 Le）。
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.cla, self.ins, self.p1, self.p2];
        let n = self.data.len();
        if n == 0 {
            if let Some(le) = self.le {
                out.push((le & 0xFF) as u8); // 0 → 256（ISO 短 Le）
            }
        } else if n <= 255 && self.le.map(|le| le <= 256).unwrap_or(true) {
            out.push(n as u8);
            out.extend_from_slice(&self.data);
            if let Some(le) = self.le {
                out.push((le & 0xFF) as u8);
            }
        } else {
            // 扩展格式：3 字节 Lc，若请求则再加 2 字节 Le。
            out.push(0);
            out.extend_from_slice(&(n as u16).to_be_bytes());
            out.extend_from_slice(&self.data);
            if let Some(le) = self.le {
                out.extend_from_slice(&le.to_be_bytes());
            }
        }
        out
    }
}

/// 两字节 ISO 状态字（SW1 SW2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusWord(pub u16);

impl StatusWord {
    pub const OK: u16 = 0x9000;

    pub fn is_ok(self) -> bool {
        self.0 == Self::OK
    }

    /// `61xx` → 通过 GET RESPONSE 可再获取 `xx` 个字节（`0` 表示 256）。
    pub fn more_data(self) -> Option<u8> {
        ((self.0 & 0xFF00) == 0x6100).then_some((self.0 & 0xFF) as u8)
    }

    /// `6Cxx` → 使用 `Le = xx` 重新发送命令。
    pub fn wrong_le(self) -> Option<u8> {
        ((self.0 & 0xFF00) == 0x6C00).then_some((self.0 & 0xFF) as u8)
    }

    /// `63Cx` → 剩余 `x` 次验证尝试（PIN/密码错误）。
    pub fn retries_left(self) -> Option<u8> {
        ((self.0 & 0xFFF0) == 0x63C0).then_some((self.0 & 0x0F) as u8)
    }

    /// 将非 `9000` 状态映射为带类型的面向用户的错误。
    pub fn to_error(self) -> PFError {
        let msg = match self.0 {
            0x6581 => "存储故障 —— 设备内存不足".to_string(),
            0x6982 => "安全状态不满足 —— 请先解锁或验证 PIN".to_string(),
            0x6983 => "认证方法已被阻止".to_string(),
            0x6A80 => "命令数据中的参数不正确".to_string(),
            0x6A81 => "此固件不支持该功能".to_string(),
            0x6A82 => "未找到请求的对象".to_string(),
            0x6A83 => "未找到记录".to_string(),
            0x6A84 => "设备内存不足".to_string(),
            0x6A88 => "未找到引用数据 —— 未设置重置码，或对象未知".to_string(),
            0x6985 => "使用条件不满足".to_string(),
            0x6700 => "长度错误".to_string(),
            0x6B00 => "P1-P2 参数错误".to_string(),
            0x6D00 => "不支持该指令".to_string(),
            0x6E00 => "不支持该 applet 类".to_string(),
            sw if (sw & 0xFFF0) == 0x63C0 => {
                format!("验证失败 —— 还剩 {} 次尝试", sw & 0x0F)
            }
            other => format!("卡片返回状态 0x{other:04X}"),
        };
        PFError::Device(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_case2_no_data_with_le() {
        // LIST：头部 + 单个 Le 字节（0 = 256）。
        assert_eq!(
            Apdu::read(0x00, 0xA1, 0, 0, &[]).encode(),
            vec![0x00, 0xA1, 0, 0, 0x00]
        );
    }

    #[test]
    fn encodes_case3_write_no_le() {
        assert_eq!(
            Apdu::write(0x00, 0x02, 0, 0, &[0x71, 0x01, 0xAA]).encode(),
            vec![0x00, 0x02, 0, 0, 0x03, 0x71, 0x01, 0xAA]
        );
    }

    #[test]
    fn encodes_case4_data_and_le() {
        assert_eq!(
            Apdu::read(0x00, 0xA2, 0, 1, &[0x71, 0x01, 0xAA]).encode(),
            vec![0x00, 0xA2, 0, 1, 0x03, 0x71, 0x01, 0xAA, 0x00]
        );
    }

    #[test]
    fn encodes_extended_lc_when_body_over_255() {
        let body = vec![0x5A; 300];
        let enc = Apdu::write(0x00, 0xDB, 0x3F, 0xFF, &body).encode();
        assert_eq!(&enc[..7], &[0x00, 0xDB, 0x3F, 0xFF, 0x00, 0x01, 0x2C]); // Lc = 0x012C = 300
        assert_eq!(enc.len(), 4 + 3 + 300);
    }

    #[test]
    fn status_word_classification() {
        assert!(StatusWord(0x9000).is_ok());
        assert_eq!(StatusWord(0x6110).more_data(), Some(0x10));
        assert_eq!(StatusWord(0x6C1D).wrong_le(), Some(0x1D));
        assert_eq!(StatusWord(0x63C2).retries_left(), Some(2));
        assert_eq!(StatusWord(0x9000).more_data(), None);
    }

    #[test]
    fn oath_continuation_ins_is_send_remaining() {
        // OATH 分页使用 SEND REMAINING (0xA5)，而非 GET RESPONSE (0xC0)。
        assert_eq!(INS_SEND_REMAINING, 0xA5);
        assert_ne!(INS_SEND_REMAINING, INS_GET_RESPONSE);
    }
}
