//! 智能卡 applet 的持久化 PC/SC CCID 会话。

// `send_chained` 由 PIV/OpenPGP 导入阶段使用，而非 OATH。
#![allow(dead_code)]

use super::pcsc::{active_device_serial, ordered_readers, probe_device_identity};
use crate::error::PFError;
use crate::hal::apdu::{
    Apdu, CLA_CHAIN, CLA_ISO, INS_GET_RESPONSE, INS_SELECT, INS_SEND_REMAINING, StatusWord,
};
use pcsc::{Context, Protocols, Scope, ShareMode};

/// 在通过 GET RESPONSE 组装之前读取的单个 PC/SC 响应块的最大大小。
const RX_BUF: usize = 4096;
/// 链式写入中命令数据分片的最大长度（ISO 短 Lc 上限）。
const CHAIN_CHUNK: usize = 255;

/// 已打开的 PC/SC 卡片，绑定到某个 applet（通过 AID 选择）。
pub struct CcidSession {
    card: pcsc::Card,
    /// applet 的 `SELECT` 响应（FCI／版本块），按具体 applet 解析。
    pub select_resp: Vec<u8>,
    _session: std::sync::MutexGuard<'static, ()>,
}

impl CcidSession {
    /// 查找 PicoFido 或 RS-Key 读卡器，然后 `SELECT` 给定的 applet AID。
    pub fn open(aid: &[u8]) -> Result<Self, PFError> {
        let session_guard = super::pcsc::session_guard();
        let ctx = Context::establish(Scope::User).map_err(PFError::Pcsc)?;
        let readers = ordered_readers(&ctx)?;
        if readers.is_empty() {
            return Err(PFError::NoDevice);
        }

        let select = Apdu::read(CLA_ISO, INS_SELECT, 0x04, 0x00, aid);
        let expected_serial = active_device_serial();
        let mut last_error = None;
        for reader in readers {
            let reader_name = reader.to_string_lossy();
            let card = match ctx.connect(reader.as_c_str(), ShareMode::Shared, Protocols::ANY) {
                Ok(card) => card,
                Err(error) => {
                    last_error = Some(error.to_string());
                    continue;
                }
            };
            let identity = match probe_device_identity(&card) {
                Ok(Some(identity)) => identity,
                Ok(None) => continue,
                Err(error) => {
                    log::debug!("无法识别 PC/SC 读卡器 {reader_name}：{error}");
                    last_error = Some(error);
                    continue;
                }
            };
            if expected_serial
                .as_deref()
                .is_some_and(|serial| serial != identity.serial)
            {
                continue;
            }

            let mut session = Self {
                _session: session_guard,
                card,
                select_resp: Vec::new(),
            };
            match session.transceive_full(&select) {
                Ok(response) => {
                    session.select_resp = response;
                    log::info!(
                        "已在读卡器 {reader_name} 上打开 {:?} applet",
                        identity.firmware_type
                    );
                    return Ok(session);
                }
                Err(error) => {
                    log::debug!("读卡器 {reader_name} 上的 applet 不可用：{error}");
                    return Err(error);
                }
            }
        }

        let detail = last_error
            .map(|error| format!("（{error}）"))
            .unwrap_or_default();
        Err(PFError::Device(format!(
            "没有任何 PicoFido 或 RS-Key 读卡器提供该 applet——请在“配置”中启用该 applet 和 CCID{detail}"
        )))
    }

    /// 发送单个 APDU，返回 `(response_data, status_word)`。
    pub fn transceive(&self, apdu: &Apdu) -> Result<(Vec<u8>, StatusWord), PFError> {
        let tx = apdu.encode();
        let mut rx = [0u8; RX_BUF];
        let resp = self.card.transmit(&tx, &mut rx).map_err(PFError::Pcsc)?;
        if resp.len() < 2 {
            return Err(PFError::Device("APDU 响应被截断".into()));
        }
        let (data, sw) = resp.split_at(resp.len() - 2);
        Ok((
            data.to_vec(),
            StatusWord(u16::from_be_bytes([sw[0], sw[1]])),
        ))
    }

    /// 发送 APDU，并通过 `61xx` 续传（GET RESPONSE）组装完整响应，支持一次 `6Cxx` 重试。
    pub fn transceive_full(&self, apdu: &Apdu) -> Result<Vec<u8>, PFError> {
        self.transceive_paged(apdu, INS_GET_RESPONSE)
    }

    /// 与 [`transceive_full`](Self::transceive_full) 类似，但使用 YKOATH SEND REMAINING（`0xA5`）而非 GET RESPONSE 来获取 `61xx` 分页。
    pub fn transceive_oath(&self, apdu: &Apdu) -> Result<Vec<u8>, PFError> {
        self.transceive_paged(apdu, INS_SEND_REMAINING)
    }

    fn transceive_paged(&self, apdu: &Apdu, continue_ins: u8) -> Result<Vec<u8>, PFError> {
        let mut cmd = apdu.clone();
        let mut out = Vec::new();
        loop {
            let (data, sw) = self.transceive(&cmd)?;
            if let Some(n) = sw.wrong_le() {
                // 6Cxx：用修正后的 Le 重新发送同一命令，此时还没有数据。
                cmd.le = Some(if n == 0 { 256 } else { n as u16 });
                continue;
            }
            out.extend_from_slice(&data);
            if let Some(n) = sw.more_data() {
                cmd = Apdu::read(CLA_ISO, continue_ins, 0, 0, &[]);
                cmd.le = Some(if n == 0 { 256 } else { n as u16 });
                continue;
            }
            if sw.is_ok() {
                return Ok(out);
            }
            return Err(sw.to_error());
        }
    }

    /// 使用 ISO 命令链，将数据超过 255 字节的命令分多个 APDU 片段发送。
    pub fn send_chained(&self, apdu: &Apdu) -> Result<Vec<u8>, PFError> {
        if apdu.data.len() <= CHAIN_CHUNK {
            return self.transceive_full(apdu);
        }
        let data = apdu.data.clone();
        let mut i = 0;
        while data.len() - i > CHAIN_CHUNK {
            let frag = Apdu::write(
                apdu.cla | CLA_CHAIN,
                apdu.ins,
                apdu.p1,
                apdu.p2,
                &data[i..i + CHAIN_CHUNK],
            );
            let (_, sw) = self.transceive(&frag)?;
            if !sw.is_ok() {
                return Err(sw.to_error());
            }
            i += CHAIN_CHUNK;
        }
        let last = Apdu {
            cla: apdu.cla,
            ins: apdu.ins,
            p1: apdu.p1,
            p2: apdu.p2,
            data: data[i..].to_vec(),
            le: apdu.le,
        };
        self.transceive_full(&last)
    }
}
