//! Rescue applet 的 PC/SC 传输层。

use crate::error::PFError;
use crate::hal::{rescue::constants::*, types::FirmwareType};
use pcsc::{Context, Protocols, Scope, ShareMode};
use std::{
    ffi::CString,
    sync::{Mutex, MutexGuard, OnceLock, RwLock},
};

const RESCUE_PRODUCT_FIDO: u8 = 2;
/// Rescue SELECT 响应的最小载荷：MCU、产品、版本主/次号以及 8 字节芯片 ID；更长的载荷也可接受。
const RESCUE_IDENTITY_LEN: usize = 12;
const RESCUE_MCU_CODES: [u8; 5] = [0, 1, 2, 3, 4];

static ACTIVE_DEVICE_SERIAL: OnceLock<RwLock<Option<String>>> = OnceLock::new();
static SESSION: Mutex<()> = Mutex::new(());

pub(crate) fn session_guard() -> MutexGuard<'static, ()> {
    SESSION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Debug, Clone)]
pub(crate) struct PcscDeviceIdentity {
    pub serial: String,
    pub firmware_type: FirmwareType,
}

pub(crate) fn set_active_device_serial(serial: Option<String>) {
    let serial = serial.filter(|value| !value.is_empty() && value != "Unknown");
    *ACTIVE_DEVICE_SERIAL
        .get_or_init(|| RwLock::new(None))
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = serial;
}

pub(crate) fn active_device_serial() -> Option<String> {
    ACTIVE_DEVICE_SERIAL
        .get_or_init(|| RwLock::new(None))
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// 在已打开的 PC/SC 卡片上探测特定于固件的 Rescue 身份响应。
pub(crate) fn probe_device_identity(
    card: &pcsc::Card,
) -> Result<Option<PcscDeviceIdentity>, String> {
    let response = select_aid(card, RESCUE_AID)?;
    if response.len() < RESCUE_IDENTITY_LEN + 2 || !response.ends_with(&SW_SUCCESS) {
        return Ok(None);
    }
    let data = &response[..RESCUE_IDENTITY_LEN];
    if !RESCUE_MCU_CODES.contains(&data[0])
        || data[1] != RESCUE_PRODUCT_FIDO
        || data[2] == 0
        || data[4..12].iter().all(|byte| *byte == 0)
    {
        return Ok(None);
    }

    let serial = u32::from_be_bytes([data[4] & 0x03, data[5], data[6], data[7]]).to_string();
    // Yubico 兼容的 Management AID 存在于 RS-Key 上，而 PicoFido
    // 则通过 CTAPHID 提供其管理响应。
    let firmware_type = if select_aid(card, MANAGEMENT_AID)?.ends_with(&SW_SUCCESS) {
        FirmwareType::RSKey
    } else {
        FirmwareType::PicoFido
    };
    Ok(Some(PcscDeviceIdentity {
        serial,
        firmware_type,
    }))
}

fn select_aid(card: &pcsc::Card, aid: &[u8]) -> Result<Vec<u8>, String> {
    let mut apdu = vec![
        APDU_CLA_ISO,
        APDU_INS_SELECT,
        APDU_P1_SELECT_BY_DF_NAME,
        APDU_P2_RETURN_FCI,
        aid.len() as u8,
    ];
    apdu.extend_from_slice(aid);
    let mut response = [0u8; 256];
    card.transmit(&apdu, &mut response)
        .map(|response| response.to_vec())
        .map_err(|error| error.to_string())
}

/// 返回可用的 PC/SC 读卡器，将 PicoForge 兼容的名称排在前面。
pub(crate) fn ordered_readers(ctx: &Context) -> Result<Vec<CString>, PFError> {
    let mut readers = ctx.list_readers_owned()?;
    readers.sort_by_key(|reader| {
        let name = reader.to_string_lossy().to_ascii_lowercase();
        let rank = if name.contains("rs-key") || name.contains("rskey") || name.contains("rsk") {
            0
        } else if name.contains("pico-fido")
            || name.contains("picofido")
            || name.contains("librekeys")
        {
            1
        } else {
            2
        };
        (rank, name)
    });
    Ok(readers)
}

/// 包装已连接 ISO 7816-4 智能卡的 PC/SC 传输层。
pub struct PcscTransport {
    /// 已连接的 PC/SC 卡片句柄。
    pub card: pcsc::Card,
    /// 在 SELECT AID 交换期间确定的固件类型。
    pub firmware_type: FirmwareType,
    /// SELECT AID 命令返回的原始响应字节。
    pub select_resp: Vec<u8>,
    _session: MutexGuard<'static, ()>,
}

impl PcscTransport {
    /// 使用默认 Rescue AID 打开 Rescue 通道。
    pub fn open() -> Result<Self, PFError> {
        Self::open_with_aid(RESCUE_AID)
    }

    /// 使用自定义 AID 打开 Rescue 通道。
    pub fn open_with_aid(aid: &[u8]) -> Result<Self, PFError> {
        let session = session_guard();
        let ctx = Context::establish(Scope::User).map_err(|e| {
            log::error!("建立 PCSC 上下文失败：{}", e);
            PFError::Pcsc(e)
        })?;

        let readers = ordered_readers(&ctx)?;
        if readers.is_empty() {
            log::info!("未找到智能卡读卡器");
            return Err(PFError::NoDevice);
        }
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

            let rx = match select_aid(&card, aid) {
                Ok(response) if response.ends_with(&SW_SUCCESS) => response,
                Ok(_) => continue,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            log::info!(
                "已在 PC/SC 读卡器 {reader_name} 上选择 {:?}",
                identity.firmware_type
            );
            return Ok(Self {
                _session: session,
                card,
                firmware_type: identity.firmware_type,
                select_resp: rx,
            });
        }

        let detail = last_error
            .map(|error| format!(" 最后一个读卡器错误：{error}。"))
            .unwrap_or_default();
        Err(PFError::Device(format!(
            "没有任何 PicoFido 或 RS-Key 读卡器提供所请求的 applet。{detail}"
        )))
    }

    pub fn transmit<'a>(&self, apdu: &[u8], rx_buf: &'a mut [u8]) -> Result<&'a [u8], PFError> {
        self.card.transmit(apdu, rx_buf).map_err(PFError::Pcsc)
    }
}

/// 发现支持 applet 的密钥，但不打开其 FIDO HID 接口。
pub(crate) fn discover_keys() -> Result<Vec<PcscDeviceIdentity>, PFError> {
    let _guard = session_guard();
    let ctx = match Context::establish(Scope::User) {
        Ok(ctx) => ctx,
        Err(error) => {
            log::debug!("PC/SC 清单不可用：{error}");
            return Ok(Vec::new());
        }
    };
    let mut keys = Vec::new();
    for reader in ordered_readers(&ctx)? {
        let Ok(mut card) = ctx.connect(&reader, ShareMode::Shared, Protocols::ANY) else {
            continue;
        };
        let identity = match card.transaction() {
            Ok(transaction) => probe_device_identity(&transaction),
            Err(error) => Err(error.to_string()),
        };
        if let Ok(Some(identity)) = identity {
            keys.push(identity);
        }
        if let Err((_, error)) = card.disconnect(pcsc::Disposition::LeaveCard) {
            log::debug!("清单查询断开连接：{error}");
        }
    }
    Ok(keys)
}

/// 调用方持有会话守卫，直到所有 PIN/MSE 命令执行完毕。
pub(crate) fn open_rskey_card() -> Result<Option<(pcsc::Card, String)>, PFError> {
    let ctx = Context::establish(Scope::User)?;
    let expected = active_device_serial();
    for reader in ordered_readers(&ctx)? {
        let Ok(mut card) = ctx.connect(&reader, ShareMode::Shared, Protocols::ANY) else {
            continue;
        };
        let identity = match card.transaction() {
            Ok(transaction) => probe_device_identity(&transaction),
            Err(error) => Err(error.to_string()),
        };
        if let Ok(Some(identity)) = identity
            && identity.firmware_type == FirmwareType::RSKey
            && expected
                .as_deref()
                .is_none_or(|serial| serial == identity.serial)
        {
            // 较旧的 RS-Key 固件提供 Management，但没有 CCID FIDO AID。
            let available = {
                let transaction = card.transaction()?;
                super::ctap_ccid::select_fido(&transaction)?
            };
            if available {
                return Ok(Some((card, identity.serial)));
            }
        }
        if let Err((_, error)) = card.disconnect(pcsc::Disposition::LeaveCard) {
            log::debug!("发现过程断开连接：{error}");
        }
    }
    Ok(None)
}

/// 观察读卡器/卡片的变化，不发送 SELECT 或任何其他卡片命令。
pub(crate) fn fingerprint() -> Option<String> {
    let ctx = Context::establish(Scope::User).ok()?;
    let readers = ordered_readers(&ctx).ok()?;
    if readers.is_empty() {
        return None;
    }
    let mut states: Vec<_> = readers
        .into_iter()
        .map(|name| pcsc::ReaderState::new(name, pcsc::State::UNAWARE))
        .collect();
    ctx.get_status_change(std::time::Duration::ZERO, &mut states)
        .ok()?;
    let entries: Vec<_> = states
        .iter()
        .map(|state| {
            format!(
                "{}:{:x}:{}:{}",
                state.name().to_string_lossy(),
                state.event_state().bits(),
                state.event_count(),
                hex::encode(state.atr())
            )
        })
        .collect();
    Some(entries.join("\n"))
}
