// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 PicoForge contributors

//! USB HID 与 RS-Key 的 USB CCID 绑定共用的 CTAP 操作。

use std::time::{Duration, Instant};

use super::{
    ctap_ccid,
    fido::{CTAPHID_CBOR, HidTransport},
    pcsc as reader,
};
use crate::error::PFError;
use crate::hal::{
    apdu::{Apdu, CLA_ISO, INS_SELECT},
    rescue::constants::ManagementInstruction,
};

const DEFAULT_TIMEOUT_MS: i32 = 5000;

/// 与 USB 传输层帧格式无关的 CTAP 交换。
pub(crate) trait CtapIo {
    fn send_raw_with_timeout(
        &self,
        command: u8,
        payload: &[u8],
        timeout_ms: i32,
    ) -> Result<Vec<u8>, PFError>;

    fn send_raw(&self, command: u8, payload: &[u8]) -> Result<Vec<u8>, PFError> {
        self.send_raw_with_timeout(command, payload, DEFAULT_TIMEOUT_MS)
    }

    fn send_cbor(&self, command: u8, payload: &[u8]) -> Result<Vec<u8>, PFError> {
        self.send_cbor_with_timeout(command, payload, DEFAULT_TIMEOUT_MS)
    }

    fn send_cbor_with_timeout(
        &self,
        command: u8,
        payload: &[u8],
        timeout_ms: i32,
    ) -> Result<Vec<u8>, PFError> {
        let raw = self.send_raw_with_timeout(command, payload, timeout_ms)?;
        let Some((&status, body)) = raw.split_first() else {
            return Err(PFError::Device("CTAP 响应为空".into()));
        };
        if status != 0 {
            return Err(PFError::Device(format!(
                "FIDO 操作失败，状态：0x{status:02X}"
            )));
        }
        Ok(body.to_vec())
    }

    fn reset(&self) -> Result<(), PFError> {
        self.send_cbor_with_timeout(CTAPHID_CBOR, &[7], 30_000)
            .map(|_| ())
    }
}

impl CtapIo for HidTransport {
    fn send_raw_with_timeout(
        &self,
        command: u8,
        payload: &[u8],
        timeout_ms: i32,
    ) -> Result<Vec<u8>, PFError> {
        HidTransport::send_raw_with_timeout(self, command, payload, timeout_ms)
    }
}

pub(crate) enum CtapTransport<'a> {
    Hid(HidTransport),
    Ccid {
        card: &'a pcsc::Card,
        management: Vec<u8>,
        serial: String,
    },
}

pub(crate) enum CtapReadError {
    Operation(String),
    RetryOverHid(String),
}

impl CtapTransport<'_> {
    /// 在认证前选择传输层，并在整个操作期间保持使用该传输层。
    pub(crate) fn with<T>(run: impl FnOnce(&CtapTransport<'_>) -> T) -> Result<T, PFError> {
        let _guard = reader::session_guard();
        Self::with_locked(run)
    }

    /// 重试明确允许通过 HID 重新打开同一密钥的读取操作。
    pub(crate) fn with_read_fallback<T>(
        mut read: impl FnMut(&CtapTransport<'_>) -> Result<T, CtapReadError>,
    ) -> Result<T, String> {
        let _guard = reader::session_guard();
        let (result, serial) = Self::with_locked(|transport| {
            let serial = match transport {
                CtapTransport::Ccid { serial, .. } => Some(serial.clone()),
                CtapTransport::Hid(_) => None,
            };
            (read(transport), serial)
        })
        .map_err(|error| error.to_string())?;

        finish_read(result, serial.as_deref(), |serial| {
            let hid = HidTransport::open_for_serial(Some(serial))
                .map_err(|error| CtapReadError::Operation(error.to_string()))?;
            read(&Self::Hid(hid))
        })
    }

    fn with_locked<T>(run: impl FnOnce(&CtapTransport<'_>) -> T) -> Result<T, PFError> {
        match reader::open_rskey_card() {
            Ok(Some((mut card, serial))) => {
                let result = (|| {
                    let transaction = card.transaction()?;
                    // 在 SELECT FIDO 之前缓存 DeviceInfo，以免读取它时
                    // 在 PIN/MSE 认证期间取消选择 applet。
                    card_response(
                        &transaction,
                        Apdu::read(
                            CLA_ISO,
                            INS_SELECT,
                            4,
                            0,
                            crate::hal::rescue::constants::MANAGEMENT_AID,
                        ),
                    )?;
                    let management = card_response(
                        &transaction,
                        Apdu::read(0, ManagementInstruction::ReadConfig as u8, 0, 0, &[]),
                    )?;
                    if !ctap_ccid::select_fido(&transaction)? {
                        return Err(PFError::Device("FIDO applet 不可用".into()));
                    }
                    log::info!("正在通过 CCID 使用 CTAP");
                    Ok(run(&CtapTransport::Ccid {
                        card: &transaction,
                        management,
                        serial,
                    }))
                })();
                if let Err((_, error)) = card.disconnect(pcsc::Disposition::LeaveCard) {
                    log::debug!("CCID 断开连接：{error}");
                }
                result
            }
            Err(error @ PFError::Device(_)) => Err(error),
            ccid => {
                if let Err(error) = &ccid {
                    log::debug!("CCID 不可用：{error}");
                }
                let hid =
                    HidTransport::open().map_err(|hid_error| ccid.err().unwrap_or(hid_error))?;
                Ok(run(&CtapTransport::Hid(hid)))
            }
        }
    }

    pub(crate) fn read_usb_info(&self) -> super::usb::UsbDeviceInfo {
        match self {
            Self::Hid(hid) => super::usb::UsbDeviceInfo::from(hid),
            Self::Ccid { card, .. } => super::usb::UsbDeviceInfo::read_pcsc(card),
        }
    }
}

fn finish_read<T>(
    result: Result<T, CtapReadError>,
    ccid_serial: Option<&str>,
    read_hid: impl FnOnce(&str) -> Result<T, CtapReadError>,
) -> Result<T, String> {
    // 问题 #143：RS-Key 0.4.11 可通过 CCID 读取，但其响应缓冲区
    // 无法容纳完整的审计日志。因此通过 HID 重新打开同一密钥。
    match (result, ccid_serial) {
        (Err(CtapReadError::RetryOverHid(ccid_error)), Some(serial)) => {
            log::warn!("通过 CCID 读取 CTAP 失败：{ccid_error}；正在通过 HID 重试");
            match read_hid(serial) {
                Ok(value) => {
                    log::info!("通过 HID 读取 CTAP 成功");
                    Ok(value)
                }
                Err(
                    CtapReadError::Operation(hid_error) | CtapReadError::RetryOverHid(hid_error),
                ) => {
                    log::warn!("通过 HID 重试读取 CTAP 失败：{hid_error}");
                    Err(format!("{ccid_error}；HID 重试失败：{hid_error}"))
                }
            }
        }
        (Ok(value), _) => Ok(value),
        (Err(CtapReadError::Operation(error) | CtapReadError::RetryOverHid(error)), _) => {
            Err(error)
        }
    }
}

fn card_response(card: &pcsc::Card, command: Apdu) -> Result<Vec<u8>, PFError> {
    ctap_ccid::response_with(
        command,
        Instant::now() + Duration::from_millis(DEFAULT_TIMEOUT_MS as u64),
        |command| ctap_ccid::transmit(card, command),
    )
}

impl CtapIo for CtapTransport<'_> {
    fn send_raw_with_timeout(
        &self,
        command: u8,
        payload: &[u8],
        timeout_ms: i32,
    ) -> Result<Vec<u8>, PFError> {
        match self {
            Self::Hid(hid) => hid.send_raw_with_timeout(command, payload, timeout_ms),
            Self::Ccid { card, .. } if command == CTAPHID_CBOR => {
                ctap_ccid::exchange(card, payload, timeout_ms)
            }
            Self::Ccid { management, .. }
                if command == crate::hal::fido::constants::CTAP_VENDOR_CONFIG_CMD
                    && payload.is_empty() =>
            {
                Ok(management.clone())
            }
            Self::Ccid { .. } => Err(PFError::Device(format!(
                "HID 命令 0x{command:02X} 没有对应的 CCID 绑定"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hal::fido::ops::FidoOperations;
    use std::cell::RefCell;

    struct CcidTranscript {
        commands: RefCell<Vec<Vec<u8>>>,
        replies: RefCell<std::collections::VecDeque<Vec<u8>>>,
    }

    impl CtapIo for CcidTranscript {
        fn send_raw_with_timeout(
            &self,
            command: u8,
            payload: &[u8],
            timeout_ms: i32,
        ) -> Result<Vec<u8>, PFError> {
            assert_eq!(command, CTAPHID_CBOR);
            ctap_ccid::exchange_with(payload, timeout_ms, |apdu| {
                self.commands.borrow_mut().push(apdu.to_vec());
                Ok(self
                    .replies
                    .borrow_mut()
                    .pop_front()
                    .expect("unexpected APDU"))
            })
        }
    }

    #[test]
    fn shared_rskey_config_operation_runs_through_ccid_including_large_reply() {
        let blob = vec![0x42; 600];
        let map = serde_cbor_2::Value::Map(std::collections::BTreeMap::from([(
            serde_cbor_2::Value::Integer(1),
            serde_cbor_2::Value::Bytes(blob.clone()),
        )]));
        let mut wire = vec![0];
        wire.extend(serde_cbor_2::to_vec(&map).unwrap());
        let mut first = wire[..256].to_vec();
        first.extend([0x61, 0]);
        let remaining = u8::try_from(wire.len() - 512).unwrap();
        let mut middle = wire[256..512].to_vec();
        middle.extend([0x61, remaining]);
        let mut rest = wire[512..].to_vec();
        rest.extend([0x90, 0]);
        let transport = CcidTranscript {
            commands: RefCell::new(Vec::new()),
            replies: RefCell::new([first, middle, rest].into()),
        };
        assert_eq!(transport.rs_key_config_read(1).unwrap().0, blob);
        let commands = transport.commands.borrow();
        assert_eq!(&commands[0][..6], &[0x80, 0x10, 0, 0, 8, 0x41]);
        assert_eq!(commands[1], [0, 0xC0, 0, 0, 0]);
        assert_eq!(commands[2], [0, 0xC0, 0, 0, remaining]);
    }

    #[test]
    fn pin_failure_is_reported_once_and_never_replayed() {
        let transport = CcidTranscript {
            commands: RefCell::new(Vec::new()),
            replies: RefCell::new([vec![0x31, 0x90, 0]].into()),
        };
        let error = transport.send_cbor(CTAPHID_CBOR, &[6]).unwrap_err();
        assert!(error.to_string().contains("0x31"));
        assert_eq!(transport.commands.borrow().len(), 1);
    }

    #[test]
    fn retryable_ccid_read_reopens_the_same_serial() {
        let result = finish_read(
            Err(CtapReadError::RetryOverHid("status 0x7f".into())),
            Some("12345"),
            |serial| {
                assert_eq!(serial, "12345");
                Ok("journal")
            },
        );
        assert_eq!(result.unwrap(), "journal");
    }

    #[test]
    fn failed_hid_retry_preserves_the_original_ccid_error() {
        let result = finish_read::<()>(
            Err(CtapReadError::RetryOverHid("status 0x7f".into())),
            Some("12345"),
            |_| Err(CtapReadError::Operation("selected key unavailable".into())),
        );
        assert_eq!(
            result.unwrap_err(),
            "status 0x7f；HID 重试失败：selected key unavailable"
        );
    }

    #[test]
    fn read_failure_without_ccid_or_retry_permission_is_not_replayed() {
        let ccid = finish_read::<()>(
            Err(CtapReadError::Operation("PIN required".into())),
            Some("12345"),
            |_| panic!("must not retry an authentication error"),
        );
        let hid = finish_read::<()>(
            Err(CtapReadError::RetryOverHid("status 0x7f".into())),
            None,
            |_| panic!("must not retry an HID read"),
        );
        assert_eq!(ccid.unwrap_err(), "PIN required");
        assert_eq!(hid.unwrap_err(), "status 0x7f");
    }
}
