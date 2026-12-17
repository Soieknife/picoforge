//! 用于 CTAPHID/CTAP2 通信的 USB HID 传输层。

use rand::RngExt;
use std::time::Duration;

use crate::error::PFError;

/// 单个 USB HID 报告的字节大小（CTAP2 §11.2 规定为 64 字节报告）。
const HID_REPORT_SIZE: usize = 64;

/// FIDO 联盟 HID 用途页（Usage Page）标识符。
const HID_USAGE_PAGE_FIDO: u16 = 0xF1D0;

/// 初始 CTAPHID_INIT 握手使用的广播通道 ID。
const CTAPHID_CID_BROADCAST: u32 = 0xFFFFFFFF;

/// CTAPHID INIT 命令字节（0x86）。
const CTAPHID_INIT: u8 = 0x86;

/// CTAPHID CBOR 命令字节（0x90）。
pub const CTAPHID_CBOR: u8 = 0x90;

/// CTAPHID ERROR 响应字节（0xBF）。
const CTAPHID_ERROR: u8 = 0xBF;

/// CTAPHID KEEPALIVE 状态字节（0xBB）。
const CTAPHID_KEEPALIVE: u8 = 0xBB;

/// 清空陈旧 HID 数据包的默认超时（毫秒）。
const HID_READ_TIMEOUT_MS: i32 = 10;

/// 通道协商期间读取 CTAPHID_INIT 响应的超时（毫秒）。
const HID_INIT_READ_TIMEOUT_MS: i32 = 100;

/// 读取单个 HID 响应数据包的超时（毫秒，不含保活包）。
const HID_RESP_READ_TIMEOUT_MS: i32 = 2000;

/// 读取 CTAPHID 续传数据包的超时（毫秒）。
const HID_CONT_READ_TIMEOUT_MS: i32 = 500;

/// 用于 CTAP2/FIDO2 通信的 USB HID 传输层。
#[derive(Debug)]
pub struct HidTransport {
    device: hidapi::HidDevice,
    cid: u32,
    pub vid: u16,
    pub pid: u16,
    pub product_name: String,
    /// USB iManufacturer 字符串，由 RS-Key 根据生效的 VID 派生，因此仅用于显示。
    pub manufacturer: Option<String>,
    /// 设备描述符中的 USB bcdDevice；RS-Key 将真实的构建 ID 存于此。
    pub release_number: u16,
}

impl HidTransport {
    /// 打开当前活动的 FIDO HID 设备并协商通道 ID。
    pub fn open() -> Result<Self, PFError> {
        let expected_serial = super::pcsc::active_device_serial();
        Self::open_for_serial(expected_serial.as_deref())
    }

    pub(super) fn open_for_serial(expected_serial: Option<&str>) -> Result<Self, PFError> {
        log::info!("正在尝试打开 FIDO 设备的 HID 传输层……");
        let transports = Self::open_all()?;
        for transport in transports {
            let Some(expected_serial) = expected_serial else {
                return Ok(transport);
            };
            let actual_serial = crate::hal::fido::read_rskey_management_info(&transport)
                .ok()
                .and_then(|identity| identity.serial);
            if actual_serial.as_deref() == Some(expected_serial) {
                return Ok(transport);
            }
            log::debug!(
                "正在跳过序列号为 {:?} 的 FIDO 接口；当前激活密钥的序列号为 {}",
                actual_serial,
                expected_serial
            );
        }
        if let Some(serial) = expected_serial {
            return Err(PFError::Device(format!(
                "所选 FIDO 密钥（序列号 {serial}）不可用"
            )));
        }
        Err(PFError::Device("无法建立 FIDO HID 连接".to_string()))
    }

    /// 按稳定的路径顺序打开所有已枚举的 FIDO HID 接口。
    pub fn open_all() -> Result<Vec<Self>, PFError> {
        #[cfg(target_os = "macos")]
        {
            super::hid_worker::run(Self::open_all_inner)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self::open_all_inner()
        }
    }

    fn open_all_inner() -> Result<Vec<Self>, PFError> {
        let api = hidapi::HidApi::new().map_err(|e| {
            log::error!("初始化 HidApi 失败：{}", e);
            PFError::Device(format!("初始化 HidApi 失败：{}", e))
        })?;

        let mut infos: Vec<_> = api
            .device_list()
            .filter(|info| info.usage_page() == HID_USAGE_PAGE_FIDO)
            .collect();
        infos.sort_by_key(|info| info.path().to_string_lossy().into_owned());
        if infos.is_empty() {
            log::warn!("未找到 Usage Page 为 0xF1D0 的 FIDO 设备。");
            return Err(PFError::NoDevice);
        }

        let mut transports = Vec::with_capacity(infos.len());
        let mut last_error = None;
        for info in infos {
            match Self::open_info(&api, info) {
                Ok(transport) => transports.push(transport),
                Err(error) => last_error = Some(error.to_string()),
            }
        }

        if transports.is_empty() {
            Err(PFError::Device(
                last_error.unwrap_or_else(|| "无法建立 FIDO HID 连接".to_string()),
            ))
        } else {
            Ok(transports)
        }
    }

    fn open_info(api: &hidapi::HidApi, info: &hidapi::DeviceInfo) -> Result<Self, PFError> {
        let device = info
            .open_device(api)
            .map_err(|e| PFError::Device(format!("打开 HID 设备失败：{e}")))?;
        let cid = Self::init_channel(&device)
            .map_err(|e| PFError::Device(format!("协商通道 ID 失败：{e}")))?;
        Ok(Self {
            device,
            cid,
            vid: info.vendor_id(),
            pid: info.product_id(),
            product_name: info
                .product_string()
                .unwrap_or("未知 FIDO 设备")
                .to_string(),
            manufacturer: info.manufacturer_string().map(|s| s.to_string()),
            release_number: info.release_number(),
        })
    }

    /// 对已连接的 FIDO HID 设备进行廉价、非侵入式的存在性指纹识别。
    pub fn fingerprint() -> Option<String> {
        #[cfg(target_os = "macos")]
        {
            super::hid_worker::run(|| Ok(Self::fingerprint_inner())).unwrap_or_else(|error| {
                log::debug!("HID 存在检测不可用：{error}");
                None
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self::fingerprint_inner()
        }
    }

    fn fingerprint_inner() -> Option<String> {
        let api = hidapi::HidApi::new().ok()?;
        let mut devices: Vec<String> = api
            .device_list()
            .filter(|info| info.usage_page() == HID_USAGE_PAGE_FIDO)
            .map(|info| {
                format!(
                    "{:04x}:{:04x}:{}:{}",
                    info.vendor_id(),
                    info.product_id(),
                    info.serial_number().unwrap_or(""),
                    info.path().to_string_lossy()
                )
            })
            .collect();
        if devices.is_empty() {
            return None;
        }
        devices.sort();
        Some(devices.join("\n"))
    }

    /// 通过 CTAPHID_INIT 协商 CTAPHID 通道 ID。
    fn init_channel(device: &hidapi::HidDevice) -> Result<u32, PFError> {
        log::debug!("正在初始化 CTAPHID 通道……");

        let mut stale_packet_buffer = [0u8; HID_REPORT_SIZE];
        while let Ok(n) = device.read_timeout(&mut stale_packet_buffer[..], HID_READ_TIMEOUT_MS) {
            if n == 0 {
                break;
            }
            log::trace!(
                "已清空陈旧 HID 数据包：{:02X?}",
                &stale_packet_buffer[0..16]
            );
        }

        let mut nonce = [0u8; 8];
        rand::rng().fill(&mut nonce);

        // 构造 INIT 数据包：[CID(4) | CMD(1) | LEN(2) | NONCE(8)]
        let mut report = [0u8; HID_REPORT_SIZE + 1]; // +1 用于报告 ID（始终为 0）
        report[1..5].copy_from_slice(&CTAPHID_CID_BROADCAST.to_be_bytes());
        report[5] = CTAPHID_INIT;
        report[6] = 0; // 长度高字节（MSB）
        report[7] = 8; // 长度低字节（LSB）
        report[8..16].copy_from_slice(&nonce);

        log::trace!("正在发送带 nonce 的 CTAPHID_INIT 广播：{:02X?}", nonce);
        device.write(&report[..]).map_err(|e| {
            log::error!("写入 INIT 数据包失败：{}", e);
            PFError::Io(format!("写入 INIT 数据包失败：{}", e))
        })?;

        // 读取响应，直到找到我们的 nonce
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_secs(1) {
            let mut init_buf = [0u8; HID_REPORT_SIZE];
            if device
                .read_timeout(&mut init_buf[..], HID_INIT_READ_TIMEOUT_MS)
                .is_ok()
            {
                // 检查响应是否与我们的广播和 nonce 匹配
                if init_buf[0..4] == CTAPHID_CID_BROADCAST.to_be_bytes()
                    && init_buf[4] == CTAPHID_INIT
                    && init_buf[7..15] == nonce
                {
                    // 新 CID 位于字节 16..20
                    let new_cid = u32::from_be_bytes([
                        init_buf[15],
                        init_buf[16],
                        init_buf[17],
                        init_buf[18],
                    ]);
                    log::debug!("通道协商成功。新 CID：0x{:08X}", new_cid);
                    return Ok(new_cid);
                } else {
                    log::trace!(
                        "CID 协商期间收到可忽略的 HID 数据包：{:02X?}",
                        &init_buf[0..16]
                    );
                }
            }
        }
        log::error!("等待 CTAPHID_INIT 响应超时。");
        Err(PFError::Device("等待 FIDO Init 响应超时".into()))
    }

    /// 使用调用方指定的截止时间交换 HID 帧，适用于需要触摸确认的命令。
    pub fn send_raw_with_timeout(
        &self,
        cmd: u8,
        payload: &[u8],
        timeout_ms: i32,
    ) -> Result<Vec<u8>, PFError> {
        self.write_cbor_request(cmd, payload)?;
        self.read_hid_response(cmd, timeout_ms)
    }

    fn write_cbor_request(&self, cmd: u8, payload: &[u8]) -> Result<(), PFError> {
        log::debug!(
            "正在发送 CBOR 命令：0x{:02X}，载荷大小：{} 字节",
            cmd,
            payload.len()
        );

        let total_len = payload.len();
        let mut sent = 0;
        let mut sequence = 0u8;

        // 1. INIT 数据包
        let mut report = [0u8; HID_REPORT_SIZE + 1];
        report[1..5].copy_from_slice(&self.cid.to_be_bytes());
        report[5] = cmd;
        report[6] = (total_len >> 8) as u8;
        report[7] = (total_len & 0xFF) as u8;

        let to_copy = std::cmp::min(total_len, HID_REPORT_SIZE - 7);
        report[8..8 + to_copy].copy_from_slice(&payload[0..to_copy]);
        sent += to_copy;

        // log::trace!("正在写入初始数据包（已发送：{}/{}）", sent, total_len);
        if let Err(e) = self.device.write(&report[..]) {
            log::error!("写入初始 HID 数据包失败：{}", e);
            return Err(PFError::Io(format!("写入初始 HID 数据包失败：{}", e,)));
        } else {
            log::trace!("已成功发送初始 HID 数据包");
        }

        // 2. 续传数据包
        while sent < total_len {
            let mut report = [0u8; HID_REPORT_SIZE + 1];
            report[1..5].copy_from_slice(&self.cid.to_be_bytes());
            report[5] = 0x7F & sequence; // SEQ
            sequence += 1;

            let to_copy = std::cmp::min(total_len - sent, HID_REPORT_SIZE - 5);
            report[6..6 + to_copy].copy_from_slice(&payload[sent..sent + to_copy]);
            sent += to_copy;

            // log::trace!("正在写入续传数据包，序号 {}（已发送：{}/{}）", sequence - 1, sent, total_len);
            if let Err(e) = self.device.write(&report[..]) {
                log::error!("写入续传 HID 数据包失败（序号 {}）：{}", sequence - 1, e);
                return Err(PFError::Io(format!("写入续传 HID 数据包失败：{}", e,)));
            } else {
                log::trace!("已成功发送续传 HID 数据包（序号 {}）", sequence - 1);
            }
        }

        Ok(())
    }

    /// 从设备读取并重新组装 CTAPHID 响应。
    fn read_hid_response(&self, cmd: u8, timeout_ms: i32) -> Result<Vec<u8>, PFError> {
        log::debug!("正在等待响应……");

        let mut packet_buf = [0u8; HID_REPORT_SIZE];
        let mut response_data = Vec::new();
        let expected_len: usize;
        let mut read_len = 0;
        let mut last_seq = 0;

        let deadline_start = std::time::Instant::now();
        let timeout_duration = std::time::Duration::from_millis(timeout_ms as u64);

        // 1. 读取首个数据包（保活循环）
        loop {
            if deadline_start.elapsed() > timeout_duration {
                log::error!("等待设备响应超时（保活次数超限）");
                return Err(PFError::Device("等待设备响应超时（保活次数超限）".into()));
            }

            if let Err(e) = self
                .device
                .read_timeout(&mut packet_buf[..], HID_RESP_READ_TIMEOUT_MS)
            {
                log::error!("读取响应数据包超时：{}", e);
                return Err(PFError::Io(format!("读取响应数据包超时：{}", e)));
            }

            // 检查 CID 是否不匹配
            if u32::from_be_bytes([packet_buf[0], packet_buf[1], packet_buf[2], packet_buf[3]])
                != self.cid
            {
                log::warn!("收到来自其他 CID 的数据包，已忽略……");
                continue;
            }

            // 检查 KEEPALIVE（0xBB）
            if packet_buf[4] == CTAPHID_KEEPALIVE {
                let keepalive_status = packet_buf[5];
                log::debug!(
                    "设备发送了 KEEPALIVE（状态：0x{:02X}），等待中……",
                    keepalive_status
                );
                continue;
            }

            // 执行到这里，说明是真正的响应
            break;
        }

        if packet_buf[4] == CTAPHID_ERROR {
            log::error!("设备返回 CTAP 错误码：0x{:02X}", packet_buf[5]);
            return Err(PFError::Device(format!(
                "设备返回 CTAP 错误：0x{:02X}",
                packet_buf[5],
            )));
        } else {
            log::trace!("收到的数据包不是 CTAP 错误");
        }

        if packet_buf[4] == cmd {
            expected_len = u16::from_be_bytes([packet_buf[5], packet_buf[6]]) as usize;
            let in_pkt = std::cmp::min(expected_len, HID_REPORT_SIZE - 7);
            response_data.extend_from_slice(&packet_buf[7..7 + in_pkt]);
            read_len += in_pkt;
            // log::trace!("已收到初始响应。预期总共 {} 字节。", expected_len);
        } else {
            log::error!(
                "意外的命令响应：0x{:02X}（预期 0x{:02X}）",
                packet_buf[4],
                cmd
            );
            return Err(PFError::Device(format!(
                "意外的命令响应：0x{:02X}（预期 0x{:02X}）",
                packet_buf[4], cmd
            )));
        }

        // 2. 读取续传数据包
        while read_len < expected_len {
            if let Err(e) = self
                .device
                .read_timeout(&mut packet_buf[..], HID_CONT_READ_TIMEOUT_MS)
            {
                log::error!("读取续传数据包超时：{}", e);
                return Err(PFError::Io(format!("读取续传数据包超时：{}", e)));
            }

            if u32::from_be_bytes([packet_buf[0], packet_buf[1], packet_buf[2], packet_buf[3]])
                != self.cid
            {
                continue; // 忽略来自其他通道的数据包
            }

            let seq = packet_buf[4];
            if seq != last_seq {
                log::error!("响应中的序号不匹配。预期 {}，实际 {}", last_seq, seq);
                return Err(PFError::Device("序号不匹配".into()));
            }
            last_seq += 1;

            let in_pkt = std::cmp::min(expected_len - read_len, HID_REPORT_SIZE - 5);
            response_data.extend_from_slice(&packet_buf[5..5 + in_pkt]);
            read_len += in_pkt;
        }

        Ok(response_data)
    }
}
