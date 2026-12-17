//! 用于设备详情、配置、LED 和重启的 Rescue applet 操作。

use crate::error::PFError;
use crate::hal::transport::pcsc::PcscTransport;
use crate::hal::{rescue::constants::*, types::*};
use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};

use std::io::Cursor;

/// APDU 级 Rescue 操作，在 PC/SC 传输层上实现。
pub trait RescueOperations {
    /// 通过 Rescue applet 读取完整设备状态（信息、配置、安全标志）。
    fn read_device_details(&self) -> Result<FullDeviceStatus, PFError>;
    /// 通过 Rescue applet 写入 PHY 配置（VID/PID、LED、曲线等）。
    fn write_config(&self, config: AppConfigInput) -> Result<String, PFError>;
    /// 重启设备——正常重启或进入 BOOTSEL（固件更新）模式。
    fn reboot_device(&self, to_bootsel: bool) -> Result<String, PFError>;
    /// 在设备上启用或锁定安全启动（开发中／取决于具体固件）。
    fn enable_secure_boot(&self, lock: bool) -> Result<String, PFError>;
    /// 从厂商 LED applet 读取 LED 状态配置（仅 RS-Key）。
    fn read_led_config(&self) -> Result<LedStatusConfig, PFError>;
    /// 通过 LED applet 写入单个 LED 状态（颜色 + 亮度）（仅 RS-Key）。
    fn write_led_status(
        &self,
        status: u8,
        color: u8,
        brightness: u8,
        steady: bool,
    ) -> Result<String, PFError>;
    /// 从 Management applet 读取 USB 接口配置（仅 RS-Key）。
    fn read_management_config(&self) -> Result<ManagementAppConfig, PFError>;
    /// 向 Management applet 写入 USB 接口启用掩码（仅 RS-Key）。
    fn write_management_config(&self, enabled_mask: u16) -> Result<String, PFError>;
}

impl RescueOperations for PcscTransport {
    /// 读取全面的设备详情，包括身份标识、闪存使用情况、安全启动状态和 PHY 配置。
    fn read_device_details(&self) -> Result<FullDeviceStatus, PFError> {
        log::info!("正在读取完整设备详情");
        let select_resp = &self.select_resp;
        let fw_type = &self.firmware_type;

        log::info!("SELECT 响应：{:?}", select_resp);

        // 修复：放宽长度检查。
        // 最小有效响应为 4 字节数据 + 2 字节状态字（SW）= 6 字节。
        if select_resp.len() < 6 {
            log::error!("SELECT 响应长度无效：{}", select_resp.len());
            return Err(PFError::Device("SELECT 响应无效".into()));
        }

        let version_major = select_resp[2];
        let version_minor = select_resp[3];

        // 如果固件发送 14 字节，就有序列号；如果只发 6 字节，则没有。
        // 8 字节芯片 ID 位于 [4..12]；面向用户的序列号是 8 位
        // Yubico 十进制数（前 4 字节，清除第 0 字节的高 6 位，大端序）——
        // 与设备通过 PIV/OTP/OpenPGP GET SERIAL 上报的值相同，
        // 也是 ykman/YubiKey Manager 显示的值。参见 rsk_mgmt::serial4。
        let serial_str = if select_resp.len() >= 14 {
            let id = &select_resp[4..12];
            u32::from_be_bytes([id[0] & 0x03, id[1], id[2], id[3]]).to_string()
        } else {
            log::warn!("设备未返回序列号（固件不匹配？），使用占位符。");
            "0".to_string()
        };

        log::info!("设备版本：{}.{}", version_major, version_minor);
        log::info!("设备序列号：{}", serial_str);

        // 2. 读取闪存信息
        let mut rx_buf = [0; 256];
        let flash_response = self.transmit(
            &[
                APDU_CLA_PROPRIETARY,
                RescueInstruction::Read as u8,
                ReadParam::FlashInfo as u8,
                P2_UNUSED,
                0x00, // Le
            ],
            &mut rx_buf,
        )?;

        if !flash_response.ends_with(&SW_SUCCESS) {
            return Err(PFError::Device("读取闪存失败".into()));
        }

        // FlashInfo 布局：空闲、已用、总量（=KV 分区）、文件数、芯片大小。
        let mut cursor = Cursor::new(&flash_response[..flash_response.len() - 2]);
        let _free = cursor.read_u32::<BigEndian>().unwrap_or(0);
        let used = cursor.read_u32::<BigEndian>().unwrap_or(0);
        let total = cursor.read_u32::<BigEndian>().unwrap_or(0);
        let nfiles = cursor.read_u32::<BigEndian>().unwrap_or(0);
        let chip_size = cursor.read_u32::<BigEndian>().unwrap_or(0);

        // --- 读取安全启动状态 ---
        let secure_response = self.transmit(
            &[
                APDU_CLA_PROPRIETARY,
                RescueInstruction::Read as u8,
                ReadParam::SecureBootStatus as u8,
                P2_UNUSED,
                0x00,
            ],
            &mut rx_buf,
        )?;

        let (sb_enabled, sb_locked) =
            if secure_response.ends_with(&[0x90, 0x00]) && secure_response.len() >= 4 {
                (secure_response[0] != 0, secure_response[1] != 0)
            } else {
                (false, false)
            }; // --- 读取 PHY 配置 ---
        let phy_response = self.transmit(
            &[
                APDU_CLA_PROPRIETARY,
                RescueInstruction::Read as u8,
                ReadParam::PhyConfig as u8,
                0x01,
                0x00,
            ],
            &mut rx_buf,
        )?;

        if !phy_response.ends_with(&[0x90, 0x00]) {
            return Err(PFError::Device("读取配置失败".into()));
        }

        // 解析 TLV
        let usb = crate::hal::transport::usb::UsbDeviceInfo::read_pcsc(&self.card);
        let mut config = AppConfig {
            vid: usb.vid.map(|vid| format!("{vid:04X}")).unwrap_or_default(),
            pid: usb.pid.map(|pid| format!("{pid:04X}")).unwrap_or_default(),
            product_name: usb.product_name,
            manufacturer_name: usb.manufacturer.clone().unwrap_or_default(),
            ..Default::default()
        };
        let data = &phy_response[..phy_response.len() - 2];
        let mut offset = 0;
        while offset < data.len() {
            if offset + 2 > data.len() {
                break;
            }
            let tag_byte = data[offset];
            let field_len = data[offset + 1] as usize;
            offset += 2;
            if offset + field_len > data.len() {
                break;
            }
            let field_data = &data[offset..offset + field_len];

            if let Some(tag) = PhyTag::from_u8(tag_byte) {
                match tag {
                    PhyTag::VidPid => {
                        if field_data.len() == 4 {
                            let vid = u16::from_be_bytes([field_data[0], field_data[1]]);
                            let pid = u16::from_be_bytes([field_data[2], field_data[3]]);
                            config.vid = format!("{:04X}", vid);
                            config.pid = format!("{:04X}", pid);
                        }
                    }
                    PhyTag::LedGpio => {
                        if !field_data.is_empty() {
                            config.led_gpio = Some(field_data[0]);
                        }
                    }
                    PhyTag::LedBrightness => {
                        if !field_data.is_empty() {
                            config.led_brightness = Some(field_data[0]);
                        }
                    }
                    PhyTag::PresenceTimeout => {
                        if !field_data.is_empty() {
                            config.touch_timeout = Some(field_data[0]);
                        }
                    }
                    PhyTag::UsbProduct => {
                        let product_str = std::str::from_utf8(field_data)
                            .unwrap_or("")
                            .trim_matches(char::from(0));
                        config.product_name = product_str.to_string();
                    }
                    PhyTag::UsbManufacturer => {
                        let mfr = std::str::from_utf8(field_data)
                            .unwrap_or("")
                            .trim_matches(char::from(0));
                        config.manufacturer_name = mfr.to_string();
                    }
                    PhyTag::Opts => {
                        if field_data.len() >= 2 {
                            let options_raw = u16::from_be_bytes([field_data[0], field_data[1]]);
                            let opts = RescueOptions::from_bits_truncate(options_raw);

                            config.led_dimmable = opts.contains(RescueOptions::LED_DIMMABLE);
                            config.power_cycle_on_reset =
                                !opts.contains(RescueOptions::DISABLE_POWER_RESET);
                            config.led_steady = opts.contains(RescueOptions::LED_STEADY);
                        }
                    }
                    PhyTag::Curves => {
                        if field_data.len() == 4 {
                            let raw_curves_value = u32::from_be_bytes([
                                field_data[0],
                                field_data[1],
                                field_data[2],
                                field_data[3],
                            ]);
                            config.raw_curves_mask = Some(raw_curves_value);
                            let curves = RescueCurves::from_bits_truncate(raw_curves_value);
                            config.enable_secp256k1 = curves.contains(RescueCurves::SECP256K1);
                        }
                    }
                    PhyTag::LedDriver => {
                        if !field_data.is_empty() {
                            config.led_driver = Some(field_data[0]);
                        }
                    }
                    PhyTag::LedOrder => {
                        if !field_data.is_empty() {
                            config.led_order = Some(field_data[0]);
                        }
                    }
                    PhyTag::LedNum => {
                        if !field_data.is_empty() {
                            config.led_num = Some(field_data[0]);
                        }
                    }
                    PhyTag::EnabledUsbItf => {
                        if !field_data.is_empty() {
                            config.enabled_usb_itf = Some(field_data[0]);
                        }
                    }
                }
            }
            offset += field_len;
        }

        log::info!(
            "成功读取设备详情——序列号：{}，固件版本：{}.{}",
            serial_str,
            version_major,
            version_minor
        );

        Ok(FullDeviceStatus {
            info: DeviceInfo {
                serial: serial_str,
                flash_used: Some(used / 1024),
                flash_total: Some(total / 1024),
                firmware_version: format!("{}.{}", version_major, version_minor),
                bcd_device: usb.release_number,
                manufacturer: usb.manufacturer,
                flash_files: Some(nfiles),
                // 0 表示不报告芯片大小的旧版固件。
                flash_chip_size: (chip_size > 0).then_some(chip_size),
            },
            config,
            secure_boot: sb_enabled,
            secure_lock: sb_locked,
            method: DeviceMethod::Rescue,
            firmware_type: fw_type.clone(),
        })
    }

    /// 通过 Rescue applet 的 WRITE 命令向设备写入 PHY 配置。
    fn write_config(&self, config: AppConfigInput) -> Result<String, PFError> {
        log::info!("正在向设备写入配置");
        log::debug!("配置输入：{:?}", config);

        // 1. 构造 TLV 数据块
        let mut tlv = Vec::new();

        // VID:PID（Tag 0x00）
        if let (Some(vid_str), Some(pid_str)) = (&config.vid, &config.pid) {
            let vid =
                u16::from_str_radix(vid_str, 16).map_err(|_| PFError::Io("VID 无效".into()))?;
            let pid =
                u16::from_str_radix(pid_str, 16).map_err(|_| PFError::Io("PID 无效".into()))?;

            tlv.push(PhyTag::VidPid as u8);
            tlv.push(0x04);
            tlv.write_u16::<BigEndian>(vid).unwrap();
            tlv.write_u16::<BigEndian>(pid).unwrap();
        }

        // LED GPIO（Tag 0x04）
        if let Some(val) = config.led_gpio {
            tlv.push(PhyTag::LedGpio as u8);
            tlv.push(0x01);
            tlv.push(val);
        }

        // LED 亮度（Tag 0x05）
        if let Some(val) = config.led_brightness {
            tlv.push(PhyTag::LedBrightness as u8);
            tlv.push(0x01);
            tlv.push(val);
        }

        // 触摸超时（Tag 0x08）
        if let Some(val) = config.touch_timeout {
            tlv.push(PhyTag::PresenceTimeout as u8);
            tlv.push(0x01);
            tlv.push(val);
        }

        // 选项
        if let (Some(dim), Some(cycle), Some(steady)) = (
            config.led_dimmable,
            config.power_cycle_on_reset,
            config.led_steady,
        ) {
            let mut opts = RescueOptions::empty();
            if dim {
                opts.insert(RescueOptions::LED_DIMMABLE);
            }
            if !cycle {
                opts.insert(RescueOptions::DISABLE_POWER_RESET);
            }
            if steady {
                opts.insert(RescueOptions::LED_STEADY);
            }

            tlv.push(PhyTag::Opts as u8);
            tlv.push(0x02);
            tlv.write_u16::<BigEndian>(opts.bits()).unwrap();
        }

        // Curves
        if config.enable_secp256k1.is_some() || config.raw_curves_mask.is_some() {
            let mut mask = config.raw_curves_mask.unwrap_or(0);
            if let Some(enabled) = config.enable_secp256k1 {
                if enabled {
                    mask |= RescueCurves::SECP256K1.bits();
                } else {
                    mask &= !RescueCurves::SECP256K1.bits();
                }
            }
            tlv.push(PhyTag::Curves as u8);
            tlv.push(0x04);
            tlv.write_u32::<BigEndian>(mask).unwrap();
        }

        // LED 驱动（Tag 0x0C）
        if let Some(val) = config.led_driver {
            tlv.push(PhyTag::LedDriver as u8);
            tlv.push(0x01);
            tlv.push(val);
        }

        // 产品名称（Tag 0x09）
        if let Some(name) = config.product_name.filter(|n| !n.is_empty()) {
            let name_bytes = name.as_bytes();
            let len = name_bytes.len() + 1;
            if len > 32 {
                return Err(PFError::Io("产品名称过长".into()));
            }

            tlv.push(PhyTag::UsbProduct as u8);
            tlv.push(len as u8);
            tlv.extend_from_slice(name_bytes);
            tlv.push(0x00);
        }

        // 制造商名称（Tag 0x0F）
        if let Some(mfr) = config.manufacturer_name.filter(|n| !n.is_empty()) {
            let mfr_bytes = mfr.as_bytes();
            let len = mfr_bytes.len() + 1;
            if len > 32 {
                return Err(PFError::Io("制造商名称过长".into()));
            }
            tlv.push(PhyTag::UsbManufacturer as u8);
            tlv.push(len as u8);
            tlv.extend_from_slice(mfr_bytes);
            tlv.push(0x00);
        }

        // LED 顺序（Tag 0x0D）——RS-Key 扩展，静默保留
        if let Some(val) = config.led_order {
            tlv.push(PhyTag::LedOrder as u8);
            tlv.push(0x01);
            tlv.push(val);
        }

        // 已启用的 USB 接口（Tag 0x0B）
        if let Some(val) = config.enabled_usb_itf {
            tlv.push(PhyTag::EnabledUsbItf as u8);
            tlv.push(0x01);
            // 安全提示：切勿写入不含 CCID 的掩码，否则 Rescue applet 将无法访问。
            tlv.push(val | UsbInterfaces::CCID.bits());
        }

        // LED 数量（Tag 0x0E）——RS-Key 扩展。Rescue WRITE 0x1C 会合并该值
        // （RS-Key bcd 0x083A+），因此省略的 Tag 会被保留；这里仍然写出，
        // 以便如实回传设备报告的值。
        if let Some(val) = config.led_num {
            tlv.push(PhyTag::LedNum as u8);
            tlv.push(0x01);
            tlv.push(val);
        }

        // 2. 连接并发送
        if tlv.is_empty() {
            log::warn!("没有需要应用的配置更改");
            return Ok("无需应用更改".into());
        }

        log::debug!("TLV 载荷大小：{} 字节", tlv.len());

        // APDU: 80 1C 01 00 [Lc] [Data]
        let mut apdu = vec![
            APDU_CLA_PROPRIETARY,
            RescueInstruction::Write as u8,
            WriteParam::PhyConfig as u8,
            P2_UNUSED,
            tlv.len() as u8, // Lc
        ];
        apdu.extend_from_slice(&tlv);

        let mut rx_buf = [0; 256];
        let rx = self.transmit(&apdu, &mut rx_buf)?;

        if rx.ends_with(&[0x90, 0x00]) {
            log::info!("配置应用成功");
            Ok("配置已成功应用".into())
        } else {
            log::error!("配置写入失败：{:02X?}", rx);
            Err(PFError::Device(format!("写入失败：{:02X?}", rx)))
        }
    }

    /// 重启设备，可选进入 BOOTSEL（大容量存储）模式以进行固件更新。
    #[allow(dead_code)]
    fn reboot_device(&self, to_bootsel: bool) -> Result<String, PFError> {
        let param = if to_bootsel {
            RebootParam::Bootsel
        } else {
            RebootParam::Normal
        };

        let apdu = [
            APDU_CLA_PROPRIETARY,
            RescueInstruction::Reboot as u8,
            param as u8,
            P2_UNUSED,
            0x00,
        ];

        let mut rx_buf = [0; 256];
        let rx = self.transmit(&apdu, &mut rx_buf)?;

        if rx.ends_with(&SW_SUCCESS) {
            Ok("重启命令已发送".into())
        } else {
            Err(PFError::Device(format!("重启失败：{:02X?}", rx)))
        }
    }

    /// 在设备上启用或禁用安全启动。**不稳定——仍在开发中。**。
    #[allow(dead_code)]
    fn enable_secure_boot(&self, lock: bool) -> Result<String, PFError> {
        // APDU: 80 1D [KeyIndex] [LockBool] 00
        // KeyIndex = 0（默认），LockBool 为 true 时为 1
        let lock_byte = if lock { 0x01 } else { 0x00 };

        let apdu = [
            APDU_CLA_PROPRIETARY,
            RescueInstruction::Secure as u8,
            0x00, // 启动密钥索引（0 = 默认）
            lock_byte as u8,
            0x00,
        ];

        let mut rx_buf = [0; 256];
        let rx = self.transmit(&apdu, &mut rx_buf)?;

        if rx.ends_with(&[0x90, 0x00]) {
            Ok("安全启动已启用".into())
        } else {
            Err(PFError::Device(format!("安全启动失败：{:02X?}", rx)))
        }
    }

    // --- 厂商/LED applet（RS-Key）---

    /// 从厂商/LED applet 读取自定义的 LED 状态配置。
    fn read_led_config(&self) -> Result<LedStatusConfig, PFError> {
        log::info!("正在从厂商/LED applet 读取 LED 状态配置");

        let apdu = [
            APDU_CLA_ISO,
            VendorLedInstruction::GetLed as u8,
            0x00,
            0x00,
            0x00,
        ];
        let mut rx_buf = [0; 256];
        let rx = self.transmit(&apdu, &mut rx_buf)?;

        if !rx.ends_with(&SW_SUCCESS) {
            return Err(PFError::Device("读取 LED 配置失败".into()));
        }

        // applet 返回原始的 `EF_LED_CONF` 数据块（当前固件为 17 字节）；
        // `parse_led_block` 按正确的步长读取颜色/亮度，
        // 而不是假定旧的 9 字节布局。
        let data = &rx[..rx.len() - 2];
        let (steady, statuses) = crate::hal::common::parse_led_block(data)
            .ok_or_else(|| PFError::Device("LED 配置响应过短".into()))?;

        log::info!("LED 配置：常亮={}，状态={:?}", steady, statuses);
        Ok(LedStatusConfig { steady, statuses })
    }

    /// 向厂商/LED applet 应用单个 LED 状态更新。
    fn write_led_status(
        &self,
        status: u8,
        color: u8,
        brightness: u8,
        steady: bool,
    ) -> Result<String, PFError> {
        log::info!(
            "正在设置 LED：状态={}，颜色={}，亮度={}，常亮={}",
            status,
            color,
            brightness,
            steady
        );
        // 假设传输层已通过 open_with_aid 连接到 LED applet

        let steady_bit: u8 = if steady { 0x08 } else { 0x00 };
        let p2 = (color & 0x07) | steady_bit | ((status & 0x03) << 4);

        let apdu = [
            APDU_CLA_ISO,
            VendorLedInstruction::SetLed as u8,
            brightness,
            p2,
        ];
        let mut rx_buf = [0; 256];
        let rx = self.transmit(&apdu, &mut rx_buf)?;

        if rx.ends_with(&SW_SUCCESS) {
            Ok("LED 状态已更新".into())
        } else {
            Err(PFError::Device(format!("SET LED 失败：{:02X?}", rx)))
        }
    }

    // --- Management applet（RS-Key）---

    /// 从 Management applet 检索设备管理配置映射。
    fn read_management_config(&self) -> Result<ManagementAppConfig, PFError> {
        log::info!("正在从 Management applet 读取管理配置");

        let apdu = [
            APDU_CLA_ISO,
            ManagementInstruction::ReadConfig as u8,
            0x00,
            0x00,
            0x00,
        ];
        let mut rx_buf = [0; 256];
        let rx = self.transmit(&apdu, &mut rx_buf)?;

        if !rx.ends_with(&SW_SUCCESS) {
            return Err(PFError::Device("读取管理配置失败".into()));
        }

        let data = &rx[..rx.len() - 2];
        if data.is_empty() {
            return Err(PFError::Device("管理配置响应为空".into()));
        }

        let overall_len = data[0] as usize;
        let tlv_data = if data.len() > 1 + overall_len {
            &data[1..1 + overall_len]
        } else {
            &data[1..]
        };

        let mut config = ManagementAppConfig::default();
        let mut enabled_seen = false;
        let mut offset = 0;
        while offset < tlv_data.len() {
            if offset + 2 > tlv_data.len() {
                break;
            }
            let tag = tlv_data[offset];
            let field_len = tlv_data[offset + 1] as usize;
            offset += 2;
            if offset + field_len > tlv_data.len() {
                break;
            }
            let field_data = &tlv_data[offset..offset + field_len];
            match tag {
                MGMT_TAG_USB_SUPPORTED => {
                    if field_data.len() >= 2 {
                        config.usb_supported = u16::from_be_bytes([field_data[0], field_data[1]]);
                    }
                }
                MGMT_TAG_USB_ENABLED => {
                    if field_data.len() >= 2 {
                        config.usb_enabled = u16::from_be_bytes([field_data[0], field_data[1]]);
                        enabled_seen = true;
                    }
                }
                _ => {
                    log::trace!("已跳过 Management TLV Tag 0x{:02X}", tag);
                }
            }
            offset += field_len;
        }
        // 缺少 USB_ENABLED Tag 表示"所有受支持的应用均已启用"（固件
        // enabled_from_conf），而不是"全部禁用"——否则每个 applet 都会被误禁用。
        if !enabled_seen {
            config.usb_enabled = config.usb_supported;
        }

        log::info!(
            "管理配置：supported=0x{:04X}，enabled=0x{:04X}",
            config.usb_supported,
            config.usb_enabled
        );
        Ok(config)
    }

    /// 将更新后的管理端点配置持久化到设备。
    fn write_management_config(&self, enabled_mask: u16) -> Result<String, PFError> {
        log::info!("正在写入管理配置：enabled=0x{:04X}", enabled_mask);

        let inner = [
            MGMT_TAG_USB_ENABLED,
            0x02,
            (enabled_mask >> 8) as u8,
            (enabled_mask & 0xFF) as u8,
        ];

        let mut apdu = vec![
            APDU_CLA_ISO,
            ManagementInstruction::WriteConfig as u8,
            0x00,
            0x00,
            (inner.len() + 1) as u8,
            inner.len() as u8,
        ];
        apdu.extend_from_slice(&inner);

        let mut rx_buf = [0; 256];
        let rx = self.transmit(&apdu, &mut rx_buf)?;

        if rx.ends_with(&SW_SUCCESS) {
            Ok("USB 应用已更新".into())
        } else {
            Err(PFError::Device(format!("管理配置写入失败：{:02X?}", rx)))
        }
    }
}
