//! FIDO2/CTAP2 操作、PIN 与凭据管理、审计及备份。

pub mod audit;
pub mod backup;
pub mod constants;
pub mod ops;
use crate::hal::transport::{
    ctap::{CtapIo, CtapReadError, CtapTransport},
    fido::{CTAPHID_CBOR, HidTransport},
};

use crate::{
    error::PFError,
    hal::{
        firmwares::AnyFirmware,
        types::{
            AppConfig, AppConfigInput, DeviceInfo, DeviceMethod, FidoDeviceInfo, FirmwareType,
            FullDeviceStatus, LKONE_AAGUID, LedStatusConfig, PICOFIDO_AAGUID, RSKEY_AAGUID,
            StoredCredential,
        },
    },
};
use base64::{Engine as _, engine::general_purpose};
use constants::*;
use ops::FidoOperations;

use serde_cbor_2::{Value, from_slice, to_vec};
use std::collections::BTreeMap;

/// 通过其 FIDO 协议标识发现的受支持安全密钥。
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SupportedKey {
    pub serial: String,
    pub firmware_type: FirmwareType,
    pub usb_info: Option<crate::hal::transport::usb::UsbDeviceInfo>,
}

const LEGACY_PHY_OPT_DIMMABLE: u16 = 0x02;
const LEGACY_PHY_OPT_DISABLE_POWER_RESET: u16 = 0x04;
const LEGACY_PHY_OPT_LED_STEADY: u16 = 0x08;

// RS-Key FIDO 配置的 PHY 标签常量（对应 Rescue 模式的 PhyTag）
const RSKEY_PHY_TAG_VIDPID: u8 = 0x00;
const RSKEY_PHY_TAG_LED_GPIO: u8 = 0x04;
const RSKEY_PHY_TAG_LED_BRIGHTNESS: u8 = 0x05;
const RSKEY_PHY_TAG_OPTS: u8 = 0x06;
const RSKEY_PHY_TAG_PRESENCE_TIMEOUT: u8 = 0x08;
const RSKEY_PHY_TAG_USB_PRODUCT: u8 = 0x09;
const RSKEY_PHY_TAG_CURVES: u8 = 0x0A;
const RSKEY_PHY_TAG_ENABLED_USB_ITF: u8 = 0x0B;
const RSKEY_PHY_TAG_LED_DRIVER: u8 = 0x0C;
const RSKEY_PHY_TAG_LED_ORDER: u8 = 0x0D;
const RSKEY_PHY_TAG_LED_NUM: u8 = 0x0E;
const RSKEY_PHY_TAG_USB_MANUFACTURER: u8 = 0x0F;

/// 从 CONFIG_READ 键 2 解析出的启动时有效 PHY 值，用于替代缺失的覆盖配置。
#[derive(Default, Clone, Copy)]
pub struct EffectivePhy {
    pub led_gpio: Option<u8>,
    pub led_driver: Option<u8>,
    pub touch_timeout: Option<u8>,
}

const RSKEY_OPT_DIMMABLE: u16 = 0x02;
const RSKEY_OPT_DISABLE_POWER_RESET: u16 = 0x04;
const RSKEY_OPT_LED_STEADY: u16 = 0x08;

// 需要 PIN 的 Fido 函数：

pub(crate) fn get_fido_info() -> Result<FidoDeviceInfo, String> {
    log::info!("正在通过自定义 GetInfo 读取 FIDO 设备信息……");

    CtapTransport::with(|transport| {
        let info_payload = [CtapCommand::GetInfo as u8];
        let info_response = transport
            .send_cbor(CTAPHID_CBOR, &info_payload)
            .map_err(|e| format!("GetInfo CTAP 命令失败：{}", e))?;

        let info_value: Value =
            from_slice(&info_response).map_err(|e| format!("解析 GetInfo CBOR 失败：{}", e))?;

        parse_fido_get_info(&info_value)
    })
    .map_err(|e| e.to_string())?
}

fn format_firmware_version(raw: i128) -> String {
    if raw > 0xFFFF {
        format!(
            "{}.{}.{}",
            (raw >> 16) & 0xFF,
            (raw >> 8) & 0xFF,
            raw & 0xFF
        )
    } else {
        format!("{}.{}", (raw >> 8) & 0xFF, raw & 0xFF)
    }
}

fn parse_fido_get_info(info_value: &Value) -> Result<FidoDeviceInfo, String> {
    let map = match info_value {
        Value::Map(m) => m,
        _ => return Err("GetInfo 响应不是 CBOR 映射".into()),
    };

    let mut versions = Vec::new();
    let mut extensions = Vec::new();
    let mut aaguid = String::from("未知");
    let mut options = std::collections::HashMap::new();
    let mut max_msg_size: i128 = 0;
    let mut pin_protocols = Vec::new();
    let mut remaining_discoverable_credentials: Option<i128> = None;
    let mut min_pin_length: i128 = 0;
    let mut firmware_version_raw: i128 = 0;
    let mut vendor_config_commands = Vec::new();
    let mut certifications = std::collections::HashMap::new();
    let mut max_credential_count_in_list = None;
    let mut max_credential_id_length = None;
    let mut algorithms = Vec::new();
    let mut max_serialized_large_blob_array = None;
    let mut force_pin_change = None;
    let mut max_cred_blob_length = None;

    for (key, val) in map {
        let key_num = match key {
            Value::Integer(n) => *n,
            _ => continue,
        };

        match key_num {
            // 0x01：versions（字符串数组）
            0x01 => {
                if let Value::Array(arr) = val {
                    for entry in arr {
                        if let Value::Text(version_str) = entry {
                            versions.push(version_str.clone());
                        }
                    }
                    log::info!("设备版本（0x01）：{:?}", versions);
                }
            }
            // 0x02：extensions（字符串数组）
            0x02 => {
                if let Value::Array(arr) = val {
                    for entry in arr {
                        if let Value::Text(ext_str) = entry {
                            extensions.push(ext_str.clone());
                        }
                    }
                    log::info!("设备扩展（0x02）：{:?}", extensions);
                }
            }
            // 0x03：aaguid（字节串）
            0x03 => {
                if let Value::Bytes(g) = val {
                    aaguid = hex::encode_upper(g);
                    log::info!("设备 AAGUID（0x03）：{}", aaguid);
                }
            }
            // 0x04：options（字符串到布尔值的映射）
            0x04 => {
                if let Value::Map(opts_map) = val {
                    for (option_key, option_value) in opts_map {
                        if let (Value::Text(name), Value::Bool(enabled)) =
                            (option_key, option_value)
                        {
                            options.insert(name.clone(), *enabled);
                        }
                    }
                    log::info!("设备选项（0x04）：{:?}", options);
                }
            }
            // 0x05：maxMsgSize
            0x05 => {
                if let Value::Integer(raw_size) = val {
                    max_msg_size = *raw_size;
                    log::info!("设备 maxMsgSize（0x05）：{}", max_msg_size);
                }
            }
            // 0x06：pinUvAuthProtocols（无符号整数数组）
            0x06 => {
                if let Value::Array(arr) = val {
                    for entry in arr {
                        if let Value::Integer(protocol) = entry {
                            pin_protocols.push(*protocol as u32);
                        }
                    }
                    log::info!("设备 pinUvAuthProtocols（0x06）：{:?}", pin_protocols);
                }
            }
            // 0x07：maxCredentialCountInList
            0x07 => {
                if let Value::Integer(count) = val {
                    max_credential_count_in_list = Some(*count);
                    log::info!(
                        "设备 maxCredentialCountInList（0x07）：{}",
                        max_credential_count_in_list.unwrap()
                    );
                }
            }
            // 0x08：maxCredentialIdLength
            0x08 => {
                if let Value::Integer(max_len) = val {
                    max_credential_id_length = Some(*max_len);
                    log::info!(
                        "设备 maxCredentialIdLength（0x08）：{}",
                        max_credential_id_length.unwrap()
                    );
                }
            }
            // 0x0A：algorithms
            0x0A => {
                if let Value::Array(arr) = val {
                    for alg_entry in arr {
                        if let Value::Map(alg_map) = alg_entry
                            && let Some(Value::Integer(alg_id)) =
                                alg_map.get(&Value::Text("alg".into()))
                        {
                            if let Some(alg) = CoseAlgorithm::from_i128(*alg_id) {
                                algorithms.push(alg.to_string());
                            } else {
                                algorithms.push(format!("未知（{}）", alg_id));
                            }
                        }
                    }
                    log::info!("设备算法（0x0A）：{:?}", algorithms);
                }
            }
            // 0x0B：maxSerializedLargeBlobArray
            0x0B => {
                if let Value::Integer(blob_max) = val {
                    max_serialized_large_blob_array = Some(*blob_max);
                    log::info!(
                        "设备 maxSerializedLargeBlobArray（0x0B）：{}",
                        max_serialized_large_blob_array.unwrap()
                    );
                }
            }
            // 0x0C：forcePinChange
            0x0C => {
                if let Value::Bool(force) = val {
                    force_pin_change = Some(*force);
                    log::info!("设备 forcePinChange（0x0C）：{}", force_pin_change.unwrap());
                }
            }
            // 0x0D：minPINLength
            0x0D => {
                if let Value::Integer(min_len) = val {
                    min_pin_length = *min_len;
                    log::info!("设备 minPINLength（0x0D）：{}", min_pin_length);
                }
            }
            // 0x0E：firmwareVersion
            0x0E => {
                if let Value::Integer(fw_ver) = val {
                    firmware_version_raw = *fw_ver;
                    log::info!("设备 firmwareVersion（0x0E）：{}", firmware_version_raw);
                }
            }
            // 0x0F：maxCredBlobLength
            0x0F => {
                if let Value::Integer(cred_blob) = val {
                    max_cred_blob_length = Some(*cred_blob);
                    log::info!(
                        "设备 maxCredBlobLength（0x0F）：{}",
                        max_cred_blob_length.unwrap()
                    );
                }
            }
            // 某些固件版本在此处使用 0x13。Pico-FIDO 7.6 在 0x15 报告
            // vendorPrototypeConfigCommands。
            0x13 => {
                parse_get_info_extension_list(val, &mut vendor_config_commands, &mut certifications)
            }
            // 0x14：remainingDiscoverableCredentials
            0x14 => {
                if let Value::Integer(remaining) = val {
                    remaining_discoverable_credentials = Some(*remaining);
                    log::info!(
                        "设备 remainingDiscoverableCredentials（0x14）：{}",
                        remaining_discoverable_credentials.unwrap()
                    );
                }
            }
            // Pico-FIDO 7.6 使用 0x15 表示 vendorPrototypeConfigCommands。
            0x15 => {
                parse_get_info_extension_list(val, &mut vendor_config_commands, &mut certifications)
            }
            // 0x1B/0x1C 是 Pico-FIDO 的 PIN 策略扩展。
            0x1B | 0x1C => {
                log::trace!("已跳过 GetInfo 的 Pico-FIDO 扩展键 0x{:02X}", key_num);
            }
            // 其他已知键（0x10-0x12、0x16）——静默跳过
            0x10..=0x12 | 0x16 => {
                log::trace!("已跳过 GetInfo 键 0x{:02X}", key_num);
            }
            // 未知键
            _ => {
                log::debug!("GetInfo：未知键 0x{:02X}：{:?}", key_num, val);
            }
        }
    }

    let firmware_version = format_firmware_version(firmware_version_raw);

    log::info!(
        "FIDO GetInfo 解析完成：{} 个版本、{} 个扩展，AAGUID={}，固件版本={}",
        versions.len(),
        extensions.len(),
        aaguid,
        firmware_version
    );

    Ok(FidoDeviceInfo {
        versions,
        extensions,
        aaguid,
        options,
        max_msg_size,
        pin_protocols,
        remaining_discoverable_credentials,
        min_pin_length,
        firmware_version,
        vendor_config_commands,
        certifications,
        max_credential_count_in_list,
        max_credential_id_length,
        algorithms,
        max_serialized_large_blob_array,
        force_pin_change,
        max_cred_blob_length,
    })
}

fn parse_get_info_extension_list(
    val: &Value,
    vendor_config_commands: &mut Vec<String>,
    certifications: &mut std::collections::HashMap<String, bool>,
) {
    match val {
        Value::Array(arr) => {
            for v in arr {
                if let Value::Integer(n) = v {
                    let cmd_id = *n as u64;
                    let cmd_name = VendorConfigCommand::from_u64(cmd_id)
                        .map(|c| format!("{}", c))
                        .unwrap_or_else(|| format!("0x{:016X}", cmd_id));
                    if !vendor_config_commands.contains(&cmd_name) {
                        vendor_config_commands.push(cmd_name);
                    }
                }
            }
            log::info!(
                "设备支持 {} 个厂商配置命令：{:?}",
                vendor_config_commands.len(),
                vendor_config_commands
            );
        }
        Value::Map(cert_map) => {
            for (k, v) in cert_map {
                if let (Value::Text(name), Value::Bool(enabled)) = (k, v) {
                    let display_name = FidoCertification::from_str(name)
                        .map(|c| format!("{}", c))
                        .unwrap_or_else(|| name.clone());
                    certifications.insert(display_name, *enabled);
                }
            }
            log::info!("设备认证标识：{:?}", certifications);
        }
        _ => {
            log::trace!("不支持的 GetInfo 扩展列表结构：{:?}", val);
        }
    }
}

pub(crate) fn change_fido_pin(
    current_pin: Option<String>,
    new_pin: String,
) -> Result<String, String> {
    log::info!("正在启动 change_fido_pin（自定义实现）……");

    CtapTransport::with(|transport| match current_pin {
        Some(old) => {
            transport
                .change_pin(&old, &new_pin)
                .map_err(|e| e.to_string())?;
            Ok("PIN 修改成功".into())
        }
        Option::None => {
            transport.set_pin(&new_pin).map_err(|e| e.to_string())?;
            Ok("PIN 设置成功".into())
        }
    })
    .map_err(|e| e.to_string())?
}

pub(crate) fn set_min_pin_length(
    current_pin: String,
    min_pin_length: u8,
) -> Result<String, String> {
    log::info!("正在启动 set_min_pin_length（自定义实现）……");

    // 1. 打开自定义 HidTransport
    CtapTransport::with(|transport| {


    // 2. 使用自定义实现获取 PIN 令牌
    let pin_token = transport
        .get_pin_token_with_permission(
            &current_pin,
            PinUvAuthTokenPermissions::AUTHENTICATOR_CONFIG,
            None,
        )
        .map_err(|e| {
            let err_str = e.to_string();
            log::error!("获取具有 ACFG 权限的 PIN 令牌失败：{}", err_str);
            if err_str.contains("0x2B") {
                return "设备不支持 FIDO 2.1 高级配置（错误 0x2B）。请确保设备固件为最新版本并支持此功能。".to_string();
            }
            format!("获取 PIN 令牌失败：{}", err_str)
        })?;

    // 3. 使用该令牌发送命令，因为 ctap-hid-fido2 存在一个 bug：它发送的 CBOR 映射键顺序错乱
    // （0x01、0x03、0x04、0x02），而不是要求的升序（0x01、0x02、0x03、0x04）。
    // pico-fido 固件严格要求升序。

    transport
        .send_config_set_min_pin_length(&pin_token, min_pin_length)
        .map_err(|e| format!("设置最小 PIN 长度失败：{}", e))?;

    Ok(format!(
        "最小 PIN 长度已成功设置为 {}",
        min_pin_length
    ))
    }).map_err(|e| e.to_string())?
}

pub(crate) fn get_credentials(pin: String) -> Result<Vec<StoredCredential>, String> {
    log::info!("正在通过自定义实现列出 FIDO 凭据……");

    CtapTransport::with(|transport| {
        let rps = transport
            .credential_management_enumerate_rps(&pin)
            .map_err(|e| format!("枚举依赖方失败：{}", e))?;

        let mut all_credentials = Vec::new();

        for rp_res in rps {
            let rp_id = if let Value::Map(m) = &rp_res.rp {
                match m.get(&Value::Text("id".into())) {
                    Some(Value::Text(s)) => s.clone(),
                    _ => "未知".to_string(),
                }
            } else {
                "未知".to_string()
            };

            let rp_name = if let Value::Map(m) = &rp_res.rp {
                match m.get(&Value::Text("name".into())) {
                    Some(Value::Text(s)) => s.clone(),
                    _ => rp_id.clone(),
                }
            } else {
                rp_id.clone()
            };

            log::debug!("正在枚举 RP {} 的凭据", rp_id);

            let creds = transport
                .credential_management_enumerate_credentials(&pin, &rp_res.rp_id_hash)
                .map_err(|e| format!("枚举 RP {} 的凭据失败：{}", rp_id, e))?;

            for cred in creds {
                let mut stored_cred = StoredCredential {
                    credential_id: "".to_string(),
                    rp_id: rp_id.clone(),
                    rp_name: rp_name.clone(),
                    user_name: "".to_string(),
                    user_display_name: "".to_string(),
                    user_id: "".to_string(),
                };

                // 解析用户映射
                if let Value::Map(m) = &cred.user {
                    if let Some(Value::Text(s)) = m.get(&Value::Text("name".into())) {
                        stored_cred.user_name = s.clone();
                    }
                    if let Some(Value::Text(s)) = m.get(&Value::Text("displayName".into())) {
                        stored_cred.user_display_name = s.clone();
                    }
                    if let Some(Value::Bytes(b)) = m.get(&Value::Text("id".into())) {
                        stored_cred.user_id = hex::encode(b);
                    }
                }

                // 解析凭据 ID 描述符
                if let Value::Map(m) = &cred.credential_id
                    && let Some(Value::Bytes(b)) = m.get(&Value::Text("id".into()))
                {
                    stored_cred.credential_id = hex::encode(b);
                }

                all_credentials.push(stored_cred);
            }
        }

        Ok(all_credentials)
    })
    .map_err(|e| e.to_string())?
}

pub(crate) fn delete_credential(pin: String, credential_id_hex: String) -> Result<String, String> {
    log::info!("正在通过自定义实现删除 FIDO 凭据……");

    CtapTransport::with(|transport| {
        let cred_id_bytes = hex::decode(&credential_id_hex)
            .map_err(|_| "凭据 ID 的十六进制字符串无效".to_string())?;

        // 创建 PublicKeyCredentialDescriptor 映射：{ "type": "public-key", "id": <bytes> }
        let mut descriptor = BTreeMap::new();
        descriptor.insert(Value::Text("type".into()), Value::Text("public-key".into()));
        descriptor.insert(Value::Text("id".into()), Value::Bytes(cred_id_bytes));

        transport
            .credential_management_delete_credential(&pin, Value::Map(descriptor))
            .map_err(|e| format!("删除凭据失败：{}", e))?;

        Ok("凭据删除成功".into())
    })
    .map_err(|e| e.to_string())?
}

pub(crate) fn reset_device() -> Result<String, String> {
    log::info!("正在启动 FIDO authenticatorReset……");

    CtapTransport::with(|transport| {
        transport.reset().map_err(|e| {
            let error_text = e.to_string();
            if error_text.contains("0x30") {
                return "不允许重置。发送重置命令前，必须在 10 秒内拔下并重新插入设备。"
                    .to_string();
            }
            if error_text.contains("0x27") {
                return "重置被拒绝。设备上未确认触摸。".to_string();
            }
            format!("重置失败：{}", error_text)
        })?;

        Ok("设备已恢复出厂设置。所有凭据和 PIN 均已擦除。".to_string())
    })
    .map_err(|e| e.to_string())?
}

// 自定义 Fido 函数（仅适用于 pico-fido 固件）

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ManagementInfo {
    pub serial: Option<String>,
    pub firmware_version: Option<String>,
    pub usb_supported: Option<u16>,
    pub usb_enabled: Option<u16>,
    pub config_locked: Option<bool>,
}

pub(crate) fn read_rskey_management_info(
    transport: &impl CtapIo,
) -> Result<ManagementInfo, PFError> {
    // 已启用应用的信息无法通过 0x41 CONFIG_READ 路径读取——固件在该路径上仅提供
    // PHY/LED，并会拒绝 DEV_CONF。RS-Key 和 pico-fido 都会用管理 DeviceInfo TLV
    // 响应 CTAPHID 厂商命令 0xC2（逻辑上的 READ_CONFIG），因此直接在该路径读取。
    read_management_info(transport)
        .ok_or_else(|| PFError::Device("通过 FIDO 读取管理信息失败".to_string()))
}

/// 发现所有已连接的 PicoFido 或 RS-Key，并通过其固件 AAGUID 和由板卡派生的管理序列号进行识别。
pub(crate) fn discover_supported_keys() -> Result<Vec<SupportedKey>, PFError> {
    let mut keys: Vec<_> = crate::hal::transport::pcsc::discover_keys()?
        .into_iter()
        .map(|identity| SupportedKey {
            serial: identity.serial,
            firmware_type: identity.firmware_type,
            usb_info: None,
        })
        .collect();
    let transports = match HidTransport::open_all() {
        Ok(transports) => transports,
        Err(error) => {
            log::debug!("HID 发现不可用：{error}");
            Vec::new()
        }
    };

    for transport in transports {
        let firmware_type = match read_device_info(&transport) {
            Ok(info) if info.aaguid == RSKEY_AAGUID => FirmwareType::RSKey,
            Ok(info) if info.aaguid == PICOFIDO_AAGUID || info.aaguid == LKONE_AAGUID => {
                FirmwareType::PicoFido
            }
            Ok(_) => continue,
            Err(error) => {
                log::debug!("跳过没有 GetInfo 标识的 FIDO 接口：{error}");
                continue;
            }
        };

        let Some(serial) = read_rskey_management_info(&transport)
            .ok()
            .and_then(|info| info.serial)
            .filter(|serial| !serial.is_empty() && serial != "Unknown")
        else {
            log::debug!("跳过没有管理序列号的受支持 FIDO 密钥");
            continue;
        };

        let usb_info = Some(crate::hal::transport::usb::UsbDeviceInfo::from(&transport));
        if let Some(key) = keys
            .iter_mut()
            .find(|key| key.serial == serial && key.firmware_type == firmware_type)
        {
            key.usb_info = usb_info;
        } else {
            keys.push(SupportedKey {
                serial,
                firmware_type,
                usb_info,
            });
        }
    }

    keys.sort_by(|left, right| left.serial.cmp(&right.serial));
    keys.dedup_by(|left, right| left.serial == right.serial);
    Ok(keys)
}

/// 通过所选 CTAP 传输读取完整的设备状态（信息、配置、安全标志）。
pub fn read_device_details() -> Result<FullDeviceStatus, PFError> {
    log::info!("正在读取 FIDO 设备详细信息……");

    CtapTransport::with(|transport| {
        let fido_info = read_device_info(transport)?;

        log::info!(
            "设备已识别：AAGUID={}，固件版本={}",
            fido_info.aaguid,
            fido_info.firmware_version
        );

        let firmware_type = if fido_info.aaguid == RSKEY_AAGUID {
            FirmwareType::RSKey
        } else if fido_info.aaguid == PICOFIDO_AAGUID || fido_info.aaguid == LKONE_AAGUID {
            FirmwareType::PicoFido
        } else {
            FirmwareType::Unknown
        };
        let has_legacy_vendor =
            firmware_type == FirmwareType::PicoFido && probe_legacy_vendor_support(transport);
        let firmware = AnyFirmware::new_with_legacy(
            firmware_type.clone(),
            &fido_info.firmware_version,
            has_legacy_vendor,
        );
        let supports_legacy_hardware_config = firmware.supports_legacy_fido_hardware_config();
        let management = read_management_info(transport);
        let usb = transport.read_usb_info();
        let config = AppConfig {
            vid: usb.vid.map(|vid| format!("{vid:04X}")).unwrap_or_default(),
            pid: usb.pid.map(|pid| format!("{pid:04X}")).unwrap_or_default(),
            product_name: usb.product_name,
            manufacturer_name: usb.manufacturer.clone().unwrap_or_default(),
            ..Default::default()
        };
        let config = if firmware_type == FirmwareType::RSKey {
            // RS-Key 通过 CTAPHID_CBOR 使用 0x41 CONFIG_READ——而不是旧版 0xC1 厂商命令。
            // 始终尝试该命令；低于 v0.3.1 的固件会优雅地返回未更改的配置并记录日志。
            read_rskey_physical_config(transport, config)
        } else if supports_legacy_hardware_config {
            read_legacy_physical_config(transport, config)
        } else {
            config
        };
        let mem_stats = if supports_legacy_hardware_config {
            read_legacy_memory_stats(transport).unwrap_or_else(|e| {
                log::info!("旧版 FIDO 内存统计不可用：{}", e);
                None
            })
        } else {
            None
        };

        log::info!("已成功读取所有设备详细信息。");

        let firmware_version = if fido_info.firmware_version != "0.0" {
            fido_info.firmware_version
        } else {
            management
                .as_ref()
                .and_then(|info| info.firmware_version.clone())
                .unwrap_or_else(|| "未知".to_string())
        };

        Ok(FullDeviceStatus {
            info: DeviceInfo {
                serial: management
                    .and_then(|info| info.serial)
                    .unwrap_or_else(|| "未知".to_string()),
                flash_used: mem_stats.map(|(used, _)| used / 1024),
                flash_total: mem_stats.map(|(_, total)| total / 1024),
                firmware_version,
                bcd_device: usb.release_number,
                manufacturer: usb.manufacturer,
                // 对象数量 / 芯片容量来自 Rescue FlashInfo，而非 FIDO。
                flash_files: None,
                flash_chip_size: None,
            },
            config,
            secure_boot: false,
            secure_lock: false,
            method: DeviceMethod::Fido,
            firmware_type: firmware.firmware_type(),
        })
    })?
}

fn read_device_info(transport: &impl CtapIo) -> Result<FidoDeviceInfo, PFError> {
    log::debug!("正在发送 GetInfo 命令（0x04）……");
    let info_payload = [CtapCommand::GetInfo as u8];
    let info_res = transport
        .send_cbor(CTAPHID_CBOR, &info_payload[..])
        .map_err(|e| {
            log::error!("GetInfo CTAP 命令失败：{}", e);
            PFError::Device(format!("GetInfo 失败：{}", e))
        })?;

    log::debug!("已收到 GetInfo 响应（{} 字节）", info_res.len());

    let info_val: Value = from_slice(&info_res).map_err(|e| {
        log::error!("解析 GetInfo CBOR 失败：{}", e);
        PFError::Io(e.to_string())
    })?;

    parse_fido_get_info(&info_val).map_err(PFError::Io)
}

fn read_management_info(transport: &impl CtapIo) -> Option<ManagementInfo> {
    // pico-fido v7.6 的 src/fido/cbor.c 将 HID 命令 0xC2 作为原始
    // man_get_config() TLV 字节处理，而不是带状态字节的 CTAP CBOR。
    match transport.send_raw(CTAP_VENDOR_CONFIG_CMD, &[]) {
        Ok(raw) => {
            if raw.len() == 1 {
                log::info!("FIDO 管理配置不可用（CTAP 错误 0x{:02X}）", raw[0]);
                None
            } else {
                match parse_management_info(&raw) {
                    Ok(info) => Some(info),
                    Err(e) => {
                        log::warn!("解析 FIDO 管理配置失败：{}", e);
                        None
                    }
                }
            }
        }
        Err(e) => {
            log::info!("FIDO 管理配置不可用：{}", e);
            None
        }
    }
}

fn parse_management_info(raw: &[u8]) -> Result<ManagementInfo, String> {
    let data = if raw.first().map(|len| *len as usize) == Some(raw.len().saturating_sub(1)) {
        &raw[1..]
    } else {
        raw
    };

    let mut info = ManagementInfo::default();
    let mut i = 0;
    while i < data.len() {
        if i + 2 > data.len() {
            return Err("管理标签头被截断".to_string());
        }

        let tag = data[i];
        let len = data[i + 1] as usize;
        i += 2;

        if i + len > data.len() {
            return Err(format!("管理标签 0x{:02X} 被截断", tag));
        }

        let field_data = &data[i..i + len];
        match tag {
            0x01 => info.usb_supported = parse_management_u16(field_data),
            0x02 if field_data.len() == 4 => {
                // TAG_SERIAL 是 8 位 Yubico 十进制数（固件中已做 serial4 掩码处理），
                // 采用大端序——按 ykman 的方式呈现，而非十六进制。
                let n = u32::from_be_bytes([
                    field_data[0],
                    field_data[1],
                    field_data[2],
                    field_data[3],
                ]);
                info.serial = Some(n.to_string());
            }
            0x03 => info.usb_enabled = parse_management_u16(field_data),
            0x05 if field_data.len() >= 2 => {
                info.firmware_version = Some(format!("{}.{}", field_data[0], field_data[1]));
            }
            0x0A => {
                if let Some(locked) = field_data.first() {
                    info.config_locked = Some(*locked != 0);
                }
            }
            _ => {}
        }

        i += len;
    }

    Ok(info)
}

fn parse_management_u16(val: &[u8]) -> Option<u16> {
    match val {
        [single] => Some(*single as u16),
        [hi, lo] => Some(u16::from_be_bytes([*hi, *lo])),
        _ => None,
    }
}

fn read_legacy_memory_stats(transport: &impl CtapIo) -> Result<Option<(u32, u32)>, PFError> {
    let mut mem_req = BTreeMap::new();
    mem_req.insert(
        Value::Integer(1),
        Value::Integer(MemorySubCommand::GetStats as i128),
    );

    let mem_cbor = to_vec(&Value::Map(mem_req)).map_err(|e| PFError::Io(e.to_string()))?;
    let mut mem_payload = vec![VendorCommand::Memory as u8];
    mem_payload.extend(mem_cbor);

    let mem_res = transport.send_cbor(CTAP_VENDOR_CBOR_CMD, &mem_payload)?;
    if mem_res.is_empty() {
        return Ok(None);
    }

    let mem_map: BTreeMap<i128, i128> =
        from_slice(&mem_res).map_err(|e| PFError::Io(e.to_string()))?;
    let used = mem_map
        .get(&(MemoryResponseKey::UsedSpace as i128))
        .copied()
        .unwrap_or(0) as u32;
    let total = mem_map
        .get(&(MemoryResponseKey::TotalSpace as i128))
        .copied()
        .unwrap_or(0) as u32;

    Ok(Some((used, total)))
}

/// 探测设备是否支持旧版 VendorPrototype 0xFF 硬件配置处理程序。
fn probe_legacy_vendor_support(transport: &impl CtapIo) -> bool {
    let mut params = BTreeMap::new();
    params.insert(
        Value::Integer(1),
        Value::Integer(PhysicalOptionsSubCommand::GetOptions as i128),
    );
    let Ok(phy_cbor) = to_vec(&Value::Map(params)) else {
        return false;
    };
    let mut phy_payload = vec![VendorCommand::PhysicalOptions as u8];
    phy_payload.extend(phy_cbor);
    match transport.send_cbor(CTAP_VENDOR_CBOR_CMD, &phy_payload) {
        Ok(resp) => from_slice::<Value>(&resp).is_ok(),
        Err(_) => false,
    }
}

fn read_legacy_physical_config(transport: &impl CtapIo, mut config: AppConfig) -> AppConfig {
    let mut phy_params = BTreeMap::new();
    phy_params.insert(
        Value::Integer(1),
        Value::Integer(PhysicalOptionsSubCommand::GetOptions as i128),
    );

    let Ok(phy_cbor) = to_vec(&Value::Map(phy_params)) else {
        return config;
    };

    let mut phy_payload = vec![VendorCommand::PhysicalOptions as u8];
    phy_payload.extend(phy_cbor);

    let Ok(phy_res) = transport.send_cbor(CTAP_VENDOR_CBOR_CMD, &phy_payload) else {
        return config;
    };

    let Ok(Value::Map(m)) = from_slice::<Value>(&phy_res) else {
        return config;
    };

    if let Some(Value::Integer(opts_raw)) = m.get(&Value::Integer(1)) {
        let opts = *opts_raw as u16;
        config.led_dimmable = opts & LEGACY_PHY_OPT_DIMMABLE != 0;
        config.power_cycle_on_reset = opts & LEGACY_PHY_OPT_DISABLE_POWER_RESET == 0;
        config.led_steady = opts & LEGACY_PHY_OPT_LED_STEADY != 0;
    }

    config
}

/// 通过 CTAP 0x41 CONFIG_READ 从 RS-Key 读取 PHY 配置。
fn read_rskey_physical_config(transport: &impl CtapIo, mut config: AppConfig) -> AppConfig {
    // `rs_key_config_read` 会解开 CBOR `{1: blob}`，返回原始
    // `EF_PHY` TLV 记录——一串裸的 `TAG LEN VALUE`，没有长度前缀。
    let Ok((data, effective)) = transport.rs_key_config_read(RSKEY_CFG_TARGET_PHY) else {
        log::info!("RS-Key FIDO 配置读取不可用（固件版本低于 v0.3.1 或传输错误）");
        return config;
    };
    config.effective_led_gpio = effective.led_gpio;
    config.effective_led_driver = effective.led_driver;
    config.effective_touch_timeout = effective.touch_timeout;

    let data = &data[..];
    let mut i = 0;
    while i + 1 < data.len() {
        if i + 2 > data.len() {
            break;
        }
        let tag_byte = data[i];
        let len = data[i + 1] as usize;
        i += 2;
        if i + len > data.len() {
            break;
        }
        let field_data = &data[i..i + len];

        match tag_byte {
            RSKEY_PHY_TAG_VIDPID if field_data.len() == 4 => {
                config.vid = format!("{:04X}", u16::from_be_bytes([field_data[0], field_data[1]]));
                config.pid = format!("{:04X}", u16::from_be_bytes([field_data[2], field_data[3]]));
            }
            RSKEY_PHY_TAG_LED_GPIO if !field_data.is_empty() => {
                config.led_gpio = Some(field_data[0]);
            }
            RSKEY_PHY_TAG_LED_BRIGHTNESS if !field_data.is_empty() => {
                config.led_brightness = Some(field_data[0]);
            }
            RSKEY_PHY_TAG_PRESENCE_TIMEOUT if !field_data.is_empty() => {
                config.touch_timeout = Some(field_data[0]);
            }
            RSKEY_PHY_TAG_USB_PRODUCT => {
                let product_str = std::str::from_utf8(field_data)
                    .unwrap_or("")
                    .trim_matches(char::from(0));
                config.product_name = product_str.to_string();
            }
            RSKEY_PHY_TAG_USB_MANUFACTURER => {
                let mfr = std::str::from_utf8(field_data)
                    .unwrap_or("")
                    .trim_matches(char::from(0));
                config.manufacturer_name = mfr.to_string();
            }
            RSKEY_PHY_TAG_OPTS if field_data.len() >= 2 => {
                let opts = u16::from_be_bytes([field_data[0], field_data[1]]);
                config.led_dimmable = opts & RSKEY_OPT_DIMMABLE != 0;
                config.power_cycle_on_reset = opts & RSKEY_OPT_DISABLE_POWER_RESET == 0;
                config.led_steady = opts & RSKEY_OPT_LED_STEADY != 0;
            }
            RSKEY_PHY_TAG_CURVES if field_data.len() == 4 => {
                let mask = u32::from_be_bytes([
                    field_data[0],
                    field_data[1],
                    field_data[2],
                    field_data[3],
                ]);
                config.raw_curves_mask = Some(mask);
                config.enable_secp256k1 = mask & 0x08 != 0; // SECP256K1，与 CCID 读取一致
            }
            RSKEY_PHY_TAG_LED_DRIVER if !field_data.is_empty() => {
                config.led_driver = Some(field_data[0]);
            }
            RSKEY_PHY_TAG_LED_ORDER if !field_data.is_empty() => {
                config.led_order = Some(field_data[0]);
            }
            RSKEY_PHY_TAG_LED_NUM if !field_data.is_empty() => {
                config.led_num = Some(field_data[0]);
            }
            RSKEY_PHY_TAG_ENABLED_USB_ITF if !field_data.is_empty() => {
                config.enabled_usb_itf = Some(field_data[0]);
            }
            _ => {}
        }
        i += len;
    }

    config
}

/// 根据 `AppConfigInput` 构造用于 RS-Key CONFIG_WRITE 的 PHY TLV 数据块。
fn build_rskey_phy_tlv(config: &AppConfigInput) -> Result<Vec<u8>, PFError> {
    let mut tlv = Vec::new();

    if let (Some(vid_str), Some(pid_str)) = (&config.vid, &config.pid)
        && let (Ok(vid), Ok(pid)) = (
            u16::from_str_radix(vid_str, 16),
            u16::from_str_radix(pid_str, 16),
        )
    {
        tlv.push(RSKEY_PHY_TAG_VIDPID);
        tlv.push(0x04);
        tlv.extend_from_slice(&vid.to_be_bytes());
        tlv.extend_from_slice(&pid.to_be_bytes());
    }

    if let Some(val) = config.led_gpio {
        tlv.push(RSKEY_PHY_TAG_LED_GPIO);
        tlv.push(0x01);
        tlv.push(val);
    }

    if let Some(val) = config.led_brightness {
        tlv.push(RSKEY_PHY_TAG_LED_BRIGHTNESS);
        tlv.push(0x01);
        tlv.push(val);
    }

    if let (Some(dim), Some(cycle), Some(steady)) = (
        config.led_dimmable,
        config.power_cycle_on_reset,
        config.led_steady,
    ) {
        let mut opts = 0u16;
        if dim {
            opts |= RSKEY_OPT_DIMMABLE;
        }
        if !cycle {
            opts |= RSKEY_OPT_DISABLE_POWER_RESET;
        }
        if steady {
            opts |= RSKEY_OPT_LED_STEADY;
        }
        tlv.push(RSKEY_PHY_TAG_OPTS);
        tlv.push(0x02);
        tlv.extend_from_slice(&opts.to_be_bytes());
    }

    if let Some(val) = config.touch_timeout {
        tlv.push(RSKEY_PHY_TAG_PRESENCE_TIMEOUT);
        tlv.push(0x01);
        tlv.push(val);
    }

    if let Some(name) = config.product_name.as_deref().filter(|n| !n.is_empty()) {
        let bytes = name.as_bytes();
        // 固件接受 1..=33 字节的产品记录（名称 + 结尾的 NUL），
        // 因此名称必须 <= 32 字节——宁可拒绝，也不要生成长度回绕的值。
        if bytes.len() + 1 > 33 {
            return Err(PFError::Device("产品名称过长（最多 32 字节）。".into()));
        }
        tlv.push(RSKEY_PHY_TAG_USB_PRODUCT);
        tlv.push((bytes.len() + 1) as u8);
        tlv.extend_from_slice(bytes);
        tlv.push(0x00);
    }

    if let Some(mfr) = config
        .manufacturer_name
        .as_deref()
        .filter(|n| !n.is_empty())
    {
        let bytes = mfr.as_bytes();
        if bytes.len() + 1 > 33 {
            return Err(PFError::Device("制造商名称过长（最多 32 字节）。".into()));
        }
        tlv.push(RSKEY_PHY_TAG_USB_MANUFACTURER);
        tlv.push((bytes.len() + 1) as u8);
        tlv.extend_from_slice(bytes);
        tlv.push(0x00);
    }

    if config.enable_secp256k1.is_some() || config.raw_curves_mask.is_some() {
        let mut mask = config.raw_curves_mask.unwrap_or(0);
        if let Some(enabled) = config.enable_secp256k1 {
            if enabled {
                mask |= 0x08; // SECP256K1
            } else {
                mask &= !0x08u32;
            }
        }
        tlv.push(RSKEY_PHY_TAG_CURVES);
        tlv.push(0x04);
        tlv.extend_from_slice(&mask.to_be_bytes());
    }

    if let Some(val) = config.led_driver {
        tlv.push(RSKEY_PHY_TAG_LED_DRIVER);
        tlv.push(0x01);
        tlv.push(val);
    }

    if let Some(val) = config.led_order {
        tlv.push(RSKEY_PHY_TAG_LED_ORDER);
        tlv.push(0x01);
        tlv.push(val);
    }

    if let Some(val) = config.enabled_usb_itf {
        tlv.push(RSKEY_PHY_TAG_ENABLED_USB_ITF);
        tlv.push(0x01);
        tlv.push(val);
    }

    if let Some(val) = config.led_num {
        tlv.push(RSKEY_PHY_TAG_LED_NUM);
        tlv.push(0x01);
        tlv.push(val);
    }

    Ok(tlv)
}

/// 通过 CTAP 0x41 CONFIG_WRITE 向 RS-Key 写入 PHY 配置。
fn write_rskey_config(
    transport: &impl CtapIo,
    config: &AppConfigInput,
    pin: &str,
) -> Result<String, PFError> {
    let tlv = build_rskey_phy_tlv(config)?;
    if tlv.is_empty() {
        return Ok("无需更改 RS-Key 配置。".to_string());
    }

    // 探测：CONFIG_READ（0x41 子命令 0x0D）不受门控，成功时
    // 可确认设备支持 0x41 CONFIG_WRITE/CONFIG_READ 命令（RS-Key v0.3.1+）。
    // 低于 v0.3.1 的固件会以 CTAP 错误拒绝，在此表现为 `Err`。
    // 受支持的设备也可能合法地返回空的 PHY 数据块，因此信号只有成功本身——绝不是数据块长度。
    transport
        .rs_key_config_read(RSKEY_CFG_TARGET_PHY)
        .map_err(|_| {
            PFError::Device(
                "此 RS-Key 固件不支持 FIDO 配置。\
                 请使用 Rescue 模式（CCID/PCSC）或升级到 RS-Key v0.3.1 及以上版本。"
                    .into(),
            )
        })?;

    let pin_token = transport
        .get_pin_token_with_permission(pin, PinUvAuthTokenPermissions::AUTHENTICATOR_CONFIG, None)
        .or_else(|e| {
            log::warn!("获取具有 ACFG 权限的 PIN 令牌失败：{}。正在回退。", e);
            transport.get_pin_token(pin)
        })?;

    transport.rs_key_config_write(&pin_token, RSKEY_CFG_TARGET_PHY, &tlv)?;

    // RS-Key v0.3.x（bcd 0x083A+）在 PHY 写入后会热重启并重新枚举，
    // 除非用户禁用了重置时断电重启（OPT_DISABLE_POWER_RESET），
    // 在这种情况下仍需手动重新插拔。
    let msg = if config.power_cycle_on_reset == Some(false) {
        "配置更新成功！请拔下并重新插入设备以应用更改。"
    } else {
        "配置更新成功！设备正在重新枚举以应用更改。"
    };
    Ok(msg.to_string())
}

/// 通过所选 CTAP 传输写入设备配置。
pub fn write_config(config: AppConfigInput, pin: Option<String>) -> Result<String, PFError> {
    log::info!("正在执行 FIDO write_config……");

    if is_empty_config_input(&config) {
        return Ok("无需更改仅适用于 FIDO 的硬件配置。".to_string());
    }

    CtapTransport::with(|transport| {
        let fido_info = read_device_info(transport)?;
        let firmware_type = if fido_info.aaguid == RSKEY_AAGUID {
            FirmwareType::RSKey
        } else if fido_info.aaguid == PICOFIDO_AAGUID || fido_info.aaguid == LKONE_AAGUID {
            FirmwareType::PicoFido
        } else {
            FirmwareType::Unknown
        };
        let has_legacy_vendor =
            firmware_type == FirmwareType::PicoFido && probe_legacy_vendor_support(transport);
        let firmware = AnyFirmware::new_with_legacy(
            firmware_type.clone(),
            &fido_info.firmware_version,
            has_legacy_vendor,
        );

        validate_fido_config_changes(&config, &firmware)?;

        let pin_val = pin.as_deref().ok_or_else(|| {
            log::error!("调用 write_config 时未提供安全 PIN");
            PFError::Device("通过 FIDO 更改硬件配置需要安全 PIN。".into())
        })?;

        match firmware_type {
            FirmwareType::RSKey => write_rskey_config(transport, &config, pin_val),
            FirmwareType::PicoFido if firmware.supports_fido_config_write() => {
                write_legacy_hardware_config(transport, &config, pin_val)
            }
            _ => {
                log::error!("在不受支持的固件上调用了 write_config（pico-fido 需要 Rescue 模式）");
                Err(PFError::Device(
                    "此设备不支持通过 FIDO 更改硬件配置。\
                 请改用 Rescue 模式（CCID/PCSC）。"
                        .into(),
                ))
            }
        }
    })?
}

fn is_empty_config_input(config: &AppConfigInput) -> bool {
    config.vid.is_none()
        && config.pid.is_none()
        && config.product_name.is_none()
        && config.manufacturer_name.is_none()
        && config.led_gpio.is_none()
        && config.led_brightness.is_none()
        && config.touch_timeout.is_none()
        && config.led_driver.is_none()
        && config.led_dimmable.is_none()
        && config.power_cycle_on_reset.is_none()
        && config.led_steady.is_none()
        && config.enable_secp256k1.is_none()
        // 仅 RS-Key 支持的 PHY 字段——`build_rskey_phy_tlv` 会写入这些字段，
        // 因此仅修改其中任何一项都不能被当作空操作。
        && config.raw_curves_mask.is_none()
        && config.led_order.is_none()
        && config.enabled_usb_itf.is_none()
        && config.led_num.is_none()
}

fn validate_fido_config_changes(
    config: &AppConfigInput,
    firmware: &AnyFirmware,
) -> Result<(), PFError> {
    let allow_write = firmware.supports_legacy_fido_hardware_config()
        || firmware.supports_rs_key_vendor_command();
    if !allow_write {
        if config.vid.is_some()
            || config.pid.is_some()
            || config.product_name.is_some()
            || config.manufacturer_name.is_some()
            || config.led_gpio.is_some()
            || config.led_brightness.is_some()
            || config.touch_timeout.is_some()
            || config.led_driver.is_some()
            || config.led_dimmable.is_some()
            || config.power_cycle_on_reset.is_some()
            || config.led_steady.is_some()
            || config.enable_secp256k1.is_some()
        {
            return Err(PFError::Device(
                "此固件不支持通过 FIDO 更改硬件配置。\
                 请使用 Rescue 模式进行硬件更改。"
                    .into(),
            ));
        }
        return Ok(());
    }

    // RS-Key：通过 CTAPHID 厂商命令的 CONFIG_WRITE 支持完整的 PHY TLV——没有字段限制。
    Ok(())
}

fn write_legacy_hardware_config(
    transport: &impl CtapIo,
    config: &AppConfigInput,
    pin: &str,
) -> Result<String, PFError> {
    let get_fresh_token = || -> Result<Vec<u8>, PFError> {
        transport
            .get_pin_token_with_permission(
                pin,
                PinUvAuthTokenPermissions::AUTHENTICATOR_CONFIG,
                None,
            )
            .or_else(|e| {
                log::warn!(
                    "获取具有 ACFG 权限的 PIN 令牌失败（错误：{:?}）。正在回退到标准令牌。",
                    e
                );
                transport.get_pin_token(pin)
            })
    };

    if let (Some(vid_str), Some(pid_str)) = (&config.vid, &config.pid) {
        let vid = u16::from_str_radix(vid_str, 16).map_err(|e| PFError::Io(e.to_string()))?;
        let pid = u16::from_str_radix(pid_str, 16).map_err(|e| PFError::Io(e.to_string()))?;
        let vidpid = ((vid as u32) << 16) | (pid as u32);
        transport.send_vendor_config(
            &get_fresh_token()?,
            VendorConfigCommand::PhysicalVidPid,
            Value::Integer(vidpid as i128),
        )?;
    }

    if let Some(gpio) = config.led_gpio {
        transport.send_vendor_config(
            &get_fresh_token()?,
            VendorConfigCommand::PhysicalLedGpio,
            Value::Integer(gpio as i128),
        )?;
    }

    if let Some(brightness) = config.led_brightness {
        transport.send_vendor_config(
            &get_fresh_token()?,
            VendorConfigCommand::PhysicalLedBrightness,
            Value::Integer(brightness as i128),
        )?;
    }

    if config.led_dimmable.is_some()
        || config.power_cycle_on_reset.is_some()
        || config.led_steady.is_some()
    {
        let current_config = read_legacy_physical_config(transport, AppConfig::default());
        let mut opts = 0u16;
        if config.led_dimmable.unwrap_or(current_config.led_dimmable) {
            opts |= LEGACY_PHY_OPT_DIMMABLE;
        }
        if !config
            .power_cycle_on_reset
            .unwrap_or(current_config.power_cycle_on_reset)
        {
            opts |= LEGACY_PHY_OPT_DISABLE_POWER_RESET;
        }
        if config.led_steady.unwrap_or(current_config.led_steady) {
            opts |= LEGACY_PHY_OPT_LED_STEADY;
        }

        transport.send_vendor_config(
            &get_fresh_token()?,
            VendorConfigCommand::PhysicalOptions,
            Value::Integer(opts as i128),
        )?;
    }

    if config.touch_timeout.is_some()
        || config.led_driver.is_some()
        || config.enable_secp256k1.is_some()
    {
        log::warn!(
            "旧版硬件配置不支持 touch_timeout、led_driver 或 enable_secp256k1 \
             字段。这些字段已被静默忽略。如果您的设备支持这些字段，请提交功能请求。"
        );
    }

    Ok("配置更新成功！请拔下并重新插入设备以应用 VID/PID 更改。".to_string())
}

/// 将证书文件中的原始字节解析为 DER 格式。同时接受 PEM（ASCII 封装的 base64）和原始 DER（二进制）输入。
fn parse_cert_bytes(data: Vec<u8>) -> Result<Vec<u8>, String> {
    if data.starts_with(b"-----") {
        let text =
            String::from_utf8(data).map_err(|e| format!("证书文件不是有效的 UTF-8：{}", e))?;
        let b64: String = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with("-----") && !l.is_empty())
            .collect();
        general_purpose::STANDARD
            .decode(&b64)
            .map_err(|e| format!("解码 PEM base64 失败：{}", e))
    } else {
        Ok(data)
    }
}

/// 将证书上传到设备的企业证明槽位。
pub(crate) fn upload_enterprise_attestation_cert(
    pin: String,
    cert_path: String,
) -> Result<String, String> {
    log::info!("正在读取证书：{}", cert_path);

    let raw = std::fs::read(&cert_path)
        .map_err(|e| format!("无法读取证书文件 \"{}\"：{}", cert_path, e))?;

    let cert_der = parse_cert_bytes(raw)?;
    log::info!("证书解析完成。正在上传到设备……");

    CtapTransport::with(|transport| {
        let pin_token = transport
            .get_pin_token_with_permission(
                &pin,
                PinUvAuthTokenPermissions::AUTHENTICATOR_CONFIG,
                None,
            )
            .map_err(|e| {
                let error_text = e.to_string();
                if error_text.contains("0x2B") {
                    return "设备不支持企业证明（0x2B）。请确保固件为最新版本。".to_string();
                }
                format!("获取 PIN 令牌失败：{}", error_text)
            })?;

        transport
            .send_vendor_config(
                &pin_token,
                VendorConfigCommand::EnterpriseAttestationUpload,
                Value::Bytes(cert_der),
            )
            .map_err(|e| format!("上传证书失败：{}", e))?;

        log::info!("企业证明证书上传成功。");
        Ok("企业证明证书上传成功。".to_string())
    })
    .map_err(|e| e.to_string())?
}

pub(crate) fn enable_enterprise_attestation(pin: String) -> Result<String, String> {
    log::info!("正在启用企业证明……");

    CtapTransport::with(|transport| {
        let pin_token = transport
            .get_pin_token_with_permission(
                &pin,
                PinUvAuthTokenPermissions::AUTHENTICATOR_CONFIG,
                None,
            )
            .map_err(|e| {
                let error_text = e.to_string();
                log::error!("获取 PIN 令牌失败：{}", error_text);
                if error_text.contains("0x2B") {
                    return "设备不支持企业证明（0x2B）。请确保固件为最新版本。".to_string();
                }
                format!("获取 PIN 令牌失败：{}", error_text)
            })?;

        transport
            .send_config_enable_ea(&pin_token)
            .map_err(|e| format!("启用企业证明失败：{}", e))?;

        Ok("企业证明启用成功。".into())
    })
    .map_err(|e| e.to_string())?
}

/// 向设备请求证书签名请求（CSR）。
pub(crate) fn get_enterprise_attestation_csr() -> Result<String, String> {
    log::info!("正在向设备请求证明 CSR……");

    CtapTransport::with(|transport| {
        let csr_der = transport
            .get_enterprise_attestation_csr()
            .map_err(|e| format!("获取 CSR 失败：{}", e))?;

        log::info!("已获取 CSR（{} 字节）。正在转换为 PEM……", csr_der.len());

        // 对 DER 字节进行 base64 编码并封装为 PEM
        let b64 = general_purpose::STANDARD.encode(&csr_der);
        let wrapped: String = b64
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<&str>>()
            .join("\n");

        let pem = format!(
            "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
            wrapped
        );

        Ok(pem)
    })
    .map_err(|e| e.to_string())?
}

// ── RS-Key 审计日志（0x41 厂商 AUDIT_READ / AUDIT_CHECKPOINT）─────

/// 将受门控厂商命令返回的非零 CTAP 状态映射为消息。
fn vendor_error(status: u8, op: &str) -> String {
    match status {
        0x36 => "设备需要 PIN——请输入".to_string(),
        0x27 => "已拒绝——在时限内未检测到触摸（LED 闪烁时请按下按钮）".to_string(),
        0x30 => format!("{op}：不允许该操作（已封闭，或未配置 OTP DEVK）"),
        0x3D => "设备未锁定".to_string(),
        other => format!("{op} 失败：状态 0x{other:02x}"),
    }
}

/// 要求厂商命令响应成功，并解包其 CBOR 映射。
fn vendor_map(status: u8, map: Option<Value>, op: &str) -> Result<BTreeMap<Value, Value>, String> {
    if status != 0 {
        return Err(vendor_error(status, op));
    }
    match map {
        Some(Value::Map(m)) => Ok(m),
        _ => Err(format!("{op}：响应不是 CBOR 映射")),
    }
}

fn m_int(m: &BTreeMap<Value, Value>, k: i128) -> Option<i128> {
    match m.get(&Value::Integer(k)) {
        Some(Value::Integer(n)) => Some(*n),
        _ => None,
    }
}

fn m_bytes(m: &BTreeMap<Value, Value>, k: i128) -> Option<Vec<u8>> {
    match m.get(&Value::Integer(k)) {
        Some(Value::Bytes(b)) => Some(b.clone()),
        _ => None,
    }
}

/// 将 CBOR 字段强制转换为布尔值（接受 CBOR 布尔值或非零整数）。
fn m_bool(m: &BTreeMap<Value, Value>, k: i128) -> bool {
    match m.get(&Value::Integer(k)) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Integer(n)) => *n != 0,
        _ => false,
    }
}

/// 将 AUDIT_READ 读入日志窗口（由 PIN 门控；若 `pin` 为 None，则由触摸门控）。
fn read_journal(
    transport: &impl CtapIo,
    pin: Option<&str>,
) -> Result<audit::AuditJournal, CtapReadError> {
    let request = transport
        .rs_key_vendor_request(RSKEY_VENDOR_AUDIT_READ, None, pin)
        .map_err(|error| CtapReadError::Operation(error.to_string()))?;
    let (status, map) = transport
        .send_rs_key_vendor(&request)
        .map_err(|error| CtapReadError::RetryOverHid(format!("审计日志读取：{error}")))?;
    if status == 0x7f {
        return Err(CtapReadError::RetryOverHid(vendor_error(
            status,
            "审计日志读取",
        )));
    }
    decode_journal(status, map).map_err(CtapReadError::Operation)
}

fn decode_journal(status: u8, map: Option<Value>) -> Result<audit::AuditJournal, String> {
    let m = vendor_map(status, map, "审计日志读取")?;
    let start = m_int(&m, 1).ok_or("审计日志读取：缺少 start")? as u32;
    let seq_next = m_int(&m, 2).ok_or("审计日志读取：缺少 seq_next")? as u32;
    let epoch: [u8; 32] = m_bytes(&m, 3)
        .ok_or("审计日志读取：缺少 epoch")?
        .try_into()
        .map_err(|_| "审计日志读取：epoch 不是 32 字节")?;
    let entries = m_bytes(&m, 4).ok_or("审计日志读取：缺少 entries")?;
    audit::build_journal(start, seq_next, epoch, &entries)
}

/// 导出审计日志（由 PIN 或触摸门控）。
pub(crate) fn audit_log(pin: Option<String>) -> Result<audit::AuditJournal, String> {
    CtapTransport::with_read_fallback(|transport| read_journal(transport, pin.as_deref()))
}

/// 导出审计日志，并使用可选的固定密钥校验一个新鲜的 DEVK 签名检查点。
pub(crate) fn audit_verify(
    pin: Option<String>,
    expect_key: Option<String>,
) -> Result<audit::AuditVerification, String> {
    CtapTransport::with_read_fallback(|transport| {
        let journal = read_journal(transport, pin.as_deref())?;
        verify_journal_checkpoint(transport, journal, pin.as_deref(), expect_key.as_deref())
            .map_err(CtapReadError::Operation)
    })
}

fn verify_journal_checkpoint(
    transport: &impl CtapIo,
    journal: audit::AuditJournal,
    pin: Option<&str>,
    expect_key: Option<&str>,
) -> Result<audit::AuditVerification, String> {
    let mut challenge = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut challenge)
        .map_err(|_| "随机数生成失败".to_string())?;

    let mut params = BTreeMap::new();
    params.insert(Value::Integer(1), Value::Bytes(challenge.to_vec()));
    let (status, map) = transport
        .rs_key_vendor(RSKEY_VENDOR_AUDIT_CHECKPOINT, Some(Value::Map(params)), pin)
        .map_err(|e| e.to_string())?;
    let m = vendor_map(status, map, "检查点")?;

    let head_signed = m_bytes(&m, 1).ok_or("检查点：缺少 head")?;
    let seq_signed = m_int(&m, 2).ok_or("检查点：缺少 seq")? as u32;
    let sig = m_bytes(&m, 3).ok_or("检查点：缺少 signature")?;
    let pubkey = m_bytes(&m, 4).ok_or("检查点：缺少 public key")?;

    let signature_ok =
        audit::verify_checkpoint(&head_signed, seq_signed, &sig, &pubkey, &challenge);
    let head_matches = head_signed == journal.head;
    let fingerprint = audit::fingerprint(&pubkey);
    let pubkey_hex = hex::encode(&pubkey);
    let expected_match = expect_key.map(|k| {
        let k = k.trim().to_lowercase();
        !k.is_empty() && (k == pubkey_hex || k == fingerprint)
    });

    Ok(audit::AuditVerification {
        journal,
        signature_ok,
        head_matches,
        pubkey_hex,
        fingerprint,
        seq_signed,
        signed_head_hex: hex::encode(&head_signed),
        signature_hex: hex::encode(&sig),
        expected_match,
    })
}

/// 审计日志当前是否开启（不受门控的状态查询，无需触摸）。
pub(crate) fn audit_status() -> Result<bool, String> {
    CtapTransport::with(|transport| {
        let mut params = BTreeMap::new();
        params.insert(Value::Integer(1), Value::Integer(2)); // target 2 = 只读状态
        let (status, map) = transport
            .rs_key_vendor(RSKEY_VENDOR_AUDIT_CONFIG, Some(Value::Map(params)), None)
            .map_err(|e| e.to_string())?;
        let m = vendor_map(status, map, "审计状态")?;
        Ok(m_bool(&m, 1))
    })
    .map_err(|e| e.to_string())?
}

/// 启用或禁用审计日志（由 PIN 和触摸门控）；返回最终状态。
pub(crate) fn audit_set_enabled(on: bool, pin: Option<String>) -> Result<bool, String> {
    CtapTransport::with(|transport| {
        let mut params = BTreeMap::new();
        params.insert(Value::Integer(1), Value::Integer(if on { 1 } else { 0 }));
        let (status, map) = transport
            .rs_key_vendor(
                RSKEY_VENDOR_AUDIT_CONFIG,
                Some(Value::Map(params)),
                pin.as_deref(),
            )
            .map_err(|e| e.to_string())?;
        let m = vendor_map(status, map, "审计配置")?;
        Ok(m_bool(&m, 1))
    })
    .map_err(|e| e.to_string())?
}

// ── RS-Key 种子备份（0x41 厂商 MSE / EXPORT / LOAD / FINALIZE / STATE）──

/// 临时 ECDH（经典 P-256）握手 → `(channel_key, aad)`。
fn mse_handshake(transport: &impl CtapIo) -> Result<([u8; 32], Vec<u8>), String> {
    use ring::{agreement, rand::SystemRandom};

    let rng = SystemRandom::new();
    let priv_key = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng)
        .map_err(|_| "ECDH 密钥生成失败".to_string())?;
    let pub_bytes = priv_key
        .compute_public_key()
        .map_err(|_| "ECDH 公钥生成失败".to_string())?;
    let pk = pub_bytes.as_ref();
    if pk.len() != 65 {
        return Err("ECDH 公钥长度不符合预期".into());
    }

    // COSE_Key {1: EC2, 3: ECDH-ES+HKDF-256, -1: P-256, -2: x, -3: y}.
    let mut cose = BTreeMap::new();
    cose.insert(Value::Integer(1), Value::Integer(2));
    cose.insert(Value::Integer(3), Value::Integer(-25));
    cose.insert(Value::Integer(-1), Value::Integer(1));
    cose.insert(Value::Integer(-2), Value::Bytes(pk[1..33].to_vec()));
    cose.insert(Value::Integer(-3), Value::Bytes(pk[33..65].to_vec()));
    let mut subpara = BTreeMap::new();
    subpara.insert(Value::Integer(1), Value::Map(cose));

    let (status, map) = transport
        .rs_key_vendor(RSKEY_VENDOR_MSE, Some(Value::Map(subpara)), None)
        .map_err(|e| e.to_string())?;
    let m = vendor_map(status, map, "MSE")?;

    let dev = match m.get(&Value::Integer(1)) {
        Some(Value::Map(dm)) => dm,
        _ => return Err("MSE：响应中没有设备公钥".into()),
    };
    let dx = m_bytes(dev, -2).ok_or("MSE：设备公钥缺少 x 坐标")?;
    let dy = m_bytes(dev, -3).ok_or("MSE：设备公钥缺少 y 坐标")?;

    let mut peer = Vec::with_capacity(65);
    peer.push(0x04);
    peer.extend_from_slice(&dx);
    peer.extend_from_slice(&dy);
    let aad = peer.clone(); // AAD = 设备的非压缩点。

    let peer_pub = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &peer);
    let aad_kdf = aad.clone();
    let key = agreement::agree_ephemeral(priv_key, &peer_pub, |z| {
        backup::derive_channel_key(z, &aad_kdf)
    })
    .map_err(|_| "ECDH 密钥协商失败".to_string())?;

    Ok((key, aad))
}

/// 读取 `{sealed, has_seed, locked, unlocked}`（不受门控）。
pub(crate) fn backup_status() -> Result<backup::BackupStatus, String> {
    CtapTransport::with(|transport| {
        let (status, map) = transport
            .rs_key_vendor(RSKEY_VENDOR_STATE, None, None)
            .map_err(|e| e.to_string())?;
        let m = vendor_map(status, map, "状态")?;
        Ok(backup::BackupStatus {
            sealed: m_bool(&m, 1),
            has_seed: m_bool(&m, 2),
            locked: m_bool(&m, 3),
            unlocked: m_bool(&m, 4),
        })
    })
    .map_err(|e| e.to_string())?
}

/// 封闭一次性导出窗口（由触摸门控）。
pub(crate) fn backup_finalize() -> Result<(), String> {
    CtapTransport::with(|transport| {
        let (status, _) = transport
            .rs_key_vendor(RSKEY_VENDOR_FINALIZE, None, None)
            .map_err(|e| e.to_string())?;
        if status != 0 {
            return Err(vendor_error(status, "封闭"));
        }
        Ok(())
    })
    .map_err(|e| e.to_string())?
}

/// 将主种子导出为 24 词 BIP-39 助记词（由 PIN 或触摸门控）。
pub(crate) fn backup_export(pin: Option<String>) -> Result<String, String> {
    CtapTransport::with(|transport| {
        let (key, aad) = mse_handshake(transport)?;
        let (status, map) = transport
            .rs_key_vendor(RSKEY_VENDOR_EXPORT, None, pin.as_deref())
            .map_err(|e| e.to_string())?;
        let m = vendor_map(status, map, "导出（是否已封闭？）")?;
        let enc = m_bytes(&m, 1).ok_or("导出：缺少封闭的种子")?;
        let seed = backup::chacha_open(&key, &enc, &aad)?;
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| "导出的种子不是 32 字节".to_string())?;
        backup::seed_to_mnemonic(&seed)
    })
    .map_err(|e| e.to_string())?
}

/// 从 24 词 BIP-39 助记词恢复种子（由 PIN 或触摸门控）。
pub(crate) fn backup_restore(pin: Option<String>, mnemonic: String) -> Result<(), String> {
    let seed = backup::mnemonic_to_seed(&mnemonic)?;
    CtapTransport::with(|transport| {
        let (key, aad) = mse_handshake(transport)?;

        let mut nonce = [0u8; 12];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce)
            .map_err(|_| "随机数生成失败".to_string())?;
        let blob = backup::chacha_seal(&key, &nonce, &seed, &aad)?;

        let mut params = BTreeMap::new();
        params.insert(Value::Integer(1), Value::Bytes(blob));
        let (status, _) = transport
            .rs_key_vendor(RSKEY_VENDOR_LOAD, Some(Value::Map(params)), pin.as_deref())
            .map_err(|e| e.to_string())?;
        if status != 0 {
            return Err(vendor_error(status, "恢复"));
        }
        Ok(())
    })
    .map_err(|e| e.to_string())?
}

// ── RS-Key 静态软锁定（0x41 UNLOCK + authConfig AUT_ENABLE/DISABLE）──

/// 为厂商通道使用 MSE 封装 32 字节秘密：`nonce(12) ‖ ct‖tag`。
fn wrap_secret(transport: &impl CtapIo, secret: &[u8; 32]) -> Result<Vec<u8>, String> {
    let (key, aad) = mse_handshake(transport)?;
    let mut nonce = [0u8; 12];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce)
        .map_err(|_| "随机数生成失败".to_string())?;
    backup::chacha_seal(&key, &nonce, secret, &aad)
}

/// 将软锁定的种子加载到 RAM 中供本次上电周期使用（锁定密钥以 BIP-39 助记词形式提供）。在 0x41 通道上不受门控。
pub(crate) fn lock_unlock(mnemonic: String) -> Result<(), String> {
    let key = backup::mnemonic_to_seed(&mnemonic)?;
    CtapTransport::with(|transport| {
        let blob = wrap_secret(transport, &key)?;
        let mut params = BTreeMap::new();
        params.insert(Value::Integer(1), Value::Bytes(blob));
        let (status, _) = transport
            .rs_key_vendor(RSKEY_VENDOR_UNLOCK, Some(Value::Map(params)), None)
            .map_err(|e| e.to_string())?;
        if status == 0x3D {
            return Err("设备未锁定".into());
        }
        if status != 0 {
            return Err(vendor_error(status, "解锁（密钥错误？）"));
        }
        Ok(())
    })
    .map_err(|e| e.to_string())?
}

/// 启用软锁定：用随机密钥封装种子、擦除明文，并返回 24 词助记词。
pub(crate) fn lock_enable(pin: String) -> Result<String, String> {
    let mut key = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut key)
        .map_err(|_| "随机数生成失败".to_string())?;
    CtapTransport::with(|transport| {
        let blob = wrap_secret(transport, &key)?;
        let token = transport
            .get_pin_token_with_permission(
                &pin,
                PinUvAuthTokenPermissions::AUTHENTICATOR_CONFIG,
                None,
            )
            .map_err(|e| e.to_string())?;
        transport
            .authconfig_vendor(&token, RSKEY_AUT_ENABLE, Some(Value::Bytes(blob)))
            .map_err(|e| format!("启用软锁定失败：{e}"))?;
        backup::seed_to_mnemonic(&key)
    })
    .map_err(|e| e.to_string())?
}

/// 解除锁定：先用助记词解锁，再恢复明文种子。需要 PIN。
pub(crate) fn lock_disable(pin: String, mnemonic: String) -> Result<(), String> {
    let key = backup::mnemonic_to_seed(&mnemonic)?;
    CtapTransport::with(|transport| {
        // 先解锁（将种子加载到 RAM）；容忍“已解锁”状态。
        let blob = wrap_secret(transport, &key)?;
        let mut params = BTreeMap::new();
        params.insert(Value::Integer(1), Value::Bytes(blob));
        let (status, _) = transport
            .rs_key_vendor(RSKEY_VENDOR_UNLOCK, Some(Value::Map(params)), None)
            .map_err(|e| e.to_string())?;
        if status != 0 && status != 0x3D {
            return Err(vendor_error(status, "解锁（密钥错误？）"));
        }

        let token = transport
            .get_pin_token_with_permission(
                &pin,
                PinUvAuthTokenPermissions::AUTHENTICATOR_CONFIG,
                None,
            )
            .map_err(|e| e.to_string())?;
        transport
            .authconfig_vendor(&token, RSKEY_AUT_DISABLE, None)
            .map_err(|e| format!("解除软锁定失败：{e}"))
    })
    .map_err(|e| e.to_string())?
}

// ── RS-Key 组织证明（0x41 厂商 ATT_STATE / ATT_CLEAR / ATT_IMPORT）──

/// 组织证明状态。
#[derive(Debug, Clone)]
pub struct AttStatus {
    pub installed: bool,
    pub chain_hash: Option<String>,
}

/// 读取 `{installed, chain_hash}`（不受门控）。
pub(crate) fn att_status() -> Result<AttStatus, String> {
    CtapTransport::with(|transport| {
        let (status, map) = transport
            .rs_key_vendor(RSKEY_VENDOR_ATT_STATE, None, None)
            .map_err(|e| e.to_string())?;
        let m = vendor_map(status, map, "证明状态")?;
        let installed = m_bool(&m, 1);
        let chain_hash = if installed {
            m_bytes(&m, 2).map(hex::encode)
        } else {
            None
        };
        Ok(AttStatus {
            installed,
            chain_hash,
        })
    })
    .map_err(|e| e.to_string())?
}

/// 移除组织证明（需要先建立 MSE 通道，再由 PIN/触摸门控）。
pub(crate) fn att_clear(pin: Option<String>) -> Result<(), String> {
    CtapTransport::with(|transport| {
        mse_handshake(transport)?;
        let (status, _) = transport
            .rs_key_vendor(RSKEY_VENDOR_ATT_CLEAR, None, pin.as_deref())
            .map_err(|e| e.to_string())?;
        if status != 0 {
            return Err(vendor_error(status, "清除证明"));
        }
        Ok(())
    })
    .map_err(|e| e.to_string())?
}

/// 将每个 PEM 证书的 DER 拼接起来，或原样透传原始 DER。
fn certs_pem_to_der(input: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(input).unwrap_or("");
    if !text.contains("-----BEGIN CERTIFICATE-----") {
        return if input.first() == Some(&0x30) {
            Ok(input.to_vec())
        } else {
            Err("证书链既不是 PEM 也不是 DER".into())
        };
    }
    use base64::{Engine as _, engine::general_purpose};
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(b) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = &rest[b + 27..];
        let e = after.find("-----END").ok_or("PEM 证书被截断")?;
        let b64: String = after[..e].chars().filter(|c| !c.is_whitespace()).collect();
        let der = general_purpose::STANDARD
            .decode(b64.as_bytes())
            .map_err(|_| "证书中的 base64 无效".to_string())?;
        out.extend(der);
        rest = &after[e..];
    }
    Ok(out)
}

/// 安装组织证明 P-256 密钥（PEM/DER）+ 证书链（PEM/DER）。
pub(crate) fn att_import(
    pin: Option<String>,
    key_file: Vec<u8>,
    chain_file: Vec<u8>,
) -> Result<(), String> {
    use crate::hal::applets::piv;

    let (algo, material) = piv::parse_private_key(&key_file)?;
    if algo != piv::ALGO_ECCP256 {
        return Err("证明密钥必须是 P-256".into());
    }
    // material = `06 20 <32 字节标量>`；取其值。
    if material.len() < 2 + 32 {
        return Err("无法读取 P-256 标量".into());
    }
    let scalar: [u8; 32] = material[2..2 + 32]
        .try_into()
        .map_err(|_| "P-256 标量不是 32 字节".to_string())?;

    let chain = certs_pem_to_der(&chain_file)?;
    if chain.is_empty() || chain.len() > 2048 {
        return Err(format!(
            "证书链长度必须为 1..=2048 字节（实际为 {}）",
            chain.len()
        ));
    }

    CtapTransport::with(|transport| {
        let blob = wrap_secret(transport, &scalar)?;

        let mut params = BTreeMap::new();
        params.insert(Value::Integer(1), Value::Bytes(blob));
        params.insert(Value::Integer(2), Value::Bytes(chain));
        let (status, _) = transport
            .rs_key_vendor(
                RSKEY_VENDOR_ATT_IMPORT,
                Some(Value::Map(params)),
                pin.as_deref(),
            )
            .map_err(|e| e.to_string())?;
        if status != 0 {
            return Err(vendor_error(status, "导入证明"));
        }
        Ok(())
    })
    .map_err(|e| e.to_string())?
}

// ── RS-Key FIDO LED 配置（CONFIG_READ/WRITE 目标 0x02）──────────────

/// RS-Key LED 配置块长度：`[steady(1), (effect, color, brightness, speed) × 4]`
const RSKEY_LED_CONF_LEN: usize = 17;

/// 通过 FIDO 从 RS-Key 读取 LED 配置。
pub(crate) fn read_rskey_led_config(transport: &impl CtapIo) -> Result<LedStatusConfig, PFError> {
    // `rs_key_config_read` 会解开 CBOR `{1: blob}`，因此 `data` 是原始的
    // `EF_LED_CONF` 块。`parse_led_block` 可处理 17/13/9 字节的布局。
    let (data, _) = transport.rs_key_config_read(RSKEY_CFG_TARGET_LED)?;
    let (steady, statuses) = crate::hal::common::parse_led_block(&data)
        .ok_or_else(|| PFError::Device(format!("LED 配置响应过短：{} 字节", data.len())))?;

    log::info!(
        "RS-Key FIDO LED 配置：steady={}，statuses={:?}",
        steady,
        statuses
    );
    Ok(LedStatusConfig { steady, statuses })
}

/// 通过 FIDO 将完整的 LED 配置写入 RS-Key。
pub(crate) fn write_rskey_led_config(
    transport: &impl CtapIo,
    config: &LedStatusConfig,
    pin: &str,
) -> Result<String, PFError> {
    // 读-改-写：仅覆盖 steady/color/brightness，这样通过带外方式（例如 `rsk led`）
    // 设置的 WS2812 效果和速度在颜色变更时仍能保留。如果当前配置无法读取，
    // 则回退到一个全新的纯色块（effect/speed = 0）。
    let mut block = [0u8; RSKEY_LED_CONF_LEN];
    if let Ok((current, _)) = transport.rs_key_config_read(RSKEY_CFG_TARGET_LED)
        && current.len() >= RSKEY_LED_CONF_LEN
    {
        block.copy_from_slice(&current[..RSKEY_LED_CONF_LEN]);
    }
    block[0] = if config.steady { 0x01 } else { 0x00 };
    for (i, &(color, brightness)) in config.statuses.iter().enumerate() {
        // effect（1+4i）和 speed（4+4i）保持不变。
        block[2 + 4 * i] = color & 0x07;
        block[3 + 4 * i] = brightness;
    }

    let pin_token = transport.get_pin_token_with_permission(
        pin,
        PinUvAuthTokenPermissions::AUTHENTICATOR_CONFIG,
        None,
    )?;

    transport.rs_key_config_write(&pin_token, RSKEY_CFG_TARGET_LED, &block)?;

    Ok("LED 配置更新成功。".to_string())
}

// ── RS-Key FIDO 管理 / DEV_CONF（CONFIG_WRITE 目标 0x00）────────

/// USB 已启用接口的 MGMT TLV 标签。
const FIDO_MGMT_TAG_USB_ENABLED: u8 = 0x03;

/// 通过 FIDO 将 USB 应用启用掩码写入 RS-Key。
pub(crate) fn write_rskey_dev_config(
    transport: &impl CtapIo,
    enabled_mask: u16,
    pin: &str,
) -> Result<String, PFError> {
    let tlv = [
        FIDO_MGMT_TAG_USB_ENABLED,
        0x02,
        (enabled_mask >> 8) as u8,
        (enabled_mask & 0xFF) as u8,
    ];

    let pin_token = transport.get_pin_token_with_permission(
        pin,
        PinUvAuthTokenPermissions::AUTHENTICATOR_CONFIG,
        None,
    )?;

    transport.rs_key_config_write(&pin_token, RSKEY_CFG_TARGET_DEV_CONF, &tlv)?;

    Ok("USB 应用已更新。请拔下并重新插入设备以应用更改。".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_cbor_2::Value;
    use std::collections::BTreeMap;

    struct JournalReply(u8);

    impl CtapIo for JournalReply {
        fn send_raw_with_timeout(
            &self,
            command: u8,
            payload: &[u8],
            _timeout_ms: i32,
        ) -> Result<Vec<u8>, PFError> {
            assert_eq!(command, CTAPHID_CBOR);
            assert_eq!(
                payload,
                [RSKEY_CTAPHID_VENDOR_CMD, 0xa1, 1, RSKEY_VENDOR_AUDIT_READ]
            );
            Ok(vec![self.0])
        }
    }

    #[test]
    fn journal_oversize_error_can_retry_but_pin_required_cannot() {
        assert!(matches!(
            read_journal(&JournalReply(0x7f), None),
            Err(CtapReadError::RetryOverHid(error)) if error == "审计日志读取 失败：状态 0x7f"
        ));
        assert!(matches!(
            read_journal(&JournalReply(0x36), None),
            Err(CtapReadError::Operation(error)) if error.contains("需要 PIN")
        ));
    }

    fn empty_config_input() -> AppConfigInput {
        AppConfigInput {
            vid: None,
            pid: None,
            product_name: None,
            manufacturer_name: None,
            led_gpio: None,
            led_brightness: None,
            touch_timeout: None,
            led_driver: None,
            led_dimmable: None,
            power_cycle_on_reset: None,
            led_steady: None,
            enable_secp256k1: None,
            raw_curves_mask: None,
            led_order: None,
            enabled_usb_itf: None,
            led_num: None,
        }
    }

    #[test]
    fn test_parse_get_info_pico_fido_76_vendor_commands_at_0x15() {
        let mut map = BTreeMap::new();
        map.insert(
            Value::Integer(0x01),
            Value::Array(vec![
                Value::Text("U2F_V2".into()),
                Value::Text("FIDO_2_1".into()),
                Value::Text("FIDO_2_2".into()),
            ]),
        );
        map.insert(Value::Integer(0x03), Value::Bytes(vec![0x89; 16]));
        map.insert(Value::Integer(0x05), Value::Integer(1024));
        map.insert(
            Value::Integer(0x06),
            Value::Array(vec![Value::Integer(1), Value::Integer(2)]),
        );
        map.insert(Value::Integer(0x0D), Value::Integer(4));
        map.insert(Value::Integer(0x0E), Value::Integer(0x0706));
        map.insert(
            Value::Integer(0x15),
            Value::Array(vec![
                Value::Integer(VendorConfigCommand::AuthEncryptionEnable as u64 as i128),
                Value::Integer(VendorConfigCommand::PhysicalVidPid as u64 as i128),
                Value::Integer(0x1234567890ABCDEF),
            ]),
        );

        let info = parse_fido_get_info(&Value::Map(map)).unwrap();

        assert_eq!(info.firmware_version, "7.6");
        assert_eq!(info.pin_protocols, vec![1, 2]);
        assert!(
            info.vendor_config_commands
                .contains(&"AuthEncryptionEnable".to_string())
        );
        assert!(
            info.vendor_config_commands
                .contains(&"PhysicalVidPid".to_string())
        );
        assert!(
            info.vendor_config_commands
                .contains(&"0x1234567890ABCDEF".to_string())
        );
        assert!(info.certifications.is_empty());
    }

    #[test]
    fn test_parse_get_info_all_keys() {
        let mut map = BTreeMap::new();
        map.insert(
            Value::Integer(0x01),
            Value::Array(vec![Value::Text("FIDO_2_1".into())]),
        );
        map.insert(
            Value::Integer(0x03),
            Value::Bytes(vec![0x01, 0x02, 0x03, 0x04]),
        );
        map.insert(Value::Integer(0x05), Value::Integer(1024));
        map.insert(Value::Integer(0x07), Value::Integer(16));
        map.insert(Value::Integer(0x08), Value::Integer(64));

        let mut alg_map = BTreeMap::new();
        alg_map.insert(Value::Text("alg".into()), Value::Integer(-7)); // ES256
        map.insert(
            Value::Integer(0x0A),
            Value::Array(vec![Value::Map(alg_map)]),
        );

        map.insert(Value::Integer(0x0B), Value::Integer(2048));
        map.insert(Value::Integer(0x0C), Value::Bool(true));
        map.insert(Value::Integer(0x0D), Value::Integer(4));
        map.insert(Value::Integer(0x0E), Value::Integer(0x0102)); // 1.2
        map.insert(Value::Integer(0x0F), Value::Integer(128));

        let info = parse_fido_get_info(&Value::Map(map)).unwrap();

        assert_eq!(info.versions, vec!["FIDO_2_1"]);
        assert_eq!(info.aaguid, "01020304");
        assert_eq!(info.max_msg_size, 1024);
        assert_eq!(info.max_credential_count_in_list, Some(16));
        assert_eq!(info.max_credential_id_length, Some(64));
        assert_eq!(info.algorithms, vec!["ES256"]);
        assert_eq!(info.max_serialized_large_blob_array, Some(2048));
        assert_eq!(info.force_pin_change, Some(true));
        assert_eq!(info.min_pin_length, 4);
        assert_eq!(info.firmware_version, "1.2");
        assert_eq!(info.max_cred_blob_length, Some(128));
    }

    #[test]
    fn test_parse_get_info_certification_map_still_supported() {
        let mut cert_map = BTreeMap::new();
        cert_map.insert(Value::Text("fido-v2".into()), Value::Bool(true));
        cert_map.insert(Value::Text("0x6C07D70FE96C3897".into()), Value::Bool(true));

        let mut map = BTreeMap::new();
        map.insert(Value::Integer(0x15), Value::Map(cert_map));

        let info = parse_fido_get_info(&Value::Map(map)).unwrap();

        assert!(info.vendor_config_commands.is_empty());
        assert_eq!(info.certifications.get("fido-v2"), Some(&true));
        assert_eq!(info.certifications.get("PIN 复杂度"), Some(&true));
    }

    #[test]
    fn test_parse_management_info_length_prefixed_tlv() {
        let tlv = vec![
            0x01, 0x02, 0x02, 0x23, // TAG_USB_SUPPORTED
            0x02, 0x04, 0x02, 0x39, 0x2F, 0x25, // TAG_SERIAL (big-endian 0x02392F25)
            0x03, 0x01, 0x03, // TAG_USB_ENABLED
            0x05, 0x03, 0x07, 0x06, 0x00, // TAG_VERSION
            0x0A, 0x01, 0x01, // TAG_CONFIG_LOCK
        ];
        let mut raw = vec![tlv.len() as u8];
        raw.extend(tlv);

        let info = parse_management_info(&raw).unwrap();

        assert_eq!(info.usb_supported, Some(0x0223));
        // TAG_SERIAL 以大端十进制呈现（0x02392F25 = 37302053）。
        assert_eq!(info.serial.as_deref(), Some("37302053"));
        assert_eq!(info.usb_enabled, Some(0x0003));
        assert_eq!(info.firmware_version.as_deref(), Some("7.6"));
        assert_eq!(info.config_locked, Some(true));
    }

    #[test]
    fn test_parse_management_info_rejects_truncated_tag() {
        assert!(parse_management_info(&[0x01, 0x02, 0xAA]).is_err());
    }

    #[test]
    fn test_firmware_supports_legacy_fido_hardware_config() {
        let check = |v: &str| -> bool {
            let ver = match crate::hal::common::FirmwareVersion::parse(v) {
                Some(ver) => ver,
                None => return false,
            };
            ver.major < 7 || (ver.major == 7 && ver.minor <= 2)
        };
        assert!(check("6.6"));
        assert!(check("7.0"));
        assert!(check("7.2"));
        assert!(!check("7.4"));
        assert!(!check("7.6"));
        assert!(!check("Unknown"));
    }

    #[test]
    fn test_validate_fido_config_changes_accepts_noop_without_legacy_support() {
        let fw = AnyFirmware::new(FirmwareType::PicoFido, "7.6");
        assert!(validate_fido_config_changes(&empty_config_input(), &fw).is_ok());
    }

    #[test]
    fn test_validate_fido_config_changes_rejects_hardware_update_without_legacy_support() {
        let mut config = empty_config_input();
        config.led_gpio = Some(25);
        let fw = AnyFirmware::new(FirmwareType::PicoFido, "7.6");

        let err = validate_fido_config_changes(&config, &fw)
            .unwrap_err()
            .to_string();

        assert!(err.contains("Rescue 模式"));
    }

    #[test]
    fn test_validate_fido_config_changes_accepts_legacy_supported_update() {
        let mut config = empty_config_input();
        config.vid = Some("FEFF".to_string());
        config.pid = Some("FCFD".to_string());
        config.led_gpio = Some(25);
        config.led_brightness = Some(8);
        config.led_dimmable = Some(true);
        config.power_cycle_on_reset = Some(false);
        config.led_steady = Some(true);

        let fw = AnyFirmware::new_with_legacy(FirmwareType::PicoFido, "7.6", true);
        assert!(validate_fido_config_changes(&config, &fw).is_ok());
    }

    #[test]
    fn test_validate_fido_config_changes_accepts_all_common_fields_in_legacy_mode() {
        // 有了旧版厂商支持，所有字段都被接受——CONFIG_WRITE 路径上
        // 不存在 LkOne 风格的仅限 VID/PID 的限制。
        let mut config = empty_config_input();
        config.led_gpio = Some(25);
        config.product_name = Some("Pico Key".to_string());
        config.touch_timeout = Some(30);

        let fw = AnyFirmware::new_with_legacy(FirmwareType::PicoFido, "7.6", true);
        assert!(validate_fido_config_changes(&config, &fw).is_ok());
    }

    #[test]
    fn test_validate_fido_config_changes_accepts_rskey_all_fields() {
        // RS-Key 通过 CONFIG_WRITE TLV 接受所有字段。
        let mut config = empty_config_input();
        config.vid = Some("FEFF".to_string());
        config.power_cycle_on_reset = Some(false);
        config.led_steady = Some(true);

        let fw = AnyFirmware::new(FirmwareType::RSKey, "5.7");
        assert!(validate_fido_config_changes(&config, &fw).is_ok());
    }

    #[test]
    fn test_parse_get_info_rskey_style() {
        // RS-Key 的 GetInfo 使用不同的 AAGUID，可能包含 PQC 算法，
        // 并在不同的键上报告固件版本。
        let mut map = BTreeMap::new();
        map.insert(
            Value::Integer(0x01),
            Value::Array(vec![
                Value::Text("U2F_V2".into()),
                Value::Text("FIDO_2_0".into()),
                Value::Text("FIDO_2_1".into()),
            ]),
        );
        // RS-Key AAGUID
        map.insert(
            Value::Integer(0x03),
            Value::Bytes(vec![
                0x24, 0x79, 0xC7, 0xBF, 0x6B, 0x30, 0x56, 0x83, 0x9E, 0xC8, 0x0E, 0x81, 0x71, 0xA9,
                0x18, 0xB7,
            ]),
        );
        map.insert(Value::Integer(0x05), Value::Integer(1200));
        map.insert(
            Value::Integer(0x06),
            Value::Array(vec![Value::Integer(1), Value::Integer(2)]),
        );
        map.insert(Value::Integer(0x0D), Value::Integer(4));

        // RS-Key 固件版本（5.7.4 编码为 (5<<8)|7 = 0x0507）
        map.insert(Value::Integer(0x0E), Value::Integer(0x050704));

        // 算法列表，包含 PQC
        let es256 = BTreeMap::from([(Value::Text("alg".into()), Value::Integer(-7))]);
        let eddsa = BTreeMap::from([(Value::Text("alg".into()), Value::Integer(-8))]);
        let pqc = BTreeMap::from([(Value::Text("alg".into()), Value::Integer(-48))]);
        map.insert(
            Value::Integer(0x0A),
            Value::Array(vec![Value::Map(es256), Value::Map(eddsa), Value::Map(pqc)]),
        );

        // RS-Key 选项
        let mut opts = BTreeMap::new();
        opts.insert(Value::Text("rk".into()), Value::Bool(true));
        opts.insert(Value::Text("up".into()), Value::Bool(true));
        opts.insert(Value::Text("clientPin".into()), Value::Bool(false));
        opts.insert(Value::Text("credMgmt".into()), Value::Bool(true));
        opts.insert(Value::Text("authnrCfg".into()), Value::Bool(true));
        map.insert(Value::Integer(0x04), Value::Map(opts));

        let info = parse_fido_get_info(&Value::Map(map)).unwrap();

        assert_eq!(info.aaguid, "2479C7BF6B3056839EC80E8171A918B7");
        assert_eq!(info.firmware_version, "5.7.4");
        assert_eq!(info.versions, vec!["U2F_V2", "FIDO_2_0", "FIDO_2_1"]);
        assert_eq!(info.algorithms, vec!["ES256", "EdDSA", "ML-DSA-44"]);
        assert_eq!(info.min_pin_length, 4);
        assert!(info.options.get("rk") == Some(&true));
        assert!(info.options.get("credMgmt") == Some(&true));
        assert!(info.options.get("clientPin") == Some(&false));
    }

    #[test]
    fn test_parse_get_info_empty_returns_default() {
        let result = parse_fido_get_info(&Value::Map(BTreeMap::new()));
        assert!(result.is_ok());
        assert!(result.unwrap().versions.is_empty());
    }

    #[test]
    fn test_parse_get_info_skips_unknown_keys() {
        let mut map = BTreeMap::new();
        map.insert(
            Value::Integer(0x01),
            Value::Array(vec![Value::Text("FIDO_2_1".into())]),
        );
        map.insert(Value::Integer(0x03), Value::Bytes(vec![0x89; 16]));
        map.insert(Value::Integer(0x05), Value::Integer(1024));

        // 未知键应被静默跳过
        map.insert(Value::Integer(0x10), Value::Integer(999));
        map.insert(Value::Integer(0x11), Value::Integer(888));
        map.insert(Value::Integer(0x12), Value::Integer(777));

        let info = parse_fido_get_info(&Value::Map(map)).unwrap();
        assert_eq!(info.versions, vec!["FIDO_2_1"]);
        assert_eq!(info.max_msg_size, 1024);
    }

    #[test]
    fn test_parse_get_info_minimal_response() {
        let mut map = BTreeMap::new();
        map.insert(
            Value::Integer(0x01),
            Value::Array(vec![Value::Text("FIDO_2_0".into())]),
        );

        let info = parse_fido_get_info(&Value::Map(map)).unwrap();
        assert_eq!(info.versions, vec!["FIDO_2_0"]);
        assert_eq!(info.max_msg_size, 0);
    }

    #[test]
    fn test_parse_get_info_certification_map_unknown_id_becomes_hex() {
        let mut cert_map = BTreeMap::new();
        cert_map.insert(Value::Text("0xDEADBEEFCAFEBABE".into()), Value::Bool(true));

        let mut map = BTreeMap::new();
        map.insert(Value::Integer(0x15), Value::Map(cert_map));

        let info = parse_fido_get_info(&Value::Map(map)).unwrap();
        assert_eq!(info.certifications.get("0xDEADBEEFCAFEBABE"), Some(&true));
    }

    #[test]
    fn test_parse_get_info_management_info_version_fallback() {
        // 当 GetInfo 中的固件版本为 0.0 时，应改用管理信息中的版本——
        // 这一点已通过管理信息解析进行测试，但此处验证 GetInfo 解析器
        // 能正确处理该边界情况。
        let mut map = BTreeMap::new();
        map.insert(
            Value::Integer(0x01),
            Value::Array(vec![Value::Text("FIDO_2_1".into())]),
        );
        map.insert(Value::Integer(0x03), Value::Bytes(vec![0x89; 16]));
        // firmware_version = 0x0000 -> 会变成 "0.0"
        map.insert(Value::Integer(0x0E), Value::Integer(0x0000));

        let info = parse_fido_get_info(&Value::Map(map)).unwrap();
        assert_eq!(info.firmware_version, "0.0");
    }

    #[test]
    fn test_is_empty_config_input_works() {
        assert!(is_empty_config_input(&empty_config_input()));
        let mut c = empty_config_input();
        c.led_gpio = Some(25);
        assert!(!is_empty_config_input(&c));
        let mut c = empty_config_input();
        c.vid = Some("FEFF".to_string());
        assert!(!is_empty_config_input(&c));
    }

    #[test]
    fn test_is_empty_config_input_counts_rskey_only_fields() {
        // 仅修改任何 RS-Key 专用的 PHY 字段都不能被当作空操作，
        // 否则 write_config 会在 build_rskey_phy_tlv 运行之前将其丢弃。
        for c in [
            {
                let mut c = empty_config_input();
                c.raw_curves_mask = Some(0x08);
                c
            },
            {
                let mut c = empty_config_input();
                c.led_order = Some(1);
                c
            },
            {
                let mut c = empty_config_input();
                c.enabled_usb_itf = Some(0x05);
                c
            },
            {
                let mut c = empty_config_input();
                c.led_num = Some(3);
                c
            },
        ] {
            assert!(!is_empty_config_input(&c));
        }
    }

    #[test]
    fn test_build_rskey_phy_tlv_rejects_overlong_product_name() {
        let mut c = empty_config_input();
        c.product_name = Some("x".repeat(32)); // 32 + NUL = 33，固件上限
        assert!(build_rskey_phy_tlv(&c).is_ok());
        c.product_name = Some("x".repeat(33)); // 33 + NUL = 34，超出限制
        assert!(build_rskey_phy_tlv(&c).is_err());
    }

    #[test]
    fn test_build_rskey_phy_tlv_emits_rskey_only_tags() {
        let mut c = empty_config_input();
        c.led_num = Some(3);
        c.led_order = Some(1);
        let tlv = build_rskey_phy_tlv(&c).unwrap();
        // 标签 0x0E 长度 0x01 值 0x03，以及标签 0x0D 长度 0x01 值 0x01
        assert!(tlv.windows(3).any(|w| w == [0x0E, 0x01, 0x03]));
        assert!(tlv.windows(3).any(|w| w == [0x0D, 0x01, 0x01]));
    }
}
