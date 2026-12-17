//! 跨 FIDO 与 Rescue 协议的高层设备 I/O 分发。

use crate::{
    error::PFError,
    hal::{
        applets::oath, applets::openpgp, applets::otp, applets::piv, fido, rescue,
        transport::DeviceHandle, transport::ccid::CcidSession, types::*,
    },
};

/// 通过合并 FIDO 与 Rescue 数据（若可用）读取完整的设备状态。
pub fn read_device_details() -> Result<FullDeviceStatus, PFError> {
    let mut fido_status: Option<FullDeviceStatus> = None;
    let mut rescue_status: Option<FullDeviceStatus> = None;
    let mut rescue_fw_type: Option<FirmwareType> = None;

    // 以固件的 FIDO 模型标识（AAGUID）为准，而非 USB 名称。
    match fido::read_device_details() {
        Ok(status) => {
            let supported = matches!(
                status.firmware_type,
                FirmwareType::RSKey | FirmwareType::PicoFido
            );
            if supported {
                crate::hal::transport::pcsc::set_active_device_serial(Some(
                    status.info.serial.clone(),
                ));
            }
            fido_status = Some(status);
        }
        Err(e) => log::info!("无法获取 FIDO 设备详情：{}", e),
    }

    // 只有在 Rescue AID 返回固件预期的产品标识块后才接受 PC/SC 读卡器；读卡器名称仅用于排序优先级。
    match DeviceHandle::try_rescue() {
        Ok(Some((handle, _identity))) => {
            rescue_fw_type = Some(handle.firmware_type());
            drop(handle);
            match rescue::read_device_details() {
                Ok(status) => {
                    log::info!("Rescue 设备详情读取成功");
                    crate::hal::transport::pcsc::set_active_device_serial(Some(
                        status.info.serial.clone(),
                    ));
                    rescue_status = Some(status);
                }
                Err(e) => log::warn!("Rescue read_device_details 失败：{}", e),
            }
        }
        Ok(None) => log::info!("未找到 Rescue PC/SC 设备"),
        Err(e) => log::warn!("Rescue PC/SC 发现错误：{}", e),
    }

    // 如果首次枚举的 HID 设备无关，则经过验证的 PC/SC 标识现在可让 HID 定位到匹配的 PicoFido/RS-Key 接口。
    if let Some(rescue) = rescue_status.as_ref()
        && fido_status
            .as_ref()
            .is_none_or(|fido| fido.info.serial != rescue.info.serial)
    {
        match fido::read_device_details() {
            Ok(status) if status.info.serial == rescue.info.serial => {
                fido_status = Some(status);
            }
            Ok(status) => log::debug!(
                "HID 序列号 {} 与已验证的 PC/SC 密钥 {} 不匹配",
                status.info.serial,
                rescue.info.serial
            ),
            Err(error) => log::debug!("无法将 FIDO 接口与 PC/SC 密钥配对：{error}"),
        }
    }

    match (fido_status, rescue_status) {
        (Some(fido), Some(rescue)) if fido.info.serial == rescue.info.serial => {
            log::info!("正在合并 FIDO 与 Rescue 设备详情");
            Ok(FullDeviceStatus {
                info: DeviceInfo {
                    serial: rescue.info.serial,
                    flash_used: rescue.info.flash_used,
                    flash_total: rescue.info.flash_total,
                    firmware_version: fido.info.firmware_version,
                    // 描述符元数据跟随所选的 CTAP 传输通道；CCID 从读卡器获取制造商名称。
                    bcd_device: fido.info.bcd_device.or(rescue.info.bcd_device),
                    manufacturer: fido.info.manufacturer.or(rescue.info.manufacturer),
                    // 对象数量 / 芯片尺寸来自 Rescue FlashInfo。
                    flash_files: rescue.info.flash_files,
                    flash_chip_size: rescue.info.flash_chip_size,
                },
                config: AppConfig {
                    vid: if !rescue.config.vid.is_empty() {
                        rescue.config.vid
                    } else {
                        fido.config.vid
                    },
                    pid: if !rescue.config.pid.is_empty() {
                        rescue.config.pid
                    } else {
                        fido.config.pid
                    },
                    led_gpio: rescue.config.led_gpio.or(fido.config.led_gpio),
                    led_brightness: rescue.config.led_brightness.or(fido.config.led_brightness),
                    led_dimmable: rescue.config.led_dimmable,
                    power_cycle_on_reset: rescue.config.power_cycle_on_reset,
                    led_steady: rescue.config.led_steady,
                    enable_secp256k1: rescue.config.enable_secp256k1,
                    led_driver: rescue.config.led_driver.or_else(|| {
                        if fido.config.led_driver.is_some() {
                            fido.config.led_driver
                        } else {
                            None
                        }
                    }),
                    // 优先采用 phy 记录中的产品覆盖值；若无，则回退到 FIDO 传输通道的 USB 产品字符串。
                    product_name: if !rescue.config.product_name.is_empty() {
                        rescue.config.product_name
                    } else {
                        fido.config.product_name
                    },
                    manufacturer_name: if !rescue.config.manufacturer_name.is_empty() {
                        rescue.config.manufacturer_name
                    } else {
                        fido.config.manufacturer_name
                    },
                    touch_timeout: rescue.config.touch_timeout.or(fido.config.touch_timeout),
                    raw_curves_mask: rescue.config.raw_curves_mask,
                    led_order: rescue.config.led_order,
                    enabled_usb_itf: rescue.config.enabled_usb_itf,
                    led_num: rescue.config.led_num,
                    // 有效值仅通过 FIDO 上报（CONFIG_READ 键 2）；Rescue phy 读取没有对应项。
                    effective_led_gpio: fido.config.effective_led_gpio,
                    effective_led_driver: fido.config.effective_led_driver,
                    effective_touch_timeout: fido.config.effective_touch_timeout,
                },
                secure_boot: rescue.secure_boot,
                secure_lock: rescue.secure_lock,
                method: DeviceMethod::Rescue,
                firmware_type: fido.firmware_type,
            })
        }
        (Some(fido), Some(rescue)) => {
            log::warn!(
                "拒绝合并 FIDO 序列号 {} 与 PC/SC 序列号 {}",
                fido.info.serial,
                rescue.info.serial
            );
            if matches!(
                fido.firmware_type,
                FirmwareType::RSKey | FirmwareType::PicoFido
            ) {
                Ok(fido)
            } else {
                let firmware_type = rescue_fw_type.unwrap_or(rescue.firmware_type.clone());
                Ok(FullDeviceStatus {
                    firmware_type,
                    ..rescue
                })
            }
        }
        (Some(fido), None) => {
            log::info!("仅使用 FIDO 设备详情");
            Ok(FullDeviceStatus {
                firmware_type: fido.firmware_type,
                ..fido
            })
        }
        (None, Some(rescue)) => {
            log::info!("仅使用 Rescue 设备详情");
            let ft = rescue_fw_type.filter(|_| rescue.firmware_type == FirmwareType::Unknown);
            Ok(FullDeviceStatus {
                firmware_type: ft.unwrap_or(rescue.firmware_type),
                ..rescue
            })
        }
        (None, None) => {
            log::error!("无法通过 FIDO 和 Rescue 读取设备详情");
            Err(PFError::NoDevice)
        }
    }
}

#[allow(dead_code)]
/// 在设备上启用或锁定安全启动（仅限 Rescue 操作）。
pub fn enable_secure_boot(lock: bool) -> Result<String, PFError> {
    rescue::enable_secure_boot(lock)
}

#[allow(dead_code)]
/// 通过 Rescue 通道重启设备（正常模式或 BOOTSEL 模式）。
pub fn reboot(to_bootsel: bool) -> Result<String, PFError> {
    rescue::reboot_device(to_bootsel)
}

/// 写入设备配置，根据方法选择 FIDO 或 Rescue 路径。
pub fn write_config(
    config: AppConfigInput,
    method: DeviceMethod,
    pin: Option<String>,
) -> Result<String, PFError> {
    if method == DeviceMethod::Fido {
        fido::write_config(config, pin)
    } else {
        rescue::write_config(config)
    }
}

/// 通过指定的传输方法读取 LED 状态配置。
pub fn read_led_config(method: DeviceMethod) -> Result<LedStatusConfig, PFError> {
    match method {
        DeviceMethod::Fido => crate::hal::transport::ctap::CtapTransport::with(|transport| {
            fido::read_rskey_led_config(transport)
        })?,
        DeviceMethod::Rescue => rescue::read_led_config(),
    }
}

/// 通过指定的传输方法写入 LED 状态配置（全部四个状态槽位）。
pub fn write_led_config(
    method: DeviceMethod,
    config: LedStatusConfig,
    pin: Option<String>,
) -> Result<String, PFError> {
    match method {
        DeviceMethod::Fido => {
            let pin = pin.ok_or_else(|| PFError::Device("FIDO LED 配置写入需要 PIN".into()))?;
            crate::hal::transport::ctap::CtapTransport::with(|transport| {
                fido::write_rskey_led_config(transport, &config, &pin)
            })?
        }
        DeviceMethod::Rescue => {
            for i in 0..4 {
                let (color, brightness) = config.statuses[i];
                rescue::write_led_status(i as u8, color, brightness, config.steady)?;
            }
            Ok("LED 配置应用成功。".to_string())
        }
    }
}

/// 从 Management applet 读取 USB 接口配置。
pub fn read_management_config(method: DeviceMethod) -> Result<ManagementAppConfig, PFError> {
    match method {
        DeviceMethod::Fido => {
            crate::hal::transport::ctap::CtapTransport::with(|transport| {
                let info = fido::read_rskey_management_info(transport)?;
                // 缺少 USB_ENABLED 表示所有支持的应用都已启用（固件默认），
                // 而非全部禁用，因此没有该字段的设备不会被误判拦截。
                let usb_supported = info.usb_supported.unwrap_or(0);
                Ok(ManagementAppConfig {
                    usb_supported,
                    usb_enabled: info.usb_enabled.unwrap_or(usb_supported),
                })
            })?
        }
        DeviceMethod::Rescue => rescue::read_management_config(),
    }
}

/// 通过指定的传输方法写入 USB 接口启用掩码。
pub fn write_management_config(
    method: DeviceMethod,
    enabled_mask: u16,
    pin: Option<String>,
) -> Result<String, PFError> {
    match method {
        DeviceMethod::Fido => {
            let pin = pin.ok_or_else(|| PFError::Device("FIDO 管理配置写入需要 PIN".into()))?;
            crate::hal::transport::ctap::CtapTransport::with(|transport| {
                fido::write_rskey_dev_config(transport, enabled_mask, &pin)
            })?
        }
        DeviceMethod::Rescue => rescue::write_management_config(enabled_mask),
    }
}

/// 在一次 PIN/触摸确认流程中应用所有已更改的配置域；LED 和 USB 写入在会使设备重启的 phy 写入之前执行。
pub fn write_all_config(
    method: DeviceMethod,
    phy: Option<AppConfigInput>,
    led: Option<LedStatusConfig>,
    apps: Option<u16>,
    pin: Option<String>,
) -> Result<String, PFError> {
    let mut done = Vec::new();
    if let Some(led) = led {
        write_led_config(method.clone(), led, pin.clone())?;
        done.push("LED 颜色");
    }
    if let Some(mask) = apps {
        write_management_config(method.clone(), mask, pin.clone())?;
        done.push("USB 应用");
    }
    if let Some(phy) = phy {
        write_config(phy, method, pin)?;
        done.push("设备设置");
    }
    if done.is_empty() {
        return Ok("没有要应用的更改。".to_string());
    }
    Ok(format!("已应用：{}。", done.join("、")))
}

/// 获取 FIDO 认证器元数据（GetInfo），以 [`FidoDeviceInfo`] 表示。
pub(crate) fn get_fido_info() -> Result<FidoDeviceInfo, String> {
    fido::get_fido_info()
}

/// 将 FIDO PIN 从 `current_pin` 更改为 `new_pin`。
pub(crate) fn change_fido_pin(
    current_pin: Option<String>,
    new_pin: String,
) -> Result<String, String> {
    fido::change_fido_pin(current_pin, new_pin)
}

/// 在认证器上设置新的最小 PIN 长度。
pub(crate) fn set_min_pin_length(
    current_pin: String,
    min_pin_length: u8,
) -> Result<String, String> {
    fido::set_min_pin_length(current_pin, min_pin_length)
}

/// 枚举认证器上存储的所有凭据。
pub fn get_credentials(pin: String) -> Result<Vec<StoredCredential>, String> {
    fido::get_credentials(pin)
}

/// 根据凭据 ID 从认证器删除凭据。
pub fn delete_credential(pin: String, credential_id: String) -> Result<String, String> {
    fido::delete_credential(pin, credential_id)
}

/// 对认证器执行出厂重置。
pub fn reset_device() -> Result<String, String> {
    fido::reset_device()
}

/// 在认证器上启用企业证明。
pub fn enable_enterprise_attestation(pin: String) -> Result<String, String> {
    fido::enable_enterprise_attestation(pin)
}

/// 从认证器获取企业证明 CSR。
pub fn get_enterprise_attestation_csr() -> Result<String, String> {
    fido::get_enterprise_attestation_csr()
}

/// 上传用于企业证明的 X.509 证书。
pub fn upload_enterprise_attestation_cert(
    pin: String,
    cert_path: String,
) -> Result<String, String> {
    fido::upload_enterprise_attestation_cert(pin, cert_path)
}

// ── 审计日志 ─────────────────────────────────────────────────────────────────

/// 导出防篡改审计日志（需要 PIN 或触摸确认）。
pub fn audit_log(pin: Option<String>) -> Result<fido::audit::AuditJournal, String> {
    fido::audit_log(pin)
}

/// 导出并验证 DEVK 签名的检查点；`expect_key` 用于固定身份。
pub fn audit_verify(
    pin: Option<String>,
    expect_key: Option<String>,
) -> Result<fido::audit::AuditVerification, String> {
    fido::audit_verify(pin, expect_key)
}

/// 审计日志是否已开启（无需 PIN，无需触摸）。
pub fn audit_status() -> Result<bool, String> {
    fido::audit_status()
}

/// 开启/关闭审计日志（需要 PIN + 触摸）；返回结果状态。
pub fn audit_set_enabled(on: bool, pin: Option<String>) -> Result<bool, String> {
    fido::audit_set_enabled(on, pin)
}

// ── 种子备份 ─────────────────────────────────────────────────────────────────

/// 读取 `{sealed, has_seed, locked, unlocked}`。
pub fn backup_status() -> Result<fido::backup::BackupStatus, String> {
    fido::backup_status()
}

/// 关闭一次性导出窗口（需要触摸）。
pub fn backup_finalize() -> Result<(), String> {
    fido::backup_finalize()
}

/// 将主种子导出为 24 词 BIP-39 助记词。
pub fn backup_export(pin: Option<String>) -> Result<String, String> {
    fido::backup_export(pin)
}

/// 从 24 词 BIP-39 助记词恢复种子。
pub fn backup_restore(pin: Option<String>, mnemonic: String) -> Result<(), String> {
    fido::backup_restore(pin, mnemonic)
}

// ── 静态软锁定 ───────────────────────────────────────────────────────────────

/// 启用锁定；以 24 词助记词形式返回锁定密钥。
pub fn lock_enable(pin: String) -> Result<String, String> {
    fido::lock_enable(pin)
}

/// 在本通电周期内解锁种子（BIP-39 锁定密钥）。
pub fn lock_unlock(mnemonic: String) -> Result<(), String> {
    fido::lock_unlock(mnemonic)
}

/// 禁用锁定（解锁并恢复明文）。
pub fn lock_disable(pin: String, mnemonic: String) -> Result<(), String> {
    fido::lock_disable(pin, mnemonic)
}

// ── 组织证明 ─────────────────────────────────────────────────────────────────

/// 读取 `{installed, chain_hash}`。
pub fn att_status() -> Result<fido::AttStatus, String> {
    fido::att_status()
}

/// 移除组织证明。
pub fn att_clear(pin: Option<String>) -> Result<(), String> {
    fido::att_clear(pin)
}

/// 安装组织证明的 P-256 密钥 + 证书链。
pub fn att_import(
    pin: Option<String>,
    key_file: Vec<u8>,
    chain_file: Vec<u8>,
) -> Result<(), String> {
    fido::att_import(pin, key_file, chain_file)
}

// ── 注销（引导式完全擦除 + 签名回执）─────────────────────────────────────────

/// 擦除所有 applet 和 FIDO 状态，然后如果审计检查点验证通过且包含 RESET 事件，则对其签署回执。
pub fn offboard(serial: String) -> Result<crate::hal::offboard::OffboardReport, String> {
    use crate::hal::offboard::{OffboardReport, OffboardStep};

    let mut steps: Vec<OffboardStep> = Vec::new();
    let step = |name: &str, res: Result<(), String>| OffboardStep {
        name: name.to_string(),
        ok: res.is_ok(),
        detail: res.err().unwrap_or_else(|| "正常".to_string()),
    };

    // 先处理 CCID applet（每个都打开自己的连接）。
    {
        let mut ok = true;
        let mut detail = String::from("正常");
        for slot in 1..=4u8 {
            if let Err(e) = otp_delete(slot, [0u8; 6]) {
                ok = false;
                detail = format!("槽位 {slot}：{e}");
                break;
            }
        }
        steps.push(OffboardStep {
            name: "otp".into(),
            ok,
            detail,
        });
    }
    steps.push(step("oath", oath_reset().map_err(|e| e.to_string())));
    steps.push(step("piv", piv_reset().map_err(|e| e.to_string())));
    steps.push(step("openpgp", openpgp_reset().map_err(|e| e.to_string())));

    // FIDO 出厂重置（需要触摸）——必须在检查点之前，以便记录 RESET。
    steps.push(step("fido_reset", reset_device().map(|_| ())));

    // 组织证明 —— 仅在已安装时清除。
    match att_status() {
        Ok(s) if s.installed => steps.push(step("org_attestation", att_clear(None))),
        Ok(_) => steps.push(OffboardStep {
            name: "org_attestation".into(),
            ok: true,
            detail: "无".into(),
        }),
        Err(e) => steps.push(OffboardStep {
            name: "org_attestation".into(),
            ok: true,
            detail: format!("状态不可用：{e}"),
        }),
    }

    // 签名回执：对擦除后日志的检查点签名（必须包含 RESET）。
    let (signed, fingerprint, signed_head, signature, pubkey) = match audit_verify(None, None) {
        Ok(v) => {
            let has_reset = v
                .journal
                .entries
                .iter()
                .any(|e| e.event == fido::audit::EVT_RESET);
            if v.signature_ok && v.head_matches && has_reset {
                (
                    true,
                    Some(v.fingerprint),
                    Some(v.signed_head_hex),
                    Some(v.signature_hex),
                    Some(v.pubkey_hex),
                )
            } else {
                (false, None, None, None, None)
            }
        }
        Err(_) => (false, None, None, None, None),
    };

    Ok(OffboardReport {
        serial,
        steps,
        signed,
        fingerprint,
        signed_head,
        signature,
        pubkey,
    })
}

// ── OATH（账户）─────────────────────────────────────────────────────────────
//
// 每个操作都是一个 打开→（验证）→操作 的单元：SELECT 会重置 applet 的
// 安全状态，因此 VALIDATE 和它所授权的操作必须共享同一个新打开的会话。

/// 打开 OATH applet，并在设置了访问码时用 `password` 解锁。
fn oath_unlock(password: Option<&str>) -> Result<CcidSession, PFError> {
    let (session, info) = oath::open()?;
    if info.password_set() {
        let pw =
            password.ok_or_else(|| PFError::Device("此设备的 OATH 账户受密码保护。".into()))?;
        let key = oath::derive_access_key(pw, &info.device_id);
        let challenge = info.challenge.clone().unwrap_or_default();
        oath::validate(&session, &key, &challenge)?;
    }
    Ok(session)
}

/// OATH applet 是否设置了访问码（需要密码才能读取）。
pub fn oath_password_required() -> Result<bool, PFError> {
    let (_, info) = oath::open()?;
    Ok(info.password_set())
}

/// 列出所有账户及其当前验证码（一次 CALCULATE ALL 往返）。
pub fn oath_list_accounts(password: Option<String>) -> Result<Vec<oath::Account>, PFError> {
    oath::calculate_all(&oath_unlock(password.as_deref())?)
}

/// 计算单个账户的验证码（适用于 HOTP 或非 30 秒 / 触摸凭据）。
pub fn oath_calculate(
    password: Option<String>,
    id: String,
    period: u32,
) -> Result<String, PFError> {
    oath::calculate(&oath_unlock(password.as_deref())?, &id, period)
}

/// 添加或覆盖凭据。
pub fn oath_add(password: Option<String>, cred: oath::NewCredential) -> Result<(), PFError> {
    oath::put(&oath_unlock(password.as_deref())?, &cred)
}

/// 按 ID 删除凭据。
pub fn oath_delete(password: Option<String>, id: String) -> Result<(), PFError> {
    oath::delete(&oath_unlock(password.as_deref())?, &id)
}

/// 重命名凭据（更改其发行方/账户；YubiKey 5.3+ / RS-Key）。
pub fn oath_rename(
    password: Option<String>,
    old_id: String,
    new_id: String,
) -> Result<(), PFError> {
    oath::rename(&oath_unlock(password.as_deref())?, &old_id, &new_id)
}

/// 设置、更改或清除 applet 访问码。`new_password = None` 表示清除。
pub fn oath_set_password(
    current: Option<String>,
    new_password: Option<String>,
) -> Result<(), PFError> {
    let session = oath_unlock(current.as_deref())?;
    match new_password {
        Some(pw) if !pw.is_empty() => {
            let info = oath::parse_select(&session.select_resp);
            let key = oath::derive_access_key(&pw, &info.device_id);
            oath::set_code(&session, &key)
        }
        _ => oath::clear_code(&session),
    }
}

/// 对 OATH applet 执行出厂重置（擦除所有账户和访问码）。
pub fn oath_reset() -> Result<(), PFError> {
    let (session, _) = oath::open()?;
    oath::reset(&session)
}

// ── OTP（槽位）──────────────────────────────────────────────────────────────

/// 读取每个槽位的状态（全部四个槽位）。
pub fn otp_read_info() -> Result<[otp::SlotInfo; 4], PFError> {
    otp::read_info(&otp::open()?)
}

/// 将槽位烧录为 HMAC-SHA1 挑战-响应模式。
pub fn otp_program_chalresp(
    slot: u8,
    secret: Vec<u8>,
    touch: bool,
    new_acc: [u8; 6],
    current_acc: [u8; 6],
) -> Result<(), PFError> {
    otp::configure(
        &otp::open()?,
        slot,
        &otp::build_chalresp(&secret, touch, &new_acc),
        &current_acc,
    )
}

/// 将槽位烧录为 OATH-HOTP 模式。
pub fn otp_program_hotp(
    slot: u8,
    secret: Vec<u8>,
    digits8: bool,
    append_cr: bool,
    new_acc: [u8; 6],
    current_acc: [u8; 6],
) -> Result<(), PFError> {
    otp::configure(
        &otp::open()?,
        slot,
        &otp::build_hotp(&secret, digits8, append_cr, &new_acc),
        &current_acc,
    )
}

/// 将槽位烧录为静态密码（以 HID 扫描码输入的 ASCII）。
pub fn otp_program_static(
    slot: u8,
    scancodes: Vec<u8>,
    append_cr: bool,
    new_acc: [u8; 6],
    current_acc: [u8; 6],
) -> Result<(), PFError> {
    otp::configure(
        &otp::open()?,
        slot,
        &otp::build_static(&scancodes, append_cr, &new_acc),
        &current_acc,
    )
}

/// 将槽位烧录为 Yubico OTP（公开 ID ‖ 私有 ID ‖ AES 密钥）。
#[allow(clippy::too_many_arguments)]
pub fn otp_program_yubico(
    slot: u8,
    public_id: Vec<u8>,
    private_id: [u8; 6],
    key: [u8; 16],
    append_cr: bool,
    new_acc: [u8; 6],
    current_acc: [u8; 6],
) -> Result<(), PFError> {
    otp::configure(
        &otp::open()?,
        slot,
        &otp::build_yubico_otp(&public_id, &private_id, &key, append_cr, &new_acc),
        &current_acc,
    )
}

/// 删除槽位，提供 `current_acc`（未受保护的槽位填全零）。
pub fn otp_delete(slot: u8, current_acc: [u8; 6]) -> Result<(), PFError> {
    otp::delete_slot(&otp::open()?, slot, &current_acc)
}

/// 交换槽位 1 和 2，提供 `current_acc`（未受保护的槽位填全零）。
pub fn otp_swap(current_acc: [u8; 6]) -> Result<(), PFError> {
    otp::swap(&otp::open()?, &current_acc)
}

/// 对某个槽位执行 HMAC-SHA1 挑战-响应（返回 20 字节 MAC）。
pub fn otp_calculate(slot: u8, challenge: Vec<u8>) -> Result<Vec<u8>, PFError> {
    otp::calculate_hmac(&otp::open()?, slot, &challenge)
}

// ── PIV ─────────────────────────────────────────────────────────────────────
//
// 受管理密钥保护的操作（生成、导入证书、设置管理密钥、设置重试次数）在同一个
// 会话中执行 GENERAL AUTHENTICATE 和操作 —— SELECT 会重置认证状态。

/// 受管理密钥保护的操作如何进行认证：直接使用管理密钥，或使用 PIN 获取受保护密钥。
pub enum MgmAuth {
    Key { key: Vec<u8>, algo: u8 },
    Pin(String),
}

/// 打开 PIV applet，并在该会话上认证管理密钥。
fn piv_authed(auth: MgmAuth) -> Result<CcidSession, PFError> {
    let s = piv::open()?;
    match auth {
        MgmAuth::Key { key, algo } => piv::authenticate_mgm(&s, &key, algo)?,
        MgmAuth::Pin(pin) => {
            // --protect：用 PIN 获取随机密钥，然后认证 —— 在同一个会话中，
            // 这样不会插入会重置认证的 SELECT。
            let key = piv::read_protected_mgm(&s, &pin)?;
            piv::authenticate_mgm(&s, &key, piv::mgm_algo_for_len(key.len()))?;
        }
    }
    Ok(s)
}

pub fn piv_read_info() -> Result<piv::PivInfo, PFError> {
    piv::read_info(&piv::open()?)
}

pub fn piv_change_pin(old: String, new: String) -> Result<(), PFError> {
    piv::change_ref(&piv::open()?, piv::REF_PIN, &old, &new)
}

pub fn piv_change_puk(old: String, new: String) -> Result<(), PFError> {
    piv::change_ref(&piv::open()?, piv::REF_PUK, &old, &new)
}

pub fn piv_unblock_pin(puk: String, new_pin: String) -> Result<(), PFError> {
    piv::unblock_pin(&piv::open()?, &puk, &new_pin)
}

pub fn piv_generate(
    slot: u8,
    algo: u8,
    pin_policy: u8,
    touch_policy: u8,
    auth: MgmAuth,
) -> Result<Vec<u8>, PFError> {
    let s = piv_authed(auth)?;
    piv::generate(&s, slot, algo, pin_policy, touch_policy)
}

pub fn piv_export_cert(slot: u8) -> Result<Vec<u8>, PFError> {
    piv::export_cert(&piv::open()?, slot)
}

pub fn piv_import_cert(slot: u8, der: Vec<u8>, auth: MgmAuth) -> Result<(), PFError> {
    let s = piv_authed(auth)?;
    piv::import_cert(&s, slot, &der)
}

pub fn piv_delete_cert(slot: u8, auth: MgmAuth) -> Result<(), PFError> {
    let s = piv_authed(auth)?;
    piv::delete_cert(&s, slot)
}

pub fn piv_set_mgm(
    current: MgmAuth,
    new_algo: u8,
    new_key: Vec<u8>,
    touch: bool,
) -> Result<(), PFError> {
    let s = piv_authed(current)?;
    piv::set_mgm(&s, new_algo, &new_key, touch)
}

pub fn piv_set_retries(
    auth: MgmAuth,
    pin: String,
    pin_tries: u8,
    puk_tries: u8,
) -> Result<(), PFError> {
    let s = piv_authed(auth)?;
    piv::verify_pin(&s, &pin)?;
    piv::set_retries(&s, pin_tries, puk_tries)
}

pub fn piv_reset() -> Result<(), PFError> {
    piv::reset(&piv::open()?)
}

/// 已生成密钥的证明证书 DER。
pub fn piv_attest(slot: u8) -> Result<Vec<u8>, PFError> {
    piv::attest(&piv::open()?, slot)
}

pub fn piv_move_key(src: u8, dst: u8, auth: MgmAuth) -> Result<(), PFError> {
    let s = piv_authed(auth)?;
    piv::move_key(&s, src, dst)
}

pub fn piv_delete_key(slot: u8, auth: MgmAuth) -> Result<(), PFError> {
    let s = piv_authed(auth)?;
    piv::delete_key(&s, slot)
}

/// 从 PEM/DER 导入私钥（PKCS8 / PKCS1 / SEC1）。
pub fn piv_import_key(slot: u8, key_file: Vec<u8>, auth: MgmAuth) -> Result<(), PFError> {
    let (algo, material) = piv::parse_private_key(&key_file).map_err(PFError::Device)?;
    let s = piv_authed(auth)?;
    piv::import_key(&s, slot, algo, &material)
}

// ── OpenPGP ───────────────────────────────────────────────────────────────────
//
// 管理员保护写操作（持卡人信息、触摸、重置码、生成）在同一个会话中执行
// VERIFY PW3 和操作 —— SELECT 会清除验证锁定状态。

/// 打开 OpenPGP applet，并在该会话上验证管理员 PIN（PW3）。
fn openpgp_admin(admin: &str) -> Result<CcidSession, PFError> {
    let s = openpgp::open()?;
    openpgp::verify_pin(&s, openpgp::PW3, admin)?;
    Ok(s)
}

pub fn openpgp_read_info() -> Result<openpgp::PgpInfo, PFError> {
    openpgp::read_info(&openpgp::open()?)
}

pub fn openpgp_change_user_pin(old: String, new: String) -> Result<(), PFError> {
    openpgp::change_pin(&openpgp::open()?, openpgp::PW1, &old, &new)
}

pub fn openpgp_change_admin_pin(old: String, new: String) -> Result<(), PFError> {
    openpgp::change_pin(&openpgp::open()?, openpgp::PW3, &old, &new)
}

/// 用重置码解锁用户 PIN。
pub fn openpgp_unblock_with_code(rc: String, new_pin: String) -> Result<(), PFError> {
    openpgp::unblock_with_rc(&openpgp::open()?, &rc, &new_pin)
}

/// 用管理员 PIN 解锁用户 PIN。
pub fn openpgp_unblock_with_admin(admin: String, new_pin: String) -> Result<(), PFError> {
    openpgp::unblock_with_admin(&openpgp_admin(&admin)?, &new_pin)
}

/// 设置（或当 `new_rc` 为空时清除）重置码。
pub fn openpgp_set_reset_code(admin: String, new_rc: String) -> Result<(), PFError> {
    openpgp::set_reset_code(&openpgp_admin(&admin)?, &new_rc)
}

pub fn openpgp_set_cardholder(
    admin: String,
    name: String,
    login: String,
    url: String,
    lang: String,
    sex: u8,
) -> Result<(), PFError> {
    openpgp::set_cardholder(&openpgp_admin(&admin)?, &name, &login, &url, &lang, sex)
}

pub fn openpgp_set_touch(admin: String, slot: openpgp::PgpSlot, on: bool) -> Result<(), PFError> {
    openpgp::set_touch(&openpgp_admin(&admin)?, slot, on)
}

/// 按指定的算法选项在某个槽位生成密钥（参见 `GENERATE_ALGOS`）。
pub fn openpgp_generate(admin: String, slot: openpgp::PgpSlot, choice: u8) -> Result<(), PFError> {
    let attr = openpgp::algo_attr(slot, choice)
        .ok_or_else(|| PFError::Device(format!("{} 槽位不支持该算法", slot.label())))?;
    let s = openpgp_admin(&admin)?;
    openpgp::generate(&s, slot, &attr).map(|_| ())
}

pub fn openpgp_reset() -> Result<(), PFError> {
    openpgp::reset(&openpgp::open()?)
}
