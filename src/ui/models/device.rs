//! 连接 UI 层与 HAL 的设备仓库。

use crate::hal::firmwares::AnyFirmware;
use crate::hal::io;
use crate::hal::types;
use gpui_kit::*;
use std::time::Duration;

/// 热插拔监听器的采样间隔；仅当设备指纹变化时才触发刷新。
const HOTPLUG_POLL_MS: u64 = 1000;

pub use crate::hal::applets::oath;
pub use crate::hal::applets::openpgp;
pub use crate::hal::applets::otp;
pub use crate::hal::applets::piv;
pub use crate::hal::applets::{OathFeatures, OpenPgpFeatures, OtpFeatures, PivFeatures};
pub use crate::hal::fido::AttStatus;
pub use crate::hal::fido::audit;
pub use crate::hal::fido::backup;
pub use crate::hal::io::MgmAuth;
pub use crate::hal::offboard::OffboardReport;
pub use crate::hal::rescue::constants::{
    LedColor, LedStatus, USB_CAP_FIDO2, USB_CAP_OATH, USB_CAP_OPENPGP, USB_CAP_OTP, USB_CAP_PIV,
    USB_CAP_U2F,
};
pub use types::{
    AppConfigInput, DeviceMethod, FidoDeviceInfo, FirmwareType, FullDeviceStatus, LedStatusConfig,
    StoredCredential,
};

/// `AppConfig.enabled_usb_itf` 中的 CCID（智能卡）USB 接口位。
const USB_ITF_CCID: u8 = 0x01;

// ── 事件 ──────────────────────────────────────────────────────────────────

/// [`DeviceRepo`] 发出的事件，用于通知订阅者状态变化。
pub enum DeviceEvent {
    /// 设备详情已刷新。
    Updated,
}

impl EventEmitter<DeviceEvent> for DeviceRepo {}

// ── 写入后状态刷新所返回的快照 ───────────────────────────

/// 由阻塞式 HAL 读取生成的设备状态快照。
#[derive(Clone)]
pub struct FreshDeviceState {
    pub status: types::FullDeviceStatus,
    pub led_status: Option<types::LedStatusConfig>,
    pub management_apps: Option<types::ManagementAppConfig>,
}

// ── DeviceRepo ──────────────────────────────────────────────────────────────

pub struct DeviceRepo {
    pub status: Option<types::FullDeviceStatus>,
    pub fido_info: Option<types::FidoDeviceInfo>,
    pub led_status: Option<types::LedStatusConfig>,
    pub management_apps: Option<types::ManagementAppConfig>,
    /// 每个已连接的 PicoFido 或 RS-Key，通过其 FIDO 身份与序列号识别。
    pub(crate) connected_keys: Vec<crate::hal::fido::SupportedKey>,
    /// 用于将所有 HID 与 PC/SC 操作固定到所选密钥的序列号。
    pub(crate) selected_key_serial: Option<String>,
    /// 仅在发现的支持密钥列表发生变化时递增。
    pub(crate) inventory_revision: u64,
    pub error: Option<String>,
    pub loading: bool,
    pub device_changed: bool,
    /// 热插拔监听任务的句柄；随仓库一起释放（取消）。
    hotplug_watch: Option<Task<()>>,
}

impl DeviceRepo {
    /// 创建一个处于未连接状态的新设备仓库。
    pub fn new() -> Self {
        Self {
            status: None,
            fido_info: None,
            led_status: None,
            management_apps: None,
            connected_keys: Vec::new(),
            selected_key_serial: None,
            inventory_revision: 0,
            error: None,
            loading: false,
            device_changed: false,
            hotplug_watch: None,
        }
    }

    // ── HAL 静态方法（阻塞式——从后台执行器调用）──────

    pub fn firmware_supports_legacy_fido_config(
        fw_type: &types::FirmwareType,
        version: &str,
    ) -> bool {
        AnyFirmware::new(fw_type.clone(), version).supports_legacy_fido_hardware_config()
    }

    // ── OATH（账户）阻塞式包装 ─────────────────────────────────

    pub fn oath_password_required_blocking() -> Result<bool, crate::error::PFError> {
        io::oath_password_required()
    }

    pub fn oath_list_accounts_blocking(
        password: Option<String>,
    ) -> Result<Vec<oath::Account>, crate::error::PFError> {
        io::oath_list_accounts(password)
    }

    pub fn oath_add_blocking(
        password: Option<String>,
        cred: oath::NewCredential,
    ) -> Result<(), crate::error::PFError> {
        io::oath_add(password, cred)
    }

    pub fn oath_delete_blocking(
        password: Option<String>,
        id: String,
    ) -> Result<(), crate::error::PFError> {
        io::oath_delete(password, id)
    }

    pub fn oath_rename_blocking(
        password: Option<String>,
        old_id: String,
        new_id: String,
    ) -> Result<(), crate::error::PFError> {
        io::oath_rename(password, old_id, new_id)
    }

    pub fn oath_calculate_blocking(
        password: Option<String>,
        id: String,
        period: u32,
    ) -> Result<String, crate::error::PFError> {
        io::oath_calculate(password, id, period)
    }

    pub fn oath_set_password_blocking(
        current: Option<String>,
        new_password: Option<String>,
    ) -> Result<(), crate::error::PFError> {
        io::oath_set_password(current, new_password)
    }

    pub fn oath_reset_blocking() -> Result<(), crate::error::PFError> {
        io::oath_reset()
    }

    // ── OTP（槽位）阻塞式包装 ─────────────────────────────────────

    pub fn otp_read_info_blocking() -> Result<[otp::SlotInfo; 4], crate::error::PFError> {
        io::otp_read_info()
    }

    pub fn otp_program_chalresp_blocking(
        slot: u8,
        secret: Vec<u8>,
        touch: bool,
        new_acc: [u8; 6],
        current_acc: [u8; 6],
    ) -> Result<(), crate::error::PFError> {
        io::otp_program_chalresp(slot, secret, touch, new_acc, current_acc)
    }

    pub fn otp_program_hotp_blocking(
        slot: u8,
        secret: Vec<u8>,
        digits8: bool,
        append_cr: bool,
        new_acc: [u8; 6],
        current_acc: [u8; 6],
    ) -> Result<(), crate::error::PFError> {
        io::otp_program_hotp(slot, secret, digits8, append_cr, new_acc, current_acc)
    }

    pub fn otp_program_static_blocking(
        slot: u8,
        scancodes: Vec<u8>,
        append_cr: bool,
        new_acc: [u8; 6],
        current_acc: [u8; 6],
    ) -> Result<(), crate::error::PFError> {
        io::otp_program_static(slot, scancodes, append_cr, new_acc, current_acc)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn otp_program_yubico_blocking(
        slot: u8,
        public_id: Vec<u8>,
        private_id: [u8; 6],
        key: [u8; 16],
        append_cr: bool,
        new_acc: [u8; 6],
        current_acc: [u8; 6],
    ) -> Result<(), crate::error::PFError> {
        io::otp_program_yubico(
            slot,
            public_id,
            private_id,
            key,
            append_cr,
            new_acc,
            current_acc,
        )
    }

    pub fn otp_delete_blocking(
        slot: u8,
        current_acc: [u8; 6],
    ) -> Result<(), crate::error::PFError> {
        io::otp_delete(slot, current_acc)
    }

    pub fn otp_swap_blocking(current_acc: [u8; 6]) -> Result<(), crate::error::PFError> {
        io::otp_swap(current_acc)
    }

    pub fn otp_calculate_blocking(
        slot: u8,
        challenge: Vec<u8>,
    ) -> Result<Vec<u8>, crate::error::PFError> {
        io::otp_calculate(slot, challenge)
    }

    // ── PIV 阻塞式包装 ─────────────────────────────────────────────

    pub fn piv_read_info_blocking() -> Result<piv::PivInfo, crate::error::PFError> {
        io::piv_read_info()
    }

    pub fn piv_change_pin_blocking(old: String, new: String) -> Result<(), crate::error::PFError> {
        io::piv_change_pin(old, new)
    }

    pub fn piv_change_puk_blocking(old: String, new: String) -> Result<(), crate::error::PFError> {
        io::piv_change_puk(old, new)
    }

    pub fn piv_unblock_pin_blocking(
        puk: String,
        new_pin: String,
    ) -> Result<(), crate::error::PFError> {
        io::piv_unblock_pin(puk, new_pin)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn piv_generate_blocking(
        slot: u8,
        algo: u8,
        pin_policy: u8,
        touch_policy: u8,
        auth: MgmAuth,
    ) -> Result<Vec<u8>, crate::error::PFError> {
        io::piv_generate(slot, algo, pin_policy, touch_policy, auth)
    }

    pub fn piv_export_cert_blocking(slot: u8) -> Result<Vec<u8>, crate::error::PFError> {
        io::piv_export_cert(slot)
    }

    pub fn piv_import_cert_blocking(
        slot: u8,
        der: Vec<u8>,
        auth: MgmAuth,
    ) -> Result<(), crate::error::PFError> {
        io::piv_import_cert(slot, der, auth)
    }

    pub fn piv_attest_blocking(slot: u8) -> Result<Vec<u8>, crate::error::PFError> {
        io::piv_attest(slot)
    }

    pub fn piv_move_key_blocking(
        src: u8,
        dst: u8,
        auth: MgmAuth,
    ) -> Result<(), crate::error::PFError> {
        io::piv_move_key(src, dst, auth)
    }

    pub fn piv_delete_key_blocking(slot: u8, auth: MgmAuth) -> Result<(), crate::error::PFError> {
        io::piv_delete_key(slot, auth)
    }

    pub fn piv_import_key_blocking(
        slot: u8,
        key_file: Vec<u8>,
        auth: MgmAuth,
    ) -> Result<(), crate::error::PFError> {
        io::piv_import_key(slot, key_file, auth)
    }

    pub fn piv_delete_cert_blocking(slot: u8, auth: MgmAuth) -> Result<(), crate::error::PFError> {
        io::piv_delete_cert(slot, auth)
    }

    pub fn piv_set_mgm_blocking(
        current: MgmAuth,
        new_algo: u8,
        new_key: Vec<u8>,
        touch: bool,
    ) -> Result<(), crate::error::PFError> {
        io::piv_set_mgm(current, new_algo, new_key, touch)
    }

    pub fn piv_set_retries_blocking(
        auth: MgmAuth,
        pin: String,
        pin_tries: u8,
        puk_tries: u8,
    ) -> Result<(), crate::error::PFError> {
        io::piv_set_retries(auth, pin, pin_tries, puk_tries)
    }

    pub fn piv_reset_blocking() -> Result<(), crate::error::PFError> {
        io::piv_reset()
    }

    // ── OpenPGP 阻塞式包装 ─────────────────────────────────────────

    pub fn openpgp_read_info_blocking() -> Result<openpgp::PgpInfo, crate::error::PFError> {
        io::openpgp_read_info()
    }

    pub fn openpgp_change_user_pin_blocking(
        old: String,
        new: String,
    ) -> Result<(), crate::error::PFError> {
        io::openpgp_change_user_pin(old, new)
    }

    pub fn openpgp_change_admin_pin_blocking(
        old: String,
        new: String,
    ) -> Result<(), crate::error::PFError> {
        io::openpgp_change_admin_pin(old, new)
    }

    pub fn openpgp_unblock_with_code_blocking(
        rc: String,
        new_pin: String,
    ) -> Result<(), crate::error::PFError> {
        io::openpgp_unblock_with_code(rc, new_pin)
    }

    pub fn openpgp_unblock_with_admin_blocking(
        admin: String,
        new_pin: String,
    ) -> Result<(), crate::error::PFError> {
        io::openpgp_unblock_with_admin(admin, new_pin)
    }

    pub fn openpgp_set_reset_code_blocking(
        admin: String,
        new_rc: String,
    ) -> Result<(), crate::error::PFError> {
        io::openpgp_set_reset_code(admin, new_rc)
    }

    pub fn openpgp_set_cardholder_blocking(
        admin: String,
        name: String,
        login: String,
        url: String,
        lang: String,
        sex: u8,
    ) -> Result<(), crate::error::PFError> {
        io::openpgp_set_cardholder(admin, name, login, url, lang, sex)
    }

    pub fn openpgp_set_touch_blocking(
        admin: String,
        slot: openpgp::PgpSlot,
        on: bool,
    ) -> Result<(), crate::error::PFError> {
        io::openpgp_set_touch(admin, slot, on)
    }

    pub fn openpgp_generate_blocking(
        admin: String,
        slot: openpgp::PgpSlot,
        choice: u8,
    ) -> Result<(), crate::error::PFError> {
        io::openpgp_generate(admin, slot, choice)
    }

    pub fn openpgp_reset_blocking() -> Result<(), crate::error::PFError> {
        io::openpgp_reset()
    }

    // ── 小程序门控（读取已持有的设备状态）───────────────────

    /// 所连接固件的 OATH 功能配置（若其提供该小程序）。
    pub fn oath_features(&self) -> Option<OathFeatures> {
        let status = self.status.as_ref()?;
        AnyFirmware::new(status.firmware_type.clone(), &status.info.firmware_version)
            .oath_features()
    }

    /// 所连接固件的 OTP 功能配置（若其提供该小程序）。
    pub fn otp_features(&self) -> Option<OtpFeatures> {
        let status = self.status.as_ref()?;
        AnyFirmware::new(status.firmware_type.clone(), &status.info.firmware_version).otp_features()
    }

    /// 所连接固件的 PIV 功能配置（若其提供该小程序）。
    pub fn piv_features(&self) -> Option<PivFeatures> {
        let status = self.status.as_ref()?;
        AnyFirmware::new(status.firmware_type.clone(), &status.info.firmware_version).piv_features()
    }

    /// 所连接固件的 OpenPGP 功能配置（若其提供该小程序）。
    pub fn openpgp_features(&self) -> Option<OpenPgpFeatures> {
        let status = self.status.as_ref()?;
        AnyFirmware::new(status.firmware_type.clone(), &status.info.firmware_version)
            .openpgp_features()
    }

    /// `USB Applications` 中是否启用了某个小程序能力位；未知掩码按宽松处理。
    pub fn applet_enabled(&self, cap: u16) -> bool {
        self.management_apps
            .as_ref()
            .map(|m| m.usb_enabled & cap != 0)
            .unwrap_or(true)
    }

    /// CCID / 智能卡 USB 接口是否开启（未知时按宽松处理）。
    pub fn ccid_on(&self) -> bool {
        self.status
            .as_ref()
            .and_then(|s| s.config.enabled_usb_itf)
            .map(|m| m & USB_ITF_CCID != 0)
            .unwrap_or(true)
    }

    pub fn read_device_state_blocking() -> Result<FreshDeviceState, crate::error::PFError> {
        let status = io::read_device_details()?;
        let (led_status, management_apps) = if status.firmware_type == types::FirmwareType::RSKey {
            (
                io::read_led_config(status.method.clone()).ok(),
                io::read_management_config(status.method.clone()).ok(),
            )
        } else {
            (None, None)
        };
        let keys = match crate::hal::fido::discover_supported_keys() {
            Ok(keys) => keys,
            Err(error) => {
                log::debug!("写入后无法发现 USB 描述符：{error}");
                Vec::new()
            }
        };
        Ok(FreshDeviceState {
            status: Self::complete_status(status, &keys),
            led_status,
            management_apps,
        })
    }

    pub fn write_all_config_blocking(
        method: DeviceMethod,
        phy: Option<types::AppConfigInput>,
        led: Option<LedStatusConfig>,
        apps: Option<u16>,
        pin: Option<String>,
    ) -> Result<String, crate::error::PFError> {
        io::write_all_config(method, phy, led, apps, pin)
    }

    pub fn get_fido_info_blocking() -> Result<types::FidoDeviceInfo, String> {
        io::get_fido_info()
    }

    pub fn get_credentials_blocking(pin: String) -> Result<Vec<types::StoredCredential>, String> {
        io::get_credentials(pin)
    }

    pub fn delete_credential_blocking(
        pin: String,
        credential_id: String,
    ) -> Result<String, String> {
        io::delete_credential(pin, credential_id)
    }

    pub fn change_fido_pin_blocking(
        current: Option<String>,
        new: String,
    ) -> Result<String, String> {
        io::change_fido_pin(current, new)
    }

    pub fn set_min_pin_length_blocking(pin: String, min_len: u8) -> Result<String, String> {
        io::set_min_pin_length(pin, min_len)
    }

    pub fn get_enterprise_attestation_csr_blocking() -> Result<String, String> {
        io::get_enterprise_attestation_csr()
    }

    pub fn upload_enterprise_attestation_cert_blocking(
        pin: String,
        cert_path: String,
    ) -> Result<String, String> {
        io::upload_enterprise_attestation_cert(pin, cert_path)
    }

    pub fn enable_enterprise_attestation_blocking(pin: String) -> Result<String, String> {
        io::enable_enterprise_attestation(pin)
    }

    pub fn reset_device_blocking() -> Result<String, String> {
        io::reset_device()
    }

    // ── 审计日志阻塞式包装 ─────────────────────────────────────────

    pub fn audit_log_blocking(pin: Option<String>) -> Result<audit::AuditJournal, String> {
        io::audit_log(pin)
    }

    pub fn audit_verify_blocking(
        pin: Option<String>,
        expect_key: Option<String>,
    ) -> Result<audit::AuditVerification, String> {
        io::audit_verify(pin, expect_key)
    }

    pub fn audit_status_blocking() -> Result<bool, String> {
        io::audit_status()
    }

    pub fn audit_set_enabled_blocking(on: bool, pin: Option<String>) -> Result<bool, String> {
        io::audit_set_enabled(on, pin)
    }

    // ── 种子备份阻塞式包装 ─────────────────────────────────────────

    pub fn backup_status_blocking() -> Result<backup::BackupStatus, String> {
        io::backup_status()
    }

    pub fn backup_finalize_blocking() -> Result<(), String> {
        io::backup_finalize()
    }

    pub fn backup_export_blocking(pin: Option<String>) -> Result<String, String> {
        io::backup_export(pin)
    }

    pub fn backup_restore_blocking(pin: Option<String>, mnemonic: String) -> Result<(), String> {
        io::backup_restore(pin, mnemonic)
    }

    // ── 静态软锁定阻塞式包装 ───────────────────────────────────────

    pub fn lock_enable_blocking(pin: String) -> Result<String, String> {
        io::lock_enable(pin)
    }

    pub fn lock_unlock_blocking(mnemonic: String) -> Result<(), String> {
        io::lock_unlock(mnemonic)
    }

    pub fn lock_disable_blocking(pin: String, mnemonic: String) -> Result<(), String> {
        io::lock_disable(pin, mnemonic)
    }

    // ── 组织证明阻塞式包装 ─────────────────────────────────────────

    pub fn att_status_blocking() -> Result<AttStatus, String> {
        io::att_status()
    }

    pub fn att_clear_blocking(pin: Option<String>) -> Result<(), String> {
        io::att_clear(pin)
    }

    pub fn att_import_blocking(
        pin: Option<String>,
        key_file: Vec<u8>,
        chain_file: Vec<u8>,
    ) -> Result<(), String> {
        io::att_import(pin, key_file, chain_file)
    }

    // ── 注销阻塞式包装 ─────────────────────────────────────────────

    pub fn offboard_blocking(serial: String) -> Result<OffboardReport, String> {
        io::offboard(serial)
    }

    pub fn read_device_serial_blocking() -> Option<String> {
        io::read_device_details().ok().map(|s| s.info.serial)
    }

    pub fn check_fido_available_blocking() -> bool {
        crate::hal::fido::get_fido_info().is_ok()
    }

    /// 观察 HID 描述符与 PC/SC 卡事件，但不选择小程序。即使操作系统拒绝 FIDO HID 访问，仅有 CCID 的密钥也会参与。
    pub fn device_fingerprint_blocking() -> Option<String> {
        let hid = crate::hal::transport::fido::HidTransport::fingerprint();
        let ccid = crate::hal::transport::pcsc::fingerprint();
        match (hid, ccid) {
            (None, None) => None,
            (hid, ccid) => Some(format!(
                "hid:{}\nccid:{}",
                hid.unwrap_or_default(),
                ccid.unwrap_or_default()
            )),
        }
    }

    fn complete_status(
        mut status: FullDeviceStatus,
        keys: &[crate::hal::fido::SupportedKey],
    ) -> FullDeviceStatus {
        let Some(usb) = keys
            .iter()
            .find(|key| {
                key.serial == status.info.serial && key.firmware_type == status.firmware_type
            })
            .and_then(|key| key.usb_info.as_ref())
        else {
            return status;
        };
        if status.config.vid.is_empty()
            && status.config.pid.is_empty()
            && let (Some(vid), Some(pid)) = (usb.vid, usb.pid)
        {
            status.config.vid = format!("{vid:04X}");
            status.config.pid = format!("{pid:04X}");
        }
        if status.config.product_name.is_empty() {
            status.config.product_name.clone_from(&usb.product_name);
        }
        if status.info.manufacturer.is_none() {
            status.info.manufacturer.clone_from(&usb.manufacturer);
        }
        if status.info.bcd_device.is_none() {
            status.info.bcd_device = usb.release_number;
        }
        status
    }

    // ── 状态变更（后台工作完成后由 ViewModel 调用）────────

    /// 将新读取的 [`FreshDeviceState`] 推入仓库并发出 [`DeviceEvent::Updated`]。
    pub fn apply_fresh_state(&mut self, state: FreshDeviceState, cx: &mut Context<Self>) {
        let old_serial = self.status.as_ref().map(|s| s.info.serial.clone());
        self.device_changed = old_serial
            .as_ref()
            .map(|s| *s != state.status.info.serial)
            .unwrap_or(true);
        self.status = Some(state.status);
        self.led_status = state.led_status;
        self.management_apps = state.management_apps;
        self.fido_info = Self::get_fido_info_blocking().ok();
        cx.emit(DeviceEvent::Updated);
        cx.notify();
    }

    /// 从设备重新读取 FIDO 信息，并向订阅者发出 [`DeviceEvent::Updated`]。
    pub fn update_fido_info(&mut self, cx: &mut Context<Self>) {
        self.fido_info = Self::get_fido_info_blocking().ok();
        cx.emit(DeviceEvent::Updated);
        cx.notify();
    }

    // ── 轮询周期 ──────────────────────────────────────────────────────

    /// 启动后台热插拔监听器：当设备指纹变化时刷新仓库；该方法幂等。
    pub fn start_hotplug_watch(&mut self, cx: &mut Context<Self>) {
        if self.hotplug_watch.is_some() {
            return;
        }
        let weak = cx.entity().downgrade();
        self.hotplug_watch = Some(cx.spawn(async move |_, cx| {
            // 用初次刷新已反映的指纹作为起点，
            // 这样第一次轮询就不会重复读取已加载的设备。
            let mut last = cx
                .background_executor()
                .spawn(async { Self::device_fingerprint_blocking() })
                .await;
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(HOTPLUG_POLL_MS))
                    .await;
                let current = cx
                    .background_executor()
                    .spawn(async { Self::device_fingerprint_blocking() })
                    .await;
                if current == last {
                    continue;
                }
                // 在主线程上重新读取。若刷新/写入正在进行则跳过，
                // 并在下一次轮询重试（不要更新 `last`，否则会丢失变更）。
                // 当仓库（以及应用）已销毁时退出循环。
                let refreshed = weak.update(cx, |repo, cx| {
                    if repo.loading {
                        false
                    } else {
                        repo.refresh(cx);
                        true
                    }
                });
                match refreshed {
                    Ok(true) => last = current,
                    Ok(false) => {}
                    Err(_) => break,
                }
            }
        }));
    }

    /// 重新发现支持的密钥、读取当前设备并发出 `Updated`。
    pub fn refresh(&mut self, cx: &mut Context<Self>) {
        if self.loading {
            return;
        }

        self.begin_load();

        let old_serial = self.status.as_ref().map(|s| s.info.serial.clone());
        let discovered_keys = match crate::hal::fido::discover_supported_keys() {
            Ok(keys) => keys,
            Err(error) => {
                log::warn!("无法刷新支持密钥清单：{error}");
                self.connected_keys.clone()
            }
        };
        if discovered_keys != self.connected_keys {
            self.connected_keys = discovered_keys;
            self.inventory_revision = self.inventory_revision.wrapping_add(1);
        }

        if self
            .selected_key_serial
            .as_ref()
            .is_some_and(|serial| !self.connected_keys.iter().any(|key| &key.serial == serial))
        {
            self.selected_key_serial = None;
        }

        if self.selected_key_serial.is_none() && self.connected_keys.len() == 1 {
            self.selected_key_serial = self.connected_keys.first().map(|key| key.serial.clone());
        }

        crate::hal::transport::pcsc::set_active_device_serial(self.selected_key_serial.clone());

        if self.connected_keys.len() > 1 && self.selected_key_serial.is_none() {
            self.status = None;
            self.fido_info = None;
            self.led_status = None;
            self.management_apps = None;
            self.error = None;
            self.device_changed = old_serial.is_some();
            self.end_load();
            cx.emit(DeviceEvent::Updated);
            cx.notify();
            return;
        }

        match io::read_device_details() {
            Ok(status) => {
                self.device_changed = old_serial
                    .as_ref()
                    .map(|s| *s != status.info.serial)
                    .unwrap_or(true);
                self.status = Some(Self::complete_status(status.clone(), &self.connected_keys));

                match io::get_fido_info() {
                    Ok(fido) => self.fido_info = Some(fido),
                    Err(e) => {
                        log::error!("获取 FIDO 信息失败：{}", e);
                        self.fido_info = None;
                    }
                }

                if status.firmware_type == types::FirmwareType::RSKey {
                    self.led_status = io::read_led_config(status.method.clone()).ok();
                    self.management_apps = io::read_management_config(status.method.clone()).ok();
                } else {
                    self.led_status = None;
                    self.management_apps = None;
                }
            }
            Err(e) => {
                self.set_error(format!("{}", e));
                self.device_changed = false;
            }
        }

        self.end_load();
        cx.emit(DeviceEvent::Updated);
        cx.notify();
    }

    /// 选择当前已发现的某个支持密钥并刷新其状态。
    pub(crate) fn select_key(&mut self, serial: String, cx: &mut Context<Self>) {
        if !self.connected_keys.iter().any(|key| key.serial == serial) {
            return;
        }
        self.selected_key_serial = Some(serial.clone());
        crate::hal::transport::pcsc::set_active_device_serial(Some(serial));
        self.refresh(cx);
    }

    // ── 状态生命周期辅助方法 ────────────────────────────────────────────

    /// 将仓库标记为加载中。
    pub fn begin_load(&mut self) {
        self.loading = true;
        self.error = None;
    }

    /// 将仓库标记为加载完成。
    pub fn end_load(&mut self) {
        self.loading = false;
    }

    /// 为仓库设置错误状态。
    pub fn set_error(&mut self, error: String) {
        self.status = None;
        self.fido_info = None;
        self.led_status = None;
        self.management_apps = None;
        self.loading = false;
        self.error = Some(error);
    }
}

#[cfg(test)]
mod tests {
    use super::{DeviceMethod, DeviceRepo, FirmwareType, FullDeviceStatus, types};
    use crate::hal::{fido::SupportedKey, transport::usb::UsbDeviceInfo};

    fn status(serial: &str) -> FullDeviceStatus {
        FullDeviceStatus {
            info: types::DeviceInfo {
                serial: serial.into(),
                flash_used: None,
                flash_total: None,
                firmware_version: "5.8.0".into(),
                bcd_device: None,
                manufacturer: None,
                flash_files: None,
                flash_chip_size: None,
            },
            config: Default::default(),
            secure_boot: false,
            secure_lock: false,
            method: DeviceMethod::Rescue,
            firmware_type: FirmwareType::RSKey,
        }
    }

    fn key(serial: &str, vid: u16, pid: u16) -> SupportedKey {
        SupportedKey {
            serial: serial.into(),
            firmware_type: FirmwareType::RSKey,
            usb_info: Some(UsbDeviceInfo {
                vid: Some(vid),
                pid: Some(pid),
                product_name: format!("Key {serial}"),
                manufacturer: Some("RS-Key".into()),
                release_number: Some(0x0BF6),
            }),
        }
    }

    #[test]
    fn ccid_status_uses_descriptors_from_the_same_discovered_key() {
        let mut repo = DeviceRepo::new();
        repo.connected_keys = vec![
            key("other", 0x1050, 0x0407),
            key("selected", 0x1209, 0xF1D2),
        ];
        let status = DeviceRepo::complete_status(status("selected"), &repo.connected_keys);
        assert_eq!(
            (status.config.vid.as_str(), status.config.pid.as_str()),
            ("1209", "F1D2")
        );
        assert_eq!(status.config.product_name, "Key selected");
        assert_eq!(status.info.manufacturer.as_deref(), Some("RS-Key"));
        assert_eq!(status.info.bcd_device, Some(0x0BF6));
    }

    #[test]
    fn missing_inventory_does_not_borrow_another_keys_usb_identity() {
        let mut repo = DeviceRepo::new();
        repo.connected_keys = vec![key("other", 0x1050, 0x0407)];
        let status = DeviceRepo::complete_status(status("selected"), &repo.connected_keys);
        assert!(status.config.vid.is_empty());
        assert!(status.config.pid.is_empty());
        assert!(status.info.manufacturer.is_none());
    }

    #[test]
    fn current_ccid_metadata_and_phy_overrides_win_over_inventory() {
        let mut repo = DeviceRepo::new();
        repo.connected_keys = vec![key("selected", 0x1209, 0xF1D2)];
        let mut current = status("selected");
        current.config.vid = "1234".into();
        current.config.pid = "ABCD".into();
        current.config.product_name = "Custom key".into();
        current.info.manufacturer = Some("Custom manufacturer".into());
        current.info.bcd_device = Some(0x0BF7);
        assert_eq!(
            DeviceRepo::complete_status(current.clone(), &repo.connected_keys),
            current
        );
    }
}
