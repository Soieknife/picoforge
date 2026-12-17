//! 配置页面的视图模型——表单状态与保存逻辑。

use crate::hal::types::{AppConfig, RescueCurves};
use crate::ui::app::AppModels;
use crate::ui::components::dialog::PinPromptContent;
use crate::ui::components::{dialog, dialog::StatusContent};
use crate::ui::models::device::{
    AppConfigInput, DeviceEvent, DeviceMethod, DeviceRepo, FullDeviceStatus, LedStatusConfig,
};

use gpui_kit::component::input::InputState;
use gpui_kit::component::select::{SelectItem, SelectState};
use gpui_kit::component::slider::SliderState;
use gpui_kit::*;
use std::time::Duration;

/// 设备未上报 phy 覆盖值时的 LED 亮度滑块初始值；除非调整过，否则不会持久化。
const DEFAULT_BRIGHTNESS: u8 = 8;

/// 写入 PHY 配置后，等待 RS-Key 重新枚举，再读回确认状态。
const POST_WRITE_READ_ATTEMPTS: u32 = 20;
const POST_WRITE_READ_INTERVAL: Duration = Duration::from_millis(250);

/// 各类安全密钥的已知 USB 厂商/产品 ID 预设。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbIdentityPreset {
    Custom,
    RSKey,
    Generic,
    LibreKeys,
    PicoHsm,
    PicoFido,
    PicoOpenPgp,
    Pico,
    SoloKeys,
    NitroHsm,
    NitroFido2,
    NitroStart,
    NitroPro,
    NitroKey3,
    YubiKey5,
    YubiKeyNeo,
    YubiHsm2,
    Gnuk,
    GnuPg,
}

impl UsbIdentityPreset {
    pub fn details(&self) -> (SharedString, Option<&'static str>, Option<&'static str>) {
        match self {
            Self::Custom => ("自定义（手动输入）".into(), None, None),
            Self::RSKey => ("RS-Key (1209:F1D2)".into(), Some("1209"), Some("F1D2")),
            Self::Generic => ("通用（FEFF:FCFD）".into(), Some("FEFF"), Some("FCFD")),
            Self::LibreKeys => (
                "LibreKeys One (1D50:619B)".into(),
                Some("1D50"),
                Some("619B"),
            ),
            Self::PicoHsm => (
                "Pico Keys HSM (2E8A:10FD)".into(),
                Some("2E8A"),
                Some("10FD"),
            ),
            Self::PicoFido => (
                "Pico Keys Fido (2E8A:10FE)".into(),
                Some("2E8A"),
                Some("10FE"),
            ),
            Self::PicoOpenPgp => (
                "Pico Keys OpenPGP (2E8A:10FF)".into(),
                Some("2E8A"),
                Some("10FF"),
            ),
            Self::Pico => ("Pico (2E8A:0003)".into(), Some("2E8A"), Some("0003")),
            Self::SoloKeys => ("SoloKeys (0483:A2CA)".into(), Some("0483"), Some("A2CA")),
            Self::NitroHsm => ("NitroHSM (20A0:4230)".into(), Some("20A0"), Some("4230")),
            Self::NitroFido2 => ("NitroFIDO2 (20A0:42D4)".into(), Some("20A0"), Some("42D4")),
            Self::NitroStart => ("NitroStart (20A0:4211)".into(), Some("20A0"), Some("4211")),
            Self::NitroPro => ("NitroPro (20A0:4108)".into(), Some("20A0"), Some("4108")),
            Self::NitroKey3 => ("Nitrokey 3 (20A0:42B2)".into(), Some("20A0"), Some("42B2")),
            Self::YubiKey5 => ("YubiKey 5 (1050:0407)".into(), Some("1050"), Some("0407")),
            Self::YubiKeyNeo => ("YubiKey Neo (1050:0116)".into(), Some("1050"), Some("0116")),
            Self::YubiHsm2 => ("YubiHSM 2 (1050:0030)".into(), Some("1050"), Some("0030")),
            Self::Gnuk => ("Gnuk Token (234B:0000)".into(), Some("234B"), Some("0000")),
            Self::GnuPg => ("GnuPG (234B:0000)".into(), Some("234B"), Some("0000")),
        }
    }

    pub fn from_vid_pid(vid: &str, pid: &str) -> Self {
        let vid = vid.to_uppercase();
        let pid = pid.to_uppercase();

        match (vid.as_str(), pid.as_str()) {
            ("1209", "F1D2") => Self::RSKey,
            ("FEFF", "FCFD") => Self::Generic,
            ("1D50", "619B") => Self::LibreKeys,
            ("2E8A", "10FD") => Self::PicoHsm,
            ("2E8A", "10FE") => Self::PicoFido,
            ("2E8A", "10FF") => Self::PicoOpenPgp,
            ("2E8A", "0003") => Self::Pico,
            ("0483", "A2CA") => Self::SoloKeys,
            ("20A0", "4230") => Self::NitroHsm,
            ("20A0", "42D4") => Self::NitroFido2,
            ("20A0", "4211") => Self::NitroStart,
            ("20A0", "4108") => Self::NitroPro,
            ("20A0", "42B2") => Self::NitroKey3,
            ("1050", "0407") => Self::YubiKey5,
            ("1050", "0116") => Self::YubiKeyNeo,
            ("1050", "0030") => Self::YubiHsm2,
            ("234B", "0000") => Self::Gnuk,
            _ => Self::Custom,
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Custom,
            Self::RSKey,
            Self::Generic,
            Self::LibreKeys,
            Self::PicoHsm,
            Self::PicoFido,
            Self::PicoOpenPgp,
            Self::Pico,
            Self::SoloKeys,
            Self::NitroHsm,
            Self::NitroFido2,
            Self::NitroStart,
            Self::NitroPro,
            Self::NitroKey3,
            Self::YubiKey5,
            Self::YubiKeyNeo,
            Self::YubiHsm2,
            Self::Gnuk,
            Self::GnuPg,
        ]
    }
}

/// 设备支持的 LED 驱动器类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedDriverType {
    PicoGpio = 1,
    PimoroniRgb = 2,
    Ws2812Neopixel = 3,
    Esp32Neopixel = 5,
}

impl LedDriverType {
    pub fn label(&self) -> SharedString {
        match self {
            Self::PicoGpio => "Pico（标准 GPIO）".into(),
            Self::PimoroniRgb => "Pimoroni (RGB)".into(),
            Self::Ws2812Neopixel => "WS2812 (Neopixel)".into(),
            Self::Esp32Neopixel => "ESP32 Neopixel".into(),
        }
    }

    pub fn value(&self) -> u8 {
        *self as u8
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::PicoGpio,
            Self::PimoroniRgb,
            Self::Ws2812Neopixel,
            Self::Esp32Neopixel,
        ]
    }
}

/// LED 颜色顺序（RS-Key phy 标签 0x0D）。固件将任何非零值视为 GRB 面板的“交换红/绿”；0 为正常 RGB。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedColorOrder {
    Rgb,
    Grb,
}

impl LedColorOrder {
    pub fn label(&self) -> SharedString {
        match self {
            Self::Rgb => "RGB".into(),
            Self::Grb => "GRB（交换红/绿）".into(),
        }
    }

    pub fn value(&self) -> u8 {
        match self {
            Self::Rgb => 0,
            Self::Grb => 1,
        }
    }

    pub fn all() -> &'static [Self] {
        &[Self::Rgb, Self::Grb]
    }
}

#[derive(Clone, PartialEq)]
pub(super) struct VendorSelectOption {
    preset: UsbIdentityPreset,
    label: SharedString,
}

impl SelectItem for VendorSelectOption {
    type Value = UsbIdentityPreset;

    fn title(&self) -> SharedString {
        self.label.clone()
    }

    fn value(&self) -> &Self::Value {
        &self.preset
    }
}

#[derive(Clone, PartialEq)]
pub(super) struct DriverSelectOption {
    /// `None` 是“固件默认”哨兵值（第 0 行）；其后是真实驱动器。
    driver_type: Option<LedDriverType>,
    label: SharedString,
}

impl SelectItem for DriverSelectOption {
    type Value = Option<LedDriverType>;

    fn title(&self) -> SharedString {
        self.label.clone()
    }

    fn value(&self) -> &Self::Value {
        &self.driver_type
    }
}

#[derive(Clone, PartialEq)]
pub(super) struct OrderSelectOption {
    order: LedColorOrder,
    label: SharedString,
}

impl SelectItem for OrderSelectOption {
    type Value = LedColorOrder;

    fn title(&self) -> SharedString {
        self.label.clone()
    }

    fn value(&self) -> &Self::Value {
        &self.order
    }
}

pub(super) enum StatusDialogHandle {
    Pin(WeakEntity<PinPromptContent>),
    Status(WeakEntity<StatusContent>),
}

/// 配置页面的表单状态、输入绑定与保存逻辑。
pub struct ConfigViewModel {
    pub(super) device: Entity<DeviceRepo>,
    pub(super) vendor_select: Entity<SelectState<Vec<VendorSelectOption>>>,
    pub(super) vid_input: Entity<InputState>,
    pub(super) pid_input: Entity<InputState>,
    pub(super) product_name_input: Entity<InputState>,
    pub(super) manufacturer_input: Entity<InputState>,
    pub(super) led_gpio_input: Entity<InputState>,
    pub(super) led_driver_select: Entity<SelectState<Vec<DriverSelectOption>>>,
    pub(super) led_order_select: Entity<SelectState<Vec<OrderSelectOption>>>,
    pub(super) led_brightness_slider: Entity<SliderState>,
    pub(super) led_dimmable: bool,
    pub(super) led_steady: bool,
    pub(super) touch_timeout_input: Entity<InputState>,
    pub(super) power_cycle: bool,
    pub(super) loading: bool,
    pub(super) is_custom_vendor: bool,

    // RS-Key 专用状态
    pub(super) led_status_steady: bool,
    pub(super) led_status_colors: [u8; 4],
    pub(super) led_status_brightness: [u8; 4],
    pub(super) usb_apps_supported: u16,
    pub(super) usb_apps_enabled: u16,
    pub(super) enabled_usb_itf: Option<u8>,

    // 曲线开关——由 raw_curves_mask 初始化，保存时重新构建为掩码。
    pub(super) curve_p256: bool,
    pub(super) curve_p384: bool,
    pub(super) curve_p521: bool,
    pub(super) curve_secp256k1: bool,
    pub(super) curve_bp256: bool,
    pub(super) curve_bp384: bool,
    pub(super) curve_bp512: bool,
    pub(super) curve_ed25519: bool,
    pub(super) curve_ed448: bool,
    pub(super) curve_x25519: bool,
    pub(super) curve_x448: bool,

    pub(super) _task: Option<Task<()>>,
}

impl ConfigViewModel {
    pub fn new(window: &mut Window, cx: &mut Context<Self>, models: &AppModels) -> Self {
        let device = models.device.clone();
        cx.subscribe_in(&device, window, |this, _, _: &DeviceEvent, window, cx| {
            this.sync_from_device(window, cx);
        })
        .detach();

        let device_read = device.read(cx);
        let config = device_read.status.as_ref().map(|s| &s.config);
        let is_rskey = device_read
            .status
            .as_ref()
            .map(|s| s.firmware_type == crate::ui::models::device::FirmwareType::RSKey)
            .unwrap_or(false);

        let current_vid: SharedString = config
            .map(|c| c.vid.clone().into())
            .unwrap_or_else(|| "CAFE".into());
        let current_pid: SharedString = config
            .map(|c| c.pid.clone().into())
            .unwrap_or_else(|| "4242".into());
        let current_product_name: SharedString = config
            .map(|c| c.product_name.clone().into())
            .unwrap_or_else(|| "我的密钥".into());
        // 没有 phy 覆盖值时留空——此时该字段表示“使用由 VID 推导的默认值”，
        // 且保存时不会写回。
        let current_manufacturer: SharedString = config
            .map(|c| c.manufacturer_name.clone().into())
            .unwrap_or_default();
        // `None`（无 phy 覆盖值）→ 空白输入，表示“固件默认”，
        // 而不是虚假的 "0"，且保存时不会写回。
        let current_led_gpio: SharedString = config
            .and_then(|c| c.led_gpio)
            .map(|g| g.to_string().into())
            .unwrap_or_default();
        let current_touch_timeout: SharedString = config
            .and_then(|c| c.touch_timeout)
            .map(|t| t.to_string().into())
            .unwrap_or_default();
        let current_brightness = config
            .and_then(|c| c.led_brightness)
            .map(|b| b as f32)
            .unwrap_or(DEFAULT_BRIGHTNESS as f32);

        let led_dimmable = config.map(|c| c.led_dimmable).unwrap_or(true);
        let led_steady = config.map(|c| c.led_steady).unwrap_or(false);
        let power_cycle = config.map(|c| c.power_cycle_on_reset).unwrap_or(false);
        let enabled_usb_itf = config.and_then(|c| c.enabled_usb_itf);
        let curves = config
            .and_then(|c| c.raw_curves_mask)
            .map(RescueCurves::from_bits_truncate)
            .unwrap_or(RescueCurves::empty());
        let current_led_driver = config.and_then(|c| c.led_driver);
        let current_led_order = config.and_then(|c| c.led_order);

        // 设备上报的有效值（CONFIG_READ 键 2）——用作占位符 / 驱动器默认标签，
        // 这样未设置的字段会显示真实值，而不是光秃秃的“固件默认”。
        // 在此计算为自有的字符串，使 `config` 对 `cx` 的借用
        // 在创建 `cx.new` 控件之前结束。
        let led_gpio_placeholder = config
            .and_then(|c| c.effective_led_gpio)
            .map(|g| format!("固件默认（GPIO {g}）"))
            .unwrap_or_else(|| "固件默认".to_string());
        let touch_placeholder = config
            .and_then(|c| c.effective_touch_timeout)
            .map(|t| format!("固件默认（{t}s）"))
            .unwrap_or_else(|| "固件默认（30s）".to_string());
        let default_driver_label = config
            .and_then(|c| c.effective_led_driver)
            .and_then(|d| {
                LedDriverType::all()
                    .iter()
                    .find(|x| x.value() == d)
                    .map(|x| format!("固件默认 —— {}", x.label()))
            })
            .unwrap_or_else(|| "固件默认".to_string());

        let mut led_status_steady = false;
        let mut led_status_colors = [0; 4];
        let mut led_status_brightness = [0; 4];
        if let Some(led) = &device_read.led_status {
            led_status_steady = led.steady;
            for i in 0..4 {
                led_status_colors[i] = led.statuses[i].0;
                led_status_brightness[i] = led.statuses[i].1;
            }
        }

        let mut usb_apps_supported = 0;
        let mut usb_apps_enabled = 0;
        if let Some(apps) = &device_read.management_apps {
            usb_apps_supported = apps.usb_supported;
            usb_apps_enabled = apps.usb_enabled;
        }

        let vendors: Vec<VendorSelectOption> = UsbIdentityPreset::all()
            .iter()
            .map(|preset| {
                let (label, _, _) = preset.details();
                VendorSelectOption {
                    preset: *preset,
                    label,
                }
            })
            .collect();

        // 第 0 行是“固件默认”哨兵值，这样未配置过的 phy（led_driver = None）
        // 不会伪装成显式选择的 GPIO 驱动器——并且显式选择任何真实驱动器
        // 都会与该行不同，从而被写入。
        let mut drivers = vec![DriverSelectOption {
            driver_type: None,
            label: default_driver_label.into(),
        }];
        drivers.extend(
            LedDriverType::all()
                .iter()
                // RS-Key 固件仅实例化驱动器 1..=3（gpio / pimoroni / ws2812）；
                // ESP32 (5) 属于其他 MCU，会被静默忽略，因此不提供该选项。
                // 保留的驱动器是 `all()` 的前缀，因此 `driver_row` /
                // `apply_changes` 计算出的行索引仍然对齐。
                .filter(|driver| !is_rskey || driver.value() <= 3)
                .map(|driver| DriverSelectOption {
                    driver_type: Some(*driver),
                    label: driver.label(),
                }),
        );

        let orders: Vec<OrderSelectOption> = LedColorOrder::all()
            .iter()
            .map(|order| OrderSelectOption {
                order: *order,
                label: order.label(),
            })
            .collect();

        let initial_preset = UsbIdentityPreset::from_vid_pid(&current_vid, &current_pid);
        let is_custom_vendor = initial_preset == UsbIdentityPreset::Custom;

        let initial_vendor_idx = UsbIdentityPreset::all()
            .iter()
            .position(|p| *p == initial_preset)
            .unwrap_or(0);

        let vendor_select = cx.new(|cx| {
            SelectState::new(
                vendors,
                Some(gpui_kit::component::IndexPath::default().row(initial_vendor_idx)),
                window,
                cx,
            )
        });

        let vid_input = cx.new(|cx| InputState::new(window, cx).default_value(current_vid.clone()));
        let pid_input = cx.new(|cx| InputState::new(window, cx).default_value(current_pid.clone()));
        let product_name_input =
            cx.new(|cx| InputState::new(window, cx).default_value(current_product_name.clone()));
        let manufacturer_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("由 VID 推导的默认值")
                .default_value(current_manufacturer.clone())
        });

        let led_gpio_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(led_gpio_placeholder)
                .default_value(current_led_gpio.clone())
        });

        let initial_driver_idx = Self::driver_row(current_led_driver);

        let led_driver_select = cx.new(|cx| {
            SelectState::new(
                drivers,
                Some(gpui_kit::component::IndexPath::default().row(initial_driver_idx)),
                window,
                cx,
            )
        });

        // 固件将颜色顺序折叠为布尔值，因此将 None/0 映射为 RGB（第 0 行），
        // 任何非零值映射为 GRB（第 1 行）。
        let initial_order_idx = usize::from(current_led_order.unwrap_or(0) != 0);
        let led_order_select = cx.new(|cx| {
            SelectState::new(
                orders,
                Some(gpui_kit::component::IndexPath::default().row(initial_order_idx)),
                window,
                cx,
            )
        });

        cx.subscribe_in(
            &vendor_select,
            window,
            |this: &mut Self, _, event, window, cx| {
                if let gpui_kit::component::select::SelectEvent::Confirm(Some(preset)) = event {
                    let (_, vid_opt, pid_opt) = preset.details();

                    if let (Some(vid), Some(pid)) = (vid_opt, pid_opt) {
                        this.is_custom_vendor = false;
                        this.vid_input
                            .update(cx, |input, cx| input.set_value(vid, window, cx));
                        this.pid_input
                            .update(cx, |input, cx| input.set_value(pid, window, cx));
                    } else {
                        this.is_custom_vendor = true;
                    }
                    cx.notify();
                }
            },
        )
        .detach();

        let led_brightness_slider = cx.new(|_| {
            SliderState::new()
                .min(0.0)
                .max(15.0)
                .step(1.0)
                .default_value(current_brightness)
        });

        let touch_timeout_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(touch_placeholder)
                .default_value(current_touch_timeout.clone())
        });

        Self {
            device,
            vendor_select,
            vid_input,
            pid_input,
            product_name_input,
            manufacturer_input,
            led_gpio_input,
            led_driver_select,
            led_order_select,
            led_brightness_slider,
            led_dimmable,
            led_steady,
            touch_timeout_input,
            power_cycle,
            curve_p256: curves.contains(RescueCurves::SECP256R1),
            curve_p384: curves.contains(RescueCurves::SECP384R1),
            curve_p521: curves.contains(RescueCurves::SECP521R1),
            curve_secp256k1: curves.contains(RescueCurves::SECP256K1),
            curve_bp256: curves.contains(RescueCurves::BP256R1),
            curve_bp384: curves.contains(RescueCurves::BP384R1),
            curve_bp512: curves.contains(RescueCurves::BP512R1),
            curve_ed25519: curves.contains(RescueCurves::ED25519),
            curve_ed448: curves.contains(RescueCurves::ED448),
            curve_x25519: curves.contains(RescueCurves::CURVE25519),
            curve_x448: curves.contains(RescueCurves::CURVE448),
            loading: false,
            is_custom_vendor,
            led_status_steady,
            led_status_colors,
            led_status_brightness,
            usb_apps_supported,
            usb_apps_enabled,
            enabled_usb_itf,
            _task: None,
        }
    }

    // TODO: 重构为参数结构体，以移除这处 clippy 豁免
    #[allow(clippy::too_many_arguments)]
    pub(super) fn write_config_to_device(
        &mut self,
        phy: Option<AppConfigInput>,
        led: Option<LedStatusConfig>,
        apps: Option<u16>,
        method: DeviceMethod,
        pin: Option<String>,
        dialog_handle: StatusDialogHandle,
        cx: &mut Context<Self>,
    ) {
        let expected_serial = self
            .device
            .read(cx)
            .status
            .as_ref()
            .map(|s| s.info.serial.clone());

        self.loading = true;
        cx.notify();

        let weak_self = cx.entity().downgrade();
        let method_clone = method.clone();

        self._task = Some(cx.spawn(async move |_, cx| {
            let serial_check = expected_serial.clone();
            let device_still_matches = cx
                .background_executor()
                .spawn(async move {
                    let current = DeviceRepo::read_device_serial_blocking();
                    match (serial_check, current) {
                        (Some(expected), Some(current)) => expected == current,
                        (None, _) => true,
                        _ => false,
                    }
                })
                .await;

            if !device_still_matches {
                let _ = weak_self.update(cx, |this, cx| {
                    this.loading = false;
                    this.device.update(cx, |repo, repo_cx| {
                        repo.refresh(repo_cx);
                    });
                    let err_msg = "写入完成前设备已变更。请刷新后重试。".to_string();
                    match &dialog_handle {
                        StatusDialogHandle::Pin(dh) => {
                            let _ = dh.update(cx, |d, cx| d.set_error(err_msg, cx));
                        }
                        StatusDialogHandle::Status(dh) => {
                            let _ = dh.update(cx, |d, cx| d.set_error(err_msg, cx));
                        }
                    }
                    cx.notify();
                });
                return;
            }

            let dialog = dialog_handle;

            // 提示用户按下按钮——RS-Key 固件在 FIDO 和救援两条路径上
            // 写入配置时都要求用户在场确认。
            cx.update(|cx| {
                let msg = if method_clone == DeviceMethod::Fido {
                    "正在应用配置……如果设备闪烁，请触摸设备。"
                } else {
                    "正在应用配置……请按下设备按钮以确认。"
                };
                match &dialog {
                    StatusDialogHandle::Pin(dh) => {
                        let _ = dh.update(cx, |d, cx| {
                            d.set_loading_msg(msg, cx);
                        });
                    }
                    StatusDialogHandle::Status(dh) => {
                        let _ = dh.update(cx, |d, cx| {
                            d.set_loading(msg, cx);
                        });
                    }
                }
            });

            let result = cx
                .background_executor()
                .spawn(async move {
                    DeviceRepo::write_all_config_blocking(method_clone, phy, led, apps, pin)
                })
                .await;

            let dialog_handle = dialog;

            // 写入 PHY 配置会使 RS-Key 固件自行热重启并重新枚举，
            // 因此设备会短暂从 USB 总线上消失。重试读取确认状态直到它重新出现，
            // 而不是与掉线竞速并静默丢弃刷新结果。
            let fresh_state = if result.is_ok() {
                let mut state = None;
                for _ in 0..POST_WRITE_READ_ATTEMPTS {
                    if let Some(s) = cx
                        .background_executor()
                        .spawn(async { DeviceRepo::read_device_state_blocking().ok() })
                        .await
                    {
                        state = Some(s);
                        break;
                    }
                    cx.background_executor().timer(POST_WRITE_READ_INTERVAL).await;
                }
                state
            } else {
                None
            };

            let _ = weak_self.update(cx, |this, cx| {
                this.loading = false;

                match result {
                    Ok(msg) => {
                        log::info!("成功：{}", msg);

                        if let Some(fs) = &fresh_state {
                            let serial_matches = expected_serial.as_deref()
                                == Some(fs.status.info.serial.as_str());

                            if serial_matches {
                                log::info!(
                                    "已刷新设备状态。LED 常亮：{}",
                                    fs.status.config.led_steady
                                );

                                let config = &fs.status.config;
                                this.led_dimmable = config.led_dimmable;
                                this.led_steady = config.led_steady;
                                this.power_cycle = config.power_cycle_on_reset;
                                Self::sync_curve_toggles(this, Some(config));

                                this.device.update(cx, |repo, repo_cx| {
                                    repo.apply_fresh_state(fs.clone(), repo_cx);
                                });
                            } else {
                                log::warn!("配置写入期间设备发生变更，正在丢弃过期状态");
                            }
                        }

                        match &dialog_handle {
                            StatusDialogHandle::Pin(dh) => {
                                let _ = dh.update(cx, |d, cx| {
                                    d.set_success(
                                        "配置已成功应用。".to_string(),
                                        cx,
                                    );
                                });
                            }
                            StatusDialogHandle::Status(dh) => {
                                let _ = dh.update(cx, |d, cx| {
                                    d.set_success(
                                        "配置已成功应用。".to_string(),
                                        cx,
                                    );
                                });
                            }
                        }
                    }
                    Err(e) => {
                        log::error!("保存配置出错：{}", e);

                        let mut err_msg = format!("应用配置失败：{}", e);

                        if method == DeviceMethod::Fido && err_msg.contains("0x3E") {
                            err_msg = "设备固件不支持在仅 fido 通信模式下进行配置。\n请查看排障指南以解决此问题".to_string();
                        } else if method == DeviceMethod::Fido && err_msg.contains("0x27") {
                            err_msg = "配置被拒绝（状态：0x27）。这通常表示操作等待您触摸设备按钮时超时，或者 PIN 令牌被拒绝。".to_string();
                        }

                        match &dialog_handle {
                            StatusDialogHandle::Pin(dh) => {
                                let _ = dh.update(cx, |d, cx| {
                                    d.set_error(err_msg, cx);
                                });
                            }
                            StatusDialogHandle::Status(dh) => {
                                let _ = dh.update(cx, |d, cx| {
                                    d.set_error(err_msg, cx);
                                });
                            }
                        }
                    }
                }

                cx.notify();
            });
        }));
    }

    fn open_pin_dialog(
        &mut self,
        phy: Option<AppConfigInput>,
        led: Option<LedStatusConfig>,
        apps: Option<u16>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let view_handle = cx.entity().downgrade();

        dialog::open_pin_prompt(
            "需要身份验证",
            "请输入设备 PIN 以应用更改。",
            "输入 FIDO PIN",
            None,
            "确认",
            window,
            cx,
            move |pin, dialog_handle, cx| {
                let _ = view_handle.update(cx, |this, cx| {
                    this.write_config_to_device(
                        phy.clone(),
                        led.clone(),
                        apps,
                        DeviceMethod::Fido,
                        Some(pin),
                        StatusDialogHandle::Pin(dialog_handle),
                        cx,
                    );
                });
            },
        );
    }

    pub(super) fn apply_changes(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let device = self.device.read(cx);
        let Some(status) = &device.status else { return };

        let current_vid = status.config.vid.clone();
        let current_pid = status.config.pid.clone();
        let current_product_name = status.config.product_name.clone();
        let current_manufacturer = status.config.manufacturer_name.clone();
        let current_led = device.led_status.clone();
        let current_apps_enabled = device.management_apps.as_ref().map(|a| a.usb_enabled);
        let current_led_gpio = status.config.led_gpio;
        let current_led_driver = status.config.led_driver;
        let current_led_brightness = status.config.led_brightness;
        let current_touch_timeout = status.config.touch_timeout;
        let current_led_dimmable = status.config.led_dimmable;
        let current_led_steady = status.config.led_steady;
        let current_power_cycle = status.config.power_cycle_on_reset;
        let current_enabled_usb_itf = status.config.enabled_usb_itf;
        let raw_curves_mask = status.config.raw_curves_mask;
        let current_led_order = status.config.led_order;
        let led_num = status.config.led_num;
        let method = status.method.clone();
        let is_rskey = status.firmware_type == crate::ui::models::device::FirmwareType::RSKey;

        let mut has_changes = false;

        let vid = self.vid_input.read(cx).text().to_string();
        if vid != current_vid {
            has_changes = true;
        }

        let pid = self.pid_input.read(cx).text().to_string();
        if pid != current_pid {
            has_changes = true;
        }

        let product_name = self.product_name_input.read(cx).text().to_string();
        if product_name != current_product_name {
            has_changes = true;
        }

        let manufacturer_name = self.manufacturer_input.read(cx).text().to_string();
        if manufacturer_name != current_manufacturer {
            has_changes = true;
        }

        // LED GPIO：留空输入表示“不使用 phy 覆盖值”（固件默认），不会写入；
        // 只有用户输入了值才会写入。
        let led_gpio_str = self.led_gpio_input.read(cx).text().to_string();
        let trimmed_gpio = led_gpio_str.trim();
        let final_led_gpio = if trimmed_gpio.is_empty() {
            None
        } else {
            trimmed_gpio.parse::<u8>().ok().or(current_led_gpio)
        };
        if final_led_gpio != current_led_gpio {
            has_changes = true;
        }

        // LED 驱动器：第 0 行是“固件默认值”哨兵值（led_driver = None）；
        // 其后是真实驱动器。未移动的选择框会停留在设备对应的行上，因此
        // 未配置过的 phy 不会被覆盖——而显式选择任何真实驱动器（包括 GPIO）
        // 都与哨兵行不同，会被写入。
        let init_driver_idx = Self::driver_row(current_led_driver);
        let sel_driver_idx = self
            .led_driver_select
            .read(cx)
            .selected_index(cx)
            .map(|p| p.row)
            .unwrap_or(init_driver_idx);
        let final_led_driver = if sel_driver_idx == 0 {
            None
        } else {
            LedDriverType::all()
                .get(sel_driver_idx - 1)
                .map(|d| d.value())
        };
        if final_led_driver != current_led_driver {
            has_changes = true;
        }

        // LED 颜色顺序：未改动的选择框会保留设备的值；
        // 固件将任何非零值视为 GRB，因此按 RGB(0)/GRB(1) 映射。
        let init_order_idx = usize::from(current_led_order.unwrap_or(0) != 0);
        let sel_order_idx = self
            .led_order_select
            .read(cx)
            .selected_index(cx)
            .map(|p| p.row)
            .unwrap_or(init_order_idx);
        let final_led_order = if sel_order_idx != init_order_idx {
            LedColorOrder::all().get(sel_order_idx).map(|o| o.value())
        } else {
            current_led_order
        };
        if final_led_order != current_led_order {
            has_changes = true;
        }

        // LED 亮度：未移动的滑块会保留设备的值
        // （None = 固件默认），而不是写入其占位符位置。
        let init_brightness = current_led_brightness.unwrap_or(DEFAULT_BRIGHTNESS);
        let slider_brightness = self.led_brightness_slider.read(cx).value().start() as u8;
        let final_led_brightness = if slider_brightness != init_brightness {
            Some(slider_brightness)
        } else {
            current_led_brightness
        };
        if final_led_brightness != current_led_brightness {
            has_changes = true;
        }

        // 触摸超时：留空输入 = “固件默认”（不写入覆盖值）。
        // 固件侧的 `0` 也表示 30 秒默认值，因此留空是诚实的表达。
        let touch_timeout_str = self.touch_timeout_input.read(cx).text().to_string();
        let trimmed_tt = touch_timeout_str.trim();
        let final_touch_timeout = if trimmed_tt.is_empty() {
            None
        } else {
            trimmed_tt.parse::<u8>().ok().or(current_touch_timeout)
        };
        if final_touch_timeout != current_touch_timeout {
            has_changes = true;
        }

        if (self.led_dimmable != current_led_dimmable)
            || (self.led_steady != current_led_steady)
            || (self.power_cycle != current_power_cycle)
        {
            has_changes = true;
        }

        // RS-Key 会忽略 phy 的 ENABLED_CURVES 标签（其曲线卡片被隐藏），
        // 因此保留设备的掩码，而不是从隐藏的开关重建它——
        // 否则“应用更改”会写入一个无意义的曲线标签。
        let (has_curve_changes, built_curves_mask) = if is_rskey {
            (false, raw_curves_mask)
        } else {
            let new_curves_mask = Self::curves_mask_from_toggles(self);
            let changed = Some(new_curves_mask) != raw_curves_mask
                || (raw_curves_mask.is_none() && new_curves_mask != 0);
            (
                changed,
                if changed {
                    Some(new_curves_mask)
                } else {
                    raw_curves_mask
                },
            )
        };
        if has_curve_changes {
            has_changes = true;
        }

        let mut final_enabled_usb_itf = current_enabled_usb_itf;
        if self.enabled_usb_itf != current_enabled_usb_itf {
            has_changes = true;
            final_enabled_usb_itf = self.enabled_usb_itf;
        }

        let changes = AppConfigInput {
            vid: Some(vid),
            pid: Some(pid),
            product_name: Some(product_name),
            manufacturer_name: Some(manufacturer_name),
            led_gpio: final_led_gpio,
            led_brightness: final_led_brightness,
            touch_timeout: final_touch_timeout,
            led_driver: final_led_driver,
            led_dimmable: Some(self.led_dimmable),
            power_cycle_on_reset: Some(self.power_cycle),
            led_steady: Some(self.led_steady),
            enable_secp256k1: None,
            raw_curves_mask: built_curves_mask,
            led_order: final_led_order,
            enabled_usb_itf: final_enabled_usb_itf,
            led_num,
        };

        // 状态 LED 颜色和 USB 应用卡片会写入各自的设备目标
        // （EF_LED_CONF / 管理掩码）；将它们合并到这一次保存中，
        // 这样页面只有单一的“应用”操作，而不是各卡片按钮混杂。
        let led_changed = match &current_led {
            Some(led) => {
                led.steady != self.led_status_steady
                    || (0..4).any(|i| {
                        led.statuses[i]
                            != (self.led_status_colors[i], self.led_status_brightness[i])
                    })
            }
            None => false,
        };
        let apps_changed = current_apps_enabled.is_some_and(|e| e != self.usb_apps_enabled);

        if !has_changes && !led_changed && !apps_changed {
            log::info!("未检测到更改");
            return;
        }

        let phy = has_changes.then_some(changes);
        let led = led_changed.then(|| LedStatusConfig {
            steady: self.led_status_steady,
            statuses: [
                (self.led_status_colors[0], self.led_status_brightness[0]),
                (self.led_status_colors[1], self.led_status_brightness[1]),
                (self.led_status_colors[2], self.led_status_brightness[2]),
                (self.led_status_colors[3], self.led_status_brightness[3]),
            ],
        });
        let apps = apps_changed.then_some(self.usb_apps_enabled);

        if method == DeviceMethod::Fido {
            if Self::status_supports_legacy_fido_config(status) || is_rskey {
                self.open_pin_dialog(phy, led, apps, window, cx);
            } else {
                let handle = dialog::open_status_dialog("配置需要救援模式", window, cx);
                self.write_config_to_device(
                    phy,
                    led,
                    apps,
                    method,
                    None,
                    StatusDialogHandle::Status(handle),
                    cx,
                );
            }
        } else {
            let handle = dialog::open_status_dialog("正在应用配置", window, cx);
            self.write_config_to_device(
                phy,
                led,
                apps,
                method,
                None,
                StatusDialogHandle::Status(handle),
                cx,
            );
        }
    }

    /// 为 phy 的 `led_driver` 值选择对应的行；第 0 行是固件默认值（`None`）哨兵。
    fn driver_row(current: Option<u8>) -> usize {
        match current {
            Some(v) => LedDriverType::all()
                .iter()
                .position(|d| d.value() == v)
                .map(|i| i + 1)
                .unwrap_or(0),
            None => 0,
        }
    }

    /// 根据当前开关状态构建曲线位掩码。
    fn curves_mask_from_toggles(&self) -> u32 {
        let mut mask = RescueCurves::empty();
        mask.set(RescueCurves::SECP256R1, self.curve_p256);
        mask.set(RescueCurves::SECP384R1, self.curve_p384);
        mask.set(RescueCurves::SECP521R1, self.curve_p521);
        mask.set(RescueCurves::SECP256K1, self.curve_secp256k1);
        mask.set(RescueCurves::BP256R1, self.curve_bp256);
        mask.set(RescueCurves::BP384R1, self.curve_bp384);
        mask.set(RescueCurves::BP512R1, self.curve_bp512);
        mask.set(RescueCurves::ED25519, self.curve_ed25519);
        mask.set(RescueCurves::ED448, self.curve_ed448);
        mask.set(RescueCurves::CURVE25519, self.curve_x25519);
        mask.set(RescueCurves::CURVE448, self.curve_x448);
        mask.bits()
    }

    /// 从设备配置同步所有曲线开关字段。
    fn sync_curve_toggles(&mut self, config: Option<&AppConfig>) {
        let curves = config
            .and_then(|c| c.raw_curves_mask)
            .map(RescueCurves::from_bits_truncate)
            .unwrap_or(RescueCurves::empty());
        self.curve_p256 = curves.contains(RescueCurves::SECP256R1);
        self.curve_p384 = curves.contains(RescueCurves::SECP384R1);
        self.curve_p521 = curves.contains(RescueCurves::SECP521R1);
        self.curve_secp256k1 = curves.contains(RescueCurves::SECP256K1);
        self.curve_bp256 = curves.contains(RescueCurves::BP256R1);
        self.curve_bp384 = curves.contains(RescueCurves::BP384R1);
        self.curve_bp512 = curves.contains(RescueCurves::BP512R1);
        self.curve_ed25519 = curves.contains(RescueCurves::ED25519);
        self.curve_ed448 = curves.contains(RescueCurves::ED448);
        self.curve_x25519 = curves.contains(RescueCurves::CURVE25519);
        self.curve_x448 = curves.contains(RescueCurves::CURVE448);
    }

    pub(super) fn status_supports_legacy_fido_config(status: &FullDeviceStatus) -> bool {
        status.method == DeviceMethod::Fido
            && DeviceRepo::firmware_supports_legacy_fido_config(
                &status.firmware_type,
                &status.info.firmware_version,
            )
    }

    #[allow(dead_code)]
    pub fn sync_from_device(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let device = self.device.read(cx);
        let config = device.status.as_ref().map(|s| &s.config);

        let new_vid = config
            .map(|c| c.vid.clone())
            .unwrap_or_else(|| "CAFE".into());
        let new_pid = config
            .map(|c| c.pid.clone())
            .unwrap_or_else(|| "4242".into());
        let new_product = config
            .map(|c| c.product_name.clone())
            .unwrap_or_else(|| "我的密钥".into());
        let new_gpio = config
            .and_then(|c| c.led_gpio)
            .map(|g| g.to_string())
            .unwrap_or_default();
        let new_timeout = config
            .and_then(|c| c.touch_timeout)
            .map(|t| t.to_string())
            .unwrap_or_default();

        self.led_dimmable = config.map(|c| c.led_dimmable).unwrap_or(true);
        self.led_steady = config.map(|c| c.led_steady).unwrap_or(false);
        self.power_cycle = config.map(|c| c.power_cycle_on_reset).unwrap_or(false);
        Self::sync_curve_toggles(self, config);

        let brightness = config
            .and_then(|c| c.led_brightness)
            .map(|b| b as f32)
            .unwrap_or(DEFAULT_BRIGHTNESS as f32);

        if let Some(led) = &device.led_status {
            self.led_status_steady = led.steady;
            for i in 0..4 {
                self.led_status_colors[i] = led.statuses[i].0;
                self.led_status_brightness[i] = led.statuses[i].1;
            }
        }

        if let Some(apps) = &device.management_apps {
            self.usb_apps_supported = apps.usb_supported;
            self.usb_apps_enabled = apps.usb_enabled;
        }

        self.enabled_usb_itf = config.and_then(|c| c.enabled_usb_itf);

        // 在 `config` 仍被借用时解析选择框的行——下面所有的
        // `.update()` 调用都需要可变地借用 `cx`，因此任何 config 读取都不能比它们活得更久。
        let new_driver_idx = Self::driver_row(config.and_then(|c| c.led_driver));
        let new_order_idx = usize::from(config.and_then(|c| c.led_order).unwrap_or(0) != 0);

        let preset = UsbIdentityPreset::from_vid_pid(&new_vid, &new_pid);
        self.is_custom_vendor = preset == UsbIdentityPreset::Custom;
        let preset_idx = UsbIdentityPreset::all()
            .iter()
            .position(|p| *p == preset)
            .unwrap_or(0);
        self.vendor_select.update(cx, |select, cx| {
            select.set_selected_index(
                Some(gpui_kit::component::IndexPath::default().row(preset_idx)),
                window,
                cx,
            );
        });

        self.vid_input
            .update(cx, |input, cx| input.set_value(new_vid, window, cx));
        self.pid_input
            .update(cx, |input, cx| input.set_value(new_pid, window, cx));
        self.product_name_input
            .update(cx, |input, cx| input.set_value(new_product, window, cx));
        self.led_gpio_input
            .update(cx, |input, cx| input.set_value(new_gpio, window, cx));
        self.touch_timeout_input
            .update(cx, |input, cx| input.set_value(new_timeout, window, cx));
        self.led_brightness_slider
            .update(cx, |slider, cx| slider.set_value(brightness, window, cx));

        self.led_driver_select.update(cx, |select, cx| {
            select.set_selected_index(
                Some(gpui_kit::component::IndexPath::default().row(new_driver_idx)),
                window,
                cx,
            );
        });

        self.led_order_select.update(cx, |select, cx| {
            select.set_selected_index(
                Some(gpui_kit::component::IndexPath::default().row(new_order_idx)),
                window,
                cx,
            );
        });

        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::{ConfigViewModel, UsbIdentityPreset};

    #[test]
    fn rskey_default_identity_is_selectable_and_round_trips() {
        let preset = UsbIdentityPreset::from_vid_pid("1209", "F1D2");
        assert_ne!(preset, UsbIdentityPreset::Custom);
        assert!(UsbIdentityPreset::all().contains(&preset));
        assert_eq!(
            preset.details(),
            ("RS-Key (1209:F1D2)".into(), Some("1209"), Some("F1D2"))
        );
        assert_eq!(UsbIdentityPreset::from_vid_pid("1209", "f1d2"), preset);
    }

    #[test]
    fn driver_row_maps_none_to_sentinel_and_drivers_after() {
        // 未配置过的 phy（led_driver = None）会选择第 0 行的“固件默认值”哨兵——
        // 因此显式选择任何真实驱动器都与之不同，会被写入
        // （这是针对默认使用 ws2812 的板子上 GPIO 无法选到的问题的修复）。
        assert_eq!(ConfigViewModel::driver_row(None), 0);
        // 真实驱动器按 LedDriverType::all() 的顺序排列，位于哨兵行之后。
        assert_eq!(ConfigViewModel::driver_row(Some(1)), 1); // PicoGpio
        assert_eq!(ConfigViewModel::driver_row(Some(2)), 2); // PimoroniRgb
        assert_eq!(ConfigViewModel::driver_row(Some(3)), 3); // Ws2812Neopixel
        assert_eq!(ConfigViewModel::driver_row(Some(5)), 4); // Esp32Neopixel
        // 无法识别的值会回退到哨兵行，绝不会得到虚假的索引。
        assert_eq!(ConfigViewModel::driver_row(Some(99)), 0);
    }
}
