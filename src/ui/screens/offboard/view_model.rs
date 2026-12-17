//! 注销界面的视图模型 —— 引导式全设备擦除 + 签名回执。

use crate::ui::app::AppModels;
use crate::ui::components::applet_gate::AppletGate;
use crate::ui::components::dialog;
use crate::ui::components::dialog::StatusContent;
use crate::ui::models::device::{DeviceEvent, DeviceRepo, FirmwareType, OffboardReport};
use gpui_kit::component::WindowExt;
use gpui_kit::component::button::ButtonVariants;
use gpui_kit::component::input::InputState;
use gpui_kit::*;

pub struct OffboardViewModel {
    pub(super) device: Entity<DeviceRepo>,
    pub(super) report: Option<OffboardReport>,
    pub(super) loading: bool,
    _task: Option<Task<()>>,
}

pub enum OffboardEvent {
    Notification(String),
}

impl EventEmitter<OffboardEvent> for OffboardViewModel {}

impl OffboardViewModel {
    pub fn new(_window: &mut Window, cx: &mut Context<Self>, models: &AppModels) -> Self {
        let device = models.device.clone();
        cx.subscribe(&device, |this: &mut Self, _, _: &DeviceEvent, cx| {
            if this.device.read(cx).device_changed {
                this.report = None;
                cx.notify();
            }
        })
        .detach();
        Self {
            device,
            report: None,
            loading: false,
            _task: None,
        }
    }

    pub(super) fn gate(&self, cx: &App) -> AppletGate {
        let repo = self.device.read(cx);
        match &repo.status {
            None => AppletGate::Unsupported,
            Some(s) if s.firmware_type != FirmwareType::RSKey => AppletGate::Unsupported,
            Some(_) => AppletGate::Ready,
        }
    }

    pub(super) fn serial(&self, cx: &App) -> String {
        self.device
            .read(cx)
            .status
            .as_ref()
            .map(|s| s.info.serial.clone())
            .unwrap_or_default()
    }

    // ── 确认 + 运行 ──────────────────────────────────────────────────────────

    pub(super) fn open_confirm(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let serial = self.serial(cx);
        let confirm = cx.new(|cx| InputState::new(window, cx).placeholder("输入 OFFBOARD 以确认"));
        let view = cx.entity().downgrade();
        let submit = {
            let confirm = confirm.clone();
            let serial = serial.clone();
            std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                if confirm.read(cx).text().to_string().trim() != "OFFBOARD" {
                    let _ = view.update(cx, |_, cx| {
                        cx.emit(OffboardEvent::Notification(
                            "请准确输入 OFFBOARD 以确认".into(),
                        ))
                    });
                    return;
                }
                window.close_dialog(cx);
                let status = dialog::open_status_dialog("正在注销", window, cx);
                let serial = serial.clone();
                let _ = view.update(cx, |this, cx| this.run_offboard(serial, status, cx));
            })
        };
        window.open_dialog(cx, move |dialog, _w, _| {
            let confirm = confirm.clone();
            let ok = submit.clone();
            let btn = submit.clone();
            let serial = serial.clone();
            dialog
                .title("注销设备")
                .child(format!(
                    "此操作将擦除设备 {serial} 上的所有内容：OTP 槽位、OATH、PIV、OpenPGP、FIDO 种子、通行密钥、PIN 和组织证明 —— 然后写入签名的擦除回执。此操作无法撤销，需要多次触摸。"
                ))
                .child(
                    gpui_kit::component::v_flex()
                        .gap_2()
                        .pb_2()
                        .child("确认")
                        .child(gpui_kit::component::input::Input::new(&confirm)),
                )
                .on_ok(move |_, window, cx| {
                    ok(window, cx);
                    false
                })
                .footer({
                    let s = btn.clone();
                    gpui_kit::component::dialog::DialogFooter::new().children(vec![
                        gpui_kit::component::button::Button::new("cancel")
                            .label("取消")
                            .on_click(|_, window, cx| window.close_dialog(cx)),
                        gpui_kit::component::button::Button::new("go")
                            .danger()
                            .label("注销")
                            .on_click(move |_, window, cx| s(window, cx)),
                    ])
                })
        });
    }

    fn run_offboard(
        &mut self,
        serial: String,
        status: WeakEntity<StatusContent>,
        cx: &mut Context<Self>,
    ) {
        if self.loading {
            return;
        }
        self.loading = true;
        let _ = status.update(cx, |d, cx| {
            d.set_loading("擦除中……设备（BOOTSEL）闪烁时请触摸（需要多次）。", cx)
        });
        cx.notify();
        let weak = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { DeviceRepo::offboard_blocking(serial) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                this.loading = false;
                match res {
                    Ok(report) => {
                        let msg = if report.all_ok() {
                            if report.signed {
                                "已注销 —— 所有小应用已擦除，回执已签名。".to_string()
                            } else {
                                "已注销 —— 所有小应用已擦除（回执未签名：无 OTP DEVK）。"
                                    .to_string()
                            }
                        } else {
                            format!("注销完成，但存在失败：{:?}", report.failures())
                        };
                        this.report = Some(report);
                        let _ = status.update(cx, |d, cx| d.set_success(msg, cx));
                    }
                    Err(e) => {
                        let _ = status.update(cx, |d, cx| d.set_error(e, cx));
                    }
                }
                cx.notify();
            });
        }));
    }

    // ── 保存回执 ────────────────────────────────────────────────────────────

    pub(super) fn save_receipt(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let Some(report) = self.report.clone() else {
            return;
        };
        let default_dir = std::env::var("HOME")
            .map(std::path::PathBuf::from)
            .unwrap_or_default();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let json = report.to_json(&iso_utc(now));
        let receiver = cx.prompt_for_new_path(
            &default_dir,
            Some(&format!("offboard-{}.json", report.serial)),
        );
        let view = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let Ok(Ok(Some(path))) = receiver.await else {
                return;
            };
            let _ = view.update(cx, |_, cx| match std::fs::write(&path, json) {
                Ok(_) => cx.emit(OffboardEvent::Notification(format!(
                    "回执已保存至 {}",
                    path.display()
                ))),
                Err(e) => cx.emit(OffboardEvent::Notification(format!("保存失败：{e}"))),
            });
        }));
    }
}

/// 将纪元秒数格式化为 ISO-8601 UTC 时间戳（公历日期，Hinnant 算法）。
fn iso_utc(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}
