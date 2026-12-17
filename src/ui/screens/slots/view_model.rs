//! 槽位（OTP）界面的视图模型——可配置的 YubiKey 槽位。

use crate::error::PFError;
use crate::ui::app::AppModels;
use crate::ui::components::applet_gate::AppletGate;
use crate::ui::components::dialog;
use crate::ui::components::dialog::StatusContent;
use crate::ui::models::device::{DeviceEvent, DeviceRepo, USB_CAP_OTP, otp};
use gpui_kit::component::WindowExt;
use gpui_kit::component::button::ButtonVariants;
use gpui_kit::*;

/// 槽位界面状态和 OTP 槽位操作。
pub struct SlotsViewModel {
    pub(super) device: Entity<DeviceRepo>,
    pub(super) slots: Vec<otp::SlotInfo>,
    pub(super) loaded: bool,
    pub(super) loading: bool,
    _task: Option<Task<()>>,
}

pub enum SlotsEvent {
    Notification(String),
}

impl EventEmitter<SlotsEvent> for SlotsViewModel {}

/// 读取删除/交换对话框中的访问码输入，或发出验证提示并返回 `None`。
fn current_acc(
    input: &Entity<gpui_kit::component::input::InputState>,
    view: &WeakEntity<SlotsViewModel>,
    cx: &mut App,
) -> Option<[u8; 6]> {
    match super::program_form::parse_acc(&input.read(cx).text().to_string()) {
        Some(acc) => Some(acc),
        None => {
            let _ = view.update(cx, |_, cx| {
                cx.emit(SlotsEvent::Notification(
                    "访问码必须为空或最多 12 个 hex 字符（6 字节）".into(),
                ));
            });
            None
        }
    }
}

impl SlotsViewModel {
    pub fn new(_window: &mut Window, cx: &mut Context<Self>, models: &AppModels) -> Self {
        let device = models.device.clone();
        cx.subscribe(&device, |this: &mut Self, _, _: &DeviceEvent, cx| {
            this.on_device_event(cx);
        })
        .detach();
        let mut this = Self {
            device,
            slots: Vec::new(),
            loaded: false,
            loading: false,
            _task: None,
        };
        this.load(cx);
        this
    }

    fn on_device_event(&mut self, cx: &mut Context<Self>) {
        if self.device.read(cx).device_changed {
            self.slots.clear();
            self.loaded = false;
        }
        self.load(cx);
        cx.notify();
    }

    pub(super) fn gate(&self, cx: &App) -> AppletGate {
        let repo = self.device.read(cx);
        if repo.status.is_none() {
            return AppletGate::Unsupported;
        }
        match repo.otp_features() {
            None => AppletGate::Unsupported,
            Some(_) if !repo.ccid_on() => AppletGate::CcidOff,
            Some(_) if !repo.applet_enabled(USB_CAP_OTP) => AppletGate::Disabled("OTP"),
            Some(_) => AppletGate::Ready,
        }
    }

    /// 固件提供的槽位数量（经典版为 2 个，RS-Key 为 4 个）。
    pub(super) fn slot_count(&self, cx: &App) -> u8 {
        self.device
            .read(cx)
            .otp_features()
            .map(|f| f.slots)
            .unwrap_or(2)
    }

    pub(super) fn slot_info(&self, slot: u8) -> otp::SlotInfo {
        self.slots
            .iter()
            .find(|s| s.slot == slot)
            .copied()
            .unwrap_or(otp::SlotInfo {
                slot,
                kind: otp::SlotType::Empty,
                touch: false,
            })
    }

    fn load(&mut self, cx: &mut Context<Self>) {
        if self.loading || self.gate(cx) != AppletGate::Ready {
            return;
        }
        self.loading = true;
        cx.notify();
        let weak = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let res = cx
                .background_executor()
                .spawn(async { DeviceRepo::otp_read_info_blocking() })
                .await;
            let _ = weak.update(cx, |this, cx| this.apply(res, cx));
        }));
    }

    fn apply(&mut self, res: Result<[otp::SlotInfo; 4], PFError>, cx: &mut Context<Self>) {
        self.loading = false;
        match res {
            Ok(slots) => {
                self.slots = slots.to_vec();
                self.loaded = true;
            }
            Err(e) => {
                log::warn!("OTP 状态读取失败：{e}");
                cx.emit(SlotsEvent::Notification(format!("槽位：{e}")));
            }
        }
        cx.notify();
    }

    pub(super) fn refresh(&mut self, cx: &mut Context<Self>) {
        self.load(cx);
    }

    pub(super) fn open_swap_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let acc_input = cx.new(|cx| {
            gpui_kit::component::input::InputState::new(window, cx)
                .placeholder("访问码（hex，槽位受保护时填写）")
        });
        let view = cx.entity().downgrade();
        let submit = {
            let acc_input = acc_input.clone();
            let view = view.clone();
            std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                let Some(acc) = current_acc(&acc_input, &view, cx) else {
                    return;
                };
                window.close_dialog(cx);
                let status = dialog::open_status_dialog("交换槽位", window, cx);
                let _ = view.update(cx, |this, cx| this.execute_swap(acc, status, cx));
            })
        };
        window.open_dialog(cx, move |dialog, _window, _| {
            let acc_input = acc_input.clone();
            let submit_ok = submit.clone();
            let submit_btn = submit.clone();
            dialog
                .title("交换槽位")
                .child("交换槽位 1 和槽位 2 的内容？")
                .child(
                    gpui_kit::component::v_flex()
                        .gap_2()
                        .pb_2()
                        .child("访问码（hex，未受保护时留空）")
                        .child(gpui_kit::component::input::Input::new(&acc_input)),
                )
                .on_ok(move |_, window, cx| {
                    submit_ok(window, cx);
                    false
                })
                .footer({
                    let submit = submit_btn.clone();
                    gpui_kit::component::dialog::DialogFooter::new().children(vec![
                        gpui_kit::component::button::Button::new("cancel")
                            .label("取消")
                            .on_click(|_, window, cx| window.close_dialog(cx)),
                        gpui_kit::component::button::Button::new("swap")
                            .primary()
                            .label("交换")
                            .on_click(move |_, window, cx| submit(window, cx)),
                    ])
                })
        });
    }

    fn execute_swap(
        &mut self,
        acc: [u8; 6],
        status: WeakEntity<StatusContent>,
        cx: &mut Context<Self>,
    ) {
        self.run_op(
            cx,
            move |_| DeviceRepo::otp_swap_blocking(acc),
            "槽位已交换。",
            move |cx, msg, ok| {
                let _ = status.update(cx, |d, cx| {
                    if ok {
                        d.set_success(msg, cx)
                    } else {
                        d.set_error(msg, cx)
                    }
                });
            },
        );
    }

    pub(super) fn open_delete_dialog(
        &mut self,
        slot: u8,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let acc_input = cx.new(|cx| {
            gpui_kit::component::input::InputState::new(window, cx)
                .placeholder("访问码（hex，槽位受保护时填写）")
        });
        let view = cx.entity().downgrade();
        let submit = {
            let acc_input = acc_input.clone();
            let view = view.clone();
            std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                let Some(acc) = current_acc(&acc_input, &view, cx) else {
                    return;
                };
                window.close_dialog(cx);
                let status = dialog::open_status_dialog("删除槽位", window, cx);
                let _ = view.update(cx, |this, cx| this.execute_delete(slot, acc, status, cx));
            })
        };
        window.open_dialog(cx, move |dialog, _window, _| {
            let acc_input = acc_input.clone();
            let submit_ok = submit.clone();
            let submit_btn = submit.clone();
            dialog
                .title(format!("删除槽位 {slot}"))
                .child(format!("擦除槽位 {slot} 中的配置？此操作无法撤销。"))
                .child(
                    gpui_kit::component::v_flex()
                        .gap_2()
                        .pb_2()
                        .child("访问码（hex，未受保护时留空）")
                        .child(gpui_kit::component::input::Input::new(&acc_input)),
                )
                .on_ok(move |_, window, cx| {
                    submit_ok(window, cx);
                    false
                })
                .footer({
                    let submit = submit_btn.clone();
                    gpui_kit::component::dialog::DialogFooter::new().children(vec![
                        gpui_kit::component::button::Button::new("cancel")
                            .label("取消")
                            .on_click(|_, window, cx| window.close_dialog(cx)),
                        gpui_kit::component::button::Button::new("delete")
                            .danger()
                            .label("删除")
                            .on_click(move |_, window, cx| submit(window, cx)),
                    ])
                })
        });
    }

    fn execute_delete(
        &mut self,
        slot: u8,
        acc: [u8; 6],
        status: WeakEntity<StatusContent>,
        cx: &mut Context<Self>,
    ) {
        self.run_op(
            cx,
            move |_| DeviceRepo::otp_delete_blocking(slot, acc),
            "槽位已删除。",
            move |cx, msg, ok| {
                let _ = status.update(cx, |d, cx| {
                    if ok {
                        d.set_success(msg, cx)
                    } else {
                        d.set_error(msg, cx)
                    }
                });
            },
        );
    }

    pub(super) fn open_program_dialog(
        &mut self,
        slot: u8,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        super::program_form::open(slot, window, cx);
    }

    pub(super) fn execute_program(
        &mut self,
        op: impl FnOnce() -> Result<(), PFError> + Send + 'static,
        ok_msg: String,
        status: WeakEntity<StatusContent>,
        cx: &mut Context<Self>,
    ) {
        if self.loading {
            return;
        }
        self.loading = true;
        cx.notify();
        let weak = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let res = cx.background_executor().spawn(async move { op() }).await;
            let _ = weak.update(cx, |this, cx| {
                this.loading = false;
                match res {
                    Ok(_) => {
                        let _ = status.update(cx, |d, cx| d.set_success(ok_msg, cx));
                        this.load(cx);
                    }
                    Err(e) => {
                        let _ = status.update(cx, |d, cx| d.set_error(format!("{e}"), cx));
                    }
                }
                cx.notify();
            });
        }));
    }

    pub(super) fn open_test_dialog(
        &mut self,
        slot: u8,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let challenge = cx.new(|cx| {
            gpui_kit::component::input::InputState::new(window, cx).placeholder("质询（hex）")
        });
        let view = cx.entity().downgrade();
        let submit = {
            let challenge = challenge.clone();
            let view = view.clone();
            std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                let chal = match hex::decode(challenge.read(cx).text().to_string().trim()) {
                    Ok(b) if !b.is_empty() => b,
                    _ => {
                        let _ = view.update(cx, |_, cx| {
                            cx.emit(SlotsEvent::Notification("请输入有效的 hex 质询".into()));
                        });
                        return;
                    }
                };
                window.close_dialog(cx);
                let status = dialog::open_status_dialog("质询-响应", window, cx);
                let _ = view.update(cx, |this, cx| this.execute_test(slot, chal, status, cx));
            })
        };
        window.open_dialog(cx, move |dialog, _window, _| {
            let challenge = challenge.clone();
            let submit_ok = submit.clone();
            let submit_btn = submit.clone();
            dialog
                .title(format!("测试槽位 {slot}"))
                .child("发送质询，槽位将以其 HMAC-SHA1 响应作答。")
                .child(
                    gpui_kit::component::v_flex()
                        .gap_2()
                        .pb_2()
                        .child("质询（hex）")
                        .child(gpui_kit::component::input::Input::new(&challenge)),
                )
                .on_ok(move |_, window, cx| {
                    submit_ok(window, cx);
                    false
                })
                .footer({
                    let submit = submit_btn.clone();
                    gpui_kit::component::dialog::DialogFooter::new().children(vec![
                        gpui_kit::component::button::Button::new("cancel")
                            .label("取消")
                            .on_click(|_, window, cx| window.close_dialog(cx)),
                        gpui_kit::component::button::Button::new("run")
                            .primary()
                            .label("运行")
                            .on_click(move |_, window, cx| submit(window, cx)),
                    ])
                })
        });
    }

    fn execute_test(
        &mut self,
        slot: u8,
        challenge: Vec<u8>,
        status: WeakEntity<StatusContent>,
        cx: &mut Context<Self>,
    ) {
        if self.loading {
            return;
        }
        self.loading = true;
        cx.notify();
        let weak = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { DeviceRepo::otp_calculate_blocking(slot, challenge) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                this.loading = false;
                match res {
                    Ok(resp) => {
                        let _ = status.update(cx, |d, cx| {
                            d.set_success(format!("响应：{}", hex::encode(resp)), cx)
                        });
                    }
                    Err(e) => {
                        let _ = status.update(cx, |d, cx| d.set_error(format!("{e}"), cx));
                    }
                }
                cx.notify();
            });
        }));
    }

    /// 通用流程：在后台线程运行阻塞式 OTP 操作，通过 `finish` 报告结果，并在成功后重新加载槽位状态。
    fn run_op(
        &mut self,
        cx: &mut Context<Self>,
        op: impl FnOnce(()) -> Result<(), PFError> + Send + 'static,
        ok_msg: &'static str,
        finish: impl FnOnce(&mut Context<Self>, String, bool) + 'static,
    ) {
        if self.loading {
            return;
        }
        self.loading = true;
        cx.notify();
        let weak = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let res = cx.background_executor().spawn(async move { op(()) }).await;
            let _ = weak.update(cx, |this, cx| {
                this.loading = false;
                match res {
                    Ok(_) => {
                        finish(cx, ok_msg.to_string(), true);
                        this.load(cx);
                    }
                    Err(e) => finish(cx, format!("{e}"), false),
                }
                cx.notify();
            });
        }));
    }
}
