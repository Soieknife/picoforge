//! PIV 屏幕的视图模型。

use crate::error::PFError;
use crate::ui::app::AppModels;
use crate::ui::components::applet_gate::AppletGate;
use crate::ui::components::dialog;
use crate::ui::components::dialog::StatusContent;
use crate::ui::components::form::{LabeledU8, select_state, selected_key};
use crate::ui::models::device::{DeviceEvent, DeviceRepo, MgmAuth, USB_CAP_PIV, piv};
use gpui_kit::component::WindowExt;
use gpui_kit::component::button::ButtonVariants;
use gpui_kit::component::select::SelectState;
use gpui_kit::*;

const OPT_ALGO: &[(&str, u8)] = &[
    ("ECC P-256", 0x11),
    ("ECC P-384", 0x14),
    ("Ed25519", 0xE0),
    ("X25519", 0xE1),
    ("RSA-2048", 0x07),
    ("RSA-3072", 0x05),
    ("RSA-4096", 0x16),
];
const OPT_PIN_POLICY: &[(&str, u8)] = &[("默认", 0), ("从不", 1), ("一次", 2), ("始终", 3)];
const OPT_TOUCH_POLICY: &[(&str, u8)] = &[("默认", 0), ("从不", 1), ("始终", 2), ("缓存", 3)];
const OPT_TRIES: &[(&str, u8)] = &[("3", 3), ("5", 5), ("8", 8), ("10", 10)];
const OPT_MGM_ALGO: &[(&str, u8)] = &[("AES-192", 0x0A), ("AES-128", 0x08), ("AES-256", 0x0C)];
const OPT_MGM_TOUCH: &[(&str, u8)] = &[("不需要", 0), ("需要触摸", 1)];
const OPT_SLOTS: &[(&str, u8)] = &[
    ("认证 (9A)", 0x9A),
    ("签名 (9C)", 0x9C),
    ("密钥管理 (9D)", 0x9D),
    ("卡片认证 (9E)", 0x9E),
];

fn default_mgm_hex() -> String {
    hex::encode(piv::DEFAULT_MGM_KEY)
}

fn parse_mgm(hex_str: &str) -> Option<Vec<u8>> {
    let b = hex::decode(hex_str.trim()).ok()?;
    matches!(b.len(), 16 | 24 | 32).then_some(b)
}

/// 管理密钥的字节长度是否与其 AES 算法 ID 匹配。
fn piv_key_len_ok(algo: u8, len: usize) -> bool {
    matches!((algo, len), (0x08, 16) | (0x0A, 24) | (0x0C, 32))
}

/// 将管理认证对话框的输入解析为 [`MgmAuth`]；否则发出验证提示并返回 `None`。
fn resolve_mgm_auth(
    input: &Entity<gpui_kit::component::input::InputState>,
    protected: bool,
    algo: u8,
    view: &WeakEntity<PivViewModel>,
    cx: &mut App,
) -> Option<MgmAuth> {
    let text = input.read(cx).text().to_string();
    if protected {
        let pin = text.trim().to_string();
        if pin.is_empty() {
            let _ = view.update(cx, |_, cx| {
                cx.emit(PivEvent::Notification("请输入 PIN 以解锁管理密钥".into()));
            });
            return None;
        }
        return Some(MgmAuth::Pin(pin));
    }
    match parse_mgm(&text) {
        Some(key) => Some(MgmAuth::Key { key, algo }),
        None => {
            let _ = view.update(cx, |_, cx| {
                cx.emit(PivEvent::Notification(
                    "管理密钥必须是 16/24/32 字节的十六进制字符串".into(),
                ));
            });
            None
        }
    }
}

pub struct PivViewModel {
    pub(super) device: Entity<DeviceRepo>,
    pub(super) info: Option<piv::PivInfo>,
    pub(super) loaded: bool,
    pub(super) loading: bool,
    _task: Option<Task<()>>,
}

pub enum PivEvent {
    Notification(String),
}

impl EventEmitter<PivEvent> for PivViewModel {}

impl PivViewModel {
    pub fn new(_window: &mut Window, cx: &mut Context<Self>, models: &AppModels) -> Self {
        let device = models.device.clone();
        cx.subscribe(&device, |this: &mut Self, _, _: &DeviceEvent, cx| {
            this.on_device_event(cx);
        })
        .detach();
        let mut this = Self {
            device,
            info: None,
            loaded: false,
            loading: false,
            _task: None,
        };
        this.load(cx);
        this
    }

    fn on_device_event(&mut self, cx: &mut Context<Self>) {
        if self.device.read(cx).device_changed {
            self.info = None;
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
        match repo.piv_features() {
            None => AppletGate::Unsupported,
            Some(_) if !repo.ccid_on() => AppletGate::CcidOff,
            Some(_) if !repo.applet_enabled(USB_CAP_PIV) => AppletGate::Disabled("PIV"),
            Some(_) => AppletGate::Ready,
        }
    }

    /// 已存储的管理密钥算法（默认为 AES-192）。
    fn mgm_algo(&self) -> u8 {
        self.info
            .as_ref()
            .map(|i| i.mgm_algo)
            .unwrap_or(piv::ALGO_AES192)
    }

    /// 此卡片的管理密钥是否受 PIN 保护（ykman `--protect`）。
    fn mgm_protected(&self) -> bool {
        self.info.as_ref().map(|i| i.mgm_protected).unwrap_or(false)
    }

    /// 对话框中的管理认证输入框：受 `--protect` 保护的卡片使用遮罩 PIN 字段，
    /// 否则使用以该密钥为默认值的十六进制管理密钥字段。
    fn mgm_input(
        &self,
        window: &mut Window,
        cx: &mut App,
    ) -> Entity<gpui_kit::component::input::InputState> {
        if self.mgm_protected() {
            cx.new(|cx| gpui_kit::component::input::InputState::new(window, cx).masked(true))
        } else {
            cx.new(|cx| {
                gpui_kit::component::input::InputState::new(window, cx)
                    .default_value(default_mgm_hex())
            })
        }
    }

    /// 管理认证字段的对话框标签。
    fn mgm_label(&self) -> &'static str {
        if self.mgm_protected() {
            "PIN（管理密钥受 PIN 保护）"
        } else {
            "管理密钥（十六进制）"
        }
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
                .spawn(async { DeviceRepo::piv_read_info_blocking() })
                .await;
            let _ = weak.update(cx, |this, cx| {
                this.loading = false;
                match res {
                    Ok(info) => {
                        this.info = Some(info);
                        this.loaded = true;
                    }
                    Err(e) => {
                        log::warn!("PIV 读取失败：{e}");
                        cx.emit(PivEvent::Notification(format!("PIV: {e}")));
                    }
                }
                cx.notify();
            });
        }));
    }

    pub(super) fn refresh(&mut self, cx: &mut Context<Self>) {
        self.load(cx);
    }

    /// 执行阻塞操作，将结果报告到 `status`，并在成功后重新加载。
    fn run(
        &mut self,
        op: impl FnOnce() -> Result<(), PFError> + Send + 'static,
        ok_msg: &'static str,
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
                        let _ = status.update(cx, |d, cx| d.set_success(ok_msg.into(), cx));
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

    // ── 生成 ──────────────────────────────────────────────────────────

    pub(super) fn open_generate_dialog(
        &mut self,
        slot: u8,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let algo_sel = select_state(window, cx, OPT_ALGO, 0);
        let pin_sel = select_state(window, cx, OPT_PIN_POLICY, 0);
        let touch_sel = select_state(window, cx, OPT_TOUCH_POLICY, 0);
        let mgm = self.mgm_input(window, cx);
        let mgm_algo = self.mgm_algo();
        let protected = self.mgm_protected();
        let mgm_label = self.mgm_label();

        let view = cx.entity().downgrade();
        let submit = {
            let algo_sel = algo_sel.clone();
            let pin_sel = pin_sel.clone();
            let touch_sel = touch_sel.clone();
            let mgm = mgm.clone();
            let view = view.clone();
            std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                let Some(auth) = resolve_mgm_auth(&mgm, protected, mgm_algo, &view, cx) else {
                    return;
                };
                let algo = selected_key(&algo_sel, OPT_ALGO, cx);
                let pin_pol = selected_key(&pin_sel, OPT_PIN_POLICY, cx);
                let touch_pol = selected_key(&touch_sel, OPT_TOUCH_POLICY, cx);
                window.close_dialog(cx);
                let status = dialog::open_status_dialog("正在生成密钥", window, cx);
                let _ = view.update(cx, |this, cx| {
                    this.run(
                        move || {
                            DeviceRepo::piv_generate_blocking(slot, algo, pin_pol, touch_pol, auth)
                                .map(|_| ())
                        },
                        "密钥已生成。",
                        status,
                        cx,
                    );
                });
            })
        };

        window.open_dialog(cx, move |dialog, _window, _| {
            let algo_sel = algo_sel.clone();
            let pin_sel = pin_sel.clone();
            let touch_sel = touch_sel.clone();
            let mgm = mgm.clone();
            let ok = submit.clone();
            let btn = submit.clone();
            let field = |label: &str, sel: &Entity<SelectState<Vec<LabeledU8>>>| {
                gpui_kit::component::v_flex()
                    .gap_1()
                    .flex_1()
                    .child(label.to_string())
                    .child(
                        gpui_kit::component::select::Select::new(sel)
                            .w_full()
                            .bg(rgb(0x222225)),
                    )
            };
            dialog
                .title(format!("生成 — {}", piv::slot_label(slot)))
                .child("在此槽位生成新的密钥对和自签名证书。")
                .child(
                    gpui_kit::component::v_flex()
                        .gap_3()
                        .pb_2()
                        .child(field("算法", &algo_sel))
                        .child(
                            gpui_kit::component::h_flex()
                                .gap_3()
                                .child(field("PIN 策略", &pin_sel))
                                .child(field("触摸策略", &touch_sel)),
                        )
                        .child(mgm_label)
                        .child(gpui_kit::component::input::Input::new(&mgm)),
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
                        gpui_kit::component::button::Button::new("gen")
                            .primary()
                            .label("生成")
                            .on_click(move |_, window, cx| s(window, cx)),
                    ])
                })
        });
    }

    // ── 导出证书（DER → PEM 文件） ─────────────────────────────────

    pub(super) fn open_export_cert(
        &mut self,
        slot: u8,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let default_dir = std::env::var("HOME")
            .map(std::path::PathBuf::from)
            .unwrap_or_default();
        let receiver = cx.prompt_for_new_path(&default_dir, Some(&format!("piv-{slot:02x}.pem")));
        let view = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let Ok(Ok(Some(path))) = receiver.await else {
                return;
            };
            let der = cx
                .background_executor()
                .spawn(async move { DeviceRepo::piv_export_cert_blocking(slot) })
                .await;
            let _ = view.update(cx, |_, cx| match der {
                Ok(der) => {
                    let pem = der_to_pem(&der);
                    match std::fs::write(&path, pem) {
                        Ok(_) => cx.emit(PivEvent::Notification(format!(
                            "证书已保存到 {}",
                            path.display()
                        ))),
                        Err(e) => cx.emit(PivEvent::Notification(format!("保存失败：{e}"))),
                    }
                }
                Err(e) => cx.emit(PivEvent::Notification(format!("导出失败：{e}"))),
            });
        }));
    }

    // ── PIN / PUK ───────────────────────────────────────────────────────────

    pub(super) fn open_change_pin(
        &mut self,
        is_puk: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let title = if is_puk { "修改 PUK" } else { "修改 PIN" };
        self.two_secret_dialog(
            title,
            if is_puk { "当前 PUK" } else { "当前 PIN" },
            if is_puk { "新 PUK" } else { "新 PIN" },
            window,
            cx,
            move |cur, new| {
                if is_puk {
                    DeviceRepo::piv_change_puk_blocking(cur, new)
                } else {
                    DeviceRepo::piv_change_pin_blocking(cur, new)
                }
            },
            if is_puk {
                "PUK 已修改。"
            } else {
                "PIN 已修改。"
            },
        );
    }

    pub(super) fn open_unblock_pin(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.two_secret_dialog(
            "解锁 PIN",
            "PUK",
            "新 PIN",
            window,
            cx,
            DeviceRepo::piv_unblock_pin_blocking,
            "PIN 已解锁。",
        );
    }

    /// 包含两个遮罩输入字段（当前值/新值或 PUK/新 PIN）的对话框，用于执行阻塞操作。
    // TODO: 重构为参数结构体，以移除这个 clippy 例外
    #[allow(clippy::too_many_arguments)]
    fn two_secret_dialog(
        &mut self,
        title: &'static str,
        label_a: &'static str,
        label_b: &'static str,
        window: &mut Window,
        cx: &mut Context<Self>,
        op: impl Fn(String, String) -> Result<(), PFError> + Send + Clone + 'static,
        ok_msg: &'static str,
    ) {
        let a = cx.new(|cx| gpui_kit::component::input::InputState::new(window, cx).masked(true));
        let b = cx.new(|cx| gpui_kit::component::input::InputState::new(window, cx).masked(true));
        let view = cx.entity().downgrade();
        let submit = {
            let a = a.clone();
            let b = b.clone();
            let view = view.clone();
            std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                let av = a.read(cx).text().to_string();
                let bv = b.read(cx).text().to_string();
                if av.is_empty() || bv.is_empty() {
                    return;
                }
                window.close_dialog(cx);
                let status = dialog::open_status_dialog(title, window, cx);
                let op = op.clone();
                let _ = view.update(cx, |this, cx| {
                    this.run(move || op(av, bv), ok_msg, status, cx);
                });
            })
        };
        window.open_dialog(cx, move |dialog, _w, _| {
            let a = a.clone();
            let b = b.clone();
            let ok = submit.clone();
            let btn = submit.clone();
            dialog
                .title(title)
                .child(
                    gpui_kit::component::v_flex()
                        .gap_3()
                        .pb_2()
                        .child(label_a)
                        .child(gpui_kit::component::input::Input::new(&a))
                        .child(label_b)
                        .child(gpui_kit::component::input::Input::new(&b)),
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
                        gpui_kit::component::button::Button::new("ok")
                            .primary()
                            .label("保存")
                            .on_click(move |_, window, cx| s(window, cx)),
                    ])
                })
        });
    }

    // ── 删除证书（需管理密钥） ────────────────────────────────────────

    pub(super) fn open_delete_cert(
        &mut self,
        slot: u8,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mgm_algo = self.mgm_algo();
        let mgm = self.mgm_input(window, cx);
        let protected = self.mgm_protected();
        let mgm_label = self.mgm_label();
        let view = cx.entity().downgrade();
        let submit = {
            let mgm = mgm.clone();
            let view = view.clone();
            std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                let Some(auth) = resolve_mgm_auth(&mgm, protected, mgm_algo, &view, cx) else {
                    return;
                };
                window.close_dialog(cx);
                let status = dialog::open_status_dialog("正在删除证书", window, cx);
                let _ = view.update(cx, |this, cx| {
                    this.run(
                        move || DeviceRepo::piv_delete_cert_blocking(slot, auth),
                        "证书已删除。",
                        status,
                        cx,
                    );
                });
            })
        };
        window.open_dialog(cx, move |dialog, _w, _| {
            let mgm = mgm.clone();
            let ok = submit.clone();
            let btn = submit.clone();
            dialog
                .title(format!("删除证书 — {}", piv::slot_label(slot)))
                .child("清除此槽位的证书（密钥保留）。需要管理密钥。")
                .child(
                    gpui_kit::component::v_flex()
                        .gap_2()
                        .pb_2()
                        .child(mgm_label)
                        .child(gpui_kit::component::input::Input::new(&mgm)),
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
                        gpui_kit::component::button::Button::new("del")
                            .danger()
                            .label("删除")
                            .on_click(move |_, window, cx| s(window, cx)),
                    ])
                })
        });
    }

    // ── 设置 PIN 重试次数（管理密钥 + PIN） ────────────────────────────

    pub(super) fn open_set_retries(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let mgm_algo = self.mgm_algo();
        let mgm = self.mgm_input(window, cx);
        let protected = self.mgm_protected();
        let mgm_label = self.mgm_label();
        let pin = cx.new(|cx| gpui_kit::component::input::InputState::new(window, cx).masked(true));
        let pin_tries = select_state(window, cx, OPT_TRIES, 0);
        let puk_tries = select_state(window, cx, OPT_TRIES, 0);
        let view = cx.entity().downgrade();
        let submit = {
            let mgm = mgm.clone();
            let pin = pin.clone();
            let pin_tries = pin_tries.clone();
            let puk_tries = puk_tries.clone();
            let view = view.clone();
            std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                let Some(auth) = resolve_mgm_auth(&mgm, protected, mgm_algo, &view, cx) else {
                    return;
                };
                let pin_v = pin.read(cx).text().to_string();
                if pin_v.is_empty() {
                    return;
                }
                let pt = selected_key(&pin_tries, OPT_TRIES, cx);
                let ut = selected_key(&puk_tries, OPT_TRIES, cx);
                window.close_dialog(cx);
                let status = dialog::open_status_dialog("正在设置重试次数", window, cx);
                let _ = view.update(cx, |this, cx| {
                    this.run(
                        move || DeviceRepo::piv_set_retries_blocking(auth, pin_v, pt, ut),
                        "重试计数已更新（PIN/PUK 已重置为默认值）。",
                        status,
                        cx,
                    );
                });
            })
        };
        window.open_dialog(cx, move |dialog, _w, _| {
            let mgm = mgm.clone();
            let pin = pin.clone();
            let pin_tries = pin_tries.clone();
            let puk_tries = puk_tries.clone();
            let ok = submit.clone();
            let btn = submit.clone();
            let field = |label: &str, sel: &Entity<SelectState<Vec<LabeledU8>>>| {
                gpui_kit::component::v_flex()
                    .gap_1()
                    .flex_1()
                    .child(label.to_string())
                    .child(
                        gpui_kit::component::select::Select::new(sel)
                            .w_full()
                            .bg(rgb(0x222225)),
                    )
            };
            dialog
                .title("设置 PIN 重试次数")
                .child("将 PIN 与 PUK 重置为默认值，并设置新的重试次数上限。")
                .child(
                    gpui_kit::component::v_flex()
                        .gap_3()
                        .pb_2()
                        .child(
                            gpui_kit::component::h_flex()
                                .gap_3()
                                .child(field("PIN 重试次数", &pin_tries))
                                .child(field("PUK 重试次数", &puk_tries)),
                        )
                        .child("当前 PIN")
                        .child(gpui_kit::component::input::Input::new(&pin))
                        .child(mgm_label)
                        .child(gpui_kit::component::input::Input::new(&mgm)),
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
                        gpui_kit::component::button::Button::new("ok")
                            .primary()
                            .label("应用")
                            .on_click(move |_, window, cx| s(window, cx)),
                    ])
                })
        });
    }

    // ── 更改管理密钥（需管理密钥授权） ──────────────────────────────────

    pub(super) fn open_change_mgm(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cur_algo = self.mgm_algo();
        let protected = self.mgm_protected();
        let cur_label = if protected {
            "PIN（用于解锁当前管理密钥）"
        } else {
            "当前管理密钥（十六进制）"
        };
        let cur = self.mgm_input(window, cx);
        let new = cx.new(|cx| gpui_kit::component::input::InputState::new(window, cx));
        let algo_sel = select_state(window, cx, OPT_MGM_ALGO, 0);
        let touch_sel = select_state(window, cx, OPT_MGM_TOUCH, 0);
        let view = cx.entity().downgrade();

        let gen_key = {
            let new = new.clone();
            let algo_sel = algo_sel.clone();
            std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                let algo = selected_key(&algo_sel, OPT_MGM_ALGO, cx);
                if let Ok(k) = piv::random_key(algo) {
                    new.update(cx, |st, cx| st.set_value(hex::encode(k), window, cx));
                }
            })
        };
        let submit = {
            let cur = cur.clone();
            let new = new.clone();
            let algo_sel = algo_sel.clone();
            let touch_sel = touch_sel.clone();
            let view = view.clone();
            std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                let notify = |cx: &mut App, msg: &str| {
                    let _ =
                        view.update(cx, |_, cx| cx.emit(PivEvent::Notification(msg.to_string())));
                };
                let Some(current) = resolve_mgm_auth(&cur, protected, cur_algo, &view, cx) else {
                    return;
                };
                let new_algo = selected_key(&algo_sel, OPT_MGM_ALGO, cx);
                let new_key = match hex::decode(new.read(cx).text().to_string().trim()) {
                    Ok(k) if piv_key_len_ok(new_algo, k.len()) => k,
                    _ => {
                        return notify(cx, "新密钥长度必须与算法匹配（16/24/32 字节）");
                    }
                };
                let touch = selected_key(&touch_sel, OPT_MGM_TOUCH, cx) == 1;
                window.close_dialog(cx);
                let status = dialog::open_status_dialog("正在更改管理密钥", window, cx);
                let _ = view.update(cx, |this, cx| {
                    this.run(
                        move || DeviceRepo::piv_set_mgm_blocking(current, new_algo, new_key, touch),
                        "管理密钥已更改。",
                        status,
                        cx,
                    );
                });
            })
        };
        window.open_dialog(cx, move |dialog, _w, _| {
            let cur = cur.clone();
            let new = new.clone();
            let algo_sel = algo_sel.clone();
            let touch_sel = touch_sel.clone();
            let gen_key = gen_key.clone();
            let ok = submit.clone();
            let btn = submit.clone();
            let field = |label: &str, sel: &Entity<SelectState<Vec<LabeledU8>>>| {
                gpui_kit::component::v_flex()
                    .gap_1()
                    .flex_1()
                    .child(label.to_string())
                    .child(
                        gpui_kit::component::select::Select::new(sel)
                            .w_full()
                            .bg(rgb(0x222225)),
                    )
            };
            dialog
                .title("更改管理密钥")
                .child("设置新的 PIV 管理密钥。请妥善保管——所有密钥/证书变更都需要它。")
                .child(
                    gpui_kit::component::v_flex()
                        .gap_3()
                        .pb_2()
                        .child(cur_label)
                        .child(gpui_kit::component::input::Input::new(&cur))
                        .child(
                            gpui_kit::component::h_flex()
                                .gap_3()
                                .child(field("新算法", &algo_sel))
                                .child(field("触摸", &touch_sel)),
                        )
                        .child("新密钥（十六进制）")
                        .child(
                            gpui_kit::component::h_flex()
                                .gap_2()
                                .items_center()
                                .child(
                                    gpui_kit::component::v_flex()
                                        .flex_1()
                                        .child(gpui_kit::component::input::Input::new(&new)),
                                )
                                .child(
                                    gpui_kit::component::button::Button::new("gen-mgm")
                                        .label("生成")
                                        .outline()
                                        .on_click(move |_, window, cx| gen_key(window, cx)),
                                ),
                        ),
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
                        gpui_kit::component::button::Button::new("ok")
                            .primary()
                            .label("更改")
                            .on_click(move |_, window, cx| s(window, cx)),
                    ])
                })
        });
    }

    // ── 导入证书/密钥（文件 → 管理密钥对话框） ──────────────────────────

    pub(super) fn open_import_cert(
        &mut self,
        slot: u8,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let handle = window.window_handle();
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("选择证书（PEM 或 DER）".into()),
        });
        let view = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let Ok(Ok(Some(paths))) = receiver.await else {
                return;
            };
            let Some(path) = paths.into_iter().next() else {
                return;
            };
            let Ok(bytes) = std::fs::read(&path) else {
                let _ = view.update(cx, |_, cx| {
                    cx.emit(PivEvent::Notification("无法读取文件".into()))
                });
                return;
            };
            let Some(der) = cert_pem_to_der(&bytes) else {
                let _ = view.update(cx, |_, cx| {
                    cx.emit(PivEvent::Notification("不是有效的 PEM/DER 证书".into()))
                });
                return;
            };
            let _ = cx.update_window(handle, |_, window, cx| {
                let _ = view.update(cx, |this, cx| {
                    this.open_mgm_import(slot, der, false, window, cx)
                });
            });
        }));
    }

    pub(super) fn open_import_key(
        &mut self,
        slot: u8,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let handle = window.window_handle();
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("选择私钥（PEM 或 DER）".into()),
        });
        let view = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let Ok(Ok(Some(paths))) = receiver.await else {
                return;
            };
            let Some(path) = paths.into_iter().next() else {
                return;
            };
            let Ok(bytes) = std::fs::read(&path) else {
                let _ = view.update(cx, |_, cx| {
                    cx.emit(PivEvent::Notification("无法读取文件".into()))
                });
                return;
            };
            let _ = cx.update_window(handle, |_, window, cx| {
                let _ = view.update(cx, |this, cx| {
                    this.open_mgm_import(slot, bytes, true, window, cx)
                });
            });
        }));
    }

    fn open_mgm_import(
        &mut self,
        slot: u8,
        file: Vec<u8>,
        is_key: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mgm_algo = self.mgm_algo();
        let mgm = self.mgm_input(window, cx);
        let protected = self.mgm_protected();
        let mgm_label = self.mgm_label();
        let view = cx.entity().downgrade();
        let submit = {
            let mgm = mgm.clone();
            let view = view.clone();
            std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                let Some(auth) = resolve_mgm_auth(&mgm, protected, mgm_algo, &view, cx) else {
                    return;
                };
                let file = file.clone();
                window.close_dialog(cx);
                let status = dialog::open_status_dialog(
                    if is_key {
                        "正在导入密钥"
                    } else {
                        "正在导入证书"
                    },
                    window,
                    cx,
                );
                let _ = view.update(cx, |this, cx| {
                    if is_key {
                        this.run(
                            move || DeviceRepo::piv_import_key_blocking(slot, file, auth),
                            "密钥已导入。",
                            status,
                            cx,
                        );
                    } else {
                        this.run(
                            move || DeviceRepo::piv_import_cert_blocking(slot, file, auth),
                            "证书已导入。",
                            status,
                            cx,
                        );
                    }
                });
            })
        };
        window.open_dialog(cx, move |dialog, _w, _| {
            let mgm = mgm.clone();
            let ok = submit.clone();
            let btn = submit.clone();
            dialog
                .title(if is_key {
                    "导入密钥"
                } else {
                    "导入证书"
                })
                .child("请输入管理密钥以授权导入。")
                .child(
                    gpui_kit::component::v_flex()
                        .gap_2()
                        .pb_2()
                        .child(mgm_label)
                        .child(gpui_kit::component::input::Input::new(&mgm)),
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
                        gpui_kit::component::button::Button::new("ok")
                            .primary()
                            .label("导入")
                            .on_click(move |_, window, cx| s(window, cx)),
                    ])
                })
        });
    }

    // ── 证明（导出已生成密钥的证明证书） ─────────────────────────────────

    pub(super) fn open_attest(&mut self, slot: u8, _window: &mut Window, cx: &mut Context<Self>) {
        let default_dir = std::env::var("HOME")
            .map(std::path::PathBuf::from)
            .unwrap_or_default();
        let receiver = cx.prompt_for_new_path(
            &default_dir,
            Some(&format!("piv-{slot:02x}-attestation.pem")),
        );
        let view = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let Ok(Ok(Some(path))) = receiver.await else {
                return;
            };
            let der = cx
                .background_executor()
                .spawn(async move { DeviceRepo::piv_attest_blocking(slot) })
                .await;
            let _ = view.update(cx, |_, cx| match der {
                Ok(der) => match std::fs::write(&path, der_to_pem(&der)) {
                    Ok(_) => cx.emit(PivEvent::Notification(format!(
                        "证明已保存到 {}",
                        path.display()
                    ))),
                    Err(e) => cx.emit(PivEvent::Notification(format!("保存失败：{e}"))),
                },
                Err(e) => cx.emit(PivEvent::Notification(format!("证明失败：{e}"))),
            });
        }));
    }

    // ── 删除密钥（需管理密钥授权） ──────────────────────────────────────────────

    pub(super) fn open_delete_key(
        &mut self,
        slot: u8,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mgm_algo = self.mgm_algo();
        let mgm = self.mgm_input(window, cx);
        let protected = self.mgm_protected();
        let mgm_label = self.mgm_label();
        let view = cx.entity().downgrade();
        let submit = {
            let mgm = mgm.clone();
            let view = view.clone();
            std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                let Some(auth) = resolve_mgm_auth(&mgm, protected, mgm_algo, &view, cx) else {
                    return;
                };
                window.close_dialog(cx);
                let status = dialog::open_status_dialog("正在删除密钥", window, cx);
                let _ = view.update(cx, |this, cx| {
                    this.run(
                        move || DeviceRepo::piv_delete_key_blocking(slot, auth),
                        "密钥已删除。",
                        status,
                        cx,
                    );
                });
            })
        };
        window.open_dialog(cx, move |dialog, _w, _| {
            let mgm = mgm.clone();
            let ok = submit.clone();
            let btn = submit.clone();
            dialog
                .title(format!("删除密钥 — {}", piv::slot_label(slot)))
                .child("永久删除此槽位的密钥和证书。需要管理密钥。")
                .child(
                    gpui_kit::component::v_flex()
                        .gap_2()
                        .pb_2()
                        .child(mgm_label)
                        .child(gpui_kit::component::input::Input::new(&mgm)),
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
                        gpui_kit::component::button::Button::new("del")
                            .danger()
                            .label("删除")
                            .on_click(move |_, window, cx| s(window, cx)),
                    ])
                })
        });
    }

    // ── 移动密钥（需管理密钥授权） ────────────────────────────────────────────────

    pub(super) fn open_move_key(&mut self, src: u8, window: &mut Window, cx: &mut Context<Self>) {
        let mgm_algo = self.mgm_algo();
        let protected = self.mgm_protected();
        let mgm_label = self.mgm_label();
        let dst_sel = select_state(window, cx, OPT_SLOTS, 0);
        let mgm = self.mgm_input(window, cx);
        let view = cx.entity().downgrade();
        let submit = {
            let dst_sel = dst_sel.clone();
            let mgm = mgm.clone();
            let view = view.clone();
            std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                let Some(auth) = resolve_mgm_auth(&mgm, protected, mgm_algo, &view, cx) else {
                    return;
                };
                let dst = selected_key(&dst_sel, OPT_SLOTS, cx);
                if dst == src {
                    let _ = view.update(cx, |_, cx| {
                        cx.emit(PivEvent::Notification("请选择其他目标槽位".into()));
                    });
                    return;
                }
                window.close_dialog(cx);
                let status = dialog::open_status_dialog("正在移动密钥", window, cx);
                let _ = view.update(cx, |this, cx| {
                    this.run(
                        move || DeviceRepo::piv_move_key_blocking(src, dst, auth),
                        "密钥已移动。",
                        status,
                        cx,
                    );
                });
            })
        };
        window.open_dialog(cx, move |dialog, _w, _| {
            let dst_sel = dst_sel.clone();
            let mgm = mgm.clone();
            let ok = submit.clone();
            let btn = submit.clone();
            dialog
                .title(format!("从 {} 移动密钥", piv::slot_label(src)))
                .child("将密钥和证书移动到其他槽位（会覆盖目标槽位）。")
                .child(
                    gpui_kit::component::v_flex()
                        .gap_3()
                        .pb_2()
                        .child("目标槽位")
                        .child(
                            gpui_kit::component::select::Select::new(&dst_sel)
                                .w_full()
                                .bg(rgb(0x222225)),
                        )
                        .child(mgm_label)
                        .child(gpui_kit::component::input::Input::new(&mgm)),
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
                        gpui_kit::component::button::Button::new("mv")
                            .primary()
                            .label("移动")
                            .on_click(move |_, window, cx| s(window, cx)),
                    ])
                })
        });
    }

    // ── 重置 ────────────────────────────────────────────────────────────────

    pub(super) fn open_reset_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let view = cx.entity().downgrade();
        dialog::open_confirm(
            "重置 PIV applet",
            "此操作会先锁定 PIN 和 PUK，然后重置 PIV 出厂设置——删除所有密钥和证书，并恢复默认的 PIN/PUK/管理密钥。此操作无法撤销。".to_string(),
            "重置",
            gpui_kit::component::button::ButtonVariant::Danger,
            window,
            cx,
            move |_dh, window, cx| {
                window.close_dialog(cx);
                let status = dialog::open_status_dialog("正在重置 PIV", window, cx);
                let _ = view.update(cx, |this, cx| {
                    this.run(DeviceRepo::piv_reset_blocking, "PIV applet 已重置。", status, cx);
                });
            },
        );
    }
}

/// 从 PEM 解码证书，或直接接受原始 DER。
fn cert_pem_to_der(input: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(input).unwrap_or("");
    if let Some(begin) = text.find("-----BEGIN CERTIFICATE-----") {
        let body = &text[begin + 27..];
        let end = body.find("-----END")?;
        let b64: String = body[..end].chars().filter(|c| !c.is_whitespace()).collect();
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .ok()
    } else if input.first() == Some(&0x30) {
        Some(input.to_vec())
    } else {
        None
    }
}

/// 将 DER 证书封装为 PEM。
fn der_to_pem(der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}
