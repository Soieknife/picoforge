//! 账户（OATH）界面的视图模型。

use crate::error::PFError;
use crate::ui::app::AppModels;
use crate::ui::components::applet_gate::AppletGate;
use crate::ui::components::dialog;
use crate::ui::components::dialog::{ConfirmContent, PinPromptContent};
use crate::ui::components::form::{LabeledU8, select_state, selected_key};
use crate::ui::models::device::{DeviceEvent, DeviceRepo, USB_CAP_OATH, oath};
use gpui_kit::component::WindowExt;
use gpui_kit::component::button::ButtonVariants;
use gpui_kit::component::select::SelectState;
use gpui_kit::*;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// 添加表单下拉选项（标签、键）。键在有对应值时为线路值（算法字节、周期秒数、位数），否则为 0/1 标志。
const OPT_TYPE: &[(&str, u8)] = &[("基于时间（TOTP）", 0), ("基于计数器（HOTP）", 1)];
const OPT_ALGO: &[(&str, u8)] = &[("SHA-1", 1), ("SHA-256", 2), ("SHA-512", 3)];
const OPT_PERIOD: &[(&str, u8)] = &[("20 秒", 20), ("30 秒", 30), ("45 秒", 45), ("60 秒", 60)];
const OPT_DIGITS: &[(&str, u8)] = &[("6 位", 6), ("8 位", 8)];
const OPT_TOUCH: &[(&str, u8)] = &[("不需要", 0), ("需要触摸", 1)];

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 账户界面状态、验证码刷新与 OATH 操作。
pub struct AccountsViewModel {
    pub(super) device: Entity<DeviceRepo>,
    pub(super) accounts: Vec<oath::Account>,
    pub(super) loaded: bool,
    pub(super) needs_password: bool,
    password: Option<String>,
    pub(super) loading: bool,
    /// 当前 Unix 时间，每秒推进一次，用于验证码倒计时和重新加载。
    pub(super) now: u64,
    last_window: u64,
    _task: Option<Task<()>>,
    _ticker: Option<Task<()>>,
}

/// 由父级以窗口通知形式展示的界面级通知。
pub enum AccountsEvent {
    Notification(String),
}

impl EventEmitter<AccountsEvent> for AccountsViewModel {}

impl AccountsViewModel {
    pub fn new(_window: &mut Window, cx: &mut Context<Self>, models: &AppModels) -> Self {
        let device = models.device.clone();
        cx.subscribe(&device, |this: &mut Self, _, _: &DeviceEvent, cx| {
            this.on_device_event(cx);
        })
        .detach();

        let mut this = Self {
            device,
            accounts: Vec::new(),
            loaded: false,
            needs_password: false,
            password: None,
            loading: false,
            now: now_unix(),
            last_window: 0,
            _task: None,
            _ticker: None,
        };
        this.start_ticker(cx);
        this.try_initial_load(cx);
        this
    }

    /// 设备插拔后：重新锁定，并尝试为新设备重新加载。
    fn on_device_event(&mut self, cx: &mut Context<Self>) {
        if self.device.read(cx).device_changed {
            self.accounts.clear();
            self.loaded = false;
            self.needs_password = false;
            self.password = None;
        }
        self.try_initial_load(cx);
        cx.notify();
    }

    fn start_ticker(&mut self, cx: &mut Context<Self>) {
        self._ticker = Some(cx.spawn(async move |weak, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                let alive = weak.update(cx, |this, cx| {
                    this.now = now_unix();
                    if this.loaded && !this.loading && this.now / 30 != this.last_window {
                        this.reload(cx);
                    }
                    cx.notify();
                });
                if alive.is_err() {
                    break;
                }
            }
        }));
    }

    /// 决定是否显示账户的准入判断。
    pub(super) fn gate(&self, cx: &App) -> AppletGate {
        let repo = self.device.read(cx);
        if repo.status.is_none() {
            return AppletGate::Unsupported;
        }
        match repo.oath_features() {
            None => AppletGate::Unsupported,
            Some(_) if !repo.ccid_on() => AppletGate::CcidOff,
            Some(_) if !repo.applet_enabled(USB_CAP_OATH) => AppletGate::Disabled("OATH"),
            Some(_) => AppletGate::Ready,
        }
    }

    fn try_initial_load(&mut self, cx: &mut Context<Self>) {
        if self.loaded || self.loading || self.gate(cx) != AppletGate::Ready {
            return;
        }
        self.loading = true;
        cx.notify();
        let weak = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let required = cx
                .background_executor()
                .spawn(async { DeviceRepo::oath_password_required_blocking() })
                .await;
            match required {
                Ok(true) => {
                    let _ = weak.update(cx, |this, cx| {
                        this.needs_password = true;
                        this.loading = false;
                        cx.notify();
                    });
                }
                Ok(false) => {
                    let list = cx
                        .background_executor()
                        .spawn(async { DeviceRepo::oath_list_accounts_blocking(None) })
                        .await;
                    let _ = weak.update(cx, |this, cx| this.apply_load(list, None, cx));
                }
                Err(e) => {
                    let _ = weak.update(cx, |this, cx| {
                        this.loading = false;
                        log::warn!("OATH 探测失败：{e}");
                        cx.notify();
                    });
                }
            }
        }));
    }

    fn apply_load(
        &mut self,
        result: Result<Vec<oath::Account>, PFError>,
        password: Option<String>,
        cx: &mut Context<Self>,
    ) {
        self.loading = false;
        match result {
            Ok(accounts) => {
                self.accounts = accounts;
                self.loaded = true;
                self.needs_password = false;
                self.last_window = self.now / 30;
                if password.is_some() {
                    self.password = password;
                }
            }
            Err(e) => {
                log::warn!("OATH 加载失败：{e}");
                cx.emit(AccountsEvent::Notification(format!("账户：{e}")));
            }
        }
        cx.notify();
    }

    /// 使用缓存密码重新获取验证码（供定时器和操作后使用）。
    fn reload(&mut self, cx: &mut Context<Self>) {
        if self.loading {
            return;
        }
        self.loading = true;
        self.last_window = self.now / 30;
        cx.notify();
        let pw = self.password.clone();
        let weak = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let list = cx
                .background_executor()
                .spawn(async move { DeviceRepo::oath_list_accounts_blocking(pw) })
                .await;
            let _ = weak.update(cx, |this, cx| this.apply_load(list, None, cx));
        }));
    }

    pub(super) fn open_unlock_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let view = cx.entity().downgrade();
        dialog::open_pin_prompt(
            "解锁账户",
            "输入此设备的 OATH 密码。",
            "OATH 密码",
            None,
            "解锁",
            window,
            cx,
            move |password, dialog_handle, cx| {
                let _ = view.update(cx, |this, cx| this.unlock(password, dialog_handle, cx));
            },
        );
    }

    fn unlock(
        &mut self,
        password: String,
        dh: WeakEntity<PinPromptContent>,
        cx: &mut Context<Self>,
    ) {
        if self.loading {
            return;
        }
        self.loading = true;
        cx.notify();
        let weak = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let pw = password.clone();
            let list = cx
                .background_executor()
                .spawn(async move { DeviceRepo::oath_list_accounts_blocking(Some(pw)) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                match &list {
                    Ok(_) => {
                        let _ = dh.update(cx, |d, cx| d.set_success("已解锁。".into(), cx));
                    }
                    Err(e) => {
                        let _ = dh.update(cx, |d, cx| d.set_error(format!("{e}"), cx));
                    }
                }
                this.apply_load(list, Some(password), cx);
            });
        }));
    }

    pub(super) fn refresh(&mut self, cx: &mut Context<Self>) {
        self.reload(cx);
    }

    /// 小程序当前是否设置了访问码。
    pub(super) fn password_is_set(&self) -> bool {
        self.needs_password || self.password.is_some()
    }

    pub(super) fn open_password_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let current = self.password.clone();
        let view = cx.entity().downgrade();
        dialog::open_pin_prompt(
            "OATH 密码",
            "输入新的 OATH 密码，或留空以移除密码保护。",
            "新 OATH 密码",
            None,
            "保存",
            window,
            cx,
            move |new_password, dialog_handle, cx| {
                let _ = view.update(cx, |this, cx| {
                    this.set_password(current.clone(), new_password, dialog_handle, cx)
                });
            },
        );
    }

    fn set_password(
        &mut self,
        current: Option<String>,
        new_password: String,
        dh: WeakEntity<PinPromptContent>,
        cx: &mut Context<Self>,
    ) {
        if self.loading {
            return;
        }
        self.loading = true;
        cx.notify();
        let new = (!new_password.trim().is_empty()).then(|| new_password.trim().to_string());
        let new_cache = new.clone();
        let weak = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { DeviceRepo::oath_set_password_blocking(current, new) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                this.loading = false;
                match res {
                    Ok(_) => {
                        this.password = new_cache;
                        let msg = if this.password.is_some() {
                            "密码已保存。"
                        } else {
                            "密码已移除。"
                        };
                        let _ = dh.update(cx, |d, cx| d.set_success(msg.into(), cx));
                        this.reload(cx);
                    }
                    Err(e) => {
                        let _ = dh.update(cx, |d, cx| d.set_error(format!("{e}"), cx));
                    }
                }
                cx.notify();
            });
        }));
    }

    pub(super) fn copy_code(&self, code: String, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(code));
        cx.emit(AccountsEvent::Notification("验证码已复制".into()));
    }

    /// 按需计算单个凭据的验证码（HOTP 或需触摸的场景）。
    pub(super) fn calculate(&mut self, id: String, period: u32, cx: &mut Context<Self>) {
        if self.loading {
            return;
        }
        self.loading = true;
        cx.notify();
        let pw = self.password.clone();
        let weak = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let id_bg = id.clone();
            let res = cx
                .background_executor()
                .spawn(async move { DeviceRepo::oath_calculate_blocking(pw, id_bg, period) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                this.loading = false;
                match res {
                    Ok(code) => {
                        if let Some(acc) = this.accounts.iter_mut().find(|a| a.id == id) {
                            acc.state = oath::CodeState::Code {
                                value: code,
                                period,
                            };
                        }
                    }
                    Err(e) => cx.emit(AccountsEvent::Notification(format!("计算：{e}"))),
                }
                cx.notify();
            });
        }));
    }

    pub(super) fn open_add_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let issuer = cx.new(|cx| {
            gpui_kit::component::input::InputState::new(window, cx)
                .placeholder("发行方（例如 GitHub）")
        });
        let account = cx.new(|cx| {
            gpui_kit::component::input::InputState::new(window, cx)
                .placeholder("账户（例如 you@example.com）")
        });
        let secret = cx.new(|cx| {
            gpui_kit::component::input::InputState::new(window, cx)
                .placeholder("Base32 密钥，或粘贴 otpauth:// URI")
        });
        let type_sel = select_state(window, cx, OPT_TYPE, 0);
        let algo_sel = select_state(window, cx, OPT_ALGO, 0);
        let period_sel = select_state(window, cx, OPT_PERIOD, 1); // 默认 30 秒
        let digits_sel = select_state(window, cx, OPT_DIGITS, 0);
        let touch_sel = select_state(window, cx, OPT_TOUCH, 0);

        let view = cx.entity().downgrade();
        let submit = {
            let issuer = issuer.clone();
            let account = account.clone();
            let secret = secret.clone();
            let type_sel = type_sel.clone();
            let algo_sel = algo_sel.clone();
            let period_sel = period_sel.clone();
            let digits_sel = digits_sel.clone();
            let touch_sel = touch_sel.clone();
            let view = view.clone();
            std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                let secret_v = secret.read(cx).text().to_string().trim().to_string();
                if secret_v.is_empty() {
                    return;
                }
                let parsed = if secret_v.starts_with("otpauth://") {
                    // 粘贴的 URI 自身包含所有字段；表单内容将被忽略。
                    oath::parse_otpauth(&secret_v)
                } else {
                    let account_v = account.read(cx).text().to_string().trim().to_string();
                    if account_v.is_empty() {
                        Err("请输入账户名称".to_string())
                    } else {
                        match oath::base32_decode(&secret_v).filter(|s| !s.is_empty()) {
                            None => Err("base32 密钥无效".to_string()),
                            Some(bytes) => {
                                let issuer_v =
                                    issuer.read(cx).text().to_string().trim().to_string();
                                let oath_type = if selected_key(&type_sel, OPT_TYPE, cx) == 1 {
                                    oath::OathType::Hotp
                                } else {
                                    oath::OathType::Totp
                                };
                                let algorithm = match selected_key(&algo_sel, OPT_ALGO, cx) {
                                    2 => oath::HashAlgo::Sha256,
                                    3 => oath::HashAlgo::Sha512,
                                    _ => oath::HashAlgo::Sha1,
                                };
                                Ok(oath::NewCredential {
                                    issuer: (!issuer_v.is_empty()).then_some(issuer_v),
                                    account: account_v,
                                    secret: bytes,
                                    oath_type,
                                    algorithm,
                                    digits: selected_key(&digits_sel, OPT_DIGITS, cx),
                                    period: selected_key(&period_sel, OPT_PERIOD, cx) as u32,
                                    counter: 0,
                                    touch: selected_key(&touch_sel, OPT_TOUCH, cx) == 1,
                                })
                            }
                        }
                    }
                };
                match parsed {
                    Ok(cred) => {
                        window.close_dialog(cx);
                        let status = dialog::open_status_dialog("正在添加账户", window, cx);
                        let _ = view.update(cx, |this, cx| this.execute_add(cred, status, cx));
                    }
                    Err(e) => {
                        let _ = view.update(cx, |_, cx| {
                            cx.emit(AccountsEvent::Notification(e));
                        });
                    }
                }
            })
        };

        window.open_dialog(cx, move |dialog, _window, _| {
            let issuer = issuer.clone();
            let account = account.clone();
            let secret = secret.clone();
            let type_sel = type_sel.clone();
            let algo_sel = algo_sel.clone();
            let period_sel = period_sel.clone();
            let digits_sel = digits_sel.clone();
            let touch_sel = touch_sel.clone();
            let submit_ok = submit.clone();
            let submit_btn = submit.clone();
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
                .title("添加账户")
                .child("填写详细信息，或将 otpauth:// URI 粘贴到密钥字段。")
                .child(
                    gpui_kit::component::v_flex()
                        .gap_3()
                        .pb_2()
                        .child("发行方")
                        .child(gpui_kit::component::input::Input::new(&issuer))
                        .child("账户")
                        .child(gpui_kit::component::input::Input::new(&account))
                        .child("密钥")
                        .child(gpui_kit::component::input::Input::new(&secret))
                        .child(
                            gpui_kit::component::h_flex()
                                .gap_3()
                                .child(field("账户类型", &type_sel))
                                .child(field("算法", &algo_sel)),
                        )
                        .child(
                            gpui_kit::component::h_flex()
                                .gap_3()
                                .child(field("周期（基于时间）", &period_sel))
                                .child(field("位数", &digits_sel)),
                        )
                        .child(field("触摸", &touch_sel)),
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
                        gpui_kit::component::button::Button::new("add")
                            .primary()
                            .label("添加")
                            .on_click(move |_, window, cx| submit(window, cx)),
                    ])
                })
        });
    }

    fn execute_add(
        &mut self,
        cred: oath::NewCredential,
        status: WeakEntity<dialog::StatusContent>,
        cx: &mut Context<Self>,
    ) {
        self.loading = true;
        cx.notify();
        let pw = self.password.clone();
        let weak = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { DeviceRepo::oath_add_blocking(pw, cred) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                this.loading = false;
                match res {
                    Ok(_) => {
                        let _ = status.update(cx, |d, cx| d.set_success("账户已添加。".into(), cx));
                        this.reload(cx);
                    }
                    Err(e) => {
                        let _ = status.update(cx, |d, cx| d.set_error(format!("{e}"), cx));
                    }
                }
                cx.notify();
            });
        }));
    }

    pub(super) fn open_rename_dialog(
        &mut self,
        acc: &oath::Account,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let old_id = acc.id.clone();
        let oath_type = acc.oath_type;
        let period = acc.period;
        let issuer = cx.new(|cx| {
            gpui_kit::component::input::InputState::new(window, cx)
                .placeholder("发行方")
                .default_value(acc.issuer.clone().unwrap_or_default())
        });
        let account = cx.new(|cx| {
            gpui_kit::component::input::InputState::new(window, cx)
                .placeholder("账户")
                .default_value(acc.account.clone())
        });

        let view = cx.entity().downgrade();
        let submit = {
            let issuer = issuer.clone();
            let account = account.clone();
            let view = view.clone();
            std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                let new_issuer = issuer.read(cx).text().to_string();
                let new_account = account.read(cx).text().to_string();
                let acct = new_account.trim();
                if acct.is_empty() {
                    return;
                }
                let iss = new_issuer.trim();
                let new_id =
                    oath::build_cred_id((!iss.is_empty()).then_some(iss), acct, oath_type, period);
                window.close_dialog(cx);
                if new_id == old_id {
                    return;
                }
                let status = dialog::open_status_dialog("正在重命名账户", window, cx);
                let old = old_id.clone();
                let _ = view.update(cx, |this, cx| this.execute_rename(old, new_id, status, cx));
            })
        };

        window.open_dialog(cx, move |dialog, _window, _| {
            let issuer = issuer.clone();
            let account = account.clone();
            let submit_ok = submit.clone();
            let submit_btn = submit.clone();
            dialog
                .title("重命名账户")
                .child("修改发行方和账户名称。")
                .child(
                    gpui_kit::component::v_flex()
                        .gap_3()
                        .pb_2()
                        .child("发行方")
                        .child(gpui_kit::component::input::Input::new(&issuer))
                        .child("账户")
                        .child(gpui_kit::component::input::Input::new(&account)),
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
                        gpui_kit::component::button::Button::new("rename")
                            .primary()
                            .label("重命名")
                            .on_click(move |_, window, cx| submit(window, cx)),
                    ])
                })
        });
    }

    fn execute_rename(
        &mut self,
        old_id: String,
        new_id: String,
        status: WeakEntity<dialog::StatusContent>,
        cx: &mut Context<Self>,
    ) {
        self.loading = true;
        cx.notify();
        let pw = self.password.clone();
        let weak = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { DeviceRepo::oath_rename_blocking(pw, old_id, new_id) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                this.loading = false;
                match res {
                    Ok(_) => {
                        let _ =
                            status.update(cx, |d, cx| d.set_success("账户已重命名。".into(), cx));
                        this.reload(cx);
                    }
                    Err(e) => {
                        let _ = status.update(cx, |d, cx| d.set_error(format!("{e}"), cx));
                    }
                }
                cx.notify();
            });
        }));
    }

    pub(super) fn open_delete_dialog(
        &mut self,
        acc: &oath::Account,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let id = acc.id.clone();
        let label = acc.issuer.clone().unwrap_or_else(|| acc.account.clone());
        let view = cx.entity().downgrade();
        dialog::open_confirm(
            "删除账户",
            format!("确定删除账户“{label}”吗？此操作无法撤销。"),
            "删除",
            gpui_kit::component::button::ButtonVariant::Danger,
            window,
            cx,
            move |dialog_handle, _, cx| {
                let _ = view.update(cx, |this, cx| {
                    this.execute_delete(id.clone(), dialog_handle, cx)
                });
            },
        );
    }

    fn execute_delete(
        &mut self,
        id: String,
        dh: WeakEntity<ConfirmContent>,
        cx: &mut Context<Self>,
    ) {
        self.loading = true;
        cx.notify();
        let pw = self.password.clone();
        let weak = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { DeviceRepo::oath_delete_blocking(pw, id) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                this.loading = false;
                match res {
                    Ok(_) => {
                        let _ = dh.update(cx, |d, cx| d.set_success("账户已删除。".into(), cx));
                        this.reload(cx);
                    }
                    Err(e) => {
                        let _ = dh.update(cx, |d, cx| d.set_error(format!("{e}"), cx));
                    }
                }
                cx.notify();
            });
        }));
    }

    pub(super) fn open_reset_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let view = cx.entity().downgrade();
        dialog::open_confirm(
            "重置 OATH 小程序",
            "此操作将永久删除所有账户和 OATH 密码，且无法撤销。".to_string(),
            "重置",
            gpui_kit::component::button::ButtonVariant::Danger,
            window,
            cx,
            move |_dialog_handle, window, cx| {
                window.close_dialog(cx);
                let _ = view.update(cx, |this, cx| this.execute_reset(window, cx));
            },
        );
    }

    fn execute_reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.loading {
            return;
        }
        self.loading = true;
        cx.notify();
        let status = dialog::open_status_dialog("正在重置 OATH 小程序", window, cx);
        let weak = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let res = cx
                .background_executor()
                .spawn(async { DeviceRepo::oath_reset_blocking() })
                .await;
            let _ = weak.update(cx, |this, cx| {
                this.loading = false;
                match res {
                    Ok(_) => {
                        let _ = status
                            .update(cx, |d, cx| d.set_success("OATH 小程序已重置。".into(), cx));
                        this.accounts.clear();
                        this.loaded = false;
                        this.password = None;
                        this.try_initial_load(cx);
                    }
                    Err(e) => {
                        let _ = status.update(cx, |d, cx| d.set_error(format!("{e}"), cx));
                    }
                }
                cx.notify();
            });
        }));
    }
}
