//! 用于 Yubico OTP 和 OATH 凭据的槽位烧录对话框表单。

use crate::error::PFError;
use crate::ui::components::dialog;
use crate::ui::components::form::{LabeledU8, select_state, selected_key};
use crate::ui::models::device::{DeviceRepo, otp};
use crate::ui::screens::slots::view_model::{SlotsEvent, SlotsViewModel};
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::select::{Select, SelectEvent, SelectState};
use gpui_kit::component::{WindowExt, h_flex, v_flex};
use gpui_kit::*;

const OPT_TYPE: &[(&str, u8)] = &[
    ("质询-响应", 0),
    ("OATH-HOTP", 1),
    ("静态密码", 2),
    ("Yubico OTP", 3),
];
const OPT_TOUCH: &[(&str, u8)] = &[("不需要", 0), ("需要触摸", 1)];
const OPT_DIGITS: &[(&str, u8)] = &[("6 位数字", 6), ("8 位数字", 8)];
const OPT_APPEND: &[(&str, u8)] = &[("否", 0), ("追加回车符", 1)];

/// 将可选的十六进制访问码解析为固定的 6 字节代码（为空时全为零）。
pub(super) fn parse_acc(hex_str: &str) -> Option<[u8; 6]> {
    let t = hex_str.trim();
    if t.is_empty() {
        return Some([0u8; 6]);
    }
    let bytes = hex::decode(t).ok()?;
    if bytes.len() > 6 {
        return None;
    }
    let mut acc = [0u8; 6];
    acc[..bytes.len()].copy_from_slice(&bytes);
    Some(acc)
}

/// 嵌入对话框中的响应式槽位烧录表单。拥有所有输入框和下拉框；当凭据类型改变时重新渲染。
pub struct ProgramSlotForm {
    slot: u8,
    view: WeakEntity<SlotsViewModel>,
    type_sel: Entity<SelectState<Vec<LabeledU8>>>,
    touch_sel: Entity<SelectState<Vec<LabeledU8>>>,
    digits_sel: Entity<SelectState<Vec<LabeledU8>>>,
    append_sel: Entity<SelectState<Vec<LabeledU8>>>,
    secret: Entity<InputState>,
    password: Entity<InputState>,
    yk_public: Entity<InputState>,
    yk_private: Entity<InputState>,
    yk_key: Entity<InputState>,
    new_acc: Entity<InputState>,
    cur_acc: Entity<InputState>,
    _sub: Subscription,
}

/// 为 `slot` 构建表单并打开烧录对话框。
pub(super) fn open(slot: u8, window: &mut Window, cx: &mut Context<SlotsViewModel>) {
    let type_sel = select_state(window, cx, OPT_TYPE, 0);
    let touch_sel = select_state(window, cx, OPT_TOUCH, 0);
    let digits_sel = select_state(window, cx, OPT_DIGITS, 0);
    let append_sel = select_state(window, cx, OPT_APPEND, 0);
    let input = |ph: &str, window: &mut Window, cx: &mut Context<SlotsViewModel>| {
        let ph = ph.to_string();
        cx.new(|cx| InputState::new(window, cx).placeholder(ph))
    };
    let secret = input("密钥（hex）", window, cx);
    let password = input("要输入的密码（ASCII）", window, cx);
    let yk_public = input("Public ID（modhex）", window, cx);
    let yk_private = input("Private ID（hex）", window, cx);
    let yk_key = input("密钥（hex）", window, cx);
    let new_acc = input("设置访问码（hex，可选）", window, cx);
    let cur_acc = input("当前访问码（如受保护）", window, cx);
    let view = cx.entity().downgrade();

    let form = cx.new(|cx| {
        let sub = cx.subscribe(
            &type_sel,
            |_this: &mut ProgramSlotForm, _, _e: &SelectEvent<Vec<LabeledU8>>, cx| cx.notify(),
        );
        ProgramSlotForm {
            slot,
            view,
            type_sel,
            touch_sel,
            digits_sel,
            append_sel,
            secret,
            password,
            yk_public,
            yk_private,
            yk_key,
            new_acc,
            cur_acc,
            _sub: sub,
        }
    });

    window.open_dialog(cx, move |dialog, _w, _| {
        let body = form.clone();
        let footer_form = form.clone();
        dialog
            .title(format!("烧录槽位 {slot}"))
            .child(body)
            .footer({
                let f = footer_form.clone();
                gpui_kit::component::dialog::DialogFooter::new().children(vec![
                    Button::new("cancel")
                        .label("取消")
                        .on_click(|_, window, cx| window.close_dialog(cx)),
                    Button::new("program").primary().label("烧录").on_click(
                        move |_, window, cx| {
                            let f = f.clone();
                            f.update(cx, |f, cx| f.submit(window, cx));
                        },
                    ),
                ])
            })
    });
}

impl ProgramSlotForm {
    fn notify(&self, cx: &mut Context<Self>, msg: &str) {
        let _ = self.view.update(cx, |_, cx| {
            cx.emit(SlotsEvent::Notification(msg.to_string()))
        });
    }

    /// 关闭表单对话框，显示状态对话框，并运行烧录操作。
    fn dispatch(
        &self,
        window: &mut Window,
        cx: &mut Context<Self>,
        op: impl FnOnce() -> Result<(), PFError> + Send + 'static,
        msg: String,
    ) {
        window.close_dialog(cx);
        let status = dialog::open_status_dialog("正在烧录槽位", window, cx);
        let _ = self
            .view
            .update(cx, |vm, cx| vm.execute_program(op, msg, status, cx));
    }

    fn submit(&self, window: &mut Window, cx: &mut Context<Self>) {
        let ty = selected_key(&self.type_sel, OPT_TYPE, cx);
        let append_cr = selected_key(&self.append_sel, OPT_APPEND, cx) == 1;
        let touch = selected_key(&self.touch_sel, OPT_TOUCH, cx) == 1;
        let digits8 = selected_key(&self.digits_sel, OPT_DIGITS, cx) == 8;

        let (new_a, cur_a) = match (
            parse_acc(&self.new_acc.read(cx).text().to_string()),
            parse_acc(&self.cur_acc.read(cx).text().to_string()),
        ) {
            (Some(n), Some(c)) => (n, c),
            _ => return self.notify(cx, "访问码必须为 hex，且长度不超过 6 字节"),
        };
        let slot = self.slot;
        let hex_secret = |s: &Entity<InputState>, cx: &mut Context<Self>| match hex::decode(
            s.read(cx).text().to_string().trim(),
        ) {
            Ok(b) if !b.is_empty() && b.len() <= 20 => Some(b),
            _ => None,
        };

        match ty {
            0 => {
                let Some(bytes) = hex_secret(&self.secret, cx) else {
                    return self.notify(cx, "密钥必须是 1–20 字节的 hex");
                };
                self.dispatch(
                    window,
                    cx,
                    move || {
                        DeviceRepo::otp_program_chalresp_blocking(slot, bytes, touch, new_a, cur_a)
                    },
                    "质询-响应已烧录。".into(),
                );
            }
            1 => {
                let Some(bytes) = hex_secret(&self.secret, cx) else {
                    return self.notify(cx, "密钥必须是 1–20 字节的 hex");
                };
                self.dispatch(
                    window,
                    cx,
                    move || {
                        DeviceRepo::otp_program_hotp_blocking(
                            slot, bytes, digits8, append_cr, new_a, cur_a,
                        )
                    },
                    "OATH-HOTP 已烧录。".into(),
                );
            }
            2 => {
                let scancodes =
                    match otp::ascii_to_scancodes(self.password.read(cx).text().to_string().trim())
                    {
                        Some(s) if !s.is_empty() => s,
                        _ => return self.notify(cx, "密码必须是 ASCII 字符，长度为 1–38 个字符"),
                    };
                self.dispatch(
                    window,
                    cx,
                    move || {
                        DeviceRepo::otp_program_static_blocking(
                            slot, scancodes, append_cr, new_a, cur_a,
                        )
                    },
                    "静态密码已烧录。".into(),
                );
            }
            _ => {
                let public =
                    match otp::modhex_decode(self.yk_public.read(cx).text().to_string().trim()) {
                        Some(p) if !p.is_empty() && p.len() <= 16 => p,
                        _ => {
                            return self
                                .notify(cx, "Public ID 必须是 modhex（≤ 16 字节）——请点击“生成”");
                        }
                    };
                let private: [u8; 6] =
                    match hex::decode(self.yk_private.read(cx).text().to_string().trim()) {
                        Ok(b) if b.len() == 6 => b.try_into().unwrap(),
                        _ => {
                            return self.notify(cx, "Private ID 必须是 6 字节的 hex——请点击“生成”");
                        }
                    };
                let key: [u8; 16] =
                    match hex::decode(self.yk_key.read(cx).text().to_string().trim()) {
                        Ok(b) if b.len() == 16 => b.try_into().unwrap(),
                        _ => {
                            return self.notify(cx, "密钥必须是 16 字节的 hex——请点击“生成”");
                        }
                    };
                let msg = format!(
                    "Yubico OTP 已烧录。请在验证服务器上注册：\nPublic ID：{}\nPrivate ID：{}\n密钥：{}",
                    otp::modhex_encode(&public),
                    hex::encode(private),
                    hex::encode(key),
                );
                self.dispatch(
                    window,
                    cx,
                    move || {
                        DeviceRepo::otp_program_yubico_blocking(
                            slot, public, private, key, append_cr, new_a, cur_a,
                        )
                    },
                    msg,
                );
            }
        }
    }

    /// 带有“生成”按钮的带标签输入框，点击后运行 `on_gen`。
    fn input_with_generate(
        &self,
        label: &str,
        input: &Entity<InputState>,
        gen_id: &'static str,
        on_gen: impl Fn(&mut Window, &mut App) + 'static,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        v_flex()
            .gap_1()
            .child(label.to_string())
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(v_flex().flex_1().child(Input::new(input)))
                    .child(
                        Button::new(gen_id)
                            .label("生成")
                            .outline()
                            .on_click(cx.listener(move |_, _, window, cx| on_gen(window, cx))),
                    ),
            )
            .into_any_element()
    }
}

fn labeled_select(label: &str, sel: &Entity<SelectState<Vec<LabeledU8>>>) -> AnyElement {
    v_flex()
        .gap_1()
        .flex_1()
        .child(label.to_string())
        .child(Select::new(sel).w_full().bg(rgb(0x222225)))
        .into_any_element()
}

fn labeled_input(label: &str, input: &Entity<InputState>) -> AnyElement {
    v_flex()
        .gap_1()
        .flex_1()
        .child(label.to_string())
        .child(Input::new(input))
        .into_any_element()
}

impl Render for ProgramSlotForm {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let ty = selected_key(&self.type_sel, OPT_TYPE, cx);

        // 所选凭据类型特有的字段。
        let type_fields = match ty {
            0 => v_flex()
                .gap_3()
                .child(self.input_with_generate(
                    "密钥（hex，≤ 20 字节）",
                    &self.secret,
                    "gen-secret",
                    {
                        let secret = self.secret.clone();
                        move |window, cx| {
                            if let Ok(s) = otp::random_secret() {
                                secret
                                    .update(cx, |st, cx| st.set_value(hex::encode(s), window, cx));
                            }
                        }
                    },
                    cx,
                ))
                .child(labeled_select("触摸", &self.touch_sel))
                .into_any_element(),
            1 => v_flex()
                .gap_3()
                .child(self.input_with_generate(
                    "密钥（hex，≤ 20 字节）",
                    &self.secret,
                    "gen-secret",
                    {
                        let secret = self.secret.clone();
                        move |window, cx| {
                            if let Ok(s) = otp::random_secret() {
                                secret
                                    .update(cx, |st, cx| st.set_value(hex::encode(s), window, cx));
                            }
                        }
                    },
                    cx,
                ))
                .child(
                    h_flex()
                        .gap_3()
                        .child(labeled_select("位数", &self.digits_sel))
                        .child(labeled_select("追加回车符", &self.append_sel)),
                )
                .into_any_element(),
            2 => v_flex()
                .gap_3()
                .child(self.input_with_generate(
                    "密码（ASCII，1–38 个字符）",
                    &self.password,
                    "gen-password",
                    {
                        let password = self.password.clone();
                        move |window, cx| {
                            if let Ok(s) = otp::random_secret() {
                                password.update(cx, |st, cx| {
                                    st.set_value(otp::modhex_encode(&s[..8]), window, cx)
                                });
                            }
                        }
                    },
                    cx,
                ))
                .child(labeled_select("追加回车符", &self.append_sel))
                .into_any_element(),
            _ => v_flex()
                .gap_3()
                .child(labeled_input("Public ID（modhex）", &self.yk_public))
                .child(labeled_input("Private ID（hex，6 字节）", &self.yk_private))
                .child(labeled_input("密钥（hex，16 字节）", &self.yk_key))
                .child(
                    h_flex()
                        .justify_between()
                        .items_center()
                        .child(labeled_select("追加回车符", &self.append_sel)),
                )
                .child(
                    Button::new("gen-yubico")
                        .label("生成密钥")
                        .outline()
                        .on_click(cx.listener({
                            let (pubf, privf, keyf) = (
                                self.yk_public.clone(),
                                self.yk_private.clone(),
                                self.yk_key.clone(),
                            );
                            move |_, _, window, cx| {
                                if let Ok((p, pv, k)) = otp::random_yubico() {
                                    pubf.update(cx, |st, cx| {
                                        st.set_value(otp::modhex_encode(&p), window, cx)
                                    });
                                    privf.update(cx, |st, cx| {
                                        st.set_value(hex::encode(pv), window, cx)
                                    });
                                    keyf.update(cx, |st, cx| {
                                        st.set_value(hex::encode(k), window, cx)
                                    });
                                }
                            }
                        })),
                )
                .into_any_element(),
        };

        v_flex()
            .gap_3()
            .pb_2()
            .child(labeled_select("凭据类型", &self.type_sel))
            .child(type_fields)
            .child(
                v_flex()
                    .gap_1()
                    .pt_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(0x8b8b8f))
                            .child("槽位访问码（可选）"),
                    )
                    .child(
                        h_flex()
                            .gap_3()
                            .child(labeled_input("设置新访问码", &self.new_acc))
                            .child(labeled_input("当前访问码", &self.cur_acc)),
                    ),
            )
    }
}
