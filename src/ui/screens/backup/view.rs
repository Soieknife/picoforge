//! 备份界面渲染。

use crate::ui::components::button::ButtonColors;
use crate::ui::components::button::PFButton;
use crate::ui::components::card::Card;
use crate::ui::components::page_view::PageView;
use crate::ui::screens::backup::view_model::BackupViewModel;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::{ActiveTheme, Disableable, Icon, StyledExt, Theme, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

fn empty_state(heading: &str, body: String, theme: &Theme) -> AnyElement {
    v_flex()
        .items_center()
        .justify_center()
        .h_64()
        .gap_2()
        .border_1()
        .border_color(theme.border)
        .rounded_xl()
        .child(div().font_semibold().child(heading.to_string()))
        .child(
            div()
                .text_sm()
                .max_w(px(380.))
                .text_color(theme.muted_foreground)
                .child(body),
        )
        .into_any_element()
}

impl BackupViewModel {
    fn action_row(
        &self,
        title: &'static str,
        subtitle: &'static str,
        btn: impl IntoElement,
        theme: &Theme,
    ) -> impl IntoElement {
        h_flex()
            .items_center()
            .justify_between()
            .p_4()
            .border_1()
            .border_color(theme.border)
            .rounded_lg()
            .child(
                v_flex()
                    .gap_0p5()
                    .child(div().font_medium().child(title))
                    .child(
                        div()
                            .text_sm()
                            .text_color(theme.muted_foreground)
                            .child(subtitle),
                    ),
            )
            .child(btn)
    }

    fn exported_card(&self, phrase: &str, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let copy = {
            let p = phrase.to_string();
            Button::new("bk-copy")
                .label("复制")
                .ghost()
                .on_click(cx.listener(move |_, _, _, cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string(p.clone()));
                }))
        };
        let clear = Button::new("bk-clear")
            .label("从界面清除")
            .ghost()
            .on_click(cx.listener(|this, _, _, cx| this.clear_exported(cx)));

        Card::new()
            .title("恢复短语")
            .description("仅显示一次 —— 请立即抄写，然后封存窗口")
            .icon(Icon::default().path("icons/key-round.svg"))
            .header_right(h_flex().gap_2().child(copy).child(clear))
            .child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .p_3()
                            .rounded_md()
                            .bg(rgb(0x18181b))
                            .text_color(rgb(0xf59e0b))
                            .text_sm()
                            .child("任何持有此短语的人都能克隆您的 FIDO 身份。请离线保存，切勿粘贴到任何网站。"),
                    )
                    .child(
                        div()
                            .p_4()
                            .rounded_lg()
                            .border_1()
                            .border_color(theme.border)
                            .font_family("monospace")
                            .text_sm()
                            .child(phrase.to_string()),
                    ),
            )
            .into_any_element()
    }
}

impl Render for BackupViewModel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        const TITLE: &str = "备份";
        const SUBTITLE: &str = "钱包式 FIDO 种子备份与恢复。";

        if let Some((heading, body)) = self.gate(cx).message() {
            let theme = cx.theme();
            return PageView::build(TITLE, SUBTITLE, empty_state(heading, body, theme), theme)
                .into_any_element();
        }

        let status = self.status;
        let exported = self.exported.clone();

        let exported_card = exported.map(|p| self.exported_card(&p, cx));
        let theme = cx.theme();

        let refresh_btn = Button::new("bk-refresh")
            .icon(Icon::default().path("icons/refresh-cw.svg"))
            .map(|button| {
                ButtonColors::new(cx)
                    .color(rgb(0x1b1b1d).into())
                    .hover(rgb(0x232325).into())
                    .active(rgb(0x3f3f46).into())
                    .border(theme.border)
                    .apply(button, self.loading, cx)
            })
            .disabled(self.loading)
            .on_click(cx.listener(|this, _, _, cx| this.refresh(cx)));
        let export_btn = Button::new("bk-export")
            .label("导出种子")
            .danger()
            .disabled(self.loading)
            .on_click(cx.listener(|this, _, window, cx| this.open_export(window, cx)));
        let seal_btn = PFButton::new("封存窗口")
            .id("bk-seal")
            .with_colors(rgb(0x222225), rgb(0x2a2a2d), rgb(0x333336))
            .disabled(self.loading)
            .on_click(cx.listener(|this, _, window, cx| this.open_finalize(window, cx)));
        let restore_btn = Button::new("bk-restore")
            .label("恢复种子")
            .danger()
            .disabled(self.loading)
            .on_click(cx.listener(|this, _, window, cx| this.open_restore(window, cx)));

        let status_card = {
            let body = match status {
                Some(s) => {
                    let yn = |b: bool| if b { "是" } else { "否" };
                    let export_state = if s.sealed {
                        "已封存（恢复出厂设置前拒绝导出）"
                    } else if s.has_seed {
                        "开放 —— 种子可导出一次"
                    } else {
                        "无种子"
                    };
                    v_flex()
                        .gap_2()
                        .child(
                            div()
                                .text_sm()
                                .child(format!("种子存在：{}", yn(s.has_seed))),
                        )
                        .child(div().text_sm().child(format!("导出窗口：{export_state}")))
                        .into_any_element()
                }
                None => div()
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child("正在读取备份状态……")
                    .into_any_element(),
            };
            Card::new()
                .title("备份状态")
                .description("是否存在种子以及导出窗口是否开放")
                .icon(Icon::default().path("icons/cpu.svg"))
                .header_right(refresh_btn)
                .child(body)
        };

        let export_card = Card::new()
            .title("导出")
            .description("以 24 个单词的短语显示种子，然后封存窗口")
            .icon(Icon::default().path("icons/lock-open.svg"))
            .child(
                v_flex()
                    .gap_2()
                    .child(self.action_row(
                        "导出种子",
                        "显示恢复短语（离线；需要 PIN 或触摸）",
                        export_btn,
                        theme,
                    ))
                    .child(self.action_row(
                        "封存导出窗口",
                        "恢复出厂设置前拒绝进一步导出",
                        seal_btn,
                        theme,
                    )),
            );

        let restore_card = Card::new()
            .title("恢复")
            .description("从 24 个单词的短语安装种子")
            .icon(Icon::default().path("icons/lock.svg"))
            .child(self.action_row("恢复种子", "用恢复短语替换 FIDO 身份", restore_btn, theme));

        let content = v_flex()
            .gap_6()
            .child(status_card)
            .children(exported_card)
            .child(export_card)
            .child(restore_card);

        PageView::build(TITLE, SUBTITLE, content, theme).into_any_element()
    }
}
