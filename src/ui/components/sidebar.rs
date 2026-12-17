//! 应用侧边栏，包含导航项与收起功能。

use crate::ui::app::Destination;
use crate::ui::components::button::PFIconButton;
use crate::ui::models::device::{DeviceMethod, DeviceRepo};
use gpui_kit::component::{
    ActiveTheme, Icon, IconName, Side,
    button::{Button, ButtonVariants},
    h_flex,
    sidebar::*,
    v_flex,
};
use gpui_kit::*;

/// [`AppSidebar`] 向其订阅者发出的事件。
pub enum SidebarEvent {
    /// 导航到指定目标屏幕。
    Navigate(Destination),
    /// 重新轮询设备硬件。
    RefreshDevice,
}

impl EventEmitter<SidebarEvent> for AppSidebar {}

/// 自包含的导航侧边栏，管理收起状态、宽度动画与切换按钮的悬停状态。
pub struct AppSidebar {
    pub(crate) collapsed: bool,
    pub(crate) toggle_hovered: bool,
    current_width: Pixels,
    active_destination: Destination,
    device: Entity<DeviceRepo>,
}

impl AppSidebar {
    pub fn new(active_destination: Destination, device: Entity<DeviceRepo>) -> Self {
        Self {
            collapsed: false,
            toggle_hovered: false,
            current_width: px(255.),
            active_destination,
            device,
        }
    }

    /// 当前动画中的侧边栏宽度（像素）。
    pub fn current_width(&self) -> Pixels {
        self.current_width
    }

    /// 侧边栏当前是否已收起。
    pub fn collapsed(&self) -> bool {
        self.collapsed
    }

    /// 侧边栏切换按钮当前是否被悬停。
    pub fn toggle_hovered(&self) -> bool {
        self.toggle_hovered
    }

    /// 更新当前高亮的导航项。
    pub fn set_active_destination(&mut self, dest: Destination) {
        self.active_destination = dest;
    }

    fn menu_item(
        &self,
        cx: &mut Context<Self>,
        label: &'static str,
        icon_path: &'static str,
        dest: Destination,
    ) -> SidebarMenuItem {
        SidebarMenuItem::new(label)
            .icon(Icon::default().path(icon_path))
            .active(self.active_destination == dest)
            .on_click(cx.listener(move |_, _, _, cx| {
                cx.emit(SidebarEvent::Navigate(dest));
            }))
    }

    fn menu_item_icon_name(
        &self,
        cx: &mut Context<Self>,
        label: &'static str,
        icon: IconName,
        dest: Destination,
    ) -> SidebarMenuItem {
        SidebarMenuItem::new(label)
            .icon(icon)
            .active(self.active_destination == dest)
            .on_click(cx.listener(move |_, _, _, cx| {
                cx.emit(SidebarEvent::Navigate(dest));
            }))
    }
}

impl Render for AppSidebar {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let is_window_wide = window.bounds().size.width > px(800.0);
        let is_collapsed = self.collapsed || !is_window_wide;

        let target_width = if is_collapsed { px(48.) } else { px(255.) };

        if (self.current_width - target_width).abs() > px(0.1) {
            self.current_width = self.current_width + (target_width - self.current_width) * 0.2;
            window.request_animation_frame();
        } else {
            self.current_width = target_width;
        }

        let state = self.device.read(cx);
        let status_owned = state.status.clone();
        let error_owned = state.error.clone();
        let refreshing = state.loading;

        let sidebar_bg = cx.theme().sidebar;
        let sidebar_fg = cx.theme().sidebar_foreground;
        let border_color = cx.theme().sidebar_border;
        let muted_foreground = cx.theme().muted_foreground;

        let sidebar_width = self.current_width;
        let collapsed = is_collapsed;

        // ── 标题栏 ────────────────────────────────────────────────────
        let header = {
            let padding_anim_t = ((sidebar_width - px(48.)) / (px(255.) - px(48.))).clamp(0.0, 1.0);
            let padding_left = px(8.) + (px(16.) - px(8.)) * padding_anim_t;

            let width_icon_start = px(120.);
            let t_icon = ((sidebar_width - px(48.)) / (width_icon_start - px(48.))).clamp(0.0, 1.0);
            let icon_size = px(32.) + (px(48.) - px(32.)) * t_icon;

            let width_text_start = px(200.);
            let text_opacity: f32 = if sidebar_width > width_text_start {
                ((sidebar_width - width_text_start) / (px(255.) - width_text_start)).clamp(0.0, 1.0)
            } else {
                0.0
            };

            h_flex()
                .w_full()
                .items_center()
                .bg(sidebar_bg)
                .pt_4()
                .justify_start()
                .pl(padding_left)
                .child(
                    img("appIcons/in.suyogtandel.picoforge.svg")
                        .w(icon_size)
                        .h(icon_size)
                        .flex_shrink_0(),
                )
                .children(if sidebar_width > px(60.) {
                    Some(
                        div()
                            .ml_2()
                            .opacity(text_opacity)
                            .child("PicoForge")
                            .font_weight(gpui_kit::FontWeight::EXTRA_BOLD)
                            .text_color(sidebar_fg),
                    )
                } else {
                    None
                })
        };

        // ── 导航项（gpui-component Sidebar）────────────────────────
        let nav_collapsed = sidebar_width < px(120.);
        // SidebarMenu 会在每个分组内部提供 gap_2。标题消失后，
        // 在分组之间保持相同的间距，使图标栏的节奏一致。
        let menu = || {
            if nav_collapsed {
                SidebarMenu::new().mb_2()
            } else {
                SidebarMenu::new()
            }
        };
        let nav_sidebar = Sidebar::new("navigation")
            .side(Side::Left)
            .collapsed(nav_collapsed)
            .collapsible(SidebarCollapsible::Icon)
            .w_full()
            .bg(sidebar_bg)
            .border_0()
            // 分组展示，让面板呈现为多个板块而非一长串列表：
            // 设备概览、凭据小程序、RS-Key 的保护功能，
            // 然后是设备级别的系统操作（「注销」紧挨「关于」上方，
            // 作为列表末尾的退役操作）。
            .child(SidebarGroup::new("设备").child(menu().child(self.menu_item(
                cx,
                "主页",
                "icons/house.svg",
                Destination::Home,
            ))))
            .child(
                SidebarGroup::new("凭据").child(
                    menu()
                        .child(self.menu_item(
                            cx,
                            "通行密钥",
                            "icons/key-round.svg",
                            Destination::Passkeys,
                        ))
                        .child(self.menu_item(
                            cx,
                            "账户",
                            "icons/users-round.svg",
                            Destination::Accounts,
                        ))
                        .child(self.menu_item(
                            cx,
                            "槽位",
                            "icons/touch-app.svg",
                            Destination::Slots,
                        ))
                        .child(self.menu_item(cx, "PIV", "icons/shield.svg", Destination::Piv))
                        .child(self.menu_item(
                            cx,
                            "OpenPGP",
                            "icons/scroll-text.svg",
                            Destination::OpenPgp,
                        )),
                ),
            )
            .child(
                SidebarGroup::new("保护").child(
                    menu()
                        .child(self.menu_item(
                            cx,
                            "审计",
                            "icons/book-open.svg",
                            Destination::Audit,
                        ))
                        .child(self.menu_item(cx, "备份", "icons/save.svg", Destination::Backup))
                        .child(self.menu_item(cx, "锁定", "icons/lock.svg", Destination::Lock))
                        .child(self.menu_item(
                            cx,
                            "证明",
                            "icons/building-2.svg",
                            Destination::Attestation,
                        )),
                ),
            )
            .child(
                SidebarGroup::new("系统").child(
                    SidebarMenu::new()
                        .child(self.menu_item(
                            cx,
                            "配置",
                            "icons/settings.svg",
                            Destination::Configuration,
                        ))
                        .child(self.menu_item(
                            cx,
                            "安全",
                            "icons/shield-check.svg",
                            Destination::Security,
                        ))
                        .child(self.menu_item(
                            cx,
                            "注销",
                            "icons/trash-2.svg",
                            Destination::Offboard,
                        ))
                        .child(self.menu_item_icon_name(
                            cx,
                            "关于",
                            IconName::Info,
                            Destination::About,
                        )),
                ),
            );

        // ── 页脚（设备状态 + 刷新）───────────────────────────────────
        let footer = v_flex()
            .w_full()
            .bg(rgb(0x111113))
            .mt_1()
            .border_t_1()
            .border_color(border_color)
            .p_2()
            .gap_3()
            .child(if collapsed {
                v_flex()
                    .items_center()
                    .justify_center()
                    .gap_2()
                    .child(
                        Button::new("refresh-btn-collapsed")
                            .ghost()
                            .icon(Icon::default().path("icons/refresh-cw.svg"))
                            .loading(refreshing)
                            .tooltip("刷新设备数据")
                            .on_click(cx.listener(|_, _, _, cx| {
                                cx.emit(SidebarEvent::RefreshDevice);
                            }))
                            .w_full(),
                    )
                    .child(div().w(px(8.)).h(px(8.)).rounded_full().bg(
                        if let Some(s) = &status_owned {
                            if s.method == DeviceMethod::Fido {
                                rgb(0xf59e0b)
                            } else {
                                rgb(0x22c55e)
                            }
                        } else if error_owned.is_some() {
                            rgb(0xf59e0b)
                        } else {
                            rgb(0xef4444)
                        },
                    ))
            } else {
                v_flex()
                    .gap_3()
                    .child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_weight(gpui_kit::FontWeight::MEDIUM)
                                    .text_color(muted_foreground)
                                    .child("设备状态"),
                            )
                            .child({
                                let (text, color_bg, color_text) = if let Some(s) = &status_owned {
                                    if s.method == DeviceMethod::Fido {
                                        ("在线 - FIDO".to_string(), rgb(0xf59e0b), rgb(0xffffff))
                                    } else {
                                        ("在线".to_string(), rgb(0x16a34a), rgb(0xffffff))
                                    }
                                } else if error_owned.is_some() {
                                    ("错误".to_string(), rgb(0xd97706), rgb(0xffffff))
                                } else {
                                    ("离线".to_string(), rgb(0xef4444), rgb(0xffffff))
                                };

                                div()
                                    .px(px(6.))
                                    .h(px(20.))
                                    .flex()
                                    .items_center()
                                    .rounded(px(10.))
                                    .bg(color_bg)
                                    .child(
                                        div()
                                            .text_size(px(10.))
                                            .font_weight(gpui_kit::FontWeight::BOLD)
                                            .text_color(color_text)
                                            .child(text),
                                    )
                            }),
                    )
                    .child(
                        PFIconButton::new(Icon::default().path("icons/refresh-cw.svg"), "刷新")
                            .loading(refreshing)
                            .on_click(cx.listener(|_, _, _, cx| {
                                cx.emit(SidebarEvent::RefreshDevice);
                            })),
                    )
            });

        // ── 侧边栏内容列（标题栏 + 导航 + 页脚）─────────────────────
        let sidebar_column = v_flex()
            .h_full()
            .bg(sidebar_bg)
            .relative()
            .w(sidebar_width)
            .child(header)
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .overflow_hidden()
                    .child(nav_sidebar),
            )
            .child(footer)
            // 绘制分隔线时不要从共享的 48px 图标列中扣除宽度；
            // 标题栏、导航和页脚必须保持相同的水平中心。
            .child(
                div()
                    .absolute()
                    .right_0()
                    .top_0()
                    .bottom_0()
                    .w(px(1.))
                    .bg(border_color),
            );

        div()
            .id("sidebar-section")
            .h_full()
            .w(sidebar_width)
            .flex_shrink_0()
            .child(sidebar_column)
    }
}
