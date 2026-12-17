#![deny(missing_docs)]

//! # PicoForge
//!
//! 一款桌面工具，用于配置和管理运行 RS-Key 或 pico-fido 固件的硬件安全密钥。

// 防止在 Windows 发布版本中弹出额外的控制台窗口，请勿移除！！
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::rc::Rc;

use gpui_kit::component::{Theme, ThemeMode, ThemeSet};
use gpui_kit::*;
use ui::app::ApplicationRoot;

pub mod error;
mod hal;
pub mod logging;
mod ui;

fn main() {
    logging::logger_init();
    let app = gpui_kit::application().with_assets(ui::assets::Assets);

    app.run(move |cx| {
        gpui_kit::init(cx);
        Theme::change(ThemeMode::Dark, None, cx);

        // 注册侧边栏切换快捷键
        cx.bind_keys([gpui_kit::KeyBinding::new(
            "ctrl-shift-d",
            ui::app::ToggleSidebar,
            None,
        )]);

        let theme_json = include_str!("../themes/picoforge-zinc.json");
        if let Ok(theme_set) = serde_json::from_str::<ThemeSet>(theme_json) {
            let second_theme = theme_set.themes.into_iter().nth(1);
            if let Some(config) = second_theme
                && config.mode == ThemeMode::Dark
            {
                let config = Rc::new(config);
                Theme::update(cx, |theme| theme.apply_config(&config));
            }
        }

        // 通行密钥详情面板一直延伸到窗口内容边缘。现在 Kit 在自身主题中
        // 管理这个窗口级的内边距，而不再由每个 Sheet 单独处理。
        Theme::update(cx, |theme| theme.sheet.margin_top = px(0.));

        cx.activate(true);

        let mut window_size = size(px(1600.0), px(900.0));

        // 基本上，确保窗口最大不超过实际显示器/屏幕的 85%，
        // 这样在小屏幕上窗口就不会显得过大。
        if let Some(display) = cx.primary_display() {
            let display_size = display.bounds().size;

            window_size.width = window_size.width.min(display_size.width * 0.85);
            window_size.height = window_size.height.min(display_size.height * 0.85);
        }

        let window_bounds = Bounds::centered(None, window_size, cx);

        let window_options = WindowOptions {
            app_id: Some("in.suyogtandel.picoforge".into()),

            window_bounds: Some(WindowBounds::Windowed(window_bounds)),

            titlebar: Some(TitlebarOptions {
                title: Some("PicoForge".into()),
                appears_transparent: true,
                traffic_light_position: Some(gpui_kit::point(px(9.0), px(9.0))),
            }),

            // 为 linux/bsd 自行渲染窗口装饰（阴影与调整大小的操作区域）。
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            window_background: gpui_kit::WindowBackgroundAppearance::Transparent,
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            window_decorations: Some(gpui_kit::WindowDecorations::Client),

            window_min_size: Some(gpui_kit::Size {
                width: px(500.),
                height: px(400.),
            }),
            kind: WindowKind::Normal,
            ..Default::default()
        };

        gpui_kit::open_window(window_options, cx, |window, cx| {
            let view = cx.new(|cx| ApplicationRoot::new(window, cx));
            window.focus(&view.read(cx).focus_handle(), cx);
            view.update(cx, |root, cx| {
                root.models.device.update(cx, |repo, cx| {
                    repo.refresh(cx);
                    repo.start_hotplug_watch(cx);
                });
            });
            view
        })
        .expect("打开 PicoForge 窗口失败");
        log::info!("PicoForge window opened");

        // 窗口关闭时退出应用（macOS 特别需要）
        #[cfg(target_os = "macos")]
        {
            cx.on_window_closed(|cx, _closed_id| {
                if cx.windows().is_empty() {
                    cx.quit();
                }
            })
            .detach();
        }
    });
}
