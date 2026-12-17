//! GPUI 桌面前端：屏幕、视图模型、组件与模型。

pub mod app;
pub mod assets;
pub mod colors;
pub mod components;
pub mod models;
pub mod screens;

/// 屏幕视图模型中各类对话框共用的闭包类型。
pub(crate) type DialogSubmit = std::rc::Rc<dyn Fn(&mut gpui_kit::Window, &mut gpui_kit::App)>;
