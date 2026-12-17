//! 关于页面的视图模型——版本信息与固件兼容性。

use crate::ui::app::AppModels;
use gpui_kit::*;

/// 应用元数据与固件兼容性信息。
pub struct AboutViewModel;

impl AboutViewModel {
    pub fn new(_window: &mut Window, _cx: &mut Context<Self>, _models: &AppModels) -> Self {
        Self
    }
}
