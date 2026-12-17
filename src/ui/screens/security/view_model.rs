//! 安全页面的视图模型——安全启动与证明状态。

use crate::ui::app::AppModels;
use gpui_kit::*;

/// 安全相关状态——用于安全启动、证明与重置操作的占位实现。
pub struct SecurityViewModel;

impl SecurityViewModel {
    pub fn new(_window: &mut Window, _cx: &mut Context<Self>, _models: &AppModels) -> Self {
        Self
    }
}
