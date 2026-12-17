//! 主页的视图模型——跟踪设备连接状态与轮询。

use crate::ui::app::AppModels;
use crate::ui::models::device::{DeviceEvent, DeviceRepo};
use gpui_kit::*;

/// 主页的应用状态与设备检测轮询。
pub struct HomeViewModel {
    pub device: Entity<DeviceRepo>,
}

impl HomeViewModel {
    pub fn new(_window: &mut Window, cx: &mut Context<Self>, models: &AppModels) -> Self {
        let device = models.device.clone();
        cx.subscribe(&device, |_, _, _: &DeviceEvent, cx| cx.notify())
            .detach();
        Self { device }
    }

    /// 将 RS-Key 的 USB `bcdDevice` 构建计数器映射为发布标签。
    pub fn rs_key_version_from_bcd(bcd: u16) -> Option<&'static str> {
        // 为便于阅读保持有序；匹配均为精确值。
        let (tag, _bcd) = match bcd {
            0x0BF6 => ("v0.5.0", bcd),
            0x09DA => ("v0.4.11", bcd),
            0x0959 => ("v0.4.10", bcd),
            0x0875 => ("v0.4.9", bcd),
            0x0873 => ("v0.4.8", bcd),
            0x0872 => ("v0.4.7", bcd),
            0x086D => ("v0.4.6", bcd),
            0x085F => ("v0.4.5", bcd),
            0x0859..=0x085B => ("v0.4.4", bcd),
            0x0857 | 0x0858 => ("v0.4.3", bcd),
            0x0851..=0x0855 => ("v0.4.2", bcd),
            0x084A..=0x0850 => ("v0.4.1", bcd),
            0x083D | 0x0847 | 0x0848 | 0x0849 => ("v0.4.0", bcd),
            _ => return None,
        };
        Some(tag)
    }
}
