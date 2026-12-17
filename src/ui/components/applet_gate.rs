//! CCID 小程序屏幕共用的空状态门控逻辑。

/// 小程序屏幕无法显示内容的原因，或表示可以继续的 `Ready`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppletGate {
    /// 小程序可访问，渲染真实 UI。
    Ready,
    /// CCID / 智能卡 USB 接口已关闭。
    CcidOff,
    /// 该小程序在「USB 应用」中已被禁用（携带其显示名称）。
    Disabled(&'static str),
    /// 此固件不提供该小程序。
    Unsupported,
}

impl AppletGate {
    /// 空状态的标题与正文文案；当为 [`Self::Ready`] 时返回 `None`。
    pub fn message(&self) -> Option<(&'static str, String)> {
        match self {
            Self::Ready => None,
            Self::CcidOff => Some((
                "智能卡接口已关闭",
                "请在「配置 → 硬件端点」中启用 CCID 接口，然后重新连接设备。".into(),
            )),
            Self::Disabled(name) => Some((
                "小程序已禁用",
                format!("{name} 已关闭。请在「配置 → USB 应用」中启用它。"),
            )),
            Self::Unsupported => Some(("不可用", "此固件不提供该小程序。".into())),
        }
    }
}
