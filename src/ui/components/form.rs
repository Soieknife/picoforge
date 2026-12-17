//! 各小程序屏幕的对话框共用的小型表单辅助工具。

use gpui_kit::component::select::{SelectItem, SelectState};
use gpui_kit::*;

/// 带标签的下拉选项，附带一个小型整数键（例如线路值或标志位）。
#[derive(Clone, PartialEq)]
pub struct LabeledU8 {
    label: SharedString,
    key: u8,
}

impl SelectItem for LabeledU8 {
    type Value = u8;
    fn title(&self) -> SharedString {
        self.label.clone()
    }
    fn value(&self) -> &Self::Value {
        &self.key
    }
}

/// 根据 `(label, key)` 选项及默认行构建 `Select` 状态。
pub fn select_state(
    window: &mut Window,
    cx: &mut App,
    options: &[(&str, u8)],
    default_row: usize,
) -> Entity<SelectState<Vec<LabeledU8>>> {
    let opts: Vec<LabeledU8> = options
        .iter()
        .map(|(label, key)| LabeledU8 {
            label: (*label).to_string().into(),
            key: *key,
        })
        .collect();
    cx.new(|cx| {
        SelectState::new(
            opts,
            Some(gpui_kit::component::IndexPath::default().row(default_row)),
            window,
            cx,
        )
    })
}

/// 通过行索引回查 `options`，读取下拉框当前选中的键。
pub fn selected_key(
    sel: &Entity<SelectState<Vec<LabeledU8>>>,
    options: &[(&str, u8)],
    cx: &App,
) -> u8 {
    let row = sel.read(cx).selected_index(cx).map(|p| p.row).unwrap_or(0);
    options.get(row).map(|(_, k)| *k).unwrap_or(options[0].1)
}
