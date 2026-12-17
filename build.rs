//! 用于嵌入应用资源的构建脚本。
//!
//! 在 Windows 上，将应用图标嵌入 PE 二进制文件，使 `.exe`
//! 和任务栏显示正确的图标。在 Unix 上此操作为空操作。

#[cfg(windows)]
#[allow(clippy::single_component_path_imports)]
use tauri_winres;

/// 将应用图标嵌入 Windows PE 二进制文件。
#[cfg(windows)]
fn main() {
    let mut res = tauri_winres::WindowsResource::new();
    res.set_icon("static/appIcons/icon.ico");
    res.compile().unwrap();
}

#[cfg(unix)]
fn main() {}
