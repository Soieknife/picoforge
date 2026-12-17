//! PIV applet 屏幕，用于管理密钥槽位、证书、PIN 和管理访问权限。

pub mod view;
pub mod view_model;
pub use view_model::{PivEvent, PivViewModel};
