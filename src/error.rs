//! 应用级错误类型与面向用户的错误格式化。

/// PicoForge 操作的自定义错误类型。
#[derive(Debug, thiserror::Error)]
pub enum PFError {
    /// 在任何传输方式上都未检测到兼容的 FIDO 设备。
    #[error("未找到设备")]
    NoDevice,
    /// 包装来自 PC/SC 智能卡子系统的错误。
    #[error("PCSC 错误：{0}")]
    Pcsc(#[from] pcsc::Error),
    /// I/O 或编码/解码失败（十六进制、CBOR、传输帧）。
    #[error("IO/十六进制错误：{0}")]
    Io(String),
    /// 由固件或传输层返回的设备级错误。
    #[error("设备错误：{0}")]
    Device(String),
}

impl serde::Serialize for PFError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("PFError", 2)?;
        match self {
            PFError::NoDevice => {
                state.serialize_field("type", "NoDevice")?;
                state.serialize_field("message", "未找到设备")?;
            }
            PFError::Pcsc(err) => {
                state.serialize_field("type", "Pcsc")?;
                state.serialize_field("message", &err.to_string())?;
            }
            PFError::Io(msg) => {
                state.serialize_field("type", "Io")?;
                state.serialize_field("message", msg)?;
            }
            PFError::Device(msg) => {
                state.serialize_field("type", "Device")?;
                state.serialize_field("message", msg)?;
            }
        }
        state.end()
    }
}

// pub type Result<T> = std::result::Result<T, PFError>;
