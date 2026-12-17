// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 PicoForge contributors

//! 拥有 PC/SC 卡片连接的读卡器的 USB 元数据。

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct UsbDeviceInfo {
    pub vid: Option<u16>,
    pub pid: Option<u16>,
    pub product_name: String,
    pub manufacturer: Option<String>,
    pub release_number: Option<u16>,
}

impl From<&super::fido::HidTransport> for UsbDeviceInfo {
    fn from(hid: &super::fido::HidTransport) -> Self {
        Self {
            vid: Some(hid.vid),
            pid: Some(hid.pid),
            product_name: hid.product_name.clone(),
            manufacturer: hid.manufacturer.clone(),
            release_number: Some(hid.release_number),
        }
    }
}

impl UsbDeviceInfo {
    pub(crate) fn read_pcsc(card: &pcsc::Card) -> Self {
        let info = Self {
            manufacturer: read_string(card, pcsc::Attribute::VendorName),
            product_name: read_string(card, pcsc::Attribute::VendorIfdType).unwrap_or_default(),
            ..Self::default()
        };
        #[cfg(windows)]
        {
            let mut info = info;
            match card
                .status2_owned()
                .map_err(|error| error.to_string())
                .and_then(|status| {
                    let reader = status
                        .reader_names()
                        .first()
                        .ok_or("缺少 PC/SC 读卡器名称")?;
                    windows::reader_instance_id(reader)
                }) {
                Ok(id) => {
                    if let Some((vid, pid)) = windows_vid_pid(&id) {
                        info.vid = Some(vid);
                        info.pid = Some(pid);
                    }
                }
                Err(error) => log::info!("PC/SC USB 元数据不可用：{error}"),
            }
            info
        }
        #[cfg(not(windows))]
        info
    }
}

fn read_string(card: &pcsc::Card, attribute: pcsc::Attribute) -> Option<String> {
    let data = match card.get_attribute_owned(attribute) {
        Ok(data) => data,
        Err(error) => {
            log::debug!("PC/SC {attribute:?} 不可用：{error}");
            return None;
        }
    };
    std::str::from_utf8(&data)
        .ok()
        .map(|value| value.trim_end_matches('\0'))
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

#[cfg(any(windows, test))]
fn windows_vid_pid(id: &str) -> Option<(u16, u16)> {
    let id = id.to_ascii_uppercase();
    let hardware = id.strip_prefix("USB\\")?.split('\\').next()?;
    let mut fields = hardware.split('&');
    let vid = fields.next()?.strip_prefix("VID_")?;
    let pid = fields.next()?.strip_prefix("PID_")?;
    if vid.len() != 4
        || pid.len() != 4
        || !vid
            .bytes()
            .chain(pid.bytes())
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    Some((
        u16::from_str_radix(vid, 16).ok()?,
        u16::from_str_radix(pid, 16).ok()?,
    ))
}

#[cfg(windows)]
mod windows {
    use std::{
        ffi::{CStr, c_void},
        ptr,
    };

    const MAX_INSTANCE_ID: usize = 512;
    const SCARD_SCOPE_USER: u32 = 0;

    #[link(name = "winscard")]
    unsafe extern "system" {
        fn SCardEstablishContext(
            scope: u32,
            reserved1: *const c_void,
            reserved2: *const c_void,
            context: *mut usize,
        ) -> i32;
        fn SCardGetReaderDeviceInstanceIdA(
            context: usize,
            reader: *const i8,
            id: *mut u8,
            length: *mut u32,
        ) -> i32;
        fn SCardReleaseContext(context: usize) -> i32;
    }

    pub(super) fn reader_instance_id(reader: &CStr) -> Result<String, String> {
        let mut context = 0;
        // 安全说明：保留指针为空，且 context 在本次调用中可写。
        let result = unsafe {
            SCardEstablishContext(SCARD_SCOPE_USER, ptr::null(), ptr::null(), &mut context)
        };
        if result != 0 {
            return Err(format!("SCardEstablishContext: 0x{result:08X}"));
        }
        let mut id = [0; MAX_INSTANCE_ID];
        let mut length = id.len() as u32;
        // 安全说明：context 有效，reader 以 NUL 结尾，且 length 描述了 id 的长度。
        let result = unsafe {
            SCardGetReaderDeviceInstanceIdA(context, reader.as_ptr(), id.as_mut_ptr(), &mut length)
        };
        // 安全说明：这是我们的 context，查询后恰好释放一次。
        let released = unsafe { SCardReleaseContext(context) };
        if released != 0 {
            log::debug!("SCardReleaseContext: 0x{released:08X}");
        }
        if result != 0 {
            return Err(format!("SCardGetReaderDeviceInstanceId: 0x{result:08X}"));
        }
        CStr::from_bytes_until_nul(&id)
            .map_err(|error| error.to_string())?
            .to_str()
            .map(str::to_owned)
            .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_usb_reader_supplies_vid_pid_without_a_hid_handle() {
        assert_eq!(
            windows_vid_pid(r"USB\VID_1209&PID_F1D2&MI_02\7&123&0&0002"),
            Some((0x1209, 0xF1D2))
        );
        assert_eq!(
            windows_vid_pid(r"usb\vid_1050&pid_0407\rs-key-0001"),
            Some((0x1050, 0x0407))
        );
        for id in [
            r"ROOT\SMARTCARDREADER\0000",
            r"USB\VID_1209&PID_F1D2FF\0",
            r"USB\VID_120&PID_F1D2\0",
            r"USB\VID_1209&PID_ZZZZ\0",
            r"USB\VID_+123&PID_F1D2\0",
            r"USB\PID_F1D2\0",
        ] {
            assert_eq!(windows_vid_pid(id), None, "{id}");
        }
    }
}
