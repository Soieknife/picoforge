// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 PicoForge contributors

//! 让 macOS 的 HID 枚举及其 CoreFoundation 运行循环远离 UI 线程。

use std::{
    panic,
    sync::{OnceLock, mpsc},
    thread,
};

use crate::error::PFError;

type Job = Box<dyn FnOnce() + Send>;

// HIDAPI 将进程级的 IOHIDManager 调度到首个调用方的运行循环中。
// 保持该线程存活，并将所有枚举操作都交给它处理。
static WORKER: OnceLock<Result<mpsc::Sender<Job>, std::io::Error>> = OnceLock::new();

pub(super) fn run<T: Send + 'static>(
    read: impl FnOnce() -> Result<T, PFError> + Send + panic::UnwindSafe + 'static,
) -> Result<T, PFError> {
    let worker = WORKER
        .get_or_init(|| {
            let (sender, receiver) = mpsc::channel::<Job>();
            thread::Builder::new()
                .name("picoforge-hid".into())
                .spawn(move || {
                    for job in receiver {
                        job();
                    }
                })
                .map(|_| sender)
        })
        .as_ref()
        .map_err(|error| PFError::Io(format!("无法启动 HID 工作线程：{error}")))?;
    let (sender, receiver) = mpsc::sync_channel(1);
    worker
        .send(Box::new(move || {
            let result = panic::catch_unwind(read);
            let _ = sender.send(result);
        }))
        .map_err(|error| PFError::Io(format!("HID 工作线程不可用：{error}")))?;
    match receiver
        .recv()
        .map_err(|error| PFError::Io(format!("HID 工作线程未响应：{error}")))?
    {
        Ok(result) => result,
        Err(payload) => panic::resume_unwind(payload),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumeration_uses_one_persistent_thread_away_from_its_caller() {
        let caller = thread::current().id();
        let first = run(|| Ok(thread::current().id())).unwrap();
        let second = run(|| Ok(thread::current().id())).unwrap();
        assert_ne!(first, caller);
        assert_eq!(first, second);
    }
}
