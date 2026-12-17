//! 通行密钥界面的视图模型——凭据列表与管理。

use crate::ui::app::AppModels;
use crate::ui::components::dialog;
use crate::ui::components::dialog::{
    ChangePinContent, ConfirmContent, PinPromptContent, SetPinContent, StatusContent,
};
use crate::ui::models::device::{DeviceEvent, DeviceRepo, StoredCredential};
use gpui_kit::component::button::ButtonVariants;
use gpui_kit::component::{ActiveTheme, StyledExt, WindowExt};
use gpui_kit::*;

/// 凭据状态、PIN 管理与 FIDO 存储操作。
pub struct PasskeysViewModel {
    pub(super) device: Entity<DeviceRepo>,
    pub(super) credentials: Vec<StoredCredential>,
    pub(super) unlocked: bool,
    cached_pin: Option<String>,
    pub(super) loading: bool,
    pub(super) csr_loading: bool,
    pub(super) csr_pem: Option<String>,
    pub(super) show_csr: bool,
    pub(super) _task: Option<Task<()>>,
}

/// [`PasskeysViewModel`] 发出的事件，用于通知父级界面级操作。
pub enum PasskeysEvent {
    Notification(String),
}

impl EventEmitter<PasskeysEvent> for PasskeysViewModel {}

impl PasskeysViewModel {
    pub fn new(_window: &mut Window, cx: &mut Context<Self>, models: &AppModels) -> Self {
        let device = models.device.clone();
        cx.subscribe(&device, |this: &mut Self, _, _: &DeviceEvent, cx| {
            this.refresh_if_unlocked(cx);
        })
        .detach();
        Self {
            device,
            credentials: Vec::new(),
            unlocked: false,
            cached_pin: None,
            loading: false,
            csr_loading: false,
            csr_pem: None,
            show_csr: false,
            _task: None,
        }
    }

    pub(super) fn unlock_storage(
        &mut self,
        pin: String,
        dialog_handle: WeakEntity<PinPromptContent>,
        cx: &mut Context<Self>,
    ) {
        if self.loading {
            return;
        }
        self.loading = true;
        cx.notify();

        log::info!("正在解锁 FIDO 存储……");
        let weak_self = cx.entity().downgrade();

        self._task = Some(cx.spawn(async move |_, cx| {
            let pin_for_bg = pin.clone();
            let result = cx
                .background_executor()
                .spawn(async move { DeviceRepo::get_credentials_blocking(pin_for_bg) })
                .await;

            let _ = weak_self.update(cx, |this, cx| {
                this.loading = false;
                match result {
                    Ok(creds) => {
                        log::info!("存储已解锁，找到 {} 个凭据。", creds.len());
                        this.unlocked = true;
                        this.cached_pin = Some(pin);
                        this.credentials = creds;
                        let _ = dialog_handle.update(cx, |d, cx| {
                            d.set_success("存储解锁成功。".to_string(), cx);
                        });
                    }
                    Err(e) => {
                        log::error!("解锁存储失败：{}", e);
                        let _ = dialog_handle.update(cx, |d, cx| {
                            d.set_error(format!("解锁失败：{}", e), cx);
                        });
                    }
                }
                cx.notify();
            });
        }));
    }

    pub(super) fn lock_storage(&mut self, cx: &mut Context<Self>) {
        self.unlocked = false;
        self.cached_pin = None;
        self.credentials.clear();
        cx.notify();
    }

    pub(super) fn execute_delete(
        &mut self,
        credential_id: String,
        pin: String,
        dialog_handle: WeakEntity<ConfirmContent>,
        cx: &mut Context<Self>,
    ) {
        if self.loading {
            return;
        }
        self.loading = true;
        cx.notify();

        log::info!("正在删除凭据……");
        let weak_self = cx.entity().downgrade();

        self._task = Some(cx.spawn(async move |_, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { DeviceRepo::delete_credential_blocking(pin, credential_id) })
                .await;

            let _ = weak_self.update(cx, |this, cx| match result {
                Ok(_) => {
                    log::info!("凭据删除成功。");
                    let _ = dialog_handle.update(cx, |d, cx| {
                        d.set_success("凭据删除成功。".to_string(), cx);
                    });
                    this.sync_fido_state(None, cx);
                }
                Err(e) => {
                    log::error!("删除凭据时出错：{}", e);
                    this.loading = false;
                    let _ = dialog_handle.update(cx, |d, cx| {
                        d.set_error(format!("删除时出错：{}", e), cx);
                    });
                    cx.notify();
                }
            });
        }));
    }

    fn refresh_credentials(&mut self, pin: String, cx: &mut Context<Self>) {
        let weak_self = cx.entity().downgrade();
        self._task = Some(cx.spawn(async move |_, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { DeviceRepo::get_credentials_blocking(pin) })
                .await;

            let _ = weak_self.update(cx, |this, cx| {
                this.loading = false;
                if let Ok(creds) = result {
                    this.credentials = creds;
                }
                cx.notify();
            });
        }));
    }

    pub fn refresh_if_unlocked(&mut self, cx: &mut Context<Self>) {
        if !self.unlocked || self.loading {
            return;
        }
        let Some(pin) = self.cached_pin.clone() else {
            return;
        };
        self.loading = true;
        cx.notify();
        self.refresh_credentials(pin, cx);
    }

    fn sync_fido_state(&mut self, new_pin: Option<String>, cx: &mut Context<Self>) {
        self.device.update(cx, |repo, repo_cx| {
            repo.update_fido_info(repo_cx);
        });

        if let Some(pin) = new_pin {
            self.cached_pin = Some(pin);
        }

        if self.unlocked
            && let Some(pin) = self.cached_pin.clone()
        {
            self.refresh_credentials(pin, cx);
            return;
        }
        self.loading = false;
        cx.notify();
    }

    pub(super) fn open_unlock_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let view_handle = cx.entity().downgrade();

        dialog::open_pin_prompt(
            "解锁存储",
            "输入设备 PIN 以查看已保存的通行密钥",
            "输入 FIDO PIN",
            None,
            "解锁",
            window,
            cx,
            move |pin, dialog_handle, cx| {
                let _ = view_handle.update(cx, |this, cx| {
                    this.unlock_storage(pin, dialog_handle, cx);
                });
            },
        );
    }

    fn open_delete_dialog(
        &mut self,
        cred: &StoredCredential,
        pin: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let cred_id = cred.credential_id.clone();
        let pin_str = pin.clone();
        let name = cred.rp_id.clone();
        let view_handle = cx.entity().downgrade();

        dialog::open_confirm(
            "删除通行密钥",
            format!("确定要删除 {} 的通行密钥吗？", name),
            "删除",
            gpui_kit::component::button::ButtonVariant::Danger,
            window,
            cx,
            move |dialog_handle, _, cx| {
                let _ = view_handle.update(cx, |this, cx| {
                    this.execute_delete(cred_id.clone(), pin_str.clone(), dialog_handle, cx);
                });
            },
        );
    }

    pub(super) fn open_change_pin_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let view_handle = cx.entity().downgrade();

        dialog::open_change_pin(window, cx, move |current, new, dialog_handle, cx| {
            let _ = view_handle.update(cx, |this, cx| {
                this.change_pin(current, new, dialog_handle, cx);
            });
        });
    }

    pub(super) fn open_setup_pin_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let view_handle = cx.entity().downgrade();

        dialog::open_setup_pin(window, cx, move |new_pin, dialog_handle, cx| {
            let _ = view_handle.update(cx, |this, cx| {
                this.setup_pin(new_pin, dialog_handle, cx);
            });
        });
    }

    fn setup_pin(
        &mut self,
        new: String,
        dialog_handle: WeakEntity<SetPinContent>,
        cx: &mut Context<Self>,
    ) {
        if self.loading {
            return;
        }
        self.loading = true;
        cx.notify();

        log::info!("正在设置 FIDO PIN……");
        let weak_self = cx.entity().downgrade();

        self._task = Some(cx.spawn(async move |_, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { DeviceRepo::change_fido_pin_blocking(None, new) })
                .await;

            let _ = weak_self.update(cx, |this, cx| match result {
                Ok(msg) => {
                    log::info!("PIN 已设置：{}", msg);
                    let _ = dialog_handle.update(cx, |d, cx| {
                        d.set_success("PIN 设置成功。".to_string(), cx);
                    });
                    this.sync_fido_state(None, cx);
                }
                Err(e) => {
                    log::error!("PIN 设置失败：{}", e);
                    this.loading = false;
                    let _ = dialog_handle.update(cx, |d, cx| {
                        d.set_error(format!("错误：{}", e), cx);
                    });
                    cx.notify();
                }
            });
        }));
    }

    pub(super) fn open_min_pin_length_dialog(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let current_min = self
            .device
            .read(cx)
            .fido_info
            .as_ref()
            .map(|f| f.min_pin_length)
            .unwrap_or(4);

        let slider = cx.new(|_| {
            gpui_kit::component::slider::SliderState::new()
                .min(4.0)
                .max(63.0)
                .step(1.0)
                .default_value(current_min as f32)
        });

        let current_pin = cx.new(|cx| {
            gpui_kit::component::input::InputState::new(window, cx)
                .placeholder("输入当前 PIN")
                .masked(true)
        });
        let new_pin = cx.new(|cx| {
            gpui_kit::component::input::InputState::new(window, cx)
                .placeholder("输入新 PIN")
                .masked(true)
        });
        let confirm_pin = cx.new(|cx| {
            gpui_kit::component::input::InputState::new(window, cx)
                .placeholder("确认新 PIN")
                .masked(true)
        });

        let label_view = cx.new(|_cx| SliderLabel {
            slider: slider.clone(),
        });

        let view_handle = cx.entity().downgrade();

        let submit = {
            let current_pin2 = current_pin.clone();
            let new_pin2 = new_pin.clone();
            let confirm_pin2 = confirm_pin.clone();
            let slider2 = slider.clone();
            let view2 = view_handle.clone();
            std::rc::Rc::new(move |window: &mut Window, cx: &mut App| {
                let current_val = current_pin2.read(cx).text().to_string();
                let new_val = new_pin2.read(cx).text().to_string();
                let confirm_val = confirm_pin2.read(cx).text().to_string();
                let min_len = slider2.read(cx).value().start() as u8;

                if current_val.is_empty() {
                    return;
                }

                if !new_val.is_empty() {
                    if new_val != confirm_val {
                        let _ = view2.update(cx, |_, cx| {
                            cx.emit(PasskeysEvent::Notification(
                                "两次输入的 PIN 不一致".to_string(),
                            ));
                        });
                        return;
                    }
                    if new_val.len() < min_len as usize {
                        let _ = view2.update(cx, |_, cx| {
                            cx.emit(PasskeysEvent::Notification(format!(
                                "PIN 长度必须至少为 {} 个字符",
                                min_len
                            )));
                        });
                        return;
                    }
                }
                window.close_dialog(cx);
                let status_handle = dialog::open_status_dialog("更新最小 PIN 长度", window, cx);
                let _ = view2.update(cx, |this, cx| {
                    this.update_min_length(current_val, min_len, new_val, status_handle, cx);
                });
            })
        };

        window.open_dialog(cx, move |dialog, window, _| {
            let current = current_pin.clone();
            let new_pin_value = new_pin.clone();
            let confirm = confirm_pin.clone();
            let slider_handle = slider.clone();
            let submit_for_ok = submit.clone();
            let submit_for_btn = submit.clone();
            let _ = window;

            dialog
                .title("更新最小 PIN 长度")
                .child("设置允许的最小 PIN 长度（4-63 个字符），并输入一个满足该要求的新 PIN。")
                .child(
                    gpui_kit::component::v_flex()
                        .gap_4()
                        .pb_4()
                        .child(
                            gpui_kit::component::v_flex()
                                .gap_2()
                                .child(label_view.clone())
                                .child(gpui_kit::component::slider::Slider::new(&slider_handle)),
                        )
                        .child("当前 PIN")
                        .child(gpui_kit::component::input::Input::new(&current))
                        .child(
                            gpui_kit::component::v_flex()
                                .gap_2()
                                .child(format!("新 PIN（最少 {} 个字符）", current_min))
                                .child(gpui_kit::component::input::Input::new(&new_pin_value)),
                        )
                        .child("确认新 PIN")
                        .child(gpui_kit::component::input::Input::new(&confirm)),
                )
                .on_ok(move |_, window, cx| {
                    submit_for_ok(window, cx);
                    false
                })
                .footer({
                    let submit_clone = submit_for_btn.clone();
                    gpui_kit::component::dialog::DialogFooter::new().children(vec![
                        gpui_kit::component::button::Button::new("cancel")
                            .label("取消")
                            .on_click(|_, window, cx| window.close_dialog(cx)),
                        gpui_kit::component::button::Button::new("update")
                            .primary()
                            .label("更新")
                            .on_click(move |_, window, cx| {
                                submit_clone(window, cx);
                            }),
                    ])
                })
        });
    }

    fn change_pin(
        &mut self,
        current: String,
        new: String,
        dialog_handle: WeakEntity<ChangePinContent>,
        cx: &mut Context<Self>,
    ) {
        if self.loading {
            return;
        }
        self.loading = true;
        cx.notify();

        log::info!("正在修改 FIDO PIN……");
        let weak_self = cx.entity().downgrade();
        let new_for_sync = new.clone();

        self._task = Some(cx.spawn(async move |_, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { DeviceRepo::change_fido_pin_blocking(Some(current), new) })
                .await;

            let _ = weak_self.update(cx, |this, cx| match result {
                Ok(msg) => {
                    log::info!("PIN 已修改：{}", msg);
                    let _ = dialog_handle.update(cx, |d, cx| {
                        d.set_success("PIN 修改成功。".to_string(), cx);
                    });
                    this.sync_fido_state(Some(new_for_sync), cx);
                }
                Err(e) => {
                    log::error!("PIN 修改失败：{}", e);
                    this.loading = false;
                    let _ = dialog_handle.update(cx, |d, cx| {
                        d.set_error(format!("错误：{}", e), cx);
                    });
                    cx.notify();
                }
            });
        }));
    }

    fn update_min_length(
        &mut self,
        current: String,
        min_len: u8,
        new_pin: String,
        status_handle: WeakEntity<StatusContent>,
        cx: &mut Context<Self>,
    ) {
        if self.loading {
            return;
        }
        self.loading = true;
        cx.notify();
        log::info!("正在将最小 PIN 长度更新为 {}……", min_len);
        let weak_self = cx.entity().downgrade();

        self._task = Some(cx.spawn(async move |_, cx| {
            let current_for_bg = current.clone();
            let res_len = cx
                .background_executor()
                .spawn(
                    async move { DeviceRepo::set_min_pin_length_blocking(current_for_bg, min_len) },
                )
                .await;

            if let Err(e) = res_len {
                log::error!("设置最小 PIN 长度失败：{}", e);
                let _ = weak_self.update(cx, |this, cx| {
                    this.loading = false;
                    let _ = status_handle.update(cx, |status_content, cx| {
                        status_content.set_error(format!("设置长度失败：{}", e), cx);
                    });
                    cx.notify();
                });
                return;
            }

            if !new_pin.is_empty() {
                let new_pin_for_sync = new_pin.clone();
                let res_pin = cx
                    .background_executor()
                    .spawn(
                        async move { DeviceRepo::change_fido_pin_blocking(Some(current), new_pin) },
                    )
                    .await;
                let _ = weak_self.update(cx, |this, cx| match res_pin {
                    Ok(_) => {
                        log::info!("最小长度和 PIN 已成功更新。");
                        let _ = status_handle.update(cx, |status_content, cx| {
                            status_content.set_success("最小长度和 PIN 已更新。".to_string(), cx);
                        });
                        this.sync_fido_state(Some(new_pin_for_sync), cx);
                    }
                    Err(e) => {
                        log::error!("长度已设置，但 PIN 修改失败：{}", e);
                        this.loading = false;
                        let _ = status_handle.update(cx, |status_content, cx| {
                            status_content
                                .set_error(format!("长度已设置，但 PIN 修改失败：{}", e), cx);
                        });
                        cx.notify();
                    }
                });
            } else {
                let _ = weak_self.update(cx, |this, cx| {
                    log::info!("最小 PIN 长度已更新为 {}。", min_len);
                    let _ = status_handle.update(cx, |status_content, cx| {
                        status_content.set_success(format!("最小长度已更新为 {}。", min_len), cx);
                    });
                    this.sync_fido_state(None, cx);
                });
            }
        }));
    }

    pub(super) fn request_csr(
        &mut self,
        status_handle: WeakEntity<StatusContent>,
        cx: &mut Context<Self>,
    ) {
        if self.loading {
            return;
        }
        self.loading = true;
        self.csr_loading = true;
        cx.notify();

        log::info!("正在请求证明 CSR……");
        let weak_self = cx.entity().downgrade();

        self._task = Some(cx.spawn(async move |_, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { DeviceRepo::get_enterprise_attestation_csr_blocking() })
                .await;

            let _ = weak_self.update(cx, |this, cx| {
                this.loading = false;
                this.csr_loading = false;
                match result {
                    Ok(pem) => {
                        log::info!("已成功获取 CSR（{} 字节）。", pem.len());
                        this.csr_pem = Some(pem);
                        let _ = status_handle.update(cx, |status_content, cx| {
                            status_content.set_success(
                                "已从设备获取 CSR。点击“查看 CSR”可查看或保存。".to_string(),
                                cx,
                            );
                        });
                    }
                    Err(e) => {
                        log::error!("获取 CSR 失败：{}", e);
                        let _ = status_handle.update(cx, |status_content, cx| {
                            status_content.set_error(format!("获取 CSR 失败：{}", e), cx);
                        });
                    }
                }
                cx.notify();
            });
        }));
    }

    fn execute_upload_cert(
        &mut self,
        pin: String,
        cert_path: String,
        dialog_handle: WeakEntity<PinPromptContent>,
        cx: &mut Context<Self>,
    ) {
        if self.loading {
            return;
        }
        self.loading = true;
        cx.notify();

        log::info!("正在从以下位置上传企业证明证书：{}", cert_path);
        let weak_self = cx.entity().downgrade();

        self._task = Some(cx.spawn(async move |_, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    DeviceRepo::upload_enterprise_attestation_cert_blocking(pin, cert_path)
                })
                .await;

            let _ = weak_self.update(cx, |this, cx| {
                this.loading = false;
                match result {
                    Ok(msg) => {
                        log::info!("{}", msg);
                        let _ = dialog_handle.update(cx, |d, cx| {
                            d.set_success(msg, cx);
                        });
                    }
                    Err(e) => {
                        log::error!("证书上传失败：{}", e);
                        let _ = dialog_handle.update(cx, |d, cx| {
                            d.set_error(format!("上传失败：{}", e), cx);
                        });
                    }
                }
                cx.notify();
            });
        }));
    }

    pub(super) fn open_enable_ea_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let view_handle = cx.entity().downgrade();

        dialog::open_pin_prompt(
            "启用企业证明",
            "输入设备 PIN 以启用企业证明",
            "输入 FIDO PIN",
            Some("此操作不可逆"),
            "启用",
            window,
            cx,
            move |pin, dialog_handle, cx| {
                let _ = view_handle.update(cx, |this, cx| {
                    this.enable_ea(pin, dialog_handle, cx);
                });
            },
        );
    }

    fn enable_ea(
        &mut self,
        pin: String,
        dialog_handle: WeakEntity<PinPromptContent>,
        cx: &mut Context<Self>,
    ) {
        if self.loading {
            return;
        }
        self.loading = true;
        cx.notify();

        log::info!("正在启用企业证明……");
        let weak_self = cx.entity().downgrade();

        self._task = Some(cx.spawn(async move |_, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { DeviceRepo::enable_enterprise_attestation_blocking(pin) })
                .await;

            let _ = weak_self.update(cx, |this, cx| match result {
                Ok(msg) => {
                    log::info!("{}", msg);
                    let _ = dialog_handle.update(cx, |d, cx| {
                        d.set_success(msg, cx);
                    });
                    this.sync_fido_state(None, cx);
                }
                Err(e) => {
                    log::error!("启用企业证明失败：{}", e);
                    this.loading = false;
                    let _ = dialog_handle.update(cx, |d, cx| {
                        d.set_error(format!("错误：{}", e), cx);
                    });
                    cx.notify();
                }
            });
        }));
    }

    pub(super) fn open_upload_cert_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let window_handle = window.window_handle();
        let weak_self = cx.entity().downgrade();

        let receiver = cx.prompt_for_paths(gpui_kit::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("选择证书文件（PEM 或 DER）".into()),
        });

        self._task = Some(cx.spawn(async move |_, cx| {
            let Ok(Ok(Some(paths))) = receiver.await else {
                return;
            };
            let Some(first) = paths.into_iter().next() else {
                return;
            };
            let cert_path = first.to_string_lossy().to_string();

            let _ = cx.update_window(window_handle, |_, window, cx| {
                dialog::open_pin_prompt(
                    "上传证书",
                    "输入设备 PIN 以将证书上传到设备",
                    "输入 FIDO PIN",
                    None,
                    "上传",
                    window,
                    cx,
                    move |pin, dialog_handle, cx| {
                        let _ = weak_self.update(cx, |this, cx| {
                            this.execute_upload_cert(pin, cert_path.clone(), dialog_handle, cx);
                        });
                    },
                );
            });
        }));
    }

    pub(super) fn open_reset_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let view_handle = cx.entity().downgrade();

        dialog::open_confirm(
            "恢复出厂设置",
            "确定要彻底清除设备吗？此操作将永久删除所有通行密钥、凭据和 PIN，且无法撤销。"
                .to_string(),
            "重置设备",
            gpui_kit::component::button::ButtonVariant::Danger,
            window,
            cx,
            move |_dialog_handle, window, cx| {
                window.close_dialog(cx);
                let _ = view_handle.update(cx, |this, cx| {
                    this.execute_reset(window, cx);
                });
            },
        );
    }

    fn execute_reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.loading {
            return;
        }
        self.loading = true;

        let status_handle = dialog::open_status_dialog("正在重置设备……", window, cx);
        let weak_self = cx.entity().downgrade();

        let _ = status_handle.update(cx, |d, cx| {
            d.set_loading("请拔下安全密钥，然后在 10 秒内重新插入。", cx);
        });

        self._task = Some(cx.spawn(async move |_, cx| {
            let reconnected = cx
                .background_executor()
                .spawn(async move {
                    let start = std::time::Instant::now();
                    while start.elapsed().as_secs() < 15 {
                        std::thread::sleep(std::time::Duration::from_millis(200));
                        if !DeviceRepo::check_fido_available_blocking() {
                            break;
                        }
                    }

                    while start.elapsed().as_secs() < 15 {
                        std::thread::sleep(std::time::Duration::from_millis(500));
                        if DeviceRepo::check_fido_available_blocking() {
                            return true;
                        }
                    }
                    false
                })
                .await;

            if !reconnected {
                let _ = weak_self.update(cx, |this, cx| {
                    this.loading = false;
                    let _ = status_handle.update(cx, |d, cx| {
                        d.set_error("等待设备重新连接超时，重置已取消。".to_string(), cx);
                    });
                    cx.notify();
                });
                return;
            }

            let _ = status_handle.update(cx, |d, cx| {
                d.set_loading("现在请触摸安全密钥以确认重置……", cx);
            });

            let result = cx
                .background_executor()
                .spawn(async move { DeviceRepo::reset_device_blocking() })
                .await;

            let _ = weak_self.update(cx, |this, cx| match result {
                Ok(msg) => {
                    log::info!("设备重置：{}", msg);
                    this.lock_storage(cx);
                    let _ = status_handle.update(cx, |d, cx| {
                        d.set_success(msg, cx);
                    });
                    cx.emit(PasskeysEvent::Notification("设备重置成功".into()));
                    this.lock_storage(cx);
                    this.sync_fido_state(None, cx);
                }
                Err(e) => {
                    log::error!("重置设备时出错：{}", e);
                    this.loading = false;
                    let _ = status_handle.update(cx, |d, cx| {
                        d.set_error(format!("重置失败：{}", e), cx);
                    });
                    cx.notify();
                }
            });
        }));
    }

    pub(super) fn open_ask_delete_pin(
        &mut self,
        cred: StoredCredential,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(pin) = &self.cached_pin {
            self.open_delete_dialog(&cred, pin.clone(), window, cx);
        } else {
            window.push_notification("会话已过期，请重新解锁。", cx);
            self.lock_storage(cx);
        }
    }

    pub(super) fn open_credential_details(
        &mut self,
        cred: &StoredCredential,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let title = if !cred.rp_name.is_empty() {
            cred.rp_name.clone()
        } else if !cred.rp_id.is_empty() {
            cred.rp_id.clone()
        } else {
            "通行密钥详情".to_string()
        };
        let rp_id = cred.rp_id.clone();
        let user_name = cred.user_name.clone();
        let display_name = if cred.user_display_name.is_empty() {
            "不可用".to_string()
        } else {
            cred.user_display_name.clone()
        };
        let user_id = cred.user_id.clone();
        let credential_id = cred.credential_id.clone();

        window.open_sheet_at(
            gpui_kit::component::Placement::Bottom,
            cx,
            move |sheet, _, cx| {
                let theme = cx.theme();

                let header_row = gpui_kit::component::h_flex()
                    .gap_3()
                    .p_4()
                    .bg(theme.muted.opacity(0.3))
                    .border_1()
                    .border_color(theme.border)
                    .rounded_lg()
                    .child(
                        div()
                            .size_12()
                            .rounded_full()
                            .bg(theme.primary.opacity(0.1))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(
                                gpui_kit::component::Icon::default()
                                    .path("icons/key-round.svg")
                                    .text_color(theme.primary)
                                    .size_6(),
                            ),
                    )
                    .child(
                        gpui_kit::component::v_flex()
                            .child(div().font_semibold().child(rp_id.clone()))
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(theme.muted_foreground)
                                    .font_family("monospace")
                                    .child(user_name.clone()),
                            ),
                    );

                let separator = div().w_full().h(px(1.)).bg(theme.border);

                let detail_field = |label: &str, value: String, mono: bool| {
                    let value_el = if mono {
                        div()
                            .text_xs()
                            .font_family("monospace")
                            .bg(theme.muted)
                            .p_2()
                            .rounded_md()
                            .overflow_hidden()
                            .child(value)
                            .into_any_element()
                    } else {
                        div()
                            .text_sm()
                            .font_medium()
                            .child(value)
                            .into_any_element()
                    };
                    gpui_kit::component::v_flex()
                        .gap_1()
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.muted_foreground)
                                .child(label.to_string()),
                        )
                        .child(value_el)
                };

                let description = gpui_kit::component::h_flex()
                    .gap_1()
                    .child(
                        div()
                            .text_sm()
                            .text_color(theme.muted_foreground)
                            .child("用户的凭据详情"),
                    )
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .text_color(theme.foreground)
                            .child(user_name.clone()),
                    );

                sheet
                    .title(
                        div().w_full().child(
                            gpui_kit::component::v_flex()
                                .mx_auto()
                                .max_w(px(512.))
                                .px_4()
                                .gap_0p5()
                                .child(div().text_2xl().font_bold().child(title.clone()))
                                .child(description),
                        ),
                    )
                    .size(px(500.))
                    .resizable(false)
                    .child(
                        div().mx_auto().max_w(px(512.)).w_full().px_4().child(
                            gpui_kit::component::v_flex()
                                .gap_4()
                                .child(header_row)
                                .child(separator)
                                .child(detail_field("显示名称", display_name.clone(), false))
                                .child(detail_field("用户 ID（十六进制）", user_id.clone(), true))
                                .child(detail_field(
                                    "凭据 ID（十六进制）",
                                    credential_id.clone(),
                                    true,
                                )),
                        ),
                    )
            },
        );
    }
}

struct SliderLabel {
    slider: Entity<gpui_kit::component::slider::SliderState>,
}

impl Render for SliderLabel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let val = self.slider.read(cx).value().start() as u8;
        format!("最小 PIN 长度（{}）", val)
    }
}
