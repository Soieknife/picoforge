//! 底层 CTAP2 PIN/UV、凭据管理以及固件厂商操作。

use cbc::cipher::{Block, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::NoPadding};

use ring::{agreement, digest, hmac};
use serde_cbor_2::{Value, from_slice, to_vec};
use std::collections::BTreeMap;

use crate::error::PFError;
use crate::hal::fido::constants::*;
use crate::hal::transport::{ctap::CtapIo, fido::CTAPHID_CBOR};

/// 由 [`FidoOperations::credential_management_enumerate_rps`] 返回。每一项代表认证器上存储的一个 RP。
#[derive(Debug, Clone)]
pub struct EnumerateRpResponse {
    pub rp: Value,
    pub rp_id_hash: Vec<u8>,
    #[allow(dead_code)]
    pub total_rps: Option<usize>,
}

/// 通过凭据管理枚举凭据的响应。
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct EnumerateCredentialResponse {
    pub user: Value,
    pub credential_id: Value,
    pub public_key: Value,
    #[allow(dead_code)]
    pub total_credentials: Option<usize>,
}

/// 在所选 CTAP 传输上实现的底层 CTAP2 操作。
pub trait FidoOperations {
    /// 发送厂商原型配置子命令（pico-fido 专用）。
    fn send_vendor_config(
        &self,
        pin_token: &[u8],
        vendor_cmd: VendorConfigCommand,
        param: Value,
    ) -> Result<(), PFError>;
    /// 从认证器获取企业证明 CSR。
    fn get_enterprise_attestation_csr(&self) -> Result<Vec<u8>, PFError>;
    /// 发送 `authenticatorConfig` 子命令。
    fn send_config(
        &self,
        sub_cmd: ConfigSubCommand,
        pin_token: &[u8],
        sub_params: Option<Value>,
    ) -> Result<Vec<u8>, PFError>;
    /// 通过配置子命令启用企业证明。
    fn send_config_enable_ea(&self, pin_token: &[u8]) -> Result<(), PFError>;
    /// 通过配置子命令设置最小 PIN 长度。
    fn send_config_set_min_pin_length(
        &self,
        pin_token: &[u8],
        new_min_pin_length: u8,
    ) -> Result<(), PFError>;
    /// 获取认证器的 ECDH P-256 公钥，用于 PIN 令牌交换。
    fn get_key_agreement(&self) -> Result<Value, PFError>;
    /// 根据用户提供的 PIN 派生 PIN 令牌。
    fn get_pin_token(&self, pin: &str) -> Result<Vec<u8>, PFError>;
    /// 派生限定于特定权限（例如凭据管理）的 PIN 令牌。
    fn get_pin_token_with_permission(
        &self,
        pin: &str,
        permissions: PinUvAuthTokenPermissions,
        rp_id: Option<String>,
    ) -> Result<Vec<u8>, PFError>;
    /// 在认证器上设置新 PIN。
    fn set_pin(&self, new_pin: &str) -> Result<(), PFError>;
    /// 修改认证器上已有的 PIN。
    fn change_pin(&self, current_pin: &str, new_pin: &str) -> Result<(), PFError>;
    /// 为 `authenticatorConfig` 子命令计算 pinUvAuthToken 签名。
    fn sign_config_command(
        &self,
        pin_token: &[u8],
        sub_cmd: u8,
        sub_params_bytes: &[u8],
    ) -> Vec<u8>;
    /// 将 ECDH 公钥编码为 COSE_Key 映射（用于 PIN 交换）。
    fn encode_cose_key(&self, x: &[u8], y: &[u8]) -> Vec<u8>;
    /// 为 `clientPin` 子命令构造 CBOR 映射。
    fn encode_client_pin_params(
        &self,
        sub_cmd: ClientPinSubCommand,
        cose_key_bytes: &[u8],
        pin_hash_enc: &[u8],
        permissions: Option<u8>,
        rp_id: Option<String>,
    ) -> Vec<u8>;
    /// 枚举认证器上存储的所有依赖方。
    fn credential_management_enumerate_rps(
        &self,
        pin: &str,
    ) -> Result<Vec<EnumerateRpResponse>, PFError>;
    /// 枚举指定依赖方的所有凭据。
    fn credential_management_enumerate_credentials(
        &self,
        pin: &str,
        rp_id_hash: &[u8],
    ) -> Result<Vec<EnumerateCredentialResponse>, PFError>;
    /// 从认证器删除一个凭据。
    fn credential_management_delete_credential(
        &self,
        pin: &str,
        credential_id_map: Value,
    ) -> Result<(), PFError>;
    /// 通过 0x41 CONFIG_READ 厂商命令读取 RS-Key 配置。
    fn rs_key_config_read(&self, target: u8) -> Result<(Vec<u8>, super::EffectivePhy), PFError>;
    /// 通过 0x41 CONFIG_WRITE 厂商命令写入 RS-Key 配置。
    fn rs_key_config_write(&self, pin_token: &[u8], target: u8, blob: &[u8])
    -> Result<(), PFError>;
    /// 发送 RS-Key 0x41 厂商子命令（备份 / 审计 / 软锁定）并返回 `(ctap_status, response_map)`。
    fn rs_key_vendor(
        &self,
        sub_cmd: u8,
        params: Option<Value>,
        pin: Option<&str>,
    ) -> Result<(u8, Option<Value>), PFError> {
        let payload = self.rs_key_vendor_request(sub_cmd, params, pin)?;
        self.send_rs_key_vendor(&payload)
    }
    /// 编码厂商请求，并在提供了 PIN 时对其进行认证。
    fn rs_key_vendor_request(
        &self,
        sub_cmd: u8,
        params: Option<Value>,
        pin: Option<&str>,
    ) -> Result<Vec<u8>, PFError>;
    /// 发送并解码一个已准备好的厂商请求。
    fn send_rs_key_vendor(&self, payload: &[u8]) -> Result<(u8, Option<Value>), PFError>;
    /// 通过 64 位 id 调用 authenticatorConfig VendorPrototype (0xFF) 命令，可带可选参数，由 PERM_ACFG `pin_token` 授权。
    fn authconfig_vendor(
        &self,
        pin_token: &[u8],
        vendor_id: u64,
        param: Option<Value>,
    ) -> Result<(), PFError>;
    /// 为凭据管理子命令计算 pinUvAuthToken 签名。
    fn sign_credential_mgmt_command(
        &self,
        pin_token: &[u8],
        sub_cmd: u8,
        sub_params_bytes: Option<&[u8]>,
    ) -> Vec<u8>;
}

impl<T: CtapIo> FidoOperations for T {
    /// 发送厂商原型配置子命令（pico-fido 专用）。
    fn send_vendor_config(
        &self,
        pin_token: &[u8],
        vendor_cmd: VendorConfigCommand,
        param: Value,
    ) -> Result<(), PFError> {
        log::debug!("正在发送厂商配置命令：{}...", vendor_cmd);

        // 构造 subCommandParams（键 0x02）
        // 该映射包含：
        // 0x01: vendorCommandId (u64)
        // 0x02/0x03/0x04: param
        let mut sub_params_inner = BTreeMap::new();
        sub_params_inner.insert(Value::Integer(0x01), Value::Integer(vendor_cmd as i128));

        match param {
            Value::Bytes(_) => {
                sub_params_inner.insert(Value::Integer(0x02), param.clone());
            }
            Value::Integer(_) => {
                sub_params_inner.insert(Value::Integer(0x03), param.clone());
            }
            Value::Text(_) => {
                sub_params_inner.insert(Value::Integer(0x04), param.clone());
            }
            _ => return Err(PFError::Io("不支持的参数类型".into())),
        }

        let sub_params = Value::Map(sub_params_inner);
        let sub_params_bytes = to_vec(&sub_params).map_err(|e| PFError::Io(e.to_string()))?;

        // 计算 PIN Auth
        let pin_auth = self.sign_config_command(
            pin_token,
            ConfigSubCommand::VendorPrototype as u8,
            &sub_params_bytes,
        );

        // 构造完整的 authenticatorConfig 映射
        let mut config_map = BTreeMap::new();
        config_map.insert(
            Value::Integer(ConfigParam::SubCommand as i128),
            Value::Integer(ConfigSubCommand::VendorPrototype as i128),
        );
        config_map.insert(
            Value::Integer(ConfigParam::SubCommandParams as i128),
            sub_params,
        );
        config_map.insert(
            Value::Integer(ConfigParam::PinUvAuthProtocol as i128),
            Value::Integer(1),
        );
        config_map.insert(
            Value::Integer(ConfigParam::PinUvAuthParam as i128),
            Value::Bytes(pin_auth),
        );

        let config_payload_cbor =
            to_vec(&Value::Map(config_map)).map_err(|e| PFError::Io(e.to_string()))?;

        // 封装为 CTAP 格式
        let mut payload = vec![CtapCommand::Config as u8];
        payload.extend(config_payload_cbor);

        log::debug!("正在发送配置命令...");
        self.send_cbor(CTAPHID_CBOR, &payload).map_err(|e| {
            log::error!("发送 FIDO 配置失败：{}", e);
            PFError::Device(format!("FIDO 配置失败：{}", e))
        })?;

        Ok(())
    }

    /// 发送 CTAP_VENDOR_EA (0x04) 及 GenerateCsr 子命令，并返回原始 DER 字节。
    fn get_enterprise_attestation_csr(&self) -> Result<Vec<u8>, PFError> {
        log::debug!("正在请求企业证明 CSR (CTAP_VENDOR_EA)...");

        let mut req = BTreeMap::new();
        req.insert(
            Value::Integer(1),
            Value::Integer(EnterpriseAttestationSubCommand::GenerateCsr as i128),
        );

        let cbor = to_vec(&Value::Map(req)).map_err(|e| PFError::Io(e.to_string()))?;
        let mut payload = vec![VendorCommand::EnterpriseAttestation as u8];
        payload.extend(cbor);

        let response = self
            .send_cbor(CTAP_VENDOR_CBOR_CMD, &payload)
            .map_err(|e| PFError::Device(format!("CSR 请求失败：{}", e)))?;

        if response.is_empty() {
            return Err(PFError::Device("设备对 CSR 请求返回了空响应".into()));
        }

        // 设备返回 DER 编码的 CSR。若存在 CBOR 包装，则尝试解包。
        match from_slice::<Value>(&response) {
            Ok(Value::Bytes(b)) => {
                log::debug!("以 CBOR 字节串形式收到 CSR（{} 字节）", b.len());
                Ok(b)
            }
            Ok(Value::Map(m)) => {
                // 优先使用键 0x01（常见于首个响应字段）
                if let Some(Value::Bytes(b)) = m.get(&Value::Integer(1)) {
                    log::debug!("在映射键 0x01 处找到 CSR（{} 字节）", b.len());
                    return Ok(b.clone());
                }
                // 回退到映射中第一个字节串值
                for v in m.values() {
                    if let Value::Bytes(b) = v {
                        log::debug!("在映射值中找到 CSR（{} 字节）", b.len());
                        return Ok(b.clone());
                    }
                }
                log::warn!("CSR 响应是 CBOR 映射，但不包含任何字节值；返回原始字节");
                Ok(response)
            }
            _ => {
                // 假定响应是原始 DER 字节（未经 CBOR 包装）
                log::debug!("将 CSR 响应视为原始 DER 字节（{} 字节）", response.len());
                Ok(response)
            }
        }
    }

    /// 发送 authenticatorConfig 命令。
    fn send_config(
        &self,
        sub_cmd: ConfigSubCommand,
        pin_token: &[u8],
        sub_params: Option<Value>,
    ) -> Result<Vec<u8>, PFError> {
        let mut sub_params_bytes: Vec<u8> = Vec::new();

        if let Some(ref params) = sub_params {
            sub_params_bytes = to_vec(&params).map_err(|e| PFError::Io(e.to_string()))?;
        }

        // 计算 PIN Auth
        let pin_auth = self.sign_config_command(pin_token, sub_cmd as u8, &sub_params_bytes);

        // 以升序键构造完整的 authenticatorConfig 映射
        let mut config_map = BTreeMap::new();
        config_map.insert(
            Value::Integer(ConfigParam::SubCommand as i128), // 0x01
            Value::Integer(sub_cmd as i128),
        );
        if let Some(params) = sub_params {
            config_map.insert(
                Value::Integer(ConfigParam::SubCommandParams as i128), // 0x02
                params,
            );
        }
        config_map.insert(
            Value::Integer(ConfigParam::PinUvAuthProtocol as i128), // 0x03
            Value::Integer(1),                                      // PIN 协议版本 1
        );
        config_map.insert(
            Value::Integer(ConfigParam::PinUvAuthParam as i128), // 0x04
            Value::Bytes(pin_auth),
        );

        let config_payload_cbor =
            to_vec(&Value::Map(config_map)).map_err(|e| PFError::Io(e.to_string()))?;

        // 前置 CTAP 命令字节
        let mut payload = vec![CtapCommand::Config as u8];
        payload.extend(config_payload_cbor);

        self.send_cbor(CTAPHID_CBOR, &payload)
    }

    /// 发送 authenticatorConfig 命令以启用企业证明。
    fn send_config_enable_ea(&self, pin_token: &[u8]) -> Result<(), PFError> {
        log::debug!("正在发送企业证明启用配置命令...");
        match self.send_config(
            ConfigSubCommand::EnableEnterpriseAttestation,
            pin_token,
            None,
        ) {
            Ok(_) => {
                log::info!("已成功启用企业证明");
                Ok(())
            }
            Err(e) => {
                let error_string = e.to_string();
                log::error!("启用企业证明失败：{}", error_string);
                Err(PFError::Device(format!(
                    "EnableEnterpriseAttestation 失败：{}",
                    e
                )))
            }
        }
    }

    /// 发送 authenticatorConfig 命令以设置最小 PIN 长度。
    fn send_config_set_min_pin_length(
        &self,
        pin_token: &[u8],
        new_min_pin_length: u8,
    ) -> Result<(), PFError> {
        log::debug!(
            "正在发送 setMinPINLength 配置命令（新长度：{}）...",
            new_min_pin_length
        );

        // 构造 subCommandParams（键 0x02）：{ 0x01: newMinPINLength }
        let mut sub_params_map = BTreeMap::new();
        sub_params_map.insert(
            Value::Integer(ConfigSubCommandParam::NewMinPinLength as i128),
            Value::Integer(new_min_pin_length as i128),
        );
        let sub_params = Value::Map(sub_params_map);
        match self.send_config(
            ConfigSubCommand::SetMinPinLength,
            pin_token,
            Some(sub_params),
        ) {
            Ok(_) => {
                log::info!("已成功将最小 PIN 长度设置为 {}", new_min_pin_length);
                Ok(())
            }
            Err(e) => {
                let error_string = e.to_string();
                log::error!("发送 setMinPINLength 配置失败：{}", error_string);

                // 检查 PIN 策略违规 (0x37) —— 不能减小最小 PIN 长度
                if error_string.contains("0x37") {
                    return Err(PFError::Device(
                        "无法减小最小 PIN 长度。FIDO2 安全策略只允许增大最小 PIN 长度，不允许减小。若要降低最小值，必须重置设备。".into()
                    ));
                }

                Err(PFError::Device(format!("setMinPINLength 失败：{}", e)))
            }
        }
    }

    /// 为 PIN 协议 v1 请求认证器的 P-256 ECDH 公钥。
    fn get_key_agreement(&self) -> Result<Value, PFError> {
        let mut map = BTreeMap::new();
        map.insert(
            Value::Integer(ClientPinParam::PinUvAuthProtocol as i128),
            Value::Integer(1),
        );
        map.insert(
            Value::Integer(ClientPinParam::SubCommand as i128),
            Value::Integer(ClientPinSubCommand::GetKeyAgreement as i128),
        );

        let mut payload = vec![CtapCommand::ClientPin as u8];
        payload.extend(to_vec(&Value::Map(map)).map_err(|e| PFError::Io(e.to_string()))?);

        log::debug!("正在发送 GetKeyAgreement 命令...");
        let response = self.send_cbor(CTAPHID_CBOR, &payload)?;
        let val: Value = from_slice(&response).map_err(|e| PFError::Io(e.to_string()))?;

        if let Value::Map(m) = val {
            log::debug!("GetKeyAgreement 响应：{:?}", m);
            m.get(&Value::Integer(
                ClientPinResponseParam::KeyAgreement as i128,
            ))
            .cloned()
            .ok_or_else(|| PFError::Device("响应中未找到 KeyAgreement".into()))
        } else {
            Err(PFError::Device("GetKeyAgreement 的响应不符合预期".into()))
        }
    }

    /// 使用标准 getPinToken 流程获取加密的 PIN 令牌。
    fn get_pin_token(&self, pin: &str) -> Result<Vec<u8>, PFError> {
        log::info!("正在启动自定义 get_pin_token（子命令 0x05）……");

        // 1. 获取认证器密钥协商
        let auth_key_agreement = self.get_key_agreement()?;

        // 2. 生成平台密钥对（P-256）
        let system_rng = ring::rand::SystemRandom::new();
        let platform_private_key =
            agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &system_rng)
                .map_err(|_| PFError::Device("生成平台临时密钥失败".into()))?;
        let platform_public_key_bytes = platform_private_key
            .compute_public_key()
            .map_err(|_| PFError::Device("计算平台公钥失败".into()))?;

        // 3. 提取认证器公钥（X 和 Y 坐标）
        let (auth_point_x, auth_point_y) = if let Value::Map(m) = &auth_key_agreement {
            let x = match m.get(&Value::Integer(-2)) {
                Some(Value::Bytes(b)) => b,
                _ => return Err(PFError::Device("无效的 KeyAgreement X 坐标".into())),
            };
            let y = match m.get(&Value::Integer(-3)) {
                Some(Value::Bytes(b)) => b,
                _ => return Err(PFError::Device("无效的 KeyAgreement Y 坐标".into())),
            };
            (x, y)
        } else {
            return Err(PFError::Device("无效的 KeyAgreement 格式".into()));
        };

        let mut auth_pub_key_bytes = vec![0x04];
        auth_pub_key_bytes.extend(auth_point_x);
        auth_pub_key_bytes.extend(auth_point_y);

        let auth_unparsed_pub_key =
            agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, auth_pub_key_bytes);

        // 4. 执行 ECDH 以获取共享密钥
        let shared_secret =
            agreement::agree_ephemeral(platform_private_key, &auth_unparsed_pub_key, |material| {
                let mut hasher = digest::Context::new(&digest::SHA256);
                hasher.update(material);
                Ok(hasher.finish()) as Result<digest::Digest, ring::error::Unspecified>
            })
            .map_err(|_| PFError::Device("ECDH 共享密钥计算失败".into()))?
            .map_err(|_| PFError::Device("内层 ECDH 共享密钥计算失败".into()))?;

        // 5. 加密 PIN 哈希
        let pin_hash = digest::digest(&digest::SHA256, pin.as_bytes());
        let pin_hash_16 = &pin_hash.as_ref()[0..16];

        let iv = [0u8; 16];
        let mut block = Block::<aes::Aes256>::try_from(pin_hash_16).unwrap();

        let shared_secret_bytes = shared_secret.as_ref();
        let mut encryptor =
            cbc::Encryptor::<aes::Aes256>::new_from_slices(shared_secret_bytes, &iv).unwrap();
        encryptor.encrypt_block(&mut block);
        let pin_hash_enc = block.to_vec();

        // 6. 发送 getPinToken 命令（子命令 0x05）

        // 7. 发送 getPinToken 命令（子命令 0x05）
        let cose_key_bytes = self.encode_cose_key(
            &platform_public_key_bytes.as_ref()[1..33],
            &platform_public_key_bytes.as_ref()[33..65],
        );

        let payload_cbor = self.encode_client_pin_params(
            ClientPinSubCommand::GetPinToken,
            &cose_key_bytes,
            &pin_hash_enc,
            None,
            None,
        );

        let mut payload = vec![CtapCommand::ClientPin as u8];
        payload.extend(payload_cbor);

        log::debug!("正在发送 getPinToken 命令……");
        let response = self.send_cbor(CTAPHID_CBOR, &payload)?;
        let val: Value = from_slice(&response).map_err(|e| PFError::Io(e.to_string()))?;

        if let Value::Map(m) = val {
            log::debug!("getPinToken 响应：{:?}", m);
            match m.get(&Value::Integer(ClientPinResponseParam::PinToken as i128)) {
                Some(Value::Bytes(token_enc)) => {
                    // 使用共享密钥解密 PIN 令牌（AES-256-CBC，IV=0）
                    let mut token_buf = token_enc.clone();
                    let decrypted =
                        cbc::Decryptor::<aes::Aes256>::new_from_slices(shared_secret_bytes, &iv)
                            .map_err(|_| PFError::Device("创建解密器失败".into()))?
                            .decrypt_padded::<NoPadding>(&mut token_buf)
                            .map_err(|_| PFError::Device("解密 PIN 令牌失败".into()))?;
                    log::info!("已成功获取并解密 PIN 令牌（子命令 0x05）。");
                    Ok(decrypted.to_vec())
                }
                _ => Err(PFError::Device("响应中未找到 pinToken".into())),
            }
        } else {
            Err(PFError::Device("响应格式不符合预期".into()))
        }
    }

    /// 获取具有特定权限和可选 RP ID 范围的 PIN 令牌。
    fn get_pin_token_with_permission(
        &self,
        pin: &str,
        permissions: PinUvAuthTokenPermissions,
        rp_id: Option<String>,
    ) -> Result<Vec<u8>, PFError> {
        log::info!(
            "正在启动自定义 get_pin_token_with_permission（子命令 0x09，权限：{:?}）……",
            permissions
        );

        // 1. 获取认证器密钥协商
        let auth_key_agreement = self.get_key_agreement()?;

        // 2. 生成平台密钥对（P-256）
        let system_rng = ring::rand::SystemRandom::new();
        let platform_private_key =
            agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &system_rng)
                .map_err(|_| PFError::Device("生成平台临时密钥失败".into()))?;
        let platform_public_key_bytes = platform_private_key
            .compute_public_key()
            .map_err(|_| PFError::Device("计算平台公钥失败".into()))?;

        // 3. 提取认证器公钥（X 和 Y 坐标）
        let (auth_point_x, auth_point_y) = if let Value::Map(m) = &auth_key_agreement {
            let x = match m.get(&Value::Integer(-2)) {
                Some(Value::Bytes(b)) => b,
                _ => return Err(PFError::Device("无效的 KeyAgreement X 坐标".into())),
            };
            let y = match m.get(&Value::Integer(-3)) {
                Some(Value::Bytes(b)) => b,
                _ => return Err(PFError::Device("无效的 KeyAgreement Y 坐标".into())),
            };
            (x, y)
        } else {
            return Err(PFError::Device("无效的 KeyAgreement 格式".into()));
        };

        let mut auth_pub_key_bytes = vec![0x04];
        auth_pub_key_bytes.extend(auth_point_x);
        auth_pub_key_bytes.extend(auth_point_y);

        let auth_unparsed_pub_key =
            agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, auth_pub_key_bytes);

        // 4. 执行 ECDH 以获取共享密钥
        let shared_secret =
            agreement::agree_ephemeral(platform_private_key, &auth_unparsed_pub_key, |material| {
                let mut hasher = digest::Context::new(&digest::SHA256);
                hasher.update(material);
                Ok(hasher.finish()) as Result<digest::Digest, ring::error::Unspecified>
            })
            .map_err(|_| PFError::Device("ECDH 共享密钥计算失败".into()))?
            .map_err(|_| PFError::Device("内层 ECDH 共享密钥计算失败".into()))?;

        // 5. 加密 PIN 哈希
        let pin_hash = digest::digest(&digest::SHA256, pin.as_bytes());
        let pin_hash_16 = &pin_hash.as_ref()[0..16];

        let iv = [0u8; 16];
        let mut block = Block::<aes::Aes256>::try_from(pin_hash_16).unwrap();

        let shared_secret_bytes = shared_secret.as_ref();
        let mut encryptor =
            cbc::Encryptor::<aes::Aes256>::new_from_slices(shared_secret_bytes, &iv).unwrap();
        encryptor.encrypt_block(&mut block);
        let pin_hash_enc = block.to_vec();

        // 6. 发送 getPinUvAuthTokenUsingPinWithPermissions 命令（子命令 0x09）

        // 7. 发送 getPinUvAuthTokenUsingPinWithPermissions 命令（子命令 0x09）

        let mut payload = vec![CtapCommand::ClientPin as u8];
        let cose_key_bytes = self.encode_cose_key(
            &platform_public_key_bytes.as_ref()[1..33],
            &platform_public_key_bytes.as_ref()[33..65],
        );

        log::trace!("加密后的 PIN 哈希（前 4 字节）：{:?}", &pin_hash_enc[..4]);
        let payload_cbor = self.encode_client_pin_params(
            ClientPinSubCommand::GetPinUvAuthTokenUsingPinWithPermissions,
            &cose_key_bytes,
            &pin_hash_enc,
            Some(permissions.bits()),
            rp_id,
        );
        payload.extend(payload_cbor);

        log::debug!("正在发送 getPinUvAuthTokenUsingPinWithPermissions 命令……");
        let response = self.send_cbor(CTAPHID_CBOR, &payload)?;
        log::debug!(
            "getPinUvAuthTokenUsingPinWithPermissions 命令响应：{:?}",
            response
        );
        let val: Value = from_slice(&response).map_err(|e| PFError::Io(e.to_string()))?;

        if let Value::Map(m) = val {
            log::debug!("getPinUvAuthTokenUsingPinWithPermissions 命令响应：{:?}", m);
            match m.get(&Value::Integer(ClientPinResponseParam::PinToken as i128)) {
                Some(Value::Bytes(token_enc)) => {
                    // 使用共享密钥解密 PIN 令牌（AES-256-CBC，IV=0）
                    let mut token_buf = token_enc.clone();
                    let decrypted =
                        cbc::Decryptor::<aes::Aes256>::new_from_slices(shared_secret_bytes, &iv)
                            .map_err(|_| PFError::Device("创建解密器失败".into()))?
                            .decrypt_padded::<NoPadding>(&mut token_buf)
                            .map_err(|_| PFError::Device("解密 PIN 令牌失败".into()))?;
                    log::info!("已成功获取并解密 PIN 令牌（子命令 0x09）。");
                    Ok(decrypted.to_vec())
                }
                _ => Err(PFError::Device("响应中未找到 pinUvAuthToken".into())),
            }
        } else {
            Err(PFError::Device("响应格式不符合预期".into()))
        }
    }

    /// 在认证器上设置新 PIN（子命令 0x03）。
    fn set_pin(&self, new_pin: &str) -> Result<(), PFError> {
        log::info!("正在启动自定义 set_pin（子命令 0x03）……");

        if new_pin.len() < 4 {
            return Err(PFError::Device("PIN 至少需要 4 个字符".into()));
        }
        if new_pin.len() > 63 {
            return Err(PFError::Device("PIN 必须少于 64 个字符".into()));
        }

        // 1. 获取认证器密钥协商
        let auth_key_agreement = self.get_key_agreement()?;

        // 2. 生成平台密钥对（P-256）
        let system_rng = ring::rand::SystemRandom::new();
        let platform_private_key =
            agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &system_rng)
                .map_err(|_| PFError::Device("生成平台临时密钥失败".into()))?;
        let platform_public_key_bytes = platform_private_key
            .compute_public_key()
            .map_err(|_| PFError::Device("计算平台公钥失败".into()))?;

        // 3. 提取认证器公钥
        let (auth_point_x, auth_point_y) = if let Value::Map(m) = &auth_key_agreement {
            let x = match m.get(&Value::Integer(-2)) {
                Some(Value::Bytes(b)) => b,
                _ => return Err(PFError::Device("无效的 KeyAgreement X 坐标".into())),
            };
            let y = match m.get(&Value::Integer(-3)) {
                Some(Value::Bytes(b)) => b,
                _ => return Err(PFError::Device("无效的 KeyAgreement Y 坐标".into())),
            };
            (x, y)
        } else {
            return Err(PFError::Device("无效的 KeyAgreement 格式".into()));
        };

        let mut auth_pub_key_bytes = vec![0x04];
        auth_pub_key_bytes.extend(auth_point_x);
        auth_pub_key_bytes.extend(auth_point_y);

        let auth_unparsed_pub_key =
            agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, auth_pub_key_bytes);

        // 4. 执行 ECDH 以获取共享密钥
        let shared_secret =
            agreement::agree_ephemeral(platform_private_key, &auth_unparsed_pub_key, |material| {
                let mut hasher = digest::Context::new(&digest::SHA256);
                hasher.update(material);
                Ok(hasher.finish()) as Result<digest::Digest, ring::error::Unspecified>
            })
            .map_err(|_| PFError::Device("ECDH 共享密钥计算失败".into()))?
            .map_err(|_| PFError::Device("内层 ECDH 共享密钥计算失败".into()))?;

        let shared_secret_bytes = shared_secret.as_ref();

        // 5. 加密 newPinEnc
        let mut padded_new_pin = [0u8; 64];
        let bytes = new_pin.as_bytes();
        padded_new_pin[..bytes.len()].copy_from_slice(bytes);

        let iv = [0u8; 16];
        let mut new_pin_enc = Vec::new();
        let mut encryptor =
            cbc::Encryptor::<aes::Aes256>::new_from_slices(shared_secret_bytes, &iv).unwrap();
        for chunk in padded_new_pin.as_chunks::<16>().0 {
            let mut block = Block::<aes::Aes256>::try_from(chunk.as_slice()).unwrap();
            encryptor.encrypt_block(&mut block);
            new_pin_enc.extend_from_slice(&block);
        }

        // 6. 计算 pinUvAuthParam：HMAC-SHA-256(shared_secret, newPinEnc)[0..16]
        let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, shared_secret_bytes);
        let pin_uv_auth_param = hmac::sign(&hmac_key, &new_pin_enc).as_ref()[0..16].to_vec();

        // 7. 发送 SetPin 命令
        let cose_key_bytes = self.encode_cose_key(
            &platform_public_key_bytes.as_ref()[1..33],
            &platform_public_key_bytes.as_ref()[33..65],
        );

        let mut payload_cbor = vec![0xA5]; // Map(5)
        payload_cbor
            .extend(to_vec(&Value::Integer(ClientPinParam::PinUvAuthProtocol as i128)).unwrap());
        payload_cbor.extend(to_vec(&Value::Integer(1)).unwrap());
        payload_cbor.extend(to_vec(&Value::Integer(ClientPinParam::SubCommand as i128)).unwrap());
        payload_cbor.extend(to_vec(&Value::Integer(ClientPinSubCommand::SetPin as i128)).unwrap());
        payload_cbor.extend(to_vec(&Value::Integer(ClientPinParam::KeyAgreement as i128)).unwrap());
        payload_cbor.extend(cose_key_bytes);
        payload_cbor
            .extend(to_vec(&Value::Integer(ClientPinParam::PinUvAuthParam as i128)).unwrap());
        payload_cbor.extend(to_vec(&Value::Bytes(pin_uv_auth_param)).unwrap());
        payload_cbor.extend(to_vec(&Value::Integer(ClientPinParam::NewPinEnc as i128)).unwrap());
        payload_cbor.extend(to_vec(&Value::Bytes(new_pin_enc)).unwrap());

        let mut payload = vec![CtapCommand::ClientPin as u8];
        payload.extend(payload_cbor);

        log::debug!("正在发送 setPin 命令……");
        match self.send_cbor(CTAPHID_CBOR, &payload) {
            Ok(_) => {
                log::info!("已成功设置新 PIN。");
                Ok(())
            }
            Err(e) => {
                let error_string = e.to_string();
                log::error!("发送 setPin 配置失败：{}", error_string);
                if error_string.contains("0x37") {
                    return Err(PFError::Device("新 PIN 违反策略（例如过短）。".into()));
                }
                Err(PFError::Device(format!("setPin 失败：{}", e)))
            }
        }
    }

    /// 修改认证器的 PIN（子命令 0x04）。
    fn change_pin(&self, current_pin: &str, new_pin: &str) -> Result<(), PFError> {
        log::info!("正在启动自定义 change_pin（子命令 0x04）……");

        if new_pin.len() < 4 {
            return Err(PFError::Device("PIN 至少需要 4 个字符".into()));
        }
        if new_pin.len() > 63 {
            return Err(PFError::Device("PIN 必须少于 64 个字符".into()));
        }

        // 1. 获取认证器密钥协商
        let auth_key_agreement = self.get_key_agreement()?;

        // 2. 生成平台密钥对（P-256）
        let system_rng = ring::rand::SystemRandom::new();
        let platform_private_key =
            agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &system_rng)
                .map_err(|_| PFError::Device("生成平台临时密钥失败".into()))?;
        let platform_public_key_bytes = platform_private_key
            .compute_public_key()
            .map_err(|_| PFError::Device("计算平台公钥失败".into()))?;

        // 3. 提取认证器公钥
        let (auth_point_x, auth_point_y) = if let Value::Map(m) = &auth_key_agreement {
            let x = match m.get(&Value::Integer(-2)) {
                Some(Value::Bytes(b)) => b,
                _ => return Err(PFError::Device("无效的 KeyAgreement X 坐标".into())),
            };
            let y = match m.get(&Value::Integer(-3)) {
                Some(Value::Bytes(b)) => b,
                _ => return Err(PFError::Device("无效的 KeyAgreement Y 坐标".into())),
            };
            (x, y)
        } else {
            return Err(PFError::Device("无效的 KeyAgreement 格式".into()));
        };

        let mut auth_pub_key_bytes = vec![0x04];
        auth_pub_key_bytes.extend(auth_point_x);
        auth_pub_key_bytes.extend(auth_point_y);

        let auth_unparsed_pub_key =
            agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, auth_pub_key_bytes);

        // 4. 执行 ECDH 以获取共享密钥
        let shared_secret =
            agreement::agree_ephemeral(platform_private_key, &auth_unparsed_pub_key, |material| {
                let mut hasher = digest::Context::new(&digest::SHA256);
                hasher.update(material);
                Ok(hasher.finish()) as Result<digest::Digest, ring::error::Unspecified>
            })
            .map_err(|_| PFError::Device("ECDH 共享密钥计算失败".into()))?
            .map_err(|_| PFError::Device("内层 ECDH 共享密钥计算失败".into()))?;

        let shared_secret_bytes = shared_secret.as_ref();

        // 5. 加密 current_pin 哈希
        let pin_hash = digest::digest(&digest::SHA256, current_pin.as_bytes());
        let pin_hash_16 = &pin_hash.as_ref()[0..16];
        let iv = [0u8; 16];
        let mut block = Block::<aes::Aes256>::try_from(pin_hash_16).unwrap();
        cbc::Encryptor::<aes::Aes256>::new_from_slices(shared_secret_bytes, &iv)
            .unwrap()
            .encrypt_block(&mut block);
        let pin_hash_enc = block.to_vec();

        // 6. 加密 newPinEnc
        let mut padded_new_pin = [0u8; 64];
        let bytes = new_pin.as_bytes();
        padded_new_pin[..bytes.len()].copy_from_slice(bytes);

        let mut new_pin_enc = Vec::new();
        let mut encryptor =
            cbc::Encryptor::<aes::Aes256>::new_from_slices(shared_secret_bytes, &iv).unwrap();
        for chunk in padded_new_pin.as_chunks::<16>().0 {
            let mut block = Block::<aes::Aes256>::try_from(chunk.as_slice()).unwrap();
            encryptor.encrypt_block(&mut block);
            new_pin_enc.extend_from_slice(&block);
        }

        // 7. 计算 pinUvAuthParam：HMAC-SHA-256(shared_secret, newPinEnc || pinHashEnc)[0..16]
        let mut hmac_msg = Vec::new();
        hmac_msg.extend_from_slice(&new_pin_enc);
        hmac_msg.extend_from_slice(&pin_hash_enc);

        let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, shared_secret_bytes);
        let pin_uv_auth_param = hmac::sign(&hmac_key, &hmac_msg).as_ref()[0..16].to_vec();

        // 8. 发送 ChangePin 命令
        let cose_key_bytes = self.encode_cose_key(
            &platform_public_key_bytes.as_ref()[1..33],
            &platform_public_key_bytes.as_ref()[33..65],
        );

        let mut payload_cbor = vec![0xA6]; // Map(6)
        payload_cbor
            .extend(to_vec(&Value::Integer(ClientPinParam::PinUvAuthProtocol as i128)).unwrap());
        payload_cbor.extend(to_vec(&Value::Integer(1)).unwrap());
        payload_cbor.extend(to_vec(&Value::Integer(ClientPinParam::SubCommand as i128)).unwrap());
        payload_cbor
            .extend(to_vec(&Value::Integer(ClientPinSubCommand::ChangePin as i128)).unwrap());
        payload_cbor.extend(to_vec(&Value::Integer(ClientPinParam::KeyAgreement as i128)).unwrap());
        payload_cbor.extend(cose_key_bytes);
        payload_cbor
            .extend(to_vec(&Value::Integer(ClientPinParam::PinUvAuthParam as i128)).unwrap());
        payload_cbor.extend(to_vec(&Value::Bytes(pin_uv_auth_param)).unwrap());
        payload_cbor.extend(to_vec(&Value::Integer(ClientPinParam::NewPinEnc as i128)).unwrap());
        payload_cbor.extend(to_vec(&Value::Bytes(new_pin_enc)).unwrap());
        payload_cbor.extend(to_vec(&Value::Integer(ClientPinParam::PinHashEnc as i128)).unwrap());
        payload_cbor.extend(to_vec(&Value::Bytes(pin_hash_enc)).unwrap());

        let mut payload = vec![CtapCommand::ClientPin as u8];
        payload.extend(payload_cbor);

        log::debug!("正在发送 changePin 命令……");
        match self.send_cbor(CTAPHID_CBOR, &payload) {
            Ok(_) => {
                log::info!("已成功修改 PIN。");
                Ok(())
            }
            Err(e) => {
                let error_string = e.to_string();
                log::error!("发送 changePin 配置失败：{}", error_string);
                if error_string.contains("0x31") {
                    return Err(PFError::Device(
                        "当前 PIN 无效（0x31）。请确认输入了正确的 PIN。".into(),
                    ));
                }
                if error_string.contains("0x32") {
                    return Err(PFError::Device(
                        "PIN 已被锁定（0x32）。可能需要重置设备。".into(),
                    ));
                }
                if error_string.contains("0x37") {
                    return Err(PFError::Device("新 PIN 违反策略（例如过短）。".into()));
                }
                Err(PFError::Device(format!("changePin 失败：{}", e)))
            }
        }
    }

    /// 使用 HMAC-SHA-256 为 authenticatorConfig 命令签名。
    fn sign_config_command(
        &self,
        pin_token: &[u8],
        sub_cmd: u8,
        sub_params_bytes: &[u8],
    ) -> Vec<u8> {
        // 构造待签名的 HMAC 消息
        // 依据 FIDO 2.1：authenticate(pinUvAuthToken, 32×0xff || 0x0d || uint8(subCommand) || subCommandParams)
        let mut message = vec![0xff; 32];
        message.push(CtapCommand::Config as u8);
        message.push(sub_cmd);
        message.extend(sub_params_bytes);

        // 使用提供的 PIN 令牌签名
        let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, pin_token);
        let sig = hmac::sign(&hmac_key, &message);
        sig.as_ref()[0..16].to_vec()
    }

    /// 将非压缩的 P-256 公钥编码为 COSE_Key 映射。
    fn encode_cose_key(&self, x: &[u8], y: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0xA5]; // Map(5)
        bytes.extend(to_vec(&Value::Integer(1)).unwrap());
        bytes.extend(to_vec(&Value::Integer(2)).unwrap());
        bytes.extend(to_vec(&Value::Integer(3)).unwrap());
        bytes.extend(to_vec(&Value::Integer(-7)).unwrap());
        bytes.extend(to_vec(&Value::Integer(-1)).unwrap());
        bytes.extend(to_vec(&Value::Integer(1)).unwrap());
        bytes.extend(to_vec(&Value::Integer(-2)).unwrap());
        bytes.extend(to_vec(&Value::Bytes(x.to_vec())).unwrap());
        bytes.extend(to_vec(&Value::Integer(-3)).unwrap());
        bytes.extend(to_vec(&Value::Bytes(y.to_vec())).unwrap());
        bytes
    }

    /// 为 ClientPin 子命令参数构造 CBOR 映射。
    fn encode_client_pin_params(
        &self,
        sub_cmd: ClientPinSubCommand,
        cose_key_bytes: &[u8],
        pin_hash_enc: &[u8],
        permissions: Option<u8>,
        rp_id: Option<String>,
    ) -> Vec<u8> {
        let mut count = 4;
        if permissions.is_some() {
            count += 1;
        }
        if rp_id.is_some() {
            count += 1;
        }
        let mut bytes = vec![0xA0 | (count as u8)];
        bytes.extend(to_vec(&Value::Integer(ClientPinParam::PinUvAuthProtocol as i128)).unwrap());
        bytes.extend(to_vec(&Value::Integer(1)).unwrap());
        bytes.extend(to_vec(&Value::Integer(ClientPinParam::SubCommand as i128)).unwrap());
        bytes.extend(to_vec(&Value::Integer(sub_cmd as i128)).unwrap());
        bytes.extend(to_vec(&Value::Integer(ClientPinParam::KeyAgreement as i128)).unwrap());
        bytes.extend(cose_key_bytes);
        bytes.extend(to_vec(&Value::Integer(ClientPinParam::PinHashEnc as i128)).unwrap());
        bytes.extend(to_vec(&Value::Bytes(pin_hash_enc.to_vec())).unwrap());
        if let Some(p) = permissions {
            bytes.extend(to_vec(&Value::Integer(ClientPinParam::Permissions as i128)).unwrap());
            bytes.extend(to_vec(&Value::Integer(p as i128)).unwrap());
        }
        if let Some(rp) = rp_id {
            bytes.extend(to_vec(&Value::Integer(ClientPinParam::PermissionsRpId as i128)).unwrap());
            bytes.extend(to_vec(&Value::Text(rp)).unwrap());
        }
        bytes
    }

    /// 枚举认证器上存储的所有依赖方。
    fn credential_management_enumerate_rps(
        &self,
        pin: &str,
    ) -> Result<Vec<EnumerateRpResponse>, PFError> {
        log::info!("正在启动自定义 credential_management_enumerate_rps……");

        // 1. 获取具有 CREDENTIAL_MANAGEMENT 权限的 PIN 令牌
        let pin_token = self.get_pin_token_with_permission(
            pin,
            PinUvAuthTokenPermissions::CREDENTIAL_MANAGEMENT,
            None,
        )?;

        let mut all_rps = Vec::new();

        // 2. EnumerateRpsBegin (Subcommand 0x02)
        // let sub_params = BTreeMap::new();
        // let sub_params_bytes = to_vec(&Value::Map(sub_params.clone())).unwrap();

        let pin_auth = self.sign_credential_mgmt_command(
            &pin_token,
            CredentialMgmtSubCommand::EnumerateRpsBegin as u8,
            None, // sub_params_bytes
        );

        let mut mgmt_map = BTreeMap::new();
        mgmt_map.insert(
            Value::Integer(CredentialMgmtParam::SubCommand as i128),
            Value::Integer(CredentialMgmtSubCommand::EnumerateRpsBegin as i128),
        );
        mgmt_map.insert(
            Value::Integer(CredentialMgmtParam::PinUvAuthProtocol as i128),
            Value::Integer(1),
        );
        mgmt_map.insert(
            Value::Integer(CredentialMgmtParam::PinUvAuthParam as i128),
            Value::Bytes(pin_auth),
        );

        let mut payload = vec![CtapCommand::CredentialMgmt as u8];
        payload.extend(to_vec(&Value::Map(mgmt_map)).map_err(|e| PFError::Io(e.to_string()))?);

        let response = match self.send_cbor(CTAPHID_CBOR, &payload) {
            Ok(r) => r,
            Err(e) => {
                if e.to_string().contains("0x2E") {
                    log::info!("设备上未找到凭据（0x2E）");
                    return Ok(Vec::new());
                }
                return Err(e);
            }
        };

        let val: Value = from_slice(&response).map_err(|e| PFError::Io(e.to_string()))?;
        let mut total_rps = None;

        if let Value::Map(m) = &val {
            let rp = m
                .get(&Value::Integer(CredentialMgmtResponseParam::Rp as i128))
                .cloned()
                .ok_or_else(|| PFError::Device("EnumerateRpsBegin 响应中未找到 RP".into()))?;
            let rp_id_hash = match m.get(&Value::Integer(
                CredentialMgmtResponseParam::RpIdHash as i128,
            )) {
                Some(Value::Bytes(b)) => b.clone(),
                _ => {
                    return Err(PFError::Device(
                        "EnumerateRpsBegin 响应中未找到 RpIdHash".into(),
                    ));
                }
            };
            if let Some(Value::Integer(t)) = m.get(&Value::Integer(
                CredentialMgmtResponseParam::TotalRps as i128,
            )) {
                total_rps = Some(*t as usize);
            }

            all_rps.push(EnumerateRpResponse {
                rp,
                rp_id_hash,
                total_rps,
            });
        }

        // 3. EnumerateRpsGetNextRp (Subcommand 0x03)
        let num_to_fetch = total_rps.unwrap_or(1);
        while all_rps.len() < num_to_fetch {
            let mut mgmt_map = BTreeMap::new();
            mgmt_map.insert(
                Value::Integer(CredentialMgmtParam::SubCommand as i128),
                Value::Integer(CredentialMgmtSubCommand::EnumerateRpsGetNextRp as i128),
            );

            let mut payload = vec![CtapCommand::CredentialMgmt as u8];
            payload.extend(to_vec(&Value::Map(mgmt_map)).map_err(|e| PFError::Io(e.to_string()))?);

            match self.send_cbor(CTAPHID_CBOR, &payload) {
                Ok(rsp) => {
                    let val: Value = from_slice(&rsp).map_err(|e| PFError::Io(e.to_string()))?;
                    if let Value::Map(m) = val {
                        let rp = m
                            .get(&Value::Integer(CredentialMgmtResponseParam::Rp as i128))
                            .cloned()
                            .ok_or_else(|| {
                                PFError::Device("EnumerateRpsGetNextRp 响应中未找到 RP".into())
                            })?;
                        let rp_id_hash = match m.get(&Value::Integer(
                            CredentialMgmtResponseParam::RpIdHash as i128,
                        )) {
                            Some(Value::Bytes(b)) => b.clone(),
                            _ => {
                                return Err(PFError::Device(
                                    "EnumerateRpsGetNextRp 响应中未找到 RpIdHash".into(),
                                ));
                            }
                        };
                        all_rps.push(EnumerateRpResponse {
                            rp,
                            rp_id_hash,
                            total_rps,
                        });
                    }
                }
                Err(e) => {
                    if e.to_string().contains("0x2E") {
                        break;
                    }
                    return Err(e);
                }
            }
        }

        Ok(all_rps)
    }

    /// 枚举注册在指定依赖方下的所有凭据。
    fn credential_management_enumerate_credentials(
        &self,
        pin: &str,
        rp_id_hash: &[u8],
    ) -> Result<Vec<EnumerateCredentialResponse>, PFError> {
        log::info!("正在启动自定义 credential_management_enumerate_credentials……");

        // 1. 获取具有 CREDENTIAL_MANAGEMENT 权限的 PIN 令牌
        let pin_token = self.get_pin_token_with_permission(
            pin,
            PinUvAuthTokenPermissions::CREDENTIAL_MANAGEMENT,
            None,
        )?;

        let mut all_creds = Vec::new();

        // 2. EnumerateCredentialsBegin（子命令 0x04）
        let mut sub_params = BTreeMap::new();
        sub_params.insert(
            Value::Integer(0x01), // rpIdHash
            Value::Bytes(rp_id_hash.to_vec()),
        );
        let sub_params_bytes = to_vec(&Value::Map(sub_params.clone())).unwrap();

        let pin_auth = self.sign_credential_mgmt_command(
            &pin_token,
            CredentialMgmtSubCommand::EnumerateCredentialsBegin as u8,
            Some(&sub_params_bytes),
        );

        let mut mgmt_map = BTreeMap::new();
        mgmt_map.insert(
            Value::Integer(CredentialMgmtParam::SubCommand as i128),
            Value::Integer(CredentialMgmtSubCommand::EnumerateCredentialsBegin as i128),
        );
        mgmt_map.insert(
            Value::Integer(CredentialMgmtParam::SubCommandParams as i128),
            Value::Map(sub_params),
        );
        mgmt_map.insert(
            Value::Integer(CredentialMgmtParam::PinUvAuthProtocol as i128),
            Value::Integer(1),
        );
        mgmt_map.insert(
            Value::Integer(CredentialMgmtParam::PinUvAuthParam as i128),
            Value::Bytes(pin_auth),
        );

        let mut payload = vec![CtapCommand::CredentialMgmt as u8];
        payload.extend(to_vec(&Value::Map(mgmt_map)).map_err(|e| PFError::Io(e.to_string()))?);

        let response = match self.send_cbor(CTAPHID_CBOR, &payload) {
            Ok(r) => r,
            Err(e) => {
                if e.to_string().contains("0x2E") {
                    return Ok(Vec::new());
                }
                return Err(e);
            }
        };

        let val: Value = from_slice(&response).map_err(|e| PFError::Io(e.to_string()))?;
        let mut total_creds = None;

        if let Value::Map(m) = &val {
            let user = m
                .get(&Value::Integer(CredentialMgmtResponseParam::User as i128))
                .cloned()
                .ok_or_else(|| {
                    PFError::Device("EnumerateCredentialsBegin 响应中未找到 User".into())
                })?;
            let credential_id = m
                .get(&Value::Integer(
                    CredentialMgmtResponseParam::CredentialId as i128,
                ))
                .cloned()
                .ok_or_else(|| {
                    PFError::Device("EnumerateCredentialsBegin 响应中未找到 CredentialId".into())
                })?;
            let public_key = m
                .get(&Value::Integer(
                    CredentialMgmtResponseParam::PublicKey as i128,
                ))
                .cloned()
                .ok_or_else(|| {
                    PFError::Device("EnumerateCredentialsBegin 响应中未找到 PublicKey".into())
                })?;
            if let Some(Value::Integer(t)) = m.get(&Value::Integer(
                CredentialMgmtResponseParam::TotalCredentials as i128,
            )) {
                total_creds = Some(*t as usize);
            }

            all_creds.push(EnumerateCredentialResponse {
                user,
                credential_id,
                public_key,
                total_credentials: total_creds,
            });
        }

        // 3. EnumerateCredentialsGetNextCredential（子命令 0x05）
        let num_to_fetch = total_creds.unwrap_or(1);
        while all_creds.len() < num_to_fetch {
            let mut mgmt_map = BTreeMap::new();
            mgmt_map.insert(
                Value::Integer(CredentialMgmtParam::SubCommand as i128),
                Value::Integer(
                    CredentialMgmtSubCommand::EnumerateCredentialsGetNextCredential as i128,
                ),
            );

            let mut payload = vec![CtapCommand::CredentialMgmt as u8];
            payload.extend(to_vec(&Value::Map(mgmt_map)).map_err(|e| PFError::Io(e.to_string()))?);

            match self.send_cbor(CTAPHID_CBOR, &payload) {
                Ok(rsp) => {
                    let val: Value = from_slice(&rsp).map_err(|e| PFError::Io(e.to_string()))?;
                    if let Value::Map(m) = val {
                        let user = m
                            .get(&Value::Integer(CredentialMgmtResponseParam::User as i128))
                            .cloned()
                            .ok_or_else(|| {
                                PFError::Device(
                                    "EnumerateCredentialsGetNextCredential 响应中未找到 User"
                                        .into(),
                                )
                            })?;
                        let credential_id = m
                            .get(&Value::Integer(CredentialMgmtResponseParam::CredentialId as i128))
                            .cloned()
                            .ok_or_else(|| {
                                PFError::Device(
                                    "EnumerateCredentialsGetNextCredential 响应中未找到 CredentialId"
                                        .into(),
                                )
                            })?;
                        let public_key = m
                            .get(&Value::Integer(
                                CredentialMgmtResponseParam::PublicKey as i128,
                            ))
                            .cloned()
                            .ok_or_else(|| {
                                PFError::Device(
                                    "EnumerateCredentialsGetNextCredential 响应中未找到 PublicKey"
                                        .into(),
                                )
                            })?;

                        all_creds.push(EnumerateCredentialResponse {
                            user,
                            credential_id,
                            public_key,
                            total_credentials: total_creds,
                        });
                    }
                }
                Err(e) => {
                    if e.to_string().contains("0x2E") {
                        break;
                    }
                    return Err(e);
                }
            }
        }

        Ok(all_creds)
    }

    /// 从认证器删除指定的凭据。
    fn credential_management_delete_credential(
        &self,
        pin: &str,
        credential_id_map: Value,
    ) -> Result<(), PFError> {
        log::info!("正在启动自定义 credential_management_delete_credential……");

        // 1. 获取具有 CREDENTIAL_MANAGEMENT 权限的 PIN 令牌
        let pin_token = self.get_pin_token_with_permission(
            pin,
            PinUvAuthTokenPermissions::CREDENTIAL_MANAGEMENT,
            None,
        )?;

        // 2. DeleteCredential（子命令 0x06）
        let mut sub_params = BTreeMap::new();
        sub_params.insert(
            Value::Integer(0x02), // credentialId descriptor map
            credential_id_map,
        );
        let sub_params_bytes = to_vec(&Value::Map(sub_params.clone())).unwrap();

        let pin_auth = self.sign_credential_mgmt_command(
            &pin_token,
            CredentialMgmtSubCommand::DeleteCredential as u8,
            Some(&sub_params_bytes),
        );

        let mut mgmt_map = BTreeMap::new();
        mgmt_map.insert(
            Value::Integer(CredentialMgmtParam::SubCommand as i128),
            Value::Integer(CredentialMgmtSubCommand::DeleteCredential as i128),
        );
        mgmt_map.insert(
            Value::Integer(CredentialMgmtParam::SubCommandParams as i128),
            Value::Map(sub_params),
        );
        mgmt_map.insert(
            Value::Integer(CredentialMgmtParam::PinUvAuthProtocol as i128),
            Value::Integer(1),
        );
        mgmt_map.insert(
            Value::Integer(CredentialMgmtParam::PinUvAuthParam as i128),
            Value::Bytes(pin_auth),
        );

        let mut payload = vec![CtapCommand::CredentialMgmt as u8];
        payload.extend(to_vec(&Value::Map(mgmt_map)).map_err(|e| PFError::Io(e.to_string()))?);

        self.send_cbor(CTAPHID_CBOR, &payload)?;

        Ok(())
    }

    /// 通过 CTAP 0x41 CONFIG_READ 从 RS-Key 读取设备配置记录。
    fn rs_key_config_read(&self, target: u8) -> Result<(Vec<u8>, super::EffectivePhy), PFError> {
        let mut params = BTreeMap::new();
        params.insert(Value::Integer(1), Value::Integer(RSKEY_CONFIG_READ as i128));

        let mut target_map = BTreeMap::new();
        target_map.insert(Value::Integer(1), Value::Integer(target as i128));
        params.insert(Value::Integer(2), Value::Map(target_map));

        let inner = to_vec(&Value::Map(params)).map_err(|e| PFError::Io(e.to_string()))?;

        let mut full_payload = vec![RSKEY_CTAPHID_VENDOR_CMD];
        full_payload.extend(inner);
        let resp = self.send_cbor(CTAPHID_CBOR, &full_payload)?;

        // 响应 `{1: blob(bstr), 2: {phy_tag: value}}`：键 1 为原始记录；
        // 键 2（RS-Key 0x0852+）为启动时解析出的有效 LED 引脚（标签 4）/
        // 驱动器（标签 12）/ 触摸超时（标签 8）。键 2 为可选项。
        match from_slice::<Value>(&resp) {
            Ok(Value::Map(m)) => {
                let blob = match m.get(&Value::Integer(1)) {
                    Some(Value::Bytes(b)) => b.clone(),
                    _ => {
                        return Err(PFError::Device("CONFIG_READ 响应缺少 blob（键 1）".into()));
                    }
                };
                let mut eff = super::EffectivePhy::default();
                if let Some(Value::Map(e)) = m.get(&Value::Integer(2)) {
                    let byte = |k: i128| match e.get(&Value::Integer(k)) {
                        Some(Value::Integer(n)) if (0..=255).contains(n) => Some(*n as u8),
                        _ => None,
                    };
                    eff.led_gpio = byte(4);
                    eff.led_driver = byte(12);
                    eff.touch_timeout = byte(8);
                }
                Ok((blob, eff))
            }
            _ => Err(PFError::Device("CONFIG_READ 响应不是 CBOR 映射".into())),
        }
    }

    /// 通过 CTAP 0x41 CONFIG_WRITE 向 RS-Key 写入物理配置。
    fn rs_key_config_write(
        &self,
        pin_token: &[u8],
        target: u8,
        blob: &[u8],
    ) -> Result<(), PFError> {
        let mut params_map = BTreeMap::new();
        params_map.insert(Value::Integer(1), Value::Integer(target as i128));
        params_map.insert(Value::Integer(2), Value::Bytes(blob.to_vec()));
        let params = Value::Map(params_map);
        let params_bytes = to_vec(&params).map_err(|e| PFError::Io(e.to_string()))?;

        // MAC = HMAC-SHA256(pin_token, 0xFF*32 || vendor_cmd || sub_cmd || cbor_params)[..16]
        let mac = {
            let mut input = vec![0xFFu8; 32];
            input.push(RSKEY_CTAPHID_VENDOR_CMD);
            input.push(RSKEY_CONFIG_WRITE);
            input.extend(&params_bytes);
            let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, pin_token);
            hmac::sign(&hmac_key, &input).as_ref()[..16].to_vec()
        };

        let mut outer = BTreeMap::new();
        outer.insert(
            Value::Integer(1),
            Value::Integer(RSKEY_CONFIG_WRITE as i128),
        );
        outer.insert(Value::Integer(2), params);
        outer.insert(Value::Integer(3), Value::Integer(1)); // PIN protocol v1
        outer.insert(Value::Integer(4), Value::Bytes(mac));

        let inner = to_vec(&Value::Map(outer)).map_err(|e| PFError::Io(e.to_string()))?;

        let mut full_payload = vec![RSKEY_CTAPHID_VENDOR_CMD];
        full_payload.extend(inner);
        // CONFIG_WRITE 可能涉及闪存擦除/写入，在 RP2040 上耗时
        // 数秒——因此设置一个宽松的超时时间。
        const CONFIG_WRITE_TIMEOUT_MS: i32 = 30_000;
        self.send_cbor_with_timeout(CTAPHID_CBOR, &full_payload, CONFIG_WRITE_TIMEOUT_MS)
            .map(|_| ())
    }

    fn rs_key_vendor_request(
        &self,
        sub_cmd: u8,
        params: Option<Value>,
        pin: Option<&str>,
    ) -> Result<Vec<u8>, PFError> {
        let params_bytes = match &params {
            Some(v) => to_vec(v).map_err(|e| PFError::Io(e.to_string()))?,
            None => Vec::new(),
        };

        let mut outer = BTreeMap::new();
        outer.insert(Value::Integer(1), Value::Integer(sub_cmd as i128));
        if let Some(v) = params {
            outer.insert(Value::Integer(2), v);
        }
        // 提供 PIN 时，通过 PERM_ACFG 令牌 + MAC 授权——这是经过验证的
        // CONFIG_WRITE 路径（协议 1，16 字节标签）。未提供 PIN 时，固件改为
        // 要求物理触摸，因此不发送任何认证字段。
        if let Some(pin) = pin {
            let token = self.get_pin_token_with_permission(
                pin,
                PinUvAuthTokenPermissions::AUTHENTICATOR_CONFIG,
                None,
            )?;
            let mut input = vec![0xFFu8; 32];
            input.push(RSKEY_CTAPHID_VENDOR_CMD);
            input.push(sub_cmd);
            input.extend(&params_bytes);
            let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &token);
            let mac = hmac::sign(&hmac_key, &input).as_ref()[..16].to_vec();
            outer.insert(Value::Integer(3), Value::Integer(1));
            outer.insert(Value::Integer(4), Value::Bytes(mac));
        }

        let inner = to_vec(&Value::Map(outer)).map_err(|e| PFError::Io(e.to_string()))?;
        let mut full_payload = vec![RSKEY_CTAPHID_VENDOR_CMD];
        full_payload.extend(inner);
        Ok(full_payload)
    }

    fn send_rs_key_vendor(&self, payload: &[u8]) -> Result<(u8, Option<Value>), PFError> {
        // 受触摸门控的变体会阻塞等待按键——预留约 30 秒。
        const VENDOR_TOUCH_TIMEOUT_MS: i32 = 32_000;
        let resp = self.send_raw_with_timeout(CTAPHID_CBOR, payload, VENDOR_TOUCH_TIMEOUT_MS)?;
        if resp.is_empty() {
            return Err(PFError::Device("厂商响应为空".into()));
        }
        let status = resp[0];
        let map = if status == 0 && resp.len() > 1 {
            from_slice::<Value>(&resp[1..]).ok()
        } else {
            None
        };
        Ok((status, map))
    }

    fn authconfig_vendor(
        &self,
        pin_token: &[u8],
        vendor_id: u64,
        param: Option<Value>,
    ) -> Result<(), PFError> {
        let mut sub = BTreeMap::new();
        sub.insert(Value::Integer(0x01), Value::Integer(vendor_id as i128));
        if let Some(p) = param {
            let key = match &p {
                Value::Bytes(_) => 0x02,
                Value::Integer(_) => 0x03,
                Value::Text(_) => 0x04,
                _ => return Err(PFError::Io("不支持的厂商参数类型".into())),
            };
            sub.insert(Value::Integer(key), p);
        }
        let sub_val = Value::Map(sub);
        let sub_bytes = to_vec(&sub_val).map_err(|e| PFError::Io(e.to_string()))?;

        let pin_auth = self.sign_config_command(
            pin_token,
            ConfigSubCommand::VendorPrototype as u8,
            &sub_bytes,
        );

        let mut cfg = BTreeMap::new();
        cfg.insert(
            Value::Integer(ConfigParam::SubCommand as i128),
            Value::Integer(ConfigSubCommand::VendorPrototype as i128),
        );
        cfg.insert(
            Value::Integer(ConfigParam::SubCommandParams as i128),
            sub_val,
        );
        cfg.insert(
            Value::Integer(ConfigParam::PinUvAuthProtocol as i128),
            Value::Integer(1),
        );
        cfg.insert(
            Value::Integer(ConfigParam::PinUvAuthParam as i128),
            Value::Bytes(pin_auth),
        );

        let cbor = to_vec(&Value::Map(cfg)).map_err(|e| PFError::Io(e.to_string()))?;
        let mut payload = vec![CtapCommand::Config as u8];
        payload.extend(cbor);
        // 软锁定切换会等待触摸——预留约 30 秒。
        const AUTCFG_TIMEOUT_MS: i32 = 32_000;
        self.send_cbor_with_timeout(CTAPHID_CBOR, &payload, AUTCFG_TIMEOUT_MS)
            .map(|_| ())
    }

    /// 使用 HMAC-SHA-256 为凭据管理命令签名。
    fn sign_credential_mgmt_command(
        &self,
        pin_token: &[u8],
        sub_cmd: u8,
        sub_params_bytes: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut message = vec![sub_cmd];
        if let Some(params) = sub_params_bytes
            && sub_cmd != CredentialMgmtSubCommand::GetCredsMetadata as u8
            && sub_cmd != CredentialMgmtSubCommand::EnumerateRpsBegin as u8
        {
            message.extend(params);
        }

        log::debug!(
            "自定义 CredentialMgmt 签名：sub_cmd 0x{:02x}，消息长度：{}",
            sub_cmd,
            message.len()
        );

        let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, pin_token);
        let sig = hmac::sign(&hmac_key, &message);
        sig.as_ref()[0..16].to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_pin_command_ordering() {
        // 该测试不运行 HID IO，但验证 BTreeMap 的使用
        //（用于 get_pin_token 和 get_pin_token_with_permission）
        // 能够生成正确的 CBOR 键顺序。
        let mut map = BTreeMap::new();
        map.insert(Value::Integer(0x01), Value::Integer(1)); // pinProtocol
        map.insert(Value::Integer(0x02), Value::Integer(8)); // subCommand (getPinUvAuthToken...)
        map.insert(Value::Integer(0x03), Value::Map(BTreeMap::new())); // keyAgreement
        map.insert(Value::Integer(0x04), Value::Bytes(vec![0u8; 16])); // pinHashEnc
        map.insert(Value::Integer(0x09), Value::Integer(0x01)); // permissions

        let cbor = to_vec(&Value::Map(map)).unwrap();

        assert_eq!(cbor[0], 0xA5);
        assert_eq!(cbor[1], 0x01);
    }

    #[test]
    fn test_get_key_agreement_parsing_logic() {
        use std::collections::BTreeMap;
        // 模拟一个响应映射，其中键 0x01 为 KeyAgreement（依据 CTAP 2.1）
        let mut inner_map = BTreeMap::new();
        inner_map.insert(Value::Integer(1), Value::Integer(2)); // kty: EC2
        inner_map.insert(Value::Integer(-1), Value::Integer(1)); // crv: P-256
        inner_map.insert(Value::Integer(-2), Value::Bytes(vec![0xAA; 32])); // x
        inner_map.insert(Value::Integer(-3), Value::Bytes(vec![0xBB; 32])); // y

        let mut response_map = BTreeMap::new();
        response_map.insert(
            Value::Integer(ClientPinResponseParam::KeyAgreement as i128),
            Value::Map(inner_map),
        );

        let val = Value::Map(response_map);

        // 这模拟了 get_key_agreement 中的逻辑
        if let Value::Map(m) = val {
            let key_agreement = m.get(&Value::Integer(
                ClientPinResponseParam::KeyAgreement as i128,
            ));
            assert!(key_agreement.is_some());
            if let Some(Value::Map(km)) = key_agreement {
                assert_eq!(
                    km.get(&Value::Integer(-2)),
                    Some(&Value::Bytes(vec![0xAA; 32]))
                );
            } else {
                panic!("KeyAgreement 应为映射");
            }
        } else {
            panic!("应为映射");
        }
    }

    #[test]
    fn test_pin_hash_encryption_actually_encrypts() {
        // 验证 AES-CBC 加密确实修改了数据。
        // 这可以防止之前的 bug 再次出现：encrypt_block 曾作用于临时副本
        //（buffer.into()），导致结果被丢弃。
        use cbc::cipher::BlockModeEncrypt;
        use ring::digest;

        let pin = "123456";
        let pin_hash = digest::digest(&digest::SHA256, pin.as_bytes());
        let pin_hash_16 = &pin_hash.as_ref()[0..16];

        // 使用已知密钥（32 个零字节）和 IV（16 个零字节）
        let key = [0u8; 32];
        let iv = [0u8; 16];

        let mut block = Block::<aes::Aes256>::try_from(pin_hash_16).unwrap();
        let original = block;

        let mut encryptor = cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, &iv).unwrap();
        encryptor.encrypt_block(&mut block);

        // 加密后的数据块必须与原始数据块不同
        assert_ne!(
            block.as_slice(),
            original.as_slice(),
            "加密未改变数据块——旧的 bug 又出现了！"
        );
    }
}
