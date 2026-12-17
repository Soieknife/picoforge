# 欢迎来到 PicoForge Wiki

**PicoForge** 是一款现代桌面应用程序，用于配置和管理 **pico-fido** 与 **rs-key** 安全密钥。它使用 Rust 和 GPUI 构建。

> [!WARNING]
> **测试版状态**：本应用程序目前仍在积极开发中，处于测试阶段。用户可能会遇到错误，欢迎报告。该应用已在 Linux、Windows 10/11 上使用官方 Raspberry Pi Pico2、WaveShare RP2350 One 和 ESP32-S3 进行过测试，目前面向 Pico FIDO 固件版本 7.6。仅旧版 7.0/7.2 固件支持纯 FIDO 硬件配置；7.4/7.6 需要进入救援/PC/SC 模式才能进行硬件配置。
>
> 它并不支持 `pico-fido` 固件和 `pico-hsm` 提供的所有功能。

## 功能

- **设备配置** - 自定义 USB 标识符、LED 行为和硬件设置
- **安全管理** - 启用安全启动和固件验证（实验性功能，仍在进行中）
- **实时监控** - 查看闪存使用情况、连接状态和系统日志
- **现代 UI** - 使用 Svelte 和 shadcn-svelte 构建的简洁、响应式界面
- **多厂商支持** - 兼容多种硬件变体
- **跨平台** - 可在 Windows、macOS 和 Linux 上运行
- **详细功能**：
    - 读取设备信息和固件详情
    - 配置 USB VID/PID 和产品名称
    - 调整 LED 设置（GPIO、亮度、驱动器）
    - 管理安全功能（安全启动、固件锁定）（进行中）
    - 实时系统日志记录与诊断
    - 支持多种硬件变体和厂商
    - 管理企业证明

## 用法

1. 连接你的智能卡读卡器
2. 插入你的 Pico FIDO 设备
3. 启动 PicoForge
4. 点击右上角的 **刷新** 按钮以检测你的安全密钥
5. 通过侧边栏导航以配置设置：
   - **主页** - 设备概览和快捷操作
   - **通行密钥** - 通行密钥管理
   - **配置** - USB 设置、LED 选项
   - **安全** - 安全启动管理（实验性）
   - **日志** - 实时事件监控
   - **关于** - 应用程序信息

## 免责声明

> [!CAUTION]
> **USB VID/PID 说明**：本软件提供的厂商预设包含 USB 厂商 ID（VID）和产品 ID（PID），其知识产权归各自所有者所有。这些标识符仅用于测试和教育目的。你**不得**使用你不拥有或未获授权的 VID/PID 组合来分发或商业销售设备。商业分发需要从 USB Implementers Forum（[usb.org](https://www.usb.org/getting-vendor-id)）获取你自己的 VID，并遵守所有适用的商标和认证要求。未经授权的使用可能违反 USB-IF 政策和知识产权法。对于 USB 标识符的误用，PicoForge 开发者不承担任何责任。

## 文档索引

### 入门
*   **[安装](Installation)** —— 适用于所有受支持操作系统（Windows、macOS、Linux）的详细设置说明。
<!-- *   **[首次设置](First-Setup)** —— 如何初始化并个性化设置你的新 Pico-Key。 -->

### 用户指南
<!-- *   **[设备管理](Device-Management)** —— 配置 PIN、重置设备和固件更新。 -->
*   **[故障排除](Troubleshooting)** —— 常见连接和检测问题的解决方案。
<!-- *   **[常见问题解答](FAQ)** —— 关于 PicoForge 和 Pico-Key 的常见问题。 -->

### 开发
*   **[从源代码构建](Building)** —— 在本地编译 PicoForge 的说明。
<!-- *   **[贡献](Contributing)** —— 报告错误和提交代码更改的指南。 -->

---
*返回 [LibreKeys PicoForge 仓库](https://github.com/librekeys/picoforge)*
