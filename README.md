<div align="center">

# PicoForge

<img src="static/appIcons/in.suyogtandel.picoforge.svg" width="512" height="512" alt="PicoForge 标志">

**一款用于配置和管理运行 RS-Key 或 pico-fido 固件的硬件安全密钥的桌面实用工具。**

[![许可证：AGPL-3.0](https://img.shields.io/badge/License-AGPL%203.0-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![GitHub 问题](https://img.shields.io/github/issues/librekeys/picoforge)](https://github.com/librekeys/picoforge/issues)
![GitHub Actions 工作流状态](https://img.shields.io/github/actions/workflow/status/librekeys/picoforge/release.yml)
[![Copr 构建状态](https://copr.fedorainfracloud.org/coprs/lockedmutex/picoforge/package/picoforge/status_image/last_build.png)](https://copr.fedorainfracloud.org/coprs/lockedmutex/picoforge/package/picoforge/)
[![GitHub 星标](https://img.shields.io/github/stars/librekeys/picoforge)](https://github.com/librekeys/picoforge/stargazers)

</div>

> [!IMPORTANT]
> 请查阅应用程序[安装 Wiki](https://github.com/librekeys/picoforge/wiki/Installation)，了解如何在你的系统上安装 PicoForge 应用。
>
> **RP2350（Pico2）说明：** 如果你使用的是基于 RP2350 的设备（Pico2 等），请改用 [RS-Key](https://github.com/TheMaxMur/RS-Key) 固件，而不是 pico-fido，以便在使用 PicoForge 时获得更好的支持。
>
> **支持的固件：**
> - **[RS-Key](https://github.com/TheMaxMur/RS-Key)**：v0.2.X、v0.3.X、v0.4.X、v0.5.X
> - **[LibreKeys One](https://github.com/librekeys/pico-fido-firmwares/releases)**：v7.4.2
> - **[pico-fido](https://github.com/polhenarejos/pico-fido)**：v7.0、v7.2、v7.4、v7.6

## 截图

<div align="center">

### 主界面
![PicoForge 主界面](data/screenshots/screenshot-1.webp)

### 通行密钥管理
![配置选项](data/screenshots/screenshot-2.webp)

### 关于页面
![设备管理](data/screenshots/screenshot-3.webp)

</div>

## 安装

### Linux：

[![在 Flathub 获取](https://flathub.org/api/badge?locale=en)](https://flathub.org/en-GB/apps/in.suyogtandel.picoforge)

### 其他操作系统：

请查阅官方 [PicoForge Wiki](https://github.com/librekeys/picoforge/wiki/Installation)，了解应用程序的安装信息。

## 要求

### 开发要求

要参与 PicoForge 开发，你需要：

- **[Rust](https://www.rust-lang.org/)** - Rust 1.100 或更高版本；rustup 会安装 `rust-toolchain.toml` 中指定的版本
- **PC/SC 中间件**：
  - Linux：`pcscd`（通常已预装）
  - macOS：内置
  - Windows：内置

## 从源代码构建

### 1. 克隆仓库

```bash
git clone https://github.com/librekeys/picoforge.git
cd picoforge
```

### 2. 构建与运行

要以开发模式运行应用程序：

```bash
cargo run
```

要进行生产构建：

```bash
cargo build --release
```

编译后的二进制文件将位于 `target/release/picoforge`（Linux/macOS）或 `target/release/picoforge.exe`（Windows）。

## 使用 Nix 构建与开发

[Nix](https://nixos.org/) 为开发者提供完整且一致的开发环境。

你可以使用 Nix 轻松构建和开发 PicoForge。

### 1. 安装 Nix

请按照[安装指南](https://nixos.org/download/#download-nix)和 [NixOS Wiki](https://wiki.nixos.org/wiki/Flakes#Setup) 安装 Nix 并启用 Flakes。

### 2. 构建与运行

#### a. 使用 Flakes

只需一条命令即可构建并运行 PicoForge：

```bash
nix run github:librekeys/picoforge
```

也可以仅构建并将其链接到当前目录：

```bash
nix build github:librekeys/picoforge
```

> [!TIP]
> 你可以使用我们的二进制缓存来节省构建时间，只需允许 Nix 设置 `extra-substitutes`。

#### b. 不使用 Flakes

下载包定义：

```bash
curl -LO https://raw.githubusercontent.com/librekeys/picoforge/main/package.nix
```

在包含 `package.nix` 的目录中运行以下命令：

```bash
nix-build -E 'with import <nixpkgs> {}; callPackage ./package.nix { }'
```

编译后的二进制文件将位于：`result/bin/picoforge`

### 3. 开发

你可以进入包含所有必需依赖项的开发环境。

#### a. 使用 Flakes

```bash
nix develop github:librekeys/picoforge
```

#### b. 不使用 Flakes

你可以运行以下命令，使用仓库根目录中的 `shell.nix` 文件：

```bash
nix-shell
```

然后可以使用以下命令从源代码构建并运行应用程序：

```bash
cargo run
```

## 贡献

欢迎贡献（非常需要，请帮助我们）！

请查阅 [CONTRIBUTING.md](.github/CONTRIBUTING.md) 文件，了解完整的贡献流程和开发指南。

## 许可证

![AGPL3-Image](https://www.gnu.org/graphics/agplv3-155x51.png)

本项目采用 **GNU Affero General Public License v3.0 (AGPL-3.0-only)** 许可。

完整详情请参阅 [LICENSE](LICENSE)。

## 仓库维护者

- **Suyog Tandel** ([@lockedmutex](https://github.com/lockedmutex))
- **Fabrice Bellamy** ([@Lab-8916100448256](https://github.com/Lab-8916100448256))

> 我们正在寻找能够积极维护仓库的新维护者。
> 如有意向，请通过 [Matrix](https://matrix.to/#/%23librekeys:matrix.org) 或 [Discord](https://discord.gg/6wYBpSHJY2) 联系我们。

## 软件包维护者

- **JetCookies** ([@jetcookies](https://github.com/jetcookies))：[Nix](https://nixos.org/) 软件包的维护者。
- **Suyog Tandel** ([@lockedmutex](https://github.com/lockedmutex))：[RPM](https://rpm.org/) 软件包和 Fedora Copr 仓库的维护者。

## 支持

- **Matrix**：[加入我们的 Matrix 房间](https://matrix.to/#/%23librekeys:matrix.org)
- **Discord**：[加入我们的 Discord 服务器](https://discord.gg/6wYBpSHJY2)
- **问题**：[GitHub Issues](https://github.com/librekeys/picoforge/issues)
- **讨论**：[GitHub Discussions](https://github.com/librekeys/picoforge/discussions)

## 免责声明

> [!CAUTION]
> **USB VID/PID 说明**：本软件提供的厂商预设包含 USB 厂商 ID（VID）和产品 ID（PID），其知识产权归各自所有者所有。这些标识符仅用于测试和教育目的。你**不得**使用你不拥有或未获授权的 VID/PID 组合来分发或商业销售设备。商业分发需要从 USB Implementers Forum（[usb.org](https://www.usb.org/getting-vendor-id)）获取你自己的 VID，并遵守所有适用的商标和认证要求。未经授权的使用可能违反 USB-IF 政策和知识产权法。对于 USB 标识符的误用，PicoForge 开发者不承担任何责任。

---

<div align="center">

**由 LibreKeys 社区用 ❤️ 制作**

Copyright © 2026 Suyog Tandel

</div>
