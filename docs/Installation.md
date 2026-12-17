欢迎阅读 PicoForge 官方安装指南。本文档将帮助你在操作系统上设置应用程序。

## Windows

1.  #### 下载安装程序

    前往 [最新版本](https://github.com/librekeys/picoforge/releases/latest) 页面，下载 `picoforge_[version]_[arch]-setup.exe` 文件。

2.  #### 运行安装程序

    找到下载的文件并运行它，以安装应用程序。

3.  #### 验证智能卡服务

    要让应用程序与你的设备通信，Windows 智能卡服务必须正在运行。你可以通过在 PowerShell 中运行以下命令来确保这一点：

    ```powershell
    Get-Service SCardSvr | Start-Service
    ```

RS-Key 使用 PC/SC 管理 FIDO，以及 OATH、OTP、PIV、OpenPGP 和配置。请以普通用户身份运行 PicoForge，并在安全密钥上启用 CCID 且 Windows 智能卡服务可用。固件在没有 CCID CTAP 绑定时使用直接 FIDO HID 访问，这仍可能需要管理员权限。

## macOS

1. 为你的 Mac 下载 DMG：Apple Silicon 使用 `arm64`，Intel 使用 `x86_64`。
2. 打开 DMG，将 `picoforge.app` 拖到“应用程序”中。
3. 从“应用程序”中打开 PicoForge。

发布版应用带有 ad-hoc 签名，用于封印完整的应用包。它未使用 Apple Developer ID 签名，也未经过公证，因此 macOS 可能会要求你批准首次启动。尝试打开后，请使用 **系统设置 > 隐私与安全性 > 仍要打开**，然后确认 **打开**。后续启动会使用已保存的例外。请参阅 [Apple 的说明](https://support.apple.com/en-us/102445)。

“已损坏”错误并非预期的首次启动提示。请在报告中附上发布版本和 Mac 架构。发布打包流程会在将应用从 DMG 中复制出来后再次验证签名；移除隔离属性不属于安装步骤。

macOS 内置 PC/SC。RS-Key FIDO 管理和智能卡应用使用 CCID，无需 sudo。必须启用 CCID 接口，并让系统的智能卡驱动程序识别它。请保持 HID 接口启用，以兼容浏览器/WebAuthn。

## Linux

我们提供多种在 Linux 上运行应用程序的方式。请选择适合你的发行版的方法。

### 通用先决条件：智能卡守护进程

无论你选择以下哪种安装方式，**主机操作系统**都必须安装并运行智能卡守护进程 (`pcscd`)。该服务允许应用程序与 USB 设备通信。

#### 在主机上启用 pcscd：

```bash
# 命令可能因发行版而异，常见写法如下：
sudo systemctl enable --now pcscd
```
若要获得 pcscd 服务，如果你的 Linux 发行版默认未安装 pcsc-lite，可能需要安装它。
- 在 Debian 上：`sudo apt install pcscd`
- 在 NixOS 上，请在 `/etc/nixos/configuration.nix` 中添加这一行：`services.pcscd.enable = true;`

### 快速安装（推荐）

这是在任何 Linux 发行版上安装 PicoForge 最快的方式。安装脚本会检测你的架构和 libc，下载最新的 AppImage，并通过桌面条目和图标将其集成到系统中。

你可以在运行前在 GitHub 上查看脚本：[`install.sh`](https://github.com/librekeys/picoforge/blob/main/install.sh)

```bash
curl -fsSL https://raw.githubusercontent.com/librekeys/picoforge/main/install.sh | sh
```

或者使用 `wget`：

```bash
wget -qO- https://raw.githubusercontent.com/librekeys/picoforge/main/install.sh | sh
```

稍后要卸载 PicoForge：

```bash
curl -fsSL https://raw.githubusercontent.com/librekeys/picoforge/main/install.sh | sh -s -- --uninstall
```

运行 `sh install.sh --help` 查看所有可用选项。

### Flathub

可在 Flathub 上以 Flatpak 形式获取：

[![在 Flathub 获取](https://flathub.org/api/badge?locale=en)](https://flathub.org/en-GB/apps/in.suyogtandel.picoforge)

```bash
flatpak install flathub in.suyogtandel.picoforge
```

### AppImage

AppImage 是一种自包含格式，几乎无需安装即可在几乎所有 Linux 发行版上运行。

1. 从 [最新版本](https://github.com/librekeys/picoforge/releases/latest) 下载 `.AppImage` 文件。
2. 将其标记为可执行文件：
   ```bash
   chmod +x picoforge_*.AppImage
   ```
3. 运行它：
   ```bash
   ./picoforge_*.AppImage
   ```

> [!NOTE]
> 如果 AppImage 无法启动，可能是缺少 FUSE（Filesystem in Userspace）；某些较新的发行版（如 Ubuntu 22.04+）需要它。请通过包管理器安装 `fuse3`。

#### 使用 Gear Lever 自动更新

要实现自动更新和桌面集成，请使用 [Gear Lever](https://github.com/mijorus/gearlever)。通过 Flatpak 安装：

```bash
flatpak install flathub it.mijorus.gearlever
```

然后用 Gear Lever 打开下载的 `.AppImage` 文件（或将其拖放进去）。它将管理更新，并自动让 PicoForge 保留在你的应用程序菜单中。

### Fedora

[COPR](https://copr.fedorainfracloud.org/coprs/lockedmutex/picoforge/) 是在 Fedora 上安装应用程序的推荐方式。

#### Fedora Rawhide、44、43、42

```bash
sudo dnf copr enable lockedmutex/picoforge
sudo dnf install picoforge
```

如果你更希望手动安装 `.rpm`，请从 [最新版本](https://github.com/librekeys/picoforge/releases/latest) 下载 `picoforge-*.el8.*.rpm`（提供 `x86_64` 和 `aarch64` 版本）。该 RPM 基于 EPEL 8 构建，兼容 Fedora 和所有基于 EPEL 的发行版。

```bash
sudo dnf install ./picoforge-*.el8.*.rpm
```

### 基于 RHEL 的发行版

#### RHEL、CentOS、AlmaLinux、Rocky Linux（EPEL 10、9、8）

```bash
sudo dnf install dnf-plugins-core
sudo dnf copr enable lockedmutex/picoforge
sudo dnf install picoforge
```

> [!NOTE]
> 对于 EPEL 8，如果 `dnf` 不可用，请使用 `yum`。

**故障排除**：确保你的系统已启用 EPEL 仓库。

### openEuler

#### openEuler 24

PicoForge 可通过 COPR 用于 openEuler 24。

```bash
sudo dnf copr enable lockedmutex/picoforge
sudo dnf install picoforge
```

### 安装后

安装后，你可以从应用程序菜单启动 PicoForge，或运行：

```bash
picoforge
```
