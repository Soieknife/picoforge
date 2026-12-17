## 先决条件

在构建之前，请确保已安装以下依赖项：

- **[Rust](https://www.rust-lang.org/)** - Rust 1.98 或更高版本；rustup 会安装 `rust-toolchain.toml` 中指定的版本
- **PC/SC 中间件**：
  - Linux：`pcscd`（通常已预装）
  - macOS：内置
  - Windows：内置

## 从源代码构建

### 1. 构建应用程序

#### 开发构建

```bash
cargo run
```

#### 生产构建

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

## macOS 发布包

使用 rustup，使本地构建和 CI 选择 `rust-toolchain.toml`。Apple 的命令行开发者工具提供 SDK 和链接器。在本地原生构建并打包：

```sh
cargo build --locked --release --target aarch64-apple-darwin
.github/scripts/package_macos.sh aarch64-apple-darwin
```

在 Intel Mac 上，两条命令均使用 `x86_64-apple-darwin`。该脚本会创建一个 ad-hoc 签名的应用，从 Cargo 获取其版本，并从可执行文件获取最低 macOS 版本，然后在目标目录的 release 文件夹中生成 DMG。它会验证已安装副本的签名，从临时工作目录启动该副本，并检查布局后的页面内容宽度。运行启动检查需要有图形界面的 macOS 会话和 Metal 设备。在没有 Metal 的 CI 运行器上，打包仍会验证解压后的应用包，并明确报告图形界面检查已跳过。

ad-hoc 签名用于验证应用包完整性。Developer ID 签名和 Apple 公证需要 Apple Developer Program 账户，这些发布版本未配置这些功能。
