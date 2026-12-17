{
  pkgs ? import <nixpkgs> { },
}:

let
  libraries = with pkgs; [
    pcsclite
    hidapi
    mesa
    udev
    libxkbcommon
    vulkan-loader
    wayland
    libglvnd
    wayland-protocols
    libunwind
    libdrm
    libx11
    libxcursor
    libxi
    libxrandr
    libxcb
    freetype
  ];

  packages = with pkgs; [
    curl
    wget
    pkg-config
    dbus
    openssl_3
    librsvg
    git

    # 开发工具
    rustc
    clippy
    rustfmt
    rust-analyzer
    rustPlatform.rustLibSrc
    mold
    cargo

    # GPUI
    libxkbcommon

    # 硬件
    pcsclite
    hidapi
    udev
  ];
in
pkgs.mkShell {
  buildInputs = packages;

  RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";

  shellHook = ''
    export LD_LIBRARY_PATH=${pkgs.lib.makeLibraryPath libraries}:$LD_LIBRARY_PATH
    export XDG_DATA_DIRS=$GSETTINGS_SCHEMAS_PATH:$XDG_DATA_DIRS
    export RUSTFLAGS="-C link-arg=-fuse-ld=mold"

    # 如果遇到 EGL_BAD_PARAMETER 错误，请尝试取消注释以下行：
    # export LIBGL_ALWAYS_SOFTWARE=1
    # export WEBKIT_DISABLE_COMPOSITING_MODE=1

    echo "Nix 开发环境已加载！"
    echo "可用工具：rustc、cargo"
  '';
}
