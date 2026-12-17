#!/bin/bash
set -eo pipefail

# ──────────────────────────────────────────────
# 工具函数
# ──────────────────────────────────────────────

detect_src_dir() {
    if [ -f "/workspace/Cargo.toml" ]; then
        echo "/workspace"
    elif [ -f "/workspace/picoforge/Cargo.toml" ]; then
        echo "/workspace/picoforge"
    else
        echo "错误：在 /workspace 或 /workspace/picoforge 中未找到 Cargo.toml"
        exit 1
    fi
}

get_version() {
    local version
    version="$(grep -m 1 '^version' Cargo.toml | sed -E 's/.*"([0-9]+\.[0-9]+\.[0-9]+)".*/\1/')"
    echo "${version:-0.0.0}"
}

get_arch_name() {
    local arch
    arch="$(uname -m)"
    case "${arch}" in
        x86_64)  echo "x86-64" ;;
        aarch64) echo "aarch64" ;;
        *)       echo "${arch}" ;;
    esac
}

compute_output_name() {
    local version="$1"
    local variant="$2"
    local arch_name="$3"

    case "${variant}" in
        glibc-2.28-x86_64|glibc-2.28-aarch64)
            echo "picoforge_${version}_glibc-2.28_${arch_name}.AppImage"
            ;;
        musl-x86_64|musl-aarch64)
            echo "picoforge_${version}_musl_${arch_name}.AppImage"
            ;;
        *)
            echo "picoforge_${version}_${variant}_${arch_name}.AppImage"
            ;;
    esac
}

# ──────────────────────────────────────────────
# 构建步骤
# ──────────────────────────────────────────────

setup_update_info() {
    local zsync_glob="$1"

    if [ -n "${PICOFORGE_EDGE_SHA:-}" ]; then
        unset UPDATE_INFORMATION
        return 0
    fi

    if [ -z "${GITHUB_REPOSITORY_OWNER}" ] || [ -z "${GITHUB_REPOSITORY}" ]; then
        return 0
    fi

    local repo_name="${GITHUB_REPOSITORY#*/}"
    export UPDATE_INFORMATION="gh-releases-zsync|${GITHUB_REPOSITORY_OWNER}|${repo_name}|latest|${zsync_glob}"
    echo "已设置 UPDATE_INFORMATION：${UPDATE_INFORMATION}"
}

build_release() {
    echo "正在更新稳定的 Rust 工具链……"
    rustup update stable --no-self-update
    echo "正在使用 Cargo 构建发布版二进制文件……"
    cargo +stable build --release --locked
}

verify_assets() {
    local binary="$1"
    local desktop="$2"
    local icon="$3"
    local metainfo="$4"

    if [ ! -f "${binary}" ]; then
        echo "错误：未找到二进制文件 ${binary}"
        exit 1
    fi
    if [ ! -f "${desktop}" ]; then
        echo "错误：未找到桌面文件 ${desktop}"
        exit 1
    fi
    if [ ! -f "${icon}" ]; then
        echo "错误：未找到图标文件 ${icon}"
        exit 1
    fi
    if [ ! -f "${metainfo}" ]; then
        echo "错误：未找到元数据文件 ${metainfo}"
        exit 1
    fi
}

package_appimage() {
    local output_name="$1"
    local binary="$2"
    local desktop="$3"
    local icon="$4"
    local metainfo="$5"

    echo "正在使用 linuxdeploy 打包 AppImage……"
    export APPIMAGE_EXTRACT_AND_RUN=1

    if [ -n "${UPDATE_INFORMATION}" ]; then
        echo "正在使用 UPDATE_INFORMATION：${UPDATE_INFORMATION}"
    else
        echo "未设置 UPDATE_INFORMATION —— AppImage 将不支持自动更新"
    fi

    export LDAI_OUTPUT="${output_name}"

    rm -rf AppDir
    mkdir -p AppDir/usr/share/metainfo
    cp "${metainfo}" "AppDir/usr/share/metainfo/$(basename "${metainfo}")"

    linuxdeploy \
        --appdir AppDir \
        --executable "${binary}" \
        --desktop-file "${desktop}" \
        --icon-file "${icon}" \
        --exclude-library libpcsclite.so.1 \
        --output appimage
}

move_artifacts() {
    local output_name="$1"

    local generated_appimage
    generated_appimage="$(ls -t *.AppImage 2>/dev/null | head -n 1)"
    if [ -z "${generated_appimage}" ]; then
        echo "错误：AppImage 生成失败"
        exit 1
    fi

    mkdir -p /workspace/target/release
    mv "${generated_appimage}" "/workspace/target/release/${output_name}"

    if [ -n "${PICOFORGE_EDGE_SHA:-}" ]; then
        return 0
    fi

    local generated_zsync
    generated_zsync="$(ls -t *.zsync 2>/dev/null | head -n 1)"
    if [ -n "${generated_zsync}" ]; then
        mv "${generated_zsync}" "/workspace/target/release/${output_name}.zsync"
        sed -i "s|^URL:.*|URL: ${output_name}|" "/workspace/target/release/${output_name}.zsync"
        sed -i "s|^Filename:.*|Filename: ${output_name}|" "/workspace/target/release/${output_name}.zsync"
        echo "已移动并修补 zsync 为 ${output_name}.zsync"
    fi
}

cleanup() {
    rm -rf AppDir
}

print_summary() {
    local output_name="$1"
    echo "=== 构建完成！输出：/workspace/target/release/${output_name} ==="
    ls -lh "/workspace/target/release/${output_name}"
}

# ──────────────────────────────────────────────
# 主流程
# ──────────────────────────────────────────────
main() {
    local variant="${1:-glibc-x86_64}"
    echo "=== 正在构建 PicoForge AppImage，变体：${variant} ==="

    local src_dir
    src_dir="$(detect_src_dir)"
    cd "${src_dir}"

    local version
    version="$(get_version)"
    echo "PicoForge 版本：${version}"

    local arch_name
    arch_name="$(get_arch_name)"

    local output_name
    output_name="$(compute_output_name "${version}" "${variant}" "${arch_name}")"

    local zsync_glob="${output_name/${version}/*}.zsync"
    setup_update_info "${zsync_glob}"
    build_release

    local binary="target/release/picoforge"
    local desktop="data/in.suyogtandel.picoforge.desktop"
    local icon="static/appIcons/in.suyogtandel.picoforge.svg"
    local metainfo="data/in.suyogtandel.picoforge.metainfo.xml"

    verify_assets "${binary}" "${desktop}" "${icon}" "${metainfo}"
    package_appimage "${output_name}" "${binary}" "${desktop}" "${icon}" "${metainfo}"
    move_artifacts "${output_name}"
    cleanup
    print_summary "${output_name}"
}

main "$@"
