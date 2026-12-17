#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 PicoForge contributors
set -euo pipefail

bundle="${1:?用法：smoke_macos.sh <应用包>}"
bundle="$(cd "$bundle" && pwd)"
work_dir="$(mktemp -d "${TMPDIR:-/tmp}/picoforge-smoke.XXXXXX")"
app_pid=""
trap '
    if test -n "$app_pid" && kill -0 "$app_pid" 2>/dev/null; then
        kill "$app_pid"
        wait "$app_pid" || true
    fi
    rm -rf "$work_dir"
' EXIT
metal_status=0
xcrun swift -module-cache-path "$work_dir/swift-cache" -e \
    'import Metal; import Darwin; exit(MTLCreateSystemDefaultDevice() == nil ? 77 : 0)' || metal_status=$?
if test "$metal_status" -eq 77 && test "${CI:-}" = true; then
    echo "::notice::GUI 启动检查已跳过：此运行器没有 Metal 设备；应用包验证通过"
    exit 0
fi
if test "$metal_status" -ne 0; then
    echo "GUI 启动检查需要 Metal 设备和图形化 macOS 会话" >&2
    exit 1
fi
cd "$work_dir"
PICOFORGE_UI_SMOKE_TEST=1 RUST_BACKTRACE="${RUST_BACKTRACE:-1}" "$bundle/Contents/MacOS/picoforge" > launch.log 2>&1 &
app_pid=$!
for ((attempt=0; attempt<30; attempt++)); do
    if ! kill -0 "$app_pid" 2>/dev/null; then
        cat launch.log >&2
        echo "打包应用在打开窗口前已退出" >&2
        exit 1
    fi
    if grep -Fq 'PicoForge window opened' launch.log && awk '
        /PicoForge page content bounds:/ {
            if ($(NF - 1) >= 160 && $NF > 0) rendered = 1
        }
        END { exit !rendered }
    ' launch.log; then
        sleep 1
        if ! kill -0 "$app_pid" 2>/dev/null; then cat launch.log >&2; exit 1; fi
        echo "打包应用已打开窗口，并在源码树之外渲染了页面内容"
        exit 0
    fi
    sleep 1
done
cat launch.log >&2
echo "打包应用在 30 秒内未渲染出可读的页面内容" >&2
exit 1
