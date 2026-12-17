#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only

set -eu

REPO="librekeys/picoforge"
APP_NAME="picoforge"
APP_ID="in.suyogtandel.picoforge"
MIN_GLIBC="2.28"
INSTALL_DIR="${HOME}/.local/bin"
ICON_BASE="${HOME}/.local/share/icons/hicolor"
DESKTOP_DIR="${HOME}/.local/share/applications"

if [ -t 1 ]; then
	BOLD=$(printf '\033[1m')
	GREEN=$(printf '\033[0;32m')
	RED=$(printf '\033[0;31m')
	RESET=$(printf '\033[0m')
fi

log()   { printf '%s\n' "$*"; }
warn()  { printf '%s警告：%s %s\n' "${BOLD:-}" "${RESET:-}" "$*" >&2; }
err()   { printf '%s错误：%s %s\n' "${RED:-}" "${RESET:-}" "$*" >&2; exit 1; }
success() { printf '%s%s%s\n' "${GREEN:-}" "$*" "${RESET:-}"; }

require() {
	command -v "$1" >/dev/null 2>&1 || err "未找到必需命令：$1"
}

_fetch() {
	url="$1"
	case "$FETCH" in
		curl) command curl -fSL "$url" ;;
		wget) wget -O- "$url" ;;
	esac
}

_resolve_url() {
	url="$1"
	case "$FETCH" in
		curl) curl -fsSL -o /dev/null -w '%{url_effective}' "$url" ;;
		wget)
			_ru=$(wget -q -O /dev/null --server-response --max-redirect=30 "$url" 2>&1)
			_rl=$(printf '%s\n' "$_ru" | grep -i '^[[:space:]]*Location:' | tail -1 | sed 's/^[[:space:]]*[Ll]ocation:[[:space:]]*//')
			[ -n "$_rl" ] || return 1
			printf '%s\n' "$_rl"
			;;
	esac
}

detect_arch() {
	case "$(uname -m)" in
		x86_64) echo "x86-64" ;;
		aarch64|arm64) echo "aarch64" ;;
		*) err "不支持的架构：$(uname -m)" ;;
	esac
}

detect_libc() {
	if command -v ldd >/dev/null 2>&1; then
		_ldd=$(ldd --version 2>&1 || true)
		case "$_ldd" in
			*musl*) echo "musl"; return 0 ;;
			*GNU*|*GLIBC*) echo "glibc"; return 0 ;;
		esac
	fi
	if command -v getconf >/dev/null 2>&1 && getconf GNU_LIBC_VERSION >/dev/null 2>&1; then
		echo "glibc"; return 0
	fi
	for _f in /lib/ld-musl-*.so.1 /lib64/ld-musl-*.so.1 /usr/lib/ld-musl-*.so.1; do
		[ -e "$_f" ] && { echo "musl"; return 0; }
	done
	err "无法确定 libc 实现"
}

check_glibc_version() {
	[ "$1" = "glibc" ] || return 0
	command -v ldd >/dev/null 2>&1 || return 0
	_ver=$(ldd --version 2>&1 | head -n1 | grep -oE '[0-9]+\.[0-9]+$' || true)
	[ -n "$_ver" ] || return 0
	command -v sort >/dev/null 2>&1 || return 0
	_low=$(printf '%s\n%s\n' "$_ver" "$MIN_GLIBC" | sort -V | head -n1)
	[ "$_low" = "$MIN_GLIBC" ] || err "检测到 glibc ${_ver}，${APP_NAME} 要求 >= ${MIN_GLIBC}"
}

print_path_help() {
	case "${SHELL:-}" in
		*zsh)
			log "  export PATH=\"$1:\$PATH\" >> ~/.zshrc"
			log "  source ~/.zshrc"
			;;
		*fish)
			log "  fish_add_path -U \"$1\""
			;;
		*)
			log "  export PATH=\"$1:\$PATH\" >> ~/.bashrc"
			log "  source ~/.bashrc"
			;;
	esac
}

print_help() {
	cat <<-EOF
	用法：sh install.sh [选项]

	安装或卸载 ${APP_NAME}。

	选项：
	  --help, -h      显示此帮助信息
	  --uninstall     卸载 ${APP_NAME} 及所有已安装文件

	不带任何选项时，将安装 ${APP_NAME} 的最新版本。
	EOF
}

uninstall() {
	_found=0

	if [ -f "${INSTALL_DIR}/${APP_NAME}.AppImage" ]; then
		rm -f "${INSTALL_DIR}/${APP_NAME}.AppImage"
		_found=1
	fi

	if [ -f "${DESKTOP_DIR}/${APP_ID}.desktop" ]; then
		rm -f "${DESKTOP_DIR}/${APP_ID}.desktop"
		_found=1
	fi

	for _icon in "${ICON_BASE}/scalable/apps/${APP_ID}.svg" \
	             "${ICON_BASE}/256x256/apps/${APP_ID}.png"; do
		if [ -f "$_icon" ]; then
			rm -f "$_icon"
			_found=1
		fi
	done

	if command -v update-desktop-database >/dev/null 2>&1; then
		update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
	fi

	if [ "$_found" = "1" ]; then
		success "已卸载 ${APP_NAME}"
	else
		warn "${APP_NAME} 未安装"
	fi
}

main() {
	case "${1:-}" in
		--help|-h)
			print_help
			exit 0
			;;
		--uninstall)
			uninstall
			exit 0
			;;
		--*)
			err "未知选项：$1（使用 --help 查看用法）"
			;;
	esac

	FETCH=""
	if command -v curl >/dev/null 2>&1; then
		FETCH="curl"
	elif command -v wget >/dev/null 2>&1; then
		FETCH="wget"
	else
		err "需要 curl 或 wget（均未找到）"
	fi

	require sed
	require grep
	require chmod
	require mkdir
	require find

	_tmp_base="${TMPDIR:-/tmp}"
	TMP_DIR=$(mktemp -d "${_tmp_base}/${APP_NAME}-install-XXXXXX")

	cleanup() {
		_ec=$?
		[ -n "${TMP_DIR:-}" ] && rm -rf "$TMP_DIR"
		exit "$_ec"
	}
	trap cleanup EXIT

	ARCH=$(detect_arch)
	LIBC=$(detect_libc)
	check_glibc_version "$LIBC"

	[ "$LIBC" = "musl" ] && LIBC_TAG="musl" || LIBC_TAG="glibc-${MIN_GLIBC}"

	_latest=$(_resolve_url "https://github.com/${REPO}/releases/latest") || err "无法访问 github，请检查网络连接"
	VERSION_TAG="${_latest##*/}"
	[ -n "$VERSION_TAG" ] || err "无法确定最新版本"
	VERSION="${VERSION_TAG#v}"

	ASSET_NAME="${APP_NAME}_${VERSION}_${LIBC_TAG}_${ARCH}.AppImage"
	DOWNLOAD_URL="https://github.com/${REPO}/releases/download/${VERSION_TAG}/${ASSET_NAME}"
	CHECKSUMS_URL="https://github.com/${REPO}/releases/download/${VERSION_TAG}/SHA256SUMS"

	log "检测到：${ARCH} / ${LIBC_TAG}"
	log "正在安装 ${APP_NAME} ${VERSION}"

	_fetch "$DOWNLOAD_URL" > "${TMP_DIR}/${ASSET_NAME}" || err "下载失败：${DOWNLOAD_URL}"

	if _fetch "$CHECKSUMS_URL" > "${TMP_DIR}/SHA256SUMS" 2>/dev/null; then
		_expected=$(grep "$ASSET_NAME" "${TMP_DIR}/SHA256SUMS" | sed 's/ .*//' || true)
		if [ -n "$_expected" ]; then
			_actual=""
			if command -v sha256sum >/dev/null 2>&1; then
				_actual=$(sha256sum "${TMP_DIR}/${ASSET_NAME}" | sed 's/ .*//')
			elif command -v shasum >/dev/null 2>&1; then
				_actual=$(shasum -a 256 "${TMP_DIR}/${ASSET_NAME}" | sed 's/ .*//')
			fi
			if [ -n "$_actual" ]; then
				[ "$_expected" = "$_actual" ] || err "校验和不匹配：${ASSET_NAME}"
				log "校验和验证通过"
			else
				warn "未找到 sha256 工具，跳过校验和验证"
			fi
		else
			warn "${ASSET_NAME} 未列入 SHA256SUMS，跳过校验和验证"
		fi
	else
		warn "未找到 SHA256SUMS，跳过校验和验证"
	fi

	HAS_FUSE=0
	if [ -e /dev/fuse ] && { command -v fusermount >/dev/null 2>&1 || command -v fusermount3 >/dev/null 2>&1; }; then
		HAS_FUSE=1
	else
		warn "未检测到 fuse，${APP_NAME} 将通过 --appimage-extract-and-run 启动"
	fi

	chmod +x "${TMP_DIR}/${ASSET_NAME}"

	(
		cd "$TMP_DIR"
		"./${ASSET_NAME}" --appimage-extract >/dev/null 2>&1
	) || err "解压 AppImage 内容失败"

	EXTRACT_DIR="${TMP_DIR}/squashfs-root"
	[ -d "$EXTRACT_DIR" ] || err "解压后缺少目标目录"

	DESKTOP_SRC=$(find "$EXTRACT_DIR" -maxdepth 1 -name '*.desktop' | head -n1)
	[ -n "$DESKTOP_SRC" ] || err "AppImage 中未找到 .desktop 文件"

	ICON_SRC=$(find "$EXTRACT_DIR" -maxdepth 1 \( -name '*.png' -o -name '*.svg' \) | head -n1)
	[ -n "$ICON_SRC" ] || err "AppImage 中未找到图标文件"

	ICON_EXT="${ICON_SRC##*.}"

	case "$ICON_EXT" in
		svg) _ICON_DIR="${ICON_BASE}/scalable/apps" ;;
		*)   _ICON_DIR="${ICON_BASE}/256x256/apps" ;;
	esac

	for _d in "$INSTALL_DIR" "$_ICON_DIR" "$DESKTOP_DIR"; do
		mkdir -p "$_d" 2>/dev/null || err "无法创建目录：$_d（请检查权限）"
	done

	cp "${TMP_DIR}/${ASSET_NAME}" "${INSTALL_DIR}/${APP_NAME}.AppImage"
	chmod +x "${INSTALL_DIR}/${APP_NAME}.AppImage"

	cp "$ICON_SRC" "${_ICON_DIR}/${APP_ID}.${ICON_EXT}"

	EXEC_LINE="${INSTALL_DIR}/${APP_NAME}.AppImage"
	[ "$HAS_FUSE" = "1" ] || EXEC_LINE="${EXEC_LINE} --appimage-extract-and-run"

	sed \
		-e "s|^Exec=.*|Exec=${EXEC_LINE}|" \
		-e "s|^Icon=.*|Icon=${_ICON_DIR}/${APP_ID}.${ICON_EXT}|" \
		"$DESKTOP_SRC" > "${DESKTOP_DIR}/${APP_ID}.desktop"

	chmod +x "${DESKTOP_DIR}/${APP_ID}.desktop"

	if command -v update-desktop-database >/dev/null 2>&1; then
		update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
	fi

	if command -v gtk-update-icon-cache >/dev/null 2>&1; then
		gtk-update-icon-cache -f -t "${HOME}/.local/share/icons/hicolor" >/dev/null 2>&1 || true
	fi

	case ":${PATH}:" in
		*":${INSTALL_DIR}"*) ;;
		*)
			warn "${INSTALL_DIR} 不在 PATH 中"
			print_path_help "$INSTALL_DIR"
			;;
	esac

	success "已将 ${APP_NAME} ${VERSION} 安装到 ${INSTALL_DIR}/${APP_NAME}.AppImage"
}

main "$@"
