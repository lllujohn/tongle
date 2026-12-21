#!/usr/bin/env sh
# 通了（tongle）macOS / Linux 一键安装脚本
# 用法：curl -fsSL https://raw.githubusercontent.com/lllujohn/tongle/main/scripts/install.sh | sh
# 可选参数：--ui（安装后直接拉起本机可视化诊断界面）
set -eu

REPO="lllujohn/tongle"
RUN_UI=0
for arg in "$@"; do
  case "$arg" in
    --ui) RUN_UI=1 ;;
  esac
done

OS="$(uname -s)"
case "$OS" in
  Darwin) ARCHIVE_OS="macos" ;;
  Linux)  ARCHIVE_OS="linux" ;;
  *)
    echo "错误：此脚本支持 macOS 与 Linux；Windows 请运行 install.ps1 或直接下载 Releases 中的 tongle.exe。" >&2
    exit 1
    ;;
esac

RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
  arm64|aarch64) ARCH="arm64" ;;
  x86_64|amd64)  ARCH="amd64" ;;
  *)
    echo "错误：不支持的 CPU 架构：$RAW_ARCH" >&2
    exit 1
    ;;
esac

VERSION="${TONGLE_VERSION:-}"
if [ -z "$VERSION" ]; then
  echo "正在获取 tongle 最新版本..."
  VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1)"
fi

if [ -z "$VERSION" ]; then
  echo "错误：未能获取最新 Release 版本（请确认网络连通，或手动访问 https://github.com/${REPO}/releases 下载）。" >&2
  exit 1
fi

ARCHIVE="tongle_${VERSION}_${ARCHIVE_OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "正在下载 ${ARCHIVE}（${OS} ${ARCH}）..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

EXPECTED_SHA="$(awk -v f="${ARCHIVE}" '$2 == f || $2 == ("*" f) { print $1; exit }' "${TMP_DIR}/checksums.txt")"
if [ -z "$EXPECTED_SHA" ]; then
  echo "错误：checksums.txt 中未找到 ${ARCHIVE} 的校验记录，已中止安装。" >&2
  exit 1
fi

# Linux 标配 sha256sum；macOS 标配 shasum -a 256。
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{ print $1 }')"
else
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{ print $1 }')"
fi
if [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
  echo "错误：SHA256 校验失败，已中止安装。" >&2
  echo "  期望：${EXPECTED_SHA}" >&2
  echo "  实际：${ACTUAL_SHA}" >&2
  exit 1
fi
echo "SHA256 校验通过。"

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
if [ "$OS" = "Darwin" ]; then
  xattr -d com.apple.quarantine "${TMP_DIR}/tongle" 2>/dev/null || true
fi

if [ -d "/opt/homebrew/bin" ] && [ -w "/opt/homebrew/bin" ]; then
  INSTALL_DIR="/opt/homebrew/bin"
elif [ -d "/usr/local/bin" ] && [ -w "/usr/local/bin" ]; then
  INSTALL_DIR="/usr/local/bin"
else
  INSTALL_DIR="${HOME}/.local/bin"
  mkdir -p "${INSTALL_DIR}"
fi

install -m 0755 "${TMP_DIR}/tongle" "${INSTALL_DIR}/tongle"
echo ""
echo "✅ 通了（tongle ${VERSION}）已安装到：${INSTALL_DIR}/tongle"

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*)
    echo "直接运行：tongle ui（打开一体化可视化诊断台）或 tongle（终端快检）"
    ;;
  *)
    if [ "$OS" = "Darwin" ]; then
      SHELL_RC="~/.zshrc"
    else
      SHELL_RC="~/.bashrc"
    fi
    echo "提示：请先将 ${INSTALL_DIR} 加入 PATH（或直接运行 ${INSTALL_DIR}/tongle ui）："
    echo "  echo 'export PATH=\"${INSTALL_DIR}:\$PATH\"' >> ${SHELL_RC} && . ${SHELL_RC}"
    ;;
esac

if [ "$RUN_UI" -eq 1 ]; then
  exec "${INSTALL_DIR}/tongle" ui
fi