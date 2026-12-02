#!/usr/bin/env bash
# 只读采集脚本（macOS）：把本机路由、网卡、ARP、Tailscale 的原始输出保存到临时目录，
# 供制作 internal/platform/testdata/darwin/ 的单测样本。
# 用法：
#   bash scripts/collect-macos.sh [对方局域网IP]
# 注意：把生成的文件提交进 git 之前，务必先跑 tongle 或手动把真实公网 IP / 设备名脱敏！

set -euo pipefail
export LC_ALL=C LANG=C

PEER_IP="${1:-}"
OUT_DIR="scratch_fixtures_macos_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUT_DIR"

echo "==> 正在只读采集 macOS 网络命令输出到 $OUT_DIR ..."

networksetup -listallhardwareports > "$OUT_DIR/hardwareports.txt" 2>&1 || true
ifconfig > "$OUT_DIR/ifconfig.txt" 2>&1 || true
route -n get -inet default > "$OUT_DIR/route_get_default4.txt" 2>&1 || true
route -n get -inet6 default > "$OUT_DIR/route_get_default6.txt" 2>&1 || true
route -n get -inet 100.100.100.100 > "$OUT_DIR/route_get_100_100_100_100.txt" 2>&1 || true
netstat -rn -f inet > "$OUT_DIR/netstat_rn_inet.txt" 2>&1 || true
netstat -rn -f inet6 > "$OUT_DIR/netstat_rn_inet6.txt" 2>&1 || true
arp -an > "$OUT_DIR/arp_all.txt" 2>&1 || true

if [[ -n "$PEER_IP" ]]; then
  # 发一个空 UDP 包触发 ARP（不需要 sudo）
  nc -u -z -w 1 "$PEER_IP" 9 >/dev/null 2>&1 || true
  arp -n "$PEER_IP" > "$OUT_DIR/arp_peer.txt" 2>&1 || true
  route -n get -inet "$PEER_IP" > "$OUT_DIR/route_get_peer.txt" 2>&1 || true
fi

for ts in tailscale /Applications/Tailscale.app/Contents/MacOS/Tailscale /opt/homebrew/bin/tailscale; do
  if command -v "$ts" >/dev/null 2>&1 || [[ -x "$ts" ]]; then
    "$ts" status --json > "$OUT_DIR/tailscale_status.json" 2>&1 || true
    break
  fi
done

echo "✅ 采集完成：$OUT_DIR"
echo "⚠️  提示：目录名以 scratch_fixtures_ 开头，已被 .gitignore 忽略；拷入 testdata/ 前请检查脱敏。"
