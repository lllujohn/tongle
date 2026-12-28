package probe

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/lllujohn/tongle/internal/finding"
)

// AnalyzeBench 是纯函数：把探针实测数据转换成面向用户的诊断结论与串流处方。
func AnalyzeBench(res BenchResult) []finding.Finding {
	if !res.Reachable {
		return []finding.Finding{
			finding.New("probe.udp_unreachable", finding.Fail,
				"无法通过 UDP 连接到对端探针").
				WithDetail("连续 3 次握手都没收到对端回应。常见原因有：配对令牌填错、对端探针已超时退出（默认 90 秒）、防火墙拦截了 UDP 端口，或两端不在同一组网内。").
				WithFix("确认复制了完整的配对码 `<IP>:<端口>#<令牌>`，并且对端窗口仍显示「等待连接」。").
				WithFix("如果对端超时关闭了，请在对端重新启动一次探针服务再测。").
				WithFix("检查两端是否都能互相 ping 通组网虚拟地址；若被系统防火墙拦截，仅在组网虚拟网卡上放行该 UDP 端口。").
				WithEvidence("target", res.Target),
		}
	}

	var out []finding.Finding

	sunshinePktSize := 0
	if res.MaxPayloadBytes > 32 {
		sunshinePktSize = ((res.MaxPayloadBytes - 32) / 16) * 16
	}

	// 1. 路径 MTU 结论。
	if res.PathMTU >= 1380 {
		out = append(out, finding.New("probe.mtu_ok", finding.OK,
			fmt.Sprintf("路径 MTU 正常（%d B），大包未被吞掉", res.PathMTU)).
			WithDetail("测试确认当前链路能顺利通过 %d B 的 UDP 报文（推算路径 MTU 为 %d B），适合高码率视频串流分片。Sunshine 封包大小可参考 %d B。",
				res.MaxPayloadBytes, res.PathMTU, sunshinePktSize).
			WithEvidence("path_mtu", strconv.Itoa(res.PathMTU)).
			WithEvidence("max_payload", strconv.Itoa(res.MaxPayloadBytes)).
			WithEvidence("sunshine_packet_size", strconv.Itoa(sunshinePktSize)))
	} else if res.PathMTU >= 1200 {
		out = append(out, finding.New("probe.mtu_blackhole", finding.Warn,
			fmt.Sprintf("路径 MTU 偏小（%d B），容易引发花屏或卡顿", res.PathMTU)).
			WithDetail("测试发现大于 %d B 的 UDP 包过不去（这叫 MTU 黑洞，常见于套了多层隧道或 PPPoE 拨号的线路）。Moonlight 默认大包会被丢掉，画面容易出现偶发花屏、卡顿或一开串流就黑屏。",
				res.MaxPayloadBytes).
			WithFix(fmt.Sprintf("在 Sunshine 的「网络 / 串流配置」里把「Packet Size（封包大小）」调到 `%d`。", sunshinePktSize)).
			WithFix("检查组网工具（Tailscale / ZeroTier / EasyTier / WireGuard）和宽带路由器的 MTU 设置，尽量避免在 VPN 里再套一层隧道。").
			WithEvidence("path_mtu", strconv.Itoa(res.PathMTU)).
			WithEvidence("max_payload", strconv.Itoa(res.MaxPayloadBytes)).
			WithEvidence("sunshine_packet_size", strconv.Itoa(sunshinePktSize)))
	} else {
		out = append(out, finding.New("probe.mtu_blackhole", finding.Fail,
			fmt.Sprintf("检测到严重 MTU 黑洞（%d B），串流大概率失败", res.PathMTU)).
			WithDetail("当前链路连常见尺寸（1200 B）的 UDP 数据包都难以通过（推算路径 MTU 为 %d B，最大可用 UDP 负载 %d B）。这会让 Sunshine / Moonlight 视频帧和 RDP Shortpath 频繁超时。",
				res.PathMTU, res.MaxPayloadBytes).
			WithFix(fmt.Sprintf("先把 Sunshine 的「Packet Size（封包大小）」手动降到 `%d` 以验证能否出画面。", sunshinePktSize)).
			WithFix("确认两端网络没有叠多层隧道或异常的 MTU 限制；优先切换到有线网或另一条组网路径对比测试。").
			WithEvidence("path_mtu", strconv.Itoa(res.PathMTU)).
			WithEvidence("max_payload", strconv.Itoa(res.MaxPayloadBytes)).
			WithEvidence("sunshine_packet_size", strconv.Itoa(sunshinePktSize)))
	}

	// 2. 抖动与丢包结论。
	severe := res.LossPct >= 5.0 || res.JitterMS >= 20.0 || res.RTTP95MS >= 120.0
	moderate := !severe && (res.LossPct >= 1.0 || res.JitterMS >= 8.0 || res.RTTP95MS >= 50.0)
	switch {
	case severe:
		out = append(out, finding.New("probe.jitter_severe", finding.Fail,
			fmt.Sprintf("UDP 丢包或抖动偏高（丢包 %.1f%%，抖动 %.1f ms）", res.LossPct, res.JitterMS)).
			WithDetail("在 60fps 突发压测中，P95 延迟达到 %.1f ms、抖动 %.1f ms、丢包 %.1f%%。串流画面会出现明显拖影、卡顿、断连或音频爆音。",
				res.RTTP95MS, res.JitterMS, res.LossPct).
			WithFix("如果当前走的是中继（DERP relay），先用 `tongle diagnose` 检查代理 TUN 是否劫持了组网流量，或两端是否能直连。").
			WithFix("尽量改用有线网或 5 GHz Wi-Fi，减少无线干扰与同网段大文件下载占用。").
			WithFix("暂时降低 Moonlight 码率与分辨率，或先改用 TCP 远程桌面兜底。").
			WithEvidence("jitter_ms", fmtFloat1(res.JitterMS)).
			WithEvidence("loss_pct", fmtFloat1(res.LossPct)).
			WithEvidence("reorder_pct", fmtFloat1(res.ReorderPct)).
			WithEvidence("rtt_p95_ms", fmtFloat1(res.RTTP95MS)))
	case moderate:
		out = append(out, finding.New("probe.jitter_moderate", finding.Warn,
			fmt.Sprintf("UDP 存在轻度抖动或丢包（丢包 %.1f%%，抖动 %.1f ms）", res.LossPct, res.JitterMS)).
			WithDetail("基础连通性没问题，但在突发 I 帧场景下 P95 延迟升至 %.1f ms、抖动 %.1f ms、丢包 %.1f%%。高帧率动作游戏可能偶发卡顿。",
				res.RTTP95MS, res.JitterMS, res.LossPct).
			WithFix("适当下调 Moonlight 码率，并开启适度的帧率缓冲以换取更稳定的画面。").
			WithFix("如果正在使用 Wi-Fi，可以换用网线或切换到干扰更少的 5 GHz 频段再测一次。").
			WithEvidence("jitter_ms", fmtFloat1(res.JitterMS)).
			WithEvidence("loss_pct", fmtFloat1(res.LossPct)).
			WithEvidence("reorder_pct", fmtFloat1(res.ReorderPct)).
			WithEvidence("rtt_p95_ms", fmtFloat1(res.RTTP95MS)))
	default:
		out = append(out, finding.New("probe.jitter_excellent", finding.OK,
			fmt.Sprintf("UDP 延迟和抖动很稳（P50 %.1f ms，抖动 %.1f ms）", res.RTTP50MS, res.JitterMS)).
			WithDetail("在 60fps 突发压测下丢包率仅 %.1f%%、乱序率 %.1f%%、P95 延迟 %.1f ms，满足低延迟串流和远程桌面要求。",
				res.LossPct, res.ReorderPct, res.RTTP95MS).
			WithEvidence("jitter_ms", fmtFloat1(res.JitterMS)).
			WithEvidence("loss_pct", fmtFloat1(res.LossPct)).
			WithEvidence("reorder_pct", fmtFloat1(res.ReorderPct)).
			WithEvidence("rtt_p95_ms", fmtFloat1(res.RTTP95MS)))
	}

	// 3. 串流处方结论。
	healthy := res.PathMTU >= 1380 && !severe && !moderate
	recMbps := int(math.Round(res.AchievedMbps * 0.75))
	var recRes string
	var rdpStatus string
	switch {
	case severe:
		if recMbps > 8 {
			recMbps = 8
		}
		if recMbps < 2 {
			recMbps = 2
		}
		recRes = "720p @ 30fps"
		rdpStatus = "不建议依赖 UDP 3389（RDP Shortpath），丢包或抖动偏高"
	case moderate || res.PathMTU < 1380:
		if recMbps > 15 {
			recMbps = 15
		}
		if recMbps < 4 {
			recMbps = 4
		}
		if recMbps >= 10 {
			recRes = "1080p @ 60fps"
		} else {
			recRes = "720p @ 60fps"
		}
		rdpStatus = "可用但偶发卡顿，建议降低画面码率"
	default:
		if recMbps < 4 {
			recMbps = 4
		}
		switch {
		case recMbps >= 30:
			recRes = "1440p @ 60fps"
		case recMbps >= 12:
			recRes = "1080p @ 60fps"
		default:
			recRes = "720p @ 60fps"
		}
		rdpStatus = "已就绪，适合启用 UDP 3389（RDP Shortpath）"
	}

	prescSev := finding.Info
	if healthy {
		prescSev = finding.OK
	}

	dir := "uplink"
	dirLabel := "上行发包（本机→对端）"
	if res.Direction == "downlink" {
		dir = "downlink"
		dirLabel = "下行推流（被控端→本机）"
	}

	out = append(out, finding.New("probe.stream_prescription", prescSev,
		fmt.Sprintf("串流推荐处方：%s，码率 %d Mbps", recRes, recMbps)).
		WithDetail("测试方向：%s。综合实测吞吐 %.1f Mbps、路径 MTU %d B、P50/P95/P99 延迟 %.1f / %.1f / %.1f ms。建议 Moonlight 设为 `%s`、码率 `%d Mbps`，Sunshine 封包大小设为 `%d`；RDP Shortpath：%s。",
			dirLabel, res.AchievedMbps, res.PathMTU, res.RTTP50MS, res.RTTP95MS, res.RTTP99MS,
			recRes, recMbps, sunshinePktSize, rdpStatus).
		WithEvidence("direction", dir).
		WithEvidence("path_mtu", strconv.Itoa(res.PathMTU)).
		WithEvidence("rtt_p50_ms", fmtFloat1(res.RTTP50MS)).
		WithEvidence("rtt_p95_ms", fmtFloat1(res.RTTP95MS)).
		WithEvidence("rtt_p99_ms", fmtFloat1(res.RTTP99MS)).
		WithEvidence("jitter_ms", fmtFloat1(res.JitterMS)).
		WithEvidence("loss_pct", fmtFloat1(res.LossPct)).
		WithEvidence("reorder_pct", fmtFloat1(res.ReorderPct)).
		WithEvidence("achieved_mbps", fmtFloat1(res.AchievedMbps)).
		WithEvidence("recommended_mbps", strconv.Itoa(recMbps)).
		WithEvidence("recommended_res", recRes).
		WithEvidence("sunshine_packet_size", strconv.Itoa(sunshinePktSize)).
		WithEvidence("df_enforced", strconv.FormatBool(res.DFEnforced)).
		WithEvidence("frame_rtts_csv", formatFrameRTTsCSV(res.FrameRTTMS)))

	return out
}

func fmtFloat1(v float64) string {
	return strconv.FormatFloat(v, 'f', 1, 64)
}

func formatFrameRTTsCSV(vals []float64) string {
	if len(vals) == 0 {
		return ""
	}
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = fmtFloat1(v)
	}
	return strings.Join(parts, ",")
}
