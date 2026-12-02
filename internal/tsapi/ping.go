package tsapi

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/lllujohn/tongle/internal/sysexec"
)

var derpNames = map[string]string{
	"hkg": "中国香港",
	"tok": "东京",
	"tyo": "东京",
	"sin": "新加坡",
	"seo": "首尔",
	"sfo": "旧金山",
	"lax": "洛杉矶",
	"sjc": "圣何塞",
	"sea": "西雅图",
	"fra": "法兰克福",
	"lon": "伦敦",
	"syd": "悉尼",
	"nue": "纽伦堡",
	"ord": "芝加哥",
	"dfw": "达拉斯",
	"nyc": "纽约",
	"par": "巴黎",
	"ams": "阿姆斯特丹",
}

// DERPRegionName 将常见 DERP 区域缩写转为中文地名；自建或数字节点标注“自建中继”。
func DERPRegionName(code string) string {
	code = strings.TrimSpace(code)
	if code == "" {
		return "未知中继"
	}
	low := strings.ToLower(code)
	if name, ok := derpNames[low]; ok {
		return name
	}
	if strings.HasPrefix(low, "derp") || isAllDigits(low) {
		return "自建中继(" + code + ")"
	}
	return code
}

// FormatDERP 返回如 "中国香港 (hkg)" 的可读展示名称。
func FormatDERP(code string) string {
	code = strings.TrimSpace(code)
	if code == "" {
		return "中继"
	}
	name := DERPRegionName(code)
	if name == code || strings.HasPrefix(name, "自建中继") {
		return name
	}
	return fmt.Sprintf("%s (%s)", name, code)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// PingResult 是 `tailscale ping` 的解析结果（以最后一次成功路径为准）。
type PingResult struct {
	Kind           ConnKind
	DirectAddr     string
	Relay          string
	PeerRelay      string
	RTT            time.Duration
	Pongs          int
	PunchedThrough bool // 前面走中继、后续转为直连
	TimedOut       bool
	Err            string
	Raw            string
}

// ParsePing 解析 `tailscale ping` 的标准输出文本。
func ParsePing(stdout string) PingResult {
	res := PingResult{Raw: strings.TrimSpace(stdout)}
	sawDERP := false
	sawTimeout := false

	for _, rawLine := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		if strings.Contains(low, "timed out") || strings.Contains(low, "no pong") {
			sawTimeout = true
			continue
		}
		if !strings.HasPrefix(low, "pong ") {
			continue
		}
		viaIdx := strings.Index(line, " via ")
		if viaIdx < 0 {
			continue
		}
		rest := line[viaIdx+5:]
		inIdx := strings.LastIndex(rest, " in ")
		if inIdx < 0 {
			continue
		}
		via := strings.TrimSpace(rest[:inIdx])
		durFields := strings.Fields(rest[inIdx+4:])
		if len(durFields) == 0 {
			continue
		}
		rtt, err := time.ParseDuration(durFields[0])
		if err != nil {
			continue
		}
		res.Pongs++
		res.RTT = rtt
		switch {
		case strings.HasPrefix(via, "DERP(") && strings.HasSuffix(via, ")"):
			res.Kind = ConnRelay
			res.Relay = strings.TrimSuffix(strings.TrimPrefix(via, "DERP("), ")")
			res.DirectAddr = ""
			res.PeerRelay = ""
			sawDERP = true
		case strings.HasPrefix(via, "peer-relay("):
			res.Kind = ConnRelay
			res.PeerRelay = via
			res.Relay = ""
			res.DirectAddr = ""
			sawDERP = true
		default:
			res.Kind = ConnDirect
			res.DirectAddr = via
			res.Relay = ""
			res.PeerRelay = ""
			if sawDERP {
				res.PunchedThrough = true
			}
		}
	}

	if res.Pongs == 0 {
		if sawTimeout {
			res.TimedOut = true
		} else if res.Raw != "" {
			res.Err = res.Raw
		}
	}
	return res
}

// RunPing 执行 `<cli> ping --c 3 --timeout <t> <targetIP>` 并解析结果。
func RunPing(ctx context.Context, r sysexec.Runner, cli, targetIP string, timeout time.Duration) PingResult {
	perReq := 2 * time.Second
	if timeout > 0 && timeout < perReq {
		perReq = timeout
	}
	pctx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		pctx, cancel = context.WithTimeout(ctx, timeout+time.Second)
		defer cancel()
	}
	out, err := r.Run(pctx, cli, "ping", "--c", "3", "--timeout", perReq.String(), targetIP)
	if err != nil {
		return PingResult{Err: err.Error()}
	}
	parsed := ParsePing(string(out.Stdout))
	if parsed.Pongs == 0 && !parsed.TimedOut && !out.OK() {
		errText := strings.TrimSpace(string(out.Stderr))
		if errText == "" {
			errText = strings.TrimSpace(string(out.Stdout))
		}
		if errText == "" {
			errText = fmt.Sprintf("退出码 %d", out.ExitCode)
		}
		parsed.Err = errText
	}
	return parsed
}
