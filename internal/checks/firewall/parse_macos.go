package firewall

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/lllujohn/tongle/internal/sysexec"
)

const socketFilterFWPath = "/usr/libexec/ApplicationFirewall/socketfilterfw"

var darwinStateRE = regexp.MustCompile(`(?i)State\s*=\s*(\d+)`)

// DarwinFirewallState 表示解析后的 macOS 应用防火墙状态。
type DarwinFirewallState struct {
	Enabled          bool
	State            int
	BlockAllIncoming bool
	StealthMode      bool
}

// ParseDarwinGlobalState 解析 `socketfilterfw --getglobalstate` 输出。
func ParseDarwinGlobalState(out []byte) (enabled bool, state int, blockAll bool, err error) {
	s := strings.TrimSpace(string(out))
	if s == "" {
		return false, 0, false, errors.New("socketfilterfw --getglobalstate 输出为空")
	}
	if m := darwinStateRE.FindStringSubmatch(s); len(m) == 2 {
		n, perr := strconv.Atoi(m[1])
		if perr == nil {
			state = n
			switch n {
			case 0:
				return false, 0, false, nil
			case 1:
				return true, 1, false, nil
			case 2:
				return true, 2, true, nil
			default:
				return true, n, false, nil
			}
		}
	}
	low := strings.ToLower(s)
	switch {
	case strings.Contains(low, "disabled"):
		return false, 0, false, nil
	case strings.Contains(low, "block all"):
		return true, 2, true, nil
	case strings.Contains(low, "enabled"):
		return true, 1, false, nil
	default:
		return false, 0, false, errors.New("无法识别的 macOS 防火墙状态输出：" + s)
	}
}

// ParseDarwinStealthMode 解析 `socketfilterfw --getstealthmode` 输出。
func ParseDarwinStealthMode(out []byte) (bool, error) {
	s := strings.TrimSpace(string(out))
	if s == "" {
		return false, errors.New("socketfilterfw --getstealthmode 输出为空")
	}
	low := strings.ToLower(s)
	switch {
	case strings.Contains(low, "enabled") || strings.Contains(low, " is on") || strings.HasSuffix(low, " on"):
		return true, nil
	case strings.Contains(low, "disabled") || strings.Contains(low, " is off") || strings.HasSuffix(low, " off"):
		return false, nil
	default:
		return false, errors.New("无法识别的 macOS 隐身模式输出：" + s)
	}
}

func collectDarwinFirewall(ctx context.Context, r sysexec.Runner) (*DarwinFirewallState, bool, string) {
	resState, err := r.Run(ctx, socketFilterFWPath, "--getglobalstate")
	if err != nil {
		if errors.Is(err, sysexec.ErrNotFound) {
			return nil, true, "未找到 socketfilterfw 工具"
		}
		return nil, true, err.Error()
	}
	if !resState.OK() {
		msg := strings.TrimSpace(string(resState.Stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(resState.Stdout))
		}
		if msg == "" {
			msg = "socketfilterfw --getglobalstate 执行失败"
		}
		return nil, true, msg
	}
	enabled, state, blockAll, perr := ParseDarwinGlobalState(resState.Stdout)
	if perr != nil {
		return nil, true, perr.Error()
	}

	st := &DarwinFirewallState{
		Enabled:          enabled,
		State:            state,
		BlockAllIncoming: blockAll,
	}

	resStealth, serr := r.Run(ctx, socketFilterFWPath, "--getstealthmode")
	if serr == nil && resStealth.OK() {
		if stealth, parseErr := ParseDarwinStealthMode(resStealth.Stdout); parseErr == nil {
			st.StealthMode = stealth
		} else {
			return st, true, parseErr.Error()
		}
	} else if serr != nil {
		return st, true, serr.Error()
	} else {
		msg := strings.TrimSpace(string(resStealth.Stderr))
		if msg == "" {
			msg = "读取 macOS 防火墙隐身模式失败"
		}
		return st, true, msg
	}

	return st, false, ""
}
