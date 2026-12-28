package firewall

import (
	"context"
	"errors"
	"strings"

	"github.com/lllujohn/tongle/internal/sysexec"
)

// LinuxFirewallState 表示解析后的 Linux 防火墙状态摘要。
type LinuxFirewallState struct {
	UFWActive       bool
	FirewalldActive bool
	NFTablesActive  bool
	UFWAllowIfaces  []string
	Limited         bool
	LimitReason     string
}

// ActiveFirewalls 返回当前处于激活状态的防火墙组件列表（顺序固定）。
func (l *LinuxFirewallState) ActiveFirewalls() []string {
	var out []string
	if l.UFWActive {
		out = append(out, "ufw")
	}
	if l.FirewalldActive {
		out = append(out, "firewalld")
	}
	if l.NFTablesActive {
		out = append(out, "nftables")
	}
	return out
}

// UFWAllowsInterface 判断 ufw 规则中是否已出现按网卡放行的规则（如 "on zt0"）。
func (l *LinuxFirewallState) UFWAllowsInterface(iface string) bool {
	if iface == "" {
		return false
	}
	for _, n := range l.UFWAllowIfaces {
		if strings.EqualFold(n, iface) {
			return true
		}
	}
	return false
}

// ParseUFWStatus 解析 `ufw status` 输出。返回激活状态、已放行网卡以及是否因权限受限。
func ParseUFWStatus(stdout, stderr []byte, exitCode int) (active bool, allowIfaces []string, limited bool, reason string) {
	combined := strings.TrimSpace(string(stdout) + "\n" + string(stderr))
	low := strings.ToLower(combined)
	if isPermissionError(low) {
		return false, nil, true, firstNonEmptyLine(string(stderr), string(stdout))
	}
	for _, rawLine := range strings.Split(string(stdout), "\n") {
		line := strings.TrimSpace(rawLine)
		lowLine := strings.ToLower(line)
		if strings.HasPrefix(lowLine, "status:") {
			val := strings.TrimSpace(strings.TrimPrefix(lowLine, "status:"))
			if strings.HasPrefix(val, "active") {
				active = true
			}
			continue
		}
		if strings.Contains(lowLine, "allow") && strings.Contains(lowLine, " on ") {
			if iface := extractUFWIface(line); iface != "" {
				allowIfaces = append(allowIfaces, iface)
			}
		}
	}
	if exitCode != 0 && !active && !strings.Contains(low, "inactive") {
		msg := firstNonEmptyLine(string(stderr), string(stdout))
		if msg == "" {
			msg = "ufw status 返回非零状态"
		}
		return false, nil, true, msg
	}
	return active, allowIfaces, false, ""
}

// ParseFirewalldState 解析 `firewall-cmd --state` 输出。
func ParseFirewalldState(stdout, stderr []byte, exitCode int) (active bool, limited bool, reason string) {
	lowOut := strings.ToLower(strings.TrimSpace(string(stdout)))
	lowErr := strings.ToLower(strings.TrimSpace(string(stderr)))
	if isPermissionError(lowOut + "\n" + lowErr) {
		return false, true, firstNonEmptyLine(string(stderr), string(stdout))
	}
	if strings.Contains(lowOut, "not running") {
		return false, false, ""
	}
	if strings.Contains(lowOut, "running") {
		return true, false, ""
	}
	if exitCode != 0 && strings.Contains(lowErr, "not running") {
		return false, false, ""
	}
	return false, false, ""
}

// ParseSystemctlIsActive 解析 `systemctl is-active ufw firewalld nftables` 的多行输出。
func ParseSystemctlIsActive(stdout []byte, units []string) map[string]bool {
	out := make(map[string]bool, len(units))
	lines := strings.Split(strings.TrimSpace(string(stdout)), "\n")
	for i, unit := range units {
		if i >= len(lines) {
			break
		}
		if strings.TrimSpace(strings.ToLower(lines[i])) == "active" {
			out[unit] = true
		}
	}
	return out
}

func collectLinuxFirewall(ctx context.Context, r sysexec.Runner) (*LinuxFirewallState, bool, string) {
	st := &LinuxFirewallState{}
	anyTool := false
	var reasons []string

	if res, err := r.Run(ctx, "ufw", "status"); err == nil {
		anyTool = true
		active, allowIfs, limited, reason := ParseUFWStatus(res.Stdout, res.Stderr, res.ExitCode)
		if active {
			st.UFWActive = true
			st.UFWAllowIfaces = allowIfs
		}
		if limited && reason != "" {
			st.Limited = true
			reasons = append(reasons, "ufw: "+reason)
		}
	} else if !errors.Is(err, sysexec.ErrNotFound) {
		reasons = append(reasons, "ufw: "+err.Error())
		st.Limited = true
	}

	if res, err := r.Run(ctx, "firewall-cmd", "--state"); err == nil {
		anyTool = true
		active, limited, reason := ParseFirewalldState(res.Stdout, res.Stderr, res.ExitCode)
		if active {
			st.FirewalldActive = true
		}
		if limited && reason != "" {
			st.Limited = true
			reasons = append(reasons, "firewall-cmd: "+reason)
		}
	} else if !errors.Is(err, sysexec.ErrNotFound) {
		reasons = append(reasons, "firewall-cmd: "+err.Error())
		st.Limited = true
	}

	units := []string{"ufw", "firewalld", "nftables"}
	if res, err := r.Run(ctx, "systemctl", "is-active", "ufw", "firewalld", "nftables"); err == nil {
		anyTool = true
		states := ParseSystemctlIsActive(res.Stdout, units)
		if states["ufw"] {
			st.UFWActive = true
		}
		if states["firewalld"] {
			st.FirewalldActive = true
		}
		if states["nftables"] {
			st.NFTablesActive = true
		}
	} else if !errors.Is(err, sysexec.ErrNotFound) {
		reasons = append(reasons, "systemctl: "+err.Error())
		st.Limited = true
	}

	if !anyTool {
		return nil, true, "未找到 ufw、firewall-cmd 或 systemctl，无法读取 Linux 防火墙状态"
	}
	if len(reasons) > 0 {
		st.LimitReason = strings.Join(reasons, "; ")
		// 若已有明确的激活状态则保留状态，同时提示只读受限。
		return st, true, st.LimitReason
	}
	return st, false, ""
}

func isPermissionError(low string) bool {
	return strings.Contains(low, "need to be root") ||
		strings.Contains(low, "permission denied") ||
		strings.Contains(low, "not authorized") ||
		strings.Contains(low, "authorization failed") ||
		strings.Contains(low, "operation not permitted")
}

func extractUFWIface(line string) string {
	fields := strings.Fields(line)
	for i := 0; i < len(fields)-1; i++ {
		if strings.EqualFold(fields[i], "on") {
			return fields[i+1]
		}
	}
	return ""
}

func firstNonEmptyLine(candidates ...string) string {
	for _, c := range candidates {
		for _, line := range strings.Split(c, "\n") {
			s := strings.TrimSpace(line)
			if s != "" {
				return s
			}
		}
	}
	return ""
}
