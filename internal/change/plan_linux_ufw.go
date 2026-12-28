package change

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/sysexec"
)

type ufwRule struct {
	Ports string
	Proto string
	Iface string
}

type linuxUFWSpec struct {
	Proto string
	Ports string
}

func planLinux(ctx context.Context, ifaces []platform.Interface, exec sysexec.Runner) ([]ActionPlan, error) {
	plan := ActionPlan{
		ID:            ActionLinuxUFWAllowMesh,
		Title:         "为 Linux ufw 添加组网虚拟网卡串流/远控放行规则",
		OS:            "linux",
		RequiresAdmin: true,
		Before:        map[string]string{},
		After:         map[string]string{},
		CLIApply:      "tongle fix apply " + ActionLinuxUFWAllowMesh,
		CLIRestore:    "tongle fix restore --last",
	}

	mesh := activeMeshInterfaces(ifaces)
	res, err := exec.Run(ctx, "ufw", "status")
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		if errors.Is(err, sysexec.ErrNotFound) {
			plan.Before["ufw"] = "not_installed"
			plan.Summary = "未检测到 `ufw` 防火墙命令，无需添加 `ufw` 组网放行规则。"
			return []ActionPlan{plan}, nil
		}
		plan.Before["ufw"] = "error"
		plan.Before["error"] = err.Error()
		plan.Summary = "读取 `ufw status` 失败：" + err.Error()
		return []ActionPlan{plan}, nil
	}
	if !res.OK() {
		combined := strings.TrimSpace(string(res.Stderr))
		if combined == "" {
			combined = strings.TrimSpace(string(res.Stdout))
		}
		low := strings.ToLower(combined)
		if strings.Contains(low, "root") || strings.Contains(low, "permission") || strings.Contains(low, "denied") || strings.Contains(low, "sudo") {
			plan.Before["ufw"] = "permission_denied"
			plan.Summary = "当前权限不足，无法读取 `ufw status`；请使用 `sudo tongle fix preview` 预览规则。"
			return []ActionPlan{plan}, nil
		}
		plan.Before["ufw"] = "error"
		if combined != "" {
			plan.Before["error"] = combined
		} else {
			plan.Before["error"] = fmt.Sprintf("退出码 %d", res.ExitCode)
		}
		plan.Summary = "读取 `ufw status` 失败：" + plan.Before["error"]
		return []ActionPlan{plan}, nil
	}

	status, rules := parseUFWStatus(res.Stdout)
	plan.Before["ufw"] = status
	if status == "inactive" {
		plan.Summary = "检测到 `ufw` 防火墙当前未启用（inactive），无需添加组网放行规则。"
		return []ActionPlan{plan}, nil
	}
	if status != "active" {
		plan.Summary = "未能识别 `ufw status` 状态，暂时不自动生成放行规则。"
		return []ActionPlan{plan}, nil
	}

	if len(mesh) == 0 {
		plan.Summary = "`ufw` 已启用，但未检测到已启用的组网虚拟网卡（已排除 Clash/mihomo/sing-box Fake-IP TUN），无需添加规则。"
		return []ActionPlan{plan}, nil
	}

	specs := []linuxUFWSpec{
		{Proto: "tcp", Ports: streamingPortsTCP},
		{Proto: "udp", Ports: streamingPortsUDPLinux},
	}

	var ifaceNames []string
	var skippedUnsafe []string
	for _, it := range mesh {
		if !isSafeLinuxIface(it.Name) {
			skippedUnsafe = append(skippedUnsafe, it.Name)
			continue
		}
		ifaceNames = append(ifaceNames, it.Name)
		for _, sp := range specs {
			if ufwRuleExists(rules, it.Name, sp.Proto, sp.Ports) {
				plan.Before[it.Name+"/"+sp.Proto] = "present"
				continue
			}
			plan.Before[it.Name+"/"+sp.Proto] = "missing"
			applyArgs := []string{"allow", "in", "on", it.Name, "proto", sp.Proto, "to", "any", "port", sp.Ports}
			rollbackArgs := []string{"delete", "allow", "in", "on", it.Name, "proto", sp.Proto, "to", "any", "port", sp.Ports}
			plan.ApplyCmds = append(plan.ApplyCmds, CommandSpec{
				Program: "ufw",
				Args:    applyArgs,
				Display: "ufw " + strings.Join(applyArgs, " "),
			})
			plan.RollbackCmds = append(plan.RollbackCmds, CommandSpec{
				Program: "ufw",
				Args:    rollbackArgs,
				Display: "ufw " + strings.Join(rollbackArgs, " "),
			})
			plan.After[it.Name+"/"+sp.Proto] = sp.Ports
		}
	}

	if len(ifaceNames) > 0 {
		plan.Before["mesh_interfaces"] = strings.Join(ifaceNames, ", ")
	}
	if len(skippedUnsafe) > 0 {
		plan.Before["skipped_unsafe_interfaces"] = strings.Join(skippedUnsafe, ", ")
	}
	if len(plan.ApplyCmds) == 0 {
		if len(ifaceNames) == 0 {
			plan.Summary = "检测到的组网网卡名称包含不安全字符，已跳过自动生成 `ufw` 规则。"
			return []ActionPlan{plan}, nil
		}
		plan.Summary = fmt.Sprintf("`ufw` 已为当前组网虚拟网卡（%s）配置好串流/远控放行规则，无需重复添加。", strings.Join(ifaceNames, "、"))
		return []ActionPlan{plan}, nil
	}

	plan.Needed = true
	plan.Summary = fmt.Sprintf("检测到 `ufw` 已启用，建议仅在组网虚拟网卡（%s）上放行远程桌面与 Sunshine 串流端口（%d 条缺失规则），不对物理网卡全开。", strings.Join(ifaceNames, "、"), len(plan.ApplyCmds))
	return []ActionPlan{plan}, nil
}

func parseUFWStatus(stdout []byte) (string, []ufwRule) {
	status := "unknown"
	var rules []ufwRule
	for _, rawLine := range strings.Split(string(stdout), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		if strings.HasPrefix(low, "status:") {
			val := strings.TrimSpace(strings.TrimPrefix(low, "status:"))
			switch {
			case strings.HasPrefix(val, "active"):
				status = "active"
			case strings.HasPrefix(val, "inactive"):
				status = "inactive"
			}
			continue
		}
		if r, ok := parseUFWAllowLine(line); ok {
			rules = append(rules, r)
		}
	}
	return status, rules
}

func parseUFWAllowLine(line string) (ufwRule, bool) {
	fields := strings.Fields(line)
	allowIdx := -1
	for i, f := range fields {
		if strings.EqualFold(f, "ALLOW") {
			allowIdx = i
			break
		}
	}
	if allowIdx < 3 {
		return ufwRule{}, false
	}
	// 排除 DENY / REJECT / LIMIT 或非入站规则（如 ALLOW OUT）。
	if allowIdx+1 < len(fields) && strings.EqualFold(fields[allowIdx+1], "OUT") {
		return ufwRule{}, false
	}
	left := fields[:allowIdx]
	onIdx := -1
	for i, tok := range left {
		if strings.EqualFold(tok, "on") {
			onIdx = i
			break
		}
	}
	if onIdx <= 0 || onIdx+1 >= len(left) {
		return ufwRule{}, false
	}
	spec := strings.TrimSpace(strings.Join(left[:onIdx], ""))
	spec = strings.TrimSuffix(strings.ToLower(spec), "(v6)")
	slash := strings.LastIndexByte(spec, '/')
	if slash <= 0 || slash+1 >= len(spec) {
		return ufwRule{}, false
	}
	ports := strings.ReplaceAll(spec[:slash], " ", "")
	proto := strings.ToLower(strings.TrimSpace(spec[slash+1:]))
	iface := left[onIdx+1]
	if ports == "" || proto == "" || iface == "" {
		return ufwRule{}, false
	}
	return ufwRule{
		Ports: ports,
		Proto: proto,
		Iface: iface,
	}, true
}

func ufwRuleExists(rules []ufwRule, iface, proto, ports string) bool {
	wantPorts := strings.ReplaceAll(ports, " ", "")
	for _, r := range rules {
		if r.Iface == iface && strings.EqualFold(r.Proto, proto) && r.Ports == wantPorts {
			return true
		}
	}
	return false
}

func isSafeLinuxIface(name string) bool {
	if name == "" || len(name) > 64 || name[0] == '-' {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':'
		if !ok {
			return false
		}
	}
	return true
}
