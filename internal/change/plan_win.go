package change

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/sysexec"
)

const (
	winNetConnectionProfileScript = "Get-NetConnectionProfile -ErrorAction SilentlyContinue | Select-Object InterfaceIndex, InterfaceAlias, @{N='NetworkCategory';E={$_.NetworkCategory.ToString()}} | ConvertTo-Json -Compress"
	winFirewallRulesScript        = "Get-NetFirewallRule -Name 'Tongle-Mesh-Allow-*' -ErrorAction SilentlyContinue | Select-Object Name, @{N='Enabled';E={$_.Enabled.ToString()}}, @{N='Direction';E={$_.Direction.ToString()}}, @{N='Action';E={$_.Action.ToString()}}, @{N='InterfaceAlias';E={@(($_ | Get-NetFirewallInterfaceFilter).InterfaceAlias)}} | ConvertTo-Json -Compress"
)

type psStringSlice []string

func (s *psStringSlice) UnmarshalJSON(b []byte) error {
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "" || trimmed == "null" {
		*s = nil
		return nil
	}
	if trimmed[0] == '"' {
		var one string
		if err := json.Unmarshal(b, &one); err != nil {
			return err
		}
		if one == "" {
			*s = nil
			return nil
		}
		*s = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*s = many
	return nil
}

type winConnectionProfile struct {
	InterfaceIndex  int    `json:"InterfaceIndex"`
	InterfaceAlias  string `json:"InterfaceAlias"`
	NetworkCategory string `json:"NetworkCategory"`
}

type winFirewallRule struct {
	Name           string        `json:"Name"`
	Enabled        string        `json:"Enabled"`
	Direction      string        `json:"Direction"`
	Action         string        `json:"Action"`
	InterfaceAlias psStringSlice `json:"InterfaceAlias"`
}

type winFWRuleSpec struct {
	Name        string
	DisplayName string
	Protocol    string
	Ports       []string
	PortsLabel  string
}

func planWindows(ctx context.Context, ifaces []platform.Interface, exec sysexec.Runner) ([]ActionPlan, error) {
	mesh := activeMeshInterfaces(ifaces)

	privatePlan, err := buildWinMeshPrivatePlan(ctx, mesh, exec)
	if err != nil {
		return nil, err
	}
	fwPlan, err := buildWinStreamingFirewallPlan(ctx, mesh, exec)
	if err != nil {
		return nil, err
	}
	return []ActionPlan{privatePlan, fwPlan}, nil
}

func buildWinMeshPrivatePlan(ctx context.Context, mesh []platform.Interface, exec sysexec.Runner) (ActionPlan, error) {
	plan := ActionPlan{
		ID:            ActionWinMeshPrivate,
		Title:         "将组网虚拟网卡设为专用网络（Private）",
		OS:            "windows",
		RequiresAdmin: true,
		Before:        map[string]string{},
		After:         map[string]string{},
		CLIApply:      "tongle fix apply " + ActionWinMeshPrivate,
		CLIRestore:    "tongle fix restore --last",
	}

	if len(mesh) == 0 {
		plan.Summary = "未检测到已启用的组网虚拟网卡（已排除 Clash/mihomo/sing-box Fake-IP TUN），无需调整网络配置类别。"
		return plan, nil
	}

	res, err := sysexec.PowerShell(ctx, exec, winNetConnectionProfileScript)
	if ctx.Err() != nil {
		return ActionPlan{}, ctx.Err()
	}
	if err != nil {
		plan.Before["query_error"] = err.Error()
		plan.Summary = "无法读取 Windows 网络配置文件状态，暂时无法生成修改命令：" + err.Error()
		return plan, nil
	}
	if !res.OK() {
		msg := strings.TrimSpace(string(res.Stderr))
		if msg == "" {
			msg = fmt.Sprintf("退出码 %d", res.ExitCode)
		}
		plan.Before["query_error"] = msg
		plan.Summary = "读取 `Get-NetConnectionProfile` 失败，暂时无法生成修改命令：" + msg
		return plan, nil
	}

	profiles, perr := decodePSJSON[winConnectionProfile](res.Stdout)
	if perr != nil {
		plan.Before["query_error"] = perr.Error()
		plan.Summary = "解析 `Get-NetConnectionProfile` 输出失败：" + perr.Error()
		return plan, nil
	}

	var switched []string
	var skippedUnsafe []string
	for _, it := range mesh {
		if hasControlChars(it.Name) {
			skippedUnsafe = append(skippedUnsafe, fmt.Sprintf("%q", it.Name))
			continue
		}
		prof, ok := matchWinProfile(profiles, it)
		if !ok {
			plan.Before[it.Name] = "unknown"
			continue
		}
		origCat := strings.TrimSpace(prof.NetworkCategory)
		if origCat == "" {
			origCat = "unknown"
		}
		plan.Before[it.Name] = origCat
		if !strings.EqualFold(origCat, "Public") {
			continue
		}

		idx := prof.InterfaceIndex
		if idx <= 0 {
			idx = it.Index
		}
		applyScript := formatSetConnectionProfile(idx, it.Name, "Private")
		rollbackScript := formatSetConnectionProfile(idx, it.Name, origCat)
		plan.ApplyCmds = append(plan.ApplyCmds, psCommandSpec(applyScript))
		plan.RollbackCmds = append(plan.RollbackCmds, psCommandSpec(rollbackScript))
		plan.After[it.Name] = "Private"
		switched = append(switched, it.Name)
	}

	if len(skippedUnsafe) > 0 {
		plan.Before["skipped_unsafe_aliases"] = strings.Join(skippedUnsafe, ", ")
	}
	if len(plan.ApplyCmds) == 0 {
		plan.Summary = "已启用的组网虚拟网卡均未处于公用网络（Public），无需调整。"
		return plan, nil
	}

	plan.Needed = true
	plan.Summary = fmt.Sprintf("检测到组网虚拟网卡 %s 当前为公用网络（Public），建议改为专用网络（Private），以配合仅绑定组网网卡的串流/远控放行规则。", strings.Join(switched, "、"))
	return plan, nil
}

func matchWinProfile(profiles []winConnectionProfile, it platform.Interface) (winConnectionProfile, bool) {
	if it.Index > 0 {
		for _, p := range profiles {
			if p.InterfaceIndex == it.Index {
				return p, true
			}
		}
	}
	for _, p := range profiles {
		if strings.EqualFold(strings.TrimSpace(p.InterfaceAlias), strings.TrimSpace(it.Name)) {
			return p, true
		}
	}
	return winConnectionProfile{}, false
}

func formatSetConnectionProfile(ifIndex int, alias, category string) string {
	catArg := formatWinNetworkCategory(category)
	if ifIndex > 0 {
		return fmt.Sprintf("Set-NetConnectionProfile -InterfaceIndex %s -NetworkCategory %s", strconv.Itoa(ifIndex), catArg)
	}
	return fmt.Sprintf("Set-NetConnectionProfile -InterfaceAlias %s -NetworkCategory %s", psQuote(alias), catArg)
}

func formatWinNetworkCategory(cat string) string {
	switch strings.ToLower(strings.TrimSpace(cat)) {
	case "public":
		return "Public"
	case "private":
		return "Private"
	case "domainauthenticated":
		return "DomainAuthenticated"
	default:
		return psQuote(cat)
	}
}

func buildWinStreamingFirewallPlan(ctx context.Context, mesh []platform.Interface, exec sysexec.Runner) (ActionPlan, error) {
	plan := ActionPlan{
		ID:            ActionWinScopeStreamingFW,
		Title:         "创建仅绑定组网虚拟网卡的串流/远控防火墙规则",
		OS:            "windows",
		RequiresAdmin: true,
		Before:        map[string]string{},
		After:         map[string]string{},
		CLIApply:      "tongle fix apply " + ActionWinScopeStreamingFW,
		CLIRestore:    "tongle fix restore --last",
	}

	var aliases []string
	var skippedUnsafe []string
	for _, it := range mesh {
		if hasControlChars(it.Name) {
			skippedUnsafe = append(skippedUnsafe, fmt.Sprintf("%q", it.Name))
			continue
		}
		aliases = append(aliases, it.Name)
	}
	if len(skippedUnsafe) > 0 {
		plan.Before["skipped_unsafe_aliases"] = strings.Join(skippedUnsafe, ", ")
	}
	if len(aliases) == 0 {
		plan.Summary = "未检测到已启用的组网虚拟网卡（已排除 Clash/mihomo/sing-box Fake-IP TUN），暂不创建防火墙放行规则。"
		return plan, nil
	}

	res, err := sysexec.PowerShell(ctx, exec, winFirewallRulesScript)
	if ctx.Err() != nil {
		return ActionPlan{}, ctx.Err()
	}
	var existing []winFirewallRule
	if err != nil {
		if !errors.Is(err, sysexec.ErrNotFound) {
			plan.Before["query_error"] = err.Error()
			plan.Summary = "无法读取现有 Windows 防火墙规则，暂时无法生成修改命令：" + err.Error()
			return plan, nil
		}
	} else if res.OK() {
		parsed, perr := decodePSJSON[winFirewallRule](res.Stdout)
		if perr != nil {
			plan.Before["query_error"] = perr.Error()
			plan.Summary = "解析 `Get-NetFirewallRule` 输出失败：" + perr.Error()
			return plan, nil
		}
		existing = parsed
	} else if len(strings.TrimSpace(string(res.Stdout))) > 0 {
		parsed, perr := decodePSJSON[winFirewallRule](res.Stdout)
		if perr != nil {
			msg := strings.TrimSpace(string(res.Stderr))
			if msg == "" {
				msg = fmt.Sprintf("退出码 %d", res.ExitCode)
			}
			plan.Before["query_error"] = msg
			plan.Summary = "读取 `Get-NetFirewallRule` 失败：" + msg
			return plan, nil
		}
		existing = parsed
	} else {
		// PowerShell 查无匹配规则时可能返回非零退出码；若 stderr 明确包含权限或拒绝提示则提示用户。
		stderr := strings.ToLower(strings.TrimSpace(string(res.Stderr)))
		if strings.Contains(stderr, "access is denied") || strings.Contains(stderr, "permission") || strings.Contains(stderr, "拒绝") {
			plan.Before["query_error"] = strings.TrimSpace(string(res.Stderr))
			plan.Summary = "当前权限不足，无法读取 `Tongle-Mesh-Allow-*` 防火墙规则，请以管理员身份预览或执行。"
			return plan, nil
		}
	}

	byName := make(map[string]winFirewallRule, len(existing))
	for _, r := range existing {
		byName[strings.ToLower(strings.TrimSpace(r.Name))] = r
	}

	specs := []winFWRuleSpec{
		{
			Name:        winFirewallRuleTCP,
			DisplayName: "Tongle Mesh Allow Streaming TCP",
			Protocol:    "TCP",
			Ports:       streamingPortSliceTCP,
			PortsLabel:  streamingPortsTCP,
		},
		{
			Name:        winFirewallRuleUDP,
			DisplayName: "Tongle Mesh Allow Streaming UDP",
			Protocol:    "UDP",
			Ports:       streamingPortSliceUDP,
			PortsLabel:  streamingPortsUDPWin,
		},
	}

	plan.Before["mesh_aliases"] = strings.Join(aliases, ", ")
	var pending []string
	for _, sp := range specs {
		old, exists := byName[strings.ToLower(sp.Name)]
		if exists {
			plan.Before[sp.Name] = describeWinFWRule(old)
		} else {
			plan.Before[sp.Name] = "missing"
		}
		if exists && winRuleCoversAllAliases(old, aliases) {
			continue
		}

		createCmd := formatNewWinFWRule(sp, aliases, "Inbound", "Allow", "")
		if exists {
			createCmd = fmt.Sprintf("Remove-NetFirewallRule -Name %s -ErrorAction SilentlyContinue; %s", psQuote(sp.Name), createCmd)
		}
		rollbackCmd := fmt.Sprintf("Remove-NetFirewallRule -Name %s -ErrorAction SilentlyContinue", psQuote(sp.Name))
		if exists && len(cleanAliases(old.InterfaceAlias)) > 0 {
			oldDir := normalizeWinRuleEnum(old.Direction, "Inbound", "Inbound", "Outbound")
			oldAct := normalizeWinRuleEnum(old.Action, "Allow", "Allow", "Block")
			oldEnabled := normalizeWinRuleEnum(old.Enabled, "", "True", "False")
			rollbackCmd = fmt.Sprintf(
				"Remove-NetFirewallRule -Name %s -ErrorAction SilentlyContinue; %s",
				psQuote(sp.Name),
				formatNewWinFWRule(sp, cleanAliases(old.InterfaceAlias), oldDir, oldAct, oldEnabled),
			)
		}

		plan.ApplyCmds = append(plan.ApplyCmds, psCommandSpec(createCmd))
		plan.RollbackCmds = append(plan.RollbackCmds, psCommandSpec(rollbackCmd))
		plan.After[sp.Name] = fmt.Sprintf("%s %s (仅限 %s)", sp.Protocol, sp.PortsLabel, strings.Join(aliases, ", "))
		pending = append(pending, sp.Name)
	}

	if len(plan.ApplyCmds) == 0 {
		plan.Summary = fmt.Sprintf("两条组网专属串流防火墙规则已存在，且已覆盖当前组网网卡（%s），无需重复创建。", strings.Join(aliases, "、"))
		return plan, nil
	}

	plan.Needed = true
	plan.Summary = fmt.Sprintf("将为组网虚拟网卡（%s）创建或更新入站放行规则：%s，端口严格限定在组网接口上，不对校园网或公用 Wi-Fi 全开。", strings.Join(aliases, "、"), strings.Join(pending, "、"))
	return plan, nil
}

func formatNewWinFWRule(sp winFWRuleSpec, aliases []string, direction, action, enabled string) string {
	cmd := fmt.Sprintf(
		"New-NetFirewallRule -Name %s -DisplayName %s -Direction %s -Action %s -Protocol %s -LocalPort %s -InterfaceAlias %s -Profile Any",
		psQuote(sp.Name),
		psQuote(sp.DisplayName),
		direction,
		action,
		sp.Protocol,
		psStringArray(sp.Ports),
		psStringArray(aliases),
	)
	if enabled != "" {
		cmd += " -Enabled " + enabled
	}
	return cmd
}

func normalizeWinRuleEnum(raw, fallback string, allowed ...string) string {
	trimmed := strings.TrimSpace(raw)
	for _, a := range allowed {
		if strings.EqualFold(trimmed, a) {
			return a
		}
	}
	return fallback
}

func cleanAliases(in []string) []string {
	var out []string
	for _, a := range in {
		t := strings.TrimSpace(a)
		if t == "" || hasControlChars(t) {
			continue
		}
		out = append(out, t)
	}
	return out
}

func winRuleCoversAllAliases(rule winFirewallRule, want []string) bool {
	if rule.Enabled != "" && !strings.EqualFold(strings.TrimSpace(rule.Enabled), "True") {
		return false
	}
	if rule.Direction != "" && !strings.EqualFold(strings.TrimSpace(rule.Direction), "Inbound") {
		return false
	}
	if rule.Action != "" && !strings.EqualFold(strings.TrimSpace(rule.Action), "Allow") {
		return false
	}
	have := make(map[string]bool, len(rule.InterfaceAlias))
	for _, a := range rule.InterfaceAlias {
		norm := strings.ToLower(strings.TrimSpace(a))
		if norm == "" || norm == "any" {
			continue
		}
		have[norm] = true
	}
	for _, w := range want {
		if !have[strings.ToLower(strings.TrimSpace(w))] {
			return false
		}
	}
	return len(want) > 0
}

func describeWinFWRule(r winFirewallRule) string {
	aliases := cleanAliases(r.InterfaceAlias)
	if len(aliases) == 0 {
		aliases = []string{"none"}
	}
	enabled := strings.TrimSpace(r.Enabled)
	if enabled == "" {
		enabled = "True"
	}
	return fmt.Sprintf("enabled=%s aliases=%s", enabled, strings.Join(aliases, ","))
}

func psCommandSpec(script string) CommandSpec {
	prog, args := sysexec.PowerShellArgs(script)
	return CommandSpec{
		Program: prog,
		Args:    args,
		Display: script,
	}
}
