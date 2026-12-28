package change

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/lllujohn/tongle/internal/netx"
	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/sysexec"
)

const macSocketFilterFW = "/usr/libexec/ApplicationFirewall/socketfilterfw"

func planDarwin(ctx context.Context, ifaces []platform.Interface, exec sysexec.Runner) ([]ActionPlan, error) {
	fwState, fwRaw, err := readMacFWState(ctx, exec, "--getglobalstate", parseMacGlobalState)
	if err != nil {
		return nil, err
	}
	stealthState, stealthRaw, err := readMacFWState(ctx, exec, "--getstealthmode", parseMacStealthState)
	if err != nil {
		return nil, err
	}

	mesh := activeMeshInterfaces(ifaces)
	var meshNames []string
	var meshAddrs []string
	for _, it := range mesh {
		meshNames = append(meshNames, it.Name)
		for _, p := range it.Addrs {
			a := p.Addr().Unmap()
			if netx.Classify(a) == netx.ClassFakeIP || netx.Classify(a) == netx.ClassLoopback || netx.Classify(a) == netx.ClassInvalid {
				continue
			}
			meshAddrs = append(meshAddrs, fmt.Sprintf("%s=%s", it.Name, a))
		}
	}

	before := map[string]string{
		"application_firewall": fwState,
		"stealth_mode":         stealthState,
		"mesh_interfaces":      "none",
	}
	if fwRaw != "" {
		before["application_firewall_raw"] = fwRaw
	}
	if stealthRaw != "" {
		before["stealth_mode_raw"] = stealthRaw
	}
	if len(meshNames) > 0 {
		before["mesh_interfaces"] = strings.Join(meshNames, ", ")
	}
	if len(meshAddrs) > 0 {
		before["mesh_addrs"] = strings.Join(meshAddrs, ", ")
	}

	meshSummary := "未检测到已启用的组网虚拟网卡（已排除 Clash/mihomo/sing-box Fake-IP TUN）"
	if len(meshNames) > 0 {
		meshSummary = "检测到组网虚拟网卡：" + strings.Join(meshNames, "、")
	}

	summary := fmt.Sprintf(
		"当前应用防火墙：%s；隐身模式：%s。%s。macOS 暂不自动修改 pf 防火墙规则，以免影响系统连接或代理软件；请按以下步骤手动检查：\n1. 打开「系统设置 → 网络 → 防火墙 → 选项」，按需管理 Sunshine、屏幕共享或远程登录（SSH）的入站放行，不要在公共 Wi-Fi 下长期关闭防火墙。\n2. 在 Moonlight / 远程桌面客户端中优先填写组网虚拟地址（例如 Tailscale `100.64.0.0/10` 网段），不要把 Sunshine 端口（47984、47989、47990、48010）直接映射到公网。\n3. 若已开启隐身模式且组网探测异常，可在防火墙选项中按需排查。",
		macStateLabel(fwState),
		macStateLabel(stealthState),
		meshSummary,
	)

	plan := ActionPlan{
		ID:            ActionMacOSPFMeshGuide,
		Title:         "macOS 应用防火墙状态与组网手动加固指引",
		Summary:       summary,
		OS:            "darwin",
		Needed:        len(meshNames) > 0,
		RequiresAdmin: false,
		Before:        before,
		After: map[string]string{
			"manual_guide": "系统设置 → 网络 → 防火墙；Sunshine / 远程登录仅通过组网地址访问",
		},
		ManualOnly: true,
	}
	return []ActionPlan{plan}, nil
}

func readMacFWState(ctx context.Context, exec sysexec.Runner, flag string, parse func(string) string) (state, raw string, err error) {
	res, rerr := exec.Run(ctx, macSocketFilterFW, flag)
	if ctx.Err() != nil {
		return "", "", ctx.Err()
	}
	if rerr != nil {
		if errors.Is(rerr, sysexec.ErrNotFound) {
			return "unknown", "命令不存在", nil
		}
		return "unknown", rerr.Error(), nil
	}
	raw = strings.TrimSpace(string(res.Stdout))
	if !res.OK() {
		if raw == "" {
			raw = strings.TrimSpace(string(res.Stderr))
		}
		return "unknown", raw, nil
	}
	return parse(raw), raw, nil
}

func parseMacGlobalState(out string) string {
	low := strings.ToLower(strings.TrimSpace(out))
	switch {
	case strings.Contains(low, "block all incoming") || strings.Contains(low, "state = 2"):
		return "block_all"
	case strings.Contains(low, "disabled") || strings.Contains(low, "state = 0"):
		return "disabled"
	case strings.Contains(low, "enabled") || strings.Contains(low, "state = 1"):
		return "enabled"
	default:
		return "unknown"
	}
}

func parseMacStealthState(out string) string {
	low := strings.ToLower(strings.TrimSpace(out))
	switch {
	case strings.Contains(low, "disabled") || strings.Contains(low, "off"):
		return "disabled"
	case strings.Contains(low, "enabled") || strings.Contains(low, "on"):
		return "enabled"
	default:
		return "unknown"
	}
}

func macStateLabel(s string) string {
	switch s {
	case "enabled":
		return "已开启"
	case "disabled":
		return "已关闭"
	case "block_all":
		return "已开启（阻止所有传入连接）"
	default:
		return "未知"
	}
}
