package peer

import (
	"fmt"
	"strings"
)

// profileSpec 描述一个端口预设。label 用于报告和错误提示。
type profileSpec struct {
	ports []int
	label string
}

// profileSpecs 是内置的远控 / 串流协议栈端口预设。
// default 单独处理，保证始终与 DefaultPorts 保持一致。
var profileSpecs = map[string]profileSpec{
	"moonlight": {
		ports: []int{47984, 47989, 47990, 48010},
		label: "Moonlight / Sunshine 游戏串流",
	},
	"sunshine": {
		ports: []int{47984, 47989, 47990, 48010},
		label: "Moonlight / Sunshine 游戏串流",
	},
	"rdp": {
		ports: []int{3389},
		label: "Windows 远程桌面 (RDP)",
	},
	"rustdesk": {
		ports: []int{21115, 21116, 21117, 21118, 21119},
		label: "RustDesk 远控",
	},
	"parsec": {
		ports: []int{5900, 27036},
		label: "桌面共享 / Steam 串流",
	},
	"ssh": {
		ports: []int{22, 445, 5900},
		label: "SSH / 开发联调",
	},
}

var supportedProfiles = []string{"default", "moonlight", "rdp", "rustdesk", "parsec", "ssh"}

// SupportedProfiles 返回可选的预设名（按固定顺序）。
func SupportedProfiles() []string {
	return append([]string(nil), supportedProfiles...)
}

// ResolveProfilePorts 把预设名解析成端口列表和展示名。
// 预设名大小写不敏感，首尾空白会被忽略；空字符串等同于 default。
func ResolveProfilePorts(profile string) (ports []int, label string, err error) {
	name := strings.ToLower(strings.TrimSpace(profile))
	if name == "" || name == "default" {
		return append([]int(nil), DefaultPorts...), "默认常用服务 (RDP/SSH/SMB/VNC)", nil
	}
	spec, ok := profileSpecs[name]
	if !ok {
		return nil, "", fmt.Errorf("未知的预设 %q，可选预设：%s",
			strings.TrimSpace(profile), strings.Join(supportedProfiles, ", "))
	}
	return append([]int(nil), spec.ports...), spec.label, nil
}
