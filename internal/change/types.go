// Package change 提供 tongle 的事务化本机加固预览、JSON 快照保存与回滚引擎。
//
// 所有 PreviewAll 操作保持 100% 只读；所有 Apply 操作必须在执行第一条命令前
// 将 pending 快照原子落盘，并在中途失败时自动执行对应回滚命令。
package change

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lllujohn/tongle/internal/platform"
)

const (
	// ActionWinMeshPrivate 将 Windows 上的组网虚拟网卡从 Public 改为 Private。
	ActionWinMeshPrivate = "win-mesh-private"
	// ActionWinScopeStreamingFW 在 Windows 上创建仅绑定组网虚拟网卡的串流/远控放行规则。
	ActionWinScopeStreamingFW = "win-scope-streaming-firewall"
	// ActionLinuxUFWAllowMesh 在 Linux ufw 启用时仅为组网虚拟网卡放行串流/远控端口。
	ActionLinuxUFWAllowMesh = "linux-ufw-allow-mesh"
	// ActionMacOSPFMeshGuide 在 macOS 上提供应用防火墙状态预览与手动加固指引。
	ActionMacOSPFMeshGuide = "macos-pf-mesh-guide"
)

const (
	// StatusPending 表示快照已写入，即将开始执行变更命令。
	StatusPending = "pending"
	// StatusApplied 表示所有变更命令均已成功执行。
	StatusApplied = "applied"
	// StatusRolledBackOnError 表示执行中途失败，已尝试自动回滚。
	StatusRolledBackOnError = "rolled_back_on_error"
	// StatusRestored 表示快照已通过 Restore 成功回滚。
	StatusRestored = "restored"
)

const (
	streamingPortsTCP      = "3389,47984,47989,47990,48010"
	streamingPortsUDPWin   = "3389,47998-48000,48002,48010"
	streamingPortsUDPLinux = "3389,47998:48000,48002,48010"
	winFirewallRuleTCP     = "Tongle-Mesh-Allow-Streaming-TCP"
	winFirewallRuleUDP     = "Tongle-Mesh-Allow-Streaming-UDP"
)

var (
	streamingPortSliceTCP = []string{"3389", "47984", "47989", "47990", "48010"}
	streamingPortSliceUDP = []string{"3389", "47998-48000", "48002", "48010"}
)

// CommandSpec 描述一条可预览、可执行或可回滚的外部命令。
type CommandSpec struct {
	Program string   `json:"program"`
	Args    []string `json:"args,omitempty"`
	Display string   `json:"display"`
}

// ActionPlan 描述一项本机加固或配置调整计划。
type ActionPlan struct {
	ID            string            `json:"id"`
	Title         string            `json:"title"`
	Summary       string            `json:"summary"`
	OS            string            `json:"os"`
	Needed        bool              `json:"needed"`
	RequiresAdmin bool              `json:"requires_admin"`
	Before        map[string]string `json:"before,omitempty"`
	After         map[string]string `json:"after,omitempty"`
	ApplyCmds     []CommandSpec     `json:"apply_cmds,omitempty"`
	RollbackCmds  []CommandSpec     `json:"rollback_cmds,omitempty"`
	CLIApply      string            `json:"cli_apply,omitempty"`
	CLIRestore    string            `json:"cli_restore,omitempty"`
	ManualOnly    bool              `json:"manual_only"`
}

// Snapshot 记录一次变更执行前的状态及精确回滚命令。
type Snapshot struct {
	ID           string            `json:"id"`
	ActionID     string            `json:"action_id"`
	Title        string            `json:"title"`
	CreatedAt    time.Time         `json:"created_at"`
	OS           string            `json:"os"`
	Before       map[string]string `json:"before,omitempty"`
	AppliedCmds  []CommandSpec     `json:"applied_cmds,omitempty"`
	RollbackCmds []CommandSpec     `json:"rollback_cmds,omitempty"`
	Status       string            `json:"status"`
	Error        string            `json:"error,omitempty"`
	RestoredAt   *time.Time        `json:"restored_at,omitempty"`
}

// activeMeshInterfaces 筛选已启用的真实组网虚拟网卡，严格排除 Clash/mihomo/sing-box Fake-IP TUN。
func activeMeshInterfaces(ifaces []platform.Interface) []platform.Interface {
	seen := make(map[string]bool)
	var out []platform.Interface
	for _, it := range ifaces {
		if !it.Up {
			continue
		}
		if platform.IsFakeIPTUN(it) || !platform.IsMeshTunnel(it) || platform.DetectMesh(it) == platform.MeshNone {
			continue
		}
		name := strings.TrimSpace(it.Name)
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Index < out[j].Index
	})
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneCommandSpecs(in []CommandSpec) []CommandSpec {
	if len(in) == 0 {
		return nil
	}
	out := make([]CommandSpec, len(in))
	for i, c := range in {
		var args []string
		if len(c.Args) > 0 {
			args = make([]string, len(c.Args))
			copy(args, c.Args)
		}
		out[i] = CommandSpec{
			Program: c.Program,
			Args:    args,
			Display: c.Display,
		}
	}
	return out
}

// decodePSJSON 兼容 PowerShell ConvertTo-Json 在 0/1/N 条结果下的不同输出。
func decodePSJSON[T any](b []byte) ([]T, error) {
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return nil, nil
	}
	switch b[0] {
	case '[':
		var out []T
		if err := json.Unmarshal(b, &out); err != nil {
			return nil, fmt.Errorf("解析 PowerShell JSON 数组失败：%w", err)
		}
		return out, nil
	case '{':
		var one T
		if err := json.Unmarshal(b, &one); err != nil {
			return nil, fmt.Errorf("解析 PowerShell JSON 对象失败：%w", err)
		}
		return []T{one}, nil
	default:
		return nil, fmt.Errorf("PowerShell 输出不是有效的 JSON：%q", string(b))
	}
}

// psQuote 使用 PowerShell 单引号规则转义字符串。
func psQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func psStringArray(items []string) string {
	quoted := make([]string, len(items))
	for i, item := range items {
		quoted[i] = psQuote(item)
	}
	return "@(" + strings.Join(quoted, ",") + ")"
}

func hasControlChars(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}
