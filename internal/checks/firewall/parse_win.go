package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/lllujohn/tongle/internal/sysexec"
)

// WinFirewallScript 在 Windows 上通过 PowerShell 只读获取网络连接类别、防火墙配置与入站放行规则。
const WinFirewallScript = `$out = @{};` +
	`try { $out.profiles = @(Get-NetConnectionProfile | Select-Object InterfaceAlias,InterfaceIndex,@{n='NetworkCategory';e={$_.NetworkCategory.ToString()}}) } catch { $out.profiles = @(); $out.profiles_err = $_.Exception.Message };` +
	`try { $out.fw_profiles = @(Get-NetFirewallProfile | Select-Object Name,@{n='Enabled';e={[bool]$_.Enabled}},@{n='DefaultInboundAction';e={$_.DefaultInboundAction.ToString()}}) } catch { $out.fw_profiles = @(); $out.fw_profiles_err = $_.Exception.Message };` +
	`try { $rules = @(); Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction Stop | ForEach-Object { $pf = $_ | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue; if ($pf) { $lps = @($pf.LocalPort | ForEach-Object { $_.ToString() }); if ($lps -contains '3389' -or $lps -contains 'Any' -or ($lps | Where-Object { $_ -match '^(4798[4-9]|4799[0-9]|4800[0-9]|48010)$' -or $_ -match '-' })) { $if = $_ | Get-NetFirewallInterfaceFilter -ErrorAction SilentlyContinue; $ifs = @(); if ($if -and $if.InterfaceAlias) { $ifs = @($if.InterfaceAlias | ForEach-Object { $_.ToString() }) }; $rules += [pscustomobject]@{ DisplayName = $_.DisplayName; Name = $_.Name; Profile = $_.Profile.ToString(); Protocol = $pf.Protocol.ToString(); LocalPort = $lps; InterfaceAlias = $ifs } } } }; $out.allow_rules = $rules } catch { $out.allow_rules = @(); $out.rules_err = $_.Exception.Message };` +
	`$out | ConvertTo-Json -Depth 5 -Compress`

// WinFirewallState 表示解析后的 Windows 防火墙快照。
type WinFirewallState struct {
	Profiles    []WinConnectionProfile
	FWProfiles  []WinFirewallProfile
	AllowRules  []WinAllowRule
	ProfilesErr string
	FWProfErr   string
	RulesErr    string
}

// WinConnectionProfile 对应 Get-NetConnectionProfile 的一条记录。
type WinConnectionProfile struct {
	InterfaceAlias  string `json:"InterfaceAlias"`
	InterfaceIndex  int    `json:"InterfaceIndex"`
	NetworkCategory string `json:"NetworkCategory"`
}

// WinFirewallProfile 对应 Get-NetFirewallProfile 的一条记录。
type WinFirewallProfile struct {
	Name                 string   `json:"Name"`
	Enabled              flexBool `json:"Enabled"`
	DefaultInboundAction string   `json:"DefaultInboundAction"`
}

// WinAllowRule 对应覆盖目标端口的入站允许规则。
type WinAllowRule struct {
	DisplayName    string      `json:"DisplayName"`
	Name           string      `json:"Name"`
	Profile        string      `json:"Profile"`
	Protocol       string      `json:"Protocol"`
	LocalPort      flexStrings `json:"LocalPort"`
	InterfaceAlias flexStrings `json:"InterfaceAlias"`
}

type rawWinFirewall struct {
	Profiles    json.RawMessage `json:"profiles"`
	FWProfiles  json.RawMessage `json:"fw_profiles"`
	AllowRules  json.RawMessage `json:"allow_rules"`
	ProfilesErr string          `json:"profiles_err"`
	FWProfErr   string          `json:"fw_profiles_err"`
	RulesErr    string          `json:"rules_err"`
}

// flexBool 兼容 JSON 中的 true/false、0/1 或 "True"/"Enabled" 等 PowerShell 序列化形态。
type flexBool bool

func (b *flexBool) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		*b = false
		return nil
	}
	var v bool
	if err := json.Unmarshal(data, &v); err == nil {
		*b = flexBool(v)
		return nil
	}
	var n int
	if err := json.Unmarshal(data, &n); err == nil {
		*b = flexBool(n != 0)
		return nil
	}
	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		switch strings.ToLower(strings.TrimSpace(str)) {
		case "true", "1", "enabled", "yes":
			*b = true
		default:
			*b = false
		}
		return nil
	}
	return fmt.Errorf("无法解析布尔值: %s", s)
}

// flexStrings 兼容 PowerShell ConvertTo-Json 在单元素时省略数组括号的情况。
type flexStrings []string

func (fs *flexStrings) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		*fs = nil
		return nil
	}
	if s[0] == '[' {
		var list []string
		if err := json.Unmarshal(data, &list); err != nil {
			return err
		}
		*fs = flexStrings(list)
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err != nil {
		return err
	}
	if strings.TrimSpace(single) == "" {
		*fs = nil
		return nil
	}
	*fs = flexStrings{single}
	return nil
}

func unmarshalOneOrMany[T any](raw json.RawMessage) ([]T, error) {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return nil, nil
	}
	if b[0] == '[' {
		var out []T
		if err := json.Unmarshal(b, &out); err != nil {
			return nil, err
		}
		return out, nil
	}
	var one T
	if err := json.Unmarshal(b, &one); err != nil {
		return nil, err
	}
	return []T{one}, nil
}

// ParseWinFirewall 解析 WinFirewallScript 输出的 JSON（兼容单对象与数组以及 UTF-8 BOM）。
func ParseWinFirewall(data []byte) (*WinFirewallState, error) {
	clean := bytes.TrimSpace(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}))
	if len(clean) == 0 {
		return nil, errors.New("Windows 防火墙查询输出为空")
	}
	var raw rawWinFirewall
	if err := json.Unmarshal(clean, &raw); err != nil {
		return nil, fmt.Errorf("解析 Windows 防火墙 JSON 失败：%w", err)
	}
	profiles, err := unmarshalOneOrMany[WinConnectionProfile](raw.Profiles)
	if err != nil {
		return nil, fmt.Errorf("解析网络连接类别失败：%w", err)
	}
	fwProfiles, err := unmarshalOneOrMany[WinFirewallProfile](raw.FWProfiles)
	if err != nil {
		return nil, fmt.Errorf("解析防火墙配置失败：%w", err)
	}
	rules, err := unmarshalOneOrMany[WinAllowRule](raw.AllowRules)
	if err != nil {
		return nil, fmt.Errorf("解析防火墙入站规则失败：%w", err)
	}
	return &WinFirewallState{
		Profiles:    profiles,
		FWProfiles:  fwProfiles,
		AllowRules:  rules,
		ProfilesErr: strings.TrimSpace(raw.ProfilesErr),
		FWProfErr:   strings.TrimSpace(raw.FWProfErr),
		RulesErr:    strings.TrimSpace(raw.RulesErr),
	}, nil
}

func collectWinFirewall(ctx context.Context, r sysexec.Runner) (*WinFirewallState, bool, string) {
	res, err := sysexec.PowerShell(ctx, r, WinFirewallScript)
	if err != nil {
		if errors.Is(err, sysexec.ErrNotFound) {
			return nil, true, "未找到 powershell.exe，无法读取 Windows 防火墙状态"
		}
		return nil, true, err.Error()
	}
	st, perr := ParseWinFirewall(res.Stdout)
	if perr != nil {
		msg := strings.TrimSpace(string(res.Stderr))
		if msg == "" {
			msg = perr.Error()
		}
		return nil, true, msg
	}
	if len(st.Profiles) == 0 && len(st.FWProfiles) == 0 && (st.ProfilesErr != "" || st.FWProfErr != "") {
		parts := nonEmpty(st.ProfilesErr, st.FWProfErr, st.RulesErr)
		return st, true, strings.Join(parts, "; ")
	}
	if st.RulesErr != "" {
		// 仍返回 Profiles/FWProfiles 供冲突分析，同时标注规则读取受限。
		return st, true, st.RulesErr
	}
	return st, false, ""
}

func ruleAppliesToProfile(ruleProfile, category string) bool {
	rp := strings.ToLower(strings.TrimSpace(ruleProfile))
	cat := strings.ToLower(strings.TrimSpace(category))
	if rp == "" || strings.Contains(rp, "any") || rp == "0" {
		return true
	}
	if cat == "" {
		return strings.Contains(rp, "public")
	}
	return strings.Contains(rp, cat)
}

func ruleInterfaceIsUnrestricted(aliases []string) bool {
	if len(aliases) == 0 {
		return true
	}
	for _, a := range aliases {
		low := strings.ToLower(strings.TrimSpace(a))
		if low == "" || low == "any" {
			return true
		}
	}
	return false
}

func ruleCoversAnyPort(r WinAllowRule, hostPorts []int) bool {
	proto := strings.ToUpper(strings.TrimSpace(r.Protocol))
	if proto != "" && proto != "TCP" && proto != "ANY" && proto != "6" {
		return false
	}
	for _, spec := range r.LocalPort {
		s := strings.TrimSpace(spec)
		if strings.EqualFold(s, "Any") {
			return true
		}
		if strings.Contains(s, "-") {
			parts := strings.SplitN(s, "-", 2)
			lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err1 == nil && err2 == nil {
				for _, p := range hostPorts {
					if p >= lo && p <= hi {
						return true
					}
				}
			}
			continue
		}
		if pVal, err := strconv.Atoi(s); err == nil {
			for _, p := range hostPorts {
				if p == pVal {
					return true
				}
			}
		}
	}
	return false
}

func nonEmpty(items ...string) []string {
	var out []string
	for _, s := range items {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
