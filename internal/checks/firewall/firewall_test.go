package firewall

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/sysexec"
)

func readFixture(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", rel))
	if err != nil {
		t.Fatalf("读取 fixture %s 失败: %v", rel, err)
	}
	return b
}

func indexFindings(fs []finding.Finding) map[string]finding.Finding {
	m := make(map[string]finding.Finding, len(fs))
	for _, f := range fs {
		m[f.ID] = f
	}
	return m
}

func evidenceMap(f finding.Finding) map[string]string {
	m := make(map[string]string, len(f.Evidence))
	for _, e := range f.Evidence {
		m[e.Key] = e.Value
	}
	return m
}

func TestParseAndAnalyzeWindowsMeshPublic(t *testing.T) {
	raw := readFixture(t, "windows/mesh_public.json")
	st, err := ParseWinFirewall(raw)
	if err != nil {
		t.Fatalf("ParseWinFirewall 失败: %v", err)
	}
	ifaces := []platform.Interface{
		{Name: "Tailscale", Index: 18, Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("100.100.1.2/32")}},
		{Name: "WLAN", Index: 12, Up: true, Kind: platform.KindWiFi, Addrs: []netip.Prefix{netip.MustParsePrefix("10.20.3.4/22")}},
	}

	// 有本地宿主端口监听 -> Fail
	gotFail := indexFindings(Analyze(Facts{
		OS:        "windows",
		Ifaces:    ifaces,
		OpenPorts: map[int]bool{3389: true, 48010: true},
		Win:       st,
	}))
	f, ok := gotFail["firewall.mesh_public_profile"]
	if !ok || f.Severity != finding.Fail {
		t.Fatalf("预期 firewall.mesh_public_profile(Fail)，实际: %+v", gotFail)
	}
	if !strings.Contains(strings.Join(f.Fix, "\n"), "tongle fix preview") {
		t.Errorf("Fix 应包含 tongle fix preview: %v", f.Fix)
	}
	ev := evidenceMap(f)
	if ev["mesh_iface"] != "Tailscale" || ev["category"] != "Public" || !strings.Contains(ev["host_ports"], "3389") {
		t.Errorf("evidence 不完整: %+v", ev)
	}

	// 无本地宿主端口监听 -> Warn
	gotWarn := indexFindings(Analyze(Facts{
		OS:        "windows",
		Ifaces:    ifaces,
		OpenPorts: map[int]bool{},
		Win:       st,
	}))
	fw, ok := gotWarn["firewall.mesh_public_profile"]
	if !ok || fw.Severity != finding.Warn {
		t.Fatalf("无宿主监听时预期 Warn，实际: %+v", gotWarn)
	}
	if len(fw.Fix) == 0 || !strings.Contains(strings.Join(fw.Fix, "\n"), "tongle fix preview") {
		t.Errorf("Warn 应含 Fix 且提到 tongle fix preview: %v", fw.Fix)
	}
}

func TestParseWindowsSingleObjectAndHostExposed(t *testing.T) {
	// 带 UTF-8 BOM 的单对象 JSON
	raw := append([]byte{0xEF, 0xBB, 0xBF}, readFixture(t, "windows/single_object_exposed.json")...)
	st, err := ParseWinFirewall(raw)
	if err != nil {
		t.Fatalf("单对象 JSON 解析失败: %v", err)
	}
	if len(st.Profiles) != 1 || len(st.FWProfiles) != 1 || len(st.AllowRules) != 1 {
		t.Fatalf("预期各 1 条记录，实际: %+v", st)
	}
	if !bool(st.FWProfiles[0].Enabled) {
		t.Fatalf("Enabled 字符串 \"True\" 应解析为 true")
	}

	ifaces := []platform.Interface{
		{Name: "WLAN", Index: 12, Up: true, Kind: platform.KindWiFi, Addrs: []netip.Prefix{netip.MustParsePrefix("10.20.3.4/22")}},
	}
	got := indexFindings(Analyze(Facts{
		OS:        "windows",
		Ifaces:    ifaces,
		OpenPorts: map[int]bool{47989: true, 48010: true},
		Win:       st,
	}))
	exp, ok := got["firewall.host_exposed_public"]
	if !ok || exp.Severity != finding.Warn {
		t.Fatalf("预期 firewall.host_exposed_public(Warn)，实际: %+v", got)
	}
	if len(exp.Fix) == 0 {
		t.Errorf("host_exposed_public 必须包含 Fix")
	}
	if evidenceMap(exp)["rule"] != "Sunshine TCP" {
		t.Errorf("evidence 应记录命中规则名: %+v", exp.Evidence)
	}
}

func TestParseWindowsMeshPrivateOK(t *testing.T) {
	st, err := ParseWinFirewall(readFixture(t, "windows/mesh_private_ok.json"))
	if err != nil {
		t.Fatalf("ParseWinFirewall 失败: %v", err)
	}
	ifaces := []platform.Interface{
		{Name: "Tailscale", Index: 18, Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("100.100.1.2/32")}},
		{Name: "WLAN", Index: 12, Up: true, Kind: platform.KindWiFi, Addrs: []netip.Prefix{netip.MustParsePrefix("10.20.3.4/22")}},
	}
	got := indexFindings(Analyze(Facts{
		OS:        "windows",
		Ifaces:    ifaces,
		OpenPorts: map[int]bool{47989: true, 48010: true},
		Win:       st,
	}))
	if okF, ok := got["firewall.inbound_ok"]; !ok || okF.Severity != finding.OK {
		t.Fatalf("预期 firewall.inbound_ok(OK)，实际: %+v", got)
	}
	if _, bad := got["firewall.mesh_public_profile"]; bad {
		t.Errorf("Private 组网网卡不应触发 mesh_public_profile")
	}
	if _, bad := got["firewall.host_exposed_public"]; bad {
		t.Errorf("已有组网保护且规则绑定组网网卡时不应触发 host_exposed_public")
	}
}

func TestWindowsRunDisabledFirewallWithoutMesh(t *testing.T) {
	const disabledJSON = `{"profiles":[{"InterfaceAlias":"Ethernet","InterfaceIndex":4,"NetworkCategory":"Public"}],"fw_profiles":[{"Name":"Public","Enabled":false,"DefaultInboundAction":"Block"}],"allow_rules":[]}`
	fakeExec := sysexec.NewFake()
	fakeExec.SetPowerShell(disabledJSON, WinFirewallScript)

	chk := &Check{
		goos: "windows",
		probeLocal: func(context.Context, []int) map[int]bool {
			return map[int]bool{3389: true}
		},
	}
	env := &engine.Env{
		Platform: &platform.Fake{
			Ifaces: []platform.Interface{
				{Name: "Ethernet", Index: 4, Up: true, Kind: platform.KindEthernet, Addrs: []netip.Prefix{netip.MustParsePrefix("10.20.3.9/24")}},
			},
		},
		Exec: fakeExec,
	}
	got := indexFindings(chk.Run(context.Background(), env))
	if f, ok := got["firewall.host_exposed_public"]; !ok || f.Severity != finding.Warn {
		t.Fatalf("防火墙关闭且 RDP 监听时应报 host_exposed_public(Warn)，实际: %+v", got)
	}
}

func TestParseAndRunDarwinFirewall(t *testing.T) {
	enabled, state, blockAll, err := ParseDarwinGlobalState(readFixture(t, "darwin/state_block_all.txt"))
	if err != nil || !enabled || state != 2 || !blockAll {
		t.Fatalf("state_block_all 解析异常: %v %d %v %v", enabled, state, blockAll, err)
	}
	stealthOn, err := ParseDarwinStealthMode(readFixture(t, "darwin/stealth_on.txt"))
	if err != nil || !stealthOn {
		t.Fatalf("stealth_on 解析异常: %v %v", stealthOn, err)
	}
	stealthOff, err := ParseDarwinStealthMode(readFixture(t, "darwin/stealth_off.txt"))
	if err != nil || stealthOff {
		t.Fatalf("stealth_off 解析异常: %v %v", stealthOff, err)
	}

	// Block all incoming + host port -> Warn
	fakeExecBlock := sysexec.NewFake()
	fakeExecBlock.Set(string(readFixture(t, "darwin/state_block_all.txt")), socketFilterFWPath, "--getglobalstate")
	fakeExecBlock.Set(string(readFixture(t, "darwin/stealth_on.txt")), socketFilterFWPath, "--getstealthmode")

	chk := &Check{
		goos: "darwin",
		probeLocal: func(context.Context, []int) map[int]bool {
			return map[int]bool{5900: true}
		},
	}
	gotWarn := indexFindings(chk.Run(context.Background(), &engine.Env{Platform: &platform.Fake{}, Exec: fakeExecBlock}))
	f, ok := gotWarn["firewall.macos_stealth_notice"]
	if !ok || f.Severity != finding.Warn || len(f.Fix) == 0 {
		t.Fatalf("State=2 且开启 VNC 时应报 macos_stealth_notice(Warn) 并附 Fix，实际: %+v", gotWarn)
	}

	// Normal enabled + stealth on + host port -> Info + inbound_ok
	fakeExecStealth := sysexec.NewFake()
	fakeExecStealth.Set(string(readFixture(t, "darwin/state_enabled.txt")), socketFilterFWPath, "--getglobalstate")
	fakeExecStealth.Set(string(readFixture(t, "darwin/stealth_on.txt")), socketFilterFWPath, "--getstealthmode")
	gotInfo := indexFindings(chk.Run(context.Background(), &engine.Env{Platform: &platform.Fake{}, Exec: fakeExecStealth}))
	fi, ok := gotInfo["firewall.macos_stealth_notice"]
	if !ok || fi.Severity != finding.Info {
		t.Fatalf("仅隐身模式开启时应报 Info，实际: %+v", gotInfo)
	}
	if _, ok := gotInfo["firewall.inbound_ok"]; !ok {
		t.Errorf("仅隐身模式无阻止所有传入时也应给出 inbound_ok")
	}
}

func TestParseAndRunLinuxFirewall(t *testing.T) {
	active, allowIfs, limited, reason := ParseUFWStatus(readFixture(t, "linux/ufw_active_mesh.txt"), nil, 0)
	if !active || limited || reason != "" || len(allowIfs) != 1 || allowIfs[0] != "tailscale0" {
		t.Fatalf("ufw_active_mesh 解析异常: active=%v ifs=%v limited=%v reason=%q", active, allowIfs, limited, reason)
	}
	sysMap := ParseSystemctlIsActive(readFixture(t, "linux/systemctl_ufw_active.txt"), []string{"ufw", "firewalld", "nftables"})
	if !sysMap["ufw"] || sysMap["firewalld"] || sysMap["nftables"] {
		t.Fatalf("systemctl 解析异常: %+v", sysMap)
	}

	// ufw active without mesh rule -> Warn with ufw allow in on <mesh_iface>
	fakeNoMesh := sysexec.NewFake()
	fakeNoMesh.Set(string(readFixture(t, "linux/ufw_active_nomesh.txt")), "ufw", "status")
	fakeNoMesh.Set(string(readFixture(t, "linux/systemctl_ufw_active.txt")), "systemctl", "is-active", "ufw", "firewalld", "nftables")
	chk := &Check{
		goos: "linux",
		probeLocal: func(context.Context, []int) map[int]bool {
			return map[int]bool{48010: true}
		},
	}
	env := &engine.Env{
		Platform: &platform.Fake{
			Ifaces: []platform.Interface{
				{Name: "et_home", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("10.144.144.2/24")}},
			},
		},
		Exec: fakeNoMesh,
	}
	gotWarn := indexFindings(chk.Run(context.Background(), env))
	lw, ok := gotWarn["firewall.linux_active_notice"]
	if !ok || lw.Severity != finding.Warn {
		t.Fatalf("预期 firewall.linux_active_notice(Warn)，实际: %+v", gotWarn)
	}
	if !strings.Contains(strings.Join(lw.Fix, "\n"), "ufw allow in on et_home") {
		t.Errorf("Fix 应提示 ufw allow in on et_home: %v", lw.Fix)
	}

	// ufw active WITH mesh rule -> Info
	fakeWithMesh := sysexec.NewFake()
	fakeWithMesh.Set(string(readFixture(t, "linux/ufw_active_mesh.txt")), "ufw", "status")
	envTS := &engine.Env{
		Platform: &platform.Fake{
			Ifaces: []platform.Interface{
				{Name: "tailscale0", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("100.88.1.2/32")}},
			},
		},
		Exec: fakeWithMesh,
	}
	gotInfo := indexFindings(chk.Run(context.Background(), envTS))
	li, ok := gotInfo["firewall.linux_active_notice"]
	if !ok || li.Severity != finding.Info {
		t.Fatalf("已有 tailscale0 放行规则时应报 Info，实际: %+v", gotInfo)
	}
}

func TestInspectLimitedPermissionOrMissing(t *testing.T) {
	// Linux ufw requires root, no other tools found -> inspect_limited
	fake := sysexec.NewFake()
	fake.Responses[sysexec.Key("ufw", "status")] = sysexec.Result{
		Stderr:   []byte("ERROR: You need to be root to run this script\n"),
		ExitCode: 1,
	}
	chk := &Check{
		goos: "linux",
		probeLocal: func(context.Context, []int) map[int]bool {
			return nil
		},
	}
	got := indexFindings(chk.Run(context.Background(), &engine.Env{Platform: &platform.Fake{}, Exec: fake}))
	lim, ok := got["firewall.inspect_limited"]
	if !ok || lim.Severity != finding.Info {
		t.Fatalf("权限不足时应报 firewall.inspect_limited(Info)，实际: %+v", got)
	}
	if _, hasOK := got["firewall.inbound_ok"]; hasOK {
		t.Errorf("受限时不应报 firewall.inbound_ok")
	}

	// All commands missing on darwin
	chkDarwin := &Check{
		goos:       "darwin",
		probeLocal: func(context.Context, []int) map[int]bool { return nil },
	}
	gotMiss := indexFindings(chkDarwin.Run(context.Background(), &engine.Env{Platform: &platform.Fake{}, Exec: sysexec.NewFake()}))
	if lim, ok := gotMiss["firewall.inspect_limited"]; !ok || lim.Severity != finding.Info {
		t.Fatalf("命令缺失时应报 firewall.inspect_limited(Info)，实际: %+v", gotMiss)
	}
}
