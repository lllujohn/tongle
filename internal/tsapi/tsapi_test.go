package tsapi

import (
	"context"
	"os"
	"testing"

	"github.com/lllujohn/tongle/internal/sysexec"
)

// 注意：status_running.json 是按真实结构手写的样例。T07 拿到真机输出（脱敏后）应补充为 testdata/real_*.json。
func TestParseStatusConn(t *testing.T) {
	b, err := os.ReadFile("testdata/status_running.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseStatus(b)
	if err != nil {
		t.Fatal(err)
	}
	if s.BackendState != "Running" || s.Self.Name() != "yuehan-mbp" {
		t.Fatalf("顶层字段解析错误：%+v", s)
	}
	want := map[string]ConnKind{
		"desktop-463i93p":   ConnRelay,
		"ipad":              ConnDirect,
		"iphone-15-pro-max": ConnIdle,
		"azure-pacific":     ConnOffline,
	}
	peers := s.Peers()
	if len(peers) != len(want) {
		t.Fatalf("设备数 %d，期望 %d", len(peers), len(want))
	}
	for i := 1; i < len(peers); i++ {
		if peers[i-1].Name() > peers[i].Name() {
			t.Error("Peers() 未排序")
		}
	}
	for _, p := range peers {
		if got := p.Conn(); got != want[p.Name()] {
			t.Errorf("%s: Conn() = %s，期望 %s", p.Name(), got, want[p.Name()])
		}
	}
}

func TestGetStatusNonZeroExit(t *testing.T) {
	f := sysexec.NewFake()
	f.Responses[sysexec.Key("tailscale", "status", "--json")] = sysexec.Result{
		Stdout: []byte(`{"BackendState":"Stopped","Peer":null}`), ExitCode: 1,
	}
	s, err := GetStatus(context.Background(), f, "tailscale")
	if err != nil || s.BackendState != "Stopped" {
		t.Fatalf("非 0 退出码但有 JSON 时应正常解析：%v %+v", err, s)
	}
}
