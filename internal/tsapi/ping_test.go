package tsapi

import (
	"context"
	"testing"
	"time"

	"github.com/lllujohn/tongle/internal/sysexec"
)

func TestDERPRegionName(t *testing.T) {
	if got := FormatDERP("hkg"); got != "中国香港 (hkg)" {
		t.Errorf("FormatDERP(hkg) = %q", got)
	}
	if got := DERPRegionName("derp901"); got != "自建中继(derp901)" {
		t.Errorf("DERPRegionName(derp901) = %q", got)
	}
	if got := DERPRegionName("xyz"); got != "xyz" {
		t.Errorf("未知代码应原样返回：%q", got)
	}
}

func TestParsePingVariants(t *testing.T) {
	// 1. 先 DERP 后打洞成功转为直连
	punch := `pong from desktop-463i93p (100.101.1.3) via DERP(hkg) in 68ms
pong from desktop-463i93p (100.101.1.3) via 10.20.5.6:41641 in 2ms
`
	r1 := ParsePing(punch)
	if r1.Kind != ConnDirect || r1.DirectAddr != "10.20.5.6:41641" || r1.RTT != 2*time.Millisecond || !r1.PunchedThrough {
		t.Fatalf("打洞转直连解析错误：%+v", r1)
	}

	// 2. 纯 DERP 中继
	relay := `pong from desktop-463i93p (100.101.1.3) via DERP(tok) in 85ms
pong from desktop-463i93p (100.101.1.3) via DERP(tok) in 82ms
`
	r2 := ParsePing(relay)
	if r2.Kind != ConnRelay || r2.Relay != "tok" || r2.RTT != 82*time.Millisecond || r2.PunchedThrough {
		t.Fatalf("纯 DERP 解析错误：%+v", r2)
	}

	// 3. IPv6 直连
	v6 := `pong from ipad (100.101.1.4) via [2001:da8:1:2::9]:41641 in 4ms`
	r3 := ParsePing(v6)
	if r3.Kind != ConnDirect || r3.DirectAddr != "[2001:da8:1:2::9]:41641" || r3.RTT != 4*time.Millisecond {
		t.Fatalf("IPv6 直连解析错误：%+v", r3)
	}

	// 4. 超时
	to := `timed out`
	r4 := ParsePing(to)
	if !r4.TimedOut || r4.Pongs != 0 {
		t.Fatalf("超时解析错误：%+v", r4)
	}

	// 5. RunPing 调用参数校验
	fk := sysexec.NewFake()
	fk.Set(v6, "tailscale", "ping", "--c", "3", "--timeout", "2s", "100.101.1.4")
	r5 := RunPing(context.Background(), fk, "tailscale", "100.101.1.4", 5*time.Second)
	if r5.Kind != ConnDirect || r5.DirectAddr != "[2001:da8:1:2::9]:41641" {
		t.Fatalf("RunPing 执行异常：%+v", r5)
	}
}
