package tsapi

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lllujohn/tongle/internal/sysexec"
)

func boolPtr(v bool) *bool { return &v }

func TestParseNetcheckSample(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "netcheck_sample.json"))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := ParseNetcheck(raw)
	if err != nil {
		t.Fatalf("ParseNetcheck 失败：%v", err)
	}
	if !rep.UDP || !rep.IPv4 || !rep.IPv6 {
		t.Errorf("UDP/IPv4/IPv6 应均为 true：%+v", rep)
	}
	if rep.MappingVariesByDestIP == nil || !*rep.MappingVariesByDestIP {
		t.Errorf("MappingVariesByDestIP 应为 true：%v", rep.MappingVariesByDestIP)
	}
	if rep.CaptivePortal == nil || *rep.CaptivePortal {
		t.Errorf("CaptivePortal 应为 false：%v", rep.CaptivePortal)
	}
	if rep.PreferredDERP != 20 {
		t.Errorf("PreferredDERP = %d，期望 20", rep.PreferredDERP)
	}
	if rep.GlobalV4 != "203.0.113.10:41641" || rep.GlobalV6 != "[2001:db8::10]:41641" {
		t.Errorf("GlobalV4/V6 解析错误：%q / %q", rep.GlobalV4, rep.GlobalV6)
	}
	if got := rep.PortmapSummary(); got != "UPnP/PCP" {
		t.Errorf("PortmapSummary() = %q，期望 %q", got, "UPnP/PCP")
	}

	regions := rep.SortedRegions()
	// 55 的延迟为 0 应被过滤，剩 6 条
	if len(regions) != 6 {
		t.Fatalf("SortedRegions 长度 = %d，期望 6：%+v", len(regions), regions)
	}
	wantOrder := []struct {
		id     int
		code   string
		name   string
		rtt    int
		v4     int
		v6     int
		pref   bool
		custom bool
	}{
		{901, "d901", "自建中继 #901", 18, 18, 0, false, true},
		{20, "hkg", "中国香港", 34, 34, 30, true, false},
		{7, "tok", "东京", 68, 68, 61, false, false},
		{3, "sin", "新加坡", 92, 92, 0, false, false},
		{12, "ord", "芝加哥", 182, 0, 0, false, false},
		{1, "nyc", "纽约", 216, 216, 0, false, false},
	}
	for i, w := range wantOrder {
		got := regions[i]
		if got.RegionID != w.id || got.Code != w.code || got.Name != w.name ||
			got.RTTMS != w.rtt || got.V4MS != w.v4 || got.V6MS != w.v6 ||
			got.Preferred != w.pref || got.Custom != w.custom {
			t.Errorf("regions[%d] = %+v，期望 %+v", i, got, w)
		}
	}
}

func TestParseNetcheckErrorsAndRounding(t *testing.T) {
	if _, err := ParseNetcheck([]byte("# only comment\n")); err == nil {
		t.Error("缺少 JSON 对象时应返回错误")
	}
	if _, err := ParseNetcheck([]byte("{not json")); err == nil {
		t.Error("非法 JSON 时应返回错误")
	}

	rep, err := ParseNetcheck([]byte(`{"RegionLatency":{"28":300000,"2":500000,"7":1400000,"500":20000000,"1":20000000}}`))
	if err != nil {
		t.Fatalf("ParseNetcheck 失败：%v", err)
	}
	regions := rep.SortedRegions()
	if len(regions) != 5 {
		t.Fatalf("期望 5 条区域，得到 %d", len(regions))
	}
	// 0.3ms -> 1ms (id 28), 0.5ms -> 1ms (id 2), 1.4ms -> 1ms (id 7); 同延迟按 RegionID 升序
	if regions[0].RegionID != 2 || regions[0].RTTMS != 1 ||
		regions[1].RegionID != 7 || regions[1].RTTMS != 1 ||
		regions[2].RegionID != 28 || regions[2].RTTMS != 1 || regions[2].Code != "seo" || regions[2].Name != "首尔" {
		t.Errorf("毫秒取整或同延迟排序异常：%+v", regions[:3])
	}
	// 20ms: id 1 先于未知 id 500
	if regions[3].RegionID != 1 || regions[4].RegionID != 500 || regions[4].Code != "r500" || regions[4].Name != "DERP #500" || regions[4].Custom {
		t.Errorf("未知区域或排序异常：%+v", regions[3:])
	}
}

func TestDERPCatalogComplete(t *testing.T) {
	for id := 1; id <= 28; id++ {
		code, name, custom := lookupDERPRegion(id)
		if code == "" || name == "" || custom {
			t.Errorf("目录项 %d 异常：code=%q name=%q custom=%v", id, code, name, custom)
		}
		if _, ok := derpRegionCatalog[id]; !ok {
			t.Errorf("DERP 目录缺少区域 ID %d", id)
		}
	}
	if got := derpRegionCatalog[12]; got.code != "ord" || got.name != "芝加哥" {
		t.Errorf("region 12 = %+v，期望 ord/芝加哥", got)
	}
}

func TestPortmapSummary(t *testing.T) {
	var nilRep *NetcheckReport
	if got := nilRep.PortmapSummary(); got != "无" {
		t.Errorf("nil PortmapSummary = %q", got)
	}
	cases := []struct {
		name string
		rep  NetcheckReport
		want string
	}{
		{"all nil", NetcheckReport{}, "无"},
		{"all false", NetcheckReport{UPnP: boolPtr(false), PMP: boolPtr(false), PCP: boolPtr(false)}, "无"},
		{"all true", NetcheckReport{UPnP: boolPtr(true), PMP: boolPtr(true), PCP: boolPtr(true)}, "UPnP/PMP/PCP"},
		{"only pmp", NetcheckReport{PMP: boolPtr(true)}, "PMP"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.rep.PortmapSummary(); got != tc.want {
				t.Errorf("PortmapSummary = %q，期望 %q", got, tc.want)
			}
		})
	}
}

func TestRunNetcheck(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "netcheck_sample.json"))
	if err != nil {
		t.Fatal(err)
	}
	fk := sysexec.NewFake()
	fk.Set(string(raw), "tailscale", "netcheck", "--format=json")
	rep, err := RunNetcheck(context.Background(), fk, "tailscale", 4*time.Second)
	if err != nil {
		t.Fatalf("RunNetcheck 失败：%v", err)
	}
	if rep.PreferredDERP != 20 {
		t.Errorf("PreferredDERP = %d，期望 20", rep.PreferredDERP)
	}
	if len(fk.Calls) != 1 || fk.Calls[0] != "tailscale netcheck --format=json" {
		t.Errorf("调用参数异常：%v", fk.Calls)
	}

	fkBad := sysexec.NewFake()
	fkBad.Responses[sysexec.Key("tailscale", "netcheck", "--format=json")] = sysexec.Result{
		ExitCode: 1,
		Stderr:   []byte("backend not running"),
	}
	if _, err := RunNetcheck(context.Background(), fkBad, "tailscale", 0); err == nil {
		t.Error("无效输出应返回错误")
	}
}
