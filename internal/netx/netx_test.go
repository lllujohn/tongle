package netx

import (
	"net/netip"
	"testing"
)

func TestParseMAC(t *testing.T) {
	want := "40:73:4d:1b:00:02"
	for _, in := range []string{
		"40:73:4d:1b:0:2", // macOS arp 的真实输出（用户实测，网关代答时对方 MAC = 网关 MAC）
		"40-73-4D-1B-00-02",
		"4073.4d1b.0002",
		"40734D1B0002",
		" 40:73:4d:1b:00:02 ",
	} {
		hw, err := ParseMAC(in)
		if err != nil {
			t.Fatalf("ParseMAC(%q) 出错：%v", in, err)
		}
		if hw.String() != want {
			t.Errorf("ParseMAC(%q) = %s，期望 %s", in, hw, want)
		}
	}
	for _, bad := range []string{"", "(incomplete)", "40:73:4d:1b:0", "zz:73:4d:1b:00:02", "40:73:4d:1b:000:2"} {
		if _, err := ParseMAC(bad); err == nil {
			t.Errorf("ParseMAC(%q) 应该报错", bad)
		}
	}
}

func TestUsableMAC(t *testing.T) {
	z, _ := ParseMAC("00-00-00-00-00-00")
	b, _ := ParseMAC("ff:ff:ff:ff:ff:ff")
	ok, _ := ParseMAC("40:73:4d:1b:0:2")
	if IsUsableMAC(z) || IsUsableMAC(b) || !IsUsableMAC(ok) {
		t.Fatal("IsUsableMAC 判断错误")
	}
}

func TestClassify(t *testing.T) {
	cases := map[string]Class{
		"127.0.0.1":                ClassLoopback,
		"169.254.1.1":              ClassLinkLocal,
		"fe80::1":                  ClassLinkLocal,
		"10.20.3.4":                ClassPrivate,
		"172.20.0.1":               ClassPrivate,
		"192.168.1.1":              ClassPrivate,
		"100.101.102.103":          ClassCGNAT,
		"198.18.0.1":               ClassFakeIP,
		"8.8.8.8":                  ClassPublic,
		"2001:da8::1":              ClassPublic,
		"fd7a:115c:a1e0::1":        ClassULA,
		"::ffff:192.168.1.1":       ClassPrivate,
		"224.0.0.1":                ClassOther,
		"fd00::1":                  ClassULA,
		"2408:8000:1234:5678::abc": ClassPublic,
	}
	for s, want := range cases {
		if got := Classify(netip.MustParseAddr(s)); got != want {
			t.Errorf("Classify(%s) = %s，期望 %s", s, got, want)
		}
	}
}

func TestSameSubnet(t *testing.T) {
	p := netip.MustParsePrefix("10.20.3.4/22")
	if !SameSubnet(p, netip.MustParseAddr("10.20.1.9")) {
		t.Error("10.20.1.9 应与 10.20.3.4/22 同网段")
	}
	if SameSubnet(p, netip.MustParseAddr("10.20.8.1")) {
		t.Error("10.20.8.1 不应与 10.20.3.4/22 同网段")
	}
}
