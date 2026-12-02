package redact

import "testing"

func TestString(t *testing.T) {
	cases := map[string]string{
		"网关 10.20.0.1":                       "网关 10.x.x.x",
		"对方 192.168.1.23":                    "对方 192.168.x.x",
		"公网 114.214.1.2:41641":               "公网 <公网IPv4>:41641",
		"Tailscale 100.101.1.2":              "Tailscale 100.x.x.x",
		"MagicDNS 100.100.100.100":           "MagicDNS 100.100.100.100",
		"fake-ip 198.18.0.1":                 "fake-ip 198.18.0.1",
		"MAC 40:73:4d:1b:0:2":                "MAC 40:73:4d:xx:xx:xx",
		"MAC 40-73-4D-1B-00-02":              "MAC 40-73-4d-xx-xx-xx",
		"v6 2001:da8:1:2::3/64":              "v6 <公网IPv6>/64",
		"ll fe80::1c2b:3cff:fe4d:5e6f%en0":   "ll fe80::x",
		"ts fd7a:115c:a1e0::1234":            "ts fd7a:115c:a1e0::x",
		"时间 20:30:15 版本 v0.1.0 本机 127.0.0.1": "时间 20:30:15 版本 v0.1.0 本机 127.0.0.1",
	}
	for in, want := range cases {
		if got := String(in); got != want {
			t.Errorf("String(%q) = %q，期望 %q", in, got, want)
		}
	}
}
