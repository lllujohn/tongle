package redact

import (
	"encoding/json"
	"testing"
)

func TestString(t *testing.T) {
	cases := map[string]string{
		"网关 10.20.0.1":                           "网关 10.x.x.x",
		"本机 10.20.3.4/22":                        "本机 10.x.x.x/22",
		"对方 192.168.1.23":                        "对方 192.168.x.x",
		"公网 114.214.1.2:41641":                   "公网 <公网IPv4>:41641",
		"Tailscale 100.101.1.2":                  "Tailscale 100.x.x.x",
		"MagicDNS 100.100.100.100":               "MagicDNS 100.100.100.100",
		"fake-ip 198.18.0.1":                     "fake-ip 198.18.0.1",
		"MAC 40:73:4d:1b:0:2":                    "MAC 40:73:4d:xx:xx:xx",
		"MAC 40-73-4D-1B-00-02":                  "MAC 40-73-4d-xx-xx-xx",
		"v6 2001:da8:1:2::3/64":                  "v6 <公网IPv6>/64",
		"ll fe80::1c2b:3cff:fe4d:5e6f%en0":       "ll fe80::x",
		"ts fd7a:115c:a1e0::1234":                "ts fd7a:115c:a1e0::x",
		"时间 20:30:15 版本 v0.1.0 本机 127.0.0.1":     "时间 20:30:15 版本 v0.1.0 本机 127.0.0.1",
		"DNS [2400:3200::1]:53 [2402:4e00::]:53": "DNS [2400:3200::1]:53 [2402:4e00::]:53",
		"域名 yuehan-mbp.tail9988.ts.net.":         "域名 <设备>.<tailnet>.ts.net.",
		"后缀 tail9988.ts.net":                     "后缀 <tailnet>.ts.net",
		"路径 /Users/yuehan/Desktop/tongle":        "路径 /Users/<user>/Desktop/tongle",
		"共享 /Users/Shared/data":                  "共享 /Users/Shared/data",
		"linux /home/alice/code":                 "linux /home/<user>/code",
		`win C:\Users\yuehan\Desktop`:            `win C:\Users\<user>\Desktop`,
	}
	for in, want := range cases {
		got := String(in)
		if got != want {
			t.Errorf("String(%q) = %q，期望 %q", in, got, want)
		}
		if got2 := String(got); got2 != got {
			t.Errorf("String 不幂等：%q -> %q -> %q", in, got, got2)
		}
	}
}

func TestPreserveClashConfigAndWhitelist(t *testing.T) {
	cfg := `tun:
  route-exclude-address:
    - 100.64.0.0/10
    - fd7a:115c:a1e0::/48
dns:
  fake-ip-filter:
    - "+.ts.net"
    - "*.ts.net"
route: 64.0.0.0/2 198.18.0.0/15 0.0.0.0/0 0.0.0.0/1 128.0.0.0/1`
	got := String(cfg)
	if got != cfg {
		t.Fatalf("配置片段不应被破坏：\n实际：\n%s\n期望：\n%s", got, cfg)
	}
}

func TestRedactorHostnamesAndJSONValidity(t *testing.T) {
	payload := map[string]any{
		"host":   "约翰的-MacBook-Pro",
		"peer":   "desktop-463i93p.yak-bebop.ts.net.",
		"win":    `C:\Users\yuehan\test\tongle.exe`,
		"mac":    "40:73:4d:1b:00:02",
		"ip":     "10.20.3.4/22",
		"v6":     "2001:da8:1:2::3/64",
		"keep":   "mac localhost",
		"public": "114.214.1.2:41641",
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	r := New("约翰的-MacBook-Pro", "mac", "pc")
	redacted := r.Bytes(raw)

	var decoded map[string]string
	if err := json.Unmarshal(redacted, &decoded); err != nil {
		t.Fatalf("脱敏后 JSON 无法解析：%v\n%s", err, redacted)
	}
	if decoded["host"] != "<主机名>" {
		t.Errorf("host = %q，期望 <主机名>", decoded["host"])
	}
	if decoded["peer"] != "<设备>.<tailnet>.ts.net." {
		t.Errorf("peer = %q", decoded["peer"])
	}
	if decoded["win"] != `C:\Users\<user>\test\tongle.exe` {
		t.Errorf("win = %q", decoded["win"])
	}
	if decoded["keep"] != "mac localhost" {
		t.Errorf("短词/通用词不应被替换：%q", decoded["keep"])
	}
	var decoded2 map[string]string
	redacted2 := r.Bytes(redacted)
	if err := json.Unmarshal(redacted2, &decoded2); err != nil {
		t.Fatalf("二次脱敏后 JSON 无法解析：%v\n%s", err, redacted2)
	}
	if decoded2["win"] != decoded["win"] {
		t.Errorf("JSON 脱敏二次执行异常：%q vs %q", decoded2["win"], decoded["win"])
	}
	if string(redacted2) != string(redacted) {
		t.Errorf("Redactor.Bytes 不幂等：\n%s\nvs\n%s", redacted2, redacted)
	}
}
