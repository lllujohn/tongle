package tsapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lllujohn/tongle/internal/sysexec"
)

const defaultNetcheckTimeout = 6 * time.Second

// NetcheckReport 对应 `tailscale netcheck --format=json` 的输出。
// Tailscale 使用 Go 的 time.Duration 序列化延迟字段，单位为纳秒。
type NetcheckReport struct {
	UDP                   bool             `json:"UDP"`
	IPv4                  bool             `json:"IPv4"`
	IPv6                  bool             `json:"IPv6"`
	MappingVariesByDestIP *bool            `json:"MappingVariesByDestIP"`
	UPnP                  *bool            `json:"UPnP"`
	PMP                   *bool            `json:"PMP"`
	PCP                   *bool            `json:"PCP"`
	CaptivePortal         *bool            `json:"CaptivePortal"`
	PreferredDERP         int              `json:"PreferredDERP"`
	RegionLatency         map[string]int64 `json:"RegionLatency"`
	RegionV4Latency       map[string]int64 `json:"RegionV4Latency"`
	RegionV6Latency       map[string]int64 `json:"RegionV6Latency"`
	GlobalV4              string           `json:"GlobalV4"`
	GlobalV6              string           `json:"GlobalV6"`
}

// DERPRegionSample 是一条已换算为毫秒的 DERP 区域延迟样本。
type DERPRegionSample struct {
	RegionID  int
	Code      string
	Name      string
	RTTMS     int
	V4MS      int
	V6MS      int
	Preferred bool
	Custom    bool
}

type derpMeta struct {
	code string
	name string
}

var derpRegionCatalog = map[int]derpMeta{
	1:  {code: "nyc", name: "纽约"},
	2:  {code: "sfo", name: "旧金山"},
	3:  {code: "sin", name: "新加坡"},
	4:  {code: "fra", name: "法兰克福"},
	5:  {code: "syd", name: "悉尼"},
	6:  {code: "blr", name: "班加罗尔"},
	7:  {code: "tok", name: "东京"},
	8:  {code: "lhr", name: "伦敦"},
	9:  {code: "dfw", name: "达拉斯"},
	10: {code: "sea", name: "西雅图"},
	11: {code: "sao", name: "圣保罗"},
	12: {code: "ord", name: "芝加哥"},
	13: {code: "den", name: "丹佛"},
	14: {code: "ams", name: "阿姆斯特丹"},
	15: {code: "jnb", name: "约翰内斯堡"},
	16: {code: "mia", name: "迈阿密"},
	17: {code: "lax", name: "洛杉矶"},
	18: {code: "par", name: "巴黎"},
	19: {code: "mad", name: "马德里"},
	20: {code: "hkg", name: "中国香港"},
	21: {code: "yyz", name: "多伦多"},
	22: {code: "waw", name: "华沙"},
	23: {code: "dxb", name: "迪拜"},
	24: {code: "hnl", name: "檀香山"},
	25: {code: "nai", name: "内罗毕"},
	26: {code: "nue", name: "纽伦堡"},
	27: {code: "bos", name: "波士顿"},
	28: {code: "seo", name: "首尔"},
}

func lookupDERPRegion(id int) (code, name string, custom bool) {
	if meta, ok := derpRegionCatalog[id]; ok {
		return meta.code, meta.name, false
	}
	if id >= 900 {
		return fmt.Sprintf("d%d", id), fmt.Sprintf("自建中继 #%d", id), true
	}
	return fmt.Sprintf("r%d", id), fmt.Sprintf("DERP #%d", id), false
}

// ParseNetcheck 解析 `tailscale netcheck --format=json` 的输出。
// 会自动跳过前导 `#` 注释警告行，并定位第一个 `{` 再做 JSON 解码。
func ParseNetcheck(raw []byte) (*NetcheckReport, error) {
	data := skipCommentLines(raw)
	idx := bytes.IndexByte(data, '{')
	if idx < 0 {
		return nil, errors.New("解析 tailscale netcheck 失败：输出中未找到 JSON 对象")
	}
	var rep NetcheckReport
	if err := json.Unmarshal(data[idx:], &rep); err != nil {
		return nil, fmt.Errorf("解析 tailscale netcheck 失败：%w", err)
	}
	return &rep, nil
}

func skipCommentLines(raw []byte) []byte {
	data := raw
	for len(data) > 0 {
		trimmed := bytes.TrimLeft(data, " \t\r\n")
		if len(trimmed) == 0 || trimmed[0] != '#' {
			return trimmed
		}
		nl := bytes.IndexByte(trimmed, '\n')
		if nl < 0 {
			return nil
		}
		data = trimmed[nl+1:]
	}
	return nil
}

// SortedRegions 将 RegionLatency 转换为毫秒并按 RTTMS 升序（同延迟按 RegionID 升序）返回。
// 仅保留 RTT > 0 的区域。
func (r *NetcheckReport) SortedRegions() []DERPRegionSample {
	if r == nil || len(r.RegionLatency) == 0 {
		return nil
	}
	out := make([]DERPRegionSample, 0, len(r.RegionLatency))
	for k, ns := range r.RegionLatency {
		if ns <= 0 {
			continue
		}
		id, err := strconv.Atoi(strings.TrimSpace(k))
		if err != nil {
			continue
		}
		code, name, custom := lookupDERPRegion(id)
		sample := DERPRegionSample{
			RegionID:  id,
			Code:      code,
			Name:      name,
			RTTMS:     nsToMS(ns),
			Preferred: r.PreferredDERP > 0 && id == r.PreferredDERP,
			Custom:    custom,
		}
		if v4, ok := r.RegionV4Latency[k]; ok && v4 > 0 {
			sample.V4MS = nsToMS(v4)
		}
		if v6, ok := r.RegionV6Latency[k]; ok && v6 > 0 {
			sample.V6MS = nsToMS(v6)
		}
		out = append(out, sample)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RTTMS != out[j].RTTMS {
			return out[i].RTTMS < out[j].RTTMS
		}
		return out[i].RegionID < out[j].RegionID
	})
	return out
}

func nsToMS(ns int64) int {
	if ns <= 0 {
		return 0
	}
	const oneMS = int64(time.Millisecond)
	ms := ns / oneMS
	if ns%oneMS >= oneMS/2 {
		ms++
	}
	if ms < 1 {
		return 1
	}
	return int(ms)
}

// PortmapSummary 返回可用端口映射协议摘要（UPnP/PMP/PCP），都不可用时返回“无”。
func (r *NetcheckReport) PortmapSummary() string {
	if r == nil {
		return "无"
	}
	var parts []string
	if r.UPnP != nil && *r.UPnP {
		parts = append(parts, "UPnP")
	}
	if r.PMP != nil && *r.PMP {
		parts = append(parts, "PMP")
	}
	if r.PCP != nil && *r.PCP {
		parts = append(parts, "PCP")
	}
	if len(parts) == 0 {
		return "无"
	}
	return strings.Join(parts, "/")
}

// RunNetcheck 执行 `<cli> netcheck --format=json` 并解析结果。
func RunNetcheck(ctx context.Context, r sysexec.Runner, cli string, timeout time.Duration) (*NetcheckReport, error) {
	if timeout <= 0 {
		timeout = defaultNetcheckTimeout
	}
	nctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	res, err := r.Run(nctx, cli, "netcheck", "--format=json")
	if err != nil {
		return nil, err
	}
	rep, perr := ParseNetcheck(res.Stdout)
	if perr != nil {
		return nil, fmt.Errorf("%w（退出码 %d，stderr：%s）", perr, res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	return rep, nil
}
