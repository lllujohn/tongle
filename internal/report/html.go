package report

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/lllujohn/tongle/internal/engine"
)

//go:embed ui/index.html
var uiIndexHTML string

//go:embed ui/style.css
var uiStyleCSS string

//go:embed ui/app.js
var uiAppJS string

//go:embed ui/hero-light.webp
var uiHeroLightWebP []byte

//go:embed ui/hero-dark.webp
var uiHeroDarkWebP []byte

var (
	uiHeroLightDataURI = "data:image/webp;base64," + base64.StdEncoding.EncodeToString(uiHeroLightWebP)
	uiHeroDarkDataURI  = "data:image/webp;base64," + base64.StdEncoding.EncodeToString(uiHeroDarkWebP)
)

// HTMLOptions 控制单文件静态可视化报告渲染。
type HTMLOptions struct {
	Redacted bool
}

// LiveUIOptions 控制本地回环实时 Web UI 壳页渲染。
type LiveUIOptions struct {
	Token         string
	Version       string
	Commit        string
	OS            string
	Arch          string
	DefaultRedact bool
}

type staticBootstrap struct {
	Mode     string          `json:"mode"`
	Redacted bool            `json:"redacted"`
	Report   json.RawMessage `json:"report"`
}

type liveBootstrap struct {
	Mode          string `json:"mode"`
	Token         string `json:"token"`
	Version       string `json:"version"`
	Commit        string `json:"commit,omitempty"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	DefaultRedact bool   `json:"default_redact"`
}

// WriteHTML 把 engine.Report 渲染为单文件自包含交互式 HTML 报告（离线可用，零外链）。
func WriteHTML(w io.Writer, r engine.Report, o HTMLOptions) error {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		return err
	}
	return WriteHTMLFromJSON(w, buf.Bytes(), o)
}

// WriteHTMLFromJSON 把已序列化（且可选已脱敏）的 Report JSON 嵌入单文件交互式 HTML。
// 仅对 JSON 载荷做脱敏，避免正则误伤内联 CSS/JS。
func WriteHTMLFromJSON(w io.Writer, reportJSON []byte, o HTMLOptions) error {
	trimmed := bytes.TrimSpace(reportJSON)
	if !json.Valid(trimmed) {
		return fmt.Errorf("无效的报告 JSON，无法生成 HTML")
	}
	bootBytes, err := json.Marshal(staticBootstrap{
		Mode:     "static",
		Redacted: o.Redacted,
		Report:   json.RawMessage(trimmed),
	})
	if err != nil {
		return err
	}
	return writeShell(w, bootBytes)
}

// WriteLiveHTML 渲染用于本地回环 Web UI（tongle ui）的交互式页面。
func WriteLiveHTML(w io.Writer, o LiveUIOptions) error {
	bootBytes, err := json.Marshal(liveBootstrap{
		Mode:          "live",
		Token:         o.Token,
		Version:       o.Version,
		Commit:        o.Commit,
		OS:            o.OS,
		Arch:          o.Arch,
		DefaultRedact: o.DefaultRedact,
	})
	if err != nil {
		return err
	}
	return writeShell(w, bootBytes)
}

func writeShell(w io.Writer, bootJSON []byte) error {
	// 单次非递归替换，防止用户数据中的占位符字面量被二次替换
	rep := strings.NewReplacer(
		"/*__TONGLE_STYLE__*/", uiStyleCSS,
		"/*__TONGLE_HERO_LIGHT__*/", uiHeroLightDataURI,
		"/*__TONGLE_HERO_DARK__*/", uiHeroDarkDataURI,
		"/*__TONGLE_BOOTSTRAP__*/", safeJSONForScript(bootJSON),
		"/*__TONGLE_SCRIPT__*/", uiAppJS,
	)
	_, err := rep.WriteString(w, uiIndexHTML)
	return err
}

// safeJSONForScript 对嵌入 <script> 标签的 JSON 做安全转义，防止 </script> 闭合或 JS 行分隔符问题。
func safeJSONForScript(b []byte) string {
	var out strings.Builder
	out.Grow(len(b) + 32)
	for _, r := range string(b) {
		switch r {
		case '<':
			out.WriteString(`\u003c`)
		case '>':
			out.WriteString(`\u003e`)
		case '&':
			out.WriteString(`\u0026`)
		case '\u2028':
			out.WriteString(`\u2028`)
		case '\u2029':
			out.WriteString(`\u2029`)
		default:
			out.WriteRune(r)
		}
	}
	return out.String()
}
