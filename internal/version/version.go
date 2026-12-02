// Package version 保存构建信息，发布时通过 -ldflags 注入：
//
//	go build -ldflags "-X github.com/lllujohn/tongle/internal/version.Version=v0.1.0" ./cmd/tongle
package version

var (
	Version = "v0.1.0-dev"
	Commit  = "none"
	Date    = "unknown"
)
