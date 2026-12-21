# Makefile — tongle（通了）开发与验收统一入口
# 兼容 Homebrew 安装但尚未加入非交互 shell PATH 的情况

GO      ?= $(shell command -v go 2>/dev/null || echo /opt/homebrew/bin/go)
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo v0.1.0-dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS := -s -w \
	-X github.com/lllujohn/tongle/internal/version.Version=$(VERSION) \
	-X github.com/lllujohn/tongle/internal/version.Commit=$(COMMIT) \
	-X github.com/lllujohn/tongle/internal/version.Date=$(DATE)

.PHONY: all check fmt fmt-check vet test build build-ui ui cross clean

all: check

## check: 每个任务提交前必须跑过的完整门禁
check: fmt-check vet test cross
	@echo "✅ make check 全部通过"

fmt:
	$(GO) fmt ./...

fmt-check:
	@bad=$$(gofmt -l .); \
	if [ -n "$$bad" ]; then \
		echo "❌ 以下文件未运行 gofmt："; echo "$$bad"; exit 1; \
	fi

vet:
	$(GO) vet ./...
	GOOS=windows GOARCH=amd64 $(GO) vet ./...
	GOOS=linux GOARCH=amd64 $(GO) vet ./...

test:
	$(GO) test -count=1 ./...

build-ui:
	cd ui-src && npm run build

build:
	mkdir -p dist
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/tongle ./cmd/tongle

ui: build
	./dist/tongle ui

cross:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/tongle-darwin-arm64      ./cmd/tongle
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/tongle-darwin-amd64      ./cmd/tongle
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/tongle-windows-amd64.exe ./cmd/tongle
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/tongle-windows-arm64.exe ./cmd/tongle
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/tongle-linux-amd64        ./cmd/tongle
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/tongle-linux-arm64        ./cmd/tongle

clean:
	rm -rf dist
