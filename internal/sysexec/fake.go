package sysexec

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
)

// Key 把命令行拼成 Fake 的查找键，例如 Key("route", "-n", "get", "default")。
func Key(name string, args ...string) string {
	return strings.Join(append([]string{name}, args...), " ")
}

// Fake 是测试用 Runner：按命令行回放预先登记的输出。未登记的命令返回 ErrNotFound。
type Fake struct {
	mu        sync.Mutex
	Responses map[string]Result
	Errs      map[string]error
	Paths     map[string]string // LookPath 结果
	Calls     []string          // 实际被调用过的命令，便于断言
}

// NewFake 创建空的 Fake。
func NewFake() *Fake {
	return &Fake{Responses: map[string]Result{}, Errs: map[string]error{}, Paths: map[string]string{}}
}

// Set 登记一条命令的标准输出（退出码 0）。
func (f *Fake) Set(stdout string, name string, args ...string) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Responses[Key(name, args...)] = Result{Stdout: []byte(stdout)}
	return f
}

// SetFile 登记一条命令，输出来自 fixture 文件（通常在 testdata/ 下）。
func (f *Fake) SetFile(path string, name string, args ...string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	f.Set(string(b), name, args...)
	return nil
}

// SetPowerShell 登记一段 PowerShell 脚本的输出。
func (f *Fake) SetPowerShell(stdout string, script string) *Fake {
	name, args := PowerShellArgs(script)
	return f.Set(stdout, name, args...)
}

func (f *Fake) Run(ctx context.Context, name string, args ...string) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	k := Key(name, args...)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = append(f.Calls, k)
	if err, ok := f.Errs[k]; ok {
		return Result{}, err
	}
	if r, ok := f.Responses[k]; ok {
		return r, nil
	}
	return Result{}, fmt.Errorf("%w（fake 未登记：%q）", ErrNotFound, k)
}

func (f *Fake) LookPath(name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p, ok := f.Paths[name]; ok {
		return p, nil
	}
	return "", fmt.Errorf("%w: %s", ErrNotFound, name)
}
