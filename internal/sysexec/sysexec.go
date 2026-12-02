// Package sysexec 封装"调用系统命令"。
//
// 【契约文件】所有检查项都必须通过 Runner 调用外部命令，禁止直接使用 os/exec，
// 这样单元测试可以用 Fake 回放真实命令输出（fixtures），不依赖本机环境。
package sysexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
)

// ErrNotFound 表示命令不存在（例如没装 Tailscale）。用 errors.Is 判断。
var ErrNotFound = errors.New("命令不存在")

// Result 是一次命令执行的结果。
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// OK 表示退出码为 0。
func (r Result) OK() bool { return r.ExitCode == 0 }

// Runner 执行外部命令。
//
// 约定：只要进程跑完了（不论退出码是多少）err 都是 nil，调用方自己看 ExitCode；
// err 非 nil 只表示：命令不存在（ErrNotFound）、超时/取消（ctx.Err()）、或无法启动。
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (Result, error)
	LookPath(name string) (string, error)
}

// OS 是真实的 Runner。
type OS struct{}

func (OS) Run(ctx context.Context, name string, args ...string) (Result, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if runtime.GOOS != "windows" {
		// 让 macOS 命令输出固定为英文格式，便于解析。
		cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	res := Result{Stdout: out.Bytes(), Stderr: errb.Bytes()}
	if err == nil {
		return res, nil
	}
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		res.ExitCode = ee.ExitCode()
		return res, nil
	}
	if errors.Is(err, exec.ErrNotFound) {
		return res, fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	return res, err
}

func (OS) LookPath(name string) (string, error) {
	p, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	return p, nil
}

// PowerShellArgs 返回在 Windows 上执行一段 PowerShell 脚本所需的参数。
//
// Windows 平台规则：中文版 Windows 的 ipconfig/route print/arp -a 输出是本地化文字，
// 禁止解析这些文本。一律用 PowerShell 的 Get-Net* 系列 cmdlet，
// 先 Select-Object 挑字段、枚举值用 .ToString() 转字符串，最后 ConvertTo-Json -Compress。
func PowerShellArgs(script string) (name string, args []string) {
	full := "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $ErrorActionPreference='Stop'; " + script
	return "powershell.exe", []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-Command", full}
}

// PowerShell 用 r 执行一段 PowerShell 脚本。
func PowerShell(ctx context.Context, r Runner, script string) (Result, error) {
	name, args := PowerShellArgs(script)
	return r.Run(ctx, name, args...)
}
