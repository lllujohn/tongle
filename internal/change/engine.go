package change

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/sysexec"
)

const rollbackTimeout = 15 * time.Second

// PreviewAll 以 100% 只读方式收集指定系统下的全部变更计划。
func PreviewAll(ctx context.Context, targetOS string, ifaces []platform.Interface, exec sysexec.Runner) ([]ActionPlan, error) {
	if exec == nil {
		return nil, errors.New("命令执行器不能为空")
	}
	osName := strings.ToLower(strings.TrimSpace(targetOS))
	if osName == "" {
		osName = runtime.GOOS
	}
	switch osName {
	case "windows":
		return planWindows(ctx, ifaces, exec)
	case "linux":
		return planLinux(ctx, ifaces, exec)
	case "darwin":
		return planDarwin(ctx, ifaces, exec)
	default:
		return nil, fmt.Errorf("当前系统（%s）暂不支持变更计划预览", osName)
	}
}

// FindPlan 在计划列表中按 ID 查找目标计划。
func FindPlan(plans []ActionPlan, id string) (ActionPlan, bool) {
	for _, p := range plans {
		if p.ID == id {
			return p, true
		}
	}
	return ActionPlan{}, false
}

// Apply 事务化执行一项 ActionPlan：先原子写入 pending 快照，再顺序执行命令；
// 若任一步失败，立即逆序执行对应回滚命令并记录 rolled_back_on_error。
func Apply(ctx context.Context, exec sysexec.Runner, store *Store, plan ActionPlan) (*Snapshot, error) {
	if exec == nil {
		return nil, errors.New("命令执行器不能为空")
	}
	if store == nil {
		return nil, errors.New("快照存储不能为空")
	}
	if strings.TrimSpace(plan.ID) == "" {
		return nil, errors.New("操作计划 ID 不能为空")
	}
	if plan.ManualOnly {
		return nil, fmt.Errorf("操作 %q 仅提供手动指引，不支持自动执行", plan.ID)
	}
	if len(plan.ApplyCmds) == 0 {
		return nil, fmt.Errorf("操作 %q 没有需要执行的命令", plan.ID)
	}

	now := time.Now().UTC()
	snap := &Snapshot{
		ID:           newSnapshotID(plan.ID, now),
		ActionID:     plan.ID,
		Title:        plan.Title,
		CreatedAt:    now,
		OS:           plan.OS,
		Before:       cloneStringMap(plan.Before),
		RollbackCmds: cloneCommandSpecs(plan.RollbackCmds),
		Status:       StatusPending,
	}

	// 硬约束：必须在执行第 0 条命令前落盘 pending 快照。
	if err := store.Save(snap); err != nil {
		return nil, fmt.Errorf("保存变更前快照失败，已中止执行（未运行任何命令）：%w", err)
	}

	for i, cmd := range plan.ApplyCmds {
		snap.AppliedCmds = cloneCommandSpecs(plan.ApplyCmds[:i+1])
		res, err := exec.Run(ctx, cmd.Program, cmd.Args...)
		if err == nil && res.OK() {
			continue
		}

		applyErr := formatCmdFailure(fmt.Sprintf("执行第 %d/%d 步失败", i+1, len(plan.ApplyCmds)), cmd, res, err)
		rbErrs := rollbackOnApplyError(ctx, exec, plan.ApplyCmds, plan.RollbackCmds, i)
		snap.Status = StatusRolledBackOnError
		if len(rbErrs) > 0 {
			snap.Error = applyErr + "；自动回滚出现异常：" + strings.Join(rbErrs, "；")
		} else {
			snap.Error = applyErr
		}

		if serr := store.Save(snap); serr != nil {
			return snap, fmt.Errorf("%s（同时保存回滚后快照失败：%v）", snap.Error, serr)
		}
		return snap, errors.New(snap.Error)
	}

	snap.Status = StatusApplied
	snap.AppliedCmds = cloneCommandSpecs(plan.ApplyCmds)
	snap.Error = ""
	if err := store.Save(snap); err != nil {
		return snap, fmt.Errorf("变更命令已执行完成，但更新快照状态为 applied 失败：%w", err)
	}
	return snap, nil
}

// Restore 执行指定快照（或空/"last" 表示最新一条 applied 快照）的回滚命令。
func Restore(ctx context.Context, exec sysexec.Runner, store *Store, id string) (*Snapshot, error) {
	if exec == nil {
		return nil, errors.New("命令执行器不能为空")
	}
	if store == nil {
		return nil, errors.New("快照存储不能为空")
	}

	var (
		snap *Snapshot
		err  error
	)
	targetID := strings.TrimSpace(id)
	if targetID == "" || targetID == "last" {
		snap, err = store.LatestApplied()
	} else {
		snap, err = store.Load(targetID)
	}
	if err != nil {
		return nil, err
	}
	if len(snap.RollbackCmds) == 0 {
		return snap, fmt.Errorf("快照 %q 没有可执行的回滚命令", snap.ID)
	}

	var rbErrs []string
	for i, cmd := range snap.RollbackCmds {
		res, rerr := exec.Run(ctx, cmd.Program, cmd.Args...)
		if rerr != nil || !res.OK() {
			rbErrs = append(rbErrs, formatCmdFailure(fmt.Sprintf("回滚第 %d/%d 步失败", i+1, len(snap.RollbackCmds)), cmd, res, rerr))
		}
	}

	if len(rbErrs) > 0 {
		snap.Error = strings.Join(rbErrs, "；")
		if serr := store.Save(snap); serr != nil {
			return snap, fmt.Errorf("回滚未全部成功：%s（同时保存快照失败：%v）", snap.Error, serr)
		}
		return snap, fmt.Errorf("回滚未全部成功：%s", snap.Error)
	}

	now := time.Now().UTC()
	snap.Status = StatusRestored
	snap.RestoredAt = &now
	snap.Error = ""
	if err := store.Save(snap); err != nil {
		return snap, fmt.Errorf("回滚命令已执行完成，但更新快照状态为 restored 失败：%w", err)
	}
	return snap, nil
}

func rollbackOnApplyError(ctx context.Context, exec sysexec.Runner, applyCmds, rollbackCmds []CommandSpec, failedIdx int) []string {
	if len(rollbackCmds) == 0 {
		return nil
	}
	rbCtx := ctx
	var cancel context.CancelFunc
	if ctx.Err() != nil {
		rbCtx, cancel = context.WithTimeout(context.Background(), rollbackTimeout)
		defer cancel()
	}

	startIdx := len(rollbackCmds) - 1
	if len(rollbackCmds) == len(applyCmds) && failedIdx < startIdx {
		startIdx = failedIdx
	}

	var errs []string
	for j := startIdx; j >= 0; j-- {
		cmd := rollbackCmds[j]
		res, err := exec.Run(rbCtx, cmd.Program, cmd.Args...)
		if err != nil || !res.OK() {
			errs = append(errs, formatCmdFailure(fmt.Sprintf("回滚步骤 %d 失败", j+1), cmd, res, err))
		}
	}
	return errs
}

func formatCmdFailure(prefix string, cmd CommandSpec, res sysexec.Result, err error) string {
	label := strings.TrimSpace(cmd.Display)
	if label == "" {
		label = strings.TrimSpace(strings.Join(append([]string{cmd.Program}, cmd.Args...), " "))
	}
	if err != nil {
		return fmt.Sprintf("%s（`%s`）：%v", prefix, label, err)
	}
	detail := strings.TrimSpace(string(res.Stderr))
	if detail == "" {
		detail = strings.TrimSpace(string(res.Stdout))
	}
	if detail != "" {
		return fmt.Sprintf("%s（`%s`，exit=%d）：%s", prefix, label, res.ExitCode, detail)
	}
	return fmt.Sprintf("%s（`%s`，exit=%d）", prefix, label, res.ExitCode)
}

func newSnapshotID(actionID string, now time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	part := sanitizeIDPart(actionID)
	return fmt.Sprintf("%s-%s-%s", now.UTC().Format("20060102T150405.000000000Z"), part, hex.EncodeToString(b[:]))
}

func sanitizeIDPart(s string) string {
	var buf strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			buf.WriteByte(c)
		} else {
			buf.WriteByte('-')
		}
	}
	out := strings.Trim(buf.String(), "-_")
	if out == "" {
		return "action"
	}
	return out
}
