package change

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ErrNoAppliedSnapshot 表示快照目录中没有处于 applied 状态的可回滚记录。
var ErrNoAppliedSnapshot = errors.New("没有找到可回滚的已应用快照")

// Store 管理本机 JSON 变更快照的原子读写。
type Store struct {
	Dir string
}

// NewStore 创建指向指定目录的快照存储。
func NewStore(dir string) *Store {
	return &Store{Dir: dir}
}

// DefaultStore 返回系统用户配置目录下的默认快照存储路径。
func DefaultStore() (*Store, error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return nil, fmt.Errorf("获取系统配置目录失败：%w", err)
	}
	return NewStore(filepath.Join(cfgDir, "tongle", "snapshots")), nil
}

// validateSnapshotID 严格校验快照 ID，拒绝路径分隔符、..、控制字符和异常前导点。
func validateSnapshotID(id string) error {
	if id == "" || strings.TrimSpace(id) != id {
		return errors.New("快照 ID 不能为空或包含首尾空白")
	}
	if id == "." || id == ".." || strings.Contains(id, "..") {
		return fmt.Errorf("非法快照 ID %q：不允许包含 '..'", id)
	}
	if strings.ContainsAny(id, `/\`) || strings.ContainsRune(id, os.PathSeparator) || strings.ContainsRune(id, 0) {
		return fmt.Errorf("非法快照 ID %q：不允许包含路径分隔符或空字符", id)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		isPunct := c == '-' || c == '_' || c == '.'
		if i == 0 && !(isAlpha || isDigit) {
			return fmt.Errorf("非法快照 ID %q：必须以字母或数字开头", id)
		}
		if !(isAlpha || isDigit || isPunct) {
			return fmt.Errorf("非法快照 ID %q：仅允许字母、数字、'-'、'_' 和 '.'", id)
		}
	}
	return nil
}

func (s *Store) snapshotPath(id string) (string, error) {
	if s == nil || strings.TrimSpace(s.Dir) == "" {
		return "", errors.New("快照存储目录未配置")
	}
	if err := validateSnapshotID(id); err != nil {
		return "", err
	}
	cleanDir := filepath.Clean(s.Dir)
	target := filepath.Join(cleanDir, id+".json")
	if filepath.Dir(target) != cleanDir {
		return "", fmt.Errorf("非法快照 ID %q：目标路径越界", id)
	}
	return target, nil
}

// Save 将快照以 0600 权限原子写入磁盘。
func (s *Store) Save(snap *Snapshot) error {
	if snap == nil {
		return errors.New("快照内容不能为空")
	}
	target, err := s.snapshotPath(snap.ID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("创建快照目录失败：%w", err)
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化快照失败：%w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(s.Dir, ".snap-*.tmp")
	if err != nil {
		return fmt.Errorf("创建临时快照文件失败：%w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("设置快照文件权限失败：%w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("写入临时快照文件失败：%w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("同步临时快照文件失败：%w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭临时快照文件失败：%w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("原子替换快照文件失败：%w", err)
	}
	cleanup = false
	return nil
}

// Load 读取指定 ID 的快照。
func (s *Store) Load(id string) (*Snapshot, error) {
	target, err := s.snapshotPath(id)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("未找到快照 %q：%w", id, err)
		}
		return nil, fmt.Errorf("读取快照 %q 失败：%w", id, err)
	}
	var snap Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, fmt.Errorf("解析快照 %q 失败：%w", id, err)
	}
	return &snap, nil
}

// List 返回全部快照，按 CreatedAt 倒序、ID 倒序排列。
func (s *Store) List() ([]*Snapshot, error) {
	if s == nil || strings.TrimSpace(s.Dir) == "" {
		return nil, errors.New("快照存储目录未配置")
	}
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("读取快照目录失败：%w", err)
	}
	var snaps []*Snapshot
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		if err := validateSnapshotID(id); err != nil {
			continue
		}
		snap, err := s.Load(id)
		if err != nil {
			return nil, err
		}
		snaps = append(snaps, snap)
	}
	sort.Slice(snaps, func(i, j int) bool {
		if !snaps[i].CreatedAt.Equal(snaps[j].CreatedAt) {
			return snaps[i].CreatedAt.After(snaps[j].CreatedAt)
		}
		return snaps[i].ID > snaps[j].ID
	})
	return snaps, nil
}

// LatestApplied 返回最新一条状态为 applied 的快照。
func (s *Store) LatestApplied() (*Snapshot, error) {
	snaps, err := s.List()
	if err != nil {
		return nil, err
	}
	for _, snap := range snaps {
		if snap.Status == StatusApplied {
			return snap, nil
		}
	}
	return nil, ErrNoAppliedSnapshot
}
