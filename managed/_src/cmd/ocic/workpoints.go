package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
)

const (
	maxWorkpoints     = 20
	maxWorkpointFiles = 128
	maxWorkpointBytes = 8 << 20
)

type workpointFile struct {
	Path    string `json:"path"`
	SHA     string `json:"sha256"`
	Content string `json:"content"`
}

type workpoint struct {
	ID     string          `json:"id"`
	At     int64           `json:"at"`
	Target string          `json:"target,omitempty"`
	Files  []workpointFile `json:"files"`
}

type workpointState []workpoint

func workpointDir(base, id string) string {
	return filepath.Join(base, id, "workpoints-v1")
}

func workpointKey(id string) string {
	return digest([]byte("ocic/workpoints/v1/" + id))
}

func recoveryDir(base, projectID, id string) string {
	return filepath.Join(base, projectID, "restore-recovery-v1", id)
}

func recoveryKey(projectID, id string) string {
	return digest([]byte("ocic/restore-recovery-key/v1/" + projectID + "/" + id))
}

func workpointID(s string) bool {
	if len(s) != 16 || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func validateWorkpoints(data []byte) (workpointState, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if len(data) > maxWorkpointBytes || !utf8.Valid(data) {
		return nil, ocihistory.ErrCorrupt
	}
	var state workpointState
	if json.Unmarshal(data, &state) != nil || len(state) == 0 || len(state) > maxWorkpoints {
		return nil, ocihistory.ErrCorrupt
	}
	seenIDs := map[string]bool{}
	seenPaths := map[string]bool{}
	total := 0
	for _, point := range state {
		if !workpointID(point.ID) || point.At <= 0 || len(point.Files) == 0 || len(point.Files) > maxWorkpointFiles || seenIDs[point.ID] {
			return nil, ocihistory.ErrCorrupt
		}
		if point.Target != "" && !workpointID(point.Target) {
			return nil, ocihistory.ErrCorrupt
		}
		seenIDs[point.ID] = true
		last := ""
		for _, file := range point.Files {
			if file.Path <= last || file.Path == "" || file.Path != filepath.Clean(file.Path) || strings.HasPrefix(file.Path, ".") || ocifiles.Sensitive(file.Path) || seenPaths[point.ID+"\x00"+file.Path] || len(file.SHA) != 64 || file.SHA != digest([]byte(file.Content)) || !utf8.ValidString(file.Content) || strings.ContainsRune(file.Content, 0) || len(file.Content) > 256<<10 {
				return nil, ocihistory.ErrCorrupt
			}
			seenPaths[point.ID+"\x00"+file.Path] = true
			last = file.Path
			total += len(file.Content)
			if total > maxWorkpointBytes {
				return nil, ocihistory.ErrCorrupt
			}
		}
	}
	canonical, _ := json.Marshal(state)
	if !bytes.Equal(canonical, data) {
		return nil, ocihistory.ErrCorrupt
	}
	return state, nil
}

func loadWorkpoints(db *ocihistory.Store) (workpointState, string, error) {
	data, revision, err := db.Load()
	if err != nil {
		return nil, "", err
	}
	state, err := validateWorkpoints(data)
	return state, revision, err
}

func parseWorkpointFiles(root string, args []string) ([]string, error) {
	seen := map[string]bool{}
	var paths []string
	for i := 0; i < len(args); i++ {
		kind := args[i]
		if kind != "--file" && kind != "--tree" || i+1 >= len(args) || args[i+1] == "" || strings.HasPrefix(args[i+1], "--") {
			return nil, errArgs
		}
		value := args[i+1]
		i++
		var names []string
		var err error
		if kind == "--file" {
			names = []string{value}
		} else {
			names, err = ocifiles.Discover(root, value)
			if err != nil {
				return nil, err
			}
		}
		for _, name := range names {
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			paths = append(paths, name)
		}
		if len(paths) > maxWorkpointFiles {
			return nil, errors.New("检查点最多保存 128 个文件，请缩小范围")
		}
	}
	if len(paths) == 0 {
		return nil, errors.New("请至少指定一个 --file 或 --tree")
	}
	sort.Strings(paths)
	return paths, nil
}

func captureWorkpoint(root string, paths []string) (workpoint, error) {
	store, err := ocifiles.Open(root, paths)
	if err != nil {
		return workpoint{}, err
	}
	defer store.Close()
	if _, err = store.CheckPaths(nil); err != nil {
		return workpoint{}, err
	}
	point := workpoint{At: time.Now().Unix(), Files: make([]workpointFile, 0, len(paths))}
	var random [8]byte
	if _, err = rand.Read(random[:]); err != nil {
		return workpoint{}, err
	}
	point.ID = hex.EncodeToString(random[:])
	var total int
	for _, path := range paths {
		content, sha, err := store.Read(path)
		if err != nil || ocifiles.Sensitive(path) || ocifiles.Sensitive(content) {
			return workpoint{}, errors.New("检查点包含不允许保存的文件或疑似凭据")
		}
		total += len(content)
		if total > maxWorkpointBytes {
			return workpoint{}, errors.New("检查点超过 8 MiB，请缩小范围")
		}
		point.Files = append(point.Files, workpointFile{Path: path, SHA: sha, Content: content})
	}
	return point, nil
}

func captureRecovery(store *ocifiles.Store, target workpoint, expected map[string]string) (workpoint, error) {
	recovery := workpoint{At: time.Now().Unix(), Target: target.ID}
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return workpoint{}, err
	}
	recovery.ID = hex.EncodeToString(random[:])
	for _, file := range target.Files {
		hash := expected[file.Path]
		if hash == "" || hash == "new" {
			continue
		}
		content, current, err := store.Read(file.Path)
		if err != nil || current != hash {
			return workpoint{}, fmt.Errorf("恢复前快照预检冲突 %q，未写入", file.Path)
		}
		if ocifiles.Sensitive(file.Path) || ocifiles.Sensitive(content) || strings.ContainsRune(content, 0) || !utf8.ValidString(content) {
			return workpoint{}, errors.New("恢复前快照包含不允许保存的文件，未写入")
		}
		if len(content) > 256<<10 || totalWorkpointBytes(recovery)+len(content) > maxWorkpointBytes {
			return workpoint{}, errors.New("恢复前快照超过 8 MiB，请缩小恢复范围；操作未写入")
		}
		recovery.Files = append(recovery.Files, workpointFile{Path: file.Path, SHA: current, Content: content})
	}
	if len(recovery.Files) == 0 {
		return workpoint{}, nil
	}
	return recovery, nil
}

func totalWorkpointBytes(point workpoint) int {
	total := 0
	for _, file := range point.Files {
		total += len(file.Content)
	}
	return total
}

func saveWorkpoint(base, id string, point workpoint) error {
	db, err := ocihistory.Open(workpointDir(base, id), workpointKey(id))
	if err != nil {
		return err
	}
	defer db.Close()
	state, revision, err := loadWorkpoints(db)
	if err != nil {
		return err
	}
	state = append(workpointState{point}, state...)
	if len(state) > maxWorkpoints {
		state = state[:maxWorkpoints]
	}
	for len(state) > 0 {
		data, marshalErr := json.Marshal(state)
		if marshalErr != nil {
			return marshalErr
		}
		if len(data) <= maxWorkpointBytes {
			_, err = db.Save(revision, data)
			return err
		}
		state = state[:len(state)-1]
	}
	return errors.New("检查点内容超过 8 MiB")
}

// saveRecovery persists a batch restore's preimages in a separate encrypted
// history. It is deliberately not part of the bounded workpoint ring: saving
// it must never evict the point the operator is about to restore.
func saveRecovery(base, projectID string, point workpoint) error {
	if !workpointID(point.ID) || point.Target == "" || !workpointID(point.Target) {
		return ocihistory.ErrInvalid
	}
	data, err := json.Marshal(workpointState{point})
	if err != nil {
		return err
	}
	if len(data) > maxWorkpointBytes {
		return errors.New("恢复前快照超过 8 MiB，请缩小恢复范围；操作未写入")
	}
	db, err := ocihistory.Open(recoveryDir(base, projectID, point.ID), recoveryKey(projectID, point.ID))
	if err != nil {
		return err
	}
	defer db.Close()
	state, revision, err := db.Load()
	if err != nil {
		return err
	}
	if len(state) != 0 {
		return errors.New("恢复前快照编号已存在，操作未写入")
	}
	_, err = db.Save(revision, data)
	return err
}

func loadRecovery(base, projectID, id string) (workpoint, bool, error) {
	if !workpointID(id) {
		return workpoint{}, false, nil
	}
	if exists, e := ocihistory.HasState(recoveryDir(base, projectID, id)); e != nil || !exists {
		return workpoint{}, false, e
	}
	db, err := ocihistory.Open(recoveryDir(base, projectID, id), recoveryKey(projectID, id))
	if err != nil {
		return workpoint{}, false, err
	}
	defer db.Close()
	data, _, err := db.Load()
	if err != nil {
		return workpoint{}, false, err
	}
	if len(data) == 0 {
		return workpoint{}, false, nil
	}
	state, err := validateWorkpoints(data)
	if err != nil || len(state) != 1 || state[0].ID != id || state[0].Target == "" {
		if err == nil {
			err = ocihistory.ErrCorrupt
		}
		return workpoint{}, false, err
	}
	return state[0], true, nil
}

func findWorkpoint(state workpointState, id string) (workpoint, bool) {
	for _, point := range state {
		if point.ID == id {
			return point, true
		}
	}
	return workpoint{}, false
}

// Preflight every destination before the first write. The checksums are
// retained until publication so a later edit cannot be silently overwritten.
func restorePlan(store *ocifiles.Store, point workpoint) (map[string]string, error) {
	store.AllowParents()
	rights := map[string]bool{}
	for _, file := range point.Files {
		rights[file.Path] = true
	}
	missing, e := store.CheckPaths(rights)
	if e != nil {
		return nil, e
	}
	expected := map[string]string{}
	for _, file := range point.Files {
		if ocifiles.Sensitive(file.Path) || ocifiles.Sensitive(file.Content) {
			return nil, ocifiles.ErrSensitive
		}
		if missing[file.Path] {
			expected[file.Path] = "new"
			continue
		}
		body, current, e := store.Read(file.Path)
		if e != nil || ocifiles.Sensitive(body) {
			return nil, fmt.Errorf("无法安全备份 %q，未写入", file.Path)
		}
		if current != file.SHA {
			expected[file.Path] = current
		}
	}
	return expected, nil
}

func previewWorkpoint(root string, point workpoint) error {
	var paths []string
	for _, file := range point.Files {
		paths = append(paths, file.Path)
	}
	store, e := ocifiles.Open(root, paths)
	if e != nil {
		return e
	}
	defer store.Close()
	expected, e := restorePlan(store, point)
	if e != nil {
		return e
	}
	for _, file := range point.Files {
		if hash := expected[file.Path]; hash != "" {
			label := "修改"
			if hash == "new" {
				label = "重建"
			}
			fmt.Printf("%s %q\n", label, file.Path)
		}
	}
	fmt.Printf("检查点 %s 预演完成 · %d 个文件，%d 个文件将恢复 · 未写入\n", point.ID, len(paths), len(expected))
	return nil
}

func applyWorkpoint(root, base, id string, point workpoint) error {
	projectID := digest([]byte(root))
	project, err := ocihistory.Open(filepath.Join(base, projectID), projectID)
	if err != nil {
		return fmt.Errorf("无法锁定项目，请先退出当前开发会话。%w", err)
	}
	defer project.Close()
	paths := make([]string, 0, len(point.Files))
	for _, file := range point.Files {
		paths = append(paths, file.Path)
	}
	store, err := ocifiles.Open(root, paths)
	if err != nil {
		return errors.New("检查点路径不安全或已经越界")
	}
	defer store.Close()
	expected, err := restorePlan(store, point)
	if err != nil {
		return err
	}
	var recovery workpoint
	recovery, err = captureRecovery(store, point, expected)
	if err != nil {
		return err
	}
	if len(recovery.Files) != 0 {
		if err = saveRecovery(base, projectID, recovery); err != nil {
			return fmt.Errorf("无法持久保存恢复前快照，操作未写入：%w", err)
		}
	}
	store.GuardWrites()
	var backups atomic.Int64
	if recovery.ID != "" {
		fmt.Printf("已加密保存恢复前快照 %s。运行 ocic-primary restore %s 预演，仅覆盖原已存在文件，不会删除新建文件。\n", recovery.ID, recovery.ID)
	}
	if len(expected) <= maxCheckpoints && totalWorkpointBytes(recovery) <= maxBeforeBytes {
		store.BeforeWrite(checkpointWriter(base, projectID, &backups))
	}
	var done []string
	for _, file := range point.Files {
		current, changed := expected[file.Path]
		if !changed {
			continue
		}
		if _, err = store.Write(file.Path, current, file.Content); err != nil {
			return fmt.Errorf("恢复 %q 未确认，已停止。已完成 %q，运行 ocic-primary checkpoints 核对恢复前快照与本机当前差异。%w", file.Path, done, err)
		}
		done = append(done, file.Path)
	}
	if recovery.ID != "" {
		fmt.Printf("检查点 %s 已恢复 · 写入 %d 个文件 · 备份记录 %d 个 · 恢复前快照 %s 已加密保存；如需恢复本次操作前内容，运行 ocic-primary restore %s --apply\n", point.ID, len(done), backups.Load(), recovery.ID, recovery.ID)
	} else {
		fmt.Printf("检查点 %s 已恢复 · 写入 %d 个文件 · 备份记录 %d 个\n", point.ID, len(done), backups.Load())
	}
	return nil
}

func workpointCommand(root, base string, argv []string) error {
	if len(argv) == 0 {
		return errArgs
	}
	projectID := digest([]byte(root))
	switch argv[0] {
	case "checkpoint":
		pointFiles, err := parseWorkpointFiles(root, argv[1:])
		if err != nil {
			return err
		}
		point, err := captureWorkpoint(root, pointFiles)
		if err != nil {
			return err
		}
		if err = saveWorkpoint(base, projectID, point); err != nil {
			return err
		}
		fmt.Printf("已保存检查点 %s · %d 个文件 · 加密保存在本机\n", point.ID, len(point.Files))
		return nil
	case "checkpoints":
		if len(argv) != 1 {
			return errArgs
		}
	case "restore":
		if len(argv) != 2 && len(argv) != 3 || !workpointID(argv[1]) || len(argv) == 3 && argv[2] != "--apply" {
			return errArgs
		}
	default:
		return errArgs
	}
	db, err := ocihistory.Open(workpointDir(base, projectID), workpointKey(projectID))
	if err != nil {
		return err
	}
	defer db.Close()
	state, _, err := loadWorkpoints(db)
	if err != nil {
		return err
	}
	if argv[0] == "checkpoints" {
		dir := recoveryDir(base, projectID, "")
		entries, e := os.ReadDir(dir)
		if e != nil && !os.IsNotExist(e) {
			return e
		}
		count := 0
		for _, entry := range entries {
			if !entry.IsDir() || !workpointID(entry.Name()) {
				continue
			}
			ok, e := ocihistory.HasState(filepath.Join(dir, entry.Name()))
			if e != nil {
				return e
			}
			if ok {
				fmt.Printf("%s  恢复前快照 · 用 ocic-primary restore %s 预演\n", entry.Name(), entry.Name())
				count++
			}
		}
		if len(state) == 0 && count == 0 {
			fmt.Println("本项目暂无加密检查点")
		}
		for _, point := range state {
			fmt.Printf("%s  %s  %d 个文件\n", point.ID, time.Unix(point.At, 0).Local().Format("2006-01-02 15:04:05"), len(point.Files))
		}
		return nil
	}
	point, ok := findWorkpoint(state, argv[1])
	if !ok {
		point, ok, err = loadRecovery(base, projectID, argv[1])
		if err != nil {
			return err
		}
	}
	if !ok {
		return errors.New("未找到该检查点")
	}
	if len(argv) == 2 {
		return previewWorkpoint(root, point)
	}
	return applyWorkpoint(root, base, projectID, point)
}
