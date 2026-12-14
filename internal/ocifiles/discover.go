package ocifiles

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// Discover returns fixed names, never a future wildcard. Read metadata relative
// to pinned directory descriptors and never read any source text here.
func Discover(root, dir string) ([]string, error) {
	return discover(root, dir, 128, false)
}

const DevelopmentLimit = 1024

func DiscoverProject(root string) ([]string, error) {
	return DiscoverScope(root, ".")
}

func DiscoverScope(root, dir string) ([]string, error) {
	return discover(root, dir, DevelopmentLimit, true)
}

func DiscoverReadOnly(root, dir string) ([]string, error) {
	return discover(root, dir, DevelopmentLimit, false)
}

func discover(root, dir string, limit int, writable bool) ([]string, error) {
	s, err := Open(root, nil)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	if dir != "." {
		if _, err = validateName(dir); err != nil {
			return nil, err
		}
		for _, p := range strings.Split(dir, "/") {
			if skipTree(p) {
				return nil, ErrUnauthorized
			}
		}
	}
	var r rules
	defer r.close()
	if err = r.ancestors(s, dir, true); err != nil {
		return nil, err
	}
	var names []string
	budget := 8192
	dirs := []string{dir}
	for depth := strings.Count(dir, "/") + 1; len(dirs) > 0; depth++ {
		if depth > 17 || dir != "." && depth > 16 {
			return nil, errors.New("目录过深，请选择更具体的源码目录")
		}
		var candidates []string
		for _, parent := range dirs {
			marker := filepath.Join(parent, "marker")
			f, e := s.parent(marker)
			if e != nil {
				return nil, e
			}
			entries, e := scanDir(s, &r, f, parent, &budget, writable)
			if !s.stillParent(marker, f) {
				e = ErrConflict
			}
			f.Close()
			if e == errNested && parent != dir {
				continue
			}
			if e != nil {
				return nil, e
			}
			candidates = append(candidates, entries...)
		}
		blocked, e := r.excluded(candidates)
		if e != nil {
			return nil, e
		}
		dirs = nil
		for _, p := range candidates {
			if blocked[p] {
				continue
			}
			if strings.HasSuffix(p, "/") {
				dirs = append(dirs, strings.TrimSuffix(p, "/"))
				continue
			}
			names = append(names, p)
			if len(names) > limit {
				return nil, fmt.Errorf("超过 %d 个文件，请使用 dev --scope 选择源码子目录或缩小范围", limit)
			}
		}
	}
	if len(names) == 0 && limit != DevelopmentLimit {
		return nil, errors.New("目录内没有可授权源码")
	}
	sort.Strings(names)
	return names, nil
}
func skipTree(part string) bool {
	p := strings.ToLower(part)
	for _, key := range []string{"config", "configs", "settings", "environment", "env", "secrets"} {
		if strings.HasPrefix(p, key+".") || strings.Contains(p, "."+key+".") {
			return true
		}
	}
	switch p {
	case "build", "out", "generated", "pods", "carthage", "__pycache__", "venv", "env", "cache", "fixtures", "snapshots", "bundle", "keys", "auth", "private", "local", "backup", "backups", "config", "configs", "settings", "environment":
		return true
	case "config.ts", "config.js", "config.json", "settings.js", "settings.ts", "app.config.js", "app.config.ts", "secrets.ts", "secrets.js", "secrets.json":
		return true
	}
	for _, tag := range []string{"privatekey", "api_key", "apikey", "api-key", "keychain", "signing", "secret.", "secrets.", ".min.", ".generated.", ".local."} {
		if strings.Contains(p, tag) {
			return true
		}
	}
	return false
}

func sourcePath(name string) bool {
	if _, err := validateName(name); err != nil || strings.Count(name, "/") > 16 {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if skipTree(part) {
			return false
		}
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".go", ".swift", ".m", ".mm", ".h", ".c", ".cc", ".cpp", ".hpp", ".rs", ".java", ".kt", ".kts", ".py", ".rb", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".html", ".htm", ".css", ".scss", ".dart", ".scala", ".lua", ".ex", ".exs", ".php":
		return true
	}
	return false
}

func scanDir(s *Store, r *rules, f *os.File, parent string, budget *int, dev bool) ([]string, error) {
	if e := r.add(parent, f); e != nil {
		return nil, e
	}
	entries, e := f.Readdirnames(*budget + 1)
	if e != nil && !errors.Is(e, io.EOF) {
		return nil, ErrInvalidFile
	}
	*budget -= len(entries)
	if *budget < 0 {
		return nil, errors.New("目录超过 8192 项，请缩小范围")
	}
	var names []string
	for _, part := range entries {
		name := filepath.Join(parent, part)
		if _, e := validateName(name); e != nil || skipTree(part) {
			continue
		}
		var st unix.Stat_t
		if unix.Fstatat(int(f.Fd()), part, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
			return nil, ErrInvalidFile
		}
		if int(st.Uid) != os.Geteuid() || st.Mode&0022 != 0 || uint64(st.Dev) != s.rootID.dev {
			continue
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			names = append(names, name+"/")
		case unix.S_IFREG:
			if st.Nlink == 1 && st.Size <= maxFileSize && sourcePath(name) && st.Mode&0400 != 0 && (!dev || st.Mode&0600 == 0600) {
				names = append(names, name)
			}
		}
	}
	return names, nil
}
