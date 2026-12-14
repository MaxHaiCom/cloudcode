package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
)

func fleetLease(home string) (*ocihistory.Store, error) {
	dir := filepath.Join(home, "Library", "Application Support", "ocic", "fleet-v1")
	lock, err := ocihistory.Open(dir, digest([]byte("ocic/fleet/lease/v1")))
	if err != nil {
		return nil, errors.New("无法独占云端会话。请先关闭本机正在运行的备节点或主节点会话，并核对本机目录权限。未尝试连接")
	}
	return lock, nil
}

type hold struct {
	Until int64
	Kind  string
}

var reasons = map[string]string{
	"startup":   "会话启动未完成，可能是订阅、服务或网络问题，请先核对上方提示",
	"manual":    "本人暂停",
	"login":     "订阅登录未完成，请先核对官方提示，避免重复登录",
	"auth":      "认证失败，请先核对订阅状态",
	"forbidden": "服务拒绝或要求安全验证，请核对官方提示，避免重复登录",
	"limit":     "请求受限，请按官方提示等待",
}
var errHold = errors.New("暂停记录无法安全读写，已停止本次操作")

// An advisory safety brake shared by all projects, never a scheduler. No
// account IDs, response bodies, credentials or transcript fields are stored.
func pauseState(home string, change *hold) (hold, error) {
	dir := filepath.Join(home, "Library", "Application Support", "ocic", "pause-v1")
	if _, e := os.Lstat(dir); os.IsNotExist(e) && change == nil {
		return hold{}, nil
	}
	db, e := ocihistory.Open(dir, digest([]byte("ocic/hold/v1")))
	if e != nil {
		return hold{}, errHold
	}
	defer db.Close()
	b, rev, e := db.Load()
	var cur hold
	if e != nil || len(b) > 0 && (json.Unmarshal(b, &cur) != nil || cur != (hold{}) && (reasons[cur.Kind] == "" || cur.Until <= 0)) {
		return hold{}, errHold
	}
	if change == nil {
		return cur, nil
	}
	if change.Kind != "" && change.Until < cur.Until {
		return cur, nil
	}
	data, e := json.Marshal(change)
	if e != nil {
		return hold{}, errHold
	}
	if _, e = db.Save(rev, data); e != nil {
		return hold{}, errHold
	}
	return *change, nil
}
func pauseGate(home string) error {
	h, e := pauseState(home, nil)
	if e != nil {
		return e
	}
	if h.Until <= time.Now().Unix() {
		return nil
	}
	return fmt.Errorf("%s。新登录和开发会话已暂停至 %s。确认问题解决后可用 ocic-primary unpause，不会自动重试", reasons[h.Kind], time.Unix(h.Until, 0).Local().Format("01-02 15:04:05"))
}
func pauseFor(home, kind string, n int) error {
	_, e := pauseState(home, &hold{time.Now().Add(time.Duration(n) * time.Minute).Unix(), kind})
	return e
}
func pauseCommand(home string, argv []string) error {
	if len(argv) == 1 && argv[0] == "unpause" {
		if _, e := pauseState(home, &hold{}); e != nil {
			return e
		}
		fmt.Println("已解除暂停，未登录或重放任何请求")
		return nil
	}
	n := 30
	if len(argv) == 2 {
		v, e := strconv.Atoi(argv[1])
		if e != nil || v < 1 || v > 1440 {
			return errArgs
		}
		n = v
	}
	if argv[0] != "pause" || len(argv) > 2 {
		return errArgs
	}
	if e := pauseFor(home, "manual", n); e != nil {
		return e
	}
	if e := pauseGate(home); e != nil {
		if errors.Is(e, errHold) {
			return e
		}
		fmt.Println(e, "不影响已启动的终端。")
	}
	return nil
}

// Only machine fields in newly appended error events are eligible. Never
// classify user messages, tool output, pasted terminal text or restored logs.
func accountSignal(prev, next snapshot) string {
	offsets := map[string]int{}
	for _, f := range prev {
		offsets[f.Name] = len(f.Data)
	}
	for _, f := range next {
		start := offsets[f.Name]
		if start >= len(f.Data) {
			continue
		}
		// Latest relevant event wins within one newly persisted batch.
		lines := f.Data[start:]
		for len(lines) > 0 {
			lines = bytes.TrimRight(lines, "\n")
			if len(lines) == 0 {
				break
			}
			i := bytes.LastIndexByte(lines, '\n') + 1
			raw := lines[i:]
			lines = lines[:i]
			if !bytes.Contains(raw, []byte("api_error")) && !bytes.Contains(raw, []byte("assistant")) {
				continue
			}
			var row struct {
				Type, Subtype     string
				IsAPIErrorMessage bool
				Error             json.RawMessage
			}
			if json.Unmarshal(raw, &row) != nil {
				continue
			}
			var code string
			if row.Type == "assistant" && !row.IsAPIErrorMessage {
				var ok struct{ Message struct{ ID, Role string } }
				if json.Unmarshal(raw, &ok) == nil && ok.Message.Role == "assistant" && ok.Message.ID != "" {
					break
				}
			}
			switch {
			case row.Type == "system" && row.Subtype == "api_error":
				var detail struct {
					Status int
					Type   string
				}
				if json.Unmarshal(row.Error, &detail) != nil {
					continue
				}
				switch detail.Status {
				case 401:
					return "auth"
				case 403:
					return "forbidden"
				case 429:
					return "limit"
				}
				code = detail.Type
			case row.Type == "assistant" && row.IsAPIErrorMessage:
				if json.Unmarshal(row.Error, &code) != nil {
					continue
				}
			default:
				continue
			}
			switch code {
			case "authentication_error", "authentication_failed":
				return "auth"
			case "permission_error", "verification_required", "access_denied":
				return "forbidden"
			case "rate_limit_error", "rate_limit", "rate_limited":
				return "limit"
			}
		}
	}
	return ""
}
