package ocifiles

import (
	"errors"
	"regexp"
	"strings"
)

var ErrSensitive = errors.New("本机隐私保护已阻止疑似凭据，未发送匹配内容。请移至环境变量或密钥管理器")

// Conservative offline check. Keep all matches and source snippets out of logs.
// Specific formats avoid treating checksums, UUIDs and arbitrary code as keys.
const credentialLabel = `(?i)\b(?:[a-z0-9]+[_-])*(?:api[_-]?key|access[_-]?key|secret[_-]?key|password|passwd|client[_-]?secret|secret|authorization|(?:access|refresh|auth|session|private|id)?[_-]?token)`
const assignment = credentialLabel + `(?:["']\s*\]?|\b)\s*(?::=|:|=|=>)\s*`

var credential = regexp.MustCompile(strings.Join([]string{
	`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----`,
	`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`,
	`\b(?:gh[pousr]_|github_pat_|glpat-|sk-(?:ant-|proj-)?|xox[baprs]-)[a-zA-Z0-9_-]{20,}`,
	`\bAIza[A-Za-z0-9_-]{35}\b`,
	`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,}`,
	`(?i)\b(?:authorization["']?\s*[:=]\s*["']?basic\s+[a-z0-9/+=]{8,}|bearer\s+[a-z0-9_./+=~-]{16,})`,
	`(?i)\b[a-z][a-z0-9+.-]{1,15}://[^/\s:@]+:[^/\s@]{3,}@`,
	assignment + `[rubf]{0,2}(?:["'][^"'\r\n]{6,}["']|\x60[^\x60]{6,}\x60|"{3}(?s:.{6,}?)"{3}|'{3}(?s:.{6,}?)'{3})`,
	// Plain YAML scalars. Don't treat source type annotations as values.
	`(?m)^[ \t]*(?:-[ \t]+)?` + credentialLabel + `[ \t]*:[ \t]+(?:[a-z0-9_+-]{8,}|[|>][-+]?)\s*(?:#.*)?$`,
	// An unquoted identifier in source is usually a variable reference.
	// Accept only a standalone assignment with a non-identifier character
	// or a long value in a conventional uppercase environment setting.
	`(?m)^[ \t]*(?:export[ \t]+)?(?:[A-Z0-9]+_)*(?:TOKEN|API_KEY|SECRET|PASSWORD|PASSWD|ACCESS_KEY|AUTHORIZATION)=[A-Za-z0-9+./_~=-]{10,}[ \t]*(?:#.*)?\r?$`,
	`(?im)^[ \t]*(?:export[ \t]+)?(?:[a-z0-9]+_)*(?:token|api_key|password|passwd|secret)[ \t]*[:=][ \t]*[a-z0-9_]*[+/~=-][a-z0-9+/_~=-]{6,}[ \t]*(?:#.*)?\r?$`,
}, "|"))

// Only ignore a complete quoted variable reference. Defaults and mixed
// literal/reference values still go through all credential checks.
var variableRef = regexp.MustCompile(`"\$(?:[A-Za-z_]\w*|\{[A-Za-z_]\w*\})"|'\$(?:[A-Za-z_]\w*|\{[A-Za-z_]\w*\})'`)

func matchContent(s string) bool {
	if !credential.MatchString(s) {
		return false
	}
	if !strings.Contains(s, "$") {
		return true
	}
	return credential.MatchString(variableRef.ReplaceAllString(s, `""`))
}

// Literal prefilter avoids running the full regexp on every source file.
// All branches have a mandatory marker, including escaped JSON strings.
func Sensitive(s string) bool {
	lower := strings.ToLower(s)
	candidate := false
	for _, word := range []string{"private key", "akia", "asia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "sk-", "xox", "aiza", "eyj", "bearer", "basic", "://", ":\\/", "key", "passw", "secret", "authorization", "token"} {
		if strings.Contains(lower, word) {
			candidate = true
			break
		}
	}
	if !candidate {
		return false
	}
	if matchContent(s) {
		return true
	}
	if strings.Contains(s, "\\") {
		// A JSONL transcript can contain another serialized string.
		for i := 0; i < 3 && strings.Contains(s, "\\"); i++ {
			next := escaped.Replace(s)
			if next == s {
				break
			}
			if matchContent(next) {
				return true
			}
			s = next
		}
	}
	return false
}

var escaped = strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\n`, "\n", `\r`, "\r", `\t`, "\t", `\/`, "/")

// GuardWrites is set only on a Mac bridge, before sharing the store. Undo
// and local-only inspection never use this policy.
func (s *Store) GuardWrites() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.guardWrites = true
}
