package ocirpc

import (
	"context"

	"runtime"
	"testing"
)

func TestTypeScriptCheckUsesCompilerWhenAvailable(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Mac integration")
	}
	cases := []struct {
		name string
		good string
		bad  string
	}{
		{"component.ts", "const count: number = 1;\n", "const count: = 1;\n"},
		{"component.tsx", "export const View = () => <div />;\n", "export const View = () => <div>;\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := &memFiles{files: map[string]string{tc.name: tc.good}}
			valid, err := Check(context.Background(), files, tc.name)
			if err != nil || !valid.Valid || valid.Format != "TypeScript" {
				t.Fatalf("valid TypeScript: %+v, %v", valid, err)
			}
			files.files[tc.name] = tc.bad
			invalid, err := Check(context.Background(), files, tc.name)
			if err != nil || invalid.Valid || invalid.Line == 0 || invalid.Column == 0 {
				t.Fatalf("invalid TypeScript: %+v, %v", invalid, err)
			}
		})
	}
}
