package ocifiles

import (
	"strings"
	"testing"
)

func TestSensitive(t *testing.T) {
	for i, s := range []string{
		`password="real-${suffix}"`, `token="${PLACEHOLDER:-fake-default}"`, `api_key="$EXAMPLE"; password="fixture-only"`,
		"-----BEGIN " + "OPENSSH PRIVATE KEY-----",
		"-----BEGIN " + "PRIVATE KEY-----",
		"AKIA" + strings.Repeat("X", 16),
		"sk-" + "ant-" + strings.Repeat("x", 23),
		"Authorization: Basic " + strings.Repeat("Q", 20), "Bearer " + strings.Repeat("q", 20),
		"eyJ" + strings.Repeat("x", 10) + ".eyJ" + strings.Repeat("y", 9) + ".zzzzzzzzzz",
		"https://alice:placeholder@invalid.example/",
		"const MY_API_KEY = \n'local-sample'",
		"PASSWORD=local-Sample-0123456",
		`{"accessToken":"exampleOnly"}`,
		`{"code":"const api_key = \"fixtureOnly\""}`,
		`{"code":"\"client_secret\": \"fake-example\""}`,
		`token := "test-only-123"`,
	} {
		if !Sensitive(s) {
			t.Errorf("missing rule %d", i)
		}
	}
	for i, s := range []string{
		`export API_KEY="$ANTHROPIC_API_KEY"`, `password: "${DB_PASSWORD}"`, `token = "${access_token}"`, "const token = generatedToken;", "password = input_value\n", "access_token = existing_token\n", "token := refreshToken",
		"basic authentication and basic functionality", `const token = process.env.ACCESS_TOKEN;`, "password = config.password\n", `token := os.Getenv("TOKEN")`, `password: process.env.PASSWORD`,
		"git sha " + strings.Repeat("0", 64), `{"usage":{"input_tokens":12000,"output_tokens":900}}`,
		`const key = "hello world"`, `apiKey: getKey()`, `https://example.invalid/path`,
	} {
		if Sensitive(s) {
			t.Errorf("false positive %d", i)
		}
	}
}
func BenchmarkGuardFile(b *testing.B) {
	s := strings.Repeat("if err != nil { return err }\n", 9000)
	b.SetBytes(int64(len(s)))
	for range b.N {
		if Sensitive(s) {
			b.Fatal("blocked")
		}
	}
}
