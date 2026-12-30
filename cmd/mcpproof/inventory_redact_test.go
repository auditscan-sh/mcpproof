package main

import (
	"strings"
	"testing"
)

func TestInventoryRedactsSecrets(t *testing.T) {
	u := redactInventoryURL("https://alice:s3cr3t@mcp.example.com/mcp?api_key=SUPERSECRET&key=AIzaSySECRET#token=abc")
	if strings.Contains(u, "s3cr3t") || strings.Contains(u, "SUPERSECRET") || strings.Contains(u, "AIzaSySECRET") || strings.Contains(u, "abc") {
		t.Fatalf("URL not redacted: %s", u)
	}
	args := []string{
		"--header", "Authorization: Bearer sk-abc",
		"-H", "X-Api-Key: sk-xyz",
		"--env", "API_KEY=sk-env",
		"-e", "TOKEN=sk-token",
		"--key", "AIzaSySECRET",
		"--author", "Jane Doe",
	}
	red := redactInventoryArgs(args)
	joined := strings.Join(red, " ")
	for _, secret := range []string{"sk-abc", "sk-xyz", "sk-env", "sk-token", "AIzaSySECRET"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("arg secret %q leaked: %v", secret, red)
		}
	}
	if !strings.Contains(joined, "Jane Doe") {
		t.Fatalf("non-secret --author value was redacted: %v", red)
	}
	if !argsSecretFlag(args) {
		t.Fatal("secret-bearing args not flagged")
	}
	if argsSecretFlag([]string{"--author", "Jane Doe"}) {
		t.Fatal("--author falsely flagged as secret")
	}
}
