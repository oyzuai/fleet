//go:build !unix

package poolserver

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestTokenCommandRequiresUnixFileOwnership(t *testing.T) {
	var out bytes.Buffer
	path := filepath.Join(t.TempDir(), "config.json")
	err := TokenCommand("create", path, "alice", &out)
	if err != errUnixFileOwnership {
		t.Fatalf("expected Unix ownership refusal, got %v", err)
	}
	if out.Len() != 0 {
		t.Fatal("refusal wrote token output")
	}
}
