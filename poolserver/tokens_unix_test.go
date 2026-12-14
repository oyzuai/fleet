//go:build unix

package poolserver

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestTokenCommands(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"account":"test","callers":{"tailnet_users":[]},"extra":{"keep":true}}`), 0400); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(path)
	var out bytes.Buffer
	if err := TokenCommand("create", path, "alice", &out); err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(out.String())
	if !strings.HasPrefix(token, "oyzp_") || len(token) != 48 || strings.Count(out.String(), "\n") != 1 {
		t.Fatalf("unexpected token output %q", out.String())
	}
	data, _ := os.ReadFile(path)
	if bytes.Contains(data, []byte(token)) || !bytes.Contains(data, []byte(hash([]byte(token)))) || !bytes.Contains(data, []byte(`"extra"`)) {
		t.Fatal("config lost data or stored plaintext")
	}
	after, _ := os.Stat(path)
	if before.Mode() != after.Mode() {
		t.Fatal("mode changed")
	}
	// Same ownership is required even for a read-only original.
	if before.Sys().(*syscall.Stat_t).Uid != after.Sys().(*syscall.Stat_t).Uid || before.Sys().(*syscall.Stat_t).Gid != after.Sys().(*syscall.Stat_t).Gid {
		t.Fatal("ownership changed")
	}
	out.Reset()
	if err := TokenCommand("list", path, "", &out); err != nil || out.String() != "alice\n" {
		t.Fatalf("list %q %v", out.String(), err)
	}
	out.Reset()
	if err := TokenCommand("create", path, "alice", &out); err == nil {
		t.Fatal("duplicate accepted")
	}
	if err := TokenCommand("revoke", path, "alice", &out); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatal("revoke printed credential")
	}
	if err := TokenCommand("list", path, "", &out); err != nil || out.Len() != 0 {
		t.Fatal("revocation failed")
	}
}
