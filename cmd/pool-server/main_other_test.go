//go:build !unix

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTokenSubcommandsRequireUnixOwnership(t *testing.T) {
	for _, action := range []string{"create", "list", "revoke"} {
		t.Run(action, func(t *testing.T) {
			dir := t.TempDir()
			config := filepath.Join(dir, "config.json")
			output, err := os.Create(filepath.Join(dir, "stdout"))
			if err != nil {
				t.Fatal(err)
			}
			previousArgs, previousOut := os.Args, os.Stdout
			t.Cleanup(func() {
				os.Args, os.Stdout = previousArgs, previousOut
				output.Close()
			})
			os.Args = []string{"pool-server", "token", action, "--config", config, "--name", "alice"}
			os.Stdout = output

			if err := run(); err == nil || err.Error() != "pool-server requires Unix file ownership checks" {
				t.Fatalf("expected Unix ownership refusal, got %v", err)
			}
			info, err := output.Stat()
			if err != nil {
				t.Fatal(err)
			}
			if info.Size() != 0 {
				t.Fatal("refusal wrote to stdout")
			}
			if _, err := os.Stat(config); !os.IsNotExist(err) {
				t.Fatalf("refusal must leave the config absent, got %v", err)
			}
		})
	}
}
