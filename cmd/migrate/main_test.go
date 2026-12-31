package main

import (
	"context"
	"testing"
)

// The pipeline's function must never be able to drop the schema.
func TestLambdaRefusesDestructiveCommands(t *testing.T) {
	t.Setenv("APP_CONFIG", `{"db": {"dsn": "postgres://nobody@127.0.0.1:1/none"}}`)
	t.Chdir(t.TempDir())
	for _, cmd := range []string{"", "down", "reset", "redo", "UP"} {
		if _, err := handle(context.Background(), event{Command: cmd}); err == nil || err.Error()[:15] != "command must be" {
			t.Errorf("%q: %v", cmd, err)
		}
	}
}
