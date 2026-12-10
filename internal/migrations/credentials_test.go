package migrations

import (
	"os"
	"strings"
	"testing"
)

func TestCredentialMigrationDefinesStateAndCascade(t *testing.T) {
	up, err := os.ReadFile("20260101000000_users_create_table.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"CREATE TABLE IF NOT EXISTS user_credentials", "ON DELETE CASCADE", "failed_attempts", "locked_until", "last_used_step", "WHERE identifier <> ''"} {
		if !strings.Contains(string(up), part) {
			t.Errorf("migration missing %q", part)
		}
	}
	down, err := os.ReadFile("20260101000000_users_create_table.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(down), "DROP TABLE IF EXISTS user_credentials") {
		t.Fatal("down migration does not drop credentials")
	}
}
