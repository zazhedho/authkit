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
	for _, part := range []string{"CREATE TABLE IF NOT EXISTS user_credentials", "ON DELETE CASCADE", "failed_attempts", "locked_until", "last_used_step", "WHERE identifier <> ''", "ux_user_credentials_user_oidc_issuer"} {
		if !strings.Contains(string(up), part) {
			t.Errorf("migration missing %q", part)
		}
	}
	if strings.Contains(string(up), "google_subject") {
		t.Fatal("users migration still stores a Google subject")
	}
	if !strings.Contains(string(up), "type IN ('totp', 'backup_codes', 'oidc', 'webauthn')") {
		t.Fatal("credential type check does not allow OIDC")
	}
	down, err := os.ReadFile("20260101000000_users_create_table.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(down), "DROP TABLE IF EXISTS user_credentials") || !strings.Contains(string(down), "DROP INDEX IF EXISTS ux_users_google_subject") || !strings.Contains(string(down), "DROP INDEX IF EXISTS ux_user_credentials_user_oidc_issuer") {
		t.Fatal("down migration does not drop credentials")
	}
}
