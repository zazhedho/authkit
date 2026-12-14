package credential

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"gorm.io/gorm"

	domaincredential "github.com/zazhedho/authkit/internal/domain/credential"
	"github.com/zazhedho/authkit/internal/testutil"
)

func credentialPostgres(t *testing.T) (*gorm.DB, *Repository, string) {
	t.Helper()
	db := testutil.PostgresSchema(t, os.Getenv("AUTHKIT_TEST_DATABASE_URL"))
	id := uuid.NewString()
	if err := db.Exec(`INSERT INTO users (id, name, email, password) VALUES (?, 'Test', ?, 'hash')`, id, id+"@example.com").Error; err != nil {
		t.Fatal(err)
	}
	return db, NewRepository(db), id
}

func createCredential(t *testing.T, repo *Repository, userID, kind, identifier string) *domaincredential.Credential {
	t.Helper()
	item := &domaincredential.Credential{UserID: userID, Type: kind, Identifier: identifier}
	if err := repo.Create(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	return item
}

func TestPostgresCredentialCascadeAndUniqueIdentifier(t *testing.T) {
	db, repo, userID := credentialPostgres(t)
	createCredential(t, repo, userID, "oidc", "issuer|subject")
	duplicate := &domaincredential.Credential{UserID: userID, Type: "oidc", Identifier: "issuer|subject"}
	if err := repo.Create(t.Context(), duplicate); err == nil {
		t.Fatal("duplicate identifier accepted")
	}
	createCredential(t, repo, userID, "totp", "")
	createCredential(t, repo, userID, "totp", "")
	items, err := repo.ListByUser(t.Context(), userID)
	if err != nil || len(items) != 3 {
		t.Fatalf("credentials: %d, %v", len(items), err)
	}
	if err := db.Exec(`DELETE FROM users WHERE id = ?`, userID).Error; err != nil {
		t.Fatal(err)
	}
	var count int64
	if err := db.Raw(`SELECT count(*) FROM user_credentials WHERE user_id = ?`, userID).Scan(&count).Error; err != nil || count != 0 {
		t.Fatalf("remaining credentials: %d, %v", count, err)
	}
}

func TestPostgresCredentialFailuresAreAtomicAndBackoffGrows(t *testing.T) {
	db, repo, userID := credentialPostgres(t)
	item := createCredential(t, repo, userID, "totp", "")
	assertConcurrentCredentialFailureWinsOnce(t, repo, item.ID)
	assertLockedCredentialResetPreservesState(t, db, repo, userID, item.ID)
	assertCredentialBackoffGrows(t, db, repo, item.ID)
	assertCredentialAttemptsReset(t, db, repo, userID, item.ID)
	assertMissingCredentialTransitions(t, repo)
}

func assertConcurrentCredentialFailureWinsOnce(t *testing.T, repo *Repository, credentialID string) {
	t.Helper()
	const n = 16
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _, errs[i] = repo.RecordFailure(context.Background(), credentialID)
		}()
	}
	close(start)
	wg.Wait()
	wins := 0
	for _, err := range errs {
		if err == nil {
			wins++
		} else if !errors.Is(err, domaincredential.ErrCredentialLocked) {
			t.Fatalf("record failure: %v", err)
		}
	}
	if wins != 1 {
		t.Fatalf("successful failures = %d", wins)
	}
}

func assertLockedCredentialResetPreservesState(t *testing.T, db *gorm.DB, repo *Repository, userID, credentialID string) {
	t.Helper()
	if err := db.Exec(`UPDATE user_credentials SET locked_until = CURRENT_TIMESTAMP + INTERVAL '1 hour' WHERE id = ?`, credentialID).Error; err != nil {
		t.Fatal(err)
	}
	items, err := repo.ListByUser(t.Context(), userID)
	if err != nil || len(items) != 1 || items[0].FailedAttempts != 1 || items[0].LockedUntil == nil {
		t.Fatalf("first state: %+v, %v", items, err)
	}
	first := *items[0].LockedUntil
	if err := repo.ResetAttempts(t.Context(), credentialID); !errors.Is(err, domaincredential.ErrCredentialLocked) {
		t.Fatalf("reset while locked: %v", err)
	}
	items, err = repo.ListByUser(t.Context(), userID)
	if err != nil || len(items) != 1 || items[0].FailedAttempts != 1 || items[0].LockedUntil == nil || !items[0].LockedUntil.Equal(first) {
		t.Fatalf("locked state changed: %+v, %v", items, err)
	}
}

func assertCredentialBackoffGrows(t *testing.T, db *gorm.DB, repo *Repository, credentialID string) {
	t.Helper()
	if err := db.Exec(`UPDATE user_credentials SET locked_until = CURRENT_TIMESTAMP - INTERVAL '1 second' WHERE id = ?`, credentialID).Error; err != nil {
		t.Fatal(err)
	}
	count, second, err := repo.RecordFailure(t.Context(), credentialID)
	if err != nil || count != 2 || second == nil {
		t.Fatalf("second failure: %d %v %v", count, second, err)
	}
	var secondLock float64
	if err := db.Raw(`SELECT EXTRACT(EPOCH FROM (locked_until - CURRENT_TIMESTAMP)) FROM user_credentials WHERE id = ?`, credentialID).Scan(&secondLock).Error; err != nil || secondLock < 1 || secondLock > 2 {
		t.Fatalf("second lock lasts %f seconds, %v", secondLock, err)
	}
	for _, attempts := range []int{20, 40} {
		assertCredentialBackoffAtAttempts(t, db, repo, credentialID, attempts)
	}
}

func assertCredentialBackoffAtAttempts(t *testing.T, db *gorm.DB, repo *Repository, credentialID string, attempts int) {
	t.Helper()
	if err := db.Exec(`UPDATE user_credentials SET failed_attempts = ?, locked_until = CURRENT_TIMESTAMP - INTERVAL '1 second' WHERE id = ?`, attempts, credentialID).Error; err != nil {
		t.Fatal(err)
	}
	count, until, err := repo.RecordFailure(t.Context(), credentialID)
	if err != nil || count != attempts+1 || until == nil {
		t.Fatalf("capped failure: %d %v %v", count, until, err)
	}
	var seconds float64
	if err := db.Raw(`SELECT EXTRACT(EPOCH FROM (locked_until - CURRENT_TIMESTAMP)) FROM user_credentials WHERE id = ?`, credentialID).Scan(&seconds).Error; err != nil || seconds < 2040 || seconds > 2048 {
		t.Fatalf("capped lock: %f seconds, %v", seconds, err)
	}
}

func assertCredentialAttemptsReset(t *testing.T, db *gorm.DB, repo *Repository, userID, credentialID string) {
	t.Helper()
	if err := db.Exec(`UPDATE user_credentials SET locked_until = CURRENT_TIMESTAMP - INTERVAL '1 second' WHERE id = ?`, credentialID).Error; err != nil {
		t.Fatal(err)
	}
	if err := repo.ResetAttempts(t.Context(), credentialID); err != nil {
		t.Fatal(err)
	}
	items, err := repo.ListByUser(t.Context(), userID)
	if err != nil || len(items) != 1 || items[0].FailedAttempts != 0 || items[0].LockedUntil != nil {
		t.Fatalf("reset state: %+v, %v", items, err)
	}
}

func assertMissingCredentialTransitions(t *testing.T, repo *Repository) {
	t.Helper()
	missingID := uuid.NewString()
	if _, _, err := repo.RecordFailure(t.Context(), missingID); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("missing failure: %v", err)
	}
	if err := repo.ResetAttempts(t.Context(), missingID); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("missing reset: %v", err)
	}
}

func TestPostgresCredentialStepOnlyAdvancesOnce(t *testing.T) {
	_, repo, userID := credentialPostgres(t)
	item := createCredential(t, repo, userID, "totp", "")
	for _, tc := range []struct {
		step int64
		want bool
	}{{5, true}, {5, false}, {4, false}, {6, true}} {
		got, err := repo.AdvanceStep(t.Context(), item.ID, tc.step)
		if err != nil || got != tc.want {
			t.Fatalf("step %d: got %v, error %v", tc.step, got, err)
		}
	}
	const n = 16
	var wins atomic.Int32
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			var won bool
			won, errs[i] = repo.AdvanceStep(context.Background(), item.ID, 7)
			if won {
				wins.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if wins.Load() != 1 {
		t.Fatalf("winners = %d", wins.Load())
	}
}

func TestPostgresCredentialMigrationDown(t *testing.T) {
	db := testutil.PostgresSchema(t, os.Getenv("AUTHKIT_TEST_DATABASE_URL"))
	down, err := os.ReadFile("../../migrations/20260101000000_users_create_table.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(string(down)).Error; err != nil {
		t.Fatal(err)
	}
	var exists bool
	if err := db.Raw(`SELECT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = current_schema() AND c.relname = 'user_credentials')`).Scan(&exists).Error; err != nil || exists {
		t.Fatalf("table exists: %v, %v", exists, err)
	}
}
