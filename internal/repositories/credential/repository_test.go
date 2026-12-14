package credential

import (
	"context"
	"database/sql/driver"
	"errors"

	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/DATA-DOG/go-sqlmock"
	"gorm.io/gorm"

	domaincredential "github.com/zazhedho/authkit/internal/domain/credential"
	"github.com/zazhedho/authkit/internal/testutil"
)

func TestAtomicCredentialStateTransitions(t *testing.T) {
	db, mock := testutil.NewMockDB(t)
	repo := NewRepository(db)
	locked := time.Now().Add(time.Minute)
	mock.ExpectQuery(`UPDATE user_credentials SET failed_attempts.*WHERE.*RETURNING`).WillReturnRows(sqlmock.NewRows([]string{"failed_attempts", "locked_until"}).AddRow(1, locked))
	count, until, err := repo.RecordFailure(t.Context(), "id")
	if err != nil || count != 1 || until == nil || !until.Equal(locked) {
		t.Fatalf("failure state: %d %v %v", count, until, err)
	}
	mock.ExpectQuery(`UPDATE user_credentials SET failed_attempts.*WHERE.*RETURNING`).WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow("id"))
	if err := repo.ResetAttempts(t.Context(), "id"); err != nil {
		t.Fatal(err)
	}
	mock.ExpectQuery(`UPDATE user_credentials SET last_used_step.*WHERE.*last_used_step.*RETURNING`).WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow("id"))
	advanced, err := repo.AdvanceStep(t.Context(), "id", 123)
	if err != nil || !advanced {
		t.Fatalf("advance: %v %v", advanced, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCredentialCreateDoesNotExposeDatabaseError(t *testing.T) {
	db, mock := testutil.NewMockDB(t)
	mock.ExpectExec(`INSERT INTO user_credentials`).WillReturnError(errors.New("private credential config"))
	err := NewRepository(db).Create(t.Context(), &domaincredential.Credential{Config: []byte(`{}`)})
	if err == nil || strings.Contains(err.Error(), "private credential config") {
		t.Fatalf("unsafe error: %v", err)
	}
}

func TestCredentialReadDoesNotExposeDatabaseError(t *testing.T) {
	db, mock := testutil.NewMockDB(t)
	mock.ExpectQuery(`SELECT .* FROM user_credentials WHERE user_id`).WillReturnError(errors.New("private credential config"))
	_, err := NewRepository(db).ListByUser(t.Context(), "user")
	if err == nil || strings.Contains(err.Error(), "private credential config") {
		t.Fatalf("unsafe error: %v", err)
	}
}

func TestCreateReturnsGeneratedCredentialID(t *testing.T) {
	db, mock := testutil.NewMockDB(t)
	mock.ExpectExec(`INSERT INTO user_credentials`).WillReturnResult(sqlmock.NewResult(0, 1))
	item := domaincredential.Credential{UserID: "user", Type: "totp", Config: []byte(`{}`)}
	if err := NewRepository(db).Create(t.Context(), &item); err != nil {
		t.Fatal(err)
	}
	if item.ID == "" {
		t.Fatal("generated ID was not returned")
	}
}

func TestCredentialLookupRejectsEmptyIdentifier(t *testing.T) {
	db, _ := testutil.NewMockDB(t)
	_, err := NewRepository(db).GetByIdentifier(t.Context(), "totp", "")
	if err == nil || !errors.Is(err, domaincredential.ErrNotFound) {
		t.Fatalf("expected not found, got %v", err)
	}
}

func TestCredentialLookupReturnsDomainNotFound(t *testing.T) {
	db, mock := testutil.NewMockDB(t)
	mock.ExpectQuery(`SELECT .* FROM user_credentials WHERE type`).WillReturnRows(sqlmock.NewRows([]string{"id", "user_id", "type", "identifier", "config"}))
	_, err := NewRepository(db).GetByIdentifier(t.Context(), "oidc", "issuer|subject")
	if !errors.Is(err, domaincredential.ErrNotFound) {
		t.Fatalf("err = %v, want credential not found", err)
	}
}

func TestCredentialCRUD(t *testing.T) {
	db, mock := testutil.NewMockDB(t)
	repo := NewRepository(db)
	item := domaincredential.Credential{ID: "id", UserID: "user", Type: "oidc", Identifier: "issuer|subject", Config: []byte(`{}`)}
	mock.ExpectExec(`INSERT INTO user_credentials`).WillReturnResult(sqlmock.NewResult(0, 1))
	if err := repo.Create(t.Context(), &item); err != nil {
		t.Fatal(err)
	}
	columns := []string{"id", "user_id", "type", "identifier", "config"}
	mock.ExpectQuery(`SELECT .* FROM user_credentials WHERE user_id`).WillReturnRows(sqlmock.NewRows(columns).AddRow("id", "user", "oidc", "issuer|subject", `{}`))
	list, err := repo.ListByUser(t.Context(), "user")
	if err != nil || len(list) != 1 || list[0].ID != "id" {
		t.Fatalf("list: %v %v", list, err)
	}
	mock.ExpectQuery(`SELECT .* FROM user_credentials WHERE type`).WillReturnRows(sqlmock.NewRows(columns).AddRow("id", "user", "oidc", "issuer|subject", `{}`))
	got, err := repo.GetByIdentifier(t.Context(), "oidc", "issuer|subject")
	if err != nil || got.ID != "id" {
		t.Fatalf("get: %v %v", got.ID, err)
	}
	mock.ExpectExec(`DELETE FROM user_credentials WHERE id`).WillReturnResult(sqlmock.NewResult(0, 1))
	if err := repo.Delete(t.Context(), "id"); err != nil {
		t.Fatal(err)
	}
	mock.ExpectExec(`DELETE FROM user_credentials WHERE user_id`).WillReturnResult(sqlmock.NewResult(0, 1))
	if err := repo.DeleteByUser(t.Context(), "user"); err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCredentialLockedAndMissingTransitions(t *testing.T) {
	for _, operation := range []string{"failure", "reset"} {
		for _, exists := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/exists=%t", operation, exists), func(t *testing.T) {
				assertCredentialLockedOrMissingTransition(t, operation, exists)
			})
		}
	}
}

func assertCredentialLockedOrMissingTransition(t *testing.T, operation string, exists bool) {
	t.Helper()
	db, mock := testutil.NewMockDB(t)
	mock.ExpectQuery(`UPDATE user_credentials SET failed_attempts.*RETURNING`).WillReturnRows(sqlmock.NewRows([]string{"id"}))
	rows := sqlmock.NewRows([]string{"id"})
	if exists {
		rows.AddRow("id")
	}
	mock.ExpectQuery(`SELECT .* FROM user_credentials WHERE id`).WithArgs("id").WillReturnRows(rows)
	repo := NewRepository(db)
	var err error
	if operation == "failure" {
		_, _, err = repo.RecordFailure(t.Context(), "id")
	} else {
		err = repo.ResetAttempts(t.Context(), "id")
	}
	if exists && (!errors.Is(err, domaincredential.ErrCredentialLocked) || strings.Contains(strings.ToLower(err.Error()), "sql")) {
		t.Fatalf("locked error = %v", err)
	}
	if !exists && !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("missing error = %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCredentialListReadsLockState(t *testing.T) {
	db, mock := testutil.NewMockDB(t)
	locked := time.Now().Add(time.Minute).UTC()
	mock.ExpectQuery(`SELECT .* FROM user_credentials WHERE user_id`).WithArgs("user").WillReturnRows(sqlmock.NewRows([]string{"id", "locked_until"}).AddRow("id", locked))
	items, err := NewRepository(db).ListByUser(t.Context(), "user")
	if err != nil || len(items) != 1 || items[0].LockedUntil == nil || !items[0].LockedUntil.Equal(locked) {
		t.Fatalf("lock state: %v, %v", items, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCredentialTransitionLookupDoesNotExposeDatabaseError(t *testing.T) {
	for _, operation := range []string{"failure", "reset"} {
		t.Run(operation, func(t *testing.T) {
			db, mock := testutil.NewMockDB(t)
			mock.ExpectQuery(`UPDATE user_credentials SET failed_attempts.*RETURNING`).WillReturnRows(sqlmock.NewRows([]string{"id"}))
			mock.ExpectQuery(`SELECT .* FROM user_credentials WHERE id`).WillReturnError(errors.New("SELECT private credential data"))
			repo := NewRepository(db)
			var err error
			if operation == "failure" {
				_, _, err = repo.RecordFailure(t.Context(), "id")
			} else {
				err = repo.ResetAttempts(t.Context(), "id")
			}
			if err == nil || strings.Contains(err.Error(), "SELECT") || strings.Contains(err.Error(), "private") {
				t.Fatalf("unsafe error: %v", err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type mfaRepositoryTransitionCase struct {
	name, query string
	args        []any
	call        func(*Repository) (bool, error)
}

func TestMFARepositoryTransitions(t *testing.T) {
	for _, tc := range []mfaRepositoryTransitionCase{
		{"confirm", `UPDATE user_credentials SET confirmed_at = CURRENT_TIMESTAMP WHERE id = .* AND confirmed_at IS NULL RETURNING id`, []any{"id"}, func(r *Repository) (bool, error) { return r.Confirm(context.Background(), "id") }},
		{"confirm_config", `UPDATE user_credentials SET confirmed_at = CURRENT_TIMESTAMP WHERE id = .* AND confirmed_at IS NULL AND config::text = .* RETURNING id`, []any{"id", `{"old":1}`}, func(r *Repository) (bool, error) {
			return r.ConfirmConfig(context.Background(), "id", []byte(`{"old":1}`))
		}},
		{"replace", `UPDATE user_credentials SET config = .* WHERE id = .* AND config = .* RETURNING id`, []any{`{"new":1}`, "id", `{"old":1}`}, func(r *Repository) (bool, error) {
			return r.ReplaceConfig(context.Background(), "id", []byte(`{"old":1}`), []byte(`{"new":1}`))
		}},
		{"replace_unconfirmed", `UPDATE user_credentials SET config = .* WHERE id = .* AND confirmed_at IS NULL AND config::text = .* RETURNING id`, []any{`{"new":1}`, "id", `{"old":1}`}, func(r *Repository) (bool, error) {
			return r.ReplaceUnconfirmedConfig(context.Background(), "id", []byte(`{"old":1}`), []byte(`{"new":1}`))
		}},
		{"consume", `UPDATE user_credentials SET config = .*jsonb_set.*last_used_at = CURRENT_TIMESTAMP.*WHERE.*type = .*jsonb_exists.*RETURNING id`, []any{"hash", "id", "backup_codes", "hash"}, func(r *Repository) (bool, error) { return r.ConsumeBackupCode(context.Background(), "id", "hash") }},
	} {
		for _, state := range []string{"changed", "unchanged", "error"} {
			t.Run(tc.name+"/"+state, func(t *testing.T) {
				runMFARepositoryTransition(t, tc, state)
			})
		}
	}
}

func runMFARepositoryTransition(t *testing.T, tc mfaRepositoryTransitionCase, state string) {
	t.Helper()
	db, mock := testutil.NewMockDB(t)
	expectation := mock.ExpectQuery(tc.query)
	args := make([]driver.Value, len(tc.args))
	for i, arg := range tc.args {
		args[i] = arg
	}
	expectation.WithArgs(args...)
	if state == "error" {
		expectation.WillReturnError(errors.New("SELECT secret SQL"))
	} else {
		rows := sqlmock.NewRows([]string{"id"})
		if state == "changed" {
			rows.AddRow("id")
		}
		expectation.WillReturnRows(rows)
	}
	changed, err := tc.call(NewRepository(db))
	if changed != (state == "changed") || (err != nil) != (state == "error") || (err != nil && strings.Contains(err.Error(), "SELECT")) {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestMFAGetAndMarkUsed(t *testing.T) {
	db, mock := testutil.NewMockDB(t)
	repo := NewRepository(db)
	mock.ExpectQuery(`SELECT .* FROM user_credentials WHERE user_id = .* AND type =`).WithArgs("user", "totp").WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow("id"))
	item, err := repo.GetByUserAndType(t.Context(), "user", "totp")
	if err != nil || item.ID != "id" {
		t.Fatalf("item=%+v err=%v", item, err)
	}
	mock.ExpectQuery(`SELECT .* FROM user_credentials WHERE user_id = .* AND type =`).WithArgs("user", "totp").WillReturnRows(sqlmock.NewRows([]string{"id"}))
	if _, err := repo.GetByUserAndType(t.Context(), "user", "totp"); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("missing: %v", err)
	}
	mock.ExpectQuery(`SELECT .* FROM user_credentials WHERE user_id = .* AND type =`).WillReturnError(errors.New("SELECT secret SQL"))
	if _, err := repo.GetByUserAndType(t.Context(), "user", "totp"); err == nil || strings.Contains(err.Error(), "SELECT") {
		t.Fatalf("unsafe error: %v", err)
	}
	mock.ExpectExec(`UPDATE user_credentials SET last_used_at = CURRENT_TIMESTAMP WHERE id =`).WithArgs("id").WillReturnResult(sqlmock.NewResult(0, 1))
	if err := repo.MarkUsed(t.Context(), "id"); err != nil {
		t.Fatal(err)
	}
	mock.ExpectExec(`UPDATE user_credentials SET last_used_at = CURRENT_TIMESTAMP WHERE id =`).WillReturnError(errors.New("UPDATE secret SQL"))
	if err := repo.MarkUsed(t.Context(), "id"); err == nil || strings.Contains(err.Error(), "UPDATE") {
		t.Fatalf("unsafe error: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCredentialCreateMapsDuplicate(t *testing.T) {
	for _, duplicate := range []error{gorm.ErrDuplicatedKey, &pgconn.PgError{Code: "23505", Message: "secret SQL"}} {
		db, mock := testutil.NewMockDB(t)
		mock.ExpectExec(`INSERT INTO user_credentials`).WillReturnError(duplicate)
		err := NewRepository(db).Create(t.Context(), &domaincredential.Credential{})
		if !errors.Is(err, gorm.ErrDuplicatedKey) || !errors.Is(err, domaincredential.ErrDuplicate) || strings.Contains(err.Error(), "secret") {
			t.Fatalf("duplicate: %v", err)
		}
	}
}

type typedDeleter interface {
	DeleteByUserAndTypes(context.Context, string, ...string) (int64, error)
}

func TestDeleteByUserAndTypes(t *testing.T) {
	for _, state := range []string{"deleted", "none", "error"} {
		t.Run(state, func(t *testing.T) {
			runDeleteByUserState(t, state)
		})
	}
}

func runDeleteByUserState(t *testing.T, state string) {
	t.Helper()
	db, mock := testutil.NewMockDB(t)
	d, ok := any(NewRepository(db)).(typedDeleter)
	if !ok {
		t.Fatal("typed delete unavailable")
	}
	q := mock.ExpectExec(`DELETE FROM user_credentials WHERE user_id = .* AND type IN`).WithArgs("user", "totp", "backup_codes")
	switch state {
	case "error":
		q.WillReturnError(errors.New("private SQL"))
	case "deleted":
		q.WillReturnResult(sqlmock.NewResult(0, 2))
	default:
		q.WillReturnResult(sqlmock.NewResult(0, 0))
	}
	n, err := d.DeleteByUserAndTypes(t.Context(), "user", "totp", "backup_codes")
	if state == "error" {
		if err == nil || strings.Contains(err.Error(), "private") {
			t.Fatal(err)
		}
	} else if err != nil || n != int64(2*btoiRepo(state == "deleted")) {
		t.Fatal(n, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
func btoiRepo(b bool) int {
	if b {
		return 1
	}
	return 0
}
