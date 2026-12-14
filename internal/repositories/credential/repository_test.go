package credential

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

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
	if err == nil || !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("expected not found, got %v", err)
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
