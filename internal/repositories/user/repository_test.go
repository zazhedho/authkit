package user

import (
	"context"
	"database/sql/driver"
	"errors"
	"regexp"
	"testing"

	dtoshared "github.com/zazhedho/authkit/internal/dto/shared"

	"github.com/DATA-DOG/go-sqlmock"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
)

func newDryRunDB(t *testing.T) *gorm.DB {
	t.Helper()
	sqlDB, _, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB, PreferSimpleProtocol: true}), &gorm.Config{
		DryRun:                 true,
		SkipDefaultTransaction: true,
	})
	if err != nil {
		t.Fatalf("open gorm: %v", err)
	}
	return db
}

func TestUserRepositoryDryRun(t *testing.T) {
	repo := NewRepository(newDryRunDB(t))
	ctx := context.Background()

	if _, err := repo.GetByEmail(ctx, "jane@example.com"); err != nil {
		t.Fatalf("get by email: %v", err)
	}
	if _, err := repo.GetByPhone(ctx, "08123456789"); err != nil {
		t.Fatalf("get by phone: %v", err)
	}
	if _, _, err := repo.GetAll(ctx, dtoshared.ListRequest{
		Search:         "jane",
		Filters:        map[string]any{"role": "admin", "email": "jane@example.com"},
		OrderBy:        "email",
		OrderDirection: "ASC",
		Limit:          10,
	}); err != nil {
		t.Fatalf("get all: %v", err)
	}
}

func TestUserRepositoryStoreOmitsEmptyPhone(t *testing.T) {
	sqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB, PreferSimpleProtocol: true}), &gorm.Config{
		SkipDefaultTransaction: true,
	})
	if err != nil {
		t.Fatalf("open gorm: %v", err)
	}

	repo := NewRepository(db)
	mock.ExpectExec(regexp.QuoteMeta(`INSERT INTO "users" ("id","username","name","email","password","role","role_id","email_verified_at","phone_verified_at","last_login_at","last_login_ip","last_login_user_agent","password_changed_at","tokens_valid_after","login_provider","avatar_url","metadata","created_at","updated_at","deleted_at") VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`)).
		WithArgs(anyArgs(20)...).
		WillReturnResult(sqlmock.NewResult(0, 1))

	err = repo.Store(context.Background(), domainuser.Users{
		ID:       "user-1",
		Name:     "Google User",
		Email:    "google@example.com",
		Phone:    "",
		Password: "hashed",
		Role:     "member",
	})
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestBuildUpdatesRejectsGoogleSubject(t *testing.T) {
	if _, err := buildUpdates(map[string]any{"google_subject": "sub-1"}, false); err == nil {
		t.Fatal("google_subject remains an updatable user column")
	}
}

func TestUpdateFieldsIfEmailMatchesGuardsTheUpdate(t *testing.T) {
	sqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB, PreferSimpleProtocol: true}), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	const id, email = "user-1", "jane@example.com"
	mock.ExpectBegin()
	mock.ExpectExec(regexp.QuoteMeta(`UPDATE "users" SET "login_provider"=$1,"updated_at"=$2 WHERE id = $3 AND email = $4 AND "users"."deleted_at" IS NULL`)).
		WithArgs("google", sqlmock.AnyArg(), id, email).
		WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectRollback()

	err = NewRepository(db).UpdateFieldsIfEmailMatches(context.Background(), id, email, map[string]any{"login_provider": "google"})
	if !errors.Is(err, domainuser.ErrNotFound) {
		t.Fatalf("update error = %v, want ErrNotFound", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestUserRepositoryDeleteRemovesCredentialsAfterSoftDelete(t *testing.T) {
	sqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB, PreferSimpleProtocol: true}), &gorm.Config{
		SkipDefaultTransaction: true,
	})
	if err != nil {
		t.Fatalf("open gorm: %v", err)
	}

	const id = "user-1"
	mock.ExpectBegin()
	mock.ExpectQuery(regexp.QuoteMeta(`SELECT "role" FROM "users" WHERE id = $1 AND "users"."deleted_at" IS NULL LIMIT $2`)).
		WithArgs(id, 1).
		WillReturnRows(sqlmock.NewRows([]string{"role"}).AddRow("viewer"))
	mock.ExpectExec(regexp.QuoteMeta(`UPDATE "users" SET "deleted_at"=$1 WHERE id = $2 AND "users"."deleted_at" IS NULL`)).
		WithArgs(sqlmock.AnyArg(), id).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(regexp.QuoteMeta(`DELETE FROM user_credentials WHERE user_id = $1`)).
		WithArgs(id).
		WillReturnResult(sqlmock.NewResult(0, 2))
	mock.ExpectCommit()

	if err := NewRepository(db).Delete(context.Background(), id); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func anyArgs(total int) []driver.Value {
	args := make([]driver.Value, 0, total)
	for i := 0; i < total; i++ {
		args = append(args, sqlmock.AnyArg())
	}
	return args
}
