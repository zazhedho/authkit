package router

import (
	"errors"
	"os"
	"testing"

	"github.com/google/uuid"

	domaincredential "github.com/zazhedho/authkit/internal/domain/credential"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	dtouser "github.com/zazhedho/authkit/internal/dto/user"
	repositorycredential "github.com/zazhedho/authkit/internal/repositories/credential"
	repositoryuser "github.com/zazhedho/authkit/internal/repositories/user"
	serviceuser "github.com/zazhedho/authkit/internal/services/user"
	"github.com/zazhedho/authkit/internal/testutil"
)

func TestPostgresSoftDeletedOIDCIdentityCannotLogIn(t *testing.T) {
	db := testutil.PostgresSchema(t, os.Getenv("AUTHKIT_TEST_DATABASE_URL"))
	users := repositoryuser.NewRepository(db)
	credentials := repositorycredential.NewRepository(db)
	userID := uuid.NewString()
	email := uuid.NewString() + "@deleted.test"
	if err := db.Exec(`INSERT INTO users (id, name, email, password, role) VALUES (?, 'N', ?, 'x', 'viewer')`, userID, email).Error; err != nil {
		t.Fatal(err)
	}
	identity := serviceuser.OIDCIdentity{Issuer: "https://accounts.google.com", Subject: "google-subject", Email: email, EmailVerified: true}
	if err := credentials.Create(t.Context(), &domaincredential.Credential{
		UserID:     userID,
		Type:       "oidc",
		Identifier: identity.Issuer + "|" + identity.Subject,
		Config:     []byte(`{"issuer":"https://accounts.google.com","subject":"google-subject","provider":"google"}`),
	}); err != nil {
		t.Fatal(err)
	}
	if err := users.Delete(t.Context(), userID); err != nil {
		t.Fatal(err)
	}
	if _, err := credentials.GetByIdentifier(t.Context(), "oidc", identity.Issuer+"|"+identity.Subject); !errors.Is(err, domaincredential.ErrNotFound) {
		t.Fatalf("deleted identity lookup = %v, want not found", err)
	}

	svc := serviceuser.NewService(users, nil, nil, nil, serviceuser.Options{Credentials: credentials})
	_, _, err := svc.LoginWithOIDC(t.Context(), "google", identity, dtouser.LoginMetadata{}, false)
	if !errors.Is(err, domainuser.ErrPublicRegistrationDisabled) {
		t.Fatalf("login error = %v, want ErrPublicRegistrationDisabled", err)
	}
}
