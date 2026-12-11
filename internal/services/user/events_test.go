package user

import (
	"context"
	"errors"
	"testing"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	dtouser "github.com/zazhedho/authkit/internal/dto/user"
)

type eventRecorder struct{ kind, user string }

func (r *eventRecorder) Emit(_ context.Context, kind, user string) { r.kind, r.user = kind, user }

func TestResetPasswordEmitsAfterDatabaseChange(t *testing.T) {
	repo := &userRepoMock{emailUser: hashedUser(t, "u1", "OldPassw0rd!")}
	svc := newTestUserService(t, repo, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	recorder := &eventRecorder{}
	svc.Events = recorder
	if err := svc.ResetPasswordByEmail(context.Background(), "u1@x.io", "NewPassw0rd!"); err != nil {
		t.Fatal(err)
	}
	if recorder.kind != domainuser.PasswordChanged || recorder.user != "u1" {
		t.Fatalf("event %+v", recorder)
	}
}

func TestOIDCRegistrationEmitsAfterAccountCreation(t *testing.T) {
	repo := &userRepoMock{emailErr: domainuser.ErrNotFound}
	svc, _ := oidcService(t, repo, &oidcCredentialsMock{})
	recorder := &eventRecorder{}
	svc.Events = recorder
	identity := oidcIdentity(oidcTestIssuer, "sub-9", "new@example.com", true)
	user, created, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, true)
	if err != nil || !created || recorder.kind != domainuser.Register || recorder.user != user.ID {
		t.Fatalf("created=%v err=%v event=%+v", created, err, recorder)
	}
}

func TestOIDCRegistrationHonorsVeto(t *testing.T) {
	repo := &userRepoMock{emailErr: domainuser.ErrNotFound}
	svc, _ := oidcService(t, repo, &oidcCredentialsMock{})
	svc.BeforeRegister = func(context.Context, string) error { return errors.New("private hook detail") }
	identity := oidcIdentity(oidcTestIssuer, "sub-9", "new@example.com", true)
	_, created, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, true)
	if created || !errors.Is(err, domainuser.ErrPublicRegistrationDisabled) {
		t.Fatalf("created=%v err=%v", created, err)
	}
}
