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

func TestGoogleRegistrationEmitsAfterAccountCreation(t *testing.T) {
	withGoogleIdentity(t, googleTokenInfo{Email: "new@example.com", EmailVerified: "true", Subject: "sub-9", Name: "New"})
	repo := &userRepoMock{emailErr: domainuser.ErrNotFound}
	svc, _ := googleService(t, repo)
	recorder := &eventRecorder{}
	svc.Events = recorder
	user, created, err := svc.LoginWithGoogle(context.Background(), dtouser.GoogleLogin{IDToken: "dummy"}, dtouser.LoginMetadata{}, true)
	if err != nil || !created || recorder.kind != domainuser.Register || recorder.user != user.ID {
		t.Fatalf("created=%v err=%v event=%+v", created, err, recorder)
	}
}

func TestGoogleRegistrationHonorsVeto(t *testing.T) {
	withGoogleIdentity(t, googleTokenInfo{Email: "new@example.com", EmailVerified: "true", Subject: "sub-9"})
	repo := &userRepoMock{emailErr: domainuser.ErrNotFound}
	svc, _ := googleService(t, repo)
	svc.BeforeRegister = func(context.Context, string) error { return errors.New("private hook detail") }
	_, created, err := svc.LoginWithGoogle(context.Background(), dtouser.GoogleLogin{IDToken: "t"}, dtouser.LoginMetadata{}, true)
	if created || !errors.Is(err, domainuser.ErrPublicRegistrationDisabled) {
		t.Fatalf("created=%v err=%v", created, err)
	}
}
