package user

import (
	"context"
	"errors"
	"testing"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	dtouser "github.com/zazhedho/authkit/internal/dto/user"
)

type verifyEmailSender struct{ email string }

func (s *verifyEmailSender) SendVerifyEmail(_ context.Context, email string) error {
	s.email = email
	return nil
}

type failingVerifyEmailSender struct{}

func (failingVerifyEmailSender) SendVerifyEmail(context.Context, string) error {
	return errors.New("delivery failed")
}

func TestUpdateSucceedsWhenVerificationDeliveryFails(t *testing.T) {
	repo := &userRepoMock{user: hashedUser(t, "u1", "Passw0rd!x"), emailErr: domainuser.ErrNotFound}
	svc := newTestUserService(t, repo, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	svc.EmailVerification = failingVerifyEmailSender{}
	updated, err := svc.Update(context.Background(), authActor("u1", "N", "viewer"), "u1", dtouser.Update{Email: "new@x.io", CurrentPassword: "Passw0rd!x"})
	if err != nil || updated.Email != "new@x.io" || repo.fields["email"] != "new@x.io" {
		t.Fatalf("updated email=%q fields=%v err=%v", updated.Email, repo.fields, err)
	}
}

func TestMarkEmailVerifiedNormalizesAddress(t *testing.T) {
	repo := &userRepoMock{}
	svc := newTestUserService(t, repo, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	if err := svc.MarkEmailVerified(context.Background(), " Jane@Example.com "); err != nil {
		t.Fatal(err)
	}
	if repo.verifiedEmail != "jane@example.com" {
		t.Fatalf("email=%q", repo.verifiedEmail)
	}
}

func TestUpdateSendsVerificationToNewEmail(t *testing.T) {
	repo := &userRepoMock{user: hashedUser(t, "u1", "Passw0rd!x"), emailErr: domainuser.ErrNotFound}
	svc := newTestUserService(t, repo, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	sender := &verifyEmailSender{}
	svc.EmailVerification = sender
	_, err := svc.Update(context.Background(), authActor("u1", "N", "viewer"), "u1", dtouser.Update{Email: " NEW@x.io ", CurrentPassword: "Passw0rd!x"})
	if err != nil || sender.email != "new@x.io" || repo.fields["email_verified_at"] != nil {
		t.Fatalf("email=%q fields=%v err=%v", sender.email, repo.fields, err)
	}
}
