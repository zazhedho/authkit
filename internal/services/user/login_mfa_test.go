package user

import (
	"context"
	"errors"
	"testing"
	"time"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	dtouser "github.com/zazhedho/authkit/internal/dto/user"
)

func TestFirstFactorGateRunsAfterPasswordAndEmailVerification(t *testing.T) {
	for _, tc := range []struct {
		name, password string
		require        bool
		want           error
		calls          int
	}{
		{"wrong password", "wrong", true, domainuser.ErrInvalidCredentials, 0},
		{"unverified email", "Passw0rd!x", true, domainuser.ErrEmailNotVerified, 0},
		{"first factor accepted", "Passw0rd!x", false, errors.New("stop"), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := &userRepoMock{emailUser: domainuser.Users{ID: "u", Password: hashAt(t, "Passw0rd!x", weakCost)}}
			calls := 0
			_, err := loginService(t, repo, false).LoginUser(context.Background(), dtouser.Login{Identifier: "a@example.com", Password: tc.password}, dtouser.LoginMetadata{
				RequireVerifiedEmail: func() (bool, error) { return tc.require, nil },
				AfterFirstFactor: func(u domainuser.Users, at time.Time) error {
					calls++
					if u.ID != "u" || at.IsZero() {
						t.Error("invalid first factor metadata")
					}
					return tc.want
				},
			})
			if !errors.Is(err, tc.want) || calls != tc.calls || len(repo.fields) != 0 {
				t.Fatalf("err=%v calls=%d fields=%v", err, calls, repo.fields)
			}
		})
	}
}
