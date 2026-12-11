package mfa

import (
	"context"
	"errors"
	"testing"
	"time"

	domainmfa "github.com/zazhedho/authkit/internal/domain/mfa"
)

type challengeSigner struct{ value Challenge }

func (s challengeSigner) GenerateMFAToken(string, []string, time.Time) (string, error) {
	return "signed", nil
}
func (s challengeSigner) ParseMFAToken(string) (Challenge, error) { return s.value, nil }

type challengeStore struct {
	used bool
	fail bool
}

func (s *challengeStore) IsConsumed(context.Context, string) (bool, error) {
	if s.fail {
		return false, errors.New("failure")
	}
	return s.used, nil
}
func (s *challengeStore) Consume(_ context.Context, _ string, _ time.Duration) (bool, error) {
	if s.fail {
		return false, errors.New("failure")
	}
	if s.used {
		return false, nil
	}
	s.used = true
	return true, nil
}

type challengeUsers struct {
	cutoff time.Time
	fail   bool
}

func (u *challengeUsers) TokensValidAfter(context.Context, string) (time.Time, error) {
	if u.fail {
		return time.Time{}, errors.New("failure")
	}
	return u.cutoff, nil
}

func TestChallengeRedeemAndComplete(t *testing.T) {
	ctx := context.Background()
	clock := time.Now()
	store := &challengeStore{}
	users := &challengeUsers{}
	value := Challenge{UserID: "user", JTI: "id", IssuedAt: clock, ExpiresAt: clock.Add(time.Minute), AuthTime: clock, AMR: []string{"pwd"}}
	svc := &Service{deps: Dependencies{Clock: func() time.Time { return clock }, ChallengeTokens: challengeSigner{value}, ChallengeStore: store, ChallengeUsers: users}}
	if raw, err := svc.IssueChallenge(ctx, "user", value.AMR, clock); err != nil || raw != "signed" {
		t.Fatal(err)
	}
	got, err := svc.RedeemChallenge(ctx, "signed")
	if err != nil || got.UserID != "user" {
		t.Fatal(err)
	}
	if _, err = svc.RedeemChallenge(ctx, "signed"); err != nil {
		t.Fatal("redeem consumed token before verification", err)
	}
	users.cutoff = clock
	if _, err = svc.RedeemChallenge(ctx, "signed"); err == nil {
		t.Fatal("accepted revoked token")
	}
	users.cutoff = time.Time{}
	users.fail = true
	if _, err = svc.RedeemChallenge(ctx, "signed"); err == nil {
		t.Fatal("accepted user lookup failure")
	}
	users.fail = false
	store.fail = true
	if _, err = svc.RedeemChallenge(ctx, "signed"); err == nil {
		t.Fatal("accepted store failure")
	}
	store.fail = false
	if err = svc.CompleteChallenge(ctx, got); err != nil {
		t.Fatal(err)
	}
	if err = svc.CompleteChallenge(ctx, got); err == nil {
		t.Fatal("accepted replay")
	}
	if _, err = svc.RedeemChallenge(ctx, "signed"); err == nil {
		t.Fatal("accepted consumed token")
	}
}

func TestCompleteChallengeRechecksRevocationCutoffBeforeConsuming(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*challengeUsers, time.Time)
	}{
		{name: "cutoff moves after redeem", set: func(users *challengeUsers, clock time.Time) { users.cutoff = clock.Add(time.Second) }},
		{name: "cutoff lookup fails", set: func(users *challengeUsers, _ time.Time) { users.fail = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			clock := time.Now()
			store := &challengeStore{}
			users := &challengeUsers{}
			value := Challenge{UserID: "user", JTI: "id", IssuedAt: clock, ExpiresAt: clock.Add(time.Minute)}
			svc := &Service{deps: Dependencies{Clock: func() time.Time { return clock }, ChallengeTokens: challengeSigner{value}, ChallengeStore: store, ChallengeUsers: users}}
			challenge, err := svc.RedeemChallenge(ctx, "signed")
			if err != nil {
				t.Fatal(err)
			}
			tc.set(users, clock)
			if err := svc.CompleteChallenge(ctx, challenge); !errors.Is(err, domainmfa.ErrOperation) || store.used {
				t.Fatalf("complete error=%v challenge_consumed=%v", err, store.used)
			}
		})
	}
}
