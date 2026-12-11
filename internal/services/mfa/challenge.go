package mfa

import (
	"context"
	"time"

	domainmfa "github.com/zazhedho/authkit/internal/domain/mfa"
)

type Challenge = domainmfa.Challenge

func (s *Service) IssueChallenge(_ context.Context, userID string, amr []string, authTime time.Time) (string, error) {
	if missing(s.deps.ChallengeTokens) {
		return "", domainmfa.ErrOperation
	}
	raw, err := s.deps.ChallengeTokens.GenerateMFAToken(userID, amr, authTime)
	if err != nil {
		return "", domainmfa.ErrOperation
	}
	return raw, nil
}
func (s *Service) RedeemChallenge(ctx context.Context, raw string) (Challenge, error) {
	if missing(s.deps.ChallengeTokens) || missing(s.deps.ChallengeStore) || missing(s.deps.ChallengeUsers) {
		return Challenge{}, domainmfa.ErrOperation
	}
	c, err := s.deps.ChallengeTokens.ParseMFAToken(raw)
	if err != nil || c.UserID == "" || c.JTI == "" || c.IssuedAt.IsZero() || !c.ExpiresAt.After(s.deps.Clock()) {
		return Challenge{}, domainmfa.ErrOperation
	}
	cutoff, err := s.deps.ChallengeUsers.TokensValidAfter(ctx, c.UserID)
	if err != nil || (!cutoff.IsZero() && c.IssuedAt.UnixMilli() <= cutoff.UnixMilli()) {
		return Challenge{}, domainmfa.ErrOperation
	}
	used, err := s.deps.ChallengeStore.IsConsumed(ctx, c.JTI)
	if err != nil || used {
		return Challenge{}, domainmfa.ErrOperation
	}
	return c, nil
}
func (s *Service) CompleteChallenge(ctx context.Context, c Challenge) error {
	if missing(s.deps.ChallengeStore) || missing(s.deps.ChallengeUsers) || c.UserID == "" || c.JTI == "" || c.IssuedAt.IsZero() {
		return domainmfa.ErrOperation
	}
	ttl := c.ExpiresAt.Sub(s.deps.Clock())
	if ttl <= 0 {
		return domainmfa.ErrOperation
	}
	cutoff, err := s.deps.ChallengeUsers.TokensValidAfter(ctx, c.UserID)
	if err != nil || (!cutoff.IsZero() && c.IssuedAt.UnixMilli() <= cutoff.UnixMilli()) {
		return domainmfa.ErrOperation
	}
	ok, err := s.deps.ChallengeStore.Consume(ctx, c.JTI, ttl)
	if err != nil || !ok {
		return domainmfa.ErrOperation
	}
	return nil
}
