package router

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	servicereset "github.com/zazhedho/authkit/internal/services/reset"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	repositoryreset "github.com/zazhedho/authkit/internal/repositories/reset"
)

func TestVerifyEmailLinkSingleUseAndPurposeIsolation(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	sender := &resetVerificationSender{}
	svc := servicereset.NewService(repositoryreset.NewRepository(client), sender, servicereset.Config{TTL: 15 * time.Minute, Cooldown: time.Minute, RateWindow: time.Minute, RateLimit: 2, Secret: "secret", URLTemplate: "https://example.com/reset?token={token}"})
	ctx := context.Background()
	if err := svc.SendVerifyEmailLink(ctx, " Jane@Example.com "); err != nil {
		t.Fatal(err)
	}
	if sender.resetURL != "" {
		t.Fatalf("verification used password reset URL: %q", sender.resetURL)
	}
	raw, err := base64.RawURLEncoding.DecodeString(sender.token)
	if err != nil || len(raw) != 32 {
		t.Fatalf("token bytes=%d err=%v", len(raw), err)
	}
	if _, err := svc.VerifyReset(ctx, sender.token); err == nil {
		t.Fatal("verification token accepted for reset")
	}
	email, err := svc.VerifyEmailLink(ctx, sender.token)
	if err != nil || email != "jane@example.com" {
		t.Fatalf("email=%q err=%v", email, err)
	}
	if _, err := svc.VerifyEmailLink(ctx, sender.token); err == nil {
		t.Fatal("token reused")
	}
}

type resetVerificationSender struct{ token, resetURL string }

func (s *resetVerificationSender) SendPasswordReset(_ context.Context, _, token, _, url string, _ time.Duration) error {
	s.token, s.resetURL = token, url
	return nil
}
func (s *resetVerificationSender) SendVerifyEmailLink(ctx context.Context, to, token, app, url string, ttl time.Duration) error {
	return s.SendPasswordReset(ctx, to, token, app, url, ttl)
}
