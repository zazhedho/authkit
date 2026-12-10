package router

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"github.com/zazhedho/authkit/internal/infrastructure/mailer"
	repositoryotp "github.com/zazhedho/authkit/internal/repositories/otp"
	serviceotp "github.com/zazhedho/authkit/internal/services/otp"
)

type verificationOTPSender struct{ code string }

func (s *verificationOTPSender) SendOTP(_ context.Context, _, code, _ string, _ time.Duration) error {
	s.code = code
	return nil
}
func (s *verificationOTPSender) SendVerifyEmail(ctx context.Context, to, code, app string, ttl time.Duration) error {
	return s.SendOTP(ctx, to, code, app, ttl)
}

func TestVerificationMailerImplemented(t *testing.T) {
	var sender any = &mailer.BrevoSender{}
	if _, ok := sender.(interface {
		SendVerifyEmail(context.Context, string, string, string, time.Duration) error
		SendVerifyEmailLink(context.Context, string, string, string, string, time.Duration) error
	}); !ok {
		t.Fatal("mailer does not implement verification delivery")
	}
}

func TestVerifyEmailCodeSingleUseAndPurposeIsolation(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	sender := &verificationOTPSender{}
	svc := serviceotp.NewService(repositoryotp.NewRepository(client), sender, serviceotp.Config{TTL: 5 * time.Minute, MaxAttempts: 2, RateLimit: 2, RateWindow: time.Minute, Cooldown: time.Minute, Secret: "secret"})
	ctx := context.Background()
	if err := svc.SendVerifyEmail(ctx, " Jane@Example.com "); err != nil {
		t.Fatal(err)
	}
	if err := svc.VerifyRegisterOTP(ctx, "jane@example.com", sender.code); err == nil {
		t.Fatal("verification code accepted for registration")
	}
	email, err := svc.VerifyEmail(ctx, " JANE@example.com ", sender.code)
	if err != nil || email != "jane@example.com" {
		t.Fatalf("email=%q err=%v", email, err)
	}
	if _, err := svc.VerifyEmail(ctx, email, sender.code); err == nil {
		t.Fatal("code reused")
	}
}
