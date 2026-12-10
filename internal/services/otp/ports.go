package otp

import (
	"context"
	"time"
)

type Repository interface {
	SetOTP(ctx context.Context, email, hashed string, ttl time.Duration) error
	GetOTP(ctx context.Context, email string) (string, error)
	ConsumeOTP(ctx context.Context, email, hashed string) (bool, error)
	DeleteOTP(ctx context.Context, email string) error
	IncrementAttempts(ctx context.Context, email string, ttl time.Duration) (int, error)
	ResetAttempts(ctx context.Context, email string) error
	SetCooldown(ctx context.Context, email string, ttl time.Duration) error
	GetCooldownTTL(ctx context.Context, email string) (time.Duration, error)
	ClearCooldown(ctx context.Context, email string) error
	IncrementSendCount(ctx context.Context, email string, ttl time.Duration) (int, time.Duration, error)
	ClearSendCount(ctx context.Context, email string) error
}

// Mailer delivers the registration code. ttl is how long the code stays valid.
type Mailer interface {
	SendOTP(ctx context.Context, to, code, appName string, ttl time.Duration) error
}

type VerificationMailer interface {
	SendVerifyEmail(context.Context, string, string, string, time.Duration) error
}
