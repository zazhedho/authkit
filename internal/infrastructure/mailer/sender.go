package mailer

import (
	"context"
	"time"
)

// Sender delivers registration OTP emails. ttl is how long the code stays
// valid; implementations should state it in the message.
type Sender interface {
	SendOTP(ctx context.Context, to, code, appName string, ttl time.Duration) error
}

type VerificationSender interface {
	SendVerifyEmail(ctx context.Context, to, code, appName string, ttl time.Duration) error
	SendVerifyEmailLink(ctx context.Context, to, token, appName, verifyURL string, ttl time.Duration) error
}
