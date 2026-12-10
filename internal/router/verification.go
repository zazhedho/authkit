package router

import (
	"context"

	serviceotp "github.com/zazhedho/authkit/internal/services/otp"
	servicereset "github.com/zazhedho/authkit/internal/services/reset"
)

type verificationService struct {
	code *serviceotp.Service
	link *servicereset.Service
}

func (s verificationService) Send(ctx context.Context, email string) error {
	if s.code != nil {
		return s.code.SendVerifyEmail(ctx, email)
	}
	return s.link.SendVerifyEmailLink(ctx, email)
}

func (s verificationService) Verify(ctx context.Context, email, code, token string) (string, error) {
	if s.code != nil {
		return s.code.VerifyEmail(ctx, email, code)
	}
	return s.link.VerifyEmailLink(ctx, token)
}
