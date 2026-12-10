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

type emailChangeVerification struct {
	service interface {
		Send(context.Context, string) error
	}
	flags interface {
		IsEnabled(context.Context, string, bool) (bool, error)
	}
	key string
}

func (s emailChangeVerification) SendVerifyEmail(ctx context.Context, email string) error {
	enabled, err := s.flags.IsEnabled(ctx, s.key, false)
	if err != nil || !enabled {
		return err
	}
	return s.service.Send(ctx, email)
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
