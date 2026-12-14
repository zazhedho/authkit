package reset

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	domainreset "github.com/zazhedho/authkit/internal/domain/reset"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
)

const verificationTokenPrefix = "verify_email:"

// Config holds the reset timing and limits; Secret keys the stored token
// hashes and URLTemplate shapes the emailed link.
type Config struct {
	TTL               time.Duration
	Cooldown          time.Duration
	RateWindow        time.Duration
	RateLimit         int
	Secret            string
	URLTemplate       string
	VerifyURLTemplate string
}

type Service struct {
	Repo   Repository
	Sender Mailer
	Config Config
}

func NewService(repo Repository, sender Mailer, cfg Config) *Service {
	return &Service{Repo: repo, Sender: sender, Config: cfg}
}

// missingSecret reports an empty or blank secret; every entry point then treats
// the service as unconfigured rather than hash with an empty key.
func (s *Service) missingSecret() bool {
	return strings.TrimSpace(s.Config.Secret) == ""
}

func (s *Service) RequestReset(ctx context.Context, email, appName string) error {
	return s.send(ctx, email, appName, false)
}

func (s *Service) SendVerifyEmailLink(ctx context.Context, email string) error {
	return s.send(ctx, email, "", true)
}

func (s *Service) send(ctx context.Context, email, appName string, verify bool) error {
	if s == nil || s.Repo == nil || s.Sender == nil || s.missingSecret() {
		return domainreset.ErrNotConfigured
	}

	send := s.Sender.SendPasswordReset
	if verify {
		sender, ok := s.Sender.(VerificationMailer)
		if !ok {
			return domainreset.ErrNotConfigured
		}
		send = sender.SendVerifyEmailLink
	}

	normalizedEmail := domainuser.SanitizeEmail(email)
	if normalizedEmail == "" {
		return domainreset.ErrInvalid
	}

	key := normalizedEmail
	if verify {
		key = verificationTokenPrefix + normalizedEmail
	}
	cooldownTTL, err := s.Repo.GetCooldownTTL(ctx, key)
	if err != nil {
		return fmt.Errorf("check cooldown: %w", err)
	}
	if cooldownTTL > 0 {
		return &domainreset.ThrottleError{Reason: "cooldown", RetryAfter: cooldownTTL}
	}

	if s.Config.RateLimit > 0 && s.Config.RateWindow > 0 {
		count, retryAfter, err := s.Repo.IncrementSendCount(ctx, key, s.Config.RateWindow)
		if err != nil {
			return fmt.Errorf("rate limit: %w", err)
		}
		if count > s.Config.RateLimit {
			return &domainreset.ThrottleError{Reason: "rate_limit", RetryAfter: retryAfter}
		}
	}

	token, err := generateResetToken()
	if err != nil {
		return fmt.Errorf("generate token: %w", err)
	}

	hash := hashToken(token, s.Config.Secret)
	if verify {
		hash = hashToken(verificationTokenPrefix+token, s.Config.Secret)
	}
	if err := s.Repo.SetToken(ctx, hash, normalizedEmail, s.Config.TTL); err != nil {
		_ = s.Repo.ClearSendCount(ctx, key)
		return fmt.Errorf("store token: %w", err)
	}
	if err := s.Repo.SetCooldown(ctx, key, s.Config.Cooldown); err != nil {
		_ = s.Repo.DeleteToken(ctx, hash)
		_ = s.Repo.ClearSendCount(ctx, key)
		return fmt.Errorf("set cooldown: %w", err)
	}

	template := s.Config.URLTemplate
	if verify {
		template = s.Config.VerifyURLTemplate
	}
	resetURL := buildResetURL(template, token)
	if err := send(ctx, normalizedEmail, token, appName, resetURL, s.Config.TTL); err != nil {
		_ = s.Repo.DeleteToken(ctx, hash)
		_ = s.Repo.ClearCooldown(ctx, key)
		_ = s.Repo.ClearSendCount(ctx, key)
		return domainreset.ErrDeliveryFailed
	}

	return nil
}

func (s *Service) VerifyReset(ctx context.Context, token string) (string, error) {
	return s.verify(ctx, token, false)
}

func (s *Service) VerifyEmailLink(ctx context.Context, token string) (string, error) {
	return s.verify(ctx, token, true)
}

func (s *Service) verify(ctx context.Context, token string, verify bool) (string, error) {
	if s == nil || s.Repo == nil || s.missingSecret() {
		return "", domainreset.ErrNotConfigured
	}

	cleanToken := strings.TrimSpace(token)
	if cleanToken == "" {
		return "", domainreset.ErrInvalid
	}

	hash := hashToken(cleanToken, s.Config.Secret)
	if verify {
		hash = hashToken(verificationTokenPrefix+cleanToken, s.Config.Secret)
	}
	email, err := s.Repo.ConsumeToken(ctx, hash)
	if err != nil {
		if errors.Is(err, domainreset.ErrNotFound) {
			return "", domainreset.ErrInvalid
		}
		return "", fmt.Errorf("get token: %w", err)
	}

	key := email
	if verify {
		key = verificationTokenPrefix + email
	}
	_ = s.Repo.ClearCooldown(ctx, key)
	_ = s.Repo.ClearSendCount(ctx, key)
	return email, nil
}

// RestoreReset puts a token that VerifyReset consumed back for its e-mail, for
// a reset that failed after the token was used, so the user can retry.
func (s *Service) RestoreReset(ctx context.Context, token, email string) error {
	if s == nil || s.Repo == nil || s.missingSecret() {
		return domainreset.ErrNotConfigured
	}
	hash := hashToken(strings.TrimSpace(token), s.Config.Secret)
	return s.Repo.SetToken(ctx, hash, domainuser.SanitizeEmail(email), s.Config.TTL)
}
