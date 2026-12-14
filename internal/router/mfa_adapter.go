package router

import (
	"context"
	"errors"
	"time"

	"github.com/zazhedho/logus"

	"github.com/zazhedho/authkit/internal/handlers/http/middleware"
	"github.com/zazhedho/authkit/internal/infrastructure/async"
	"github.com/zazhedho/authkit/internal/infrastructure/mfa"
	"github.com/zazhedho/authkit/internal/infrastructure/token"
	servicemfa "github.com/zazhedho/authkit/internal/services/mfa"
	serviceuser "github.com/zazhedho/authkit/internal/services/user"
)

type mfaChallengeTokens struct{ tokens *token.Tokens }

type mfaEnrollment struct{ service *servicemfa.Service }

func (a mfaEnrollment) Enabled(ctx context.Context, userID string) (bool, error) {
	if a.service == nil {
		return false, errors.New("MFA service unavailable")
	}
	return a.service.Enabled(ctx, userID)
}

func (a mfaChallengeTokens) GenerateMFAToken(user string, amr []string, authTime time.Time) (string, error) {
	return a.tokens.GenerateMFAToken(user, amr, authTime)
}
func (a mfaChallengeTokens) ParseMFAToken(raw string) (servicemfa.Challenge, error) {
	claims, err := a.tokens.ParseMFAToken(raw)
	if err != nil {
		return servicemfa.Challenge{}, err
	}
	amr := make([]string, 0, len(claims["amr"].([]any)))
	for _, v := range claims["amr"].([]any) {
		amr = append(amr, v.(string))
	}
	return servicemfa.Challenge{UserID: claims["user_id"].(string), JTI: claims["jti"].(string), AMR: amr, AuthTime: time.Unix(int64(claims["auth_time"].(float64)), 0), IssuedAt: time.UnixMilli(int64(claims["iat_ms"].(float64))), ExpiresAt: time.Unix(int64(claims["exp"].(float64)), 0)}, nil
}

type mfaChallengeUsers struct{ users middleware.UserStates }

func (a mfaChallengeUsers) TokensValidAfter(ctx context.Context, userID string) (time.Time, error) {
	state, err := a.users.GetAuthState(ctx, userID)
	if err != nil {
		return time.Time{}, err
	}
	if state.TokensValidAfter == nil {
		return time.Time{}, nil
	}
	return *state.TokensValidAfter, nil
}

type mfaCrypto struct{}

func (mfaCrypto) GenerateSecret() ([]byte, error)   { return mfa.GenerateSecret() }
func (mfaCrypto) EncodeSecret(secret []byte) string { return mfa.EncodeSecret(secret) }
func (mfaCrypto) OTPAuthURI(issuer, account string, secret []byte) (string, error) {
	return mfa.OTPAuthURI(issuer, account, secret)
}
func (mfaCrypto) Verify(secret []byte, code string, now time.Time) (int64, bool) {
	return mfa.Verify(secret, code, now)
}
func (mfaCrypto) GenerateBackupCodes(n int) ([]string, []string, error) {
	return mfa.GenerateBackupCodes(n)
}
func (mfaCrypto) HashBackupCode(code string) (string, bool) { return mfa.HashBackupCode(code) }

type mfaNotifier struct {
	users   serviceuser.Repository
	mailer  servicemfa.SecurityNoticeMailer
	appName string
	runner  *async.Runner
}

func (n mfaNotifier) Enabled(ctx context.Context, userID string) {
	n.send(ctx, userID, servicemfa.SecurityNoticeMFAEnabled)
}

func (n mfaNotifier) Disabled(ctx context.Context, userID string) {
	n.send(ctx, userID, servicemfa.SecurityNoticeMFADisabled)
}

func (n mfaNotifier) Reset(ctx context.Context, userID string) {
	n.send(ctx, userID, servicemfa.SecurityNoticeMFAReset)
}

func (n mfaNotifier) BackupCodeUsed(ctx context.Context, userID string) {
	n.send(ctx, userID, servicemfa.SecurityNoticeBackupCodeUsed)
}

func (n mfaNotifier) BackupCodesRegenerated(ctx context.Context, userID string) {
	n.send(ctx, userID, servicemfa.SecurityNoticeBackupCodesRegenerated)
}

func (n mfaNotifier) send(ctx context.Context, userID, event string) {
	if n.users == nil || n.mailer == nil || n.runner == nil {
		return
	}
	n.runner.Go(ctx, func(ctx context.Context) {
		defer func() {
			if recover() != nil {
				logus.LogContextf(ctx, logus.LevelError, "mfa notification: delivery failed")
			}
		}()
		user, err := n.users.GetByID(ctx, userID)
		if err != nil {
			logus.LogContextf(ctx, logus.LevelError, "mfa notification: recipient lookup failed")
			return
		}
		if err := n.mailer.SendSecurityNotice(ctx, user.Email, n.appName, event); err != nil {
			logus.LogContextf(ctx, logus.LevelError, "mfa notification: email delivery failed")
		}
	})
}
