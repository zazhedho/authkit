package router

import (
	"context"
	"time"

	"github.com/zazhedho/authkit/internal/infrastructure/mfa"
)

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

type mfaNotifier struct{}

func (mfaNotifier) Enabled(context.Context, string)                {}
func (mfaNotifier) Disabled(context.Context, string)               {}
func (mfaNotifier) Reset(context.Context, string)                  {}
func (mfaNotifier) BackupCodeUsed(context.Context, string)         {}
func (mfaNotifier) BackupCodesRegenerated(context.Context, string) {}
