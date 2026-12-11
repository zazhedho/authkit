package mfa

import (
	"context"
	"time"

	domaincredential "github.com/zazhedho/authkit/internal/domain/credential"
)

const (
	SecurityNoticeMFAEnabled             = "mfa_enabled"
	SecurityNoticeMFADisabled            = "mfa_disabled"
	SecurityNoticeMFAReset               = "mfa_reset"
	SecurityNoticeBackupCodeUsed         = "backup_code_used"
	SecurityNoticeBackupCodesRegenerated = "backup_codes_regenerated"
)

type SecurityNoticeMailer interface {
	SendSecurityNotice(context.Context, string, string, string) error
}

type Repository interface {
	GetByUserAndType(context.Context, string, string) (domaincredential.Credential, error)
	Create(context.Context, *domaincredential.Credential) error
	Confirm(context.Context, string) (bool, error)
	ConfirmConfig(context.Context, string, []byte) (bool, error)
	Delete(context.Context, string) error
	DeleteByUserAndTypes(context.Context, string, ...string) (int64, error)
	ReplaceConfig(context.Context, string, []byte, []byte) (bool, error)
	ReplaceUnconfirmedConfig(context.Context, string, []byte, []byte) (bool, error)
	ConsumeBackupCode(context.Context, string, string) (bool, error)
	AdvanceStep(context.Context, string, int64) (bool, error)
	RecordFailure(context.Context, string) (int, *time.Time, error)
	ResetAttempts(context.Context, string) error
	MarkUsed(context.Context, string) error
}
type KeyRing interface {
	Seal([]byte, []byte) (string, error)
	Open(string, []byte) ([]byte, string, error)
	NeedsRotation(string) bool
}
type TOTP interface {
	GenerateSecret() ([]byte, error)
	EncodeSecret([]byte) string
	OTPAuthURI(string, string, []byte) (string, error)
	Verify([]byte, string, time.Time) (int64, bool)
}
type BackupCodes interface {
	GenerateBackupCodes(int) ([]string, []string, error)
	HashBackupCode(string) (string, bool)
}
type Notifier interface {
	Enabled(context.Context, string)
	Disabled(context.Context, string)
	Reset(context.Context, string)
	BackupCodeUsed(context.Context, string)
	BackupCodesRegenerated(context.Context, string)
}

type ChallengeTokens interface {
	GenerateMFAToken(string, []string, time.Time) (string, error)
	ParseMFAToken(string) (Challenge, error)
}
type ChallengeStore interface {
	Consume(context.Context, string, time.Duration) (bool, error)
	IsConsumed(context.Context, string) (bool, error)
}
type ChallengeUsers interface {
	TokensValidAfter(context.Context, string) (time.Time, error)
}
