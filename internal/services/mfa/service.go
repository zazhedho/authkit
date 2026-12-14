package mfa

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	domaincredential "github.com/zazhedho/authkit/internal/domain/credential"
	domainmfa "github.com/zazhedho/authkit/internal/domain/mfa"
)

type Dependencies struct {
	ChallengeTokens ChallengeTokens
	ChallengeStore  ChallengeStore
	ChallengeUsers  ChallengeUsers
	Repository      Repository
	KeyRing         KeyRing
	TOTP            TOTP
	BackupCodes     BackupCodes
	Issuer          string
	Clock           func() time.Time
	Notifier        Notifier
	NotFound        error
}
type Service struct{ deps Dependencies }

func missing(v any) bool {
	if v == nil {
		return true
	}
	x := reflect.ValueOf(v)
	switch x.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return x.IsNil()
	}
	return false
}
func NewService(d Dependencies) (*Service, error) {
	if missing(d.Repository) || missing(d.KeyRing) || missing(d.TOTP) || missing(d.BackupCodes) || d.Issuer == "" || d.Clock == nil {
		return nil, domainmfa.ErrOperation
	}
	if d.NotFound == nil {
		d.NotFound = domaincredential.ErrNotFound
	}
	if missing(d.Notifier) {
		d.Notifier = nil
	}
	return &Service{deps: d}, nil
}

type secretConfig struct {
	Sealed string `json:"sealed"`
}
type backupConfig struct {
	Hashes []string `json:"hashes"`
}

func aad(user string) []byte { b, _ := json.Marshal([]string{user, "totp"}); return b }
func (s *Service) Setup(ctx context.Context, user, account string) (string, string, error) {
	c, err := s.deps.Repository.GetByUserAndType(ctx, user, "totp")
	exists := err == nil
	if err != nil && !errors.Is(err, s.deps.NotFound) {
		return "", "", domainmfa.ErrOperation
	}
	if exists && c.ConfirmedAt != nil {
		return "", "", domainmfa.ErrMFAAlreadyEnabled
	}
	secret, err := s.deps.TOTP.GenerateSecret()
	if err != nil {
		return "", "", domainmfa.ErrOperation
	}
	uri, err := s.deps.TOTP.OTPAuthURI(s.deps.Issuer, account, secret)
	if err != nil {
		return "", "", domainmfa.ErrOperation
	}
	sealed, err := s.deps.KeyRing.Seal(secret, aad(user))
	if err != nil {
		return "", "", domainmfa.ErrOperation
	}
	config, err := json.Marshal(secretConfig{Sealed: sealed})
	if err != nil {
		return "", "", domainmfa.ErrOperation
	}
	if exists {
		ok, e := s.deps.Repository.ReplaceUnconfirmedConfig(ctx, c.ID, c.Config, config)
		if e != nil || !ok {
			return "", "", domainmfa.ErrOperation
		}
	} else {
		c = domaincredential.Credential{UserID: user, Type: "totp", Config: config}
		if s.deps.Repository.Create(ctx, &c) != nil {
			return "", "", domainmfa.ErrOperation
		}
	}
	return s.deps.TOTP.EncodeSecret(secret), uri, nil
}
func (s *Service) Enabled(ctx context.Context, user string) (bool, error) {
	c, err := s.deps.Repository.GetByUserAndType(ctx, user, "totp")
	if errors.Is(err, s.deps.NotFound) {
		return false, nil
	}
	if err != nil {
		return false, domainmfa.ErrOperation
	}
	return c.ConfirmedAt != nil, nil
}
func (s *Service) Confirm(ctx context.Context, user, code string) ([]string, error) {
	c, err := s.unconfirmedCredential(ctx, user)
	if err != nil {
		return nil, err
	}
	if err := s.verifyConfirmationCode(ctx, user, c, code); err != nil {
		return nil, err
	}
	codes, err := s.replaceBackupCodes(ctx, user, c)
	if err != nil {
		return nil, err
	}
	if s.deps.Notifier != nil {
		s.deps.Notifier.Enabled(ctx, user)
	}
	return codes, nil
}

func (s *Service) unconfirmedCredential(ctx context.Context, user string) (domaincredential.Credential, error) {
	c, err := s.deps.Repository.GetByUserAndType(ctx, user, "totp")
	if errors.Is(err, s.deps.NotFound) {
		return c, domainmfa.ErrMFANotEnabled
	}
	if err != nil {
		return c, domainmfa.ErrOperation
	}
	if c.ConfirmedAt != nil {
		return c, domainmfa.ErrMFAAlreadyEnabled
	}
	return c, nil
}

func (s *Service) verifyConfirmationCode(ctx context.Context, user string, c domaincredential.Credential, code string) error {
	now := s.deps.Clock()
	if c.LockedUntil != nil && c.LockedUntil.After(now) {
		return &domainmfa.LockedError{RetryAfter: *c.LockedUntil}
	}
	var cfg secretConfig
	if json.Unmarshal(c.Config, &cfg) != nil || cfg.Sealed == "" {
		return domainmfa.ErrOperation
	}
	secret, _, err := s.deps.KeyRing.Open(cfg.Sealed, aad(user))
	if err != nil {
		return domainmfa.ErrOperation
	}
	step, valid := s.deps.TOTP.Verify(secret, code, now)
	if !valid {
		return s.recordConfirmationFailure(ctx, c.ID)
	}
	advanced, err := s.deps.Repository.AdvanceStep(ctx, c.ID, step)
	if err != nil {
		return domainmfa.ErrOperation
	}
	if !advanced {
		return domainmfa.ErrInvalidCode
	}
	if s.deps.Repository.ResetAttempts(ctx, c.ID) != nil {
		return domainmfa.ErrOperation
	}
	return nil
}

func (s *Service) recordConfirmationFailure(ctx context.Context, credentialID string) error {
	if _, _, err := s.deps.Repository.RecordFailure(ctx, credentialID); err != nil {
		return domainmfa.ErrOperation
	}
	return domainmfa.ErrInvalidCode
}

func (s *Service) replaceBackupCodes(ctx context.Context, user string, c domaincredential.Credential) ([]string, error) {
	codes, hashes, err := s.deps.BackupCodes.GenerateBackupCodes(10)
	if err != nil || len(codes) != 10 || len(hashes) != 10 {
		return nil, domainmfa.ErrOperation
	}
	data, err := json.Marshal(backupConfig{Hashes: hashes})
	if err != nil {
		return nil, domainmfa.ErrOperation
	}
	old, err := s.deps.Repository.GetByUserAndType(ctx, user, "backup_codes")
	if err == nil {
		if s.deps.Repository.Delete(ctx, old.ID) != nil {
			return nil, domainmfa.ErrOperation
		}
	} else if !errors.Is(err, s.deps.NotFound) {
		return nil, domainmfa.ErrOperation
	}
	backup := domaincredential.Credential{UserID: user, Type: "backup_codes", Config: data}
	if s.deps.Repository.Create(ctx, &backup) != nil {
		return nil, domainmfa.ErrOperation
	}
	ok, err := s.deps.Repository.ConfirmConfig(ctx, c.ID, c.Config)
	if err != nil || !ok {
		_ = s.deps.Repository.Delete(context.WithoutCancel(ctx), backup.ID)
		return nil, domainmfa.ErrOperation
	}
	return codes, nil
}

func (s *Service) loginCredential(ctx context.Context, user string) (domaincredential.Credential, error) {
	c, err := s.deps.Repository.GetByUserAndType(ctx, user, "totp")
	if errors.Is(err, s.deps.NotFound) {
		return c, domainmfa.ErrMFANotEnabled
	}
	if err != nil {
		return c, domainmfa.ErrOperation
	}
	if c.ConfirmedAt == nil {
		return c, domainmfa.ErrMFANotEnabled
	}
	if c.LockedUntil != nil && c.LockedUntil.After(s.deps.Clock()) {
		return c, &domainmfa.LockedError{RetryAfter: *c.LockedUntil}
	}
	return c, nil
}
func (s *Service) attemptError(ctx context.Context, user string, err error) error {
	if errors.Is(err, domaincredential.ErrCredentialLocked) {
		c, e := s.deps.Repository.GetByUserAndType(ctx, user, "totp")
		if e == nil && c.LockedUntil != nil && c.LockedUntil.After(s.deps.Clock()) {
			return &domainmfa.LockedError{RetryAfter: *c.LockedUntil}
		}
	}
	return domainmfa.ErrOperation
}
func (s *Service) invalid(ctx context.Context, user, id string) error {
	_, _, err := s.deps.Repository.RecordFailure(ctx, id)
	if err != nil {
		return s.attemptError(ctx, user, err)
	}
	return domainmfa.ErrInvalidCode
}
func (s *Service) Verify(ctx context.Context, user, code string) error {
	c, err := s.loginCredential(ctx, user)
	if err != nil {
		return err
	}
	var cfg secretConfig
	if json.Unmarshal(c.Config, &cfg) != nil || cfg.Sealed == "" {
		return domainmfa.ErrOperation
	}
	secret, keyID, err := s.deps.KeyRing.Open(cfg.Sealed, aad(user))
	if err != nil {
		return domainmfa.ErrOperation
	}
	step, valid := s.deps.TOTP.Verify(secret, code, s.deps.Clock())
	if !valid {
		return s.invalid(ctx, user, c.ID)
	}
	advanced, err := s.deps.Repository.AdvanceStep(ctx, c.ID, step)
	if err != nil {
		return domainmfa.ErrOperation
	}
	if !advanced {
		return domainmfa.ErrInvalidCode
	}
	if err = s.deps.Repository.ResetAttempts(ctx, c.ID); err != nil && !errors.Is(err, domaincredential.ErrCredentialLocked) {
		return s.attemptError(ctx, user, err)
	}
	if s.deps.Repository.MarkUsed(ctx, c.ID) != nil {
		return domainmfa.ErrOperation
	}
	s.rotateTOTPKey(ctx, user, c, secret, keyID)
	return nil
}

func (s *Service) rotateTOTPKey(ctx context.Context, user string, c domaincredential.Credential, secret []byte, keyID string) {
	if !s.deps.KeyRing.NeedsRotation(keyID) {
		return
	}
	sealed, err := s.deps.KeyRing.Seal(secret, aad(user))
	if err != nil {
		return
	}
	next, err := json.Marshal(secretConfig{Sealed: sealed})
	if err != nil {
		return
	}
	_, _ = s.deps.Repository.ReplaceConfig(ctx, c.ID, c.Config, next)
}

func (s *Service) VerifyBackup(ctx context.Context, user, code string) error {
	c, err := s.loginCredential(ctx, user)
	if err != nil {
		return err
	}
	hash, valid := s.deps.BackupCodes.HashBackupCode(code)
	if !valid {
		return s.invalid(ctx, user, c.ID)
	}
	backup, err := s.deps.Repository.GetByUserAndType(ctx, user, "backup_codes")
	if errors.Is(err, s.deps.NotFound) {
		return s.invalid(ctx, user, c.ID)
	}
	if err != nil {
		return domainmfa.ErrOperation
	}
	used, err := s.deps.Repository.ConsumeBackupCode(ctx, backup.ID, hash)
	if err != nil {
		return domainmfa.ErrOperation
	}
	if !used {
		return s.invalid(ctx, user, c.ID)
	}
	if err = s.deps.Repository.ResetAttempts(ctx, c.ID); err != nil && !errors.Is(err, domaincredential.ErrCredentialLocked) {
		return s.attemptError(ctx, user, err)
	}
	if s.deps.Notifier != nil {
		s.deps.Notifier.BackupCodeUsed(ctx, user)
	}
	return nil
}

func (s *Service) RegenerateBackupCodes(ctx context.Context, user string) ([]string, error) {
	credential, err := s.deps.Repository.GetByUserAndType(ctx, user, "totp")
	if errors.Is(err, s.deps.NotFound) {
		return nil, domainmfa.ErrMFANotEnabled
	}
	if err != nil {
		return nil, domainmfa.ErrOperation
	}
	if credential.ConfirmedAt == nil {
		return nil, domainmfa.ErrMFANotEnabled
	}
	backup, err := s.deps.Repository.GetByUserAndType(ctx, user, "backup_codes")
	exists := err == nil
	if err != nil && !errors.Is(err, s.deps.NotFound) {
		return nil, domainmfa.ErrOperation
	}
	codes, hashes, err := s.deps.BackupCodes.GenerateBackupCodes(10)
	if err != nil || len(codes) != 10 || len(hashes) != 10 {
		return nil, domainmfa.ErrOperation
	}
	config, err := json.Marshal(backupConfig{Hashes: hashes})
	if err != nil {
		return nil, domainmfa.ErrOperation
	}
	if exists {
		ok, err := s.deps.Repository.ReplaceConfig(ctx, backup.ID, backup.Config, config)
		if err != nil || !ok {
			return nil, domainmfa.ErrOperation
		}
	} else {
		backup = domaincredential.Credential{UserID: user, Type: "backup_codes", Config: config}
		if s.deps.Repository.Create(ctx, &backup) != nil {
			return nil, domainmfa.ErrOperation
		}
	}
	if s.deps.Notifier != nil {
		s.deps.Notifier.BackupCodesRegenerated(ctx, user)
	}
	return codes, nil
}
func (s *Service) Disable(ctx context.Context, user string) error {
	if err := s.deleteCredentials(ctx, user); err != nil {
		return err
	}
	if s.deps.Notifier != nil {
		s.deps.Notifier.Disabled(ctx, user)
	}
	return nil
}
func (s *Service) Reset(ctx context.Context, user string) error {
	if err := s.deleteCredentials(ctx, user); err != nil {
		return err
	}
	if s.deps.Notifier != nil {
		s.deps.Notifier.Reset(ctx, user)
	}
	return nil
}
func (s *Service) deleteCredentials(ctx context.Context, user string) error {
	count, err := s.deps.Repository.DeleteByUserAndTypes(ctx, user, "totp", "backup_codes")
	if err != nil {
		return domainmfa.ErrOperation
	}
	if count == 0 {
		return domainmfa.ErrMFANotEnabled
	}
	return nil
}
