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
	Repository  Repository
	KeyRing     KeyRing
	TOTP        TOTP
	BackupCodes BackupCodes
	Issuer      string
	Clock       func() time.Time
	Notifier    Notifier
	NotFound    error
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
		ok, e := s.deps.Repository.ReplaceConfig(ctx, c.ID, c.Config, config)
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
	c, err := s.deps.Repository.GetByUserAndType(ctx, user, "totp")
	if errors.Is(err, s.deps.NotFound) {
		return nil, domainmfa.ErrMFANotEnabled
	}
	if err != nil {
		return nil, domainmfa.ErrOperation
	}
	if c.ConfirmedAt != nil {
		return nil, domainmfa.ErrMFAAlreadyEnabled
	}
	now := s.deps.Clock()
	if c.LockedUntil != nil && c.LockedUntil.After(now) {
		return nil, &domainmfa.LockedError{RetryAfter: *c.LockedUntil}
	}
	var cfg secretConfig
	if json.Unmarshal(c.Config, &cfg) != nil || cfg.Sealed == "" {
		return nil, domainmfa.ErrOperation
	}
	secret, _, err := s.deps.KeyRing.Open(cfg.Sealed, aad(user))
	if err != nil {
		return nil, domainmfa.ErrOperation
	}
	step, valid := s.deps.TOTP.Verify(secret, code, now)
	if !valid {
		_, _, err = s.deps.Repository.RecordFailure(ctx, c.ID)
		if err != nil {
			return nil, domainmfa.ErrOperation
		}
		return nil, domainmfa.ErrInvalidCode
	}
	advanced, err := s.deps.Repository.AdvanceStep(ctx, c.ID, step)
	if err != nil {
		return nil, domainmfa.ErrOperation
	}
	if !advanced {
		return nil, domainmfa.ErrInvalidCode
	}
	if s.deps.Repository.ResetAttempts(ctx, c.ID) != nil {
		return nil, domainmfa.ErrOperation
	}
	codes, hashes, err := s.deps.BackupCodes.GenerateBackupCodes(10)
	if err != nil || len(codes) != 10 || len(hashes) != 10 {
		return nil, domainmfa.ErrOperation
	}
	data, err := json.Marshal(backupConfig{Hashes: hashes})
	if err != nil {
		return nil, domainmfa.ErrOperation
	}
	backup := domaincredential.Credential{UserID: user, Type: "backup_codes", Config: data}
	if s.deps.Repository.Create(ctx, &backup) != nil {
		return nil, domainmfa.ErrOperation
	}
	ok, err := s.deps.Repository.Confirm(ctx, c.ID)
	if err != nil || !ok {
		_ = s.deps.Repository.Delete(context.WithoutCancel(ctx), backup.ID)
		return nil, domainmfa.ErrOperation
	}
	if s.deps.Notifier != nil {
		s.deps.Notifier.Enabled(ctx, user)
	}
	return codes, nil
}
