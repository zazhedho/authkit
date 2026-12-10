package mfa

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	domaincredential "github.com/zazhedho/authkit/internal/domain/credential"
	domainmfa "github.com/zazhedho/authkit/internal/domain/mfa"
)

var now = time.Unix(3000, 0)
var errFailure = errors.New("secret database failure")

type fakeRepo struct {
	items map[string]domaincredential.Credential
	fail  string
	clock time.Time
}

func (r *fakeRepo) GetByUserAndType(_ context.Context, user, kind string) (domaincredential.Credential, error) {
	if r.fail == "get" {
		return domaincredential.Credential{}, errFailure
	}
	for _, c := range r.items {
		if c.UserID == user && c.Type == kind {
			return c, nil
		}
	}
	return domaincredential.Credential{}, domaincredential.ErrNotFound
}
func (r *fakeRepo) Create(_ context.Context, c *domaincredential.Credential) error {
	if r.fail == "create_"+c.Type {
		return errFailure
	}
	for _, v := range r.items {
		if v.UserID == c.UserID && v.Type == c.Type {
			return errFailure
		}
	}
	c.ID = fmt.Sprint(len(r.items) + 1)
	r.items[c.ID] = *c
	return nil
}
func (r *fakeRepo) Confirm(_ context.Context, id string) (bool, error) {
	if r.fail == "confirm" {
		return false, errFailure
	}
	c, ok := r.items[id]
	if !ok || c.ConfirmedAt != nil {
		return false, nil
	}
	c.ConfirmedAt = &r.clock
	r.items[id] = c
	return true, nil
}
func (r *fakeRepo) Delete(_ context.Context, id string) error {
	if r.fail == "delete" {
		return errFailure
	}
	delete(r.items, id)
	return nil
}
func (r *fakeRepo) ReplaceConfig(_ context.Context, id string, old, next []byte) (bool, error) {
	if r.fail == "replace" {
		return false, errFailure
	}
	c, ok := r.items[id]
	if !ok || !bytes.Equal(c.Config, old) {
		return false, nil
	}
	c.Config = next
	r.items[id] = c
	return true, nil
}
func (r *fakeRepo) ConsumeBackupCode(_ context.Context, id, hash string) (bool, error) {
	c, ok := r.items[id]
	if !ok {
		return false, nil
	}
	var v struct {
		Hashes []string `json:"hashes"`
	}
	if json.Unmarshal(c.Config, &v) != nil {
		return false, errFailure
	}
	for i, h := range v.Hashes {
		if h == hash {
			v.Hashes = append(v.Hashes[:i], v.Hashes[i+1:]...)
			c.Config, _ = json.Marshal(v)
			r.items[id] = c
			return true, nil
		}
	}
	return false, nil
}
func (r *fakeRepo) AdvanceStep(_ context.Context, id string, step int64) (bool, error) {
	if r.fail == "advance" {
		return false, errFailure
	}
	c, ok := r.items[id]
	if !ok || step <= c.LastUsedStep || c.LockedUntil != nil && c.LockedUntil.After(r.clock) {
		return false, nil
	}
	c.LastUsedStep = step
	r.items[id] = c
	return true, nil
}
func (r *fakeRepo) RecordFailure(_ context.Context, id string) (int, *time.Time, error) {
	if r.fail == "failure" {
		return 0, nil, errFailure
	}
	c, ok := r.items[id]
	if !ok {
		return 0, nil, domaincredential.ErrNotFound
	}
	if c.LockedUntil != nil && c.LockedUntil.After(r.clock) {
		return 0, nil, domaincredential.ErrCredentialLocked
	}
	c.FailedAttempts++
	until := r.clock.Add(time.Second)
	c.LockedUntil = &until
	r.items[id] = c
	return c.FailedAttempts, c.LockedUntil, nil
}
func (r *fakeRepo) ResetAttempts(_ context.Context, id string) error {
	if r.fail == "reset" {
		return errFailure
	}
	c, ok := r.items[id]
	if !ok {
		return domaincredential.ErrNotFound
	}
	if c.LockedUntil != nil && c.LockedUntil.After(r.clock) {
		return domaincredential.ErrCredentialLocked
	}
	c.FailedAttempts = 0
	c.LockedUntil = nil
	r.items[id] = c
	return nil
}

type fakeKeys struct{ fail bool }

func (k *fakeKeys) Seal(p, a []byte) (string, error) {
	if k.fail {
		return "", errFailure
	}
	return string(a) + "|sealed", nil
}
func (k *fakeKeys) Open(s string, a []byte) ([]byte, string, error) {
	if k.fail || !bytes.HasPrefix([]byte(s), append(append([]byte{}, a...), '|')) {
		return nil, "", errFailure
	}
	return []byte("secret"), "key", nil
}
func (*fakeKeys) NeedsRotation(string) bool { return false }

type fakeTOTP struct{}

func (fakeTOTP) GenerateSecret() ([]byte, error)                   { return []byte("secret"), nil }
func (fakeTOTP) EncodeSecret([]byte) string                        { return "ONSWG4TF OQ" }
func (fakeTOTP) OTPAuthURI(string, string, []byte) (string, error) { return "otpauth://totp/test", nil }
func (fakeTOTP) Verify(_ []byte, code string, _ time.Time) (int64, bool) {
	return 100, code == "123456"
}

type fakeBackup struct{}

func (fakeBackup) GenerateBackupCodes(n int) ([]string, []string, error) {
	p, h := make([]string, n), make([]string, n)
	for i := range p {
		p[i] = fmt.Sprintf("code%d", i)
		h[i] = fmt.Sprintf("hash%d", i)
	}
	return p, h, nil
}
func (fakeBackup) HashBackupCode(string) (string, bool) { return "hash", true }

type fakeNotifier struct{ enabled int }

func (n *fakeNotifier) Enabled(context.Context, string)      { n.enabled++ }
func (*fakeNotifier) Disabled(context.Context, string)       {}
func (*fakeNotifier) Reset(context.Context, string)          {}
func (*fakeNotifier) BackupCodeUsed(context.Context, string) {}
func fixture(t *testing.T) (*Service, *fakeRepo, *fakeKeys, *fakeNotifier) {
	t.Helper()
	r := &fakeRepo{items: map[string]domaincredential.Credential{}, clock: now}
	k := &fakeKeys{}
	n := &fakeNotifier{}
	s, e := NewService(Dependencies{Repository: r, KeyRing: k, TOTP: fakeTOTP{}, BackupCodes: fakeBackup{}, Issuer: "issuer", Clock: func() time.Time { return r.clock }, Notifier: n})
	if e != nil {
		t.Fatal(e)
	}
	return s, r, k, n
}
func TestMissingDependenciesFailClosed(t *testing.T) {
	if _, e := NewService(Dependencies{}); !errors.Is(e, domainmfa.ErrOperation) {
		t.Fatal(e)
	}
}
func TestSetupConfirmEnabled(t *testing.T) {
	s, r, _, n := fixture(t)
	ctx := context.Background()
	if ok, e := s.Enabled(ctx, "user"); e != nil || ok {
		t.Fatal(ok, e)
	}
	secret, uri, e := s.Setup(ctx, "user", "account")
	if e != nil || secret == "" || uri == "" {
		t.Fatal(e)
	}
	if ok, e := s.Enabled(ctx, "user"); e != nil || ok {
		t.Fatal(ok, e)
	}
	c, _ := r.GetByUserAndType(ctx, "user", "totp")
	if bytes.Contains(c.Config, []byte("secret")) {
		t.Fatal("plaintext stored")
	}
	codes, e := s.Confirm(ctx, "user", "123456")
	if e != nil || len(codes) != 10 || n.enabled != 1 {
		t.Fatal(e)
	}
	b, e := r.GetByUserAndType(ctx, "user", "backup_codes")
	if e != nil || bytes.Contains(b.Config, []byte("code0")) {
		t.Fatal(e)
	}
	if ok, e := s.Enabled(ctx, "user"); e != nil || !ok {
		t.Fatal(ok, e)
	}
	if _, _, e = s.Setup(ctx, "user", "account"); !errors.Is(e, domainmfa.ErrMFAAlreadyEnabled) {
		t.Fatal(e)
	}
	if _, e = s.Confirm(ctx, "user", "123456"); e == nil {
		t.Fatal("confirmed twice")
	}
}
func TestSetupReplacesUnconfirmed(t *testing.T) {
	s, r, _, _ := fixture(t)
	ctx := context.Background()
	_, _, _ = s.Setup(ctx, "user", "account")
	if _, _, e := s.Setup(ctx, "user", "account"); e != nil || len(r.items) != 1 {
		t.Fatal(e)
	}
}
func TestConfirmRejectsWrongLockedAndReplay(t *testing.T) {
	s, r, _, _ := fixture(t)
	ctx := context.Background()
	_, _, _ = s.Setup(ctx, "user", "account")
	if _, e := s.Confirm(ctx, "user", "bad"); !errors.Is(e, domainmfa.ErrInvalidCode) {
		t.Fatal(e)
	}
	if _, e := s.Confirm(ctx, "user", "123456"); !errors.Is(e, domainmfa.ErrMFALocked) {
		t.Fatal(e)
	}
	r.clock = r.clock.Add(time.Second)
	c, _ := r.GetByUserAndType(ctx, "user", "totp")
	c.LastUsedStep = 100
	r.items[c.ID] = c
	if _, e := s.Confirm(ctx, "user", "123456"); !errors.Is(e, domainmfa.ErrInvalidCode) {
		t.Fatal(e)
	}
}
func TestConfirmFailureCleansBackup(t *testing.T) {
	for _, stage := range []string{"advance", "reset", "create_backup_codes", "confirm"} {
		t.Run(stage, func(t *testing.T) {
			s, r, _, n := fixture(t)
			ctx := context.Background()
			_, _, _ = s.Setup(ctx, "user", "account")
			r.fail = stage
			if _, e := s.Confirm(ctx, "user", "123456"); !errors.Is(e, domainmfa.ErrOperation) {
				t.Fatal(e)
			}
			c, _ := r.GetByUserAndType(ctx, "user", "totp")
			if c.ConfirmedAt != nil || len(r.items) != 1 || n.enabled != 0 {
				t.Fatal("partial confirmation")
			}
		})
	}
}
func TestDecryptionAndRepositoryErrorsFailClosed(t *testing.T) {
	s, r, k, _ := fixture(t)
	ctx := context.Background()
	_, _, _ = s.Setup(ctx, "user", "account")
	k.fail = true
	if _, e := s.Confirm(ctx, "user", "123456"); !errors.Is(e, domainmfa.ErrOperation) {
		t.Fatal(e)
	}
	r.fail = "get"
	if _, e := s.Enabled(ctx, "user"); !errors.Is(e, domainmfa.ErrOperation) {
		t.Fatal(e)
	}
}
