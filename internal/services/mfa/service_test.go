package mfa

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	domaincredential "github.com/zazhedho/authkit/internal/domain/credential"
	domainmfa "github.com/zazhedho/authkit/internal/domain/mfa"
)

var now = time.Unix(3000, 0)
var errFailure = errors.New("secret database failure")

type fakeRepo struct {
	mu    sync.Mutex
	next  int
	items map[string]domaincredential.Credential
	fail  string
	clock time.Time
}

func (r *fakeRepo) GetByUserAndType(_ context.Context, user, kind string) (domaincredential.Credential, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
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
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail == "create_"+c.Type {
		return errFailure
	}
	for _, v := range r.items {
		if v.UserID == c.UserID && v.Type == c.Type {
			return errFailure
		}
	}
	r.next++
	c.ID = fmt.Sprint(r.next)
	r.items[c.ID] = *c
	return nil
}
func (r *fakeRepo) Confirm(_ context.Context, id string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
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
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail == "delete" {
		return errFailure
	}
	delete(r.items, id)
	return nil
}
func (r *fakeRepo) ReplaceConfig(_ context.Context, id string, old, next []byte) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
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
	r.mu.Lock()
	defer r.mu.Unlock()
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
	r.mu.Lock()
	defer r.mu.Unlock()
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
	r.mu.Lock()
	defer r.mu.Unlock()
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
	r.mu.Lock()
	defer r.mu.Unlock()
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

type fakeKeys struct {
	fail     bool
	rotate   bool
	sealFail bool
}

func (k *fakeKeys) Seal(p, a []byte) (string, error) {
	if k.fail || k.sealFail {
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
func (k *fakeKeys) NeedsRotation(string) bool { return k.rotate }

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
func (fakeBackup) HashBackupCode(code string) (string, bool) {
	if code == "malformed" {
		return "", false
	}
	if code == "code0" {
		return "hash0", true
	}
	return "missing", true
}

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

func TestConfirmReplacesOrphanBackup(t *testing.T) {
	s, r, _, _ := fixture(t)
	ctx := context.Background()
	_, _, _ = s.Setup(ctx, "user", "account")
	orphan := domaincredential.Credential{UserID: "user", Type: "backup_codes", Config: []byte(`{"hashes":["old"]}`)}
	if err := r.Create(ctx, &orphan); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Confirm(ctx, "user", "123456"); err != nil {
		t.Fatal(err)
	}
	b, err := r.GetByUserAndType(ctx, "user", "backup_codes")
	var cfg backupConfig
	if err != nil || json.Unmarshal(b.Config, &cfg) != nil || len(cfg.Hashes) != 10 || cfg.Hashes[0] != "hash0" || len(r.items) != 2 {
		t.Fatal("orphan backup not replaced", err)
	}
}

func (r *fakeRepo) MarkUsed(_ context.Context, _ string) error {
	if r.fail == "mark" {
		return errFailure
	}
	return nil
}

type loginVerifier interface {
	Verify(context.Context, string, string) error
	VerifyBackup(context.Context, string, string) error
}

func verifier(t *testing.T, s *Service) loginVerifier {
	t.Helper()
	v, ok := any(s).(loginVerifier)
	if !ok {
		t.Fatal("login verification methods missing")
	}
	return v
}
func confirmedFixture(t *testing.T) (*Service, *fakeRepo, *fakeKeys) {
	t.Helper()
	s, r, k, _ := fixture(t)
	ctx := context.Background()
	if _, _, err := s.Setup(ctx, "user", "account"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Confirm(ctx, "user", "123456"); err != nil {
		t.Fatal(err)
	}
	c, _ := r.GetByUserAndType(ctx, "user", "totp")
	c.LastUsedStep = 0
	r.items[c.ID] = c
	return s, r, k
}
func TestVerifyConcurrentTOTP(t *testing.T) {
	s, _, _ := confirmedFixture(t)
	v := verifier(t, s)
	var success atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if v.Verify(context.Background(), "user", "123456") == nil {
				success.Add(1)
			}
		}()
	}
	wg.Wait()
	if success.Load() != 1 {
		t.Fatalf("successes: %d", success.Load())
	}
}
func TestVerifyConcurrentBackup(t *testing.T) {
	s, _, _ := confirmedFixture(t)
	v := verifier(t, s)
	var success atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if v.VerifyBackup(context.Background(), "user", "code0") == nil {
				success.Add(1)
			}
		}()
	}
	wg.Wait()
	if success.Load() != 1 {
		t.Fatalf("successes: %d", success.Load())
	}
}
func TestVerifySharedLockAndExpiry(t *testing.T) {
	s, r, _ := confirmedFixture(t)
	v := verifier(t, s)
	ctx := context.Background()
	var wg sync.WaitGroup
	var invalid atomic.Int32
	var lockedCount atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := v.VerifyBackup(ctx, "user", "malformed")
			if errors.Is(err, domainmfa.ErrInvalidCode) {
				invalid.Add(1)
			}
			if errors.Is(err, domainmfa.ErrMFALocked) {
				lockedCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if invalid.Load() != 1 || lockedCount.Load() != 19 {
		t.Fatalf("invalid: %d, locked: %d", invalid.Load(), lockedCount.Load())
	}
	for _, err := range []error{v.Verify(ctx, "user", "123456"), v.VerifyBackup(ctx, "user", "code0")} {
		var locked *domainmfa.LockedError
		if !errors.As(err, &locked) || !locked.RetryAfter.Equal(now.Add(time.Second)) {
			t.Fatal(err)
		}
	}
	r.clock = r.clock.Add(time.Second)
	if err := v.VerifyBackup(ctx, "user", "code0"); err != nil {
		t.Fatal(err)
	}
}
func TestVerifyFailsClosed(t *testing.T) {
	s, r, k := confirmedFixture(t)
	v := verifier(t, s)
	ctx := context.Background()
	if err := v.Verify(ctx, "missing", "123456"); !errors.Is(err, domainmfa.ErrMFANotEnabled) {
		t.Fatal(err)
	}
	k.fail = true
	if err := v.Verify(ctx, "user", "123456"); !errors.Is(err, domainmfa.ErrOperation) {
		t.Fatal(err)
	}
	k.fail = false
	r.fail = "get"
	if err := v.VerifyBackup(ctx, "user", "code0"); !errors.Is(err, domainmfa.ErrOperation) {
		t.Fatal(err)
	}
}

func TestVerifyRotationFailureDoesNotReject(t *testing.T) {
	s, _, k := confirmedFixture(t)
	k.rotate = true
	k.sealFail = true
	if err := verifier(t, s).Verify(context.Background(), "user", "123456"); err != nil {
		t.Fatal(err)
	}
}
func TestVerifyRepositoryFailuresFailClosed(t *testing.T) {
	for _, stage := range []string{"advance", "reset", "mark"} {
		t.Run(stage, func(t *testing.T) {
			s, r, _ := confirmedFixture(t)
			r.fail = stage
			if err := verifier(t, s).Verify(context.Background(), "user", "123456"); !errors.Is(err, domainmfa.ErrOperation) {
				t.Fatal(err)
			}
		})
	}
}
