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
	mu                             sync.Mutex
	next                           int
	items                          map[string]domaincredential.Credential
	fail                           string
	clock                          time.Time
	beforeReplace, continueReplace chan struct{}
	beforeConfirm                  func()
}

func (r *fakeRepo) GetByUserAndType(_ context.Context, user, kind string) (domaincredential.Credential, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail == "get" {
		return domaincredential.Credential{}, errFailure
	}
	for _, c := range r.items {
		if c.UserID == user && c.Type == kind {
			c.Config = bytes.Clone(c.Config)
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
	if r.beforeConfirm != nil {
		before := r.beforeConfirm
		r.beforeConfirm = nil
		before()
	}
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
func (r *fakeRepo) ConfirmConfig(_ context.Context, id string, expected []byte) (bool, error) {
	if r.beforeConfirm != nil {
		before := r.beforeConfirm
		r.beforeConfirm = nil
		before()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail == "confirm" {
		return false, errFailure
	}
	c, ok := r.items[id]
	if !ok || c.ConfirmedAt != nil || !bytes.Equal(c.Config, expected) {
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
func (r *fakeRepo) DeleteByUserAndTypes(_ context.Context, user string, types ...string) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail == "delete_types" {
		return 0, errFailure
	}
	var n int64
	for id, c := range r.items {
		for _, kind := range types {
			if c.UserID == user && c.Type == kind {
				delete(r.items, id)
				n++
				break
			}
		}
	}
	return n, nil
}
func (r *fakeRepo) ReplaceConfig(_ context.Context, id string, old, next []byte) (bool, error) {
	if r.beforeReplace != nil {
		close(r.beforeReplace)
		<-r.continueReplace
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail == "replace" {
		return false, errFailure
	}
	c, ok := r.items[id]
	if !ok || !bytes.Equal(c.Config, old) {
		return false, nil
	}
	c.Config = bytes.Clone(next)
	r.items[id] = c
	return true, nil
}
func (r *fakeRepo) ReplaceUnconfirmedConfig(_ context.Context, id string, expected, next []byte) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail == "replace" {
		return false, errFailure
	}
	c, ok := r.items[id]
	if !ok || c.ConfirmedAt != nil || !bytes.Equal(c.Config, expected) {
		return false, nil
	}
	c.Config = bytes.Clone(next)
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
	if r.fail == "reset-locked" {
		return domaincredential.ErrCredentialLocked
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

type sequenceTOTP struct{ next atomic.Int32 }

func (t *sequenceTOTP) GenerateSecret() ([]byte, error) {
	return []byte(fmt.Sprintf("secret-%d", t.next.Add(1))), nil
}
func (*sequenceTOTP) EncodeSecret(secret []byte) string { return string(secret) }
func (*sequenceTOTP) OTPAuthURI(string, string, []byte) (string, error) {
	return "otpauth://totp/test", nil
}
func (*sequenceTOTP) Verify(secret []byte, code string, _ time.Time) (int64, bool) {
	return 100, string(secret) == "secret-1" && code == "123456"
}

type raceKeys struct{}

func (raceKeys) Seal(secret, aad []byte) (string, error) {
	return string(aad) + "|" + string(secret), nil
}
func (raceKeys) Open(sealed string, aad []byte) ([]byte, string, error) {
	prefix := append(bytes.Clone(aad), '|')
	if !bytes.HasPrefix([]byte(sealed), prefix) {
		return nil, "", errFailure
	}
	return bytes.Clone(bytes.TrimPrefix([]byte(sealed), prefix)), "key", nil
}
func (raceKeys) NeedsRotation(string) bool { return false }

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
	if code == "oldcode" {
		return "oldhash", true
	}
	if code == "code0" {
		return "hash0", true
	}
	return "missing", true
}

type fakeNotifier struct{ enabled, disabled, reset, regenerated int }

func (n *fakeNotifier) Enabled(context.Context, string)                { n.enabled++ }
func (n *fakeNotifier) Disabled(context.Context, string)               { n.disabled++ }
func (n *fakeNotifier) Reset(context.Context, string)                  { n.reset++ }
func (n *fakeNotifier) BackupCodesRegenerated(context.Context, string) { n.regenerated++ }
func (*fakeNotifier) BackupCodeUsed(context.Context, string)           {}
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

func TestConfirmDoesNotConfirmSecretReplacedAfterVerification(t *testing.T) {
	ctx := context.Background()
	r := &fakeRepo{items: map[string]domaincredential.Credential{}, clock: now}
	k := raceKeys{}
	totp := &sequenceTOTP{}
	s, err := NewService(Dependencies{Repository: r, KeyRing: k, TOTP: totp, BackupCodes: fakeBackup{}, Issuer: "issuer", Clock: func() time.Time { return r.clock }})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Setup(ctx, "user", "account"); err != nil {
		t.Fatal(err)
	}
	r.beforeConfirm = func() {
		if _, _, setupErr := s.Setup(ctx, "user", "account"); setupErr != nil {
			t.Errorf("concurrent setup failed: %v", setupErr)
		}
	}
	if _, err := s.Confirm(ctx, "user", "123456"); !errors.Is(err, domainmfa.ErrOperation) {
		t.Fatal("confirmed credential changed after its secret was verified")
	}
	credential, err := r.GetByUserAndType(ctx, "user", "totp")
	if err != nil || credential.ConfirmedAt != nil || len(r.items) != 1 {
		t.Fatal("concurrent setup left an unverified secret confirmed")
	}
	var config secretConfig
	if json.Unmarshal(credential.Config, &config) != nil {
		t.Fatal("replacement config missing")
	}
	secret, _, err := k.Open(config.Sealed, aad("user"))
	if err != nil || string(secret) != "secret-2" {
		t.Fatal("concurrent setup did not leave replacement secret unconfirmed")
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

type finalService interface {
	RegenerateBackupCodes(context.Context, string) ([]string, error)
	Disable(context.Context, string) error
	Reset(context.Context, string) error
}

func final(t *testing.T, s *Service) finalService {
	t.Helper()
	v, ok := any(s).(finalService)
	if !ok {
		t.Fatal("MFA lifecycle methods unavailable")
	}
	return v
}
func TestRegenerateBackupCodes(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(fmt.Sprint("missing_backup=", missing), func(t *testing.T) {
			assertBackupCodeRegeneration(t, missing)
		})
	}
}

func assertBackupCodeRegeneration(t *testing.T, missing bool) {
	t.Helper()
	s, r, _ := confirmedFixture(t)
	ctx := context.Background()
	old, _ := r.GetByUserAndType(ctx, "user", "backup_codes")
	if missing {
		_ = r.Delete(ctx, old.ID)
	} else {
		old.Config = []byte(`{"hashes":["old"]}`)
		r.items[old.ID] = old
	}
	codes, err := final(t, s).RegenerateBackupCodes(ctx, "user")
	if err != nil || len(codes) != 10 {
		t.Fatalf("codes count=%d error=%v", len(codes), err)
	}
	b, err := r.GetByUserAndType(ctx, "user", "backup_codes")
	var cfg backupConfig
	if err != nil || json.Unmarshal(b.Config, &cfg) != nil || len(cfg.Hashes) != 10 || cfg.Hashes[0] != "hash0" {
		t.Fatal("backup not replaced", err)
	}
	n := s.deps.Notifier.(*fakeNotifier)
	if n.regenerated != 1 || n.enabled != 1 {
		t.Fatal("wrong notifications")
	}
}
func TestRegenerateRequiresConfirmed(t *testing.T) {
	s, _, _, _ := fixture(t)
	ctx := context.Background()
	v := final(t, s)
	for i := 0; i < 2; i++ {
		if _, err := v.RegenerateBackupCodes(ctx, "user"); !errors.Is(err, domainmfa.ErrMFANotEnabled) {
			t.Fatal(err)
		}
		_, _, _ = s.Setup(ctx, "user", "account")
	}
}
func TestRegenerateCASFailure(t *testing.T) {
	s, r, _ := confirmedFixture(t)
	r.fail = "replace"
	if codes, err := final(t, s).RegenerateBackupCodes(context.Background(), "user"); !errors.Is(err, domainmfa.ErrOperation) || codes != nil {
		t.Fatal(err)
	}
}
func TestDisableAndResetPreserveOtherCredentials(t *testing.T) {
	for _, action := range []string{"disable", "reset"} {
		t.Run(action, func(t *testing.T) {
			assertDisableAndResetPreserveCredentials(t, action)
		})
	}
}

func assertDisableAndResetPreserveCredentials(t *testing.T, action string) {
	t.Helper()
	s, r, _ := confirmedFixture(t)
	ctx := context.Background()
	for _, c := range []*domaincredential.Credential{{UserID: "user", Type: "oidc"}, {UserID: "other", Type: "totp"}} {
		if err := r.Create(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	v := final(t, s)
	call := v.Disable
	if action == "reset" {
		call = v.Reset
	}
	if err := call(ctx, "user"); err != nil {
		t.Fatal(err)
	}
	assertMFACredentialsRemoved(t, r, ctx)
	assertUnrelatedCredentialsRemain(t, r, ctx)
	n := s.deps.Notifier.(*fakeNotifier)
	if n.disabled != btoi(action == "disable") || n.reset != btoi(action == "reset") {
		t.Fatal("wrong notifications")
	}
	if err := call(ctx, "user"); !errors.Is(err, domainmfa.ErrMFANotEnabled) {
		t.Fatal(err)
	}
}

func assertMFACredentialsRemoved(t *testing.T, r *fakeRepo, ctx context.Context) {
	t.Helper()
	for _, kind := range []string{"totp", "backup_codes"} {
		if _, err := r.GetByUserAndType(ctx, "user", kind); !errors.Is(err, domaincredential.ErrNotFound) {
			t.Fatal(kind, err)
		}
	}
}

func assertUnrelatedCredentialsRemain(t *testing.T, r *fakeRepo, ctx context.Context) {
	t.Helper()
	for _, pair := range [][2]string{{"user", "oidc"}, {"other", "totp"}} {
		if _, err := r.GetByUserAndType(ctx, pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}
}
func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}
func TestRegenerateRacesOldBackupConsumption(t *testing.T) {
	s, r, _ := confirmedFixture(t)
	ctx := context.Background()
	old, _ := r.GetByUserAndType(ctx, "user", "backup_codes")
	old.Config = []byte(`{"hashes":["oldhash"]}`)
	r.items[old.ID] = old
	v := final(t, s)
	start := make(chan struct{})
	var wg sync.WaitGroup
	var regenErr error
	wg.Add(2)
	go func() { defer wg.Done(); <-start; _, regenErr = v.RegenerateBackupCodes(ctx, "user") }()
	go func() { defer wg.Done(); <-start; _ = s.VerifyBackup(ctx, "user", "oldcode") }()
	close(start)
	wg.Wait()
	if regenErr != nil && !errors.Is(regenErr, domainmfa.ErrOperation) {
		t.Fatal(regenErr)
	}
	if regenErr == nil {
		r.clock = r.clock.Add(time.Second)
		if err := s.VerifyBackup(ctx, "user", "oldcode"); !errors.Is(err, domainmfa.ErrInvalidCode) {
			t.Fatalf("old code: %v", err)
		}
		b, err := r.GetByUserAndType(ctx, "user", "backup_codes")
		if err != nil {
			t.Fatal(err)
		}
		var cfg backupConfig
		_ = json.Unmarshal(b.Config, &cfg)
		for _, h := range cfg.Hashes {
			if h == "oldhash" {
				t.Fatal("old code still accepted")
			}
		}
	}
}

func TestRegenerateFailsWhenOldCodeConsumedBeforeCAS(t *testing.T) {
	s, r, _ := confirmedFixture(t)
	ctx := context.Background()
	b, err := r.GetByUserAndType(ctx, "user", "backup_codes")
	if err != nil {
		t.Fatal(err)
	}
	b.Config = []byte(`{"hashes":["oldhash"]}`)
	r.items[b.ID] = b
	r.beforeReplace = make(chan struct{})
	r.continueReplace = make(chan struct{})
	result := make(chan error, 1)
	go func() { _, err := final(t, s).RegenerateBackupCodes(ctx, "user"); result <- err }()
	<-r.beforeReplace
	if err := s.VerifyBackup(ctx, "user", "oldcode"); err != nil {
		t.Fatal(err)
	}
	close(r.continueReplace)
	if err := <-result; !errors.Is(err, domainmfa.ErrOperation) {
		t.Fatal(err)
	}
}

func TestVerifiedCodeSucceedsWhenAConcurrentFailureLockedTheCredential(t *testing.T) {
	for name, verify := range map[string]func(loginVerifier) error{
		"totp":   func(v loginVerifier) error { return v.Verify(context.Background(), "user", "123456") },
		"backup": func(v loginVerifier) error { return v.VerifyBackup(context.Background(), "user", "code0") },
	} {
		t.Run(name, func(t *testing.T) {
			s, r, _ := confirmedFixture(t)
			r.fail = "reset-locked"
			if err := verify(verifier(t, s)); err != nil {
				t.Fatalf("a verified, consumed code was rejected: %v", err)
			}
		})
	}
}
