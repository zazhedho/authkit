package otp

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	domainotp "github.com/zazhedho/authkit/internal/domain/otp"
)

type replacementOTPRepo struct {
	concurrentOTPRepo
	read   chan struct{}
	resume chan struct{}
}

func (r *replacementOTPRepo) GetOTP(context.Context, string) (string, error) {
	r.mu.Lock()
	hash := r.hash
	r.mu.Unlock()
	close(r.read)
	<-r.resume
	return hash, nil
}

func (r *replacementOTPRepo) IncrementAttempts(context.Context, string, time.Duration) (int, error) {
	return 2, nil
}

func (r *replacementOTPRepo) SetOTP(_ context.Context, _ string, hash string, _ time.Duration) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hash = hash
	return nil
}

func (r *replacementOTPRepo) GetCooldownTTL(context.Context, string) (time.Duration, error) {
	return 0, nil
}

func (r *replacementOTPRepo) SetCooldown(context.Context, string, time.Duration) error {
	return nil
}

func TestAttemptLimitDoesNotDeleteReplacementCode(t *testing.T) {
	repo := &replacementOTPRepo{read: make(chan struct{}), resume: make(chan struct{})}
	repo.hash = "old-hash"
	cfg := otpTestConfig()
	cfg.MaxAttempts = 1
	cfg.RateLimit = 0
	sender := &otpSenderTestDouble{}
	svc := NewService(repo, sender, cfg)
	result := make(chan error, 1)
	go func() { result <- svc.VerifyRegisterOTP(context.Background(), "jane@example.com", "000000") }()
	<-repo.read
	if err := svc.SendRegisterOTP(context.Background(), "jane@example.com", "app"); err != nil {
		t.Fatal(err)
	}
	replacement := hashOTP("jane@example.com", sender.code, cfg.Secret)
	close(repo.resume)
	if err := <-result; !errors.Is(err, domainotp.ErrTooManyAttempt) {
		t.Fatalf("error = %v, want attempt limit", err)
	}
	if repo.hash != replacement {
		t.Fatalf("replacement code was deleted: %q", repo.hash)
	}
}

type concurrentOTPRepo struct {
	Repository
	mu      sync.Mutex
	hash    string
	readers sync.WaitGroup
}

func (r *concurrentOTPRepo) GetOTP(_ context.Context, _ string) (string, error) {
	r.mu.Lock()
	hash := r.hash
	r.mu.Unlock()
	r.readers.Done()
	r.readers.Wait()
	return hash, nil
}
func (r *concurrentOTPRepo) IncrementAttempts(context.Context, string, time.Duration) (int, error) {
	return 1, nil
}
func (r *concurrentOTPRepo) DeleteOTP(context.Context, string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hash = ""
	return nil
}
func (r *concurrentOTPRepo) ConsumeOTP(_ context.Context, _ string, hash string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.hash != hash {
		return false, nil
	}
	r.hash = ""
	return true, nil
}
func (r *concurrentOTPRepo) ResetAttempts(context.Context, string) error  { return nil }
func (r *concurrentOTPRepo) ClearCooldown(context.Context, string) error  { return nil }
func (r *concurrentOTPRepo) ClearSendCount(context.Context, string) error { return nil }

func TestVerifyRegisterOTPConcurrentSingleUse(t *testing.T) {
	const n = 16
	repo := &concurrentOTPRepo{hash: hashOTP("jane@example.com", "123456", "secret")}
	repo.readers.Add(n)
	svc := NewService(repo, nil, otpTestConfig())
	results := make(chan error, n)
	for range n {
		go func() { results <- svc.VerifyRegisterOTP(context.Background(), "jane@example.com", "123456") }()
	}
	successes := 0
	for range n {
		if <-results == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("successful verifications = %d, want 1", successes)
	}
}
