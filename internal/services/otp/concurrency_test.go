package otp

import (
	"context"
	"sync"
	"testing"
	"time"
)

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
