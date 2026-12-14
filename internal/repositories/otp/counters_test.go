package otp

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestCountersStartTheirWindowAtomically(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	repo := NewRepository(client)
	ctx := context.Background()
	email := "jane@example.com"

	if n, err := repo.IncrementAttempts(ctx, email, time.Minute); err != nil || n != 1 {
		t.Fatalf("attempts: n=%d err=%v", n, err)
	}
	if got := mr.TTL(otpAttemptKeyPrefix + email); got != time.Minute {
		t.Fatalf("attempt TTL = %v, want 1m", got)
	}
	if n, _ := repo.IncrementAttempts(ctx, email, time.Minute); n != 2 {
		t.Fatalf("second attempt count = %d", n)
	}
	count, retryAfter, err := repo.IncrementSendCount(ctx, email, time.Minute)
	if err != nil || count != 1 || retryAfter <= 0 {
		t.Fatalf("send count: count=%d retry=%v err=%v", count, retryAfter, err)
	}
}

func TestConsumeOTPIsAtomicAndPreservesReplacement(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	repo := NewRepository(client)
	ctx := context.Background()
	const email = "jane@example.com"
	if err := repo.SetOTP(ctx, email, "hash", time.Minute); err != nil {
		t.Fatal(err)
	}
	var successes atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			ok, err := repo.ConsumeOTP(ctx, email, "hash")
			if err != nil {
				t.Error(err)
			}
			if ok {
				successes.Add(1)
			}
		})
	}
	wg.Wait()
	if got := successes.Load(); got != 1 {
		t.Fatalf("successful consumes = %d, want 1", got)
	}
	if err := repo.SetOTP(ctx, email, "replacement", time.Minute); err != nil {
		t.Fatal(err)
	}
	if ok, err := repo.ConsumeOTP(ctx, email, "hash"); err != nil || ok {
		t.Fatalf("stale consume = %v, %v", ok, err)
	}
	if got, err := repo.GetOTP(ctx, email); err != nil || got != "replacement" {
		t.Fatalf("replacement = %q, %v", got, err)
	}
}
