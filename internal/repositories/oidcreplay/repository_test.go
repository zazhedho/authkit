package oidcreplay_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	repositoryoidcreplay "github.com/zazhedho/authkit/internal/repositories/oidcreplay"
)

func TestConsumeIsAtomicAndHashesProviderAndToken(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	repo := repositoryoidcreplay.NewRepository(client)
	ctx := context.Background()
	expiresAt := time.Now().Add(time.Hour)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			consumed, err := repo.Consume(ctx, "work-id", "secret-token", expiresAt)
			if err != nil {
				t.Error(err)
			}
			if consumed {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("consume winners=%d, want 1", wins.Load())
	}
	digest := sha256.Sum256([]byte("work-id|secret-token"))
	wantKey := "oidc:used:" + hex.EncodeToString(digest[:])
	if keys := server.Keys(); len(keys) != 1 || keys[0] != wantKey {
		t.Fatalf("Redis keys=%v, want only hashed key %q", keys, wantKey)
	}
	if consumed, err := repo.Consume(ctx, "other-provider", "secret-token", expiresAt); err != nil || !consumed {
		t.Fatalf("different provider consume=(%v, %v), want first use", consumed, err)
	}
}

func TestConsumeTTLUsesExpirationSkewAndCapsLifetime(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	repo := repositoryoidcreplay.NewRepository(client)
	ctx := context.Background()
	normalExpiration := time.Now().Add(30 * time.Minute)
	if ok, err := repo.Consume(ctx, "p", "normal", normalExpiration); err != nil || !ok {
		t.Fatal(ok, err)
	}
	expected := time.Until(normalExpiration.Add(time.Minute))
	if got := server.TTL("oidc:used:" + hashKey("p", "normal")); got < expected-100*time.Millisecond || got > expected+100*time.Millisecond {
		t.Fatalf("normal TTL=%v, want exp plus 60s skew (%v)", got, expected)
	}

	shortExpiration := time.Now().Add(-5 * time.Minute)
	if ok, err := repo.Consume(ctx, "p", "short", shortExpiration); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if got := server.TTL("oidc:used:" + hashKey("p", "short")); got < 900*time.Millisecond || got > 1100*time.Millisecond {
		t.Fatalf("minimum TTL=%v, want about 1s", got)
	}

	longExpiration := time.Now().Add(48 * time.Hour)
	if ok, err := repo.Consume(ctx, "p", "long", longExpiration); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if got := server.TTL("oidc:used:" + hashKey("p", "long")); got > 24*time.Hour || got < 24*time.Hour-100*time.Millisecond {
		t.Fatalf("maximum TTL=%v, want 24h", got)
	}
}

func TestConsumeFailsWhenRedisIsUnavailable(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	server.Close()
	if consumed, err := repositoryoidcreplay.NewRepository(client).Consume(context.Background(), "p", "token", time.Now().Add(time.Hour)); err == nil || consumed {
		t.Fatalf("consume=(%v, %v), want unavailable error", consumed, err)
	}
}

func TestConsumeRejectsInvalidInput(t *testing.T) {
	repo := repositoryoidcreplay.NewRepository(nil)
	for _, tc := range []struct {
		provider string
		token    string
		exp      time.Time
	}{
		{token: "token", exp: time.Now().Add(time.Hour)},
		{provider: "provider", exp: time.Now().Add(time.Hour)},
		{provider: "provider", token: "token"},
	} {
		if consumed, err := repo.Consume(context.Background(), tc.provider, tc.token, tc.exp); err == nil || consumed {
			t.Fatalf("Consume(%q,%q,%v)=(%v,%v), want invalid input", tc.provider, tc.token, tc.exp, consumed, err)
		}
	}
}

func hashKey(provider, token string) string {
	digest := sha256.Sum256([]byte(provider + "|" + token))
	return hex.EncodeToString(digest[:])
}
