package mfatoken

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestConsumeSingleWinner(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	repo := NewRepository(client)
	ctx := context.Background()
	if used, err := repo.IsConsumed(ctx, "id"); err != nil || used {
		t.Fatal(used, err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := repo.Consume(ctx, "id", time.Minute)
			if err != nil {
				t.Error(err)
			}
			if ok {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("wins = %d", wins.Load())
	}
	if used, err := repo.IsConsumed(ctx, "id"); err != nil || !used {
		t.Fatal(used, err)
	}
	server.FastForward(time.Minute)
	if used, err := repo.IsConsumed(ctx, "id"); err != nil || used {
		t.Fatal(used, err)
	}
	server.Close()
	if ok, err := repo.Consume(ctx, "id", time.Minute); err == nil || ok {
		t.Fatal(ok, err)
	}
}

func TestConsumeKeepsMarkerForEntireLifetime(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	ttl := time.Second + time.Microsecond
	if ok, err := NewRepository(client).Consume(context.Background(), "id", ttl); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if got := server.TTL("mfa:consumed:id"); got < ttl {
		t.Fatalf("marker TTL %v shorter than token lifetime %v", got, ttl)
	}
}
