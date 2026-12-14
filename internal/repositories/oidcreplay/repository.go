package oidcreplay

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	clockSkew = time.Minute
	minTTL    = time.Second
	maxTTL    = 24 * time.Hour
)

type Repository struct{ redis redis.UniversalClient }

func NewRepository(client redis.UniversalClient) *Repository { return &Repository{redis: client} }

func (r *Repository) Consume(ctx context.Context, provider, idToken string, expiresAt time.Time) (bool, error) {
	if ctx == nil || provider == "" || idToken == "" || expiresAt.IsZero() {
		return false, errors.New("invalid OIDC replay marker")
	}
	if r == nil || r.redis == nil {
		return false, errors.New("OIDC replay store unavailable")
	}
	ttl := time.Until(expiresAt.Add(clockSkew))
	if ttl < minTTL {
		ttl = minTTL
	}
	if ttl > maxTTL {
		ttl = maxTTL
	}
	if remainder := ttl % time.Millisecond; remainder != 0 {
		ttl += time.Millisecond - remainder
		if ttl > maxTTL {
			ttl = maxTTL
		}
	}
	digest := sha256.Sum256([]byte(provider + "|" + idToken))
	key := "oidc:used:" + hex.EncodeToString(digest[:])
	return r.redis.SetNX(ctx, key, "1", ttl).Result()
}
