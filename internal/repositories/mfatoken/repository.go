package mfatoken

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

type Repository struct{ redis redis.UniversalClient }

func NewRepository(client redis.UniversalClient) *Repository { return &Repository{redis: client} }
func (r *Repository) Consume(ctx context.Context, jti string, ttl time.Duration) (bool, error) {
	if ttl <= 0 || jti == "" {
		return false, errors.New("invalid challenge")
	}
	if remainder := ttl % time.Millisecond; remainder != 0 {
		ttl += time.Millisecond - remainder
	}
	return r.redis.SetNX(ctx, "mfa:consumed:"+jti, "1", ttl).Result()
}
func (r *Repository) IsConsumed(ctx context.Context, jti string) (bool, error) {
	n, err := r.redis.Exists(ctx, "mfa:consumed:"+jti).Result()
	return n != 0, err
}
