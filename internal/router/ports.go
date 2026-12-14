package router

import (
	"context"
	"time"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	"github.com/zazhedho/authkit/internal/infrastructure/oidc"
)

type Sink interface {
	Handle(context.Context, domainuser.Event) error
}
type Runner interface {
	Go(context.Context, func(context.Context)) bool
}

type oidcVerifier interface {
	Verify(context.Context, string, string) (oidc.Identity, error)
}

type oidcReplayStore interface {
	Consume(context.Context, string, string, time.Time) (bool, error)
}
