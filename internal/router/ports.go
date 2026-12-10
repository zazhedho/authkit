package router

import (
	"context"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
)

type Sink interface {
	Handle(context.Context, domainuser.Event) error
}
type Runner interface {
	Go(context.Context, func(context.Context)) bool
}
