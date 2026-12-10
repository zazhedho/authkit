package config

import (
	"context"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
)

type EventSink interface {
	Handle(context.Context, domainuser.Event) error
}
