package credential

import (
	"context"
	"time"

	domaincredential "github.com/zazhedho/authkit/internal/domain/credential"
)

type Repository interface {
	Create(context.Context, *domaincredential.Credential) error
	ListByUser(context.Context, string) ([]domaincredential.Credential, error)
	GetByIdentifier(context.Context, string, string) (domaincredential.Credential, error)
	Delete(context.Context, string) error
	DeleteByUser(context.Context, string) error
	RecordFailure(context.Context, string) (int, *time.Time, error)
	ResetAttempts(context.Context, string) error
	AdvanceStep(context.Context, string, int64) (bool, error)
}
