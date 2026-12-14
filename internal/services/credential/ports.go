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
	GetByUserAndType(context.Context, string, string) (domaincredential.Credential, error)
	Confirm(context.Context, string) (bool, error)
	ReplaceConfig(context.Context, string, []byte, []byte) (bool, error)
	ConsumeBackupCode(context.Context, string, string) (bool, error)
	MarkUsed(context.Context, string) error
	Delete(context.Context, string) error
	DeleteByUser(context.Context, string) error
	RecordFailure(context.Context, string) (int, *time.Time, error)
	ResetAttempts(context.Context, string) error
	AdvanceStep(context.Context, string, int64) (bool, error)
}
