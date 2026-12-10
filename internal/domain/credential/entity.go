package credential

import (
	"time"
)

type Credential struct {
	ID             string
	UserID         string
	Type           string
	Identifier     string
	Config         []byte
	Name           string
	CreatedAt      time.Time
	ConfirmedAt    *time.Time
	LastUsedAt     *time.Time
	FailedAttempts int
	LockedUntil    *time.Time
	LastUsedStep   int64
}
