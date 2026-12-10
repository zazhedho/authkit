package mfa

import (
	"errors"
	"time"
)

var (
	ErrMFAAlreadyEnabled = errors.New("MFA already enabled")
	ErrMFANotEnabled     = errors.New("MFA not enabled")
	ErrInvalidCode       = errors.New("invalid MFA code")
	ErrMFALocked         = errors.New("MFA locked")
	ErrOperation         = errors.New("MFA operation failed")
)

type LockedError struct{ RetryAfter time.Time }

func (e *LockedError) Error() string { return ErrMFALocked.Error() }
func (e *LockedError) Unwrap() error { return ErrMFALocked }
