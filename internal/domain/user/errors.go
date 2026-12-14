package user

import "errors"

// Repositories translate storage misses and unique violations into these, and
// keep the original error in the chain so errors.Is still matches it.
var (
	ErrNotFound  = errors.New("user not found")
	ErrDuplicate = errors.New("user already exists")
)

var (
	ErrOIDCNotConfigured          = errors.New("OIDC login is not configured")
	ErrOIDCUnavailable            = errors.New("OIDC provider is unavailable")
	ErrOIDCProviderUnknown        = errors.New("OIDC provider is unknown")
	ErrOIDCTokenInvalid           = errors.New("invalid OIDC token")
	ErrOIDCEmailMissing           = errors.New("OIDC account email is not available")
	ErrOIDCEmailUnverified        = errors.New("OIDC account email is not verified")
	ErrOIDCLinkNotAllowed         = errors.New("OIDC account linking is not allowed")
	ErrPublicRegistrationDisabled = errors.New("public registration is currently disabled")
)

// Credential and password failures. Handlers map them to 400.
var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrEmailNotVerified   = errors.New("email not verified")
	ErrPasswordTooLong    = errors.New("password must be at most 72 bytes long")
	ErrWeakPassword       = errors.New("password does not meet the strength rules")
)
