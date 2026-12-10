package shared

import "time"

// ImpersonationClaims is the identity an impersonation started from, plus the
// actor's session ID and access-token hash (either may be empty). The service
// passes it and the token issuer records it, so both share this one shape.
type ImpersonationClaims struct {
	AuthTime         time.Time
	AMR              []string
	OriginalUserID   string
	OriginalUsername string
	OriginalRole     string
	ActorSessionID   string
	ActorTokenHash   string
}
