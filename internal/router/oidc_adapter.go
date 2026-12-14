package router

import (
	"context"
	"errors"
	"net/http"

	"github.com/zazhedho/authkit/internal/config"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	dtouser "github.com/zazhedho/authkit/internal/dto/user"
	"github.com/zazhedho/authkit/internal/infrastructure/oidc"
	serviceuser "github.com/zazhedho/authkit/internal/services/user"
)

var oidcHTTPClient = func() *http.Client { return &http.Client{} }

type oidcLoginAdapter struct {
	*serviceuser.Service
	verifiers   map[string]oidcVerifier
	linkByEmail map[string]bool
	replayStore oidcReplayStore
}

func (a *oidcLoginAdapter) LoginWithOIDCToken(ctx context.Context, provider, idToken, nonce string, metadata dtouser.LoginMetadata, allowRegistration bool) (domainuser.Users, bool, error) {
	verifier, ok := a.verifiers[provider]
	if !ok {
		return domainuser.Users{}, false, domainuser.ErrOIDCProviderUnknown
	}
	if verifier == nil {
		return domainuser.Users{}, false, domainuser.ErrOIDCNotConfigured
	}
	identity, err := verifier.Verify(ctx, idToken, nonce)
	if err != nil {
		return domainuser.Users{}, false, mapOIDCVerifierError(err)
	}
	if a.replayStore != nil {
		consumed, err := a.replayStore.Consume(ctx, provider, idToken, identity.ExpiresAt)
		if err != nil {
			return domainuser.Users{}, false, domainuser.ErrOIDCUnavailable
		}
		if !consumed {
			return domainuser.Users{}, false, domainuser.ErrOIDCTokenInvalid
		}
	}
	// wire sets an entry for every verifier, so a missing one fails closed.
	return a.LoginWithOIDC(ctx, provider, serviceIdentityFromOIDC(identity), metadata, allowRegistration, a.linkByEmail[provider])
}

func mapOIDCVerifierError(err error) error {
	switch {
	case errors.Is(err, oidc.ErrNotConfigured):
		return domainuser.ErrOIDCNotConfigured
	case errors.Is(err, oidc.ErrKeysUnavailable):
		return domainuser.ErrOIDCUnavailable
	case errors.Is(err, oidc.ErrInvalidToken):
		return domainuser.ErrOIDCTokenInvalid
	default:
		return err
	}
}

func serviceIdentityFromOIDC(identity oidc.Identity) serviceuser.OIDCIdentity {
	authTime := identity.AuthTime
	if authTime.IsZero() {
		authTime = identity.IssuedAt
	}
	return serviceuser.OIDCIdentity{
		Issuer:        identity.Issuer,
		Subject:       identity.Subject,
		Email:         identity.Email,
		EmailVerified: identity.EmailVerified,
		Name:          identity.Name,
		Picture:       identity.Picture,
		IssuedAt:      identity.IssuedAt,
		AuthTime:      authTime,
		Audience:      identity.Audience,
	}
}

func oidcProviderForVerifier(provider config.OIDCProvider) oidc.Provider {
	return oidc.Provider{
		Name:         provider.Name,
		Issuer:       provider.Issuer,
		ClientIDs:    append([]string(nil), provider.ClientIDs...),
		Algs:         append([]string(nil), provider.Algs...),
		HostedDomain: provider.HostedDomain,
	}
}
