package router

import (
	"context"
	"errors"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	dtouser "github.com/zazhedho/authkit/internal/dto/user"
	"github.com/zazhedho/authkit/internal/infrastructure/googleid"
	serviceuser "github.com/zazhedho/authkit/internal/services/user"
)

const googleOIDCIssuer = "https://accounts.google.com"

type googleLoginAdapter struct {
	*serviceuser.Service
	clientIDs []string
}

func (a *googleLoginAdapter) LoginWithGoogle(ctx context.Context, req dtouser.GoogleLogin, metadata dtouser.LoginMetadata, allowRegistration bool) (domainuser.Users, bool, error) {
	identity, err := verifyGoogle(ctx, req.IDToken, a.clientIDs)
	if err != nil {
		return domainuser.Users{}, false, err
	}
	return a.LoginWithOIDC(ctx, "google", identity, metadata, allowRegistration)
}

func verifyGoogle(ctx context.Context, idToken string, clientIDs []string) (serviceuser.OIDCIdentity, error) {
	id, err := googleid.Verify(ctx, idToken, clientIDs)
	switch {
	case errors.Is(err, googleid.ErrNotConfigured):
		return serviceuser.OIDCIdentity{}, domainuser.ErrOIDCNotConfigured
	case errors.Is(err, googleid.ErrInvalidToken):
		return serviceuser.OIDCIdentity{}, domainuser.ErrOIDCTokenInvalid
	case errors.Is(err, googleid.ErrNoEmail):
		return serviceuser.OIDCIdentity{}, domainuser.ErrOIDCEmailMissing
	case err != nil:
		return serviceuser.OIDCIdentity{}, err
	}
	return serviceuser.OIDCIdentity{
		Issuer:        googleOIDCIssuer,
		Subject:       id.Subject,
		Email:         id.Email,
		EmailVerified: id.EmailVerified,
		Name:          id.Name,
		Picture:       id.Picture,
		IssuedAt:      id.IssuedAt,
		AuthTime:      id.IssuedAt,
		Audience:      id.Audience,
	}, nil
}
