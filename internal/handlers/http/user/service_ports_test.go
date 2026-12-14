package user

import (
	"context"

	domainauth "github.com/zazhedho/authkit/internal/domain/auth"
)

func (*userServiceTestDouble) CheckUserRoleCoverage(context.Context, domainauth.Actor, string) error {
	return nil
}

func (*userServiceTestDouble) RevokeUserTokens(context.Context, string) error {
	return nil
}
