package user

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	domaincredential "github.com/zazhedho/authkit/internal/domain/credential"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	dtouser "github.com/zazhedho/authkit/internal/dto/user"
	serviceshared "github.com/zazhedho/authkit/internal/services/shared"
)

func (s *Service) LoginWithOIDC(ctx context.Context, provider string, identity OIDCIdentity, metadata dtouser.LoginMetadata, allowRegistration bool, linkByEmail ...bool) (domainuser.Users, bool, error) {
	allowEmailLink := len(linkByEmail) == 0 || linkByEmail[0]
	provider = strings.TrimSpace(provider)
	if !validOIDCIdentity(provider, identity) {
		return domainuser.Users{}, false, domainuser.ErrOIDCTokenInvalid
	}
	if s.Credentials == nil {
		return domainuser.Users{}, false, domainuser.ErrOIDCNotConfigured
	}
	if metadata.AuthTime != nil {
		*metadata.AuthTime = identity.AuthTime
		if metadata.AuthTime.IsZero() {
			*metadata.AuthTime = identity.IssuedAt
		}
	}

	identifier := identity.Issuer + "|" + identity.Subject
	linked, err := s.Credentials.GetByIdentifier(ctx, "oidc", identifier)
	if err != nil && !errors.Is(err, domaincredential.ErrNotFound) {
		return domainuser.Users{}, false, err
	}
	if err == nil {
		return s.loginLinkedOIDC(ctx, provider, identity, metadata, linked)
	}
	return s.loginUnlinkedOIDC(ctx, provider, identity, metadata, allowRegistration, allowEmailLink)
}

func validOIDCIdentity(provider string, identity OIDCIdentity) bool {
	return provider != "" && identity.Issuer != "" && strings.TrimSpace(identity.Issuer) == identity.Issuer && !strings.Contains(identity.Issuer, "|") && strings.TrimSpace(identity.Subject) != ""
}

func (s *Service) loginUnlinkedOIDC(ctx context.Context, provider string, identity OIDCIdentity, metadata dtouser.LoginMetadata, allowRegistration, allowEmailLink bool) (domainuser.Users, bool, error) {
	email := domainuser.SanitizeEmail(identity.Email)
	if email == "" {
		return domainuser.Users{}, false, domainuser.ErrOIDCEmailMissing
	}
	if !identity.EmailVerified {
		return domainuser.Users{}, false, domainuser.ErrOIDCEmailUnverified
	}

	existing, err := s.UserRepo.GetByEmail(ctx, email)
	if err != nil && !errors.Is(err, domainuser.ErrNotFound) {
		return domainuser.Users{}, false, err
	}
	if err == nil && existing.ID != "" {
		if !allowEmailLink {
			return domainuser.Users{}, false, domainuser.ErrOIDCLinkNotAllowed
		}
		return s.linkOIDCAccount(ctx, existing, provider, identity, metadata)
	}
	if !allowRegistration || !s.oidcRegistrationAllowed(ctx, email) {
		return domainuser.Users{}, false, domainuser.ErrPublicRegistrationDisabled
	}
	return s.registerOIDCUser(ctx, provider, identity, email, metadata, allowEmailLink)
}

func (s *Service) loginLinkedOIDC(ctx context.Context, provider string, identity OIDCIdentity, metadata dtouser.LoginMetadata, credential domaincredential.Credential) (domainuser.Users, bool, error) {
	if credential.UserID == "" {
		return domainuser.Users{}, false, domainuser.ErrOIDCTokenInvalid
	}
	user, err := s.UserRepo.GetByID(ctx, credential.UserID)
	if errors.Is(err, domainuser.ErrNotFound) {
		return domainuser.Users{}, false, domainuser.ErrOIDCTokenInvalid
	}
	if err != nil {
		return domainuser.Users{}, false, err
	}
	return s.finishOIDCLogin(ctx, user, oidcLoginFinish{provider: provider, identity: identity, metadata: metadata})
}

func (s *Service) oidcRegistrationAllowed(ctx context.Context, email string) (allowed bool) {
	if s.BeforeRegister == nil {
		return true
	}
	defer func() {
		if recover() != nil {
			allowed = false
		}
	}()
	return s.BeforeRegister(ctx, email) == nil
}

func (s *Service) linkOIDCAccount(ctx context.Context, existing domainuser.Users, provider string, identity OIDCIdentity, metadata dtouser.LoginMetadata) (domainuser.Users, bool, error) {
	items, err := s.Credentials.ListByUser(ctx, existing.ID)
	if err != nil {
		return domainuser.Users{}, false, err
	}
	for _, item := range items {
		if item.Type != "oidc" {
			continue
		}
		issuer, subject, ok := strings.Cut(item.Identifier, "|")
		if ok && issuer == identity.Issuer && subject != identity.Subject {
			return domainuser.Users{}, false, domainuser.ErrOIDCTokenInvalid
		}
	}

	extra := make(map[string]any)
	unverified := existing.EmailVerifiedAt == nil
	if unverified {
		randomHash, err := s.randomPasswordHash()
		if err != nil {
			return domainuser.Users{}, false, err
		}
		extra["password"] = randomHash
		extra["password_changed_at"] = time.Now()
	}
	credential, err := newOIDCCredential(existing.ID, provider, identity)
	if err != nil {
		return domainuser.Users{}, false, err
	}
	var user domainuser.Users
	var created bool
	if unverified {
		user, created, err = s.finishOIDCLogin(ctx, existing, oidcLoginFinish{provider: provider, identity: identity, metadata: metadata, extra: extra, revoke: true, expectedEmail: existing.Email})
		if err != nil {
			return domainuser.Users{}, false, err
		}
		if err := s.afterRevocation(ctx, user.ID); err != nil {
			return domainuser.Users{}, false, fmt.Errorf("revoke sessions after OIDC link: %w", err)
		}
	}
	if err := s.Credentials.Create(ctx, &credential); err != nil {
		if errors.Is(err, domaincredential.ErrDuplicate) {
			return s.loginOIDCWinner(ctx, provider, identity, metadata, "")
		}
		return domainuser.Users{}, false, err
	}
	if !unverified {
		user, created, err = s.finishOIDCLogin(ctx, existing, oidcLoginFinish{provider: provider, identity: identity, metadata: metadata, extra: extra, expectedEmail: existing.Email})
		if err != nil {
			if cleanupErr := s.deleteOIDCCredential(ctx, credential.ID); cleanupErr != nil {
				return domainuser.Users{}, false, cleanupErr
			}
			return domainuser.Users{}, false, err
		}
	}
	return user, created, nil
}

func (s *Service) registerOIDCUser(ctx context.Context, provider string, identity OIDCIdentity, email string, metadata dtouser.LoginMetadata, allowEmailLink bool) (domainuser.Users, bool, error) {
	roleName := s.defaultRole()
	roleID, ok := findRoleIDByName(ctx, s.RoleRepo, roleName)
	if !ok {
		return domainuser.Users{}, false, fmt.Errorf("role %s is not configured", roleName)
	}
	hashedPwd, err := s.randomPasswordHash()
	if err != nil {
		return domainuser.Users{}, false, err
	}
	name := strings.TrimSpace(identity.Name)
	if name == "" {
		name = strings.Split(email, "@")[0]
	}
	now := time.Now()
	var emailVerifiedAt *time.Time
	if identity.EmailVerified && domainuser.SanitizeEmail(identity.Email) == email {
		emailVerifiedAt = &now
	}
	user := domainuser.Users{
		ID:                 s.newID(),
		Name:               serviceshared.TitleCase(name),
		Email:              email,
		Password:           hashedPwd,
		Role:               roleName,
		RoleID:             roleID,
		EmailVerifiedAt:    emailVerifiedAt,
		LastLoginAt:        &now,
		LastLoginIP:        metadata.IP,
		LastLoginUserAgent: metadata.UserAgent,
		PasswordChangedAt:  &now,
		LoginProvider:      provider,
		AvatarURL:          strings.TrimSpace(identity.Picture),
		Metadata:           map[string]any{},
		CreatedAt:          now,
	}
	if err := s.UserRepo.Store(ctx, user); err != nil {
		return s.resolveOIDCRegistrationConflict(ctx, err, email, provider, identity, metadata, allowEmailLink)
	}
	registered, created, err := s.storeOIDCRegistrationCredential(ctx, user, provider, identity, metadata)
	if err != nil {
		return domainuser.Users{}, false, err
	}
	if !created {
		return registered, false, nil
	}
	if s.Events != nil {
		s.Events.Emit(ctx, domainuser.Register, user.ID)
	}
	return registered, true, nil
}

func (s *Service) resolveOIDCRegistrationConflict(ctx context.Context, storeErr error, email, provider string, identity OIDCIdentity, metadata dtouser.LoginMetadata, allowEmailLink bool) (domainuser.Users, bool, error) {
	if !errors.Is(storeErr, domainuser.ErrDuplicate) {
		return domainuser.Users{}, false, storeErr
	}
	existing, err := s.UserRepo.GetByEmail(ctx, email)
	if err == nil && existing.ID != "" {
		if !allowEmailLink {
			return domainuser.Users{}, false, domainuser.ErrOIDCLinkNotAllowed
		}
		return s.linkOIDCAccount(ctx, existing, provider, identity, metadata)
	}
	if err != nil && !errors.Is(err, domainuser.ErrNotFound) {
		return domainuser.Users{}, false, err
	}
	return domainuser.Users{}, false, storeErr
}

func (s *Service) storeOIDCRegistrationCredential(ctx context.Context, user domainuser.Users, provider string, identity OIDCIdentity, metadata dtouser.LoginMetadata) (domainuser.Users, bool, error) {
	credential, err := newOIDCCredential(user.ID, provider, identity)
	if err != nil {
		if cleanupErr := s.deleteIncompleteOIDCUser(ctx, user.ID); cleanupErr != nil {
			return domainuser.Users{}, false, cleanupErr
		}
		return domainuser.Users{}, false, err
	}
	if err := s.Credentials.Create(ctx, &credential); err != nil {
		if errors.Is(err, domaincredential.ErrDuplicate) {
			return s.loginOIDCWinner(ctx, provider, identity, metadata, user.ID)
		}
		if cleanupErr := s.deleteIncompleteOIDCUser(ctx, user.ID); cleanupErr != nil {
			return domainuser.Users{}, false, cleanupErr
		}
		return domainuser.Users{}, false, err
	}
	return user, true, nil
}

func (s *Service) loginOIDCWinner(ctx context.Context, provider string, identity OIDCIdentity, metadata dtouser.LoginMetadata, incompleteUserID string) (domainuser.Users, bool, error) {
	credential, err := s.Credentials.GetByIdentifier(ctx, "oidc", identity.Issuer+"|"+identity.Subject)
	if errors.Is(err, domaincredential.ErrNotFound) {
		if incompleteUserID != "" {
			if cleanupErr := s.deleteIncompleteOIDCUser(ctx, incompleteUserID); cleanupErr != nil {
				return domainuser.Users{}, false, cleanupErr
			}
		}
		return domainuser.Users{}, false, domainuser.ErrOIDCTokenInvalid
	}
	if err != nil {
		if incompleteUserID != "" {
			if cleanupErr := s.deleteIncompleteOIDCUser(ctx, incompleteUserID); cleanupErr != nil {
				return domainuser.Users{}, false, cleanupErr
			}
		}
		return domainuser.Users{}, false, err
	}
	if incompleteUserID != "" && credential.UserID != incompleteUserID {
		if err := s.deleteIncompleteOIDCUser(ctx, incompleteUserID); err != nil {
			return domainuser.Users{}, false, err
		}
	}
	return s.loginLinkedOIDC(ctx, provider, identity, metadata, credential)
}

func (s *Service) deleteIncompleteOIDCUser(ctx context.Context, id string) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.UserRepo.Delete(cleanupCtx, id); err != nil && !errors.Is(err, domainuser.ErrNotFound) {
		return fmt.Errorf("remove incomplete OIDC registration: %w", err)
	}
	return nil
}

func (s *Service) deleteOIDCCredential(ctx context.Context, id string) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.Credentials.Delete(cleanupCtx, id); err != nil {
		return fmt.Errorf("remove incomplete OIDC link: %w", err)
	}
	return nil
}

func newOIDCCredential(userID, provider string, identity OIDCIdentity) (domaincredential.Credential, error) {
	config, err := json.Marshal(struct {
		Issuer   string `json:"issuer"`
		Subject  string `json:"subject"`
		Provider string `json:"provider"`
	}{Issuer: identity.Issuer, Subject: identity.Subject, Provider: provider})
	if err != nil {
		return domaincredential.Credential{}, err
	}
	return domaincredential.Credential{
		UserID:     userID,
		Type:       "oidc",
		Identifier: identity.Issuer + "|" + identity.Subject,
		Config:     config,
	}, nil
}

type oidcLoginFinish struct {
	provider      string
	identity      OIDCIdentity
	metadata      dtouser.LoginMetadata
	extra         map[string]any
	revoke        bool
	expectedEmail string
}

func (s *Service) finishOIDCLogin(ctx context.Context, user domainuser.Users, finish oidcLoginFinish) (domainuser.Users, bool, error) {
	now := time.Now()
	fields, verifyEmail := oidcLoginFields(&user, finish, now)
	cutoff, err := s.updateOIDCLogin(ctx, user.ID, finish.expectedEmail, fields, finish.revoke)
	if err != nil {
		return domainuser.Users{}, false, err
	}
	if cutoff != nil {
		user.TokensValidAfter = cutoff
	}
	if verifyEmail {
		verified, err := s.verifyOIDCEmail(ctx, user.ID, user.Email, now)
		if err != nil {
			return domainuser.Users{}, false, err
		}
		if verified {
			user.EmailVerifiedAt = &now
		}
	}
	user.LastLoginAt, user.LastLoginIP, user.LastLoginUserAgent, user.LoginProvider = &now, finish.metadata.IP, finish.metadata.UserAgent, finish.provider
	if password, ok := fields["password"].(string); ok {
		user.Password = password
	}
	if changedAt, ok := fields["password_changed_at"].(time.Time); ok {
		user.PasswordChangedAt = &changedAt
	}
	return user, false, nil
}

func oidcLoginFields(user *domainuser.Users, finish oidcLoginFinish, now time.Time) (map[string]any, bool) {
	fields := map[string]any{
		"last_login_at":         now,
		"last_login_ip":         finish.metadata.IP,
		"last_login_user_agent": finish.metadata.UserAgent,
		"login_provider":        finish.provider,
	}
	verifyEmail := false
	identityEmail := domainuser.SanitizeEmail(finish.identity.Email)
	if user.EmailVerifiedAt == nil && finish.identity.EmailVerified && domainuser.SanitizeEmail(user.Email) != "" && domainuser.SanitizeEmail(user.Email) == identityEmail {
		if finish.expectedEmail != "" {
			fields["email_verified_at"] = now
			user.EmailVerifiedAt = &now
		} else {
			verifyEmail = true
		}
	}
	if picture := strings.TrimSpace(finish.identity.Picture); picture != "" {
		fields["avatar_url"] = picture
		user.AvatarURL = picture
	}
	for key, value := range finish.extra {
		fields[key] = value
	}
	return fields, verifyEmail
}

func (s *Service) updateOIDCLogin(ctx context.Context, userID, expectedEmail string, fields map[string]any, revoke bool) (*time.Time, error) {
	if revoke {
		var cutoff time.Time
		var err error
		if expectedEmail != "" {
			cutoff, err = s.UserRepo.UpdateFieldsRevokingIfEmailMatches(ctx, userID, expectedEmail, fields)
		} else {
			cutoff, err = s.UserRepo.UpdateFieldsRevoking(ctx, userID, fields)
		}
		if err != nil {
			return nil, oidcLoginUpdateError(expectedEmail, err)
		}
		return &cutoff, nil
	}
	var err error
	if expectedEmail != "" {
		err = s.UserRepo.UpdateFieldsIfEmailMatches(ctx, userID, expectedEmail, fields)
	} else {
		err = s.UserRepo.UpdateFields(ctx, userID, fields)
	}
	if err != nil {
		return nil, oidcLoginUpdateError(expectedEmail, err)
	}
	return nil, nil
}

func oidcLoginUpdateError(expectedEmail string, err error) error {
	if expectedEmail != "" && errors.Is(err, domainuser.ErrNotFound) {
		return domainuser.ErrOIDCTokenInvalid
	}
	return err
}

func (s *Service) verifyOIDCEmail(ctx context.Context, userID, email string, now time.Time) (bool, error) {
	err := s.UserRepo.UpdateFieldsIfEmailMatches(ctx, userID, email, map[string]any{"email_verified_at": now})
	if err != nil && !errors.Is(err, domainuser.ErrNotFound) {
		return false, err
	}
	return err == nil, nil
}

func (s *Service) randomPasswordHash() (string, error) {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return "", err
	}
	return hashPassword(hex.EncodeToString(seed))
}
